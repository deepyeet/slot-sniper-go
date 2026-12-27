// Package execnode is the executor daemon glue (PLAN.md Rev 7,
// T5.3a/b): planner -> claim poll lease -> observe -> report ->
// decide -> promote to saga (book/change/verify-only) or release
// the poll lease, with bounded concurrency (MaxConcurrentWatches
// default 4, MaxConcurrentSagas default 1), per-lease monotonic
// fencing (LeaseTracker), reconcile drain before any claim, and
// two structurally separate policy gates (deterministic gate may
// bind a delete permit for one delete step; the agent gate never
// can).
//
// Invariants enforced here, not left to callers:
//   - DrainAndReconcile runs before claiming, every StepOnce and
//     on startup (RecoverOnStartup also scans unconfirmed once
//     steps). A drain error other than quarantine stops the step
//     before any claim; quarantine halts that watch locally and
//     other watches may proceed.
//   - Locally halted watches are never claimed (planner gate,
//     refreshed from exec_state each sync).
//   - NOTIFY / AlertOnly / sold_out / gate-blocked / stand_down
//     observations release the poll lease and never promote.
//   - Unresolved orphans promote strictly to verify-only.
//   - A saga runs only while holding the saga semaphore and a
//     fenced lease context; ForceStopRun cancels it with
//     engine.ErrPolicyForceStopped via the LeaseTracker.
package execnode

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"slot-sniper/internal/agent"
	"slot-sniper/internal/config"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
	"slot-sniper/internal/engine"
	"slot-sniper/internal/execjournal"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/planner"
	"slot-sniper/internal/provider"
	"slot-sniper/internal/rpc"
	"slot-sniper/internal/state"
	"slot-sniper/internal/state/rpcclient"
)

// StateClient is the executor state contract plus the reconcile
// drain. *rpcclient.Client satisfies it in production; tests may
// substitute a fake with the same shape.
type StateClient interface {
	state.Client
	DrainAndReconcile(ctx context.Context) error
}

var _ StateClient = (*rpcclient.Client)(nil)

// SagaEngine is the slice of *engine.Engine the node drives,
// including pause/approval resume (T5.3c).
type SagaEngine interface {
	ExecuteBook(ctx context.Context, lease state.LeaseGrant, watch state.WatchRecord, target domain.Slot, exec engine.StepExecutor, tools agent.ToolProxy) (engine.RunResult, error)
	ExecuteChange(ctx context.Context, lease state.LeaseGrant, watch state.WatchRecord, obsID string, held, target domain.Slot, exec engine.StepExecutor) (engine.RunResult, error)
	ExecuteVerifyOnly(ctx context.Context, lease state.LeaseGrant, watch state.WatchRecord, orphan state.RunRecord, exec engine.StepExecutor) (engine.RunResult, error)
	ResumeAfterPause(ctx context.Context, lease state.LeaseGrant, run state.RunRecord, pauseID string, input engine.ResumeInput, exec engine.StepExecutor, tools agent.ToolProxy) (engine.RunResult, error)
	ResumeAfterApproval(ctx context.Context, lease state.LeaseGrant, run state.RunRecord, approvalID string, input engine.ResumeInput, exec engine.StepExecutor, tools agent.ToolProxy) (engine.RunResult, error)
}

var _ SagaEngine = (*engine.Engine)(nil)

// JournalStore is the slice of *execjournal.Journal the node
// reads: halted watches and unconfirmed once steps.
type JournalStore interface {
	LoadState() (execjournal.ExecState, error)
	ScanUnconfirmedOnce() ([]state.UnconfirmedOnce, error)
}

var _ JournalStore = (*execjournal.Journal)(nil)

// Dependencies wires a Node. Config may be nil (PLAN defaults:
// 4 watches, 1 saga, 5s sync, 10s/5s lease margins).
// DeterministicGate and AgentGate must be distinct instances
// when both are set — sharing one gate would let the agent tier
// consume a delete permit, so New refuses it. New also probes
// gate identity (review-t53 M1): an AgentGate that would bind a
// permit, or a DeterministicGate that refuses to, is a wiring
// error refused at construction. The probe binds nothing: an
// empty permit is refused by an agent gate before validation
// and rejected as invalid by a deterministic gate.
//
// Deviation from the PLAN T5.3b Dependencies shape, recorded
// (review-t53 M6): State/Engine are interfaces (StateClient/
// SagaEngine) instead of concrete *rpcclient.Client/
// *engine.Engine, and AgentMgr/SessionStore/RPC arrive as the
// narrower seams actually used — SessionStore below,
// MetricsPusher for POST /v1/exec/metrics, TakeoverHooks for
// the browser handoff. The engine owns the agent manager; the
// node never drives it directly.
type Dependencies struct {
	Config            *config.ExecConfig
	State             StateClient
	Engine            SagaEngine
	Providers         map[string]provider.Provider
	DeterministicGate *driver.PolicyGate
	AgentGate         *driver.PolicyGate
	Browser           Browser
	HTTPClient        *http.Client // agent fetch client; built gated from AgentGate when nil
	SecretResolver    driver.SecretResolver
	AllowedSecretRefs []domain.SecretRef
	Journal           JournalStore
	Planner           *planner.Planner
	Tracker           *LeaseTracker
	Clock             domain.Clock
	Mono              domain.MonotonicClock
	Logger            *slog.Logger
	Metrics           *obs.Metrics
	// MetricsPusher pushes the 15s metrics delta batch
	// (T5.3c); nil disables pushing, never the daemon.
	MetricsPusher MetricsPusher
	// SessionStore persists per-account sessions and task
	// profiles for takeover (T5.3c).
	SessionStore *driver.SessionStore
	// TakeoverHooks overrides the default browser handoff;
	// nil uses cdp.Launch takeover mode (see takeover.go).
	TakeoverHooks TakeoverHooks
	// Cafe supplies the example-cafe saga seams (standing auth,
	// identity, code relay). Nil is the fail-closed production
	// posture: observe watch, no auth/identity, booking refuses
	// before select (cafe_engine.go).
	Cafe *CafeSagaDeps
	// CafeRPC, when set, binds a per-saga RPCCodeRelay (manual
	// operator code submit via the coordinator) for cafe sagas
	// whose deps carry no Relay of their own.
	CafeRPC *rpc.Client
}

// Node is one executor. Safe for concurrent StepOnce calls;
// concurrency is bounded by the watch/saga semaphores regardless
// of how many goroutines call StepOnce or Run.
type Node struct {
	cfg       config.ExecConfig
	state     StateClient
	engine    SagaEngine
	providers map[string]provider.Provider
	detGate   *driver.PolicyGate
	agentGate *driver.PolicyGate
	browser   Browser
	http      *http.Client
	resolver  driver.SecretResolver
	refs      []domain.SecretRef
	journal   JournalStore
	planner   *planner.Planner
	tracker   *LeaseTracker
	clk       domain.Clock
	mono      domain.MonotonicClock
	logger    *slog.Logger
	metrics   *obs.Metrics

	metricsPusher   MetricsPusher
	sessionStore    *driver.SessionStore
	takeoverHooks   TakeoverHooks
	cafe            *CafeSagaDeps
	cafeRPC         *rpc.Client
	metricsInterval time.Duration // 15s PLAN default; tests shorten
	resumeInterval  time.Duration // sync interval default; tests shorten

	runsMu sync.Mutex
	runs   map[string]*suspendedRun

	metricsMu   sync.Mutex
	metricsLast metricsTotals

	watchSem chan struct{}
	sagaSem  chan struct{}

	// syncMu serializes drain+sync+selection so concurrent
	// workers cannot double-drain, double-select a watch, or
	// break the per-provider floor between Due and MarkPolled.
	syncMu sync.Mutex
	// selectMu serializes Due -> MarkInFlight -> MarkPolled so
	// concurrent workers cannot break the per-provider floor
	// between selection and cadence consumption.
	selectMu sync.Mutex
	mu       sync.Mutex
	snap     *state.ExecSyncSnapshot
	// Acked policy identities, recorded ONLY after a successful
	// AckPolicy (review-t53 T5.3b B1): a failed ack is retried
	// on the next sync instead of being forgotten. Active and
	// pending acks are tracked separately so acking a pending
	// floor-lowering never suppresses the later active ack.
	ackedActiveVersion  int64
	ackedActiveHash     string
	ackedPendingVersion int64
	ackedPendingHash    string
}

// New validates dependencies and applies PLAN defaults.
func New(deps Dependencies) (*Node, error) {
	if deps.State == nil {
		return nil, errors.New("execnode: State is required")
	}
	if deps.Engine == nil {
		return nil, errors.New("execnode: Engine is required")
	}
	if len(deps.Providers) == 0 {
		return nil, errors.New("execnode: at least one Provider is required")
	}
	if deps.DeterministicGate != nil && deps.DeterministicGate == deps.AgentGate {
		return nil, errors.New("execnode: deterministic and agent gates must be distinct instances")
	}
	if deps.AgentGate != nil {
		if _, err := deps.AgentGate.BindSingleUsePermit(domain.ConsumedPermit{}); !errors.Is(err, driver.ErrPermitBindingRefused) {
			return nil, errors.New("execnode: AgentGate is not an agent gate (it would bind a delete permit); use driver.NewAgentPolicyGate")
		}
	}
	if deps.DeterministicGate != nil {
		if _, err := deps.DeterministicGate.BindSingleUsePermit(domain.ConsumedPermit{}); errors.Is(err, driver.ErrPermitBindingRefused) {
			return nil, errors.New("execnode: DeterministicGate refuses permit binding (agent gate wired as deterministic?)")
		}
	}
	cfg := config.ExecConfig{}
	if deps.Config != nil {
		cfg = *deps.Config
	}
	if cfg.MaxConcurrentWatches <= 0 {
		cfg.MaxConcurrentWatches = 4
	}
	if cfg.MaxConcurrentSagas <= 0 {
		cfg.MaxConcurrentSagas = 1
	}
	if cfg.SyncIntervalSeconds <= 0 {
		cfg.SyncIntervalSeconds = 5
	}
	if cfg.LeaseSafetyMarginSec <= 0 {
		cfg.LeaseSafetyMarginSec = 10
	}
	if cfg.ClockDriftMarginSec <= 0 {
		cfg.ClockDriftMarginSec = 5
	}
	clk := deps.Clock
	if clk == nil {
		clk = domain.RealClock{}
	}
	mono := deps.Mono
	if mono == nil {
		real := domain.NewRealMonotonicClock()
		mono = real
	}
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	plan := deps.Planner
	if plan == nil {
		plan = planner.New(clk)
	}
	tracker := deps.Tracker
	if tracker == nil {
		tracker = NewLeaseTracker(mono,
			time.Duration(cfg.LeaseSafetyMarginSec)*time.Second,
			time.Duration(cfg.ClockDriftMarginSec)*time.Second,
			deps.State.RenewLease, logger)
	}
	providers := make(map[string]provider.Provider, len(deps.Providers))
	for name, prov := range deps.Providers {
		if prov == nil {
			return nil, fmt.Errorf("execnode: provider %q is nil", name)
		}
		providers[name] = prov
	}
	return &Node{
		cfg: cfg, state: deps.State, engine: deps.Engine,
		providers: providers, detGate: deps.DeterministicGate,
		agentGate: deps.AgentGate, browser: deps.Browser,
		http: deps.HTTPClient, resolver: deps.SecretResolver,
		refs: deps.AllowedSecretRefs, journal: deps.Journal,
		planner: plan, tracker: tracker, clk: clk, mono: mono,
		logger: logger, metrics: deps.Metrics,
		metricsPusher: deps.MetricsPusher, sessionStore: deps.SessionStore,
		takeoverHooks: deps.TakeoverHooks, cafe: deps.Cafe, cafeRPC: deps.CafeRPC,
		runs: map[string]*suspendedRun{},
		metricsLast: metricsTotals{
			polls: map[string]int64{}, tiers: map[string]int64{}, costs: map[string]int64{},
		},
		watchSem: make(chan struct{}, cfg.MaxConcurrentWatches),
		sagaSem:  make(chan struct{}, cfg.MaxConcurrentSagas),
	}, nil
}

// Planner exposes the node's planner (tests, doctor).
func (n *Node) Planner() *planner.Planner { return n.planner }

// Tracker exposes the node's lease tracker (tests, doctor).
func (n *Node) Tracker() *LeaseTracker { return n.tracker }

// haltedWatches reads locally_halted_watches from exec_state.
// No journal means no local halts are known; rpcclient still
// refuses halted claims itself, so this fails safe.
func (n *Node) haltedWatches() map[string]string {
	if n.journal == nil {
		return nil
	}
	st, err := n.journal.LoadState()
	if err != nil {
		n.logger.Warn("execnode: load exec state for halted watches", "err", err)
		return nil
	}
	return st.LocallyHaltedWatches
}

// drainBeforeClaim is the reconcile gate: buffered journal facts
// upload before any new claim. Quarantine is not fatal to other
// watches (the quarantined watch is halted locally and the
// planner refresh picks that up); every other drain error stops
// the step before claiming.
func (n *Node) drainBeforeClaim(ctx context.Context) error {
	err := n.state.DrainAndReconcile(ctx)
	if err == nil {
		return nil
	}
	if errors.Is(err, rpcclient.ErrQuarantined) {
		n.logger.Warn("execnode: reconcile batch quarantined; watch halted locally", "err", err)
		return nil
	}
	return fmt.Errorf("execnode: drain reconcile before claim: %w", err)
}

// RecoverOnStartup runs before the first claim after a restart:
// drain reconciles buffered facts, then unconfirmed once steps
// are surfaced. Those runs resolve through the coordinator's
// unresolved-orphan verify-only path on sync — never by blind
// retry here — so recovery only verifies the journal is readable
// and logs what must verify.
func (n *Node) RecoverOnStartup(ctx context.Context) error {
	if err := n.drainBeforeClaim(ctx); err != nil {
		return err
	}
	if n.journal != nil {
		unconfirmed, err := n.journal.ScanUnconfirmedOnce()
		if err != nil {
			return fmt.Errorf("execnode: scan unconfirmed once: %w", err)
		}
		for _, u := range unconfirmed {
			n.logger.Warn("execnode: unconfirmed once step requires verify read-back, never blind retry",
				"run_id", u.RunID, "watch_id", u.WatchID, "step_seq", u.StepSeq)
		}
	}
	return nil
}

// syncSnapshot drains, syncs, acks policy, and refreshes the
// planner. Policy acking (review-t53 T5.3b B1):
//   - Active policy is acked whenever it differs from the last
//     SUCCESSFULLY acked active identity; a failed ack returns
//     an error before any claim and is retried next sync — the
//     snapshot is never stored as "seen" before the ack lands.
//   - A pending policy (floor-lowering awaiting ack-all) is
//     acked after inspecting its body: non-nil, hash present,
//     and Validate() clean (R3-6). An uninspectable pending
//     body is not acked and does not wedge polling under the
//     active policy; the lowering simply stays pending_ack_all.
//   - Pending ack failure likewise retries next sync, but does
//     not block work under the already-acked active policy.
func (n *Node) syncSnapshot(ctx context.Context) (state.ExecSyncSnapshot, error) {
	n.syncMu.Lock()
	defer n.syncMu.Unlock()
	if err := n.drainBeforeClaim(ctx); err != nil {
		return state.ExecSyncSnapshot{}, err
	}
	snap, err := n.state.Sync(ctx)
	if err != nil {
		return state.ExecSyncSnapshot{}, fmt.Errorf("execnode: sync: %w", err)
	}
	n.mu.Lock()
	needActiveAck := n.ackedActiveVersion != snap.ActivePolicyVersion ||
		n.ackedActiveHash != snap.ActivePolicyHash
	needPendingAck := snap.PendingPolicyVersion > 0 &&
		(n.ackedPendingVersion != snap.PendingPolicyVersion ||
			n.ackedPendingHash != snap.PendingPolicyHash) &&
		!(snap.PendingPolicyVersion == snap.ActivePolicyVersion &&
			snap.PendingPolicyHash == snap.ActivePolicyHash)
	n.mu.Unlock()
	if needActiveAck {
		if err := n.state.AckPolicy(ctx, snap.ActivePolicyVersion, snap.ActivePolicyHash); err != nil {
			return snap, fmt.Errorf("execnode: ack policy: %w", err)
		}
		n.mu.Lock()
		n.ackedActiveVersion = snap.ActivePolicyVersion
		n.ackedActiveHash = snap.ActivePolicyHash
		n.mu.Unlock()
	}
	if needPendingAck {
		switch {
		case snap.PendingPolicy == nil || snap.PendingPolicyHash == "":
			n.logger.Warn("execnode: pending policy without inspectable body/hash; not acking",
				"version", snap.PendingPolicyVersion)
		case snap.PendingPolicy.Validate() != nil:
			n.logger.Warn("execnode: pending policy body invalid; not acking",
				"version", snap.PendingPolicyVersion,
				"err", snap.PendingPolicy.Validate())
		default:
			if err := n.state.AckPolicy(ctx, snap.PendingPolicyVersion, snap.PendingPolicyHash); err != nil {
				n.logger.Warn("execnode: ack pending policy failed; will retry",
					"version", snap.PendingPolicyVersion, "err", err)
			} else {
				n.mu.Lock()
				n.ackedPendingVersion = snap.PendingPolicyVersion
				n.ackedPendingHash = snap.PendingPolicyHash
				n.mu.Unlock()
			}
		}
	}
	n.mu.Lock()
	snapCopy := snap
	n.snap = &snapCopy
	n.mu.Unlock()
	n.planner.UpdateSnapshot(snap, n.haltedWatches())
	return snap, nil
}

// syncAndSelect syncs (see syncSnapshot) and reserves the next
// due watch. Returns ok=false when nothing is due. Cadence and
// the per-provider floor are consumed at reservation
// (MarkPolled before claim, review-t53 M4): claim contention or
// a missing provider therefore delays the retry a full poll
// interval — deliberate anti-hot-loop behaviour, recorded here
// because it interacts with preheat windows.
func (n *Node) syncAndSelect(ctx context.Context) (state.WatchRecord, state.ExecSyncSnapshot, bool, error) {
	snap, err := n.syncSnapshot(ctx)
	if err != nil {
		return state.WatchRecord{}, snap, false, err
	}
	n.selectMu.Lock()
	defer n.selectMu.Unlock()
	now := n.clk.Now()
	if !snap.CoordNow.IsZero() {
		now = snap.CoordNow
	}
	watch, ok := n.planner.NextDue(now)
	if !ok {
		return state.WatchRecord{}, snap, false, nil
	}
	if !n.planner.MarkInFlight(watch.Spec.WatchID) {
		return state.WatchRecord{}, snap, false, nil
	}
	n.planner.MarkPolled(watch.Spec.WatchID, now)
	return watch, snap, true, nil
}

// DecisionKind is the decide step's verdict for one observation.
type DecisionKind string

const (
	DecisionPollOnly   DecisionKind = "poll_only"
	DecisionBook       DecisionKind = "book"
	DecisionChange     DecisionKind = "change"
	DecisionVerifyOnly DecisionKind = "verify_only"
)

// Decision is Decide's output: promote kind plus the target/held
// pair for book/change.
type Decision struct {
	Kind   DecisionKind
	Target domain.Slot
	Held   domain.Slot
	Reason string
}

// Decide maps (watch, observation, orphan) to a promotion
// decision. Pure and fail-closed: anything unrecognized,
// gated, alert-only, NOTIFY, sold out, already-held, or
// duplicate-held stays in polling.
func Decide(watch state.WatchRecord, prov provider.Provider, obs provider.Observation, orphan *state.RunRecord) Decision {
	if orphan != nil {
		return Decision{Kind: DecisionVerifyOnly, Reason: "unresolved orphan"}
	}
	obs = obs.Normalize()
	if obs.Gate != domain.GateNone {
		return Decision{Kind: DecisionPollOnly, Reason: "gate blocked"}
	}
	switch obs.Verdict {
	case domain.ObserveOpenReservable:
		// fall through to selection below
	case domain.ObserveOpenNotReservable, domain.ObserveSoldOut,
		domain.ObserveMaybeSiteChanged, domain.ObserveAuthRequired,
		domain.ObserveGateBlocked:
		return Decision{Kind: DecisionPollOnly, Reason: "verdict " + string(obs.Verdict)}
	default:
		return Decision{Kind: DecisionPollOnly, Reason: "unknown verdict"}
	}
	if watch.Spec.AlertOnly || (prov != nil && prov.AlertOnly()) {
		return Decision{Kind: DecisionPollOnly, Reason: "alert only"}
	}
	switch watch.Spec.Mode {
	case domain.PolicyModeAuto, domain.PolicyModeAsk:
		// ASK promotes; the engine requests approval before dispatch.
	case domain.PolicyModeNotify:
		return Decision{Kind: DecisionPollOnly, Reason: "notify mode"}
	default:
		return Decision{Kind: DecisionPollOnly, Reason: "unknown mode"}
	}
	if watch.LifecycleState != domain.LifecycleWatching {
		return Decision{Kind: DecisionPollOnly, Reason: "lifecycle " + string(watch.LifecycleState)}
	}
	// Wrong-event guard (review-t53 M3): only slots for the
	// watch's own TargetKey are selectable. A slot with a
	// different (or empty) EventKey is never booked for this
	// watch, however eligible it looks.
	slots := obs.Slots
	if watch.Spec.TargetKey != "" {
		slots = nil
		for _, slot := range obs.Slots {
			if slot.EventKey == watch.Spec.TargetKey {
				slots = append(slots, slot)
			}
		}
	}
	target, ok := domain.SelectEligibleSlot(slots, watch.Spec.FloorAt)
	if !ok {
		return Decision{Kind: DecisionPollOnly, Reason: "no eligible slot"}
	}
	if len(obs.HeldSlots) == 0 {
		return Decision{Kind: DecisionBook, Target: target, Reason: "eligible slot, nothing held"}
	}
	if len(obs.HeldSlots) > 1 {
		return Decision{Kind: DecisionPollOnly, Reason: "duplicate held; coordinator stand-down decides"}
	}
	held := obs.HeldSlots[0]
	if watch.Spec.TargetKey != "" && held.EventKey != watch.Spec.TargetKey {
		// A held slot for another event blocks booking
		// conservatively (account-level double-book risk);
		// it is never a change candidate for this watch.
		return Decision{Kind: DecisionPollOnly, Reason: "held slot for different event"}
	}
	if held.SlotID == target.SlotID {
		return Decision{Kind: DecisionPollOnly, Reason: "target already held"}
	}
	if watch.Spec.AllowChangeRisk && domain.IsStrictlyBetter(target, held, watch.Spec.FloorAt) {
		return Decision{Kind: DecisionChange, Target: target, Held: held, Reason: "strictly better target"}
	}
	return Decision{Kind: DecisionPollOnly, Reason: "held slot not strictly worse or change risk disallowed"}
}

// StepOnce runs one deterministic glue step: drain -> sync ->
// planner.NextDue -> claim poll lease -> observe -> report ->
// decide -> promote saga or release poll lease. Nothing due is
// success (nil). Concurrency is bounded by the watch semaphore
// even under concurrent StepOnce calls.
func (n *Node) StepOnce(ctx context.Context) error {
	select {
	case n.watchSem <- struct{}{}:
		defer func() { <-n.watchSem }()
	case <-ctx.Done():
		return ctx.Err()
	}
	watch, snap, ok, err := n.syncAndSelect(ctx)
	if err != nil || !ok {
		return err
	}
	defer n.planner.ClearInFlight(watch.Spec.WatchID)
	return n.stepWatch(ctx, watch, snap)
}

func (n *Node) stepWatch(ctx context.Context, watch state.WatchRecord, snap state.ExecSyncSnapshot) error {
	prov, ok := n.providers[watch.Spec.Provider]
	if !ok {
		return fmt.Errorf("execnode: no provider %q for watch %s", watch.Spec.Provider, watch.Spec.WatchID)
	}
	orphan, hasOrphan := n.planner.OrphanFor(watch.Spec.WatchID)

	monoSend := n.mono.NowMono()
	lease, err := n.state.ClaimPollLease(ctx, watch.Spec.WatchID)
	if err != nil {
		return fmt.Errorf("execnode: claim poll lease %s: %w", watch.Spec.WatchID, err)
	}
	leaseCtx, err := n.tracker.Track(ctx, lease, monoSend)
	if err != nil {
		// Already fenced locally; release best-effort so another
		// executor need not wait out the TTL.
		_ = n.state.ReleasePollLease(ctx, lease.LeaseID, lease.Generation)
		return err
	}
	defer n.tracker.Release(watch.Spec.WatchID)

	if hasOrphan {
		return n.promoteVerifyOnly(leaseCtx, snap, watch, lease, orphan, prov)
	}

	target := provider.WatchTarget{
		WatchID: watch.Spec.WatchID, AccountID: watch.Spec.AccountID,
		TargetKey: watch.Spec.TargetKey, FloorAt: watch.Spec.FloorAt,
		SecretRef: watch.Spec.SecretRef,
	}
	obs, observeErr := prov.Observe(leaseCtx, target)
	obs = obs.Normalize()
	if observeErr != nil && (obs.Gate == domain.GateNone || obs.Gate == domain.GateUnknown) {
		// Pure transport/provider failure (review-t53 M2): do
		// not mint an observation row the coordinator could
		// transition watch state on. A classified gate
		// observation is still reported below — it is a real
		// site outcome. GateUnknown here is Normalize's
		// fail-closed sentinel for an unset gate, not a
		// classified gate.
		_ = n.state.ReleasePollLease(ctx, lease.LeaseID, lease.Generation)
		return fmt.Errorf("execnode: observe %s: %w", watch.Spec.WatchID, observeErr)
	}
	ack, err := n.state.ReportObservation(leaseCtx, lease.LeaseID, lease.Generation, state.ObservationInput{
		WatchID: watch.Spec.WatchID, Verdict: obs.Verdict, Gate: obs.Gate,
		Slots: obs.Slots, HeldSlots: obs.HeldSlots, RawHash: obs.RawHash,
	})
	if err != nil {
		_ = n.state.ReleasePollLease(ctx, lease.LeaseID, lease.Generation)
		return fmt.Errorf("execnode: report observation %s: %w", watch.Spec.WatchID, err)
	}
	n.metrics.IncPoll(watch.Spec.Provider, obs.Verdict)
	if observeErr != nil {
		_ = n.state.ReleasePollLease(ctx, lease.LeaseID, lease.Generation)
		return fmt.Errorf("execnode: observe %s: %w", watch.Spec.WatchID, observeErr)
	}
	if ack.WatchLifecycle == domain.LifecycleStandDown ||
		ack.WatchLifecycle == domain.LifecycleBooked ||
		ack.WatchLifecycle == domain.LifecyclePaused {
		// Coordinator transitioned the watch (e.g. duplicate-held
		// stand-down): never promote against it.
		return n.releasePoll(ctx, lease)
	}

	// A resumable run (needs_human / awaiting_approval) on this
	// provider/account owns the next move: fresh promotion would
	// conflict with the coordinator's active-run guard and, for
	// a burned-permit change, could book over a held changer
	// lease. Poll/report only; PollResumableOnce resumes it.
	for _, run := range snap.ResumableRuns {
		if run.Provider == watch.Spec.Provider && run.AccountID == watch.Spec.AccountID {
			n.logger.Info("execnode: resumable run blocks fresh promotion",
				"watch_id", watch.Spec.WatchID, "run_id", run.RunID,
				"status", string(run.Status))
			return n.releasePoll(ctx, lease)
		}
	}

	decision := Decide(watch, prov, obs, nil)
	if decision.Kind != DecisionPollOnly && watch.Spec.RequiresTakeover &&
		!n.takeoverCapable(snap) {
		// Headless refusal (T5.3c, N11): a takeover-gated watch
		// is never promoted on an executor that cannot hand a
		// gate pause to a human. Polling/reporting continue.
		n.logger.Warn("execnode: takeover-gated watch not promoted on headless executor",
			"watch_id", watch.Spec.WatchID)
		decision = Decision{Kind: DecisionPollOnly, Reason: "requires takeover, headless executor"}
	}
	n.logger.Info("execnode: decide", "watch_id", watch.Spec.WatchID,
		"decision", string(decision.Kind), "reason", decision.Reason)
	switch decision.Kind {
	case DecisionBook, DecisionChange:
		return n.promoteSaga(leaseCtx, snap, watch, lease, ack.ObsID, decision, prov)
	default:
		return n.releasePoll(ctx, lease)
	}
}

func (n *Node) releasePoll(ctx context.Context, lease state.LeaseGrant) error {
	if err := n.state.ReleasePollLease(ctx, lease.LeaseID, lease.Generation); err != nil {
		return fmt.Errorf("execnode: release poll lease %s: %w", lease.WatchID, err)
	}
	return nil
}

// acquireSaga bounds concurrent sagas (default 1). Polling
// workers that lose the race release their poll lease instead
// of queueing a stale observation into a later promotion.
func (n *Node) acquireSaga(ctx context.Context) bool {
	select {
	case n.sagaSem <- struct{}{}:
		return true
	default:
		return false
	}
}

// completeFailedAfterTrack handles Track failure after a
// successful promote/resume claim (review-t53 M1): the saga
// lease cannot be released via ReleasePollLease (polling phase
// only), so the just-created run is completed failed — no step
// was dispatched — on a detached context. If even that fails
// (partition, generation already superseded), the coordinator
// orphan sweep is the backstop and the log says so.
func (n *Node) completeFailedAfterTrack(ctx context.Context, lease state.LeaseGrant, runID string, cause error) {
	n.logger.Warn("execnode: track failed after promote; completing run failed",
		"run_id", runID, "watch_id", lease.WatchID, "err", cause)
	if runID == "" {
		return
	}
	completeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := n.state.CompleteRun(completeCtx, lease.LeaseID, lease.Generation,
		runID, domain.StatusFailed, nil, domain.FailureDeadlineExceeded); err != nil {
		n.logger.Warn("execnode: complete-failed after track failure also failed; "+
			"coordinator orphan sweep owns this run", "run_id", runID, "err", err)
	}
}

func (n *Node) promoteVerifyOnly(ctx context.Context, snap state.ExecSyncSnapshot, watch state.WatchRecord, lease state.LeaseGrant, orphan state.RunRecord, prov provider.Provider) error {
	if !n.acquireSaga(ctx) {
		return n.releasePoll(ctx, lease)
	}
	defer func() { <-n.sagaSem }()
	monoSend := n.mono.NowMono()
	sagaLease, run, err := n.state.PromoteToSaga(ctx, state.PromoteToSagaReq{
		WatchID: watch.Spec.WatchID, LeaseID: lease.LeaseID, LeaseGen: lease.Generation,
		RunKind: domain.RunKindVerifyOnly, OrphanRunID: orphan.RunID,
	})
	if err != nil {
		// Promote failed: lease is still polling-phase, release
		// it so another executor need not wait out the TTL
		// (review-t53 M1).
		_ = n.state.ReleasePollLease(ctx, lease.LeaseID, lease.Generation)
		return fmt.Errorf("execnode: promote verify-only %s: %w", watch.Spec.WatchID, err)
	}
	sagaCtx, err := n.tracker.Track(ctx, sagaLease, monoSend)
	if err != nil {
		n.completeFailedAfterTrack(ctx, sagaLease, run.RunID, err)
		return err
	}
	result, err := n.engine.ExecuteVerifyOnly(sagaCtx, sagaLease, watch, orphan,
		n.stepExecutorFor(prov, watch, sagaLease, run.RunID))
	if result.RunID == "" {
		result.RunID = run.RunID
	}
	n.finishRun(ctx, snap, watch, domain.RunKindVerifyOnly, "",
		domain.Slot{SlotID: orphan.TargetSlotID}, domain.Slot{}, result)
	return err
}

func (n *Node) promoteSaga(ctx context.Context, snap state.ExecSyncSnapshot, watch state.WatchRecord, lease state.LeaseGrant, obsID string, decision Decision, prov provider.Provider) error {
	if !n.acquireSaga(ctx) {
		return n.releasePoll(ctx, lease)
	}
	defer func() { <-n.sagaSem }()
	kind := domain.RunKindBook
	req := state.PromoteToSagaReq{
		WatchID: watch.Spec.WatchID, LeaseID: lease.LeaseID, LeaseGen: lease.Generation,
		RunKind: kind, ObsID: obsID, TargetSlotID: decision.Target.SlotID,
	}
	if decision.Kind == DecisionChange {
		kind = domain.RunKindChange
		req.RunKind = kind
		req.HeldIDBefore = decision.Held.SlotID
	}
	monoSend := n.mono.NowMono()
	sagaLease, run, err := n.state.PromoteToSaga(ctx, req)
	if err != nil {
		_ = n.state.ReleasePollLease(ctx, lease.LeaseID, lease.Generation)
		return fmt.Errorf("execnode: promote %s %s: %w", kind, watch.Spec.WatchID, err)
	}
	sagaCtx, err := n.tracker.Track(ctx, sagaLease, monoSend)
	if err != nil {
		n.completeFailedAfterTrack(ctx, sagaLease, run.RunID, err)
		return err
	}
	exec := n.stepExecutorFor(prov, watch, sagaLease, run.RunID)
	var result engine.RunResult
	switch decision.Kind {
	case DecisionChange:
		result, err = n.engine.ExecuteChange(sagaCtx, sagaLease, watch, obsID, decision.Held, decision.Target, exec)
	default:
		result, err = n.engine.ExecuteBook(sagaCtx, sagaLease, watch, decision.Target, exec, n.toolProxy(prov, watch))
	}
	if result.RunID == "" {
		result.RunID = run.RunID
	}
	n.finishRun(ctx, snap, watch, kind, obsID, decision.Target, decision.Held, result)
	return err
}

func (n *Node) logResult(watch state.WatchRecord, result engine.RunResult) {
	n.logger.Info("execnode: saga finished", "watch_id", watch.Spec.WatchID,
		"run_id", result.RunID, "status", string(result.Status),
		"failure", string(result.Failure), "gate", string(result.Gate))
}

// toolProxy builds the agent-tier proxy for one watch: dedicated
// agent gate, fetch endpoints from the provider's GET-only
// specs, secret refs limited to the watch's own ref plus any
// explicitly allowed refs. Nil when no agent gate is wired —
// the engine then treats the agent tier as unavailable rather
// than borrowing the deterministic gate.
func (n *Node) toolProxy(prov provider.Provider, watch state.WatchRecord) agent.ToolProxy {
	if n.agentGate == nil {
		return nil
	}
	refs := append([]domain.SecretRef(nil), n.refs...)
	if watch.Spec.SecretRef != "" {
		refs = append(refs, watch.Spec.SecretRef)
	}
	return NewToolProxyWithEndpoints(n.agentGate, n.browser, n.http, n.resolver, refs,
		EndpointTargets(prov.EndpointSpecs()))
}

// Run is the daemon loop: recover, then MaxConcurrentWatches
// workers stepping until ctx ends, plus the T5.3c loops —
// pause/approval polling (PollResumableOnce at the sync
// interval) and the 15s metrics push. Workers pace themselves
// by the planner's next wake / sync interval; StepOnce's
// semaphores are the hard bound. Returns ctx.Err() on shutdown.
func (n *Node) Run(ctx context.Context) error {
	if err := n.RecoverOnStartup(ctx); err != nil {
		return err
	}
	var wg sync.WaitGroup
	for i := 0; i < n.cfg.MaxConcurrentWatches; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n.worker(ctx)
		}()
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		n.resumeLoop(ctx)
	}()
	go func() {
		defer wg.Done()
		n.metricsLoop(ctx)
	}()
	wg.Wait()
	return ctx.Err()
}

func (n *Node) worker(ctx context.Context) {
	syncInterval := time.Duration(n.cfg.SyncIntervalSeconds) * time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		if err := n.StepOnce(ctx); err != nil && ctx.Err() == nil {
			n.logger.Warn("execnode: step failed", "err", err)
		}
		wait := syncInterval
		if wake := n.planner.NextWake(n.clk.Now()); wake > 0 && wake < wait {
			wait = wake
		}
		if wait <= 0 {
			wait = 50 * time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
