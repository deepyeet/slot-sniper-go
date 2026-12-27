// Package engine is the store-free sequence engine of PLAN.md
// Rev 7 task T3.4a: ExecuteBook, ExecuteChange, ExecuteVerifyOnly,
// ResumeAfterApproval, ResumeAfterPause, and
// RecoverUnconfirmedOnce over state.Client + agent.Manager. It
// imports domain/policy/state/agent/obs only — zero store, zero
// execjournal (R3-11) — so the same code runs over storeclient in
// tests and rpcclient+journal on production executors, inheriting
// the §1.3 partition semantics from whichever client it is given.
//
// Canonical saga steps. PLAN.md Rev 7 fixes the StepExecutor seam
// but no step vocabulary, and ExecuteBook receives no step list,
// so the engine owns the step keys the execnode adapter (T5.3a)
// must implement per provider:
//
//	book:        seq+0 prepare_book (idempotent_write, ladder)
//	             seq+1 book         (once, deterministic only)
//	change:      seq+0 delete_held  (once, permit-bound)
//	             seq+1 prepare_book (idempotent_write, deterministic;
//	                                 a once step is already dispatched,
//	                                 so the ladder may not escalate)
//	             seq+2 book         (once, deterministic only)
//	verify_only: seq+0 verify_readback (read)
//
// The ladder (deterministic -> observe_act_cache -> agent_step ->
// human_pause) therefore applies to prepare_book in a book saga:
// the only step that can fail with FailureSiteChanged before any
// once step is dispatched, which is exactly the escalation
// precondition in the §1.4 trigger table. Once steps are
// dispatched exactly once and resolved by VERIFY read-back inside
// the grace window or by a human — never blind-retried, never
// escalated (B2, O10).
//
// Safety ordering, every step: Snapshot (pre-fingerprint) ->
// RecordStepIntent -> dispatch -> RecordStepAttempt. Intent
// failure refuses dispatch. Post-failure Snapshot and
// VerifyReadBack each run under their own budgeted context
// derived from the run context, never the expired step context
// (O10); once a once step is dispatched, VERIFY/human resolution
// proceeds even if the run context is cancelled (force-stop,
// fence), under a bounded detached context, because abandoning an
// ambiguous once step is the double-book path.
//
// Only VerifyResult can complete a run as booked. StepOutcome has
// no confirmed-booked bit by design.
package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"slot-sniper/internal/agent"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/policy"
	"slot-sniper/internal/state"
)

// Canonical step keys (see package doc). The execnode StepExecutor
// adapter maps these to provider steps; Params.EndpointName carries
// the same key so endpoint gating and cache binding see one name.
const (
	StepPrepareBook    = "prepare_book"
	StepBook           = "book"
	StepDeleteHeld     = "delete_held"
	StepVerifyReadback = "verify_readback"
)

// ErrPolicyForceStopped is the cancellation cause execnode's fence
// (T5.3b, R5-2e) uses when RenewLease reports ForceStopRun: it
// cancels the run context with context.WithCancelCause(ctx,
// ErrPolicyForceStopped). The engine distinguishes it from a
// generic fence/shutdown cancel: with no unresolved once step it
// completes the run failed/FailurePolicyBlocked; with one, it
// runs separate-context VERIFY and completes booked or opens a
// human pause.
var ErrPolicyForceStopped = errors.New("engine: policy force-stopped run")

// ErrInvalidSaga marks a saga invocation that is malformed before
// any dispatch (missing lease/run/watch/target, mismatched IDs).
// Nothing is dispatched and no state transition is attempted: the
// lease is left to expire into the orphan/verify-only path rather
// than guessed at.
var ErrInvalidSaga = errors.New("engine: invalid saga invocation")

// StepSpec is one saga step as dispatched to a StepExecutor.
type StepSpec struct {
	Key              string
	IdempotencyClass domain.IdempotencyClass
	Timeout          time.Duration
	Params           domain.StepParams
}

// StepOutcome is the typed result of one dispatched step. There is
// deliberately no ConfirmedBooked field: only VerifyReadBack can
// prove a booking (B2). Ambiguity may be reported as Ambiguous,
// as FailureAmbiguousSubmit, or both; normalizeOutcome reconciles
// the two so an ambiguous once outcome always routes to VERIFY
// (review-t34 B2).
type StepOutcome struct {
	OK              bool
	Failure         domain.FailureKind
	Gate            domain.GateKind
	PostFingerprint string
	Ambiguous       bool
}

// StepExecutor is the provider seam, implemented by the execnode
// adapter over provider.Provider + driver gates (T5.3a). permit is
// nil for every non-destructive step and non-nil only inside
// ExecuteChange's delete step, after ConsumeDeletePermit (R3-7);
// the adapter binds it to exactly one matching delete request.
type StepExecutor interface {
	Snapshot(ctx context.Context) (domain.StateSnapshot, error)
	RunDeterministic(ctx context.Context, step StepSpec, permit *domain.ConsumedPermit) (StepOutcome, error)
	RunCached(ctx context.Context, step StepSpec, entry state.CacheEntry) (StepOutcome, error)
	VerifyReadBack(ctx context.Context, watchID, targetSlotID string) (state.VerifyResult, domain.FailureKind, error)
}

// BookTimeouter is an optional StepExecutor extension: a
// provider whose book once-step is a multi-step saga bounded by
// an external hold (example cafe: 15-minute hold containing
// identity + email-code gate + confirm) declares the timeout
// that saga needs. The engine takes the larger of this and its
// configured once timeout for the book step only; every other
// step keeps its generic bound, and force-stop still cancels
// the run context inside the step.
type BookTimeouter interface {
	BookStepTimeout() time.Duration
}

// RunResult is the terminal (or suspended) outcome of one saga
// invocation. Status is the state the engine transitioned the run
// to (or attempted to: a non-nil returned error means the state
// transition itself failed and Status is the intended state, with
// the run left for orphan/verify-only resolution). Tier is the
// highest tier the saga reached.
type RunResult struct {
	RunID, PauseID, ApprovalID string
	Status                     domain.RunStatus
	Tier                       domain.Tier
	Failure                    domain.FailureKind
	Gate                       domain.GateKind
	Verify                     *state.VerifyResult
	// ChangerLeaseID/PermitID identify the changer lease and
	// delete permit this invocation acquired or was handed, when
	// any. On a pause after prepare they are what a
	// ResumePhasePreparedDeletePending resume must carry back in
	// ResumeInput (review-t34 B1); after a delete dispatch the
	// permit is burned and they are informational only.
	ChangerLeaseID, PermitID string
	// NextSeq is the first step seq this invocation did not use:
	// a subsequent resume of the same run should pass it as
	// ResumeInput.NextSeq so resumed steps cannot collide with
	// this invocation's step records.
	NextSeq int
	// CaptchaAttemptsUsed is the total AI captcha attempts spent
	// by this invocation plus any carried in via
	// ResumeInput.CaptchaAttemptsUsed (Rev 8 §5): a subsequent
	// resume should pass it back so the per-invocation cap is
	// not silently re-armed.
	CaptchaAttemptsUsed int
}

// Option tunes an Engine. The zero configuration follows PLAN.md:
// 15s verify grace with attempts at 0/1/2/4/8s, bounded same-tier
// transient retries, and per-step timeouts below.
type Option func(*Engine)

// WithVerifyGrace overrides the verify grace window (default: the
// synced policy's VerifyGraceSeconds, else 15s). Attempts start at
// doubling offsets 0,1,2,4,8s,... inside the window.
func WithVerifyGrace(d time.Duration) Option {
	return func(e *Engine) {
		if d >= 0 {
			e.verifyGrace = &d
		}
	}
}

// WithSleeper overrides how grace/backoff waits happen (tests
// record delays instead of sleeping). The sleeper must respect ctx.
func WithSleeper(fn func(ctx context.Context, d time.Duration) error) Option {
	return func(e *Engine) {
		if fn != nil {
			e.sleep = fn
		}
	}
}

// WithStepTimeouts overrides prepare/book/delete/agent step
// timeouts; non-positive values keep defaults.
func WithStepTimeouts(prepare, once, agentStep time.Duration) Option {
	return func(e *Engine) {
		if prepare > 0 {
			e.prepareTimeout = prepare
		}
		if once > 0 {
			e.onceTimeout = once
		}
		if agentStep > 0 {
			e.agentTimeout = agentStep
		}
	}
}

// WithMaxSameTierAttempts bounds same-tier retries on transient
// failures (default 3 attempts total per tier).
func WithMaxSameTierAttempts(n int) Option {
	return func(e *Engine) {
		if n >= 1 {
			e.maxSameTierAttempts = n
		}
	}
}

// Engine executes sagas. It is safe for concurrent use; each
// invocation carries its own saga state. (Execnode still bounds
// concurrent sagas to 1 per PLAN.md; the engine does not rely on
// it for correctness — the store's once/tier guards are the
// backstop.)
type Engine struct {
	st      state.Client
	ag      *agent.Manager
	clk     domain.Clock
	metrics *obs.Metrics
	logger  *slog.Logger

	verifyGrace          *time.Duration
	sleep                func(ctx context.Context, d time.Duration) error
	prepareTimeout       time.Duration
	onceTimeout          time.Duration
	agentTimeout         time.Duration
	snapshotTimeout      time.Duration
	verifyAttemptTimeout time.Duration
	stateTimeout         time.Duration
	maxSameTierAttempts  int
	agentMaxSteps        int
	// Rev 8 captcha attempt caps (see WithCaptchaAttempts).
	captchaEpisodeAttempts int
	captchaRunAttempts     int
}

// New builds an Engine. Nil metrics/logger/clock are tolerated
// (metrics no-op, slog.Default, RealClock). Nil st makes every
// saga fail closed with ErrInvalidSaga before any dispatch; nil ag
// disables the agent tier (site-changed escalates to human).
func New(st state.Client, ag *agent.Manager, clk domain.Clock, metrics *obs.Metrics, logger *slog.Logger, opts ...Option) *Engine {
	if clk == nil {
		clk = domain.RealClock{}
	}
	if logger == nil {
		logger = slog.Default()
	}
	e := &Engine{
		st: st, ag: ag, clk: clk, metrics: metrics, logger: logger,
		prepareTimeout:         30 * time.Second,
		onceTimeout:            30 * time.Second,
		agentTimeout:           120 * time.Second,
		snapshotTimeout:        10 * time.Second,
		verifyAttemptTimeout:   10 * time.Second,
		stateTimeout:           10 * time.Second,
		maxSameTierAttempts:    3,
		agentMaxSteps:          16,
		captchaEpisodeAttempts: captchaDefaultEpisodeAttempts,
		captchaRunAttempts:     captchaDefaultRunAttempts,
		sleep: func(ctx context.Context, d time.Duration) error {
			if d <= 0 {
				return nil
			}
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		},
	}
	for _, opt := range opts {
		opt(e)
	}
	return e
}

// saga is the per-invocation state threaded through step helpers.
type saga struct {
	e       *Engine
	ctx     context.Context
	lease   state.LeaseGrant
	watch   state.WatchRecord
	runID   string
	kind    domain.RunKind
	target  domain.Slot
	held    domain.Slot // change only; held.SlotID is the held_id (store contract)
	exec    StepExecutor
	tools   agent.ToolProxy
	seqBase int

	run            state.RunRecord // resume only: run being resumed
	watchSynced    bool            // watch spec is authoritative (caller-supplied or found in sync)
	changerPrep    *state.ChangerPrepResult
	nextSeq        int
	maxTier        domain.Tier
	onceDispatched bool
	onceUnresolved bool
	// Rev 8 captcha episode state: attempts spent (including any
	// carried in on resume), the last attempt's end for backoff,
	// and the last gate-none snapshot proved, as the guard
	// re-proof baseline after an episode. Episode counters,
	// deadline, and state live on the saga across hook re-entry
	// and reset only when the gated step completes gate-free
	// (adversarial reviewer C8-B3 split-gate false-clear).
	captchaAttemptsUsed    int
	captchaLastAttemptEnd  time.Time
	captchaEpisodeActive   bool
	captchaEpisodeAttempts int
	captchaEpisodeDeadline time.Time
	captchaState           domain.CaptchaState
	lastKnownGoodSnap      *domain.StateSnapshot
	lastKnownGoodFP        string
	recipes                []recipeProposal
	syncSnap               *state.ExecSyncSnapshot
	syncErr                error
	synced                 bool
}

type recipeProposal struct {
	seq    int
	recipe state.CompileRecipe
}

func (e *Engine) newSaga(ctx context.Context, lease state.LeaseGrant, watch state.WatchRecord, kind domain.RunKind, target domain.Slot, exec StepExecutor, tools agent.ToolProxy) (*saga, error) {
	if e.st == nil {
		return nil, fmt.Errorf("%w: engine has no state client", ErrInvalidSaga)
	}
	if exec == nil {
		return nil, fmt.Errorf("%w: nil StepExecutor", ErrInvalidSaga)
	}
	if lease.LeaseID == "" || lease.ActiveRun == "" {
		return nil, fmt.Errorf("%w: lease must carry an active saga run", ErrInvalidSaga)
	}
	if watch.Spec.WatchID == "" || watch.Spec.Provider == "" || watch.Spec.AccountID == "" {
		return nil, fmt.Errorf("%w: watch spec incomplete", ErrInvalidSaga)
	}
	if lease.WatchID != "" && lease.WatchID != watch.Spec.WatchID {
		return nil, fmt.Errorf("%w: lease watch does not match watch", ErrInvalidSaga)
	}
	return &saga{
		e: e, ctx: ctx, lease: lease, watch: watch, watchSynced: true,
		runID: lease.ActiveRun, kind: kind, target: target,
		exec: exec, tools: tools, maxTier: domain.TierDeterministic,
	}, nil
}

func (s *saga) result(status domain.RunStatus, failure domain.FailureKind, gate domain.GateKind) RunResult {
	if failure.Validate() != nil {
		failure = domain.FailureUnknown
	}
	if gate.Validate() != nil {
		gate = domain.GateUnknown
	}
	res := RunResult{
		RunID: s.runID, Status: status, Tier: s.maxTier,
		Failure: failure, Gate: gate, NextSeq: s.nextSeq,
		CaptchaAttemptsUsed: s.captchaAttemptsUsed,
	}
	if s.changerPrep != nil {
		res.ChangerLeaseID = s.changerPrep.ChangerLeaseID
		res.PermitID = s.changerPrep.PermitID
	}
	return res
}

func (s *saga) bumpTier(tier domain.Tier) {
	if domain.CanEscalate(s.maxTier, tier) {
		if tier != s.maxTier {
			s.e.metrics.IncTierEscalation(s.maxTier, tier)
		}
		s.maxTier = tier
	}
}

// stateCtx bounds a state transition that must land even if the
// run context was cancelled (attempt facts, terminal transitions):
// detached from cancellation, never unbounded.
func (s *saga) stateCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(s.ctx), s.e.stateTimeout)
}

// readCtx bounds a Snapshot/VerifyReadBack: its own budget derived
// from the run context (O10), detached only when a once step is
// unresolved — then read-back is the safety path and a fence or
// force-stop cancel must not kill it before it can prove state.
func (s *saga) readCtx(timeout time.Duration) (context.Context, context.CancelFunc) {
	base := s.ctx
	if s.onceUnresolved {
		base = context.WithoutCancel(s.ctx)
	}
	return context.WithTimeout(base, timeout)
}

func (s *saga) forceStopped() bool {
	return errors.Is(context.Cause(s.ctx), ErrPolicyForceStopped)
}

// syncSnapshot fetches (once) the executor sync snapshot for
// policy terms, verify grace, and watch-spec recovery on resume.
// A partitioned client returns the last-acked snapshot with an
// error; the snapshot is still usable for terms/grace (the
// partition envelope is built on last-acked policy), so callers
// check snapshot contents, not just the error.
func (s *saga) syncSnapshot() (state.ExecSyncSnapshot, error) {
	if s.synced {
		return *s.syncSnap, s.syncErr
	}
	s.synced = true
	ctx, cancel := context.WithTimeout(s.ctx, s.e.stateTimeout)
	defer cancel()
	snap, err := s.e.st.Sync(ctx)
	s.syncSnap = &snap
	s.syncErr = err
	return snap, err
}

func (s *saga) verifyGraceWindow() time.Duration {
	if s.e.verifyGrace != nil {
		return *s.e.verifyGrace
	}
	if snap, _ := s.syncSnapshot(); snap.ActivePolicy.VerifyGraceSeconds > 0 {
		return time.Duration(snap.ActivePolicy.VerifyGraceSeconds) * time.Second
	}
	return 15 * time.Second
}

// policyGate evaluates the effective mode for this saga from the
// synced policy (terms freshness caps AUTO to ASK; the coordinator
// re-checks destructively at PrepareChangerAndPermit and at
// RequestApproval, but RecordStepIntent carries no policy check,
// so the engine is the book path's ASK gate). Returns the decision
// and whether a synced policy backed it. With no synced policy the
// watch mode alone decides ASK/NOTIFY, and AUTO is unproven
// (Allowed=false, RequiresAsk=false, Reason=FailureUnknown) so the
// caller fails closed instead of booking on unverified terms —
// partitioned booking remains possible because a partitioned
// client returns its last-acked policy snapshot.
func (s *saga) policyGate(destructive bool) (policy.Decision, bool) {
	spec := s.watch.Spec
	snap, _ := s.syncSnapshot()
	if snap.ActivePolicyHash == "" && snap.ActivePolicyVersion == 0 {
		switch spec.Mode {
		case domain.PolicyModeAsk:
			return policy.Decision{EffectiveMode: domain.PolicyModeAsk, RequiresAsk: true}, false
		case domain.PolicyModeAuto:
			if spec.AlertOnly {
				return policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailurePolicyBlocked}, false
			}
			return policy.Decision{EffectiveMode: domain.PolicyModeAsk, Reason: domain.FailureUnknown}, false
		default:
			return policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailurePolicyBlocked}, false
		}
	}
	now := s.e.clk.Now()
	if !snap.CoordNow.IsZero() {
		now = snap.CoordNow
	}
	// HasChangerLease/HasDeletePermit/TargetBetter/FreshReadAge are
	// the hypothetical satisfied values, mirroring the store's
	// evalDecision: the real predicates are enforced atomically by
	// PrepareChangerAndPermit from coordinator records. This gate
	// isolates mode/terms/change-risk.
	decision := policy.Evaluate(policy.EvalInput{
		Now: now, WatchMode: spec.Mode, AlertOnly: spec.AlertOnly,
		Terms:                 snap.ActivePolicy.Terms[spec.Provider],
		ActionIsDestruct:      destructive,
		GlobalAllowChangeRisk: snap.ActivePolicy.GlobalAllowChangeRisk,
		WatchAllowChangeRisk:  spec.AllowChangeRisk,
		HasChangerLease:       true, HasDeletePermit: true,
		TargetBetter: true, FreshReadAge: 0, Gate: domain.GateNone,
	})
	return decision, true
}

// --- terminal transitions -------------------------------------------
// Each returns the RunResult for the intended state; a non-nil
// error means the state call failed (fenced, partitioned journal
// path, store rejection) and the run is left for orphan/verify
// resolution. The engine never retries a terminal transition
// blindly and never dispatches further steps after one.

func (s *saga) complete(status domain.RunStatus, verify *state.VerifyResult, failure domain.FailureKind, gate domain.GateKind) (RunResult, error) {
	// Store guard mirror: an unresolved once step may never
	// terminalize as failed/verified_clear. Route to human.
	if s.onceUnresolved && (status == domain.StatusFailed || status == domain.StatusVerifiedClear) {
		return s.pauseHuman(failure, gate)
	}
	ctx, cancel := s.stateCtx()
	defer cancel()
	err := s.e.st.CompleteRun(ctx, s.lease.LeaseID, s.lease.Generation, s.runID, status, verify, failure)
	res := s.result(status, failure, gate)
	res.Verify = verify
	if err != nil {
		s.e.logger.Warn("engine complete run failed",
			"run_id", s.runID, "status", status.String(), "error", err)
		return res, fmt.Errorf("engine: complete run %s: %w", status, err)
	}
	s.e.logger.Info("engine run completed",
		"run_id", s.runID, "kind", s.kind.String(),
		"status", status.String(), "tier", s.maxTier.String(),
		"failure", failure.String(), "gate", gate.String())
	return res, nil
}

func (s *saga) pauseHuman(failure domain.FailureKind, gate domain.GateKind) (RunResult, error) {
	s.bumpTier(domain.TierHumanPause)
	g := humanGate(failure, gate)
	ctx, cancel := s.stateCtx()
	defer cancel()
	rec, err := s.e.st.OpenPause(ctx, s.lease.LeaseID, s.lease.Generation,
		state.PauseOpenInput{RunID: s.runID, Gate: g})
	res := s.result(domain.StatusNeedsHuman, failure, g)
	res.PauseID = rec.PauseID
	if err != nil {
		s.e.logger.Warn("engine open pause failed",
			"run_id", s.runID, "gate", g.String(), "error", err)
		return res, fmt.Errorf("engine: open pause: %w", err)
	}
	s.e.logger.Info("engine run paused for human",
		"run_id", s.runID, "pause_id", rec.PauseID,
		"failure", failure.String(), "gate", g.String())
	return res, nil
}

func (s *saga) requestApproval(kind domain.ApprovalKind) (RunResult, error) {
	ctx, cancel := s.stateCtx()
	defer cancel()
	rec, err := s.e.st.RequestApproval(ctx, s.lease.LeaseID, s.lease.Generation,
		state.ApprovalRequestInput{RunID: s.runID, Kind: kind})
	res := s.result(domain.StatusAwaitingApproval, domain.FailureNone, domain.GateNone)
	res.ApprovalID = rec.ApprovalID
	if err != nil {
		s.e.logger.Warn("engine request approval failed",
			"run_id", s.runID, "kind", kind.String(), "error", err)
		return res, fmt.Errorf("engine: request approval: %w", err)
	}
	return res, nil
}

func (s *saga) failRun(failure domain.FailureKind, gate domain.GateKind) (RunResult, error) {
	return s.complete(domain.StatusFailed, nil, failure, gate)
}

func (s *saga) partialBlocked(failure domain.FailureKind, gate domain.GateKind) (RunResult, error) {
	if failure == domain.FailureNone {
		failure = domain.FailurePartialEffects
	}
	s.onceUnresolved = false // partial block is an allowed once exit
	return s.complete(domain.StatusPartialEffectsBlocked, nil, failure, gate)
}

// --- step plumbing ----------------------------------------------------

func (s *saga) snapshot() (domain.StateSnapshot, string, error) {
	ctx, cancel := s.readCtx(s.e.snapshotTimeout)
	defer cancel()
	snap, err := s.exec.Snapshot(ctx)
	if err != nil {
		return domain.StateSnapshot{}, "", err
	}
	fp := snap.Fingerprint()
	s.noteKnownGoodSnapshot(snap, fp)
	return snap, fp, nil
}

func (s *saga) recordIntent(seq, attemptNo int, step StepSpec, tier domain.Tier, preFP string) error {
	if seq >= s.nextSeq {
		s.nextSeq = seq + 1
	}
	ctx, cancel := context.WithTimeout(s.ctx, s.e.stateTimeout)
	defer cancel()
	return s.e.st.RecordStepIntent(ctx, state.StepIntentReq{
		LeaseID: s.lease.LeaseID, LeaseGen: s.lease.Generation,
		RunID: s.runID, Seq: seq, AttemptNo: attemptNo,
		StepKey: step.Key, IdempotencyClass: step.IdempotencyClass,
		Tier: tier, PreFingerprint: preFP, Params: step.Params,
	})
}

func (s *saga) recordAttempt(seq, attemptNo int, postFP string, outcome StepOutcome) error {
	ctx, cancel := s.stateCtx()
	defer cancel()
	return s.e.st.RecordStepAttempt(ctx, state.StepAttemptReq{
		LeaseID: s.lease.LeaseID, LeaseGen: s.lease.Generation,
		RunID: s.runID, Seq: seq, AttemptNo: attemptNo,
		PostFingerprint: postFP, Failure: outcome.Failure,
		Gate: outcome.Gate, Ambiguous: outcome.Ambiguous,
		OutcomeHash: outcomeHash(seq, attemptNo, outcome, postFP),
	})
}

func outcomeHash(seq, attemptNo int, outcome StepOutcome, postFP string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf(
		"slot-sniper/step-outcome/v1\n%d\n%d\n%t\n%s\n%s\n%t\n%s",
		seq, attemptNo, outcome.OK, outcome.Failure, outcome.Gate,
		outcome.Ambiguous, postFP)))
	return hex.EncodeToString(sum[:])
}

// cacheTargetHash replicates the store's compile-down target
// binding (budgets_cache.go cacheTargetHash). PLAN.md T3.4a's
// sha256Hex(targetKey) derivation would never hit a store-committed
// entry; the store derivation is the contract that functions, and
// the discrepancy is escalated as a spec bug in the T3.4 report.
func cacheTargetHash(provider, accountID, targetKey, targetSlotID string) string {
	sum := sha256.Sum256([]byte("slot-sniper/cache-target/v1\n" + provider +
		"\n" + accountID + "\n" + targetKey + "\n" + targetSlotID))
	return hex.EncodeToString(sum[:])
}

func (s *saga) lookupCache(step StepSpec) (*state.CacheEntry, bool, error) {
	ctx, cancel := context.WithTimeout(s.ctx, s.e.stateTimeout)
	defer cancel()
	return s.e.st.LookupBoundCache(ctx, s.lease.LeaseID, s.lease.Generation,
		s.watch.Spec.WatchID, s.watch.Spec.Provider, s.watch.Spec.AccountID,
		step.Key, step.Params.CanonicalHash(),
		cacheTargetHash(s.watch.Spec.Provider, s.watch.Spec.AccountID,
			s.watch.Spec.TargetKey, s.target.SlotID))
}

// stepDisposition is how a finished step sequence routes the saga.
type stepDisposition int

const (
	dispSuccess stepDisposition = iota
	dispAbortFailed
	dispHuman
	dispPartial
)

type stepResult struct {
	disposition stepDisposition
	outcome     StepOutcome
	tier        domain.Tier
	err         error // state-recording error, if any
}

func (s *saga) routeStep(res stepResult) (RunResult, error) {
	switch res.disposition {
	case dispSuccess:
		// Caller continues the saga; routeStep is not used.
		return s.result(domain.StatusRunning, domain.FailureNone, domain.GateNone), res.err
	case dispPartial:
		out, err := s.partialBlocked(res.outcome.Failure, res.outcome.Gate)
		return out, errors.Join(res.err, err)
	case dispAbortFailed:
		out, err := s.failRun(res.outcome.Failure, res.outcome.Gate)
		return out, errors.Join(res.err, err)
	default: // dispHuman and anything unrecognized fail closed.
		out, err := s.pauseHuman(res.outcome.Failure, res.outcome.Gate)
		return out, errors.Join(res.err, err)
	}
}

// executeLadderStep runs one non-once step through the tier ladder
// until success, abort, partial-effects block, or human pause.
// Every attempt: snapshot -> intent -> dispatch -> (post-failure
// snapshot partial guard) -> attempt record -> ladder decision.
func (s *saga) executeLadderStep(seq int, step StepSpec) stepResult {
	tier := domain.TierDeterministic
	attemptNo := 0
	attemptsInTier := 0
	var cacheEntry *state.CacheEntry

	for {
		// Force-stop / cancel between attempts: no dispatch.
		if s.ctx.Err() != nil && !s.onceUnresolved {
			if s.forceStopped() {
				return stepResult{disposition: dispAbortFailed, tier: tier,
					outcome: StepOutcome{Failure: domain.FailurePolicyBlocked, Gate: domain.GateNone}}
			}
			return stepResult{disposition: dispAbortFailed, tier: tier,
				outcome: StepOutcome{Failure: domain.FailureDeadlineExceeded, Gate: domain.GateNone}}
		}

		preSnap, preFP, snapErr := s.snapshot()
		if snapErr != nil {
			failure, gate := failureGateOf(snapErr)
			// Rev 8 hook (ii): a captcha-gated pre-step snapshot
			// at the deterministic/cache tier runs an AI episode,
			// then the loop re-snapshots and dispatches. Agent
			// tier, change kind, once-dispatched, kill switch, and
			// unconfigured harness all keep Rev 7 human routing
			// (captchaRemaining is 0 there, so nothing is
			// journaled).
			if gate == domain.GateCaptcha && s.captchaRemaining() > 0 &&
				(tier == domain.TierDeterministic || tier == domain.TierObserveActCache) {
				baselineFP := s.lastKnownGoodFP
				ep := s.runCaptchaEpisode(baselineFP)
				if !ep.cleared {
					return stepResult{disposition: ep.disposition, tier: tier, err: ep.err,
						outcome: StepOutcome{Failure: ep.failure, Gate: ep.gate}}
				}
				// Guard re-proof: the episode is a
				// mutation-capable interval. Held state appearing
				// or a fingerprint move vs the last known-good
				// state is partial/human, never dispatch behind it.
				if len(ep.snap.Held) > 0 || (baselineFP != "" && ep.fp != baselineFP) {
					return stepResult{disposition: dispPartial, tier: tier,
						outcome: StepOutcome{Failure: domain.FailurePartialEffects, Gate: domain.GateCaptcha}}
				}
				continue
			}
			// No pre-fingerprint: dispatching a mutating step
			// without the partial guard is refused.
			s.e.logger.Warn("engine pre-step snapshot failed; refusing dispatch",
				"run_id", s.runID, "step", step.Key, "error", snapErr)
			return stepResult{disposition: dispHuman, tier: tier,
				outcome: StepOutcome{Failure: failure, Gate: gate}}
		}

		attemptNo++
		attemptsInTier++
		s.bumpTier(tier)
		if err := s.recordIntent(seq, attemptNo, step, tier, preFP); err != nil {
			// Intent commit failed: refuse to dispatch (B2).
			s.e.logger.Warn("engine step intent failed; refusing dispatch",
				"run_id", s.runID, "step", step.Key, "tier", tier.String(), "error", err)
			return stepResult{disposition: dispHuman, tier: tier, err: err,
				outcome: StepOutcome{Failure: domain.FailureUnknown, Gate: domain.GateUnknown}}
		}

		outcome, recipe := s.dispatchLadderAttempt(step, tier, cacheEntry, preSnap)

		if outcome.OK {
			postFP := outcome.PostFingerprint
			if postFP == "" {
				postFP = preFP
			}
			if err := s.recordAttempt(seq, attemptNo, postFP, outcome); err != nil {
				return stepResult{disposition: dispHuman, tier: tier, outcome: outcome, err: err}
			}
			if tier == domain.TierAgentStep && recipe != nil {
				if recipe.ActionKey == step.Key {
					s.recipes = append(s.recipes, recipeProposal{seq: seq, recipe: *recipe})
				} else {
					// A recipe keyed to anything but the step key
					// can never be found by LookupBoundCache
					// (actionKey = step.Key); proposing it would
					// ask the owner to approve a dead entry.
					s.e.logger.Warn("engine dropping compile recipe with mismatched action key",
						"run_id", s.runID, "step", step.Key, "action_key", recipe.ActionKey)
				}
			}
			// The gated step completed without gate=captcha:
			// the episode ends here and only here (C8-B3).
			s.resetCaptchaEpisode()
			return stepResult{disposition: dispSuccess, tier: tier, outcome: outcome}
		}

		// Partial-effects guard (O10): post-failure snapshot under
		// its own ctx. Mutating failure + changed fingerprint, a
		// snapshot error, or an explicit partial-effects failure
		// blocks replay and routes to human inspection only. The
		// attempt is recorded with FailurePartialEffects so the
		// store derives the same block in its own transaction.
		_, postFP, postErr := s.snapshot()
		mutating := step.IdempotencyClass != domain.IdempotencyRead
		partial := mutating && (postErr != nil || postFP != preFP ||
			outcome.Failure == domain.FailurePartialEffects)
		// Rev 8 §3(iii) carve-out (review B1): prepare returns
		// gate=captcha and the post-failure snapshot also errors
		// gate=captcha — the partial guard does not fire first.
		// The episode runs, then the clear fingerprint is
		// compared to pre-step: unchanged re-dispatches at the
		// same tier, changed/still-erroring is partial/human,
		// never solve-then-blind-redispatch. Any other
		// post-snapshot error keeps partial semantics.
		captchaCarveOut := false
		if partial && postErr != nil && outcome.Gate == domain.GateCaptcha {
			if _, postGate := failureGateOf(postErr); postGate == domain.GateCaptcha &&
				decideNext(ladderInput{
					tier: tier, outcome: outcome,
					attemptsInTier: attemptsInTier, maxAttempts: s.e.maxSameTierAttempts,
					onceDispatched:   s.onceDispatched,
					agentAvailable:   s.e.ag != nil && s.tools != nil,
					captchaRemaining: s.captchaRemaining(),
				}) == actSolveCaptcha {
				captchaCarveOut = true
				partial = false
			}
		}
		recordFP := postFP
		if postErr != nil {
			recordFP = outcome.PostFingerprint
			if recordFP == "" {
				recordFP = preFP
			}
		}
		if captchaCarveOut {
			// Post state is unobservable behind the gate; record
			// the pre-step fingerprint so the store does not
			// derive partial-effects from an unknown post state.
			// The episode's clear read-back is the comparison
			// that decides re-dispatch.
			recordFP = preFP
		}
		recordOutcome := outcome
		if partial {
			recordOutcome.Failure = domain.FailurePartialEffects
			recordOutcome.Ambiguous = false
		}
		if err := s.recordAttempt(seq, attemptNo, recordFP, recordOutcome); err != nil {
			// The attempt fact did not land. If the step may have
			// mutated state, partial/human is the only safe route;
			// never continue the saga on an unrecorded attempt.
			disp := dispHuman
			if partial {
				disp = dispPartial
			}
			return stepResult{disposition: disp, tier: tier, outcome: recordOutcome, err: err}
		}
		if partial {
			return stepResult{disposition: dispPartial, tier: tier, outcome: recordOutcome}
		}
		if captchaCarveOut {
			if s.forceStopped() {
				return stepResult{disposition: dispAbortFailed, tier: tier,
					outcome: StepOutcome{Failure: domain.FailurePolicyBlocked, Gate: domain.GateNone}}
			}
			ep := s.runCaptchaEpisode(preFP)
			if !ep.cleared {
				return stepResult{disposition: ep.disposition, tier: tier, err: ep.err,
					outcome: StepOutcome{Failure: ep.failure, Gate: ep.gate}}
			}
			if ep.fp != preFP {
				return stepResult{disposition: dispPartial, tier: tier,
					outcome: StepOutcome{Failure: domain.FailurePartialEffects, Gate: domain.GateCaptcha}}
			}
			continue // bounded same-tier re-dispatch
		}

		// Force-stop landed during the attempt: fingerprint proved
		// unchanged above, so abort cleanly per R5-2e.
		if s.forceStopped() {
			return stepResult{disposition: dispAbortFailed, tier: tier,
				outcome: StepOutcome{Failure: domain.FailurePolicyBlocked, Gate: domain.GateNone}}
		}

		agentAvailable := s.e.ag != nil && s.tools != nil
		switch decideNext(ladderInput{
			tier: tier, outcome: outcome,
			attemptsInTier: attemptsInTier, maxAttempts: s.e.maxSameTierAttempts,
			onceDispatched: s.onceDispatched, agentAvailable: agentAvailable,
			captchaRemaining: s.captchaRemaining(),
		}) {
		case actSolveCaptcha:
			// Rev 8 hook (iii): gate=captcha from the
			// deterministic/cache tier with an unchanged
			// post-failure fingerprint. Episode, guard re-proof
			// against the pre-step fingerprint, then bounded
			// re-dispatch at the same tier (never agent tier).
			ep := s.runCaptchaEpisode(preFP)
			if !ep.cleared {
				return stepResult{disposition: ep.disposition, tier: tier, err: ep.err,
					outcome: StepOutcome{Failure: ep.failure, Gate: ep.gate}}
			}
			if ep.fp != preFP {
				return stepResult{disposition: dispPartial, tier: tier,
					outcome: StepOutcome{Failure: domain.FailurePartialEffects, Gate: domain.GateCaptcha}}
			}
			continue
		case actRetrySameTier:
			if err := s.backoff(attemptsInTier); err != nil {
				return stepResult{disposition: dispAbortFailed, tier: tier,
					outcome: StepOutcome{Failure: domain.FailureDeadlineExceeded, Gate: domain.GateNone}}
			}
			continue
		case actEscalateCache:
			entry, found, err := s.lookupCache(step)
			if err != nil {
				s.e.logger.Warn("engine bound-cache lookup failed",
					"run_id", s.runID, "step", step.Key, "error", err)
				return stepResult{disposition: dispHuman, tier: tier, err: err,
					outcome: StepOutcome{Failure: domain.FailureUnknown, Gate: domain.GateUnknown}}
			}
			if found && entry != nil {
				cacheEntry = entry
				tier = domain.TierObserveActCache
				attemptsInTier = 0
				continue
			}
			// Cache miss escalates straight to the agent tier; no
			// cache attempt is fabricated in the step record.
			if !agentAvailable {
				return stepResult{disposition: dispHuman, tier: tier, outcome: outcome}
			}
			tier = domain.TierAgentStep
			attemptsInTier = 0
			continue
		case actEscalateAgent:
			tier = domain.TierAgentStep
			attemptsInTier = 0
			continue
		case actAbortFailed:
			return stepResult{disposition: dispAbortFailed, tier: tier, outcome: outcome}
		default: // actHuman, actSuccess-on-failure, unrecognized.
			return stepResult{disposition: dispHuman, tier: tier, outcome: outcome}
		}
	}
}

func (s *saga) backoff(attempt int) error {
	// Bounded same-tier retry backoff: 1s, 2s, 4s... capped.
	d := time.Second << min(attempt-1, 3)
	return s.e.sleep(s.ctx, d)
}

// dispatchLadderAttempt runs one attempt at the given tier and
// normalizes its outcome. It also returns a compile-down recipe
// when the agent tier proposes one on success.
func (s *saga) dispatchLadderAttempt(step StepSpec, tier domain.Tier, cacheEntry *state.CacheEntry, preSnap domain.StateSnapshot) (outcome StepOutcome, recipe *state.CompileRecipe) {
	defer func() {
		if p := recover(); p != nil {
			s.e.logger.Warn("engine step executor panicked",
				"run_id", s.runID, "step", step.Key, "tier", tier.String(), "panic", fmt.Sprint(p))
			outcome = StepOutcome{Failure: domain.FailureUnknown, Gate: domain.GateUnknown}
			recipe = nil
		}
	}()

	switch tier {
	case domain.TierDeterministic:
		ctx, cancel := context.WithTimeout(s.ctx, step.Timeout)
		defer cancel()
		out, err := s.exec.RunDeterministic(ctx, step, nil)
		if err != nil && out.Failure == domain.FailureNone && ctx.Err() != nil && s.ctx.Err() == nil {
			out.Failure = domain.FailureDeadlineExceeded
		}
		return normalizeOutcome(out, err), nil
	case domain.TierObserveActCache:
		ctx, cancel := context.WithTimeout(s.ctx, step.Timeout)
		defer cancel()
		out, err := s.exec.RunCached(ctx, step, *cacheEntry)
		return normalizeOutcome(out, err), nil
	case domain.TierAgentStep:
		return s.dispatchAgentAttempt(step, preSnap)
	case domain.TierHumanPause:
		// Human tier never dispatches.
		return StepOutcome{Failure: domain.FailureUnknown, Gate: domain.GateUnknown}, recipe
	default:
		outcome = StepOutcome{Failure: domain.FailureUnknown, Gate: domain.GateUnknown}
		return outcome, recipe
	}
}

// buildAgentRequest is the single agent request builder,
// parameterized by goal code (Rev 8 §9). The ladder agent tier
// passes the step key as goal (the harness's proposed recipe must
// carry ActionKey == step.Key to be cache-findable), the watch
// secret ref, and the engine agent step cap. A captcha solve
// attempt passes GoalCode="solve_captcha", no secret refs, and
// MaxSteps=8. AllowedDomains is always exactly the watch domains:
// challenge-iframe hosts are never auto-allowlisted (Rev 8 §5/N5).
func (s *saga) buildAgentRequest(goalCode string, snap domain.StateSnapshot, secretRefs []domain.SecretRef, maxSteps int) agent.AgentStepRequest {
	spec := s.watch.Spec
	return agent.AgentStepRequest{
		RunID: s.runID, WatchID: spec.WatchID, Provider: spec.Provider,
		AllowedDomains: spec.AllowedDomains, SecretRefNames: secretRefs,
		GoalCode: goalCode, StateSnapshot: snap,
		MaxSteps: maxSteps,
	}
}

func (s *saga) dispatchAgentAttempt(step StepSpec, preSnap domain.StateSnapshot) (StepOutcome, *state.CompileRecipe) {
	spec := s.watch.Spec
	var secretRefs []domain.SecretRef
	if spec.SecretRef != "" {
		secretRefs = []domain.SecretRef{spec.SecretRef}
	}
	req := s.buildAgentRequest(step.Key, preSnap, secretRefs, s.e.agentMaxSteps)
	res, err := s.e.ag.RunBounded(s.ctx, s.lease, s.runID, s.e.agentTimeout, req, s.tools)
	res = res.Normalize()
	outcome := StepOutcome{
		OK:      res.Outcome == domain.AgentOutcomeActionDone,
		Failure: res.Failure, Gate: res.Gate,
	}
	if err != nil && outcome.OK {
		outcome.OK = false
		outcome.Failure = domain.FailureUnknown
	}
	outcome = normalizeOutcome(outcome, err)
	if outcome.OK {
		return outcome, res.ProposedRecipe
	}
	return outcome, nil
}

// dispatchOnceStep records intent and dispatches a once step
// exactly once at TierDeterministic. beforeDispatch, when non-nil,
// runs after intent and before dispatch (delete-permit consume);
// its error leaves the once intent unresolved, which the caller
// must route to human — never to a retry. The returned outcome is
// normalized; a step-context deadline or dispatch error with no
// typed outcome is Ambiguous (the POST may have committed).
//
// Rev 8 hook (iv): a captcha-gated pre-once snapshot on the book
// step of a book-kind saga runs an AI episode before intent,
// then guard re-proof on the clear snapshot, then dispatch once
// exactly once. handled is non-nil when the episode or the guard
// already produced the saga result (target already held ->
// VERIFY/booked with zero dispatch; different held or moved
// fingerprint -> human; exhaustion/fail-closed -> human;
// force-stop -> abort) and the caller must return it without
// dispatching. The delete step and change-kind sagas never run
// an episode here (allowlist, review B3), and a gate on a
// dispatched once step is never solved-then-redispatched.
func (s *saga) dispatchOnceStep(seq int, step StepSpec, permit *domain.ConsumedPermit, beforeDispatch func() (*domain.ConsumedPermit, error)) (outcome StepOutcome, preFP string, handled *RunResult, err error) {
	_, preFP, snapErr := s.snapshot()
	if snapErr != nil {
		failure, gate := failureGateOf(snapErr)
		if gate == domain.GateCaptcha && step.Key == StepBook && s.captchaRemaining() > 0 {
			baselineFP := s.lastKnownGoodFP
			ep := s.runCaptchaEpisode(baselineFP)
			if !ep.cleared {
				res, rerr := s.routeCaptchaEpisode(ep)
				return StepOutcome{Failure: ep.failure, Gate: ep.gate}, "", &res, rerr
			}
			if res, guardHandled, gerr := s.evaluateHeldSnapshot(ep.snap, ep.fp, baselineFP, true); guardHandled {
				return StepOutcome{Failure: domain.FailureNone, Gate: domain.GateNone}, ep.fp, &res, gerr
			}
			// Guard re-proven on the clear snapshot: dispatch
			// once, with the clear fingerprint as pre-state.
			preFP = ep.fp
		} else {
			return StepOutcome{Failure: failure, Gate: gate}, "", nil,
				fmt.Errorf("engine: pre-once snapshot: %w", snapErr)
		}
	}
	s.bumpTier(domain.TierDeterministic)
	if err := s.recordIntent(seq, 1, step, domain.TierDeterministic, preFP); err != nil {
		return StepOutcome{Failure: domain.FailureUnknown, Gate: domain.GateUnknown}, preFP, nil,
			fmt.Errorf("engine: once step intent: %w", err)
	}
	// From here the once step is dispatched-or-unresolved: no
	// ladder escalation, no retry, no failed/verified_clear exit.
	s.onceDispatched = true
	s.onceUnresolved = true

	if beforeDispatch != nil {
		p, berr := beforeDispatch()
		if berr != nil {
			return StepOutcome{Failure: domain.FailureUnknown, Gate: domain.GateUnknown}, preFP, nil, berr
		}
		permit = p
	}
	if s.ctx.Err() != nil {
		// Cancelled after intent, before dispatch: whether the
		// executor would have dispatched is unknowable here, so
		// the step is ambiguous and VERIFY/human decides.
		return StepOutcome{Failure: domain.FailureAmbiguousSubmit, Gate: domain.GateNone, Ambiguous: true}, preFP, nil, nil
	}

	outcome = func() (out StepOutcome) {
		defer func() {
			if p := recover(); p != nil {
				s.e.logger.Warn("engine once step executor panicked",
					"run_id", s.runID, "step", step.Key, "panic", fmt.Sprint(p))
				out = StepOutcome{Failure: domain.FailureAmbiguousSubmit, Gate: domain.GateNone, Ambiguous: true}
			}
		}()
		ctx, cancel := context.WithTimeout(s.ctx, step.Timeout)
		defer cancel()
		o, derr := s.exec.RunDeterministic(ctx, step, permit)
		if derr != nil && o.Failure == domain.FailureNone && o.Gate == domain.GateNone && !o.OK {
			// Untyped dispatch error on a once step: the request
			// may have committed. Ambiguous, never retryable.
			o.Failure = domain.FailureAmbiguousSubmit
			o.Ambiguous = true
		}
		return normalizeOutcome(o, derr)
	}()
	return outcome, preFP, nil, nil
}

// recordOnceAttempt records a once attempt outcome. Ambiguous
// attempts record PostFingerprint == PreFingerprint: the true
// post-state is unknown until VERIFY, and recording a changed
// fingerprint would make the store derive partial_effects and
// block the run before VERIFY could prove the booking (O10 table:
// ambiguous once goes straight to VERIFY).
func (s *saga) recordOnceAttempt(seq int, preFP string, outcome StepOutcome) error {
	postFP := outcome.PostFingerprint
	if outcome.Ambiguous || outcome.Failure == domain.FailureAmbiguousSubmit || postFP == "" {
		postFP = preFP
	}
	return s.recordAttempt(seq, 1, postFP, outcome)
}

// verifyWithGrace retries VerifyReadBack inside the grace window
// (attempts at 0/1/2/4/8s offsets, plus the window edge) until
// accept(result) holds, a gate/auth failure stops it immediately,
// or the window is exhausted. Every attempt gets its own budgeted
// ctx from the run ctx (detached only while a once step is
// unresolved). Returns the last result/failure/gate/error seen.
func (s *saga) verifyWithGrace(targetSlotID string, accept func(state.VerifyResult) bool) (state.VerifyResult, domain.FailureKind, domain.GateKind, error) {
	grace := s.verifyGraceWindow()
	// PLAN.md schedule: attempts at 0/1/2/4/8s inside the 15s
	// window; a longer configured window continues doubling
	// (16s, 32s, ...) and a shorter one truncates the schedule.
	starts := []time.Duration{0}
	for off := time.Second; off <= grace; off *= 2 {
		starts = append(starts, off)
	}

	var (
		lastResult  state.VerifyResult
		lastFailure = domain.FailureUnknown
		lastGate    = domain.GateNone
		lastErr     error
		elapsed     time.Duration
	)
	for i, off := range starts {
		if i > 0 {
			wait := off - elapsed
			// Sleep on a context that survives run cancellation
			// exactly when read-back is the safety path.
			sleepCtx := s.ctx
			if s.onceUnresolved {
				sleepCtx = context.WithoutCancel(s.ctx)
			}
			if err := s.e.sleep(sleepCtx, wait); err != nil {
				lastErr = err
				break
			}
			elapsed = off
		}
		ctx, cancel := s.readCtx(s.e.verifyAttemptTimeout)
		result, failure, err := s.exec.VerifyReadBack(ctx, s.watch.Spec.WatchID, targetSlotID)
		cancel()
		if failure.Validate() != nil {
			failure = domain.FailureUnknown
		}
		lastResult, lastFailure, lastErr = result, failure, err
		lastGate = domain.GateNone
		if failure == domain.FailureGateTriggered || failure == domain.FailureAuthExpired {
			// Prefer a structured gate kind carried by the
			// verify error; otherwise auth expiry is GateAuth
			// and any other gate trigger is GateUnknown.
			_, gate := failureGateOf(err)
			lastGate = humanGate(failure, gate)
			break
		}
		if err == nil && failure == domain.FailureNone && accept(result) {
			return result, failure, domain.GateNone, nil
		}
	}
	return lastResult, lastFailure, lastGate, lastErr
}

func bookedAccept(targetSlotID string) func(state.VerifyResult) bool {
	return func(v state.VerifyResult) bool {
		return v.Verified && v.ObservedSlotID == targetSlotID && v.HeldID != ""
	}
}

// finishBooked completes the run booked from verify evidence and
// then proposes compile-down for any agent-step recipe, best
// effort: a proposal failure never un-books a verified run
// (§1.3: skip when partitioned).
func (s *saga) finishBooked(verify state.VerifyResult) (RunResult, error) {
	s.onceUnresolved = false
	res, err := s.complete(domain.StatusBooked, &verify, domain.FailureNone, domain.GateNone)
	if err != nil {
		return res, err
	}
	for _, proposal := range s.recipes {
		ctx, cancel := s.stateCtx()
		approvalID, perr := s.e.st.ProposeCompileDown(ctx, s.runID, proposal.seq,
			proposal.recipe.ActionKey, proposal.recipe)
		cancel()
		if perr != nil {
			s.e.logger.Warn("engine propose compile-down failed (best effort)",
				"run_id", s.runID, "step_seq", proposal.seq, "error", perr)
			continue
		}
		s.e.logger.Info("engine compile-down proposed",
			"run_id", s.runID, "step_seq", proposal.seq, "approval_id", approvalID)
	}
	return res, nil
}

// heldGuard is the fresh held-state re-read (partition envelope
// condition (d), §1.3): before any book dispatch, prove from a
// fresh snapshot that no reservation is already held. Target
// already held completes booked via VERIFY with zero dispatch; a
// different held slot routes to human (booking over it would
// double-book a single-held-benefit account); a snapshot error
// refuses dispatch. Returns (result, handled, err).
//
// Rev 8 hook (i), both call sites (saga entry and post-prepare):
// a captcha-gated heldGuard snapshot in a book-kind saga runs an
// AI episode, then held state is re-evaluated from the clear
// snapshot with guard re-proof (review B2) before continuing.
// Change-kind sagas, kill switch, and unconfigured harness keep
// Rev 7 human routing with zero solve intents.
func (s *saga) heldGuard() (RunResult, bool, error) {
	snap, fp, err := s.snapshot()
	if err != nil {
		failure, gate := failureGateOf(err)
		if gate == domain.GateCaptcha && s.captchaRemaining() > 0 {
			baselineFP := s.lastKnownGoodFP
			ep := s.runCaptchaEpisode(baselineFP)
			if !ep.cleared {
				res, rerr := s.routeCaptchaEpisode(ep)
				return res, true, rerr
			}
			return s.evaluateHeldSnapshot(ep.snap, ep.fp, baselineFP, true)
		}
		s.e.logger.Warn("engine held-state re-read failed; refusing book dispatch",
			"run_id", s.runID, "error", err)
		res, perr := s.pauseHuman(failure, gate)
		return res, true, perr
	}
	return s.evaluateHeldSnapshot(snap, fp, "", false)
}

// evaluateHeldSnapshot is the held-state guard evaluation shared
// by heldGuard and the pre-once hook. With fromEpisode set, it is
// the Rev 8 §4 guard re-proof: an episode is a mutation-capable
// interval (arbitrary-selector click; page content is untrusted
// harness input), so every guard that ran before it is re-proven
// on the clear snapshot before any once dispatch. Target already
// held completes booked via VERIFY with zero engine dispatch; a
// different held slot, or a fingerprint moved vs the last
// known-good baseline (when one exists), routes to human with
// partial semantics and no dispatch. At saga entry there is no
// baseline and this evaluation itself is the guard.
func (s *saga) evaluateHeldSnapshot(snap domain.StateSnapshot, fp, baselineFP string, fromEpisode bool) (RunResult, bool, error) {
	for _, held := range snap.Held {
		if held.SlotID == s.target.SlotID {
			verify, failure, gate, verr := s.verifyWithGrace(s.target.SlotID, bookedAccept(s.target.SlotID))
			if verr == nil && failure == domain.FailureNone && bookedAccept(s.target.SlotID)(verify) {
				res, cerr := s.finishBooked(verify)
				return res, true, cerr
			}
			res, perr := s.pauseHuman(domain.FailureAmbiguousSubmit, gate)
			res.Verify = &verify
			return res, true, perr
		}
	}
	if len(snap.Held) > 0 {
		if fromEpisode {
			res, perr := s.pauseHuman(domain.FailurePartialEffects, domain.GateCaptcha)
			return res, true, perr
		}
		res, perr := s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
		return res, true, perr
	}
	if fromEpisode && baselineFP != "" && fp != baselineFP {
		res, perr := s.pauseHuman(domain.FailurePartialEffects, domain.GateCaptcha)
		return res, true, perr
	}
	return RunResult{}, false, nil
}

// bookPhase runs prepare_book (ladder) + book (once) + VERIFY for
// book and change sagas and resumes. onBookFailure routes explicit
// book failures that proved no state change (book: failed; change
// after delete: change_slot_lost_needs_human).
func (s *saga) bookPhase(onBookFailure func(failure domain.FailureKind, gate domain.GateKind) (RunResult, error)) (RunResult, error) {
	if res, handled, err := s.heldGuard(); handled {
		return res, err
	}
	spec := s.watch.Spec
	prepare := StepSpec{
		Key: StepPrepareBook, IdempotencyClass: domain.IdempotencyIdempotentWrite,
		Timeout: s.e.prepareTimeout,
		Params: domain.StepParams{
			EndpointName: StepPrepareBook, TargetSlotID: s.target.SlotID,
			ZoneCode: s.target.Zone, Quantity: 1, SecretRef: spec.SecretRef,
		},
	}
	if res := s.executeLadderStep(s.seqBase, prepare); res.disposition != dispSuccess {
		// In a change saga the held slot is already deleted: an
		// abort-failed prepare is slot-lost, not a clean failure.
		if res.disposition == dispAbortFailed && s.kind == domain.RunKindChange && s.onceDispatched {
			return onBookFailure(res.outcome.Failure, res.outcome.Gate)
		}
		return s.routeStep(res)
	}

	// Re-read held state immediately before the once dispatch:
	// prepare (especially the agent tier) may itself have booked,
	// and a second POST is the double-book path.
	if res, handled, err := s.heldGuard(); handled {
		return res, err
	}

	bookTimeout := s.e.onceTimeout
	if bt, ok := s.exec.(BookTimeouter); ok && bt.BookStepTimeout() > bookTimeout {
		bookTimeout = bt.BookStepTimeout()
	}
	book := StepSpec{
		Key: StepBook, IdempotencyClass: domain.IdempotencyOnce,
		Timeout: bookTimeout,
		Params: domain.StepParams{
			EndpointName: StepBook, TargetSlotID: s.target.SlotID,
			ZoneCode: s.target.Zone, Quantity: 1, SecretRef: spec.SecretRef,
		},
	}
	outcome, preFP, handled, err := s.dispatchOnceStep(s.seqBase+1, book, nil, nil)
	if handled != nil {
		// Rev 8 pre-once episode/guard already produced the
		// result (booked via VERIFY with zero dispatch, human,
		// or abort): never dispatch the once step now.
		return *handled, err
	}
	if err != nil {
		// Snapshot/intent failure before dispatch. Whether the
		// intent landed is not always knowable, so human pause is
		// the only safe exit (allowed with an unresolved once).
		// The outcome carries any structured gate (e.g. captcha
		// on the pre-once snapshot) into the pause row.
		return s.pauseHuman(outcome.Failure, outcome.Gate)
	}
	return s.resolveBookOnce(s.seqBase+1, preFP, outcome, onBookFailure)
}

// resolveBookOnce applies the O10 post-mutating-step table to a
// dispatched book once step: success or ambiguous -> VERIFY grace;
// explicit failure -> fingerprint guard, then onBookFailure/human.
func (s *saga) resolveBookOnce(seq int, preFP string, outcome StepOutcome, onBookFailure func(domain.FailureKind, domain.GateKind) (RunResult, error)) (RunResult, error) {
	// Defense in depth (review-t34 B2): route on either ambiguity
	// signal, so the O10 table holds even if a caller bypasses
	// normalizeOutcome.
	if outcome.OK || outcome.Ambiguous || outcome.Failure == domain.FailureAmbiguousSubmit {
		if err := s.recordOnceAttempt(seq, preFP, outcome); err != nil {
			// Attempt fact lost but the POST may have committed:
			// VERIFY still decides; recording failure is joined.
			verify, failure, gate, verr := s.verifyWithGrace(s.target.SlotID, bookedAccept(s.target.SlotID))
			if verr == nil && failure == domain.FailureNone && bookedAccept(s.target.SlotID)(verify) {
				res, cerr := s.finishBooked(verify)
				return res, errors.Join(err, cerr)
			}
			res, perr := s.pauseHuman(domain.FailureAmbiguousSubmit, gate)
			res.Verify = &verify
			return res, errors.Join(err, perr)
		}
		verify, failure, gate, verr := s.verifyWithGrace(s.target.SlotID, bookedAccept(s.target.SlotID))
		if verr == nil && failure == domain.FailureNone && bookedAccept(s.target.SlotID)(verify) {
			return s.finishBooked(verify)
		}
		// Not verified after grace (nothing held, different slot,
		// or verify error): NEVER retry the once step. Human.
		res, perr := s.pauseHuman(domain.FailureAmbiguousSubmit, gate)
		res.Verify = &verify
		return res, perr
	}

	// Explicit failure: partial guard via post-failure snapshot.
	_, postFP, postErr := s.snapshot()
	partial := postErr != nil || postFP != preFP ||
		outcome.Failure == domain.FailurePartialEffects
	recordOutcome := outcome
	if partial {
		recordOutcome.Failure = domain.FailurePartialEffects
	}
	recordFP := postFP
	if postErr != nil {
		recordFP = outcome.PostFingerprint
		if recordFP == "" {
			recordFP = preFP
		}
	}
	if err := s.recordAttempt(seq, 1, recordFP, recordOutcome); err != nil {
		if partial {
			res, perr := s.partialBlocked(recordOutcome.Failure, recordOutcome.Gate)
			return res, errors.Join(err, perr)
		}
		res, perr := s.pauseHuman(recordOutcome.Failure, recordOutcome.Gate)
		return res, errors.Join(err, perr)
	}
	if partial {
		return s.partialBlocked(recordOutcome.Failure, recordOutcome.Gate)
	}
	// Fingerprint proved unchanged: the once step is resolved as
	// failed in the store, so clean exits are allowed again.
	s.onceUnresolved = false
	if outcome.Gate != domain.GateNone ||
		outcome.Failure == domain.FailureAuthExpired ||
		outcome.Failure == domain.FailureUnknown ||
		outcome.Failure == domain.FailureClockUnsynced ||
		outcome.Failure == domain.FailureGateTriggered {
		return s.pauseHuman(outcome.Failure, outcome.Gate)
	}
	return onBookFailure(outcome.Failure, outcome.Gate)
}

// ExecuteBook runs a book saga for an already-promoted run
// (lease.ActiveRun): policy ASK gate, prepare ladder, once book,
// VERIFY grace, booked completion, compile-down proposal.
func (e *Engine) ExecuteBook(ctx context.Context, lease state.LeaseGrant, watch state.WatchRecord, target domain.Slot, exec StepExecutor, tools agent.ToolProxy) (RunResult, error) {
	s, err := e.newSaga(ctx, lease, watch, domain.RunKindBook, target, exec, tools)
	if err != nil {
		return RunResult{Status: domain.StatusNeedsHuman, Failure: domain.FailureUnknown, Gate: domain.GateUnknown}, err
	}
	if err := target.Validate(); err != nil || !target.Reservable ||
		!target.StartsAt.After(watch.Spec.FloorAt) {
		// Coordinator promotion already enforced reservable +
		// strict floor (R6-3); re-checking here means a stale or
		// mismatched target can never dispatch.
		return s.failRun(domain.FailurePolicyBlocked, domain.GateNone)
	}
	decision, _ := s.policyGate(false)
	if decision.RequiresAsk {
		return s.requestApproval(domain.ApprovalAskBook)
	}
	if !decision.Allowed {
		if decision.Reason == domain.FailureUnknown {
			return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
		}
		return s.failRun(domain.FailurePolicyBlocked, domain.GateNone)
	}
	return s.bookPhase(func(failure domain.FailureKind, gate domain.GateKind) (RunResult, error) {
		return s.failRun(failure, gate)
	})
}

// ResumePhase is the explicit phase discriminator a resume caller
// (execnode, from its journal / step records) supplies so the
// engine re-enters a suspended saga at the right point instead of
// verify-or-human forever (review-t34 B1). The engine cannot
// derive it: state.Client exposes no step-state query, and
// RunRecord carries no zone, held-slot start, changer/permit IDs,
// or fresh observation. The phase is a caller assertion, not a
// safety proof — every mutating re-entry is still backstopped by
// intent-before-dispatch, the store's duplicate-once step-key
// rejection, changer-lease/permit uniqueness, the coordinator's
// prepare re-verification (freshness, strictly-better, consumed
// ASK approval), and the fresh held-state re-reads. A wrong phase
// therefore fails closed into a human pause (e.g. BeforePrepare
// after a delete was dispatched fails prepare on the already
// issued permit), never into a second once dispatch. When the
// caller cannot prove the phase it must pass ResumePhaseUnknown,
// which is verify-or-human only.
type ResumePhase int

const (
	// ResumePhaseUnknown: phase unproven. Verify-or-human only;
	// no mutating dispatch.
	ResumePhaseUnknown ResumePhase = iota
	// ResumePhaseBeforeBook (book runs): no book once step has
	// been dispatched for this run. The book phase may run.
	ResumePhaseBeforeBook
	// ResumePhaseBeforePrepare (change runs): no changer lease
	// or delete permit has been acquired yet (ASK approval
	// suspension, or a pause before/at prepare). ResumeInput
	// must carry a fresh ObsID plus the held and target slots
	// from that observation; resume re-enters at
	// PrepareChangerAndPermit without re-requesting an approval
	// that was already consumed.
	ResumePhaseBeforePrepare
	// ResumePhasePreparedDeletePending (change runs): the
	// changer lease and delete permit were acquired but the
	// delete once step was never dispatched and its intent was
	// never recorded (e.g. snapshot failure after prepare).
	// ResumeInput must carry ChangerLeaseID and PermitID plus
	// held/target; resume dispatches the delete under the
	// already-issued permit, never re-prepares.
	ResumePhasePreparedDeletePending
	// ResumePhaseDeleteGoneBookPending (change runs): the delete
	// was dispatched and VERIFY proved the held slot gone, but
	// the book once step was never dispatched (e.g. a gate on
	// prepare_book). ResumeInput must carry the target slot;
	// resume runs the book phase with slot-lost routing.
	ResumePhaseDeleteGoneBookPending
	// ResumePhaseOnceUnproven (book or change runs): a once step
	// (book or delete) was dispatched, or its intent recorded,
	// and its outcome is unproven. Verify-or-human only; never
	// re-prepare, never re-dispatch, and the prepare ladder is
	// skipped entirely.
	ResumePhaseOnceUnproven
)

func (p ResumePhase) String() string {
	switch p {
	case ResumePhaseBeforeBook:
		return "before_book"
	case ResumePhaseBeforePrepare:
		return "before_prepare"
	case ResumePhasePreparedDeletePending:
		return "prepared_delete_pending"
	case ResumePhaseDeleteGoneBookPending:
		return "delete_gone_book_pending"
	case ResumePhaseOnceUnproven:
		return "once_unproven"
	default:
		return "unknown"
	}
}

// ResumeInput carries what a resume re-entry needs beyond the
// RunRecord (review-t34 B1). Held/Target SlotIDs must match
// run.HeldIDBefore / run.TargetSlotID (and Target.StartsAt must
// match run.TargetStartsAt) or the resume pauses without
// dispatching; the full slots supply the zone, EventKey, and
// starts the RunRecord lacks, so IsStrictlyBetter and the book
// params are reconstructed faithfully. NextSeq is the first step
// seq the resume may allocate; it must not collide with
// pre-suspension steps (the caller derives it from its step
// records; <= 0 defaults to 100, the historical resume offset).
// A colliding seq or a reused once step_key is rejected by the
// store at intent time, before any dispatch.
// ChangerLeaseID/PermitID come from the pausing invocation's
// RunResult or the executor journal. ApprovalConsumed asserts a
// consumed ask_change approval already exists for the
// run (pause resume after approval + prepare failure); the store
// re-verifies it at prepare, so a false assertion only fails
// prepare into a pause.
type ResumeInput struct {
	Phase            ResumePhase
	ObsID            string
	Held             domain.Slot
	Target           domain.Slot
	NextSeq          int
	ChangerLeaseID   string
	PermitID         string
	ApprovalConsumed bool
	// CaptchaAttemptsUsed carries AI captcha attempts already
	// spent by prior invocations of this run (Rev 8 §5), so the
	// per-invocation cap survives a pause->resume when the
	// caller threads RunResult.CaptchaAttemptsUsed back in. The
	// default 0 means an owner resume deliberately re-arms.
	CaptchaAttemptsUsed int
}

// ResumeAfterApproval continues a run whose approval
// ClaimResumeLease already consumed. The approval kind must match
// the run kind (ask_book / ask_change). Book runs in
// ResumePhaseBeforeBook execute the book saga without
// re-requesting approval; change runs re-enter the change
// sequence at the phase ResumeInput proves — an approved ASK
// change in ResumePhaseBeforePrepare prepares, consumes,
// deletes, verifies, and books (review-t34 B1). Once-unproven and
// unknown phases are verify-or-human. Verify-only runs re-verify.
func (e *Engine) ResumeAfterApproval(ctx context.Context, lease state.LeaseGrant, run state.RunRecord, approvalID string, input ResumeInput, exec StepExecutor, tools agent.ToolProxy) (RunResult, error) {
	s, err := e.resumeSaga(ctx, lease, run, input, exec, tools)
	if err != nil {
		return RunResult{RunID: run.RunID, Status: domain.StatusNeedsHuman, Failure: domain.FailureUnknown, Gate: domain.GateUnknown}, err
	}
	if approvalID == "" {
		return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
	}
	pollCtx, cancel := context.WithTimeout(ctx, e.stateTimeout)
	approval, perr := e.st.PollApproval(pollCtx, approvalID)
	cancel()
	if perr != nil || approval.RunID != run.RunID ||
		approval.Status != domain.ApprovalApproved {
		e.logger.Warn("engine resume approval check failed",
			"run_id", run.RunID, "approval_id", approvalID, "error", perr)
		return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
	}
	switch run.RunKind {
	case domain.RunKindBook:
		if approval.Kind != domain.ApprovalAskBook {
			return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
		}
		switch input.Phase {
		case ResumePhaseBeforeBook:
			// Approval is the authorization: the ASK gate is not
			// re-applied (it would re-request forever), but a NOTIFY/
			// alert-only tightening still blocks dispatch.
			decision, havePolicy := s.policyGate(false)
			if havePolicy && !decision.Allowed && !decision.RequiresAsk {
				return s.failRun(domain.FailurePolicyBlocked, domain.GateNone)
			}
			return s.bookPhase(func(failure domain.FailureKind, gate domain.GateKind) (RunResult, error) {
				return s.failRun(failure, gate)
			})
		case ResumePhaseOnceUnproven, ResumePhaseUnknown:
			return s.verifyOnceUnprovenOrHuman()
		default:
			return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
		}
	case domain.RunKindChange:
		if approval.Kind != domain.ApprovalAskChange {
			return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
		}
		return s.resumeChange(input, true)
	case domain.RunKindVerifyOnly:
		return s.verifyOrHuman()
	default:
		return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
	}
}

// ResumeAfterPause continues a run after the owner resolved a
// human pause (ClaimResumeLease verified resumed_by_owner).
// Book runs in ResumePhaseBeforeBook verify first (target already
// held completes booked with no dispatch; a different held slot
// pauses; clean nothing-held re-runs the book phase). Change runs
// re-enter the change sequence at the phase ResumeInput proves:
// before-prepare pauses (stale observation, prepare failure)
// resume with a fresh observation, prepared pauses dispatch the
// delete under the issued permit, delete-gone pauses run the
// book phase with slot-lost routing (review-t34 B1).
// Once-unproven and unknown phases are verify-or-human only —
// in particular a book resume after an ambiguous book once step
// skips the prepare ladder entirely. Verify-only runs re-verify.
func (e *Engine) ResumeAfterPause(ctx context.Context, lease state.LeaseGrant, run state.RunRecord, pauseID string, input ResumeInput, exec StepExecutor, tools agent.ToolProxy) (RunResult, error) {
	s, err := e.resumeSaga(ctx, lease, run, input, exec, tools)
	if err != nil {
		return RunResult{RunID: run.RunID, Status: domain.StatusNeedsHuman, Failure: domain.FailureUnknown, Gate: domain.GateUnknown}, err
	}
	if pauseID == "" {
		return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
	}
	pollCtx, cancel := context.WithTimeout(ctx, e.stateTimeout)
	pause, perr := e.st.PollPause(pollCtx, pauseID)
	cancel()
	if perr != nil || pause.RunID != run.RunID ||
		pause.Status != domain.PauseResumedByOwner {
		e.logger.Warn("engine resume pause check failed",
			"run_id", run.RunID, "pause_id", pauseID, "error", perr)
		return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
	}
	switch run.RunKind {
	case domain.RunKindBook:
		switch input.Phase {
		case ResumePhaseBeforeBook:
			verify, failure, gate, verr := s.verifyWithGrace(s.target.SlotID, bookedAccept(s.target.SlotID))
			if verr == nil && failure == domain.FailureNone && bookedAccept(s.target.SlotID)(verify) {
				return s.finishBooked(verify)
			}
			if verify.Verified && verify.ObservedSlotID != s.target.SlotID {
				// A different slot is held: booking the target would
				// double-book the account. Human decides.
				res, herr := s.pauseHuman(domain.FailureUnknown, gate)
				res.Verify = &verify
				return res, herr
			}
			if verr != nil || failure != domain.FailureNone {
				res, herr := s.pauseHuman(domain.FailureUnknown, gate)
				res.Verify = &verify
				return res, herr
			}
			// Nothing held and verify is clean: re-run the book phase.
			return s.bookPhase(func(failure domain.FailureKind, gate domain.GateKind) (RunResult, error) {
				return s.failRun(failure, gate)
			})
		case ResumePhaseOnceUnproven, ResumePhaseUnknown:
			return s.verifyOnceUnprovenOrHuman()
		default:
			return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
		}
	case domain.RunKindChange:
		return s.resumeChange(input, false)
	case domain.RunKindVerifyOnly:
		return s.executeVerifyOnly()
	default:
		return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
	}
}

// verifyOnceUnprovenOrHuman is the resume exit for a once step
// whose outcome is unproven (or whose phase is unknown): VERIFY
// grace detached from run cancellation, booked if proven, human
// otherwise. No prepare, no re-dispatch.
func (s *saga) verifyOnceUnprovenOrHuman() (RunResult, error) {
	s.onceDispatched = true
	s.onceUnresolved = true
	return s.verifyOrHuman()
}

// RecoverUnconfirmedOnce resolves a journaled once step whose
// outcome was never confirmed (crash/partition after dispatch):
// VERIFY grace read-back, booked if proven, human otherwise. It
// never re-dispatches the step. The lease must still own the run;
// resolving another run's orphan is ExecuteVerifyOnly's job.
func (e *Engine) RecoverUnconfirmedOnce(ctx context.Context, lease state.LeaseGrant, unconfirmed state.UnconfirmedOnce, exec StepExecutor) (RunResult, error) {
	target := domain.Slot{SlotID: unconfirmed.Params.TargetSlotID, Reservable: true}
	watch := state.WatchRecord{Spec: domain.WatchSpec{
		WatchID: unconfirmed.WatchID, Provider: "unknown", AccountID: "unknown",
	}}
	// Recover the real watch spec from sync when available; the
	// placeholder only carries IDs VerifyReadBack needs.
	s, err := e.newSaga(ctx, lease, watch, domain.RunKindBook, target, exec, nil)
	if err != nil {
		return RunResult{RunID: unconfirmed.RunID, Status: domain.StatusNeedsHuman, Failure: domain.FailureUnknown, Gate: domain.GateUnknown}, err
	}
	if lease.ActiveRun != unconfirmed.RunID || unconfirmed.RunID == "" ||
		target.SlotID == "" {
		return RunResult{RunID: unconfirmed.RunID, Status: domain.StatusNeedsHuman, Failure: domain.FailureUnknown, Gate: domain.GateUnknown},
			fmt.Errorf("%w: unconfirmed once does not match lease run", ErrInvalidSaga)
	}
	if snap, _ := s.syncSnapshot(); true {
		for _, w := range snap.Watches {
			if w.Spec.WatchID == unconfirmed.WatchID {
				s.watch = w
				break
			}
		}
	}
	s.onceDispatched = true
	s.onceUnresolved = true
	return s.verifyOrHuman()
}

// verifyOrHuman is the shared once-resolution exit: VERIFY grace,
// booked if the target is proven held, human otherwise. Used by
// recovery and by change/approval resumes that cannot safely
// dispatch further mutating steps.
func (s *saga) verifyOrHuman() (RunResult, error) {
	verify, failure, gate, verr := s.verifyWithGrace(s.target.SlotID, bookedAccept(s.target.SlotID))
	if verr == nil && failure == domain.FailureNone && bookedAccept(s.target.SlotID)(verify) {
		return s.finishBooked(verify)
	}
	res, err := s.pauseHuman(domain.FailureAmbiguousSubmit, gate)
	res.Verify = &verify
	return res, err
}

// resumeSaga builds a saga for a resumed run, recovering the watch
// spec from the sync snapshot (RunRecord carries IDs, not the
// spec) and offsetting step seqs so resumed steps never collide
// with pre-suspension step records. The caller's ResumeInput
// target/held slots, when their IDs match the run record, supply
// the zone/EventKey/starts the record lacks.
func (e *Engine) resumeSaga(ctx context.Context, lease state.LeaseGrant, run state.RunRecord, input ResumeInput, exec StepExecutor, tools agent.ToolProxy) (*saga, error) {
	if run.RunID == "" || lease.ActiveRun != run.RunID {
		return nil, fmt.Errorf("%w: resume lease does not own run", ErrInvalidSaga)
	}
	if run.TargetSlotID == "" {
		return nil, fmt.Errorf("%w: resume run has no target slot", ErrInvalidSaga)
	}
	watch := state.WatchRecord{Spec: domain.WatchSpec{
		WatchID: run.WatchID, Provider: run.Provider, AccountID: run.AccountID,
		FloorAt: run.FloorAt, Mode: domain.PolicyModeAsk,
	}}
	target := domain.Slot{
		SlotID: run.TargetSlotID, StartsAt: run.TargetStartsAt, Reservable: true,
	}
	if input.Target.SlotID == run.TargetSlotID {
		target = input.Target
	}
	s, err := e.newSaga(ctx, lease, watch, run.RunKind, target, exec, tools)
	if err != nil {
		return nil, err
	}
	s.run = run
	if input.CaptchaAttemptsUsed > 0 {
		s.captchaAttemptsUsed = input.CaptchaAttemptsUsed
	}
	s.seqBase = input.NextSeq
	if s.seqBase <= 0 {
		s.seqBase = 100
	}
	s.nextSeq = s.seqBase
	s.held = domain.Slot{SlotID: run.HeldIDBefore}
	if input.Held.SlotID != "" && input.Held.SlotID == run.HeldIDBefore {
		s.held = input.Held
	}
	s.watchSynced = false
	if snap, _ := s.syncSnapshot(); true {
		for _, w := range snap.Watches {
			if w.Spec.WatchID == run.WatchID {
				s.watch = w
				s.watchSynced = true
				break
			}
		}
	}
	return s, nil
}
