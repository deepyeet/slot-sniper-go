package execnode

// Takeover handoff, pause-status polling, and metrics push
// (PLAN.md Rev 7, T5.3c, B16/N10/N11/R3-11/R3-12).
//
// Takeover: a run that pauses needs_human on a takeover-capable
// executor (coordinator policy SelfEnableTakeover AND local
// EnableTakeoverUI) hands the account session to a dedicated
// headful takeover browser: save the per-account session (0600
// atomic via driver.SessionStore), close the automated browser,
// spawn Options{TakeoverMode: true} — no --host-resolver-rules,
// no Fetch.enable (cdp.Launch enforces both in takeover mode).
// Headless executors refuse takeover-gated work outright: a
// RequiresTakeover watch is never promoted, and a needs_human
// resume is never claimed, when either capability flag is off.
//
// Pause polling: ResumableRuns from sync are consumed by
// PollResumableOnce (Run loops it). The pause/approval IDs and
// resume phase inputs are not in the sync snapshot, so the node
// remembers them from the RunResult of every saga it ran
// (suspendedRun registry). A resumable run this process did not
// suspend (e.g. after a restart) cannot name its pause/approval
// and is skipped, never claimed blind — claiming would consume
// the approval / verify the pause and then strand the engine
// without the ID it re-polls. That restart gap is a coordinator
// snapshot limitation, recorded here rather than papered over.
//
// Metrics: PushMetricsOnce (Run loops it every 15s) sends the
// delta since the last successful push to POST /v1/exec/metrics
// as a fixed-cardinality obs.ExecutorMetricsBatch. Deltas are
// computed from the local obs.Metrics snapshot totals (polls
// recorded by this node, tier escalations by engine, agent cost
// by agent.Manager), so every executor-recorded series travels
// exactly once per successful push; a failed push advances no
// watermark and the next push re-sends the full delta.
// human_wait_seconds is coordinator-owned and has no batch
// field, so it can never be reported by an executor.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
	"slot-sniper/internal/driver/cdp"
	"slot-sniper/internal/engine"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/state"
)

// MetricsPusher is POST /v1/exec/metrics. *rpc.Client satisfies
// it in production.
type MetricsPusher interface {
	ExecMetrics(ctx context.Context, batch obs.ExecutorMetricsBatch) error
}

// TakeoverBrowser is a spawned dedicated takeover browser.
// *cdp.Browser satisfies it.
type TakeoverBrowser interface {
	Close() error
	SaveSession(ctx context.Context, provider, accountID, taskID string) error
}

var _ TakeoverBrowser = (*cdp.Browser)(nil)

// TakeoverHooks is the browser side of the handoff. Production
// wiring may leave it nil when SessionStore is set: the node
// then saves via the automated Browser when it supports
// SaveSession (otherwise ensures an empty 0600 snapshot exists),
// closes it when it supports Close, and spawns the takeover
// browser via cdp.Launch with cfg.BrowserBin. Tests inject fakes.
type TakeoverHooks interface {
	SaveSession(ctx context.Context, provider, accountID, taskID string) error
	CloseAutomated(ctx context.Context) error
	SpawnTakeover(ctx context.Context, profileDir string) (TakeoverBrowser, error)
}

// ErrTakeoverRefused is returned when takeover-gated work is
// presented to a headless executor.
var ErrTakeoverRefused = errors.New("execnode: takeover refused on headless executor")

// takeoverCapable reports whether this executor may take over a
// human pause under snapshot snap: coordinator policy and local
// display capability must both allow it (N11). Before the first
// sync snap is the zero snapshot and capability is false.
func (n *Node) takeoverCapable(snap state.ExecSyncSnapshot) bool {
	return snap.SelfEnableTakeover && n.cfg.EnableTakeoverUI
}

// suspendedRun is everything resume needs that sync does not
// carry: pause/approval IDs, the observation and slot pair the
// saga was promoted with, changer/permit IDs, and the takeover
// browser handle while a human holds the session.
type suspendedRun struct {
	runID      string
	watch      state.WatchRecord
	kind       domain.RunKind
	obsID      string
	target     domain.Slot
	held       domain.Slot
	pauseID    string
	approvalID string
	changerID  string
	permitID   string
	nextSeq    int
	status     domain.RunStatus
	failure    domain.FailureKind
	gate       domain.GateKind
	takeover   TakeoverBrowser
}

// recordSuspended remembers (or updates) a saga outcome that may
// later resume. Terminal outcomes clean up instead (see
// finishRun). A result with no run ID or a non-suspended status
// is not recorded.
func (n *Node) recordSuspended(watch state.WatchRecord, kind domain.RunKind, obsID string, target, held domain.Slot, result engine.RunResult) {
	if result.RunID == "" {
		return
	}
	if result.Status != domain.StatusNeedsHuman &&
		result.Status != domain.StatusAwaitingApproval {
		return
	}
	n.runsMu.Lock()
	defer n.runsMu.Unlock()
	if n.runs == nil {
		n.runs = map[string]*suspendedRun{}
	}
	entry, ok := n.runs[result.RunID]
	if !ok {
		entry = &suspendedRun{runID: result.RunID}
		n.runs[result.RunID] = entry
	}
	entry.watch = watch
	entry.kind = kind
	if obsID != "" {
		entry.obsID = obsID
	}
	if target.SlotID != "" {
		entry.target = target
	}
	if held.SlotID != "" {
		entry.held = held
	}
	if result.PauseID != "" {
		entry.pauseID = result.PauseID
	}
	if result.ApprovalID != "" {
		entry.approvalID = result.ApprovalID
	}
	if result.ChangerLeaseID != "" {
		entry.changerID = result.ChangerLeaseID
	}
	if result.PermitID != "" {
		entry.permitID = result.PermitID
	}
	if result.NextSeq > 0 {
		entry.nextSeq = result.NextSeq
	}
	entry.status = result.Status
	entry.failure = result.Failure
	entry.gate = result.Gate
}

// finishRun is the post-saga bookkeeping shared by promote and
// resume paths: suspended outcomes are recorded (and handed to
// a takeover browser when needs_human on a capable executor);
// retention-terminal outcomes save the human session back, close
// the takeover browser, clean the task profile, and drop the
// registry entry. Non-terminal, non-suspended outcomes (e.g.
// change_slot_lost_needs_human, partial_effects_blocked) keep
// their registry entry and profile: a human still owns them.
func (n *Node) finishRun(ctx context.Context, snap state.ExecSyncSnapshot, watch state.WatchRecord, kind domain.RunKind, obsID string, target, held domain.Slot, result engine.RunResult) {
	n.logResult(watch, result)
	if result.Status == domain.StatusNeedsHuman ||
		result.Status == domain.StatusAwaitingApproval {
		n.recordSuspended(watch, kind, obsID, target, held, result)
		if result.Status == domain.StatusNeedsHuman {
			if err := n.handoffTakeover(ctx, snap, result.RunID); err != nil {
				// The pause is open regardless; a failed
				// handoff must not fail the saga step or
				// lose the pause. It is loud in the log.
				n.logger.Warn("execnode: takeover handoff failed",
					"run_id", result.RunID, "watch_id", watch.Spec.WatchID, "err", err)
			}
		}
	} else if result.Status.IsTerminalForRetention() {
		n.cleanupRun(ctx, result.RunID)
	}
}

// handoffTakeover performs the N10 handoff for one needs_human
// run. Headless executors refuse (ErrTakeoverRefused) without
// touching any browser; the pause itself remains resumable by
// token through a capable executor. A run already holding a
// takeover browser is left alone.
func (n *Node) handoffTakeover(ctx context.Context, snap state.ExecSyncSnapshot, runID string) error {
	if !n.takeoverCapable(snap) {
		return fmt.Errorf("%w: run %s", ErrTakeoverRefused, runID)
	}
	n.runsMu.Lock()
	entry, ok := n.runs[runID]
	if !ok || entry.takeover != nil {
		n.runsMu.Unlock()
		if !ok {
			return fmt.Errorf("execnode: takeover for unrecorded run %s", runID)
		}
		return nil
	}
	providerName, accountID := entry.watch.Spec.Provider, entry.watch.Spec.AccountID
	n.runsMu.Unlock()
	if n.sessionStore == nil && n.takeoverHooks == nil {
		return fmt.Errorf("execnode: takeover capable but no session store/hooks wired for run %s", runID)
	}
	taskID := runID
	hooks := n.hooks()
	// Save before close: if the session cannot be persisted the
	// automated browser stays up rather than stranding the login.
	if err := hooks.SaveSession(ctx, providerName, accountID, taskID); err != nil {
		return fmt.Errorf("execnode: save session for takeover: %w", err)
	}
	if err := hooks.CloseAutomated(ctx); err != nil {
		return fmt.Errorf("execnode: close automated browser for takeover: %w", err)
	}
	profileDir := ""
	if n.sessionStore != nil {
		dir, err := n.sessionStore.NewProfileDir(providerName, accountID, taskID)
		if err != nil {
			return fmt.Errorf("execnode: takeover profile dir: %w", err)
		}
		profileDir = dir
	}
	browser, err := hooks.SpawnTakeover(ctx, profileDir)
	if err != nil {
		return fmt.Errorf("execnode: spawn takeover browser: %w", err)
	}
	n.runsMu.Lock()
	if entry, ok := n.runs[runID]; ok {
		entry.takeover = browser
		n.runsMu.Unlock()
		return nil
	}
	n.runsMu.Unlock()
	// Run finished while spawning; do not leak the browser.
	_ = browser.Close()
	return nil
}

// hooks returns the injected TakeoverHooks or the default
// production hooks over the node's browser/session store.
func (n *Node) hooks() TakeoverHooks {
	if n.takeoverHooks != nil {
		return n.takeoverHooks
	}
	return defaultTakeoverHooks{node: n}
}

type defaultTakeoverHooks struct{ node *Node }

func (h defaultTakeoverHooks) SaveSession(ctx context.Context, providerName, accountID, taskID string) error {
	if saver, ok := h.node.browser.(interface {
		SaveSession(ctx context.Context, provider, accountID, taskID string) error
	}); ok && h.node.browser != nil {
		return saver.SaveSession(ctx, providerName, accountID, taskID)
	}
	if h.node.sessionStore == nil {
		return errors.New("execnode: no automated browser or session store to save session from")
	}
	// No automated browser wired (prep assembly): ensure a 0600
	// snapshot artifact exists for the handoff without clobbering
	// a real saved session.
	if _, err := h.node.sessionStore.Load(providerName, accountID, taskID); err == nil {
		return nil
	}
	return h.node.sessionStore.SaveAtomic(providerName, accountID, taskID,
		driver.SessionSnapshot{UpdatedAt: h.node.clk.Now()})
}

func (h defaultTakeoverHooks) CloseAutomated(ctx context.Context) error {
	if closer, ok := h.node.browser.(interface{ Close() error }); ok && h.node.browser != nil {
		return closer.Close()
	}
	return nil
}

func (h defaultTakeoverHooks) SpawnTakeover(ctx context.Context, profileDir string) (TakeoverBrowser, error) {
	if profileDir == "" {
		return nil, errors.New("execnode: takeover spawn needs a session-store profile dir")
	}
	// TakeoverMode: no --host-resolver-rules, no Fetch.enable,
	// headful (Headless false), gate nil — the human's browser.
	return cdp.Launch(ctx, cdp.Options{
		BrowserBin:   h.node.cfg.BrowserBin,
		ProfileDir:   profileDir,
		TakeoverMode: true,
	}, nil, h.node.sessionStore, h.node.logger)
}

// cleanupRun closes any takeover browser (saving the human's
// session first), removes the task profile/session, and drops
// the registry entry. Best-effort and idempotent.
func (n *Node) cleanupRun(ctx context.Context, runID string) {
	if runID == "" {
		return
	}
	n.runsMu.Lock()
	entry, ok := n.runs[runID]
	if ok {
		delete(n.runs, runID)
	}
	n.runsMu.Unlock()
	if !ok {
		return
	}
	if entry.takeover != nil {
		saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		if err := entry.takeover.SaveSession(saveCtx, entry.watch.Spec.Provider,
			entry.watch.Spec.AccountID, runID); err != nil {
			n.logger.Warn("execnode: save takeover session on cleanup",
				"run_id", runID, "err", err)
		}
		cancel()
		if err := entry.takeover.Close(); err != nil {
			n.logger.Warn("execnode: close takeover browser", "run_id", runID, "err", err)
		}
	}
	if n.sessionStore != nil {
		if err := n.sessionStore.CleanupTask(entry.watch.Spec.Provider,
			entry.watch.Spec.AccountID, runID); err != nil {
			n.logger.Warn("execnode: cleanup task profile", "run_id", runID, "err", err)
		}
	}
}

// resumePhase derives the engine resume phase from what this
// process recorded. Anything unproven is ResumePhaseUnknown
// (verify-or-human only): phase is never guessed into a
// dispatching phase.
func resumePhase(entry *suspendedRun) engine.ResumePhase {
	if entry.failure == domain.FailureAmbiguousSubmit {
		return engine.ResumePhaseOnceUnproven
	}
	switch entry.kind {
	case domain.RunKindBook:
		if entry.status == domain.StatusAwaitingApproval {
			return engine.ResumePhaseBeforeBook
		}
		// A structured gate pause verifies first on resume
		// (ResumeAfterPause BeforeBook is verify-then-book),
		// so a gate outcome is safe to resume as BeforeBook.
		if entry.gate != domain.GateNone && entry.gate != domain.GateUnknown {
			return engine.ResumePhaseBeforeBook
		}
		return engine.ResumePhaseUnknown
	case domain.RunKindChange:
		if entry.status == domain.StatusAwaitingApproval {
			return engine.ResumePhaseBeforePrepare
		}
		if entry.changerID != "" && entry.permitID != "" &&
			(entry.failure == domain.FailurePolicyBlocked ||
				entry.failure == domain.FailureDeadlineExceeded) {
			// Pre-delete pause with changer held and permit
			// unburned (engine change resume contract).
			return engine.ResumePhasePreparedDeletePending
		}
		if entry.changerID == "" && entry.gate != domain.GateNone &&
			entry.gate != domain.GateUnknown {
			return engine.ResumePhaseBeforePrepare
		}
		return engine.ResumePhaseUnknown
	case domain.RunKindVerifyOnly:
		return engine.ResumePhaseUnknown
	default:
		return engine.ResumePhaseUnknown
	}
}

// PollResumableOnce syncs once and consumes ResumableRuns:
// needs_human runs whose pause is resumed_by_owner and
// awaiting_approval runs whose approval is approved are claimed
// (ClaimResumeLease) and resumed through the engine
// (ResumeAfterPause / ResumeAfterApproval, which verify by
// read-back before any dispatch). Runs not yet resumed, runs
// this process did not suspend, and takeover-gated runs on a
// headless executor are skipped without claiming. At most one
// resume runs at a time (saga semaphore); a busy saga defers
// the rest to the next poll rather than queueing stale work.
func (n *Node) PollResumableOnce(ctx context.Context) error {
	snap, err := n.syncSnapshot(ctx)
	if err != nil {
		return err
	}
	if len(snap.ResumableRuns) == 0 {
		return nil
	}
	watches := make(map[string]state.WatchRecord, len(snap.Watches))
	for _, w := range snap.Watches {
		watches[w.Spec.WatchID] = w
	}
	runs := append([]state.RunRecord(nil), snap.ResumableRuns...)
	sort.Slice(runs, func(i, j int) bool { return runs[i].RunID < runs[j].RunID })
	for _, run := range runs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := n.resumeOne(ctx, snap, watches, run); err != nil {
			n.logger.Warn("execnode: resume poll", "run_id", run.RunID,
				"watch_id", run.WatchID, "err", err)
		}
	}
	return nil
}

func (n *Node) resumeOne(ctx context.Context, snap state.ExecSyncSnapshot, watches map[string]state.WatchRecord, run state.RunRecord) error {
	n.runsMu.Lock()
	entry, ok := n.runs[run.RunID]
	var entryCopy suspendedRun
	if ok {
		entryCopy = *entry
	}
	n.runsMu.Unlock()
	if !ok {
		n.logger.Warn("execnode: resumable run not suspended by this process; "+
			"pause/approval ID unknown, not claiming", "run_id", run.RunID)
		return nil
	}
	watch, ok := watches[run.WatchID]
	if !ok {
		watch = entryCopy.watch
	}
	prov, ok := n.providers[watch.Spec.Provider]
	if !ok {
		return fmt.Errorf("execnode: no provider %q for resumable run %s", watch.Spec.Provider, run.RunID)
	}
	switch run.Status {
	case domain.StatusNeedsHuman:
		if !n.takeoverCapable(snap) {
			return fmt.Errorf("%w: run %s", ErrTakeoverRefused, run.RunID)
		}
		if entryCopy.pauseID == "" {
			return fmt.Errorf("execnode: needs_human run %s has no recorded pause ID", run.RunID)
		}
		pause, err := n.state.PollPause(ctx, entryCopy.pauseID)
		if err != nil {
			return fmt.Errorf("execnode: poll pause %s: %w", entryCopy.pauseID, err)
		}
		if pause.RunID != run.RunID || pause.Status != domain.PauseResumedByOwner {
			return nil // human has not resumed yet; keep polling
		}
	case domain.StatusAwaitingApproval:
		if entryCopy.approvalID == "" {
			return fmt.Errorf("execnode: awaiting_approval run %s has no recorded approval ID", run.RunID)
		}
		approval, err := n.state.PollApproval(ctx, entryCopy.approvalID)
		if err != nil {
			return fmt.Errorf("execnode: poll approval %s: %w", entryCopy.approvalID, err)
		}
		if approval.RunID != run.RunID || approval.Status != domain.ApprovalApproved {
			return nil
		}
	default:
		return fmt.Errorf("execnode: resumable run %s has unrecognized status %q; not claiming",
			run.RunID, string(run.Status))
	}
	if !n.planner.MarkInFlight(run.WatchID) {
		return nil // a worker owns this watch right now
	}
	defer n.planner.ClearInFlight(run.WatchID)
	if !n.acquireSaga(ctx) {
		return nil
	}
	defer func() { <-n.sagaSem }()

	monoSend := n.mono.NowMono()
	lease, err := n.state.ClaimResumeLease(ctx, run.WatchID, run.RunID)
	if err != nil {
		return fmt.Errorf("execnode: claim resume lease %s: %w", run.RunID, err)
	}
	leaseCtx, err := n.tracker.Track(ctx, lease, monoSend)
	if err != nil {
		n.completeFailedAfterTrack(ctx, lease, run.RunID, err)
		return err
	}
	defer n.tracker.Release(run.WatchID)

	input := engine.ResumeInput{
		Phase:          resumePhase(&entryCopy),
		ObsID:          entryCopy.obsID,
		Held:           entryCopy.held,
		Target:         entryCopy.target,
		NextSeq:        entryCopy.nextSeq,
		ChangerLeaseID: entryCopy.changerID,
		PermitID:       entryCopy.permitID,
	}
	exec := n.stepExecutorFor(prov, watch, lease, run.RunID)
	var result engine.RunResult
	if run.Status == domain.StatusNeedsHuman {
		result, err = n.engine.ResumeAfterPause(leaseCtx, lease, run,
			entryCopy.pauseID, input, exec, n.toolProxy(prov, watch))
	} else {
		result, err = n.engine.ResumeAfterApproval(leaseCtx, lease, run,
			entryCopy.approvalID, input, exec, n.toolProxy(prov, watch))
	}
	if result.RunID == "" {
		result.RunID = run.RunID
	}
	n.finishRun(ctx, snap, watch, run.RunKind, entryCopy.obsID,
		entryCopy.target, entryCopy.held, result)
	return err
}

// --- metrics push ---

// metricsTotals is the parsed local snapshot subset that travels
// in an executor batch. human_wait_seconds is deliberately not
// parsed: it is coordinator-owned (B16).
type metricsTotals struct {
	polls map[string]int64 // provider\x00verdict
	tiers map[string]int64 // from\x00to
	costs map[string]int64 // provider
}

func (n *Node) currentMetricsTotals() (metricsTotals, error) {
	totals := metricsTotals{
		polls: map[string]int64{}, tiers: map[string]int64{}, costs: map[string]int64{},
	}
	if n.metrics == nil {
		return totals, nil
	}
	raw, err := n.metrics.SnapshotJSON()
	if err != nil {
		return totals, fmt.Errorf("execnode: metrics snapshot: %w", err)
	}
	var snap struct {
		PollTotal []struct {
			Provider string `json:"provider"`
			Verdict  string `json:"verdict"`
			Count    int64  `json:"count"`
		} `json:"poll_total"`
		TierEscalationsTotal []struct {
			From  string `json:"from"`
			To    string `json:"to"`
			Count int64  `json:"count"`
		} `json:"tier_escalations_total"`
		AgentCostMicrosTotal []struct {
			Provider string `json:"provider"`
			Micros   int64  `json:"micros"`
		} `json:"agent_cost_micros_total"`
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		return totals, fmt.Errorf("execnode: decode metrics snapshot: %w", err)
	}
	for _, s := range snap.PollTotal {
		totals.polls[s.Provider+"\x00"+s.Verdict] = s.Count
	}
	for _, s := range snap.TierEscalationsTotal {
		totals.tiers[s.From+"\x00"+s.To] = s.Count
	}
	for _, s := range snap.AgentCostMicrosTotal {
		totals.costs[s.Provider] = s.Micros
	}
	return totals, nil
}

func deltaBatch(prev, cur metricsTotals) obs.ExecutorMetricsBatch {
	var batch obs.ExecutorMetricsBatch
	delta := func(before, now int64) int64 {
		if now < before {
			return now // registry reset; report current total
		}
		return now - before
	}
	for key, now := range cur.polls {
		if d := delta(prev.polls[key], now); d > 0 {
			providerName, verdict := splitMetricKey(key)
			batch.Polls = append(batch.Polls, obs.ExecutorPollDelta{
				Provider: providerName, Verdict: domain.ObserveVerdict(verdict), Count: d,
			})
		}
	}
	for key, now := range cur.tiers {
		if d := delta(prev.tiers[key], now); d > 0 {
			from, to := splitMetricKey(key)
			batch.TierEscalations = append(batch.TierEscalations, obs.ExecutorTierDelta{
				From: domain.Tier(from), To: domain.Tier(to), Count: d,
			})
		}
	}
	for providerName, now := range cur.costs {
		if d := delta(prev.costs[providerName], now); d > 0 {
			batch.AgentCosts = append(batch.AgentCosts, obs.ExecutorCostDelta{
				Provider: providerName, Micros: d,
			})
		}
	}
	sort.Slice(batch.Polls, func(i, j int) bool {
		if batch.Polls[i].Provider != batch.Polls[j].Provider {
			return batch.Polls[i].Provider < batch.Polls[j].Provider
		}
		return batch.Polls[i].Verdict < batch.Polls[j].Verdict
	})
	sort.Slice(batch.TierEscalations, func(i, j int) bool {
		if batch.TierEscalations[i].From != batch.TierEscalations[j].From {
			return batch.TierEscalations[i].From < batch.TierEscalations[j].From
		}
		return batch.TierEscalations[i].To < batch.TierEscalations[j].To
	})
	sort.Slice(batch.AgentCosts, func(i, j int) bool {
		return batch.AgentCosts[i].Provider < batch.AgentCosts[j].Provider
	})
	return batch
}

func splitMetricKey(key string) (string, string) {
	for i := 0; i < len(key); i++ {
		if key[i] == 0 {
			return key[:i], key[i+1:]
		}
	}
	return key, ""
}

// PushMetricsOnce sends one fixed-cardinality delta batch to
// POST /v1/exec/metrics. No pusher wired is a no-op (nil), not
// an error: metrics must never wedge the daemon. The watermark
// advances only on success.
func (n *Node) PushMetricsOnce(ctx context.Context) error {
	if n.metricsPusher == nil {
		return nil
	}
	n.metricsMu.Lock()
	defer n.metricsMu.Unlock()
	cur, err := n.currentMetricsTotals()
	if err != nil {
		return err
	}
	batch := deltaBatch(n.metricsLast, cur)
	if err := n.metricsPusher.ExecMetrics(ctx, batch); err != nil {
		return fmt.Errorf("execnode: push metrics: %w", err)
	}
	n.metricsLast = cur
	return nil
}

// metricsLoop pushes every metricsInterval (15s PLAN default)
// until ctx ends. Push failures log and retry next tick with
// the full accumulated delta.
func (n *Node) metricsLoop(ctx context.Context) {
	interval := n.metricsInterval
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := n.PushMetricsOnce(ctx); err != nil && ctx.Err() == nil {
				n.logger.Warn("execnode: metrics push failed", "err", err)
			}
		}
	}
}

// resumeLoop polls pause/approval status via sync at the sync
// interval until ctx ends.
func (n *Node) resumeLoop(ctx context.Context) {
	interval := n.resumeInterval
	if interval <= 0 {
		interval = time.Duration(n.cfg.SyncIntervalSeconds) * time.Second
	}
	if interval <= 0 {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := n.PollResumableOnce(ctx); err != nil && ctx.Err() == nil {
				n.logger.Warn("execnode: resumable poll failed", "err", err)
			}
		}
	}
}
