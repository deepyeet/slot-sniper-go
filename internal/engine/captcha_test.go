package engine

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"slot-sniper/internal/agent"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/state"
	"slot-sniper/internal/testutil/fakesite"
)

// Rev 8 captcha tests (docs/CAPTCHA.md §9). The fake harness
// is scripted out-of-band: it flips executor/fakesite state via
// test closures, never through the tool proxy and never with a
// credential in hand (review B8). These tests prove routing,
// journaling, budgets, and fail-closed behavior, not solvability.

// --- captcha test fakes ------------------------------------------------

type captchaGateError struct {
	failure domain.FailureKind
	gate    domain.GateKind
}

func (e captchaGateError) Error() string { return fmt.Sprintf("gate %s", e.gate) }
func (e captchaGateError) StructuredFailure() (domain.FailureKind, domain.GateKind) {
	return e.failure, e.gate
}

func captchaSnapshotErr() error {
	return captchaGateError{failure: domain.FailureGateTriggered, gate: domain.GateCaptcha}
}

// captchaState wraps fakeState with budget reserve/reconcile
// accounting the captcha assertions need.
type captchaState struct {
	*fakeState
	reserves     int
	reconciles   int
	reconcileErr error
	// intentHook/attemptHook run before the fake records the
	// intent/attempt; a non-nil return is the state call's error
	// (nothing recorded), nil records normally. Tests use them
	// to land a force-stop/fence inside the solve intent and
	// clear-record windows (code review B2).
	intentHook  func(state.StepIntentReq) error
	attemptHook func(state.StepAttemptReq) error
}

func newCaptchaState(watch state.WatchRecord) *captchaState {
	return &captchaState{fakeState: newFakeState(watch)}
}

func (f *captchaState) ReserveBudget(ctx context.Context, leaseID string, gen int64, runID string) (state.BudgetReservation, error) {
	f.reserves++
	return f.fakeState.ReserveBudget(ctx, leaseID, gen, runID)
}

func (f *captchaState) RecordStepIntent(ctx context.Context, req state.StepIntentReq) error {
	if f.intentHook != nil {
		if err := f.intentHook(req); err != nil {
			return err
		}
	}
	return f.fakeState.RecordStepIntent(ctx, req)
}

func (f *captchaState) RecordStepAttempt(ctx context.Context, req state.StepAttemptReq) error {
	if f.attemptHook != nil {
		if err := f.attemptHook(req); err != nil {
			return err
		}
	}
	return f.fakeState.RecordStepAttempt(ctx, req)
}

func (f *captchaState) ReconcileBudget(ctx context.Context, leaseID string, gen int64, entryID string, usage state.AgentUsageInput) error {
	f.reconciles++
	if f.reconcileErr != nil {
		return f.reconcileErr
	}
	return f.fakeState.ReconcileBudget(ctx, leaseID, gen, entryID, usage)
}

type captchaHarnessReply struct {
	res agent.AgentStepResult
	err error
}

type captchaHarness struct {
	replies  []captchaHarnessReply
	calls    int
	requests []agent.AgentStepRequest
	onCall   func(call int, req agent.AgentStepRequest)
}

func captchaDone() captchaHarnessReply {
	return captchaHarnessReply{res: agent.AgentStepResult{
		Outcome: domain.AgentOutcomeActionDone,
		Failure: domain.FailureNone, Gate: domain.GateNone,
		Usage: agent.Usage{InputTokens: 10, OutputTokens: 5, CostMicros: 100},
	}}
}

func captchaNeedHuman(gate domain.GateKind, failure domain.FailureKind) captchaHarnessReply {
	return captchaHarnessReply{res: agent.AgentStepResult{
		Outcome: domain.AgentOutcomeNeedHuman,
		Failure: failure, Gate: gate,
		Usage: agent.Usage{InputTokens: 10, OutputTokens: 5, CostMicros: 100},
	}}
}

func (h *captchaHarness) Execute(_ context.Context, req agent.AgentStepRequest, _ agent.ToolProxy) (agent.AgentStepResult, error) {
	h.calls++
	h.requests = append(h.requests, req)
	if h.onCall != nil {
		h.onCall(h.calls, req)
	}
	if len(h.replies) == 0 {
		return captchaDone().res, nil
	}
	r := h.replies[0]
	h.replies = h.replies[1:]
	return r.res, r.err
}

// captchaExec is a scripted StepExecutor whose snapshot is
// captcha-gated while gated is set. Tests and the fake harness
// flip gated/held/route out-of-band to script episodes.
type captchaExec struct {
	gated     bool
	held      []domain.HeldSummary
	route     string
	snapCalls int
	outcomes  map[string][]StepOutcome
	cached    []StepOutcome
	verify    []verifyReply

	dispatches []string
	onSnapshot func(call int, x *captchaExec)
	onDispatch func(step StepSpec, x *captchaExec)
}

func newCaptchaExec() *captchaExec {
	return &captchaExec{route: "state-0", outcomes: map[string][]StepOutcome{}}
}

func (x *captchaExec) Snapshot(context.Context) (domain.StateSnapshot, error) {
	x.snapCalls++
	if x.onSnapshot != nil {
		x.onSnapshot(x.snapCalls, x)
	}
	if x.gated {
		return domain.StateSnapshot{}, captchaSnapshotErr()
	}
	return domain.StateSnapshot{
		AccountID: "acct-1", RouteKey: x.route,
		Held: x.held, PendingCartIDs: []string{},
	}, nil
}

func (x *captchaExec) pop(key string) StepOutcome {
	q := x.outcomes[key]
	if len(q) == 0 {
		return okOutcome()
	}
	out := q[0]
	x.outcomes[key] = q[1:]
	return out
}

func (x *captchaExec) RunDeterministic(_ context.Context, step StepSpec, _ *domain.ConsumedPermit) (StepOutcome, error) {
	x.dispatches = append(x.dispatches, step.Key)
	if x.onDispatch != nil {
		x.onDispatch(step, x)
	}
	out := x.pop(step.Key)
	if out.OK && step.Key == StepBook {
		x.held = []domain.HeldSummary{
			{HeldID: "held-1", SlotID: step.Params.TargetSlotID, Status: "held"},
		}
	}
	if out.OK && step.Key == StepDeleteHeld {
		x.held = nil
	}
	return out, nil
}

func (x *captchaExec) RunCached(_ context.Context, step StepSpec, _ state.CacheEntry) (StepOutcome, error) {
	x.dispatches = append(x.dispatches, "cached:"+step.Key)
	if x.onDispatch != nil {
		x.onDispatch(step, x)
	}
	if len(x.cached) == 0 {
		return okOutcome(), nil
	}
	out := x.cached[0]
	x.cached = x.cached[1:]
	return out, nil
}

func (x *captchaExec) VerifyReadBack(_ context.Context, _, targetSlotID string) (state.VerifyResult, domain.FailureKind, error) {
	x.dispatches = append(x.dispatches, "verify:"+targetSlotID)
	if len(x.verify) == 0 {
		return state.VerifyResult{}, domain.FailureNone, nil
	}
	r := x.verify[0]
	x.verify = x.verify[1:]
	if r.failure == "" {
		r.failure = domain.FailureNone
	}
	return r.result, r.failure, r.err
}

func countCaptchaDispatch(x *captchaExec, key string) int {
	n := 0
	for _, d := range x.dispatches {
		if d == key {
			n++
		}
	}
	return n
}

func newCaptchaEngine(st *captchaState, h *captchaHarness, sleeps *[]time.Duration, opts ...Option) *Engine {
	return newCaptchaEngineMetrics(st, h, nil, sleeps, opts...)
}

func newCaptchaEngineMetrics(st *captchaState, h *captchaHarness, metrics *obs.Metrics, sleeps *[]time.Duration, opts ...Option) *Engine {
	var mgr *agent.Manager
	if h != nil {
		mgr = agent.NewManager(st, h, metrics, nil)
	}
	all := []Option{WithSleeper(func(_ context.Context, d time.Duration) error {
		if sleeps != nil {
			*sleeps = append(*sleeps, d)
		}
		return nil
	})}
	all = append(all, opts...)
	return New(st, mgr, domain.NewFakeClock(testFloor), metrics, nil, all...)
}

func solveIntents(st *captchaState) []state.StepIntentReq {
	var out []state.StepIntentReq
	for _, in := range st.intents {
		if in.StepKey == StepSolveCaptcha {
			out = append(out, in)
		}
	}
	return out
}

func solveAttempts(st *captchaState) []state.StepAttemptReq {
	seqs := map[int]bool{}
	for _, in := range solveIntents(st) {
		seqs[in.Seq] = true
	}
	var out []state.StepAttemptReq
	for _, att := range st.attempts {
		if seqs[att.Seq] {
			out = append(out, att)
		}
	}
	return out
}

func assertBackoff(t *testing.T, sleeps []time.Duration, want int) {
	t.Helper()
	if len(sleeps) != want {
		t.Fatalf("sleeps = %v, want %d captcha backoffs", sleeps, want)
	}
	for _, d := range sleeps {
		if d < 9*time.Second || d > captchaBackoff {
			t.Errorf("backoff = %s, want ~%s from last attempt end", d, captchaBackoff)
		}
	}
}

// captchaFakesiteExec adapts fakesiteExec with a structured
// snapshot gate error, as the real provider seam produces.
type captchaFakesiteExec struct{ *fakesiteExec }

func (x captchaFakesiteExec) Snapshot(ctx context.Context) (domain.StateSnapshot, error) {
	held, gate, err := x.reservations(ctx)
	if err != nil {
		return domain.StateSnapshot{}, err
	}
	if gate != domain.GateNone {
		return domain.StateSnapshot{}, captchaGateError{
			failure: domain.FailureGateTriggered, gate: gate,
		}
	}
	snap := domain.StateSnapshot{AccountID: "acct-1", RouteKey: "benefits"}
	for _, h := range held {
		snap.Held = append(snap.Held, domain.HeldSummary{
			HeldID: h.ReservationID, SlotID: h.SlotID, Status: "held",
		})
	}
	return snap, nil
}

// --- §9 test 1: initial heldGuard, fakesite ----------------------------

func TestCaptchaInitialHeldGuardClearsBooksFakesite(t *testing.T) {
	srv := fakesite.New(t)
	srv.SetSlots(fakesiteSlots())
	srv.SetFault(fakesite.FaultGateCaptcha)
	watch := testWatch(domain.PolicyModeAuto)
	st := newCaptchaState(watch)
	harness := &captchaHarness{onCall: func(int, agent.AgentStepRequest) {
		// Scripted out-of-band flip: no credential, no tool proxy.
		srv.SetFault(fakesite.FaultNone)
	}}
	metrics := obs.NewMetrics([]string{"weversejp"})
	eng := newCaptchaEngineMetrics(st, harness, metrics, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch,
		testTarget, captchaFakesiteExec{newFakesiteExec(srv)}, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked", res)
	}
	if n := countRequests(srv, http.MethodPost, fakesite.PathReserve); n != 1 {
		t.Errorf("reserve POSTs = %d, want exactly 1", n)
	}
	if harness.calls != 1 || st.reserves != 1 {
		t.Errorf("harness=%d budget reserves=%d, want 1/1", harness.calls, st.reserves)
	}
	intents := solveIntents(st)
	if len(intents) != 1 {
		t.Fatalf("solve intents = %+v, want 1", intents)
	}
	in := intents[0]
	if in.Seq != 3 || in.Tier != domain.TierAgentStep ||
		in.IdempotencyClass != domain.IdempotencyRead {
		t.Errorf("solve intent = %+v, want seq3/agent_step/read", in)
	}
	if in.PreFingerprint != captchaGateStateFingerprint() {
		t.Errorf("pre-fingerprint = %q, want defined gate-state hash (no snapshot obtainable)", in.PreFingerprint)
	}
	if in.Params.EndpointName != StepSolveCaptcha ||
		in.Params.TargetSlotID != testTarget.SlotID ||
		in.Params.SecretRef != "" || in.Params.HeldID != "" {
		t.Errorf("solve params = %+v, want endpoint+target, no secret ref, no held ID", in.Params)
	}
	if st.stepStatus[3] != "succeeded" {
		t.Errorf("solve step status = %q, want succeeded", st.stepStatus[2])
	}
	if res.CaptchaAttemptsUsed != 1 || res.NextSeq != 4 {
		t.Errorf("res attempts/nextSeq = %d/%d, want 1/4", res.CaptchaAttemptsUsed, res.NextSeq)
	}
	snapJSON, err := metrics.SnapshotJSON()
	if err != nil {
		t.Fatalf("SnapshotJSON: %v", err)
	}
	if !strings.Contains(string(snapJSON), `"captcha_episodes_total"`) ||
		!strings.Contains(string(snapJSON), `"result":"attempt"`) ||
		!strings.Contains(string(snapJSON), `"result":"cleared"`) {
		t.Errorf("metrics snapshot missing captcha counters: %s", snapJSON)
	}
}

// --- §9 test 2: post-prepare heldGuard ---------------------------------

func TestCaptchaPostPrepareHeldGuardClearsGuardReproofBooks(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newCaptchaState(watch)
	x := newCaptchaExec()
	x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
	// Gate appears after prepare, at the post-prepare heldGuard.
	x.onDispatch = func(step StepSpec, x *captchaExec) {
		if step.Key == StepPrepareBook {
			x.gated = true
		}
	}
	harness := &captchaHarness{onCall: func(int, agent.AgentStepRequest) { x.gated = false }}
	eng := newCaptchaEngine(st, harness, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked", res)
	}
	if harness.calls != 1 || countCaptchaDispatch(x, StepPrepareBook) != 1 ||
		countCaptchaDispatch(x, StepBook) != 1 {
		t.Errorf("harness=%d dispatches=%v, want 1 solve, one prepare, one book",
			harness.calls, x.dispatches)
	}
}

// --- §9 test 3: prepare gate + post-snapshot gate -----------------------

func TestCaptchaPrepareGatePostSnapshotGateSameTierRedispatch(t *testing.T) {
	for name, tc := range map[string]struct {
		moveRoute bool
		want      domain.RunStatus
		books     int
		prepares  int
	}{
		"fingerprint unchanged redispatches": {want: domain.StatusBooked, books: 1, prepares: 2},
		"fingerprint changed partial":        {moveRoute: true, want: domain.StatusPartialEffectsBlocked, books: 0, prepares: 1},
	} {
		t.Run(name, func(t *testing.T) {
			watch := testWatch(domain.PolicyModeAuto)
			st := newCaptchaState(watch)
			x := newCaptchaExec()
			x.outcomes[StepPrepareBook] = []StepOutcome{
				gateOutcome(domain.GateCaptcha), okOutcome(),
			}
			x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
			prepares := 0
			x.onDispatch = func(step StepSpec, x *captchaExec) {
				if step.Key == StepPrepareBook {
					prepares++
					if prepares == 1 {
						x.gated = true // post-failure snapshot gated too
					}
				}
			}
			harness := &captchaHarness{onCall: func(int, agent.AgentStepRequest) {
				x.gated = false
				if tc.moveRoute {
					x.route = "state-1"
				}
			}}
			eng := newCaptchaEngine(st, harness, nil)

			res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
			if err != nil {
				t.Fatalf("ExecuteBook: %v", err)
			}
			if res.Status != tc.want {
				t.Fatalf("res = %+v, want %s", res, tc.want)
			}
			if countCaptchaDispatch(x, StepPrepareBook) != tc.prepares ||
				countCaptchaDispatch(x, StepBook) != tc.books {
				t.Errorf("dispatches = %v, want %d prepare / %d book",
					x.dispatches, tc.prepares, tc.books)
			}
			if harness.calls != 1 {
				t.Errorf("harness calls = %d, want 1", harness.calls)
			}
		})
	}
}

// Cached prepare returning gate=captcha enters hook (iii) and
// re-dispatches as cache replay, never agent tier (Rev 8 §7/B6).
func TestCaptchaCacheTierGateSameTierReplay(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newCaptchaState(watch)
	st.cacheEntry = &state.CacheEntry{CacheID: "cache-1"}
	x := newCaptchaExec()
	x.outcomes[StepPrepareBook] = []StepOutcome{failOutcome(domain.FailureSiteChanged)}
	x.cached = []StepOutcome{gateOutcome(domain.GateCaptcha), okOutcome()}
	x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
	harness := &captchaHarness{}
	eng := newCaptchaEngine(st, harness, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked", res)
	}
	if countCaptchaDispatch(x, "cached:"+StepPrepareBook) != 2 ||
		countCaptchaDispatch(x, StepPrepareBook) != 1 ||
		countCaptchaDispatch(x, StepBook) != 1 {
		t.Errorf("dispatches = %v, want det prepare, two cache replays, one book", x.dispatches)
	}
	if harness.calls != 1 || len(solveIntents(st)) != 1 {
		t.Errorf("harness=%d solve intents=%d, want 1/1", harness.calls, len(solveIntents(st)))
	}
}

// --- §9 test 4: fails twice -> human ------------------------------------

func TestCaptchaFailsTwiceNeedsHumanNoReservePost(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newCaptchaState(watch)
	x := newCaptchaExec()
	x.gated = true
	harness := &captchaHarness{replies: []captchaHarnessReply{
		captchaNeedHuman(domain.GateCaptcha, domain.FailureGateTriggered),
		captchaNeedHuman(domain.GateCaptcha, domain.FailureGateTriggered),
	}}
	var sleeps []time.Duration
	eng := newCaptchaEngine(st, harness, &sleeps)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusNeedsHuman || res.Gate != domain.GateCaptcha {
		t.Fatalf("res = %+v, want needs_human/captcha", res)
	}
	if harness.calls != 2 || st.reserves != 2 {
		t.Errorf("harness=%d budget reserves=%d, want 2/2", harness.calls, st.reserves)
	}
	if countCaptchaDispatch(x, StepBook) != 0 || countCaptchaDispatch(x, StepPrepareBook) != 0 {
		t.Errorf("dispatches behind gate: %v, want no prepare/book (no reserve POST)", x.dispatches)
	}
	assertBackoff(t, sleeps, 1)
	for _, att := range solveAttempts(st) {
		if att.Failure != domain.FailureGateTriggered || att.Gate != domain.GateCaptcha {
			t.Errorf("solve attempt = %+v, want gate_triggered/captcha", att)
		}
		if st.stepStatus[att.Seq] != "failed" {
			t.Errorf("solve step %d status = %q, want failed", att.Seq, st.stepStatus[att.Seq])
		}
	}
}

// --- §9 test 5: run cap across episodes ---------------------------------

func TestCaptchaRunCapBindsAcrossEpisodesBackoff(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newCaptchaState(watch)
	x := newCaptchaExec()
	x.outcomes[StepPrepareBook] = []StepOutcome{
		gateOutcome(domain.GateCaptcha), okOutcome(),
	}
	prepares := 0
	x.onDispatch = func(step StepSpec, x *captchaExec) {
		if step.Key == StepPrepareBook {
			prepares++
			if prepares == 1 {
				x.gated = true
			}
		}
	}
	// Snapshots: 1 heldGuard, 2 ladder pre, 3 post (gated),
	// 4 clear read-back, 5 ladder pre re-dispatch, 6 heldGuard,
	// 7 pre-once (gate returns for a second episode).
	x.onSnapshot = func(call int, x *captchaExec) {
		if call == 7 {
			x.gated = true
		}
	}
	harness := &captchaHarness{
		replies: []captchaHarnessReply{
			captchaNeedHuman(domain.GateCaptcha, domain.FailureGateTriggered),
			captchaDone(),
			captchaNeedHuman(domain.GateCaptcha, domain.FailureGateTriggered),
		},
		onCall: func(call int, _ agent.AgentStepRequest) {
			if call == 2 {
				x.gated = false
			}
		},
	}
	var sleeps []time.Duration
	eng := newCaptchaEngine(st, harness, &sleeps)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	// Episode 1 spends 2 attempts (fail, clear); the pre-once
	// episode gets only the 1 remaining run-cap attempt, then
	// human — even though its episode cap is 2.
	if res.Status != domain.StatusNeedsHuman || res.Gate != domain.GateCaptcha {
		t.Fatalf("res = %+v, want needs_human/captcha after run cap", res)
	}
	if harness.calls != 3 || res.CaptchaAttemptsUsed != 3 {
		t.Errorf("harness=%d used=%d, want 3/3", harness.calls, res.CaptchaAttemptsUsed)
	}
	if countCaptchaDispatch(x, StepBook) != 0 {
		t.Errorf("book dispatched: %v", x.dispatches)
	}
	assertBackoff(t, sleeps, 2)
}

// --- §9 test 6: mid-once gate -------------------------------------------

func TestCaptchaMidOnceGateZeroAIAttempts(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newCaptchaState(watch)
	x := newCaptchaExec()
	x.outcomes[StepBook] = []StepOutcome{gateOutcome(domain.GateCaptcha)}
	harness := &captchaHarness{}
	eng := newCaptchaEngine(st, harness, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusNeedsHuman || res.Gate != domain.GateCaptcha {
		t.Fatalf("res = %+v, want needs_human/captcha", res)
	}
	if harness.calls != 0 || len(solveIntents(st)) != 0 || st.reserves != 0 {
		t.Errorf("AI attempted after once dispatch: harness=%d intents=%d reserves=%d",
			harness.calls, len(solveIntents(st)), st.reserves)
	}
	if countCaptchaDispatch(x, StepBook) != 1 {
		t.Errorf("book dispatches = %d, want exactly 1 (never re-dispatched)",
			countCaptchaDispatch(x, StepBook))
	}
}

// --- §9 test 7: agent flips held during pre-once episode -----------------

func TestCaptchaAgentFlipsHeldDuringPreOnceEpisode(t *testing.T) {
	for name, tc := range map[string]struct {
		heldSlot string
		want     domain.RunStatus
	}{
		"target held completes via verify": {heldSlot: testTarget.SlotID, want: domain.StatusBooked},
		"different held human":             {heldSlot: testHeld.SlotID, want: domain.StatusNeedsHuman},
	} {
		t.Run(name, func(t *testing.T) {
			watch := testWatch(domain.PolicyModeAuto)
			st := newCaptchaState(watch)
			x := newCaptchaExec()
			x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
			// Snapshots: 1 heldGuard, 2 ladder pre, 3 heldGuard,
			// 4 pre-once (gated), 5 clear read-back.
			x.onSnapshot = func(call int, x *captchaExec) {
				if call == 4 {
					x.gated = true
				}
			}
			harness := &captchaHarness{onCall: func(int, agent.AgentStepRequest) {
				x.gated = false
				x.held = []domain.HeldSummary{
					{HeldID: "held-1", SlotID: tc.heldSlot, Status: "held"},
				}
			}}
			eng := newCaptchaEngine(st, harness, nil)

			res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
			if err != nil {
				t.Fatalf("ExecuteBook: %v", err)
			}
			if res.Status != tc.want {
				t.Fatalf("res = %+v, want %s", res, tc.want)
			}
			if countCaptchaDispatch(x, StepBook) != 0 {
				t.Errorf("engine dispatched book after episode: %v, want zero", x.dispatches)
			}
			if harness.calls != 1 {
				t.Errorf("harness calls = %d, want 1", harness.calls)
			}
		})
	}
}

// --- §9 test 8: claim done but still gated -------------------------------

func TestCaptchaClaimDoneStillGatedRetryHuman(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newCaptchaState(watch)
	x := newCaptchaExec()
	x.gated = true
	harness := &captchaHarness{} // claims done, never clears the gate
	eng := newCaptchaEngine(st, harness, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusNeedsHuman || res.Gate != domain.GateCaptcha {
		t.Fatalf("res = %+v, want needs_human/captcha", res)
	}
	if harness.calls != 2 {
		t.Errorf("harness calls = %d, want 2 (failed attempt, retry, exhaustion)", harness.calls)
	}
	if len(x.dispatches) != 0 {
		t.Errorf("dispatches behind gate: %v", x.dispatches)
	}
	for _, att := range solveAttempts(st) {
		if att.Failure != domain.FailureGateTriggered || att.Gate != domain.GateCaptcha {
			t.Errorf("claim-but-gated attempt = %+v, want gate_triggered/captcha", att)
		}
	}
}

// --- §9 test 9: gate morph ------------------------------------------------

func TestCaptchaGateMorphOTPHumanImmediately(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newCaptchaState(watch)
	x := newCaptchaExec()
	x.gated = true
	harness := &captchaHarness{replies: []captchaHarnessReply{
		captchaNeedHuman(domain.GateOTP, domain.FailureGateTriggered),
	}}
	eng := newCaptchaEngine(st, harness, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusNeedsHuman || res.Gate != domain.GateOTP {
		t.Fatalf("res = %+v, want needs_human/otp", res)
	}
	if harness.calls != 1 {
		t.Errorf("harness calls = %d, want 1 (attempts stop on morph)", harness.calls)
	}
	atts := solveAttempts(st)
	if len(atts) != 1 || atts[0].Failure != domain.FailureGateTriggered ||
		atts[0].Gate != domain.GateOTP {
		t.Errorf("solve attempts = %+v, want one gate_triggered/otp", atts)
	}
}

// --- §9 test 10: human-first gates, agent tier, change saga -------------

func TestCaptchaOTPAndPaymentGateHumanZeroAI(t *testing.T) {
	for _, gate := range []domain.GateKind{domain.GateOTP, domain.GatePayment, domain.GateConsent, domain.GateAuth, domain.GateUnknown} {
		t.Run(gate.String(), func(t *testing.T) {
			watch := testWatch(domain.PolicyModeAuto)
			st := newCaptchaState(watch)
			x := newCaptchaExec()
			x.outcomes[StepPrepareBook] = []StepOutcome{gateOutcome(gate)}
			harness := &captchaHarness{}
			eng := newCaptchaEngine(st, harness, nil)

			res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
			if err != nil {
				t.Fatalf("ExecuteBook: %v", err)
			}
			if res.Status != domain.StatusNeedsHuman {
				t.Fatalf("res = %+v, want needs_human", res)
			}
			if harness.calls != 0 || len(solveIntents(st)) != 0 || st.reserves != 0 {
				t.Errorf("AI attempted on %s gate: harness=%d intents=%d reserves=%d",
					gate, harness.calls, len(solveIntents(st)), st.reserves)
			}
		})
	}
}

func TestCaptchaAgentTierGateHuman(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newCaptchaState(watch) // cache miss -> agent tier
	x := newCaptchaExec()
	x.outcomes[StepPrepareBook] = []StepOutcome{failOutcome(domain.FailureSiteChanged)}
	harness := &captchaHarness{replies: []captchaHarnessReply{
		captchaNeedHuman(domain.GateCaptcha, domain.FailureGateTriggered),
	}}
	eng := newCaptchaEngine(st, harness, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusNeedsHuman || res.Gate != domain.GateCaptcha {
		t.Fatalf("res = %+v, want needs_human/captcha", res)
	}
	// One harness call for the agent-tier prepare step itself;
	// zero solve attempts on top of it.
	if harness.calls != 1 || len(solveIntents(st)) != 0 {
		t.Errorf("harness=%d solve intents=%d, want 1/0", harness.calls, len(solveIntents(st)))
	}
	if len(harness.requests) == 1 && harness.requests[0].GoalCode != StepPrepareBook {
		t.Errorf("agent goal = %q, want prepare_book", harness.requests[0].GoalCode)
	}
}

func TestCaptchaChangeSagaZeroAIAttempts(t *testing.T) {
	assertZero := func(t *testing.T, st *captchaState, harness *captchaHarness) {
		t.Helper()
		if harness.calls != 0 || len(solveIntents(st)) != 0 || st.reserves != 0 {
			t.Errorf("AI attempted in change saga: harness=%d intents=%d reserves=%d",
				harness.calls, len(solveIntents(st)), st.reserves)
		}
	}

	t.Run("fresh execute change", func(t *testing.T) {
		watch := testWatch(domain.PolicyModeAuto)
		st := newCaptchaState(watch)
		x := newCaptchaExec()
		x.gated = true
		x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testHeld.SlotID, Status: "held"}}
		harness := &captchaHarness{}
		eng := newCaptchaEngine(st, harness, nil)
		res, _ := eng.ExecuteChange(context.Background(), testLease(), watch,
			"obs-1", testHeld, testTarget, x)
		if res.Status != domain.StatusNeedsHuman {
			t.Fatalf("res = %+v, want needs_human", res)
		}
		assertZero(t, st, harness)
	})

	for _, phase := range []ResumePhase{
		ResumePhaseBeforePrepare,
		ResumePhasePreparedDeletePending,
		ResumePhaseDeleteGoneBookPending,
	} {
		t.Run("resume "+phase.String()+" gated snapshot tools present", func(t *testing.T) {
			watch := testWatch(domain.PolicyModeAuto)
			st := newCaptchaState(watch)
			x := newCaptchaExec()
			x.gated = true
			harness := &captchaHarness{}
			eng := newCaptchaEngine(st, harness, nil)
			res, _ := eng.ResumeAfterPause(context.Background(), testLease(), changeRun(), "pause-1",
				ResumeInput{
					Phase: phase, ObsID: "obs-fresh",
					Held: testHeld, Target: testTarget,
					ChangerLeaseID: "changer-1", PermitID: "permit-1",
				}, x, fakeTools{})
			if res.Status != domain.StatusNeedsHuman {
				t.Fatalf("res = %+v, want needs_human", res)
			}
			assertZero(t, st, harness)
		})
	}

	t.Run("delete gone prepare gate tools present", func(t *testing.T) {
		watch := testWatch(domain.PolicyModeAuto)
		st := newCaptchaState(watch)
		x := newCaptchaExec()
		x.outcomes[StepPrepareBook] = []StepOutcome{gateOutcome(domain.GateCaptcha)}
		harness := &captchaHarness{}
		eng := newCaptchaEngine(st, harness, nil)
		res, _ := eng.ResumeAfterPause(context.Background(), testLease(), changeRun(), "pause-1",
			ResumeInput{
				Phase: ResumePhaseDeleteGoneBookPending,
				Held:  testHeld, Target: testTarget,
			}, x, fakeTools{})
		if res.Status != domain.StatusNeedsHuman || res.Gate != domain.GateCaptcha {
			t.Fatalf("res = %+v, want needs_human/captcha", res)
		}
		assertZero(t, st, harness)
		if countCaptchaDispatch(x, StepBook) != 0 {
			t.Errorf("book dispatched in change saga behind gate: %v", x.dispatches)
		}
	})
}

// --- §9 test 11: kill switch / unconfigured ------------------------------

func TestCaptchaKillSwitchAndUnconfiguredZeroIntents(t *testing.T) {
	for name, tc := range map[string]struct {
		opts       []Option
		nilHarness bool
		nilManager bool
	}{
		"episode zero":     {opts: []Option{WithCaptchaAttempts(0, 3)}},
		"run zero":         {opts: []Option{WithCaptchaAttempts(2, 0)}},
		"episode negative": {opts: []Option{WithCaptchaAttempts(-1, 3)}},
		"run negative":     {opts: []Option{WithCaptchaAttempts(2, -1)}},
		"nil harness":      {nilHarness: true},
		"nil manager":      {nilManager: true},
	} {
		t.Run(name, func(t *testing.T) {
			watch := testWatch(domain.PolicyModeAuto)
			st := newCaptchaState(watch)
			x := newCaptchaExec()
			x.gated = true
			harness := &captchaHarness{}
			var eng *Engine
			switch {
			case tc.nilManager:
				eng = New(st, nil, domain.NewFakeClock(testFloor), nil, nil,
					WithSleeper(func(context.Context, time.Duration) error { return nil }))
			case tc.nilHarness:
				eng = New(st, agent.NewManager(st, nil, nil, nil),
					domain.NewFakeClock(testFloor), nil, nil,
					WithSleeper(func(context.Context, time.Duration) error { return nil }))
			default:
				eng = newCaptchaEngine(st, harness, nil, tc.opts...)
			}
			res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
			if err != nil {
				t.Fatalf("ExecuteBook: %v", err)
			}
			if res.Status != domain.StatusNeedsHuman || res.Gate != domain.GateCaptcha {
				t.Fatalf("res = %+v, want needs_human/captcha (Rev 7 routing)", res)
			}
			if harness.calls != 0 || len(solveIntents(st)) != 0 || st.reserves != 0 {
				t.Errorf("phantom attempt: harness=%d intents=%d reserves=%d, want 0/0/0",
					harness.calls, len(solveIntents(st)), st.reserves)
			}
		})
	}
}

// --- §9 test 12: fail-closed outcomes, force-stop ------------------------

func TestCaptchaUnknownReconcileReserveFailClosed(t *testing.T) {
	t.Run("unknown outcome", func(t *testing.T) {
		watch := testWatch(domain.PolicyModeAuto)
		st := newCaptchaState(watch)
		x := newCaptchaExec()
		x.gated = true
		harness := &captchaHarness{replies: []captchaHarnessReply{{res: agent.AgentStepResult{
			Outcome: domain.AgentOutcomeUnknown,
			Failure: domain.FailureUnknown, Gate: domain.GateNone,
			Usage: agent.Usage{CostMicros: 100},
		}}}}
		eng := newCaptchaEngine(st, harness, nil)
		res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
		if err != nil {
			t.Fatalf("ExecuteBook: %v", err)
		}
		if res.Status != domain.StatusNeedsHuman || res.Gate != domain.GateCaptcha {
			t.Fatalf("res = %+v, want needs_human/captcha", res)
		}
		if harness.calls != 1 || len(x.dispatches) != 0 {
			t.Errorf("harness=%d dispatches=%v", harness.calls, x.dispatches)
		}
		atts := solveAttempts(st)
		if len(atts) != 1 || atts[0].Failure != domain.FailureUnknown ||
			atts[0].Gate != domain.GateCaptcha || st.stepStatus[atts[0].Seq] != "failed" {
			t.Errorf("solve attempts = %+v, want one unknown/captcha failed", atts)
		}
	})

	t.Run("reconcile error after clear", func(t *testing.T) {
		watch := testWatch(domain.PolicyModeAuto)
		st := newCaptchaState(watch)
		st.reconcileErr = errors.New("reconcile boom")
		x := newCaptchaExec()
		x.gated = true
		harness := &captchaHarness{onCall: func(int, agent.AgentStepRequest) { x.gated = false }}
		eng := newCaptchaEngine(st, harness, nil)
		res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
		if err != nil {
			t.Fatalf("ExecuteBook: %v", err)
		}
		// Budget accounting unproven: human even though the gate
		// cleared; no dispatch behind it.
		if res.Status != domain.StatusNeedsHuman || res.Gate != domain.GateCaptcha {
			t.Fatalf("res = %+v, want needs_human/captcha", res)
		}
		if len(x.dispatches) != 0 {
			t.Errorf("dispatches after reconcile failure: %v", x.dispatches)
		}
		atts := solveAttempts(st)
		if len(atts) != 1 || atts[0].Failure != domain.FailureUnknown ||
			atts[0].Gate != domain.GateCaptcha {
			t.Errorf("solve attempts = %+v, want one unknown/captcha", atts)
		}
	})

	t.Run("reserve failure harness never invoked", func(t *testing.T) {
		watch := testWatch(domain.PolicyModeAuto)
		st := newCaptchaState(watch)
		st.budgetErr = errors.New("budget exhausted")
		x := newCaptchaExec()
		x.gated = true
		harness := &captchaHarness{onCall: func(int, agent.AgentStepRequest) { x.gated = false }}
		eng := newCaptchaEngine(st, harness, nil)
		res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
		if err != nil {
			t.Fatalf("ExecuteBook: %v", err)
		}
		if res.Status != domain.StatusNeedsHuman || res.Gate != domain.GateCaptcha {
			t.Fatalf("res = %+v, want needs_human/captcha", res)
		}
		if harness.calls != 0 {
			t.Errorf("harness calls = %d, want 0 on reserve failure", harness.calls)
		}
		if len(solveIntents(st)) != 1 {
			t.Errorf("solve intents = %d, want 1 (intent before reserve)", len(solveIntents(st)))
		}
		// adversarial reviewer C8-B5: the succeeded intent is paired with an
		// attempt record — step failed, never intent_dispatched.
		atts := solveAttempts(st)
		if len(atts) != 1 || atts[0].Failure != domain.FailureUnknown ||
			atts[0].Gate != domain.GateCaptcha ||
			st.stepStatus[atts[0].Seq] != "failed" {
			t.Errorf("reserve-failure attempt = %+v status %v, want one failed unknown/captcha",
				atts, st.stepStatus)
		}
	})

	t.Run("intent failure no attempt", func(t *testing.T) {
		watch := testWatch(domain.PolicyModeAuto)
		st := newCaptchaState(watch)
		st.intentErr = errors.New("intent boom")
		x := newCaptchaExec()
		x.gated = true
		harness := &captchaHarness{}
		eng := newCaptchaEngine(st, harness, nil)
		res, _ := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
		if res.Status != domain.StatusNeedsHuman || res.Gate != domain.GateCaptcha {
			t.Fatalf("res = %+v, want needs_human/captcha", res)
		}
		if harness.calls != 0 || st.reserves != 0 {
			t.Errorf("harness=%d reserves=%d, want 0/0 on intent failure", harness.calls, st.reserves)
		}
	})
}

func TestCaptchaForceStopDuringHarnessAndBackoff(t *testing.T) {
	t.Run("during harness", func(t *testing.T) {
		watch := testWatch(domain.PolicyModeAuto)
		st := newCaptchaState(watch)
		x := newCaptchaExec()
		x.gated = true
		ctx, cancel := context.WithCancelCause(context.Background())
		harness := &captchaHarness{
			replies: []captchaHarnessReply{
				captchaNeedHuman(domain.GateCaptcha, domain.FailureGateTriggered),
			},
			onCall: func(int, agent.AgentStepRequest) { cancel(ErrPolicyForceStopped) },
		}
		eng := newCaptchaEngine(st, harness, nil)
		res, err := eng.ExecuteBook(ctx, testLease(), watch, testTarget, x, fakeTools{})
		if err != nil {
			t.Fatalf("ExecuteBook: %v", err)
		}
		if res.Status != domain.StatusFailed || res.Failure != domain.FailurePolicyBlocked {
			t.Fatalf("res = %+v, want failed/policy_blocked abort, not pause", res)
		}
		atts := solveAttempts(st)
		if len(atts) != 1 || atts[0].Failure != domain.FailurePolicyBlocked ||
			atts[0].Gate != domain.GateCaptcha {
			t.Errorf("solve attempts = %+v, want one policy_blocked/captcha", atts)
		}
	})

	t.Run("during backoff", func(t *testing.T) {
		watch := testWatch(domain.PolicyModeAuto)
		st := newCaptchaState(watch)
		x := newCaptchaExec()
		x.gated = true
		ctx, cancel := context.WithCancelCause(context.Background())
		harness := &captchaHarness{replies: []captchaHarnessReply{
			captchaNeedHuman(domain.GateCaptcha, domain.FailureGateTriggered),
			captchaDone(),
		}}
		eng := newCaptchaEngine(st, harness, nil,
			WithSleeper(func(ctx context.Context, _ time.Duration) error {
				cancel(ErrPolicyForceStopped)
				return ctx.Err()
			}))
		res, err := eng.ExecuteBook(ctx, testLease(), watch, testTarget, x, fakeTools{})
		if err != nil {
			t.Fatalf("ExecuteBook: %v", err)
		}
		if res.Status != domain.StatusFailed || res.Failure != domain.FailurePolicyBlocked {
			t.Fatalf("res = %+v, want failed/policy_blocked abort, not pause", res)
		}
		if harness.calls != 1 {
			t.Errorf("harness calls = %d, want 1 (no attempt after force-stop)", harness.calls)
		}
	})

	t.Run("fence during backoff", func(t *testing.T) {
		watch := testWatch(domain.PolicyModeAuto)
		st := newCaptchaState(watch)
		x := newCaptchaExec()
		x.gated = true
		ctx, cancel := context.WithCancel(context.Background())
		harness := &captchaHarness{replies: []captchaHarnessReply{
			captchaNeedHuman(domain.GateCaptcha, domain.FailureGateTriggered),
			captchaDone(),
		}}
		eng := newCaptchaEngine(st, harness, nil,
			WithSleeper(func(ctx context.Context, _ time.Duration) error {
				cancel()
				return ctx.Err()
			}))
		res, err := eng.ExecuteBook(ctx, testLease(), watch, testTarget, x, fakeTools{})
		if err != nil {
			t.Fatalf("ExecuteBook: %v", err)
		}
		if res.Status != domain.StatusFailed || res.Failure != domain.FailureDeadlineExceeded {
			t.Fatalf("res = %+v, want failed/deadline abort, not pause", res)
		}
		if harness.calls != 1 {
			t.Errorf("harness calls = %d, want 1", harness.calls)
		}
	})
}

// Code review B1 integration: a harness that self-reports
// TimedOut with reported usage goes through reconcile; when
// reconcile fails the episode must go human after exactly one
// harness call — never retry (a second reserve) on unproven
// budget accounting.
func TestCaptchaSelfReportedTimedOutReconcileFailureHuman(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newCaptchaState(watch)
	st.reconcileErr = errors.New("reconcile boom")
	x := newCaptchaExec()
	x.gated = true
	harness := &captchaHarness{
		replies: []captchaHarnessReply{
			{res: agent.AgentStepResult{
				Outcome: domain.AgentOutcomeTimedOut,
				Failure: domain.FailureDeadlineExceeded, Gate: domain.GateCaptcha,
				Usage: agent.Usage{InputTokens: 10, OutputTokens: 5, CostMicros: 100},
			}},
			captchaDone(), // would clear on a retry; must never run
		},
		onCall: func(call int, _ agent.AgentStepRequest) {
			if call == 2 {
				x.gated = false
			}
		},
	}
	eng := newCaptchaEngine(st, harness, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusNeedsHuman || res.Gate != domain.GateCaptcha {
		t.Fatalf("res = %+v, want needs_human/captcha", res)
	}
	if harness.calls != 1 || st.reserves != 1 || st.reconciles != 1 {
		t.Errorf("harness=%d reserves=%d reconciles=%d, want 1/1/1 (no retry on unproven accounting)",
			harness.calls, st.reserves, st.reconciles)
	}
	if len(x.dispatches) != 0 {
		t.Errorf("dispatches behind gate: %v", x.dispatches)
	}
	atts := solveAttempts(st)
	if len(atts) != 1 || atts[0].Failure != domain.FailureUnknown ||
		atts[0].Gate != domain.GateCaptcha || st.stepStatus[atts[0].Seq] != "failed" {
		t.Errorf("solve attempts = %+v, want one unknown/captcha failed", atts)
	}
	if len(st.pauses) != 1 || st.pauses[0].Gate != domain.GateCaptcha {
		t.Errorf("pauses = %+v, want one captcha pause", st.pauses)
	}
}

// Code review B2: force-stop/fence during the solve intent and
// during the clear attempt record abort (failed/policy_blocked
// or deadline), never pause for human on a dead lease.
func TestCaptchaForceStopDuringIntentAndClearRecord(t *testing.T) {
	for name, tc := range map[string]struct {
		force       bool
		wantFailure domain.FailureKind
	}{
		"force-stop": {force: true, wantFailure: domain.FailurePolicyBlocked},
		"fence":      {wantFailure: domain.FailureDeadlineExceeded},
	} {
		cancelCtx := func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancelCause(context.Background())
			return ctx, func() {
				if tc.force {
					cancel(ErrPolicyForceStopped)
				} else {
					cancel(context.Canceled)
				}
			}
		}

		t.Run(name+" during solve intent error", func(t *testing.T) {
			watch := testWatch(domain.PolicyModeAuto)
			st := newCaptchaState(watch)
			x := newCaptchaExec()
			x.gated = true
			ctx, cancel := cancelCtx()
			st.intentHook = func(req state.StepIntentReq) error {
				if req.StepKey == StepSolveCaptcha {
					cancel()
					return context.Canceled
				}
				return nil
			}
			harness := &captchaHarness{}
			eng := newCaptchaEngine(st, harness, nil)
			res, err := eng.ExecuteBook(ctx, testLease(), watch, testTarget, x, fakeTools{})
			if err != nil {
				t.Fatalf("ExecuteBook: %v", err)
			}
			if res.Status != domain.StatusFailed || res.Failure != tc.wantFailure {
				t.Fatalf("res = %+v, want failed/%s abort, not pause", res, tc.wantFailure)
			}
			if harness.calls != 0 || st.reserves != 0 || len(solveIntents(st)) != 0 {
				t.Errorf("harness=%d reserves=%d solve intents=%d, want 0/0/0",
					harness.calls, st.reserves, len(solveIntents(st)))
			}
			if len(st.pauses) != 0 || len(x.dispatches) != 0 {
				t.Errorf("pauses=%+v dispatches=%v, want none", st.pauses, x.dispatches)
			}
		})

		t.Run(name+" lands during solve intent but intent commits", func(t *testing.T) {
			watch := testWatch(domain.PolicyModeAuto)
			st := newCaptchaState(watch)
			x := newCaptchaExec()
			x.gated = true
			ctx, cancel := cancelCtx()
			st.intentHook = func(req state.StepIntentReq) error {
				if req.StepKey == StepSolveCaptcha {
					cancel()
				}
				return nil
			}
			harness := &captchaHarness{}
			eng := newCaptchaEngine(st, harness, nil)
			res, err := eng.ExecuteBook(ctx, testLease(), watch, testTarget, x, fakeTools{})
			if err != nil {
				t.Fatalf("ExecuteBook: %v", err)
			}
			if res.Status != domain.StatusFailed || res.Failure != tc.wantFailure {
				t.Fatalf("res = %+v, want failed/%s abort, not pause", res, tc.wantFailure)
			}
			if harness.calls != 0 || st.reserves != 0 {
				t.Errorf("harness=%d reserves=%d, want 0/0 (no dispatch on dead lease)",
					harness.calls, st.reserves)
			}
			atts := solveAttempts(st)
			if len(atts) != 1 || atts[0].Failure != tc.wantFailure ||
				atts[0].Gate != domain.GateCaptcha ||
				st.stepStatus[atts[0].Seq] != "failed" {
				t.Errorf("solve attempts = %+v, want one %s/captcha failed (intent paired)",
					atts, tc.wantFailure)
			}
			if len(st.pauses) != 0 || len(x.dispatches) != 0 {
				t.Errorf("pauses=%+v dispatches=%v, want none", st.pauses, x.dispatches)
			}
		})

		t.Run(name+" during clear record at pre-once hook", func(t *testing.T) {
			watch := testWatch(domain.PolicyModeAuto)
			st := newCaptchaState(watch)
			x := newCaptchaExec()
			// Snapshots: 1 heldGuard, 2 ladder pre, 3 heldGuard,
			// 4 pre-once (gated), 5 clear read-back.
			x.onSnapshot = func(call int, x *captchaExec) {
				if call == 4 {
					x.gated = true
				}
			}
			ctx, cancel := cancelCtx()
			st.attemptHook = func(req state.StepAttemptReq) error {
				if st.stepKey[req.Seq] == StepSolveCaptcha {
					cancel()
				}
				return nil
			}
			harness := &captchaHarness{onCall: func(int, agent.AgentStepRequest) { x.gated = false }}
			eng := newCaptchaEngine(st, harness, nil)
			res, err := eng.ExecuteBook(ctx, testLease(), watch, testTarget, x, fakeTools{})
			if err != nil {
				t.Fatalf("ExecuteBook: %v", err)
			}
			if res.Status != domain.StatusFailed || res.Failure != tc.wantFailure {
				t.Fatalf("res = %+v, want failed/%s abort, not pause", res, tc.wantFailure)
			}
			if countCaptchaDispatch(x, StepBook) != 0 {
				t.Errorf("book dispatched after abort: %v, want zero", x.dispatches)
			}
			if len(st.pauses) != 0 {
				t.Errorf("pauses = %+v, want none", st.pauses)
			}
			// The gate did clear and the record landed: the
			// attempt stays succeeded, only disposition aborts.
			atts := solveAttempts(st)
			if len(atts) != 1 || atts[0].Failure != domain.FailureNone ||
				atts[0].Gate != domain.GateNone ||
				st.stepStatus[atts[0].Seq] != "succeeded" {
				t.Errorf("solve attempts = %+v status %v, want one none/none succeeded",
					atts, st.stepStatus)
			}
			if harness.calls != 1 {
				t.Errorf("harness calls = %d, want 1", harness.calls)
			}
		})
	}
}

// --- §9 test 14: request shape, recipe dropped ---------------------------

func TestCaptchaRequestShapeAndRecipeDropped(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newCaptchaState(watch)
	x := newCaptchaExec()
	x.gated = true
	x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
	done := captchaDone()
	done.res.ProposedRecipe = &state.CompileRecipe{
		ActionKey: StepSolveCaptcha,
		Steps:     []state.RecipeAction{{Kind: "click", EndpointName: "benefits_page", Selector: "#go"}},
	}
	harness := &captchaHarness{
		replies: []captchaHarnessReply{done},
		onCall:  func(int, agent.AgentStepRequest) { x.gated = false },
	}
	eng := newCaptchaEngine(st, harness, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked", res)
	}
	if len(harness.requests) != 1 {
		t.Fatalf("requests = %d, want 1", len(harness.requests))
	}
	req := harness.requests[0]
	if req.GoalCode != StepSolveCaptcha {
		t.Errorf("GoalCode = %q, want solve_captcha", req.GoalCode)
	}
	if len(req.SecretRefNames) != 0 {
		t.Errorf("SecretRefNames = %v, want empty", req.SecretRefNames)
	}
	if len(req.AllowedDomains) != 1 || req.AllowedDomains[0] != "example.invalid" {
		t.Errorf("AllowedDomains = %v, want watch domains only", req.AllowedDomains)
	}
	if req.MaxSteps != captchaMaxSteps {
		t.Errorf("MaxSteps = %d, want %d", req.MaxSteps, captchaMaxSteps)
	}
	if len(st.proposals) != 0 {
		t.Errorf("compile-down proposals = %+v, want zero (recipe dropped)", st.proposals)
	}
}

// --- resume carry, option clamping ---------------------------------------

func TestCaptchaResumeAttemptsUsedCarry(t *testing.T) {
	for name, tc := range map[string]struct {
		used        int
		wantHarness int
	}{
		"cap spent zero attempts": {used: 3, wantHarness: 0},
		"one remaining":           {used: 2, wantHarness: 1},
		"negative treated zero":   {used: -5, wantHarness: 2},
	} {
		t.Run(name, func(t *testing.T) {
			watch := testWatch(domain.PolicyModeAuto)
			st := newCaptchaState(watch)
			x := newCaptchaExec()
			// ResumeAfterPause verifies first (clean), then
			// bookPhase heldGuard snapshot is gated.
			x.verify = []verifyReply{{}}
			x.onSnapshot = func(call int, x *captchaExec) {
				if call >= 1 {
					x.gated = true
				}
			}
			harness := &captchaHarness{replies: []captchaHarnessReply{
				captchaNeedHuman(domain.GateCaptcha, domain.FailureGateTriggered),
				captchaNeedHuman(domain.GateCaptcha, domain.FailureGateTriggered),
			}}
			eng := newCaptchaEngine(st, harness, nil)
			res, err := eng.ResumeAfterPause(context.Background(), testLease(), bookRun(), "pause-1",
				ResumeInput{
					Phase: ResumePhaseBeforeBook, Target: testTarget,
					NextSeq: 100, CaptchaAttemptsUsed: tc.used,
				}, x, fakeTools{})
			if err != nil {
				t.Fatalf("ResumeAfterPause: %v", err)
			}
			if res.Status != domain.StatusNeedsHuman || res.Gate != domain.GateCaptcha {
				t.Fatalf("res = %+v, want needs_human/captcha", res)
			}
			if harness.calls != tc.wantHarness {
				t.Errorf("harness calls = %d, want %d", harness.calls, tc.wantHarness)
			}
			for _, in := range solveIntents(st) {
				if in.Seq < 103 {
					t.Errorf("solve seq = %d, want >= 103 (above resume prepare/book)", in.Seq)
				}
			}
		})
	}
}

func TestCaptchaAttemptCapsClamping(t *testing.T) {
	for name, tc := range map[string]struct {
		episode, run    int
		wantEp, wantRun int
		wantEnabled     bool
	}{
		"defaults":       {2, 3, 2, 3, true},
		"hard caps":      {99, 99, 3, 5, true},
		"episode to run": {3, 2, 2, 2, true},
		"episode zero":   {0, 3, 0, 0, false},
		"run zero":       {2, 0, 0, 0, false},
		"negative":       {-1, -1, 0, 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := New(nil, nil, nil, nil, nil, WithCaptchaAttempts(tc.episode, tc.run))
			ep, run, enabled := e.captchaAttemptCaps()
			if ep != tc.wantEp || run != tc.wantRun || enabled != tc.wantEnabled {
				t.Errorf("caps = %d/%d/%v, want %d/%d/%v",
					ep, run, enabled, tc.wantEp, tc.wantRun, tc.wantEnabled)
			}
		})
	}
}

// --- decideNext / classify tables -----------------------------------------

func TestDecideNextCaptchaGateTierBudgetTable(t *testing.T) {
	captcha := gateOutcome(domain.GateCaptcha)
	for _, tier := range append(domain.AllTiers(), domain.Tier("bogus")) {
		for _, remaining := range []int{0, 1} {
			for _, once := range []bool{false, true} {
				got := decideNext(ladderInput{
					tier: tier, outcome: captcha,
					attemptsInTier: 1, maxAttempts: 3,
					onceDispatched: once, agentAvailable: true,
					captchaRemaining: remaining,
				})
				want := actHuman
				if remaining > 0 && !once &&
					(tier == domain.TierDeterministic || tier == domain.TierObserveActCache) {
					want = actSolveCaptcha
				}
				if got != want {
					t.Errorf("decideNext(tier=%s remaining=%d once=%v) = %d, want %d",
						tier, remaining, once, got, want)
				}
			}
		}
	}
	// Other gates and contradictory captcha outcomes never solve.
	for _, outcome := range []StepOutcome{
		gateOutcome(domain.GateOTP),
		gateOutcome(domain.GatePayment),
		gateOutcome(domain.GateUnknown),
		{Failure: domain.FailureAuthExpired, Gate: domain.GateCaptcha},
		{Failure: domain.FailureGateTriggered, Gate: domain.GateCaptcha, Ambiguous: true},
		{Failure: domain.FailureUnknown, Gate: domain.GateKind("bogus")},
	} {
		got := decideNext(ladderInput{
			tier: domain.TierDeterministic, outcome: outcome,
			attemptsInTier: 1, maxAttempts: 3, captchaRemaining: 2,
		})
		if got != actHuman {
			t.Errorf("decideNext(%+v) = %d, want actHuman", outcome, got)
		}
	}
}

func TestClassifyCaptchaAttemptTable(t *testing.T) {
	errBoom := errors.New("boom")
	for name, tc := range map[string]struct {
		res       agent.AgentStepResult
		runErr    error
		ctxErr    error
		force     bool
		wantRoute captchaAttemptRoute
		wantRec   domain.FailureKind
		wantGate  domain.GateKind
	}{
		"claim": {
			res: agent.AgentStepResult{Outcome: domain.AgentOutcomeActionDone,
				Failure: domain.FailureNone, Gate: domain.GateNone},
			wantRoute: routeClaim, wantRec: domain.FailureNone, wantGate: domain.GateNone,
		},
		"need human captcha retry": {
			res: agent.AgentStepResult{Outcome: domain.AgentOutcomeNeedHuman,
				Failure: domain.FailureGateTriggered, Gate: domain.GateCaptcha},
			wantRoute: routeRetry, wantRec: domain.FailureGateTriggered, wantGate: domain.GateCaptcha,
		},
		"timed out no error retry": {
			res: agent.AgentStepResult{Outcome: domain.AgentOutcomeTimedOut,
				Failure: domain.FailureDeadlineExceeded, Gate: domain.GateCaptcha},
			wantRoute: routeRetry, wantRec: domain.FailureGateTriggered, wantGate: domain.GateCaptcha,
		},
		"timed out deadline error retry": {
			res: agent.AgentStepResult{Outcome: domain.AgentOutcomeTimedOut,
				Failure: domain.FailureDeadlineExceeded, Gate: domain.GateNone},
			runErr:    fmt.Errorf("agent: step deadline: %w", context.DeadlineExceeded),
			wantRoute: routeRetry, wantRec: domain.FailureGateTriggered, wantGate: domain.GateCaptcha,
		},
		// Code review B1: a self-reported TimedOut whose
		// reconcile failed is unproven accounting — human, even
		// joined with (or caused by) a deadline. The old table
		// enshrined retry on any runErr here.
		"timed out reconcile error human": {
			res: agent.AgentStepResult{Outcome: domain.AgentOutcomeTimedOut,
				Failure: domain.FailureDeadlineExceeded, Gate: domain.GateCaptcha},
			runErr:    fmt.Errorf("%w: %w", agent.ErrReconcileBudget, errBoom),
			wantRoute: routeHuman, wantRec: domain.FailureUnknown, wantGate: domain.GateCaptcha,
		},
		"timed out deadline joined reconcile human": {
			res: agent.AgentStepResult{Outcome: domain.AgentOutcomeTimedOut,
				Failure: domain.FailureDeadlineExceeded, Gate: domain.GateCaptcha},
			runErr: errors.Join(
				fmt.Errorf("agent: step deadline: %w", context.DeadlineExceeded),
				fmt.Errorf("%w: %w", agent.ErrReconcileBudget, context.DeadlineExceeded)),
			wantRoute: routeHuman, wantRec: domain.FailureUnknown, wantGate: domain.GateCaptcha,
		},
		"timed out harness error human": {
			res: agent.AgentStepResult{Outcome: domain.AgentOutcomeTimedOut,
				Failure: domain.FailureDeadlineExceeded, Gate: domain.GateCaptcha},
			runErr:    errBoom,
			wantRoute: routeHuman, wantRec: domain.FailureUnknown, wantGate: domain.GateCaptcha,
		},
		"morph otp": {
			res: agent.AgentStepResult{Outcome: domain.AgentOutcomeNeedHuman,
				Failure: domain.FailureGateTriggered, Gate: domain.GateOTP},
			wantRoute: routeHuman, wantRec: domain.FailureGateTriggered, wantGate: domain.GateOTP,
		},
		"morph unknown": {
			res:       agent.AgentStepResult{Outcome: domain.AgentOutcomeActionDone, Gate: domain.GateUnknown},
			wantRoute: routeHuman, wantRec: domain.FailureGateTriggered, wantGate: domain.GateUnknown,
		},
		"need human auth": {
			res: agent.AgentStepResult{Outcome: domain.AgentOutcomeNeedHuman,
				Failure: domain.FailureAuthExpired, Gate: domain.GateCaptcha},
			wantRoute: routeHuman, wantRec: domain.FailureAuthExpired, wantGate: domain.GateCaptcha,
		},
		"blocked no failure": {
			res:       agent.AgentStepResult{Outcome: domain.AgentOutcomeBlocked, Gate: domain.GateCaptcha},
			wantRoute: routeHuman, wantRec: domain.FailureUnknown, wantGate: domain.GateCaptcha,
		},
		"budget exceeded": {
			res: agent.AgentStepResult{Outcome: domain.AgentOutcomeBudgetExceeded,
				Failure: domain.FailureBudgetExceeded, Gate: domain.GateCaptcha},
			wantRoute: routeHuman, wantRec: domain.FailureBudgetExceeded, wantGate: domain.GateCaptcha,
		},
		"unknown outcome": {
			res:       agent.AgentStepResult{Outcome: domain.AgentOutcomeUnknown, Failure: domain.FailureUnknown, Gate: domain.GateCaptcha},
			wantRoute: routeHuman, wantRec: domain.FailureUnknown, wantGate: domain.GateCaptcha,
		},
		"invalid outcome": {
			res:       agent.AgentStepResult{Outcome: domain.AgentOutcome("bogus"), Gate: domain.GateCaptcha},
			wantRoute: routeHuman, wantRec: domain.FailureUnknown, wantGate: domain.GateCaptcha,
		},
		"run error": {
			res: agent.AgentStepResult{Outcome: domain.AgentOutcomeActionDone,
				Failure: domain.FailureNone, Gate: domain.GateNone},
			runErr:    errBoom,
			wantRoute: routeHuman, wantRec: domain.FailureUnknown, wantGate: domain.GateCaptcha,
		},
		"force stop": {
			res: agent.AgentStepResult{Outcome: domain.AgentOutcomeNeedHuman,
				Failure: domain.FailureGateTriggered, Gate: domain.GateCaptcha},
			ctxErr: context.Canceled, force: true,
			wantRoute: routeAbort, wantRec: domain.FailurePolicyBlocked, wantGate: domain.GateCaptcha,
		},
		"fence": {
			res:       agent.AgentStepResult{Outcome: domain.AgentOutcomeActionDone},
			ctxErr:    context.Canceled,
			wantRoute: routeAbort, wantRec: domain.FailureDeadlineExceeded, wantGate: domain.GateCaptcha,
		},
	} {
		t.Run(name, func(t *testing.T) {
			route, recFailure, recGate, _ := classifyCaptchaAttempt(tc.res, tc.runErr, tc.ctxErr, tc.force)
			if route != tc.wantRoute || recFailure != tc.wantRec || recGate != tc.wantGate {
				t.Errorf("classify = route %d %s/%s, want %d %s/%s",
					route, recFailure, recGate, tc.wantRoute, tc.wantRec, tc.wantGate)
			}
			if route != routeClaim && recFailure == domain.FailureNone && recGate == domain.GateNone {
				t.Errorf("non-cleared attempt records none/none (would derive succeeded)")
			}
		})
	}
}

// Test 14 (adversarial reviewer C8-B3 split-gate): the snapshot endpoint is
// ungated while the prepare endpoint is gated. The agent claims
// done without clearing anything; the read-back snapshot
// succeeds, so the episode appears cleared — but the gated step
// re-gates. The re-gate is the same episode: attempt count
// continues, backoff sleeps unconditionally before attempt 2,
// and the episode cap binds at 2, then human. No third attempt,
// no book dispatch behind the gate.
func TestCaptchaSplitGateFalseClearSameEpisodeCapBinds(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newCaptchaState(watch)
	x := newCaptchaExec()
	x.outcomes[StepPrepareBook] = []StepOutcome{
		gateOutcome(domain.GateCaptcha),
		gateOutcome(domain.GateCaptcha),
		gateOutcome(domain.GateCaptcha),
	}
	harness := &captchaHarness{replies: []captchaHarnessReply{
		captchaDone(), captchaDone(), captchaDone(),
	}}
	var sleeps []time.Duration
	eng := newCaptchaEngine(st, harness, &sleeps)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusNeedsHuman || res.Gate != domain.GateCaptcha {
		t.Fatalf("split-gate res = %+v, want needs_human/captcha", res)
	}
	if harness.calls != 2 {
		t.Errorf("harness calls = %d, want 2 (episode cap binds across false-clear)", harness.calls)
	}
	if res.CaptchaAttemptsUsed != 2 {
		t.Errorf("attempts used = %d, want 2", res.CaptchaAttemptsUsed)
	}
	if got := countCaptchaDispatch(x, StepPrepareBook); got != 3 {
		t.Errorf("prepare dispatches = %d, want 3 (initial + 2 re-dispatches)", got)
	}
	if countCaptchaDispatch(x, StepBook) != 0 {
		t.Errorf("book dispatched behind split gate: %v", x.dispatches)
	}
	assertBackoff(t, sleeps, 1)
	atts := solveAttempts(st)
	if len(atts) != 2 {
		t.Fatalf("solve attempts = %d, want 2", len(atts))
	}
	for _, att := range atts {
		if st.stepStatus[att.Seq] == "intent_dispatched" {
			t.Errorf("solve seq %d orphaned intent_dispatched", att.Seq)
		}
	}
	if atts[1].Seq != atts[0].Seq+1 {
		t.Errorf("solve seqs = %d,%d, want incrementing", atts[0].Seq, atts[1].Seq)
	}
}
