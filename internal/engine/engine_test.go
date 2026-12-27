package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strings"
	"testing"
	"time"

	"slot-sniper/internal/agent"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
	"slot-sniper/internal/testutil/fakesite"
)

// --- fakes ------------------------------------------------------------

var (
	testFloor  = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	testTarget = domain.Slot{
		SlotID: "slot-target", EventKey: "event-1",
		StartsAt: testFloor.Add(48 * time.Hour), Capacity: 5,
		Reservable: true, Zone: "A", ZonePriority: 1,
	}
	testHeld = domain.Slot{
		SlotID: "slot-held", EventKey: "event-1",
		StartsAt: testFloor.Add(72 * time.Hour), Capacity: 5,
		Reservable: false, Zone: "A", ZonePriority: 1,
	}
)

func testWatch(mode domain.PolicyMode) state.WatchRecord {
	return state.WatchRecord{Spec: domain.WatchSpec{
		WatchID: "watch-1", Provider: "weversejp", AccountID: "acct-1",
		TargetKey: "event-1", Enabled: true, Mode: mode,
		FloorAt: testFloor, AllowChangeRisk: true,
		PollIntervalSeconds: 60, AllowedDomains: []string{"example.invalid"},
		SecretRef: "ref:provider-login",
	}}
}

func testLease() state.LeaseGrant {
	return state.LeaseGrant{
		LeaseID: "lease-1", WatchID: "watch-1", NodeID: "node-1",
		Generation: 3, Phase: domain.LeaseSaga, ActiveRun: "run-1",
		LeaseTTL: 5 * time.Minute,
	}
}

func testPolicy(watch state.WatchRecord) domain.PolicySpec {
	return domain.PolicySpec{
		DefaultMode: domain.PolicyModeAuto, GlobalAllowChangeRisk: true,
		VerifyGraceSeconds: 15,
		Terms: map[string]domain.TermsRecord{
			"weversejp": {
				Posture:    domain.TermsClear,
				ReviewedAt: testFloor.Add(-24 * time.Hour), MaxAgeDays: 30,
			},
		},
		Watches: []domain.WatchSpec{watch.Spec},
	}
}

// fakeState implements state.Client with the store guards the
// engine depends on: once-step single intent, per-seq tier
// monotonicity, partial-effects derivation, unresolved-once
// completion guard, GateNone pause rejection, single permit
// consume, and changer release on change-booked.
type fakeState struct {
	snap    state.ExecSyncSnapshot
	syncErr error

	events   []string
	intents  []state.StepIntentReq
	attempts []state.StepAttemptReq

	stepTier   map[int]domain.Tier
	stepClass  map[int]domain.IdempotencyClass
	stepKey    map[int]string
	stepPreFP  map[int]string
	stepStatus map[int]string
	onceKeys   map[string]bool
	partial    bool
	completed  []domain.RunStatus
	pauses     []state.PauseOpenInput
	approvals  []state.ApprovalRequestInput

	approvalRec state.ApprovalRecord
	pauseRec    state.PauseRecord

	cacheEntry  *state.CacheEntry
	cacheErr    error
	cacheLookup []string
	proposals   []state.CompileRecipe
	proposalErr error

	changerHeld  bool
	permitIssued bool
	permitBurned bool
	released     int
	prepareErr   error
	consumeErr   error

	intentErr   error
	attemptErr  error
	completeErr error
	pauseErr    error
	budgetErr   error
	usage       []state.AgentUsageInput
}

func newFakeState(watch state.WatchRecord) *fakeState {
	return &fakeState{
		snap: state.ExecSyncSnapshot{
			CoordNow: testFloor, SelfNodeID: "node-1",
			ActivePolicyVersion: 1, ActivePolicyHash: "hash-1",
			ActivePolicy: testPolicy(watch),
			Watches:      []state.WatchRecord{watch},
		},
		stepTier: map[int]domain.Tier{}, stepClass: map[int]domain.IdempotencyClass{},
		stepKey: map[int]string{}, stepPreFP: map[int]string{},
		stepStatus: map[int]string{}, onceKeys: map[string]bool{},
		approvalRec: state.ApprovalRecord{
			ApprovalID: "appr-1", RunID: "run-1", Kind: domain.ApprovalAskBook,
			Status: domain.ApprovalApproved,
		},
		pauseRec: state.PauseRecord{
			PauseID: "pause-1", RunID: "run-1", Status: domain.PauseResumedByOwner,
		},
	}
}

func (f *fakeState) Sync(context.Context) (state.ExecSyncSnapshot, error) {
	return f.snap, f.syncErr
}
func (f *fakeState) AckPolicy(context.Context, int64, string) error { return nil }
func (f *fakeState) ClaimPollLease(context.Context, string) (state.LeaseGrant, error) {
	return state.LeaseGrant{}, errors.New("unused")
}
func (f *fakeState) ClaimResumeLease(context.Context, string, string) (state.LeaseGrant, error) {
	return state.LeaseGrant{}, errors.New("unused")
}
func (f *fakeState) RenewLease(context.Context, string, int64) (state.LeaseGrant, error) {
	return state.LeaseGrant{}, errors.New("unused")
}
func (f *fakeState) PromoteToSaga(context.Context, state.PromoteToSagaReq) (state.LeaseGrant, state.RunRecord, error) {
	return state.LeaseGrant{}, state.RunRecord{}, errors.New("unused")
}
func (f *fakeState) ReleasePollLease(context.Context, string, int64) error { return nil }
func (f *fakeState) ReportObservation(context.Context, string, int64, state.ObservationInput) (state.ObservationAck, error) {
	return state.ObservationAck{}, errors.New("unused")
}
func (f *fakeState) ReconcileHistoricalRun(context.Context, state.ReconcileBatchReq) (state.ReconcileBatchResp, error) {
	return state.ReconcileBatchResp{}, errors.New("unused")
}

func (f *fakeState) RecordStepIntent(_ context.Context, req state.StepIntentReq) error {
	f.events = append(f.events, fmt.Sprintf("intent:%d:%d:%s:%s", req.Seq, req.AttemptNo, req.StepKey, req.Tier))
	if f.intentErr != nil {
		return f.intentErr
	}
	if req.PreFingerprint == "" {
		return errors.New("pre_fingerprint required")
	}
	if req.IdempotencyClass == domain.IdempotencyOnce {
		if req.AttemptNo > 1 || f.onceKeys[req.StepKey] {
			return errors.New("once step no retry")
		}
		f.onceKeys[req.StepKey] = true
	}
	if cur, ok := f.stepTier[req.Seq]; ok {
		if !domain.CanEscalate(cur, req.Tier) {
			return errors.New("tier regression")
		}
		if f.stepKey[req.Seq] != req.StepKey {
			return errors.New("step intent conflict")
		}
	} else {
		f.stepClass[req.Seq] = req.IdempotencyClass
		f.stepKey[req.Seq] = req.StepKey
	}
	f.stepTier[req.Seq] = req.Tier
	f.stepPreFP[req.Seq] = req.PreFingerprint
	f.stepStatus[req.Seq] = "intent_dispatched"
	f.intents = append(f.intents, req)
	return nil
}

func (f *fakeState) RecordStepAttempt(_ context.Context, req state.StepAttemptReq) error {
	f.events = append(f.events, fmt.Sprintf("attempt:%d:%d:%s", req.Seq, req.AttemptNo, req.Failure))
	if f.attemptErr != nil {
		return f.attemptErr
	}
	class, ok := f.stepClass[req.Seq]
	if !ok {
		return errors.New("attempt without intent")
	}
	mutating := class != domain.IdempotencyRead
	switch {
	case mutating && req.Failure != domain.FailureNone &&
		(req.PostFingerprint != f.stepPreFP[req.Seq] || req.Failure == domain.FailurePartialEffects):
		f.stepStatus[req.Seq] = "partial_effects"
		f.partial = true
	case req.Ambiguous || req.Failure == domain.FailureAmbiguousSubmit:
		f.stepStatus[req.Seq] = "ambiguous"
	case req.Failure == domain.FailureNone && req.Gate == domain.GateNone:
		f.stepStatus[req.Seq] = "succeeded"
	default:
		f.stepStatus[req.Seq] = "failed"
	}
	f.attempts = append(f.attempts, req)
	return nil
}

func (f *fakeState) unresolvedOnce() bool {
	for seq, class := range f.stepClass {
		if class == domain.IdempotencyOnce &&
			(f.stepStatus[seq] == "intent_dispatched" || f.stepStatus[seq] == "ambiguous") {
			return true
		}
	}
	return false
}

func (f *fakeState) CompleteRun(_ context.Context, _ string, _ int64, _ string, status domain.RunStatus, verify *state.VerifyResult, _ domain.FailureKind) error {
	f.events = append(f.events, "complete:"+string(status))
	if f.completeErr != nil {
		return f.completeErr
	}
	if f.unresolvedOnce() && (status == domain.StatusFailed || status == domain.StatusVerifiedClear) {
		return errors.New("unresolved once must verify or human")
	}
	if status == domain.StatusBooked &&
		(verify == nil || !verify.Verified || verify.HeldID == "") {
		return errors.New("booked requires verify")
	}
	if status == domain.StatusBooked {
		f.changerHeld = false // store releases changer atomically
	}
	f.completed = append(f.completed, status)
	return nil
}

func (f *fakeState) RequestApproval(_ context.Context, _ string, _ int64, req state.ApprovalRequestInput) (state.ApprovalRecord, error) {
	f.events = append(f.events, "approval:"+string(req.Kind))
	f.approvals = append(f.approvals, req)
	return state.ApprovalRecord{ApprovalID: "appr-req-1", RunID: req.RunID, Kind: req.Kind, Status: domain.ApprovalPending}, nil
}
func (f *fakeState) PollApproval(context.Context, string) (state.ApprovalRecord, error) {
	return f.approvalRec, nil
}
func (f *fakeState) OpenPause(_ context.Context, _ string, _ int64, req state.PauseOpenInput) (state.PauseRecord, error) {
	f.events = append(f.events, "pause:"+string(req.Gate))
	if f.pauseErr != nil {
		return state.PauseRecord{}, f.pauseErr
	}
	if req.Gate == domain.GateNone || req.Gate.Validate() != nil {
		return state.PauseRecord{}, errors.New("pause gate required")
	}
	if f.partial {
		return state.PauseRecord{}, errors.New("run partial_effects_blocked")
	}
	f.pauses = append(f.pauses, req)
	return state.PauseRecord{PauseID: "pause-open-1", RunID: req.RunID, Gate: req.Gate, Status: domain.PauseOpen}, nil
}
func (f *fakeState) PollPause(context.Context, string) (state.PauseRecord, error) {
	return f.pauseRec, nil
}
func (f *fakeState) ReserveBudget(context.Context, string, int64, string) (state.BudgetReservation, error) {
	if f.budgetErr != nil {
		return state.BudgetReservation{}, f.budgetErr
	}
	return state.BudgetReservation{EntryID: "budget-1"}, nil
}
func (f *fakeState) ReconcileBudget(_ context.Context, _ string, _ int64, _ string, usage state.AgentUsageInput) error {
	f.usage = append(f.usage, usage)
	return nil
}
func (f *fakeState) PrepareChangerAndPermit(_ context.Context, _ string, _ int64, _, obsID, targetSlotID, heldID string) (state.ChangerPrepResult, error) {
	f.events = append(f.events, "prepare:"+obsID+":"+targetSlotID+":"+heldID)
	if f.prepareErr != nil {
		return state.ChangerPrepResult{}, f.prepareErr
	}
	if f.changerHeld || f.permitIssued {
		return state.ChangerPrepResult{}, errors.New("changer/permit already issued")
	}
	f.changerHeld = true
	f.permitIssued = true
	return state.ChangerPrepResult{ChangerLeaseID: "changer-1", PermitID: "permit-1"}, nil
}
func (f *fakeState) ConsumeDeletePermit(_ context.Context, _ string, _ int64, _, permitID, heldID string) (domain.ConsumedPermit, error) {
	f.events = append(f.events, "consume:"+permitID+":"+heldID)
	if f.consumeErr != nil {
		return domain.ConsumedPermit{}, f.consumeErr
	}
	if !f.permitIssued || f.permitBurned {
		return domain.ConsumedPermit{}, errors.New("permit not consumable")
	}
	f.permitBurned = true
	return domain.ConsumedPermit{PermitID: permitID, HeldID: heldID, ConsumedAt: testFloor}, nil
}
func (f *fakeState) ReleaseChangerOwn(context.Context, string, int64, string, string) error {
	f.events = append(f.events, "release-changer")
	f.changerHeld = false
	f.released++
	return nil
}
func (f *fakeState) LookupBoundCache(_ context.Context, _ string, _ int64, watchID, provider, accountID, actionKey, paramsHash, targetHash string) (*state.CacheEntry, bool, error) {
	f.cacheLookup = append(f.cacheLookup, strings.Join(
		[]string{watchID, provider, accountID, actionKey, paramsHash, targetHash}, "|"))
	if f.cacheErr != nil {
		return nil, false, f.cacheErr
	}
	if f.cacheEntry == nil {
		return nil, false, nil
	}
	return f.cacheEntry, true, nil
}
func (f *fakeState) ProposeCompileDown(_ context.Context, _ string, _ int, _ string, recipe state.CompileRecipe) (string, error) {
	f.events = append(f.events, "propose:"+recipe.ActionKey)
	if f.proposalErr != nil {
		return "", f.proposalErr
	}
	f.proposals = append(f.proposals, recipe)
	return "appr-compile-1", nil
}

// fakeExec is a scripted StepExecutor. Snapshot fingerprint is
// driven by fpLabel; tests move it via onDispatch or fpQueue.
type fakeExec struct {
	fpLabel    string
	fpQueue    []string
	held       []domain.HeldSummary
	snapErr    error
	snapErrN   int // fail the first N snapshots
	snapCalls  int
	outcomes   map[string][]StepOutcome
	cached     []StepOutcome
	verify     []verifyReply
	dispatches []string
	permits    []*domain.ConsumedPermit
	onDispatch func(step StepSpec)
	events     *[]string
}

type verifyReply struct {
	result  state.VerifyResult
	failure domain.FailureKind
	err     error
}

func newFakeExec() *fakeExec {
	return &fakeExec{fpLabel: "state-0", outcomes: map[string][]StepOutcome{}}
}

func (x *fakeExec) Snapshot(context.Context) (domain.StateSnapshot, error) {
	x.snapCalls++
	if x.snapErrN > 0 {
		x.snapErrN--
		return domain.StateSnapshot{}, errors.New("snapshot boom")
	}
	if x.snapErr != nil {
		return domain.StateSnapshot{}, x.snapErr
	}
	label := x.fpLabel
	if len(x.fpQueue) > 0 {
		label = x.fpQueue[0]
		x.fpQueue = x.fpQueue[1:]
	}
	return domain.StateSnapshot{
		AccountID: "acct-1", RouteKey: label,
		Held: x.held, PendingCartIDs: []string{},
	}, nil
}

func (x *fakeExec) pop(key string) StepOutcome {
	q := x.outcomes[key]
	if len(q) == 0 {
		return StepOutcome{OK: true, Failure: domain.FailureNone, Gate: domain.GateNone}
	}
	out := q[0]
	x.outcomes[key] = q[1:]
	return out
}

func (x *fakeExec) RunDeterministic(_ context.Context, step StepSpec, permit *domain.ConsumedPermit) (StepOutcome, error) {
	x.dispatches = append(x.dispatches, step.Key)
	x.permits = append(x.permits, permit)
	if x.events != nil {
		*x.events = append(*x.events, "dispatch:"+step.Key)
	}
	if x.onDispatch != nil {
		x.onDispatch(step)
	}
	out := x.pop(step.Key)
	if out.OK && step.Key == StepDeleteHeld {
		x.held = nil
	}
	if out.OK && step.Key == StepBook {
		x.held = []domain.HeldSummary{
			{HeldID: "held-1", SlotID: step.Params.TargetSlotID, Status: "held"},
		}
	}
	return out, nil
}

func (x *fakeExec) RunCached(_ context.Context, step StepSpec, _ state.CacheEntry) (StepOutcome, error) {
	x.dispatches = append(x.dispatches, "cached:"+step.Key)
	x.permits = append(x.permits, nil)
	if x.events != nil {
		*x.events = append(*x.events, "dispatch:cached:"+step.Key)
	}
	if x.onDispatch != nil {
		x.onDispatch(step)
	}
	if len(x.cached) == 0 {
		return StepOutcome{OK: true, Failure: domain.FailureNone, Gate: domain.GateNone}, nil
	}
	out := x.cached[0]
	x.cached = x.cached[1:]
	return out, nil
}

func (x *fakeExec) VerifyReadBack(_ context.Context, _, targetSlotID string) (state.VerifyResult, domain.FailureKind, error) {
	x.dispatches = append(x.dispatches, "verify:"+targetSlotID)
	x.permits = append(x.permits, nil)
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

func okOutcome() StepOutcome {
	return StepOutcome{OK: true, Failure: domain.FailureNone, Gate: domain.GateNone}
}
func failOutcome(f domain.FailureKind) StepOutcome {
	return StepOutcome{Failure: f, Gate: domain.GateNone}
}
func gateOutcome(g domain.GateKind) StepOutcome {
	return StepOutcome{Failure: domain.FailureGateTriggered, Gate: g}
}
func bookedVerify(slotID string) verifyReply {
	return verifyReply{result: state.VerifyResult{
		Verified: true, HeldID: "held-1", ObservedSlotID: slotID,
		VerifiedAt: testFloor, EvidenceHash: "ev-1",
	}}
}

type fakeHarness struct {
	results []agent.AgentStepResult
	calls   int
}

func (h *fakeHarness) Execute(context.Context, agent.AgentStepRequest, agent.ToolProxy) (agent.AgentStepResult, error) {
	h.calls++
	if len(h.results) == 0 {
		return agent.AgentStepResult{
			Outcome: domain.AgentOutcomeActionDone,
			Failure: domain.FailureNone, Gate: domain.GateNone,
			Usage: agent.Usage{InputTokens: 10, OutputTokens: 5, CostMicros: 100},
		}, nil
	}
	r := h.results[0]
	h.results = h.results[1:]
	return r, nil
}

type fakeTools struct{}

func (fakeTools) Execute(context.Context, agent.ToolAction) (agent.ToolResult, error) {
	return agent.ToolResult{OK: true, Failure: domain.FailureNone, Gate: domain.GateNone}, nil
}

func newTestEngine(st *fakeState, harness *fakeHarness, sleeps *[]time.Duration) *Engine {
	var mgr *agent.Manager
	if harness != nil {
		mgr = agent.NewManager(st, harness, nil, nil)
	}
	return New(st, mgr, domain.NewFakeClock(testFloor), nil, nil,
		WithSleeper(func(_ context.Context, d time.Duration) error {
			if sleeps != nil {
				*sleeps = append(*sleeps, d)
			}
			return nil
		}))
}

func countDispatch(x *fakeExec, key string) int {
	n := 0
	for _, d := range x.dispatches {
		if d == key {
			n++
		}
	}
	return n
}

// --- book saga --------------------------------------------------------

func TestEngineBookHappyPathIntentBeforeDispatch(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.events = &st.events
	x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusBooked || res.Tier != domain.TierDeterministic {
		t.Fatalf("res = %+v, want booked/deterministic", res)
	}
	// Intent strictly before dispatch, attempt after, per step.
	joined := strings.Join(st.events, " ")
	for _, want := range []string{
		"intent:0:1:prepare_book:deterministic dispatch:prepare_book attempt:0:1:none",
		"intent:1:1:book:deterministic dispatch:book attempt:1:1:none",
		"complete:booked",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("events %q missing %q", joined, want)
		}
	}
	if countDispatch(x, StepBook) != 1 {
		t.Errorf("book dispatches = %d, want 1", countDispatch(x, StepBook))
	}
}

func TestEngineBookAskModeRequestsApprovalNoDispatch(t *testing.T) {
	watch := testWatch(domain.PolicyModeAsk)
	st := newFakeState(watch)
	x := newFakeExec()
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusAwaitingApproval || res.ApprovalID == "" {
		t.Fatalf("res = %+v, want awaiting_approval with ID", res)
	}
	if len(x.dispatches) != 0 || len(st.intents) != 0 {
		t.Fatalf("dispatches=%v intents=%v, want none in ASK", x.dispatches, st.intents)
	}
}

func TestEngineBookStaleTermsCapsAutoToAsk(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	terms := st.snap.ActivePolicy.Terms["weversejp"]
	terms.Posture = domain.TermsStale
	st.snap.ActivePolicy.Terms["weversejp"] = terms
	x := newFakeExec()
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusAwaitingApproval {
		t.Fatalf("res = %+v, want awaiting_approval on stale terms", res)
	}
	if len(x.dispatches) != 0 {
		t.Fatalf("dispatches = %v, want none", x.dispatches)
	}
}

func TestEngineBookIntentFailureRefusesDispatch(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	st.intentErr = errors.New("journal fsync failed")
	x := newFakeExec()
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err == nil {
		t.Fatalf("want error from intent/pause path")
	}
	if res.Status != domain.StatusNeedsHuman {
		t.Fatalf("res = %+v, want needs_human", res)
	}
	if len(x.dispatches) != 0 {
		t.Fatalf("dispatches = %v, want none after intent failure", x.dispatches)
	}
}

func TestLadderSiteChangedCacheHit(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	st.cacheEntry = &state.CacheEntry{
		CacheID: "cache-1", Provider: "weversejp", AccountID: "acct-1",
		ActionKey: StepPrepareBook,
		Recipe:    state.CompileRecipe{ActionKey: StepPrepareBook},
	}
	x := newFakeExec()
	x.outcomes[StepPrepareBook] = []StepOutcome{failOutcome(domain.FailureSiteChanged)}
	x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusBooked || res.Tier != domain.TierObserveActCache {
		t.Fatalf("res = %+v, want booked/observe_act_cache", res)
	}
	if countDispatch(x, "cached:"+StepPrepareBook) != 1 {
		t.Fatalf("dispatches = %v, want one cached prepare", x.dispatches)
	}
	// Bound lookup: per-account, params+target bound (store derivation).
	if len(st.cacheLookup) != 1 {
		t.Fatalf("cache lookups = %v", st.cacheLookup)
	}
	parts := strings.Split(st.cacheLookup[0], "|")
	wantParams := domain.StepParams{
		EndpointName: StepPrepareBook, TargetSlotID: testTarget.SlotID,
		ZoneCode: testTarget.Zone, Quantity: 1, SecretRef: "ref:provider-login",
	}.CanonicalHash()
	wantTarget := cacheTargetHash("weversejp", "acct-1", "event-1", testTarget.SlotID)
	if parts[0] != "watch-1" || parts[1] != "weversejp" || parts[2] != "acct-1" ||
		parts[3] != StepPrepareBook || parts[4] != wantParams || parts[5] != wantTarget {
		t.Errorf("cache lookup binding = %v, want watch/provider/account/step/%s/%s",
			parts, wantParams, wantTarget)
	}
}

func TestLadderCacheMissAgentSuccessProposesCompileDown(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch) // cache miss
	x := newFakeExec()
	x.outcomes[StepPrepareBook] = []StepOutcome{failOutcome(domain.FailureSiteChanged)}
	x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
	recipe := &state.CompileRecipe{
		ActionKey:  StepPrepareBook,
		Steps:      []state.RecipeAction{{Kind: "click", EndpointName: "benefits_page", Selector: "#go"}},
		RecipeHash: "recipe-hash-1",
	}
	harness := &fakeHarness{results: []agent.AgentStepResult{{
		Outcome: domain.AgentOutcomeActionDone, Failure: domain.FailureNone,
		Gate: domain.GateNone, ProposedRecipe: recipe,
		Usage: agent.Usage{InputTokens: 10, CostMicros: 50},
	}}}
	eng := newTestEngine(st, harness, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusBooked || res.Tier != domain.TierAgentStep {
		t.Fatalf("res = %+v, want booked/agent_step", res)
	}
	if harness.calls != 1 {
		t.Fatalf("harness calls = %d, want 1", harness.calls)
	}
	if len(st.proposals) != 1 || st.proposals[0].ActionKey != StepPrepareBook {
		t.Fatalf("proposals = %+v, want one prepare_book recipe", st.proposals)
	}
	// Proposal strictly after booked completion.
	joined := strings.Join(st.events, " ")
	if strings.Index(joined, "complete:booked") > strings.Index(joined, "propose:") {
		t.Errorf("events %q: propose before booked", joined)
	}
	// Tier sequence on seq 0: deterministic -> agent_step (cache miss
	// fabricates no cache attempt), monotonic.
	var tiers []domain.Tier
	for _, in := range st.intents {
		if in.Seq == 0 {
			tiers = append(tiers, in.Tier)
		}
	}
	if len(tiers) != 2 || tiers[0] != domain.TierDeterministic || tiers[1] != domain.TierAgentStep {
		t.Errorf("seq0 tiers = %v", tiers)
	}
}

func TestLadderGateHumanPauseNoEscalation(t *testing.T) {
	// Rev 8: captcha is AI-first (covered in captcha_test.go);
	// OTP remains human-first with zero agent escalation.
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.outcomes[StepPrepareBook] = []StepOutcome{gateOutcome(domain.GateOTP)}
	harness := &fakeHarness{}
	eng := newTestEngine(st, harness, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusNeedsHuman || res.Gate != domain.GateOTP ||
		res.Tier != domain.TierHumanPause || res.PauseID == "" {
		t.Fatalf("res = %+v, want needs_human/otp/human_pause", res)
	}
	if harness.calls != 0 || countDispatch(x, StepBook) != 0 {
		t.Fatalf("harness=%d dispatches=%v, want no escalation/dispatch", harness.calls, x.dispatches)
	}
}

func TestLadderTransientRetrySameTierBounded(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.outcomes[StepPrepareBook] = []StepOutcome{
		failOutcome(domain.FailureTransientNet),
		failOutcome(domain.FailureRateLimited),
		okOutcome(),
	}
	x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
	var sleeps []time.Duration
	eng := newTestEngine(st, nil, &sleeps)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked after transient retries", res)
	}
	if countDispatch(x, StepPrepareBook) != 3 {
		t.Fatalf("prepare dispatches = %v, want 3", x.dispatches)
	}
	for _, in := range st.intents {
		if in.Seq == 0 && in.Tier != domain.TierDeterministic {
			t.Errorf("transient retry escalated tier: %+v", in)
		}
	}
}

func TestLadderAbortFailuresNeverEscalate(t *testing.T) {
	for _, failure := range []domain.FailureKind{
		domain.FailureSlotUnavailable, domain.FailureOptimisticRace,
		domain.FailurePolicyBlocked, domain.FailureFixtureUnverified,
	} {
		watch := testWatch(domain.PolicyModeAuto)
		st := newFakeState(watch)
		x := newFakeExec()
		x.outcomes[StepPrepareBook] = []StepOutcome{failOutcome(failure)}
		harness := &fakeHarness{}
		eng := newTestEngine(st, harness, nil)
		res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
		if err != nil {
			t.Fatalf("%s: %v", failure, err)
		}
		if res.Status != domain.StatusFailed || res.Failure != failure {
			t.Errorf("%s: res = %+v, want failed/%s", failure, res, failure)
		}
		if harness.calls != 0 || len(st.cacheLookup) != 0 {
			t.Errorf("%s: escalated (harness=%d lookups=%v)", failure, harness.calls, st.cacheLookup)
		}
	}
}

// --- O10 post-mutating-step table -------------------------------------

func TestEngineOnceAmbiguousVerifyGraceBookedNoRetry(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.outcomes[StepBook] = []StepOutcome{{
		Failure: domain.FailureAmbiguousSubmit, Gate: domain.GateNone, Ambiguous: true,
	}}
	// Read model lags twice, then proves the booking.
	x.verify = []verifyReply{{}, {}, bookedVerify(testTarget.SlotID)}
	var sleeps []time.Duration
	eng := newTestEngine(st, nil, &sleeps)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked via grace verify", res)
	}
	if countDispatch(x, StepBook) != 1 {
		t.Fatalf("book dispatches = %d, want exactly 1 (no blind retry)", countDispatch(x, StepBook))
	}
	if len(sleeps) != 2 || sleeps[0] != time.Second || sleeps[1] != time.Second {
		t.Errorf("grace sleeps = %v, want [1s 1s] (offsets 0,1,2)", sleeps)
	}
}

func TestEngineOnceAmbiguousVerifyNothingHumanNeverRetry(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.outcomes[StepBook] = []StepOutcome{{
		Failure: domain.FailureAmbiguousSubmit, Gate: domain.GateNone, Ambiguous: true,
	}}
	// Verify always nothing held: grace exhausts (5 attempts).
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusNeedsHuman {
		t.Fatalf("res = %+v, want needs_human after grace", res)
	}
	if countDispatch(x, StepBook) != 1 {
		t.Fatalf("book dispatches = %d, want 1", countDispatch(x, StepBook))
	}
	if got := countDispatch(x, "verify:"+testTarget.SlotID); got != 5 {
		t.Errorf("verify attempts = %d, want 5 (0/1/2/4/8s)", got)
	}
	if len(st.completed) != 0 {
		t.Errorf("completed = %v, want no terminal completion", st.completed)
	}
}

func TestEngineOnceSuccessButVerifyDifferentSlotHuman(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.verify = []verifyReply{{result: state.VerifyResult{
		Verified: true, HeldID: "held-9", ObservedSlotID: "slot-other",
	}}}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusNeedsHuman {
		t.Fatalf("res = %+v, want needs_human (different slot held)", res)
	}
	if countDispatch(x, StepBook) != 1 {
		t.Fatalf("book dispatches = %d, want 1", countDispatch(x, StepBook))
	}
}

func TestEnginePartialGuardMutatingFailureFingerprintChanged(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.outcomes[StepPrepareBook] = []StepOutcome{failOutcome(domain.FailureUnknown)}
	x.onDispatch = func(step StepSpec) {
		if step.Key == StepPrepareBook {
			x.fpLabel = "state-mutated"
		}
	}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusPartialEffectsBlocked {
		t.Fatalf("res = %+v, want partial_effects_blocked", res)
	}
	if !st.partial {
		t.Errorf("store fake did not derive partial from attempt")
	}
	if countDispatch(x, StepBook) != 0 {
		t.Errorf("book dispatched after partial: %v", x.dispatches)
	}
}

func TestEnginePartialGuardSnapshotErrorAfterMutatingFailure(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.outcomes[StepBook] = []StepOutcome{failOutcome(domain.FailureTransientNet)}
	// Snapshots: prepare pre, book pre succeed; post-book snapshot fails.
	x.onDispatch = func(step StepSpec) {
		if step.Key == StepBook {
			x.snapErr = errors.New("read-back down")
		}
	}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusPartialEffectsBlocked {
		t.Fatalf("res = %+v, want partial on snapshot error", res)
	}
	if countDispatch(x, StepBook) != 1 {
		t.Errorf("book dispatches = %d, want 1 (transient once never retries)", countDispatch(x, StepBook))
	}
}

func TestEngineOnceExplicitFailureUnchangedAbortsClean(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.outcomes[StepBook] = []StepOutcome{failOutcome(domain.FailureSlotUnavailable)}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusFailed || res.Failure != domain.FailureSlotUnavailable {
		t.Fatalf("res = %+v, want failed/slot_unavailable", res)
	}
}

func TestEngineForceStopBeforeOnceCompletesFailed(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	ctx, cancel := context.WithCancelCause(context.Background())
	x.outcomes[StepPrepareBook] = []StepOutcome{failOutcome(domain.FailureTransientNet)}
	x.onDispatch = func(step StepSpec) {
		if step.Key == StepPrepareBook {
			cancel(ErrPolicyForceStopped)
		}
	}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteBook(ctx, testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusFailed || res.Failure != domain.FailurePolicyBlocked {
		t.Fatalf("res = %+v, want failed/policy_blocked on force-stop", res)
	}
	if countDispatch(x, StepBook) != 0 {
		t.Errorf("book dispatched after force-stop: %v", x.dispatches)
	}
}

// --- change saga ------------------------------------------------------

func TestChangeHappyPathPermitBoundDeleteThenBook(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.events = &st.events
	// Verify after delete: nothing held. Verify after book: target.
	x.verify = []verifyReply{{}, bookedVerify(testTarget.SlotID)}
	x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testHeld.SlotID, Status: "held"}}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteChange(context.Background(), testLease(), watch,
		"obs-1", testHeld, testTarget, x)
	if err != nil {
		t.Fatalf("ExecuteChange: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked", res)
	}
	joined := strings.Join(st.events, " ")
	for _, want := range []string{
		"prepare:obs-1:slot-target:slot-held",
		"intent:0:1:delete_held:deterministic consume:permit-1:slot-held dispatch:delete_held",
		"intent:1:1:prepare_book:deterministic dispatch:prepare_book",
		"intent:2:1:book:deterministic dispatch:book",
		"complete:booked",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("events %q missing %q", joined, want)
		}
	}
	// Permit only on the delete dispatch.
	for i, d := range x.dispatches {
		if d == StepDeleteHeld && x.permits[i] == nil {
			t.Errorf("delete dispatch without permit")
		}
		if d != StepDeleteHeld && x.permits[i] != nil {
			t.Errorf("permit leaked to %s dispatch", d)
		}
	}
	if st.changerHeld {
		t.Errorf("changer lease still held after booked change")
	}
	if !st.permitBurned {
		t.Errorf("permit not burned")
	}
}

func TestChangeAskRequestsApprovalBeforeChanger(t *testing.T) {
	watch := testWatch(domain.PolicyModeAsk)
	st := newFakeState(watch)
	x := newFakeExec()
	x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testHeld.SlotID, Status: "held"}}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteChange(context.Background(), testLease(), watch,
		"obs-1", testHeld, testTarget, x)
	if err != nil {
		t.Fatalf("ExecuteChange: %v", err)
	}
	if res.Status != domain.StatusAwaitingApproval {
		t.Fatalf("res = %+v, want awaiting_approval", res)
	}
	if st.changerHeld || st.permitIssued || len(x.dispatches) != 0 {
		t.Errorf("changer/permit/dispatch touched in ASK: held=%v issued=%v disp=%v",
			st.changerHeld, st.permitIssued, x.dispatches)
	}
	if len(st.approvals) != 1 || st.approvals[0].Kind != domain.ApprovalAskChange {
		t.Errorf("approvals = %+v, want one ask_change", st.approvals)
	}
}

func TestChangeDeleteFailsBurnedPermitHumanChangerHeld(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.outcomes[StepDeleteHeld] = []StepOutcome{failOutcome(domain.FailureSlotUnavailable)}
	x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testHeld.SlotID, Status: "held"}}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteChange(context.Background(), testLease(), watch,
		"obs-1", testHeld, testTarget, x)
	if err != nil {
		t.Fatalf("ExecuteChange: %v", err)
	}
	if res.Status != domain.StatusNeedsHuman {
		t.Fatalf("res = %+v, want needs_human on burned permit", res)
	}
	if !st.changerHeld || st.released != 0 {
		t.Errorf("changer released on delete failure: held=%v released=%d", st.changerHeld, st.released)
	}
	if countDispatch(x, StepDeleteHeld) != 1 || countDispatch(x, StepBook) != 0 {
		t.Errorf("dispatches = %v, want one delete, no book", x.dispatches)
	}
}

func TestChangeDeleteAmbiguousHeldStillPresentHuman(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.outcomes[StepDeleteHeld] = []StepOutcome{{
		Failure: domain.FailureAmbiguousSubmit, Gate: domain.GateNone, Ambiguous: true,
	}}
	// Verify keeps seeing the held slot (different from target).
	heldVerify := verifyReply{result: state.VerifyResult{
		Verified: true, HeldID: "held-1", ObservedSlotID: testHeld.SlotID,
	}}
	x.verify = []verifyReply{heldVerify, heldVerify, heldVerify, heldVerify, heldVerify}
	x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testHeld.SlotID, Status: "held"}}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteChange(context.Background(), testLease(), watch,
		"obs-1", testHeld, testTarget, x)
	if err != nil {
		t.Fatalf("ExecuteChange: %v", err)
	}
	if res.Status != domain.StatusNeedsHuman {
		t.Fatalf("res = %+v, want needs_human", res)
	}
	if countDispatch(x, StepDeleteHeld) != 1 || countDispatch(x, StepBook) != 0 {
		t.Errorf("dispatches = %v, want one delete, no book over held slot", x.dispatches)
	}
	if !st.changerHeld {
		t.Errorf("changer released while held state unproven")
	}
}

func TestChangeDeleteOKBookFailsSlotLostChangerHeld(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.outcomes[StepBook] = []StepOutcome{failOutcome(domain.FailureSlotUnavailable)}
	x.verify = []verifyReply{{}} // held gone after delete
	x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testHeld.SlotID, Status: "held"}}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteChange(context.Background(), testLease(), watch,
		"obs-1", testHeld, testTarget, x)
	if err != nil {
		t.Fatalf("ExecuteChange: %v", err)
	}
	if res.Status != domain.StatusChangeSlotLostNeedsHuman {
		t.Fatalf("res = %+v, want change_slot_lost_needs_human", res)
	}
	if !st.changerHeld || st.released != 0 {
		t.Errorf("changer must stay held on slot-lost: held=%v released=%d", st.changerHeld, st.released)
	}
}

func TestChangePrepareFailureHumanNoDispatch(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	st.prepareErr = errors.New("changer lease held")
	x := newFakeExec()
	x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testHeld.SlotID, Status: "held"}}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteChange(context.Background(), testLease(), watch,
		"obs-1", testHeld, testTarget, x)
	if err == nil {
		t.Fatalf("want prepare error joined")
	}
	if res.Status != domain.StatusNeedsHuman {
		t.Fatalf("res = %+v, want needs_human", res)
	}
	if len(x.dispatches) != 0 {
		t.Errorf("dispatches = %v, want none", x.dispatches)
	}
}

// --- verify-only / resume / recover -----------------------------------

func orphanRun() state.RunRecord {
	return state.RunRecord{
		RunID: "run-orphan", WatchID: "watch-1", RunKind: domain.RunKindBook,
		Provider: "weversejp", AccountID: "acct-1",
		TargetSlotID: testTarget.SlotID, TargetStartsAt: testTarget.StartsAt,
		Status: domain.StatusOrphaned,
	}
}

func TestVerifyOnlyBooked(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteVerifyOnly(context.Background(), testLease(), watch, orphanRun(), x)
	if err != nil {
		t.Fatalf("ExecuteVerifyOnly: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked", res)
	}
	for _, in := range st.intents {
		if in.IdempotencyClass != domain.IdempotencyRead {
			t.Errorf("verify-only recorded non-read intent: %+v", in)
		}
	}
	if countDispatch(x, StepBook) != 0 || countDispatch(x, StepPrepareBook) != 0 {
		t.Errorf("mutating dispatch in verify-only: %v", x.dispatches)
	}
}

func TestVerifyOnlyClearNothingAndDifferentSlot(t *testing.T) {
	for name, verify := range map[string][]verifyReply{
		"nothing": {{}, {}, {}, {}, {}},
		"different": {{result: state.VerifyResult{
			Verified: true, HeldID: "held-2", ObservedSlotID: "slot-other",
		}}},
	} {
		watch := testWatch(domain.PolicyModeAuto)
		st := newFakeState(watch)
		x := newFakeExec()
		x.verify = verify
		eng := newTestEngine(st, nil, nil)
		res, err := eng.ExecuteVerifyOnly(context.Background(), testLease(), watch, orphanRun(), x)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if res.Status != domain.StatusVerifiedClear {
			t.Errorf("%s: res = %+v, want verified_clear", name, res)
		}
	}
}

func TestVerifyOnlyVerifyErrorFailsWithoutResolving(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	errReply := verifyReply{failure: domain.FailureTransientNet, err: errors.New("read down")}
	x.verify = []verifyReply{errReply, errReply, errReply, errReply, errReply}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteVerifyOnly(context.Background(), testLease(), watch, orphanRun(), x)
	if err != nil {
		t.Fatalf("ExecuteVerifyOnly: %v", err)
	}
	if res.Status != domain.StatusFailed {
		t.Fatalf("res = %+v, want failed (orphan unresolved)", res)
	}
}

func TestResumeAfterApprovalBookExecutes(t *testing.T) {
	watch := testWatch(domain.PolicyModeAsk)
	st := newFakeState(watch)
	x := newFakeExec()
	x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
	run := state.RunRecord{
		RunID: "run-1", WatchID: "watch-1", RunKind: domain.RunKindBook,
		Provider: "weversejp", AccountID: "acct-1",
		TargetSlotID: testTarget.SlotID, TargetStartsAt: testTarget.StartsAt,
		FloorAt: testFloor, Status: domain.StatusRunning,
	}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ResumeAfterApproval(context.Background(), testLease(), run, "appr-1", ResumeInput{Phase: ResumePhaseBeforeBook}, x, fakeTools{})
	if err != nil {
		t.Fatalf("ResumeAfterApproval: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked", res)
	}
	if len(st.approvals) != 0 {
		t.Errorf("resume re-requested approval: %+v", st.approvals)
	}
	for _, in := range st.intents {
		if in.Seq < 100 {
			t.Errorf("resume step seq %d collides with pre-suspension seqs", in.Seq)
		}
	}
}

func TestResumeAfterPauseAlreadyBookedNoDispatch(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
	run := state.RunRecord{
		RunID: "run-1", WatchID: "watch-1", RunKind: domain.RunKindBook,
		Provider: "weversejp", AccountID: "acct-1",
		TargetSlotID: testTarget.SlotID, TargetStartsAt: testTarget.StartsAt,
		FloorAt: testFloor, Status: domain.StatusRunning,
	}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ResumeAfterPause(context.Background(), testLease(), run, "pause-1", ResumeInput{Phase: ResumePhaseBeforeBook}, x, fakeTools{})
	if err != nil {
		t.Fatalf("ResumeAfterPause: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked", res)
	}
	if countDispatch(x, StepBook) != 0 || countDispatch(x, StepPrepareBook) != 0 {
		t.Errorf("dispatch after proven booking: %v", x.dispatches)
	}
}

func TestRecoverUnconfirmedOnceVerifyOrHuman(t *testing.T) {
	unconfirmed := state.UnconfirmedOnce{
		RunID: "run-1", LeaseID: "lease-1", LeaseGen: 3, WatchID: "watch-1",
		StepSeq: 1, AttemptNo: 1, StepKey: StepBook,
		Params: domain.StepParams{EndpointName: StepBook, TargetSlotID: testTarget.SlotID},
	}
	for name, verify := range map[string][]verifyReply{
		"booked":  {bookedVerify(testTarget.SlotID)},
		"nothing": {{}, {}, {}, {}, {}},
	} {
		watch := testWatch(domain.PolicyModeAuto)
		st := newFakeState(watch)
		x := newFakeExec()
		x.verify = verify
		eng := newTestEngine(st, nil, nil)
		res, err := eng.RecoverUnconfirmedOnce(context.Background(), testLease(), unconfirmed, x)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := domain.StatusBooked
		if name == "nothing" {
			want = domain.StatusNeedsHuman
		}
		if res.Status != want {
			t.Errorf("%s: res = %+v, want %s", name, res, want)
		}
		if countDispatch(x, StepBook) != 0 {
			t.Errorf("%s: once step re-dispatched on recovery", name)
		}
	}
}

// --- property test ------------------------------------------------------

// TestPropertyTierMonotonicityAndNoOnceDoubleDispatch randomizes
// prepare/book outcomes and fingerprint movement over many book
// sagas and asserts the load-bearing invariants on every run:
// per-seq tier ranks never decrease, the once book step dispatches
// at most once, booked implies verify proved the target, and no
// dispatch happens after a partial-effects attempt.
func TestPropertyTierMonotonicityAndNoOnceDoubleDispatch(t *testing.T) {
	rng := rand.New(rand.NewSource(20261220))
	failures := []domain.FailureKind{
		domain.FailureSiteChanged, domain.FailureTransientNet,
		domain.FailureRateLimited, domain.FailureSlotUnavailable,
		domain.FailureUnknown, domain.FailureAuthExpired,
		domain.FailureOptimisticRace, domain.FailureDeadlineExceeded,
	}
	for iter := 0; iter < 300; iter++ {
		watch := testWatch(domain.PolicyModeAuto)
		st := newFakeState(watch)
		if rng.Intn(2) == 0 {
			st.cacheEntry = &state.CacheEntry{
				CacheID: "cache-1", Provider: "weversejp", AccountID: "acct-1",
				ActionKey: StepPrepareBook,
				Recipe:    state.CompileRecipe{ActionKey: StepPrepareBook},
			}
		}
		x := newFakeExec()
		x.events = &st.events
		mutate := rng.Intn(4) == 0
		x.onDispatch = func(step StepSpec) {
			if mutate {
				x.fpLabel = "state-mutated"
			}
		}
		randomOutcomes := func(n int) []StepOutcome {
			var out []StepOutcome
			for i := 0; i < n; i++ {
				switch rng.Intn(5) {
				case 0:
					out = append(out, okOutcome())
				case 1:
					out = append(out, gateOutcome(domain.GateCaptcha))
				default:
					out = append(out, failOutcome(failures[rng.Intn(len(failures))]))
				}
			}
			return out
		}
		x.outcomes[StepPrepareBook] = randomOutcomes(6)
		x.cached = randomOutcomes(3)
		bookOutcome := okOutcome()
		switch rng.Intn(4) {
		case 1:
			bookOutcome = StepOutcome{Failure: domain.FailureAmbiguousSubmit, Gate: domain.GateNone, Ambiguous: true}
		case 2:
			bookOutcome = failOutcome(failures[rng.Intn(len(failures))])
		case 3:
			bookOutcome = gateOutcome(domain.GateOTP)
		}
		x.outcomes[StepBook] = []StepOutcome{bookOutcome}
		if rng.Intn(2) == 0 {
			x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
		}
		harness := &fakeHarness{}
		if rng.Intn(2) == 0 {
			harness.results = []agent.AgentStepResult{{
				Outcome: domain.AgentOutcomeNeedHuman,
				Failure: domain.FailureUnknown, Gate: domain.GateNone,
				Usage: agent.Usage{InputTokens: 1, CostMicros: 1},
			}}
		}
		eng := newTestEngine(st, harness, nil)
		res, _ := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})

		if got := countDispatch(x, StepBook); got > 1 {
			t.Fatalf("iter %d: book dispatched %d times", iter, got)
		}
		ranks := map[int]int{}
		for _, in := range st.intents {
			rank, err := domain.TierRank(in.Tier)
			if err != nil {
				t.Fatalf("iter %d: invalid tier %q", iter, in.Tier)
			}
			if prev, ok := ranks[in.Seq]; ok && rank < prev {
				t.Fatalf("iter %d: seq %d tier rank decreased %d -> %d", iter, in.Seq, prev, rank)
			}
			ranks[in.Seq] = rank
			if in.IdempotencyClass == domain.IdempotencyOnce && in.Tier != domain.TierDeterministic {
				t.Fatalf("iter %d: once step at tier %s", iter, in.Tier)
			}
		}
		if res.Status == domain.StatusBooked {
			if res.Verify == nil || !bookedAccept(testTarget.SlotID)(*res.Verify) {
				t.Fatalf("iter %d: booked without target verify: %+v", iter, res)
			}
		}
		// No dispatch after a partial-effects attempt record.
		partialSeen := false
		for _, ev := range st.events {
			if strings.HasPrefix(ev, "dispatch:") && partialSeen {
				t.Fatalf("iter %d: dispatch after partial attempt: %v", iter, st.events)
			}
			if strings.HasPrefix(ev, "attempt:") && strings.HasSuffix(ev, ":partial_effects") {
				partialSeen = true
			}
		}
	}
}

// --- fakesite-backed executor -----------------------------------------
// A minimal provider adapter over the loopback fakesite, standing
// in for the T5.3a execnode adapter: structured status/gate-header
// mapping only, no prose parsing. Delete maps the held slot to its
// reservation_id via read-back, as a real adapter must.

type fakesiteExec struct {
	base   string
	cookie *http.Cookie
	client *http.Client
}

func newFakesiteExec(srv *fakesite.Server) *fakesiteExec {
	return &fakesiteExec{
		base: srv.URL(), cookie: srv.SessionCookie(),
		client: &http.Client{},
	}
}

func (x *fakesiteExec) do(ctx context.Context, method, path string, body any) (int, http.Header, []byte, error) {
	var reader io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, x.base+path, reader)
	if err != nil {
		return 0, nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.AddCookie(x.cookie)
	resp, err := x.client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, data, err
}

func gateFromHeader(h http.Header) domain.GateKind {
	if h == nil || h.Get(fakesite.HeaderSlotGate) == "" {
		return domain.GateNone
	}
	return domain.ParseGateTolerant(h.Get(fakesite.HeaderSlotGate))
}

func (x *fakesiteExec) reservations(ctx context.Context) ([]fakesite.HeldReservation, domain.GateKind, error) {
	status, header, data, err := x.do(ctx, http.MethodGet, fakesite.PathReservations, nil)
	if err != nil {
		return nil, domain.GateNone, err
	}
	if gate := gateFromHeader(header); gate != domain.GateNone {
		return nil, gate, nil
	}
	if status != http.StatusOK {
		return nil, domain.GateNone, fmt.Errorf("reservations status %d", status)
	}
	var body struct {
		Reservations []fakesite.HeldReservation `json:"reservations"`
	}
	if err := json.Unmarshal(data, &body); err != nil {
		return nil, domain.GateNone, err
	}
	return body.Reservations, domain.GateNone, nil
}

func (x *fakesiteExec) Snapshot(ctx context.Context) (domain.StateSnapshot, error) {
	held, gate, err := x.reservations(ctx)
	if err != nil {
		return domain.StateSnapshot{}, err
	}
	if gate != domain.GateNone {
		return domain.StateSnapshot{}, fmt.Errorf("snapshot gate %s", gate)
	}
	snap := domain.StateSnapshot{AccountID: "acct-1", RouteKey: "benefits"}
	for _, h := range held {
		snap.Held = append(snap.Held, domain.HeldSummary{
			HeldID: h.ReservationID, SlotID: h.SlotID, Status: "held",
		})
	}
	return snap, nil
}

func (x *fakesiteExec) RunDeterministic(ctx context.Context, step StepSpec, permit *domain.ConsumedPermit) (StepOutcome, error) {
	switch step.Key {
	case StepPrepareBook:
		status, header, _, err := x.do(ctx, http.MethodGet, fakesite.PathSlots, nil)
		if err != nil {
			return StepOutcome{Failure: domain.FailureTransientNet, Gate: domain.GateNone}, nil
		}
		if gate := gateFromHeader(header); gate != domain.GateNone {
			return gateOutcome(gate), nil
		}
		if status != http.StatusOK {
			return failOutcome(domain.FailureUnknown), nil
		}
		return okOutcome(), nil
	case StepBook:
		status, header, _, err := x.do(ctx, http.MethodPost, fakesite.PathReserve,
			map[string]string{"slot_id": step.Params.TargetSlotID})
		if err != nil {
			// Client deadline after dispatch: ambiguous once.
			return StepOutcome{Failure: domain.FailureAmbiguousSubmit, Gate: domain.GateNone, Ambiguous: true}, nil
		}
		if gate := gateFromHeader(header); gate != domain.GateNone {
			return gateOutcome(gate), nil
		}
		switch status {
		case http.StatusCreated:
			return okOutcome(), nil
		case http.StatusConflict:
			return failOutcome(domain.FailureOptimisticRace), nil
		case http.StatusNotFound:
			return failOutcome(domain.FailureSlotUnavailable), nil
		default:
			return failOutcome(domain.FailureUnknown), nil
		}
	case StepDeleteHeld:
		if permit == nil {
			return failOutcome(domain.FailurePolicyBlocked), nil
		}
		held, gate, err := x.reservations(ctx)
		if err != nil {
			return StepOutcome{Failure: domain.FailureAmbiguousSubmit, Gate: domain.GateNone, Ambiguous: true}, nil
		}
		if gate != domain.GateNone {
			return gateOutcome(gate), nil
		}
		reservationID := ""
		for _, h := range held {
			if h.SlotID == step.Params.HeldID {
				reservationID = h.ReservationID
			}
		}
		if reservationID == "" {
			return failOutcome(domain.FailureSlotUnavailable), nil
		}
		status, header, _, err := x.do(ctx, http.MethodDelete,
			fakesite.ReservationDeletePath(reservationID), nil)
		if err != nil {
			return StepOutcome{Failure: domain.FailureAmbiguousSubmit, Gate: domain.GateNone, Ambiguous: true}, nil
		}
		if gate := gateFromHeader(header); gate != domain.GateNone {
			return gateOutcome(gate), nil
		}
		if status == http.StatusOK {
			return okOutcome(), nil
		}
		return failOutcome(domain.FailureUnknown), nil
	default:
		return failOutcome(domain.FailureUnknown), nil
	}
}

func (x *fakesiteExec) RunCached(context.Context, StepSpec, state.CacheEntry) (StepOutcome, error) {
	return failOutcome(domain.FailureSiteChanged), nil
}

func (x *fakesiteExec) VerifyReadBack(ctx context.Context, _, _ string) (state.VerifyResult, domain.FailureKind, error) {
	held, gate, err := x.reservations(ctx)
	if err != nil {
		return state.VerifyResult{}, domain.FailureTransientNet, err
	}
	if gate != domain.GateNone {
		if gate == domain.GateAuth {
			return state.VerifyResult{}, domain.FailureAuthExpired, nil
		}
		return state.VerifyResult{}, domain.FailureGateTriggered, nil
	}
	if len(held) == 0 {
		return state.VerifyResult{VerifiedAt: testFloor}, domain.FailureNone, nil
	}
	return state.VerifyResult{
		Verified: true, HeldID: held[0].ReservationID,
		ObservedSlotID: held[0].SlotID, VerifiedAt: testFloor,
		EvidenceHash: "fakesite-readback",
	}, domain.FailureNone, nil
}

func fakesiteSlots() []domain.Slot {
	return []domain.Slot{testTarget, {
		SlotID: testHeld.SlotID, EventKey: "event-1",
		StartsAt: testHeld.StartsAt, Capacity: 5, Reservable: true,
		Zone: "A", ZonePriority: 1,
	}}
}

func countRequests(srv *fakesite.Server, method, path string) int {
	n := 0
	for _, r := range srv.RequestLog() {
		if r.Method == method && r.Path == path {
			n++
		}
	}
	return n
}

func TestEngineFakesiteBookHappyPath(t *testing.T) {
	srv := fakesite.New(t)
	srv.SetSlots(fakesiteSlots())
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch,
		testTarget, newFakesiteExec(srv), fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked", res)
	}
	if held := srv.HeldReservations(); len(held) != 1 || held[0].SlotID != testTarget.SlotID {
		t.Fatalf("held = %+v", held)
	}
	if n := countRequests(srv, http.MethodPost, fakesite.PathReserve); n != 1 {
		t.Errorf("reserve POSTs = %d, want 1", n)
	}
}

func TestEngineFakesiteAmbiguousTimeoutGraceNoDoublePost(t *testing.T) {
	srv := fakesite.New(t)
	srv.SetSlots(fakesiteSlots())
	srv.SetFault(fakesite.FaultAmbiguousTimeout)
	srv.SetAmbiguousStall(1500 * time.Millisecond)
	srv.SetReadModelLag(2)
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	eng := New(st, nil, domain.NewFakeClock(testFloor), nil, nil,
		WithStepTimeouts(5*time.Second, 200*time.Millisecond, time.Second),
		WithSleeper(func(context.Context, time.Duration) error { return nil }))

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch,
		testTarget, newFakesiteExec(srv), fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked via grace after ambiguous timeout", res)
	}
	if n := countRequests(srv, http.MethodPost, fakesite.PathReserve); n != 1 {
		t.Errorf("reserve POSTs = %d, want exactly 1 (no blind retry)", n)
	}
	if held := srv.HeldReservations(); len(held) != 1 {
		t.Errorf("held = %+v, want one booking", held)
	}
}

func TestEngineFakesitePartialEffectBlocked(t *testing.T) {
	srv := fakesite.New(t)
	srv.SetSlots(fakesiteSlots())
	srv.SetFault(fakesite.FaultPartialEffectErr)
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch,
		testTarget, newFakesiteExec(srv), fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	// Reserve committed then 500: explicit failure + changed
	// fingerprint is partial-effects blocked, human inspection.
	if res.Status != domain.StatusPartialEffectsBlocked {
		t.Fatalf("res = %+v, want partial_effects_blocked", res)
	}
	if n := countRequests(srv, http.MethodPost, fakesite.PathReserve); n != 1 {
		t.Errorf("reserve POSTs = %d, want 1", n)
	}
}

func TestEngineFakesiteGateCaptchaHumanPause(t *testing.T) {
	srv := fakesite.New(t)
	srv.SetSlots(fakesiteSlots())
	srv.SetFault(fakesite.FaultGateCaptcha)
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	eng := newTestEngine(st, nil, nil)

	// Snapshot read-back is gate-blocked, so the engine refuses to
	// dispatch prepare without a fingerprint and pauses for human.
	res, err := eng.ExecuteBook(context.Background(), testLease(), watch,
		testTarget, newFakesiteExec(srv), fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusNeedsHuman {
		t.Fatalf("res = %+v, want needs_human at captcha gate", res)
	}
	if n := countRequests(srv, http.MethodPost, fakesite.PathReserve); n != 0 {
		t.Errorf("reserve POSTs = %d, want 0 behind gate", n)
	}
}

func TestChangeFakesiteDeleteThenBook(t *testing.T) {
	srv := fakesite.New(t)
	srv.SetSlots(fakesiteSlots())
	// Seed the held reservation directly through the fake site.
	seed := newFakesiteExec(srv)
	status, _, _, err := seed.do(context.Background(), http.MethodPost,
		fakesite.PathReserve, map[string]string{"slot_id": testHeld.SlotID})
	if err != nil || status != http.StatusCreated {
		t.Fatalf("seed held: status=%d err=%v", status, err)
	}
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteChange(context.Background(), testLease(), watch,
		"obs-1", testHeld, testTarget, newFakesiteExec(srv))
	if err != nil {
		t.Fatalf("ExecuteChange: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked after change", res)
	}
	held := srv.HeldReservations()
	if len(held) != 1 || held[0].SlotID != testTarget.SlotID {
		t.Fatalf("held = %+v, want only target held", held)
	}
	deletes := 0
	for _, r := range srv.RequestLog() {
		if r.Method == http.MethodDelete {
			deletes++
		}
	}
	if deletes != 1 {
		t.Errorf("DELETEs = %d, want exactly 1", deletes)
	}
	if st.changerHeld {
		t.Errorf("changer still held after booked change")
	}
}

func TestEngineBookHeldGuardAlreadyHeldNoDispatch(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testTarget.SlotID, Status: "held"}}
	x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked via held guard verify", res)
	}
	if countDispatch(x, StepBook) != 0 || countDispatch(x, StepPrepareBook) != 0 {
		t.Errorf("dispatch despite already-held target: %v", x.dispatches)
	}
}

func TestEngineBookHeldGuardDifferentHeldHuman(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testHeld.SlotID, Status: "held"}}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusNeedsHuman {
		t.Fatalf("res = %+v, want needs_human (different slot held)", res)
	}
	if len(x.dispatches) != 0 {
		t.Errorf("dispatches = %v, want none", x.dispatches)
	}
}

func TestChangeHeldAlreadyGoneReleasesChangerBooksDirectly(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec() // held snapshot empty: already gone
	x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteChange(context.Background(), testLease(), watch,
		"obs-1", testHeld, testTarget, x)
	if err != nil {
		t.Fatalf("ExecuteChange: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked", res)
	}
	if st.permitBurned {
		t.Errorf("permit burned despite held already gone")
	}
	if st.released != 1 || st.changerHeld {
		t.Errorf("changer not released: released=%d held=%v", st.released, st.changerHeld)
	}
	if countDispatch(x, StepDeleteHeld) != 0 || countDispatch(x, StepBook) != 1 {
		t.Errorf("dispatches = %v, want no delete, one book", x.dispatches)
	}
}

// --- review-t34 B1/B2 regressions -------------------------------------

func changeRun() state.RunRecord {
	return state.RunRecord{
		RunID: "run-1", WatchID: "watch-1", RunKind: domain.RunKindChange,
		Provider: "weversejp", AccountID: "acct-1",
		TargetSlotID: testTarget.SlotID, TargetStartsAt: testTarget.StartsAt,
		HeldIDBefore: testHeld.SlotID, FloorAt: testFloor,
		Status: domain.StatusRunning,
	}
}

func bookRun() state.RunRecord {
	run := changeRun()
	run.RunKind = domain.RunKindBook
	run.HeldIDBefore = ""
	return run
}

// B2: FailureAmbiguousSubmit without the Ambiguous flag (the
// typed-failure-only adapter shape) must route a book once step
// to VERIFY grace, never to the explicit-failure/failed path.
func TestBookAmbiguousFailureKindWithoutFlagVerifies(t *testing.T) {
	for name, tc := range map[string]struct {
		outcome StepOutcome
		verify  []verifyReply
		want    domain.RunStatus
	}{
		"verify proves booking": {
			outcome: StepOutcome{Failure: domain.FailureAmbiguousSubmit, Gate: domain.GateNone},
			verify:  []verifyReply{bookedVerify(testTarget.SlotID)},
			want:    domain.StatusBooked,
		},
		"verify proves nothing": {
			outcome: StepOutcome{Failure: domain.FailureAmbiguousSubmit, Gate: domain.GateNone},
			verify:  nil, // grace exhausts on nothing-held
			want:    domain.StatusNeedsHuman,
		},
		"ok contradicted by ambiguous failure": {
			outcome: StepOutcome{OK: true, Failure: domain.FailureAmbiguousSubmit, Gate: domain.GateNone},
			verify:  []verifyReply{bookedVerify(testTarget.SlotID)},
			want:    domain.StatusBooked,
		},
	} {
		t.Run(name, func(t *testing.T) {
			watch := testWatch(domain.PolicyModeAuto)
			st := newFakeState(watch)
			x := newFakeExec()
			x.outcomes[StepBook] = []StepOutcome{tc.outcome}
			x.verify = tc.verify
			eng := newTestEngine(st, nil, nil)

			res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
			if err != nil {
				t.Fatalf("ExecuteBook: %v", err)
			}
			if res.Status != tc.want {
				t.Fatalf("res = %+v, want %s", res, tc.want)
			}
			if countDispatch(x, StepBook) != 1 {
				t.Errorf("book dispatches = %d, want exactly 1", countDispatch(x, StepBook))
			}
			if countDispatch(x, "verify:"+testTarget.SlotID) == 0 {
				t.Errorf("no VERIFY read-back for ambiguous once: %v", x.dispatches)
			}
			for _, status := range st.completed {
				if status == domain.StatusFailed {
					t.Errorf("ambiguous once attempted failed completion: %v", st.events)
				}
			}
			// The recorded attempt must carry the ambiguity so the
			// store derives the step ambiguous, not failed.
			found := false
			for _, att := range st.attempts {
				if att.Failure == domain.FailureAmbiguousSubmit && att.Ambiguous {
					found = true
				}
			}
			if !found {
				t.Errorf("no ambiguous attempt recorded: %+v", st.attempts)
			}
		})
	}
}

// B2: same shape on the delete once step.
func TestChangeDeleteAmbiguousFailureKindWithoutFlagVerifies(t *testing.T) {
	heldVerify := verifyReply{result: state.VerifyResult{
		Verified: true, HeldID: "held-1", ObservedSlotID: testHeld.SlotID,
	}}
	for name, tc := range map[string]struct {
		verify []verifyReply
		want   domain.RunStatus
		books  int
	}{
		"held gone proceeds to book": {
			verify: []verifyReply{{}, bookedVerify(testTarget.SlotID)},
			want:   domain.StatusBooked, books: 1,
		},
		"held still present pauses": {
			verify: []verifyReply{heldVerify, heldVerify, heldVerify, heldVerify, heldVerify},
			want:   domain.StatusNeedsHuman, books: 0,
		},
	} {
		t.Run(name, func(t *testing.T) {
			watch := testWatch(domain.PolicyModeAuto)
			st := newFakeState(watch)
			x := newFakeExec()
			x.outcomes[StepDeleteHeld] = []StepOutcome{
				{Failure: domain.FailureAmbiguousSubmit, Gate: domain.GateNone},
			}
			x.verify = tc.verify
			x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testHeld.SlotID, Status: "held"}}
			if tc.want == domain.StatusBooked {
				// The ambiguous delete actually committed.
				x.onDispatch = func(step StepSpec) {
					if step.Key == StepDeleteHeld {
						x.held = nil
					}
				}
			}
			eng := newTestEngine(st, nil, nil)

			res, err := eng.ExecuteChange(context.Background(), testLease(), watch,
				"obs-1", testHeld, testTarget, x)
			if err != nil {
				t.Fatalf("ExecuteChange: %v", err)
			}
			if res.Status != tc.want {
				t.Fatalf("res = %+v, want %s", res, tc.want)
			}
			if countDispatch(x, StepDeleteHeld) != 1 || countDispatch(x, StepBook) != tc.books {
				t.Errorf("dispatches = %v, want one delete, %d book", x.dispatches, tc.books)
			}
			if countDispatch(x, "verify:"+testTarget.SlotID) == 0 {
				t.Errorf("no VERIFY read-back for ambiguous delete: %v", x.dispatches)
			}
			for _, status := range st.completed {
				if status == domain.StatusFailed {
					t.Errorf("ambiguous delete attempted failed completion: %v", st.events)
				}
			}
		})
	}
}

// B2 ladder consequence, deliberate: a non-once prepare attempt
// reported ambiguous with an unchanged fingerprint is recorded
// ambiguous and retries same-tier (idempotent-write class), then
// the saga proceeds.
func TestPrepareAmbiguousFailureKindWithoutFlagRetriesSameTier(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.outcomes[StepPrepareBook] = []StepOutcome{
		{Failure: domain.FailureAmbiguousSubmit, Gate: domain.GateNone},
		okOutcome(),
	}
	x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteBook(context.Background(), testLease(), watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked", res)
	}
	if countDispatch(x, StepPrepareBook) != 2 || countDispatch(x, StepBook) != 1 {
		t.Errorf("dispatches = %v, want prepare retry + one book", x.dispatches)
	}
	if len(st.attempts) == 0 || !st.attempts[0].Ambiguous ||
		st.attempts[0].Failure != domain.FailureAmbiguousSubmit {
		t.Errorf("first prepare attempt = %+v, want recorded ambiguous", st.attempts)
	}
}

// B1: an approved ASK change resumes into the full change
// sequence — exactly one DELETE, one reserve POST, no second
// approval request, resume seqs clear of pre-suspension steps.
func TestResumeAfterApprovalAskChangeExecutes(t *testing.T) {
	watch := testWatch(domain.PolicyModeAsk)
	st := newFakeState(watch)
	st.approvalRec.Kind = domain.ApprovalAskChange
	x := newFakeExec()
	x.events = &st.events
	x.verify = []verifyReply{{}, bookedVerify(testTarget.SlotID)}
	x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testHeld.SlotID, Status: "held"}}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ResumeAfterApproval(context.Background(), testLease(), changeRun(), "appr-1",
		ResumeInput{
			Phase: ResumePhaseBeforePrepare, ObsID: "obs-fresh",
			Held: testHeld, Target: testTarget,
		}, x, nil)
	if err != nil {
		t.Fatalf("ResumeAfterApproval: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked", res)
	}
	if len(st.approvals) != 0 {
		t.Errorf("resume re-requested approval: %+v", st.approvals)
	}
	if countDispatch(x, StepDeleteHeld) != 1 || countDispatch(x, StepBook) != 1 {
		t.Errorf("dispatches = %v, want exactly one delete and one book", x.dispatches)
	}
	joined := strings.Join(st.events, " ")
	for _, want := range []string{
		"prepare:obs-fresh:slot-target:slot-held",
		"intent:100:1:delete_held:deterministic consume:permit-1:slot-held dispatch:delete_held",
		"intent:101:1:prepare_book:deterministic dispatch:prepare_book",
		"intent:102:1:book:deterministic dispatch:book",
		"complete:booked",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("events %q missing %q", joined, want)
		}
	}
	if st.changerHeld {
		t.Errorf("changer lease still held after booked change resume")
	}
}

// B1: target already held on change approval resume completes
// booked with no changer state and no dispatch.
func TestResumeAfterApprovalChangeTargetAlreadyHeldBooked(t *testing.T) {
	watch := testWatch(domain.PolicyModeAsk)
	st := newFakeState(watch)
	st.approvalRec.Kind = domain.ApprovalAskChange
	x := newFakeExec()
	x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
	x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testTarget.SlotID, Status: "held"}}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ResumeAfterApproval(context.Background(), testLease(), changeRun(), "appr-1",
		ResumeInput{
			Phase: ResumePhaseBeforePrepare, ObsID: "obs-fresh",
			Held: testHeld, Target: testTarget,
		}, x, nil)
	if err != nil {
		t.Fatalf("ResumeAfterApproval: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked", res)
	}
	if st.permitIssued || st.changerHeld || countDispatch(x, StepDeleteHeld) != 0 ||
		countDispatch(x, StepBook) != 0 {
		t.Errorf("changer/dispatch touched for already-held target: issued=%v held=%v disp=%v",
			st.permitIssued, st.changerHeld, x.dispatches)
	}
}

// B1: a change pause before prepare (prepare failure, e.g. stale
// observation) resumes with a fresh observation and completes.
func TestResumeAfterPauseChangeBeforePrepareFreshObsBooked(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	st.prepareErr = errors.New("observation stale")
	x := newFakeExec()
	x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testHeld.SlotID, Status: "held"}}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteChange(context.Background(), testLease(), watch,
		"obs-stale", testHeld, testTarget, x)
	if err == nil || res.Status != domain.StatusNeedsHuman {
		t.Fatalf("ExecuteChange = %+v, %v; want needs_human pause on prepare failure", res, err)
	}
	if len(x.dispatches) != 0 {
		t.Fatalf("dispatches = %v, want none before prepare", x.dispatches)
	}

	// Owner resumes with a fresh observation; prepare now succeeds.
	st.prepareErr = nil
	x.verify = []verifyReply{{}, bookedVerify(testTarget.SlotID)}
	res, err = eng.ResumeAfterPause(context.Background(), testLease(), changeRun(), "pause-1",
		ResumeInput{
			Phase: ResumePhaseBeforePrepare, ObsID: "obs-fresh",
			Held: testHeld, Target: testTarget,
		}, x, nil)
	if err != nil {
		t.Fatalf("ResumeAfterPause: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked after fresh-obs resume", res)
	}
	if countDispatch(x, StepDeleteHeld) != 1 || countDispatch(x, StepBook) != 1 {
		t.Errorf("dispatches = %v, want exactly one delete and one book total", x.dispatches)
	}
}

// B1: a pause after prepare (snapshot failure, permit issued but
// unburned, delete never dispatched) resumes under the same
// permit without re-preparing.
func TestResumeAfterPauseChangePreparedDeletePendingBooked(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	x.snapErrN = 1 // post-prepare snapshot fails
	x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testHeld.SlotID, Status: "held"}}
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ExecuteChange(context.Background(), testLease(), watch,
		"obs-1", testHeld, testTarget, x)
	if err == nil || res.Status != domain.StatusNeedsHuman {
		t.Fatalf("ExecuteChange = %+v, %v; want needs_human pause after prepare", res, err)
	}
	if !st.changerHeld || !st.permitIssued || st.permitBurned {
		t.Fatalf("changer/permit = held %v issued %v burned %v, want held/issued/unburned",
			st.changerHeld, st.permitIssued, st.permitBurned)
	}

	if res.ChangerLeaseID == "" || res.PermitID == "" {
		t.Fatalf("pause result = %+v, want changer/permit IDs for prepared resume", res)
	}
	x.verify = []verifyReply{{}, bookedVerify(testTarget.SlotID)}
	res, err = eng.ResumeAfterPause(context.Background(), testLease(), changeRun(), "pause-1",
		ResumeInput{
			Phase: ResumePhasePreparedDeletePending,
			Held:  testHeld, Target: testTarget,
			ChangerLeaseID: res.ChangerLeaseID, PermitID: res.PermitID,
			NextSeq: res.NextSeq,
		}, x, nil)
	if err != nil {
		t.Fatalf("ResumeAfterPause: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked", res)
	}
	prepares := 0
	for _, ev := range st.events {
		if strings.HasPrefix(ev, "prepare:") {
			prepares++
		}
	}
	if prepares != 1 {
		t.Errorf("prepare calls = %d, want 1 (no re-prepare on prepared resume)", prepares)
	}
	if countDispatch(x, StepDeleteHeld) != 1 || countDispatch(x, StepBook) != 1 {
		t.Errorf("dispatches = %v, want exactly one delete and one book", x.dispatches)
	}
}

// B1: a pause after delete-gone (gate on prepare_book) resumes
// into the book phase; a clean book failure there is slot-lost.
func TestResumeAfterPauseChangeDeleteGoneBookedAndSlotLost(t *testing.T) {
	t.Run("booked", func(t *testing.T) {
		watch := testWatch(domain.PolicyModeAuto)
		st := newFakeState(watch)
		x := newFakeExec()
		x.outcomes[StepPrepareBook] = []StepOutcome{gateOutcome(domain.GateCaptcha)}
		x.verify = []verifyReply{{}} // held gone after delete
		x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testHeld.SlotID, Status: "held"}}
		eng := newTestEngine(st, nil, nil)

		res, err := eng.ExecuteChange(context.Background(), testLease(), watch,
			"obs-1", testHeld, testTarget, x)
		if err != nil || res.Status != domain.StatusNeedsHuman {
			t.Fatalf("ExecuteChange = %+v, %v; want needs_human gate pause after delete", res, err)
		}
		if countDispatch(x, StepDeleteHeld) != 1 || countDispatch(x, StepBook) != 0 {
			t.Fatalf("dispatches = %v, want one delete, no book yet", x.dispatches)
		}

		if res.NextSeq != 2 {
			t.Fatalf("pause NextSeq = %d, want 2 (delete seq 0, prepare seq 1 used)", res.NextSeq)
		}
		x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
		res, err = eng.ResumeAfterPause(context.Background(), testLease(), changeRun(), "pause-1",
			ResumeInput{Phase: ResumePhaseDeleteGoneBookPending, Target: testTarget, NextSeq: res.NextSeq}, x, nil)
		if err != nil {
			t.Fatalf("ResumeAfterPause: %v", err)
		}
		if res.Status != domain.StatusBooked {
			t.Fatalf("res = %+v, want booked", res)
		}
		if countDispatch(x, StepDeleteHeld) != 1 || countDispatch(x, StepBook) != 1 {
			t.Errorf("dispatches = %v, want exactly one delete and one book total", x.dispatches)
		}
		if st.changerHeld {
			t.Errorf("changer lease still held after booked delete-gone resume")
		}
	})

	t.Run("slot lost", func(t *testing.T) {
		watch := testWatch(domain.PolicyModeAuto)
		st := newFakeState(watch)
		st.changerHeld = true
		st.permitIssued = true
		st.permitBurned = true
		x := newFakeExec()
		x.outcomes[StepBook] = []StepOutcome{failOutcome(domain.FailureSlotUnavailable)}
		eng := newTestEngine(st, nil, nil)

		res, err := eng.ResumeAfterPause(context.Background(), testLease(), changeRun(), "pause-1",
			ResumeInput{Phase: ResumePhaseDeleteGoneBookPending, Target: testTarget}, x, nil)
		if err != nil {
			t.Fatalf("ResumeAfterPause: %v", err)
		}
		if res.Status != domain.StatusChangeSlotLostNeedsHuman {
			t.Fatalf("res = %+v, want change_slot_lost_needs_human", res)
		}
		if countDispatch(x, StepDeleteHeld) != 0 || countDispatch(x, StepBook) != 1 {
			t.Errorf("dispatches = %v, want no delete, one book", x.dispatches)
		}
		if !st.changerHeld {
			t.Errorf("changer released on slot-lost resume")
		}
	})
}

// B1: once-unproven and unknown change resumes are
// verify-or-human only — no prepare, no delete, no book.
func TestResumeChangeOnceUnprovenAndUnknownVerifyOrHuman(t *testing.T) {
	for _, phase := range []ResumePhase{ResumePhaseOnceUnproven, ResumePhaseUnknown} {
		for name, tc := range map[string]struct {
			verify []verifyReply
			want   domain.RunStatus
		}{
			"target proven":  {[]verifyReply{bookedVerify(testTarget.SlotID)}, domain.StatusBooked},
			"nothing proven": {nil, domain.StatusNeedsHuman},
		} {
			t.Run(phase.String()+"/"+name, func(t *testing.T) {
				watch := testWatch(domain.PolicyModeAuto)
				st := newFakeState(watch)
				x := newFakeExec()
				x.verify = tc.verify
				eng := newTestEngine(st, nil, nil)

				res, err := eng.ResumeAfterPause(context.Background(), testLease(), changeRun(), "pause-1",
					ResumeInput{Phase: phase, Held: testHeld, Target: testTarget}, x, nil)
				if err != nil {
					t.Fatalf("ResumeAfterPause: %v", err)
				}
				if res.Status != tc.want {
					t.Fatalf("res = %+v, want %s", res, tc.want)
				}
				if st.permitIssued || countDispatch(x, StepDeleteHeld) != 0 ||
					countDispatch(x, StepPrepareBook) != 0 || countDispatch(x, StepBook) != 0 {
					t.Errorf("mutating dispatch on %s resume: issued=%v disp=%v",
						phase, st.permitIssued, x.dispatches)
				}
			})
		}
	}
}

// B1: book resume after an ambiguous book once step skips the
// prepare ladder entirely.
func TestResumeAfterPauseBookOnceUnprovenSkipsPrepare(t *testing.T) {
	watch := testWatch(domain.PolicyModeAuto)
	st := newFakeState(watch)
	x := newFakeExec()
	eng := newTestEngine(st, nil, nil)

	res, err := eng.ResumeAfterPause(context.Background(), testLease(), bookRun(), "pause-1",
		ResumeInput{Phase: ResumePhaseOnceUnproven, Target: testTarget}, x, fakeTools{})
	if err != nil {
		t.Fatalf("ResumeAfterPause: %v", err)
	}
	if res.Status != domain.StatusNeedsHuman {
		t.Fatalf("res = %+v, want needs_human (nothing proven)", res)
	}
	if countDispatch(x, StepPrepareBook) != 0 || countDispatch(x, StepBook) != 0 {
		t.Errorf("dispatches = %v, want verify only", x.dispatches)
	}
}

// B1: malformed change resume input pauses without dispatching,
// so the caller can fix it and resume again.
func TestResumeChangeMalformedInputPausesNoDispatch(t *testing.T) {
	for name, input := range map[string]ResumeInput{
		"missing obs": {
			Phase: ResumePhaseBeforePrepare, Held: testHeld, Target: testTarget,
		},
		"target mismatch": {
			Phase: ResumePhaseBeforePrepare, ObsID: "obs-1", Held: testHeld,
			Target: domain.Slot{SlotID: "slot-other", EventKey: "event-1",
				StartsAt: testTarget.StartsAt, Reservable: true, Zone: "A"},
		},
		"held mismatch": {
			Phase: ResumePhaseBeforePrepare, ObsID: "obs-1", Target: testTarget,
			Held: domain.Slot{SlotID: "slot-other-held", EventKey: "event-1",
				StartsAt: testHeld.StartsAt, Zone: "A"},
		},
		"prepared missing permit": {
			Phase: ResumePhasePreparedDeletePending, Held: testHeld, Target: testTarget,
			ChangerLeaseID: "changer-1",
		},
		"book phase on change run": {
			Phase: ResumePhaseBeforeBook, Held: testHeld, Target: testTarget,
		},
	} {
		t.Run(name, func(t *testing.T) {
			watch := testWatch(domain.PolicyModeAuto)
			st := newFakeState(watch)
			x := newFakeExec()
			x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testHeld.SlotID, Status: "held"}}
			eng := newTestEngine(st, nil, nil)

			res, err := eng.ResumeAfterPause(context.Background(), testLease(), changeRun(), "pause-1",
				input, x, nil)
			if err != nil {
				t.Fatalf("ResumeAfterPause: %v", err)
			}
			if res.Status != domain.StatusNeedsHuman {
				t.Fatalf("res = %+v, want needs_human", res)
			}
			if st.permitIssued || len(x.dispatches) != 0 {
				t.Errorf("changer/dispatch touched on malformed input: issued=%v disp=%v",
					st.permitIssued, x.dispatches)
			}
			if len(st.completed) != 0 {
				t.Errorf("completed = %v, want no terminal completion", st.completed)
			}
		})
	}
}

// B1: pause resume before prepare under ASK policy with no
// consumed approval requests a fresh ask_change approval instead
// of prepare-failing into a pause loop; with a consumed approval
// asserted it proceeds (store re-verifies at prepare).
func TestResumeAfterPauseChangeAskPolicyApprovalGate(t *testing.T) {
	t.Run("no consumed approval requests approval", func(t *testing.T) {
		watch := testWatch(domain.PolicyModeAsk)
		st := newFakeState(watch)
		x := newFakeExec()
		x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testHeld.SlotID, Status: "held"}}
		eng := newTestEngine(st, nil, nil)

		res, err := eng.ResumeAfterPause(context.Background(), testLease(), changeRun(), "pause-1",
			ResumeInput{
				Phase: ResumePhaseBeforePrepare, ObsID: "obs-fresh",
				Held: testHeld, Target: testTarget,
			}, x, nil)
		if err != nil {
			t.Fatalf("ResumeAfterPause: %v", err)
		}
		if res.Status != domain.StatusAwaitingApproval {
			t.Fatalf("res = %+v, want awaiting_approval", res)
		}
		if len(st.approvals) != 1 || st.approvals[0].Kind != domain.ApprovalAskChange {
			t.Errorf("approvals = %+v, want one ask_change", st.approvals)
		}
		if st.permitIssued || len(x.dispatches) != 0 {
			t.Errorf("changer/dispatch before approval: issued=%v disp=%v", st.permitIssued, x.dispatches)
		}
	})

	t.Run("consumed approval proceeds", func(t *testing.T) {
		watch := testWatch(domain.PolicyModeAsk)
		st := newFakeState(watch)
		x := newFakeExec()
		x.verify = []verifyReply{{}, bookedVerify(testTarget.SlotID)}
		x.held = []domain.HeldSummary{{HeldID: "held-1", SlotID: testHeld.SlotID, Status: "held"}}
		eng := newTestEngine(st, nil, nil)

		res, err := eng.ResumeAfterPause(context.Background(), testLease(), changeRun(), "pause-1",
			ResumeInput{
				Phase: ResumePhaseBeforePrepare, ObsID: "obs-fresh",
				Held: testHeld, Target: testTarget, ApprovalConsumed: true,
			}, x, nil)
		if err != nil {
			t.Fatalf("ResumeAfterPause: %v", err)
		}
		if res.Status != domain.StatusBooked {
			t.Fatalf("res = %+v, want booked", res)
		}
		if len(st.approvals) != 0 {
			t.Errorf("re-requested approval despite consumed approval: %+v", st.approvals)
		}
	})
}

// G1 gate stubs: engine tests do not exercise gates yet (G3').
func (f *fakeState) OpenGate(context.Context, state.OpenGateReq) (state.GateEpisodeRecord, error) {
	return state.GateEpisodeRecord{}, errors.New("fakeState: gates not implemented")
}
func (f *fakeState) WaitGate(context.Context, string, int64) (state.GateWaitResult, error) {
	return state.GateWaitResult{}, errors.New("fakeState: gates not implemented")
}
func (f *fakeState) CancelGate(context.Context, string, string) (state.GateEpisodeRecord, error) {
	return state.GateEpisodeRecord{}, errors.New("fakeState: gates not implemented")
}
func (f *fakeState) GateCapabilities(context.Context, domain.GateType, string, string) (state.GateCapabilities, error) {
	return state.GateCapabilities{}, errors.New("fakeState: gates not implemented")
}
func (f *fakeState) ReportFlowHealth(context.Context, state.FlowHealthReport) (bool, error) {
	return false, errors.New("fakeState: gates not implemented")
}
func (f *fakeState) RecordOnceIntent(context.Context, string, int64, string, string) (int64, error) {
	return 0, errors.New("fakeState: gates not implemented")
}
func (f *fakeState) GateReport(context.Context, string, state.GateReportInput) (state.GateEpisodeRecord, error) {
	return state.GateEpisodeRecord{}, errors.New("fakeState: gates not implemented")
}
