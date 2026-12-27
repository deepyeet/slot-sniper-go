package execnode

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"slot-sniper/internal/agent"
	"slot-sniper/internal/config"
	"slot-sniper/internal/coord"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
	"slot-sniper/internal/engine"
	"slot-sniper/internal/execjournal"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/provider"
	"slot-sniper/internal/provider/weversejp"
	"slot-sniper/internal/rpc"
	"slot-sniper/internal/state"
	"slot-sniper/internal/state/rpcclient"
	"slot-sniper/internal/store"
	"slot-sniper/internal/testutil/fakesite"
	"slot-sniper/internal/testutil/faketsnet"
	"slot-sniper/internal/transport"
)

var (
	testNow   = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	testFloor = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	testSlot  = domain.Slot{SlotID: "slot-1", EventKey: "event-1",
		StartsAt: time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC),
		Capacity: 1, Reservable: true, RawHash: "raw-1"}
)

func testWatch(id string, mode domain.PolicyMode) state.WatchRecord {
	return state.WatchRecord{
		Spec: domain.WatchSpec{
			WatchID: id, Provider: "weversejp", AccountID: "acct-1",
			TargetKey: "event-1", Enabled: true, Mode: mode,
			FloorAt: testFloor, PollIntervalSeconds: 60,
		},
		LifecycleState: domain.LifecycleWatching,
	}
}

// fakeState records call order; only Node-used methods are real.
type fakeState struct {
	state.Client // nil embed: unused methods panic loudly
	mu           sync.Mutex
	events       []string
	snap         state.ExecSyncSnapshot
	drainErr     error
	renewForce   bool
	promotes     []state.PromoteToSagaReq
	releases     int
	claims       int
	gen          int64
	ackErr       error
	ackCalls     []string
	pause        state.PauseRecord
	approval     state.ApprovalRecord
	resumeClaims int
	completed    []string
	promoteErr   error
}

func (f *fakeState) event(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, name)
}
func (f *fakeState) DrainAndReconcile(context.Context) error {
	f.event("drain")
	return f.drainErr
}
func (f *fakeState) Sync(context.Context) (state.ExecSyncSnapshot, error) {
	f.event("sync")
	return f.snap, nil
}
func (f *fakeState) AckPolicy(_ context.Context, version int64, hash string) error {
	f.event("ack")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ackCalls = append(f.ackCalls, fmt.Sprintf("%d:%s", version, hash))
	return f.ackErr
}
func (f *fakeState) PollPause(context.Context, string) (state.PauseRecord, error) {
	f.event("poll-pause")
	return f.pause, nil
}
func (f *fakeState) PollApproval(context.Context, string) (state.ApprovalRecord, error) {
	f.event("poll-approval")
	return f.approval, nil
}
func (f *fakeState) ClaimResumeLease(_ context.Context, watchID, runID string) (state.LeaseGrant, error) {
	f.event("claim-resume")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resumeClaims++
	f.gen++
	return state.LeaseGrant{LeaseID: fmt.Sprintf("lease-%d", f.gen), WatchID: watchID,
		Generation: f.gen, Phase: domain.LeaseSaga, ActiveRun: runID, LeaseTTL: time.Hour}, nil
}
func (f *fakeState) CompleteRun(_ context.Context, _ string, _ int64, runID string, status domain.RunStatus, _ *state.VerifyResult, _ domain.FailureKind) error {
	f.event("complete")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.completed = append(f.completed, runID+":"+string(status))
	return nil
}
func (f *fakeState) ClaimPollLease(_ context.Context, watchID string) (state.LeaseGrant, error) {
	f.event("claim")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claims++
	f.gen++
	return state.LeaseGrant{LeaseID: fmt.Sprintf("lease-%d", f.gen), WatchID: watchID,
		Generation: f.gen, Phase: domain.LeasePolling, LeaseTTL: time.Hour}, nil
}
func (f *fakeState) RenewLease(_ context.Context, leaseID string, gen int64) (state.LeaseGrant, error) {
	f.event("renew")
	return state.LeaseGrant{LeaseID: leaseID, Generation: gen, LeaseTTL: time.Hour,
		ForceStopRun: f.renewForce}, nil
}
func (f *fakeState) ReleasePollLease(context.Context, string, int64) error {
	f.event("release")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.releases++
	return nil
}
func (f *fakeState) PromoteToSaga(_ context.Context, req state.PromoteToSagaReq) (state.LeaseGrant, state.RunRecord, error) {
	f.event("promote")
	if f.promoteErr != nil {
		return state.LeaseGrant{}, state.RunRecord{}, f.promoteErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.promotes = append(f.promotes, req)
	f.gen++
	return state.LeaseGrant{LeaseID: fmt.Sprintf("lease-%d", f.gen), WatchID: req.WatchID,
			Generation: f.gen, Phase: domain.LeaseSaga, ActiveRun: "run-1", LeaseTTL: time.Hour},
		state.RunRecord{RunID: "run-1", WatchID: req.WatchID, RunKind: req.RunKind}, nil
}

func (f *fakeState) report(_ context.Context, leaseID string, gen int64, obs state.ObservationInput) (state.ObservationAck, error) {
	f.event("report")
	return state.ObservationAck{ObsID: "obs-1", WatchLifecycle: domain.LifecycleWatching}, nil
}

type fakeProvider struct {
	mu        sync.Mutex
	obs       provider.Observation
	observes  int
	maxConc   atomic.Int32
	conc      atomic.Int32
	block     chan struct{} // when non-nil, Observe blocks until closed
	steps     []string
	permits   []*domain.ConsumedPermit
	alertOnly bool
}

func (p *fakeProvider) Name() string    { return "weversejp" }
func (p *fakeProvider) AlertOnly() bool { return p.alertOnly }
func (p *fakeProvider) EndpointSpecs() []provider.EndpointSpec {
	return weversejp.EndpointSpecs("127.0.0.1:1")
}
func (p *fakeProvider) Observe(ctx context.Context, _ provider.WatchTarget) (provider.Observation, error) {
	cur := p.conc.Add(1)
	for {
		max := p.maxConc.Load()
		if cur <= max || p.maxConc.CompareAndSwap(max, cur) {
			break
		}
	}
	defer p.conc.Add(-1)
	p.mu.Lock()
	p.observes++
	p.mu.Unlock()
	if p.block != nil {
		select {
		case <-p.block:
		case <-ctx.Done():
			return provider.Observation{}, ctx.Err()
		}
	}
	return p.obs, nil
}
func (p *fakeProvider) Snapshot(context.Context, provider.WatchTarget) (domain.StateSnapshot, error) {
	return domain.StateSnapshot{AccountID: "acct-1"}, nil
}
func (p *fakeProvider) ExecuteStep(_ context.Context, _ provider.WatchTarget, stepKey string, _ domain.StepParams, permit *domain.ConsumedPermit) (provider.StepResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.steps = append(p.steps, stepKey)
	p.permits = append(p.permits, permit)
	return provider.StepResult{OK: true, Failure: domain.FailureNone, Gate: domain.GateNone}.Normalize(), nil
}
func (p *fakeProvider) VerifyReadBack(context.Context, provider.WatchTarget, string) (provider.VerifyEvidence, domain.FailureKind, error) {
	return provider.VerifyEvidence{Verified: true, HeldID: "held-1", ObservedSlotID: "slot-1"}, domain.FailureNone, nil
}

type fakeEngine struct {
	mu          sync.Mutex
	books       int
	changes     int
	verifies    int
	resumes     int
	maxConc     atomic.Int32
	conc        atomic.Int32
	block       chan struct{}
	waitCtx     bool
	bookResult  *engine.RunResult
	resumeInput engine.ResumeInput
	resumePause string
}

func (e *fakeEngine) enter(ctx context.Context) error {
	cur := e.conc.Add(1)
	for {
		max := e.maxConc.Load()
		if cur <= max || e.maxConc.CompareAndSwap(max, cur) {
			break
		}
	}
	defer e.conc.Add(-1)
	if e.waitCtx {
		<-ctx.Done()
		return context.Cause(ctx)
	}
	if e.block != nil {
		select {
		case <-e.block:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
	return nil
}
func (e *fakeEngine) ExecuteBook(ctx context.Context, _ state.LeaseGrant, _ state.WatchRecord, _ domain.Slot, _ engine.StepExecutor, _ agent.ToolProxy) (engine.RunResult, error) {
	e.mu.Lock()
	e.books++
	e.mu.Unlock()
	err := e.enter(ctx)
	if e.bookResult != nil {
		return *e.bookResult, err
	}
	return engine.RunResult{RunID: "run-1", Status: domain.StatusBooked}, err
}
func (e *fakeEngine) ResumeAfterPause(_ context.Context, _ state.LeaseGrant, run state.RunRecord, pauseID string, input engine.ResumeInput, _ engine.StepExecutor, _ agent.ToolProxy) (engine.RunResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.resumes++
	e.resumeInput = input
	e.resumePause = pauseID
	return engine.RunResult{RunID: run.RunID, Status: domain.StatusBooked}, nil
}
func (e *fakeEngine) ResumeAfterApproval(_ context.Context, _ state.LeaseGrant, run state.RunRecord, approvalID string, input engine.ResumeInput, _ engine.StepExecutor, _ agent.ToolProxy) (engine.RunResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.resumes++
	e.resumeInput = input
	e.resumePause = approvalID
	return engine.RunResult{RunID: run.RunID, Status: domain.StatusBooked}, nil
}
func (e *fakeEngine) ExecuteChange(ctx context.Context, _ state.LeaseGrant, _ state.WatchRecord, _ string, _, _ domain.Slot, _ engine.StepExecutor) (engine.RunResult, error) {
	e.mu.Lock()
	e.changes++
	e.mu.Unlock()
	err := e.enter(ctx)
	return engine.RunResult{RunID: "run-1", Status: domain.StatusBooked}, err
}
func (e *fakeEngine) ExecuteVerifyOnly(ctx context.Context, _ state.LeaseGrant, _ state.WatchRecord, _ state.RunRecord, _ engine.StepExecutor) (engine.RunResult, error) {
	e.mu.Lock()
	e.verifies++
	e.mu.Unlock()
	err := e.enter(ctx)
	return engine.RunResult{RunID: "run-1", Status: domain.StatusVerifiedClear}, err
}

type fakeJournal struct{ halted map[string]string }

func (j fakeJournal) LoadState() (execjournal.ExecState, error) {
	return execjournal.ExecState{LocallyHaltedWatches: j.halted}, nil
}
func (j fakeJournal) ScanUnconfirmedOnce() ([]state.UnconfirmedOnce, error) { return nil, nil }

// stateAdapter exposes fakeState.report as ReportObservation.
type stateAdapter struct{ *fakeState }

func (a stateAdapter) ReportObservation(ctx context.Context, leaseID string, gen int64, obs state.ObservationInput) (state.ObservationAck, error) {
	return a.report(ctx, leaseID, gen, obs)
}

func newTestNode(t *testing.T, fs *fakeState, prov *fakeProvider, eng *fakeEngine) *Node {
	t.Helper()
	node, err := New(Dependencies{
		State: stateAdapter{fs}, Engine: eng,
		Providers: map[string]provider.Provider{"weversejp": prov},
		Clock:     domain.NewFakeClock(testNow),
		Logger:    slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return node
}

func openObs() provider.Observation {
	return provider.Observation{Verdict: domain.ObserveOpenReservable, Gate: domain.GateNone,
		Slots: []domain.Slot{testSlot}, LoadedOK: true, RawHash: "raw"}.Normalize()
}

func TestStepOnceDrainBeforeClaimAndNotifyReleases(t *testing.T) {
	fs := &fakeState{snap: state.ExecSyncSnapshot{CoordNow: testNow, ActivePolicyVersion: 1,
		Watches: []state.WatchRecord{testWatch("watch-1", domain.PolicyModeNotify)}}}
	prov := &fakeProvider{obs: openObs()}
	eng := &fakeEngine{}
	node := newTestNode(t, fs, prov, eng)

	// Drain failure: no sync, no claim.
	fs.drainErr = errors.New("partitioned")
	if err := node.StepOnce(context.Background()); err == nil {
		t.Fatal("StepOnce with failing drain succeeded")
	}
	if fs.claims != 0 {
		t.Fatalf("claimed despite drain failure: %v", fs.events)
	}
	fs.drainErr = nil
	fs.events = nil
	if err := node.StepOnce(context.Background()); err != nil {
		t.Fatalf("StepOnce: %v", err)
	}
	want := []string{"drain", "sync", "ack", "claim", "report", "release"}
	if strings.Join(fs.events, ",") != strings.Join(want, ",") {
		t.Fatalf("events = %v want %v", fs.events, want)
	}
	if len(fs.promotes) != 0 || eng.books != 0 {
		t.Fatal("NOTIFY watch promoted")
	}
}

func TestStepOnceBookAndOrphanVerifyOnly(t *testing.T) {
	// Book path.
	fs := &fakeState{snap: state.ExecSyncSnapshot{CoordNow: testNow, ActivePolicyVersion: 1,
		Watches: []state.WatchRecord{testWatch("watch-1", domain.PolicyModeAuto)}}}
	prov := &fakeProvider{obs: openObs()}
	eng := &fakeEngine{}
	node := newTestNode(t, fs, prov, eng)
	if err := node.StepOnce(context.Background()); err != nil {
		t.Fatalf("StepOnce book: %v", err)
	}
	if len(fs.promotes) != 1 || fs.promotes[0].RunKind != domain.RunKindBook ||
		fs.promotes[0].TargetSlotID != "slot-1" || fs.promotes[0].ObsID != "obs-1" {
		t.Fatalf("promotes = %+v", fs.promotes)
	}
	if eng.books != 1 || fs.releases != 0 {
		t.Fatalf("books=%d releases=%d", eng.books, fs.releases)
	}

	// Orphan path: no observe, strictly verify-only.
	fs2 := &fakeState{snap: state.ExecSyncSnapshot{CoordNow: testNow, ActivePolicyVersion: 1,
		Watches:           []state.WatchRecord{testWatch("watch-1", domain.PolicyModeAuto)},
		UnresolvedOrphans: []state.RunRecord{{RunID: "run-orphan", WatchID: "watch-1", TargetSlotID: "slot-1"}},
	}}
	prov2 := &fakeProvider{obs: openObs()}
	eng2 := &fakeEngine{}
	node2 := newTestNode(t, fs2, prov2, eng2)
	if err := node2.StepOnce(context.Background()); err != nil {
		t.Fatalf("StepOnce orphan: %v", err)
	}
	if prov2.observes != 0 {
		t.Fatal("orphan watch observed before verify-only")
	}
	if len(fs2.promotes) != 1 || fs2.promotes[0].RunKind != domain.RunKindVerifyOnly ||
		fs2.promotes[0].OrphanRunID != "run-orphan" {
		t.Fatalf("orphan promotes = %+v", fs2.promotes)
	}
	if eng2.verifies != 1 || eng2.books != 0 {
		t.Fatalf("verifies=%d books=%d", eng2.verifies, eng2.books)
	}
}

func TestStepOnceHaltedNeverClaimed(t *testing.T) {
	fs := &fakeState{snap: state.ExecSyncSnapshot{CoordNow: testNow, ActivePolicyVersion: 1,
		Watches: []state.WatchRecord{testWatch("watch-1", domain.PolicyModeAuto)}}}
	node, err := New(Dependencies{
		State: stateAdapter{fs}, Engine: &fakeEngine{},
		Providers: map[string]provider.Provider{"weversejp": &fakeProvider{obs: openObs()}},
		Journal:   fakeJournal{halted: map[string]string{"watch-1": "acct-1"}},
		Clock:     domain.NewFakeClock(testNow), Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.StepOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fs.claims != 0 {
		t.Fatalf("halted watch claimed: %v", fs.events)
	}
}

func TestTighteningForceStopCancelsRunningSaga(t *testing.T) {
	fs := &fakeState{renewForce: true, snap: state.ExecSyncSnapshot{CoordNow: testNow, ActivePolicyVersion: 1,
		Watches: []state.WatchRecord{testWatch("watch-1", domain.PolicyModeAuto)}}}
	eng := &fakeEngine{waitCtx: true}
	node := newTestNode(t, fs, &fakeProvider{obs: openObs()}, eng)
	node.tracker.renewInterval = 5 * time.Millisecond
	err := node.StepOnce(context.Background())
	if !errors.Is(err, engine.ErrPolicyForceStopped) {
		t.Fatalf("StepOnce err = %v, want ErrPolicyForceStopped cause", err)
	}
}

func TestLeaseTrackerDeadlineIndependence(t *testing.T) {
	mono := domain.NewFakeMonotonicClock(0)
	tracker := NewLeaseTracker(mono, time.Second, time.Second, nil, slog.New(slog.DiscardHandler))
	ctxA, err := tracker.Track(context.Background(), state.LeaseGrant{
		LeaseID: "l-a", WatchID: "w-a", Generation: 1, LeaseTTL: 10 * time.Second}, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctxB, err := tracker.Track(context.Background(), state.LeaseGrant{
		LeaseID: "l-b", WatchID: "w-b", Generation: 1, LeaseTTL: time.Hour}, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Already-inside-margins grant fails closed.
	if _, err := tracker.Track(context.Background(), state.LeaseGrant{
		LeaseID: "l-c", WatchID: "w-c", Generation: 1, LeaseTTL: time.Second}, 0); !errors.Is(err, ErrLeaseFenced) {
		t.Fatalf("short TTL err = %v", err)
	}
	mono.Advance(9 * time.Second) // past w-a deadline (10-2=8s)
	tracker.CheckDeadlines()
	if ctxA.Err() == nil || !errors.Is(context.Cause(ctxA), ErrLeaseFenced) {
		t.Fatalf("w-a not fenced: %v", context.Cause(ctxA))
	}
	if ctxB.Err() != nil {
		t.Fatal("w-b fenced by w-a deadline")
	}
	tracker.Release("w-a")
	tracker.Release("w-b")
}

func TestConcurrencyBoundsWatch4Saga1(t *testing.T) {
	var watches []state.WatchRecord
	for i := 0; i < 8; i++ {
		watches = append(watches, testWatch(fmt.Sprintf("watch-%d", i), domain.PolicyModeAuto))
	}
	fs := &fakeState{snap: state.ExecSyncSnapshot{CoordNow: testNow, ActivePolicyVersion: 1, Watches: watches}}
	prov := &fakeProvider{obs: openObs(), block: make(chan struct{})}
	eng := &fakeEngine{}
	node := newTestNode(t, fs, prov, eng)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = node.StepOnce(context.Background())
		}()
	}
	// Let workers pile into Observe, then release.
	time.Sleep(150 * time.Millisecond)
	close(prov.block)
	wg.Wait()
	if prov.maxConc.Load() > 4 {
		t.Fatalf("watch concurrency = %d, want <=4", prov.maxConc.Load())
	}
	if eng.maxConc.Load() > 1 {
		t.Fatalf("saga concurrency = %d, want <=1", eng.maxConc.Load())
	}
	if eng.books == 0 {
		t.Fatal("no saga ran")
	}
}

func TestTwoGatesAgentCannotBindPermitAndAdapterClears(t *testing.T) {
	rules := []driver.EndpointRule{
		{Name: "slots", Method: "GET", Host: "example.com", PathPattern: "/slots"},
		{Name: "delete_held", Method: "DELETE", Host: "example.com",
			PathPattern: "/reservations/{held_id}", IsDestructive: true},
	}
	detGate, err := driver.NewPolicyGate(rules, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	agentGate, err := driver.NewAgentPolicyGate(rules, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	permit := domain.ConsumedPermit{PermitID: "permit-1", HeldID: "held-1", ConsumedAt: testNow}
	if _, err := agentGate.BindSingleUsePermit(permit); err == nil {
		t.Fatal("agent gate bound a delete permit")
	}
	// Same instance for both tiers is refused at construction.
	if _, err := New(Dependencies{
		State: stateAdapter{&fakeState{}}, Engine: &fakeEngine{},
		Providers:         map[string]provider.Provider{"weversejp": &fakeProvider{}},
		DeterministicGate: detGate, AgentGate: detGate,
	}); err == nil {
		t.Fatal("shared gate instance accepted")
	}
	// Adapter binds only for delete, clears after; permit on book blocked.
	prov := &fakeProvider{}
	exec := NewStepExecutor(prov, detGate, testWatch("watch-1", domain.PolicyModeAuto))
	out, err := exec.RunDeterministic(context.Background(), engine.StepSpec{
		Key: engine.StepBook, Params: domain.StepParams{EndpointName: engine.StepBook, TargetSlotID: "slot-1"},
	}, &permit)
	if err != nil || out.OK || len(prov.steps) != 0 {
		t.Fatalf("permit on book dispatched: %+v %v steps=%v", out, err, prov.steps)
	}
	out, err = exec.RunDeterministic(context.Background(), engine.StepSpec{
		Key: engine.StepDeleteHeld, Params: domain.StepParams{EndpointName: engine.StepDeleteHeld, HeldID: "held-1"},
	}, &permit)
	if err != nil || !out.OK || len(prov.steps) != 1 {
		t.Fatalf("delete step: %+v %v steps=%v", out, err, prov.steps)
	}
	// Binding cleared: a second destructive egress is denied.
	err = detGate.CheckNetwork(context.Background(), driver.ActionIntent{
		Kind: driver.ActionHTTPRequest, Method: "DELETE",
		URL: "https://example.com/reservations/held-1", HeldID: "held-1",
	})
	if err == nil {
		t.Fatal("destructive egress passed after adapter cleared permit")
	}
	// Tool proxy fetch registry excludes destructive/payment endpoints.
	targets := EndpointTargets(weversejp.EndpointSpecs("127.0.0.1:9999"))
	if _, ok := targets[weversejp.EndpointDeleteHeld]; ok {
		t.Fatal("delete endpoint in agent fetch registry")
	}
	if _, ok := targets[weversejp.EndpointCheckoutPay]; ok {
		t.Fatal("payment endpoint in agent fetch registry")
	}
	if _, ok := targets[weversejp.EndpointReserve]; ok {
		t.Fatal("mutating reserve POST in agent fetch registry")
	}
	proxy := NewToolProxyWithEndpoints(agentGate, nil, nil, nil, nil, targets)
	if _, err := proxy.Execute(context.Background(), agent.ToolAction{
		Kind: agent.ToolFetch, EndpointName: weversejp.EndpointDeleteHeld, Method: "DELETE",
	}); err == nil {
		t.Fatal("agent fetch delete allowed")
	}
}

// --- fakesite + faketsnet integration: real coord/store/rpc ---

type syncedChecker struct{}

func (syncedChecker) IsSynchronized() (bool, error) { return true, nil }

func TestExecNodeFakesiteFaketsnetBook(t *testing.T) {
	clock := domain.NewFakeClock(testNow)
	mono := domain.NewFakeMonotonicClock(0)
	metrics := obs.NewMetrics([]string{"weversejp"})
	dir := t.TempDir()
	cfg := config.CoordConfig{
		DataDir: dir, DBPath: filepath.Join(dir, "data", "store.db"),
		TSNetHostname: "ss-coord", TSNetStateDir: filepath.Join(dir, "tsnet-state"),
		ListenAddr: ":443", PolicyPath: filepath.Join(dir, "policy.toml"),
		PollLeaseTTLSeconds: 30, SagaLeaseTTLSeconds: 60,
		ApprovalTTLSeconds: 300, TokenTTLSeconds: 300, BudgetReserveTTLSecs: 300,
		Principals: []config.PrincipalBinding{
			{ID: "owner-1", Class: config.ClassOwner, UserLogin: "owner@example.invalid",
				AllowedNodeIDs: []string{"owner-node"}, Accounts: []string{"*"}},
		},
		Retention: domain.DefaultRetentionConfig(),
	}
	st, err := store.Open(context.Background(), cfg.DBPath, clock, mono, syncedChecker{},
		domain.RetentionConfig{}, store.TTLConfig{}, metrics)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	policy := domain.PolicySpec{
		DefaultMode: domain.PolicyModeAuto,
		Terms: map[string]domain.TermsRecord{
			"weversejp": {Posture: domain.TermsClear, ReviewedAt: testNow.Add(-24 * time.Hour)},
		},
		Budgets: map[string]domain.BudgetPolicy{
			"default": {WindowKind: domain.WindowKindUTCDay, CapMicros: 1_000_000, DefaultReserveMicros: 1000},
		},
		Executors: map[string]domain.ExecutorPolicy{
			"exec-node": {PrincipalID: "exec-1", NodeID: "exec-node",
				Accounts: []string{"acct-1"}, Providers: []string{"weversejp"},
				EnableTakeover: true, PartitionQuotaCap: 1},
		},
		Watches: []domain.WatchSpec{{
			WatchID: "watch-1", Provider: "weversejp", AccountID: "acct-1",
			TargetKey: "event-1", Enabled: true, Mode: domain.PolicyModeAuto,
			FloorAt: testFloor, PollIntervalSeconds: 60,
		}},
	}
	domain.ApplyPolicyDefaults(&policy)
	if err := st.BootstrapPolicyIfEmpty(context.Background(), &policy); err != nil {
		t.Fatalf("BootstrapPolicyIfEmpty: %v", err)
	}
	network := faketsnet.NewNetwork()
	t.Cleanup(func() { _ = network.Close() })
	server := network.NewServer(transport.PeerIdentity{
		NodeID: "coord-node", NodeName: "ss-coord", Tags: []string{transport.TagCoord},
	})
	svc, err := coord.NewWithStore(coord.Config{
		Coord: cfg, Logger: slog.New(slog.DiscardHandler),
		Clock: clock, Mono: mono, Metrics: metrics,
	}, st, server)
	if err != nil {
		t.Fatalf("coord.NewWithStore: %v", err)
	}
	listener, err := server.Listen(context.Background(), "ss-coord:443")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	serveCtx, cancelServe := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() { serveErr <- svc.Serve(serveCtx, listener) }()
	t.Cleanup(func() {
		cancelServe()
		if err := <-serveErr; err != nil {
			t.Errorf("Serve: %v", err)
		}
		_ = svc.Close()
	})

	raw := network.NewClient(transport.PeerIdentity{NodeID: "exec-node", Tags: []string{transport.TagExec}})
	rpcClient, err := rpc.NewClient("http://ss-coord:443", raw.HTTPClient(), mono)
	if err != nil {
		t.Fatalf("rpc.NewClient: %v", err)
	}
	journal, err := execjournal.Open(filepath.Join(dir, "exec"), clock, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("execjournal.Open: %v", err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	stateClient := rpcclient.New(rpcClient, journal, time.Second, time.Second, slog.New(slog.DiscardHandler))

	site := fakesite.New(t)
	site.SetSlots([]domain.Slot{testSlot})
	base, err := url.Parse(site.URL())
	if err != nil {
		t.Fatal(err)
	}
	specs := weversejp.EndpointSpecs(base.Host)
	detGate, err := driver.NewPolicyGate(provider.ToEndpointRules(specs), nil, true)
	if err != nil {
		t.Fatal(err)
	}
	agentGate, err := driver.NewAgentPolicyGate(provider.ToEndpointRules(specs), nil, true)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := weversejp.NewFakeSite(site.URL(), detGate, site.SessionCookie())
	if err != nil {
		t.Fatalf("NewFakeSite: %v", err)
	}
	eng := engine.New(stateClient, nil, clock, metrics, slog.New(slog.DiscardHandler),
		engine.WithSleeper(func(context.Context, time.Duration) error { return nil }))
	node, err := New(Dependencies{
		Config: &config.ExecConfig{MaxConcurrentWatches: 4, MaxConcurrentSagas: 1,
			LeaseSafetyMarginSec: 1, ClockDriftMarginSec: 1},
		State: stateClient, Engine: eng,
		Providers:         map[string]provider.Provider{"weversejp": prov},
		DeterministicGate: detGate, AgentGate: agentGate,
		Journal: journal, Clock: clock, Mono: mono,
		Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("New node: %v", err)
	}
	if err := node.RecoverOnStartup(context.Background()); err != nil {
		t.Fatalf("RecoverOnStartup: %v", err)
	}
	if err := node.StepOnce(context.Background()); err != nil {
		t.Fatalf("StepOnce: %v", err)
	}
	if held := site.HeldReservations(); len(held) != 1 || held[0].SlotID != "slot-1" {
		t.Fatalf("held = %+v, want one slot-1 reservation", held)
	}
	reserves := 0
	for _, req := range site.RequestLog() {
		if req.Method == "POST" && req.Path == weversejp.PathReserve {
			reserves++
		}
	}
	if reserves != 1 {
		t.Fatalf("reserve POSTs = %d, want exactly 1", reserves)
	}
	// Booked watch never re-books on the next step.
	clock.Advance(2 * time.Minute)
	if err := node.StepOnce(context.Background()); err != nil {
		t.Fatalf("second StepOnce: %v", err)
	}
	reserves = 0
	for _, req := range site.RequestLog() {
		if req.Method == "POST" && req.Path == weversejp.PathReserve {
			reserves++
		}
	}
	if reserves != 1 {
		t.Fatalf("reserve POSTs after second step = %d, want still 1", reserves)
	}
}
