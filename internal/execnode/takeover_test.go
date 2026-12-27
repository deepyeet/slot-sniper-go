package execnode

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"slot-sniper/internal/agent"
	"slot-sniper/internal/config"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
	"slot-sniper/internal/engine"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/provider"
	"slot-sniper/internal/provider/weversejp"
	"slot-sniper/internal/state"
)

// --- T5.3a B1: fetch registry is GET-only, gate-classified ---

func TestEndpointTargetsGETOnlyExcludesReserveAndGateSurfaces(t *testing.T) {
	targets := EndpointTargets(weversejp.EndpointSpecs("127.0.0.1:9999"))
	for _, excluded := range []string{
		weversejp.EndpointReserve, weversejp.EndpointDeleteHeld,
		weversejp.EndpointCheckoutPay, weversejp.EndpointOTP,
		weversejp.EndpointConsent,
	} {
		if _, ok := targets[excluded]; ok {
			t.Fatalf("endpoint %q in agent fetch registry", excluded)
		}
	}
	for name, target := range targets {
		if target.Method != http.MethodGet {
			t.Fatalf("registry target %q method = %s, want GET only", name, target.Method)
		}
	}
	if _, ok := targets[weversejp.EndpointSlots]; !ok {
		t.Fatal("slots GET missing from registry")
	}
}

func TestToolProxyFetchRefusesPOSTAndClassifiesGate2xx(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(provider.HeaderSlotGate, string(domain.GateCaptcha))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("gate page"))
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	rules := []driver.EndpointRule{
		{Name: "slots", Method: "GET", Host: base.Host, PathPattern: "/slots"},
		{Name: "reserve", Method: "POST", Host: base.Host, PathPattern: "/reserve"},
	}
	agentGate, err := driver.NewAgentPolicyGate(rules, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	// Hand-registered POST target: fetch must still refuse.
	proxy := NewToolProxyWithEndpoints(agentGate, nil, server.Client(), nil, nil,
		map[string]EndpointTarget{
			"slots":   {Method: "GET", URL: server.URL + "/slots"},
			"reserve": {Method: "POST", URL: server.URL + "/reserve"},
		})
	if _, err := proxy.Execute(context.Background(), agent.ToolAction{
		Kind: agent.ToolFetch, EndpointName: "reserve", Method: "POST",
	}); err == nil {
		t.Fatal("agent fetch POST reserve allowed")
	}
	// 2xx with a gate header is a gate outcome, never plain OK.
	result, err := proxy.Execute(context.Background(), agent.ToolAction{
		Kind: agent.ToolFetch, EndpointName: "slots", Method: "GET",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.OK || result.Gate != domain.GateCaptcha ||
		result.Failure != domain.FailureGateTriggered || result.HTTPStatus != 200 {
		t.Fatalf("gate 2xx fetch = %+v, want gate-blocked captcha", result)
	}
}

// --- T5.3a M1/M2, T5.3b M3 ---

func TestNewRefusesSwappedGates(t *testing.T) {
	rules := []driver.EndpointRule{
		{Name: "slots", Method: "GET", Host: "example.com", PathPattern: "/slots"},
	}
	detGate, err := driver.NewPolicyGate(rules, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	agentGate, err := driver.NewAgentPolicyGate(rules, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	base := Dependencies{
		State: stateAdapter{&fakeState{}}, Engine: &fakeEngine{},
		Providers: map[string]provider.Provider{"weversejp": &fakeProvider{}},
		Logger:    slog.New(slog.DiscardHandler),
	}
	swapped := base
	swapped.AgentGate = detGate
	if _, err := New(swapped); err == nil {
		t.Fatal("permit-binding gate accepted as AgentGate")
	}
	swapped = base
	swapped.DeterministicGate = agentGate
	if _, err := New(swapped); err == nil {
		t.Fatal("agent gate accepted as DeterministicGate")
	}
	good := base
	good.DeterministicGate = detGate
	good.AgentGate = agentGate
	if _, err := New(good); err != nil {
		t.Fatalf("correct gates refused: %v", err)
	}
}

func TestRunCachedBindsProviderAccountAction(t *testing.T) {
	prov := &fakeProvider{}
	exec := NewStepExecutor(prov, nil, testWatch("watch-1", domain.PolicyModeAuto))
	step := engine.StepSpec{Key: engine.StepPrepareBook}
	good := state.CacheEntry{
		Provider: "weversejp", AccountID: "acct-1", ActionKey: engine.StepPrepareBook,
		Recipe: state.CompileRecipe{ActionKey: engine.StepPrepareBook},
	}
	// Recipe with no steps fails recipe validation; binding is
	// checked first, so use a valid one-step recipe.
	good.Recipe.Steps = []state.RecipeAction{{Kind: "navigate", EndpointName: "slots"}}
	good.Recipe.RecipeHash = domain.ComputeRecipeHash(good.Recipe.ActionKey, good.Recipe.Steps)
	if out, err := exec.RunCached(context.Background(), step, good); err != nil || !out.OK {
		t.Fatalf("bound RunCached = %+v, %v", out, err)
	}
	for name, mutate := range map[string]func(*state.CacheEntry){
		"provider": func(e *state.CacheEntry) { e.Provider = "other" },
		"account":  func(e *state.CacheEntry) { e.AccountID = "acct-2" },
		"action":   func(e *state.CacheEntry) { e.ActionKey = "book" },
		"recipe":   func(e *state.CacheEntry) { e.Recipe.ActionKey = "book" },
		"empty":    func(e *state.CacheEntry) { e.Provider = "" },
	} {
		entry := good
		mutate(&entry)
		before := len(prov.steps)
		if out, err := exec.RunCached(context.Background(), step, entry); err != nil || out.OK {
			t.Fatalf("%s: unbound RunCached = %+v, %v", name, out, err)
		}
		if len(prov.steps) != before {
			t.Fatalf("%s: unbound RunCached dispatched", name)
		}
	}
}

func TestDecideEventKeyGuard(t *testing.T) {
	watch := testWatch("watch-1", domain.PolicyModeAuto) // TargetKey event-1
	prov := &fakeProvider{}
	wrong := testSlot
	wrong.EventKey = "event-2"
	obs := provider.Observation{Verdict: domain.ObserveOpenReservable,
		Slots: []domain.Slot{wrong}}.Normalize()
	if d := Decide(watch, prov, obs, nil); d.Kind != DecisionPollOnly {
		t.Fatalf("wrong-event slot decided %s", d.Kind)
	}
	heldWrong := wrong
	heldWrong.SlotID = "held-9"
	obs = provider.Observation{Verdict: domain.ObserveOpenReservable,
		Slots: []domain.Slot{testSlot}, HeldSlots: []domain.Slot{heldWrong}}.Normalize()
	if d := Decide(watch, prov, obs, nil); d.Kind != DecisionPollOnly {
		t.Fatalf("wrong-event held decided %s", d.Kind)
	}
}

// --- T5.3b B1: ack retry + pending ack ---

func TestAckFailureRetriedAndPendingAcked(t *testing.T) {
	pending := domain.PolicySpec{DefaultMode: domain.PolicyModeAuto}
	fs := &fakeState{snap: state.ExecSyncSnapshot{
		CoordNow: testNow, ActivePolicyVersion: 1, ActivePolicyHash: "hash-1",
		PendingPolicyVersion: 2, PendingPolicyHash: "hash-2", PendingPolicy: &pending,
		Watches: []state.WatchRecord{testWatch("watch-1", domain.PolicyModeNotify)},
	}}
	node := newTestNode(t, fs, &fakeProvider{obs: openObs()}, &fakeEngine{})
	fs.ackErr = errors.New("partitioned")
	if err := node.StepOnce(context.Background()); err == nil {
		t.Fatal("StepOnce succeeded despite active ack failure")
	}
	if fs.claims != 0 {
		t.Fatal("claimed before active policy ack")
	}
	// Retry: active ack lands, then pending ack lands.
	fs.ackErr = nil
	if err := node.StepOnce(context.Background()); err != nil {
		t.Fatalf("StepOnce retry: %v", err)
	}
	if got := strings.Join(fs.ackCalls, ","); got != "1:hash-1,1:hash-1,2:hash-2" {
		t.Fatalf("ack calls = %s, want failed active, retried active, pending", got)
	}
	// Steady state: no re-ack of either identity.
	fs.ackCalls = nil
	if err := node.StepOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fs.ackCalls) != 0 {
		t.Fatalf("re-acked steady policy: %v", fs.ackCalls)
	}
	// Uninspectable pending body is never acked.
	fs.snap.PendingPolicyVersion = 3
	fs.snap.PendingPolicyHash = "hash-3"
	fs.snap.PendingPolicy = nil
	if err := node.StepOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fs.ackCalls) != 0 {
		t.Fatalf("acked uninspectable pending policy: %v", fs.ackCalls)
	}
}

// --- T5.3b B2/M5: deadline wake + stale renewal ---

func TestFenceDeadlineEnforcedDespiteFailingRenew(t *testing.T) {
	renew := func(context.Context, string, int64) (state.LeaseGrant, error) {
		return state.LeaseGrant{}, errors.New("partitioned")
	}
	tracker := NewLeaseTracker(domain.NewRealMonotonicClock(),
		50*time.Millisecond, 50*time.Millisecond, renew, slog.New(slog.DiscardHandler))
	start := time.Now()
	ctx, err := tracker.Track(context.Background(), state.LeaseGrant{
		LeaseID: "l-1", WatchID: "w-1", Generation: 1, LeaseTTL: 300 * time.Millisecond,
	}, tracker.mono.NowMono())
	if err != nil {
		t.Fatal(err)
	}
	// Hard deadline is start+200ms (300-50-50). Renew ticks are
	// at +100/+200/+300; fencing must happen at the deadline,
	// not the +300 tick.
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("lease never fenced")
	}
	elapsed := time.Since(start)
	if !errors.Is(context.Cause(ctx), ErrLeaseFenced) {
		t.Fatalf("cause = %v, want ErrLeaseFenced", context.Cause(ctx))
	}
	if elapsed > 280*time.Millisecond {
		t.Fatalf("fenced after %v, past 200ms hard deadline (next-tick fencing)", elapsed)
	}
	tracker.Release("w-1")
}

func TestFenceStaleRenewalDoesNotOverwritePromote(t *testing.T) {
	releaseRenew := make(chan struct{})
	renew := func(ctx context.Context, leaseID string, gen int64) (state.LeaseGrant, error) {
		<-releaseRenew
		return state.LeaseGrant{LeaseID: leaseID, WatchID: "w-1",
			Generation: gen, LeaseTTL: time.Hour}, nil
	}
	tracker := NewLeaseTracker(domain.NewRealMonotonicClock(),
		time.Second, time.Second, renew, slog.New(slog.DiscardHandler))
	tracker.renewInterval = 10 * time.Millisecond
	ctx, err := tracker.Track(context.Background(), state.LeaseGrant{
		LeaseID: "poll-1", WatchID: "w-1", Generation: 1, LeaseTTL: time.Hour,
	}, tracker.mono.NowMono())
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // renewal in flight, blocked
	if _, err := tracker.Track(ctx, state.LeaseGrant{
		LeaseID: "saga-2", WatchID: "w-1", Generation: 2, LeaseTTL: time.Hour,
	}, tracker.mono.NowMono()); err != nil {
		t.Fatal(err)
	}
	close(releaseRenew)
	time.Sleep(50 * time.Millisecond)
	grant, _, ok := tracker.Snapshot("w-1")
	if !ok || grant.LeaseID != "saga-2" || grant.Generation != 2 {
		t.Fatalf("stale renewal overwrote promote grant: %+v", grant)
	}
	if ctx.Err() != nil {
		t.Fatalf("stale renewal fenced newer lease: %v", context.Cause(ctx))
	}
	tracker.Release("w-1")
}

// --- T5.3b M1/M2 ---

func TestPromoteErrorReleasesPollLease(t *testing.T) {
	fs := &fakeState{
		promoteErr: errors.New("ack mismatch"),
		snap: state.ExecSyncSnapshot{CoordNow: testNow, ActivePolicyVersion: 1,
			Watches: []state.WatchRecord{testWatch("watch-1", domain.PolicyModeAuto)}},
	}
	node := newTestNode(t, fs, &fakeProvider{obs: openObs()}, &fakeEngine{})
	if err := node.StepOnce(context.Background()); err == nil {
		t.Fatal("promote failure swallowed")
	}
	if fs.releases != 1 {
		t.Fatalf("poll lease releases = %d, want 1 after promote error", fs.releases)
	}
}

type observeErrProvider struct{ fakeProvider }

func (p *observeErrProvider) Observe(context.Context, provider.WatchTarget) (provider.Observation, error) {
	return provider.Observation{Verdict: domain.ObserveMaybeSiteChanged}.Normalize(),
		errors.New("connection reset")
}

func TestObserveTransportErrorMintsNoObservation(t *testing.T) {
	fs := &fakeState{snap: state.ExecSyncSnapshot{CoordNow: testNow, ActivePolicyVersion: 1,
		Watches: []state.WatchRecord{testWatch("watch-1", domain.PolicyModeAuto)}}}
	node, err := New(Dependencies{
		State: stateAdapter{fs}, Engine: &fakeEngine{},
		Providers: map[string]provider.Provider{"weversejp": &observeErrProvider{}},
		Clock:     domain.NewFakeClock(testNow), Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.StepOnce(context.Background()); err == nil {
		t.Fatal("observe error swallowed")
	}
	for _, event := range fs.events {
		if event == "report" {
			t.Fatalf("transport error minted observation: %v", fs.events)
		}
	}
	if fs.releases != 1 {
		t.Fatalf("releases = %d, want 1", fs.releases)
	}
}

// --- T5.3c: takeover handoff, headless refusal, pause polling ---

type fakeTakeoverHooks struct {
	mu      sync.Mutex
	events  []string
	browser *fakeTakeoverBrowser
}

func (h *fakeTakeoverHooks) event(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = append(h.events, name)
}
func (h *fakeTakeoverHooks) SaveSession(context.Context, string, string, string) error {
	h.event("save")
	return nil
}
func (h *fakeTakeoverHooks) CloseAutomated(context.Context) error {
	h.event("close-automated")
	return nil
}
func (h *fakeTakeoverHooks) SpawnTakeover(_ context.Context, profileDir string) (TakeoverBrowser, error) {
	h.event("spawn:" + profileDir)
	h.browser = &fakeTakeoverBrowser{hooks: h}
	return h.browser, nil
}

type fakeTakeoverBrowser struct {
	hooks  *fakeTakeoverHooks
	closed bool
	saved  bool
}

func (b *fakeTakeoverBrowser) Close() error {
	b.closed = true
	b.hooks.event("close-takeover")
	return nil
}
func (b *fakeTakeoverBrowser) SaveSession(context.Context, string, string, string) error {
	b.saved = true
	b.hooks.event("save-takeover")
	return nil
}

func takeoverNode(t *testing.T, fs *fakeState, eng *fakeEngine, hooks TakeoverHooks, ui bool) (*Node, *driver.SessionStore) {
	t.Helper()
	store, err := driver.NewSessionStore(filepath.Join(t.TempDir(), "sessions"), nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := New(Dependencies{
		Config: &config.ExecConfig{EnableTakeoverUI: ui},
		State:  stateAdapter{fs}, Engine: eng,
		Providers:     map[string]provider.Provider{"weversejp": &fakeProvider{obs: openObs()}},
		Clock:         domain.NewFakeClock(testNow),
		Logger:        slog.New(slog.DiscardHandler),
		SessionStore:  store,
		TakeoverHooks: hooks,
	})
	if err != nil {
		t.Fatal(err)
	}
	return node, store
}

func TestTakeoverHandoffAndPauseResumeCleanup(t *testing.T) {
	watch := testWatch("watch-1", domain.PolicyModeAuto)
	watch.Spec.RequiresTakeover = true
	fs := &fakeState{snap: state.ExecSyncSnapshot{
		CoordNow: testNow, ActivePolicyVersion: 1, SelfEnableTakeover: true,
		Watches: []state.WatchRecord{watch},
	}}
	eng := &fakeEngine{bookResult: &engine.RunResult{
		RunID: "run-1", PauseID: "pause-1", Status: domain.StatusNeedsHuman,
		Failure: domain.FailureGateTriggered, Gate: domain.GateCaptcha, NextSeq: 7,
	}}
	hooks := &fakeTakeoverHooks{}
	node, store := takeoverNode(t, fs, eng, hooks, true)

	if err := node.StepOnce(context.Background()); err != nil {
		t.Fatalf("StepOnce: %v", err)
	}
	if got := strings.Join(hooks.events, ","); !strings.HasPrefix(got, "save,close-automated,spawn:") {
		t.Fatalf("handoff events = %s, want save,close-automated,spawn:<profile>", got)
	}
	profileDir := strings.TrimPrefix(hooks.events[2], "spawn:")
	if info, err := os.Stat(profileDir); err != nil || !info.IsDir() {
		t.Fatalf("takeover profile dir %q: %v", profileDir, err)
	}

	// Pause not yet resumed: poll does not claim.
	fs.snap.ResumableRuns = []state.RunRecord{{
		RunID: "run-1", WatchID: "watch-1", RunKind: domain.RunKindBook,
		Status: domain.StatusNeedsHuman, TargetSlotID: "slot-1",
	}}
	fs.pause = state.PauseRecord{PauseID: "pause-1", RunID: "run-1", Status: domain.PauseOpen}
	if err := node.PollResumableOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fs.resumeClaims != 0 || eng.resumes != 0 {
		t.Fatal("claimed resume before owner resumed pause")
	}

	// Owner resumed: claim + ResumeAfterPause + terminal cleanup.
	fs.pause.Status = domain.PauseResumedByOwner
	if err := node.PollResumableOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fs.resumeClaims != 1 || eng.resumes != 1 || eng.resumePause != "pause-1" {
		t.Fatalf("resume claims=%d resumes=%d pause=%q", fs.resumeClaims, eng.resumes, eng.resumePause)
	}
	if eng.resumeInput.Phase != engine.ResumePhaseBeforeBook ||
		eng.resumeInput.Target.SlotID != "slot-1" || eng.resumeInput.NextSeq != 7 {
		t.Fatalf("resume input = %+v", eng.resumeInput)
	}
	if hooks.browser == nil || !hooks.browser.closed || !hooks.browser.saved {
		t.Fatal("takeover browser not saved+closed on terminal completion")
	}
	if _, err := store.Load("weversejp", "acct-1", "run-1"); err == nil {
		t.Fatal("task profile/session not cleaned up on terminal completion")
	}
	node.runsMu.Lock()
	_, stillTracked := node.runs["run-1"]
	node.runsMu.Unlock()
	if stillTracked {
		t.Fatal("terminal run still in suspended registry")
	}
}

func TestHeadlessRefusesTakeoverGatedWatchAndResume(t *testing.T) {
	watch := testWatch("watch-1", domain.PolicyModeAuto)
	watch.Spec.RequiresTakeover = true
	fs := &fakeState{snap: state.ExecSyncSnapshot{
		CoordNow: testNow, ActivePolicyVersion: 1, SelfEnableTakeover: false,
		Watches: []state.WatchRecord{watch},
	}}
	eng := &fakeEngine{}
	hooks := &fakeTakeoverHooks{}
	node, _ := takeoverNode(t, fs, eng, hooks, false)
	if err := node.StepOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fs.promotes) != 0 || eng.books != 0 {
		t.Fatal("headless executor promoted takeover-gated watch")
	}
	if fs.releases != 1 {
		t.Fatalf("releases = %d, want poll-only release", fs.releases)
	}
	// A needs_human run suspended elsewhere is never claimed.
	node.recordSuspended(watch, domain.RunKindBook, "obs-1", testSlot, domain.Slot{},
		engine.RunResult{RunID: "run-9", PauseID: "pause-9", Status: domain.StatusNeedsHuman,
			Failure: domain.FailureGateTriggered, Gate: domain.GateCaptcha})
	fs.snap.ResumableRuns = []state.RunRecord{{
		RunID: "run-9", WatchID: "watch-1", RunKind: domain.RunKindBook,
		Status: domain.StatusNeedsHuman,
	}}
	fs.pause = state.PauseRecord{PauseID: "pause-9", RunID: "run-9", Status: domain.PauseResumedByOwner}
	if err := node.PollResumableOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fs.resumeClaims != 0 {
		t.Fatal("headless executor claimed needs_human resume")
	}
	if len(hooks.events) != 0 {
		t.Fatalf("headless executor touched takeover browser: %v", hooks.events)
	}
}

func TestApprovalResumePolling(t *testing.T) {
	watch := testWatch("watch-1", domain.PolicyModeAsk)
	fs := &fakeState{snap: state.ExecSyncSnapshot{
		CoordNow: testNow, ActivePolicyVersion: 1,
		Watches: []state.WatchRecord{watch},
	}}
	eng := &fakeEngine{bookResult: &engine.RunResult{
		RunID: "run-1", ApprovalID: "approval-1", Status: domain.StatusAwaitingApproval, NextSeq: 3,
	}}
	node := newTestNode(t, fs, &fakeProvider{obs: openObs()}, eng)
	if err := node.StepOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	fs.snap.ResumableRuns = []state.RunRecord{{
		RunID: "run-1", WatchID: "watch-1", RunKind: domain.RunKindBook,
		Status: domain.StatusAwaitingApproval, TargetSlotID: "slot-1",
	}}
	fs.approval = state.ApprovalRecord{ApprovalID: "approval-1", RunID: "run-1",
		Status: domain.ApprovalApproved}
	if err := node.PollResumableOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if eng.resumes != 1 || eng.resumePause != "approval-1" ||
		eng.resumeInput.Phase != engine.ResumePhaseBeforeBook {
		t.Fatalf("approval resume: resumes=%d id=%q phase=%v",
			eng.resumes, eng.resumePause, eng.resumeInput.Phase)
	}
}

// --- T5.3c: metrics push ---

type fakeMetricsPusher struct {
	mu      sync.Mutex
	batches []obs.ExecutorMetricsBatch
	err     error
}

func (f *fakeMetricsPusher) ExecMetrics(_ context.Context, batch obs.ExecutorMetricsBatch) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.batches = append(f.batches, batch)
	return nil
}

func TestMetricsPushDeltaWatermarkAndNoHumanWait(t *testing.T) {
	metrics := obs.NewMetrics([]string{"weversejp"})
	metrics.IncPoll("weversejp", domain.ObserveSoldOut)
	metrics.IncPoll("weversejp", domain.ObserveSoldOut)
	metrics.ObserveHumanWait("weversejp", time.Minute) // must never travel
	metrics.AddAgentCostMicros("weversejp", 500)
	pusher := &fakeMetricsPusher{}
	fs := &fakeState{snap: state.ExecSyncSnapshot{CoordNow: testNow, ActivePolicyVersion: 1}}
	node, err := New(Dependencies{
		State: stateAdapter{fs}, Engine: &fakeEngine{},
		Providers:     map[string]provider.Provider{"weversejp": &fakeProvider{}},
		Clock:         domain.NewFakeClock(testNow),
		Logger:        slog.New(slog.DiscardHandler),
		Metrics:       metrics,
		MetricsPusher: pusher,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Failed push advances no watermark.
	pusher.err = errors.New("partitioned")
	if err := node.PushMetricsOnce(context.Background()); err == nil {
		t.Fatal("push failure swallowed")
	}
	pusher.err = nil
	if err := node.PushMetricsOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(pusher.batches) != 1 || len(pusher.batches[0].Polls) != 1 ||
		pusher.batches[0].Polls[0].Count != 2 ||
		len(pusher.batches[0].AgentCosts) != 1 ||
		pusher.batches[0].AgentCosts[0].Micros != 500 {
		t.Fatalf("first batch = %+v, want 2 polls + 500 micros delta", pusher.batches)
	}
	// Second push with no new events is an empty delta; one new
	// poll then travels alone.
	if err := node.PushMetricsOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(pusher.batches[1].Polls) != 0 {
		t.Fatalf("second batch = %+v, want empty delta", pusher.batches[1])
	}
	metrics.IncPoll("weversejp", domain.ObserveOpenReservable)
	if err := node.PushMetricsOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(pusher.batches[2].Polls) != 1 || pusher.batches[2].Polls[0].Count != 1 ||
		pusher.batches[2].Polls[0].Verdict != domain.ObserveOpenReservable {
		t.Fatalf("third batch = %+v, want single new poll", pusher.batches[2])
	}
}

func TestRunLoopsMetricsAndResume(t *testing.T) {
	fs := &fakeState{snap: state.ExecSyncSnapshot{CoordNow: testNow, ActivePolicyVersion: 1}}
	pusher := &fakeMetricsPusher{}
	node, err := New(Dependencies{
		State: stateAdapter{fs}, Engine: &fakeEngine{},
		Providers:     map[string]provider.Provider{"weversejp": &fakeProvider{}},
		Clock:         domain.NewFakeClock(testNow),
		Logger:        slog.New(slog.DiscardHandler),
		Metrics:       obs.NewMetrics([]string{"weversejp"}),
		MetricsPusher: pusher,
	})
	if err != nil {
		t.Fatal(err)
	}
	node.metricsInterval = 10 * time.Millisecond
	node.resumeInterval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- node.Run(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		pusher.mu.Lock()
		n := len(pusher.batches)
		pusher.mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("metrics loop never pushed")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop")
	}
}
