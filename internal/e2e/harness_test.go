package e2e_test

// Shared fixture for the 11 T5.4 scenarios: one coordinator
// (real store/SQLite WAL, coord.Service, background loops disabled
// so tests drive Dispatcher.FlushPending / Watchdog.TickOnce
// manually — the documented test seam), one fakesite, and up to
// two executor nodes built from production seams. Time is fake
// everywhere (coord wall + coord mono + per-exec mono); the only
// real-time waits are the lease renew heartbeat (TTL/3) in the
// tightening scenario and the ambiguous-timeout stall.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"slot-sniper/internal/config"
	"slot-sniper/internal/coord"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
	"slot-sniper/internal/engine"
	"slot-sniper/internal/execjournal"
	"slot-sniper/internal/execnode"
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
	"slot-sniper/internal/transport/loopback"
)

var (
	now0       = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	floorAt    = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	targetAt   = time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC) // strictly better (earlier)
	heldAt     = time.Date(2027, 1, 3, 10, 0, 0, 0, time.UTC)
	otherAt    = time.Date(2027, 1, 4, 10, 0, 0, 0, time.UTC)
	slotTarget = domain.Slot{SlotID: "slot-target", EventKey: "event-1", StartsAt: targetAt, Capacity: 5, Reservable: true, Zone: "A", ZonePriority: 1}
	slotHeld   = domain.Slot{SlotID: "slot-held", EventKey: "event-1", StartsAt: heldAt, Capacity: 5, Reservable: true, Zone: "A", ZonePriority: 1}
	slotOther  = domain.Slot{SlotID: "slot-other", EventKey: "event-1", StartsAt: otherAt, Capacity: 5, Reservable: true, Zone: "A", ZonePriority: 1}
)

type syncedChecker struct{}

func (syncedChecker) IsSynchronized() (bool, error) { return true, nil }

// recordingSink is the notify.Sink the coordinator dispatcher
// delivers to; tests flush manually and inspect what the owner
// would have been told (pause/approval IDs ride these payloads).
type recordingSink struct {
	mu   sync.Mutex
	msgs []state.OutboxRecord
}

func (s *recordingSink) Deliver(_ context.Context, msg state.OutboxRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.msgs = append(s.msgs, msg)
	return nil
}

func (s *recordingSink) all() []state.OutboxRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]state.OutboxRecord(nil), s.msgs...)
}

func (s *recordingSink) byKind(kind string) []state.OutboxRecord {
	var out []state.OutboxRecord
	for _, m := range s.all() {
		if m.Kind == kind {
			out = append(out, m)
		}
	}
	return out
}

// payloadField extracts one string field from the first delivered
// outbox row of kind.
func (s *recordingSink) payloadField(kind, field string) string {
	for _, m := range s.byKind(kind) {
		var payload map[string]any
		if err := json.Unmarshal([]byte(m.PayloadJSON), &payload); err != nil {
			continue
		}
		if v, ok := payload[field].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// fakeTakeoverHooks stands in for the dedicated takeover browser
// (no browser in this suite); it records the handoff order.
type fakeTakeoverHooks struct {
	mu     sync.Mutex
	events []string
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
func (h *fakeTakeoverHooks) SpawnTakeover(context.Context, string) (execnode.TakeoverBrowser, error) {
	h.event("spawn-takeover")
	return fakeTakeoverBrowser{h: h}, nil
}

type fakeTakeoverBrowser struct{ h *fakeTakeoverHooks }

func (b fakeTakeoverBrowser) Close() error { b.h.event("close-takeover"); return nil }
func (b fakeTakeoverBrowser) SaveSession(context.Context, string, string, string) error {
	b.h.event("save-takeover")
	return nil
}

type options struct {
	transport    string // "faketsnet" (default) | "loopback"
	mutatePolicy func(*domain.PolicySpec)
	pollTTL      int // seconds; 0 = 30
	sagaTTL      int // seconds; 0 = 60
	engineOpts   []engine.Option
	wrapProvider func(nodeID string, p provider.Provider) provider.Provider
	slots        []domain.Slot // nil = [slotTarget]
	approvalTTL  int
	tokenTTL     int
}

type execNode struct {
	id      string
	node    *execnode.Node
	rpc     *rpc.Client
	state   *rpcclient.Client
	journal *execjournal.Journal
	mono    *domain.FakeMonotonicClock
	dir     string
	hooks   *fakeTakeoverHooks
}

type fixture struct {
	t         *testing.T
	opts      options
	dir       string
	dbPath    string
	clock     *domain.FakeClock
	coordMono *domain.FakeMonotonicClock
	metrics   *obs.Metrics
	store     *store.Store
	svc       *coord.Service
	network   *faketsnet.Network
	site      *fakesite.Server
	sink      *recordingSink
	owner     *rpc.Client
	baseURL   string
	execs     map[string]*execNode
	// loopback only:
	loopbackStateDir string
}

func defaultPolicy() domain.PolicySpec {
	spec := domain.PolicySpec{
		DefaultMode: domain.PolicyModeAuto,
		Terms: map[string]domain.TermsRecord{
			"weversejp": {Posture: domain.TermsClear, ReviewedAt: now0.Add(-24 * time.Hour)},
		},
		Budgets: map[string]domain.BudgetPolicy{
			"default": {WindowKind: domain.WindowKindUTCDay, CapMicros: 1_000_000, DefaultReserveMicros: 1000},
		},
		Executors: map[string]domain.ExecutorPolicy{
			"exec-node":   {PrincipalID: "exec-1", NodeID: "exec-node", Accounts: []string{"acct-1"}, Providers: []string{"weversejp"}, EnableTakeover: true, PartitionQuotaCap: 1},
			"exec-node-2": {PrincipalID: "exec-2", NodeID: "exec-node-2", Accounts: []string{"acct-1"}, Providers: []string{"weversejp"}, EnableTakeover: true, PartitionQuotaCap: 1},
		},
		Watches: []domain.WatchSpec{{
			WatchID: "watch-1", Provider: "weversejp", AccountID: "acct-1",
			TargetKey: "event-1", Enabled: true, Mode: domain.PolicyModeAuto,
			FloorAt: floorAt, PollIntervalSeconds: 10, MinIntervalSeconds: 5,
		}},
	}
	return spec
}

func newFixture(t *testing.T, opts options) *fixture {
	t.Helper()
	f := &fixture{
		t: t, opts: opts, dir: t.TempDir(),
		clock: domain.NewFakeClock(now0), coordMono: domain.NewFakeMonotonicClock(0),
		metrics: obs.NewMetrics([]string{"weversejp"}),
		sink:    &recordingSink{}, execs: map[string]*execNode{},
	}
	f.dbPath = filepath.Join(f.dir, "data", "store.db")
	pollTTL, sagaTTL := opts.pollTTL, opts.sagaTTL
	if pollTTL == 0 {
		pollTTL = 30
	}
	if sagaTTL == 0 {
		sagaTTL = 60
	}
	approvalTTL, tokenTTL := opts.approvalTTL, opts.tokenTTL
	if approvalTTL == 0 {
		approvalTTL = 300
	}
	if tokenTTL == 0 {
		tokenTTL = 300
	}
	cfg := config.CoordConfig{
		DataDir: f.dir, DBPath: f.dbPath,
		TSNetHostname: "ss-coord", TSNetStateDir: filepath.Join(f.dir, "tsnet-state"),
		ListenAddr: ":443", PolicyPath: filepath.Join(f.dir, "policy.toml"),
		PollLeaseTTLSeconds: pollTTL, SagaLeaseTTLSeconds: sagaTTL,
		ApprovalTTLSeconds: approvalTTL, TokenTTLSeconds: tokenTTL, BudgetReserveTTLSecs: 300,
		Principals: []config.PrincipalBinding{
			{ID: "owner-1", Class: config.ClassOwner, UserLogin: "owner@example.invalid", AllowedNodeIDs: []string{"owner-node"}, Accounts: []string{"*"}},
		},
		Retention: domain.DefaultRetentionConfig(),
	}
	st, err := store.Open(context.Background(), cfg.DBPath, f.clock, f.coordMono, syncedChecker{},
		domain.RetentionConfig{}, store.TTLConfig{
			ApprovalTTL: time.Duration(approvalTTL) * time.Second,
			TokenTTL:    time.Duration(tokenTTL) * time.Second,
		}, f.metrics)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	f.store = st
	t.Cleanup(func() { _ = st.Close() })
	policy := defaultPolicy()
	if opts.mutatePolicy != nil {
		opts.mutatePolicy(&policy)
	}
	domain.ApplyPolicyDefaults(&policy)
	if err := st.BootstrapPolicyIfEmpty(context.Background(), &policy); err != nil {
		t.Fatalf("BootstrapPolicyIfEmpty: %v", err)
	}

	f.site = fakesite.New(t)
	slots := opts.slots
	if slots == nil {
		slots = []domain.Slot{slotTarget}
	}
	f.site.SetSlots(slots)

	var serverTransport transport.ServerTransport
	var listenAddr string
	if opts.transport == "loopback" {
		if value, present := os.LookupEnv("TS_AUTHKEY"); present {
			_ = os.Unsetenv("TS_AUTHKEY")
			t.Cleanup(func() { _ = os.Setenv("TS_AUTHKEY", value) })
		}
		f.loopbackStateDir = filepath.Join(f.dir, "loopback-tsnet-state")
		server, err := loopback.NewServer(loopback.ServerConfig{
			Peers: map[string]transport.PeerIdentity{
				"owner-1": {NodeID: "owner-node", UserLogin: "owner@example.invalid"},
				"exec-1":  {NodeID: "exec-node", Tags: []string{transport.TagExec}},
				"exec-2":  {NodeID: "exec-node-2", Tags: []string{transport.TagExec}},
			},
			TSNetStateDir: f.loopbackStateDir, Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("loopback.NewServer: %v", err)
		}
		serverTransport = server
		listenAddr = "127.0.0.1:0"
	} else {
		f.network = faketsnet.NewNetwork()
		t.Cleanup(func() { _ = f.network.Close() })
		serverTransport = f.network.NewServer(transport.PeerIdentity{
			NodeID: "coord-node", NodeName: "ss-coord", Tags: []string{transport.TagCoord},
		})
		listenAddr = "ss-coord:443"
		f.baseURL = "http://ss-coord:443"
	}
	svc, err := coord.NewWithStore(coord.Config{
		Coord: cfg, Logger: slog.New(slog.DiscardHandler),
		Clock: f.clock, Mono: f.coordMono, Metrics: f.metrics,
		Sink: f.sink, DisableBackgroundLoops: true,
	}, st, serverTransport)
	if err != nil {
		t.Fatalf("coord.NewWithStore: %v", err)
	}
	f.svc = svc
	listener, err := serverTransport.Listen(context.Background(), listenAddr)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	if opts.transport == "loopback" {
		f.baseURL = "http://" + listener.Addr().String()
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() { serveErr <- svc.Serve(ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		if err := <-serveErr; err != nil {
			t.Errorf("Serve: %v", err)
		}
		_ = svc.Close()
	})
	f.owner = f.rpcClient("owner-node", transport.PeerIdentity{NodeID: "owner-node", UserLogin: "owner@example.invalid"}, "owner-1", f.coordMono)
	return f
}

// rpcClient builds a raw rpc.Client for one peer over the fixture
// transport. peerID is the loopback synthetic peer id.
func (f *fixture) rpcClient(nodeID string, identity transport.PeerIdentity, peerID string, mono domain.MonotonicClock) *rpc.Client {
	f.t.Helper()
	var httpClient *http.Client
	if f.opts.transport == "loopback" {
		raw, err := loopback.NewClient(loopback.ClientConfig{
			PeerID: peerID, TSNetStateDir: f.loopbackStateDir, Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			f.t.Fatalf("loopback.NewClient %s: %v", peerID, err)
		}
		f.t.Cleanup(func() { _ = raw.Close() })
		httpClient = raw.HTTPClient()
	} else {
		httpClient = f.network.NewClient(identity).HTTPClient()
	}
	client, err := rpc.NewClient(f.baseURL, httpClient, mono)
	if err != nil {
		f.t.Fatalf("rpc.NewClient %s: %v", nodeID, err)
	}
	return client
}

var peerIDs = map[string]string{"exec-node": "exec-1", "exec-node-2": "exec-2"}

// exec builds (once) the executor node for nodeID from production
// seams: rpcclient+journal state, engine, distinct gates, fakesite
// provider, session store, fake takeover hooks.
func (f *fixture) exec(nodeID string) *execNode {
	f.t.Helper()
	if e, ok := f.execs[nodeID]; ok {
		return e
	}
	e := &execNode{id: nodeID, mono: domain.NewFakeMonotonicClock(0),
		dir: filepath.Join(f.dir, nodeID), hooks: &fakeTakeoverHooks{}}
	f.buildExec(e)
	f.execs[nodeID] = e
	if err := e.node.RecoverOnStartup(context.Background()); err != nil {
		f.t.Fatalf("%s RecoverOnStartup: %v", nodeID, err)
	}
	return e
}

// restartExec simulates a process restart: journal closed and
// reopened on the same work dir, fresh node/rpcclient/engine,
// same monotonic clock (CLOCK_MONOTONIC survives process death).
func (f *fixture) restartExec(nodeID string) *execNode {
	f.t.Helper()
	old := f.execs[nodeID]
	if old == nil {
		f.t.Fatalf("restartExec %s: not built", nodeID)
	}
	if err := old.journal.Close(); err != nil {
		f.t.Fatalf("close journal %s: %v", nodeID, err)
	}
	e := &execNode{id: nodeID, mono: old.mono, dir: old.dir, hooks: &fakeTakeoverHooks{}}
	f.buildExec(e)
	f.execs[nodeID] = e
	if err := e.node.RecoverOnStartup(context.Background()); err != nil {
		f.t.Fatalf("%s RecoverOnStartup after restart: %v", nodeID, err)
	}
	return e
}

func (f *fixture) buildExec(e *execNode) {
	f.t.Helper()
	logger := slog.New(slog.DiscardHandler)
	journal, err := execjournal.Open(e.dir, f.clock, logger)
	if err != nil {
		f.t.Fatalf("execjournal.Open %s: %v", e.id, err)
	}
	e.journal = journal
	e.rpc = f.rpcClient(e.id, transport.PeerIdentity{NodeID: e.id, Tags: []string{transport.TagExec}}, peerIDs[e.id], e.mono)
	e.state = rpcclient.New(e.rpc, journal, time.Second, time.Second, logger)

	base, err := url.Parse(f.site.URL())
	if err != nil {
		f.t.Fatal(err)
	}
	specs := weversejp.EndpointSpecs(base.Host)
	detGate, err := driver.NewPolicyGate(provider.ToEndpointRules(specs), nil, true)
	if err != nil {
		f.t.Fatal(err)
	}
	agentGate, err := driver.NewAgentPolicyGate(provider.ToEndpointRules(specs), nil, true)
	if err != nil {
		f.t.Fatal(err)
	}
	prov, err := weversejp.NewFakeSite(f.site.URL(), detGate, f.site.SessionCookie())
	if err != nil {
		f.t.Fatalf("NewFakeSite: %v", err)
	}
	var p provider.Provider = prov
	if f.opts.wrapProvider != nil {
		p = f.opts.wrapProvider(e.id, p)
	}
	engineOpts := append([]engine.Option{
		engine.WithSleeper(func(context.Context, time.Duration) error { return nil }),
	}, f.opts.engineOpts...)
	eng := engine.New(e.state, nil, f.clock, f.metrics, logger, engineOpts...)
	sessionStore, err := driver.NewSessionStore(filepath.Join(e.dir, "sessions"), nil)
	if err != nil {
		f.t.Fatalf("NewSessionStore: %v", err)
	}
	node, err := execnode.New(execnode.Dependencies{
		Config: &config.ExecConfig{
			MaxConcurrentWatches: 4, MaxConcurrentSagas: 1, SyncIntervalSeconds: 5,
			LeaseSafetyMarginSec: 1, ClockDriftMarginSec: 1, EnableTakeoverUI: true,
			WorkDir: e.dir,
		},
		State: e.state, Engine: eng,
		Providers:         map[string]provider.Provider{"weversejp": p},
		DeterministicGate: detGate, AgentGate: agentGate,
		Journal: journal, Clock: f.clock, Mono: e.mono,
		Logger: logger, Metrics: f.metrics, MetricsPusher: e.rpc,
		SessionStore: sessionStore, TakeoverHooks: e.hooks,
	})
	if err != nil {
		f.t.Fatalf("execnode.New %s: %v", e.id, err)
	}
	e.node = node
}

// advance moves every fake clock (coord wall, coord mono, exec
// monos) by d: the passage of real time on all nodes.
func (f *fixture) advance(d time.Duration) {
	f.clock.Advance(d)
	f.coordMono.Advance(d)
	for _, e := range f.execs {
		e.mono.Advance(d)
	}
}

func (f *fixture) step(e *execNode) error {
	return e.node.StepOnce(context.Background())
}

func (f *fixture) mustStep(e *execNode) {
	f.t.Helper()
	if err := f.step(e); err != nil {
		f.t.Fatalf("%s StepOnce: %v", e.id, err)
	}
}

func (f *fixture) flushOutbox() {
	f.t.Helper()
	if _, err := f.svc.Dispatcher().FlushPending(context.Background(), 50); err != nil {
		f.t.Fatalf("FlushPending: %v", err)
	}
}

func (f *fixture) tickWatchdog() {
	f.t.Helper()
	if _, err := f.svc.Watchdog().TickOnce(context.Background()); err != nil {
		f.t.Fatalf("Watchdog TickOnce: %v", err)
	}
}

func (f *fixture) watch() state.WatchRecord {
	f.t.Helper()
	watches, err := f.owner.Watches(context.Background())
	if err != nil {
		f.t.Fatalf("owner Watches: %v", err)
	}
	for _, w := range watches {
		if w.Spec.WatchID == "watch-1" {
			return w
		}
	}
	f.t.Fatalf("watch-1 not in owner watches %+v", watches)
	return state.WatchRecord{}
}

func (f *fixture) run(runID string) state.RunRecord {
	f.t.Helper()
	run, err := f.owner.Run(context.Background(), runID)
	if err != nil {
		f.t.Fatalf("owner Run %s: %v", runID, err)
	}
	return run
}

// bookedRunID flushes the outbox and returns the run_id from the
// booked NOTICE payload.
func (f *fixture) bookedRunID() string {
	f.t.Helper()
	f.flushOutbox()
	id := f.sink.payloadField("booked", "run_id")
	if id == "" {
		f.t.Fatalf("no booked outbox row; delivered kinds=%v", kindsOf(f.sink.all()))
	}
	return id
}

func kindsOf(msgs []state.OutboxRecord) []string {
	out := make([]string, 0, len(msgs))
	for _, m := range msgs {
		out = append(out, m.Kind+"/"+string(m.Severity))
	}
	return out
}

func (f *fixture) countReq(method, path string) int {
	n := 0
	for _, r := range f.site.RequestLog() {
		if r.Method == method && r.Path == path {
			n++
		}
	}
	return n
}

func (f *fixture) reservePOSTs() int { return f.countReq(http.MethodPost, fakesite.PathReserve) }

func (f *fixture) deleteCount() int {
	n := 0
	for _, r := range f.site.RequestLog() {
		if r.Method == http.MethodDelete {
			n++
		}
	}
	return n
}

// humanReserve books slotID directly on the fakesite as the human /
// seed actor (session cookie, no gate). Returns reservation_id.
func (f *fixture) humanReserve(slotID string) string {
	f.t.Helper()
	body, _ := json.Marshal(map[string]string{"slot_id": slotID})
	req, err := http.NewRequest(http.MethodPost, f.site.URL()+fakesite.PathReserve, bytes.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(f.site.SessionCookie())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatalf("human reserve %s: %v", slotID, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated {
		f.t.Fatalf("human reserve %s: status %d body %s", slotID, resp.StatusCode, data)
	}
	var out struct {
		ReservationID string `json:"reservation_id"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.ReservationID == "" {
		f.t.Fatalf("human reserve %s: bad body %s", slotID, data)
	}
	return out.ReservationID
}

// humanTakeoverComplete plays the human resolving the gate in the
// same session (fakesite takeover endpoint; executor code must
// never call this).
func (f *fixture) humanTakeoverComplete() {
	f.t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.site.URL()+fakesite.PathTakeoverComplete, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	req.AddCookie(f.site.SessionCookie())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatalf("takeover complete: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		f.t.Fatalf("takeover complete: status %d", resp.StatusCode)
	}
}

// humanWaitCount reads the coordinator human_wait_seconds series
// count for weversejp from the metrics snapshot.
func (f *fixture) humanWaitCount() (count int64, sumSeconds float64) {
	f.t.Helper()
	raw, err := f.metrics.SnapshotJSON()
	if err != nil {
		f.t.Fatalf("metrics snapshot: %v", err)
	}
	var snap struct {
		HumanWait []struct {
			Provider string  `json:"provider"`
			Count    int64   `json:"count"`
			Sum      float64 `json:"sum_seconds"`
		} `json:"human_wait_seconds"`
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		f.t.Fatalf("decode metrics snapshot: %v", err)
	}
	for _, s := range snap.HumanWait {
		if s.Provider == "weversejp" {
			return s.Count, s.Sum
		}
	}
	return 0, 0
}

// dbContains reports whether needle appears in the raw SQLite
// files (db + wal + shm). Used to prove a raw pause token is
// never persisted.
func (f *fixture) dbContains(needle string) bool {
	for _, suffix := range []string{"", "-wal", "-shm"} {
		data, err := os.ReadFile(f.dbPath + suffix)
		if err == nil && strings.Contains(string(data), needle) {
			return true
		}
	}
	return false
}

// --- provider wrappers (fault injection at the provider seam) ---

type providerWrapper struct{ provider.Provider }

// gateAfterObserve flips the fakesite to a captcha gate right
// after a clean Observe, so the gate strikes inside the saga
// (snapshot/prepare), not at poll time.
type gateAfterObserve struct {
	providerWrapper
	site *fakesite.Server
	once sync.Once
}

func (p *gateAfterObserve) Observe(ctx context.Context, w provider.WatchTarget) (provider.Observation, error) {
	obs, err := p.Provider.Observe(ctx, w)
	p.once.Do(func() { p.site.SetFault(fakesite.FaultGateCaptcha) })
	return obs, err
}

// blockObserve parks Observe until released, ignoring ctx: an
// in-flight provider call while the lease fences underneath it.
type blockObserve struct {
	providerWrapper
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (p *blockObserve) Observe(ctx context.Context, w provider.WatchTarget) (provider.Observation, error) {
	p.once.Do(func() { close(p.entered) })
	<-p.release
	return p.Provider.Observe(ctx, w)
}

// blockPrepare parks the prepare_book step until ctx ends
// (force-stop / fence), then reports the cancellation.
type blockPrepare struct {
	providerWrapper
	entered chan struct{}
	once    sync.Once
}

func (p *blockPrepare) ExecuteStep(ctx context.Context, w provider.WatchTarget, stepKey string, params domain.StepParams, permit *domain.ConsumedPermit) (provider.StepResult, error) {
	if stepKey == weversejp.StepPrepareBook {
		p.once.Do(func() { close(p.entered) })
		<-ctx.Done()
		return provider.StepResult{Failure: domain.FailureDeadlineExceeded, Gate: domain.GateNone}, ctx.Err()
	}
	return p.Provider.ExecuteStep(ctx, w, stepKey, params, permit)
}

// crashAfterBook delegates the book once step (POST commits on the
// fakesite) and then Goexits the goroutine: simulated process
// kill after dispatch, before the attempt fact is journaled.
// Defers run (a harness artifact); no engine code after dispatch
// runs, which is the property under test.
type crashAfterBook struct {
	providerWrapper
	crashed chan struct{}
	once    sync.Once
}

func (p *crashAfterBook) ExecuteStep(ctx context.Context, w provider.WatchTarget, stepKey string, params domain.StepParams, permit *domain.ConsumedPermit) (provider.StepResult, error) {
	res, err := p.Provider.ExecuteStep(ctx, w, stepKey, params, permit)
	if stepKey == weversejp.StepBook {
		p.once.Do(func() { close(p.crashed) })
		// runtime.Goexit via a helper so the intent is explicit.
		goexit()
	}
	return res, err
}

// deleteExternallyFirst removes the held reservation directly on
// the fakesite (another actor) just before the provider's own
// DELETE, so the permitted delete fails 404 after consumption.
type deleteExternallyFirst struct {
	providerWrapper
	site *fakesite.Server
	once sync.Once
}

func (p *deleteExternallyFirst) ExecuteStep(ctx context.Context, w provider.WatchTarget, stepKey string, params domain.StepParams, permit *domain.ConsumedPermit) (provider.StepResult, error) {
	if stepKey == weversejp.StepDeleteHeld {
		p.once.Do(func() {
			held := p.site.HeldReservations()
			if len(held) == 1 {
				req, err := http.NewRequest(http.MethodDelete,
					p.site.URL()+"/api/v1/reservations/"+held[0].ReservationID, nil)
				if err == nil {
					req.AddCookie(p.site.SessionCookie())
					if resp, err := http.DefaultClient.Do(req); err == nil {
						_, _ = io.Copy(io.Discard, resp.Body)
						resp.Body.Close()
					}
				}
			}
		})
	}
	return p.Provider.ExecuteStep(ctx, w, stepKey, params, permit)
}

// goexit terminates the calling goroutine (simulated process kill).
func goexit() { runtime.Goexit() }
