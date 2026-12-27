package coord_test

// T2.4c integration: real store + coord assembly + rpc client over
// faketsnet (full saga) and loopback (assembly Wrap path),
// including remaining-TTL lease retry (R3-4), idempotent replay,
// compile_down decide rejection (R3-9), and revoked-principal
// replay denial (R4-6).

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"slot-sniper/internal/config"
	"slot-sniper/internal/coord"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/rpc"
	"slot-sniper/internal/state"
	"slot-sniper/internal/store"
	"slot-sniper/internal/testutil/faketsnet"
	"slot-sniper/internal/transport"
	"slot-sniper/internal/transport/loopback"
)

type syncedChecker struct{}

func (syncedChecker) IsSynchronized() (bool, error) { return true, nil }

var (
	coordNow  = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	floorAt   = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	slotStart = time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
)

func testPolicy() domain.PolicySpec {
	spec := domain.PolicySpec{
		DefaultMode: domain.PolicyModeAuto,
		Terms: map[string]domain.TermsRecord{
			"weversejp": {Posture: domain.TermsClear, ReviewedAt: coordNow.Add(-24 * time.Hour)},
		},
		Budgets: map[string]domain.BudgetPolicy{
			"default": {WindowKind: domain.WindowKindUTCDay, CapMicros: 1_000_000, DefaultReserveMicros: 1000},
		},
		Executors: map[string]domain.ExecutorPolicy{
			"exec-node": {
				PrincipalID: "exec-1", NodeID: "exec-node",
				Accounts: []string{"acct-1"}, Providers: []string{"weversejp"},
				EnableTakeover: true, PartitionQuotaCap: 1,
			},
		},
		Watches: []domain.WatchSpec{{
			WatchID: "watch-1", Provider: "weversejp", AccountID: "acct-1",
			TargetKey: "event-1", Enabled: true, Mode: domain.PolicyModeAuto,
			FloorAt: floorAt, RequiresTakeover: true,
		}},
	}
	domain.ApplyPolicyDefaults(&spec)
	return spec
}

func testCoordConfig(t *testing.T) config.CoordConfig {
	t.Helper()
	dir := t.TempDir()
	return config.CoordConfig{
		DataDir: dir, DBPath: filepath.Join(dir, "data", "store.db"),
		TSNetHostname: "ss-coord", TSNetStateDir: filepath.Join(dir, "tsnet-state"),
		ListenAddr: ":443", PolicyPath: filepath.Join(dir, "policy.toml"),
		PollLeaseTTLSeconds: 30, SagaLeaseTTLSeconds: 60,
		ApprovalTTLSeconds: 300, TokenTTLSeconds: 300, BudgetReserveTTLSecs: 300,
		Principals: []config.PrincipalBinding{
			{ID: "owner-1", Class: config.ClassOwner, UserLogin: "owner@example.invalid", AllowedNodeIDs: []string{"owner-node"}, Accounts: []string{"*"}},
			{ID: "agent-1", Class: config.ClassAgentCtl, RequiredTag: transport.TagAgentCtl, NodeID: "agent-node", Accounts: []string{"acct-1"}},
		},
		Retention: domain.DefaultRetentionConfig(),
	}
}

type fixture struct {
	svc     *coord.Service
	clock   *domain.FakeClock
	owner   *rpc.Client
	exec    *rpc.Client
	agent   *rpc.Client
	cleanup func()
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWithRelay(t, nil, nil)
}

// newFixtureWithRelay is newFixture with an injected route #43
// code relay (nil = production fail-closed posture) and logger
// (nil = discard).
func newFixtureWithRelay(t *testing.T, relay rpc.CodeRelayFunc, logger *slog.Logger) *fixture {
	t.Helper()
	return newFixtureCodeRelay(t, relay, logger, nil)
}

// newFixtureCodeRelay additionally mutates the bootstrap policy
// (code-relay tests need a standing-book posture watch).
func newFixtureCodeRelay(t *testing.T, relay rpc.CodeRelayFunc, logger *slog.Logger, mutatePolicy func(*domain.PolicySpec)) *fixture {
	t.Helper()
	clock := domain.NewFakeClock(coordNow)
	mono := domain.NewFakeMonotonicClock(0)
	metrics := obs.NewMetrics([]string{"weversejp"})
	cfg := testCoordConfig(t)
	st, err := store.Open(context.Background(), cfg.DBPath, clock, mono, syncedChecker{},
		domain.RetentionConfig{}, store.TTLConfig{}, metrics)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	policy := testPolicy()
	if mutatePolicy != nil {
		mutatePolicy(&policy)
		domain.ApplyPolicyDefaults(&policy)
	}
	if err := st.BootstrapPolicyIfEmpty(context.Background(), &policy); err != nil {
		t.Fatalf("BootstrapPolicyIfEmpty: %v", err)
	}

	network := faketsnet.NewNetwork()
	t.Cleanup(func() { _ = network.Close() })
	server := network.NewServer(transport.PeerIdentity{
		NodeID: "coord-node", NodeName: "ss-coord", Tags: []string{transport.TagCoord},
	})
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	svc, err := coord.NewWithStore(coord.Config{
		Coord: cfg, Logger: logger,
		Clock: clock, Mono: mono, Metrics: metrics,
		CodeRelay: relay,
	}, st, server)
	if err != nil {
		t.Fatalf("coord.NewWithStore: %v", err)
	}
	listener, err := server.Listen(context.Background(), "ss-coord:443")
	if err != nil {
		t.Fatalf("Listen: %v", err)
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

	mkClient := func(identity transport.PeerIdentity) *rpc.Client {
		raw := network.NewClient(identity)
		client, err := rpc.NewClient("http://ss-coord:443", raw.HTTPClient(), mono)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		return client
	}
	return &fixture{
		svc: svc, clock: clock,
		owner: mkClient(transport.PeerIdentity{NodeID: "owner-node", UserLogin: "owner@example.invalid"}),
		exec:  mkClient(transport.PeerIdentity{NodeID: "exec-node", Tags: []string{transport.TagExec}}),
		agent: mkClient(transport.PeerIdentity{NodeID: "agent-node", Tags: []string{transport.TagAgentCtl}}),
	}
}

func wantRPCError(t *testing.T, err error, status int) {
	t.Helper()
	var rpcErr *rpc.Error
	if !errors.As(err, &rpcErr) || rpcErr.Status != status {
		t.Fatalf("err = %v, want rpc.Error status %d", err, status)
	}
}

func TestCoordFullSagaOverFaketsnet(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	// Reads + agent ceiling.
	health, err := f.agent.Health(ctx)
	if err != nil || health.Status != "ok" || health.ActivePolicyVersion != 1 {
		t.Fatalf("agent Health = %+v, %v", health, err)
	}
	status, err := f.owner.Status(ctx)
	if err != nil || status.WatchesByLifecycle["watching"] != 1 || status.ActiveExecutors != 1 {
		t.Fatalf("owner Status = %+v, %v", status, err)
	}
	agentStatus, err := f.agent.Status(ctx)
	if err != nil || agentStatus.ActiveExecutors != 0 {
		t.Fatalf("agent Status = %+v, %v (executor counts must be owner-only)", agentStatus, err)
	}
	_, err = f.agent.Metrics(ctx)
	wantRPCError(t, err, 403)
	metrics, err := f.owner.Metrics(ctx)
	if err != nil || len(metrics.Metrics) == 0 {
		t.Fatalf("owner Metrics = %+v, %v", metrics, err)
	}
	watches, err := f.agent.Watches(ctx)
	if err != nil || len(watches) != 1 || watches[0].Spec.WatchID != "watch-1" {
		t.Fatalf("agent Watches = %+v, %v", watches, err)
	}

	// Executor sync + ack.
	snapshot, err := f.exec.ExecSync(ctx)
	if err != nil {
		t.Fatalf("ExecSync: %v", err)
	}
	if snapshot.SelfNodeID != "exec-node" || len(snapshot.Watches) != 1 {
		t.Fatalf("snapshot = %+v", snapshot)
	}
	ackKey := rpc.IdempotencyKeyFor(snapshot.SelfNodeID, "POST /v1/policy/ack", "1", snapshot.ActivePolicyHash)
	if err := f.exec.AckPolicy(ctx, snapshot.ActivePolicyVersion, snapshot.ActivePolicyHash, ackKey); err != nil {
		t.Fatalf("AckPolicy: %v", err)
	}

	// Claim poll + remaining-TTL dedupe retry (R3-4).
	claim, err := f.exec.ClaimPoll(ctx, "watch-1", "claim-token-1")
	if err != nil {
		t.Fatalf("ClaimPoll: %v", err)
	}
	if claim.Grant.LeaseTTL != 30*time.Second {
		t.Fatalf("claim TTL = %v, want 30s", claim.Grant.LeaseTTL)
	}
	f.clock.Advance(10 * time.Second)
	retry, err := f.exec.ClaimPoll(ctx, "watch-1", "claim-token-1")
	if err != nil {
		t.Fatalf("ClaimPoll retry: %v", err)
	}
	if retry.Grant.LeaseID != claim.Grant.LeaseID || retry.Grant.Generation != claim.Grant.Generation {
		t.Fatalf("retry grant = %+v, want same lease as %+v", retry.Grant, claim.Grant)
	}
	if retry.Grant.LeaseTTL != 20*time.Second {
		t.Fatalf("retry TTL = %v, want recomputed remaining 20s (never cached 30s)", retry.Grant.LeaseTTL)
	}
	leaseID, gen := claim.Grant.LeaseID, claim.Grant.Generation

	// Observation + idempotent replay.
	observation := state.ObservationInput{
		WatchID: "watch-1", Verdict: domain.ObserveOpenReservable, Gate: domain.GateNone,
		Slots: []domain.Slot{{
			SlotID: "slot-1", EventKey: "event-1", StartsAt: slotStart,
			Capacity: 1, Reservable: true, RawHash: "raw-1",
		}},
		RawHash: "raw-1",
	}
	obsKey := rpc.IdempotencyKeyFor("exec-node", "POST /v1/observations", "watch-1", "1")
	ack, err := f.exec.ReportObservation(ctx, leaseID, gen, observation, obsKey)
	if err != nil || ack.ObsID == "" {
		t.Fatalf("ReportObservation = %+v, %v", ack, err)
	}
	replay, err := f.exec.ReportObservation(ctx, leaseID, gen, observation, obsKey)
	if err != nil || replay.ObsID != ack.ObsID {
		t.Fatalf("observation replay = %+v, %v, want same obs %s", replay, err, ack.ObsID)
	}

	// Promote to saga (IDs only; coordinator derives the run).
	promoted, err := f.exec.PromoteSaga(ctx, state.PromoteToSagaReq{
		WatchID: "watch-1", LeaseID: leaseID, LeaseGen: gen,
		RunKind: domain.RunKindBook, ObsID: ack.ObsID, TargetSlotID: "slot-1",
	}, "promote-token-1")
	if err != nil {
		t.Fatalf("PromoteSaga: %v", err)
	}
	run := promoted.Run
	if run.Provider != "weversejp" || run.AccountID != "acct-1" || !run.FloorAt.Equal(floorAt) {
		t.Fatalf("derived run = %+v", run)
	}
	leaseID, gen = promoted.Grant.LeaseID, promoted.Grant.Generation

	renewed, err := f.exec.RenewLease(ctx, leaseID, gen)
	if err != nil || renewed.Grant.LeaseTTL != 60*time.Second {
		t.Fatalf("RenewLease = %+v, %v, want saga TTL 60s", renewed, err)
	}

	// Agent step + budget.
	intent := state.StepIntentReq{
		LeaseID: leaseID, LeaseGen: gen, RunID: run.RunID, Seq: 1, AttemptNo: 1,
		StepKey: "book-step", IdempotencyClass: domain.IdempotencyOnce,
		Tier: domain.TierAgentStep, PreFingerprint: "pre-1",
		Params: domain.StepParams{EndpointName: "book", TargetSlotID: "slot-1", Quantity: 1},
	}
	if err := f.exec.StepIntent(ctx, intent, rpc.IdempotencyKeyFor("exec-node", "step-intent", run.RunID, "1", "1")); err != nil {
		t.Fatalf("StepIntent: %v", err)
	}
	reservation, err := f.exec.ReserveBudget(ctx, leaseID, gen, run.RunID, "budget-token-1")
	if err != nil || reservation.EntryID == "" {
		t.Fatalf("ReserveBudget = %+v, %v", reservation, err)
	}
	if err := f.exec.ReconcileBudget(ctx, leaseID, gen, reservation.EntryID,
		state.AgentUsageInput{InputTokens: 10, OutputTokens: 5, CostMicros: 100},
		rpc.IdempotencyKeyFor("exec-node", "budget-reconcile", reservation.EntryID)); err != nil {
		t.Fatalf("ReconcileBudget: %v", err)
	}
	attempt := state.StepAttemptReq{
		LeaseID: leaseID, LeaseGen: gen, RunID: run.RunID, Seq: 1, AttemptNo: 1,
		PostFingerprint: "post-1", Failure: domain.FailureNone, Gate: domain.GateNone,
		OutcomeHash: "outcome-1",
	}
	if err := f.exec.StepAttempt(ctx, attempt, rpc.IdempotencyKeyFor("exec-node", "step-attempt", run.RunID, "1", "1")); err != nil {
		t.Fatalf("StepAttempt: %v", err)
	}

	// Human pause: open, owner token issue + resume, claim resume.
	pause, err := f.exec.OpenPause(ctx, leaseID, gen,
		state.PauseOpenInput{RunID: run.RunID, Gate: domain.GateCaptcha}, "pause-token-1")
	if err != nil || pause.PauseID == "" {
		t.Fatalf("OpenPause = %+v, %v", pause, err)
	}
	ownerPause, err := f.owner.PollPause(ctx, pause.PauseID)
	if err != nil || ownerPause.Status != domain.PauseOpen {
		t.Fatalf("owner PollPause = %+v, %v", ownerPause, err)
	}
	issued, err := f.owner.IssuePauseToken(ctx, pause.PauseID)
	if err != nil || issued.Token == "" {
		t.Fatalf("IssuePauseToken = %+v, %v", issued, err)
	}
	resumed, err := f.owner.ResumePause(ctx, pause.PauseID, issued.Token)
	if err != nil || resumed.Status != domain.PauseResumedByOwner {
		t.Fatalf("ResumePause = %+v, %v", resumed, err)
	}
	// Token is single-use.
	_, err = f.owner.ResumePause(ctx, pause.PauseID, issued.Token)
	if err == nil {
		t.Fatal("second ResumePause with same token succeeded, want error")
	}
	resumeClaim, err := f.exec.ClaimResume(ctx, "watch-1", run.RunID, "resume-token-1")
	if err != nil {
		t.Fatalf("ClaimResume after pause: %v", err)
	}
	leaseID, gen = resumeClaim.Grant.LeaseID, resumeClaim.Grant.Generation

	// Approval: request, owner poll (preimage), decide, resume.
	approval, err := f.exec.RequestApproval(ctx, leaseID, gen,
		state.ApprovalRequestInput{RunID: run.RunID, Kind: domain.ApprovalAskBook}, "approval-token-1")
	if err != nil || approval.ApprovalID == "" {
		t.Fatalf("RequestApproval = %+v, %v", approval, err)
	}
	if approval.PreimageJSON != "" {
		t.Fatal("executor approval view leaked preimage")
	}
	ownerApproval, err := f.owner.PollApproval(ctx, approval.ApprovalID)
	if err != nil || ownerApproval.PreimageJSON == "" {
		t.Fatalf("owner PollApproval = %+v, %v, want preimage", ownerApproval, err)
	}
	decided, err := f.owner.DecideApproval(ctx, approval.ApprovalID, true, "ok", "decide-key-1")
	if err != nil || decided.Status != domain.ApprovalApproved {
		t.Fatalf("DecideApproval = %+v, %v", decided, err)
	}
	resumeClaim, err = f.exec.ClaimResume(ctx, "watch-1", run.RunID, "resume-token-2")
	if err != nil {
		t.Fatalf("ClaimResume after approval: %v", err)
	}
	leaseID, gen = resumeClaim.Grant.LeaseID, resumeClaim.Grant.Generation

	// Complete booked with read-back verification.
	verify := &state.VerifyResult{
		Verified: true, HeldID: "held-1", ObservedSlotID: "slot-1",
		VerifiedAt: f.clock.Now(), EvidenceHash: "evidence-1",
	}
	if err := f.exec.CompleteRun(ctx, leaseID, gen, run.RunID, domain.StatusBooked, verify,
		domain.FailureNone, rpc.IdempotencyKeyFor("exec-node", "complete", run.RunID)); err != nil {
		t.Fatalf("CompleteRun: %v", err)
	}
	storedRun, err := f.owner.Run(ctx, run.RunID)
	if err != nil || storedRun.Status != domain.StatusBooked {
		t.Fatalf("owner Run = %+v, %v", storedRun, err)
	}
	agentRun, err := f.agent.Run(ctx, run.RunID)
	if err != nil || agentRun.RunID != run.RunID {
		t.Fatalf("agent Run = %+v, %v", agentRun, err)
	}

	// Compile-down: propose, decide route must reject, approve route commits.
	recipe := state.CompileRecipe{
		ActionKey: "book-step",
		Steps:     []state.RecipeAction{{Kind: "navigate", EndpointName: "book"}},
	}
	recipe.RecipeHash = domain.ComputeRecipeHash(recipe.ActionKey, recipe.Steps)
	compileApprovalID, err := f.exec.ProposeCompile(ctx, run.RunID, 1, "book-step", recipe, "propose-key-1")
	if err != nil || compileApprovalID == "" {
		t.Fatalf("ProposeCompile = %q, %v", compileApprovalID, err)
	}
	_, err = f.owner.DecideApproval(ctx, compileApprovalID, true, "blind", "decide-key-2")
	wantRPCError(t, err, 400)
	compiled, err := f.owner.ApproveCompile(ctx, compileApprovalID, true, "reviewed", "approve-compile-key-1")
	if err != nil || compiled.Status != domain.ApprovalApproved || compiled.Recipe == nil {
		t.Fatalf("ApproveCompile = %+v, %v", compiled, err)
	}
	snapshot, err = f.exec.ExecSync(ctx)
	if err != nil || len(snapshot.CacheEntries) != 1 {
		t.Fatalf("ExecSync cache entries = %+v, %v, want 1 committed entry", snapshot.CacheEntries, err)
	}

	// Exec metrics merge is visible to the owner.
	if err := f.exec.ExecMetrics(ctx, obs.ExecutorMetricsBatch{
		Polls: []obs.ExecutorPollDelta{{Provider: "weversejp", Verdict: domain.ObserveOpenReservable, Count: 2}},
	}); err != nil {
		t.Fatalf("ExecMetrics: %v", err)
	}

	// Revoke: replay of a previously-successful request is 403,
	// never a cached success (R4-6).
	if _, err := f.owner.RevokeExecutor(ctx, "exec-node", "revoke-key-1"); err != nil {
		t.Fatalf("RevokeExecutor: %v", err)
	}
	_, err = f.exec.ReportObservation(ctx, leaseID, gen, observation, obsKey)
	wantRPCError(t, err, 403)
	_, err = f.exec.Health(ctx)
	wantRPCError(t, err, 403)
}

func TestCoordOverLoopback(t *testing.T) {
	if value, present := os.LookupEnv("TS_AUTHKEY"); present {
		_ = os.Unsetenv("TS_AUTHKEY")
		t.Cleanup(func() { _ = os.Setenv("TS_AUTHKEY", value) })
	}
	clock := domain.NewFakeClock(coordNow)
	mono := domain.NewFakeMonotonicClock(0)
	metrics := obs.NewMetrics([]string{"weversejp"})
	cfg := testCoordConfig(t)
	st, err := store.Open(context.Background(), cfg.DBPath, clock, mono, syncedChecker{},
		domain.RetentionConfig{}, store.TTLConfig{}, metrics)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	policy := testPolicy()
	if err := st.BootstrapPolicyIfEmpty(context.Background(), &policy); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	stateDir := filepath.Join(t.TempDir(), "tsnet-state")
	server, err := loopback.NewServer(loopback.ServerConfig{
		Peers: map[string]transport.PeerIdentity{
			"owner": {NodeID: "owner-node", UserLogin: "owner@example.invalid"},
			"exec":  {NodeID: "exec-node", Tags: []string{transport.TagExec}},
		},
		TSNetStateDir: stateDir, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("loopback NewServer: %v", err)
	}
	svc, err := coord.NewWithStore(coord.Config{
		Coord: cfg, Logger: slog.New(slog.DiscardHandler), Clock: clock, Mono: mono, Metrics: metrics,
	}, st, server)
	if err != nil {
		t.Fatalf("NewWithStore: %v", err)
	}
	listener, err := server.Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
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

	rawClient, err := loopback.NewClient(loopback.ClientConfig{
		PeerID: "exec", TSNetStateDir: stateDir, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("loopback NewClient: %v", err)
	}
	t.Cleanup(func() { _ = rawClient.Close() })
	client, err := rpc.NewClient("http://"+listener.Addr().String(), rawClient.HTTPClient(), mono)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	health, err := client.Health(context.Background())
	if err != nil || health.Status != "ok" {
		t.Fatalf("Health over loopback = %+v, %v", health, err)
	}
	snapshot, err := client.ExecSync(context.Background())
	if err != nil {
		t.Fatalf("ExecSync over loopback: %v", err)
	}
	if err := client.AckPolicy(context.Background(), snapshot.ActivePolicyVersion, snapshot.ActivePolicyHash, "loopback-ack-1"); err != nil {
		t.Fatalf("AckPolicy over loopback: %v", err)
	}
	claim, err := client.ClaimPoll(context.Background(), "watch-1", "loopback-claim-1")
	if err != nil || claim.Grant.NodeID != "exec-node" {
		t.Fatalf("ClaimPoll over loopback = %+v, %v", claim, err)
	}
}

// coord.New owns the store and bootstraps the policy file.
func TestCoordNewBootstrapsPolicyFile(t *testing.T) {
	cfg := testCoordConfig(t)
	policyTOML := `
default_mode = "AUTO"

[terms.weversejp]
posture = "clear"
reviewed_at = 2026-12-01T00:00:00Z

[budgets.default]
window_kind = "utc_day"
cap_micros = 1000000
default_reserve_micros = 1000

[executors."exec-node"]
principal_id = "exec-1"
node_id = "exec-node"
accounts = ["acct-1"]
providers = ["weversejp"]
enable_takeover = true
partition_quota_cap = 1

[[watches]]
watch_id = "watch-1"
provider = "weversejp"
account_id = "acct-1"
target_key = "event-1"
enabled = true
mode = "AUTO"
floor_at = 2027-01-01T00:00:00Z
requires_takeover = true
`
	if err := os.WriteFile(cfg.PolicyPath, []byte(policyTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	network := faketsnet.NewNetwork()
	t.Cleanup(func() { _ = network.Close() })
	server := network.NewServer(transport.PeerIdentity{
		NodeID: "coord-node", NodeName: "ss-coord", Tags: []string{transport.TagCoord},
	})
	clock := domain.NewFakeClock(coordNow)
	svc, err := coord.New(coord.Config{
		Coord: cfg, Logger: slog.New(slog.DiscardHandler),
		Clock: clock, Mono: domain.NewFakeMonotonicClock(0), ClockSync: syncedChecker{},
	}, server)
	if err != nil {
		t.Fatalf("coord.New: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	listener, err := server.Listen(context.Background(), "ss-coord:443")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() { serveErr <- svc.Serve(ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		if err := <-serveErr; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	raw := network.NewClient(transport.PeerIdentity{NodeID: "exec-node", Tags: []string{transport.TagExec}})
	client, err := rpc.NewClient("http://ss-coord:443", raw.HTTPClient(), nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	snapshot, err := client.ExecSync(context.Background())
	if err != nil {
		t.Fatalf("ExecSync: %v", err)
	}
	if snapshot.ActivePolicyVersion != 1 || len(snapshot.Watches) != 1 {
		t.Fatalf("snapshot = %+v, want bootstrapped policy v1 with watch-1", snapshot)
	}
}

// TestCoordNarrowedReplayAfterLeaseRemint is the review-t24b B1
// regression: saga authz used to resolve the account binding
// through the lease row, so once a later claim reminted lease_id a
// narrowed executor replayed the cached success instead of getting
// §2.4's 403. Binding now resolves from the durable run snapshot
// (budget-reconcile via its entry's run; release-lease, which has
// no run, via the binding snapshot in its cached ack). The still-bound
// mirror replays after remint must keep returning the cached
// response — replay before state preconditions is intended.
func TestCoordNarrowedReplayAfterLeaseRemint(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	snapshot, err := f.exec.ExecSync(ctx)
	if err != nil {
		t.Fatalf("ExecSync: %v", err)
	}
	ackKey := rpc.IdempotencyKeyFor(snapshot.SelfNodeID, "POST /v1/policy/ack", "1", snapshot.ActivePolicyHash)
	if err := f.exec.AckPolicy(ctx, snapshot.ActivePolicyVersion, snapshot.ActivePolicyHash, ackKey); err != nil {
		t.Fatalf("AckPolicy: %v", err)
	}

	claim, err := f.exec.ClaimPoll(ctx, "watch-1", "b1-claim-1")
	if err != nil {
		t.Fatalf("ClaimPoll: %v", err)
	}
	leaseID, gen := claim.Grant.LeaseID, claim.Grant.Generation
	observation := state.ObservationInput{
		WatchID: "watch-1", Verdict: domain.ObserveOpenReservable, Gate: domain.GateNone,
		Slots: []domain.Slot{{
			SlotID: "slot-1", EventKey: "event-1", StartsAt: slotStart,
			Capacity: 1, Reservable: true, RawHash: "raw-1",
		}},
		RawHash: "raw-1",
	}
	ack, err := f.exec.ReportObservation(ctx, leaseID, gen, observation, "b1-obs-1")
	if err != nil {
		t.Fatalf("ReportObservation: %v", err)
	}
	promoted, err := f.exec.PromoteSaga(ctx, state.PromoteToSagaReq{
		WatchID: "watch-1", LeaseID: leaseID, LeaseGen: gen,
		RunKind: domain.RunKindBook, ObsID: ack.ObsID, TargetSlotID: "slot-1",
	}, "b1-promote-1")
	if err != nil {
		t.Fatalf("PromoteSaga: %v", err)
	}
	run := promoted.Run
	leaseID, gen = promoted.Grant.LeaseID, promoted.Grant.Generation

	intent := state.StepIntentReq{
		LeaseID: leaseID, LeaseGen: gen, RunID: run.RunID, Seq: 1, AttemptNo: 1,
		StepKey: "book-step", IdempotencyClass: domain.IdempotencyOnce,
		Tier: domain.TierAgentStep, PreFingerprint: "pre-1",
		Params: domain.StepParams{EndpointName: "book", TargetSlotID: "slot-1", Quantity: 1},
	}
	intentKey := rpc.IdempotencyKeyFor("exec-node", "step-intent", run.RunID, "1", "1")
	if err := f.exec.StepIntent(ctx, intent, intentKey); err != nil {
		t.Fatalf("StepIntent: %v", err)
	}
	reservation, err := f.exec.ReserveBudget(ctx, leaseID, gen, run.RunID, "b1-budget-1")
	if err != nil {
		t.Fatalf("ReserveBudget: %v", err)
	}
	reconcileKey := rpc.IdempotencyKeyFor("exec-node", "budget-reconcile", reservation.EntryID)
	usage := state.AgentUsageInput{InputTokens: 10, OutputTokens: 5, CostMicros: 100}
	if err := f.exec.ReconcileBudget(ctx, leaseID, gen, reservation.EntryID, usage, reconcileKey); err != nil {
		t.Fatalf("ReconcileBudget: %v", err)
	}

	// Saga exits; a later claim remints lease_id, so the original
	// lease_id no longer resolves to any lease row.
	if err := f.owner.ForceReleaseLease(ctx, "watch-1", "b1-force-release-1"); err != nil {
		t.Fatalf("ForceReleaseLease: %v", err)
	}
	reclaim, err := f.exec.ClaimPoll(ctx, "watch-1", "b1-claim-2")
	if err != nil {
		t.Fatalf("ClaimPoll after force-release: %v", err)
	}
	if reclaim.Grant.LeaseID == leaseID {
		t.Fatalf("lease_id not reminted: %s", leaseID)
	}

	// Mirror: still bound to acct-1, replay after remint returns
	// the cached response even though the saga lease is gone.
	if err := f.exec.StepIntent(ctx, intent, intentKey); err != nil {
		t.Fatalf("still-bound step-intent replay after remint: %v, want cached 200", err)
	}
	if err := f.exec.ReconcileBudget(ctx, leaseID, gen, reservation.EntryID, usage, reconcileKey); err != nil {
		t.Fatalf("still-bound budget-reconcile replay after remint: %v, want cached 200", err)
	}

	// Release-lease carries no run_id: its cached ack carries the
	// binding snapshot, so the still-bound replay after remint
	// succeeds and the narrowed replay below gets 403.
	if err := f.exec.ReleaseLease(ctx, reclaim.Grant.LeaseID, reclaim.Grant.Generation, "b1-release-1"); err != nil {
		t.Fatalf("ReleaseLease: %v", err)
	}
	reclaim2, err := f.exec.ClaimPoll(ctx, "watch-1", "b1-claim-3")
	if err != nil {
		t.Fatalf("ClaimPoll after release: %v", err)
	}
	if reclaim2.Grant.LeaseID == reclaim.Grant.LeaseID {
		t.Fatalf("lease_id not reminted after release: %s", reclaim.Grant.LeaseID)
	}
	if err := f.exec.ReleaseLease(ctx, reclaim.Grant.LeaseID, reclaim.Grant.Generation, "b1-release-1"); err != nil {
		t.Fatalf("still-bound release replay after remint: %v, want cached 200", err)
	}

	// Narrow the executor off acct-1; identical replays must now
	// get 403, never the cached success (B1).
	if _, err := f.owner.RegisterExecutor(ctx, domain.ExecutorPolicy{
		PrincipalID: "exec-1", NodeID: "exec-node",
		Accounts: []string{"acct-2"}, Providers: []string{"weversejp"},
		EnableTakeover: true, PartitionQuotaCap: 1,
	}, "b1-narrow-1"); err != nil {
		t.Fatalf("RegisterExecutor narrow: %v", err)
	}
	err = f.exec.StepIntent(ctx, intent, intentKey)
	wantRPCError(t, err, 403)
	err = f.exec.ReconcileBudget(ctx, leaseID, gen, reservation.EntryID, usage, reconcileKey)
	wantRPCError(t, err, 403)
	err = f.exec.ReleaseLease(ctx, reclaim.Grant.LeaseID, reclaim.Grant.Generation, "b1-release-1")
	wantRPCError(t, err, 403)
}
