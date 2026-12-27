package rpc_test

// T2.4b tests: all 43 handlers dispatch to Backend over faketsnet,
// the typed client round-trips over faketsnet and loopback, and
// strict-decode/query/agent-ceiling failures classify correctly.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"slot-sniper/internal/authz"
	"slot-sniper/internal/config"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/rpc"
	"slot-sniper/internal/state"
	"slot-sniper/internal/testutil/faketsnet"
	"slot-sniper/internal/transport"
	"slot-sniper/internal/transport/loopback"
)

var testNow = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

type fakeBackend struct {
	mu        sync.Mutex
	calls     []string
	lastCall  rpc.Call
	claimKeys []string
}

func (f *fakeBackend) record(name string, call rpc.Call) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, name)
	f.lastCall = call
}

func (f *fakeBackend) Health(ctx context.Context, call rpc.Call) (rpc.HealthResponse, error) {
	f.record("health", call)
	return rpc.HealthResponse{Status: "ok", CoordNow: testNow, ActivePolicyVersion: 1}, nil
}
func (f *fakeBackend) Status(ctx context.Context, call rpc.Call) (rpc.StatusResponse, error) {
	f.record("status", call)
	return rpc.StatusResponse{CoordNow: testNow, WatchesByLifecycle: map[string]int64{}, RunsByStatus: map[string]int64{}}, nil
}
func (f *fakeBackend) Metrics(ctx context.Context, call rpc.Call) (rpc.MetricsResponse, error) {
	f.record("metrics", call)
	return rpc.MetricsResponse{Metrics: json.RawMessage(`{"poll_total":[]}`)}, nil
}
func (f *fakeBackend) Watches(ctx context.Context, call rpc.Call) (rpc.WatchesResponse, error) {
	f.record("watches", call)
	return rpc.WatchesResponse{Watches: []rpc.WatchDTO{}}, nil
}
func (f *fakeBackend) Run(ctx context.Context, call rpc.Call, runID string) (rpc.RunResponse, error) {
	f.record("run", call)
	return rpc.RunResponse{Run: rpc.RunDTO{RunID: runID, RunKind: domain.RunKindBook, Status: domain.StatusRunning, MaxTierReached: domain.TierDeterministic}}, nil
}
func (f *fakeBackend) UpsertWatch(ctx context.Context, call rpc.Call, req rpc.UpsertWatchRequest) (rpc.PolicyMutationResponse, error) {
	f.record("upsert", call)
	return rpc.PolicyMutationResponse{Version: 2, Status: "active"}, nil
}
func (f *fakeBackend) PauseWatch(ctx context.Context, call rpc.Call, req rpc.WatchIDRequest) (rpc.PolicyMutationResponse, error) {
	f.record("pause-watch", call)
	return rpc.PolicyMutationResponse{Version: 2, Status: "active"}, nil
}
func (f *fakeBackend) ResumeWatch(ctx context.Context, call rpc.Call, req rpc.WatchIDRequest) (rpc.PolicyMutationResponse, error) {
	f.record("resume-watch", call)
	return rpc.PolicyMutationResponse{Version: 2, Status: "active"}, nil
}
func (f *fakeBackend) ApplyPolicy(ctx context.Context, call rpc.Call, req rpc.ApplyPolicyRequest) (rpc.PolicyMutationResponse, error) {
	f.record("apply", call)
	return rpc.PolicyMutationResponse{Version: 2, Status: "pending_ack_all"}, nil
}
func (f *fakeBackend) RegisterExecutor(ctx context.Context, call rpc.Call, req rpc.RegisterExecutorRequest) (rpc.PolicyMutationResponse, error) {
	f.record("register", call)
	return rpc.PolicyMutationResponse{Version: 2, Status: "active"}, nil
}
func (f *fakeBackend) RevokeExecutor(ctx context.Context, call rpc.Call, req rpc.RevokeExecutorRequest) (rpc.PolicyMutationResponse, error) {
	f.record("revoke", call)
	return rpc.PolicyMutationResponse{Version: 2, Status: "active"}, nil
}
func (f *fakeBackend) ForceReleaseLease(ctx context.Context, call rpc.Call, req rpc.WatchIDRequest) (rpc.AckResponse, error) {
	f.record("force-release-lease", call)
	return rpc.AckResponse{OK: true}, nil
}
func (f *fakeBackend) ForceReleaseChanger(ctx context.Context, call rpc.Call, req rpc.ForceReleaseChangerRequest) (rpc.AckResponse, error) {
	f.record("force-release-changer", call)
	return rpc.AckResponse{OK: true}, nil
}
func (f *fakeBackend) OwnerClearRun(ctx context.Context, call rpc.Call, req rpc.OwnerClearRunRequest) (rpc.AckResponse, error) {
	f.record("owner-clear", call)
	return rpc.AckResponse{OK: true}, nil
}
func (f *fakeBackend) DecideApproval(ctx context.Context, call rpc.Call, req rpc.DecideApprovalRequest) (rpc.ApprovalResponse, error) {
	f.record("decide", call)
	return rpc.ApprovalResponse{Approval: rpc.ApprovalDTO{ApprovalID: req.ApprovalID, Kind: domain.ApprovalAskBook, Status: domain.ApprovalApproved}}, nil
}
func (f *fakeBackend) ApproveCompile(ctx context.Context, call rpc.Call, req rpc.DecideApprovalRequest) (rpc.ApprovalResponse, error) {
	f.record("approve-compile", call)
	return rpc.ApprovalResponse{Approval: rpc.ApprovalDTO{ApprovalID: req.ApprovalID, Kind: domain.ApprovalCompileDown, Status: domain.ApprovalApproved}}, nil
}
func (f *fakeBackend) IssuePauseToken(ctx context.Context, call rpc.Call, req rpc.IssuePauseTokenRequest) (rpc.IssuePauseTokenResponse, error) {
	f.record("issue-token", call)
	return rpc.IssuePauseTokenResponse{PauseID: req.PauseID, Token: "raw-token", ExpiresAt: testNow}, nil
}
func (f *fakeBackend) ResumePause(ctx context.Context, call rpc.Call, req rpc.ResumePauseRequest) (rpc.PauseResponse, error) {
	f.record("resume-pause", call)
	return rpc.PauseResponse{Pause: rpc.PauseDTO{PauseID: req.PauseID, Gate: domain.GateCaptcha, Status: domain.PauseResumedByOwner}}, nil
}
func (f *fakeBackend) ExecSync(ctx context.Context, call rpc.Call) (rpc.ExecSyncResponse, error) {
	f.record("sync", call)
	return rpc.ExecSyncResponse{CoordNow: testNow, SelfNodeID: call.Principal.NodeID, ActivePolicy: domain.PolicySpec{DefaultMode: domain.PolicyModeAsk, Terms: map[string]domain.TermsRecord{}, Budgets: map[string]domain.BudgetPolicy{}, Executors: map[string]domain.ExecutorPolicy{}, Watches: []domain.WatchSpec{}}, SelfAccounts: []string{}, SelfProviders: []string{}, Watches: []rpc.WatchDTO{}, ResumableRuns: []rpc.RunDTO{}, UnresolvedOrphans: []rpc.RunDTO{}, CacheEntries: []rpc.CacheEntryDTO{}}, nil
}
func (f *fakeBackend) AckPolicy(ctx context.Context, call rpc.Call, req rpc.AckPolicyRequest) (rpc.AckResponse, error) {
	f.record("ack", call)
	return rpc.AckResponse{OK: true}, nil
}
func (f *fakeBackend) ExecMetrics(ctx context.Context, call rpc.Call, req rpc.ExecMetricsRequest) (rpc.AckResponse, error) {
	f.record("exec-metrics", call)
	return rpc.AckResponse{OK: true}, nil
}
func (f *fakeBackend) grant(call rpc.Call) rpc.LeaseGrantResponse {
	return rpc.LeaseGrantResponse{Grant: rpc.LeaseGrantDTO{
		LeaseID: "lease-1", WatchID: "watch-1", NodeID: call.Principal.NodeID,
		Generation: 1, Phase: domain.LeasePolling, CoordNow: testNow, LeaseTTLMS: 30000, ExpiresAt: testNow.Add(30 * time.Second),
	}}
}
func (f *fakeBackend) ClaimPoll(ctx context.Context, call rpc.Call, req rpc.ClaimPollRequest) (rpc.LeaseGrantResponse, error) {
	f.record("claim-poll", call)
	f.mu.Lock()
	f.claimKeys = append(f.claimKeys, call.Idem.Key)
	f.mu.Unlock()
	return f.grant(call), nil
}
func (f *fakeBackend) ClaimResume(ctx context.Context, call rpc.Call, req rpc.ClaimResumeRequest) (rpc.LeaseGrantResponse, error) {
	f.record("claim-resume", call)
	return f.grant(call), nil
}
func (f *fakeBackend) RenewLease(ctx context.Context, call rpc.Call, req rpc.LeaseRefRequest) (rpc.LeaseGrantResponse, error) {
	f.record("renew", call)
	return f.grant(call), nil
}
func (f *fakeBackend) PromoteSaga(ctx context.Context, call rpc.Call, req rpc.PromoteSagaRequest) (rpc.PromoteSagaResponse, error) {
	f.record("promote", call)
	return rpc.PromoteSagaResponse{Grant: f.grant(call).Grant, Run: rpc.RunDTO{RunID: "run-1", RunKind: domain.RunKindBook, Status: domain.StatusRunning, MaxTierReached: domain.TierDeterministic}}, nil
}
func (f *fakeBackend) ReleaseLease(ctx context.Context, call rpc.Call, req rpc.LeaseRefRequest) (rpc.AckResponse, error) {
	f.record("release", call)
	return rpc.AckResponse{OK: true}, nil
}
func (f *fakeBackend) ReportObservation(ctx context.Context, call rpc.Call, req rpc.ObservationRequest) (rpc.ObservationResponse, error) {
	f.record("observe", call)
	return rpc.ObservationResponse{ObsID: "obs-1", WatchLifecycle: domain.LifecycleWatching}, nil
}
func (f *fakeBackend) StepIntent(ctx context.Context, call rpc.Call, req rpc.StepIntentDTO) (rpc.AckResponse, error) {
	f.record("step-intent", call)
	return rpc.AckResponse{OK: true}, nil
}
func (f *fakeBackend) StepAttempt(ctx context.Context, call rpc.Call, req rpc.StepAttemptDTO) (rpc.AckResponse, error) {
	f.record("step-attempt", call)
	return rpc.AckResponse{OK: true}, nil
}
func (f *fakeBackend) CompleteRun(ctx context.Context, call rpc.Call, req rpc.CompleteRunRequest) (rpc.AckResponse, error) {
	f.record("complete", call)
	return rpc.AckResponse{OK: true}, nil
}
func (f *fakeBackend) ReconcileRun(ctx context.Context, call rpc.Call, req rpc.ReconcileRunRequest) (rpc.ReconcileRunResponse, error) {
	f.record("reconcile", call)
	return rpc.ReconcileRunResponse{AcceptedCount: 1}, nil
}
func (f *fakeBackend) RequestApproval(ctx context.Context, call rpc.Call, req rpc.RequestApprovalRequest) (rpc.ApprovalResponse, error) {
	f.record("request-approval", call)
	return rpc.ApprovalResponse{Approval: rpc.ApprovalDTO{ApprovalID: "approval-1", Kind: domain.ApprovalAskBook, Status: domain.ApprovalPending}}, nil
}
func (f *fakeBackend) PollApproval(ctx context.Context, call rpc.Call, approvalID string) (rpc.ApprovalResponse, error) {
	f.record("poll-approval", call)
	return rpc.ApprovalResponse{Approval: rpc.ApprovalDTO{ApprovalID: approvalID, Kind: domain.ApprovalAskBook, Status: domain.ApprovalPending}}, nil
}
func (f *fakeBackend) OpenPause(ctx context.Context, call rpc.Call, req rpc.OpenPauseRequest) (rpc.PauseResponse, error) {
	f.record("open-pause", call)
	return rpc.PauseResponse{Pause: rpc.PauseDTO{PauseID: "pause-1", Gate: domain.GateCaptcha, Status: domain.PauseOpen}}, nil
}
func (f *fakeBackend) PollPause(ctx context.Context, call rpc.Call, pauseID string) (rpc.PauseResponse, error) {
	f.record("poll-pause", call)
	return rpc.PauseResponse{Pause: rpc.PauseDTO{PauseID: pauseID, Gate: domain.GateCaptcha, Status: domain.PauseOpen}}, nil
}
func (f *fakeBackend) ReserveBudget(ctx context.Context, call rpc.Call, req rpc.ReserveBudgetRequest) (rpc.ReserveBudgetResponse, error) {
	f.record("reserve-budget", call)
	return rpc.ReserveBudgetResponse{Reservation: rpc.BudgetReservationDTO{EntryID: "entry-1"}}, nil
}
func (f *fakeBackend) ReconcileBudget(ctx context.Context, call rpc.Call, req rpc.ReconcileBudgetRequest) (rpc.AckResponse, error) {
	f.record("reconcile-budget", call)
	return rpc.AckResponse{OK: true}, nil
}
func (f *fakeBackend) PrepareChanger(ctx context.Context, call rpc.Call, req rpc.PrepareChangerRequest) (rpc.PrepareChangerResponse, error) {
	f.record("prepare-changer", call)
	return rpc.PrepareChangerResponse{ChangerLeaseID: "changer-1", PermitID: "permit-1"}, nil
}
func (f *fakeBackend) ReleaseChanger(ctx context.Context, call rpc.Call, req rpc.ReleaseChangerRequest) (rpc.AckResponse, error) {
	f.record("release-changer", call)
	return rpc.AckResponse{OK: true}, nil
}
func (f *fakeBackend) ConsumePermit(ctx context.Context, call rpc.Call, req rpc.ConsumePermitRequest) (rpc.ConsumePermitResponse, error) {
	f.record("consume-permit", call)
	return rpc.ConsumePermitResponse{Permit: domain.ConsumedPermit{PermitID: "permit-1", HeldID: "held-1", ConsumedAt: testNow}}, nil
}
func (f *fakeBackend) LookupCache(ctx context.Context, call rpc.Call, req rpc.LookupCacheRequest) (rpc.LookupCacheResponse, error) {
	f.record("lookup-cache", call)
	return rpc.LookupCacheResponse{Found: false}, nil
}
func (f *fakeBackend) ProposeCompile(ctx context.Context, call rpc.Call, req rpc.ProposeCompileRequest) (rpc.ProposeCompileResponse, error) {
	f.record("propose-compile", call)
	return rpc.ProposeCompileResponse{ApprovalID: "approval-2"}, nil
}
func (f *fakeBackend) RequestEmailCode(ctx context.Context, call rpc.Call, req rpc.CodeRelayRequest) (rpc.CodeRelayResponse, error) {
	f.record("code-relay-request", call)
	return rpc.CodeRelayResponse{Status: rpc.CodeRelayStatusNeedsCode}, nil
}
func (f *fakeBackend) SubmitEmailCode(ctx context.Context, call rpc.Call, req rpc.ManualCodeSubmitRequest) (rpc.AckResponse, error) {
	f.record("code-relay-submit", call)
	return rpc.AckResponse{OK: true}, nil
}

func fakeEpisode() rpc.GateEpisodeDTO {
	return rpc.GateEpisodeDTO{
		EpisodeID: "gate-0123456789abcdef0123456789abcdef",
		GateType:  domain.GateTypeMailboxCheck, Provider: "example_cafe",
		AccountID: "acct-1", RouteID: "default", ResponderClass: domain.ResponderMailboxPoller,
		Status: domain.GateStatusOpen, OpenedAt: testNow, Deadline: testNow,
	}
}
func (f *fakeBackend) OpenGate(ctx context.Context, call rpc.Call, req rpc.OpenGateRequest) (rpc.GateEpisodeResponse, error) {
	f.record("gate-open", call)
	return rpc.GateEpisodeResponse{Episode: fakeEpisode()}, nil
}
func (f *fakeBackend) WaitGate(ctx context.Context, call rpc.Call, episodeID string, req rpc.GateWaitRequest) (rpc.GateWaitResponse, error) {
	f.record("gate-wait", call)
	return rpc.GateWaitResponse{Episode: fakeEpisode()}, nil
}
func (f *fakeBackend) CancelGate(ctx context.Context, call rpc.Call, episodeID string, req rpc.GateCancelRequest) (rpc.GateEpisodeResponse, error) {
	f.record("gate-cancel", call)
	return rpc.GateEpisodeResponse{Episode: fakeEpisode()}, nil
}
func (f *fakeBackend) GateCapabilities(ctx context.Context, call rpc.Call, req rpc.GateCapabilitiesRequest) (rpc.GateCapabilitiesResponse, error) {
	f.record("gate-capabilities", call)
	return rpc.GateCapabilitiesResponse{GateType: domain.GateTypeMailboxCheck, RouteID: "default", Stages: []rpc.GateStageCapabilityDTO{}, Exhaust: "fail_closed_needs_code"}, nil
}
func (f *fakeBackend) ReportFlowHealth(ctx context.Context, call rpc.Call, req rpc.FlowHealthRequest) (rpc.FlowHealthResponse, error) {
	f.record("flow-health", call)
	return rpc.FlowHealthResponse{}, nil
}
func (f *fakeBackend) RecordOnceIntent(ctx context.Context, call rpc.Call, req rpc.OnceIntentRequest) (rpc.OnceIntentResponse, error) {
	f.record("once-intent", call)
	return rpc.OnceIntentResponse{}, nil
}
func (f *fakeBackend) PullPending(ctx context.Context, call rpc.Call, req rpc.PullPendingRequest) (rpc.PullPendingResponse, error) {
	f.record("gate-pull-pending", call)
	return rpc.PullPendingResponse{Episodes: []rpc.GateEpisodeDTO{}}, nil
}
func (f *fakeBackend) PullClaim(ctx context.Context, call rpc.Call, episodeID string, req rpc.PullClaimRequest) (rpc.GateEpisodeResponse, error) {
	f.record("gate-pull-claim", call)
	return rpc.GateEpisodeResponse{Episode: fakeEpisode()}, nil
}
func (f *fakeBackend) PullHeartbeat(ctx context.Context, call rpc.Call, episodeID string, req rpc.PullHeartbeatRequest) (rpc.GateEpisodeResponse, error) {
	f.record("gate-pull-heartbeat", call)
	return rpc.GateEpisodeResponse{Episode: fakeEpisode()}, nil
}
func (f *fakeBackend) PullAnswer(ctx context.Context, call rpc.Call, episodeID string, req rpc.PullAnswerRequest) (rpc.GateEpisodeResponse, error) {
	f.record("gate-pull-answer", call)
	return rpc.GateEpisodeResponse{Episode: fakeEpisode()}, nil
}
func (f *fakeBackend) PullAbandon(ctx context.Context, call rpc.Call, episodeID string, req rpc.PullAbandonRequest) (rpc.GateEpisodeResponse, error) {
	f.record("gate-pull-abandon", call)
	return rpc.GateEpisodeResponse{Episode: fakeEpisode()}, nil
}
func (f *fakeBackend) GateReport(ctx context.Context, call rpc.Call, episodeID string, req rpc.GateReportRequest) (rpc.GateEpisodeResponse, error) {
	f.record("gate-report", call)
	return rpc.GateEpisodeResponse{Episode: fakeEpisode()}, nil
}
func (f *fakeBackend) PullObservation(ctx context.Context, call rpc.Call, episodeID string, req rpc.PullObservationRequest) (rpc.PullObservationResponse, error) {
	f.record("gate-pull-observation", call)
	return rpc.PullObservationResponse{Episode: fakeEpisode()}, nil
}
func (f *fakeBackend) PullActions(ctx context.Context, call rpc.Call, episodeID string, req rpc.PullActionsRequest) (rpc.GateEpisodeResponse, error) {
	f.record("gate-pull-actions", call)
	return rpc.GateEpisodeResponse{Episode: fakeEpisode()}, nil
}

var _ rpc.Backend = (*fakeBackend)(nil)

func rpcTestAuthorizer(t *testing.T) *authz.Authorizer {
	t.Helper()
	authorizer, err := authz.NewAuthorizer([]config.PrincipalBinding{
		{ID: "owner-1", Class: config.ClassOwner, UserLogin: "owner@example.invalid", AllowedNodeIDs: []string{"owner-node"}, Accounts: []string{"*"}},
		{ID: "agent-1", Class: config.ClassAgentCtl, RequiredTag: transport.TagAgentCtl, NodeID: "agent-node", Accounts: []string{"acct-1"}},
		{ID: "responder-1", Class: config.ClassGateResponder, RequiredTag: transport.TagGateResponder, NodeID: "responder-node", Accounts: []string{"acct-1"}, ResponderClass: "mailbox_poller", GateTypes: []string{"gate_mailbox_check"}, BearerSHA256: "f9a1d1c034185a2a67106740f3da8d823333a2c92018e4916f16bddcaddb51ec"},
	}, func(nodeID string) (authz.Principal, bool, error) {
		if nodeID != "exec-node" {
			return authz.Principal{}, false, nil
		}
		return authz.Principal{
			ID: "exec-1", Class: authz.PrincipalClassExecutor, NodeID: nodeID,
			Accounts: []string{"acct-1"}, Providers: []string{"weversejp"}, EnableTakeover: true,
		}, true, nil
	})
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	return authorizer
}

func coordIdentity() transport.PeerIdentity {
	return transport.PeerIdentity{NodeID: "coord-node", NodeName: "ss-coord", Tags: []string{transport.TagCoord}}
}
func ownerIdentity() transport.PeerIdentity {
	return transport.PeerIdentity{NodeID: "owner-node", UserLogin: "owner@example.invalid"}
}
func execIdentity() transport.PeerIdentity {
	return transport.PeerIdentity{NodeID: "exec-node", Tags: []string{transport.TagExec}}
}
func agentIdentity() transport.PeerIdentity {
	return transport.PeerIdentity{NodeID: "agent-node", Tags: []string{transport.TagAgentCtl}}
}
func responderIdentity() transport.PeerIdentity {
	return transport.PeerIdentity{NodeID: "responder-node", Tags: []string{transport.TagGateResponder}}
}

// serveFake starts the RPC server on faketsnet and returns clients
// per class plus the fake backend.
func serveFake(t *testing.T) (*fakeBackend, map[string]*rpc.Client, map[string]*faketsnet.Client) {
	t.Helper()
	network := faketsnet.NewNetwork()
	t.Cleanup(func() { _ = network.Close() })
	server := network.NewServer(coordIdentity())
	backend := &fakeBackend{}
	handler, err := rpc.NewServer(rpc.Dependencies{
		WhoIs: server.WhoIsResolver(), Authorizer: rpcTestAuthorizer(t),
		Logger: slog.New(slog.DiscardHandler),
	}, backend, obs.NewMetrics([]string{"weversejp"}))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	listener, err := server.Listen(context.Background(), "ss-coord:443")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	httpServer := rpc.NewHTTPServer(handler)
	go func() { _ = httpServer.Serve(listener) }()
	t.Cleanup(func() { _ = httpServer.Close() })

	raw := map[string]*faketsnet.Client{
		"owner":     network.NewClient(ownerIdentity()),
		"exec":      network.NewClient(execIdentity()),
		"agent":     network.NewClient(agentIdentity()),
		"responder": network.NewClient(responderIdentity()),
	}
	clients := map[string]*rpc.Client{}
	for name, rawClient := range raw {
		client, err := rpc.NewClient("http://ss-coord:443", rawClient.HTTPClient(), domain.NewFakeMonotonicClock(7*time.Second))
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		clients[name] = client
	}
	return backend, clients, raw
}

// Every route in the table dispatches to a handler (no stub/501),
// with the class §2.4 allows.
func TestAll54RoutesDispatchOverFaketsnet(t *testing.T) {
	backend, _, raw := serveFake(t)
	routes := rpc.RouteTable()
	if len(routes) != 58 {
		t.Fatalf("RouteTable len = %d, want 58", len(routes))
	}
	for _, route := range routes {
		class := route.AllowedClasses[0]
		var rawClient *faketsnet.Client
		switch class {
		case authz.PrincipalClassOwner:
			rawClient = raw["owner"]
		case authz.PrincipalClassExecutor:
			rawClient = raw["exec"]
		case authz.PrincipalClassGateResponder:
			rawClient = raw["responder"]
		default:
			rawClient = raw["agent"]
		}
		path := route.Path
		path = strings.ReplaceAll(path, "{run_id}", "run-1")
		path = strings.ReplaceAll(path, "{approval_id}", "approval-1")
		path = strings.ReplaceAll(path, "{pause_id}", "pause-1")
		path = strings.ReplaceAll(path, "{episode_id}", "gate-0123456789abcdef0123456789abcdef")
		var body io.Reader
		if route.Method == http.MethodPost {
			body = strings.NewReader(`{}`)
		}
		req, err := http.NewRequest(route.Method, "http://ss-coord:443"+path, body)
		if err != nil {
			t.Fatal(err)
		}
		if route.Method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		if route.RequireIdempotencyKey {
			req.Header.Set("Idempotency-Key", "key-"+string(route.Op))
		}
		if class == authz.PrincipalClassGateResponder {
			req.Header.Set("Authorization", "Bearer test-gate-bearer")
		}
		resp, err := rawClient.HTTPClient().Do(req)
		if err != nil {
			t.Fatalf("%s: %v", route.Pattern(), err)
		}
		payload, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: status %d body %s", route.Pattern(), resp.StatusCode, payload)
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", route.Pattern(), resp.Header.Get("Cache-Control"))
		}
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.calls) != 58 {
		t.Fatalf("backend calls = %d (%v), want 58", len(backend.calls), backend.calls)
	}
}

func TestClientRoundTripAndMonoSend(t *testing.T) {
	backend, clients, _ := serveFake(t)
	ctx := context.Background()

	health, err := clients["agent"].Health(ctx)
	if err != nil || health.Status != "ok" {
		t.Fatalf("Health = %+v, %v", health, err)
	}
	result, err := clients["exec"].ClaimPoll(ctx, "watch-1", "claim-token-1")
	if err != nil {
		t.Fatalf("ClaimPoll: %v", err)
	}
	if result.MonoSend != 7*time.Second {
		t.Errorf("MonoSend = %v, want 7s (fake monotonic clock)", result.MonoSend)
	}
	if result.Grant.LeaseTTL != 30*time.Second || result.Grant.NodeID != "exec-node" {
		t.Errorf("Grant = %+v", result.Grant)
	}
	backend.mu.Lock()
	keys := append([]string(nil), backend.claimKeys...)
	last := backend.lastCall
	backend.mu.Unlock()
	if len(keys) != 1 || keys[0] != "claim-token-1" {
		t.Errorf("claim keys seen by backend = %v", keys)
	}
	if last.Principal.NodeID != "exec-node" || last.Idem.Cacheable {
		t.Errorf("last call = %+v, want executor principal, non-cacheable lease grant", last)
	}

	snapshot, err := clients["exec"].ExecSync(ctx)
	if err != nil || snapshot.SelfNodeID != "exec-node" {
		t.Fatalf("ExecSync = %+v, %v", snapshot, err)
	}
	if err := clients["exec"].ExecMetrics(ctx, obs.ExecutorMetricsBatch{
		Polls: []obs.ExecutorPollDelta{{Provider: "weversejp", Verdict: domain.ObserveOpenReservable, Count: 3}},
	}); err != nil {
		t.Fatalf("ExecMetrics: %v", err)
	}
	token, err := clients["owner"].IssuePauseToken(ctx, "pause-1")
	if err != nil || token.Token != "raw-token" {
		t.Fatalf("IssuePauseToken = %+v, %v", token, err)
	}
}

func TestClientErrorClassification(t *testing.T) {
	_, clients, raw := serveFake(t)
	ctx := context.Background()

	// Agent ceiling: owner route is 403 before body decode.
	_, err := clients["agent"].ApplyPolicy(ctx, domain.PolicySpec{DefaultMode: domain.PolicyModeAsk}, "k1")
	var rpcErr *rpc.Error
	if !errors.As(err, &rpcErr) || rpcErr.Status != http.StatusForbidden {
		t.Fatalf("agent ApplyPolicy err = %v, want 403 rpc.Error", err)
	}

	// Unknown DTO field -> 400 unknown_field.
	req, _ := http.NewRequest(http.MethodPost, "http://ss-coord:443/v1/leases/claim-poll",
		strings.NewReader(`{"watch_id":"w","bogus":1}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "k2")
	resp, err := raw["exec"].HTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(payload), rpc.CodeUnknownField) {
		t.Fatalf("unknown field: status %d body %s", resp.StatusCode, payload)
	}

	// Query parameters are rejected, not silently ignored.
	req, _ = http.NewRequest(http.MethodGet, "http://ss-coord:443/v1/watches?account=acct-1", nil)
	resp, err = raw["owner"].HTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("query param: status %d, want 400", resp.StatusCode)
	}
}

func TestIdempotencyKeyDerivation(t *testing.T) {
	a := rpc.IdempotencyKeyFor("exec-node", "POST /v1/runs/complete", "run-1", "3")
	b := rpc.IdempotencyKeyFor("exec-node", "POST /v1/runs/complete", "run-1", "3")
	if a != b {
		t.Fatalf("deterministic key mismatch: %s vs %s", a, b)
	}
	if len(a) != 36 || a[14] != '5' {
		t.Fatalf("key %q is not UUIDv5-shaped", a)
	}
	if rpc.IdempotencyKeyFor("ab", "c") == rpc.IdempotencyKeyFor("a", "bc") {
		t.Fatal("part-boundary collision in derived key")
	}
	fresh, err := rpc.NewIdempotencyKey()
	if err != nil || len(fresh) != 36 || fresh[14] != '4' {
		t.Fatalf("NewIdempotencyKey = %q, %v", fresh, err)
	}
}

func TestClientOverLoopback(t *testing.T) {
	if value, present := os.LookupEnv("TS_AUTHKEY"); present {
		_ = os.Unsetenv("TS_AUTHKEY")
		t.Cleanup(func() { _ = os.Setenv("TS_AUTHKEY", value) })
	}
	stateDir := filepath.Join(t.TempDir(), "tsnet-state")
	peers := map[string]transport.PeerIdentity{
		"owner": ownerIdentity(),
		"exec":  execIdentity(),
	}
	server, err := loopback.NewServer(loopback.ServerConfig{
		Peers: peers, TSNetStateDir: stateDir, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("loopback NewServer: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	backend := &fakeBackend{}
	handler, err := rpc.NewServer(rpc.Dependencies{
		WhoIs: server.WhoIsResolver(), Authorizer: rpcTestAuthorizer(t),
		Logger: slog.New(slog.DiscardHandler),
	}, backend, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	listener, err := server.Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	httpServer := rpc.NewHTTPServer(server.Wrap(handler))
	go func() { _ = httpServer.Serve(listener) }()
	t.Cleanup(func() { _ = httpServer.Close() })

	rawClient, err := loopback.NewClient(loopback.ClientConfig{
		PeerID: "exec", TSNetStateDir: stateDir, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("loopback NewClient: %v", err)
	}
	t.Cleanup(func() { _ = rawClient.Close() })
	client, err := rpc.NewClient("http://"+listener.Addr().String(), rawClient.HTTPClient(), nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	result, err := client.ClaimPoll(context.Background(), "watch-1", "loopback-claim")
	if err != nil {
		t.Fatalf("ClaimPoll over loopback: %v", err)
	}
	if result.Grant.NodeID != "exec-node" {
		t.Fatalf("Grant = %+v", result.Grant)
	}
	// state import anchor: client returns state records.
	var _ state.LeaseGrant = result.Grant
}
