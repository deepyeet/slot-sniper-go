package rpc_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"slot-sniper/internal/authz"
	"slot-sniper/internal/config"
	"slot-sniper/internal/rpc"
	"slot-sniper/internal/transport"
)

// expectedRoute is one §2.4 row transcribed independently of
// routes.go (method, path, op, classes, idempotency policy), so
// drift between PLAN.md, the route table, and authz fails here.
type expectedRoute struct {
	method     string
	path       string
	op         authz.Op
	allowed    []authz.PrincipalClass
	requireKey bool
	cacheable  bool
}

var (
	expOwner     = []authz.PrincipalClass{authz.PrincipalClassOwner}
	expExecutor  = []authz.PrincipalClass{authz.PrincipalClassExecutor}
	expResponder = []authz.PrincipalClass{authz.PrincipalClassGateResponder}
)

// expected54 is PLAN.md Rev 7 §2.4 verbatim (#1..#42) plus
// route #43 code relay (2026-12-22): executor-only, no
// idempotency key, never cacheable (single-use code).
var expected54 = []expectedRoute{
	{"GET", "/v1/health", authz.OpHealth, []authz.PrincipalClass{authz.PrincipalClassOwner, authz.PrincipalClassExecutor, authz.PrincipalClassAgent}, false, false},
	{"GET", "/v1/status", authz.OpStatusRead, []authz.PrincipalClass{authz.PrincipalClassOwner, authz.PrincipalClassAgent}, false, false},
	{"GET", "/v1/metrics", authz.OpMetricsRead, expOwner, false, false},
	{"GET", "/v1/watches", authz.OpWatchRead, []authz.PrincipalClass{authz.PrincipalClassOwner, authz.PrincipalClassAgent}, false, false},
	{"GET", "/v1/runs/{run_id}", authz.OpRunRead, []authz.PrincipalClass{authz.PrincipalClassOwner, authz.PrincipalClassAgent}, false, false},
	{"POST", "/v1/watches/upsert", authz.OpWatchWrite, expOwner, true, true},
	{"POST", "/v1/watches/pause", authz.OpWatchWrite, expOwner, true, true},
	{"POST", "/v1/watches/resume", authz.OpWatchWrite, expOwner, true, true},
	{"POST", "/v1/policy/apply", authz.OpPolicyApply, expOwner, true, true},
	{"POST", "/v1/executors/register", authz.OpExecutorAdmin, expOwner, true, true},
	{"POST", "/v1/executors/revoke", authz.OpExecutorAdmin, expOwner, true, true},
	{"POST", "/v1/leases/force-release", authz.OpLeaseForceRelease, expOwner, true, true},
	{"POST", "/v1/changer/force-release", authz.OpChangerForceRelease, expOwner, true, true},
	{"POST", "/v1/runs/owner-clear", authz.OpRunOwnerClear, expOwner, true, true},
	{"POST", "/v1/approvals/decide", authz.OpApprovalDecide, expOwner, true, true},
	{"POST", "/v1/cache/approve-compile", authz.OpCompileApprove, expOwner, true, true},
	{"POST", "/v1/pauses/issue-token", authz.OpPauseIssueToken, expOwner, false, false},
	{"POST", "/v1/pauses/resume", authz.OpPauseResume, expOwner, false, false},
	{"GET", "/v1/exec/sync", authz.OpExecSync, expExecutor, false, false},
	{"POST", "/v1/policy/ack", authz.OpPolicyAck, expExecutor, true, true},
	{"POST", "/v1/exec/metrics", authz.OpExecMetrics, expExecutor, false, false},
	{"POST", "/v1/leases/claim-poll", authz.OpLeaseClaimPoll, expExecutor, true, false},
	{"POST", "/v1/leases/claim-resume", authz.OpLeaseClaimResume, expExecutor, true, false},
	{"POST", "/v1/leases/renew", authz.OpLeaseRenew, expExecutor, false, false},
	{"POST", "/v1/leases/promote-saga", authz.OpLeasePromoteSaga, expExecutor, true, false},
	{"POST", "/v1/leases/release", authz.OpLeaseReleaseOwn, expExecutor, true, true},
	{"POST", "/v1/observations", authz.OpObserveReport, expExecutor, true, true},
	{"POST", "/v1/runs/step-intent", authz.OpRunStepIntent, expExecutor, true, true},
	{"POST", "/v1/runs/step-attempt", authz.OpRunStepAttempt, expExecutor, true, true},
	{"POST", "/v1/runs/complete", authz.OpRunComplete, expExecutor, true, true},
	{"POST", "/v1/runs/reconcile", authz.OpRunReconcile, expExecutor, true, true},
	{"POST", "/v1/approvals/request", authz.OpApprovalRequest, expExecutor, true, true},
	{"GET", "/v1/approvals/{approval_id}", authz.OpApprovalPoll, []authz.PrincipalClass{authz.PrincipalClassExecutor, authz.PrincipalClassOwner}, false, false},
	{"POST", "/v1/pauses/open", authz.OpPauseOpen, expExecutor, true, true},
	{"GET", "/v1/pauses/{pause_id}", authz.OpPausePoll, []authz.PrincipalClass{authz.PrincipalClassExecutor, authz.PrincipalClassOwner}, false, false},
	{"POST", "/v1/budgets/reserve", authz.OpBudgetReserve, expExecutor, true, true},
	{"POST", "/v1/budgets/reconcile", authz.OpBudgetReconcile, expExecutor, true, true},
	{"POST", "/v1/changer/prepare", authz.OpChangerPrepare, expExecutor, true, true},
	{"POST", "/v1/changer/release", authz.OpChangerReleaseOwn, expExecutor, true, true},
	{"POST", "/v1/permits/consume", authz.OpPermitConsume, expExecutor, true, true},
	{"POST", "/v1/cache/lookup", authz.OpCacheLookup, expExecutor, false, false},
	{"POST", "/v1/cache/propose-compile", authz.OpCompilePropose, expExecutor, true, true},
	{"POST", "/v1/code-relay/request", authz.OpCodeRelayRequest, expExecutor, false, false},
	{"POST", "/v1/gates/exec/open", authz.OpGateOpen, expExecutor, false, false},
	{"POST", "/v1/gates/exec/{episode_id}/wait", authz.OpGateWait, expExecutor, false, false},
	{"POST", "/v1/gates/exec/{episode_id}/cancel", authz.OpGateCancel, expExecutor, false, false},
	{"POST", "/v1/gates/exec/capabilities", authz.OpGateCapabilities, expExecutor, false, false},
	{"POST", "/v1/gates/exec/flow-health", authz.OpFlowHealthReport, expExecutor, false, false},
	{"POST", "/v1/gates/exec/once-intent", authz.OpRecordOnceIntent, expExecutor, false, false},
	{"POST", "/v1/gates/pull/pending", authz.OpGatePullPending, expResponder, false, false},
	{"POST", "/v1/gates/pull/{episode_id}/claim", authz.OpGatePullClaim, expResponder, false, false},
	{"POST", "/v1/gates/pull/{episode_id}/heartbeat", authz.OpGatePullHeartbeat, expResponder, false, false},
	{"POST", "/v1/gates/pull/{episode_id}/complete", authz.OpGatePullAnswer, expResponder, false, false},
	{"POST", "/v1/gates/pull/{episode_id}/abandon", authz.OpGatePullAbandon, expResponder, false, false},
	{"POST", "/v1/gates/exec/{episode_id}/report", authz.OpGateReport, expExecutor, false, false},
	{"POST", "/v1/gates/pull/{episode_id}/observation", authz.OpGatePullObservation, expResponder, false, false},
	{"POST", "/v1/gates/pull/{episode_id}/actions", authz.OpGatePullActions, expResponder, false, false},
	{"POST", "/v1/code-relay/submit", authz.OpCodeRelaySubmit, expOwner, false, false},
}

func sameClassSet(a, b []authz.PrincipalClass) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[authz.PrincipalClass]bool, len(a))
	for _, class := range a {
		set[class] = true
	}
	for _, class := range b {
		if !set[class] {
			return false
		}
	}
	return true
}

func TestRouteTableAuthzMatrixExhaustiveAgentCeilingStill4Ops(t *testing.T) {
	routes := rpc.RouteTable()
	if len(routes) != 58 {
		t.Fatalf("RouteTable has %d routes, want 58", len(routes))
	}
	if len(expected54) != 58 {
		t.Fatalf("expected54 has %d routes, want 58", len(expected54))
	}
	opCount := make(map[authz.Op]int)
	agentRoutes := 0
	for i, route := range routes {
		want := expected54[i]
		if route.Method != want.method || route.Path != want.path || route.Op != want.op {
			t.Errorf("route #%d = %s %s op %s, want %s %s op %s",
				i+1, route.Method, route.Path, route.Op, want.method, want.path, want.op)
		}
		if !sameClassSet(route.AllowedClasses, want.allowed) {
			t.Errorf("route #%d %s allowed %v, want %v", i+1, route.Pattern(), route.AllowedClasses, want.allowed)
		}
		// The route transcription and the authz matrix are two
		// independent copies of §2.4; they must agree as sets.
		if !sameClassSet(route.AllowedClasses, authz.AllowedClasses(route.Op)) {
			t.Errorf("route #%d %s classes %v disagree with authz matrix %v",
				i+1, route.Pattern(), route.AllowedClasses, authz.AllowedClasses(route.Op))
		}
		if route.RequireIdempotencyKey != want.requireKey || route.CacheableResponse != want.cacheable {
			t.Errorf("route #%d %s idem require=%v cacheable=%v, want require=%v cacheable=%v",
				i+1, route.Pattern(), route.RequireIdempotencyKey, route.CacheableResponse, want.requireKey, want.cacheable)
		}
		if route.CacheableResponse && !route.RequireIdempotencyKey {
			t.Errorf("route #%d %s cacheable without required key", i+1, route.Pattern())
		}
		opCount[route.Op]++
		for _, class := range route.AllowedClasses {
			if class == authz.PrincipalClassAgent {
				agentRoutes++
				if i+1 != 1 && i+1 != 2 && i+1 != 4 && i+1 != 5 {
					t.Errorf("route #%d %s allows agent_ctl outside ceiling routes #1/#2/#4/#5", i+1, route.Pattern())
				}
				if route.Method != http.MethodGet {
					t.Errorf("route #%d %s allows agent_ctl on non-GET", i+1, route.Pattern())
				}
			}
		}
	}
	if agentRoutes != 4 {
		t.Errorf("agent_ctl allowed on %d routes, want exactly 4", agentRoutes)
	}
	if len(opCount) != 55 {
		t.Errorf("route table has %d distinct ops, want 55", len(opCount))
	}
	if opCount[authz.OpWatchWrite] != 3 || opCount[authz.OpExecutorAdmin] != 2 {
		t.Errorf("OpWatchWrite=%d OpExecutorAdmin=%d, want 3 and 2",
			opCount[authz.OpWatchWrite], opCount[authz.OpExecutorAdmin])
	}
	for _, op := range authz.AllOps() {
		if opCount[op] == 0 {
			t.Errorf("op %q in authz.AllOps but no route uses it", op)
		}
		delete(opCount, op)
	}
	for op := range opCount {
		t.Errorf("op %q used by routes but missing from authz.AllOps", op)
	}

	// Non-cacheable set is exact (R3-4 + raw-token pair): a route
	// silently becoming cacheable would replay lease TTLs or raw
	// pause tokens.
	var nonCacheableRequired []string
	for _, route := range routes {
		if route.RequireIdempotencyKey && !route.CacheableResponse {
			nonCacheableRequired = append(nonCacheableRequired, route.Pattern())
		}
	}
	wantNonCacheable := "POST /v1/leases/claim-poll,POST /v1/leases/claim-resume,POST /v1/leases/promote-saga"
	if strings.Join(nonCacheableRequired, ",") != wantNonCacheable {
		t.Errorf("required-but-non-cacheable = %v, want %s", nonCacheableRequired, wantNonCacheable)
	}

	// RouteTable is a deep copy: mutating it cannot widen the
	// enforced table.
	routes[2].AllowedClasses = append(routes[2].AllowedClasses, authz.PrincipalClassAgent)
	if rpc.RouteTable()[2].AllowsClass(authz.PrincipalClassAgent) {
		t.Error("mutating RouteTable copy widened the enforced table")
	}
}

// fakeWhoIs maps RemoteAddr to a peer identity (or error), the
// test stand-in for tsnet WhoIs / faketsnet.
type fakeWhoIs struct {
	peers map[string]transport.PeerIdentity
}

func (f fakeWhoIs) WhoIs(_ context.Context, remoteAddr string) (transport.PeerIdentity, error) {
	peer, ok := f.peers[remoteAddr]
	if !ok {
		return transport.PeerIdentity{}, transport.ErrUnknownPeer
	}
	return peer, nil
}

// testAuthorizer builds the real authz.Authorizer with one owner,
// one agent, one live executor, and one revoked executor.
func testAuthorizer(t *testing.T) *authz.Authorizer {
	t.Helper()
	authorizer, err := authz.NewAuthorizer([]config.PrincipalBinding{
		{
			ID: "owner-1", Class: config.ClassOwner,
			UserLogin: "owner@example.com", AllowedNodeIDs: []string{"node-owner-1"},
			Accounts: []string{"*"},
		},
		{
			ID: "responder-1", Class: config.ClassGateResponder,
			RequiredTag: transport.TagGateResponder, NodeID: "node-responder-1",
			Accounts: []string{"acc-1"}, ResponderClass: "mailbox_poller",
			GateTypes: []string{"gate_mailbox_check"}, BearerSHA256: "f9a1d1c034185a2a67106740f3da8d823333a2c92018e4916f16bddcaddb51ec",
		},
		{
			ID: "agent-1", Class: config.ClassAgentCtl,
			RequiredTag: transport.TagAgentCtl, NodeID: "node-agent-1",
			Accounts: []string{"acc-1"},
		},
	}, func(nodeID string) (authz.Principal, bool, error) {
		switch nodeID {
		case "node-exec-1":
			return authz.Principal{
				ID: "exec-1", Class: authz.PrincipalClassExecutor, NodeID: nodeID,
				Accounts: []string{"acc-1"}, Providers: []string{"weversejp"},
			}, true, nil
		case "node-exec-revoked":
			return authz.Principal{
				ID: "exec-revoked", Class: authz.PrincipalClassExecutor, NodeID: nodeID,
				Revoked: true,
			}, true, nil
		}
		return authz.Principal{}, false, nil
	})
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	return authorizer
}

// callerAddrs are the five matrix principals by RemoteAddr.
var callerAddrs = map[string]string{
	"unauthenticated": "addr-unknown",
	"revoked":         "addr-revoked",
	"owner":           "addr-owner",
	"executor":        "addr-exec",
	"agent_ctl":       "addr-agent",
	"gate_responder":  "addr-responder",
}

func testWhoIs() fakeWhoIs {
	return fakeWhoIs{peers: map[string]transport.PeerIdentity{
		"addr-owner":     {NodeID: "node-owner-1", UserLogin: "owner@example.com"},
		"addr-exec":      {NodeID: "node-exec-1", Tags: []string{transport.TagExec}},
		"addr-revoked":   {NodeID: "node-exec-revoked", Tags: []string{transport.TagExec}},
		"addr-agent":     {NodeID: "node-agent-1", Tags: []string{transport.TagAgentCtl}},
		"addr-responder": {NodeID: "node-responder-1", Tags: []string{transport.TagGateResponder}},
	}}
}

// stubHandlers returns a 200 handler for every route, recording
// dispatches per pattern.
func stubHandlers(dispatched map[string]int) map[string]http.Handler {
	handlers := make(map[string]http.Handler)
	for _, route := range rpc.RouteTable() {
		pattern := route.Pattern()
		handlers[pattern] = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			dispatched[pattern]++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		})
	}
	return handlers
}

func testMux(t *testing.T, dispatched map[string]int) http.Handler {
	t.Helper()
	mux, err := rpc.NewMux(rpc.Dependencies{
		WhoIs:      testWhoIs(),
		Authorizer: testAuthorizer(t),
	}, stubHandlers(dispatched))
	if err != nil {
		t.Fatalf("NewMux: %v", err)
	}
	return mux
}

// concretePath substitutes sample IDs for path parameters.
func concretePath(template string) string {
	replacer := strings.NewReplacer(
		"{run_id}", "run-1",
		"{approval_id}", "approval-1",
		"{pause_id}", "pause-1",
		"{episode_id}", "gate-0123456789abcdef0123456789abcdef",
	)
	return replacer.Replace(template)
}

// validRequest builds a well-formed request for route from caller:
// JSON object body + idempotency key exactly where required, so
// the matrix measures authorization, not decode failures.
func validRequest(route rpc.Route, caller string) *http.Request {
	var body *strings.Reader
	if route.Method == http.MethodPost {
		body = strings.NewReader(`{}`)
	} else {
		body = strings.NewReader("")
	}
	req := httptest.NewRequest(route.Method, concretePath(route.Path), body)
	req.RemoteAddr = callerAddrs[caller]
	if route.Method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	if route.RequireIdempotencyKey {
		req.Header.Set("Idempotency-Key", "test-key-1")
	}
	if caller == "gate_responder" {
		req.Header.Set("Authorization", "Bearer test-gate-bearer")
	}
	return req
}

// TestRouteTableAuthzMatrixExhaustive is the PLAN T2.4a matrix:
// all 43 routes x {unauthenticated, revoked, owner, executor,
// agent_ctl} with exact 401/403 vs dispatch. The agent column is
// the ceiling: 200 on #1/#2/#4/#5 only, 403 everywhere else,
// including every executor op.
func TestRouteTableAuthzMatrixExhaustive(t *testing.T) {
	dispatched := make(map[string]int)
	mux := testMux(t, dispatched)

	callers := []struct {
		name  string
		class authz.PrincipalClass // empty for unauthenticated/revoked
	}{
		{"unauthenticated", ""},
		{"revoked", ""},
		{"owner", authz.PrincipalClassOwner},
		{"executor", authz.PrincipalClassExecutor},
		{"agent_ctl", authz.PrincipalClassAgent},
		{"gate_responder", authz.PrincipalClassGateResponder},
	}
	for i, route := range rpc.RouteTable() {
		for _, caller := range callers {
			before := dispatched[route.Pattern()]
			recorder := httptest.NewRecorder()
			mux.ServeHTTP(recorder, validRequest(route, caller.name))

			var wantStatus int
			switch caller.name {
			case "unauthenticated":
				wantStatus = http.StatusUnauthorized
			case "revoked":
				wantStatus = http.StatusForbidden
			default:
				if route.AllowsClass(caller.class) {
					wantStatus = http.StatusOK
				} else {
					wantStatus = http.StatusForbidden
				}
			}
			if recorder.Code != wantStatus {
				t.Errorf("route #%d %s caller %s: status %d, want %d (body %s)",
					i+1, route.Pattern(), caller.name, recorder.Code, wantStatus, recorder.Body.String())
			}
			dispatchedNow := dispatched[route.Pattern()] - before
			if wantStatus == http.StatusOK && dispatchedNow != 1 {
				t.Errorf("route #%d %s caller %s: dispatched %d times, want 1",
					i+1, route.Pattern(), caller.name, dispatchedNow)
			}
			if wantStatus != http.StatusOK && dispatchedNow != 0 {
				t.Errorf("route #%d %s caller %s: handler ran on denied request",
					i+1, route.Pattern(), caller.name)
			}
		}
	}
}

// TestRouteTableDefaultDenyUnlisted: unlisted paths/methods fail
// closed, and authentication precedes the 404 so an unknown peer
// gets no route-existence oracle.
func TestRouteTableDefaultDenyUnlisted(t *testing.T) {
	dispatched := make(map[string]int)
	mux := testMux(t, dispatched)
	cases := []struct {
		name       string
		method     string
		path       string
		caller     string
		wantStatus int
	}{
		{"unknown path owner", "GET", "/v1/nope", "owner", http.StatusNotFound},
		{"unknown path unauthenticated", "GET", "/v1/nope", "unauthenticated", http.StatusUnauthorized},
		{"unknown path revoked", "GET", "/v1/nope", "revoked", http.StatusForbidden},
		{"wrong method owner", "DELETE", "/v1/health", "owner", http.StatusNotFound},
		{"post on get route", "POST", "/v1/health", "owner", http.StatusNotFound},
		{"trailing slash", "GET", "/v1/health/", "owner", http.StatusNotFound},
		{"case mismatch", "GET", "/V1/health", "owner", http.StatusNotFound},
		{"empty path param", "GET", "/v1/runs/", "owner", http.StatusNotFound},
		{"extra segment", "GET", "/v1/runs/run-1/extra", "owner", http.StatusNotFound},
		{"double slash", "GET", "/v1//health", "owner", http.StatusNotFound},
		{"encoded slash in id", "GET", "/v1/runs/a%2Fb", "owner", http.StatusNotFound},
		{"dotdot param", "GET", "/v1/runs/..", "owner", http.StatusNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
			req.RemoteAddr = callerAddrs[tc.caller]
			req.Header.Set("Content-Type", "application/json")
			recorder := httptest.NewRecorder()
			mux.ServeHTTP(recorder, req)
			if recorder.Code != tc.wantStatus {
				t.Errorf("%s %s as %s: status %d, want %d",
					tc.method, tc.path, tc.caller, recorder.Code, tc.wantStatus)
			}
		})
	}
	if len(dispatched) != 0 {
		t.Errorf("unlisted requests dispatched to handlers: %v", dispatched)
	}
}
