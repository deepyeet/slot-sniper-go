package authz

import (
	"errors"
	"testing"

	"slot-sniper/internal/config"
	"slot-sniper/internal/transport"
)

// route is one row of the PLAN.md Rev 7 §2.4 matrix, transcribed
// independently of opClasses in authz.go so drift between the plan
// table and the implementation fails this test.
type route struct {
	method  string
	path    string
	op      Op
	allowed []PrincipalClass
}

var owner = []PrincipalClass{PrincipalClassOwner}
var executor = []PrincipalClass{PrincipalClassExecutor}
var responder = []PrincipalClass{PrincipalClassGateResponder}

// routes54 is §2.4 verbatim (#1..#42) plus route #43 code
// relay (2026-12-22): 43 routes, 40 distinct ops.
var routes54 = []route{
	{"GET", "/v1/health", OpHealth, []PrincipalClass{PrincipalClassOwner, PrincipalClassExecutor, PrincipalClassAgent}},
	{"GET", "/v1/status", OpStatusRead, []PrincipalClass{PrincipalClassOwner, PrincipalClassAgent}},
	{"GET", "/v1/metrics", OpMetricsRead, owner},
	{"GET", "/v1/watches", OpWatchRead, []PrincipalClass{PrincipalClassOwner, PrincipalClassAgent}},
	{"GET", "/v1/runs/{run_id}", OpRunRead, []PrincipalClass{PrincipalClassOwner, PrincipalClassAgent}},
	{"POST", "/v1/watches/upsert", OpWatchWrite, owner},
	{"POST", "/v1/watches/pause", OpWatchWrite, owner},
	{"POST", "/v1/watches/resume", OpWatchWrite, owner},
	{"POST", "/v1/policy/apply", OpPolicyApply, owner},
	{"POST", "/v1/executors/register", OpExecutorAdmin, owner},
	{"POST", "/v1/executors/revoke", OpExecutorAdmin, owner},
	{"POST", "/v1/leases/force-release", OpLeaseForceRelease, owner},
	{"POST", "/v1/changer/force-release", OpChangerForceRelease, owner},
	{"POST", "/v1/runs/owner-clear", OpRunOwnerClear, owner},
	{"POST", "/v1/approvals/decide", OpApprovalDecide, owner},
	{"POST", "/v1/cache/approve-compile", OpCompileApprove, owner},
	{"POST", "/v1/pauses/issue-token", OpPauseIssueToken, owner},
	{"POST", "/v1/pauses/resume", OpPauseResume, owner},
	{"GET", "/v1/exec/sync", OpExecSync, executor},
	{"POST", "/v1/policy/ack", OpPolicyAck, executor},
	{"POST", "/v1/exec/metrics", OpExecMetrics, executor},
	{"POST", "/v1/leases/claim-poll", OpLeaseClaimPoll, executor},
	{"POST", "/v1/leases/claim-resume", OpLeaseClaimResume, executor},
	{"POST", "/v1/leases/renew", OpLeaseRenew, executor},
	{"POST", "/v1/leases/promote-saga", OpLeasePromoteSaga, executor},
	{"POST", "/v1/leases/release", OpLeaseReleaseOwn, executor},
	{"POST", "/v1/observations", OpObserveReport, executor},
	{"POST", "/v1/runs/step-intent", OpRunStepIntent, executor},
	{"POST", "/v1/runs/step-attempt", OpRunStepAttempt, executor},
	{"POST", "/v1/runs/complete", OpRunComplete, executor},
	{"POST", "/v1/runs/reconcile", OpRunReconcile, executor},
	{"POST", "/v1/approvals/request", OpApprovalRequest, executor},
	{"GET", "/v1/approvals/{approval_id}", OpApprovalPoll, []PrincipalClass{PrincipalClassExecutor, PrincipalClassOwner}},
	{"POST", "/v1/pauses/open", OpPauseOpen, executor},
	{"GET", "/v1/pauses/{pause_id}", OpPausePoll, []PrincipalClass{PrincipalClassExecutor, PrincipalClassOwner}},
	{"POST", "/v1/budgets/reserve", OpBudgetReserve, executor},
	{"POST", "/v1/budgets/reconcile", OpBudgetReconcile, executor},
	{"POST", "/v1/changer/prepare", OpChangerPrepare, executor},
	{"POST", "/v1/changer/release", OpChangerReleaseOwn, executor},
	{"POST", "/v1/permits/consume", OpPermitConsume, executor},
	{"POST", "/v1/cache/lookup", OpCacheLookup, executor},
	{"POST", "/v1/cache/propose-compile", OpCompilePropose, executor},
	{"POST", "/v1/code-relay/request", OpCodeRelayRequest, executor},
	{"POST", "/v1/gates/exec/open", OpGateOpen, executor},
	{"POST", "/v1/gates/exec/{episode_id}/wait", OpGateWait, executor},
	{"POST", "/v1/gates/exec/{episode_id}/cancel", OpGateCancel, executor},
	{"POST", "/v1/gates/exec/capabilities", OpGateCapabilities, executor},
	{"POST", "/v1/gates/exec/flow-health", OpFlowHealthReport, executor},
	{"POST", "/v1/gates/exec/once-intent", OpRecordOnceIntent, executor},
	{"POST", "/v1/gates/pull/pending", OpGatePullPending, responder},
	{"POST", "/v1/gates/pull/{episode_id}/claim", OpGatePullClaim, responder},
	{"POST", "/v1/gates/pull/{episode_id}/heartbeat", OpGatePullHeartbeat, responder},
	{"POST", "/v1/gates/pull/{episode_id}/complete", OpGatePullAnswer, responder},
	{"POST", "/v1/gates/pull/{episode_id}/abandon", OpGatePullAbandon, responder},
	{"POST", "/v1/gates/exec/{episode_id}/report", OpGateReport, executor},
	{"POST", "/v1/gates/pull/{episode_id}/observation", OpGatePullObservation, responder},
	{"POST", "/v1/gates/pull/{episode_id}/actions", OpGatePullActions, responder},
	{"POST", "/v1/code-relay/submit", OpCodeRelaySubmit, owner},
}

func testAuthorizer(t *testing.T) *Authorizer {
	t.Helper()
	a, err := NewAuthorizer([]config.PrincipalBinding{
		{
			ID: "owner-1", Class: config.ClassOwner,
			UserLogin: "owner@example.com", AllowedNodeIDs: []string{"node-owner-1", "node-owner-2"},
			Accounts: []string{"*"},
		},
		{
			ID: "agent-1", Class: config.ClassAgentCtl,
			RequiredTag: transport.TagAgentCtl, NodeID: "node-agent-1",
			Accounts: []string{"acc-1"},
		},
	}, func(nodeID string) (Principal, bool, error) {
		switch nodeID {
		case "node-exec-1":
			return Principal{
				ID: "exec-1", Class: PrincipalClassExecutor, NodeID: nodeID,
				Accounts: []string{"acc-1"}, Providers: []string{"weversejp"},
				EnableTakeover: true,
			}, true, nil
		case "node-exec-revoked":
			return Principal{ID: "exec-revoked", Class: PrincipalClassExecutor, NodeID: nodeID, Revoked: true}, true, nil
		}
		return Principal{}, false, nil
	})
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	return a
}

func TestRouteTableMatrix(t *testing.T) {
	if len(routes54) != 58 {
		t.Fatalf("route table has %d routes, want 58", len(routes54))
	}
	seenRoutes := make(map[string]bool)
	opRouteCount := make(map[Op]int)
	agentRoutes := 0
	for i, r := range routes54 {
		key := r.method + " " + r.path
		if seenRoutes[key] {
			t.Errorf("route %d %s duplicated", i+1, key)
		}
		seenRoutes[key] = true
		opRouteCount[r.op]++
		for _, class := range r.allowed {
			if class == PrincipalClassAgent {
				agentRoutes++
				// agent_ctl appears ONLY on routes #1, #2, #4, #5.
				if i+1 != 1 && i+1 != 2 && i+1 != 4 && i+1 != 5 {
					t.Errorf("route %d %s allows agent_ctl outside the ceiling routes", i+1, key)
				}
				if r.method != "GET" {
					t.Errorf("route %d %s allows agent_ctl on a non-GET route", i+1, key)
				}
			}
		}
	}
	if agentRoutes != 4 {
		t.Errorf("agent_ctl allowed on %d routes, want exactly 4", agentRoutes)
	}
	if len(opRouteCount) != 55 {
		t.Errorf("route table has %d distinct ops, want 55", len(opRouteCount))
	}
	if opRouteCount[OpWatchWrite] != 3 {
		t.Errorf("OpWatchWrite covers %d routes, want 3", opRouteCount[OpWatchWrite])
	}
	if opRouteCount[OpExecutorAdmin] != 2 {
		t.Errorf("OpExecutorAdmin covers %d routes, want 2", opRouteCount[OpExecutorAdmin])
	}
	// The distinct op set must equal AllOps exactly: no op in the
	// table missing from the package, none in the package unrouted.
	all := AllOps()
	if len(all) != 55 {
		t.Fatalf("AllOps has %d ops, want 55", len(all))
	}
	for _, op := range all {
		if !op.Valid() {
			t.Errorf("AllOps entry %q is not Valid", op)
		}
		if opRouteCount[op] == 0 {
			t.Errorf("op %q in AllOps but no route uses it", op)
		}
		delete(opRouteCount, op)
	}
	for op := range opRouteCount {
		t.Errorf("op %q used by routes but missing from AllOps", op)
	}

	// Every route × every class: AuthorizeClass must agree with the
	// transcribed allowed-classes column, and AllowedClasses must
	// agree as a set.
	a := testAuthorizer(t)
	classes := []PrincipalClass{PrincipalClassOwner, PrincipalClassExecutor, PrincipalClassAgent, PrincipalClassGateResponder}
	for i, r := range routes54 {
		allowed := make(map[PrincipalClass]bool, len(r.allowed))
		for _, class := range r.allowed {
			allowed[class] = true
		}
		for _, class := range classes {
			err := a.AuthorizeClass(Principal{ID: "p", Class: class, NodeID: "node-x"}, r.op)
			if allowed[class] && err != nil {
				t.Errorf("route %d %s %s: class %s denied: %v", i+1, r.method, r.path, class, err)
			}
			if !allowed[class] && !errors.Is(err, ErrOpForbidden) {
				t.Errorf("route %d %s %s: class %s err = %v, want ErrOpForbidden", i+1, r.method, r.path, class, err)
			}
		}
		got := AllowedClasses(r.op)
		if len(got) != len(r.allowed) {
			t.Errorf("route %d op %q: AllowedClasses = %v, want %v", i+1, r.op, got, r.allowed)
			continue
		}
		for _, class := range got {
			if !allowed[class] {
				t.Errorf("route %d op %q: AllowedClasses includes %s, want %v", i+1, r.op, class, r.allowed)
			}
		}
	}
}

func TestAgentCeilingIsHard(t *testing.T) {
	a := testAuthorizer(t)
	agent := Principal{ID: "agent-1", Class: PrincipalClassAgent, NodeID: "node-agent-1", Accounts: []string{"*"}}
	ceiling := map[Op]bool{OpHealth: true, OpStatusRead: true, OpWatchRead: true, OpRunRead: true}
	for _, op := range AllOps() {
		err := a.AuthorizeClass(agent, op)
		if ceiling[op] && err != nil {
			t.Errorf("agent ceiling op %q denied: %v", op, err)
		}
		if !ceiling[op] && !errors.Is(err, ErrOpForbidden) {
			t.Errorf("agent op %q err = %v, want ErrOpForbidden (ceiling)", op, err)
		}
		// Even a wildcard account binding must not widen the ceiling.
		if err := a.AuthorizeAccount(agent, op, "acc-1"); !ceiling[op] && !errors.Is(err, ErrOpForbidden) {
			t.Errorf("agent AuthorizeAccount op %q err = %v, want ErrOpForbidden", op, err)
		}
	}
}

func TestAuthorizeClassDefaultDeny(t *testing.T) {
	a := testAuthorizer(t)
	for _, tc := range []struct {
		name string
		p    Principal
		op   Op
		want error
	}{
		{"unknown op owner", Principal{Class: PrincipalClassOwner}, Op("nope"), ErrOpForbidden},
		{"empty op executor", Principal{Class: PrincipalClassExecutor}, Op(""), ErrOpForbidden},
		{"unknown class", Principal{Class: PrincipalClass("superuser")}, OpHealth, ErrOpForbidden},
		{"empty class", Principal{}, OpHealth, ErrOpForbidden},
		{"revoked owner", Principal{Class: PrincipalClassOwner, Revoked: true}, OpHealth, ErrPrincipalRevoked},
		{"revoked executor", Principal{Class: PrincipalClassExecutor, Revoked: true}, OpExecSync, ErrPrincipalRevoked},
		{"revoked agent", Principal{Class: PrincipalClassAgent, Revoked: true}, OpHealth, ErrPrincipalRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := a.AuthorizeClass(tc.p, tc.op); !errors.Is(err, tc.want) {
				t.Errorf("AuthorizeClass err = %v, want %v", err, tc.want)
			}
		})
	}
	if AllowedClasses(Op("nope")) != nil {
		t.Errorf("AllowedClasses(unknown) != nil")
	}
	if Op("nope").Valid() || PrincipalClass("nope").Valid() {
		t.Errorf("unknown op/class reported Valid")
	}
}

func TestResolveOwner(t *testing.T) {
	a := testAuthorizer(t)
	p, err := a.Resolve(transport.PeerIdentity{NodeID: "node-owner-2", UserLogin: "owner@example.com"})
	if err != nil {
		t.Fatalf("Resolve owner: %v", err)
	}
	if p.ID != "owner-1" || p.Class != PrincipalClassOwner || p.NodeID != "node-owner-2" || !p.AllowsAccount("anything") {
		t.Errorf("owner principal = %+v", p)
	}

	for _, tc := range []struct {
		name string
		peer transport.PeerIdentity
	}{
		// Login alone is never sufficient (O9 StableID pin).
		{"right login wrong node", transport.PeerIdentity{NodeID: "node-stranger", UserLogin: "owner@example.com"}},
		{"right node wrong login", transport.PeerIdentity{NodeID: "node-owner-1", UserLogin: "other@example.com"}},
		{"right node login case differs", transport.PeerIdentity{NodeID: "node-owner-1", UserLogin: "Owner@example.com"}},
		{"right node no login", transport.PeerIdentity{NodeID: "node-owner-1"}},
		// A tagged node can never be owner, even on an allowlisted
		// StableID with the owner login attached (normalization
		// blanks the login; the tag shape also excludes owner).
		{"tagged owner node", transport.PeerIdentity{NodeID: "node-owner-1", UserLogin: "owner@example.com", Tags: []string{"tag:other"}}},
		{"tagged-devices login", transport.PeerIdentity{NodeID: "node-owner-1", UserLogin: "tagged-devices"}},
		{"empty node", transport.PeerIdentity{UserLogin: "owner@example.com"}},
		{"coord tag only", transport.PeerIdentity{NodeID: "node-coord", Tags: []string{transport.TagCoord}}},
		{"unknown tag", transport.PeerIdentity{NodeID: "node-x", UserLogin: "owner@example.com", Tags: []string{"tag:random"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := a.Resolve(tc.peer); !errors.Is(err, ErrUnknownPrincipal) {
				t.Errorf("Resolve err = %v, want ErrUnknownPrincipal", err)
			}
		})
	}
}

func TestResolveAgentAndExecutor(t *testing.T) {
	a := testAuthorizer(t)

	p, err := a.Resolve(transport.PeerIdentity{NodeID: "node-agent-1", Tags: []string{transport.TagAgentCtl}})
	if err != nil {
		t.Fatalf("Resolve agent: %v", err)
	}
	if p.Class != PrincipalClassAgent || p.ID != "agent-1" || !p.AllowsAccount("acc-1") || p.AllowsAccount("acc-2") {
		t.Errorf("agent principal = %+v", p)
	}

	p, err = a.Resolve(transport.PeerIdentity{NodeID: "node-exec-1", Tags: []string{transport.TagExec}})
	if err != nil {
		t.Fatalf("Resolve executor: %v", err)
	}
	if p.Class != PrincipalClassExecutor || p.NodeID != "node-exec-1" || !p.EnableTakeover ||
		!p.AllowsAccount("acc-1") || !p.AllowsProvider("weversejp") {
		t.Errorf("executor principal = %+v", p)
	}

	for _, tc := range []struct {
		name string
		peer transport.PeerIdentity
		want error
	}{
		{"agent wrong node", transport.PeerIdentity{NodeID: "node-agent-2", Tags: []string{transport.TagAgentCtl}}, ErrUnknownPrincipal},
		{"agent node without tag", transport.PeerIdentity{NodeID: "node-agent-1"}, ErrUnknownPrincipal},
		{"exec node without tag", transport.PeerIdentity{NodeID: "node-exec-1"}, ErrUnknownPrincipal},
		{"exec node with agent tag", transport.PeerIdentity{NodeID: "node-exec-1", Tags: []string{transport.TagAgentCtl}}, ErrUnknownPrincipal},
		{"both exec and agent tags", transport.PeerIdentity{NodeID: "node-exec-1", Tags: []string{transport.TagExec, transport.TagAgentCtl}}, ErrUnknownPrincipal},
		{"unregistered executor", transport.PeerIdentity{NodeID: "node-exec-unknown", Tags: []string{transport.TagExec}}, ErrPrincipalRevoked},
		{"revoked executor", transport.PeerIdentity{NodeID: "node-exec-revoked", Tags: []string{transport.TagExec}}, ErrPrincipalRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := a.Resolve(tc.peer); !errors.Is(err, tc.want) {
				t.Errorf("Resolve err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestResolveExecutorLookupBinding(t *testing.T) {
	ownerBinding := []config.PrincipalBinding{{
		ID: "owner-1", Class: config.ClassOwner,
		UserLogin: "owner@example.com", AllowedNodeIDs: []string{"node-owner-1"},
		Accounts: []string{"*"},
	}}
	peer := transport.PeerIdentity{NodeID: "node-exec-1", Tags: []string{transport.TagExec}}

	for _, tc := range []struct {
		name   string
		lookup ExecutorLookup
		want   error // nil means Resolve must succeed
	}{
		{"lookup answers for other node", func(string) (Principal, bool, error) {
			return Principal{ID: "e", Class: PrincipalClassExecutor, NodeID: "node-other"}, true, nil
		}, ErrUnknownPrincipal},
		{"lookup answers owner class", func(nodeID string) (Principal, bool, error) {
			return Principal{ID: "e", Class: PrincipalClassOwner, NodeID: nodeID, Accounts: []string{"*"}}, true, nil
		}, ErrUnknownPrincipal},
		{"lookup empty id", func(nodeID string) (Principal, bool, error) {
			return Principal{Class: PrincipalClassExecutor, NodeID: nodeID}, true, nil
		}, ErrUnknownPrincipal},
		{"lookup mixed wildcard accounts", func(nodeID string) (Principal, bool, error) {
			return Principal{ID: "e", Class: PrincipalClassExecutor, NodeID: nodeID, Accounts: []string{"*", "acc-1"}}, true, nil
		}, ErrUnknownPrincipal},
		{"lookup wildcard provider", func(nodeID string) (Principal, bool, error) {
			return Principal{ID: "e", Class: PrincipalClassExecutor, NodeID: nodeID, Providers: []string{"*"}}, true, nil
		}, ErrUnknownPrincipal},
		{"lookup duplicate accounts", func(nodeID string) (Principal, bool, error) {
			return Principal{ID: "e", Class: PrincipalClassExecutor, NodeID: nodeID, Accounts: []string{"a", "a"}}, true, nil
		}, ErrUnknownPrincipal},
		{"lookup infra error", func(string) (Principal, bool, error) {
			return Principal{}, false, errors.New("db down")
		}, nil}, // checked separately: must propagate, not a sentinel
		{"lookup no accounts is valid", func(nodeID string) (Principal, bool, error) {
			return Principal{ID: "e", Class: PrincipalClassExecutor, NodeID: nodeID}, true, nil
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := NewAuthorizer(ownerBinding, tc.lookup)
			if err != nil {
				t.Fatalf("NewAuthorizer: %v", err)
			}
			p, err := a.Resolve(peer)
			switch tc.name {
			case "lookup infra error":
				if err == nil || errors.Is(err, ErrUnknownPrincipal) || errors.Is(err, ErrPrincipalRevoked) {
					t.Errorf("Resolve err = %v, want propagated infra error", err)
				}
			case "lookup no accounts is valid":
				if err != nil {
					t.Fatalf("Resolve: %v", err)
				}
				if p.AllowsAccount("acc-1") {
					t.Errorf("executor with empty Accounts allowed an account")
				}
			default:
				if !errors.Is(err, tc.want) {
					t.Errorf("Resolve err = %v, want %v", err, tc.want)
				}
			}
		})
	}
}

func TestNewAuthorizerValidation(t *testing.T) {
	lookup := func(string) (Principal, bool, error) { return Principal{}, false, nil }
	ownerBinding := config.PrincipalBinding{
		ID: "owner-1", Class: config.ClassOwner,
		UserLogin: "owner@example.com", AllowedNodeIDs: []string{"node-owner-1"},
		Accounts: []string{"*"},
	}
	agentBinding := config.PrincipalBinding{
		ID: "agent-1", Class: config.ClassAgentCtl,
		RequiredTag: transport.TagAgentCtl, NodeID: "node-agent-1",
		Accounts: []string{"acc-1"},
	}

	for _, tc := range []struct {
		name     string
		bindings []config.PrincipalBinding
		lookup   ExecutorLookup
	}{
		{"nil lookup", []config.PrincipalBinding{ownerBinding}, nil},
		{"no bindings", nil, lookup},
		{"agent only, no owner", []config.PrincipalBinding{agentBinding}, lookup},
		{"executor static binding", []config.PrincipalBinding{ownerBinding,
			{ID: "e", Class: "executor", NodeID: "node-exec-1"}}, lookup},
		{"tagged-devices owner login", []config.PrincipalBinding{
			{ID: "o", Class: config.ClassOwner, UserLogin: "tagged-devices",
				AllowedNodeIDs: []string{"n"}, Accounts: []string{"*"}}}, lookup},
		{"owner empty allowlist", []config.PrincipalBinding{
			{ID: "o", Class: config.ClassOwner, UserLogin: "owner@example.com",
				Accounts: []string{"*"}}}, lookup},
		{"owner with required tag", []config.PrincipalBinding{
			{ID: "o", Class: config.ClassOwner, UserLogin: "owner@example.com",
				RequiredTag: "tag:ss-ctl", AllowedNodeIDs: []string{"n"},
				Accounts: []string{"*"}}}, lookup},
		{"agent wrong tag", []config.PrincipalBinding{ownerBinding,
			{ID: "a", Class: config.ClassAgentCtl, RequiredTag: transport.TagExec,
				NodeID: "node-agent-1"}}, lookup},
		{"agent empty node", []config.PrincipalBinding{ownerBinding,
			{ID: "a", Class: config.ClassAgentCtl, RequiredTag: transport.TagAgentCtl}}, lookup},
		{"mixed wildcard accounts", []config.PrincipalBinding{
			{ID: "o", Class: config.ClassOwner, UserLogin: "owner@example.com",
				AllowedNodeIDs: []string{"n"}, Accounts: []string{"*", "acc-1"}}}, lookup},
		{"duplicate binding id", []config.PrincipalBinding{ownerBinding,
			{ID: "owner-1", Class: config.ClassAgentCtl,
				RequiredTag: transport.TagAgentCtl, NodeID: "node-agent-1"}}, lookup},
		{"owner node in two bindings", []config.PrincipalBinding{ownerBinding,
			{ID: "owner-2", Class: config.ClassOwner, UserLogin: "other@example.com",
				AllowedNodeIDs: []string{"node-owner-1"}, Accounts: []string{"*"}}}, lookup},
		{"agent node also owner node", []config.PrincipalBinding{ownerBinding,
			{ID: "a", Class: config.ClassAgentCtl, RequiredTag: transport.TagAgentCtl,
				NodeID: "node-owner-1"}}, lookup},
		{"duplicate agent node", []config.PrincipalBinding{ownerBinding, agentBinding,
			{ID: "agent-2", Class: config.ClassAgentCtl,
				RequiredTag: transport.TagAgentCtl, NodeID: "node-agent-1"}}, lookup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewAuthorizer(tc.bindings, tc.lookup); err == nil {
				t.Errorf("NewAuthorizer succeeded, want error")
			}
		})
	}
}

func TestAllowsAccountAndProvider(t *testing.T) {
	for _, tc := range []struct {
		name     string
		p        Principal
		account  string
		provider string
		wantAcc  bool
		wantProv bool
	}{
		{"empty lists allow nothing", Principal{}, "acc-1", "weversejp", false, false},
		{"sole wildcard account", Principal{Accounts: []string{"*"}}, "acc-9", "weversejp", true, false},
		{"named account match", Principal{Accounts: []string{"acc-1"}}, "acc-1", "", true, false},
		{"named account mismatch", Principal{Accounts: []string{"acc-1"}}, "acc-2", "", false, false},
		{"mixed wildcard does not widen", Principal{Accounts: []string{"*", "acc-1"}}, "acc-2", "", false, false},
		{"empty account never allowed", Principal{Accounts: []string{"*"}}, "", "", false, false},
		{"provider exact", Principal{Providers: []string{"weversejp"}}, "", "weversejp", false, true},
		{"provider wildcard never matches", Principal{Providers: []string{"*"}}, "", "weversejp", false, false},
		{"provider star query", Principal{Providers: []string{"weversejp"}}, "", "*", false, false},
		{"revoked allows nothing", Principal{Accounts: []string{"*"}, Providers: []string{"weversejp"}, Revoked: true},
			"acc-1", "weversejp", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.p.AllowsAccount(tc.account); got != tc.wantAcc {
				t.Errorf("AllowsAccount(%q) = %v, want %v", tc.account, got, tc.wantAcc)
			}
			if got := tc.p.AllowsProvider(tc.provider); got != tc.wantProv {
				t.Errorf("AllowsProvider(%q) = %v, want %v", tc.provider, got, tc.wantProv)
			}
		})
	}
}

func TestAuthorizeAccount(t *testing.T) {
	a := testAuthorizer(t)
	exec, err := a.Resolve(transport.PeerIdentity{NodeID: "node-exec-1", Tags: []string{transport.TagExec}})
	if err != nil {
		t.Fatalf("Resolve executor: %v", err)
	}
	if err := a.AuthorizeAccount(exec, OpLeaseClaimPoll, "acc-1"); err != nil {
		t.Errorf("bound account denied: %v", err)
	}
	if err := a.AuthorizeAccount(exec, OpLeaseClaimPoll, "acc-2"); !errors.Is(err, ErrAccountForbidden) {
		t.Errorf("unbound account err = %v, want ErrAccountForbidden", err)
	}
	if err := a.AuthorizeAccount(exec, OpLeaseClaimPoll, ""); !errors.Is(err, ErrAccountForbidden) {
		t.Errorf("empty account err = %v, want ErrAccountForbidden", err)
	}
	// Class check precedes account check: an executor attempting an
	// owner op on its own account is still an op violation.
	if err := a.AuthorizeAccount(exec, OpPolicyApply, "acc-1"); !errors.Is(err, ErrOpForbidden) {
		t.Errorf("owner op by executor err = %v, want ErrOpForbidden", err)
	}
	ownerP, err := a.Resolve(transport.PeerIdentity{NodeID: "node-owner-1", UserLogin: "owner@example.com"})
	if err != nil {
		t.Fatalf("Resolve owner: %v", err)
	}
	if err := a.AuthorizeAccount(ownerP, OpWatchWrite, "acc-9"); err != nil {
		t.Errorf("owner wildcard account denied: %v", err)
	}
}

func TestBindingMutationIsolation(t *testing.T) {
	bindings := []config.PrincipalBinding{{
		ID: "owner-1", Class: config.ClassOwner,
		UserLogin: "owner@example.com", AllowedNodeIDs: []string{"node-owner-1"},
		Accounts: []string{"acc-1"},
	}}
	a, err := NewAuthorizer(bindings, func(string) (Principal, bool, error) {
		return Principal{}, false, nil
	})
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	// Mutating the caller's slices after construction must not
	// widen the stored binding.
	bindings[0].AllowedNodeIDs[0] = "node-attacker"
	bindings[0].Accounts[0] = "*"
	if _, err := a.Resolve(transport.PeerIdentity{NodeID: "node-attacker", UserLogin: "owner@example.com"}); !errors.Is(err, ErrUnknownPrincipal) {
		t.Errorf("mutated allowlist took effect: err = %v", err)
	}
	p, err := a.Resolve(transport.PeerIdentity{NodeID: "node-owner-1", UserLogin: "owner@example.com"})
	if err != nil {
		t.Fatalf("Resolve owner: %v", err)
	}
	if p.AllowsAccount("acc-2") {
		t.Errorf("mutated accounts took effect")
	}
	// Mutating a returned principal must not affect later resolves.
	p.Accounts[0] = "*"
	p2, err := a.Resolve(transport.PeerIdentity{NodeID: "node-owner-1", UserLogin: "owner@example.com"})
	if err != nil {
		t.Fatalf("Resolve owner again: %v", err)
	}
	if p2.AllowsAccount("acc-2") {
		t.Errorf("returned-principal mutation leaked into authorizer")
	}
	// AllOps returns a fresh copy.
	ops := AllOps()
	ops[0] = Op("corrupted")
	if AllOps()[0] == Op("corrupted") {
		t.Errorf("AllOps shares its backing array")
	}
}
