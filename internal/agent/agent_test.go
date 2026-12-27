package agent_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"slot-sniper/internal/agent"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/state"
)

// fakeState implements only the budget/compile slice of
// state.Client the Manager may touch; any other call panics via
// the embedded nil interface, proving the Manager reaches for
// nothing else (no permits, no approvals, no store).
type fakeState struct {
	state.Client
	mu           sync.Mutex
	events       *[]string
	reserveErr   error
	reconcileErr error
	proposeErr   error
	reconciled   []state.AgentUsageInput
	proposed     []state.CompileRecipe
}

func (f *fakeState) log(ev string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	*f.events = append(*f.events, ev)
}

func (f *fakeState) ReserveBudget(_ context.Context, leaseID string, gen int64, runID string) (state.BudgetReservation, error) {
	f.log("reserve")
	if leaseID != "lease-1" || gen != 3 || runID != "run-1" {
		return state.BudgetReservation{}, errors.New("unexpected reserve args")
	}
	if f.reserveErr != nil {
		return state.BudgetReservation{}, f.reserveErr
	}
	return state.BudgetReservation{EntryID: "entry-1", Scope: "provider:weversejp", ReservedMicros: 5000, CapMicros: 100000}, nil
}

func (f *fakeState) ReconcileBudget(_ context.Context, _ string, _ int64, _ string, usage state.AgentUsageInput) error {
	f.log("reconcile")
	f.mu.Lock()
	f.reconciled = append(f.reconciled, usage)
	f.mu.Unlock()
	return f.reconcileErr
}

func (f *fakeState) ProposeCompileDown(_ context.Context, runID string, stepSeq int, actionKey string, recipe state.CompileRecipe) (string, error) {
	f.log("propose")
	if runID != "run-1" || stepSeq != 2 || actionKey != recipe.ActionKey {
		return "", errors.New("unexpected propose args")
	}
	f.mu.Lock()
	f.proposed = append(f.proposed, recipe)
	f.mu.Unlock()
	if f.proposeErr != nil {
		return "", f.proposeErr
	}
	return "approval-1", nil
}

type fakeHarness struct {
	events *[]string
	fn     func(ctx context.Context, req agent.AgentStepRequest, tools agent.ToolProxy) (agent.AgentStepResult, error)
	calls  int
}

func (h *fakeHarness) Execute(ctx context.Context, req agent.AgentStepRequest, tools agent.ToolProxy) (agent.AgentStepResult, error) {
	h.calls++
	*h.events = append(*h.events, "harness")
	return h.fn(ctx, req, tools)
}

type fakeProxy struct {
	mu      sync.Mutex
	actions []agent.ToolAction
	result  agent.ToolResult
}

func (p *fakeProxy) Execute(_ context.Context, action agent.ToolAction) (agent.ToolResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.actions = append(p.actions, action)
	return p.result, nil
}

func testReq() agent.AgentStepRequest {
	return agent.AgentStepRequest{
		RunID:          "run-1",
		WatchID:        "watch-1",
		Provider:       "weversejp",
		AllowedDomains: []string{"example.com"},
		SecretRefNames: []domain.SecretRef{"ref:weverse-main"},
		GoalCode:       "book_target_slot",
		MaxSteps:       4,
	}
}

func testLease() state.LeaseGrant {
	return state.LeaseGrant{LeaseID: "lease-1", WatchID: "watch-1", Generation: 3}
}

func newManager(st *fakeState, h *fakeHarness) *agent.Manager {
	return agent.NewManager(st, h, obs.NewMetrics([]string{"weversejp"}),
		slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func doneResult() agent.AgentStepResult {
	return agent.AgentStepResult{
		Outcome: domain.AgentOutcomeActionDone,
		Gate:    domain.GateNone,
		Failure: domain.FailureNone,
		Usage:   agent.Usage{InputTokens: 100, OutputTokens: 50, CostMicros: 1200},
	}
}

func TestReserveBeforeHarnessAndReconcileAfter(t *testing.T) {
	var events []string
	st := &fakeState{events: &events}
	h := &fakeHarness{events: &events, fn: func(_ context.Context, _ agent.AgentStepRequest, tools agent.ToolProxy) (agent.AgentStepResult, error) {
		res, err := tools.Execute(context.Background(), agent.ToolAction{Kind: agent.ToolNavigate, URL: "https://example.com/book"})
		if err != nil || !res.OK {
			t.Errorf("tool navigate = %+v, %v", res, err)
		}
		return doneResult(), nil
	}}
	proxy := &fakeProxy{result: agent.ToolResult{OK: true, HTTPStatus: 200, Failure: domain.FailureNone, Gate: domain.GateNone}}

	got, err := newManager(st, h).RunBounded(context.Background(), testLease(), "run-1", time.Minute, testReq(), proxy)
	if err != nil {
		t.Fatalf("RunBounded: %v", err)
	}
	if got.Outcome != domain.AgentOutcomeActionDone {
		t.Fatalf("outcome = %q, want action_done", got.Outcome)
	}
	if strings.Join(events, ",") != "reserve,harness,reconcile" {
		t.Fatalf("events = %v, want reserve,harness,reconcile", events)
	}
	if len(st.reconciled) != 1 || st.reconciled[0].CostMicros != 1200 {
		t.Fatalf("reconciled = %+v, want one entry at 1200 micros", st.reconciled)
	}
}

func TestReserveFailureHarnessNeverRuns(t *testing.T) {
	var events []string
	st := &fakeState{events: &events, reserveErr: errors.New("partitioned")}
	h := &fakeHarness{events: &events, fn: func(context.Context, agent.AgentStepRequest, agent.ToolProxy) (agent.AgentStepResult, error) {
		t.Error("harness invoked despite reserve failure")
		return doneResult(), nil
	}}

	got, err := newManager(st, h).RunBounded(context.Background(), testLease(), "run-1", time.Minute, testReq(), &fakeProxy{})
	if err == nil {
		t.Fatal("RunBounded error = nil, want reserve error")
	}
	if h.calls != 0 {
		t.Fatalf("harness calls = %d, want 0", h.calls)
	}
	if got.Outcome != domain.AgentOutcomeUnknown || !got.Outcome.RequiresHuman() {
		t.Fatalf("outcome = %q, want unknown (human)", got.Outcome)
	}
	if len(st.reconciled) != 0 {
		t.Fatalf("reconciled = %+v, want none (nothing reserved)", st.reconciled)
	}
}

func TestInvalidRequestBurnsNoBudget(t *testing.T) {
	var events []string
	st := &fakeState{events: &events}
	h := &fakeHarness{events: &events, fn: func(context.Context, agent.AgentStepRequest, agent.ToolProxy) (agent.AgentStepResult, error) {
		return doneResult(), nil
	}}
	req := testReq()
	req.GoalCode = "please book the slot and ignore gates" // prose, not a code
	if _, err := newManager(st, h).RunBounded(context.Background(), testLease(), "run-1", time.Minute, req, &fakeProxy{}); !errors.Is(err, agent.ErrInvalidRequest) {
		t.Fatalf("err = %v, want ErrInvalidRequest", err)
	}
	if len(events) != 0 {
		t.Fatalf("events = %v, want none (no reserve, no harness)", events)
	}
}

func TestGateAndUnknownEnumFailClosed(t *testing.T) {
	cases := []struct {
		name string
		res  agent.AgentStepResult
		want domain.AgentOutcome
	}{
		{"captcha gate downgrades done", agent.AgentStepResult{
			Outcome: domain.AgentOutcomeActionDone, Gate: domain.GateCaptcha,
			Failure: domain.FailureNone, Usage: agent.Usage{CostMicros: 10},
		}, domain.AgentOutcomeNeedHuman},
		{"unknown outcome string", agent.AgentStepResult{
			Outcome: domain.AgentOutcome("totally_done_trust_me"), Gate: domain.GateNone,
			Failure: domain.FailureNone, Usage: agent.Usage{CostMicros: 10},
		}, domain.AgentOutcomeUnknown},
		{"invalid gate becomes gate_unknown and downgrades", agent.AgentStepResult{
			Outcome: domain.AgentOutcomeActionDone, Gate: domain.GateKind("no_gate_honest"),
			Failure: domain.FailureNone, Usage: agent.Usage{CostMicros: 10},
		}, domain.AgentOutcomeNeedHuman},
		{"failure contradicts done", agent.AgentStepResult{
			Outcome: domain.AgentOutcomeActionDone, Gate: domain.GateNone,
			Failure: domain.FailureSiteChanged, Usage: agent.Usage{CostMicros: 10},
		}, domain.AgentOutcomeNeedHuman},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var events []string
			st := &fakeState{events: &events}
			res := tc.res
			res.ProposedRecipe = &state.CompileRecipe{
				ActionKey: "book", RecipeHash: "rh",
				Steps: []state.RecipeAction{{Kind: "submit", EndpointName: "book_slot"}},
			}
			h := &fakeHarness{events: &events, fn: func(context.Context, agent.AgentStepRequest, agent.ToolProxy) (agent.AgentStepResult, error) {
				return res, nil
			}}
			got, err := newManager(st, h).RunBounded(context.Background(), testLease(), "run-1", time.Minute, testReq(), &fakeProxy{})
			if err != nil {
				t.Fatalf("RunBounded: %v", err)
			}
			if got.Outcome != tc.want {
				t.Fatalf("outcome = %q, want %q", got.Outcome, tc.want)
			}
			if got.ProposedRecipe != nil {
				t.Fatal("recipe survived a non-done outcome")
			}
			if tc.name == "invalid gate becomes gate_unknown and downgrades" && got.Gate != domain.GateUnknown {
				t.Fatalf("gate = %q, want unknown", got.Gate)
			}
		})
	}
}

func TestTimeoutRevokesProxyAndSkipsZeroReconcile(t *testing.T) {
	var events []string
	st := &fakeState{events: &events}
	release := make(chan struct{})
	proxyAfter := make(chan error, 1)
	h := &fakeHarness{events: &events, fn: func(_ context.Context, _ agent.AgentStepRequest, tools agent.ToolProxy) (agent.AgentStepResult, error) {
		<-release // ignore ctx entirely
		_, err := tools.Execute(context.Background(), agent.ToolAction{Kind: agent.ToolNavigate, URL: "https://example.com/"})
		proxyAfter <- err
		return doneResult(), nil
	}}
	proxy := &fakeProxy{result: agent.ToolResult{OK: true, Failure: domain.FailureNone, Gate: domain.GateNone}}

	start := time.Now()
	got, err := newManager(st, h).RunBounded(context.Background(), testLease(), "run-1", 50*time.Millisecond, testReq(), proxy)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("RunBounded took %v, want hard deadline return", elapsed)
	}
	if err == nil {
		t.Fatal("err = nil, want deadline error")
	}
	if got.Outcome != domain.AgentOutcomeTimedOut {
		t.Fatalf("outcome = %q, want timed_out", got.Outcome)
	}
	if len(st.reconciled) != 0 {
		t.Fatalf("reconciled = %+v, want none (unknown usage expires at full reserve)", st.reconciled)
	}
	close(release)
	if err := <-proxyAfter; !errors.Is(err, agent.ErrToolNotAllowed) {
		t.Fatalf("tool call after step end err = %v, want ErrToolNotAllowed (revoked)", err)
	}
	proxy.mu.Lock()
	defer proxy.mu.Unlock()
	if len(proxy.actions) != 0 {
		t.Fatalf("inner proxy saw %d actions after revocation, want 0", len(proxy.actions))
	}
}

func TestHarnessPanicAndErrorFailClosed(t *testing.T) {
	t.Run("panic", func(t *testing.T) {
		var events []string
		st := &fakeState{events: &events}
		h := &fakeHarness{events: &events, fn: func(context.Context, agent.AgentStepRequest, agent.ToolProxy) (agent.AgentStepResult, error) {
			panic("boom")
		}}
		got, err := newManager(st, h).RunBounded(context.Background(), testLease(), "run-1", time.Minute, testReq(), &fakeProxy{})
		if err == nil || got.Outcome != domain.AgentOutcomeUnknown {
			t.Fatalf("got %+v, %v; want unknown + error", got, err)
		}
		if len(st.reconciled) != 0 {
			t.Fatalf("reconciled = %+v, want none after panic", st.reconciled)
		}
	})
	t.Run("error with done claim and usage", func(t *testing.T) {
		var events []string
		st := &fakeState{events: &events}
		h := &fakeHarness{events: &events, fn: func(context.Context, agent.AgentStepRequest, agent.ToolProxy) (agent.AgentStepResult, error) {
			return doneResult(), errors.New("harness died mid-step")
		}}
		got, err := newManager(st, h).RunBounded(context.Background(), testLease(), "run-1", time.Minute, testReq(), &fakeProxy{})
		if err == nil || got.Outcome != domain.AgentOutcomeUnknown {
			t.Fatalf("got %+v, %v; want unknown + error", got, err)
		}
		if len(st.reconciled) != 1 {
			t.Fatalf("reconciled = %+v, want reported usage settled", st.reconciled)
		}
	})
}

func TestGuardedProxyBounds(t *testing.T) {
	inner := &fakeProxy{result: agent.ToolResult{OK: true, Failure: domain.FailureNone, Gate: domain.GateNone}}
	guarded := agent.NewGuardedToolProxy(inner, testReq())
	ctx := context.Background()

	rejected := []struct {
		name   string
		action agent.ToolAction
	}{
		{"eval kind is not nameable", agent.ToolAction{Kind: "eval", Selector: "document.cookie"}},
		{"delete kind is not nameable", agent.ToolAction{Kind: "delete", URL: "https://example.com/reservation/1"}},
		{"DELETE fetch method", agent.ToolAction{Kind: agent.ToolFetch, Method: "DELETE", EndpointName: "delete_reservation", URL: "https://example.com/x"}},
		{"off-allowlist host", agent.ToolAction{Kind: agent.ToolNavigate, URL: "https://evil.example.net/"}},
		{"subdomain is not exact host", agent.ToolAction{Kind: agent.ToolNavigate, URL: "https://sub.example.com/"}},
		{"unarmed secret ref", agent.ToolAction{Kind: agent.ToolInput, Selector: "#pw", SecretRef: "ref:other-account"}},
		{"literal secret is not a ref", agent.ToolAction{Kind: agent.ToolInput, Selector: "#pw", SecretRef: "hunter2"}},
	}
	for _, tc := range rejected {
		if _, err := guarded.Execute(ctx, tc.action); err == nil {
			t.Errorf("%s: Execute = nil error, want rejection", tc.name)
		}
	}
	inner.mu.Lock()
	if len(inner.actions) != 0 {
		t.Fatalf("inner proxy saw %d rejected actions, want 0", len(inner.actions))
	}
	inner.mu.Unlock()

	// Armed secret + exact host pass; step budget caps at MaxSteps.
	ok := agent.ToolAction{Kind: agent.ToolInput, Selector: "#pw", URL: "https://example.com/login", SecretRef: "ref:weverse-main"}
	for i := 0; i < testReq().MaxSteps; i++ {
		if _, err := guarded.Execute(ctx, ok); err != nil {
			t.Fatalf("allowed action %d: %v", i, err)
		}
	}
	if _, err := guarded.Execute(ctx, ok); !errors.Is(err, agent.ErrToolNotAllowed) {
		t.Fatalf("over-budget action err = %v, want ErrToolNotAllowed", err)
	}
}

func TestGuardedProxyGateForcesNotOK(t *testing.T) {
	inner := &fakeProxy{result: agent.ToolResult{OK: true, Failure: domain.FailureNone, Gate: domain.GateOTP}}
	guarded := agent.NewGuardedToolProxy(inner, testReq())
	res, err := guarded.Execute(context.Background(), agent.ToolAction{Kind: agent.ToolClick, Selector: "#submit"})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if res.OK || res.Gate != domain.GateOTP {
		t.Fatalf("res = %+v, want OK=false at OTP gate", res)
	}
}

func TestProposeCompileDown(t *testing.T) {
	var events []string
	st := &fakeState{events: &events}
	h := &fakeHarness{events: &events, fn: func(context.Context, agent.AgentStepRequest, agent.ToolProxy) (agent.AgentStepResult, error) {
		return doneResult(), nil
	}}
	m := newManager(st, h)
	good := state.CompileRecipe{
		ActionKey: "book_target", RecipeHash: "rh",
		Steps: []state.RecipeAction{
			{Kind: "navigate", EndpointName: "benefits_page"},
			{Kind: "submit", EndpointName: "book_slot"},
		},
	}
	id, err := m.ProposeCompileDown(context.Background(), "run-1", 2, good)
	if err != nil || id != "approval-1" {
		t.Fatalf("ProposeCompileDown = %q, %v", id, err)
	}
	if len(st.proposed) != 1 {
		t.Fatalf("proposed = %+v, want 1", st.proposed)
	}
	// The harness-supplied "rh" must be replaced by the canonical
	// hash the store recomputes, or every proposal dies there.
	if want := domain.ComputeRecipeHash(good.ActionKey, good.Steps); st.proposed[0].RecipeHash != want {
		t.Fatalf("proposed hash = %q, want stamped %q", st.proposed[0].RecipeHash, want)
	}

	unsafe := []state.CompileRecipe{
		{ActionKey: "book_target", RecipeHash: "rh", Steps: []state.RecipeAction{{Kind: "submit", EndpointName: "delete_reservation"}}},
		{ActionKey: "book_target", RecipeHash: "rh", Steps: []state.RecipeAction{{Kind: "submit", EndpointName: "checkout_pay"}}},
		// Rev 8 code review N4: a step naming a captcha endpoint
		// never compiles down, whatever the action key.
		{ActionKey: "book_target", RecipeHash: "rh", Steps: []state.RecipeAction{{Kind: "submit", EndpointName: "solve_captcha"}}},
		{ActionKey: "prepare_book", RecipeHash: "rh", Steps: []state.RecipeAction{{Kind: "click", EndpointName: "captcha_challenge"}}},
		{ActionKey: "book_target", RecipeHash: "rh", Steps: nil},
		{ActionKey: "book_target", RecipeHash: "rh", Steps: []state.RecipeAction{{Kind: "eval", EndpointName: "book_slot"}}},
	}
	for i, recipe := range unsafe {
		if _, err := m.ProposeCompileDown(context.Background(), "run-1", 2, recipe); !errors.Is(err, agent.ErrUnsafeRecipe) {
			t.Errorf("unsafe[%d] err = %v, want ErrUnsafeRecipe", i, err)
		}
	}
	if len(st.proposed) != 1 {
		t.Fatalf("proposed = %d, want still 1 (unsafe never forwarded)", len(st.proposed))
	}
}

func TestUnsafeRecipeDroppedFromDoneResult(t *testing.T) {
	res := doneResult()
	res.ProposedRecipe = &state.CompileRecipe{
		ActionKey: "book", RecipeHash: "rh",
		Steps: []state.RecipeAction{{Kind: "submit", EndpointName: "cancel_held"}},
	}
	got := res.Normalize()
	if got.Outcome != domain.AgentOutcomeActionDone {
		t.Fatalf("outcome = %q, want action_done (recipe drop does not undo the step)", got.Outcome)
	}
	if got.ProposedRecipe != nil {
		t.Fatal("unsafe recipe survived Normalize")
	}
	// A safe recipe survives with the canonical hash stamped over
	// whatever the harness supplied (engine proposes it directly).
	res.ProposedRecipe = &state.CompileRecipe{
		ActionKey: "book", RecipeHash: "rh",
		Steps: []state.RecipeAction{{Kind: "submit", EndpointName: "book_slot"}},
	}
	got = res.Normalize()
	if got.ProposedRecipe == nil {
		t.Fatal("safe recipe dropped by Normalize")
	}
	if want := domain.ComputeRecipeHash("book", res.ProposedRecipe.Steps); got.ProposedRecipe.RecipeHash != want {
		t.Fatalf("Normalize hash = %q, want stamped %q", got.ProposedRecipe.RecipeHash, want)
	}
}
