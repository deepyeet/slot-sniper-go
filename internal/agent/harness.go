// Package agent is the bounded agent-step seam (PLAN.md Rev 7,
// T3.3; B1, B12, B14, R3-9).
//
// Safety shape, by construction:
//
//   - Typed outcomes only. The harness returns domain.AgentOutcome /
//     domain.GateKind / domain.FailureKind enums. There is no prose
//     field anywhere in the request or result, and nothing in this
//     package parses free text to decide a gate: an unrecognized
//     enum value normalizes to its fail-closed sentinel
//     (AgentOutcomeUnknown / GateUnknown / FailureUnknown), and any
//     gate other than GateNone downgrades ActionDone to NeedHuman.
//   - No permit, ever. ToolProxy has no permit parameter, no
//     destructive action kind, and no EvalStructured escape hatch
//     (O6). The execnode adapter (T5.3a) backs it with a dedicated
//     agentGate PolicyGate that never has BindSingleUsePermit
//     called on it; GuardedToolProxy here additionally rejects
//     destructive methods before the inner proxy is reached, so the
//     agent tier cannot even name a delete.
//   - Budget before brains. Manager.RunBounded reserves budget via
//     state.Client (coordinator derives scope/cap/window from the
//     run's provider + active policy, R3-9) before the harness is
//     invoked; a failed reserve — including partitioned — means
//     the harness never runs.
//   - Compile-down is propose-only. A successful step may carry a
//     ProposedRecipe; Manager.ProposeCompileDown forwards it to
//     the coordinator, which store-verifies eligibility and holds
//     it for owner approval. Nothing here can approve or commit a
//     recipe.
//
// Imports are domain/state/obs only (archtest allowlist); the store
// is never touched directly.
package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync/atomic"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

// Tool action kinds. This is the complete set the agent tier may
// name: there is deliberately no "eval", no "delete", and no
// free-form script kind (O6).
const (
	ToolNavigate = "navigate"
	ToolClick    = "click"
	ToolInput    = "input"
	ToolFetch    = "fetch"
)

// MaxToolStepsCap bounds AgentStepRequest.MaxSteps regardless of
// what a caller asks for; the per-request bound is enforced by
// GuardedToolProxy, this cap keeps a buggy caller from arming an
// effectively unbounded loop.
const MaxToolStepsCap = 64

// MaxRecipeSteps bounds a proposed compile-down recipe.
const MaxRecipeSteps = 64

var (
	// ErrInvalidRequest: the step request or tool action is
	// malformed or names something outside the typed vocabulary.
	ErrInvalidRequest = errors.New("agent: invalid request")
	// ErrToolNotAllowed: the action is well-formed but outside the
	// bounds armed for this step (domain, secret ref, method,
	// step budget, or a revoked proxy).
	ErrToolNotAllowed = errors.New("agent: tool action not allowed")
	// ErrUnsafeRecipe: a proposed compile-down recipe names a
	// destructive/payment/captcha endpoint, an unknown step kind,
	// or is empty. The coordinator re-checks all of this
	// store-side; rejecting here keeps an unsafe proposal from
	// ever leaving the executor.
	ErrUnsafeRecipe = errors.New("agent: unsafe compile recipe")
	// ErrReconcileBudget marks a RunBounded budget-reconcile
	// failure, distinguishably from a harness error or the step
	// deadline (Rev 8 code review B1): budget accounting is
	// unproven, so callers must fail closed even when the
	// reconcile cause itself wraps context.DeadlineExceeded or
	// the error is joined with a deadline harness error.
	ErrReconcileBudget = errors.New("agent: reconcile budget")
)

// ToolAction is one bounded tool call from the harness. SecretRef
// is an opaque reference only — the resolved secret never enters
// this package (B13). There is no permit field: the agent tier
// cannot carry one (O6).
type ToolAction struct {
	Kind         string // ToolNavigate | ToolClick | ToolInput | ToolFetch
	URL          string
	Method       string // fetch only; GET or POST (never DELETE)
	Selector     string // click/input only
	EndpointName string // fetch only; named endpoint, gate-checked downstream
	SecretRef    domain.SecretRef
}

// Validate reports whether the action is inside the typed
// vocabulary. It does not check per-request bounds (domain/secret
// allowlists); GuardedToolProxy does that.
func (a ToolAction) Validate() error {
	switch a.Kind {
	case ToolNavigate:
		if a.URL == "" {
			return fmt.Errorf("%w: navigate requires URL", ErrInvalidRequest)
		}
	case ToolClick, ToolInput:
		if a.Selector == "" {
			return fmt.Errorf("%w: %s requires Selector", ErrInvalidRequest, a.Kind)
		}
	case ToolFetch:
		if a.EndpointName == "" {
			return fmt.Errorf("%w: fetch requires EndpointName", ErrInvalidRequest)
		}
		switch strings.ToUpper(a.Method) {
		case "", "GET", "POST":
		default:
			// DELETE/PUT/PATCH/... are destructive-shaped; the
			// agent gate holds no permit, so they are not
			// nameable here at all.
			return fmt.Errorf("%w: fetch method %q", ErrToolNotAllowed, a.Method)
		}
	default:
		return fmt.Errorf("%w: unknown tool kind %q", ErrInvalidRequest, a.Kind)
	}
	if a.SecretRef != "" {
		if err := a.SecretRef.Validate(); err != nil {
			return fmt.Errorf("%w: secret ref: %v", ErrInvalidRequest, err)
		}
	}
	if a.URL != "" {
		u, err := url.Parse(a.URL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return fmt.Errorf("%w: URL %q", ErrInvalidRequest, a.URL)
		}
	}
	return nil
}

// ToolResult is the typed outcome of one tool call. SnippetHash is
// a hash of observed content for fingerprinting, never the content
// itself.
type ToolResult struct {
	OK          bool
	HTTPStatus  int
	Failure     domain.FailureKind
	Gate        domain.GateKind
	SnippetHash string
}

// Normalize fails closed: invalid enum values become their unknown
// sentinels, and any gate other than GateNone forces OK=false. A
// gate is a typed fact, never something prose can talk past.
func (r ToolResult) Normalize() ToolResult {
	if r.Failure.Validate() != nil {
		r.Failure = domain.FailureUnknown
	}
	if r.Gate.Validate() != nil {
		r.Gate = domain.GateUnknown
	}
	if r.Gate != domain.GateNone {
		r.OK = false
	}
	return r
}

// ToolProxy executes bounded tool actions for the harness. The
// production implementation is the execnode adapter over a
// dedicated agentGate (T5.3a) with no permit ever bound and no
// EvalStructured exposure (O6).
type ToolProxy interface {
	Execute(ctx context.Context, action ToolAction) (ToolResult, error)
}

// AgentStepRequest is one bounded agent step. GoalCode is a typed
// code from the caller's vocabulary (e.g. "book_target_slot"),
// never a prose prompt assembled from page content; the harness
// implementation owns prompt construction from these typed fields.
type AgentStepRequest struct {
	RunID          string
	WatchID        string
	Provider       string
	AllowedDomains []string
	SecretRefNames []domain.SecretRef
	GoalCode       string
	StateSnapshot  domain.StateSnapshot
	MaxSteps       int
}

// Validate checks the request is well-formed and inside hard caps
// before any budget is reserved.
func (r AgentStepRequest) Validate() error {
	if r.RunID == "" || r.WatchID == "" || r.Provider == "" {
		return fmt.Errorf("%w: RunID, WatchID and Provider required", ErrInvalidRequest)
	}
	if !validCode(r.GoalCode) {
		return fmt.Errorf("%w: GoalCode %q is not a typed code", ErrInvalidRequest, r.GoalCode)
	}
	if r.MaxSteps <= 0 || r.MaxSteps > MaxToolStepsCap {
		return fmt.Errorf("%w: MaxSteps %d outside 1..%d", ErrInvalidRequest, r.MaxSteps, MaxToolStepsCap)
	}
	for _, d := range r.AllowedDomains {
		if !validDomain(d) {
			return fmt.Errorf("%w: allowed domain %q", ErrInvalidRequest, d)
		}
	}
	for _, ref := range r.SecretRefNames {
		if err := ref.Validate(); err != nil {
			return fmt.Errorf("%w: secret ref: %v", ErrInvalidRequest, err)
		}
	}
	return nil
}

// validCode reports whether s is a typed code: lowercase
// alphanumerics plus '.', '_' and '-', bounded length, no spaces —
// prose cannot be smuggled in as a goal.
func validCode(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case i > 0 && (c == '.' || c == '_' || c == '-'):
		default:
			return false
		}
	}
	return true
}

// validDomain reports whether s is a bare hostname (no scheme, no
// port, no path, no wildcard). Wildcards are rejected: the agent
// tier gets exact hosts only.
func validDomain(s string) bool {
	if s == "" || len(s) > 253 || strings.ContainsAny(s, "*/:@ ") {
		return false
	}
	if ip := net.ParseIP(s); ip != nil {
		return true
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// Usage is harness-reported spend for one step, reconciled against
// the budget reservation. The coordinator applies its own cost
// floor, so under-reporting cannot make a step free (R3-9).
type Usage struct {
	InputTokens  int64
	OutputTokens int64
	CostMicros   int64
}

func (u Usage) input() state.AgentUsageInput {
	return state.AgentUsageInput{
		InputTokens:  max(u.InputTokens, 0),
		OutputTokens: max(u.OutputTokens, 0),
		CostMicros:   max(u.CostMicros, 0),
	}
}

func (u Usage) reported() bool {
	return u.InputTokens > 0 || u.OutputTokens > 0 || u.CostMicros > 0
}

// AgentStepResult is the typed outcome of one agent step. There is
// no prose explanation field: the engine's tier ladder switches on
// Outcome/Gate/Failure only.
type AgentStepResult struct {
	Outcome        domain.AgentOutcome
	Gate           domain.GateKind
	Failure        domain.FailureKind
	ProposedRecipe *state.CompileRecipe
	Usage          Usage
}

// Normalize fails closed on every axis:
//
//   - invalid Outcome/Gate/Failure -> unknown sentinels;
//   - any Gate != GateNone downgrades ActionDone to NeedHuman
//     (a captcha/OTP/payment/consent gate is a human boundary no
//     matter what the harness claims);
//   - any Failure != FailureNone downgrades ActionDone to
//     NeedHuman (a done-with-failure claim is contradictory);
//   - ProposedRecipe survives only on ActionDone and only if it
//     passes ValidateProposedRecipe — compile-down is proposed
//     from verified success, never from a blocked step.
func (r AgentStepResult) Normalize() AgentStepResult {
	if r.Outcome.Validate() != nil {
		r.Outcome = domain.AgentOutcomeUnknown
	}
	if r.Gate.Validate() != nil {
		r.Gate = domain.GateUnknown
	}
	if r.Failure.Validate() != nil {
		r.Failure = domain.FailureUnknown
	}
	if r.Outcome == domain.AgentOutcomeActionDone &&
		(r.Gate != domain.GateNone || r.Failure != domain.FailureNone) {
		r.Outcome = domain.AgentOutcomeNeedHuman
	}
	if r.Outcome != domain.AgentOutcomeActionDone {
		r.ProposedRecipe = nil
	} else if r.ProposedRecipe != nil {
		if err := ValidateProposedRecipe(*r.ProposedRecipe); err != nil {
			r.ProposedRecipe = nil
		} else {
			// Stamp the canonical hash ourselves: the harness is
			// untrusted-input-facing and need not know the formula,
			// and the engine proposes this recipe directly.
			recipe := *r.ProposedRecipe
			recipe.RecipeHash = domain.ComputeRecipeHash(recipe.ActionKey, recipe.Steps)
			r.ProposedRecipe = &recipe
		}
	}
	r.Usage = Usage{
		InputTokens:  max(r.Usage.InputTokens, 0),
		OutputTokens: max(r.Usage.OutputTokens, 0),
		CostMicros:   max(r.Usage.CostMicros, 0),
	}
	return r
}

// AgentHarness runs one bounded agent step against a ToolProxy.
// Implementations are untrusted-input-facing: page content they
// observe must never widen the bounds Manager armed (domains,
// secret refs, step count, deadline), which GuardedToolProxy and
// the step ctx enforce mechanically.
type AgentHarness interface {
	Execute(ctx context.Context, req AgentStepRequest, tools ToolProxy) (AgentStepResult, error)
}

// ValidateProposedRecipe is the executor-side mirror of the
// coordinator's store-side recipe check: non-empty bounded steps,
// known kinds only, every step naming a non-destructive,
// non-payment endpoint. RecipeHash is not checked: Normalize and
// Manager.ProposeCompileDown stamp domain.ComputeRecipeHash, and
// the coordinator recomputes it and verifies run eligibility.
func ValidateProposedRecipe(recipe state.CompileRecipe) error {
	if !validCode(recipe.ActionKey) {
		return fmt.Errorf("%w: action_key %q", ErrUnsafeRecipe, recipe.ActionKey)
	}
	if len(recipe.Steps) == 0 || len(recipe.Steps) > MaxRecipeSteps {
		return fmt.Errorf("%w: %d steps", ErrUnsafeRecipe, len(recipe.Steps))
	}
	for _, step := range recipe.Steps {
		switch step.Kind {
		case "navigate", "click", "input", "submit":
		default:
			return fmt.Errorf("%w: unknown step kind %q", ErrUnsafeRecipe, step.Kind)
		}
		if step.EndpointName == "" || unsafeEndpointName(step.EndpointName) {
			return fmt.Errorf("%w: destructive/payment/captcha or unnamed endpoint %q", ErrUnsafeRecipe, step.EndpointName)
		}
	}
	return nil
}

// unsafeEndpointName mirrors the store's token filter: exact token
// match on non-alphanumeric boundaries, so "payload" does not
// match "pay" but "delete_reservation" matches "delete" and
// "solve_captcha" matches "captcha" (a session-bound solve must
// never compile down, Rev 8 code review N4).
func unsafeEndpointName(name string) bool {
	tokens := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	for _, tok := range tokens {
		switch tok {
		case "delete", "cancel", "destroy", "payment", "pay", "checkout", "refund", "captcha":
			return true
		}
	}
	return false
}

// GuardedToolProxy wraps an inner ToolProxy with the per-request
// bounds from an AgentStepRequest: exact-host domain allowlist,
// secret-ref allowlist, and a hard tool-call count. Manager arms
// one per RunBounded and revokes it (Close) when the step ends —
// including on timeout — so a harness goroutine that outlives its
// deadline cannot keep driving the browser.
type GuardedToolProxy struct {
	inner   ToolProxy
	domains map[string]struct{}
	secrets map[domain.SecretRef]struct{}
	max     int64
	used    atomic.Int64
	closed  atomic.Bool
}

// NewGuardedToolProxy arms bounds from req. A nil inner proxy is
// replaced with one that always errors, so the harness still gets
// typed failures instead of a nil dereference.
func NewGuardedToolProxy(inner ToolProxy, req AgentStepRequest) *GuardedToolProxy {
	if inner == nil {
		inner = unavailableProxy{}
	}
	g := &GuardedToolProxy{
		inner:   inner,
		domains: make(map[string]struct{}, len(req.AllowedDomains)),
		secrets: make(map[domain.SecretRef]struct{}, len(req.SecretRefNames)),
		max:     int64(req.MaxSteps),
	}
	for _, d := range req.AllowedDomains {
		g.domains[strings.ToLower(d)] = struct{}{}
	}
	for _, ref := range req.SecretRefNames {
		g.secrets[ref] = struct{}{}
	}
	return g
}

// Close revokes the proxy: every subsequent Execute fails closed.
// Idempotent and safe for concurrent use.
func (g *GuardedToolProxy) Close() { g.closed.Store(true) }

// Execute validates the action against the armed bounds, then
// delegates. Bounds failures never reach the inner proxy.
func (g *GuardedToolProxy) Execute(ctx context.Context, action ToolAction) (ToolResult, error) {
	if g.closed.Load() {
		return ToolResult{Failure: domain.FailurePolicyBlocked, Gate: domain.GateNone},
			fmt.Errorf("%w: proxy revoked (step ended)", ErrToolNotAllowed)
	}
	if err := action.Validate(); err != nil {
		return ToolResult{Failure: domain.FailurePolicyBlocked, Gate: domain.GateNone}, err
	}
	if action.URL != "" {
		u, _ := url.Parse(action.URL) // Validate already parsed it
		host := strings.ToLower(u.Hostname())
		if _, ok := g.domains[host]; !ok {
			return ToolResult{Failure: domain.FailurePolicyBlocked, Gate: domain.GateNone},
				fmt.Errorf("%w: host %q not in allowed domains", ErrToolNotAllowed, host)
		}
	}
	if action.SecretRef != "" {
		if _, ok := g.secrets[action.SecretRef]; !ok {
			return ToolResult{Failure: domain.FailurePolicyBlocked, Gate: domain.GateNone},
				fmt.Errorf("%w: secret ref %q not armed for this step", ErrToolNotAllowed, action.SecretRef)
		}
	}
	if g.used.Add(1) > g.max {
		return ToolResult{Failure: domain.FailureBudgetExceeded, Gate: domain.GateNone},
			fmt.Errorf("%w: tool step budget %d exhausted", ErrToolNotAllowed, g.max)
	}
	res, err := g.inner.Execute(ctx, action)
	return res.Normalize(), err
}

type unavailableProxy struct{}

func (unavailableProxy) Execute(context.Context, ToolAction) (ToolResult, error) {
	return ToolResult{Failure: domain.FailureUnknown, Gate: domain.GateNone},
		fmt.Errorf("%w: no tool proxy configured", ErrToolNotAllowed)
}
