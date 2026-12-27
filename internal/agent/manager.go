package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/state"
)

// reconcileTimeout bounds the post-step budget reconcile, which
// runs on a context detached from the step deadline: a step that
// consumed its whole deadline must still settle its reservation.
const reconcileTimeout = 10 * time.Second

// Manager bounds one agent step end to end: validate, reserve
// budget (coordinator-derived scope/cap/window, R3-9), run the
// harness under a hard deadline behind a GuardedToolProxy,
// normalize the typed outcome fail-closed, and reconcile usage.
//
// The Manager holds no permit and no store handle; destructive
// operations are unreachable from here by construction (O6).
type Manager struct {
	st      state.Client
	harness AgentHarness
	metrics *obs.Metrics
	logger  *slog.Logger
}

// NewManager builds a Manager. Nil metrics/logger are tolerated
// (metrics are no-op on nil; logger falls back to slog.Default).
// Nil st or harness makes RunBounded fail closed.
func NewManager(st state.Client, harness AgentHarness, metrics *obs.Metrics, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	return &Manager{st: st, harness: harness, metrics: metrics, logger: logger}
}

// Configured reports whether RunBounded can actually run a
// harness: both the state client (budget reserve/reconcile) and
// the harness must be present. Production assembly wires a nil
// harness today (Rev 8 §5/§8), so callers that would journal an
// agent attempt — the captcha episode runner — must require
// Configured() before recording intent; otherwise every gated run
// would journal a phantom attempt that never invoked a harness.
// A nil Manager is not configured.
func (m *Manager) Configured() bool {
	return m != nil && m.st != nil && m.harness != nil
}

// RunBounded executes one agent step under lease for runID.
//
// Ordering guarantees:
//
//  1. The request is validated before any budget is reserved, so
//     a malformed step burns nothing.
//  2. ReserveBudget runs before the harness. If it fails —
//     budget exhausted, policy missing, or partitioned (reserve
//     fails closed while partitioned, §1.3) — the harness is
//     never invoked and the outcome is AgentOutcomeUnknown
//     (human), with the reserve error wrapped.
//  3. The harness runs under context.WithTimeout(stepTimeout)
//     behind a GuardedToolProxy armed from req. RunBounded
//     returns at the deadline even if the harness ignores ctx;
//     the proxy is revoked on return so a lingering harness
//     goroutine cannot drive tools past the step.
//  4. The result is Normalize()d: unknown enums, any gate, or a
//     contradictory failure all fail closed to a human outcome.
//  5. Reported usage is reconciled on a detached context. If
//     usage is unknown (timeout, panic, or harness error with no
//     usage reported) the reservation is deliberately NOT
//     reconciled at zero: it expires at full reserved cost
//     (expired_assumed_full), so unknown spend is never free.
//
// A reconcile failure is returned joined with any harness error,
// wrapped in ErrReconcileBudget so it stays distinguishable from
// a deadline-only harness error, with the normalized result
// still populated; it must not be read as "the step did not
// happen" — the outcome fields say what happened, the error says
// accounting needs attention.
func (m *Manager) RunBounded(ctx context.Context, lease state.LeaseGrant, runID string, stepTimeout time.Duration, req AgentStepRequest, tools ToolProxy) (AgentStepResult, error) {
	unknown := AgentStepResult{
		Outcome: domain.AgentOutcomeUnknown,
		Gate:    domain.GateNone,
		Failure: domain.FailureUnknown,
	}
	if m.st == nil || m.harness == nil {
		return unknown, fmt.Errorf("%w: manager not configured", ErrInvalidRequest)
	}
	if lease.LeaseID == "" || runID == "" {
		return unknown, fmt.Errorf("%w: lease and runID required", ErrInvalidRequest)
	}
	if stepTimeout <= 0 {
		return unknown, fmt.Errorf("%w: stepTimeout must be positive", ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return unknown, err
	}
	if req.RunID != runID {
		return unknown, fmt.Errorf("%w: req.RunID %q != runID %q", ErrInvalidRequest, req.RunID, runID)
	}

	// Budget reserve BEFORE the harness, with no caller-supplied
	// scope/cap/window: the coordinator derives all three from
	// the run's provider and the active policy (R3-9).
	reservation, err := m.st.ReserveBudget(ctx, lease.LeaseID, lease.Generation, runID)
	if err != nil {
		m.logger.Warn("agent budget reserve failed; harness not invoked",
			"run_id", runID, "provider", req.Provider, "error", err)
		return unknown, fmt.Errorf("agent: reserve budget: %w", err)
	}

	guarded := NewGuardedToolProxy(tools, req)
	defer guarded.Close()

	stepCtx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()

	type harnessReturn struct {
		res AgentStepResult
		err error
	}
	done := make(chan harnessReturn, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				done <- harnessReturn{res: unknown, err: fmt.Errorf("agent: harness panic: %v", p)}
			}
		}()
		res, err := m.harness.Execute(stepCtx, req, guarded)
		done <- harnessReturn{res: res, err: err}
	}()

	var result AgentStepResult
	var harnessErr error
	usageKnown := false
	select {
	case ret := <-done:
		result, harnessErr = ret.res.Normalize(), ret.err
		// A harness that returns normally (any outcome) knows its
		// usage, even if zero — the coordinator floor applies.
		// A harness error with reported usage also settles; with
		// no usage, spend is unknown and must not settle at zero.
		usageKnown = harnessErr == nil || result.Usage.reported()
		if harnessErr != nil && result.Outcome == domain.AgentOutcomeActionDone {
			// Error plus a done claim is contradictory; fail closed.
			result.Outcome = domain.AgentOutcomeUnknown
			result.ProposedRecipe = nil
			if result.Failure == domain.FailureNone {
				result.Failure = domain.FailureUnknown
			}
		}
	case <-stepCtx.Done():
		// Hard deadline (or caller cancellation). The harness
		// goroutine may linger; guarded.Close() on return revokes
		// its tools. Usage is unknown: no zero reconcile.
		result = AgentStepResult{
			Outcome: domain.AgentOutcomeTimedOut,
			Gate:    domain.GateNone,
			Failure: domain.FailureDeadlineExceeded,
		}
		harnessErr = fmt.Errorf("agent: step deadline: %w", stepCtx.Err())
	}
	guarded.Close()

	var reconcileErr error
	if usageKnown {
		rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), reconcileTimeout)
		reconcileErr = m.st.ReconcileBudget(rctx, lease.LeaseID, lease.Generation, reservation.EntryID, result.Usage.input())
		rcancel()
		if reconcileErr != nil {
			reconcileErr = fmt.Errorf("%w: %w", ErrReconcileBudget, reconcileErr)
			m.logger.Warn("agent budget reconcile failed",
				"run_id", runID, "entry_id", reservation.EntryID, "error", reconcileErr)
		} else {
			m.metrics.AddAgentCostMicros(req.Provider, result.Usage.CostMicros)
		}
	} else {
		m.logger.Warn("agent usage unknown; reservation left to expire at full reserved cost",
			"run_id", runID, "entry_id", reservation.EntryID, "outcome", result.Outcome.String())
	}

	m.logger.Info("agent step finished",
		"run_id", runID, "provider", req.Provider,
		"outcome", result.Outcome.String(), "gate", result.Gate.String(),
		"failure", result.Failure.String(),
		"cost_micros", result.Usage.CostMicros,
		"recipe_proposed", result.ProposedRecipe != nil)
	return result, errors.Join(harnessErr, reconcileErr)
}

// ProposeCompileDown forwards a successful step's recipe to the
// coordinator for store-verified, owner-approved compile-down
// (R3-9, R4-9). It is propose-only: approval and commit are
// owner operations the agent tier cannot reach. The coordinator
// verifies the run booked, the step ran at agent tier, the recipe
// hash, and derives the cache binding + carried gates from DB
// facts; the local ValidateProposedRecipe check only keeps an
// obviously unsafe recipe from leaving the executor.
//
// Best-effort by design (§1.3): partitioned, the state client
// skips the proposal; callers must not block a booked run on it.
func (m *Manager) ProposeCompileDown(ctx context.Context, runID string, stepSeq int, recipe state.CompileRecipe) (string, error) {
	if m.st == nil {
		return "", fmt.Errorf("%w: manager not configured", ErrInvalidRequest)
	}
	if runID == "" || stepSeq < 0 {
		return "", fmt.Errorf("%w: runID and non-negative stepSeq required", ErrInvalidRequest)
	}
	if err := ValidateProposedRecipe(recipe); err != nil {
		return "", err
	}
	// Never trust a harness-supplied hash: stamp the canonical one
	// the store recomputes (domain.ComputeRecipeHash).
	recipe.RecipeHash = domain.ComputeRecipeHash(recipe.ActionKey, recipe.Steps)
	approvalID, err := m.st.ProposeCompileDown(ctx, runID, stepSeq, recipe.ActionKey, recipe)
	if err != nil {
		return "", fmt.Errorf("agent: propose compile-down: %w", err)
	}
	m.logger.Info("compile-down proposed",
		"run_id", runID, "step_seq", stepSeq,
		"action_key", recipe.ActionKey, "approval_id", approvalID)
	return approvalID, nil
}
