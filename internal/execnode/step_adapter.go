package execnode

import (
	"context"
	"errors"
	"fmt"

	"slot-sniper/internal/agent"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
	"slot-sniper/internal/engine"
	"slot-sniper/internal/provider"
	"slot-sniper/internal/state"
)

// stepAdapter bridges provider.Provider + the deterministic gate
// to engine.StepExecutor (PLAN T5.3a, R3-7).
//
// Two-gate rule: this adapter holds ONLY the deterministic gate.
// A consumed delete permit is bound on that gate for exactly the
// duration of the delete step (defer ClearPermit) and never
// exists on the agent gate, whose BindSingleUsePermit refuses
// structurally. A permit presented for any non-delete step, or
// a delete step without one, fails closed with no dispatch.
type stepAdapter struct {
	prov   provider.Provider
	gate   *driver.PolicyGate // deterministic gate; may be nil only if provider self-gates and no delete runs
	target provider.WatchTarget
}

var _ engine.StepExecutor = (*stepAdapter)(nil)

// NewStepExecutor builds the engine.StepExecutor for one watch.
// Exported for tests and cli wiring; Node builds one per saga.
func NewStepExecutor(prov provider.Provider, deterministicGate *driver.PolicyGate, watch state.WatchRecord) engine.StepExecutor {
	return &stepAdapter{
		prov: prov, gate: deterministicGate,
		target: provider.WatchTarget{
			WatchID: watch.Spec.WatchID, AccountID: watch.Spec.AccountID,
			TargetKey: watch.Spec.TargetKey, FloorAt: watch.Spec.FloorAt,
			SecretRef: watch.Spec.SecretRef,
		},
	}
}

func blockedOutcome() engine.StepOutcome {
	return engine.StepOutcome{OK: false, Failure: domain.FailurePolicyBlocked, Gate: domain.GateNone}
}

func (a *stepAdapter) Snapshot(ctx context.Context) (domain.StateSnapshot, error) {
	if a.prov == nil {
		return domain.StateSnapshot{}, errors.New("execnode: nil provider")
	}
	return a.prov.Snapshot(ctx, a.target)
}

func (a *stepAdapter) VerifyReadBack(ctx context.Context, watchID, targetSlotID string) (state.VerifyResult, domain.FailureKind, error) {
	if a.prov == nil {
		return state.VerifyResult{}, domain.FailureUnknown, errors.New("execnode: nil provider")
	}
	if watchID != "" && watchID != a.target.WatchID {
		return state.VerifyResult{}, domain.FailurePolicyBlocked,
			fmt.Errorf("execnode: verify watch %s does not match adapter watch %s", watchID, a.target.WatchID)
	}
	evidence, failure, err := a.prov.VerifyReadBack(ctx, a.target, targetSlotID)
	if failure.Validate() != nil {
		failure = domain.FailureUnknown
	}
	return state.VerifyResult{
		Verified: evidence.Verified, HeldID: evidence.HeldID,
		ObservedSlotID: evidence.ObservedSlotID, VerifiedAt: evidence.VerifiedAt,
		EvidenceHash: evidence.EvidenceHash,
	}, failure, err
}

// RunDeterministic dispatches one canonical step. Permit binding
// happens here, only for engine.StepDeleteHeld, and is cleared
// on return even when the provider also binds (its
// ErrPermitAlreadyBound path leaves clearing to us).
func (a *stepAdapter) RunDeterministic(ctx context.Context, step engine.StepSpec, permit *domain.ConsumedPermit) (engine.StepOutcome, error) {
	if a.prov == nil {
		return blockedOutcome(), errors.New("execnode: nil provider")
	}
	isDelete := step.Key == engine.StepDeleteHeld
	if isDelete {
		if permit == nil || permit.Validate() != nil {
			return blockedOutcome(), nil
		}
		if step.Params.HeldID != "" && step.Params.HeldID != permit.HeldID {
			return blockedOutcome(), nil
		}
		if a.gate != nil {
			if _, err := a.gate.BindSingleUsePermit(*permit); err != nil &&
				!errors.Is(err, driver.ErrPermitAlreadyBound) {
				// Includes ErrPermitBindingRefused: an agent gate
				// wired here by mistake can never dispatch a delete.
				return blockedOutcome(), nil
			}
			defer a.gate.ClearPermit()
		}
	} else if permit != nil {
		// A permit outside the delete step is a wiring bug; never
		// carry it into a non-destructive dispatch.
		return blockedOutcome(), nil
	}
	params := step.Params
	if params.EndpointName == "" {
		params.EndpointName = step.Key
	}
	result, err := a.prov.ExecuteStep(ctx, a.target, step.Key, params, permit)
	result = result.Normalize()
	return engine.StepOutcome{
		OK: result.OK, Failure: result.Failure, Gate: result.Gate,
		PostFingerprint: result.PostFingerprint, Ambiguous: result.Ambiguous,
	}, err
}

// RunCached replays a bound compile-down recipe. Replay is
// deterministic-tier only and permit-free: a recipe naming a
// destructive or payment-shaped step fails closed before any
// dispatch (the coordinator re-checks at propose/approve time;
// this is the executor-side backstop). Supported recipe steps
// map onto provider steps by endpoint name; unknown kinds fail
// closed rather than being skipped.
func (a *stepAdapter) RunCached(ctx context.Context, step engine.StepSpec, entry state.CacheEntry) (engine.StepOutcome, error) {
	if a.prov == nil {
		return blockedOutcome(), errors.New("execnode: nil provider")
	}
	// Executor-side binding (review-t53 M2): the cache entry must
	// name this provider, this account, and this exact step.
	// Empty fields are unbound, not wildcards.
	if entry.Provider != a.prov.Name() || entry.AccountID != a.target.AccountID ||
		entry.ActionKey != step.Key || entry.Recipe.ActionKey != step.Key {
		return blockedOutcome(), nil
	}
	if err := agent.ValidateProposedRecipe(entry.Recipe); err != nil {
		return blockedOutcome(), nil
	}
	// The cached recipe was compiled from a successful agent run
	// of this same step; replaying it deterministically means
	// running the canonical provider step it compiled down from,
	// with no permit and no agent gate involvement.
	return a.RunDeterministic(ctx, step, nil)
}
