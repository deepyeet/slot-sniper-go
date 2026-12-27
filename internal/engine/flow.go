package engine

// Flow execution (G4b, §4.7; reviewer F-G).
// Hard live block: hypothesis states never dispatch live under
// any flag combination except explicit supervised-hypothesis
// (default off, owner-present capture only). PreHoldCheck runs
// before the first once dispatch. Per-run executed_once latch:
// post-once ambiguity is ErrPostOnceUncertain, never re-dispatch.

import (
	"context"
	"errors"
	"fmt"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/flow"
	"slot-sniper/internal/state"
)

var (
	ErrHypothesisLiveBlocked = errors.New("engine: hypothesis_live_blocked")
	ErrPostOnceUncertain     = errors.New("engine: post_once_uncertain")
	ErrPreHoldCheck          = errors.New("engine: pre_hold_check_failed")
	ErrFlowDrift             = errors.New("engine: flow_state_drift")
)

// FlowExecutor is the provider/fakesite seam.
type FlowExecutor interface {
	Observe(ctx context.Context, stateID string) (flow.ObservedSurface, error)
	Dispatch(ctx context.Context, st flow.FlowState) error
}

// PreHoldInputs carries the four PreHoldCheck parts (F-G):
// (a) gate capabilities feasible, (b) challenge headroom,
// (c) identity JSON valid, (d) hypothesis-live guard inputs.
type PreHoldInputs struct {
	GateFeasible     map[domain.GateType]bool
	RemainingHour    int64
	RemainingDay     int64
	InBackoff        bool
	StandDown        bool
	IdentityJSON     []byte
	ValidateIdentity func([]byte) error
}

func (in PreHoldInputs) check() error {
	for _, gt := range []domain.GateType{domain.GateTypeSiteChallenge, domain.GateTypeMailboxCheck} {
		if !in.GateFeasible[gt] {
			return fmt.Errorf("%w: gate %s not feasible", ErrPreHoldCheck, gt)
		}
	}
	if in.StandDown || in.InBackoff || in.RemainingHour < 1 || in.RemainingDay < 1 {
		return fmt.Errorf("%w: challenge headroom stand_down=%v backoff=%v hour=%d day=%d",
			ErrPreHoldCheck, in.StandDown, in.InBackoff, in.RemainingHour, in.RemainingDay)
	}
	if in.ValidateIdentity == nil || in.ValidateIdentity(in.IdentityJSON) != nil {
		return fmt.Errorf("%w: identity JSON invalid", ErrPreHoldCheck)
	}
	return nil
}

type FlowOptions struct {
	Live                 bool // false = fakesite
	SupervisedHypothesis bool // default off; owner-present only
	PreHold              PreHoldInputs
	GateHandler          func(ctx context.Context, st flow.FlowState) error
	MaxSteps             int
}

type FlowResult struct {
	Visited       []string
	ExecutedOnce  []string
	TerminalState string
}

// ExecuteFlow walks the graph from Entry. Gate states go through
// GateHandler (coordinator rendezvous in production wiring;
// fakesite stub in tests). Any matcher non-match is typed drift.
func ExecuteFlow(ctx context.Context, g flow.FlowGraph, exec FlowExecutor, opts FlowOptions) (FlowResult, error) {
	if err := g.Validate(); err != nil {
		return FlowResult{}, err
	}
	if exec == nil {
		return FlowResult{}, fmt.Errorf("%w: nil executor", ErrInvalidSaga)
	}
	maxSteps := opts.MaxSteps
	if maxSteps <= 0 {
		maxSteps = 64
	}
	var res FlowResult
	executedOnce := map[string]bool{}
	preHoldDone := false
	current := g.Entry
	for step := 0; step < maxSteps; step++ {
		st, ok := g.State(current)
		if !ok {
			return res, fmt.Errorf("%w: unknown state %s", ErrFlowDrift, current)
		}
		// Hypothesis-live guard before any observation dispatch
		// that could touch the live site.
		if opts.Live && !opts.SupervisedHypothesis && !st.Level.LiveAllowed(st.Kind) {
			return res, fmt.Errorf("%w: state %s level %s kind %s", ErrHypothesisLiveBlocked, st.ID, st.Level, st.Kind)
		}
		obs, err := exec.Observe(ctx, st.ID)
		if err != nil {
			if len(res.ExecutedOnce) > 0 {
				return res, fmt.Errorf("%w: observe after once: %v", ErrPostOnceUncertain, err)
			}
			return res, err
		}
		verdict := flow.MatchSurface(g, st.ID, obs, nil)
		if verdict.Kind == flow.MatchGate && st.Kind != flow.StateGate {
			return res, fmt.Errorf("%w: gate marker at %s", ErrFlowDrift, st.ID)
		}
		if st.Kind != flow.StateGate && verdict.StateID != st.ID {
			if len(res.ExecutedOnce) > 0 {
				return res, fmt.Errorf("%w: drift after once at %s", ErrPostOnceUncertain, st.ID)
			}
			return res, fmt.Errorf("%w: state %s verdict %s matched %s", ErrFlowDrift, st.ID, verdict.Kind, verdict.StateID)
		}
		res.Visited = append(res.Visited, st.ID)
		if st.Kind == flow.StateTerminal {
			res.TerminalState = st.ID
			return res, nil
		}
		if st.Kind == flow.StateGate {
			if opts.GateHandler == nil {
				return res, fmt.Errorf("%w: no gate handler for %s", ErrPreHoldCheck, st.ID)
			}
			if err := opts.GateHandler(ctx, st); err != nil {
				if len(res.ExecutedOnce) > 0 {
					return res, fmt.Errorf("%w: gate after once: %v", ErrPostOnceUncertain, err)
				}
				return res, err
			}
		} else if st.ActionID != "" {
			if st.Kind == flow.StateOnce {
				if executedOnce[st.ID] {
					return res, fmt.Errorf("%w: once state %s re-entered", ErrPostOnceUncertain, st.ID)
				}
				if !preHoldDone {
					if err := opts.PreHold.check(); err != nil {
						return res, err
					}
					preHoldDone = true
				}
				executedOnce[st.ID] = true
				res.ExecutedOnce = append(res.ExecutedOnce, st.ID)
			}
			if err := exec.Dispatch(ctx, st); err != nil {
				if st.Kind == flow.StateOnce || len(res.ExecutedOnce) > 0 {
					return res, fmt.Errorf("%w: dispatch %s: %v", ErrPostOnceUncertain, st.ID, err)
				}
				return res, err
			}
		}
		// Advance: first non-poll transition (poll edges are
		// re-observe loops handled by caller/backoff, never
		// auto-advanced into once).
		next := ""
		for _, tr := range st.Transitions {
			if !tr.Poll {
				next = tr.To
				break
			}
		}
		if next == "" {
			return res, fmt.Errorf("%w: state %s has no forward transition", ErrFlowDrift, st.ID)
		}
		current = next
	}
	return res, fmt.Errorf("%w: max steps exceeded", ErrFlowDrift)
}

// ValidateChallengeActionFP is the executor-side expected_page_fp
// CAS (dual with coordinator): typed actions execute only if the
// live surface fingerprint still equals the batch expectation.
func ValidateChallengeActionFP(batch *state.PendingChallengeAction, livePageFP string) error {
	if batch == nil || batch.ExpectedPageFP == "" || livePageFP == "" ||
		batch.ExpectedPageFP != livePageFP {
		return fmt.Errorf("%w: stale_surface executor fp mismatch", ErrFlowDrift)
	}
	for _, a := range batch.Actions {
		if err := a.Validate(); err != nil {
			return fmt.Errorf("%w: %v", ErrFlowDrift, err)
		}
	}
	return nil
}
