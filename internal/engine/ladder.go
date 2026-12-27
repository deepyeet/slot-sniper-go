package engine

import (
	"errors"

	"slot-sniper/internal/domain"
)

// ladderAction is the engine's next move after one non-once step
// attempt. Once-class steps never enter the ladder: they are
// dispatched exactly once at TierDeterministic and resolved by
// VERIFY read-back or a human, never by retry or escalation
// (PLAN.md Rev 7 §1.4 tier table: escalation requires "no once
// step dispatched").
type ladderAction int

const (
	actSuccess ladderAction = iota
	actRetrySameTier
	actEscalateCache
	actEscalateAgent
	actSolveCaptcha
	actHuman
	actAbortFailed
)

// ladderInput is the complete typed input to decideNext (Rev 8
// §9): a struct instead of growing bool/int soup, so every input
// the trigger table consults is named at the call site.
// CaptchaRemaining is the number of AI captcha attempts still
// permitted in this saga invocation (0 when the kill switch is
// off, the harness is unconfigured, the saga is not book-kind,
// or the run cap is spent — the caller computes eligibility, the
// table only consults the count).
type ladderInput struct {
	tier             domain.Tier
	outcome          StepOutcome
	attemptsInTier   int
	maxAttempts      int
	onceDispatched   bool
	agentAvailable   bool
	captchaRemaining int
}

// decideNext applies the exact tier-escalation trigger table of
// PLAN.md Rev 7 §1.4, plus the Rev 8 captcha route, to one failed
// (or succeeded) non-once attempt whose post-failure fingerprint
// already proved unchanged (the partial-effects guard runs before
// this and takes precedence, except the §3(iii) carve-out where
// the post-failure snapshot itself errors gate=captcha).
//
//   - Gate=captcha with FailureGateTriggered (or FailureNone,
//     which normalization rewrites): actSolveCaptcha only from
//     the deterministic or observe_act_cache tier, only with no
//     once step dispatched, and only while captcha attempts
//     remain (Rev 8 §3(iii)/B6). The re-dispatch after a verified
//     clear is at the same tier — deterministic dispatch or cache
//     replay, never the agent tier. A captcha gate at agent tier,
//     after a once dispatch, or with no attempts remaining is
//     human, as is a captcha gate carrying any other failure
//     kind (contradictory outcome, fail closed).
//   - Any other Gate != GateNone, FailureAuthExpired,
//     FailureUnknown, FailureClockUnsynced, FailureGateTriggered,
//     FailureBudgetExceeded: human immediately, any tier.
//   - FailureSlotUnavailable, FailureOptimisticRace,
//     FailurePolicyBlocked, FailureFixtureUnverified: abort the
//     run cleanly, never escalate.
//   - FailureTransientNet, FailureRateLimited,
//     FailureDeadlineExceeded, FailureAmbiguousSubmit (non-once
//     only; the fingerprint proved no state change, and the step
//     class is read/idempotent_write by construction here):
//     bounded same-tier retry, then abort (transient/rate/
//     deadline) or human (ambiguous).
//   - FailureSiteChanged: deterministic -> observe_act_cache,
//     cache -> agent_step, agent -> human. Escalation is refused
//     (human instead) once any once step has been dispatched in
//     this run, or when the agent tier is unavailable (no manager
//     or no tool proxy, e.g. ExecuteChange/ExecuteVerifyOnly).
//   - Any other agent-tier failure: human (every non-ActionDone
//     AgentOutcome routes to TierHumanPause).
//
// Invalid enum values never reach here unnormalized (the engine
// normalizes outcomes fail-closed first); the switch defaults
// still fail closed to actHuman, and an invalid tier never
// qualifies for actSolveCaptcha.
func decideNext(in ladderInput) ladderAction {
	outcome := in.outcome
	if outcome.OK {
		return actSuccess
	}
	if outcome.Gate == domain.GateCaptcha {
		if (outcome.Failure == domain.FailureGateTriggered ||
			outcome.Failure == domain.FailureNone) &&
			!outcome.Ambiguous && !in.onceDispatched &&
			in.captchaRemaining > 0 &&
			(in.tier == domain.TierDeterministic ||
				in.tier == domain.TierObserveActCache) {
			return actSolveCaptcha
		}
		return actHuman
	}
	if outcome.Gate != domain.GateNone {
		return actHuman
	}
	switch outcome.Failure {
	case domain.FailureNone:
		// OK==false with no failure and no gate is contradictory;
		// normalization rewrites it to FailureUnknown, so this is
		// a backstop only.
		return actHuman
	case domain.FailureAuthExpired, domain.FailureUnknown,
		domain.FailureClockUnsynced, domain.FailureGateTriggered,
		domain.FailureBudgetExceeded, domain.FailurePartialEffects:
		return actHuman
	case domain.FailureSlotUnavailable, domain.FailureOptimisticRace,
		domain.FailurePolicyBlocked, domain.FailureFixtureUnverified:
		return actAbortFailed
	case domain.FailureTransientNet, domain.FailureRateLimited,
		domain.FailureDeadlineExceeded:
		if in.attemptsInTier < in.maxAttempts {
			return actRetrySameTier
		}
		return actAbortFailed
	case domain.FailureAmbiguousSubmit:
		if in.attemptsInTier < in.maxAttempts {
			return actRetrySameTier
		}
		return actHuman
	case domain.FailureSiteChanged:
		if in.onceDispatched {
			return actHuman
		}
		switch in.tier {
		case domain.TierDeterministic:
			return actEscalateCache
		case domain.TierObserveActCache:
			if in.agentAvailable {
				return actEscalateAgent
			}
			return actHuman
		case domain.TierAgentStep, domain.TierHumanPause:
			return actHuman
		default:
			return actHuman
		}
	default:
		return actHuman
	}
}

// normalizeOutcome fails closed on every axis of a step outcome,
// mirroring agent.AgentStepResult.Normalize: invalid enums become
// their unknown sentinels, and an OK claim contradicted by a
// failure, a gate, ambiguity, or a dispatch error is downgraded.
// A dispatch error with no typed failure is FailureUnknown, except
// a step-context deadline, which the caller classifies before
// calling here by setting FailureDeadlineExceeded (or, for once
// steps, Ambiguous).
//
// The two ambiguity signals are reconciled in both directions
// (review-t34 B2): Ambiguous with no failure kind becomes
// FailureAmbiguousSubmit, and FailureAmbiguousSubmit sets
// Ambiguous — before the OK downgrade, so OK +
// FailureAmbiguousSubmit also routes to VERIFY. An adapter may
// report either signal alone; after normalization
// Failure == FailureAmbiguousSubmit implies Ambiguous, which is
// what keeps an ambiguous once outcome out of the explicit-failure
// path (O10: VERIFY grace, then human; never failed, never retry).
func normalizeOutcome(outcome StepOutcome, dispatchErr error) StepOutcome {
	if outcome.Failure.Validate() != nil {
		outcome.Failure = domain.FailureUnknown
	}
	if outcome.Gate.Validate() != nil {
		outcome.Gate = domain.GateUnknown
	}
	if outcome.Failure == domain.FailureAmbiguousSubmit {
		outcome.Ambiguous = true
	}
	if outcome.Ambiguous && outcome.Failure == domain.FailureNone {
		outcome.Failure = domain.FailureAmbiguousSubmit
	}
	if outcome.OK && (outcome.Failure != domain.FailureNone ||
		outcome.Gate != domain.GateNone || outcome.Ambiguous ||
		dispatchErr != nil) {
		outcome.OK = false
		if outcome.Failure == domain.FailureNone {
			outcome.Failure = domain.FailureUnknown
		}
	}
	if !outcome.OK && outcome.Failure == domain.FailureNone {
		if outcome.Gate != domain.GateNone {
			outcome.Failure = domain.FailureGateTriggered
		} else {
			outcome.Failure = domain.FailureUnknown
		}
	}
	return outcome
}

// failureGateOf recovers the structured failure/gate pair from
// an executor error (snapshot/verify) when it carries one —
// provider.Error does, via StructuredFailure — so a captcha
// striking outside a dispatched step still reaches the pause row
// as GateCaptcha. The engine may not import provider, hence the
// interface. Unstructured errors fail closed to unknown/unknown.
func failureGateOf(err error) (domain.FailureKind, domain.GateKind) {
	var structured interface {
		StructuredFailure() (domain.FailureKind, domain.GateKind)
	}
	if errors.As(err, &structured) {
		failure, gate := structured.StructuredFailure()
		if failure.Validate() != nil {
			failure = domain.FailureUnknown
		}
		if gate.Validate() != nil {
			gate = domain.GateUnknown
		}
		return failure, gate
	}
	return domain.FailureUnknown, domain.GateUnknown
}

// humanGate maps a failure/gate pair to the gate recorded on the
// human pause. The store rejects GateNone pauses, so non-gate
// human routes (unknown failure, verify-incomplete, burned permit)
// record GateUnknown; auth expiry records GateAuth.
func humanGate(failure domain.FailureKind, gate domain.GateKind) domain.GateKind {
	if gate.Validate() == nil && gate != domain.GateNone && gate != domain.GateUnknown {
		return gate
	}
	if failure == domain.FailureAuthExpired {
		return domain.GateAuth
	}
	return domain.GateUnknown
}
