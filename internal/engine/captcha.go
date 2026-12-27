package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"slot-sniper/internal/agent"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
)

// Rev 8 captcha seam (docs/CAPTCHA.md): AI-first captcha
// handling inside a book-kind saga, human last resort. This file
// owns the episode runner; engine.go owns the hook points.
//
// Invariants enforced here, in one place so no hook can bypass
// them:
//
//   - Allowlist: book-kind saga only, no once step dispatched, a
//     configured harness (Manager.Configured), a tool proxy, and
//     the kill switch on. Anything else is zero AI attempts, zero
//     solve intents, zero budget reserves — Rev 7 human routing.
//   - Intent before every attempt; budget reserve (inside
//     RunBounded) before the harness; success only by fresh
//     gate-none snapshot read-back, never the agent's claim.
//   - No secret refs, no recipe (dropped here, the only guard),
//     no prose classification: routing switches on typed enums
//     only (GateKind, AgentOutcome, FailureKind, CaptchaState).
//   - Force-stop/fence during intent, the harness, backoff,
//     read-back, or the clear record mirrors the ladder
//     disposition (abort-failed), never a human pause on a dead
//     lease, while no once step is unresolved (episodes never
//     run with one unresolved: !onceDispatched above).
const (
	// StepSolveCaptcha is the journaled step key (and endpoint
	// name / goal code) of one AI captcha attempt.
	StepSolveCaptcha = "solve_captcha"

	captchaDefaultEpisodeAttempts = 2
	captchaDefaultRunAttempts     = 3
	captchaHardCapEpisodeAttempts = 3
	captchaHardCapRunAttempts     = 5

	captchaEpisodeWallCap    = 180 * time.Second
	captchaAttemptTimeoutCap = 60 * time.Second
	captchaMinAttemptWindow  = 10 * time.Second
	captchaBackoff           = 10 * time.Second
	captchaMaxSteps          = 8
)

// WithCaptchaAttempts bounds AI captcha attempts per episode and
// per saga invocation (Rev 8 §5). Defaults are 2 per episode, 3
// per invocation. Hard caps in code clamp episode to at most 3
// and run to at most 5, and episode to at most run. Either value
// <= 0 disables AI attempts entirely (the kill switch: Rev 7
// human routing, zero solve intents, zero reserves).
//
// Per-invocation is the honest name for the run cap: a
// pause->resume is a new invocation. ResumeInput.
// CaptchaAttemptsUsed lets the caller carry the count across a
// resume; the default 0 means an owner resume deliberately
// re-arms the cap.
func WithCaptchaAttempts(episode, run int) Option {
	return func(e *Engine) {
		e.captchaEpisodeAttempts = episode
		e.captchaRunAttempts = run
	}
}

// captchaGateStateFingerprint is the defined pre-fingerprint for
// a solve attempt when no snapshot was obtainable (Rev 8 §6):
// honest evidence of the gate state, never a fabricated
// empty-snapshot fingerprint.
func captchaGateStateFingerprint() string {
	sum := sha256.Sum256([]byte("slot-sniper/captcha-gate/v1\ncaptcha"))
	return hex.EncodeToString(sum[:])
}

// captchaAttemptCaps resolves the option values into effective
// caps. enabled is false under the kill switch (either value
// <= 0).
func (e *Engine) captchaAttemptCaps() (episode, run int, enabled bool) {
	episode, run = e.captchaEpisodeAttempts, e.captchaRunAttempts
	if episode <= 0 || run <= 0 {
		return 0, 0, false
	}
	episode = min(episode, captchaHardCapEpisodeAttempts)
	run = min(run, captchaHardCapRunAttempts)
	episode = min(episode, run)
	return episode, run, true
}

// captchaRemaining is the number of AI attempts this invocation
// may still run in the current episode: the lesser of the
// per-invocation run cap and the per-episode cap. Episode
// counters/deadline live on the saga and reset only when the
// gated step itself completes without gate=captcha (adversarial reviewer
// C8-B3 split-gate): a snapshot endpoint that is ungated while
// the prepare endpoint is gated must not false-clear and reset
// the cap, so a re-gate after a claimed clear is the same
// episode with its count and deadline intact. It is 0 whenever
// an attempt may not start: change/verify kind, a once step
// already dispatched, kill switch off, unconfigured harness, no
// tool proxy, either cap spent, or the episode deadline too
// close to start an attempt. Hooks consult it before journaling
// anything, so an ineligible captcha produces zero solve
// intents and zero reserves.
func (s *saga) captchaRemaining() int {
	if s.kind != domain.RunKindBook || s.onceDispatched || s.onceUnresolved {
		return 0
	}
	if s.tools == nil || !s.e.ag.Configured() {
		return 0
	}
	episodeCap, runCap, enabled := s.e.captchaAttemptCaps()
	if !enabled {
		return 0
	}
	remaining := runCap - s.captchaAttemptsUsed
	if s.captchaEpisodeActive {
		remaining = min(remaining, episodeCap-s.captchaEpisodeAttempts)
		if time.Until(s.captchaEpisodeDeadline) < captchaMinAttemptWindow {
			return 0
		}
	} else {
		remaining = min(remaining, episodeCap)
	}
	if remaining > 0 {
		return remaining
	}
	return 0
}

// resetCaptchaEpisode ends the current episode. It is called
// only when the gated step itself completes without
// gate=captcha (a successful ladder step): a claimed clear whose
// gated step then re-gates is the same episode, never a reset
// (adversarial reviewer C8-B3). The per-invocation attempt count and the
// last-attempt-end backoff reference deliberately survive.
func (s *saga) resetCaptchaEpisode() {
	if !s.captchaEpisodeActive {
		return
	}
	if s.captchaState.CanTransition(domain.CaptchaAIClearedVerified) {
		s.captchaState = domain.CaptchaAIClearedVerified
	}
	s.captchaEpisodeActive = false
	s.captchaEpisodeAttempts = 0
	s.captchaEpisodeDeadline = time.Time{}
}

func (s *saga) captchaEligible() bool { return s.captchaRemaining() > 0 }

// captchaEpisodeResult is how one episode routes its hook point.
// Exactly one of cleared / a non-success disposition holds.
type captchaEpisodeResult struct {
	cleared bool
	// snap/fp are the verified gate-none read-back, cleared only.
	snap domain.StateSnapshot
	fp   string
	// disposition/failure/gate route a non-cleared episode:
	// dispHuman (pause gate = gate), dispAbortFailed
	// (force-stop/fence), or dispPartial.
	disposition stepDisposition
	failure     domain.FailureKind
	gate        domain.GateKind
	attempts    int
	err         error // state-recording error, if any
}

// captchaAttemptRoute is the §3 outcome-routing verdict for one
// harness result, before any read-back.
type captchaAttemptRoute int

const (
	routeClaim captchaAttemptRoute = iota // ActionDone claim; read-back decides
	routeRetry                            // failed attempt; retry within budget
	routeHuman                            // fail closed to human immediately
	routeAbort                            // force-stop/fence disposition
)

// deadlineOnlyError reports whether err's whole error tree is
// context.DeadlineExceeded and nothing else: the manager's step
// deadline (wrapped), a bare deadline, or a join of deadlines.
// Any other leaf — a harness error, or a reconcile failure even
// when its cause is a deadline (agent.ErrReconcileBudget) —
// makes it false, so a TimedOut joined with unproven budget
// accounting never reads as a plain step timeout (code review
// B1: errors.Is alone would accept deadline+reconcile joins).
func deadlineOnlyError(err error) bool {
	if err == nil || errors.Is(err, agent.ErrReconcileBudget) {
		return false
	}
	if err == context.DeadlineExceeded {
		return true
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		seen := false
		for _, child := range multi.Unwrap() {
			if child == nil {
				continue
			}
			if !deadlineOnlyError(child) {
				return false
			}
			seen = true
		}
		return seen
	}
	if single, ok := err.(interface{ Unwrap() error }); ok {
		if child := single.Unwrap(); child != nil {
			return deadlineOnlyError(child)
		}
	}
	return false
}

// classifyCaptchaAttempt applies the exhaustive Rev 8 §3 routing
// table to one normalized harness result. The recorded
// failure/gate pair follows the §6 encoding table: a non-cleared
// attempt never records failure=none+gate=none (that would derive
// "succeeded" in the store). pauseGate is the gate a human route
// records on the pause row.
func classifyCaptchaAttempt(res agent.AgentStepResult, runErr error, ctxErr error, forceStopped bool) (route captchaAttemptRoute, recFailure domain.FailureKind, recGate, pauseGate domain.GateKind) {
	// Force-stop/fence during the harness wins over every claim:
	// no dispatch may follow on a dead lease.
	if ctxErr != nil {
		if forceStopped {
			return routeAbort, domain.FailurePolicyBlocked, domain.GateCaptcha, domain.GateCaptcha
		}
		return routeAbort, domain.FailureDeadlineExceeded, domain.GateCaptcha, domain.GateCaptcha
	}
	// Gate morph: the challenge became (or was reported as) a
	// human-first gate. Zero further attempts, whatever the
	// outcome or error.
	switch res.Gate {
	case domain.GateOTP, domain.GatePayment, domain.GateConsent,
		domain.GateAuth, domain.GateUnknown:
		return routeHuman, domain.FailureGateTriggered, res.Gate, res.Gate
	case domain.GateNone, domain.GateCaptcha:
		// Routed below.
	default:
		// Invalid gate enum (Normalize should have caught it):
		// fail closed as an unknown morph.
		return routeHuman, domain.FailureGateTriggered, domain.GateUnknown, domain.GateUnknown
	}
	// A step-deadline timeout with the run context alive is a
	// failed attempt, retryable within budget — but only when
	// RunBounded's error is nil or deadline-only. The manager
	// reports its own step deadline as TimedOut with a deadline
	// error and no reconcile attempted (usage unknown, expires
	// at full reserve); that error is the timeout itself. A
	// harness that self-reports TimedOut goes through reconcile,
	// and a reconcile (or other harness) error means budget
	// accounting is unproven: human, no second reserve on top
	// of it (§3 RunBounded-err row, code review B1).
	if res.Outcome == domain.AgentOutcomeTimedOut {
		if runErr != nil && !deadlineOnlyError(runErr) {
			return routeHuman, domain.FailureUnknown, domain.GateCaptcha, domain.GateCaptcha
		}
		switch res.Failure {
		case domain.FailureDeadlineExceeded, domain.FailureGateTriggered, domain.FailureNone:
			return routeRetry, domain.FailureGateTriggered, domain.GateCaptcha, domain.GateCaptcha
		default:
			return routeHuman, res.Failure, domain.GateCaptcha, domain.GateCaptcha
		}
	}
	// Any other RunBounded error — reserve failure, reconcile
	// failure even after a done claim, unconfigured manager,
	// harness error — means budget accounting or the attempt
	// itself is unproven: human, never proceed.
	if runErr != nil {
		return routeHuman, domain.FailureUnknown, domain.GateCaptcha, domain.GateCaptcha
	}
	switch res.Outcome {
	case domain.AgentOutcomeActionDone:
		if res.Failure == domain.FailureNone && res.Gate == domain.GateNone {
			return routeClaim, domain.FailureNone, domain.GateNone, domain.GateNone
		}
		// Done claim contradicted by a gate/failure (Normalize
		// downgrades these to NeedHuman; backstop only).
		return routeHuman, domain.FailureUnknown, domain.GateCaptcha, domain.GateCaptcha
	case domain.AgentOutcomeNeedHuman:
		if res.Gate == domain.GateCaptcha &&
			(res.Failure == domain.FailureGateTriggered || res.Failure == domain.FailureNone) {
			return routeRetry, domain.FailureGateTriggered, domain.GateCaptcha, domain.GateCaptcha
		}
		// NeedHuman with auth/unknown/policy/partial/budget or
		// any other non-retryable failure: human immediately.
		failure := res.Failure
		if failure == domain.FailureNone || failure.Validate() != nil {
			failure = domain.FailureUnknown
		}
		pause := domain.GateCaptcha
		if failure == domain.FailureAuthExpired {
			pause = domain.GateAuth
		}
		return routeHuman, failure, domain.GateCaptcha, pause
	case domain.AgentOutcomeBlocked, domain.AgentOutcomeBudgetExceeded,
		domain.AgentOutcomeUnknown:
		failure := res.Failure
		if failure == domain.FailureNone || failure.Validate() != nil {
			failure = domain.FailureUnknown
		}
		return routeHuman, failure, domain.GateCaptcha, domain.GateCaptcha
	default:
		// Invalid outcome enum: fail closed.
		return routeHuman, domain.FailureUnknown, domain.GateCaptcha, domain.GateCaptcha
	}
}

// runCaptchaEpisode runs one episode at a hook point.
// baselineFP is the last known-good snapshot fingerprint before
// the gate ("" when none was obtainable); it becomes each
// attempt's pre-fingerprint and the guard re-proof reference the
// caller compares the clear fingerprint against. The caller must
// have checked captchaEligible; the runner re-checks and fails
// closed to human without journaling if ineligible.
func (s *saga) runCaptchaEpisode(baselineFP string) captchaEpisodeResult {
	human := func(failure domain.FailureKind, gate domain.GateKind, attempts int, err error) captchaEpisodeResult {
		return captchaEpisodeResult{
			disposition: dispHuman, failure: failure, gate: gate,
			attempts: attempts, err: err,
		}
	}
	if !s.captchaEligible() {
		return human(domain.FailureGateTriggered, domain.GateCaptcha, 0, nil)
	}
	episodeCap, _, _ := s.e.captchaAttemptCaps()

	// Episode state lives on the saga (adversarial reviewer C8-B3): re-entry
	// after a claimed clear whose gated step re-gated is the
	// same episode — count, deadline, and state carry over, and
	// only gated-step completion resets them
	// (resetCaptchaEpisode).
	if !s.captchaEpisodeActive {
		s.captchaEpisodeActive = true
		s.captchaEpisodeAttempts = 0
		s.captchaEpisodeDeadline = time.Now().Add(captchaEpisodeWallCap)
		s.captchaState = domain.CaptchaDetected
	}
	transition := func(next domain.CaptchaState) bool {
		if !s.captchaState.CanTransition(next) {
			s.e.logger.Warn("engine captcha illegal state transition; routing human",
				"run_id", s.runID, "from", s.captchaState.String(), "to", next.String())
			return false
		}
		s.captchaState = next
		return true
	}
	if !transition(domain.CaptchaAIAttempting) {
		return human(domain.FailureUnknown, domain.GateCaptcha, 0, nil)
	}
	// Terminal episode exits deactivate the episode; a claimed
	// clear does not (the gated step has not completed yet).
	finish := func() { s.captchaEpisodeActive = false }

	deadline := s.captchaEpisodeDeadline
	episodeCtx, cancel := context.WithDeadline(s.ctx, deadline)
	defer cancel()

	preFP := baselineFP
	if preFP == "" {
		preFP = captchaGateStateFingerprint()
	}
	step := StepSpec{
		Key: StepSolveCaptcha, IdempotencyClass: domain.IdempotencyRead,
		Params: domain.StepParams{
			EndpointName: StepSolveCaptcha, TargetSlotID: s.target.SlotID,
		},
	}

	// Intent/attempt pairing (adversarial reviewer C8-B5): every succeeded
	// intent is paired with an attempt record, including reserve
	// failure and ctx cancellation inside RunBounded (typed
	// failure per the §6 table, recorded on the normal routes
	// below) and even a panic on the attempt path (recorded
	// here, then re-panicked). An orphaned intent_dispatched
	// row blocks the account.
	currentSeq := -1
	attemptRecorded := true
	defer func() {
		if p := recover(); p != nil {
			if currentSeq >= 0 && !attemptRecorded {
				_ = s.recordAttempt(currentSeq, 1, "", StepOutcome{
					Failure: domain.FailureUnknown, Gate: domain.GateCaptcha,
				})
			}
			panic(p)
		}
	}()

	attempts := 0
	for s.captchaEpisodeAttempts < episodeCap && s.captchaRemaining() > 0 {
		// Force-stop/fence between attempts (or before the
		// first): abort, never pause on a dead lease.
		if s.ctx.Err() != nil {
			finish()
			return s.captchaAbort(attempts, nil)
		}
		// Backoff: unconditional full wait before attempt k>=2
		// of the episode (C8-B3 — even when a claimed clear and
		// a re-dispatch intervened); across episodes, wait out
		// the remainder of 10s from the last attempt end. No
		// rapid-fire solving.
		var wait time.Duration
		if s.captchaEpisodeAttempts >= 1 {
			wait = captchaBackoff
		} else if !s.captchaLastAttemptEnd.IsZero() {
			wait = captchaBackoff - time.Since(s.captchaLastAttemptEnd)
		}
		if wait > 0 {
			if err := s.e.sleep(episodeCtx, wait); err != nil {
				if s.ctx.Err() != nil {
					finish()
					return s.captchaAbort(attempts, nil)
				}
				if episodeCtx.Err() != nil {
					break // episode wall cap: exhaustion below
				}
				finish()
				return human(domain.FailureUnknown, domain.GateCaptcha, attempts, err)
			}
			if s.ctx.Err() != nil {
				finish()
				return s.captchaAbort(attempts, nil)
			}
		}
		remaining := time.Until(deadline)
		if remaining < captchaMinAttemptWindow {
			break // cannot start an attempt with >=10s: exhaustion
		}
		attemptTimeout := min(s.e.agentTimeout, captchaAttemptTimeoutCap, remaining)
		if attemptTimeout <= 0 {
			break
		}

		// Seq above the saga's reserved seqs, incrementing per
		// attempt: max(nextSeq, seqBase+3) so a future 3-step
		// change layout can never collide (adversarial reviewer C8-B4);
		// RunResult.NextSeq reports the high-water mark.
		seq := max(s.nextSeq, s.seqBase+3)
		s.bumpTier(domain.TierAgentStep)
		if err := s.recordIntent(seq, 1, step, domain.TierAgentStep, preFP); err != nil {
			// Intent failure = no attempt. The harness is never
			// invoked and no budget is reserved. A force-stop/
			// fence landing during the intent call (recordIntent
			// runs on s.ctx) aborts like every other dead-lease
			// window — never a human pause on a dead lease
			// (code review B2); any other intent failure is human.
			s.e.logger.Warn("engine solve_captcha intent failed; refusing attempt",
				"run_id", s.runID, "error", err)
			_ = transition(domain.CaptchaHumanPause)
			finish()
			if s.ctx.Err() != nil {
				return s.captchaAbort(attempts, nil)
			}
			return human(domain.FailureUnknown, domain.GateCaptcha, attempts, err)
		}
		currentSeq, attemptRecorded = seq, false
		attempts++
		s.captchaEpisodeAttempts++
		s.captchaAttemptsUsed++
		s.e.metrics.IncCaptcha(s.watch.Spec.Provider, obs.CaptchaMetricAttempt)
		if s.ctx.Err() != nil {
			// Force-stop/fence landed during the intent call but
			// the intent committed: pair it with an attempt
			// record and abort before any reserve/harness
			// dispatch on the dead lease.
			abort := s.captchaAbort(attempts, nil)
			if err := s.recordAttempt(seq, 1, "", StepOutcome{
				Failure: abort.failure, Gate: domain.GateCaptcha,
			}); err != nil {
				_ = transition(domain.CaptchaHumanPause)
				finish()
				return s.captchaAbort(attempts, err)
			}
			attemptRecorded = true
			_ = transition(domain.CaptchaHumanPause)
			finish()
			return abort
		}

		req := s.buildAgentRequest(StepSolveCaptcha, s.captchaRequestSnapshot(), nil, captchaMaxSteps)
		res, runErr := s.e.ag.RunBounded(episodeCtx, s.lease, s.runID, attemptTimeout, req, s.tools)
		s.captchaLastAttemptEnd = time.Now()
		res = res.Normalize()
		// No compile-down from a solve attempt, ever: solutions
		// are session-bound and single-use. The engine drops the
		// recipe here and the store rejects solve_captcha rows
		// store-side (Rev 8 §5, adversarial reviewer C8-B8).
		res.ProposedRecipe = nil

		route, recFailure, recGate, pauseGate := classifyCaptchaAttempt(
			res, runErr, s.ctx.Err(), s.forceStopped())

		var clearSnap domain.StateSnapshot
		var clearFP string
		if route == routeClaim {
			// Success is read-back, not the agent's word: a
			// fresh gate-none snapshot must succeed. A split
			// gate (snapshot ungated, step endpoint gated) can
			// still false-clear here; the episode stays active
			// until the gated step completes, so the re-gate
			// binds against the same cap (C8-B3).
			snap, fp, snapErr := s.episodeSnapshot(episodeCtx, deadline)
			switch {
			case s.ctx.Err() != nil:
				route = routeAbort
				if s.forceStopped() {
					recFailure = domain.FailurePolicyBlocked
				} else {
					recFailure = domain.FailureDeadlineExceeded
				}
				recGate, pauseGate = domain.GateCaptcha, domain.GateCaptcha
			case snapErr == nil:
				clearSnap, clearFP = snap, fp
			default:
				_, snapGate := failureGateOf(snapErr)
				if snapGate == domain.GateCaptcha {
					// Claim but still gated: failed attempt.
					route = routeRetry
					recFailure, recGate, pauseGate = domain.FailureGateTriggered, domain.GateCaptcha, domain.GateCaptcha
				} else if snapGate != domain.GateNone && snapGate != domain.GateUnknown {
					route = routeHuman
					recFailure, recGate, pauseGate = domain.FailureGateTriggered, snapGate, snapGate
				} else {
					route = routeHuman
					recFailure, recGate, pauseGate = domain.FailureUnknown, domain.GateCaptcha, domain.GateCaptcha
				}
			}
		}

		cleared := route == routeClaim && clearFP != ""
		postFP := ""
		outcome := StepOutcome{Failure: recFailure, Gate: recGate}
		if cleared {
			postFP = clearFP
			outcome = StepOutcome{OK: true, Failure: domain.FailureNone, Gate: domain.GateNone}
		}
		if err := s.recordAttempt(seq, 1, postFP, outcome); err != nil {
			// The attempt fact did not land: never proceed on
			// an unrecorded attempt, even a verified clear.
			_ = transition(domain.CaptchaHumanPause)
			finish()
			if route == routeAbort {
				return s.captchaAbort(attempts, err)
			}
			return human(domain.FailureUnknown, domain.GateCaptcha, attempts, err)
		}
		attemptRecorded = true

		switch route {
		case routeClaim:
			if s.ctx.Err() != nil {
				// Force-stop/fence landed during the detached
				// clear record: the recorded attempt stays
				// succeeded (the gate did clear), but the
				// disposition is abort — no dispatch and no
				// human pause on a dead lease (code review B2).
				_ = transition(domain.CaptchaHumanPause)
				finish()
				return s.captchaAbort(attempts, nil)
			}
			// Provisional clear: state stays ai_attempting and
			// the episode stays active until the gated step
			// itself completes gate-free (resetCaptchaEpisode).
			s.noteKnownGoodSnapshot(clearSnap, clearFP)
			s.e.metrics.IncCaptcha(s.watch.Spec.Provider, obs.CaptchaMetricCleared)
			s.e.logger.Info("engine captcha episode cleared and verified",
				"run_id", s.runID, "attempts", attempts,
				"episode_attempts", s.captchaEpisodeAttempts,
				"attempts_used", s.captchaAttemptsUsed)
			return captchaEpisodeResult{
				cleared: true, snap: clearSnap, fp: clearFP, attempts: attempts,
			}
		case routeAbort:
			_ = transition(domain.CaptchaHumanPause)
			finish()
			return s.captchaAbort(attempts, nil)
		case routeHuman:
			_ = transition(domain.CaptchaHumanPause)
			finish()
			s.e.logger.Info("engine captcha episode fail-closed to human",
				"run_id", s.runID, "attempts", attempts,
				"failure", recFailure.String(), "gate", pauseGate.String())
			return human(recFailure, pauseGate, attempts, nil)
		default: // routeRetry
			if s.captchaEpisodeAttempts < episodeCap && s.captchaRemaining() > 0 {
				if !transition(domain.CaptchaAIAttempting) {
					finish()
					return human(domain.FailureUnknown, domain.GateCaptcha, attempts, nil)
				}
				continue
			}
			// Budget spent in this episode (or the invocation):
			// exhaustion below.
		}
		break
	}

	// Exhaustion: episode cap, run cap, or episode wall cap.
	if s.ctx.Err() != nil {
		finish()
		return s.captchaAbort(attempts, nil)
	}
	_ = transition(domain.CaptchaAIExhausted)
	_ = transition(domain.CaptchaHumanPause)
	finish()
	s.e.metrics.IncCaptcha(s.watch.Spec.Provider, obs.CaptchaMetricExhausted)
	s.e.logger.Info("engine captcha episode exhausted to human",
		"run_id", s.runID, "attempts", attempts,
		"episode_attempts", s.captchaEpisodeAttempts,
		"attempts_used", s.captchaAttemptsUsed)
	return human(domain.FailureGateTriggered, domain.GateCaptcha, attempts, nil)
}

// captchaAbort mirrors the ladder force-stop/fence disposition:
// abort-failed, policy_blocked on force-stop, deadline otherwise.
func (s *saga) captchaAbort(attempts int, err error) captchaEpisodeResult {
	failure := domain.FailureDeadlineExceeded
	if s.forceStopped() {
		failure = domain.FailurePolicyBlocked
	}
	return captchaEpisodeResult{
		disposition: dispAbortFailed, failure: failure,
		gate: domain.GateNone, attempts: attempts, err: err,
	}
}

// captchaRequestSnapshot is the snapshot handed to the harness:
// the last known-good snapshot when one exists, else the zero
// snapshot. A gated snapshot means the harness may see no
// account/route context; the goal code carries no step context
// (Rev 8 §5/N4 — real-harness design input, not smuggled here).
func (s *saga) captchaRequestSnapshot() domain.StateSnapshot {
	if s.lastKnownGoodSnap != nil {
		return *s.lastKnownGoodSnap
	}
	return domain.StateSnapshot{}
}

// episodeSnapshot is the §4 read-back: a fresh Snapshot under the
// episode deadline, with its own bounded budget. It does not
// update the last-known-good baseline (the caller compares the
// clear fingerprint against the pre-episode baseline first).
func (s *saga) episodeSnapshot(episodeCtx context.Context, deadline time.Time) (domain.StateSnapshot, string, error) {
	timeout := min(s.e.snapshotTimeout, time.Until(deadline))
	if timeout <= 0 {
		return domain.StateSnapshot{}, "", fmt.Errorf("engine: captcha episode deadline exceeded: %w", context.DeadlineExceeded)
	}
	ctx, cancel := context.WithTimeout(episodeCtx, timeout)
	defer cancel()
	snap, err := s.exec.Snapshot(ctx)
	if err != nil {
		return domain.StateSnapshot{}, "", err
	}
	return snap, snap.Fingerprint(), nil
}

// noteKnownGoodSnapshot records the last snapshot the engine
// proved gate-none, with its fingerprint: the guard re-proof
// baseline for a later episode.
func (s *saga) noteKnownGoodSnapshot(snap domain.StateSnapshot, fp string) {
	copied := snap
	s.lastKnownGoodSnap = &copied
	s.lastKnownGoodFP = fp
}

// routeCaptchaEpisode maps a non-cleared episode result to the
// saga's terminal/suspended transition for hooks that return a
// RunResult directly (heldGuard, pre-once).
func (s *saga) routeCaptchaEpisode(ep captchaEpisodeResult) (RunResult, error) {
	switch ep.disposition {
	case dispAbortFailed:
		res, err := s.failRun(ep.failure, ep.gate)
		return res, errors.Join(ep.err, err)
	case dispPartial:
		res, err := s.partialBlocked(ep.failure, ep.gate)
		return res, errors.Join(ep.err, err)
	default:
		res, err := s.pauseHuman(ep.failure, ep.gate)
		return res, errors.Join(ep.err, err)
	}
}
