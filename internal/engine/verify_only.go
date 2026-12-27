package engine

import (
	"context"
	"errors"
	"fmt"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

// ExecuteVerifyOnly resolves an orphaned run with read-only VERIFY
// (R3-1): the lease owns a fresh verify_only run (lease.ActiveRun)
// promoted against orphan, and this invocation dispatches exactly
// one read step — no mutating step can be recorded on a verify_only
// run, and the engine never attempts one.
//
// Outcomes (store CompleteRun matrix, R4-4):
//   - target slot proven held: complete booked (orphans resolve,
//     watch booked).
//   - a different slot held, or nothing held after the grace
//     window: complete verified_clear with the verify evidence
//     (orphans resolve; watch stands down or returns to watching
//     store-side).
//   - gate/auth during verify: human pause on the verify run.
//   - verify error/failure after grace: complete failed, which
//     deliberately does NOT resolve the orphan — the watch stays
//     blocked for a later verify-only run or owner clear rather
//     than unblocking on unproven state.
func (e *Engine) ExecuteVerifyOnly(ctx context.Context, lease state.LeaseGrant, watch state.WatchRecord, orphan state.RunRecord, exec StepExecutor) (RunResult, error) {
	target := domain.Slot{SlotID: orphan.TargetSlotID, StartsAt: orphan.TargetStartsAt, Reservable: true}
	s, err := e.newSaga(ctx, lease, watch, domain.RunKindVerifyOnly, target, exec, nil)
	if err != nil {
		return RunResult{Status: domain.StatusNeedsHuman, Failure: domain.FailureUnknown, Gate: domain.GateUnknown}, err
	}
	if orphan.RunID == "" || orphan.TargetSlotID == "" ||
		orphan.WatchID != watch.Spec.WatchID || lease.ActiveRun == orphan.RunID {
		return RunResult{RunID: lease.ActiveRun, Status: domain.StatusNeedsHuman, Failure: domain.FailureUnknown, Gate: domain.GateUnknown},
			fmt.Errorf("%w: orphan does not match verify-only lease/watch", ErrInvalidSaga)
	}
	return s.executeVerifyOnly()
}

// executeVerifyOnly is the shared body for ExecuteVerifyOnly and
// verify-only resume (seqBase already offset there).
func (s *saga) executeVerifyOnly() (RunResult, error) {
	step := StepSpec{
		Key: StepVerifyReadback, IdempotencyClass: domain.IdempotencyRead,
		Timeout: s.e.verifyAttemptTimeout,
		Params: domain.StepParams{
			EndpointName: StepVerifyReadback, TargetSlotID: s.target.SlotID,
			SecretRef: s.watch.Spec.SecretRef,
		},
	}
	_, preFP, snapErr := s.snapshot()
	if snapErr != nil {
		// Pre-fingerprint is required for the intent record; a
		// snapshot failure here is a read failure, not evidence
		// about held state. Fail the verify run (orphan stays
		// unresolved) rather than guessing.
		s.e.logger.Warn("engine verify-only snapshot failed",
			"run_id", s.runID, "error", snapErr)
		return s.failRun(domain.FailureUnknown, domain.GateUnknown)
	}
	s.bumpTier(domain.TierDeterministic)
	if err := s.recordIntent(s.seqBase, 1, step, domain.TierDeterministic, preFP); err != nil {
		return s.failRun(domain.FailureUnknown, domain.GateUnknown)
	}

	// Accept any proven held state immediately; "nothing held"
	// retries inside grace because the read model may lag an
	// ambiguous commit (fakesite SetReadModelLag models this).
	verify, failure, gate, verr := s.verifyWithGrace(s.target.SlotID,
		func(v state.VerifyResult) bool { return v.Verified })

	outcome := StepOutcome{Failure: failure, Gate: gate}
	if verr == nil && failure == domain.FailureNone {
		outcome.OK = true
		outcome.Failure = domain.FailureNone
	}
	if outcome.Failure == domain.FailureNone && !outcome.OK {
		outcome.Failure = domain.FailureUnknown
	}
	// Read step: fingerprint movement is someone else's change and
	// never partial-effects (R5-4). Record the outcome fact; a
	// recording failure joins the terminal error but does not
	// change the verify verdict.
	_, postFP, postErr := s.snapshot()
	if postErr != nil || postFP == "" {
		postFP = preFP
	}
	attemptErr := s.recordAttempt(s.seqBase, 1, postFP, outcome)

	if gate != domain.GateNone ||
		failure == domain.FailureAuthExpired ||
		failure == domain.FailureGateTriggered {
		res, err := s.pauseHuman(failure, gate)
		res.Verify = &verify
		return res, errors.Join(attemptErr, err)
	}
	if verr != nil || failure != domain.FailureNone {
		res, err := s.failRun(failure, gate)
		res.Verify = &verify
		return res, errors.Join(attemptErr, err)
	}
	if bookedAccept(s.target.SlotID)(verify) {
		res, err := s.finishBooked(verify)
		return res, errors.Join(attemptErr, err)
	}
	// Verified different slot, or nothing held after grace:
	// verified_clear with evidence. A verified result without a
	// held_id is contradictory evidence the store would reject;
	// route it to human instead of completing on it.
	if verify.Verified && verify.HeldID == "" {
		res, err := s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
		res.Verify = &verify
		return res, errors.Join(attemptErr, err)
	}
	res, err := s.complete(domain.StatusVerifiedClear, &verify, domain.FailureNone, domain.GateNone)
	return res, errors.Join(attemptErr, err)
}
