package engine

import (
	"context"
	"errors"
	"fmt"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

// heldMatches reports whether a snapshot held summary is the
// change saga's held reservation. The held identity carried by
// the saga (held.SlotID, run.HeldIDBefore, permit HeldID) is the
// reservation/held ID — the provider's observation encodes it as
// the held slot's SlotID — while a snapshot summary carries it
// as HeldID with SlotID naming the held slot. Matching only
// SlotID against SlotID therefore never recognizes the held
// reservation in production and the delete is never dispatched.
// Accept either field so both namespaces resolve to the same
// reservation.
func heldMatches(h domain.HeldSummary, heldID string) bool {
	return heldID != "" && (h.HeldID == heldID || h.SlotID == heldID)
}

// ExecuteChange runs the destructive delete-then-book sequence
// (PLAN.md Rev 7 §1.4.3, B15, O5, O6) for an already-promoted
// change run. held.SlotID is the held_id: the store's observation
// contract identifies held slots by SlotID (findSlot over
// held_slots), and PrepareChangerAndPermit requires heldID ==
// run.HeldIDBefore from that same namespace.
//
// Sequence: policy ASK gate (approval before any changer state
// exists) -> PrepareChangerAndPermit (IDs only: obsID, target,
// held; coordinator verifies freshness/strictly-better/policy and
// atomically acquires the changer lease + single-use permit) ->
// delete once step (intent journaled first, then
// ConsumeDeletePermit, then dispatch with the consumed permit) ->
// VERIFY held gone -> prepare_book -> book once -> VERIFY target
// booked (store releases the changer lease atomically with the
// booked completion).
//
// Burned-permit semantics are settled: any delete failure or
// ambiguity after consumption routes to human with the changer
// lease held — no automatic permit reissue, no changer release.
// Delete-succeeded/book-failed completes
// change_slot_lost_needs_human, changer lease likewise held for
// owner force-release. The agent/cache ladder never runs in a
// change saga: ExecuteChange carries no tool proxy, and once the
// delete once step is dispatched the §1.4 escalation precondition
// ("no once step dispatched") forbids escalation anyway.
//
// A suspended change run re-enters this same sequence through
// ResumeAfterApproval / ResumeAfterPause + ResumeInput
// (review-t34 B1): see resumeChange.
func (e *Engine) ExecuteChange(ctx context.Context, lease state.LeaseGrant, watch state.WatchRecord, obsID string, held, target domain.Slot, exec StepExecutor) (RunResult, error) {
	s, err := e.newSaga(ctx, lease, watch, domain.RunKindChange, target, exec, nil)
	if err != nil {
		return RunResult{Status: domain.StatusNeedsHuman, Failure: domain.FailureUnknown, Gate: domain.GateUnknown}, err
	}
	s.held = held
	if obsID == "" || held.SlotID == "" || held.SlotID == target.SlotID {
		return RunResult{RunID: lease.ActiveRun, Status: domain.StatusNeedsHuman, Failure: domain.FailureUnknown, Gate: domain.GateUnknown},
			fmt.Errorf("%w: change requires obsID and distinct held/target slots", ErrInvalidSaga)
	}
	if err := target.Validate(); err != nil || !target.Reservable ||
		!domain.IsStrictlyBetter(target, held, watch.Spec.FloorAt) {
		// Coordinator re-verifies strictly-better at prepare from
		// its own observation; this local check keeps a stale or
		// mismatched pair from ever reaching changer state.
		return s.failRun(domain.FailurePolicyBlocked, domain.GateNone)
	}
	decision, _ := s.policyGate(true)
	if decision.RequiresAsk {
		return s.requestApproval(domain.ApprovalAskChange)
	}
	if !decision.Allowed {
		if decision.Reason == domain.FailureUnknown {
			return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
		}
		return s.failRun(domain.FailurePolicyBlocked, domain.GateNone)
	}
	if !watch.Spec.AllowChangeRisk {
		return s.failRun(domain.FailurePolicyBlocked, domain.GateNone)
	}
	return s.runChangeFromPrepare(obsID, 0)
}

// resumeChange re-enters a suspended change run at the phase the
// caller proved (review-t34 B1). approvalAuthorized means this
// resume carries a verified, consumed ask_change approval
// (ResumeAfterApproval); input.ApprovalConsumed asserts the same
// for a pause resume after approval + prepare failure. Either
// way the store re-verifies the consumed approval at prepare, so
// authorization is never taken on the caller's word alone.
//
//   - OnceUnproven / Unknown: verify-or-human only. Never
//     re-prepare (the permit is unique per held_id), never
//     re-dispatch the delete.
//   - BeforePrepare: fresh obsID + held/target required. Target
//     already held completes booked via VERIFY with no changer
//     state; an unknown held slot pauses before any changer is
//     acquired; otherwise prepare -> consume -> delete -> verify
//     -> book at seqs NextSeq, NextSeq+1, NextSeq+2. If policy
//     now requires ASK and no consumed approval exists, a fresh
//     ask_change approval is requested instead of prepare-failing
//     into a pause loop (stale-terms tightening during a pause).
//   - PreparedDeletePending: changer/permit IDs required; the
//     delete dispatches under the already-issued permit. Policy
//     tightening to ASK without a consumed approval requests
//     approval with the changer held; NOTIFY tightening pauses
//     with the changer held (a failed completion would strand
//     the changer lease, which only booked/owner release clears).
//   - DeleteGoneBookPending: book phase with slot-lost routing;
//     the delete once step is already dispatched, so the prepare
//     ladder may not escalate.
//
// Input that is missing, incomplete, or mismatched against the
// run record pauses without dispatching, so the caller can fix
// it and resume again; a complete held/target pair that is no
// longer strictly better fails the run cleanly before prepare
// (held intact, no changer state), matching ExecuteChange.
func (s *saga) resumeChange(input ResumeInput, approvalAuthorized bool) (RunResult, error) {
	switch input.Phase {
	case ResumePhaseOnceUnproven, ResumePhaseUnknown:
		return s.verifyOnceUnprovenOrHuman()
	case ResumePhaseBeforePrepare, ResumePhasePreparedDeletePending,
		ResumePhaseDeleteGoneBookPending:
		// handled below
	default:
		return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
	}

	// Identity binding against the run record: a resume input
	// naming a different target/held than the promoted run must
	// never dispatch.
	if input.Target.SlotID != s.run.TargetSlotID ||
		(!s.run.TargetStartsAt.IsZero() && !input.Target.StartsAt.Equal(s.run.TargetStartsAt)) {
		s.e.logger.Warn("engine change resume target does not match run record",
			"run_id", s.runID, "phase", input.Phase.String())
		return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
	}
	if input.Held.SlotID != "" && input.Held.SlotID != s.run.HeldIDBefore {
		s.e.logger.Warn("engine change resume held does not match run record",
			"run_id", s.runID, "phase", input.Phase.String())
		return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
	}
	s.target = input.Target
	if input.Held.SlotID != "" {
		s.held = input.Held
	}

	// Fresh held re-read before any policy/strictly-better gate:
	// target already held completes booked via VERIFY regardless
	// of policy tightening since suspension, and an unexpected
	// held slot pauses before changer state is touched. The
	// known held slot is expected only before the delete.
	snap, _, snapErr := s.snapshot()
	if snapErr != nil {
		failure, gate := failureGateOf(snapErr)
		res, perr := s.pauseHuman(failure, gate)
		return res, errors.Join(snapErr, perr)
	}
	for _, h := range snap.Held {
		if h.SlotID == s.target.SlotID {
			return s.verifyOrHuman()
		}
	}
	for _, h := range snap.Held {
		if input.Phase == ResumePhaseDeleteGoneBookPending || !heldMatches(h, s.held.SlotID) {
			return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
		}
	}

	if input.Phase == ResumePhaseDeleteGoneBookPending {
		if err := input.Target.Validate(); err != nil {
			return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
		}
		s.onceDispatched = true
		s.onceUnresolved = false
		if !input.Target.Reservable {
			// Held slot already deleted and the target is no
			// longer reservable: slot lost is the terminal truth,
			// not a pause the owner can resume past.
			return s.complete(domain.StatusChangeSlotLostNeedsHuman, nil,
				domain.FailureSlotUnavailable, domain.GateNone)
		}
		// The delete once step already dispatched and VERIFY
		// proved the held slot gone: book phase, slot-lost
		// routing, no ladder escalation.
		return s.bookPhase(func(failure domain.FailureKind, gate domain.GateKind) (RunResult, error) {
			return s.complete(domain.StatusChangeSlotLostNeedsHuman, nil, failure, gate)
		})
	}

	// BeforePrepare / PreparedDeletePending both need the full
	// held/target pair to re-check strictly-better locally; the
	// coordinator re-verifies from its own observation at
	// prepare (BeforePrepare) and the permit binds the held ID
	// (PreparedDeletePending).
	if input.Held.SlotID != s.run.HeldIDBefore || s.run.HeldIDBefore == "" ||
		input.Held.SlotID == input.Target.SlotID {
		return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
	}
	if input.Target.Validate() != nil || input.Held.Validate() != nil ||
		input.Target.EventKey == "" || input.Held.EventKey == "" {
		// Incomplete slot reconstruction (the RunRecord alone
		// cannot supply EventKey/zone/held start): pause for a
		// caller fix, do not terminalize the run.
		return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
	}
	if !input.Target.Reservable ||
		!domain.IsStrictlyBetter(input.Target, input.Held, s.watch.Spec.FloorAt) {
		if input.Phase == ResumePhasePreparedDeletePending {
			// Changer lease is held; a failed completion would
			// strand it. Human owns the next move.
			return s.pauseHuman(domain.FailurePolicyBlocked, domain.GateUnknown)
		}
		return s.failRun(domain.FailurePolicyBlocked, domain.GateNone)
	}
	if s.watchSynced && !s.watch.Spec.AllowChangeRisk {
		if input.Phase == ResumePhasePreparedDeletePending {
			return s.pauseHuman(domain.FailurePolicyBlocked, domain.GateUnknown)
		}
		return s.failRun(domain.FailurePolicyBlocked, domain.GateNone)
	}

	// Policy gate without re-requesting a consumed approval: ASK
	// with a consumed ask_change approval proceeds to prepare
	// (the store verifies the approval binding); ASK without one
	// requests a fresh approval; NOTIFY/alert-only tightening
	// blocks the destructive step.
	decision, _ := s.policyGate(true)
	authorized := approvalAuthorized || input.ApprovalConsumed
	if decision.RequiresAsk && !authorized {
		return s.requestApproval(domain.ApprovalAskChange)
	}
	if !decision.Allowed && !decision.RequiresAsk {
		if decision.Reason == domain.FailureUnknown {
			return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
		}
		if input.Phase == ResumePhasePreparedDeletePending {
			return s.pauseHuman(domain.FailurePolicyBlocked, domain.GateUnknown)
		}
		return s.failRun(domain.FailurePolicyBlocked, domain.GateNone)
	}

	if input.Phase == ResumePhasePreparedDeletePending {
		if input.ChangerLeaseID == "" || input.PermitID == "" {
			return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
		}
		if s.ctx.Err() != nil {
			// Cancelled before the delete intent: pause with the
			// changer held and permit unburned so a later resume
			// can dispatch under the same permit. Releasing and
			// failing here would strand the unique permit.
			if s.forceStopped() {
				return s.pauseHuman(domain.FailurePolicyBlocked, domain.GateUnknown)
			}
			return s.pauseHuman(domain.FailureDeadlineExceeded, domain.GateUnknown)
		}
		prep := state.ChangerPrepResult{
			ChangerLeaseID: input.ChangerLeaseID, PermitID: input.PermitID,
		}
		return s.runChangeFromPrepared(prep, s.seqBase)
	}

	// BeforePrepare.
	if input.ObsID == "" {
		return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
	}
	// Held-present and nothing-held both proceed to prepare —
	// the coordinator's fresh observation is the authority on
	// held presence, and the post-prepare snapshot shortcut
	// handles held-already-gone exactly as in ExecuteChange.
	return s.runChangeFromPrepare(input.ObsID, s.seqBase)
}

// runChangeFromPrepare acquires the changer lease + delete permit
// atomically (IDs only) and runs the prepared sequence. deleteSeq
// is the delete once step's seq (0 for ExecuteChange, NextSeq on
// resume); prepare_book/book follow at deleteSeq+1/deleteSeq+2.
func (s *saga) runChangeFromPrepare(obsID string, deleteSeq int) (RunResult, error) {
	lease := s.lease
	target, held := s.target, s.held
	prepCtx, cancel := context.WithTimeout(s.ctx, s.e.stateTimeout)
	prep, err := s.e.st.PrepareChangerAndPermit(prepCtx, lease.LeaseID, lease.Generation,
		s.runID, obsID, target.SlotID, held.SlotID)
	cancel()
	if err == nil {
		s.changerPrep = &prep
	}
	if err != nil {
		// state.Client errors are untyped: the engine cannot
		// distinguish changer-held / permit-already-issued /
		// stale-observation / transient. Human is the fail-closed
		// route; a clean failed completion would re-promote and
		// hammer prepare (spec bug: typed state errors). The
		// pause is resumable: BeforePrepare with a fresh
		// observation once the cause clears.
		s.e.logger.Warn("engine prepare changer failed",
			"run_id", s.runID, "error", err)
		res, perr := s.pauseHuman(domain.FailurePolicyBlocked, domain.GateUnknown)
		return res, errors.Join(err, perr)
	}

	// Force-stop/cancel after prepare but before any once intent:
	// release the changer lease cleanly and abort. After the
	// delete intent, the lease is held until owner resolution.
	if s.ctx.Err() != nil {
		relCtx, relCancel := s.stateCtx()
		relErr := s.e.st.ReleaseChangerOwn(relCtx, lease.LeaseID, lease.Generation, s.runID, prep.ChangerLeaseID)
		relCancel()
		if s.forceStopped() {
			res, ferr := s.failRun(domain.FailurePolicyBlocked, domain.GateNone)
			return res, errors.Join(relErr, ferr)
		}
		res, ferr := s.failRun(domain.FailureDeadlineExceeded, domain.GateNone)
		return res, errors.Join(relErr, ferr)
	}
	return s.runChangeFromPrepared(prep, deleteSeq)
}

// runChangeFromPrepared runs snapshot -> delete once -> VERIFY
// held gone -> book phase under an already-acquired changer
// lease + permit (fresh from prepare, or carried into a
// PreparedDeletePending resume).
func (s *saga) runChangeFromPrepared(prep state.ChangerPrepResult, deleteSeq int) (RunResult, error) {
	s.changerPrep = &prep
	lease := s.lease
	watch := s.watch
	held, target := s.held, s.target

	// Fresh held re-read before burning the permit: if the held
	// slot is already gone (external cancel, prior human action),
	// release the changer lease and book directly instead of
	// consuming the single-use permit on a delete that cannot
	// succeed. Target already held completes booked via VERIFY.
	snap, _, snapErr := s.snapshot()
	if snapErr != nil {
		failure, gate := failureGateOf(snapErr)
		res, perr := s.pauseHuman(failure, gate)
		return res, errors.Join(snapErr, perr)
	}
	heldPresent := false
	for _, h := range snap.Held {
		if h.SlotID == target.SlotID {
			return s.verifyOrHuman()
		}
		if heldMatches(h, held.SlotID) {
			heldPresent = true
		}
	}
	if !heldPresent && len(snap.Held) == 0 {
		relCtx, relCancel := s.stateCtx()
		relErr := s.e.st.ReleaseChangerOwn(relCtx, lease.LeaseID, lease.Generation, s.runID, prep.ChangerLeaseID)
		relCancel()
		if relErr != nil {
			res, perr := s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
			return res, errors.Join(relErr, perr)
		}
		s.seqBase = deleteSeq + 1
		return s.bookPhase(func(failure domain.FailureKind, gate domain.GateKind) (RunResult, error) {
			return s.failRun(failure, gate)
		})
	}
	if !heldPresent {
		// An unknown slot is held instead: human, changer held,
		// permit unburned. Resumable as PreparedDeletePending
		// once the held state is sorted out.
		return s.pauseHuman(domain.FailureUnknown, domain.GateUnknown)
	}

	deleteStep := StepSpec{
		Key: StepDeleteHeld, IdempotencyClass: domain.IdempotencyOnce,
		Timeout: s.e.onceTimeout,
		Params: domain.StepParams{
			EndpointName: StepDeleteHeld, TargetSlotID: target.SlotID,
			HeldID: held.SlotID, SecretRef: watch.Spec.SecretRef,
		},
	}
	outcome, preFP, _, err := s.dispatchOnceStep(deleteSeq, deleteStep, nil,
		func() (*domain.ConsumedPermit, error) {
			// Consume before the outbound delete POST, after the
			// once intent is journaled (O6). Consumption burns
			// the permit even if dispatch then fails (B15).
			consumeCtx, consumeCancel := context.WithTimeout(s.ctx, s.e.stateTimeout)
			defer consumeCancel()
			permit, cerr := s.e.st.ConsumeDeletePermit(consumeCtx,
				lease.LeaseID, lease.Generation, s.runID, prep.PermitID, held.SlotID)
			if cerr != nil {
				return nil, fmt.Errorf("engine: consume delete permit: %w", cerr)
			}
			if verr := permit.Validate(); verr != nil || permit.HeldID != held.SlotID {
				return nil, fmt.Errorf("engine: consumed permit does not bind held slot")
			}
			return &permit, nil
		})
	if err != nil {
		// Snapshot/intent/consume failure. If the intent landed,
		// the once step is unresolved and the permit may be
		// burned: human, changer held, never retry. Resume is
		// OnceUnproven verify-or-human. The outcome carries any
		// structured gate from the pre-once snapshot.
		res, perr := s.pauseHuman(outcome.Failure, outcome.Gate)
		return res, errors.Join(err, perr)
	}

	// Defense in depth (review-t34 B2): either ambiguity signal
	// routes to VERIFY, never to the explicit-failure path.
	if !outcome.OK && !outcome.Ambiguous &&
		outcome.Failure != domain.FailureAmbiguousSubmit {
		// Explicit delete failure: partial guard first. A changed
		// fingerprint means state moved under a burned permit —
		// partial-effects block — unless the move is exactly the
		// intended end state: slot_unavailable (held already
		// gone, e.g. externally cancelled) with a clean post
		// snapshot (nothing held). That is the burned-permit
		// case (B15): needs_human, no book, no permit reissue.
		// Unchanged means the held slot presumably remains;
		// either way the permit is burned and a human owns the
		// next move.
		postSnap, postFP, postErr := s.snapshot()
		cleanGone := postErr == nil && len(postSnap.Held) == 0 &&
			outcome.Failure == domain.FailureSlotUnavailable &&
			outcome.Gate == domain.GateNone
		partial := postErr != nil ||
			outcome.Failure == domain.FailurePartialEffects ||
			(postFP != preFP && !cleanGone)
		recordOutcome := outcome
		if partial {
			recordOutcome.Failure = domain.FailurePartialEffects
		}
		recordFP := postFP
		if postErr != nil {
			recordFP = outcome.PostFingerprint
			if recordFP == "" {
				recordFP = preFP
			}
		}
		attemptErr := s.recordAttempt(deleteSeq, 1, recordFP, recordOutcome)
		if partial {
			res, perr := s.partialBlocked(recordOutcome.Failure, recordOutcome.Gate)
			return res, errors.Join(attemptErr, perr)
		}
		s.onceUnresolved = false // resolved as failed in the store
		res, perr := s.pauseHuman(outcome.Failure, outcome.Gate)
		return res, errors.Join(attemptErr, perr)
	}

	// Delete success or ambiguous: VERIFY held gone inside grace.
	// Accept nothing-held, or target already held (book phase is
	// then already proven). Held-still-present retries for read
	// lag; a different held slot never accepts.
	if err := s.recordOnceAttempt(deleteSeq, preFP, outcome); err != nil {
		res, perr := s.pauseHuman(domain.FailureAmbiguousSubmit, domain.GateUnknown)
		return res, errors.Join(err, perr)
	}
	verify, failure, gate, verr := s.verifyWithGrace(target.SlotID,
		func(v state.VerifyResult) bool {
			return !v.Verified || bookedAccept(target.SlotID)(v)
		})
	if verr != nil || failure != domain.FailureNone {
		res, perr := s.pauseHuman(domain.FailureAmbiguousSubmit, gate)
		res.Verify = &verify
		return res, perr
	}
	if bookedAccept(target.SlotID)(verify) {
		return s.finishBooked(verify)
	}
	if verify.Verified {
		// Something is still held (the old slot or an unknown
		// one): booking over it would double-book. Human,
		// changer held. Resume is OnceUnproven verify-or-human
		// until the held state resolves.
		res, perr := s.pauseHuman(domain.FailureAmbiguousSubmit, gate)
		res.Verify = &verify
		return res, perr
	}
	// Held proven gone. The delete once step is resolved; the
	// book once step becomes the unresolved-once concern.
	s.onceUnresolved = false

	s.seqBase = deleteSeq + 1
	return s.bookPhase(func(failure domain.FailureKind, gate domain.GateKind) (RunResult, error) {
		// Delete succeeded, book failed cleanly: slot lost.
		// Changer lease stays held for owner force-release.
		return s.complete(domain.StatusChangeSlotLostNeedsHuman, nil, failure, gate)
	})
}
