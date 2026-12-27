// T1.3a2 tests (PLAN.md Rev 7): PLAN-named
// TestOrphanResolutionMatrix, TestCompleteRunForbidsFailedWithAmbiguousOnce,
// TestVerifyOnlyFailedDoesNotUnblockOrphan,
// TestRecordStepIntentForbidsSecondOnceAttempt,
// TestReconcileFinalStatusTableAndAmbiguousOnceUpgrade,
// TestReconcileMonotonicityAndExpiredBudgetFloor, plus transition
// table / pause cap / owner-clear / partial-effects coverage.
package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

// stageSagaRun inserts a run and points the fixture watch's lease at
// it as an unexpired saga (lease-x, generation 1, matching
// insertRun's lease fields).
func stageSagaRun(t *testing.T, s *Store, runID, kind, status string) {
	t.Helper()
	insertRun(t, s, runID, fixtureWatchID, status)
	execSQL(t, s, `UPDATE runs SET run_kind = ? WHERE run_id = ?`, kind, runID)
	now := s.nowMS()
	execSQL(t, s, `UPDATE leases SET lease_id = 'lease-x', holder_node_id = ?,
		client_claim_token = 'tok-saga', generation = 1, phase = 'saga',
		active_run_id = ?, claimed_at_ms = ?, lease_ttl_ms = 120000,
		expires_at_ms = ?, updated_at_ms = ? WHERE watch_id = ?`,
		fixtureNodeID, runID, now, now+120000, now, fixtureWatchID)
}

// stageHistoricalRun inserts a run with no live lease (partitioned
// executor uploading later); insertRun already stamps lease-x/gen1.
func stageHistoricalRun(t *testing.T, s *Store, runID, kind, status string) {
	t.Helper()
	insertRun(t, s, runID, fixtureWatchID, status)
	execSQL(t, s, `UPDATE runs SET run_kind = ? WHERE run_id = ?`, kind, runID)
}

func stepIntent(runID string, seq, attemptNo int, key string, class domain.IdempotencyClass) state.StepIntentReq {
	return state.StepIntentReq{
		LeaseID: "lease-x", LeaseGen: 1, RunID: runID, Seq: seq,
		AttemptNo: attemptNo, StepKey: key, IdempotencyClass: class,
		Tier: domain.TierDeterministic, PreFingerprint: "fp-pre",
		Params: domain.StepParams{EndpointName: "book_submit", TargetSlotID: "slot-target"},
	}
}

func stepAttempt(runID string, seq, attemptNo int, failure domain.FailureKind, postFP string) state.StepAttemptReq {
	return state.StepAttemptReq{
		LeaseID: "lease-x", LeaseGen: 1, RunID: runID, Seq: seq,
		AttemptNo: attemptNo, PostFingerprint: postFP, Failure: failure,
		Gate: domain.GateNone, OutcomeHash: "outcome-1",
	}
}

func bookedVerify(heldID string) *state.VerifyResult {
	return &state.VerifyResult{
		Verified: true, HeldID: heldID, ObservedSlotID: "slot-target",
		EvidenceHash: "evidence-1",
	}
}

func runStatus(t *testing.T, s *Store, runID string) string {
	t.Helper()
	return queryString(t, s, `SELECT status FROM runs WHERE run_id = ?`, runID)
}

func watchLifecycle(t *testing.T, s *Store) string {
	t.Helper()
	return queryString(t, s, `SELECT lifecycle_state FROM watches WHERE watch_id = ?`, fixtureWatchID)
}

func outboxCount(t *testing.T, s *Store, dedupeKey string) int64 {
	t.Helper()
	return queryInt(t, s, `SELECT COUNT(*) FROM outbox WHERE dedupe_key = ?`, dedupeKey)
}

func TestOrphanResolutionMatrix(t *testing.T) {
	ctx := context.Background()
	stageOrphans := func(t *testing.T, s *Store) {
		t.Helper()
		insertRun(t, s, "orphan-1", fixtureWatchID, "orphaned")
		insertRun(t, s, "orphan-2", fixtureWatchID, "orphaned")
		stageSagaRun(t, s, "verify-1", "verify_only", "running")
	}
	assertLinked := func(t *testing.T, s *Store) {
		t.Helper()
		for _, orphan := range []string{"orphan-1", "orphan-2"} {
			if got := queryString(t, s,
				`SELECT orphan_resolved_by_run_id FROM runs WHERE run_id = ?`, orphan); got != "verify-1" {
				t.Errorf("%s resolved_by = %q, want verify-1", orphan, got)
			}
			if n := queryInt(t, s,
				`SELECT COUNT(*) FROM runs WHERE run_id = ? AND retain_until_ms IS NOT NULL`, orphan); n != 1 {
				t.Errorf("%s retain_until_ms not set", orphan)
			}
		}
	}

	t.Run("verified target booked", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		stageOrphans(t, s)
		if _, err := s.CompleteRun(ctx, fixtureNodeID, "lease-x", 1, "verify-1",
			domain.StatusBooked, bookedVerify("held-1"), domain.FailureNone, nil); err != nil {
			t.Fatalf("CompleteRun booked: %v", err)
		}
		assertLinked(t, s)
		if got := watchLifecycle(t, s); got != "booked" {
			t.Errorf("watch lifecycle = %s, want booked", got)
		}
		if got := queryString(t, s, `SELECT booked_held_id FROM watches WHERE watch_id = ?`, fixtureWatchID); got != "held-1" {
			t.Errorf("booked_held_id = %q, want held-1", got)
		}
		if n := outboxCount(t, s, "booked:"+fixtureWatchID+":verify-1"); n != 1 {
			t.Errorf("booked outbox count = %d, want 1", n)
		}
		if got := queryString(t, s, `SELECT phase FROM leases WHERE watch_id = ?`, fixtureWatchID); got != "idle" {
			t.Errorf("lease phase = %s, want idle", got)
		}
		if n := queryInt(t, s, `SELECT saga_completed_gen FROM leases WHERE watch_id = ?`, fixtureWatchID); n != 1 {
			t.Errorf("saga_completed_gen = %d, want 1 (burned)", n)
		}
		if n := queryInt(t, s, `SELECT COUNT(*) FROM leases WHERE watch_id = ? AND client_claim_token IS NULL AND holder_node_id IS NULL AND active_run_id IS NULL AND expires_at_ms = 0`, fixtureWatchID); n != 1 {
			t.Errorf("lease exit fields not cleared")
		}
	})

	t.Run("verified different slot stand_down", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		stageOrphans(t, s)
		verify := &state.VerifyResult{Verified: true, HeldID: "held-2", ObservedSlotID: "slot-other"}
		if _, err := s.CompleteRun(ctx, fixtureNodeID, "lease-x", 1, "verify-1",
			domain.StatusVerifiedClear, verify, domain.FailureNone, nil); err != nil {
			t.Fatalf("CompleteRun verified_clear: %v", err)
		}
		assertLinked(t, s)
		if got := watchLifecycle(t, s); got != "stand_down" {
			t.Errorf("watch lifecycle = %s, want stand_down", got)
		}
		if got := queryString(t, s, `SELECT booked_held_id FROM watches WHERE watch_id = ?`, fixtureWatchID); got != "held-2" {
			t.Errorf("booked_held_id = %q, want held-2", got)
		}
		if n := queryInt(t, s, `SELECT COUNT(*) FROM outbox WHERE severity = 'NOTICE' AND kind = 'verified_clear_different_slot'`); n != 1 {
			t.Errorf("different-slot NOTICE count = %d, want 1", n)
		}
	})

	t.Run("verified nothing held watching", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		stageOrphans(t, s)
		execSQL(t, s, `UPDATE watches SET lifecycle_state = 'stand_down' WHERE watch_id = ?`, fixtureWatchID)
		verify := &state.VerifyResult{Verified: false}
		if _, err := s.CompleteRun(ctx, fixtureNodeID, "lease-x", 1, "verify-1",
			domain.StatusVerifiedClear, verify, domain.FailureNone, nil); err != nil {
			t.Fatalf("CompleteRun verified_clear: %v", err)
		}
		assertLinked(t, s)
		if got := watchLifecycle(t, s); got != "watching" {
			t.Errorf("watch lifecycle = %s, want watching (unblocked)", got)
		}
	})

	t.Run("sibling orphan same target linked different target not", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		now := s.nowMS()
		for _, w := range []string{"watch-sibling-1", "watch-sibling-2"} {
			execSQL(t, s, `INSERT INTO watches
				(watch_id, provider, account_id, target_key, enabled, lifecycle_state, mode,
				 floor_at_ms, config_json, updated_at_ms)
				VALUES (?, ?, ?, ?, 0, 'paused', 'ASK', ?, '{}', ?)`,
				w, fixtureProvider, fixtureAccountID, "event-"+w,
				domain.UnixMilliUTC(fixtureFloorAt), now)
		}
		insertRun(t, s, "orphan-sibling-same", "watch-sibling-1", "orphaned")
		insertRun(t, s, "orphan-sibling-diff", "watch-sibling-2", "orphaned")
		execSQL(t, s, `UPDATE runs SET target_slot_id = 'slot-other' WHERE run_id = 'orphan-sibling-diff'`)
		stageSagaRun(t, s, "verify-1", "verify_only", "running")
		if _, err := s.CompleteRun(ctx, fixtureNodeID, "lease-x", 1, "verify-1",
			domain.StatusVerifiedClear, &state.VerifyResult{Verified: false}, domain.FailureNone, nil); err != nil {
			t.Fatalf("CompleteRun verified_clear: %v", err)
		}
		if got := queryString(t, s, `SELECT orphan_resolved_by_run_id FROM runs WHERE run_id = 'orphan-sibling-same'`); got != "verify-1" {
			t.Errorf("sibling same-target orphan resolved_by = %q, want verify-1", got)
		}
		if got := queryString(t, s, `SELECT orphan_resolved_by_run_id FROM runs WHERE run_id = 'orphan-sibling-diff'`); got != "" {
			t.Errorf("sibling different-target orphan resolved_by = %q, want unresolved", got)
		}
	})
}

func TestCompleteRunForbidsFailedWithAmbiguousOnce(t *testing.T) {
	ctx := context.Background()

	t.Run("ambiguous attempt", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		stageSagaRun(t, s, "run-1", "book", "running")
		if _, err := s.RecordStepIntent(ctx, fixtureNodeID,
			stepIntent("run-1", 1, 1, "submit", domain.IdempotencyOnce), nil); err != nil {
			t.Fatalf("RecordStepIntent: %v", err)
		}
		attempt := stepAttempt("run-1", 1, 1, domain.FailureAmbiguousSubmit, "fp-pre")
		attempt.Ambiguous = true
		if _, err := s.RecordStepAttempt(ctx, fixtureNodeID, attempt, nil); err != nil {
			t.Fatalf("RecordStepAttempt: %v", err)
		}
		if got := queryString(t, s, `SELECT status FROM run_steps WHERE run_id = 'run-1'`); got != "ambiguous" {
			t.Fatalf("step status = %s, want ambiguous", got)
		}
		for _, status := range []domain.RunStatus{domain.StatusFailed, domain.StatusVerifiedClear} {
			_, err := s.CompleteRun(ctx, fixtureNodeID, "lease-x", 1, "run-1",
				status, &state.VerifyResult{Verified: false}, domain.FailureAmbiguousSubmit, nil)
			if !errors.Is(err, ErrUnresolvedOnceMustVerifyOrHuman) {
				t.Errorf("CompleteRun %s err = %v, want ErrUnresolvedOnceMustVerifyOrHuman", status, err)
			}
		}
		if got := runStatus(t, s, "run-1"); got != "running" {
			t.Errorf("run status = %s, want still running after rejected completes", got)
		}
		// OpenPause is an allowed exit with an unresolved once.
		pause, _, err := s.OpenPause(ctx, fixtureNodeID, "lease-x", 1,
			state.PauseOpenInput{RunID: "run-1", Gate: domain.GateUnknown}, nil)
		if err != nil {
			t.Fatalf("OpenPause with unresolved once: %v", err)
		}
		if pause.Status != domain.PauseOpen {
			t.Errorf("pause status = %s, want open", pause.Status)
		}
		if got := runStatus(t, s, "run-1"); got != "needs_human" {
			t.Errorf("run status = %s, want needs_human", got)
		}
	})

	t.Run("intent dispatched booked verify still allowed", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		stageSagaRun(t, s, "run-1", "book", "running")
		if _, err := s.RecordStepIntent(ctx, fixtureNodeID,
			stepIntent("run-1", 1, 1, "submit", domain.IdempotencyOnce), nil); err != nil {
			t.Fatalf("RecordStepIntent: %v", err)
		}
		if _, err := s.CompleteRun(ctx, fixtureNodeID, "lease-x", 1, "run-1",
			domain.StatusFailed, nil, domain.FailureTransientNet, nil); !errors.Is(err, ErrUnresolvedOnceMustVerifyOrHuman) {
			t.Fatalf("CompleteRun failed err = %v, want ErrUnresolvedOnceMustVerifyOrHuman", err)
		}
		if _, err := s.CompleteRun(ctx, fixtureNodeID, "lease-x", 1, "run-1",
			domain.StatusBooked, bookedVerify("held-1"), domain.FailureNone, nil); err != nil {
			t.Fatalf("CompleteRun booked with verify: %v", err)
		}
		if got := watchLifecycle(t, s); got != "booked" {
			t.Errorf("watch lifecycle = %s, want booked", got)
		}
	})
}

func TestVerifyOnlyFailedDoesNotUnblockOrphan(t *testing.T) {
	ctx := context.Background()
	s, _, _ := openLeaseStore(t)
	insertRun(t, s, "orphan-1", fixtureWatchID, "orphaned")
	stageSagaRun(t, s, "verify-1", "verify_only", "running")
	if _, err := s.CompleteRun(ctx, fixtureNodeID, "lease-x", 1, "verify-1",
		domain.StatusFailed, nil, domain.FailureTransientNet, nil); err != nil {
		t.Fatalf("CompleteRun failed: %v", err)
	}
	if got := queryString(t, s, `SELECT orphan_resolved_by_run_id FROM runs WHERE run_id = 'orphan-1'`); got != "" {
		t.Errorf("orphan resolved_by = %q, want still unresolved", got)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM runs WHERE run_id = 'orphan-1' AND retain_until_ms IS NULL`); n != 1 {
		t.Errorf("orphan retain_until_ms set on verify failure")
	}
	if got := runStatus(t, s, "orphan-1"); got != "orphaned" {
		t.Errorf("orphan status = %s, want orphaned", got)
	}
}

func TestRecordStepIntentForbidsSecondOnceAttempt(t *testing.T) {
	ctx := context.Background()
	s, _, _ := openLeaseStore(t)
	stageSagaRun(t, s, "run-1", "book", "running")
	intent := stepIntent("run-1", 1, 1, "submit", domain.IdempotencyOnce)
	if _, err := s.RecordStepIntent(ctx, fixtureNodeID, intent, nil); err != nil {
		t.Fatalf("RecordStepIntent once: %v", err)
	}
	if _, err := s.RecordStepIntent(ctx, fixtureNodeID, intent, nil); !errors.Is(err, ErrOnceStepNoRetry) {
		t.Errorf("duplicate once intent err = %v, want ErrOnceStepNoRetry", err)
	}
	second := stepIntent("run-1", 2, 2, "submit-again", domain.IdempotencyOnce)
	if _, err := s.RecordStepIntent(ctx, fixtureNodeID, second, nil); !errors.Is(err, ErrOnceStepNoRetry) {
		t.Errorf("once attempt_no 2 err = %v, want ErrOnceStepNoRetry", err)
	}
	dupKey := stepIntent("run-1", 2, 1, "submit", domain.IdempotencyOnce)
	if _, err := s.RecordStepIntent(ctx, fixtureNodeID, dupKey, nil); !errors.Is(err, ErrOnceStepNoRetry) {
		t.Errorf("once duplicate step_key err = %v, want ErrOnceStepNoRetry", err)
	}

	// Tier monotonicity + attempt-without-intent + conflicting outcome.
	read := stepIntent("run-1", 5, 1, "read-state", domain.IdempotencyRead)
	read.Tier = domain.TierAgentStep
	if _, err := s.RecordStepIntent(ctx, fixtureNodeID, read, nil); err != nil {
		t.Fatalf("RecordStepIntent read: %v", err)
	}
	if _, err := s.RecordStepAttempt(ctx, fixtureNodeID,
		stepAttempt("run-1", 5, 1, domain.FailureTransientNet, "fp-pre"), nil); err != nil {
		t.Fatalf("RecordStepAttempt read: %v", err)
	}
	retry := stepIntent("run-1", 5, 2, "read-state", domain.IdempotencyRead)
	if _, err := s.RecordStepIntent(ctx, fixtureNodeID, retry, nil); !errors.Is(err, ErrTierRegression) {
		t.Errorf("tier regression err = %v, want ErrTierRegression", err)
	}
	if _, err := s.RecordStepAttempt(ctx, fixtureNodeID,
		stepAttempt("run-1", 9, 1, domain.FailureNone, "fp-pre"), nil); !errors.Is(err, ErrAttemptWithoutIntent) {
		t.Errorf("attempt without intent err = %v, want ErrAttemptWithoutIntent", err)
	}
	conflict := stepAttempt("run-1", 5, 1, domain.FailureNone, "fp-pre")
	if _, err := s.RecordStepAttempt(ctx, fixtureNodeID, conflict, nil); !errors.Is(err, ErrStepAttemptConflict) {
		t.Errorf("conflicting duplicate attempt err = %v, want ErrStepAttemptConflict", err)
	}
	if got := queryString(t, s, `SELECT max_tier_reached FROM runs WHERE run_id = 'run-1'`); got != "agent_step" {
		t.Errorf("max_tier_reached = %s, want agent_step", got)
	}

	// verify_only rejects mutating classes.
	s2, _, _ := openLeaseStore(t)
	stageSagaRun(t, s2, "verify-1", "verify_only", "running")
	if _, err := s2.RecordStepIntent(ctx, fixtureNodeID,
		stepIntent("verify-1", 1, 1, "submit", domain.IdempotencyOnce), nil); !errors.Is(err, ErrInvalidRunRequest) {
		t.Errorf("verify_only once intent err = %v, want ErrInvalidRunRequest", err)
	}
}

func TestRunsCompleteTransitionTable(t *testing.T) {
	ctx := context.Background()

	t.Run("forbidden targets", func(t *testing.T) {
		for _, tc := range []struct {
			kind   string
			status domain.RunStatus
		}{
			{"book", domain.StatusVerifiedClear},
			{"book", domain.StatusChangeSlotLostNeedsHuman},
			{"book", domain.StatusNeedsHuman},
			{"book", domain.StatusCancelledByOwner},
			{"book", domain.StatusOrphaned},
			{"change", domain.StatusVerifiedClear},
			{"verify_only", domain.StatusPartialEffectsBlocked},
			{"verify_only", domain.StatusChangeSlotLostNeedsHuman},
		} {
			s, _, _ := openLeaseStore(t)
			stageSagaRun(t, s, "run-1", tc.kind, "running")
			_, err := s.CompleteRun(ctx, fixtureNodeID, "lease-x", 1, "run-1",
				tc.status, bookedVerify("held-1"), domain.FailureNone, nil)
			if !errors.Is(err, ErrInvalidRunTransition) {
				t.Errorf("%s -> %s err = %v, want ErrInvalidRunTransition", tc.kind, tc.status, err)
			}
		}
	})

	t.Run("booked requires verify match", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		stageSagaRun(t, s, "run-1", "book", "running")
		bad := &state.VerifyResult{Verified: true, HeldID: "held-1", ObservedSlotID: "slot-other"}
		if _, err := s.CompleteRun(ctx, fixtureNodeID, "lease-x", 1, "run-1",
			domain.StatusBooked, bad, domain.FailureNone, nil); !errors.Is(err, ErrVerifyMismatch) {
			t.Errorf("booked wrong slot err = %v, want ErrVerifyMismatch", err)
		}
	})

	t.Run("change booked releases changer, slot lost keeps it", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		stageSagaRun(t, s, "run-1", "change", "running")
		execSQL(t, s, `INSERT INTO changer_leases (provider, account_id, lease_id, holder_run_id, acquired_at_ms)
			VALUES (?, ?, 'changer-1', 'run-1', ?)`, fixtureProvider, fixtureAccountID, s.nowMS())
		if _, err := s.CompleteRun(ctx, fixtureNodeID, "lease-x", 1, "run-1",
			domain.StatusChangeSlotLostNeedsHuman, nil, domain.FailureSlotUnavailable, nil); err != nil {
			t.Fatalf("CompleteRun change_slot_lost: %v", err)
		}
		if got := watchLifecycle(t, s); got != "stand_down" {
			t.Errorf("watch = %s, want stand_down", got)
		}
		if n := queryInt(t, s, `SELECT COUNT(*) FROM changer_leases WHERE holder_run_id = 'run-1'`); n != 1 {
			t.Errorf("changer lease released on slot-lost, want kept")
		}
		if n := queryInt(t, s, `SELECT COUNT(*) FROM outbox WHERE severity = 'LOUD' AND kind = 'change_slot_lost'`); n != 1 {
			t.Errorf("change-lost LOUD count = %d, want 1", n)
		}
		if n := queryInt(t, s, `SELECT COUNT(*) FROM runs WHERE run_id = 'run-1' AND retain_until_ms IS NULL`); n != 1 {
			t.Errorf("change-lost run retain_until set, want NULL")
		}
	})
}

func TestRecordStepAttemptPartialEffectsReadExempt(t *testing.T) {
	ctx := context.Background()

	t.Run("read fingerprint move is not partial", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		stageSagaRun(t, s, "run-1", "book", "running")
		if _, err := s.RecordStepIntent(ctx, fixtureNodeID,
			stepIntent("run-1", 1, 1, "read", domain.IdempotencyRead), nil); err != nil {
			t.Fatal(err)
		}
		if _, err := s.RecordStepAttempt(ctx, fixtureNodeID,
			stepAttempt("run-1", 1, 1, domain.FailureTransientNet, "fp-changed"), nil); err != nil {
			t.Fatal(err)
		}
		if got := runStatus(t, s, "run-1"); got != "running" {
			t.Errorf("run = %s, want running", got)
		}
		if n := queryInt(t, s, `SELECT replay_forbidden FROM runs WHERE run_id = 'run-1'`); n != 0 {
			t.Errorf("replay_forbidden = %d, want 0 for read step", n)
		}
	})

	t.Run("mutating fingerprint move blocks and finalizes", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		stageSagaRun(t, s, "run-1", "book", "running")
		if _, err := s.RecordStepIntent(ctx, fixtureNodeID,
			stepIntent("run-1", 1, 1, "write", domain.IdempotencyIdempotentWrite), nil); err != nil {
			t.Fatal(err)
		}
		if _, err := s.RecordStepAttempt(ctx, fixtureNodeID,
			stepAttempt("run-1", 1, 1, domain.FailureTransientNet, "fp-changed"), nil); err != nil {
			t.Fatal(err)
		}
		if got := runStatus(t, s, "run-1"); got != "partial_effects_blocked" {
			t.Errorf("run = %s, want partial_effects_blocked", got)
		}
		if n := queryInt(t, s, `SELECT replay_forbidden FROM runs WHERE run_id = 'run-1'`); n != 1 {
			t.Errorf("replay_forbidden = %d, want 1", n)
		}
		if got := watchLifecycle(t, s); got != "stand_down" {
			t.Errorf("watch = %s, want stand_down", got)
		}
		if n := queryInt(t, s, `SELECT COUNT(*) FROM outbox WHERE severity = 'LOUD' AND kind = 'partial_effects'`); n != 1 {
			t.Errorf("partial LOUD count = %d, want 1", n)
		}
		// Lease-releasing finalize.
		if _, err := s.CompleteRun(ctx, fixtureNodeID, "lease-x", 1, "run-1",
			domain.StatusPartialEffectsBlocked, nil, domain.FailurePartialEffects, nil); err != nil {
			t.Fatalf("CompleteRun partial finalize: %v", err)
		}
		if got := queryString(t, s, `SELECT phase FROM leases WHERE watch_id = ?`, fixtureWatchID); got != "idle" {
			t.Errorf("lease phase = %s, want idle", got)
		}
		if n := queryInt(t, s, `SELECT COUNT(*) FROM outbox WHERE kind = 'partial_effects'`); n != 1 {
			t.Errorf("partial outbox duplicated on finalize: %d", n)
		}
	})
}

func TestPausesOpenPollExpireCap(t *testing.T) {
	ctx := context.Background()
	s, clk, _ := openLeaseStore(t)
	stageSagaRun(t, s, "run-1", "book", "running")
	// 550s of the 600s run pause budget already consumed.
	execSQL(t, s, `UPDATE runs SET total_paused_ms = 550000 WHERE run_id = 'run-1'`)
	pause, _, err := s.OpenPause(ctx, fixtureNodeID, "lease-x", 1,
		state.PauseOpenInput{RunID: "run-1", Gate: domain.GateCaptcha}, nil)
	if err != nil {
		t.Fatalf("OpenPause: %v", err)
	}
	if want := clk.Now().Add(50 * time.Second); !pause.HardDeadline.Equal(want) {
		t.Errorf("hard_deadline = %s, want %s (remaining budget cap)", pause.HardDeadline, want)
	}
	if got := runStatus(t, s, "run-1"); got != "needs_human" {
		t.Errorf("run = %s, want needs_human", got)
	}
	if n := outboxCount(t, s, "pause:"+pause.PauseID); n != 1 {
		t.Errorf("pause LOUD outbox count = %d, want 1", n)
	}
	polled, err := s.PollPause(ctx, fixtureNodeID, pause.PauseID)
	if err != nil || polled.Status != domain.PauseOpen {
		t.Fatalf("PollPause = %+v, %v", polled, err)
	}
	if _, err := s.PollPause(ctx, fixtureNodeID, "pause-nope"); !errors.Is(err, ErrPauseNotFound) {
		t.Errorf("PollPause unknown err = %v, want ErrPauseNotFound", err)
	}

	clk.Advance(51 * time.Second)
	expired, err := s.ExpireOverduePauses(ctx)
	if err != nil {
		t.Fatalf("ExpireOverduePauses: %v", err)
	}
	if len(expired) != 1 || expired[0] != pause.PauseID {
		t.Errorf("expired = %v, want [%s]", expired, pause.PauseID)
	}
	if got := queryString(t, s, `SELECT status FROM pauses WHERE pause_id = ?`, pause.PauseID); got != "expired" {
		t.Errorf("pause status = %s, want expired", got)
	}
	if n := queryInt(t, s, `SELECT total_paused_ms FROM runs WHERE run_id = 'run-1'`); n != 600000 {
		t.Errorf("total_paused_ms = %d, want 600000 (capped wait accumulated)", n)
	}
	// G0: zero unresolved once steps, so expiry terminalizes the
	// needs_human run as expired (unblocking the account); the
	// unresolved-once hold case is covered in g0_needs_human_test.go.
	if got := runStatus(t, s, "run-1"); got != "expired" {
		t.Errorf("run after pause expiry = %s, want expired (G0 zero-unresolved-once exit)", got)
	}
	// Second sweep is a no-op (single ObserveHumanWait / accumulation).
	expired, err = s.ExpireOverduePauses(ctx)
	if err != nil || len(expired) != 0 {
		t.Errorf("second ExpireOverduePauses = %v, %v; want empty", expired, err)
	}
	if n := queryInt(t, s, `SELECT total_paused_ms FROM runs WHERE run_id = 'run-1'`); n != 600000 {
		t.Errorf("total_paused_ms after second sweep = %d, want 600000", n)
	}

	// Budget exhausted: no new pause may open.
	s2, _, _ := openLeaseStore(t)
	stageSagaRun(t, s2, "run-1", "book", "running")
	execSQL(t, s2, `UPDATE runs SET total_paused_ms = max_total_pause_ms WHERE run_id = 'run-1'`)
	if _, _, err := s2.OpenPause(ctx, fixtureNodeID, "lease-x", 1,
		state.PauseOpenInput{RunID: "run-1", Gate: domain.GateOTP}, nil); !errors.Is(err, ErrPauseBudgetExhausted) {
		t.Errorf("OpenPause exhausted err = %v, want ErrPauseBudgetExhausted", err)
	}
}

func TestOwnerClearRun(t *testing.T) {
	ctx := context.Background()
	s, _, _ := openLeaseStore(t)
	insertRun(t, s, "orphan-1", fixtureWatchID, "orphaned")
	execSQL(t, s, `INSERT INTO run_steps
		(step_id, run_id, seq, step_key, idempotency_class, current_tier,
		 pre_fingerprint, params_json, status, created_at_ms)
		VALUES ('step-1', 'orphan-1', 1, 'submit', 'once', 'deterministic',
		        'fp', '{}', 'ambiguous', ?)`, s.nowMS())
	execSQL(t, s, `UPDATE watches SET lifecycle_state = 'stand_down' WHERE watch_id = ?`, fixtureWatchID)
	if _, err := s.OwnerClearRun(ctx, "owner-1", "orphan-1", "verified_manually", true, nil); err != nil {
		t.Fatalf("OwnerClearRun: %v", err)
	}
	if got := runStatus(t, s, "orphan-1"); got != "cancelled_by_owner" {
		t.Errorf("run = %s, want cancelled_by_owner", got)
	}
	if got := queryString(t, s, `SELECT orphan_cleared_by_owner FROM runs WHERE run_id = 'orphan-1'`); got != "owner-1" {
		t.Errorf("orphan_cleared_by_owner = %q, want owner-1", got)
	}
	if got := queryString(t, s, `SELECT status FROM run_steps WHERE step_id = 'step-1'`); got != "failed" {
		t.Errorf("step = %s, want failed", got)
	}
	if got := watchLifecycle(t, s); got != "watching" {
		t.Errorf("watch = %s, want watching (resume)", got)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM audit_log WHERE action = 'owner_clear_run' AND target_id = 'orphan-1'`); n != 1 {
		t.Errorf("audit rows = %d, want 1", n)
	}
	if _, err := s.OwnerClearRun(ctx, "owner-1", "orphan-1", "again", true, nil); !errors.Is(err, ErrRunNotOwnerClearable) {
		t.Errorf("second OwnerClearRun err = %v, want ErrRunNotOwnerClearable", err)
	}
}

func TestReconcileFinalStatusTableAndAmbiguousOnceUpgrade(t *testing.T) {
	ctx := context.Background()
	reconcile := func(t *testing.T, s *Store, req state.ReconcileBatchReq) (state.ReconcileBatchResp, error) {
		t.Helper()
		resp, _, err := s.ReconcileHistoricalRun(ctx, fixtureNodeID, req, nil)
		return resp, err
	}
	baseReq := func(runID string) state.ReconcileBatchReq {
		return state.ReconcileBatchReq{RunID: runID, LeaseID: "lease-x", LeaseGeneration: 1}
	}

	t.Run("failed with unconfirmed once upgrades to orphaned", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		stageHistoricalRun(t, s, "run-1", "book", "running")
		req := baseReq("run-1")
		req.Intents = []state.StepIntentReq{stepIntent("run-1", 1, 1, "submit", domain.IdempotencyOnce)}
		req.FinalStatus = domain.StatusFailed
		req.Failure = domain.FailureTransientNet
		resp, err := reconcile(t, s, req)
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if resp.AcceptedCount != 1 {
			t.Errorf("AcceptedCount = %d, want 1", resp.AcceptedCount)
		}
		if got := runStatus(t, s, "run-1"); got != "orphaned" {
			t.Errorf("run = %s, want orphaned (never terminalize ambiguous once)", got)
		}
		if got := queryString(t, s, `SELECT status FROM run_steps WHERE run_id = 'run-1'`); got != "ambiguous" {
			t.Errorf("step = %s, want ambiguous", got)
		}
		if n := outboxCount(t, s, "orphan:run-1"); n != 1 {
			t.Errorf("orphan NOTICE count = %d, want 1", n)
		}
		if n := queryInt(t, s, `SELECT COUNT(*) FROM runs WHERE run_id = 'run-1' AND retain_until_ms IS NULL`); n != 1 {
			t.Errorf("orphaned run retain_until set, want NULL")
		}
	})

	t.Run("booked duplicate held stand_down", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		stageHistoricalRun(t, s, "run-1", "book", "orphaned")
		execSQL(t, s, `UPDATE watches SET booked_held_id = 'held-old' WHERE watch_id = ?`, fixtureWatchID)
		req := baseReq("run-1")
		req.FinalStatus = domain.StatusBooked
		req.Verify = bookedVerify("held-new")
		resp, err := reconcile(t, s, req)
		if err != nil {
			t.Fatalf("Reconcile booked: %v", err)
		}
		if !resp.DuplicateBooked {
			t.Errorf("DuplicateBooked = false, want true")
		}
		if got := watchLifecycle(t, s); got != "stand_down" {
			t.Errorf("watch = %s, want stand_down", got)
		}
		if got := queryString(t, s, `SELECT booked_held_id FROM watches WHERE watch_id = ?`, fixtureWatchID); got != "held-old" {
			t.Errorf("booked_held_id = %q, want held-old untouched", got)
		}
		if n := queryInt(t, s, `SELECT COUNT(*) FROM outbox WHERE severity = 'LOUD' AND kind = 'duplicate_booked'`); n != 1 {
			t.Errorf("duplicate-booked LOUD count = %d, want 1", n)
		}
	})

	t.Run("booked normal and needs_human", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		stageHistoricalRun(t, s, "run-1", "book", "running")
		req := baseReq("run-1")
		req.Intents = []state.StepIntentReq{stepIntent("run-1", 1, 1, "submit", domain.IdempotencyOnce)}
		req.Attempts = []state.StepAttemptReq{stepAttempt("run-1", 1, 1, domain.FailureNone, "fp-post")}
		req.FinalStatus = domain.StatusBooked
		req.Verify = bookedVerify("held-1")
		resp, err := reconcile(t, s, req)
		if err != nil {
			t.Fatalf("Reconcile booked: %v", err)
		}
		if resp.DuplicateBooked || resp.AcceptedCount != 2 {
			t.Errorf("resp = %+v, want AcceptedCount 2, no duplicate", resp)
		}
		if got := watchLifecycle(t, s); got != "booked" {
			t.Errorf("watch = %s, want booked", got)
		}
		// Identical re-upload is idempotent (terminal monotonicity).
		if _, err := reconcile(t, s, req); err != nil {
			t.Fatalf("Reconcile re-upload: %v", err)
		}

		s2, _, _ := openLeaseStore(t)
		stageHistoricalRun(t, s2, "run-1", "book", "running")
		req2 := baseReq("run-1")
		req2.FinalStatus = domain.StatusNeedsHuman
		if _, err := reconcile(t, s2, req2); err != nil {
			t.Fatalf("Reconcile needs_human: %v", err)
		}
		if got := watchLifecycle(t, s2); got != "stand_down" {
			t.Errorf("watch = %s, want stand_down", got)
		}
		if n := queryInt(t, s2, `SELECT COUNT(*) FROM outbox WHERE severity = 'LOUD' AND kind = 'needs_human'`); n != 1 {
			t.Errorf("needs_human LOUD count = %d, want 1", n)
		}
		if n := queryInt(t, s2, `SELECT COUNT(*) FROM runs WHERE run_id = 'run-1' AND retain_until_ms IS NULL`); n != 1 {
			t.Errorf("needs_human retain_until set, want NULL")
		}
	})

	t.Run("conflicts gaps and invalid final status", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		stageHistoricalRun(t, s, "run-1", "book", "running")
		req := baseReq("run-1")
		req.Attempts = []state.StepAttemptReq{stepAttempt("run-1", 1, 1, domain.FailureNone, "fp")}
		if _, err := reconcile(t, s, req); !errors.Is(err, ErrAttemptWithoutIntent) {
			t.Errorf("attempt without intent err = %v, want ErrAttemptWithoutIntent", err)
		}
		req = baseReq("run-1")
		req.FinalStatus = domain.StatusCancelledByOwner
		if _, err := reconcile(t, s, req); !errors.Is(err, ErrInvalidRunTransition) {
			t.Errorf("final cancelled_by_owner err = %v, want ErrInvalidRunTransition", err)
		}
		req = baseReq("run-1")
		intent := stepIntent("run-1", 1, 1, "submit", domain.IdempotencyOnce)
		req.Intents = []state.StepIntentReq{intent}
		if _, err := reconcile(t, s, req); err != nil {
			t.Fatalf("Reconcile intent: %v", err)
		}
		conflicting := intent
		conflicting.Params = domain.StepParams{EndpointName: "other", TargetSlotID: "slot-target"}
		req.Intents = []state.StepIntentReq{conflicting}
		if _, err := reconcile(t, s, req); !errors.Is(err, ErrReconcileConflict) {
			t.Errorf("conflicting params err = %v, want ErrReconcileConflict", err)
		}
		// Wrong historical lease identity is fenced.
		req = baseReq("run-1")
		req.LeaseGeneration = 99
		if _, err := reconcile(t, s, req); !errors.Is(err, ErrLeaseFenced) {
			t.Errorf("wrong generation err = %v, want ErrLeaseFenced", err)
		}
	})
}

func TestReconcileMonotonicityAndExpiredBudgetFloor(t *testing.T) {
	ctx := context.Background()
	s, _, _ := openLeaseStore(t)
	// Token/min floors: in 2000 micros/1K, min floor 3000.
	setPolicy(t, s, 0, func(spec *domain.PolicySpec) {
		spec.Budgets["default"] = domain.BudgetPolicy{
			WindowKind: domain.WindowKindUTCDay, CapMicros: 1_000_000,
			DefaultReserveMicros: 5000, MinCostFloorMicros: 3000,
			InputTokenMicrosPer1K: 2000, OutputTokenMicrosPer1K: 4000,
		}
	})
	stageHistoricalRun(t, s, "run-1", "book", "booked")
	now := s.nowMS()
	for _, entry := range []struct {
		id, status string
		reserved   int64
	}{
		{"budget-reserved", "reserved", 5000},
		{"budget-expired", "expired_assumed_full", 5000},
	} {
		execSQL(t, s, `INSERT INTO budget_ledger
			(entry_id, scope, window_key, run_id, reserved_micros, status,
			 expires_at_ms, created_at_ms, updated_at_ms, retain_until_ms)
			VALUES (?, 'default', '2026-12-20', 'run-1', ?, ?, ?, ?, ?, ?)`,
			entry.id, entry.reserved, entry.status, now, now, now, now+100000)
	}
	req := state.ReconcileBatchReq{
		RunID: "run-1", LeaseID: "lease-x", LeaseGeneration: 1,
		FinalStatus: domain.StatusFailed, // terminal run: must be ignored
		BudgetUsages: map[string]state.AgentUsageInput{
			// token floor 2000, min floor 3000, cost 100 -> 3000.
			"budget-reserved": {InputTokens: 1000, CostMicros: 100},
			// expired: max(reserved 5000, effective 3000) -> 5000.
			"budget-expired": {InputTokens: 1000, CostMicros: 100},
		},
	}
	if _, _, err := s.ReconcileHistoricalRun(ctx, fixtureNodeID, req, nil); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if got := runStatus(t, s, "run-1"); got != "booked" {
		t.Errorf("terminal run status = %s, want booked (monotonic)", got)
	}
	if n := queryInt(t, s, `SELECT actual_micros FROM budget_ledger WHERE entry_id = 'budget-reserved'`); n != 3000 {
		t.Errorf("reserved actual = %d, want 3000 (token/min floor)", n)
	}
	if n := queryInt(t, s, `SELECT actual_micros FROM budget_ledger WHERE entry_id = 'budget-expired'`); n != 5000 {
		t.Errorf("expired actual = %d, want 5000 (never below reserved)", n)
	}
	// Re-upload with different usage: reconciled entries skip.
	req.BudgetUsages["budget-expired"] = state.AgentUsageInput{CostMicros: 999999}
	if _, _, err := s.ReconcileHistoricalRun(ctx, fixtureNodeID, req, nil); err != nil {
		t.Fatalf("Reconcile re-upload: %v", err)
	}
	if n := queryInt(t, s, `SELECT actual_micros FROM budget_ledger WHERE entry_id = 'budget-expired'`); n != 5000 {
		t.Errorf("expired actual after re-upload = %d, want 5000 (idempotent skip)", n)
	}
	// Budget entry for another run is rejected.
	execSQL(t, s, `INSERT INTO budget_ledger
		(entry_id, scope, window_key, run_id, reserved_micros, status,
		 expires_at_ms, created_at_ms, updated_at_ms, retain_until_ms)
		VALUES ('budget-other', 'default', '2026-12-20', NULL, 100, 'reserved', ?, ?, ?, ?)`,
		now, now, now, now+100000)
	req.BudgetUsages = map[string]state.AgentUsageInput{"budget-other": {CostMicros: 1}}
	if _, _, err := s.ReconcileHistoricalRun(ctx, fixtureNodeID, req, nil); !errors.Is(err, ErrBudgetEntryMismatch) {
		t.Errorf("other-run budget err = %v, want ErrBudgetEntryMismatch", err)
	}
}
