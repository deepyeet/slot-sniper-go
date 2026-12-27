// Runs, steps/attempts, run-capped pauses, orphan resolution and
// owner-clear (PLAN.md Rev 7, T1.3a2; B2, B12, N7, N8, R4-4, R4-7,
// R5-4, R5-7). Historical reconcile lives in reconcile.go and shares
// the step/attempt derivation helpers defined here, so a fact
// recorded live and the same fact uploaded after a partition derive
// identical run_steps/runs state.
//
// Safety core (R5-4): an unresolved once step (intent_dispatched or
// ambiguous) can never be terminalized by CompleteRun failed /
// verified_clear. The exits are booked-with-verify,
// partial_effects_blocked, change_slot_lost_needs_human (change), or
// OpenPause -> needs_human. Reconcile upgrades a historical failed
// with an unresolved once to orphaned instead (reconcile.go).
//
// Spec gaps resolved here (escalated in the T1.3a2 report):
//   - RecordStepAttempt partial-effects sets runs.status =
//     'partial_effects_blocked' while the saga lease is still held,
//     but CompleteRun's precondition is running/verifying. To avoid
//     wedging the lease forever, CompleteRun also accepts
//     partial_effects_blocked -> partial_effects_blocked as the
//     lease-releasing finalize.
//   - CompleteRun booked against a watch whose booked_held_id is a
//     different held reservation gets the reconcile duplicate-booked
//     treatment (stand_down + LOUD) instead of overwriting it; the
//     run itself still records booked (read-back truth).
//   - Orphan linking covers unresolved orphans on the watch plus
//     same-(provider,account,target_slot) orphans on sibling
//     watches: PromoteToSaga allows naming a sibling-watch orphan,
//     and linking only watch_id would leave it unresolved forever.
//     Different-target sibling orphans are NOT linked: one
//     VerifyResult proves nothing about another target.
//   - PollPause/ExpireOverduePauses signatures are unspecified in
//     PLAN; PollPause takes nodeID and enforces executor binding,
//     ExpireOverduePauses returns expired pause IDs, accumulates
//     total_paused_ms up to the hard deadline, records the single
//     coordinator ObserveHumanWait, leaves the run needs_human
//     (no terminal transition is specified and failed would be
//     unsafe with a possible unresolved once), and enqueues LOUD.
//   - Outbox kinds/severities PLAN leaves open: booked = NOTICE
//     kind "booked"; partial/change-lost/pause-expired = LOUD via
//     the drift:<watch>:<run>:<kind> dedupe formula.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

// Run/step/pause sentinel errors. Callers (rpc layer) map these to
// HTTP statuses; every rejection wraps exactly one sentinel.
var (
	// ErrInvalidRunRequest: empty IDs, negative seq/attempt, invalid
	// enum/params, or a mutating step on a verify_only run (400).
	ErrInvalidRunRequest = errors.New("store: invalid run request")
	// ErrOnceStepNoRetry: second attempt or duplicate step_key for a
	// once-class step (R5-4). A once step is dispatched at most once,
	// ever; ambiguity routes to verify/human, never retry.
	ErrOnceStepNoRetry = errors.New("store: once step must never be retried")
	// ErrStepIntentConflict: (run_id, seq) already recorded with a
	// different step_key/class/params (409).
	ErrStepIntentConflict = errors.New("store: step intent conflicts with recorded step")
	// ErrTierRegression: step intent tier below the step's
	// current_tier; per-step escalation is monotonic (N8).
	ErrTierRegression = errors.New("store: step tier regression")
	// ErrAttemptWithoutIntent: attempt with no matching recorded
	// intent (400, R4-7).
	ErrAttemptWithoutIntent = errors.New("store: step attempt without intent")
	// ErrStepAttemptConflict: conflicting duplicate (step_id,
	// attempt_no) outcome (409).
	ErrStepAttemptConflict = errors.New("store: step attempt conflicts with recorded outcome")
	// ErrUnresolvedOnceMustVerifyOrHuman: CompleteRun failed /
	// verified_clear while a once step is intent_dispatched or
	// ambiguous (R5-4).
	ErrUnresolvedOnceMustVerifyOrHuman = errors.New("store: unresolved once step must verify or go to human")
	// ErrInvalidRunTransition: target status not in the exact
	// CompleteRun/reconcile transition table for the run kind, or
	// run not in a status the operation accepts.
	ErrInvalidRunTransition = errors.New("store: invalid run status transition")
	// ErrVerifyMismatch: verify evidence does not satisfy the
	// booked/verified_clear predicate for the target slot (400).
	ErrVerifyMismatch = errors.New("store: verify result does not match run target")
	// ErrRunNotOwnerClearable: OwnerClearRun on a status outside
	// orphaned/partial_effects_blocked/change_slot_lost_needs_human.
	ErrRunNotOwnerClearable = errors.New("store: run not owner-clearable")
	// ErrPauseNotFound: PollPause on an unknown pause_id.
	ErrPauseNotFound = errors.New("store: pause not found")
	// ErrPauseBudgetExhausted: total_paused_ms already reached
	// max_total_pause_ms; no further pause may open.
	ErrPauseBudgetExhausted = errors.New("store: run pause budget exhausted")
	// ErrPauseAlreadyOpen: a second open pause for the same run.
	ErrPauseAlreadyOpen = errors.New("store: run already has an open pause")
)

func (s *Store) runsRetainUntilMS(nowMS int64) int64 {
	return nowMS + int64(s.retCfg.RunsDays)*int64(24*time.Hour/time.Millisecond)
}

// burnAndResetLeaseTx is the saga-exit lease transition: burns
// saga_completed_gen = generation (so this generation can never
// promote again) and resets to idle clearing holder/active_run/
// client_claim_token/expires (R5-6). Generation and lease_id are
// untouched; the next claim increments and re-mints (non-ABA).
func burnAndResetLeaseTx(ctx context.Context, tx *sql.Tx, watchID string, nowMS int64) error {
	_, err := tx.ExecContext(ctx,
		`UPDATE leases SET saga_completed_gen = generation, phase = 'idle',
		        holder_node_id = NULL, active_run_id = NULL,
		        client_claim_token = NULL, expires_at_ms = 0, updated_at_ms = ?
		  WHERE watch_id = ?`, nowMS, watchID)
	if err != nil {
		return fmt.Errorf("store: burn and reset lease: %w", err)
	}
	return nil
}

func hasUnresolvedOnceTx(ctx context.Context, tx *sql.Tx, runID string) (bool, error) {
	var n int64
	err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM run_steps
		  WHERE run_id = ? AND idempotency_class = 'once'
		    AND status IN ('intent_dispatched', 'ambiguous')`, runID).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("store: unresolved once check: %w", err)
	}
	return n > 0, nil
}

// --- steps ---------------------------------------------------------------

type stepRow struct {
	StepID           string
	RunID            string
	Seq              int
	StepKey          string
	IdempotencyClass domain.IdempotencyClass
	CurrentTier      domain.Tier
	PreFingerprint   string
	ParamsJSON       string
	Status           string
}

func loadStepBySeq(ctx context.Context, tx *sql.Tx, runID string, seq int) (stepRow, bool, error) {
	var st stepRow
	var class, tier string
	err := tx.QueryRowContext(ctx,
		`SELECT step_id, run_id, seq, step_key, idempotency_class, current_tier,
		        pre_fingerprint, params_json, status
		   FROM run_steps WHERE run_id = ? AND seq = ?`, runID, seq).Scan(
		&st.StepID, &st.RunID, &st.Seq, &st.StepKey, &class, &tier,
		&st.PreFingerprint, &st.ParamsJSON, &st.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return stepRow{}, false, nil
	}
	if err != nil {
		return stepRow{}, false, fmt.Errorf("store: load step: %w", err)
	}
	st.IdempotencyClass = domain.IdempotencyClass(class)
	st.CurrentTier = domain.Tier(tier)
	return st, true, nil
}

type attemptRow struct {
	AttemptID       string
	Tier            domain.Tier
	FinishedAtMS    sql.NullInt64
	PostFingerprint sql.NullString
	Failure         domain.FailureKind
	Gate            domain.GateKind
	Ambiguous       bool
	OutcomeHash     sql.NullString
}

func loadAttempt(ctx context.Context, tx *sql.Tx, stepID string, attemptNo int) (attemptRow, bool, error) {
	var a attemptRow
	var tier, failure, gate string
	var ambiguous int
	err := tx.QueryRowContext(ctx,
		`SELECT attempt_id, tier, finished_at_ms, post_fingerprint,
		        failure_kind, gate_kind, ambiguous, outcome_hash
		   FROM step_attempts WHERE step_id = ? AND attempt_no = ?`,
		stepID, attemptNo).Scan(&a.AttemptID, &tier, &a.FinishedAtMS,
		&a.PostFingerprint, &failure, &gate, &ambiguous, &a.OutcomeHash)
	if errors.Is(err, sql.ErrNoRows) {
		return attemptRow{}, false, nil
	}
	if err != nil {
		return attemptRow{}, false, fmt.Errorf("store: load step attempt: %w", err)
	}
	a.Tier = domain.Tier(tier)
	a.Failure = domain.FailureKind(failure)
	a.Gate = domain.GateKind(gate)
	a.Ambiguous = ambiguous == 1
	return a, true, nil
}

func maxAttemptNoTx(ctx context.Context, tx *sql.Tx, stepID string) (int, error) {
	var n sql.NullInt64
	err := tx.QueryRowContext(ctx,
		`SELECT MAX(attempt_no) FROM step_attempts WHERE step_id = ?`, stepID).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("store: max attempt_no: %w", err)
	}
	return int(n.Int64), nil
}

// bumpRunMaxTierTx raises the display-only runs.max_tier_reached
// high-water mark (N8); per-step current_tier is the enforced one.
func bumpRunMaxTierTx(ctx context.Context, tx *sql.Tx, run runRow, tier domain.Tier, nowMS int64) error {
	curRank, err := domain.TierRank(run.MaxTierReached)
	if err != nil {
		return fmt.Errorf("store: run max tier corrupt: %w", err)
	}
	newRank, err := domain.TierRank(tier)
	if err != nil {
		return fmt.Errorf("%w: tier", ErrInvalidRunRequest)
	}
	if newRank <= curRank {
		return nil
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE runs SET max_tier_reached = ?, updated_at_ms = ? WHERE run_id = ?`,
		string(tier), nowMS, run.RunID); err != nil {
		return fmt.Errorf("store: bump run max tier: %w", err)
	}
	return nil
}

func validateStepIntentReq(req state.StepIntentReq) error {
	if req.LeaseID == "" || req.RunID == "" || req.StepKey == "" ||
		req.Seq < 0 || req.AttemptNo < 1 || req.PreFingerprint == "" {
		return fmt.Errorf("%w: lease_id, run_id, step_key, seq>=0, attempt_no>=1, pre_fingerprint required", ErrInvalidRunRequest)
	}
	if err := req.IdempotencyClass.Validate(); err != nil {
		return fmt.Errorf("%w: idempotency_class", ErrInvalidRunRequest)
	}
	if err := req.Tier.Validate(); err != nil {
		return fmt.Errorf("%w: tier", ErrInvalidRunRequest)
	}
	if err := req.Params.Validate(); err != nil {
		return fmt.Errorf("%w: params", ErrInvalidRunRequest)
	}
	return nil
}

// recordStepIntentTx is the shared intent recorder for the live path
// (historical=false: tier regression and duplicate once rejected,
// attempt gaps rejected) and reconcile (historical=true: identical
// re-upload is INSERT OR IGNORE, tier only ever raises current_tier,
// conflicting params/step_key/class is ErrReconcileConflict).
// Caller has already authorized the run and validated req basics.
func (s *Store) recordStepIntentTx(ctx context.Context, tx *sql.Tx, run runRow,
	req state.StepIntentReq, nowMS int64, historical bool) error {
	if run.RunKind == domain.RunKindVerifyOnly && req.IdempotencyClass != domain.IdempotencyRead {
		return fmt.Errorf("%w: verify_only run accepts read steps only", ErrInvalidRunRequest)
	}
	if req.IdempotencyClass == domain.IdempotencyOnce && req.AttemptNo > 1 {
		return fmt.Errorf("%w: attempt_no %d", ErrOnceStepNoRetry, req.AttemptNo)
	}
	paramsJSON, err := json.Marshal(req.Params)
	if err != nil {
		return fmt.Errorf("store: marshal step params: %w", err)
	}

	step, exists, err := loadStepBySeq(ctx, tx, req.RunID, req.Seq)
	if err != nil {
		return err
	}
	if !exists {
		if req.IdempotencyClass == domain.IdempotencyOnce {
			// Duplicate (run_id, step_key) under a different seq is
			// a second dispatch of the same once action.
			var n int64
			err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM run_steps WHERE run_id = ? AND step_key = ?`,
				req.RunID, req.StepKey).Scan(&n)
			if err != nil {
				return fmt.Errorf("store: once step_key check: %w", err)
			}
			if n > 0 {
				return fmt.Errorf("%w: duplicate step_key", ErrOnceStepNoRetry)
			}
		}
		if req.AttemptNo != 1 {
			if historical {
				return fmt.Errorf("%w: first intent for seq %d has attempt_no %d (gap)",
					ErrAttemptWithoutIntent, req.Seq, req.AttemptNo)
			}
			return fmt.Errorf("%w: first intent for seq %d must be attempt_no 1", ErrInvalidRunRequest, req.Seq)
		}
		stepID, err := mintID("step-")
		if err != nil {
			return err
		}
		// A historical once intent with no confirming attempt in the
		// same batch is upgraded to ambiguous by reconcile after
		// attempts are processed; live intents start dispatched.
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO run_steps
			   (step_id, run_id, seq, step_key, idempotency_class, current_tier,
			    pre_fingerprint, params_json, status, created_at_ms)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'intent_dispatched', ?)`,
			stepID, req.RunID, req.Seq, req.StepKey, string(req.IdempotencyClass),
			string(req.Tier), req.PreFingerprint, string(paramsJSON), nowMS); err != nil {
			return fmt.Errorf("store: insert step intent: %w", err)
		}
		step = stepRow{StepID: stepID, RunID: req.RunID, Seq: req.Seq,
			StepKey: req.StepKey, IdempotencyClass: req.IdempotencyClass,
			CurrentTier: req.Tier, PreFingerprint: req.PreFingerprint,
			ParamsJSON: string(paramsJSON), Status: "intent_dispatched"}
	} else {
		if step.StepKey != req.StepKey || step.IdempotencyClass != req.IdempotencyClass ||
			step.ParamsJSON != string(paramsJSON) {
			if historical {
				return fmt.Errorf("%w: seq %d step_key/class/params differ", ErrReconcileConflict, req.Seq)
			}
			return fmt.Errorf("%w: seq %d", ErrStepIntentConflict, req.Seq)
		}
		if step.IdempotencyClass == domain.IdempotencyOnce && !historical {
			// Live duplicate once intent: dispatch may already have
			// happened; only an idempotent replay (handled before
			// mutate) may repeat it. Historical re-upload of the
			// identical intent is the reconcile contract.
			return fmt.Errorf("%w: duplicate once intent seq %d", ErrOnceStepNoRetry, req.Seq)
		}
		if !domain.CanEscalate(step.CurrentTier, req.Tier) && !historical {
			return fmt.Errorf("%w: seq %d %s -> %s", ErrTierRegression, req.Seq, step.CurrentTier, req.Tier)
		}
	}

	attempt, attemptExists, err := loadAttempt(ctx, tx, step.StepID, req.AttemptNo)
	if err != nil {
		return err
	}
	if attemptExists {
		if attempt.FinishedAtMS.Valid && !historical {
			return fmt.Errorf("%w: seq %d attempt %d already finished; use next attempt_no",
				ErrStepAttemptConflict, req.Seq, req.AttemptNo)
		}
		// Identical re-record of an unfinished (or historical)
		// intent: no-op beyond tier high-water marks below.
	} else {
		maxNo, err := maxAttemptNoTx(ctx, tx, step.StepID)
		if err != nil {
			return err
		}
		if req.AttemptNo != maxNo+1 {
			if historical {
				return fmt.Errorf("%w: seq %d attempt_no %d after %d (gap)",
					ErrAttemptWithoutIntent, req.Seq, req.AttemptNo, maxNo)
			}
			return fmt.Errorf("%w: seq %d attempt_no %d, want %d",
				ErrInvalidRunRequest, req.Seq, req.AttemptNo, maxNo+1)
		}
		attemptID, err := mintID("attempt-")
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO step_attempts
			   (attempt_id, step_id, attempt_no, tier, intent_written_at_ms,
			    failure_kind, gate_kind, ambiguous)
			 VALUES (?, ?, ?, ?, ?, 'none', 'none', 0)`,
			attemptID, step.StepID, req.AttemptNo, string(req.Tier), nowMS); err != nil {
			return fmt.Errorf("store: insert step attempt intent: %w", err)
		}
		// New attempt on an existing step: it is dispatched again.
		// A terminal-for-retention run's steps are never rewritten
		// by historical upload (monotonicity, R5-7).
		if exists && !run.Status.IsTerminalForRetention() {
			if _, err := tx.ExecContext(ctx,
				`UPDATE run_steps SET status = 'intent_dispatched',
				        pre_fingerprint = ?, finished_at_ms = NULL
				  WHERE step_id = ?`, req.PreFingerprint, step.StepID); err != nil {
				return fmt.Errorf("store: reset step for new attempt: %w", err)
			}
		}
	}

	// Per-step tier monotonicity: current_tier only ever rises.
	if domain.CanEscalate(step.CurrentTier, req.Tier) && req.Tier != step.CurrentTier {
		if _, err := tx.ExecContext(ctx,
			`UPDATE run_steps SET current_tier = ? WHERE step_id = ?`,
			string(req.Tier), step.StepID); err != nil {
			return fmt.Errorf("store: raise step current_tier: %w", err)
		}
	}
	return bumpRunMaxTierTx(ctx, tx, run, req.Tier, nowMS)
}

// RecordStepIntent records intent to dispatch one step attempt under
// the active saga lease, before dispatch (B2). Once-class steps get
// exactly one intent ever (R5-4); verify_only runs accept read steps
// only; per-step tier escalation is monotonic (N8).
func (s *Store) RecordStepIntent(ctx context.Context, nodeID string, req state.StepIntentReq, idem *IdemMeta) (IdemReplay, error) {
	if nodeID == "" {
		return IdemReplay{}, fmt.Errorf("%w: nodeID required", ErrInvalidRunRequest)
	}
	if err := validateStepIntentReq(req); err != nil {
		return IdemReplay{}, err
	}
	nowMS := s.nowMS()
	_, replay, err := writeTxIdempotent(s, ctx, idem, sagaAuthzCheck(ctx, nodeID, req.RunID, idem),
		func(tx *sql.Tx) (int, ackResponse, error) {
			_, _, run, err := requireSagaLease(ctx, tx, nodeID, req.LeaseID, req.LeaseGen, req.RunID, nowMS)
			if err != nil {
				return 0, ackResponse{}, err
			}
			if run.Status != domain.StatusRunning && run.Status != domain.StatusVerifying {
				return 0, ackResponse{}, fmt.Errorf("%w: run status %s", ErrInvalidRunTransition, run.Status)
			}
			if err := s.recordStepIntentTx(ctx, tx, run, req, nowMS, false); err != nil {
				return 0, ackResponse{}, err
			}
			return 200, ackResponse{OK: true}, nil
		})
	return replay, err
}

func validateStepAttemptReq(req state.StepAttemptReq) error {
	if req.LeaseID == "" || req.RunID == "" || req.Seq < 0 || req.AttemptNo < 1 {
		return fmt.Errorf("%w: lease_id, run_id, seq>=0, attempt_no>=1 required", ErrInvalidRunRequest)
	}
	if err := req.Failure.Validate(); err != nil {
		return fmt.Errorf("%w: failure", ErrInvalidRunRequest)
	}
	if err := req.Gate.Validate(); err != nil {
		return fmt.Errorf("%w: gate", ErrInvalidRunRequest)
	}
	return nil
}

// deriveStepStatus is the exact RecordStepAttempt status derivation
// (R5-4), shared with reconcile. Partial-effects applies ONLY to
// mutating classes (idempotent_write, once), never read: a read
// step whose fingerprint moved observed someone else's change.
// FailurePartialEffects on a mutating step is partial even if the
// fingerprints happen to match (contradictory input fails closed).
// One exception: a delete_held step failing slot_unavailable
// (404/409: the held reservation is already gone) whose
// fingerprint moved is the burned-permit case (B15), not partial
// effects — the movement is the intended deletion effect, and
// the engine additionally proves the post state is clean (held
// gone, nothing else held) before routing to needs_human; any
// other moved state it records as FailurePartialEffects, which
// still derives partial here.
func deriveStepStatus(stepKey string, class domain.IdempotencyClass, preFingerprint string, req state.StepAttemptReq) (status string, partial bool) {
	mutating := class == domain.IdempotencyIdempotentWrite || class == domain.IdempotencyOnce
	burnedPermit := stepKey == "delete_held" &&
		req.Failure == domain.FailureSlotUnavailable && req.Gate == domain.GateNone
	if mutating && req.Failure != domain.FailureNone && !burnedPermit &&
		(req.PostFingerprint != preFingerprint || req.Failure == domain.FailurePartialEffects) {
		return "partial_effects", true
	}
	if req.Ambiguous || req.Failure == domain.FailureAmbiguousSubmit {
		return "ambiguous", false
	}
	if req.Failure == domain.FailureNone && req.Gate == domain.GateNone {
		return "succeeded", false
	}
	return "failed", false
}

// applyStepAttemptTx records one attempt outcome against its intent
// and derives run_steps.status identically for live and historical
// paths. Returns partial=true when mutating partial-effects were
// observed (caller transitions the run; terminal runs are never
// rewritten). Conflicting duplicate outcomes are 409s: live
// ErrStepAttemptConflict, historical ErrReconcileConflict.
func (s *Store) applyStepAttemptTx(ctx context.Context, tx *sql.Tx, run runRow,
	req state.StepAttemptReq, nowMS int64, historical bool) (bool, error) {
	step, exists, err := loadStepBySeq(ctx, tx, req.RunID, req.Seq)
	if err != nil {
		return false, err
	}
	if !exists {
		return false, fmt.Errorf("%w: seq %d", ErrAttemptWithoutIntent, req.Seq)
	}
	attempt, attemptExists, err := loadAttempt(ctx, tx, step.StepID, req.AttemptNo)
	if err != nil {
		return false, err
	}
	if !attemptExists {
		return false, fmt.Errorf("%w: seq %d attempt %d", ErrAttemptWithoutIntent, req.Seq, req.AttemptNo)
	}
	if attempt.FinishedAtMS.Valid {
		identical := attempt.Failure == req.Failure && attempt.Gate == req.Gate &&
			attempt.Ambiguous == req.Ambiguous &&
			attempt.PostFingerprint.String == req.PostFingerprint &&
			attempt.OutcomeHash.String == req.OutcomeHash
		if identical {
			_, partial := deriveStepStatus(step.StepKey, step.IdempotencyClass, step.PreFingerprint, req)
			return partial, nil
		}
		if historical {
			return false, fmt.Errorf("%w: seq %d attempt %d outcome differs", ErrReconcileConflict, req.Seq, req.AttemptNo)
		}
		return false, fmt.Errorf("%w: seq %d attempt %d", ErrStepAttemptConflict, req.Seq, req.AttemptNo)
	}

	status, partial := deriveStepStatus(step.StepKey, step.IdempotencyClass, step.PreFingerprint, req)
	var postFP, outcomeHash sql.NullString
	if req.PostFingerprint != "" {
		postFP = sql.NullString{String: req.PostFingerprint, Valid: true}
	}
	if req.OutcomeHash != "" {
		outcomeHash = sql.NullString{String: req.OutcomeHash, Valid: true}
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE step_attempts SET finished_at_ms = ?, post_fingerprint = ?,
		        failure_kind = ?, gate_kind = ?, ambiguous = ?, outcome_hash = ?
		  WHERE attempt_id = ?`,
		nowMS, postFP, string(req.Failure), string(req.Gate),
		boolToInt(req.Ambiguous), outcomeHash, attempt.AttemptID); err != nil {
		return false, fmt.Errorf("store: record step attempt: %w", err)
	}
	var finishedAt sql.NullInt64
	if status != "ambiguous" {
		finishedAt = sql.NullInt64{Int64: nowMS, Valid: true}
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE run_steps SET status = ?, finished_at_ms = ? WHERE step_id = ?`,
		status, finishedAt, step.StepID); err != nil {
		return false, fmt.Errorf("store: derive step status: %w", err)
	}
	if partial {
		if err := s.applyPartialEffectsTx(ctx, tx, run, nowMS); err != nil {
			return false, err
		}
	}
	return partial, nil
}

// applyPartialEffectsTx: replay_forbidden=1, run
// partial_effects_blocked, LOUD outbox — in the same tx as the
// attempt that observed the partial effect. A terminal-for-retention
// run is never rewritten (historical monotonicity); the LOUD row is
// still enqueued (dedupe makes repeats no-ops).
func (s *Store) applyPartialEffectsTx(ctx context.Context, tx *sql.Tx, run runRow, nowMS int64) error {
	if !run.Status.IsTerminalForRetention() {
		if _, err := tx.ExecContext(ctx,
			`UPDATE runs SET replay_forbidden = 1, status = 'partial_effects_blocked',
			        updated_at_ms = ?
			  WHERE run_id = ?`, nowMS, run.RunID); err != nil {
			return fmt.Errorf("store: partial-effects block run: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE watches SET lifecycle_state = 'stand_down', updated_at_ms = ?
			  WHERE watch_id = ? AND lifecycle_state != 'booked'`,
			nowMS, run.WatchID); err != nil {
			return fmt.Errorf("store: partial-effects stand_down watch: %w", err)
		}
	}
	return s.insertOutboxTx(ctx, tx, run.WatchID,
		driftOutboxDedupeKey(run.WatchID, run.RunID, "partial_effects"),
		"partial_effects", domain.OutboxLoud,
		map[string]string{"run_id": run.RunID, "watch_id": run.WatchID}, nowMS)
}

// RecordStepAttempt records the outcome of one dispatched attempt
// under the active saga lease. Requires the matching intent;
// conflicting duplicate outcomes are 409; mutating partial-effects
// block the run and forbid replay, read steps never do (R5-4).
func (s *Store) RecordStepAttempt(ctx context.Context, nodeID string, req state.StepAttemptReq, idem *IdemMeta) (IdemReplay, error) {
	if nodeID == "" {
		return IdemReplay{}, fmt.Errorf("%w: nodeID required", ErrInvalidRunRequest)
	}
	if err := validateStepAttemptReq(req); err != nil {
		return IdemReplay{}, err
	}
	nowMS := s.nowMS()
	_, replay, err := writeTxIdempotent(s, ctx, idem, sagaAuthzCheck(ctx, nodeID, req.RunID, idem),
		func(tx *sql.Tx) (int, ackResponse, error) {
			_, _, run, err := requireSagaLease(ctx, tx, nodeID, req.LeaseID, req.LeaseGen, req.RunID, nowMS)
			if err != nil {
				return 0, ackResponse{}, err
			}
			if run.Status != domain.StatusRunning && run.Status != domain.StatusVerifying {
				return 0, ackResponse{}, fmt.Errorf("%w: run status %s", ErrInvalidRunTransition, run.Status)
			}
			if _, err := s.applyStepAttemptTx(ctx, tx, run, req, nowMS, false); err != nil {
				return 0, ackResponse{}, err
			}
			return 200, ackResponse{OK: true}, nil
		})
	return replay, err
}

// --- CompleteRun ---------------------------------------------------------

// linkOrphansTx resolves every unresolved orphaned run on the watch
// (plus same provider/account/target sibling-watch orphans, see file
// header) to this verify run, with retention. The verify run itself
// is excluded.
func (s *Store) linkOrphansTx(ctx context.Context, tx *sql.Tx, run runRow, nowMS int64) error {
	_, err := tx.ExecContext(ctx,
		`UPDATE runs SET orphan_resolved_by_run_id = ?, retain_until_ms = ?,
		        updated_at_ms = ?
		  WHERE run_id != ? AND status = 'orphaned'
		    AND orphan_resolved_by_run_id IS NULL
		    AND orphan_cleared_by_owner IS NULL
		    AND (watch_id = ?
		         OR (provider = ? AND account_id = ? AND target_slot_id = ?))`,
		run.RunID, s.runsRetainUntilMS(nowMS), nowMS, run.RunID, run.WatchID,
		run.Provider, run.AccountID, run.TargetSlotID)
	if err != nil {
		return fmt.Errorf("store: link resolved orphans: %w", err)
	}
	return nil
}

// applyBookedWatchTx marks the watch booked with verify.HeldID,
// supersedes any still-pending watching observation outbox rows
// for the watch (the booked NOTICE replaces them; they must not
// be delivered after it), and enqueues the booked NOTICE, unless
// the watch already records a
// different booked_held_id: then it is a duplicate booking —
// stand_down + LOUD, booked_held_id untouched, duplicate=true.
// Shared by CompleteRun and reconcile (which surfaces duplicate in
// its response).
func (s *Store) applyBookedWatchTx(ctx context.Context, tx *sql.Tx, run runRow,
	watch watchRow, heldID string, nowMS int64) (bool, error) {
	if watch.BookedHeldID.Valid && watch.BookedHeldID.String != "" &&
		watch.BookedHeldID.String != heldID {
		if _, err := tx.ExecContext(ctx,
			`UPDATE watches SET lifecycle_state = 'stand_down', updated_at_ms = ?
			  WHERE watch_id = ?`, nowMS, run.WatchID); err != nil {
			return false, fmt.Errorf("store: duplicate-booked stand_down: %w", err)
		}
		if err := s.insertOutboxTx(ctx, tx, run.WatchID,
			dupHeldOutboxDedupeKey(run.WatchID, heldID),
			"duplicate_booked", domain.OutboxLoud,
			map[string]string{"run_id": run.RunID, "watch_id": run.WatchID,
				"held_id": heldID, "existing_held_id": watch.BookedHeldID.String},
			nowMS); err != nil {
			return false, err
		}
		return true, nil
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE watches SET lifecycle_state = 'booked', booked_held_id = ?,
		        updated_at_ms = ?
		  WHERE watch_id = ?`, heldID, nowMS, run.WatchID); err != nil {
		return false, fmt.Errorf("store: mark watch booked: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE outbox SET status = 'superseded', superseded_by = ?,
		        claimed_until_ms = NULL
		  WHERE watch_id = ? AND kind = 'observation' AND status = 'pending'`,
		bookedOutboxDedupeKey(run.WatchID, run.RunID), run.WatchID); err != nil {
		return false, fmt.Errorf("store: supersede pending observation outbox: %w", err)
	}
	if err := s.insertOutboxTx(ctx, tx, run.WatchID,
		bookedOutboxDedupeKey(run.WatchID, run.RunID),
		"booked", domain.OutboxNotice,
		map[string]string{"run_id": run.RunID, "watch_id": run.WatchID, "held_id": heldID},
		nowMS); err != nil {
		return false, err
	}
	return false, nil
}

// applyVerifiedClearWatchTx is the verify_only verified_clear watch
// transition (R4-4 matrix): a different held slot stands the watch
// down with a NOTICE; nothing held returns it to watching (never
// overriding booked/paused, which are owner/booking truth).
func (s *Store) applyVerifiedClearWatchTx(ctx context.Context, tx *sql.Tx, run runRow,
	watch watchRow, verify *state.VerifyResult, nowMS int64) error {
	if verify.Verified && verify.ObservedSlotID != run.TargetSlotID {
		if _, err := tx.ExecContext(ctx,
			`UPDATE watches SET lifecycle_state = 'stand_down', booked_held_id = ?,
			        updated_at_ms = ?
			  WHERE watch_id = ?`, verify.HeldID, nowMS, run.WatchID); err != nil {
			return fmt.Errorf("store: verified-clear stand_down: %w", err)
		}
		return s.insertOutboxTx(ctx, tx, run.WatchID,
			driftOutboxDedupeKey(run.WatchID, run.RunID, "verified_clear_different_slot"),
			"verified_clear_different_slot", domain.OutboxNotice,
			map[string]string{"run_id": run.RunID, "watch_id": run.WatchID,
				"held_id": verify.HeldID, "observed_slot_id": verify.ObservedSlotID},
			nowMS)
	}
	if watch.Lifecycle == domain.LifecycleWatching || watch.Lifecycle == domain.LifecycleStandDown {
		if _, err := tx.ExecContext(ctx,
			`UPDATE watches SET lifecycle_state = 'watching', updated_at_ms = ?
			  WHERE watch_id = ?`, nowMS, run.WatchID); err != nil {
			return fmt.Errorf("store: verified-clear watching: %w", err)
		}
	}
	return nil
}

func validateBookedVerify(run runRow, verify *state.VerifyResult) error {
	if verify == nil || !verify.Verified || verify.ObservedSlotID != run.TargetSlotID ||
		verify.HeldID == "" {
		return fmt.Errorf("%w: booked requires verified read-back of target slot with held_id", ErrVerifyMismatch)
	}
	return nil
}

// setRunVerifiedTx writes read-back evidence. Only a VerifyResult
// may write verified_* (B2); held_id only when actually held.
func setRunVerifiedTx(ctx context.Context, tx *sql.Tx, runID string, verify *state.VerifyResult, nowMS int64) error {
	if verify == nil {
		return nil
	}
	verifiedAtMS := nowMS
	if !verify.VerifiedAt.IsZero() {
		verifiedAtMS = domain.UnixMilliUTC(verify.VerifiedAt)
	}
	var heldID, evidence sql.NullString
	if verify.HeldID != "" {
		heldID = sql.NullString{String: verify.HeldID, Valid: true}
	}
	if verify.EvidenceHash != "" {
		evidence = sql.NullString{String: verify.EvidenceHash, Valid: true}
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE runs SET verified_held_id = COALESCE(?, verified_held_id),
		        verified_at_ms = ?, verified_evidence_hash = COALESCE(?, verified_evidence_hash)
		  WHERE run_id = ?`, heldID, verifiedAtMS, evidence, runID); err != nil {
		return fmt.Errorf("store: write verified evidence: %w", err)
	}
	return nil
}

// CompleteRun applies the exact R5-4 transition table under the
// active saga lease and burns/resets the lease in the same tx.
// Ambiguous once steps are never terminalized as failed or
// verified_clear. See file header for the partial-effects finalize
// allowance.
func (s *Store) CompleteRun(ctx context.Context, nodeID, leaseID string, gen int64, runID string,
	status domain.RunStatus, verify *state.VerifyResult, failure domain.FailureKind, idem *IdemMeta) (IdemReplay, error) {
	if nodeID == "" || leaseID == "" || runID == "" {
		return IdemReplay{}, fmt.Errorf("%w: nodeID, leaseID and runID required", ErrInvalidRunRequest)
	}
	if err := status.Validate(); err != nil {
		return IdemReplay{}, fmt.Errorf("%w: status", ErrInvalidRunRequest)
	}
	if failure != "" {
		if err := failure.Validate(); err != nil {
			return IdemReplay{}, fmt.Errorf("%w: failure", ErrInvalidRunRequest)
		}
	}
	nowMS := s.nowMS()
	var exited leaseAnchor
	exitedWatch := ""
	_, replay, err := writeTxIdempotent(s, ctx, idem, sagaAuthzCheck(ctx, nodeID, runID, idem),
		func(tx *sql.Tx) (int, ackResponse, error) {
			lease, watch, run, err := requireSagaLease(ctx, tx, nodeID, leaseID, gen, runID, nowMS)
			if err != nil {
				return 0, ackResponse{}, err
			}
			partialFinalize := run.Status == domain.StatusPartialEffectsBlocked &&
				status == domain.StatusPartialEffectsBlocked
			if run.Status != domain.StatusRunning && run.Status != domain.StatusVerifying && !partialFinalize {
				return 0, ackResponse{}, fmt.Errorf("%w: run status %s", ErrInvalidRunTransition, run.Status)
			}
			unresolvedOnce, err := hasUnresolvedOnceTx(ctx, tx, runID)
			if err != nil {
				return 0, ackResponse{}, err
			}
			if unresolvedOnce && (status == domain.StatusFailed || status == domain.StatusVerifiedClear) {
				return 0, ackResponse{}, ErrUnresolvedOnceMustVerifyOrHuman
			}

			// Exact allowed targets by run kind (R5-4). Everything
			// else — verified_clear on book/change, cancelled_by_owner,
			// orphaned, expired, awaiting_approval, needs_human,
			// pending, running, verifying — is forbidden here.
			allowed := false
			switch run.RunKind {
			case domain.RunKindBook:
				allowed = status == domain.StatusBooked || status == domain.StatusFailed ||
					status == domain.StatusPartialEffectsBlocked
			case domain.RunKindChange:
				allowed = status == domain.StatusBooked || status == domain.StatusFailed ||
					status == domain.StatusPartialEffectsBlocked ||
					status == domain.StatusChangeSlotLostNeedsHuman
			case domain.RunKindVerifyOnly:
				allowed = status == domain.StatusBooked || status == domain.StatusVerifiedClear ||
					status == domain.StatusFailed
			default:
				return 0, ackResponse{}, fmt.Errorf("%w: run kind %s", ErrInvalidRunTransition, run.RunKind)
			}
			if !allowed {
				return 0, ackResponse{}, fmt.Errorf("%w: %s run -> %s", ErrInvalidRunTransition, run.RunKind, status)
			}

			switch status {
			case domain.StatusBooked:
				if err := validateBookedVerify(run, verify); err != nil {
					return 0, ackResponse{}, err
				}
			case domain.StatusVerifiedClear:
				if verify == nil {
					return 0, ackResponse{}, fmt.Errorf("%w: verified_clear requires verify evidence", ErrVerifyMismatch)
				}
				if verify.Verified && verify.ObservedSlotID == run.TargetSlotID {
					return 0, ackResponse{}, fmt.Errorf("%w: target held; complete as booked", ErrVerifyMismatch)
				}
				if verify.Verified && verify.HeldID == "" {
					return 0, ackResponse{}, fmt.Errorf("%w: verified held slot without held_id", ErrVerifyMismatch)
				}
			case domain.StatusFailed, domain.StatusPartialEffectsBlocked,
				domain.StatusChangeSlotLostNeedsHuman:
				// No verify predicate; unresolved-once already gated.
			default:
				return 0, ackResponse{}, fmt.Errorf("%w: %s", ErrInvalidRunTransition, status)
			}

			var retainUntil sql.NullInt64
			if status.IsTerminalForRetention() {
				retainUntil = sql.NullInt64{Int64: s.runsRetainUntilMS(nowMS), Valid: true}
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE runs SET status = ?, retain_until_ms = ?, updated_at_ms = ?
				  WHERE run_id = ?`, string(status), retainUntil, nowMS, runID); err != nil {
				return 0, ackResponse{}, fmt.Errorf("store: complete run: %w", err)
			}
			if status == domain.StatusBooked || status == domain.StatusVerifiedClear {
				if err := setRunVerifiedTx(ctx, tx, runID, verify, nowMS); err != nil {
					return 0, ackResponse{}, err
				}
			}

			switch status {
			case domain.StatusBooked:
				if _, err := s.applyBookedWatchTx(ctx, tx, run, watch, verify.HeldID, nowMS); err != nil {
					return 0, ackResponse{}, err
				}
				if run.RunKind == domain.RunKindVerifyOnly {
					if err := s.linkOrphansTx(ctx, tx, run, nowMS); err != nil {
						return 0, ackResponse{}, err
					}
				}
				if run.RunKind == domain.RunKindChange {
					// Delete-then-book verified: release the changer
					// lease in the same tx (R4-4 sequence step 5).
					if _, err := tx.ExecContext(ctx,
						`DELETE FROM changer_leases WHERE holder_run_id = ?`, runID); err != nil {
						return 0, ackResponse{}, fmt.Errorf("store: release changer on booked: %w", err)
					}
				}
			case domain.StatusVerifiedClear:
				if err := s.linkOrphansTx(ctx, tx, run, nowMS); err != nil {
					return 0, ackResponse{}, err
				}
				if err := s.applyVerifiedClearWatchTx(ctx, tx, run, watch, verify, nowMS); err != nil {
					return 0, ackResponse{}, err
				}
			case domain.StatusPartialEffectsBlocked:
				if err := s.applyPartialEffectsTx(ctx, tx, run, nowMS); err != nil {
					return 0, ackResponse{}, err
				}
			case domain.StatusChangeSlotLostNeedsHuman:
				// Watch stand_down + LOUD; changer lease KEPT until
				// owner force-release (never auto-reclaimed).
				if _, err := tx.ExecContext(ctx,
					`UPDATE watches SET lifecycle_state = 'stand_down', updated_at_ms = ?
					  WHERE watch_id = ? AND lifecycle_state != 'booked'`,
					nowMS, run.WatchID); err != nil {
					return 0, ackResponse{}, fmt.Errorf("store: change-lost stand_down: %w", err)
				}
				if err := s.insertOutboxTx(ctx, tx, run.WatchID,
					driftOutboxDedupeKey(run.WatchID, runID, "change_slot_lost"),
					"change_slot_lost", domain.OutboxLoud,
					map[string]string{"run_id": runID, "watch_id": run.WatchID}, nowMS); err != nil {
					return 0, ackResponse{}, err
				}
			case domain.StatusFailed:
				// Watch unchanged; verify_only failed does NOT
				// link/resolve orphans (R5-4).
			default:
				return 0, ackResponse{}, fmt.Errorf("%w: %s", ErrInvalidRunTransition, status)
			}

			// G1: gate episodes die with the completed run.
			if err := s.CancelRunGatesTx(ctx, tx, runID, "run_completed", nowMS); err != nil {
				return 0, ackResponse{}, err
			}
			if err := burnAndResetLeaseTx(ctx, tx, run.WatchID, nowMS); err != nil {
				return 0, ackResponse{}, err
			}
			exited = leaseAnchor{leaseID: lease.LeaseID, generation: lease.Generation}
			exitedWatch = run.WatchID
			return 200, ackResponse{OK: true}, nil
		})
	if err == nil && !replay.Replayed && exitedWatch != "" {
		s.clearAnchor(exitedWatch, exited.leaseID, exited.generation)
	}
	return replay, err
}

// OwnerClearRun is the owner intervention for a stuck run (R4-4):
// orphaned / partial_effects_blocked / change_slot_lost_needs_human
// / needs_human (G0: closes the needs_human deadlock — previously
// no exit existed) -> cancelled_by_owner with retention, open
// pauses cancelled, unused assistance tokens invalidated,
// unresolved steps failed, optional stand_down -> watching, audit
// row. It never touches the changer lease or delete permits;
// those have their own owner path.
func (s *Store) OwnerClearRun(ctx context.Context, ownerID, runID, reasonCode string, resumeWatch bool, idem *IdemMeta) (IdemReplay, error) {
	if ownerID == "" || runID == "" || reasonCode == "" {
		return IdemReplay{}, fmt.Errorf("%w: ownerID, runID and reasonCode required", ErrInvalidRunRequest)
	}
	nowMS := s.nowMS()
	_, replay, err := writeTxIdempotent(s, ctx, idem, nil,
		func(tx *sql.Tx) (int, ackResponse, error) {
			run, err := loadRun(ctx, tx, runID)
			if err != nil {
				return 0, ackResponse{}, err
			}
			switch run.Status {
			case domain.StatusOrphaned, domain.StatusPartialEffectsBlocked,
				domain.StatusChangeSlotLostNeedsHuman, domain.StatusNeedsHuman:
			default:
				return 0, ackResponse{}, fmt.Errorf("%w: status %s", ErrRunNotOwnerClearable, run.Status)
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE runs SET status = 'cancelled_by_owner',
				        orphan_cleared_by_owner = ?, retain_until_ms = ?,
				        updated_at_ms = ?
				  WHERE run_id = ?`,
				ownerID, s.runsRetainUntilMS(nowMS), nowMS, runID); err != nil {
				return 0, ackResponse{}, fmt.Errorf("store: owner-clear run: %w", err)
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE run_steps SET status = 'failed', finished_at_ms = ?
				  WHERE run_id = ? AND status IN ('intent_dispatched', 'ambiguous')`,
				nowMS, runID); err != nil {
				return 0, ackResponse{}, fmt.Errorf("store: owner-clear steps: %w", err)
			}
			// G0: cancel open pauses and invalidate unused
			// assistance tokens so no resume path survives the
			// clear (token expiry collapses to now, the same
			// invalidation IssueAssistanceToken uses).
			if _, err := tx.ExecContext(ctx,
				`UPDATE pauses SET status = 'cancelled'
				  WHERE run_id = ? AND status = 'open'`, runID); err != nil {
				return 0, ackResponse{}, fmt.Errorf("store: owner-clear pauses: %w", err)
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE assistance_tokens SET expires_at_ms = ?
				  WHERE run_id = ? AND used_at_ms IS NULL AND expires_at_ms > ?`,
				nowMS, runID, nowMS); err != nil {
				return 0, ackResponse{}, fmt.Errorf("store: owner-clear tokens: %w", err)
			}
			if resumeWatch {
				if _, err := tx.ExecContext(ctx,
					`UPDATE watches SET lifecycle_state = 'watching', updated_at_ms = ?
					  WHERE watch_id = ? AND lifecycle_state = 'stand_down'`,
					nowMS, run.WatchID); err != nil {
					return 0, ackResponse{}, fmt.Errorf("store: owner-clear resume watch: %w", err)
				}
			}
			if err := s.insertAuditTx(ctx, tx, ownerID, "owner_clear_run", runID,
				map[string]any{"reason_code": reasonCode, "prior_status": string(run.Status),
					"watch_id": run.WatchID, "resume_watch": resumeWatch}, nowMS); err != nil {
				return 0, ackResponse{}, err
			}
			return 200, ackResponse{OK: true}, nil
		})
	return replay, err
}

// --- pauses --------------------------------------------------------------

type pauseRow struct {
	PauseID        string
	RunID          string
	WatchID        string
	Provider       string
	AccountID      string
	Gate           domain.GateKind
	Status         domain.PauseStatus
	CreatedAtMS    int64
	HardDeadlineMS int64
	ResumedAtMS    sql.NullInt64
}

func (p pauseRow) record() state.PauseRecord {
	rec := state.PauseRecord{
		PauseID: p.PauseID, RunID: p.RunID, WatchID: p.WatchID,
		Provider: p.Provider, AccountID: p.AccountID, Gate: p.Gate,
		Status: p.Status, CreatedAt: domain.FromUnixMilliUTC(p.CreatedAtMS),
		HardDeadline: domain.FromUnixMilliUTC(p.HardDeadlineMS),
	}
	if p.ResumedAtMS.Valid {
		t := domain.FromUnixMilliUTC(p.ResumedAtMS.Int64)
		rec.ResumedAt = &t
	}
	return rec
}

const pauseCols = `pause_id, run_id, watch_id, provider, account_id, gate_kind,
	status, created_at_ms, hard_deadline_ms, resumed_at_ms`

func scanPause(row interface{ Scan(...any) error }) (pauseRow, error) {
	var p pauseRow
	var gate, status string
	err := row.Scan(&p.PauseID, &p.RunID, &p.WatchID, &p.Provider, &p.AccountID,
		&gate, &status, &p.CreatedAtMS, &p.HardDeadlineMS, &p.ResumedAtMS)
	p.Gate = domain.GateKind(gate)
	p.Status = domain.PauseStatus(status)
	return p, err
}

// OpenPause suspends the saga for a human gate (allowed even with an
// unresolved once — it is one of its exits): run -> needs_human,
// pause hard_deadline capped by the remaining run pause budget
// (max_total_pause_ms - total_paused_ms, immutable once opened;
// heartbeats never extend it), lease burned/reset, LOUD
// pause:<pause_id> outbox, all in one tx.
func (s *Store) OpenPause(ctx context.Context, nodeID, leaseID string, gen int64,
	req state.PauseOpenInput, idem *IdemMeta) (state.PauseRecord, IdemReplay, error) {
	if nodeID == "" || leaseID == "" || req.RunID == "" {
		return state.PauseRecord{}, IdemReplay{},
			fmt.Errorf("%w: nodeID, leaseID and run_id required", ErrInvalidRunRequest)
	}
	if err := req.Gate.Validate(); err != nil || req.Gate == domain.GateNone {
		return state.PauseRecord{}, IdemReplay{}, fmt.Errorf("%w: gate", ErrInvalidRunRequest)
	}
	nowMS := s.nowMS()
	var exited leaseAnchor
	exitedWatch := ""
	rec, replay, err := writeTxIdempotent(s, ctx, idem, sagaAuthzCheck(ctx, nodeID, req.RunID, idem),
		func(tx *sql.Tx) (int, state.PauseRecord, error) {
			lease, _, run, err := requireSagaLease(ctx, tx, nodeID, leaseID, gen, req.RunID, nowMS)
			if err != nil {
				return 0, state.PauseRecord{}, err
			}
			if run.Status != domain.StatusRunning && run.Status != domain.StatusVerifying {
				return 0, state.PauseRecord{}, fmt.Errorf("%w: run status %s", ErrInvalidRunTransition, run.Status)
			}
			remaining := run.MaxTotalPauseMS - run.TotalPausedMS
			if remaining <= 0 {
				return 0, state.PauseRecord{}, ErrPauseBudgetExhausted
			}
			var openCount int64
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM pauses WHERE run_id = ? AND status = 'open'`,
				req.RunID).Scan(&openCount); err != nil {
				return 0, state.PauseRecord{}, fmt.Errorf("store: open pause check: %w", err)
			}
			if openCount > 0 {
				return 0, state.PauseRecord{}, ErrPauseAlreadyOpen
			}
			pauseID, err := mintID("pause-")
			if err != nil {
				return 0, state.PauseRecord{}, err
			}
			hardDeadlineMS := nowMS + remaining
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO pauses
				   (pause_id, run_id, watch_id, provider, account_id, gate_kind,
				    status, created_at_ms, hard_deadline_ms, retain_until_ms)
				 VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)`,
				pauseID, run.RunID, run.WatchID, run.Provider, run.AccountID,
				string(req.Gate), nowMS, hardDeadlineMS, s.runsRetainUntilMS(nowMS)); err != nil {
				return 0, state.PauseRecord{}, fmt.Errorf("store: insert pause: %w", err)
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE runs SET status = 'needs_human', max_tier_reached = 'human_pause',
				        updated_at_ms = ?
				  WHERE run_id = ?`, nowMS, run.RunID); err != nil {
				return 0, state.PauseRecord{}, fmt.Errorf("store: pause run needs_human: %w", err)
			}
			if err := burnAndResetLeaseTx(ctx, tx, run.WatchID, nowMS); err != nil {
				return 0, state.PauseRecord{}, err
			}
			if err := s.insertOutboxTx(ctx, tx, run.WatchID, pauseOutboxDedupeKey(pauseID),
				"pause", domain.OutboxLoud,
				map[string]string{"pause_id": pauseID, "run_id": run.RunID,
					"watch_id": run.WatchID, "gate": string(req.Gate)}, nowMS); err != nil {
				return 0, state.PauseRecord{}, err
			}
			exited = leaseAnchor{leaseID: lease.LeaseID, generation: lease.Generation}
			exitedWatch = run.WatchID
			return 200, pauseRow{
				PauseID: pauseID, RunID: run.RunID, WatchID: run.WatchID,
				Provider: run.Provider, AccountID: run.AccountID, Gate: req.Gate,
				Status: domain.PauseOpen, CreatedAtMS: nowMS, HardDeadlineMS: hardDeadlineMS,
			}.record(), nil
		})
	if err == nil && !replay.Replayed && exitedWatch != "" {
		s.clearAnchor(exitedWatch, exited.leaseID, exited.generation)
	}
	return rec, replay, err
}

// PollPause returns one pause for a bound, active executor. It never
// mutates: expiry is ExpireOverduePauses' job, resume is the
// assistance-token path (T1.3b), and ClaimResumeLease re-checks the
// latest pause status before granting.
func (s *Store) PollPause(ctx context.Context, nodeID, pauseID string) (state.PauseRecord, error) {
	if nodeID == "" || pauseID == "" {
		return state.PauseRecord{}, fmt.Errorf("%w: nodeID and pauseID required", ErrInvalidRunRequest)
	}
	var rec state.PauseRecord
	err := s.writeTxNamed(ctx, "poll_pause", func(tx *sql.Tx) error {
		p, err := scanPause(tx.QueryRowContext(ctx,
			`SELECT `+pauseCols+` FROM pauses WHERE pause_id = ?`, pauseID))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrPauseNotFound
		}
		if err != nil {
			return fmt.Errorf("store: load pause: %w", err)
		}
		watch, err := loadWatch(ctx, tx, p.WatchID)
		if err != nil {
			return err
		}
		if _, err := requireExecutor(ctx, tx, nodeID, watch); err != nil {
			return err
		}
		rec = p.record()
		return nil
	})
	if err != nil {
		return state.PauseRecord{}, err
	}
	return rec, nil
}

// ExpireOverduePauses is the watchdog sweep: every open pause at or
// past its immutable hard_deadline becomes expired, the run's
// total_paused_ms accumulates the capped wait, and the single
// coordinator ObserveHumanWait is recorded. G0 exit rule for a
// needs_human run: with zero unresolved once steps
// (intent_dispatched/ambiguous) the run terminalizes as expired
// with retention and ONE NOTICE outbox (dedupe
// pause_expired_run_unblocked:<run_id>), unblocking
// (provider, account_id); with an unresolved once step it stays
// needs_human and ONE LOUD outbox demands manual verify +
// ctl owner-clear — an expired pause NEVER auto-clears a possibly
// ambiguous once step. Requires a synchronized clock, like
// SweepExpiredLeases.
func (s *Store) ExpireOverduePauses(ctx context.Context) ([]string, error) {
	if err := s.checkClockSync(); err != nil {
		return nil, err
	}
	nowMS := s.nowMS()
	var expired []string
	type humanWait struct {
		provider string
		dur      time.Duration
	}
	var waits []humanWait
	err := s.writeTxNamed(ctx, "expire_overdue_pauses", func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT `+pauseCols+` FROM pauses
			  WHERE status = 'open' AND hard_deadline_ms <= ?
			  ORDER BY hard_deadline_ms, pause_id`, nowMS)
		if err != nil {
			return fmt.Errorf("store: overdue pause scan: %w", err)
		}
		var candidates []pauseRow
		for rows.Next() {
			p, err := scanPause(rows)
			if err != nil {
				_ = rows.Close()
				return fmt.Errorf("store: overdue pause scan row: %w", err)
			}
			candidates = append(candidates, p)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: overdue pause rows: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("store: overdue pause close: %w", err)
		}
		for _, p := range candidates {
			res, err := tx.ExecContext(ctx,
				`UPDATE pauses SET status = 'expired'
				  WHERE pause_id = ? AND status = 'open'`, p.PauseID)
			if err != nil {
				return fmt.Errorf("store: expire pause: %w", err)
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				continue // resumed/cancelled concurrently; not ours
			}
			waitMS := p.HardDeadlineMS - p.CreatedAtMS
			if waitMS < 0 {
				waitMS = 0
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE runs SET total_paused_ms = total_paused_ms + ?, updated_at_ms = ?
				  WHERE run_id = ?`, waitMS, nowMS, p.RunID); err != nil {
				return fmt.Errorf("store: accumulate paused ms: %w", err)
			}
			var runStatus string
			if err := tx.QueryRowContext(ctx,
				`SELECT status FROM runs WHERE run_id = ?`, p.RunID).Scan(&runStatus); err != nil {
				return fmt.Errorf("store: load run for pause expiry: %w", err)
			}
			if runStatus != string(domain.StatusNeedsHuman) {
				if err := s.insertOutboxTx(ctx, tx, p.WatchID,
					driftOutboxDedupeKey(p.WatchID, p.RunID, "pause_expired"),
					"pause_expired", domain.OutboxLoud,
					map[string]string{"pause_id": p.PauseID, "run_id": p.RunID, "watch_id": p.WatchID},
					nowMS); err != nil {
					return err
				}
			} else {
				var unresolvedOnce int64
				if err := tx.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM run_steps
					  WHERE run_id = ? AND idempotency_class = 'once'
					    AND status IN ('intent_dispatched', 'ambiguous')`,
					p.RunID).Scan(&unresolvedOnce); err != nil {
					return fmt.Errorf("store: count unresolved once steps: %w", err)
				}
				if unresolvedOnce == 0 {
					if _, err := tx.ExecContext(ctx,
						`UPDATE runs SET status = 'expired', retain_until_ms = ?,
						        updated_at_ms = ?
						  WHERE run_id = ? AND status = 'needs_human'`,
						s.runsRetainUntilMS(nowMS), nowMS, p.RunID); err != nil {
						return fmt.Errorf("store: expire needs_human run: %w", err)
					}
					if err := s.insertOutboxTx(ctx, tx, p.WatchID,
						"pause_expired_run_unblocked:"+p.RunID,
						"pause_expired_run_unblocked", domain.OutboxNotice,
						map[string]string{"pause_id": p.PauseID, "run_id": p.RunID, "watch_id": p.WatchID},
						nowMS); err != nil {
						return err
					}
				} else {
					if err := s.insertOutboxTx(ctx, tx, p.WatchID,
						"pause_expired_once_blocked:"+p.RunID,
						"pause_expired_once_blocked", domain.OutboxLoud,
						map[string]string{"pause_id": p.PauseID, "run_id": p.RunID, "watch_id": p.WatchID,
							"message": "Unresolved once-step on expired pause; manual verify + ctl owner-clear required"},
						nowMS); err != nil {
						return err
					}
				}
			}
			expired = append(expired, p.PauseID)
			waits = append(waits, humanWait{p.Provider, time.Duration(waitMS) * time.Millisecond})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, w := range waits {
		s.metrics.ObserveHumanWait(w.provider, w.dur)
	}
	return expired, nil
}
