// Historical reconcile (PLAN.md Rev 7, T1.3a2; R4-7, R5-7): an
// executor that completed work while partitioned uploads journaled
// run facts for a (run_id, lease_id, generation) it owned. No
// unexpired lease is required — the lease may have expired and been
// taken over — but the run row must still name this executor, lease
// and generation, and the executor must still be active and bound
// to the run's account/provider, re-checked in-tx (including before
// an idempotent replay).
//
// Monotonicity: a run already terminal-for-retention never changes
// status again; steps and budgets in the batch are still applied
// idempotently so the journal can compact. A historical failed with
// an unresolved once step upgrades to orphaned + NOTICE, never a
// silent terminal (R5-7).
//
// Spec gaps resolved here (escalated in the T1.3a2 report):
//   - Batch size: R5-7 chunks to <=50 items/call; the store rejects
//     larger batches rather than trusting every caller.
//   - AcceptedCount counts every item in the batch (including
//     identical duplicates ignored), i.e. what the journal may
//     compact, not only newly-inserted rows.
//   - If the current lease row is still this run's saga lease, a
//     non-empty FinalStatus burns/resets it (suspend semantics for
//     needs_human); a taken-over lease is never touched.
//   - Budget entries reconciled from expired_assumed_full move to
//     status='reconciled' with actual floored at reserved; a
//     missing budget policy in the active policy reconciles at
//     reported cost (reserve already failed closed in T1.3b).
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"slices"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

// Reconcile sentinel errors (400/409 at the RPC layer).
var (
	// ErrReconcileConflict: historical fact conflicts with the
	// recorded one (params/step_key/class or attempt outcome) (409).
	ErrReconcileConflict = errors.New("store: reconcile conflicts with recorded run facts")
	// ErrInvalidReconcileRequest: oversized batch, mismatched
	// run/lease identity inside items, negative usage (400).
	ErrInvalidReconcileRequest = errors.New("store: invalid reconcile request")
	// ErrBudgetEntryNotFound: BudgetUsages names an unknown
	// budget_ledger entry.
	ErrBudgetEntryNotFound = errors.New("store: budget entry not found")
	// ErrBudgetEntryMismatch: budget_ledger.run_id != req.RunID.
	ErrBudgetEntryMismatch = errors.New("store: budget entry belongs to another run")
)

// maxReconcileBatchItems is the R5-7 chunk bound.
const maxReconcileBatchItems = 50

// effectiveBudgetCostMicros computes max(cost, token_floor,
// min_cost_floor) with the T1.3b formula, overflow-saturating:
// token_floor = ceil(in*inPrice/1000) + ceil(out*outPrice/1000).
func effectiveBudgetCostMicros(bp domain.BudgetPolicy, usage state.AgentUsageInput) int64 {
	ceilMulDiv1000 := func(tokens, pricePer1K int64) int64 {
		if tokens <= 0 || pricePer1K <= 0 {
			return 0
		}
		if tokens > math.MaxInt64/pricePer1K {
			return math.MaxInt64
		}
		prod := tokens * pricePer1K
		return prod/1000 + boolToInt64(prod%1000 != 0)
	}
	tokenFloor := ceilMulDiv1000(usage.InputTokens, bp.InputTokenMicrosPer1K)
	outFloor := ceilMulDiv1000(usage.OutputTokens, bp.OutputTokenMicrosPer1K)
	if tokenFloor > math.MaxInt64-outFloor {
		tokenFloor = math.MaxInt64
	} else {
		tokenFloor += outFloor
	}
	return max(usage.CostMicros, tokenFloor, bp.MinCostFloorMicros)
}

func boolToInt64(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// reconcileBudgetsTx applies BudgetUsages: already-reconciled skips
// idempotently, reserved reconciles at the token/min floor,
// expired_assumed_full never drops below reserved (R5-7).
func (s *Store) reconcileBudgetsTx(ctx context.Context, tx *sql.Tx, run runRow,
	usages map[string]state.AgentUsageInput, nowMS int64) error {
	if len(usages) == 0 {
		return nil
	}
	active, err := loadActivePolicy(ctx, tx)
	if err != nil {
		return err
	}
	entryIDs := make([]string, 0, len(usages))
	for id := range usages {
		entryIDs = append(entryIDs, id)
	}
	slices.Sort(entryIDs)
	for _, entryID := range entryIDs {
		usage := usages[entryID]
		if usage.InputTokens < 0 || usage.OutputTokens < 0 || usage.CostMicros < 0 {
			return fmt.Errorf("%w: negative budget usage", ErrInvalidReconcileRequest)
		}
		var entryRunID sql.NullString
		var scope, status string
		var reservedMicros int64
		err := tx.QueryRowContext(ctx,
			`SELECT run_id, scope, reserved_micros, status FROM budget_ledger WHERE entry_id = ?`,
			entryID).Scan(&entryRunID, &scope, &reservedMicros, &status)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: %s", ErrBudgetEntryNotFound, entryID)
		}
		if err != nil {
			return fmt.Errorf("store: load budget entry: %w", err)
		}
		if !entryRunID.Valid || entryRunID.String != run.RunID {
			return fmt.Errorf("%w: %s", ErrBudgetEntryMismatch, entryID)
		}
		if status == "reconciled" {
			continue // idempotent skip, even if usage differs
		}
		bp, ok := active.Spec.Budgets[scope]
		if !ok {
			bp = active.Spec.Budgets["default"] // zero policy: cost only
		}
		effective := effectiveBudgetCostMicros(bp, usage)
		if status == "expired_assumed_full" {
			effective = max(reservedMicros, effective)
		} else if status != "reserved" {
			return fmt.Errorf("%w: budget entry status %s", ErrInvalidReconcileRequest, status)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE budget_ledger SET status = 'reconciled', actual_micros = ?,
			        updated_at_ms = ?
			  WHERE entry_id = ?`, effective, nowMS, entryID); err != nil {
			return fmt.Errorf("store: reconcile budget entry: %w", err)
		}
	}
	return nil
}

// ReconcileHistoricalRun applies one historical batch atomically:
// intents (INSERT OR IGNORE, conflicts 409), attempts (intent
// required, no gaps, derivation identical to RecordStepAttempt),
// FinalStatus table, and budget usages — one BEGIN IMMEDIATE tx, so
// a conflicting item rolls the whole batch back and the journal
// keeps it for quarantine.
func (s *Store) ReconcileHistoricalRun(ctx context.Context, nodeID string,
	req state.ReconcileBatchReq, idem *IdemMeta) (state.ReconcileBatchResp, IdemReplay, error) {
	if nodeID == "" || req.RunID == "" || req.LeaseID == "" {
		return state.ReconcileBatchResp{}, IdemReplay{},
			fmt.Errorf("%w: nodeID, run_id and lease_id required", ErrInvalidReconcileRequest)
	}
	if len(req.Intents)+len(req.Attempts)+len(req.BudgetUsages) > maxReconcileBatchItems {
		return state.ReconcileBatchResp{}, IdemReplay{},
			fmt.Errorf("%w: batch exceeds %d items", ErrInvalidReconcileRequest, maxReconcileBatchItems)
	}
	if req.FinalStatus != "" {
		if err := req.FinalStatus.Validate(); err != nil {
			return state.ReconcileBatchResp{}, IdemReplay{}, fmt.Errorf("%w: final_status", ErrInvalidReconcileRequest)
		}
	}
	if req.Failure != "" {
		if err := req.Failure.Validate(); err != nil {
			return state.ReconcileBatchResp{}, IdemReplay{}, fmt.Errorf("%w: failure", ErrInvalidReconcileRequest)
		}
	}
	for _, intent := range req.Intents {
		if err := validateStepIntentReq(intent); err != nil {
			return state.ReconcileBatchResp{}, IdemReplay{}, err
		}
		if intent.RunID != req.RunID || intent.LeaseID != req.LeaseID ||
			intent.LeaseGen != req.LeaseGeneration {
			return state.ReconcileBatchResp{}, IdemReplay{},
				fmt.Errorf("%w: intent identity does not match batch", ErrInvalidReconcileRequest)
		}
	}
	for _, attempt := range req.Attempts {
		if err := validateStepAttemptReq(attempt); err != nil {
			return state.ReconcileBatchResp{}, IdemReplay{}, err
		}
		if attempt.RunID != req.RunID || attempt.LeaseID != req.LeaseID ||
			attempt.LeaseGen != req.LeaseGeneration {
			return state.ReconcileBatchResp{}, IdemReplay{},
				fmt.Errorf("%w: attempt identity does not match batch", ErrInvalidReconcileRequest)
		}
	}

	nowMS := s.nowMS()
	var exited leaseAnchor
	exitedWatch := ""
	resp, replay, err := writeTxIdempotent(s, ctx, idem,
		executorAuthzCheck(ctx, nodeID, runBindingOf(ctx, req.RunID, idem)),
		func(tx *sql.Tx) (int, state.ReconcileBatchResp, error) {
			run, err := loadRun(ctx, tx, req.RunID)
			if err != nil {
				return 0, state.ReconcileBatchResp{}, err
			}
			if run.LeaseID != req.LeaseID || run.LeaseGeneration != req.LeaseGeneration ||
				run.ExecutorNodeID != nodeID {
				return 0, state.ReconcileBatchResp{}, ErrLeaseFenced
			}
			watch, err := loadWatch(ctx, tx, run.WatchID)
			if err != nil {
				return 0, state.ReconcileBatchResp{}, err
			}
			if _, err := requireExecutor(ctx, tx, nodeID, watch); err != nil {
				return 0, state.ReconcileBatchResp{}, err
			}
			terminal := run.Status.IsTerminalForRetention()

			intents := slices.Clone(req.Intents)
			slices.SortFunc(intents, func(a, b state.StepIntentReq) int {
				if a.Seq != b.Seq {
					return a.Seq - b.Seq
				}
				return a.AttemptNo - b.AttemptNo
			})
			attempts := slices.Clone(req.Attempts)
			slices.SortFunc(attempts, func(a, b state.StepAttemptReq) int {
				if a.Seq != b.Seq {
					return a.Seq - b.Seq
				}
				return a.AttemptNo - b.AttemptNo
			})
			// Interleave intents and attempts by (seq, attempt_no),
			// intent before its attempt: a later attempt's intent
			// rewrites run_steps.pre_fingerprint, and an earlier
			// attempt's partial-effects derivation must compare
			// against ITS OWN pre-fingerprint.
			ii, ai := 0, 0
			for ii < len(intents) || ai < len(attempts) {
				takeIntent := ai >= len(attempts) ||
					(ii < len(intents) &&
						(intents[ii].Seq < attempts[ai].Seq ||
							(intents[ii].Seq == attempts[ai].Seq &&
								intents[ii].AttemptNo <= attempts[ai].AttemptNo)))
				if takeIntent {
					if err := s.recordStepIntentTx(ctx, tx, run, intents[ii], nowMS, true); err != nil {
						return 0, state.ReconcileBatchResp{}, err
					}
					ii++
				} else {
					if _, err := s.applyStepAttemptTx(ctx, tx, run, attempts[ai], nowMS, true); err != nil {
						return 0, state.ReconcileBatchResp{}, err
					}
					ai++
				}
			}

			// Unconfirmed once intents (recorded, never confirmed by
			// an attempt in DB or this batch) become ambiguous:
			// dispatched-or-not is unknown, verify/human only.
			if _, err := tx.ExecContext(ctx,
				`UPDATE run_steps SET status = 'ambiguous'
				  WHERE run_id = ? AND idempotency_class = 'once'
				    AND status = 'intent_dispatched'
				    AND NOT EXISTS (SELECT 1 FROM step_attempts a
				                     WHERE a.step_id = run_steps.step_id
				                       AND a.finished_at_ms IS NOT NULL)`,
				req.RunID); err != nil {
				return 0, state.ReconcileBatchResp{}, fmt.Errorf("store: ambiguous unconfirmed once: %w", err)
			}

			if err := s.reconcileBudgetsTx(ctx, tx, run, req.BudgetUsages, nowMS); err != nil {
				return 0, state.ReconcileBatchResp{}, err
			}

			out := state.ReconcileBatchResp{
				AcceptedCount: len(req.Intents) + len(req.Attempts) + len(req.BudgetUsages),
			}
			if terminal {
				// Monotonic: status/watch side effects already
				// settled; steps/budgets above stayed idempotent.
				return 200, out, nil
			}

			// Reload: attempt derivation may have moved the run to
			// partial_effects_blocked.
			run, err = loadRun(ctx, tx, req.RunID)
			if err != nil {
				return 0, state.ReconcileBatchResp{}, err
			}
			unresolvedOnce, err := hasUnresolvedOnceTx(ctx, tx, req.RunID)
			if err != nil {
				return 0, state.ReconcileBatchResp{}, err
			}

			target := req.FinalStatus
			if target == "" {
				// Partial batch: status unchanged, except mutating
				// partial-effects already blocked the run above.
				return 200, out, nil
			}
			if target == domain.StatusFailed && unresolvedOnce {
				// NEVER silently terminalize an ambiguous once.
				if _, err := tx.ExecContext(ctx,
					`UPDATE runs SET status = 'orphaned', updated_at_ms = ? WHERE run_id = ?`,
					nowMS, req.RunID); err != nil {
					return 0, state.ReconcileBatchResp{}, fmt.Errorf("store: reconcile orphan upgrade: %w", err)
				}
				if err := s.insertOutboxTx(ctx, tx, run.WatchID, orphanOutboxDedupeKey(req.RunID),
					"orphan", domain.OutboxNotice,
					map[string]string{"run_id": req.RunID, "watch_id": run.WatchID}, nowMS); err != nil {
					return 0, state.ReconcileBatchResp{}, err
				}
				if err := s.reconcileLeaseExitTx(ctx, tx, run, req, nowMS, &exited, &exitedWatch); err != nil {
					return 0, state.ReconcileBatchResp{}, err
				}
				return 200, out, nil
			}

			// Exact FinalStatus table (R5-7).
			switch target {
			case domain.StatusBooked:
				if err := validateBookedVerify(run, req.Verify); err != nil {
					return 0, state.ReconcileBatchResp{}, err
				}
			case domain.StatusVerifiedClear:
				if run.RunKind != domain.RunKindVerifyOnly {
					return 0, state.ReconcileBatchResp{},
						fmt.Errorf("%w: verified_clear on %s run", ErrInvalidRunTransition, run.RunKind)
				}
				if unresolvedOnce {
					return 0, state.ReconcileBatchResp{}, ErrUnresolvedOnceMustVerifyOrHuman
				}
				if req.Verify == nil {
					return 0, state.ReconcileBatchResp{},
						fmt.Errorf("%w: verified_clear requires verify evidence", ErrVerifyMismatch)
				}
				if req.Verify.Verified && req.Verify.ObservedSlotID == run.TargetSlotID {
					return 0, state.ReconcileBatchResp{},
						fmt.Errorf("%w: target held; reconcile as booked", ErrVerifyMismatch)
				}
				if req.Verify.Verified && req.Verify.HeldID == "" {
					return 0, state.ReconcileBatchResp{},
						fmt.Errorf("%w: verified held slot without held_id", ErrVerifyMismatch)
				}
			case domain.StatusNeedsHuman, domain.StatusFailed:
				// Any kind; failed+unresolved-once handled above.
			case domain.StatusPartialEffectsBlocked:
				if run.RunKind == domain.RunKindVerifyOnly {
					return 0, state.ReconcileBatchResp{},
						fmt.Errorf("%w: partial_effects_blocked on verify_only run", ErrInvalidRunTransition)
				}
			case domain.StatusChangeSlotLostNeedsHuman:
				if run.RunKind != domain.RunKindChange {
					return 0, state.ReconcileBatchResp{},
						fmt.Errorf("%w: change_slot_lost on %s run", ErrInvalidRunTransition, run.RunKind)
				}
			default:
				return 0, state.ReconcileBatchResp{},
					fmt.Errorf("%w: final_status %s", ErrInvalidRunTransition, target)
			}

			var retainUntil sql.NullInt64
			if target.IsTerminalForRetention() {
				retainUntil = sql.NullInt64{Int64: s.runsRetainUntilMS(nowMS), Valid: true}
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE runs SET status = ?, retain_until_ms = ?, updated_at_ms = ?
				  WHERE run_id = ?`, string(target), retainUntil, nowMS, req.RunID); err != nil {
				return 0, state.ReconcileBatchResp{}, fmt.Errorf("store: reconcile final status: %w", err)
			}
			if target == domain.StatusBooked || target == domain.StatusVerifiedClear {
				if err := setRunVerifiedTx(ctx, tx, req.RunID, req.Verify, nowMS); err != nil {
					return 0, state.ReconcileBatchResp{}, err
				}
			}

			switch target {
			case domain.StatusBooked:
				duplicate, err := s.applyBookedWatchTx(ctx, tx, run, watch, req.Verify.HeldID, nowMS)
				if err != nil {
					return 0, state.ReconcileBatchResp{}, err
				}
				out.DuplicateBooked = duplicate
				if run.RunKind == domain.RunKindVerifyOnly {
					if err := s.linkOrphansTx(ctx, tx, run, nowMS); err != nil {
						return 0, state.ReconcileBatchResp{}, err
					}
				}
				if run.RunKind == domain.RunKindChange {
					if _, err := tx.ExecContext(ctx,
						`DELETE FROM changer_leases WHERE holder_run_id = ?`, req.RunID); err != nil {
						return 0, state.ReconcileBatchResp{}, fmt.Errorf("store: reconcile release changer: %w", err)
					}
				}
			case domain.StatusVerifiedClear:
				if err := s.linkOrphansTx(ctx, tx, run, nowMS); err != nil {
					return 0, state.ReconcileBatchResp{}, err
				}
				if err := s.applyVerifiedClearWatchTx(ctx, tx, run, watch, req.Verify, nowMS); err != nil {
					return 0, state.ReconcileBatchResp{}, err
				}
			case domain.StatusNeedsHuman, domain.StatusPartialEffectsBlocked,
				domain.StatusChangeSlotLostNeedsHuman:
				// stand_down + LOUD, no retain_until (R5-7).
				if _, err := tx.ExecContext(ctx,
					`UPDATE watches SET lifecycle_state = 'stand_down', updated_at_ms = ?
					  WHERE watch_id = ? AND lifecycle_state != 'booked'`,
					nowMS, run.WatchID); err != nil {
					return 0, state.ReconcileBatchResp{}, fmt.Errorf("store: reconcile stand_down: %w", err)
				}
				kind := string(target)
				if target == domain.StatusPartialEffectsBlocked {
					kind = "partial_effects" // same dedupe as attempt path
				}
				if target == domain.StatusChangeSlotLostNeedsHuman {
					kind = "change_slot_lost"
				}
				if err := s.insertOutboxTx(ctx, tx, run.WatchID,
					driftOutboxDedupeKey(run.WatchID, req.RunID, kind),
					kind, domain.OutboxLoud,
					map[string]string{"run_id": req.RunID, "watch_id": run.WatchID}, nowMS); err != nil {
					return 0, state.ReconcileBatchResp{}, err
				}
				if target == domain.StatusPartialEffectsBlocked {
					if _, err := tx.ExecContext(ctx,
						`UPDATE runs SET replay_forbidden = 1 WHERE run_id = ?`, req.RunID); err != nil {
						return 0, state.ReconcileBatchResp{}, fmt.Errorf("store: reconcile replay_forbidden: %w", err)
					}
				}
			case domain.StatusFailed:
				// Watch unchanged.
			default:
				return 0, state.ReconcileBatchResp{},
					fmt.Errorf("%w: final_status %s", ErrInvalidRunTransition, target)
			}

			if err := s.reconcileLeaseExitTx(ctx, tx, run, req, nowMS, &exited, &exitedWatch); err != nil {
				return 0, state.ReconcileBatchResp{}, err
			}
			return 200, out, nil
		})
	if err == nil && !replay.Replayed && exitedWatch != "" {
		s.clearAnchor(exitedWatch, exited.leaseID, exited.generation)
	}
	return resp, replay, err
}

// reconcileLeaseExitTx burns/resets the lease only if the current
// lease row is still exactly this run's historical saga lease. A
// lease already taken over (new lease_id/generation/holder) belongs
// to someone else and is never touched by historical upload.
func (s *Store) reconcileLeaseExitTx(ctx context.Context, tx *sql.Tx, run runRow,
	req state.ReconcileBatchReq, nowMS int64, exited *leaseAnchor, exitedWatch *string) error {
	lease, err := loadLeaseByWatch(ctx, tx, run.WatchID)
	if err != nil {
		return err
	}
	if lease.LeaseID != req.LeaseID || lease.Generation != req.LeaseGeneration ||
		lease.Phase != domain.LeaseSaga || !lease.ActiveRunID.Valid ||
		lease.ActiveRunID.String != req.RunID {
		return nil
	}
	if err := burnAndResetLeaseTx(ctx, tx, run.WatchID, nowMS); err != nil {
		return err
	}
	*exited = leaseAnchor{leaseID: lease.LeaseID, generation: lease.Generation}
	*exitedWatch = run.WatchID
	return nil
}
