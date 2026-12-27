// Atomic changer lease + single-use delete permit (PLAN.md Rev 7,
// T1.2; B15, O5, R5-5b). PrepareChangerAndPermit is the only path
// that creates either row, and it creates both in one BEGIN
// IMMEDIATE tx after re-verifying every destructive predicate from
// coordinator records: active saga lease, change run, fresh (<=15s)
// observation containing the exact held and target slots,
// strictly-better target, and policy.Evaluate. The changer lease
// has no TTL and is never auto-reclaimed; the delete permit is
// strictly one per (provider, account, held_id) for all time — a
// consumed/burned permit means a human decides, never a reissue.
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// requireSagaLease loads the lease by ID and enforces the active
// saga fencing token: holder, generation, phase saga,
// active_run_id == runID, wall-unexpired. Returns lease, watch, run.
func requireSagaLease(ctx context.Context, tx *sql.Tx, nodeID, leaseID string, gen int64, runID string, nowMS int64) (leaseRow, watchRow, runRow, error) {
	lease, err := loadLeaseByID(ctx, tx, leaseID)
	if err != nil {
		return leaseRow{}, watchRow{}, runRow{}, err
	}
	if !lease.HolderNodeID.Valid || lease.HolderNodeID.String != nodeID ||
		lease.Generation != gen || lease.Phase != domain.LeaseSaga ||
		!lease.ActiveRunID.Valid || lease.ActiveRunID.String != runID {
		return leaseRow{}, watchRow{}, runRow{}, ErrLeaseFenced
	}
	if lease.ExpiresAtMS <= nowMS {
		return leaseRow{}, watchRow{}, runRow{}, ErrLeaseExpired
	}
	watch, err := loadWatch(ctx, tx, lease.WatchID)
	if err != nil {
		return leaseRow{}, watchRow{}, runRow{}, err
	}
	if _, err := requireExecutor(ctx, tx, nodeID, watch); err != nil {
		return leaseRow{}, watchRow{}, runRow{}, err
	}
	run, err := loadRun(ctx, tx, runID)
	if err != nil {
		return leaseRow{}, watchRow{}, runRow{}, err
	}
	if run.WatchID != lease.WatchID {
		return leaseRow{}, watchRow{}, runRow{}, ErrLeaseFenced
	}
	return lease, watch, run, nil
}

// sagaAuthzCheck is the authzCheck for saga routes: active executor
// plus binding to the run's (account, provider) snapshot. It must
// not resolve through the lease row — lease_id remints on the next
// claim after saga exit, which used to skip the account check and
// serve the cached response to a narrowed executor (review-t24b B1).
func sagaAuthzCheck(ctx context.Context, nodeID, runID string, idem *IdemMeta) func(tx *sql.Tx) error {
	return executorAuthzCheck(ctx, nodeID, runBindingOf(ctx, runID, idem))
}

// PrepareChangerAndPermit atomically acquires changer_leases
// (provider, account) and issues the single delete permit for
// heldID. Conflicts are pre-checked inside the BEGIN IMMEDIATE tx
// (the size-1 writer pool serializes prepares, so check-then-insert
// is atomic) and reported as ErrChangerLeaseHeld /
// ErrDeletePermitAlreadyIssued with neither row inserted.
func (s *Store) PrepareChangerAndPermit(ctx context.Context, nodeID, leaseID string, gen int64, runID, obsID, targetSlotID, heldID string, idem *IdemMeta) (state.ChangerPrepResult, IdemReplay, error) {
	if nodeID == "" || leaseID == "" || runID == "" || obsID == "" || targetSlotID == "" || heldID == "" {
		return state.ChangerPrepResult{}, IdemReplay{},
			fmt.Errorf("%w: nodeID, leaseID, runID, obsID, targetSlotID and heldID required", ErrInvalidLeaseRequest)
	}
	if err := s.checkClockSync(); err != nil {
		return state.ChangerPrepResult{}, IdemReplay{}, err
	}
	nowMS := s.nowMS()
	now := domain.FromUnixMilliUTC(nowMS)
	return writeTxIdempotent(s, ctx, idem, sagaAuthzCheck(ctx, nodeID, runID, idem),
		func(tx *sql.Tx) (int, state.ChangerPrepResult, error) {
			_, watch, run, err := requireSagaLease(ctx, tx, nodeID, leaseID, gen, runID, nowMS)
			if err != nil {
				return 0, state.ChangerPrepResult{}, err
			}
			if run.RunKind != domain.RunKindChange {
				return 0, state.ChangerPrepResult{},
					fmt.Errorf("%w: changer prepare requires a change run", ErrPolicyBlocked)
			}
			if run.Status != domain.StatusRunning && run.Status != domain.StatusVerifying {
				return 0, state.ChangerPrepResult{},
					fmt.Errorf("%w: run status %s", ErrLeaseFenced, run.Status)
			}
			if heldID != run.HeldIDBefore.String || targetSlotID != run.TargetSlotID {
				return 0, state.ChangerPrepResult{},
					fmt.Errorf("%w: held/target do not match the run record", ErrInvalidLeaseRequest)
			}
			active, err := loadActivePolicy(ctx, tx)
			if err != nil {
				return 0, state.ChangerPrepResult{}, err
			}
			spec, err := activeWatchSpec(active, watch)
			if err != nil {
				return 0, state.ChangerPrepResult{}, err
			}
			obs, err := loadObservation(ctx, tx, obsID)
			if err != nil {
				return 0, state.ChangerPrepResult{}, err
			}
			if _, err := checkObservationFresh(obs, run.WatchID, nowMS, 15*time.Second); err != nil {
				return 0, state.ChangerPrepResult{}, err
			}
			held, ok := findSlot(obs.HeldSlots, heldID)
			if !ok {
				return 0, state.ChangerPrepResult{}, ErrHeldNotInObservation
			}
			target, ok := findSlot(obs.Slots, targetSlotID)
			if !ok {
				return 0, state.ChangerPrepResult{}, ErrTargetSlotNotInObservation
			}
			if !domain.IsStrictlyBetter(target, held, spec.FloorAt) {
				return 0, state.ChangerPrepResult{}, ErrTargetNotBetter
			}
			decision := evalDecision(active, spec, true, now)
			if !decision.Allowed && !decision.RequiresAsk {
				return 0, state.ChangerPrepResult{},
					fmt.Errorf("%w: effective mode %s reason %s", ErrPolicyBlocked, decision.EffectiveMode, decision.Reason)
			}
			if decision.RequiresAsk {
				// Prepare is the destructive-action gate: unlike
				// promote (where the saga must exist before approval
				// can be requested), RequiresAsk alone authorizes
				// nothing here. The latest approval for the run must
				// be an approved ask_change that ClaimResumeLease
				// already consumed, binding the current effective
				// floor/mode preimage.
				var kind, targetHash, status string
				var consumedAt sql.NullInt64
				err := tx.QueryRowContext(ctx,
					`SELECT kind, target_hash, status, consumed_at_ms
					   FROM approvals WHERE run_id = ?
					  ORDER BY requested_at_ms DESC, rowid DESC LIMIT 1`, runID).Scan(
					&kind, &targetHash, &status, &consumedAt)
				if errors.Is(err, sql.ErrNoRows) {
					return 0, state.ChangerPrepResult{},
						fmt.Errorf("%w: ASK change has no consumed approval", ErrPolicyBlocked)
				}
				if err != nil {
					return 0, state.ChangerPrepResult{}, fmt.Errorf("store: load latest approval: %w", err)
				}
				expected, err := expectedPreimageHash(active, spec, run, now)
				if err != nil {
					return 0, state.ChangerPrepResult{}, err
				}
				if domain.ApprovalKind(kind) != domain.ApprovalAskChange ||
					status != string(domain.ApprovalApproved) ||
					!consumedAt.Valid || targetHash != expected {
					return 0, state.ChangerPrepResult{},
						fmt.Errorf("%w: ASK change approval not approved and consumed for current preimage", ErrPolicyBlocked)
				}
			}
			var existing string
			err = tx.QueryRowContext(ctx,
				`SELECT lease_id FROM changer_leases WHERE provider = ? AND account_id = ?`,
				run.Provider, run.AccountID).Scan(&existing)
			if err == nil {
				return 0, state.ChangerPrepResult{}, ErrChangerLeaseHeld
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return 0, state.ChangerPrepResult{}, fmt.Errorf("store: check changer lease: %w", err)
			}
			err = tx.QueryRowContext(ctx,
				`SELECT permit_id FROM delete_permits
				  WHERE provider = ? AND account_id = ? AND held_id = ?`,
				run.Provider, run.AccountID, heldID).Scan(&existing)
			if err == nil {
				return 0, state.ChangerPrepResult{}, ErrDeletePermitAlreadyIssued
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return 0, state.ChangerPrepResult{}, fmt.Errorf("store: check delete permit: %w", err)
			}
			changerLeaseID, err := mintID("changer-")
			if err != nil {
				return 0, state.ChangerPrepResult{}, err
			}
			permitID, err := mintID("permit-")
			if err != nil {
				return 0, state.ChangerPrepResult{}, err
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO changer_leases (provider, account_id, lease_id, holder_run_id, acquired_at_ms)
				 VALUES (?, ?, ?, ?, ?)`,
				run.Provider, run.AccountID, changerLeaseID, runID, nowMS); err != nil {
				return 0, state.ChangerPrepResult{}, fmt.Errorf("store: insert changer lease: %w", err)
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO delete_permits
				   (permit_id, provider, account_id, held_id, run_id, status, issued_at_ms)
				 VALUES (?, ?, ?, ?, ?, 'issued', ?)`,
				permitID, run.Provider, run.AccountID, heldID, runID, nowMS); err != nil {
				return 0, state.ChangerPrepResult{}, fmt.Errorf("store: insert delete permit: %w", err)
			}
			return 200, state.ChangerPrepResult{ChangerLeaseID: changerLeaseID, PermitID: permitID}, nil
		})
}

// ConsumeDeletePermit burns the permit before the outbound delete:
// issued -> consumed exactly once, only under the active saga lease
// that holds the changer lease for this run. A second consume (any
// idempotency key) is ErrPermitNotConsumable; an idempotent replay
// of the original consume returns the original receipt.
func (s *Store) ConsumeDeletePermit(ctx context.Context, nodeID, leaseID string, gen int64, runID, permitID, heldID string, idem *IdemMeta) (domain.ConsumedPermit, IdemReplay, error) {
	if nodeID == "" || leaseID == "" || runID == "" || permitID == "" || heldID == "" {
		return domain.ConsumedPermit{}, IdemReplay{},
			fmt.Errorf("%w: nodeID, leaseID, runID, permitID and heldID required", ErrInvalidLeaseRequest)
	}
	if err := s.checkClockSync(); err != nil {
		return domain.ConsumedPermit{}, IdemReplay{}, err
	}
	nowMS := s.nowMS()
	return writeTxIdempotent(s, ctx, idem, sagaAuthzCheck(ctx, nodeID, runID, idem),
		func(tx *sql.Tx) (int, domain.ConsumedPermit, error) {
			_, _, run, err := requireSagaLease(ctx, tx, nodeID, leaseID, gen, runID, nowMS)
			if err != nil {
				return 0, domain.ConsumedPermit{}, err
			}
			var holderRunID string
			err = tx.QueryRowContext(ctx,
				`SELECT holder_run_id FROM changer_leases WHERE provider = ? AND account_id = ?`,
				run.Provider, run.AccountID).Scan(&holderRunID)
			if errors.Is(err, sql.ErrNoRows) || (err == nil && holderRunID != runID) {
				return 0, domain.ConsumedPermit{}, ErrChangerNotHeld
			}
			if err != nil {
				return 0, domain.ConsumedPermit{}, fmt.Errorf("store: load changer lease: %w", err)
			}
			res, err := tx.ExecContext(ctx,
				`UPDATE delete_permits SET status = 'consumed', consumed_at_ms = ?
				  WHERE permit_id = ? AND run_id = ? AND held_id = ? AND status = 'issued'`,
				nowMS, permitID, runID, heldID)
			if err != nil {
				return 0, domain.ConsumedPermit{}, fmt.Errorf("store: consume delete permit: %w", err)
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				return 0, domain.ConsumedPermit{}, ErrPermitNotConsumable
			}
			return 200, domain.ConsumedPermit{
				PermitID: permitID, HeldID: heldID,
				ConsumedAt: domain.FromUnixMilliUTC(nowMS),
			}, nil
		})
}

// ReleaseChangerOwn deletes the changer lease held by this run
// under its active saga lease. The delete permit row is untouched:
// consumed stays consumed, issued stays issued (and unique) even if
// the changer lease is released without consuming.
func (s *Store) ReleaseChangerOwn(ctx context.Context, nodeID, leaseID string, gen int64, runID, changerLeaseID string, idem *IdemMeta) (IdemReplay, error) {
	if nodeID == "" || leaseID == "" || runID == "" || changerLeaseID == "" {
		return IdemReplay{}, fmt.Errorf("%w: nodeID, leaseID, runID and changerLeaseID required", ErrInvalidLeaseRequest)
	}
	nowMS := s.nowMS()
	_, replay, err := writeTxIdempotent(s, ctx, idem, sagaAuthzCheck(ctx, nodeID, runID, idem),
		func(tx *sql.Tx) (int, ackResponse, error) {
			if _, _, _, err := requireSagaLease(ctx, tx, nodeID, leaseID, gen, runID, nowMS); err != nil {
				return 0, ackResponse{}, err
			}
			res, err := tx.ExecContext(ctx,
				`DELETE FROM changer_leases WHERE lease_id = ? AND holder_run_id = ?`,
				changerLeaseID, runID)
			if err != nil {
				return 0, ackResponse{}, fmt.Errorf("store: release changer lease: %w", err)
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				return 0, ackResponse{}, ErrChangerNotHeld
			}
			return 200, ackResponse{OK: true}, nil
		})
	return replay, err
}

// ForceReleaseChanger is the owner intervention for a stuck changer
// lease (burned permit, slot-lost change): deletes the row and
// writes an audit record. It never touches delete_permits — the
// one-permit-per-held rule survives owner intervention. Missing
// changer lease is an error, not a silent success, so a mistyped
// provider/account surfaces.
func (s *Store) ForceReleaseChanger(ctx context.Context, ownerID, provider, accountID string, idem *IdemMeta) (IdemReplay, error) {
	if ownerID == "" || provider == "" || accountID == "" {
		return IdemReplay{}, fmt.Errorf("%w: ownerID, provider and accountID required", ErrInvalidLeaseRequest)
	}
	nowMS := s.nowMS()
	_, replay, err := writeTxIdempotent(s, ctx, idem, nil,
		func(tx *sql.Tx) (int, ackResponse, error) {
			var changerLeaseID, holderRunID string
			err := tx.QueryRowContext(ctx,
				`SELECT lease_id, holder_run_id FROM changer_leases
				  WHERE provider = ? AND account_id = ?`, provider, accountID).
				Scan(&changerLeaseID, &holderRunID)
			if errors.Is(err, sql.ErrNoRows) {
				return 0, ackResponse{}, ErrChangerNotHeld
			}
			if err != nil {
				return 0, ackResponse{}, fmt.Errorf("store: load changer lease: %w", err)
			}
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM changer_leases WHERE provider = ? AND account_id = ?`,
				provider, accountID); err != nil {
				return 0, ackResponse{}, fmt.Errorf("store: force release changer: %w", err)
			}
			if err := s.insertAuditTx(ctx, tx, ownerID, "force_release_changer",
				provider+"/"+accountID,
				map[string]any{"changer_lease_id": changerLeaseID, "holder_run_id": holderRunID},
				nowMS); err != nil {
				return 0, ackResponse{}, err
			}
			return 200, ackResponse{OK: true}, nil
		})
	return replay, err
}
