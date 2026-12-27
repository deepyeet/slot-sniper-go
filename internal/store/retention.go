// FK-safe retention (PLAN.md Rev 7, T1.3b; R4-8, R5-8).
//
// RunRetention prunes in strict FK order, every step independently
// capped at batchLimit, inside one BEGIN IMMEDIATE tx with
// foreign_keys=ON. The two load-bearing rules:
//
//   - An observation is never deleted while a run still references
//     it (day-14 observation, day-30 run): it is cleaned on a later
//     tick after the run goes.
//   - A run is never deleted while it is pinned by a changer lease,
//     a delete permit, an observe_act_cache approval, or an
//     unresolved-by-retention orphan pointing at it as resolver.
//     Cache-pinned approvals and their parent runs are immortal
//     (R5-8): deleting them would orphan the cache entry's
//     provenance.
//   - Budget rows referencing an eligible run are deleted with it,
//     whatever their status/retain_until: a never-settled
//     reservation (budget sweep blocked on clock sync) or a row
//     stamped under a longer pre-shrink retention would otherwise
//     FK-fail the run delete and wedge every retention tick (B1).
//     Accounting-safe: an eligible run is at least RunsDays past
//     terminal and any reservation predates terminal, so its
//     day/hour budget window is long closed.
//
// Immortal control-plane tables (never pruned): schema_migrations,
// policies, node_policy_acks, executors, watches, leases,
// watchdog_cursors, changer_leases, delete_permits,
// observe_act_cache.
package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// RetentionReport counts rows deleted/scrubbed by one
// RunRetention tick, per capped step.
type RetentionReport struct {
	IdemDeleted    int
	ObsDeleted     int
	BudgetsDeleted int
	RunsDeleted    int
	OutboxScrubbed int
	OutboxDeleted  int
	AuditDeleted   int
}

func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func toAny(ids []string) []any {
	out := make([]any, len(ids))
	for i, id := range ids {
		out[i] = id
	}
	return out
}

// deleteCapped runs a DELETE ... WHERE <pk> IN (SELECT <pk> ...
// LIMIT ?) style statement and returns rows deleted. The caller
// supplies the full SQL with the limit as its last argument.
func deleteCapped(ctx context.Context, tx *sql.Tx, what, query string, args ...any) (int, error) {
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("store: retention delete %s: %w", what, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: retention delete %s rows: %w", what, err)
	}
	return int(n), nil
}

// RunRetention executes one retention tick. batchLimit <= 0 takes
// the default 200; every step is capped independently, so a tick
// deletes at most batchLimit rows per table class and the watchdog
// calls it repeatedly until a tick reports all zeros.
func (s *Store) RunRetention(ctx context.Context, batchLimit int) (RetentionReport, error) {
	if batchLimit <= 0 {
		batchLimit = 200
	}
	nowMS := s.nowMS()
	var report RetentionReport
	err := s.writeTxNamed(ctx, "run_retention", func(tx *sql.Tx) error {
		var err error

		// 1. Idempotency keys past expiry. After this, a replay of
		// that key re-executes — safe because IdempotencyHours (24h
		// default) far exceeds any RPC retry horizon, and state
		// preconditions still guard the re-execution.
		report.IdemDeleted, err = deleteCapped(ctx, tx, "idempotency_keys",
			`DELETE FROM idempotency_keys
			  WHERE rowid IN (SELECT rowid FROM idempotency_keys
			                   WHERE expires_at_ms <= ? LIMIT ?)`,
			nowMS, batchLimit)
		if err != nil {
			return err
		}

		// 2. Observations past retention, excluding any still
		// referenced by a run (R5-8 day-14/day-30 FK fix).
		report.ObsDeleted, err = deleteCapped(ctx, tx, "observations",
			`DELETE FROM observations
			  WHERE obs_id IN (SELECT obs_id FROM observations
			                    WHERE retain_until_ms <= ?
			                      AND obs_id NOT IN (SELECT obs_id FROM runs
			                                          WHERE obs_id IS NOT NULL)
			                    LIMIT ?)`,
			nowMS, batchLimit)
		if err != nil {
			return err
		}

		// 3. Settled budget entries past retention. Reserved
		// entries are never pruned here: ExpireBudgetReservations
		// settles them to expired_assumed_full first. (Rows scoped
		// to a retention-eligible run are the exception — step 4
		// deletes them with the run, B1.)
		report.BudgetsDeleted, err = deleteCapped(ctx, tx, "budget_ledger",
			`DELETE FROM budget_ledger
			  WHERE entry_id IN (SELECT entry_id FROM budget_ledger
			                      WHERE status != 'reserved'
			                        AND retain_until_ms <= ? LIMIT ?)`,
			nowMS, batchLimit)
		if err != nil {
			return err
		}

		// 3b. Gate rows (G1) before runs: consumed messages and
		// actions before episodes, FK-safe.
		if _, err := s.gateRetentionTx(ctx, tx, nowMS, batchLimit); err != nil {
			return err
		}

		// 4. Eligible runs and their children, FK order:
		// step_attempts -> run_steps -> assistance_tokens ->
		// pauses -> unpinned approvals -> budget_ledger -> runs.
		runsDeleted, budgetsDeleted, err := s.retainRunsTx(ctx, tx, nowMS, batchLimit)
		if err != nil {
			return err
		}
		report.RunsDeleted = runsDeleted
		report.BudgetsDeleted += budgetsDeleted

		// 4b. Standalone children past retention on terminal (or
		// resolved-orphan) runs whose own retention has not yet
		// come due. Each capped independently.
		if err := s.retainStandaloneChildrenTx(ctx, tx, nowMS, batchLimit); err != nil {
			return err
		}

		// 5. Outbox: scrub payloads first (dedupe identity outlives
		// payload), then delete past the dedupe window. Pending
		// rows are never touched.
		report.OutboxScrubbed, err = deleteCapped(ctx, tx, "outbox scrub",
			`UPDATE outbox SET payload_json = '{}'
			  WHERE outbox_id IN (SELECT outbox_id FROM outbox
			                       WHERE status != 'pending'
			                         AND retain_payload_until_ms <= ?
			                         AND payload_json != '{}' LIMIT ?)`,
			nowMS, batchLimit)
		if err != nil {
			return err
		}
		report.OutboxDeleted, err = deleteCapped(ctx, tx, "outbox",
			`DELETE FROM outbox
			  WHERE outbox_id IN (SELECT outbox_id FROM outbox
			                       WHERE status != 'pending'
			                         AND retain_dedupe_until_ms <= ? LIMIT ?)`,
			nowMS, batchLimit)
		if err != nil {
			return err
		}

		// 6. Audit log: retain_until_ms already encodes
		// max(AuditMinFloorDays, 30) at write time; the created_at
		// floor is belt-and-braces against a misconfigured writer.
		auditFloorMS := nowMS - int64(30*24*time.Hour/time.Millisecond)
		report.AuditDeleted, err = deleteCapped(ctx, tx, "audit_log",
			`DELETE FROM audit_log
			  WHERE rowid IN (SELECT rowid FROM audit_log
			                   WHERE retain_until_ms <= ?
			                     AND created_at_ms <= ? LIMIT ?)`,
			nowMS, auditFloorMS, batchLimit)
		if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return RetentionReport{}, err
	}
	return report, nil
}

// eligibleRunPredicate is the retention-eligible run condition
// (without pin exclusions): past retain_until and terminal, or a
// resolved/cleared orphan.
const eligibleRunPredicate = `retain_until_ms IS NOT NULL AND retain_until_ms <= ?
	AND (status IN ('booked', 'verified_clear', 'failed', 'cancelled_by_owner', 'expired')
	     OR (status = 'orphaned'
	         AND (orphan_resolved_by_run_id IS NOT NULL
	              OR orphan_cleared_by_owner IS NOT NULL)))`

func (s *Store) retainRunsTx(ctx context.Context, tx *sql.Tx, nowMS int64, batchLimit int) (runsDeleted, budgetsDeleted int, err error) {
	// Candidates, orphans first: a resolver run referenced by an
	// eligible orphan must not be selected in an earlier tick than
	// the orphan itself, or the pin filter below would exclude it
	// forever under a small batch limit.
	rows, err := tx.QueryContext(ctx,
		`SELECT run_id FROM runs
		  WHERE `+eligibleRunPredicate+`
		    AND run_id NOT IN (SELECT holder_run_id FROM changer_leases)
		    AND run_id NOT IN (SELECT run_id FROM delete_permits)
		    AND run_id NOT IN (SELECT a.run_id FROM approvals a
		                        JOIN observe_act_cache c
		                          ON c.approval_id = a.approval_id
		                       WHERE a.run_id IS NOT NULL)
		  ORDER BY (status = 'orphaned') DESC, retain_until_ms, run_id
		  LIMIT ?`, nowMS, batchLimit)
	if err != nil {
		return 0, 0, fmt.Errorf("store: retention eligible runs: %w", err)
	}
	var candidates []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return 0, 0, fmt.Errorf("store: retention eligible run row: %w", err)
		}
		candidates = append(candidates, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, 0, fmt.Errorf("store: retention eligible runs rows: %w", err)
	}
	if err := rows.Close(); err != nil {
		return 0, 0, fmt.Errorf("store: retention eligible runs close: %w", err)
	}
	if len(candidates) == 0 {
		return 0, 0, nil
	}

	// Pin filter: a candidate referenced as orphan_resolved_by by
	// an orphan outside this batch stays until that orphan is
	// deleted. Clearing the orphan's FK instead would silently
	// un-resolve it and re-block the watch.
	inBatch := make(map[string]bool, len(candidates))
	for _, id := range candidates {
		inBatch[id] = true
	}
	refRows, err := tx.QueryContext(ctx,
		`SELECT run_id, orphan_resolved_by_run_id FROM runs
		  WHERE orphan_resolved_by_run_id IN (`+placeholders(len(candidates))+`)`,
		toAny(candidates)...)
	if err != nil {
		return 0, 0, fmt.Errorf("store: retention orphan references: %w", err)
	}
	pinned := make(map[string]bool)
	for refRows.Next() {
		var orphanID, resolverID string
		if err := refRows.Scan(&orphanID, &resolverID); err != nil {
			_ = refRows.Close()
			return 0, 0, fmt.Errorf("store: retention orphan reference row: %w", err)
		}
		if !inBatch[orphanID] {
			pinned[resolverID] = true
		}
	}
	if err := refRows.Err(); err != nil {
		_ = refRows.Close()
		return 0, 0, fmt.Errorf("store: retention orphan references rows: %w", err)
	}
	if err := refRows.Close(); err != nil {
		return 0, 0, fmt.Errorf("store: retention orphan references close: %w", err)
	}

	eligible := candidates[:0]
	for _, id := range candidates {
		if !pinned[id] {
			eligible = append(eligible, id)
		}
	}
	if len(eligible) == 0 {
		return 0, 0, nil
	}
	args := toAny(eligible)
	in := placeholders(len(eligible))

	// Clear self-FKs within the batch (orphan -> resolver, both
	// being deleted) before deleting runs.
	if _, err := tx.ExecContext(ctx,
		`UPDATE runs SET orphan_resolved_by_run_id = NULL
		  WHERE run_id IN (`+in+`)`, args...); err != nil {
		return 0, 0, fmt.Errorf("store: retention clear orphan FK: %w", err)
	}
	steps := []struct{ what, query string }{
		{"step_attempts", `DELETE FROM step_attempts
			WHERE step_id IN (SELECT step_id FROM run_steps WHERE run_id IN (` + in + `))`},
		{"run_steps", `DELETE FROM run_steps WHERE run_id IN (` + in + `)`},
		{"assistance_tokens", `DELETE FROM assistance_tokens WHERE run_id IN (` + in + `)`},
		{"pauses", `DELETE FROM pauses WHERE run_id IN (` + in + `)`},
		// Unpinned approvals only; cache-pinned approvals (and, by
		// the candidate exclusion above, their runs) are immortal.
		{"approvals", `DELETE FROM approvals WHERE run_id IN (` + in + `)
			AND approval_id NOT IN (SELECT approval_id FROM observe_act_cache)`},
		// Budget rows scoped to the eligible batch, regardless of
		// status/retain_until (B1): step 3 skips still-reserved
		// rows and rows stamped under a longer pre-shrink
		// retention, and either would FK-fail the runs delete and
		// roll back the whole tick. Scoped to eligible runs only,
		// so reserved rows on live/pinned runs are untouched.
		{"budget_ledger", `DELETE FROM budget_ledger WHERE run_id IN (` + in + `)`},
		{"runs", `DELETE FROM runs WHERE run_id IN (` + in + `)`},
	}
	for _, step := range steps {
		n, err := deleteCapped(ctx, tx, step.what, step.query, args...)
		if err != nil {
			return 0, 0, err
		}
		switch step.what {
		case "runs":
			runsDeleted = n
		case "budget_ledger":
			budgetsDeleted = n
		}
	}
	return runsDeleted, budgetsDeleted, nil
}

// retainStandaloneChildrenTx deletes expired tokens/pauses/unpinned
// approvals past retain_until whose parent run is terminal or a
// resolved/cleared orphan (the run itself may not be retention-due
// yet). Open pauses and pending approvals are never deleted here:
// they are live human-wait state regardless of age.
func (s *Store) retainStandaloneChildrenTx(ctx context.Context, tx *sql.Tx, nowMS int64, batchLimit int) error {
	terminalRun := `(SELECT run_id FROM runs
		WHERE status IN ('booked', 'verified_clear', 'failed', 'cancelled_by_owner', 'expired')
		   OR (status = 'orphaned'
		       AND (orphan_resolved_by_run_id IS NOT NULL
		            OR orphan_cleared_by_owner IS NOT NULL)))`
	if _, err := deleteCapped(ctx, tx, "standalone assistance_tokens",
		`DELETE FROM assistance_tokens
		  WHERE rowid IN (SELECT rowid FROM assistance_tokens
		                   WHERE retain_until_ms <= ?
		                     AND (used_at_ms IS NOT NULL OR expires_at_ms <= ?)
		                     AND run_id IN `+terminalRun+` LIMIT ?)`,
		nowMS, nowMS, batchLimit); err != nil {
		return err
	}
	if _, err := deleteCapped(ctx, tx, "standalone pauses",
		`DELETE FROM pauses
		  WHERE pause_id IN (SELECT pause_id FROM pauses
		                      WHERE retain_until_ms <= ?
		                        AND status IN ('resumed_by_owner', 'expired', 'cancelled')
		                        AND pause_id NOT IN (SELECT pause_id FROM assistance_tokens)
		                        AND run_id IN `+terminalRun+` LIMIT ?)`,
		nowMS, batchLimit); err != nil {
		return err
	}
	if _, err := deleteCapped(ctx, tx, "standalone approvals",
		`DELETE FROM approvals
		  WHERE approval_id IN (SELECT approval_id FROM approvals
		                         WHERE retain_until_ms <= ?
		                           AND status != 'pending'
		                           AND approval_id NOT IN (SELECT approval_id FROM observe_act_cache)
		                           AND (run_id IS NULL OR run_id IN `+terminalRun+`) LIMIT ?)`,
		nowMS, batchLimit); err != nil {
		return err
	}
	return nil
}
