// Watchdog store helpers (PLAN.md Rev 7, T3.1): the two watchdog
// duties that had no store surface yet — changer-lease held-too-long
// LOUD alerts and persisted watchdog_cursors for retention cadence.
// The other sweeps (leases, pauses, approvals, budgets, retention)
// already live with their tables; internal/watchdog composes them.
//
// Changer alerts NEVER reclaim: the changer lease has no TTL by
// design (B15/O5) and only owner ForceReleaseChanger or the holder
// run's own release deletes it. The alert is a daily-deduped LOUD
// outbox row (changer_alert:<provider>:<account>:<yyyy-mm-dd_utc>,
// R5-5d) so a stuck lease nags once a day, not once a tick.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"slot-sniper/internal/domain"
)

// ErrInvalidWatchdogRequest: non-positive heldAfter/interval or an
// empty/oversized cursor key.
var ErrInvalidWatchdogRequest = errors.New("store: invalid watchdog request")

const maxWatchdogCursorKeyLen = 128

// AlertStaleChangerLeases enqueues one LOUD outbox row per changer
// lease held for at least heldAfter, deduped per UTC day, and
// returns how many rows were newly inserted (a same-day repeat
// inserts zero). The lease row itself is never touched.
//
// Requires a synchronized clock, like the other sweeps: alerting on
// a jumped-forward clock would burn the day's dedupe key on a false
// alarm and suppress the real alert later that day.
func (s *Store) AlertStaleChangerLeases(ctx context.Context, heldAfter time.Duration) (int, error) {
	if heldAfter <= 0 {
		return 0, fmt.Errorf("%w: heldAfter must be positive", ErrInvalidWatchdogRequest)
	}
	if err := s.checkClockSync(); err != nil {
		return 0, err
	}
	nowMS := s.nowMS()
	cutoffMS := nowMS - heldAfter.Milliseconds()
	alerted := 0
	err := s.writeTxNamed(ctx, "alert_stale_changer_leases", func(tx *sql.Tx) error {
		// outbox.watch_id is NOT NULL REFERENCES watches, so the
		// alert is anchored on the holder run's watch.
		rows, err := tx.QueryContext(ctx,
			`SELECT c.provider, c.account_id, c.lease_id, c.holder_run_id,
			        c.acquired_at_ms, r.watch_id
			   FROM changer_leases c
			   JOIN runs r ON r.run_id = c.holder_run_id
			  WHERE c.acquired_at_ms <= ?
			  ORDER BY c.acquired_at_ms, c.provider, c.account_id`, cutoffMS)
		if err != nil {
			return fmt.Errorf("store: stale changer scan: %w", err)
		}
		type stale struct {
			provider, accountID, leaseID, runID, watchID string
			acquiredMS                                   int64
		}
		var candidates []stale
		for rows.Next() {
			var c stale
			if err := rows.Scan(&c.provider, &c.accountID, &c.leaseID,
				&c.runID, &c.acquiredMS, &c.watchID); err != nil {
				_ = rows.Close()
				return fmt.Errorf("store: stale changer scan row: %w", err)
			}
			candidates = append(candidates, c)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: stale changer rows: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("store: stale changer close: %w", err)
		}
		now := domain.FromUnixMilliUTC(nowMS)
		for _, c := range candidates {
			inserted, err := s.insertOutboxDedupeTx(ctx, tx, c.watchID,
				changerAlertOutboxDedupeKey(c.provider, c.accountID, now),
				"changer_alert", domain.OutboxLoud,
				map[string]any{
					"provider": c.provider, "account_id": c.accountID,
					"changer_lease_id": c.leaseID, "holder_run_id": c.runID,
					"watch_id": c.watchID, "acquired_at_ms": c.acquiredMS,
					"held_ms": nowMS - c.acquiredMS,
				}, nowMS)
			if err != nil {
				return err
			}
			if inserted {
				alerted++
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return alerted, nil
}

// watchdogCursorValue is the persisted cursor body. Only the last
// successful run instant is kept; cadence math uses the store's
// clock (the single authoritative coordinator clock, #9), never a
// caller-supplied time.
type watchdogCursorValue struct {
	LastRunMS int64 `json:"last_run_ms"`
}

func validateWatchdogCursorKey(key string) error {
	if key == "" || len(key) > maxWatchdogCursorKeyLen {
		return fmt.Errorf("%w: cursor key must be 1..%d bytes",
			ErrInvalidWatchdogRequest, maxWatchdogCursorKeyLen)
	}
	return nil
}

// WatchdogCursorDue reports whether at least interval has elapsed
// since the cursor was last marked. A missing cursor is due (first
// tick after install runs retention). A corrupt cursor body is also
// due: wedging retention forever on one bad row is worse than one
// extra retention tick, and MarkWatchdogCursor overwrites it.
func (s *Store) WatchdogCursorDue(ctx context.Context, key string, interval time.Duration) (bool, error) {
	if err := validateWatchdogCursorKey(key); err != nil {
		return false, err
	}
	if interval <= 0 {
		return false, fmt.Errorf("%w: interval must be positive", ErrInvalidWatchdogRequest)
	}
	var body string
	err := s.reader.QueryRowContext(ctx,
		`SELECT value_json FROM watchdog_cursors WHERE key = ?`, key).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: load watchdog cursor: %w", err)
	}
	var v watchdogCursorValue
	if err := json.Unmarshal([]byte(body), &v); err != nil || v.LastRunMS <= 0 {
		return true, nil
	}
	return s.nowMS()-v.LastRunMS >= interval.Milliseconds(), nil
}

// MarkWatchdogCursor records now (store clock) as the cursor's last
// run. Callers mark AFTER the work succeeds, so a failed retention
// tick retries on the next watchdog tick instead of waiting out the
// full interval; a crash between work and mark re-runs idempotent
// work once.
func (s *Store) MarkWatchdogCursor(ctx context.Context, key string) error {
	if err := validateWatchdogCursorKey(key); err != nil {
		return err
	}
	nowMS := s.nowMS()
	body, err := json.Marshal(watchdogCursorValue{LastRunMS: nowMS})
	if err != nil {
		return fmt.Errorf("store: marshal watchdog cursor: %w", err)
	}
	return s.writeTxNamed(ctx, "mark_watchdog_cursor", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO watchdog_cursors (key, value_json, updated_at_ms)
			 VALUES (?, ?, ?)
			 ON CONFLICT(key) DO UPDATE SET
			   value_json = excluded.value_json,
			   updated_at_ms = excluded.updated_at_ms`,
			key, string(body), nowMS); err != nil {
			return fmt.Errorf("store: mark watchdog cursor: %w", err)
		}
		return nil
	})
}
