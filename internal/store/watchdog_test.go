package store

// T3.1 store helpers: changer held-too-long LOUD alert (daily
// dedupe, never reclaim, clock-sync gated) and watchdog_cursors
// retention cadence (missing/corrupt = due, mark-after-success).

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAlertStaleChangerLeasesDedupeNeverReclaim(t *testing.T) {
	ctx := context.Background()
	s, clk, _ := openLeaseStore(t)
	insertRun(t, s, "run-1", fixtureWatchID, "change_slot_lost_needs_human")
	acquired := s.nowMS() - int64(time.Hour/time.Millisecond)
	execSQL(t, s, `INSERT INTO changer_leases
		(provider, account_id, lease_id, holder_run_id, acquired_at_ms)
		VALUES (?, ?, 'changer-1', 'run-1', ?)`,
		fixtureProvider, fixtureAccountID, acquired)

	// Not yet stale at a 2h threshold.
	if n, err := s.AlertStaleChangerLeases(ctx, 2*time.Hour); err != nil || n != 0 {
		t.Fatalf("AlertStaleChangerLeases(2h) = %d, %v; want 0, nil", n, err)
	}
	// Stale at 30m: one LOUD row, daily dedupe key.
	if n, err := s.AlertStaleChangerLeases(ctx, 30*time.Minute); err != nil || n != 1 {
		t.Fatalf("AlertStaleChangerLeases(30m) = %d, %v; want 1, nil", n, err)
	}
	wantKey := "changer_alert:" + fixtureProvider + ":" + fixtureAccountID + ":2026-12-20"
	if got := queryString(t, s, `SELECT dedupe_key FROM outbox WHERE kind = 'changer_alert'`); got != wantKey {
		t.Errorf("dedupe_key = %q; want %q", got, wantKey)
	}
	if got := queryString(t, s, `SELECT severity FROM outbox WHERE kind = 'changer_alert'`); got != "LOUD" {
		t.Errorf("severity = %q; want LOUD", got)
	}
	if got := queryString(t, s, `SELECT watch_id FROM outbox WHERE kind = 'changer_alert'`); got != fixtureWatchID {
		t.Errorf("watch_id = %q; want holder run watch %q", got, fixtureWatchID)
	}
	// Same-day repeat: deduped, inserts nothing.
	if n, err := s.AlertStaleChangerLeases(ctx, 30*time.Minute); err != nil || n != 0 {
		t.Fatalf("same-day repeat = %d, %v; want 0, nil (daily dedupe)", n, err)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM outbox WHERE kind = 'changer_alert'`); n != 1 {
		t.Errorf("changer_alert rows = %d; want 1", n)
	}
	// Never reclaim: the lease row survives every alert.
	if n := queryInt(t, s, `SELECT COUNT(*) FROM changer_leases WHERE lease_id = 'changer-1'`); n != 1 {
		t.Errorf("changer lease rows = %d; want 1 (alert never reclaims)", n)
	}
	// Next UTC day: a fresh alert is allowed again.
	clk.Advance(24 * time.Hour)
	if n, err := s.AlertStaleChangerLeases(ctx, 30*time.Minute); err != nil || n != 1 {
		t.Fatalf("next-day alert = %d, %v; want 1, nil", n, err)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM outbox WHERE kind = 'changer_alert'`); n != 2 {
		t.Errorf("changer_alert rows after next day = %d; want 2", n)
	}
	// Invalid threshold fails closed.
	if _, err := s.AlertStaleChangerLeases(ctx, 0); !errors.Is(err, ErrInvalidWatchdogRequest) {
		t.Errorf("heldAfter=0 err = %v; want ErrInvalidWatchdogRequest", err)
	}
}

func TestAlertStaleChangerLeasesClockUnsynced(t *testing.T) {
	s, _, _ := openTestStore(t) // nil checker fails closed
	seedTestFixture(t, s)
	if _, err := s.AlertStaleChangerLeases(context.Background(), time.Minute); !errors.Is(err, ErrClockUnsynced) {
		t.Fatalf("err = %v; want ErrClockUnsynced (no false-alarm dedupe burn)", err)
	}
}

func TestWatchdogCursorDueAndMark(t *testing.T) {
	ctx := context.Background()
	s, clk, _ := openLeaseStore(t)

	due, err := s.WatchdogCursorDue(ctx, "retention_last_run", time.Hour)
	if err != nil || !due {
		t.Fatalf("missing cursor due = %v, %v; want true, nil", due, err)
	}
	if err := s.MarkWatchdogCursor(ctx, "retention_last_run"); err != nil {
		t.Fatalf("MarkWatchdogCursor: %v", err)
	}
	if due, err := s.WatchdogCursorDue(ctx, "retention_last_run", time.Hour); err != nil || due {
		t.Fatalf("just-marked due = %v, %v; want false, nil", due, err)
	}
	clk.Advance(59 * time.Minute)
	if due, _ := s.WatchdogCursorDue(ctx, "retention_last_run", time.Hour); due {
		t.Fatal("due at 59m of 1h interval; want false")
	}
	clk.Advance(time.Minute)
	if due, _ := s.WatchdogCursorDue(ctx, "retention_last_run", time.Hour); !due {
		t.Fatal("not due at exactly 1h; want true")
	}
	// Corrupt body: due (retention must not wedge), mark overwrites.
	execSQL(t, s, `UPDATE watchdog_cursors SET value_json = 'not-json' WHERE key = 'retention_last_run'`)
	if due, err := s.WatchdogCursorDue(ctx, "retention_last_run", time.Hour); err != nil || !due {
		t.Fatalf("corrupt cursor due = %v, %v; want true, nil", due, err)
	}
	if err := s.MarkWatchdogCursor(ctx, "retention_last_run"); err != nil {
		t.Fatalf("MarkWatchdogCursor overwrite corrupt: %v", err)
	}
	if due, _ := s.WatchdogCursorDue(ctx, "retention_last_run", time.Hour); due {
		t.Fatal("due after overwriting corrupt cursor; want false")
	}
	// Invalid inputs fail closed.
	if _, err := s.WatchdogCursorDue(ctx, "", time.Hour); !errors.Is(err, ErrInvalidWatchdogRequest) {
		t.Errorf("empty key err = %v; want ErrInvalidWatchdogRequest", err)
	}
	if _, err := s.WatchdogCursorDue(ctx, "k", 0); !errors.Is(err, ErrInvalidWatchdogRequest) {
		t.Errorf("zero interval err = %v; want ErrInvalidWatchdogRequest", err)
	}
	if err := s.MarkWatchdogCursor(ctx, ""); !errors.Is(err, ErrInvalidWatchdogRequest) {
		t.Errorf("mark empty key err = %v; want ErrInvalidWatchdogRequest", err)
	}
}
