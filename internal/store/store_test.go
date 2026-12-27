package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"slot-sniper/internal/domain"
)

// expectedTables is every table 0001_init.sql must create.
var expectedTables = []string{
	"schema_migrations", "executors", "policies", "node_policy_acks",
	"watches", "leases", "observations", "runs", "run_steps",
	"step_attempts", "pauses", "assistance_tokens", "changer_leases",
	"delete_permits", "outbox", "approvals", "idempotency_keys",
	"observe_act_cache", "budget_ledger", "watchdog_cursors",
	"audit_log",
}

func TestOpenCreatesSchemaAndMigrates(t *testing.T) {
	s, _, _ := openTestStore(t)
	ctx := context.Background()

	for _, table := range expectedTables {
		var name string
		err := s.reader.QueryRowContext(ctx,
			`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
		if err != nil {
			t.Errorf("table %s missing: %v", table, err)
		}
	}

	// The partial unique index (R6-1) must exist with its WHERE clause.
	var indexSQL string
	err := s.reader.QueryRowContext(ctx,
		`SELECT sql FROM sqlite_master WHERE type='index' AND name='idx_watches_enabled_target'`).Scan(&indexSQL)
	if err != nil {
		t.Fatalf("idx_watches_enabled_target missing: %v", err)
	}
	if !strings.Contains(indexSQL, "WHERE enabled = 1") {
		t.Errorf("idx_watches_enabled_target lacks partial predicate: %s", indexSQL)
	}

	// Migration 1 recorded with the embedded checksum.
	migs, err := loadMigrations()
	if err != nil {
		t.Fatalf("loadMigrations: %v", err)
	}
	var version int
	var sha string
	var appliedAt int64
	err = s.reader.QueryRowContext(ctx,
		`SELECT version, sha256, applied_at_ms FROM schema_migrations`).Scan(&version, &sha, &appliedAt)
	if err != nil {
		t.Fatalf("read schema_migrations: %v", err)
	}
	if version != 1 || sha != migs[0].sha256 {
		t.Errorf("schema_migrations = (%d, %s), want (1, %s)", version, sha, migs[0].sha256)
	}
	wantApplied := domain.UnixMilliUTC(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	if appliedAt != wantApplied {
		t.Errorf("applied_at_ms = %d, want %d (fake clock)", appliedAt, wantApplied)
	}

	// Defaults were applied to TTL/retention config.
	if s.ttlCfg.ApprovalTTL != 5*time.Minute || s.ttlCfg.TokenTTL != 5*time.Minute || s.ttlCfg.BudgetReserveTTL != 5*time.Minute {
		t.Errorf("ttlCfg = %+v, want all 5m", s.ttlCfg)
	}
	if s.retCfg.IdempotencyHours != 24 || s.retCfg.AuditMinFloorDays != 30 {
		t.Errorf("retCfg = %+v, want defaults", s.retCfg)
	}
}

func TestOpenReopenIsIdempotent(t *testing.T) {
	clk := domain.NewFakeClock(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	mono := domain.NewFakeMonotonicClock(0)
	dbPath := filepath.Join(t.TempDir(), "data", "store.db")
	ctx := context.Background()

	s, err := Open(ctx, dbPath, clk, mono, nil, domain.RetentionConfig{}, TTLConfig{}, nil)
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	seedTestFixture(t, s)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close (idempotent): %v", err)
	}

	s2, err := Open(ctx, dbPath, clk, mono, nil, domain.RetentionConfig{}, TTLConfig{}, nil)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = s2.Close() }()

	var watches, migrations int
	if err := s2.reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM watches`).Scan(&watches); err != nil {
		t.Fatalf("count watches: %v", err)
	}
	if err := s2.reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&migrations); err != nil {
		t.Fatalf("count migrations: %v", err)
	}
	if watches != 1 || migrations != 2 {
		t.Errorf("after reopen watches=%d migrations=%d, want 1/2 (0001+0002_gates, no re-apply)", watches, migrations)
	}
}

func TestOpenFileAndDirPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode bits do not apply on Windows (DACL is T6.1)")
	}
	s, _, _ := openTestStore(t)

	info, err := os.Stat(s.dbPath)
	if err != nil {
		t.Fatalf("stat db: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("db file mode = %04o, want 0600", perm)
	}
	dirInfo, err := os.Stat(filepath.Dir(s.dbPath))
	if err != nil {
		t.Fatalf("stat db dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Errorf("db dir mode = %04o, want 0700", perm)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if info, err := os.Stat(s.dbPath + suffix); err == nil {
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Errorf("%s mode = %04o, want 0600", suffix, perm)
			}
		}
	}
}

func TestOpenRejectsLooseParentDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode bits do not apply on Windows")
	}
	dir := filepath.Join(t.TempDir(), "shared")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// MkdirAll is umask-masked; force the loose mode.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	_, err := Open(context.Background(), filepath.Join(dir, "store.db"),
		domain.NewFakeClock(time.Now()), domain.NewFakeMonotonicClock(0), nil,
		domain.RetentionConfig{}, TTLConfig{}, nil)
	if err == nil || !strings.Contains(err.Error(), "0700") {
		t.Fatalf("Open in 0755 dir err = %v, want 0700 refusal", err)
	}
}

func TestOpenRejectsInvalidArgs(t *testing.T) {
	ctx := context.Background()
	clk := domain.NewFakeClock(time.Now())
	mono := domain.NewFakeMonotonicClock(0)
	goodPath := filepath.Join(t.TempDir(), "data", "store.db")

	cases := []struct {
		name string
		open func() (*Store, error)
	}{
		{"empty path", func() (*Store, error) {
			return Open(ctx, "", clk, mono, nil, domain.RetentionConfig{}, TTLConfig{}, nil)
		}},
		{"nil clock", func() (*Store, error) {
			return Open(ctx, goodPath, nil, mono, nil, domain.RetentionConfig{}, TTLConfig{}, nil)
		}},
		{"nil mono", func() (*Store, error) {
			return Open(ctx, goodPath, clk, nil, nil, domain.RetentionConfig{}, TTLConfig{}, nil)
		}},
		{"negative TTL", func() (*Store, error) {
			return Open(ctx, goodPath, clk, mono, nil, domain.RetentionConfig{},
				TTLConfig{ApprovalTTL: -time.Second}, nil)
		}},
		{"audit floor below 30", func() (*Store, error) {
			return Open(ctx, goodPath, clk, mono, nil,
				domain.RetentionConfig{AuditMinFloorDays: 10}, TTLConfig{}, nil)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := tc.open()
			if err == nil {
				_ = s.Close()
				t.Fatalf("Open succeeded, want error")
			}
		})
	}
}

// TestDualPoolPerConnectionPragmas is the T1.1 required test: every
// pooled connection — not just the first — must carry the DSN
// pragmas. It holds 4 reader connections and the writer connection
// open simultaneously so database/sql cannot recycle one connection
// four times and hide a missing pragma.
func TestDualPoolPerConnectionPragmas(t *testing.T) {
	s, _, _ := openTestStore(t)
	ctx := context.Background()

	pragmas := func(conn *sql.Conn) map[string]string {
		t.Helper()
		got := make(map[string]string)
		for _, name := range []string{"journal_mode", "foreign_keys", "busy_timeout", "synchronous", "query_only"} {
			var v string
			if err := conn.QueryRowContext(ctx, "PRAGMA "+name).Scan(&v); err != nil {
				t.Fatalf("PRAGMA %s: %v", name, err)
			}
			got[name] = v
		}
		return got
	}

	writerConn, err := s.writer.Conn(ctx)
	if err != nil {
		t.Fatalf("writer conn: %v", err)
	}
	defer func() { _ = writerConn.Close() }()
	wp := pragmas(writerConn)
	if wp["journal_mode"] != "wal" || wp["foreign_keys"] != "1" ||
		wp["busy_timeout"] != "5000" || wp["synchronous"] != "2" || wp["query_only"] != "0" {
		t.Errorf("writer pragmas = %v, want wal/1/5000/2(FULL)/0", wp)
	}

	var readers []*sql.Conn
	for i := 0; i < 4; i++ {
		conn, err := s.reader.Conn(ctx)
		if err != nil {
			t.Fatalf("reader conn %d: %v", i, err)
		}
		readers = append(readers, conn)
		defer func() { _ = conn.Close() }()
	}
	for i, conn := range readers {
		rp := pragmas(conn)
		if rp["journal_mode"] != "wal" || rp["foreign_keys"] != "1" ||
			rp["busy_timeout"] != "5000" || rp["query_only"] != "1" {
			t.Errorf("reader %d pragmas = %v, want wal/1/5000/query_only=1", i, rp)
		}
	}

	// query_only is enforced, not just reported: a write through the
	// reader pool must fail.
	if _, err := readers[0].ExecContext(ctx,
		`INSERT INTO watchdog_cursors (key, value_json, updated_at_ms) VALUES ('x', '{}', 0)`); err == nil {
		t.Errorf("write via reader pool succeeded, want query_only failure")
	}
}

func TestMigrationChecksumTamperFailsOpen(t *testing.T) {
	clk := domain.NewFakeClock(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	mono := domain.NewFakeMonotonicClock(0)
	dbPath := filepath.Join(t.TempDir(), "data", "store.db")
	ctx := context.Background()

	s, err := Open(ctx, dbPath, clk, mono, nil, domain.RetentionConfig{}, TTLConfig{}, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := s.writer.ExecContext(ctx,
		`UPDATE schema_migrations SET sha256 = 'tampered' WHERE version = 1`); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	_, err = Open(ctx, dbPath, clk, mono, nil, domain.RetentionConfig{}, TTLConfig{}, nil)
	if !errors.Is(err, ErrMigrationChecksum) {
		t.Fatalf("reopen after tamper err = %v, want ErrMigrationChecksum", err)
	}
}

func TestMigrationFromNewerBinaryFailsOpen(t *testing.T) {
	clk := domain.NewFakeClock(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	mono := domain.NewFakeMonotonicClock(0)
	dbPath := filepath.Join(t.TempDir(), "data", "store.db")
	ctx := context.Background()

	s, err := Open(ctx, dbPath, clk, mono, nil, domain.RetentionConfig{}, TTLConfig{}, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := s.writer.ExecContext(ctx,
		`INSERT INTO schema_migrations (version, sha256, applied_at_ms) VALUES (99, 'future', 0)`); err != nil {
		t.Fatalf("insert future migration: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	_, err = Open(ctx, dbPath, clk, mono, nil, domain.RetentionConfig{}, TTLConfig{}, nil)
	if !errors.Is(err, ErrMigrationChecksum) {
		t.Fatalf("reopen with future migration err = %v, want ErrMigrationChecksum", err)
	}
}

// TestCheckConstraints is the T1.1 required test: invalid enum and
// range values must fail at the SQL layer, not just in Go, so no
// future code path can persist a state the domain rejects.
func TestCheckConstraints(t *testing.T) {
	s, _, _ := openTestStore(t)
	seedTestFixture(t, s)
	ctx := context.Background()
	now := s.nowMS()

	cases := []struct {
		name  string
		query string
		args  []any
	}{
		{"executor bad status",
			`INSERT INTO executors (node_id, principal_id, accounts_json, providers_json, partition_quota_cap, status, registered_at_ms)
			 VALUES ('n2', 'p2', '[]', '[]', 0, 'bogus', ?)`, []any{now}},
		{"executor negative quota cap",
			`INSERT INTO executors (node_id, principal_id, accounts_json, providers_json, partition_quota_cap, status, registered_at_ms)
			 VALUES ('n2', 'p2', '[]', '[]', -1, 'active', ?)`, []any{now}},
		{"policy bad status",
			`INSERT INTO policies (version, hash, status, is_tightening, floor_lowered, body_json, applied_at_ms)
			 VALUES (2, 'h', 'bogus', 0, 0, '{}', ?)`, []any{now}},
		{"policy second active (partial unique)",
			`INSERT INTO policies (version, hash, status, is_tightening, floor_lowered, body_json, applied_at_ms)
			 VALUES (2, 'h', 'active', 0, 0, '{}', ?)`, []any{now}},
		{"watch bad mode",
			`INSERT INTO watches (watch_id, provider, account_id, target_key, enabled, lifecycle_state, mode, floor_at_ms, config_json, updated_at_ms)
			 VALUES ('w2', ?, ?, 'other', 1, 'watching', 'YOLO', 0, '{}', ?)`,
			[]any{fixtureProvider, fixtureAccountID, now}},
		{"watch bad lifecycle",
			`INSERT INTO watches (watch_id, provider, account_id, target_key, enabled, lifecycle_state, mode, floor_at_ms, config_json, updated_at_ms)
			 VALUES ('w2', ?, ?, 'other', 1, 'bogus', 'ASK', 0, '{}', ?)`,
			[]any{fixtureProvider, fixtureAccountID, now}},
		{"watch enabled not boolean",
			`INSERT INTO watches (watch_id, provider, account_id, target_key, enabled, lifecycle_state, mode, floor_at_ms, config_json, updated_at_ms)
			 VALUES ('w2', ?, ?, 'other', 2, 'watching', 'ASK', 0, '{}', ?)`,
			[]any{fixtureProvider, fixtureAccountID, now}},
		{"lease bad phase",
			`INSERT INTO leases (watch_id, lease_id, phase, updated_at_ms) VALUES (?, 'l2', 'bogus', ?)`,
			[]any{fixtureWatchID, now}},
		{"lease negative generation",
			`UPDATE leases SET generation = -1 WHERE watch_id = ?`, []any{fixtureWatchID}},
		{"observation bad verdict",
			`INSERT INTO observations (obs_id, watch_id, verdict, gate_kind, slots_json, held_slots_json, observed_at_ms, retain_until_ms)
			 VALUES ('o1', ?, 'bogus', 'none', '[]', '[]', ?, ?)`,
			[]any{fixtureWatchID, now, now}},
		{"run bad status",
			`INSERT INTO runs (run_id, watch_id, run_kind, executor_node_id, provider, account_id, lease_id,
			   lease_generation, policy_version, policy_hash, floor_at_ms, target_slot_id, target_starts_at_ms,
			   status, max_tier_reached, max_total_pause_ms, created_at_ms, updated_at_ms)
			 VALUES ('r1', ?, 'book', ?, ?, ?, ?, 0, 1, 'h', 0, 'slot', 0, 'bogus', 'deterministic', 1000, ?, ?)`,
			[]any{fixtureWatchID, fixtureNodeID, fixtureProvider, fixtureAccountID, fixtureLeaseID, now, now}},
		{"run zero max pause",
			`INSERT INTO runs (run_id, watch_id, run_kind, executor_node_id, provider, account_id, lease_id,
			   lease_generation, policy_version, policy_hash, floor_at_ms, target_slot_id, target_starts_at_ms,
			   status, max_tier_reached, max_total_pause_ms, created_at_ms, updated_at_ms)
			 VALUES ('r1', ?, 'book', ?, ?, ?, ?, 0, 1, 'h', 0, 'slot', 0, 'pending', 'deterministic', 0, ?, ?)`,
			[]any{fixtureWatchID, fixtureNodeID, fixtureProvider, fixtureAccountID, fixtureLeaseID, now, now}},
		{"outbox bad severity",
			`INSERT INTO outbox (outbox_id, dedupe_key, watch_id, kind, severity, payload_json, status,
			   next_retry_at_ms, created_at_ms, retain_payload_until_ms, retain_dedupe_until_ms)
			 VALUES ('ob1', 'dk1', ?, 'k', 'MEH', '{}', 'pending', ?, ?, ?, ?)`,
			[]any{fixtureWatchID, now, now, now, now}},
		{"budget non-positive reserve",
			`INSERT INTO budget_ledger (entry_id, scope, window_key, reserved_micros, status, expires_at_ms, created_at_ms, updated_at_ms, retain_until_ms)
			 VALUES ('b1', 's', 'w', 0, 'reserved', ?, ?, ?, ?)`, []any{now, now, now, now}},
		{"approval bad kind",
			`INSERT INTO approvals (approval_id, watch_id, account_id, kind, target_hash, preimage_json, status, requested_at_ms, expires_at_ms, retain_until_ms)
			 VALUES ('a1', ?, ?, 'bogus', 'h', '{}', 'pending', ?, ?, ?)`,
			[]any{fixtureWatchID, fixtureAccountID, now, now, now}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.writer.ExecContext(ctx, tc.query, tc.args...); err == nil {
				t.Fatalf("insert succeeded, want CHECK/unique failure")
			}
		})
	}
}

// TestForeignKeyConstraints proves foreign_keys=ON actually bites on
// the writer: orphan rows referencing nonexistent parents fail.
func TestForeignKeyConstraints(t *testing.T) {
	s, _, _ := openTestStore(t)
	seedTestFixture(t, s)
	ctx := context.Background()
	now := s.nowMS()

	cases := []struct {
		name  string
		query string
		args  []any
	}{
		{"ack for unknown executor",
			`INSERT INTO node_policy_acks (node_id, policy_version, policy_hash, acked_at_ms)
			 VALUES ('ghost', 1, 'h', ?)`, []any{now}},
		{"lease for unknown watch",
			`INSERT INTO leases (watch_id, lease_id, phase, updated_at_ms)
			 VALUES ('ghost-watch', 'l-ghost', 'idle', ?)`, []any{now}},
		{"observation for unknown watch",
			`INSERT INTO observations (obs_id, watch_id, verdict, gate_kind, slots_json, held_slots_json, observed_at_ms, retain_until_ms)
			 VALUES ('o-ghost', 'ghost-watch', 'sold_out', 'none', '[]', '[]', ?, ?)`, []any{now, now}},
		{"run for unknown policy version",
			`INSERT INTO runs (run_id, watch_id, run_kind, executor_node_id, provider, account_id, lease_id,
			   lease_generation, policy_version, policy_hash, floor_at_ms, target_slot_id, target_starts_at_ms,
			   status, max_tier_reached, max_total_pause_ms, created_at_ms, updated_at_ms)
			 VALUES ('r-ghost', ?, 'book', ?, ?, ?, ?, 0, 999, 'h', 0, 'slot', 0, 'pending', 'deterministic', 1000, ?, ?)`,
			[]any{fixtureWatchID, fixtureNodeID, fixtureProvider, fixtureAccountID, fixtureLeaseID, now, now}},
		{"delete watch with lease (permanent lease FK)",
			`DELETE FROM watches WHERE watch_id = ?`, []any{fixtureWatchID}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.writer.ExecContext(ctx, tc.query, tc.args...); err == nil {
				t.Fatalf("statement succeeded, want FK failure")
			}
		})
	}
}

// TestWatchesPartialUniqueIndex is the R6-1 schema guarantee:
// duplicate enabled target forbidden, but disabled historical rows
// coexist with a re-added enabled watch on the same target.
func TestWatchesPartialUniqueIndex(t *testing.T) {
	s, _, _ := openTestStore(t)
	seedTestFixture(t, s)
	ctx := context.Background()
	now := s.nowMS()

	insertWatch := func(id string, enabled int) error {
		_, err := s.writer.ExecContext(ctx,
			`INSERT INTO watches (watch_id, provider, account_id, target_key, enabled, lifecycle_state, mode, floor_at_ms, config_json, updated_at_ms)
			 VALUES (?, ?, ?, ?, ?, 'watching', 'ASK', 0, '{}', ?)`,
			id, fixtureProvider, fixtureAccountID, fixtureTargetKey, enabled, now)
		return err
	}

	// Fixture watch is enabled on the target: a second enabled watch
	// on the same (provider, account, target) must fail.
	if err := insertWatch("watch-dup-enabled", 1); err == nil {
		t.Fatalf("second enabled watch on same target succeeded, want partial-unique failure")
	}
	// A disabled historical row on the same target is fine.
	if err := insertWatch("watch-historical", 0); err != nil {
		t.Fatalf("disabled historical watch: %v", err)
	}
	// Remove-then-re-add: disable the fixture watch, then a new
	// enabled watch_id on the same target succeeds while both
	// disabled rows remain.
	if _, err := s.writer.ExecContext(ctx,
		`UPDATE watches SET enabled = 0 WHERE watch_id = ?`, fixtureWatchID); err != nil {
		t.Fatalf("disable fixture watch: %v", err)
	}
	if err := insertWatch("watch-readded", 1); err != nil {
		t.Fatalf("re-added enabled watch after disable: %v", err)
	}
	// And now the re-added one blocks another enabled duplicate.
	if err := insertWatch("watch-dup-2", 1); err == nil {
		t.Fatalf("enabled duplicate after re-add succeeded, want failure")
	}
}

// TestWriteTxCancelDoesNotWedgeWriter is the T1.1/N5 required test:
// cancelling ctx mid-transaction must not leave the size-1 writer
// pool holding an open transaction.
func TestWriteTxCancelDoesNotWedgeWriter(t *testing.T) {
	s, _, _ := openTestStore(t)
	ctx := context.Background()

	cancelCtx, cancel := context.WithCancel(ctx)
	err := s.writeTx(cancelCtx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(cancelCtx,
			`INSERT INTO watchdog_cursors (key, value_json, updated_at_ms) VALUES ('cancelled', '{}', 0)`); err != nil {
			return err
		}
		cancel()
		// Querying with the cancelled ctx fails inside the tx.
		_, err := tx.ExecContext(cancelCtx,
			`INSERT INTO watchdog_cursors (key, value_json, updated_at_ms) VALUES ('cancelled-2', '{}', 0)`)
		return err
	})
	if err == nil {
		t.Fatalf("cancelled writeTx succeeded, want error")
	}

	// The very next write must succeed promptly (no wedged conn, no
	// busy_timeout stall), and the cancelled tx must have rolled back.
	done := make(chan error, 1)
	go func() {
		done <- s.writeTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				`INSERT INTO watchdog_cursors (key, value_json, updated_at_ms) VALUES ('after', '{}', 0)`)
			return err
		})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("write after cancel: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("write after cancel wedged >10s")
	}

	var count int
	if err := s.reader.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM watchdog_cursors WHERE key LIKE 'cancelled%'`).Scan(&count); err != nil {
		t.Fatalf("count cancelled rows: %v", err)
	}
	if count != 0 {
		t.Errorf("cancelled tx left %d rows, want rollback", count)
	}
}

func TestWriteTxRollbackOnError(t *testing.T) {
	s, _, _ := openTestStore(t)
	ctx := context.Background()
	sentinel := errors.New("boom")
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO watchdog_cursors (key, value_json, updated_at_ms) VALUES ('rolled-back', '{}', 0)`); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("writeTx err = %v, want sentinel", err)
	}
	var count int
	if err := s.reader.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM watchdog_cursors WHERE key = 'rolled-back'`).Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 0 {
		t.Errorf("rolled-back tx left %d rows", count)
	}
}

// TestConcurrentReadersAndWriters exercises WAL dual-pool contention:
// readers never block behind the single writer and vice versa.
func TestConcurrentReadersAndWriters(t *testing.T) {
	s, _, _ := openTestStore(t)
	seedTestFixture(t, s)
	ctx := context.Background()

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				key := fmt.Sprintf("writer-%d-%d", w, i)
				err := s.writeTx(ctx, func(tx *sql.Tx) error {
					_, err := tx.ExecContext(ctx,
						`INSERT INTO watchdog_cursors (key, value_json, updated_at_ms) VALUES (?, '{}', 0)`, key)
					return err
				})
				if err != nil {
					errs <- err
					return
				}
			}
		}(w)
	}
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				var n int
				if err := s.reader.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM watches`).Scan(&n); err != nil {
					errs <- err
					return
				}
				if n != 1 {
					errs <- fmt.Errorf("reader saw %d watches, want 1", n)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent access: %v", err)
	}
}

type idemTestResponse struct {
	Value string `json:"value"`
}

func TestWriteTxIdempotentReplayAndConflict(t *testing.T) {
	s, _, _ := openTestStore(t)
	ctx := context.Background()
	idem := &IdemMeta{
		PrincipalID: fixtureNodeID,
		Endpoint:    "POST /v1/test",
		Key:         "key-1",
		RequestHash: "hash-1",
		Cacheable:   true,
	}
	mutateCalls := 0
	mutate := func(tx *sql.Tx) (int, idemTestResponse, error) {
		mutateCalls++
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO watchdog_cursors (key, value_json, updated_at_ms) VALUES ('idem', '{}', 0)`); err != nil {
			return 0, idemTestResponse{}, err
		}
		return 201, idemTestResponse{Value: "created"}, nil
	}

	val, replay, err := writeTxIdempotent(s, ctx, idem, nil, mutate)
	if err != nil {
		t.Fatalf("first call: %v", err)
	}
	if replay.Replayed || replay.ResponseCode != 201 || val.Value != "created" {
		t.Fatalf("first call = (%+v, %+v), want fresh 201 created", val, replay)
	}

	// Replay: mutate must NOT run again (its INSERT would also
	// conflict), and the stored response comes back verbatim.
	val, replay, err = writeTxIdempotent(s, ctx, idem, nil, mutate)
	if err != nil {
		t.Fatalf("replay call: %v", err)
	}
	if !replay.Replayed || replay.ResponseCode != 201 || val.Value != "created" {
		t.Fatalf("replay = (%+v, %+v), want replayed 201 created", val, replay)
	}
	if mutateCalls != 1 {
		t.Errorf("mutate ran %d times, want 1", mutateCalls)
	}
	if string(replay.ResponseJSON) != `{"value":"created"}` {
		t.Errorf("replay JSON = %s", replay.ResponseJSON)
	}

	// Same key, different request hash: 409 conflict, mutate not run.
	conflicting := *idem
	conflicting.RequestHash = "hash-2"
	_, _, err = writeTxIdempotent(s, ctx, &conflicting, nil, mutate)
	if !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("conflict err = %v, want ErrIdempotencyConflict", err)
	}
	if mutateCalls != 1 {
		t.Errorf("mutate ran %d times after conflict, want 1", mutateCalls)
	}

	// Expiry is now + IdempotencyHours (24h default).
	var created, expires int64
	if err := s.reader.QueryRowContext(ctx,
		`SELECT created_at_ms, expires_at_ms FROM idempotency_keys`).Scan(&created, &expires); err != nil {
		t.Fatalf("read idempotency row: %v", err)
	}
	if want := created + int64(24*time.Hour/time.Millisecond); expires != want {
		t.Errorf("expires_at_ms = %d, want %d", expires, want)
	}
}

func TestWriteTxIdempotentAuthzRunsBeforeReplay(t *testing.T) {
	s, _, _ := openTestStore(t)
	ctx := context.Background()
	idem := &IdemMeta{
		PrincipalID: fixtureNodeID, Endpoint: "POST /v1/test",
		Key: "key-authz", RequestHash: "hash", Cacheable: true,
	}
	mutate := func(tx *sql.Tx) (int, idemTestResponse, error) {
		return 200, idemTestResponse{Value: "ok"}, nil
	}
	if _, _, err := writeTxIdempotent(s, ctx, idem, nil, mutate); err != nil {
		t.Fatalf("first call: %v", err)
	}
	// A revoked executor must get the authz failure even though a
	// cached success exists (R4-6).
	revoked := errors.New("403 revoked")
	_, replay, err := writeTxIdempotent(s, ctx, idem,
		func(tx *sql.Tx) error { return revoked }, mutate)
	if !errors.Is(err, revoked) {
		t.Fatalf("replay with failing authz err = %v, want revoked", err)
	}
	if replay.Replayed {
		t.Errorf("replay served despite authz failure")
	}
}

func TestWriteTxIdempotentNonCacheableNeverInserts(t *testing.T) {
	s, _, _ := openTestStore(t)
	ctx := context.Background()
	idem := &IdemMeta{
		PrincipalID: fixtureNodeID, Endpoint: "POST /v1/leases/claim",
		Key: "key-lease", RequestHash: "hash", Cacheable: false,
	}
	calls := 0
	mutate := func(tx *sql.Tx) (int, idemTestResponse, error) {
		calls++
		return 200, idemTestResponse{Value: fmt.Sprint(calls)}, nil
	}
	for i := 1; i <= 2; i++ {
		val, replay, err := writeTxIdempotent(s, ctx, idem, nil, mutate)
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if replay.Replayed || val.Value != fmt.Sprint(i) {
			t.Fatalf("call %d = (%+v, %+v), want fresh execution", i, val, replay)
		}
	}
	var count int
	if err := s.reader.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM idempotency_keys`).Scan(&count); err != nil {
		t.Fatalf("count idempotency_keys: %v", err)
	}
	if count != 0 {
		t.Errorf("non-cacheable call inserted %d idempotency rows, want 0", count)
	}

	// Cacheable with missing fields fails closed before mutate.
	_, _, err := writeTxIdempotent(s, ctx,
		&IdemMeta{Cacheable: true, PrincipalID: "p"}, nil, mutate)
	if err == nil {
		t.Fatalf("incomplete cacheable IdemMeta succeeded, want error")
	}
}

func TestBackupInto(t *testing.T) {
	s, _, _ := openTestStore(t)
	seedTestFixture(t, s)
	ctx := context.Background()

	dest := filepath.Join(t.TempDir(), "backup", "store-backup.db")
	if err := s.BackupInto(ctx, dest); err != nil {
		t.Fatalf("BackupInto: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(dest)
		if err != nil {
			t.Fatalf("stat backup: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("backup mode = %04o, want 0600", perm)
		}
	}

	// The backup is a readable store in its own right, fixture and
	// all, and contains no tsnet state (it is a pure SQLite copy).
	clk := domain.NewFakeClock(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	// Open requires a 0700 parent; BackupInto created it.
	restored, err := Open(ctx, dest, clk, domain.NewFakeMonotonicClock(0), nil,
		domain.RetentionConfig{}, TTLConfig{}, nil)
	if err != nil {
		t.Fatalf("Open backup: %v", err)
	}
	defer func() { _ = restored.Close() }()
	var watchID string
	if err := restored.reader.QueryRowContext(ctx,
		`SELECT watch_id FROM watches`).Scan(&watchID); err != nil {
		t.Fatalf("read backup watch: %v", err)
	}
	if watchID != fixtureWatchID {
		t.Errorf("backup watch = %s, want %s", watchID, fixtureWatchID)
	}

	// Refuses to overwrite, and refuses the live DB as destination.
	if err := s.BackupInto(ctx, dest); err == nil {
		t.Errorf("BackupInto over existing file succeeded, want error")
	}
	if err := s.BackupInto(ctx, s.dbPath); err == nil {
		t.Errorf("BackupInto onto live db succeeded, want error")
	}
	if err := s.BackupInto(ctx, ""); err == nil {
		t.Errorf("BackupInto with empty dest succeeded, want error")
	}
}

func TestSeedTestFixtureShape(t *testing.T) {
	s, _, _ := openTestStore(t)
	seedTestFixture(t, s)
	ctx := context.Background()

	var status, phase string
	var generation, sagaGen int64
	var holder sql.NullString
	err := s.reader.QueryRowContext(ctx,
		`SELECT e.status, l.phase, l.generation, l.saga_completed_gen, l.holder_node_id
		   FROM executors e, leases l
		  WHERE e.node_id = ? AND l.watch_id = ?`,
		fixtureNodeID, fixtureWatchID,
	).Scan(&status, &phase, &generation, &sagaGen, &holder)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if status != "active" || phase != "idle" || generation != 0 || sagaGen != -1 || holder.Valid {
		t.Errorf("fixture = status %s phase %s gen %d sagaGen %d holder %v, want active/idle/0/-1/NULL",
			status, phase, generation, sagaGen, holder)
	}

	// Ack hash matches the active policy hash and the spec's
	// CanonicalHash.
	spec := fixturePolicySpec()
	wantHash, err := spec.CanonicalHash()
	if err != nil {
		t.Fatalf("CanonicalHash: %v", err)
	}
	var policyHash, ackHash string
	if err := s.reader.QueryRowContext(ctx,
		`SELECT p.hash, a.policy_hash FROM policies p, node_policy_acks a
		  WHERE p.version = ? AND a.node_id = ?`,
		fixturePolicyVer, fixtureNodeID).Scan(&policyHash, &ackHash); err != nil {
		t.Fatalf("read hashes: %v", err)
	}
	if policyHash != wantHash || ackHash != wantHash {
		t.Errorf("policy hash %s ack hash %s, want %s", policyHash, ackHash, wantHash)
	}
}
