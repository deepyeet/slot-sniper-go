package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
)

// Fixture identities seeded by seedTestFixture. T1.2 lease tests (and
// later store tests) reference these instead of re-deriving rows, so
// they run before T1.3a1's ApplyPolicy/sync exists (R5-9).
const (
	fixtureNodeID      = "node-fixture-1"
	fixturePrincipalID = "exec-fixture-1"
	fixtureProvider    = "weversejp"
	fixtureAccountID   = "acct-fixture-1"
	fixtureWatchID     = "watch-fixture-1"
	fixtureTargetKey   = "event-fixture-1"
	fixtureLeaseID     = "lease-fixture-1"
	fixturePolicyVer   = 1
)

// fixtureFloorAt is the seeded watch's floor; slots at or before it
// must never book (strict >).
var fixtureFloorAt = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

// fixturePolicySpec returns a valid, defaulted policy body containing
// exactly the fixture executor and watch. Its CanonicalHash is what
// seedTestFixture stores in policies.hash and node_policy_acks, so
// ack/hash comparisons in later tests exercise the real hash.
func fixturePolicySpec() domain.PolicySpec {
	spec := domain.PolicySpec{
		DefaultMode: domain.PolicyModeAsk,
		Terms: map[string]domain.TermsRecord{
			fixtureProvider: {
				Posture:    domain.TermsClear,
				ReviewedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			},
		},
		Budgets: map[string]domain.BudgetPolicy{
			"default": {WindowKind: domain.WindowKindUTCDay, CapMicros: 1_000_000},
		},
		Executors: map[string]domain.ExecutorPolicy{
			fixtureNodeID: {
				PrincipalID:       fixturePrincipalID,
				NodeID:            fixtureNodeID,
				Accounts:          []string{fixtureAccountID},
				Providers:         []string{fixtureProvider},
				EnableTakeover:    true,
				PartitionQuotaCap: 1,
			},
		},
		Watches: []domain.WatchSpec{fixtureWatchSpec()},
	}
	domain.ApplyPolicyDefaults(&spec)
	return spec
}

func fixtureWatchSpec() domain.WatchSpec {
	return domain.WatchSpec{
		WatchID:          fixtureWatchID,
		Provider:         fixtureProvider,
		AccountID:        fixtureAccountID,
		TargetKey:        fixtureTargetKey,
		Enabled:          true,
		Mode:             domain.PolicyModeAsk,
		FloorAt:          fixtureFloorAt,
		RequiresTakeover: true,
	}
}

// openTestStore opens a Store on a fresh database under t.TempDir
// with a fake wall clock (2026-12-20T00:00:00Z), a fake monotonic
// clock, and real metrics. The store is closed via t.Cleanup.
func openTestStore(t *testing.T) (*Store, *domain.FakeClock, *domain.FakeMonotonicClock) {
	t.Helper()
	clk := domain.NewFakeClock(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	mono := domain.NewFakeMonotonicClock(0)
	dbPath := filepath.Join(t.TempDir(), "data", "store.db")
	s, err := Open(context.Background(), dbPath, clk, mono, nil,
		domain.RetentionConfig{}, TTLConfig{}, obs.NewMetrics([]string{fixtureProvider}))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return s, clk, mono
}

// seedTestFixture inserts, in one write tx, the minimal valid
// coordinator state later store tests build on (R5-9): one active
// policy (version 1, real CanonicalHash of fixturePolicySpec), one
// active executor, its policy ack, one enabled watching watch, and
// the watch's permanent idle lease row (generation 0). It mirrors
// what T1.3a1's ApplyPolicy + syncActivePolicyToTablesTx will
// produce, without depending on that code existing yet.
func seedTestFixture(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	spec := fixturePolicySpec()
	if err := spec.Validate(); err != nil {
		t.Fatalf("fixture policy invalid: %v", err)
	}
	hash, err := spec.CanonicalHash()
	if err != nil {
		t.Fatalf("fixture CanonicalHash: %v", err)
	}
	bodyJSON, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("marshal fixture policy: %v", err)
	}
	watchJSON, err := json.Marshal(spec.Watches[0])
	if err != nil {
		t.Fatalf("marshal fixture watch: %v", err)
	}
	accountsJSON, _ := json.Marshal([]string{fixtureAccountID})
	providersJSON, _ := json.Marshal([]string{fixtureProvider})
	now := s.nowMS()

	err = s.writeTx(ctx, func(tx *sql.Tx) error {
		stmts := []struct {
			query string
			args  []any
		}{
			{`INSERT INTO policies
			   (version, hash, status, is_tightening, floor_lowered, tightening_rev, body_json, applied_at_ms, activated_at_ms)
			 VALUES (?, ?, 'active', 0, 0, 0, ?, ?, ?)`,
				[]any{fixturePolicyVer, hash, string(bodyJSON), now, now}},
			{`INSERT INTO executors
			   (node_id, principal_id, accounts_json, providers_json, enable_takeover, partition_quota_cap, status, registered_at_ms)
			 VALUES (?, ?, ?, ?, 1, 1, 'active', ?)`,
				[]any{fixtureNodeID, fixturePrincipalID, string(accountsJSON), string(providersJSON), now}},
			{`INSERT INTO node_policy_acks (node_id, policy_version, policy_hash, acked_at_ms)
			 VALUES (?, ?, ?, ?)`,
				[]any{fixtureNodeID, fixturePolicyVer, hash, now}},
			{`INSERT INTO watches
			   (watch_id, provider, account_id, target_key, enabled, lifecycle_state, mode, floor_at_ms,
			    allow_change_risk, alert_only, requires_takeover, config_json, updated_at_ms)
			 VALUES (?, ?, ?, ?, 1, 'watching', 'ASK', ?, 0, 0, 1, ?, ?)`,
				[]any{fixtureWatchID, fixtureProvider, fixtureAccountID, fixtureTargetKey,
					domain.UnixMilliUTC(fixtureFloorAt), string(watchJSON), now}},
			{`INSERT INTO leases
			   (watch_id, lease_id, holder_node_id, generation, saga_completed_gen, phase, updated_at_ms)
			 VALUES (?, ?, NULL, 0, -1, 'idle', ?)`,
				[]any{fixtureWatchID, fixtureLeaseID, now}},
		}
		for _, stmt := range stmts {
			if _, err := tx.ExecContext(ctx, stmt.query, stmt.args...); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seedTestFixture: %v", err)
	}
}
