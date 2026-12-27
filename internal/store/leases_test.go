package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/state"
)

type fakeSync struct {
	ok  bool
	err error
}

func (f fakeSync) IsSynchronized() (bool, error) { return f.ok, f.err }

// openLeaseStore is openTestStore + synchronized clock + fixture.
// openTestStore passes a nil checker, which T1.2 fails closed on;
// lease tests opt into sync explicitly.
func openLeaseStore(t *testing.T) (*Store, *domain.FakeClock, *domain.FakeMonotonicClock) {
	t.Helper()
	s, clk, mono := openTestStore(t)
	s.clockSync = fakeSync{ok: true}
	seedTestFixture(t, s)
	return s, clk, mono
}

func execSQL(t *testing.T, s *Store, query string, args ...any) {
	t.Helper()
	err := s.writeTx(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(context.Background(), query, args...)
		return err
	})
	if err != nil {
		t.Fatalf("execSQL %q: %v", query, err)
	}
}

func queryInt(t *testing.T, s *Store, query string, args ...any) int64 {
	t.Helper()
	var v int64
	if err := s.reader.QueryRowContext(context.Background(), query, args...).Scan(&v); err != nil {
		t.Fatalf("queryInt %q: %v", query, err)
	}
	return v
}

func queryString(t *testing.T, s *Store, query string, args ...any) string {
	t.Helper()
	var v sql.NullString
	if err := s.reader.QueryRowContext(context.Background(), query, args...).Scan(&v); err != nil {
		t.Fatalf("queryString %q: %v", query, err)
	}
	return v.String
}

// setPolicy rewrites the active policy body (and ack hash, and the
// fixture watch row) the way T1.3a1 activation sync will, so tests
// can stage tightening/quota/change-risk states before T1.3a1 lands.
func setPolicy(t *testing.T, s *Store, tighteningRev int64, mutate func(*domain.PolicySpec)) {
	t.Helper()
	spec := fixturePolicySpec()
	if mutate != nil {
		mutate(&spec)
	}
	domain.ApplyPolicyDefaults(&spec)
	if err := spec.Validate(); err != nil {
		t.Fatalf("setPolicy validate: %v", err)
	}
	hash, err := spec.CanonicalHash()
	if err != nil {
		t.Fatalf("setPolicy hash: %v", err)
	}
	body, _ := json.Marshal(spec)
	// A policy change is a NEW version row (old version superseded),
	// so runs minted under the old version keep its tightening_rev.
	now := s.nowMS()
	newVersion := queryInt(t, s, `SELECT COALESCE(MAX(version),0)+1 FROM policies`)
	execSQL(t, s, `UPDATE policies SET status = 'superseded' WHERE status = 'active'`)
	execSQL(t, s, `INSERT INTO policies
		(version, hash, status, is_tightening, floor_lowered, tightening_rev, body_json, applied_at_ms, activated_at_ms)
		VALUES (?, ?, 'active', 0, 0, ?, ?, ?, ?)`,
		newVersion, hash, tighteningRev, string(body), now, now)
	execSQL(t, s, `UPDATE node_policy_acks SET policy_version = ?, policy_hash = ? WHERE node_id = ?`,
		newVersion, hash, fixtureNodeID)
	for _, w := range spec.Watches {
		if w.WatchID != fixtureWatchID {
			continue
		}
		watchJSON, _ := json.Marshal(w)
		execSQL(t, s, `UPDATE watches SET enabled = ?, mode = ?, floor_at_ms = ?,
			allow_change_risk = ?, alert_only = ?, requires_takeover = ?, config_json = ?
			WHERE watch_id = ?`,
			boolInt(w.Enabled), string(w.Mode), domain.UnixMilliUTC(w.FloorAt),
			boolInt(w.AllowChangeRisk), boolInt(w.AlertOnly), boolInt(w.RequiresTakeover),
			string(watchJSON), fixtureWatchID)
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func slot(id string, starts time.Time) domain.Slot {
	return domain.Slot{
		SlotID: id, EventKey: fixtureTargetKey, StartsAt: starts,
		Capacity: 1, Reservable: true, RawHash: "raw-" + id,
	}
}

func targetSlot() domain.Slot { return slot("slot-target", fixtureFloorAt.Add(24*time.Hour)) }

func insertObs(t *testing.T, s *Store, obsID, watchID string, observedAt time.Time, slots, held []domain.Slot) {
	t.Helper()
	slotsJSON, _ := json.Marshal(slots)
	heldJSON, _ := json.Marshal(held)
	now := s.nowMS()
	execSQL(t, s, `INSERT INTO observations
		(obs_id, watch_id, verdict, gate_kind, slots_json, held_slots_json, observed_at_ms, retain_until_ms)
		VALUES (?, ?, 'open_reservable', 'none', ?, ?, ?, ?)`,
		obsID, watchID, string(slotsJSON), string(heldJSON),
		domain.UnixMilliUTC(observedAt), now+int64(14*24*time.Hour/time.Millisecond))
}

func insertRun(t *testing.T, s *Store, runID, watchID, status string) {
	t.Helper()
	now := s.nowMS()
	execSQL(t, s, `INSERT INTO runs
		(run_id, watch_id, run_kind, executor_node_id, provider, account_id, lease_id,
		 lease_generation, policy_version, policy_hash, floor_at_ms, target_slot_id,
		 target_starts_at_ms, status, max_tier_reached, max_total_pause_ms,
		 created_at_ms, updated_at_ms)
		VALUES (?, ?, 'book', ?, ?, ?, 'lease-x', 1, 1, 'hash-x', ?, 'slot-target', ?, ?,
		        'deterministic', 600000, ?, ?)`,
		runID, watchID, fixtureNodeID, fixtureProvider, fixtureAccountID,
		domain.UnixMilliUTC(fixtureFloorAt), domain.UnixMilliUTC(fixtureFloorAt.Add(24*time.Hour)),
		status, now, now)
}

func claimPoll(t *testing.T, s *Store, token string, ttl time.Duration) state.LeaseGrant {
	t.Helper()
	grant, err := s.ClaimPollLease(context.Background(), fixtureNodeID, fixtureWatchID, token, ttl)
	if err != nil {
		t.Fatalf("ClaimPollLease: %v", err)
	}
	return grant
}

// promoteBook claims (if grant is zero), records a fresh observation
// with the target slot, and promotes a book saga.
func promoteBook(t *testing.T, s *Store, clk *domain.FakeClock, grant state.LeaseGrant) (state.LeaseGrant, state.RunRecord) {
	t.Helper()
	if grant.LeaseID == "" {
		grant = claimPoll(t, s, "tok-claim", 2*time.Minute)
	}
	insertObs(t, s, "obs-1", fixtureWatchID, clk.Now(), []domain.Slot{targetSlot()}, nil)
	saga, run, err := s.PromoteToSaga(context.Background(), fixtureNodeID, "tok-promote",
		state.PromoteToSagaReq{
			WatchID: fixtureWatchID, LeaseID: grant.LeaseID, LeaseGen: grant.Generation,
			RunKind: domain.RunKindBook, ObsID: "obs-1", TargetSlotID: "slot-target",
		}, 2*time.Minute)
	if err != nil {
		t.Fatalf("PromoteToSaga book: %v", err)
	}
	return saga, run
}

func TestClockForwardJumpBlocksPrematureTakeover(t *testing.T) {
	s, clk, mono := openLeaseStore(t)
	claimPoll(t, s, "tok-1", 30*time.Second)

	// Wall jumps +1h (NTP step) but only 1s of real time passes.
	clk.Advance(time.Hour)
	mono.Advance(time.Second)

	if _, err := s.ClaimPollLease(context.Background(), fixtureNodeID, fixtureWatchID, "tok-2", 30*time.Second); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("takeover after forward jump: err = %v, want ErrLeaseHeld", err)
	}
	orphaned, err := s.SweepExpiredLeases(context.Background())
	if err != nil || len(orphaned) != 0 {
		t.Fatalf("sweep after forward jump: orphaned=%v err=%v", orphaned, err)
	}
	if phase := queryString(t, s, `SELECT phase FROM leases WHERE watch_id = ?`, fixtureWatchID); phase != "polling" {
		t.Fatalf("phase after sweep = %s, want polling", phase)
	}
	// Once monotonic TTL truly elapses, takeover proceeds.
	mono.Advance(30 * time.Second)
	grant, err := s.ClaimPollLease(context.Background(), fixtureNodeID, fixtureWatchID, "tok-2", 30*time.Second)
	if err != nil {
		t.Fatalf("takeover after mono TTL: %v", err)
	}
	if grant.Generation != 2 {
		t.Fatalf("generation = %d, want 2", grant.Generation)
	}
}

func TestClockBackwardJumpSafe(t *testing.T) {
	s, clk, mono := openLeaseStore(t)
	grant := claimPoll(t, s, "tok-1", 30*time.Second)

	// Wall jumps back 1h; monotonic TTL fully elapses. The lease is
	// still wall-unexpired, so no sweep/takeover — the holder's own
	// monotonic fence already stopped it, and nobody else may start
	// until wall expiry also passes. Safe, merely conservative.
	clk.Advance(-time.Hour)
	mono.Advance(time.Minute)
	if _, err := s.ClaimPollLease(context.Background(), fixtureNodeID, fixtureWatchID, "tok-2", 30*time.Second); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("takeover after backward jump: err = %v, want ErrLeaseHeld", err)
	}
	orphaned, err := s.SweepExpiredLeases(context.Background())
	if err != nil || len(orphaned) != 0 {
		t.Fatalf("sweep after backward jump: orphaned=%v err=%v", orphaned, err)
	}
	// Renew still works under the holder's fencing token.
	if _, err := s.RenewLease(context.Background(), fixtureNodeID, grant.LeaseID, grant.Generation, 30*time.Second); err != nil {
		t.Fatalf("renew after backward jump: %v", err)
	}
}

func TestRestartGraceFullTTL(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "data", "store.db")
	clk := domain.NewFakeClock(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	mono := domain.NewFakeMonotonicClock(0)
	open := func() *Store {
		s, err := Open(context.Background(), dbPath, clk, mono, fakeSync{ok: true},
			domain.RetentionConfig{}, TTLConfig{}, obs.NewMetrics([]string{fixtureProvider}))
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		return s
	}
	s := open()
	seedTestFixture(t, s)
	grant, err := s.ClaimPollLease(context.Background(), fixtureNodeID, fixtureWatchID, "tok-1", time.Minute)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	insertObs(t, s, "obs-1", fixtureWatchID, clk.Now(), []domain.Slot{targetSlot()}, nil)
	_, run, err := s.PromoteToSaga(context.Background(), fixtureNodeID, "tok-promote",
		state.PromoteToSagaReq{
			WatchID: fixtureWatchID, LeaseID: grant.LeaseID, LeaseGen: grant.Generation,
			RunKind: domain.RunKindBook, ObsID: "obs-1", TargetSlotID: "slot-target",
		}, time.Minute)
	if err != nil {
		t.Fatalf("promote: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Restart: wall clock is already past expiry (Pi was off / NTP
	// stepped), monotonic clock is a fresh process clock. The saga
	// must get a full TTL of grace from process start.
	clk.Advance(2 * time.Hour)
	mono2 := domain.NewFakeMonotonicClock(100 * time.Second)
	s2, err := Open(context.Background(), dbPath, clk, mono2, fakeSync{ok: true},
		domain.RetentionConfig{}, TTLConfig{}, obs.NewMetrics([]string{fixtureProvider}))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = s2.Close() }()
	orphaned, err := s2.SweepExpiredLeases(context.Background())
	if err != nil || len(orphaned) != 0 {
		t.Fatalf("sweep inside restart grace: orphaned=%v err=%v", orphaned, err)
	}
	mono2.Advance(59 * time.Second)
	if orphaned, _ := s2.SweepExpiredLeases(context.Background()); len(orphaned) != 0 {
		t.Fatalf("sweep at grace-1s orphaned %v", orphaned)
	}
	mono2.Advance(time.Second)
	orphaned, err = s2.SweepExpiredLeases(context.Background())
	if err != nil || len(orphaned) != 1 || orphaned[0] != run.RunID {
		t.Fatalf("sweep after grace: orphaned=%v err=%v, want [%s]", orphaned, err, run.RunID)
	}
	if status := queryString(t, s2, `SELECT status FROM runs WHERE run_id = ?`, run.RunID); status != "orphaned" {
		t.Fatalf("run status = %s, want orphaned", status)
	}
	if n := queryInt(t, s2, `SELECT COUNT(*) FROM outbox WHERE dedupe_key = ?`, "orphan:"+run.RunID); n != 1 {
		t.Fatalf("orphan outbox rows = %d, want 1", n)
	}
}

// B3: anchors are bound to (lease_id, generation). A stale clear
// must not delete the current holder's anchor, an older-generation
// record must not make a newer DB lease look expired, and a
// newer-generation record (rolled-back grant attempt) delays
// takeover by at most one TTL from the attempt.
func TestAnchorIdentityGuardsDualClockExpiry(t *testing.T) {
	s, clk, mono := openLeaseStore(t)
	grant := claimPoll(t, s, "tok-1", 30*time.Second)
	lease := leaseRow{
		WatchID: fixtureWatchID, LeaseID: grant.LeaseID,
		Generation: grant.Generation, Phase: domain.LeasePolling,
		LeaseTTLMS: 30_000, ExpiresAtMS: s.nowMS() + 30_000,
	}
	wallPastExpiry := lease.ExpiresAtMS + 1

	// Forward wall jump, 1s monotonic: not expired.
	clk.Advance(time.Hour)
	mono.Advance(time.Second)
	if s.dualClockExpired(lease, wallPastExpiry) {
		t.Fatalf("expired 1s after grant under forward wall jump")
	}
	// Stale clears (wrong lease, wrong generation) are no-ops:
	// the anchor survives, so still not expired.
	s.clearAnchor(fixtureWatchID, "lease-stale", grant.Generation)
	s.clearAnchor(fixtureWatchID, grant.LeaseID, grant.Generation+1)
	if s.dualClockExpired(lease, wallPastExpiry) {
		t.Fatalf("stale clearAnchor deleted the current anchor")
	}
	// Once monotonic TTL from the grant elapses, expired.
	mono.Advance(30 * time.Second)
	if !s.dualClockExpired(lease, wallPastExpiry) {
		t.Fatalf("not expired after monotonic TTL from grant")
	}

	setAnchor := func(a leaseAnchor) {
		anchors := s.anchors()
		anchors.mu.Lock()
		anchors.byWatch[fixtureWatchID] = a
		anchors.mu.Unlock()
	}
	// Older-generation record with an ancient mono instant: the DB
	// lease is newer than the visible anchor, so expiry is
	// unprovable — conservative false, never premature takeover.
	setAnchor(leaseAnchor{leaseID: "lease-old", generation: grant.Generation - 1, mono: 0})
	if s.dualClockExpired(lease, wallPastExpiry) {
		t.Fatalf("older-generation anchor made lease look expired")
	}
	// Newer-generation record (grant attempt that anchored in-tx
	// then rolled back): judged from the attempt instant, so the
	// delay is bounded by one TTL, not forever.
	setAnchor(leaseAnchor{leaseID: "lease-next", generation: grant.Generation + 1, mono: mono.NowMono()})
	if s.dualClockExpired(lease, wallPastExpiry) {
		t.Fatalf("expired immediately after rolled-back grant attempt")
	}
	mono.Advance(30 * time.Second)
	if !s.dualClockExpired(lease, wallPastExpiry) {
		t.Fatalf("rolled-back anchor delayed takeover beyond one TTL")
	}
	// Matching clear removes the record; with no record the
	// process-start grace applies (long elapsed here).
	s.clearAnchor(fixtureWatchID, "lease-next", grant.Generation+1)
	if !s.dualClockExpired(lease, wallPastExpiry) {
		t.Fatalf("no-anchor lease past process-start grace not expired")
	}
}

func TestUnsyncedNTPBlocksClaim(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	s.clockSync = fakeSync{ok: false}
	ctx := context.Background()
	if _, err := s.ClaimPollLease(ctx, fixtureNodeID, fixtureWatchID, "tok", time.Minute); !errors.Is(err, ErrClockUnsynced) {
		t.Fatalf("claim unsynced: %v", err)
	}
	if _, err := s.ClaimResumeLease(ctx, fixtureNodeID, fixtureWatchID, "run-x", "tok", time.Minute); !errors.Is(err, ErrClockUnsynced) {
		t.Fatalf("resume unsynced: %v", err)
	}
	if _, err := s.SweepExpiredLeases(ctx); !errors.Is(err, ErrClockUnsynced) {
		t.Fatalf("sweep unsynced: %v", err)
	}
	// Nil checker also fails closed.
	s.clockSync = nil
	if _, err := s.ClaimPollLease(ctx, fixtureNodeID, fixtureWatchID, "tok", time.Minute); !errors.Is(err, ErrClockUnsynced) {
		t.Fatalf("claim nil checker: %v", err)
	}
	// Force-release bypasses clock sync (owner cleanup always works).
	if _, err := s.ForceReleaseLease(ctx, "owner-1", fixtureWatchID, nil); err != nil {
		t.Fatalf("force release unsynced: %v", err)
	}
	_ = clk
}

func TestLeaseClaimRetryReturnsRemainingTTLNotFullTTL(t *testing.T) {
	s, clk, mono := openLeaseStore(t)
	first := claimPoll(t, s, "tok-1", 30*time.Second)
	if first.LeaseTTL != 30*time.Second {
		t.Fatalf("first TTL = %s, want 30s", first.LeaseTTL)
	}
	clk.Advance(10 * time.Second)
	mono.Advance(10 * time.Second)
	retry, err := s.ClaimPollLease(context.Background(), fixtureNodeID, fixtureWatchID, "tok-1", 30*time.Second)
	if err != nil {
		t.Fatalf("retry claim: %v", err)
	}
	if retry.LeaseID != first.LeaseID || retry.Generation != first.Generation {
		t.Fatalf("retry grant = %+v, want same lease/gen as %+v", retry, first)
	}
	if retry.LeaseTTL != 20*time.Second {
		t.Fatalf("retry TTL = %s, want remaining 20s", retry.LeaseTTL)
	}
	// Anchor must not have moved: at wall expiry + 30s monotonic from
	// the ORIGINAL grant, sweep fires. If retry had re-anchored,
	// monotonic elapsed would be only 20s and sweep would not fire.
	clk.Advance(20 * time.Second)
	mono.Advance(20 * time.Second)
	if _, err := s.SweepExpiredLeases(context.Background()); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if phase := queryString(t, s, `SELECT phase FROM leases WHERE watch_id = ?`, fixtureWatchID); phase != "idle" {
		t.Fatalf("phase after sweep = %s, want idle (anchor moved on retry?)", phase)
	}
	if tok := queryString(t, s, `SELECT client_claim_token FROM leases WHERE watch_id = ?`, fixtureWatchID); tok != "" {
		t.Fatalf("client_claim_token = %q after sweep, want cleared", tok)
	}
}

func TestPromoteRetryDedupeReturnsExistingRunAndRemainingTTL(t *testing.T) {
	s, clk, mono := openLeaseStore(t)
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	clk.Advance(15 * time.Second)
	mono.Advance(15 * time.Second)
	// Retry with the same promote token; req still carries the
	// original polling lease identity.
	retryGrant, retryRun, err := s.PromoteToSaga(context.Background(), fixtureNodeID, "tok-promote",
		state.PromoteToSagaReq{
			WatchID: fixtureWatchID, LeaseID: saga.LeaseID, LeaseGen: saga.Generation,
			RunKind: domain.RunKindBook, ObsID: "obs-1", TargetSlotID: "slot-target",
		}, 2*time.Minute)
	if err != nil {
		t.Fatalf("promote retry: %v", err)
	}
	if retryRun.RunID != run.RunID {
		t.Fatalf("retry run = %s, want %s", retryRun.RunID, run.RunID)
	}
	if retryGrant.LeaseTTL != 105*time.Second {
		t.Fatalf("retry TTL = %s, want remaining 105s", retryGrant.LeaseTTL)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM runs`); n != 1 {
		t.Fatalf("runs = %d, want 1", n)
	}
	// Server-side derivation (R6-3).
	if run.Provider != fixtureProvider || run.AccountID != fixtureAccountID ||
		run.PolicyVersion != fixturePolicyVer || !run.FloorAt.Equal(fixtureFloorAt) ||
		!run.TargetStartsAt.Equal(fixtureFloorAt.Add(24*time.Hour)) ||
		run.MaxTotalPauseMS != 600_000 || run.Status != domain.StatusRunning {
		t.Fatalf("derived run record wrong: %+v", run)
	}
}

func TestUnuploadedOrphanBlocksNewMutatingSagaUntilVerifyOnly(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	insertRun(t, s, "run-orphan", fixtureWatchID, "orphaned")
	grant := claimPoll(t, s, "tok-claim", 2*time.Minute)
	insertObs(t, s, "obs-1", fixtureWatchID, clk.Now(), []domain.Slot{targetSlot()}, nil)
	_, _, err := s.PromoteToSaga(context.Background(), fixtureNodeID, "tok-promote",
		state.PromoteToSagaReq{
			WatchID: fixtureWatchID, LeaseID: grant.LeaseID, LeaseGen: grant.Generation,
			RunKind: domain.RunKindBook, ObsID: "obs-1", TargetSlotID: "slot-target",
		}, 2*time.Minute)
	if !errors.Is(err, ErrBlockingRun) || !errors.Is(err, ErrOrphanVerifyRequired) {
		t.Fatalf("book promote with orphan: err = %v, want blocking+orphan", err)
	}
	// verify_only naming the orphan proceeds and copies its fields.
	saga, run, err := s.PromoteToSaga(context.Background(), fixtureNodeID, "tok-verify",
		state.PromoteToSagaReq{
			WatchID: fixtureWatchID, LeaseID: grant.LeaseID, LeaseGen: grant.Generation,
			RunKind: domain.RunKindVerifyOnly, OrphanRunID: "run-orphan",
		}, 2*time.Minute)
	if err != nil {
		t.Fatalf("verify_only promote: %v", err)
	}
	if saga.Phase != domain.LeaseSaga || run.RunKind != domain.RunKindVerifyOnly ||
		run.TargetSlotID != "slot-target" || !run.FloorAt.Equal(fixtureFloorAt) ||
		run.MaxTotalPauseMS != 600_000 {
		t.Fatalf("verify run wrong: grant=%+v run=%+v", saga, run)
	}
}

// B2: two unresolved orphans (the second a former verify_only run
// that itself expired) must not deadlock verify_only recovery —
// naming either orphan promotes. A non-orphan blocking run still
// blocks verify.
func TestVerifyOnlyPromotesWithTwoUnresolvedOrphans(t *testing.T) {
	for _, named := range []string{"run-orphan-a", "run-orphan-b"} {
		s, _, _ := openLeaseStore(t)
		insertRun(t, s, "run-orphan-a", fixtureWatchID, "orphaned")
		insertRun(t, s, "run-orphan-b", fixtureWatchID, "orphaned")
		execSQL(t, s, `UPDATE runs SET run_kind = 'verify_only' WHERE run_id = 'run-orphan-b'`)
		// An ambiguous step on the other orphan (guard clause 3)
		// must not block verify either.
		execSQL(t, s, `INSERT INTO run_steps
			(step_id, run_id, seq, step_key, idempotency_class, current_tier,
			 pre_fingerprint, params_json, status, created_at_ms)
			VALUES ('step-b', 'run-orphan-b', 1, 'verify', 'read', 'deterministic',
			        'fp', '{}', 'ambiguous', ?)`, s.nowMS())
		grant := claimPoll(t, s, "tok-claim", 2*time.Minute)
		saga, run, err := s.PromoteToSaga(context.Background(), fixtureNodeID, "tok-verify",
			state.PromoteToSagaReq{
				WatchID: fixtureWatchID, LeaseID: grant.LeaseID, LeaseGen: grant.Generation,
				RunKind: domain.RunKindVerifyOnly, OrphanRunID: named,
			}, 2*time.Minute)
		if err != nil {
			t.Fatalf("verify naming %s with two orphans: %v", named, err)
		}
		if saga.Phase != domain.LeaseSaga || run.RunKind != domain.RunKindVerifyOnly {
			t.Fatalf("verify naming %s: grant=%+v run=%+v", named, saga, run)
		}
	}

	// A needs_human sibling still blocks verify_only.
	s, _, _ := openLeaseStore(t)
	insertRun(t, s, "run-orphan-a", fixtureWatchID, "orphaned")
	insertRun(t, s, "run-orphan-b", fixtureWatchID, "orphaned")
	insertRun(t, s, "run-human", fixtureWatchID, "needs_human")
	grant := claimPoll(t, s, "tok-claim", 2*time.Minute)
	_, _, err := s.PromoteToSaga(context.Background(), fixtureNodeID, "tok-verify",
		state.PromoteToSagaReq{
			WatchID: fixtureWatchID, LeaseID: grant.LeaseID, LeaseGen: grant.Generation,
			RunKind: domain.RunKindVerifyOnly, OrphanRunID: "run-orphan-a",
		}, 2*time.Minute)
	if !errors.Is(err, ErrBlockingRun) {
		t.Fatalf("verify with needs_human sibling: err = %v, want ErrBlockingRun", err)
	}
}

func TestPromoteBlockedBySuspendedRunOnSameAccount(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	// Sibling watch on the same (provider, account), different target.
	now := s.nowMS()
	execSQL(t, s, `INSERT INTO watches
		(watch_id, provider, account_id, target_key, enabled, lifecycle_state, mode,
		 floor_at_ms, allow_change_risk, alert_only, requires_takeover, config_json, updated_at_ms)
		VALUES ('watch-sibling', ?, ?, 'event-sibling', 1, 'watching', 'ASK', ?, 0, 0, 1, '{}', ?)`,
		fixtureProvider, fixtureAccountID, domain.UnixMilliUTC(fixtureFloorAt), now)
	execSQL(t, s, `INSERT INTO leases (watch_id, lease_id, phase, updated_at_ms)
		VALUES ('watch-sibling', 'lease-sibling', 'idle', ?)`, now)
	insertRun(t, s, "run-suspended", "watch-sibling", "needs_human")

	grant := claimPoll(t, s, "tok-claim", 2*time.Minute)
	insertObs(t, s, "obs-1", fixtureWatchID, clk.Now(), []domain.Slot{targetSlot()}, nil)
	_, _, err := s.PromoteToSaga(context.Background(), fixtureNodeID, "tok-promote",
		state.PromoteToSagaReq{
			WatchID: fixtureWatchID, LeaseID: grant.LeaseID, LeaseGen: grant.Generation,
			RunKind: domain.RunKindBook, ObsID: "obs-1", TargetSlotID: "slot-target",
		}, 2*time.Minute)
	if !errors.Is(err, ErrBlockingRun) {
		t.Fatalf("promote with suspended sibling run: err = %v, want ErrBlockingRun", err)
	}
}

func TestPromoteRejectsStaleOrWrongWatchObs(t *testing.T) {
	s, clk, mono := openLeaseStore(t)
	grant := claimPoll(t, s, "tok-claim", 5*time.Minute)
	promote := func(obsID string) error {
		_, _, err := s.PromoteToSaga(context.Background(), fixtureNodeID, "tok-promote",
			state.PromoteToSagaReq{
				WatchID: fixtureWatchID, LeaseID: grant.LeaseID, LeaseGen: grant.Generation,
				RunKind: domain.RunKindBook, ObsID: obsID, TargetSlotID: "slot-target",
			}, 2*time.Minute)
		return err
	}
	// Observation predating the poll claim.
	insertObs(t, s, "obs-old", fixtureWatchID, clk.Now().Add(-time.Second), []domain.Slot{targetSlot()}, nil)
	if err := promote("obs-old"); !errors.Is(err, ErrObservationInvalid) {
		t.Fatalf("pre-claim obs: err = %v", err)
	}
	// Wrong watch (sibling row needed for FK).
	now := s.nowMS()
	execSQL(t, s, `INSERT INTO watches
		(watch_id, provider, account_id, target_key, enabled, lifecycle_state, mode,
		 floor_at_ms, allow_change_risk, alert_only, requires_takeover, config_json, updated_at_ms)
		VALUES ('watch-other', ?, 'acct-other', 'event-other', 1, 'watching', 'ASK', ?, 0, 0, 1, '{}', ?)`,
		fixtureProvider, domain.UnixMilliUTC(fixtureFloorAt), now)
	insertObs(t, s, "obs-wrong", "watch-other", clk.Now(), []domain.Slot{targetSlot()}, nil)
	if err := promote("obs-wrong"); !errors.Is(err, ErrObservationInvalid) {
		t.Fatalf("wrong-watch obs: err = %v", err)
	}
	// Stale: observed at claim time, promoted 31s later.
	insertObs(t, s, "obs-stale", fixtureWatchID, clk.Now(), []domain.Slot{targetSlot()}, nil)
	clk.Advance(31 * time.Second)
	mono.Advance(31 * time.Second)
	if err := promote("obs-stale"); !errors.Is(err, ErrObservationInvalid) {
		t.Fatalf("stale obs: err = %v", err)
	}
}

func TestPromoteRejectsTargetAtOrBeforeFloor(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	grant := claimPoll(t, s, "tok-claim", 2*time.Minute)
	for _, tc := range []struct {
		name   string
		target domain.Slot
	}{
		{"at floor", slot("slot-target", fixtureFloorAt)},
		{"before floor", slot("slot-target", fixtureFloorAt.Add(-time.Hour))},
	} {
		insertObs(t, s, "obs-"+tc.name, fixtureWatchID, clk.Now(), []domain.Slot{tc.target}, nil)
		_, _, err := s.PromoteToSaga(context.Background(), fixtureNodeID, "tok-promote",
			state.PromoteToSagaReq{
				WatchID: fixtureWatchID, LeaseID: grant.LeaseID, LeaseGen: grant.Generation,
				RunKind: domain.RunKindBook, ObsID: "obs-" + tc.name, TargetSlotID: "slot-target",
			}, 2*time.Minute)
		if !errors.Is(err, ErrTargetAtOrBeforeFloor) {
			t.Fatalf("%s: err = %v, want ErrTargetAtOrBeforeFloor", tc.name, err)
		}
	}
}

func TestPromoteRejectsTargetAbsentFromObservation(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	grant := claimPoll(t, s, "tok-claim", 2*time.Minute)
	insertObs(t, s, "obs-1", fixtureWatchID, clk.Now(),
		[]domain.Slot{slot("slot-other", fixtureFloorAt.Add(24*time.Hour))}, nil)
	_, _, err := s.PromoteToSaga(context.Background(), fixtureNodeID, "tok-promote",
		state.PromoteToSagaReq{
			WatchID: fixtureWatchID, LeaseID: grant.LeaseID, LeaseGen: grant.Generation,
			RunKind: domain.RunKindBook, ObsID: "obs-1", TargetSlotID: "slot-target",
		}, 2*time.Minute)
	if !errors.Is(err, ErrTargetSlotNotInObservation) {
		t.Fatalf("absent target: err = %v", err)
	}
	// Duplicate-held: held slot with EventKey == target_key blocks book.
	held := slot("slot-held", fixtureFloorAt.Add(48*time.Hour))
	insertObs(t, s, "obs-2", fixtureWatchID, clk.Now(), []domain.Slot{targetSlot()}, []domain.Slot{held})
	_, _, err = s.PromoteToSaga(context.Background(), fixtureNodeID, "tok-promote",
		state.PromoteToSagaReq{
			WatchID: fixtureWatchID, LeaseID: grant.LeaseID, LeaseGen: grant.Generation,
			RunKind: domain.RunKindBook, ObsID: "obs-2", TargetSlotID: "slot-target",
		}, 2*time.Minute)
	if !errors.Is(err, ErrDuplicateHeldStandDown) {
		t.Fatalf("duplicate held: err = %v", err)
	}
}

func TestGlobalWatchQuotaEnforcedAtPromote(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	setPolicy(t, s, 0, func(spec *domain.PolicySpec) {
		spec.Watches[0].GlobalQuotaCap = 1
		spec.Watches[0].QuotaWindowKind = domain.WindowKindUTCDay
	})
	insertRun(t, s, "run-booked", fixtureWatchID, "booked")
	grant := claimPoll(t, s, "tok-claim", 2*time.Minute)
	insertObs(t, s, "obs-1", fixtureWatchID, clk.Now(), []domain.Slot{targetSlot()}, nil)
	_, _, err := s.PromoteToSaga(context.Background(), fixtureNodeID, "tok-promote",
		state.PromoteToSagaReq{
			WatchID: fixtureWatchID, LeaseID: grant.LeaseID, LeaseGen: grant.Generation,
			RunKind: domain.RunKindBook, ObsID: "obs-1", TargetSlotID: "slot-target",
		}, 2*time.Minute)
	if !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("quota: err = %v, want ErrQuotaExceeded", err)
	}
}

func TestClaimResumeConsumesApprovalOnceAndRechecksPreimage(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	ctx := context.Background()
	insertRun(t, s, "run-ask", fixtureWatchID, "awaiting_approval")
	nowMS := s.nowMS()

	// Approval with a wrong preimage hash is rejected and not consumed.
	execSQL(t, s, `INSERT INTO approvals
		(approval_id, run_id, watch_id, account_id, kind, target_hash, preimage_json,
		 status, requested_at_ms, expires_at_ms, retain_until_ms)
		VALUES ('appr-1', 'run-ask', ?, ?, 'ask_book', 'wrong-hash', '{}',
		        'approved', ?, ?, ?)`,
		fixtureWatchID, fixtureAccountID, nowMS, nowMS+300_000, nowMS+86_400_000)
	if _, err := s.ClaimResumeLease(ctx, fixtureNodeID, fixtureWatchID, "run-ask", "tok-resume", time.Minute); !errors.Is(err, ErrApprovalNotResumable) {
		t.Fatalf("resume wrong hash: err = %v", err)
	}

	// Correct hash under current active policy, computed through the
	// same helper T1.3b RequestApproval must use.
	active, err := func() (policyRow, error) {
		var p policyRow
		err := s.writeTx(ctx, func(tx *sql.Tx) error {
			var err error
			p, err = loadActivePolicy(ctx, tx)
			return err
		})
		return p, err
	}()
	if err != nil {
		t.Fatalf("loadActivePolicy: %v", err)
	}
	run, err := func() (runRow, error) {
		var r runRow
		err := s.writeTx(ctx, func(tx *sql.Tx) error {
			var err error
			r, err = loadRun(ctx, tx, "run-ask")
			return err
		})
		return r, err
	}()
	if err != nil {
		t.Fatalf("loadRun: %v", err)
	}
	hash, err := expectedPreimageHash(active, active.Spec.Watches[0], run, clk.Now())
	if err != nil {
		t.Fatalf("expectedPreimageHash: %v", err)
	}
	execSQL(t, s, `UPDATE approvals SET target_hash = ? WHERE approval_id = 'appr-1'`, hash)

	// Floor raised after approval (tightening): preimage no longer
	// matches, resume is rejected, approval stays unconsumed.
	setPolicy(t, s, 1, func(spec *domain.PolicySpec) {
		spec.Watches[0].FloorAt = fixtureFloorAt.Add(12 * time.Hour)
	})
	if _, err := s.ClaimResumeLease(ctx, fixtureNodeID, fixtureWatchID, "run-ask", "tok-resume", time.Minute); !errors.Is(err, ErrApprovalNotResumable) {
		t.Fatalf("resume after floor raise: err = %v", err)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM approvals WHERE approval_id = 'appr-1' AND consumed_at_ms IS NULL`); n != 1 {
		t.Fatalf("approval consumed on rejected resume")
	}
	// Restore floor: resume succeeds and consumes exactly once.
	setPolicy(t, s, 1, nil)
	grant, err := s.ClaimResumeLease(ctx, fixtureNodeID, fixtureWatchID, "run-ask", "tok-resume", time.Minute)
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if grant.Phase != domain.LeaseSaga || grant.ActiveRun != "run-ask" {
		t.Fatalf("resume grant = %+v", grant)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM approvals WHERE approval_id = 'appr-1' AND consumed_at_ms IS NOT NULL`); n != 1 {
		t.Fatalf("approval not consumed exactly once")
	}
	if status := queryString(t, s, `SELECT status FROM runs WHERE run_id = 'run-ask'`); status != "running" {
		t.Fatalf("run status = %s, want running", status)
	}
	// Retry dedupe returns the grant; a fresh token cannot re-resume
	// (run is running, approval already consumed).
	retry, err := s.ClaimResumeLease(ctx, fixtureNodeID, fixtureWatchID, "run-ask", "tok-resume", time.Minute)
	if err != nil || retry.LeaseID != grant.LeaseID {
		t.Fatalf("resume retry: grant=%+v err=%v", retry, err)
	}
	if _, err := s.ClaimResumeLease(ctx, fixtureNodeID, fixtureWatchID, "run-ask", "tok-other", time.Minute); err == nil {
		t.Fatalf("second resume with fresh token succeeded")
	}
}

func TestClaimResumeNeedsHumanPause(t *testing.T) {
	s, _, _ := openLeaseStore(t)
	ctx := context.Background()
	insertRun(t, s, "run-pause", fixtureWatchID, "needs_human")
	nowMS := s.nowMS()
	execSQL(t, s, `INSERT INTO pauses
		(pause_id, run_id, watch_id, provider, account_id, gate_kind, status,
		 created_at_ms, hard_deadline_ms, retain_until_ms)
		VALUES ('pause-1', 'run-pause', ?, ?, ?, 'captcha', 'open', ?, ?, ?)`,
		fixtureWatchID, fixtureProvider, fixtureAccountID, nowMS, nowMS+600_000, nowMS+86_400_000)
	if _, err := s.ClaimResumeLease(ctx, fixtureNodeID, fixtureWatchID, "run-pause", "tok", time.Minute); !errors.Is(err, ErrPauseNotResumable) {
		t.Fatalf("resume open pause: err = %v", err)
	}
	execSQL(t, s, `UPDATE pauses SET status = 'resumed_by_owner' WHERE pause_id = 'pause-1'`)
	grant, err := s.ClaimResumeLease(ctx, fixtureNodeID, fixtureWatchID, "run-pause", "tok", time.Minute)
	if err != nil {
		t.Fatalf("resume resumed pause: %v", err)
	}
	if grant.ActiveRun != "run-pause" || grant.Phase != domain.LeaseSaga {
		t.Fatalf("grant = %+v", grant)
	}
}

func TestTighteningSetsForceStopRunOnRenew(t *testing.T) {
	s, clk, mono := openLeaseStore(t)
	ctx := context.Background()
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	expiresBefore := queryInt(t, s, `SELECT expires_at_ms FROM leases WHERE watch_id = ?`, fixtureWatchID)

	// Tightening: watch disabled in a new active policy, rev bumped.
	setPolicy(t, s, 1, func(spec *domain.PolicySpec) {
		spec.Watches[0].Enabled = false
	})
	grant, err := s.RenewLease(ctx, fixtureNodeID, saga.LeaseID, saga.Generation, 2*time.Minute)
	if err != nil {
		t.Fatalf("renew under tightening: %v", err)
	}
	if !grant.ForceStopRun || grant.TighteningRev != 1 {
		t.Fatalf("grant = %+v, want ForceStopRun with rev 1", grant)
	}
	if grant.LeaseTTL != 2*time.Minute {
		t.Fatalf("force-stop TTL = %s, want remaining 2m (not extended)", grant.LeaseTTL)
	}
	if after := queryInt(t, s, `SELECT expires_at_ms FROM leases WHERE watch_id = ?`, fixtureWatchID); after != expiresBefore {
		t.Fatalf("expires_at_ms moved on force-stop renew: %d -> %d", expiresBefore, after)
	}
	// Anchor must not have moved either: sweep at original expiry +
	// original monotonic TTL orphans the run.
	clk.Advance(2 * time.Minute)
	mono.Advance(2 * time.Minute)
	orphaned, err := s.SweepExpiredLeases(ctx)
	if err != nil || len(orphaned) != 1 || orphaned[0] != run.RunID {
		t.Fatalf("sweep after force-stop: orphaned=%v err=%v", orphaned, err)
	}
}

// setupChangeSaga stages a change run: held slot at floor+72h,
// target at floor+24h (strictly better), change risk allowed, in
// the given watch mode (AUTO prepares without approval; ASK must
// consume an ask_change approval first).
func setupChangeSaga(t *testing.T, s *Store, clk *domain.FakeClock, mode domain.PolicyMode) (state.LeaseGrant, state.RunRecord) {
	t.Helper()
	setPolicy(t, s, 0, func(spec *domain.PolicySpec) {
		spec.GlobalAllowChangeRisk = true
		spec.Watches[0].AllowChangeRisk = true
		spec.Watches[0].Mode = mode
	})
	grant := claimPoll(t, s, "tok-claim", 5*time.Minute)
	held := slot("slot-held", fixtureFloorAt.Add(72*time.Hour))
	insertObs(t, s, "obs-change", fixtureWatchID, clk.Now(),
		[]domain.Slot{targetSlot()}, []domain.Slot{held})
	saga, run, err := s.PromoteToSaga(context.Background(), fixtureNodeID, "tok-promote",
		state.PromoteToSagaReq{
			WatchID: fixtureWatchID, LeaseID: grant.LeaseID, LeaseGen: grant.Generation,
			RunKind: domain.RunKindChange, ObsID: "obs-change",
			TargetSlotID: "slot-target", HeldIDBefore: "slot-held",
		}, 5*time.Minute)
	if err != nil {
		t.Fatalf("promote change: %v", err)
	}
	return saga, run
}

func TestChangerPrepareConsumeReleaseAtomicity(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	ctx := context.Background()
	saga, run := setupChangeSaga(t, s, clk, domain.PolicyModeAuto)
	held := slot("slot-held", fixtureFloorAt.Add(72*time.Hour))
	insertObs(t, s, "obs-fresh", fixtureWatchID, clk.Now(),
		[]domain.Slot{targetSlot()}, []domain.Slot{held})

	idem := &IdemMeta{
		PrincipalID: fixtureNodeID, Endpoint: "POST /v1/changer/prepare",
		Key: "idem-prepare-1", RequestHash: "hash-1", Cacheable: true,
	}
	prep, replay, err := s.PrepareChangerAndPermit(ctx, fixtureNodeID, saga.LeaseID,
		saga.Generation, run.RunID, "obs-fresh", "slot-target", "slot-held", idem)
	if err != nil || replay.Replayed {
		t.Fatalf("prepare: prep=%+v replay=%+v err=%v", prep, replay, err)
	}
	if prep.ChangerLeaseID == "" || prep.PermitID == "" {
		t.Fatalf("prep = %+v", prep)
	}
	// Idempotent replay returns the same IDs without re-executing
	// (a fresh execution would hit ErrChangerLeaseHeld).
	prep2, replay2, err := s.PrepareChangerAndPermit(ctx, fixtureNodeID, saga.LeaseID,
		saga.Generation, run.RunID, "obs-fresh", "slot-target", "slot-held", idem)
	if err != nil || !replay2.Replayed || prep2 != prep {
		t.Fatalf("prepare replay: prep=%+v replay=%+v err=%v", prep2, replay2, err)
	}
	// Fresh prepare while changer held: conflict, no second permit.
	if _, _, err := s.PrepareChangerAndPermit(ctx, fixtureNodeID, saga.LeaseID,
		saga.Generation, run.RunID, "obs-fresh", "slot-target", "slot-held", nil); !errors.Is(err, ErrChangerLeaseHeld) {
		t.Fatalf("second prepare: err = %v, want ErrChangerLeaseHeld", err)
	}

	permit, _, err := s.ConsumeDeletePermit(ctx, fixtureNodeID, saga.LeaseID,
		saga.Generation, run.RunID, prep.PermitID, "slot-held", nil)
	if err != nil {
		t.Fatalf("consume: %v", err)
	}
	if permit.PermitID != prep.PermitID || permit.HeldID != "slot-held" || permit.ConsumedAt.IsZero() {
		t.Fatalf("permit = %+v", permit)
	}
	// Burned permit: second consume always fails.
	if _, _, err := s.ConsumeDeletePermit(ctx, fixtureNodeID, saga.LeaseID,
		saga.Generation, run.RunID, prep.PermitID, "slot-held", nil); !errors.Is(err, ErrPermitNotConsumable) {
		t.Fatalf("second consume: err = %v, want ErrPermitNotConsumable", err)
	}

	if _, err := s.ReleaseChangerOwn(ctx, fixtureNodeID, saga.LeaseID,
		saga.Generation, run.RunID, prep.ChangerLeaseID, nil); err != nil {
		t.Fatalf("release changer own: %v", err)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM changer_leases`); n != 0 {
		t.Fatalf("changer_leases = %d after release, want 0", n)
	}
	// Permit row survives, consumed: re-prepare for the same held is
	// refused and must NOT leave a changer row behind (atomicity).
	if _, _, err := s.PrepareChangerAndPermit(ctx, fixtureNodeID, saga.LeaseID,
		saga.Generation, run.RunID, "obs-fresh", "slot-target", "slot-held", nil); !errors.Is(err, ErrDeletePermitAlreadyIssued) {
		t.Fatalf("re-prepare burned held: err = %v, want ErrDeletePermitAlreadyIssued", err)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM changer_leases`); n != 0 {
		t.Fatalf("changer_leases = %d after failed re-prepare, want 0 (atomicity)", n)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM delete_permits WHERE status = 'consumed'`); n != 1 {
		t.Fatalf("consumed permits = %d, want 1", n)
	}
}

func TestChangerConflictInsertsNoPermit(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	ctx := context.Background()
	saga, run := setupChangeSaga(t, s, clk, domain.PolicyModeAuto)
	held := slot("slot-held", fixtureFloorAt.Add(72*time.Hour))
	insertObs(t, s, "obs-fresh", fixtureWatchID, clk.Now(),
		[]domain.Slot{targetSlot()}, []domain.Slot{held})
	// Another run already holds the changer lease for the account.
	insertRun(t, s, "run-other", fixtureWatchID, "failed")
	execSQL(t, s, `INSERT INTO changer_leases (provider, account_id, lease_id, holder_run_id, acquired_at_ms)
		VALUES (?, ?, 'changer-other', 'run-other', ?)`, fixtureProvider, fixtureAccountID, s.nowMS())
	if _, _, err := s.PrepareChangerAndPermit(ctx, fixtureNodeID, saga.LeaseID,
		saga.Generation, run.RunID, "obs-fresh", "slot-target", "slot-held", nil); !errors.Is(err, ErrChangerLeaseHeld) {
		t.Fatalf("prepare with changer held: err = %v", err)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM delete_permits`); n != 0 {
		t.Fatalf("delete_permits = %d after conflicted prepare, want 0 (atomicity)", n)
	}
	// Owner force-release clears it and audits; permit rule untouched.
	if _, err := s.ForceReleaseChanger(ctx, "owner-1", fixtureProvider, fixtureAccountID, nil); err != nil {
		t.Fatalf("force release changer: %v", err)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM audit_log WHERE action = 'force_release_changer'`); n != 1 {
		t.Fatalf("audit rows = %d, want 1", n)
	}
	if _, err := s.ForceReleaseChanger(ctx, "owner-1", fixtureProvider, fixtureAccountID, nil); !errors.Is(err, ErrChangerNotHeld) {
		t.Fatalf("force release missing changer: err = %v", err)
	}
}

// B1: an ASK-mode change saga must not obtain a changer lease /
// delete permit until an ask_change approval was approved AND
// consumed by ClaimResumeLease. Promote alone (RequiresAsk) and an
// approved-but-unconsumed approval both leave prepare blocked with
// no rows inserted.
func TestChangerPrepareAskRequiresConsumedApproval(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	ctx := context.Background()
	saga, run := setupChangeSaga(t, s, clk, domain.PolicyModeAsk)
	held := slot("slot-held", fixtureFloorAt.Add(72*time.Hour))
	insertObs(t, s, "obs-fresh", fixtureWatchID, clk.Now(),
		[]domain.Slot{targetSlot()}, []domain.Slot{held})
	prepare := func(grant state.LeaseGrant) error {
		_, _, err := s.PrepareChangerAndPermit(ctx, fixtureNodeID, grant.LeaseID,
			grant.Generation, run.RunID, "obs-fresh", "slot-target", "slot-held", nil)
		return err
	}
	if err := prepare(saga); !errors.Is(err, ErrPolicyBlocked) {
		t.Fatalf("ASK prepare before approval: err = %v, want ErrPolicyBlocked", err)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM changer_leases`); n != 0 {
		t.Fatalf("changer_leases = %d after blocked prepare, want 0", n)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM delete_permits`); n != 0 {
		t.Fatalf("delete_permits = %d after blocked prepare, want 0", n)
	}

	// Approved but not yet consumed (resume has not happened):
	// still blocked.
	var active policyRow
	var runRowLoaded runRow
	if err := s.writeTx(ctx, func(tx *sql.Tx) error {
		var err error
		if active, err = loadActivePolicy(ctx, tx); err != nil {
			return err
		}
		runRowLoaded, err = loadRun(ctx, tx, run.RunID)
		return err
	}); err != nil {
		t.Fatalf("load active/run: %v", err)
	}
	hash, err := expectedPreimageHash(active, active.Spec.Watches[0], runRowLoaded, clk.Now())
	if err != nil {
		t.Fatalf("expectedPreimageHash: %v", err)
	}
	nowMS := s.nowMS()
	execSQL(t, s, `INSERT INTO approvals
		(approval_id, run_id, watch_id, account_id, kind, target_hash, preimage_json,
		 status, requested_at_ms, expires_at_ms, retain_until_ms)
		VALUES ('appr-change', ?, ?, ?, 'ask_change', ?, '{}',
		        'approved', ?, ?, ?)`,
		run.RunID, fixtureWatchID, fixtureAccountID, hash,
		nowMS, nowMS+300_000, nowMS+86_400_000)
	if err := prepare(saga); !errors.Is(err, ErrPolicyBlocked) {
		t.Fatalf("ASK prepare with unconsumed approval: err = %v, want ErrPolicyBlocked", err)
	}

	// Stage the RequestApproval saga exit (T1.3b): run suspended,
	// lease idle. Resume consumes the approval exactly once, and
	// only then may prepare issue changer + permit.
	execSQL(t, s, `UPDATE runs SET status = 'awaiting_approval' WHERE run_id = ?`, run.RunID)
	execSQL(t, s, `UPDATE leases SET phase = 'idle', holder_node_id = NULL,
		active_run_id = NULL, client_claim_token = NULL, expires_at_ms = 0
		WHERE watch_id = ?`, fixtureWatchID)
	resumed, err := s.ClaimResumeLease(ctx, fixtureNodeID, fixtureWatchID, run.RunID, "tok-resume", 5*time.Minute)
	if err != nil {
		t.Fatalf("resume after approval: %v", err)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM approvals
		WHERE approval_id = 'appr-change' AND consumed_at_ms IS NOT NULL`); n != 1 {
		t.Fatalf("approval not consumed by resume")
	}
	prep, _, err := s.PrepareChangerAndPermit(ctx, fixtureNodeID, resumed.LeaseID,
		resumed.Generation, run.RunID, "obs-fresh", "slot-target", "slot-held", nil)
	if err != nil {
		t.Fatalf("ASK prepare after approve+resume: %v", err)
	}
	if prep.ChangerLeaseID == "" || prep.PermitID == "" {
		t.Fatalf("prep = %+v", prep)
	}
}

func TestClaimEligibilityGuards(t *testing.T) {
	ctx := context.Background()
	t.Run("revoked executor", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		execSQL(t, s, `UPDATE executors SET status = 'revoked' WHERE node_id = ?`, fixtureNodeID)
		if _, err := s.ClaimPollLease(ctx, fixtureNodeID, fixtureWatchID, "tok", time.Minute); !errors.Is(err, ErrExecutorNotAuthorized) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("ack mismatch", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		execSQL(t, s, `UPDATE node_policy_acks SET policy_hash = 'stale' WHERE node_id = ?`, fixtureNodeID)
		if _, err := s.ClaimPollLease(ctx, fixtureNodeID, fixtureWatchID, "tok", time.Minute); !errors.Is(err, ErrPolicyAckMismatch) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("watch paused", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		execSQL(t, s, `UPDATE watches SET lifecycle_state = 'paused' WHERE watch_id = ?`, fixtureWatchID)
		if _, err := s.ClaimPollLease(ctx, fixtureNodeID, fixtureWatchID, "tok", time.Minute); !errors.Is(err, ErrWatchNotWatching) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("takeover capability", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		execSQL(t, s, `UPDATE executors SET enable_takeover = 0 WHERE node_id = ?`, fixtureNodeID)
		if _, err := s.ClaimPollLease(ctx, fixtureNodeID, fixtureWatchID, "tok", time.Minute); !errors.Is(err, ErrExecutorNotAuthorized) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("retry after revoke does not recover grant", func(t *testing.T) {
		s, _, _ := openLeaseStore(t)
		claimPoll(t, s, "tok-1", time.Minute)
		execSQL(t, s, `UPDATE executors SET status = 'revoked' WHERE node_id = ?`, fixtureNodeID)
		if _, err := s.ClaimPollLease(ctx, fixtureNodeID, fixtureWatchID, "tok-1", time.Minute); !errors.Is(err, ErrExecutorNotAuthorized) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestReleaseAndForceReleaseLease(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	ctx := context.Background()
	grant := claimPoll(t, s, "tok-1", time.Minute)
	if _, err := s.ReleasePollLease(ctx, fixtureNodeID, grant.LeaseID, grant.Generation+1, nil); !errors.Is(err, ErrLeaseFenced) {
		t.Fatalf("release wrong gen: err = %v", err)
	}
	if _, err := s.ReleasePollLease(ctx, fixtureNodeID, grant.LeaseID, grant.Generation, nil); err != nil {
		t.Fatalf("release: %v", err)
	}
	if phase := queryString(t, s, `SELECT phase FROM leases WHERE watch_id = ?`, fixtureWatchID); phase != "idle" {
		t.Fatalf("phase = %s, want idle", phase)
	}
	if tok := queryString(t, s, `SELECT client_claim_token FROM leases WHERE watch_id = ?`, fixtureWatchID); tok != "" {
		t.Fatalf("token not cleared on release")
	}
	// Double release with same fencing token is a no-op success.
	if _, err := s.ReleasePollLease(ctx, fixtureNodeID, grant.LeaseID, grant.Generation, nil); err != nil {
		t.Fatalf("double release: %v", err)
	}

	// Saga lease cannot be poll-released; force-release cancels the
	// run, bumps generation, and audits.
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	if _, err := s.ReleasePollLease(ctx, fixtureNodeID, saga.LeaseID, saga.Generation, nil); !errors.Is(err, ErrLeaseFenced) {
		t.Fatalf("release saga: err = %v", err)
	}
	genBefore := queryInt(t, s, `SELECT generation FROM leases WHERE watch_id = ?`, fixtureWatchID)
	if _, err := s.ForceReleaseLease(ctx, "owner-1", fixtureWatchID, nil); err != nil {
		t.Fatalf("force release: %v", err)
	}
	if status := queryString(t, s, `SELECT status FROM runs WHERE run_id = ?`, run.RunID); status != "cancelled_by_owner" {
		t.Fatalf("run status = %s, want cancelled_by_owner", status)
	}
	if gen := queryInt(t, s, `SELECT generation FROM leases WHERE watch_id = ?`, fixtureWatchID); gen != genBefore+1 {
		t.Fatalf("generation = %d, want %d", gen, genBefore+1)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM audit_log WHERE action = 'force_release_lease'`); n != 1 {
		t.Fatalf("audit rows = %d, want 1", n)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM runs WHERE run_id = ? AND retain_until_ms IS NOT NULL`, run.RunID); n != 1 {
		t.Fatalf("cancelled run missing retain_until_ms")
	}
}

func TestRenewFencingAndExpiry(t *testing.T) {
	s, clk, mono := openLeaseStore(t)
	ctx := context.Background()
	grant := claimPoll(t, s, "tok-1", 30*time.Second)
	if _, err := s.RenewLease(ctx, fixtureNodeID, grant.LeaseID, grant.Generation+1, time.Minute); !errors.Is(err, ErrLeaseFenced) {
		t.Fatalf("renew wrong gen: err = %v", err)
	}
	renewed, err := s.RenewLease(ctx, fixtureNodeID, grant.LeaseID, grant.Generation, time.Minute)
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	if renewed.LeaseTTL != time.Minute || renewed.Phase != domain.LeasePolling {
		t.Fatalf("renewed = %+v", renewed)
	}
	clk.Advance(61 * time.Second)
	mono.Advance(61 * time.Second)
	if _, err := s.RenewLease(ctx, fixtureNodeID, grant.LeaseID, grant.Generation, time.Minute); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("renew expired: err = %v", err)
	}
}

func TestPromoteChangeObsAgeUpTo30sPrepareNeeds15s(t *testing.T) {
	s, clk, mono := openLeaseStore(t)
	ctx := context.Background()
	setPolicy(t, s, 0, func(spec *domain.PolicySpec) {
		spec.GlobalAllowChangeRisk = true
		spec.Watches[0].AllowChangeRisk = true
	})
	grant := claimPoll(t, s, "tok-claim", 5*time.Minute)
	held := slot("slot-held", fixtureFloorAt.Add(72*time.Hour))
	insertObs(t, s, "obs-change", fixtureWatchID, clk.Now(),
		[]domain.Slot{targetSlot()}, []domain.Slot{held})
	clk.Advance(20 * time.Second)
	mono.Advance(20 * time.Second)
	saga, run, err := s.PromoteToSaga(ctx, fixtureNodeID, "tok-promote",
		state.PromoteToSagaReq{
			WatchID: fixtureWatchID, LeaseID: grant.LeaseID, LeaseGen: grant.Generation,
			RunKind: domain.RunKindChange, ObsID: "obs-change",
			TargetSlotID: "slot-target", HeldIDBefore: "slot-held",
		}, 5*time.Minute)
	if err != nil {
		t.Fatalf("change promote with 20s obs: %v", err)
	}
	if _, _, err := s.PrepareChangerAndPermit(ctx, fixtureNodeID, saga.LeaseID,
		saga.Generation, run.RunID, "obs-change", "slot-target", "slot-held", nil); !errors.Is(err, ErrObservationInvalid) {
		t.Fatalf("prepare with 20s obs: err = %v, want ErrObservationInvalid", err)
	}
}

func TestSystemClockSyncChecker(t *testing.T) {
	// Smoke: construction + query must not error on the host
	// (adjtimex on Linux, constant true elsewhere). The boolean
	// itself is environment-dependent and not asserted.
	if _, err := NewSystemClockSyncChecker().IsSynchronized(); err != nil {
		t.Fatalf("IsSynchronized: %v", err)
	}
}
