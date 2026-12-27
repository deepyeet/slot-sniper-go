package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

// T1.3a1 tests (PLAN.md Rev 7): policy activation sync, ack-all,
// register/revoke, versioned watches, observations/outbox.

const (
	node2ID      = "node-fixture-2"
	principal2ID = "exec-fixture-2"
	ownerID      = "owner-fixture"
)

// openPolicyStore is openTestStore + synchronized clock +
// bootstrapped fixture policy (version 1 active, tables synced by
// the real BootstrapPolicyIfEmpty path, not seedTestFixture).
func openPolicyStore(t *testing.T) (*Store, *domain.FakeClock, *domain.FakeMonotonicClock) {
	t.Helper()
	s, clk, mono := openTestStore(t)
	s.clockSync = fakeSync{ok: true}
	spec := fixturePolicySpec()
	if err := s.BootstrapPolicyIfEmpty(context.Background(), &spec); err != nil {
		t.Fatalf("BootstrapPolicyIfEmpty: %v", err)
	}
	return s, clk, mono
}

func cloneSpec(t *testing.T, spec domain.PolicySpec) domain.PolicySpec {
	t.Helper()
	body, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("marshal spec: %v", err)
	}
	var out domain.PolicySpec
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("unmarshal spec: %v", err)
	}
	return out
}

func executor2() domain.ExecutorPolicy {
	return domain.ExecutorPolicy{
		PrincipalID:       principal2ID,
		NodeID:            node2ID,
		Accounts:          []string{fixtureAccountID},
		Providers:         []string{fixtureProvider},
		EnableTakeover:    true,
		PartitionQuotaCap: 1,
	}
}

// ackActive acks the current active policy as nodeID.
func ackActive(t *testing.T, s *Store, nodeID string) {
	t.Helper()
	version, _, hash, _, err := s.GetActivePolicy(context.Background())
	if err != nil {
		t.Fatalf("GetActivePolicy: %v", err)
	}
	if _, err := s.RecordPolicyAck(context.Background(), nodeID, version, hash, nil); err != nil {
		t.Fatalf("RecordPolicyAck active v%d as %s: %v", version, nodeID, err)
	}
}

// ackPending acks the pending policy (via GetExecSync) as nodeID.
func ackPending(t *testing.T, s *Store, nodeID string) {
	t.Helper()
	snap, err := s.GetExecSync(context.Background(), nodeID)
	if err != nil {
		t.Fatalf("GetExecSync %s: %v", nodeID, err)
	}
	if snap.PendingPolicy == nil {
		t.Fatalf("ackPending %s: no pending policy", nodeID)
	}
	if _, err := s.RecordPolicyAck(context.Background(), nodeID,
		snap.PendingPolicyVersion, snap.PendingPolicyHash, nil); err != nil {
		t.Fatalf("RecordPolicyAck pending v%d as %s: %v",
			snap.PendingPolicyVersion, nodeID, err)
	}
}

func registerNode2(t *testing.T, s *Store) {
	t.Helper()
	_, status, _, err := s.RegisterExecutor(context.Background(), ownerID, executor2(), nil)
	if err != nil {
		t.Fatalf("RegisterExecutor node2: %v", err)
	}
	if status != "active" {
		t.Fatalf("RegisterExecutor status = %s, want active", status)
	}
}

// lowerFloorSpec returns the active body with the fixture watch
// floor lowered by a further 24h from its current value (a
// FloorLowered-only diff, repeatable).
func lowerFloorSpec(t *testing.T, s *Store) domain.PolicySpec {
	t.Helper()
	_, active, _, _, err := s.GetActivePolicy(context.Background())
	if err != nil {
		t.Fatalf("GetActivePolicy: %v", err)
	}
	spec := cloneSpec(t, *active)
	for i := range spec.Watches {
		if spec.Watches[i].WatchID == fixtureWatchID {
			spec.Watches[i].FloorAt = spec.Watches[i].FloorAt.Add(-24 * time.Hour)
		}
	}
	return spec
}

func applyFloorLowered(t *testing.T, s *Store) int64 {
	t.Helper()
	spec := lowerFloorSpec(t, s)
	version, status, _, err := s.ApplyPolicy(context.Background(), ownerID, &spec, nil)
	if err != nil {
		t.Fatalf("ApplyPolicy floor-lowered: %v", err)
	}
	if status != "pending_ack_all" {
		t.Fatalf("floor-lowered status = %s, want pending_ack_all", status)
	}
	return version
}

func TestFloorLowerViaUpsertNotEffectiveBeforeAckAll(t *testing.T) {
	s, _, _ := openPolicyStore(t)
	ctx := context.Background()
	ackActive(t, s, fixtureNodeID)

	lowered := fixtureWatchSpec()
	lowered.FloorAt = fixtureFloorAt.Add(-24 * time.Hour)
	version, status, _, err := s.UpsertWatch(ctx, ownerID, lowered, nil)
	if err != nil {
		t.Fatalf("UpsertWatch lowered floor: %v", err)
	}
	if status != "pending_ack_all" || version != 2 {
		t.Fatalf("UpsertWatch = v%d %s, want v2 pending_ack_all", version, status)
	}
	// Not effective: active policy and watches row keep old floor.
	activeVersion, active, _, _, err := s.GetActivePolicy(ctx)
	if err != nil {
		t.Fatalf("GetActivePolicy: %v", err)
	}
	if activeVersion != 1 || !active.Watches[0].FloorAt.Equal(fixtureFloorAt) {
		t.Fatalf("active = v%d floor %v, want v1 floor %v",
			activeVersion, active.Watches[0].FloorAt, fixtureFloorAt)
	}
	if got := queryInt(t, s, `SELECT floor_at_ms FROM watches WHERE watch_id = ?`, fixtureWatchID); got != domain.UnixMilliUTC(fixtureFloorAt) {
		t.Fatalf("watches.floor_at_ms = %d, want old floor %d", got, domain.UnixMilliUTC(fixtureFloorAt))
	}
	snap, err := s.GetExecSync(ctx, fixtureNodeID)
	if err != nil {
		t.Fatalf("GetExecSync: %v", err)
	}
	if snap.PendingPolicy == nil || snap.PendingPolicyVersion != 2 {
		t.Fatalf("pending = %+v, want v2 pending body", snap.PendingPolicy)
	}
	if got := snap.PendingPolicy.Watches[0].FloorAt; !got.Equal(lowered.FloorAt) {
		t.Fatalf("pending floor = %v, want %v", got, lowered.FloorAt)
	}
	// Claim still works under the old active floor/ack.
	if _, err := s.ClaimPollLease(ctx, fixtureNodeID, fixtureWatchID, "tok-1", time.Minute); err != nil {
		t.Fatalf("ClaimPollLease before ack-all: %v", err)
	}

	// Ack-all (the sole executor) promotes and syncs the floor.
	ackPending(t, s, fixtureNodeID)
	activeVersion, active, _, _, err = s.GetActivePolicy(ctx)
	if err != nil {
		t.Fatalf("GetActivePolicy after ack: %v", err)
	}
	if activeVersion != 2 || !active.Watches[0].FloorAt.Equal(lowered.FloorAt) {
		t.Fatalf("active after ack-all = v%d floor %v, want v2 floor %v",
			activeVersion, active.Watches[0].FloorAt, lowered.FloorAt)
	}
	if got := queryInt(t, s, `SELECT floor_at_ms FROM watches WHERE watch_id = ?`, fixtureWatchID); got != domain.UnixMilliUTC(lowered.FloorAt) {
		t.Fatalf("watches.floor_at_ms after ack-all = %d, want %d", got, domain.UnixMilliUTC(lowered.FloorAt))
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM policies WHERE status = 'pending_ack_all'`); n != 0 {
		t.Fatalf("pending rows after promotion = %d, want 0", n)
	}
}

func TestPolicyRollbackSameHashNewVersion(t *testing.T) {
	s, _, _ := openPolicyStore(t)
	ctx := context.Background()
	_, _, hashV1, _, err := s.GetActivePolicy(ctx)
	if err != nil {
		t.Fatalf("GetActivePolicy: %v", err)
	}
	// Loosening: ASK -> AUTO activates immediately as v2.
	spec := fixturePolicySpec()
	spec.DefaultMode = domain.PolicyModeAuto
	version, status, _, err := s.ApplyPolicy(ctx, ownerID, &spec, nil)
	if err != nil {
		t.Fatalf("ApplyPolicy AUTO: %v", err)
	}
	if version != 2 || status != "active" {
		t.Fatalf("ApplyPolicy AUTO = v%d %s, want v2 active", version, status)
	}
	// Rollback to the exact v1 body: new version, same hash (N2).
	rollback := fixturePolicySpec()
	version, status, _, err = s.ApplyPolicy(ctx, ownerID, &rollback, nil)
	if err != nil {
		t.Fatalf("ApplyPolicy rollback: %v", err)
	}
	if version != 3 || status != "active" {
		t.Fatalf("rollback = v%d %s, want v3 active", version, status)
	}
	_, _, hashV3, tighteningRev, err := s.GetActivePolicy(ctx)
	if err != nil {
		t.Fatalf("GetActivePolicy v3: %v", err)
	}
	if hashV3 != hashV1 {
		t.Fatalf("rollback hash = %s, want v1 hash %s", hashV3, hashV1)
	}
	if tighteningRev != 1 {
		t.Fatalf("tightening_rev after AUTO->ASK rollback = %d, want 1", tighteningRev)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM policies WHERE hash = ?`, hashV1); n != 2 {
		t.Fatalf("policy rows with v1 hash = %d, want 2 (v1 superseded + v3 active)", n)
	}
}

func TestRegisterThenAckAllDoesNotRevokeNewExecutor(t *testing.T) {
	s, _, _ := openPolicyStore(t)
	ctx := context.Background()
	ackActive(t, s, fixtureNodeID)

	// Floor-lowering pending exists with only node1 in its body.
	applyFloorLowered(t, s)
	// Registering node2 supersedes the stale pending snapshot and
	// activates immediately; node2 can never be revoked by it.
	registerNode2(t, s)
	if n := queryInt(t, s, `SELECT COUNT(*) FROM policies WHERE status = 'pending_ack_all'`); n != 0 {
		t.Fatalf("pending rows after register = %d, want 0 (superseded)", n)
	}
	if got := queryString(t, s, `SELECT status FROM executors WHERE node_id = ?`, node2ID); got != "active" {
		t.Fatalf("node2 status after register = %s, want active", got)
	}
	ackActive(t, s, fixtureNodeID)
	ackActive(t, s, node2ID)

	// A fresh floor-lowering now requires both acks; ack-all
	// promotes without revoking node2.
	applyFloorLowered(t, s)
	ackPending(t, s, fixtureNodeID)
	if n := queryInt(t, s, `SELECT COUNT(*) FROM policies WHERE status = 'pending_ack_all'`); n != 1 {
		t.Fatalf("pending after 1/2 acks = %d, want 1", n)
	}
	ackPending(t, s, node2ID)
	if n := queryInt(t, s, `SELECT COUNT(*) FROM policies WHERE status = 'pending_ack_all'`); n != 0 {
		t.Fatalf("pending after ack-all = %d, want 0", n)
	}
	if got := queryString(t, s, `SELECT status FROM executors WHERE node_id = ?`, node2ID); got != "active" {
		t.Fatalf("node2 status after ack-all = %s, want active", got)
	}
	_, active, _, _, err := s.GetActivePolicy(ctx)
	if err != nil {
		t.Fatalf("GetActivePolicy: %v", err)
	}
	if _, ok := active.Executors[node2ID]; !ok {
		t.Fatalf("active policy executors = %v, want node2 present", active.Executors)
	}
	if !active.Watches[0].FloorAt.Equal(fixtureFloorAt.Add(-24 * time.Hour)) {
		t.Fatalf("active floor after ack-all = %v, want lowered", active.Watches[0].FloorAt)
	}
}

func TestRevokeExecutorPreservesCanonicalHashAndAutoPromotesPending(t *testing.T) {
	s, _, _ := openPolicyStore(t)
	ctx := context.Background()
	registerNode2(t, s) // v2 active, both executors
	ackActive(t, s, fixtureNodeID)
	ackActive(t, s, node2ID)
	_, _, hashV2, revV2, err := s.GetActivePolicy(ctx)
	if err != nil {
		t.Fatalf("GetActivePolicy v2: %v", err)
	}
	pendingVersion := applyFloorLowered(t, s) // v3 pending
	ackPending(t, s, fixtureNodeID)           // node1 acked pending; node2 has not

	version, status, _, err := s.RevokeExecutor(ctx, ownerID, node2ID, nil)
	if err != nil {
		t.Fatalf("RevokeExecutor node2: %v", err)
	}
	if status != "active" {
		t.Fatalf("RevokeExecutor status = %s, want active", status)
	}
	// New active v4 (without node2) + rewritten pending v5,
	// auto-promoted because node1's pending ack carried forward.
	if version != pendingVersion+2 {
		t.Fatalf("final active version = %d, want %d (new active + rewritten pending)",
			version, pendingVersion+2)
	}
	activeVersion, active, activeHash, tighteningRev, err := s.GetActivePolicy(ctx)
	if err != nil {
		t.Fatalf("GetActivePolicy final: %v", err)
	}
	if activeVersion != version {
		t.Fatalf("active version = %d, want %d", activeVersion, version)
	}
	canonical, err := active.CanonicalHash()
	if err != nil {
		t.Fatalf("CanonicalHash final active: %v", err)
	}
	if canonical != activeHash {
		t.Fatalf("CanonicalHash(active) = %s, stored hash = %s (R6-2 invariant)", canonical, activeHash)
	}
	if _, ok := active.Executors[node2ID]; ok {
		t.Fatalf("final active policy still lists revoked node2")
	}
	if !active.Watches[0].FloorAt.Equal(fixtureFloorAt.Add(-24 * time.Hour)) {
		t.Fatalf("final floor = %v, want lowered (pending auto-promoted)", active.Watches[0].FloorAt)
	}
	if tighteningRev != revV2+1 {
		t.Fatalf("tightening_rev = %d, want %d (revoke increments once)", tighteningRev, revV2+1)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM policies WHERE status = 'pending_ack_all'`); n != 0 {
		t.Fatalf("pending rows after auto-promote = %d, want 0", n)
	}
	if got := queryString(t, s, `SELECT status FROM executors WHERE node_id = ?`, node2ID); got != "revoked" {
		t.Fatalf("node2 status = %s, want revoked", got)
	}
	// No in-place mutation: v2 row keeps its original hash/body.
	if got := queryString(t, s, `SELECT hash FROM policies WHERE version = 2`); got != hashV2 {
		t.Fatalf("v2 hash mutated to %s, want %s", got, hashV2)
	}
	// Node1's ack carried to the final active (version, hash).
	if got := queryInt(t, s, `SELECT policy_version FROM node_policy_acks WHERE node_id = ?`, fixtureNodeID); got != version {
		t.Fatalf("node1 ack version = %d, want %d", got, version)
	}
	if got := queryString(t, s, `SELECT policy_hash FROM node_policy_acks WHERE node_id = ?`, fixtureNodeID); got != activeHash {
		t.Fatalf("node1 ack hash = %s, want %s", got, activeHash)
	}
	// Sync snapshot hash invariant holds too.
	snap, err := s.GetExecSync(ctx, fixtureNodeID)
	if err != nil {
		t.Fatalf("GetExecSync: %v", err)
	}
	snapHash, err := snap.ActivePolicy.CanonicalHash()
	if err != nil {
		t.Fatalf("CanonicalHash snapshot: %v", err)
	}
	if snapHash != snap.ActivePolicyHash || snap.PendingPolicy != nil {
		t.Fatalf("snapshot hash %s vs %s, pending %v; want match and no pending",
			snapHash, snap.ActivePolicyHash, snap.PendingPolicy)
	}
}

func TestRevokeOrphansSagaAndAutoPromotesPendingAckAll(t *testing.T) {
	s, clk, _ := openPolicyStore(t)
	ctx := context.Background()
	registerNode2(t, s)
	ackActive(t, s, fixtureNodeID)
	ackActive(t, s, node2ID)

	// Node1 runs a book saga.
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	// Floor-lowering pending; node2 acks it, node1 (saga holder)
	// does not. Revoking node1 orphans the saga and unblocks
	// ack-all.
	applyFloorLowered(t, s)
	ackPending(t, s, node2ID)

	if _, _, _, err := s.RevokeExecutor(ctx, ownerID, fixtureNodeID, nil); err != nil {
		t.Fatalf("RevokeExecutor node1: %v", err)
	}
	if got := queryString(t, s, `SELECT status FROM runs WHERE run_id = ?`, run.RunID); got != "orphaned" {
		t.Fatalf("run status after revoke = %s, want orphaned", got)
	}
	if got := queryString(t, s, `SELECT phase FROM leases WHERE watch_id = ?`, fixtureWatchID); got != "idle" {
		t.Fatalf("lease phase after revoke = %s, want idle", got)
	}
	if got := queryInt(t, s, `SELECT generation FROM leases WHERE watch_id = ?`, fixtureWatchID); got != saga.Generation+1 {
		t.Fatalf("lease generation after revoke = %d, want %d", got, saga.Generation+1)
	}
	if got := queryString(t, s, `SELECT client_claim_token FROM leases WHERE watch_id = ?`, fixtureWatchID); got != "" {
		t.Fatalf("lease client_claim_token after revoke = %q, want NULL", got)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM outbox WHERE dedupe_key = ?`, "orphan:"+run.RunID); n != 1 {
		t.Fatalf("orphan outbox rows = %d, want 1", n)
	}
	// Pending auto-promoted: lowered floor now active, no pending.
	_, active, _, _, err := s.GetActivePolicy(ctx)
	if err != nil {
		t.Fatalf("GetActivePolicy: %v", err)
	}
	if !active.Watches[0].FloorAt.Equal(fixtureFloorAt.Add(-24 * time.Hour)) {
		t.Fatalf("active floor = %v, want lowered after auto-promote", active.Watches[0].FloorAt)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM policies WHERE status = 'pending_ack_all'`); n != 0 {
		t.Fatalf("pending rows = %d, want 0", n)
	}
	if got := queryString(t, s, `SELECT status FROM executors WHERE node_id = ?`, fixtureNodeID); got != "revoked" {
		t.Fatalf("node1 status = %s, want revoked", got)
	}
}

func TestRenameWatchIDActivatesAfterAckAllAndSyncs(t *testing.T) {
	s, _, _ := openPolicyStore(t)
	ctx := context.Background()
	registerNode2(t, s)
	ackActive(t, s, fixtureNodeID)
	ackActive(t, s, node2ID)

	// Rename watch_id (same target) + lower floor: FloorLowered
	// pending, not the mixed tightening rejection (R5-2b).
	_, active, _, _, err := s.GetActivePolicy(ctx)
	if err != nil {
		t.Fatalf("GetActivePolicy: %v", err)
	}
	spec := cloneSpec(t, *active)
	spec.Watches[0].WatchID = "watch-renamed"
	spec.Watches[0].FloorAt = fixtureFloorAt.Add(-24 * time.Hour)
	version, status, _, err := s.ApplyPolicy(ctx, ownerID, &spec, nil)
	if err != nil {
		t.Fatalf("ApplyPolicy rename+floor: %v", err)
	}
	if status != "pending_ack_all" {
		t.Fatalf("rename+floor status = %s (v%d), want pending_ack_all", status, version)
	}
	// Before ack-all: old watch still enabled, new row absent.
	if got := queryInt(t, s, `SELECT enabled FROM watches WHERE watch_id = ?`, fixtureWatchID); got != 1 {
		t.Fatalf("old watch enabled before ack-all = %d, want 1", got)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM watches WHERE watch_id = 'watch-renamed'`); n != 0 {
		t.Fatalf("renamed watch rows before ack-all = %d, want 0", n)
	}

	ackPending(t, s, fixtureNodeID)
	ackPending(t, s, node2ID) // ack-all promotes + syncs

	if got := queryInt(t, s, `SELECT enabled FROM watches WHERE watch_id = ?`, fixtureWatchID); got != 0 {
		t.Fatalf("old watch enabled after rename sync = %d, want 0", got)
	}
	if got := queryString(t, s, `SELECT lifecycle_state FROM watches WHERE watch_id = ?`, fixtureWatchID); got != "paused" {
		t.Fatalf("old watch lifecycle = %s, want paused", got)
	}
	if got := queryInt(t, s, `SELECT enabled FROM watches WHERE watch_id = 'watch-renamed'`); got != 1 {
		t.Fatalf("renamed watch enabled = %d, want 1", got)
	}
	if got := queryString(t, s, `SELECT lifecycle_state FROM watches WHERE watch_id = 'watch-renamed'`); got != "watching" {
		t.Fatalf("renamed watch lifecycle = %s, want watching", got)
	}
	// Permanent leases: old preserved, new created idle gen 0.
	if n := queryInt(t, s, `SELECT COUNT(*) FROM leases WHERE watch_id = ?`, fixtureWatchID); n != 1 {
		t.Fatalf("old watch lease rows = %d, want 1 (preserved)", n)
	}
	if got := queryInt(t, s, `SELECT generation FROM leases WHERE watch_id = 'watch-renamed'`); got != 0 {
		t.Fatalf("renamed watch lease generation = %d, want 0", got)
	}
	if got := queryString(t, s, `SELECT phase FROM leases WHERE watch_id = 'watch-renamed'`); got != "idle" {
		t.Fatalf("renamed watch lease phase = %s, want idle", got)
	}
}

func TestRemoveThenReAddSameTargetNewWatchIDSyncs(t *testing.T) {
	s, _, _ := openPolicyStore(t)
	ctx := context.Background()
	ackActive(t, s, fixtureNodeID)

	// Remove the watch entirely (tightening, immediate).
	spec := fixturePolicySpec()
	spec.Watches = []domain.WatchSpec{}
	version, status, _, err := s.ApplyPolicy(ctx, ownerID, &spec, nil)
	if err != nil {
		t.Fatalf("ApplyPolicy remove watch: %v", err)
	}
	if status != "active" {
		t.Fatalf("remove watch status = %s (v%d), want active", status, version)
	}
	if got := queryInt(t, s, `SELECT enabled FROM watches WHERE watch_id = ?`, fixtureWatchID); got != 0 {
		t.Fatalf("removed watch enabled = %d, want 0 (row preserved)", got)
	}

	// Re-add the same target under a new watch_id (loosening).
	readded := fixtureWatchSpec()
	readded.WatchID = "watch-readded"
	version, status, _, err = s.UpsertWatch(ctx, ownerID, readded, nil)
	if err != nil {
		t.Fatalf("UpsertWatch re-add same target: %v", err)
	}
	if status != "active" {
		t.Fatalf("re-add status = %s (v%d), want active", status, version)
	}
	if got := queryInt(t, s, `SELECT enabled FROM watches WHERE watch_id = 'watch-readded'`); got != 1 {
		t.Fatalf("re-added watch enabled = %d, want 1", got)
	}
	if got := queryString(t, s, `SELECT lifecycle_state FROM watches WHERE watch_id = 'watch-readded'`); got != "watching" {
		t.Fatalf("re-added watch lifecycle = %s, want watching", got)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM leases WHERE watch_id = 'watch-readded'`); n != 1 {
		t.Fatalf("re-added watch lease rows = %d, want 1", n)
	}
	// Historical row stays disabled forever; claim works on the
	// new watch after acking the new active policy.
	if got := queryInt(t, s, `SELECT enabled FROM watches WHERE watch_id = ?`, fixtureWatchID); got != 0 {
		t.Fatalf("historical watch enabled = %d, want 0", got)
	}
	ackActive(t, s, fixtureNodeID)
	if _, err := s.ClaimPollLease(ctx, fixtureNodeID, "watch-readded", "tok-readd", time.Minute); err != nil {
		t.Fatalf("ClaimPollLease re-added watch: %v", err)
	}
}

func TestAckRejectsWrongHashAndRegression(t *testing.T) {
	s, _, _ := openPolicyStore(t)
	ctx := context.Background()
	version, _, hash, _, err := s.GetActivePolicy(ctx)
	if err != nil {
		t.Fatalf("GetActivePolicy: %v", err)
	}
	if _, err := s.RecordPolicyAck(ctx, fixtureNodeID, version, "wrong-hash", nil); !errors.Is(err, ErrUnknownPolicyVersionHash) {
		t.Fatalf("ack wrong hash err = %v, want ErrUnknownPolicyVersionHash", err)
	}
	if _, err := s.RecordPolicyAck(ctx, fixtureNodeID, version+99, hash, nil); !errors.Is(err, ErrUnknownPolicyVersionHash) {
		t.Fatalf("ack wrong version err = %v, want ErrUnknownPolicyVersionHash", err)
	}
	ackActive(t, s, fixtureNodeID)

	// Floor-lowering pending v2; ack it, then acking the still-
	// active v1 is a regression and must be rejected.
	applyFloorLowered(t, s)
	ackPending(t, s, fixtureNodeID) // sole executor: promotes to active v2
	// Recreate the regression shape: pending v3 acked by one of
	// two executors, then that executor acks active v2.
	registerNode2(t, s) // v3 active (supersedes nothing pending), both executors
	ackActive(t, s, fixtureNodeID)
	ackActive(t, s, node2ID)
	applyFloorLowered(t, s)         // v4 pending, floor lowered again
	ackPending(t, s, fixtureNodeID) // 1/2 acks, still pending
	activeVersion, _, activeHash, _, err := s.GetActivePolicy(ctx)
	if err != nil {
		t.Fatalf("GetActivePolicy: %v", err)
	}
	if _, err := s.RecordPolicyAck(ctx, fixtureNodeID, activeVersion, activeHash, nil); !errors.Is(err, ErrPolicyAckRegression) {
		t.Fatalf("ack regression err = %v, want ErrPolicyAckRegression", err)
	}

	// Revoked executor cannot ack at all (in-tx authz).
	if _, _, _, err := s.RevokeExecutor(ctx, ownerID, node2ID, nil); err != nil {
		t.Fatalf("RevokeExecutor node2: %v", err)
	}
	activeVersion, _, activeHash, _, err = s.GetActivePolicy(ctx)
	if err != nil {
		t.Fatalf("GetActivePolicy after revoke: %v", err)
	}
	if _, err := s.RecordPolicyAck(ctx, node2ID, activeVersion, activeHash, nil); !errors.Is(err, ErrExecutorNotAuthorized) {
		t.Fatalf("ack by revoked executor err = %v, want ErrExecutorNotAuthorized", err)
	}
}

func TestWatchPauseStopsSagaAndRemovedWatchPreservesFK(t *testing.T) {
	s, clk, _ := openPolicyStore(t)
	ctx := context.Background()
	ackActive(t, s, fixtureNodeID)
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	expiresBefore := queryInt(t, s, `SELECT expires_at_ms FROM leases WHERE watch_id = ?`, fixtureWatchID)

	// Pause: versioned tightening; RenewLease must ForceStopRun
	// and not extend the lease.
	_, status, _, err := s.SetWatchEnabled(ctx, ownerID, fixtureWatchID, false, nil)
	if err != nil {
		t.Fatalf("SetWatchEnabled pause: %v", err)
	}
	if status != "active" {
		t.Fatalf("pause status = %s, want active (tightening)", status)
	}
	if got := queryInt(t, s, `SELECT enabled FROM watches WHERE watch_id = ?`, fixtureWatchID); got != 0 {
		t.Fatalf("paused watch enabled = %d, want 0", got)
	}
	if got := queryString(t, s, `SELECT lifecycle_state FROM watches WHERE watch_id = ?`, fixtureWatchID); got != "paused" {
		t.Fatalf("paused watch lifecycle = %s, want paused", got)
	}
	grant, err := s.RenewLease(ctx, fixtureNodeID, saga.LeaseID, saga.Generation, 2*time.Minute)
	if err != nil {
		t.Fatalf("RenewLease after pause: %v", err)
	}
	if !grant.ForceStopRun {
		t.Fatalf("RenewLease grant = %+v, want ForceStopRun after pause", grant)
	}
	if got := queryInt(t, s, `SELECT expires_at_ms FROM leases WHERE watch_id = ?`, fixtureWatchID); got != expiresBefore {
		t.Fatalf("lease expiry after ForceStop renew = %d, want unchanged %d", got, expiresBefore)
	}

	// Resume restores watching.
	if _, _, _, err := s.SetWatchEnabled(ctx, ownerID, fixtureWatchID, true, nil); err != nil {
		t.Fatalf("SetWatchEnabled resume: %v", err)
	}
	if got := queryString(t, s, `SELECT lifecycle_state FROM watches WHERE watch_id = ?`, fixtureWatchID); got != "watching" {
		t.Fatalf("resumed watch lifecycle = %s, want watching", got)
	}

	// Removing the watch preserves the row and every FK to it
	// (run + observation + lease), disabled forever.
	spec := fixturePolicySpec()
	spec.Watches = []domain.WatchSpec{}
	if _, _, _, err := s.ApplyPolicy(ctx, ownerID, &spec, nil); err != nil {
		t.Fatalf("ApplyPolicy remove watch: %v", err)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM watches WHERE watch_id = ?`, fixtureWatchID); n != 1 {
		t.Fatalf("removed watch rows = %d, want 1 (never deleted)", n)
	}
	if got := queryInt(t, s, `SELECT enabled FROM watches WHERE watch_id = ?`, fixtureWatchID); got != 0 {
		t.Fatalf("removed watch enabled = %d, want 0", got)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM runs WHERE run_id = ?`, run.RunID); n != 1 {
		t.Fatalf("run rows after watch removal = %d, want 1", n)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM observations WHERE watch_id = ?`, fixtureWatchID); n != 1 {
		t.Fatalf("observation rows after watch removal = %d, want 1", n)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM leases WHERE watch_id = ?`, fixtureWatchID); n != 1 {
		t.Fatalf("lease rows after watch removal = %d, want 1", n)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM pragma_foreign_key_check`); n != 0 {
		t.Fatalf("foreign_key_check violations = %d, want 0", n)
	}
}

func TestDuplicateHeldStandDown(t *testing.T) {
	s, _, _ := openPolicyStore(t)
	ctx := context.Background()
	ackActive(t, s, fixtureNodeID)
	grant := claimPoll(t, s, "tok-dup", 2*time.Minute)

	held := slot("held-1", fixtureFloorAt.Add(48*time.Hour)) // EventKey == target
	ack, _, err := s.RecordObservationAndOutbox(ctx, fixtureNodeID, grant.LeaseID, grant.Generation,
		state.ObservationInput{
			WatchID:   fixtureWatchID,
			Verdict:   domain.ObserveOpenReservable,
			Gate:      domain.GateNone,
			Slots:     []domain.Slot{targetSlot()},
			HeldSlots: []domain.Slot{held},
			RawHash:   "raw-dup-1",
		}, nil)
	if err != nil {
		t.Fatalf("RecordObservationAndOutbox duplicate held: %v", err)
	}
	if ack.WatchLifecycle != domain.LifecycleStandDown {
		t.Fatalf("ack lifecycle = %s, want stand_down", ack.WatchLifecycle)
	}
	if got := queryString(t, s, `SELECT lifecycle_state FROM watches WHERE watch_id = ?`, fixtureWatchID); got != "stand_down" {
		t.Fatalf("watch lifecycle = %s, want stand_down", got)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM outbox WHERE dedupe_key = ? AND severity = 'NOTICE'`,
		"dupheld:"+fixtureWatchID+":held-1"); n != 1 {
		t.Fatalf("dupheld NOTICE outbox rows = %d, want 1", n)
	}

	// Stand-down watch cannot be claimed after releasing.
	if _, err := s.ReleasePollLease(ctx, fixtureNodeID, grant.LeaseID, grant.Generation, nil); err != nil {
		t.Fatalf("ReleasePollLease: %v", err)
	}
	if _, err := s.ClaimPollLease(ctx, fixtureNodeID, fixtureWatchID, "tok-dup-2", time.Minute); !errors.Is(err, ErrWatchNotWatching) {
		t.Fatalf("claim stand_down watch err = %v, want ErrWatchNotWatching", err)
	}

	// With effective allow-change on (global && watch), the same
	// held slot no longer stands the watch down.
	spec := fixturePolicySpec()
	spec.GlobalAllowChangeRisk = true
	spec.Watches[0].AllowChangeRisk = true
	if _, _, _, err := s.ApplyPolicy(ctx, ownerID, &spec, nil); err != nil {
		t.Fatalf("ApplyPolicy allow-change: %v", err)
	}
	if _, _, _, err := s.SetWatchEnabled(ctx, ownerID, fixtureWatchID, true, nil); err != nil {
		t.Fatalf("SetWatchEnabled resume from stand_down: %v", err)
	}
	ackActive(t, s, fixtureNodeID)
	grant = claimPoll(t, s, "tok-dup-3", 2*time.Minute)
	ack, _, err = s.RecordObservationAndOutbox(ctx, fixtureNodeID, grant.LeaseID, grant.Generation,
		state.ObservationInput{
			WatchID:   fixtureWatchID,
			Verdict:   domain.ObserveOpenReservable,
			Gate:      domain.GateNone,
			Slots:     []domain.Slot{targetSlot()},
			HeldSlots: []domain.Slot{held},
			RawHash:   "raw-dup-2",
		}, nil)
	if err != nil {
		t.Fatalf("RecordObservationAndOutbox allow-change held: %v", err)
	}
	if ack.WatchLifecycle != domain.LifecycleWatching {
		t.Fatalf("ack lifecycle with allow-change = %s, want watching", ack.WatchLifecycle)
	}
}

func TestOutboxDedupeKeysNoFalseCollision(t *testing.T) {
	// Formula-level: every dimension changes the key.
	keys := map[string]bool{}
	add := func(key string) {
		t.Helper()
		if keys[key] {
			t.Fatalf("dedupe key collision: %q", key)
		}
		keys[key] = true
	}
	add(obsOutboxDedupeKey("watch-1", domain.ObserveSoldOut, "raw-1"))
	add(obsOutboxDedupeKey("watch-1", domain.ObserveOpenReservable, "raw-1")) // verdict differs
	add(obsOutboxDedupeKey("watch-2", domain.ObserveSoldOut, "raw-1"))        // watch differs
	add(obsOutboxDedupeKey("watch-1", domain.ObserveSoldOut, "raw-2"))        // raw hash differs
	add(bookedOutboxDedupeKey("watch-1", "run-1"))
	add(driftOutboxDedupeKey("watch-1", "obs-1", "maybe_site_changed"))
	add(driftOutboxDedupeKey("watch-1", "run-1", "maybe_site_changed"))
	add(approvalOutboxDedupeKey("approval-1"))
	add(pauseOutboxDedupeKey("pause-1"))
	add(orphanOutboxDedupeKey("run-1"))
	add(dupHeldOutboxDedupeKey("watch-1", "held-1"))
	add(changerAlertOutboxDedupeKey("weversejp", "acct-1", time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)))
	add(changerAlertOutboxDedupeKey("weversejp", "acct-1", time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)))

	// Integration: identical observation dedupes; a different
	// verdict with the same raw hash does not.
	s, _, _ := openPolicyStore(t)
	ctx := context.Background()
	ackActive(t, s, fixtureNodeID)
	grant := claimPoll(t, s, "tok-obs", 2*time.Minute)
	record := func(verdict domain.ObserveVerdict, rawHash string) state.ObservationAck {
		t.Helper()
		ack, _, err := s.RecordObservationAndOutbox(ctx, fixtureNodeID, grant.LeaseID, grant.Generation,
			state.ObservationInput{
				WatchID: fixtureWatchID, Verdict: verdict, Gate: domain.GateNone,
				RawHash: rawHash,
			}, nil)
		if err != nil {
			t.Fatalf("RecordObservationAndOutbox %s/%s: %v", verdict, rawHash, err)
		}
		return ack
	}
	if ack := record(domain.ObserveSoldOut, "raw-x"); ack.DedupedOutbox {
		t.Fatalf("first observation DedupedOutbox = true, want false")
	}
	if ack := record(domain.ObserveSoldOut, "raw-x"); !ack.DedupedOutbox {
		t.Fatalf("identical observation DedupedOutbox = false, want true")
	}
	if ack := record(domain.ObserveOpenNotReservable, "raw-x"); ack.DedupedOutbox {
		t.Fatalf("different-verdict observation DedupedOutbox = true, want false (no false collision)")
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM outbox WHERE kind = 'observation'`); n != 2 {
		t.Fatalf("observation outbox rows = %d, want 2", n)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM observations WHERE watch_id = ?`, fixtureWatchID); n != 3 {
		t.Fatalf("observation rows = %d, want 3 (every observation recorded)", n)
	}
	// Drift: maybe_site_changed enqueues a NOTICE drift row.
	record(domain.ObserveMaybeSiteChanged, "raw-drift")
	if n := queryInt(t, s, `SELECT COUNT(*) FROM outbox WHERE kind = 'drift' AND severity = 'NOTICE'`); n != 1 {
		t.Fatalf("drift NOTICE rows = %d, want 1", n)
	}
}

// --- extra coverage beyond the PLAN-named tests ---------------------

func TestPolicyBootstrapAndExecSyncSnapshot(t *testing.T) {
	s, _, _ := openPolicyStore(t)
	ctx := context.Background()
	// Bootstrap is a no-op once policies exist.
	spec := fixturePolicySpec()
	spec.DefaultMode = domain.PolicyModeAuto
	if err := s.BootstrapPolicyIfEmpty(ctx, &spec); err != nil {
		t.Fatalf("second BootstrapPolicyIfEmpty: %v", err)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM policies`); n != 1 {
		t.Fatalf("policy rows after second bootstrap = %d, want 1", n)
	}

	ackActive(t, s, fixtureNodeID)
	snap, err := s.GetExecSync(ctx, fixtureNodeID)
	if err != nil {
		t.Fatalf("GetExecSync: %v", err)
	}
	if snap.SelfNodeID != fixtureNodeID || snap.ActivePolicyVersion != 1 ||
		snap.PendingPolicy != nil || snap.SelfPartitionQuotaCap != 1 ||
		!snap.SelfEnableTakeover || len(snap.SelfAccounts) != 1 ||
		len(snap.Watches) != 1 || snap.Watches[0].Spec.WatchID != fixtureWatchID ||
		snap.Watches[0].LifecycleState != domain.LifecycleWatching {
		t.Fatalf("snapshot = %+v, want fixture self/active/watch", snap)
	}
	if _, err := s.GetExecSync(ctx, "node-unknown"); !errors.Is(err, ErrExecutorNotAuthorized) {
		t.Fatalf("GetExecSync unknown err = %v, want ErrExecutorNotAuthorized", err)
	}
	// ListWatches account filtering fails closed (review B1):
	// nil=none and empty=none — nil is what an empty authz
	// account binding resolves to, so it must never list all.
	// Only an explicit sole ["*"] lists all accounts (owner
	// view); a mixed ["*", x] is not a wildcard.
	for _, tc := range []struct {
		name    string
		allowed []string
		want    int
	}{
		{"nil", nil, 0},
		{"empty", []string{}, 0},
		{"wildcard", []string{"*"}, 1},
		{"exact account", []string{fixtureAccountID}, 1},
		{"other account", []string{"acct-other"}, 0},
		{"mixed wildcard other", []string{"*", "acct-other"}, 0},
		{"mixed wildcard exact", []string{"*", fixtureAccountID}, 1},
	} {
		got, err := s.ListWatches(ctx, tc.allowed)
		if err != nil || len(got) != tc.want {
			t.Fatalf("ListWatches %s (%v) = %v, %v; want %d watch(es)",
				tc.name, tc.allowed, got, err, tc.want)
		}
	}
}

func TestPolicyMixedTightenAndFloorLowerRejected(t *testing.T) {
	s, _, _ := openPolicyStore(t)
	ctx := context.Background()
	spec := fixturePolicySpec()
	spec.DefaultMode = domain.PolicyModeNotify // tightening ASK->NOTIFY
	spec.Watches[0].FloorAt = fixtureFloorAt.Add(-time.Hour)
	if _, _, _, err := s.ApplyPolicy(ctx, ownerID, &spec, nil); !errors.Is(err, ErrPolicyMixedTightenAndFloorLower) {
		t.Fatalf("mixed apply err = %v, want ErrPolicyMixedTightenAndFloorLower", err)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM policies`); n != 1 {
		t.Fatalf("policy rows after mixed rejection = %d, want 1 (rolled back)", n)
	}
}

func TestExecutorResurrectionClearsAck(t *testing.T) {
	s, _, _ := openPolicyStore(t)
	ctx := context.Background()
	registerNode2(t, s)
	ackActive(t, s, fixtureNodeID)
	ackActive(t, s, node2ID)
	if _, _, _, err := s.RevokeExecutor(ctx, ownerID, node2ID, nil); err != nil {
		t.Fatalf("RevokeExecutor node2: %v", err)
	}
	// Re-registering the revoked node resurrects it; its stale
	// ack is gone, so it cannot claim until it re-acks.
	registerNode2(t, s)
	if got := queryString(t, s, `SELECT status FROM executors WHERE node_id = ?`, node2ID); got != "active" {
		t.Fatalf("resurrected node2 status = %s, want active", got)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM node_policy_acks WHERE node_id = ?`, node2ID); n != 0 {
		t.Fatalf("resurrected node2 ack rows = %d, want 0", n)
	}
	if _, err := s.ClaimPollLease(ctx, node2ID, fixtureWatchID, "tok-res", time.Minute); !errors.Is(err, ErrPolicyAckMismatch) {
		t.Fatalf("claim before re-ack err = %v, want ErrPolicyAckMismatch", err)
	}
	ackActive(t, s, node2ID)
	if _, err := s.ClaimPollLease(ctx, node2ID, fixtureWatchID, "tok-res", time.Minute); err != nil {
		t.Fatalf("claim after re-ack: %v", err)
	}
}

func TestWatchIdentityLockedByActiveRun(t *testing.T) {
	s, clk, _ := openPolicyStore(t)
	ctx := context.Background()
	ackActive(t, s, fixtureNodeID)
	promoteBook(t, s, clk, state.LeaseGrant{})

	retargeted := fixtureWatchSpec()
	retargeted.TargetKey = "event-other"
	if _, _, _, err := s.UpsertWatch(ctx, ownerID, retargeted, nil); !errors.Is(err, ErrWatchIdentityLockedByActiveRun) {
		t.Fatalf("retarget with active run err = %v, want ErrWatchIdentityLockedByActiveRun", err)
	}
	if got := queryString(t, s, `SELECT target_key FROM watches WHERE watch_id = ?`, fixtureWatchID); got != fixtureTargetKey {
		t.Fatalf("watch target after rejected retarget = %s, want %s (rolled back)", got, fixtureTargetKey)
	}
}

func TestWatchResumeRejectsBooked(t *testing.T) {
	s, _, _ := openPolicyStore(t)
	ctx := context.Background()
	execSQL(t, s, `UPDATE watches SET lifecycle_state = 'booked', booked_held_id = 'held-9' WHERE watch_id = ?`, fixtureWatchID)
	if _, _, _, err := s.SetWatchEnabled(ctx, ownerID, fixtureWatchID, true, nil); !errors.Is(err, ErrWatchAlreadyBooked) {
		t.Fatalf("resume booked err = %v, want ErrWatchAlreadyBooked", err)
	}
}

func TestOutboxClaimRetryDeadLetter(t *testing.T) {
	s, clk, _ := openPolicyStore(t)
	ctx := context.Background()
	ackActive(t, s, fixtureNodeID)
	grant := claimPoll(t, s, "tok-outbox", 2*time.Minute)
	if _, _, err := s.RecordObservationAndOutbox(ctx, fixtureNodeID, grant.LeaseID, grant.Generation,
		state.ObservationInput{WatchID: fixtureWatchID, Verdict: domain.ObserveSoldOut,
			Gate: domain.GateNone, RawHash: "raw-outbox"}, nil); err != nil {
		t.Fatalf("RecordObservationAndOutbox: %v", err)
	}
	if n, err := s.CountPendingOutbox(ctx); err != nil || n != 1 {
		t.Fatalf("CountPendingOutbox = %d, %v; want 1", n, err)
	}
	claimed, err := s.ClaimPendingOutbox(ctx, 10, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimPendingOutbox = %v, %v; want 1 row", claimed, err)
	}
	// Already claimed: not claimable again until the claim expires.
	again, err := s.ClaimPendingOutbox(ctx, 10, time.Minute)
	if err != nil || len(again) != 0 {
		t.Fatalf("second ClaimPendingOutbox = %v, %v; want none", again, err)
	}
	// Retry reschedules; after the retry time it is claimable.
	if err := s.MarkOutboxRetryOrDeadLetter(ctx, claimed[0].OutboxID, clk.Now().Add(time.Hour), 2); err != nil {
		t.Fatalf("MarkOutboxRetryOrDeadLetter retry: %v", err)
	}
	if again, err := s.ClaimPendingOutbox(ctx, 10, time.Minute); err != nil || len(again) != 0 {
		t.Fatalf("claim before retry time = %v, %v; want none", again, err)
	}
	clk.Advance(2 * time.Hour)
	claimed, err = s.ClaimPendingOutbox(ctx, 10, time.Minute)
	if err != nil || len(claimed) != 1 || claimed[0].AttemptCount != 1 {
		t.Fatalf("claim after retry time = %+v, %v; want 1 row attempt 1", claimed, err)
	}
	// Second failure at maxAttempts=2 dead-letters.
	if err := s.MarkOutboxRetryOrDeadLetter(ctx, claimed[0].OutboxID, clk.Now(), 2); err != nil {
		t.Fatalf("MarkOutboxRetryOrDeadLetter dead-letter: %v", err)
	}
	if got := queryString(t, s, `SELECT status FROM outbox WHERE outbox_id = ?`, claimed[0].OutboxID); got != "dead_letter" {
		t.Fatalf("outbox status = %s, want dead_letter", got)
	}
	if err := s.MarkOutboxSent(ctx, claimed[0].OutboxID); !errors.Is(err, ErrOutboxNotPending) {
		t.Fatalf("MarkOutboxSent dead-letter err = %v, want ErrOutboxNotPending", err)
	}
	if err := s.MarkOutboxSent(ctx, "outbox-missing"); !errors.Is(err, ErrOutboxNotFound) {
		t.Fatalf("MarkOutboxSent missing err = %v, want ErrOutboxNotFound", err)
	}
}

func TestPolicyApplyIdempotentReplayAndZeroExecutorFloorLower(t *testing.T) {
	s, _, _ := openPolicyStore(t)
	ctx := context.Background()
	idem := &IdemMeta{PrincipalID: ownerID, Endpoint: "POST /v1/policy/apply",
		Key: "idem-1", RequestHash: "hash-1", Cacheable: true}
	spec := fixturePolicySpec()
	spec.DefaultMode = domain.PolicyModeAuto
	v1, _, replay, err := s.ApplyPolicy(ctx, ownerID, &spec, idem)
	if err != nil || replay.Replayed {
		t.Fatalf("first ApplyPolicy = v%d replay=%v err=%v", v1, replay.Replayed, err)
	}
	spec2 := fixturePolicySpec()
	spec2.DefaultMode = domain.PolicyModeAuto
	v2, _, replay, err := s.ApplyPolicy(ctx, ownerID, &spec2, idem)
	if err != nil || !replay.Replayed || v2 != v1 {
		t.Fatalf("replayed ApplyPolicy = v%d replay=%v err=%v, want v%d replayed", v2, replay.Replayed, err, v1)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM policies`); n != 2 {
		t.Fatalf("policy rows after replay = %d, want 2 (no re-execution)", n)
	}

	// Remove the sole executor (tightening), then a floor-lowering
	// activates immediately: zero active executors to ack.
	noExec := fixturePolicySpec()
	noExec.DefaultMode = domain.PolicyModeAuto
	noExec.Executors = map[string]domain.ExecutorPolicy{}
	if _, _, _, err := s.ApplyPolicy(ctx, ownerID, &noExec, nil); err != nil {
		t.Fatalf("ApplyPolicy remove sole executor: %v", err)
	}
	lowered := cloneSpec(t, noExec)
	lowered.Watches[0].FloorAt = fixtureFloorAt.Add(-24 * time.Hour)
	_, status, _, err := s.ApplyPolicy(ctx, ownerID, &lowered, nil)
	if err != nil {
		t.Fatalf("ApplyPolicy floor-lowered zero executors: %v", err)
	}
	if status != "active" {
		t.Fatalf("zero-executor floor-lowering status = %s, want active immediately", status)
	}
}

func TestRevokeToZeroAutoPromotesPending(t *testing.T) {
	s, _, _ := openPolicyStore(t)
	ctx := context.Background()
	ackActive(t, s, fixtureNodeID)
	applyFloorLowered(t, s) // pending; sole executor has not acked
	if _, _, _, err := s.RevokeExecutor(ctx, ownerID, fixtureNodeID, nil); err != nil {
		t.Fatalf("RevokeExecutor sole executor: %v", err)
	}
	_, active, _, _, err := s.GetActivePolicy(ctx)
	if err != nil {
		t.Fatalf("GetActivePolicy: %v", err)
	}
	if !active.Watches[0].FloorAt.Equal(fixtureFloorAt.Add(-24 * time.Hour)) {
		t.Fatalf("active floor = %v, want lowered (auto-promoted at zero executors)",
			active.Watches[0].FloorAt)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM policies WHERE status = 'pending_ack_all'`); n != 0 {
		t.Fatalf("pending rows = %d, want 0", n)
	}
}

func TestPrincipalAndTargetSwapSync(t *testing.T) {
	s, _, _ := openPolicyStore(t)
	ctx := context.Background()
	registerNode2(t, s)
	// Swap principals between the two listed executors.
	_, active, _, _, err := s.GetActivePolicy(ctx)
	if err != nil {
		t.Fatalf("GetActivePolicy: %v", err)
	}
	spec := cloneSpec(t, *active)
	e1 := spec.Executors[fixtureNodeID]
	e2 := spec.Executors[node2ID]
	e1.PrincipalID, e2.PrincipalID = e2.PrincipalID, e1.PrincipalID
	spec.Executors[fixtureNodeID] = e1
	spec.Executors[node2ID] = e2
	if _, _, _, err := s.ApplyPolicy(ctx, ownerID, &spec, nil); err != nil {
		t.Fatalf("ApplyPolicy principal swap: %v", err)
	}
	if got := queryString(t, s, `SELECT principal_id FROM executors WHERE node_id = ?`, fixtureNodeID); got != principal2ID {
		t.Fatalf("node1 principal after swap = %s, want %s", got, principal2ID)
	}
	// Principal reuse by a different node after revocation is a
	// conflict (UNIQUE(principal_id), no partial index).
	if _, _, _, err := s.RevokeExecutor(ctx, ownerID, node2ID, nil); err != nil {
		t.Fatalf("RevokeExecutor node2: %v", err)
	}
	reuse := domain.ExecutorPolicy{
		PrincipalID: fixturePrincipalID, // node2's principal after the swap
		NodeID:      "node-fixture-3",
		Accounts:    []string{fixtureAccountID},
		Providers:   []string{fixtureProvider},
	}
	if _, _, _, err := s.RegisterExecutor(ctx, ownerID, reuse, nil); !errors.Is(err, ErrExecutorPrincipalConflict) {
		t.Fatalf("register reusing revoked principal err = %v, want ErrExecutorPrincipalConflict", err)
	}

	// Swap target keys between two enabled watches in one apply.
	watch2 := fixtureWatchSpec()
	watch2.WatchID = "watch-second"
	watch2.TargetKey = "event-second"
	if _, _, _, err := s.UpsertWatch(ctx, ownerID, watch2, nil); err != nil {
		t.Fatalf("UpsertWatch second watch: %v", err)
	}
	_, active, _, _, err = s.GetActivePolicy(ctx)
	if err != nil {
		t.Fatalf("GetActivePolicy: %v", err)
	}
	spec = cloneSpec(t, *active)
	for i := range spec.Watches {
		switch spec.Watches[i].WatchID {
		case fixtureWatchID:
			spec.Watches[i].TargetKey = "event-second"
		case "watch-second":
			spec.Watches[i].TargetKey = fixtureTargetKey
		}
	}
	if _, _, _, err := s.ApplyPolicy(ctx, ownerID, &spec, nil); err != nil {
		t.Fatalf("ApplyPolicy target swap: %v", err)
	}
	if got := queryString(t, s, `SELECT target_key FROM watches WHERE watch_id = ?`, fixtureWatchID); got != "event-second" {
		t.Fatalf("fixture watch target after swap = %s, want event-second", got)
	}
}

func TestExecSyncResumableOrphansAndCache(t *testing.T) {
	s, _, _ := openPolicyStore(t)
	ctx := context.Background()
	ackActive(t, s, fixtureNodeID)
	insertRun(t, s, "run-awaiting", fixtureWatchID, "awaiting_approval")
	insertRun(t, s, "run-orphan", fixtureWatchID, "orphaned")
	now := s.nowMS()
	execSQL(t, s, `INSERT INTO approvals
		(approval_id, run_id, watch_id, account_id, kind, target_hash, preimage_json,
		 status, requested_at_ms, expires_at_ms, retain_until_ms)
		VALUES ('approval-1', 'run-awaiting', ?, ?, 'compile_down', 'th', '{}',
		        'approved', ?, ?, ?)`,
		fixtureWatchID, fixtureAccountID, now, now+3600000, now+86400000)
	execSQL(t, s, `INSERT INTO observe_act_cache
		(cache_id, provider, account_id, action_key, params_hash, target_hash,
		 recipe_json, human_gates_json, approval_id, approval_hash, created_at_ms)
		VALUES ('cache-1', ?, ?, 'act', 'ph', 'th',
		        '{"action_key":"act","steps":[],"recipe_hash":"rh"}', '["captcha"]',
		        'approval-1', 'ah', ?)`,
		fixtureProvider, fixtureAccountID, now)
	// Cache entry for another account must not leak into sync.
	execSQL(t, s, `INSERT INTO observe_act_cache
		(cache_id, provider, account_id, action_key, params_hash, target_hash,
		 recipe_json, human_gates_json, approval_id, approval_hash, created_at_ms)
		VALUES ('cache-2', ?, 'acct-other', 'act', 'ph', 'th',
		        '{"action_key":"act","steps":[],"recipe_hash":"rh"}', '[]',
		        'approval-1', 'ah', ?)`,
		fixtureProvider, now)

	snap, err := s.GetExecSync(ctx, fixtureNodeID)
	if err != nil {
		t.Fatalf("GetExecSync: %v", err)
	}
	if len(snap.ResumableRuns) != 1 || snap.ResumableRuns[0].RunID != "run-awaiting" {
		t.Fatalf("ResumableRuns = %+v, want [run-awaiting]", snap.ResumableRuns)
	}
	if len(snap.UnresolvedOrphans) != 1 || snap.UnresolvedOrphans[0].RunID != "run-orphan" {
		t.Fatalf("UnresolvedOrphans = %+v, want [run-orphan]", snap.UnresolvedOrphans)
	}
	if len(snap.CacheEntries) != 1 || snap.CacheEntries[0].CacheID != "cache-1" ||
		len(snap.CacheEntries[0].CarriedGates) != 1 {
		t.Fatalf("CacheEntries = %+v, want [cache-1 with 1 gate]", snap.CacheEntries)
	}
}
