// Two-phase non-ABA leases (PLAN.md Rev 7, T1.2; B5, B9, O2, O3,
// R4-2, R4-3, R4-5, R4-10). One permanent leases row per watch;
// generation only ever increments, lease_id is re-minted on every
// claim/resume, and at most one saga runs per (lease_id, generation).
//
// Clock safety (O3): a lease is takeover-eligible only when BOTH the
// wall clock has reached expires_at_ms AND monotonic time since the
// grant/renew anchor has reached lease_ttl_ms. A forward wall jump
// therefore cannot make a live lease look expired, and a backward
// jump cannot resurrect one the executor has already fenced itself
// from. After a coordinator restart there is no anchor, so the
// anchor falls back to processStartMono: pre-restart leases get a
// full TTL of grace measured from process start (TestRestartGraceFullTTL).
//
// Anchors live in a package-level registry keyed by a weak pointer
// to the Store, because T1.2 is add-files-only and Store (T1.1) has
// no anchor field. The registry value never references the Store, so
// a closed, unreachable Store is collectable and its entry is pruned
// on the next access. Production runs exactly one Store; a second
// Store over the same DB in one process would anchor independently
// and fall back to its own processStartMono, which is conservative
// only if it opened before the grant — do not run two Stores over
// one coordinator DB. Folding the map into Store is a T1.3 cleanup.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
	"weak"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/policy"
	"slot-sniper/internal/state"
)

// Lease/changer sentinel errors. Callers (rpc layer) map these to
// HTTP statuses; every rejection below wraps exactly one sentinel so
// errors.Is decides, never message text.
var (
	// ErrClockUnsynced: coordinator wall clock not NTP-synchronized
	// (or no checker wired — nil fails closed). Lease expiry math on
	// an unsynced no-RTC host is unsafe, so claims/promotes/resumes/
	// sweeps and destructive changer ops refuse. Force-release and
	// plain release bypass it: cleanup must always be possible.
	ErrClockUnsynced = errors.New("store: coordinator clock not synchronized")
	// ErrInvalidLeaseRequest: empty IDs/token, non-positive TTL, or
	// an incoherent PromoteToSagaReq field combination.
	ErrInvalidLeaseRequest = errors.New("store: invalid lease request")
	ErrWatchNotFound       = errors.New("store: watch not found")
	ErrLeaseNotFound       = errors.New("store: lease not found")
	ErrRunNotFound         = errors.New("store: run not found")
	ErrNoActivePolicy      = errors.New("store: no active policy")
	// ErrExecutorNotAuthorized: executor missing, revoked, not bound
	// to the watch's (account, provider), or lacking takeover
	// capability the watch requires. Re-checked in-tx on every call,
	// including retry dedupe, so revocation/narrowing takes effect
	// immediately (R4-6 principle).
	ErrExecutorNotAuthorized = errors.New("store: executor not authorized for watch")
	// ErrPolicyAckMismatch: executor's ack matches neither the active
	// policy nor (where allowed) the pending_ack_all policy.
	ErrPolicyAckMismatch = errors.New("store: policy ack does not match active policy")
	// ErrWatchNotWatching: watch disabled, lifecycle not 'watching',
	// absent from the active policy, or DB identity disagrees with
	// the active policy watch spec.
	ErrWatchNotWatching = errors.New("store: watch not enabled and watching")
	// ErrLeaseHeld: lease is in polling/saga and not dual-clock expired.
	ErrLeaseHeld = errors.New("store: lease held")
	// ErrLeaseFenced: (lease_id, holder, generation, phase) does not
	// match the caller's fencing token.
	ErrLeaseFenced = errors.New("store: lease fenced")
	// ErrLeaseExpired: fencing token matches but wall expiry passed;
	// the caller must re-claim (which re-checks eligibility).
	ErrLeaseExpired = errors.New("store: lease expired")
	// ErrBlockingRun: the exact blocking/unresolved-run guard
	// (PLAN §1.4) found a run on this watch or (provider, account).
	ErrBlockingRun = errors.New("store: blocking run on watch or account")
	// ErrOrphanVerifyRequired additionally wraps ErrBlockingRun when
	// a blocker is an unresolved orphan: only a verify_only saga
	// naming that orphan may proceed (O2).
	ErrOrphanVerifyRequired = errors.New("store: unresolved orphan requires verify-only")
	ErrQuotaExceeded        = errors.New("store: watch global quota exceeded")
	// ErrObservationInvalid: observation missing, wrong watch, stale
	// (>30s promote / >15s changer), future-dated, predates the poll
	// claim, or verdict/gate not open_reservable/none.
	ErrObservationInvalid         = errors.New("store: observation invalid or stale")
	ErrTargetSlotNotInObservation = errors.New("store: target slot not in observation")
	ErrTargetNotReservable        = errors.New("store: target slot not reservable")
	ErrTargetAtOrBeforeFloor      = errors.New("store: target slot at or before floor")
	ErrHeldNotInObservation       = errors.New("store: held slot not in observation")
	ErrDuplicateHeldStandDown     = errors.New("store: duplicate held reservation for target")
	ErrTargetNotBetter            = errors.New("store: target not strictly better than held")
	ErrPolicyBlocked              = errors.New("store: policy evaluation blocks action")
	ErrRunNotResumable            = errors.New("store: run not in a resumable status")
	ErrApprovalNotResumable       = errors.New("store: approval not approved, unconsumed, unexpired, and preimage-matching")
	ErrPauseNotResumable          = errors.New("store: pause not resumed by owner within pause budget")
	ErrChangerLeaseHeld           = errors.New("store: changer lease already held for account")
	ErrDeletePermitAlreadyIssued  = errors.New("store: delete permit already issued for held reservation")
	ErrPermitNotConsumable        = errors.New("store: delete permit not in issued state for this run and held reservation")
	ErrChangerNotHeld             = errors.New("store: changer lease not held as specified")
)

// --- monotonic grant anchors -------------------------------------------

// leaseAnchor binds a monotonic grant/renew instant to the exact
// lease identity it was granted for, so a stale clear or a
// not-yet-visible grant can never be mistaken for the current
// holder's anchor.
type leaseAnchor struct {
	leaseID    string
	generation int64
	mono       time.Duration
}

type leaseAnchors struct {
	mu      sync.Mutex
	byWatch map[string]leaseAnchor
}

// anchorRegistry maps weak.Pointer[Store] -> *leaseAnchors.
var anchorRegistry sync.Map

func (s *Store) anchors() *leaseAnchors {
	// Prune entries whose Store has been collected. The value holds
	// no reference back to the Store, so this cannot keep it alive.
	anchorRegistry.Range(func(k, _ any) bool {
		if k.(weak.Pointer[Store]).Value() == nil {
			anchorRegistry.Delete(k)
		}
		return true
	})
	actual, _ := anchorRegistry.LoadOrStore(weak.Make(s),
		&leaseAnchors{byWatch: make(map[string]leaseAnchor)})
	return actual.(*leaseAnchors)
}

// anchorLease records the monotonic grant/renew instant for the
// exact (leaseID, generation) being granted. It is called INSIDE
// the granting tx, on the success path after the lease UPDATE:
// anchoring after commit left a window where a forward wall jump
// plus a concurrent sweep/takeover judged expiry against the
// previous grant's anchor (or process start). If the tx then rolls
// back, the record is a newer anchor for the old lease, which only
// delays takeover (see dualClockExpired). Eligibility failures
// return before this call and never anchor.
func (s *Store) anchorLease(watchID, leaseID string, generation int64) {
	a := s.anchors()
	a.mu.Lock()
	a.byWatch[watchID] = leaseAnchor{leaseID: leaseID, generation: generation, mono: s.mono.NowMono()}
	a.mu.Unlock()
}

// clearAnchor deletes the anchor only if it still belongs to the
// swept/released lease. It runs after that tx commits (clearing
// inside the tx would, on rollback, drop a live lease's anchor and
// re-open premature takeover via the process-start fallback); the
// identity match makes a stale clear landing after a re-claim a
// no-op instead of deleting the new holder's anchor.
func (s *Store) clearAnchor(watchID, leaseID string, generation int64) {
	a := s.anchors()
	a.mu.Lock()
	if cur, ok := a.byWatch[watchID]; ok && cur.leaseID == leaseID && cur.generation == generation {
		delete(a.byWatch, watchID)
	}
	a.mu.Unlock()
}

// dualClockExpired reports whether a non-idle lease may be taken
// over / swept: wall expiry reached AND monotonic elapsed since the
// grant anchor (or process start, after restart) >= lease TTL.
//
// Anchor identity decides which instant may be used:
//   - exact (leaseID, generation) match: that grant's anchor;
//   - no record: pre-restart lease, processStartMono grace;
//   - record from an OLDER generation (or same generation, other
//     lease): the DB lease is newer than the anchor we can see, so
//     its true grant instant is unknown — not expired, conservative;
//   - record from a NEWER generation: an in-flight or rolled-back
//     grant attempt anchored inside its tx. Its mono instant is
//     still a lower bound on any takeover of the DB lease, so
//     expiry is judged from it — delaying takeover by at most one
//     TTL from the attempt instead of forever after a rollback.
func (s *Store) dualClockExpired(l leaseRow, nowMS int64) bool {
	if l.Phase == domain.LeaseIdle || nowMS < l.ExpiresAtMS {
		return false
	}
	a := s.anchors()
	a.mu.Lock()
	anchor, ok := a.byWatch[l.WatchID]
	a.mu.Unlock()
	var since time.Duration
	switch {
	case !ok:
		since = s.processStartMono
	case anchor.leaseID == l.LeaseID && anchor.generation == l.Generation:
		since = anchor.mono
	case anchor.generation > l.Generation:
		since = anchor.mono
	default:
		return false
	}
	return s.mono.NowMono()-since >= time.Duration(l.LeaseTTLMS)*time.Millisecond
}

// checkClockSync fails closed on a nil checker, a checker error, or
// an unsynchronized report.
func (s *Store) checkClockSync() error {
	if s.clockSync == nil {
		return fmt.Errorf("%w: no checker wired", ErrClockUnsynced)
	}
	ok, err := s.clockSync.IsSynchronized()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrClockUnsynced, err)
	}
	if !ok {
		return ErrClockUnsynced
	}
	return nil
}

// --- row types and loaders ---------------------------------------------

type leaseRow struct {
	WatchID          string
	LeaseID          string
	HolderNodeID     sql.NullString
	ClientClaimToken sql.NullString
	Generation       int64
	SagaCompletedGen int64
	Phase            domain.LeasePhase
	ActiveRunID      sql.NullString
	ClaimedAtMS      int64
	LeaseTTLMS       int64
	ExpiresAtMS      int64
	UpdatedAtMS      int64
}

type watchRow struct {
	WatchID          string
	Provider         string
	AccountID        string
	TargetKey        string
	Enabled          bool
	Lifecycle        domain.WatchLifecycle
	BookedHeldID     sql.NullString
	Mode             domain.PolicyMode
	FloorAtMS        int64
	AllowChangeRisk  bool
	AlertOnly        bool
	RequiresTakeover bool
}

type executorRow struct {
	NodeID         string
	Accounts       []string
	Providers      []string
	EnableTakeover bool
	Status         string
}

func (e executorRow) allows(accountID, provider string) bool {
	accountOK := slices.Contains(e.Accounts, accountID) ||
		(len(e.Accounts) == 1 && e.Accounts[0] == "*")
	return accountOK && slices.Contains(e.Providers, provider)
}

type policyRow struct {
	Version       int64
	Hash          string
	TighteningRev int64
	Spec          domain.PolicySpec
}

type runRow struct {
	RunID                 string
	WatchID               string
	RunKind               domain.RunKind
	ExecutorNodeID        string
	ObsID                 sql.NullString
	Provider              string
	AccountID             string
	LeaseID               string
	LeaseGeneration       int64
	PolicyVersion         int64
	PolicyHash            string
	FloorAtMS             int64
	TargetSlotID          string
	TargetStartsAtMS      int64
	HeldIDBefore          sql.NullString
	VerifiedHeldID        sql.NullString
	VerifiedAtMS          sql.NullInt64
	VerifiedEvidenceHash  sql.NullString
	Status                domain.RunStatus
	MaxTierReached        domain.Tier
	TotalPausedMS         int64
	MaxTotalPauseMS       int64
	ReplayForbidden       bool
	OrphanResolvedByRunID sql.NullString
	OrphanClearedByOwner  sql.NullString
	CreatedAtMS           int64
	UpdatedAtMS           int64
}

func (r runRow) record() state.RunRecord {
	rec := state.RunRecord{
		RunID: r.RunID, WatchID: r.WatchID, RunKind: r.RunKind,
		ExecutorNodeID: r.ExecutorNodeID, Provider: r.Provider,
		AccountID: r.AccountID, LeaseID: r.LeaseID,
		LeaseGeneration: r.LeaseGeneration, PolicyVersion: r.PolicyVersion,
		PolicyHash: r.PolicyHash, FloorAt: domain.FromUnixMilliUTC(r.FloorAtMS),
		TargetSlotID:   r.TargetSlotID,
		TargetStartsAt: domain.FromUnixMilliUTC(r.TargetStartsAtMS),
		HeldIDBefore:   r.HeldIDBefore.String, VerifiedHeldID: r.VerifiedHeldID.String,
		VerifiedEvidenceHash: r.VerifiedEvidenceHash.String,
		Status:               r.Status, MaxTierReached: r.MaxTierReached,
		TotalPausedMS: r.TotalPausedMS, MaxTotalPauseMS: r.MaxTotalPauseMS,
		ReplayForbidden:       r.ReplayForbidden,
		OrphanResolvedByRunID: r.OrphanResolvedByRunID.String,
		OrphanClearedByOwner:  r.OrphanClearedByOwner.String,
		CreatedAt:             domain.FromUnixMilliUTC(r.CreatedAtMS),
		UpdatedAt:             domain.FromUnixMilliUTC(r.UpdatedAtMS),
	}
	if r.VerifiedAtMS.Valid {
		t := domain.FromUnixMilliUTC(r.VerifiedAtMS.Int64)
		rec.VerifiedAt = &t
	}
	return rec
}

const leaseCols = `watch_id, lease_id, holder_node_id, client_claim_token,
	generation, saga_completed_gen, phase, active_run_id,
	claimed_at_ms, lease_ttl_ms, expires_at_ms, updated_at_ms`

func scanLease(row interface{ Scan(...any) error }) (leaseRow, error) {
	var l leaseRow
	var phase string
	err := row.Scan(&l.WatchID, &l.LeaseID, &l.HolderNodeID, &l.ClientClaimToken,
		&l.Generation, &l.SagaCompletedGen, &phase, &l.ActiveRunID,
		&l.ClaimedAtMS, &l.LeaseTTLMS, &l.ExpiresAtMS, &l.UpdatedAtMS)
	l.Phase = domain.LeasePhase(phase)
	return l, err
}

func loadLeaseByWatch(ctx context.Context, tx *sql.Tx, watchID string) (leaseRow, error) {
	l, err := scanLease(tx.QueryRowContext(ctx,
		`SELECT `+leaseCols+` FROM leases WHERE watch_id = ?`, watchID))
	if errors.Is(err, sql.ErrNoRows) {
		return leaseRow{}, fmt.Errorf("%w: watch %s has no permanent lease row", ErrLeaseNotFound, watchID)
	}
	if err != nil {
		return leaseRow{}, fmt.Errorf("store: load lease: %w", err)
	}
	return l, nil
}

func loadLeaseByID(ctx context.Context, tx *sql.Tx, leaseID string) (leaseRow, error) {
	l, err := scanLease(tx.QueryRowContext(ctx,
		`SELECT `+leaseCols+` FROM leases WHERE lease_id = ?`, leaseID))
	if errors.Is(err, sql.ErrNoRows) {
		return leaseRow{}, ErrLeaseNotFound
	}
	if err != nil {
		return leaseRow{}, fmt.Errorf("store: load lease: %w", err)
	}
	return l, nil
}

func loadWatch(ctx context.Context, tx *sql.Tx, watchID string) (watchRow, error) {
	var w watchRow
	var enabled, allowChange, alertOnly, requiresTakeover int
	var lifecycle, mode string
	err := tx.QueryRowContext(ctx,
		`SELECT watch_id, provider, account_id, target_key, enabled, lifecycle_state,
		        booked_held_id, mode, floor_at_ms, allow_change_risk, alert_only, requires_takeover
		   FROM watches WHERE watch_id = ?`, watchID).Scan(
		&w.WatchID, &w.Provider, &w.AccountID, &w.TargetKey, &enabled, &lifecycle,
		&w.BookedHeldID, &mode, &w.FloorAtMS, &allowChange, &alertOnly, &requiresTakeover)
	if errors.Is(err, sql.ErrNoRows) {
		return watchRow{}, ErrWatchNotFound
	}
	if err != nil {
		return watchRow{}, fmt.Errorf("store: load watch: %w", err)
	}
	w.Enabled = enabled == 1
	w.Lifecycle = domain.WatchLifecycle(lifecycle)
	w.Mode = domain.PolicyMode(mode)
	w.AllowChangeRisk = allowChange == 1
	w.AlertOnly = alertOnly == 1
	w.RequiresTakeover = requiresTakeover == 1
	return w, nil
}

func loadExecutor(ctx context.Context, tx *sql.Tx, nodeID string) (executorRow, error) {
	var e executorRow
	var accountsJSON, providersJSON string
	var takeover int
	err := tx.QueryRowContext(ctx,
		`SELECT node_id, accounts_json, providers_json, enable_takeover, status
		   FROM executors WHERE node_id = ?`, nodeID).Scan(
		&e.NodeID, &accountsJSON, &providersJSON, &takeover, &e.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return executorRow{}, fmt.Errorf("%w: unknown executor", ErrExecutorNotAuthorized)
	}
	if err != nil {
		return executorRow{}, fmt.Errorf("store: load executor: %w", err)
	}
	if err := json.Unmarshal([]byte(accountsJSON), &e.Accounts); err != nil {
		return executorRow{}, fmt.Errorf("store: decode executor accounts: %w", err)
	}
	if err := json.Unmarshal([]byte(providersJSON), &e.Providers); err != nil {
		return executorRow{}, fmt.Errorf("store: decode executor providers: %w", err)
	}
	e.EnableTakeover = takeover == 1
	return e, nil
}

// requireExecutor re-reads the executor row in-tx and enforces
// active + (account, provider) binding + takeover capability.
func requireExecutor(ctx context.Context, tx *sql.Tx, nodeID string, watch watchRow) (executorRow, error) {
	e, err := loadExecutor(ctx, tx, nodeID)
	if err != nil {
		return executorRow{}, err
	}
	if e.Status != "active" {
		return executorRow{}, fmt.Errorf("%w: executor revoked", ErrExecutorNotAuthorized)
	}
	if !e.allows(watch.AccountID, watch.Provider) {
		return executorRow{}, fmt.Errorf("%w: account/provider not bound", ErrExecutorNotAuthorized)
	}
	if watch.RequiresTakeover && !e.EnableTakeover {
		return executorRow{}, fmt.Errorf("%w: watch requires takeover capability", ErrExecutorNotAuthorized)
	}
	return e, nil
}

func loadPolicyByStatus(ctx context.Context, tx *sql.Tx, status string) (policyRow, bool, error) {
	var p policyRow
	var bodyJSON string
	err := tx.QueryRowContext(ctx,
		`SELECT version, hash, tightening_rev, body_json FROM policies WHERE status = ?`,
		status).Scan(&p.Version, &p.Hash, &p.TighteningRev, &bodyJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return policyRow{}, false, nil
	}
	if err != nil {
		return policyRow{}, false, fmt.Errorf("store: load %s policy: %w", status, err)
	}
	if err := json.Unmarshal([]byte(bodyJSON), &p.Spec); err != nil {
		return policyRow{}, false, fmt.Errorf("store: decode %s policy body: %w", status, err)
	}
	return p, true, nil
}

func loadActivePolicy(ctx context.Context, tx *sql.Tx) (policyRow, error) {
	p, ok, err := loadPolicyByStatus(ctx, tx, "active")
	if err != nil {
		return policyRow{}, err
	}
	if !ok {
		return policyRow{}, ErrNoActivePolicy
	}
	return p, nil
}

// requireAck enforces the executor's acked (version, hash) equals the
// active policy, or the pending_ack_all policy when allowPending
// (claim-poll/promote: an executor that acked a floor-lowering
// pending policy early may keep polling under the still-active
// policy; resume requires the exact active ack).
func requireAck(ctx context.Context, tx *sql.Tx, nodeID string, active policyRow, allowPending bool) error {
	var version int64
	var hash string
	err := tx.QueryRowContext(ctx,
		`SELECT policy_version, policy_hash FROM node_policy_acks WHERE node_id = ?`,
		nodeID).Scan(&version, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: executor has not acked any policy", ErrPolicyAckMismatch)
	}
	if err != nil {
		return fmt.Errorf("store: load policy ack: %w", err)
	}
	if version == active.Version && hash == active.Hash {
		return nil
	}
	if allowPending {
		pending, ok, err := loadPolicyByStatus(ctx, tx, "pending_ack_all")
		if err != nil {
			return err
		}
		if ok && version == pending.Version && hash == pending.Hash {
			return nil
		}
	}
	return ErrPolicyAckMismatch
}

func requireWatchWatching(w watchRow) error {
	if !w.Enabled || w.Lifecycle != domain.LifecycleWatching {
		return fmt.Errorf("%w: enabled=%v lifecycle=%s", ErrWatchNotWatching, w.Enabled, w.Lifecycle)
	}
	return nil
}

// activeWatchSpec returns the watch's spec from the ACTIVE policy
// body — the effective floor/mode/quota/change-risk authority.
// Pending (unacked floor-lowering) values are never effective here.
// DB identity must agree with the spec, else sync is corrupt and we
// fail closed.
func activeWatchSpec(active policyRow, w watchRow) (domain.WatchSpec, error) {
	for _, spec := range active.Spec.Watches {
		if spec.WatchID != w.WatchID {
			continue
		}
		if spec.Provider != w.Provider || spec.AccountID != w.AccountID || spec.TargetKey != w.TargetKey {
			return domain.WatchSpec{}, fmt.Errorf("%w: DB watch identity disagrees with active policy", ErrWatchNotWatching)
		}
		if !spec.Enabled {
			return domain.WatchSpec{}, fmt.Errorf("%w: disabled in active policy", ErrWatchNotWatching)
		}
		return spec, nil
	}
	return domain.WatchSpec{}, fmt.Errorf("%w: absent from active policy", ErrWatchNotWatching)
}

const runCols = `run_id, watch_id, run_kind, executor_node_id, obs_id, provider,
	account_id, lease_id, lease_generation, policy_version, policy_hash,
	floor_at_ms, target_slot_id, target_starts_at_ms, held_id_before,
	verified_held_id, verified_at_ms, verified_evidence_hash, status,
	max_tier_reached, total_paused_ms, max_total_pause_ms, replay_forbidden,
	orphan_resolved_by_run_id, orphan_cleared_by_owner, created_at_ms, updated_at_ms`

func scanRun(row interface{ Scan(...any) error }) (runRow, error) {
	var r runRow
	var kind, status, tier string
	var replay int
	err := row.Scan(&r.RunID, &r.WatchID, &kind, &r.ExecutorNodeID, &r.ObsID,
		&r.Provider, &r.AccountID, &r.LeaseID, &r.LeaseGeneration,
		&r.PolicyVersion, &r.PolicyHash, &r.FloorAtMS, &r.TargetSlotID,
		&r.TargetStartsAtMS, &r.HeldIDBefore, &r.VerifiedHeldID, &r.VerifiedAtMS,
		&r.VerifiedEvidenceHash, &status, &tier, &r.TotalPausedMS,
		&r.MaxTotalPauseMS, &replay, &r.OrphanResolvedByRunID,
		&r.OrphanClearedByOwner, &r.CreatedAtMS, &r.UpdatedAtMS)
	r.RunKind = domain.RunKind(kind)
	r.Status = domain.RunStatus(status)
	r.MaxTierReached = domain.Tier(tier)
	r.ReplayForbidden = replay == 1
	return r, err
}

func loadRun(ctx context.Context, tx *sql.Tx, runID string) (runRow, error) {
	r, err := scanRun(tx.QueryRowContext(ctx,
		`SELECT `+runCols+` FROM runs WHERE run_id = ?`, runID))
	if errors.Is(err, sql.ErrNoRows) {
		return runRow{}, ErrRunNotFound
	}
	if err != nil {
		return runRow{}, fmt.Errorf("store: load run: %w", err)
	}
	return r, nil
}

// --- shared helpers ------------------------------------------------------

func mintID(prefix string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("store: mint id: %w", err)
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

func validateClaimArgs(nodeID, watchID, token string, ttl time.Duration) error {
	if nodeID == "" || watchID == "" || token == "" {
		return fmt.Errorf("%w: nodeID, watchID and clientClaimToken are required", ErrInvalidLeaseRequest)
	}
	if ttl <= 0 {
		return fmt.Errorf("%w: ttl must be positive", ErrInvalidLeaseRequest)
	}
	return nil
}

// ttlMS converts a TTL to stored milliseconds, rounding up so a
// sub-millisecond TTL never becomes an instantly-expired lease.
func ttlMS(ttl time.Duration) int64 {
	ms := ttl.Milliseconds()
	if ttl%time.Millisecond != 0 {
		ms++
	}
	return ms
}

// grantFromLease builds a LeaseGrant with remaining TTL recomputed
// from wall expiry — the non-cacheable retry contract (R5-6): a
// deduped retry never gets a fresh full TTL and never re-anchors.
func grantFromLease(l leaseRow, nowMS, tighteningRev int64) state.LeaseGrant {
	remaining := l.ExpiresAtMS - nowMS
	if remaining < 0 {
		remaining = 0
	}
	return state.LeaseGrant{
		LeaseID: l.LeaseID, WatchID: l.WatchID, NodeID: l.HolderNodeID.String,
		Generation: l.Generation, Phase: l.Phase, ActiveRun: l.ActiveRunID.String,
		CoordNow:      domain.FromUnixMilliUTC(nowMS),
		LeaseTTL:      time.Duration(remaining) * time.Millisecond,
		ExpiresAt:     domain.FromUnixMilliUTC(l.ExpiresAtMS),
		TighteningRev: tighteningRev,
	}
}

// dedupeMatch is the retry-dedupe predicate, checked before any
// phase CAS (R5-6) but after in-tx executor authorization, so a
// revoked/narrowed executor cannot recover a grant by retrying.
func dedupeMatch(l leaseRow, nodeID, token string, nowMS int64) bool {
	return l.HolderNodeID.Valid && l.HolderNodeID.String == nodeID &&
		l.ClientClaimToken.Valid && l.ClientClaimToken.String == token &&
		l.Phase != domain.LeaseIdle && l.ExpiresAtMS > nowMS
}

// evalDecision runs policy.Evaluate for a coordinator-side decision.
// HasChangerLease/HasDeletePermit/TargetBetter/FreshReadAge are the
// hypothetical satisfied values: at promote time the changer+permit
// do not exist yet (PrepareChangerAndPermit acquires them
// atomically), and the real target-better/freshness predicates are
// enforced by the callers' own checks (promote obs <=30s, prepare
// obs <=15s, IsStrictlyBetter) — passing the real obs age here
// would double-gate change promote to Evaluate's 15s destructive
// row, contradicting the 30s promote window. What this decision
// isolates is mode/terms/change-risk gating. Promote/renew require
// Allowed || RequiresAsk (neither authorizes destruction; the saga
// must exist before approval can be requested). PrepareChangerAndPermit
// additionally requires a consumed ask_change approval when the
// decision is RequiresAsk, since prepare is the destructive gate.
func evalDecision(active policyRow, spec domain.WatchSpec, destruct bool, now time.Time) policy.Decision {
	return policy.Evaluate(policy.EvalInput{
		Now: now, WatchMode: spec.Mode, AlertOnly: spec.AlertOnly,
		Terms:                 active.Spec.Terms[spec.Provider],
		ActionIsDestruct:      destruct,
		GlobalAllowChangeRisk: active.Spec.GlobalAllowChangeRisk,
		WatchAllowChangeRisk:  spec.AllowChangeRisk,
		HasChangerLease:       true, HasDeletePermit: true, TargetBetter: true,
		FreshReadAge: 0, Gate: domain.GateNone,
	})
}

func (s *Store) insertOutboxTx(ctx context.Context, tx *sql.Tx, watchID, dedupeKey, kind string, severity domain.OutboxSeverity, payload any, nowMS int64) error {
	id, err := mintID("outbox-")
	if err != nil {
		return err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("store: marshal outbox payload: %w", err)
	}
	_, err = tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO outbox
		   (outbox_id, dedupe_key, watch_id, kind, severity, payload_json, status,
		    attempt_count, next_retry_at_ms, created_at_ms,
		    retain_payload_until_ms, retain_dedupe_until_ms)
		 VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?, ?)`,
		id, dedupeKey, watchID, kind, string(severity), string(body), nowMS, nowMS,
		nowMS+int64(s.retCfg.OutboxPayloadDays)*int64(24*time.Hour/time.Millisecond),
		nowMS+int64(s.retCfg.OutboxDedupeDays)*int64(24*time.Hour/time.Millisecond))
	if err != nil {
		return fmt.Errorf("store: insert outbox: %w", err)
	}
	return nil
}

func (s *Store) insertAuditTx(ctx context.Context, tx *sql.Tx, principalID, action, targetID string, meta any, nowMS int64) error {
	id, err := mintID("audit-")
	if err != nil {
		return err
	}
	body, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("store: marshal audit meta: %w", err)
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO audit_log
		   (audit_id, principal_id, action, target_id, outcome, meta_json, created_at_ms, retain_until_ms)
		 VALUES (?, ?, ?, ?, 'ok', ?, ?, ?)`,
		id, principalID, action, targetID, string(body), nowMS,
		nowMS+int64(s.retCfg.AuditMinFloorDays)*int64(24*time.Hour/time.Millisecond))
	if err != nil {
		return fmt.Errorf("store: insert audit log: %w", err)
	}
	return nil
}

// orphanEligibleActiveRun transitions the lease's active run to
// 'orphaned' iff it is pending/running/verifying (never overwriting
// needs_human/awaiting_approval/partial_effects_blocked/
// change_slot_lost_needs_human, PLAN §1.4) and enqueues the
// orphan:<run_id> NOTICE. Returns the run ID iff transitioned.
func (s *Store) orphanEligibleActiveRunTx(ctx context.Context, tx *sql.Tx, l leaseRow, nowMS int64) (string, error) {
	if !l.ActiveRunID.Valid || l.ActiveRunID.String == "" {
		return "", nil
	}
	runID := l.ActiveRunID.String
	res, err := tx.ExecContext(ctx,
		`UPDATE runs SET status = 'orphaned', updated_at_ms = ?
		  WHERE run_id = ? AND status IN ('pending','running','verifying')`,
		nowMS, runID)
	if err != nil {
		return "", fmt.Errorf("store: orphan active run: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return "", fmt.Errorf("store: orphan active run rows: %w", err)
	}
	if n == 0 {
		return "", nil
	}
	if err := s.insertOutboxTx(ctx, tx, l.WatchID, "orphan:"+runID, "orphan",
		domain.OutboxNotice, map[string]string{"run_id": runID, "watch_id": l.WatchID}, nowMS); err != nil {
		return "", err
	}
	return runID, nil
}

// resetLeaseIdleTx is the common lease-exit transition: idle, no
// holder, no active run, client_claim_token cleared (R5-6), expiry 0.
// Generation and lease_id are untouched; the next claim increments
// generation and re-mints lease_id (non-ABA).
func resetLeaseIdleTx(ctx context.Context, tx *sql.Tx, watchID string, nowMS int64) error {
	_, err := tx.ExecContext(ctx,
		`UPDATE leases SET phase = 'idle', holder_node_id = NULL, active_run_id = NULL,
		        client_claim_token = NULL, expires_at_ms = 0, updated_at_ms = ?
		  WHERE watch_id = ?`, nowMS, watchID)
	if err != nil {
		return fmt.Errorf("store: reset lease idle: %w", err)
	}
	return nil
}

// findBlockers implements the exact blocking/unresolved-run guard
// (PLAN §1.4) across BOTH watch_id and (provider, account_id),
// excluding excludeRunID (the resumable run itself). When
// excludeUnresolvedOrphans is set (verify_only promote), every
// unresolved orphaned run is excluded from the blocker set —
// clause 2, and clause 3 where the run is orphaned — because a
// verify saga is the resolution path for all of them (§1.4 verify
// CompleteRun resolves every unresolved orphan on the watch), and
// a prior verify saga expiring into a second orphan must not
// deadlock recovery. Clause-1 suspended/running runs and ambiguous
// steps on non-orphan runs still block.
func findBlockers(ctx context.Context, tx *sql.Tx, w watchRow, excludeRunID string, excludeUnresolvedOrphans bool) ([]runRow, error) {
	excludeOrphans := 0
	if excludeUnresolvedOrphans {
		excludeOrphans = 1
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT `+runCols+` FROM runs r
		  WHERE (r.watch_id = ? OR (r.provider = ? AND r.account_id = ?))
		    AND r.run_id <> ?
		    AND (? = 0 OR r.status <> 'orphaned'
		         OR r.orphan_resolved_by_run_id IS NOT NULL
		         OR r.orphan_cleared_by_owner IS NOT NULL)
		    AND (
		      r.status IN ('pending','running','verifying','awaiting_approval',
		                   'needs_human','partial_effects_blocked','change_slot_lost_needs_human')
		      OR (r.status = 'orphaned' AND r.orphan_resolved_by_run_id IS NULL
		                                 AND r.orphan_cleared_by_owner IS NULL)
		      OR (EXISTS (SELECT 1 FROM run_steps s WHERE s.run_id = r.run_id
		                   AND s.status IN ('intent_dispatched','ambiguous'))
		          AND r.status NOT IN ('booked','verified_clear','failed',
		                               'cancelled_by_owner','expired')
		          AND r.orphan_resolved_by_run_id IS NULL
		          AND r.orphan_cleared_by_owner IS NULL)
		    )
		  ORDER BY r.created_at_ms, r.run_id`,
		w.WatchID, w.Provider, w.AccountID, excludeRunID, excludeOrphans)
	if err != nil {
		return nil, fmt.Errorf("store: blocking-run guard: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var blockers []runRow
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan blocking run: %w", err)
		}
		blockers = append(blockers, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: blocking-run guard rows: %w", err)
	}
	return blockers, nil
}

func blockingError(blockers []runRow) error {
	for _, b := range blockers {
		if b.Status == domain.StatusOrphaned {
			return fmt.Errorf("%w: %w: run %s", ErrBlockingRun, ErrOrphanVerifyRequired, b.RunID)
		}
	}
	return fmt.Errorf("%w: run %s status %s", ErrBlockingRun, blockers[0].RunID, blockers[0].Status)
}

// --- ClaimPollLease ------------------------------------------------------

// ClaimPollLease grants the polling phase of a watch's permanent
// lease. Retry dedupe (same holder + clientClaimToken, unexpired)
// returns the existing grant with recomputed remaining TTL and does
// not re-anchor (R5-6). Otherwise the lease must be idle or
// dual-clock expired; an expired saga's eligible active run is
// orphaned atomically in the same tx. Generation increments and
// lease_id is re-minted on every fresh grant (non-ABA).
func (s *Store) ClaimPollLease(ctx context.Context, nodeID, watchID, clientClaimToken string, ttl time.Duration) (state.LeaseGrant, error) {
	if err := validateClaimArgs(nodeID, watchID, clientClaimToken, ttl); err != nil {
		return state.LeaseGrant{}, err
	}
	if err := s.checkClockSync(); err != nil {
		return state.LeaseGrant{}, err
	}
	nowMS := s.nowMS()
	var grant state.LeaseGrant
	err := s.writeTxNamed(ctx, "claim_poll_lease", func(tx *sql.Tx) error {
		watch, err := loadWatch(ctx, tx, watchID)
		if err != nil {
			return err
		}
		if _, err := requireExecutor(ctx, tx, nodeID, watch); err != nil {
			return err
		}
		active, err := loadActivePolicy(ctx, tx)
		if err != nil {
			return err
		}
		lease, err := loadLeaseByWatch(ctx, tx, watchID)
		if err != nil {
			return err
		}
		if dedupeMatch(lease, nodeID, clientClaimToken, nowMS) {
			grant = grantFromLease(lease, nowMS, active.TighteningRev)
			return nil
		}
		if err := requireWatchWatching(watch); err != nil {
			return err
		}
		if err := requireAck(ctx, tx, nodeID, active, true); err != nil {
			return err
		}
		if lease.Phase != domain.LeaseIdle && !s.dualClockExpired(lease, nowMS) {
			return fmt.Errorf("%w: phase %s held by another claim", ErrLeaseHeld, lease.Phase)
		}
		if _, err := s.orphanEligibleActiveRunTx(ctx, tx, lease, nowMS); err != nil {
			return err
		}
		leaseID, err := mintID("lease-")
		if err != nil {
			return err
		}
		lease.LeaseID = leaseID
		lease.HolderNodeID = sql.NullString{String: nodeID, Valid: true}
		lease.ClientClaimToken = sql.NullString{String: clientClaimToken, Valid: true}
		lease.Generation++
		lease.Phase = domain.LeasePolling
		lease.ActiveRunID = sql.NullString{}
		lease.ClaimedAtMS = nowMS
		lease.LeaseTTLMS = ttlMS(ttl)
		lease.ExpiresAtMS = nowMS + lease.LeaseTTLMS
		lease.UpdatedAtMS = nowMS
		if _, err := tx.ExecContext(ctx,
			`UPDATE leases SET lease_id = ?, holder_node_id = ?, client_claim_token = ?,
			        generation = ?, phase = 'polling', active_run_id = NULL,
			        claimed_at_ms = ?, lease_ttl_ms = ?, expires_at_ms = ?, updated_at_ms = ?
			  WHERE watch_id = ?`,
			lease.LeaseID, nodeID, clientClaimToken, lease.Generation,
			lease.ClaimedAtMS, lease.LeaseTTLMS, lease.ExpiresAtMS, nowMS, watchID); err != nil {
			return fmt.Errorf("store: claim poll lease: %w", err)
		}
		s.anchorLease(watchID, lease.LeaseID, lease.Generation)
		grant = grantFromLease(lease, nowMS, active.TighteningRev)
		return nil
	})
	if err != nil {
		return state.LeaseGrant{}, err
	}
	return grant, nil
}

// --- PromoteToSaga -------------------------------------------------------

type observationRow struct {
	ObsID        string
	WatchID      string
	Verdict      domain.ObserveVerdict
	Gate         domain.GateKind
	Slots        []domain.Slot
	HeldSlots    []domain.Slot
	ObservedAtMS int64
}

func loadObservation(ctx context.Context, tx *sql.Tx, obsID string) (observationRow, error) {
	var o observationRow
	var verdict, gate, slotsJSON, heldJSON string
	err := tx.QueryRowContext(ctx,
		`SELECT obs_id, watch_id, verdict, gate_kind, slots_json, held_slots_json, observed_at_ms
		   FROM observations WHERE obs_id = ?`, obsID).Scan(
		&o.ObsID, &o.WatchID, &verdict, &gate, &slotsJSON, &heldJSON, &o.ObservedAtMS)
	if errors.Is(err, sql.ErrNoRows) {
		return observationRow{}, fmt.Errorf("%w: unknown observation", ErrObservationInvalid)
	}
	if err != nil {
		return observationRow{}, fmt.Errorf("store: load observation: %w", err)
	}
	o.Verdict = domain.ObserveVerdict(verdict)
	o.Gate = domain.GateKind(gate)
	if err := json.Unmarshal([]byte(slotsJSON), &o.Slots); err != nil {
		return observationRow{}, fmt.Errorf("%w: decode slots", ErrObservationInvalid)
	}
	if err := json.Unmarshal([]byte(heldJSON), &o.HeldSlots); err != nil {
		return observationRow{}, fmt.Errorf("%w: decode held slots", ErrObservationInvalid)
	}
	return o, nil
}

// checkObservationFresh enforces watch binding, open-reservable
// verdict, no gate, and age in [0, maxAge]. A future-dated
// observation (negative age) is rejected: it means the reporting
// clock and coordinator clock disagree, so freshness is unprovable.
func checkObservationFresh(o observationRow, watchID string, nowMS int64, maxAge time.Duration) (time.Duration, error) {
	if o.WatchID != watchID {
		return 0, fmt.Errorf("%w: observation is for a different watch", ErrObservationInvalid)
	}
	if o.Verdict != domain.ObserveOpenReservable || o.Gate != domain.GateNone {
		return 0, fmt.Errorf("%w: verdict %s gate %s", ErrObservationInvalid, o.Verdict, o.Gate)
	}
	ageMS := nowMS - o.ObservedAtMS
	if ageMS < 0 || ageMS > maxAge.Milliseconds() {
		return 0, fmt.Errorf("%w: age %dms outside [0,%s]", ErrObservationInvalid, ageMS, maxAge)
	}
	return time.Duration(ageMS) * time.Millisecond, nil
}

func findSlot(slots []domain.Slot, slotID string) (domain.Slot, bool) {
	for _, slot := range slots {
		if slot.SlotID == slotID {
			return slot, true
		}
	}
	return domain.Slot{}, false
}

func quotaWindowStartMS(nowMS int64, windowKind string) int64 {
	now := domain.FromUnixMilliUTC(nowMS)
	if windowKind == domain.WindowKindUTCHour {
		return domain.UnixMilliUTC(time.Date(now.Year(), now.Month(), now.Day(), now.Hour(), 0, 0, 0, time.UTC))
	}
	return domain.UnixMilliUTC(time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC))
}

// PromoteToSaga transitions a polling lease to saga and mints the
// run record server-side from the DB watch + active policy + fresh
// observation (R4-3, R6-3); the request carries IDs only. Retry
// dedupe returns the existing grant (remaining TTL) and run.
// book/change enforce quota, observation freshness (<=30s, observed
// at/after the poll claim), target presence/reservability/strict
// floor, duplicate-held (book), held presence + strictly-better +
// change-risk (change), and policy.Evaluate Allowed||RequiresAsk.
// verify_only requires a named unresolved orphan and copies its
// target/floor/policy fields; it is exempt from quota/observation/
// evaluate because it is the read-only orphan-resolution path, but
// any non-orphan blocking run still blocks it; other unresolved
// orphans do not (a prior verify saga expiring must not deadlock
// recovery).
func (s *Store) PromoteToSaga(ctx context.Context, nodeID, clientClaimToken string, req state.PromoteToSagaReq, sagaTTL time.Duration) (state.LeaseGrant, state.RunRecord, error) {
	if err := validateClaimArgs(nodeID, req.WatchID, clientClaimToken, sagaTTL); err != nil {
		return state.LeaseGrant{}, state.RunRecord{}, err
	}
	if req.LeaseID == "" {
		return state.LeaseGrant{}, state.RunRecord{}, fmt.Errorf("%w: lease_id required", ErrInvalidLeaseRequest)
	}
	switch req.RunKind {
	case domain.RunKindBook:
		if req.ObsID == "" || req.TargetSlotID == "" || req.HeldIDBefore != "" || req.OrphanRunID != "" {
			return state.LeaseGrant{}, state.RunRecord{}, fmt.Errorf("%w: book requires obs_id and target_slot_id only", ErrInvalidLeaseRequest)
		}
	case domain.RunKindChange:
		if req.ObsID == "" || req.TargetSlotID == "" || req.HeldIDBefore == "" || req.OrphanRunID != "" {
			return state.LeaseGrant{}, state.RunRecord{}, fmt.Errorf("%w: change requires obs_id, target_slot_id and held_id_before", ErrInvalidLeaseRequest)
		}
	case domain.RunKindVerifyOnly:
		if req.OrphanRunID == "" || req.ObsID != "" || req.TargetSlotID != "" || req.HeldIDBefore != "" {
			return state.LeaseGrant{}, state.RunRecord{}, fmt.Errorf("%w: verify_only requires orphan_run_id only", ErrInvalidLeaseRequest)
		}
	default:
		return state.LeaseGrant{}, state.RunRecord{}, fmt.Errorf("%w: unknown run kind", ErrInvalidLeaseRequest)
	}
	if err := s.checkClockSync(); err != nil {
		return state.LeaseGrant{}, state.RunRecord{}, err
	}
	nowMS := s.nowMS()
	now := domain.FromUnixMilliUTC(nowMS)
	var grant state.LeaseGrant
	var record state.RunRecord
	err := s.writeTxNamed(ctx, "promote_to_saga", func(tx *sql.Tx) error {
		watch, err := loadWatch(ctx, tx, req.WatchID)
		if err != nil {
			return err
		}
		if _, err := requireExecutor(ctx, tx, nodeID, watch); err != nil {
			return err
		}
		active, err := loadActivePolicy(ctx, tx)
		if err != nil {
			return err
		}
		lease, err := loadLeaseByWatch(ctx, tx, req.WatchID)
		if err != nil {
			return err
		}
		// Retry dedupe before CAS (R5-6): recover the already-minted run.
		if dedupeMatch(lease, nodeID, clientClaimToken, nowMS) &&
			lease.Phase == domain.LeaseSaga && lease.ActiveRunID.Valid {
			run, err := loadRun(ctx, tx, lease.ActiveRunID.String)
			if err != nil {
				return err
			}
			grant = grantFromLease(lease, nowMS, active.TighteningRev)
			record = run.record()
			return nil
		}
		if err := requireWatchWatching(watch); err != nil {
			return err
		}
		if err := requireAck(ctx, tx, nodeID, active, true); err != nil {
			return err
		}
		// Polling CAS (R4-3): exact fencing token, one saga per
		// generation, poll lease unexpired.
		if lease.Phase != domain.LeasePolling || lease.ActiveRunID.Valid ||
			lease.SagaCompletedGen >= lease.Generation ||
			lease.LeaseID != req.LeaseID || lease.Generation != req.LeaseGen ||
			!lease.HolderNodeID.Valid || lease.HolderNodeID.String != nodeID {
			return fmt.Errorf("%w: promote requires the current polling lease", ErrLeaseFenced)
		}
		if lease.ExpiresAtMS <= nowMS {
			return ErrLeaseExpired
		}

		run := runRow{
			WatchID: req.WatchID, RunKind: req.RunKind, ExecutorNodeID: nodeID,
			Provider: watch.Provider, AccountID: watch.AccountID,
			LeaseID: lease.LeaseID, LeaseGeneration: lease.Generation,
			Status: domain.StatusRunning, MaxTierReached: domain.TierDeterministic,
			CreatedAtMS: nowMS, UpdatedAtMS: nowMS,
		}

		if req.RunKind == domain.RunKindVerifyOnly {
			orphan, err := loadRun(ctx, tx, req.OrphanRunID)
			if err != nil {
				return err
			}
			if orphan.Status != domain.StatusOrphaned ||
				orphan.OrphanResolvedByRunID.Valid || orphan.OrphanClearedByOwner.Valid ||
				!(orphan.WatchID == req.WatchID ||
					(orphan.Provider == watch.Provider && orphan.AccountID == watch.AccountID)) {
				return fmt.Errorf("%w: orphan_run_id is not an unresolved orphan on this watch or account", ErrInvalidLeaseRequest)
			}
			blockers, err := findBlockers(ctx, tx, watch, "", true)
			if err != nil {
				return err
			}
			if len(blockers) > 0 {
				return blockingError(blockers)
			}
			// Copy target/floor/policy/pause fields from the orphan
			// (R5-3); provider/account come from this watch.
			run.PolicyVersion = orphan.PolicyVersion
			run.PolicyHash = orphan.PolicyHash
			run.FloorAtMS = orphan.FloorAtMS
			run.TargetSlotID = orphan.TargetSlotID
			run.TargetStartsAtMS = orphan.TargetStartsAtMS
			run.MaxTotalPauseMS = orphan.MaxTotalPauseMS
		} else {
			spec, err := activeWatchSpec(active, watch)
			if err != nil {
				return err
			}
			blockers, err := findBlockers(ctx, tx, watch, "", false)
			if err != nil {
				return err
			}
			if len(blockers) > 0 {
				return blockingError(blockers)
			}
			if spec.GlobalQuotaCap > 0 {
				var booked int64
				if err := tx.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM runs
					  WHERE watch_id = ? AND status = 'booked' AND created_at_ms >= ?`,
					req.WatchID, quotaWindowStartMS(nowMS, spec.QuotaWindowKind)).Scan(&booked); err != nil {
					return fmt.Errorf("store: quota count: %w", err)
				}
				if booked >= spec.GlobalQuotaCap {
					return fmt.Errorf("%w: %d booked in window, cap %d", ErrQuotaExceeded, booked, spec.GlobalQuotaCap)
				}
			}
			obs, err := loadObservation(ctx, tx, req.ObsID)
			if err != nil {
				return err
			}
			if _, err := checkObservationFresh(obs, req.WatchID, nowMS, 30*time.Second); err != nil {
				return err
			}
			if obs.ObservedAtMS < lease.ClaimedAtMS {
				return fmt.Errorf("%w: observation predates poll claim", ErrObservationInvalid)
			}
			target, ok := findSlot(obs.Slots, req.TargetSlotID)
			if !ok {
				return ErrTargetSlotNotInObservation
			}
			if target.SlotID == "" || !target.Reservable {
				return ErrTargetNotReservable
			}
			if !target.StartsAt.UTC().After(spec.FloorAt.UTC()) {
				return fmt.Errorf("%w: target starts %s, floor %s",
					ErrTargetAtOrBeforeFloor, domain.FormatTS(target.StartsAt), domain.FormatTS(spec.FloorAt))
			}
			if req.RunKind == domain.RunKindBook {
				for _, held := range obs.HeldSlots {
					if held.EventKey == watch.TargetKey {
						return ErrDuplicateHeldStandDown
					}
				}
			} else { // change
				if !active.Spec.GlobalAllowChangeRisk || !spec.AllowChangeRisk {
					return fmt.Errorf("%w: change risk not allowed", ErrPolicyBlocked)
				}
				held, ok := findSlot(obs.HeldSlots, req.HeldIDBefore)
				if !ok {
					return ErrHeldNotInObservation
				}
				if !domain.IsStrictlyBetter(target, held, spec.FloorAt) {
					return ErrTargetNotBetter
				}
				run.HeldIDBefore = sql.NullString{String: req.HeldIDBefore, Valid: true}
			}
			decision := evalDecision(active, spec, req.RunKind == domain.RunKindChange, now)
			if !decision.Allowed && !decision.RequiresAsk {
				return fmt.Errorf("%w: effective mode %s reason %s", ErrPolicyBlocked, decision.EffectiveMode, decision.Reason)
			}
			run.ObsID = sql.NullString{String: req.ObsID, Valid: true}
			run.PolicyVersion = active.Version
			run.PolicyHash = active.Hash
			run.FloorAtMS = domain.UnixMilliUTC(spec.FloorAt)
			run.TargetSlotID = target.SlotID
			run.TargetStartsAtMS = domain.UnixMilliUTC(target.StartsAt)
			run.MaxTotalPauseMS = int64(active.Spec.MaxTotalPauseSeconds) * 1000
			if run.MaxTotalPauseMS <= 0 {
				return fmt.Errorf("%w: active policy max_total_pause_seconds must be positive to promote", ErrPolicyBlocked)
			}
		}

		runID, err := mintID("run-")
		if err != nil {
			return err
		}
		run.RunID = runID
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO runs
			   (run_id, watch_id, run_kind, executor_node_id, obs_id, provider, account_id,
			    lease_id, lease_generation, policy_version, policy_hash, floor_at_ms,
			    target_slot_id, target_starts_at_ms, held_id_before, status,
			    max_tier_reached, total_paused_ms, max_total_pause_ms, replay_forbidden,
			    created_at_ms, updated_at_ms)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'running',
			         'deterministic', 0, ?, 0, ?, ?)`,
			run.RunID, run.WatchID, string(run.RunKind), run.ExecutorNodeID, run.ObsID,
			run.Provider, run.AccountID, run.LeaseID, run.LeaseGeneration,
			run.PolicyVersion, run.PolicyHash, run.FloorAtMS, run.TargetSlotID,
			run.TargetStartsAtMS, run.HeldIDBefore, run.MaxTotalPauseMS, nowMS, nowMS); err != nil {
			return fmt.Errorf("store: insert run: %w", err)
		}
		lease.Phase = domain.LeaseSaga
		lease.ActiveRunID = sql.NullString{String: runID, Valid: true}
		lease.ClientClaimToken = sql.NullString{String: clientClaimToken, Valid: true}
		lease.LeaseTTLMS = ttlMS(sagaTTL)
		lease.ExpiresAtMS = nowMS + lease.LeaseTTLMS
		lease.UpdatedAtMS = nowMS
		if _, err := tx.ExecContext(ctx,
			`UPDATE leases SET phase = 'saga', active_run_id = ?, client_claim_token = ?,
			        lease_ttl_ms = ?, expires_at_ms = ?, updated_at_ms = ?
			  WHERE watch_id = ?`,
			runID, clientClaimToken, lease.LeaseTTLMS, lease.ExpiresAtMS, nowMS, req.WatchID); err != nil {
			return fmt.Errorf("store: promote lease to saga: %w", err)
		}
		s.anchorLease(req.WatchID, lease.LeaseID, lease.Generation)
		grant = grantFromLease(lease, nowMS, active.TighteningRev)
		record = run.record()
		return nil
	})
	if err != nil {
		return state.LeaseGrant{}, state.RunRecord{}, err
	}
	return grant, record, nil
}

// --- approval preimage ---------------------------------------------------
//
// SPEC BUG (escalated in T1.2 report): domain.ApprovalPreimage as
// landed binds PolicyVersion/PolicyHash, but PLAN Rev 7 T0.1b/T1.2/
// T1.3b require binding EffectiveFloorAtUTC/EffectiveMode instead,
// so unrelated policy edits do not invalidate an approval while
// floor/mode/target changes always do. The store-local preimage
// below is the PLAN shape; T1.3b's RequestApproval (same package)
// must construct target_hash/preimage_json through
// approvalPreimageForRun + hashApprovalPreimage so ClaimResumeLease
// re-derives the identical hash. Fixing domain.ApprovalPreimage to
// the PLAN shape should replace this type.

type approvalPreimage struct {
	Kind                domain.ApprovalKind `json:"kind"`
	WatchID             string              `json:"watch_id"`
	Provider            string              `json:"provider"`
	AccountID           string              `json:"account_id"`
	RunID               string              `json:"run_id"`
	TargetSlotID        string              `json:"target_slot_id,omitempty"`
	TargetStartsAtUTC   string              `json:"target_starts_at_utc,omitempty"`
	HeldIDToDelete      string              `json:"held_id_to_delete,omitempty"`
	EffectiveFloorAtUTC string              `json:"effective_floor_at_utc"`
	EffectiveMode       domain.PolicyMode   `json:"effective_mode"`
	RecipeHash          string              `json:"recipe_hash,omitempty"`
}

func hashApprovalPreimage(p approvalPreimage) string {
	body, _ := json.Marshal(p) // struct of strings/enums: cannot fail
	return sha256Hex("slot-sniper/approval-preimage/v2\n" + string(body))
}

// approvalPreimageForRun derives the preimage an approval for run
// must bind, from the run row + ACTIVE policy watch spec (effective
// floor/mode at derivation time). EffectiveMode comes from
// policy.Evaluate, so terms staleness capping AUTO->ASK between
// approval and resume changes the hash and invalidates the approval
// — deliberate: the mode the owner approved under no longer holds.
func approvalPreimageForRun(active policyRow, spec domain.WatchSpec, run runRow, now time.Time) (approvalPreimage, error) {
	var kind domain.ApprovalKind
	if run.RunKind == domain.RunKindBook {
		kind = domain.ApprovalAskBook
	} else if run.RunKind == domain.RunKindChange {
		kind = domain.ApprovalAskChange
	} else {
		return approvalPreimage{}, fmt.Errorf("%w: verify_only runs never await approval", ErrRunNotResumable)
	}
	decision := evalDecision(active, spec, run.RunKind == domain.RunKindChange, now)
	return approvalPreimage{
		Kind: kind, WatchID: run.WatchID, Provider: run.Provider,
		AccountID: run.AccountID, RunID: run.RunID,
		TargetSlotID:        run.TargetSlotID,
		TargetStartsAtUTC:   domain.FormatTS(domain.FromUnixMilliUTC(run.TargetStartsAtMS)),
		HeldIDToDelete:      run.HeldIDBefore.String,
		EffectiveFloorAtUTC: domain.FormatTS(spec.FloorAt),
		EffectiveMode:       decision.EffectiveMode,
	}, nil
}

func expectedPreimageHash(active policyRow, spec domain.WatchSpec, run runRow, now time.Time) (string, error) {
	p, err := approvalPreimageForRun(active, spec, run, now)
	if err != nil {
		return "", err
	}
	return hashApprovalPreimage(p), nil
}

// --- ClaimResumeLease ----------------------------------------------------

// ClaimResumeLease re-grants a saga lease for a suspended run
// (awaiting_approval or needs_human). Approval resume consumes the
// latest approval exactly once, only if approved, unexpired, and
// its target_hash still equals the re-derived preimage hash under
// the current active policy. Pause resume requires the latest pause
// resumed_by_owner, remaining pause budget, and takeover capability.
// Exact active-policy ack is required (pending ack does not resume).
// Any other blocking run on the watch/account blocks resume.
func (s *Store) ClaimResumeLease(ctx context.Context, nodeID, watchID, runID, clientClaimToken string, ttl time.Duration) (state.LeaseGrant, error) {
	if err := validateClaimArgs(nodeID, watchID, clientClaimToken, ttl); err != nil {
		return state.LeaseGrant{}, err
	}
	if runID == "" {
		return state.LeaseGrant{}, fmt.Errorf("%w: run_id required", ErrInvalidLeaseRequest)
	}
	if err := s.checkClockSync(); err != nil {
		return state.LeaseGrant{}, err
	}
	nowMS := s.nowMS()
	now := domain.FromUnixMilliUTC(nowMS)
	var grant state.LeaseGrant
	err := s.writeTxNamed(ctx, "claim_resume_lease", func(tx *sql.Tx) error {
		watch, err := loadWatch(ctx, tx, watchID)
		if err != nil {
			return err
		}
		executor, err := requireExecutor(ctx, tx, nodeID, watch)
		if err != nil {
			return err
		}
		active, err := loadActivePolicy(ctx, tx)
		if err != nil {
			return err
		}
		lease, err := loadLeaseByWatch(ctx, tx, watchID)
		if err != nil {
			return err
		}
		if dedupeMatch(lease, nodeID, clientClaimToken, nowMS) &&
			lease.Phase == domain.LeaseSaga && lease.ActiveRunID.Valid &&
			lease.ActiveRunID.String == runID {
			grant = grantFromLease(lease, nowMS, active.TighteningRev)
			return nil
		}
		if err := requireWatchWatching(watch); err != nil {
			return err
		}
		if err := requireAck(ctx, tx, nodeID, active, false); err != nil {
			return err
		}
		spec, err := activeWatchSpec(active, watch)
		if err != nil {
			return err
		}
		run, err := loadRun(ctx, tx, runID)
		if err != nil {
			return err
		}
		if run.WatchID != watchID {
			return fmt.Errorf("%w: run belongs to a different watch", ErrRunNotResumable)
		}
		if run.Status != domain.StatusAwaitingApproval && run.Status != domain.StatusNeedsHuman {
			return fmt.Errorf("%w: status %s", ErrRunNotResumable, run.Status)
		}
		if lease.Phase != domain.LeaseIdle && !s.dualClockExpired(lease, nowMS) {
			return fmt.Errorf("%w: phase %s held by another claim", ErrLeaseHeld, lease.Phase)
		}
		blockers, err := findBlockers(ctx, tx, watch, runID, false)
		if err != nil {
			return err
		}
		if len(blockers) > 0 {
			return blockingError(blockers)
		}

		if run.Status == domain.StatusAwaitingApproval {
			var approvalID, kind, targetHash, status string
			var consumedAt sql.NullInt64
			var expiresAtMS int64
			err := tx.QueryRowContext(ctx,
				`SELECT approval_id, kind, target_hash, status, consumed_at_ms, expires_at_ms
				   FROM approvals WHERE run_id = ?
				  ORDER BY requested_at_ms DESC, rowid DESC LIMIT 1`, runID).Scan(
				&approvalID, &kind, &targetHash, &status, &consumedAt, &expiresAtMS)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: no approval for run", ErrApprovalNotResumable)
			}
			if err != nil {
				return fmt.Errorf("store: load latest approval: %w", err)
			}
			expected, err := expectedPreimageHash(active, spec, run, now)
			if err != nil {
				return err
			}
			wantKind := domain.ApprovalAskBook
			if run.RunKind == domain.RunKindChange {
				wantKind = domain.ApprovalAskChange
			}
			if domain.ApprovalKind(kind) != wantKind || status != string(domain.ApprovalApproved) ||
				consumedAt.Valid || expiresAtMS <= nowMS || targetHash != expected {
				return ErrApprovalNotResumable
			}
			res, err := tx.ExecContext(ctx,
				`UPDATE approvals SET consumed_at_ms = ?
				  WHERE approval_id = ? AND consumed_at_ms IS NULL`, nowMS, approvalID)
			if err != nil {
				return fmt.Errorf("store: consume approval: %w", err)
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				return ErrApprovalNotResumable
			}
		} else { // needs_human
			var pauseStatus string
			err := tx.QueryRowContext(ctx,
				`SELECT status FROM pauses WHERE run_id = ?
				  ORDER BY created_at_ms DESC, rowid DESC LIMIT 1`, runID).Scan(&pauseStatus)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: no pause for run", ErrPauseNotResumable)
			}
			if err != nil {
				return fmt.Errorf("store: load latest pause: %w", err)
			}
			if domain.PauseStatus(pauseStatus) != domain.PauseResumedByOwner ||
				run.TotalPausedMS >= run.MaxTotalPauseMS || !executor.EnableTakeover {
				return ErrPauseNotResumable
			}
		}

		if _, err := s.orphanEligibleActiveRunTx(ctx, tx, lease, nowMS); err != nil {
			return err
		}
		leaseID, err := mintID("lease-")
		if err != nil {
			return err
		}
		lease.LeaseID = leaseID
		lease.HolderNodeID = sql.NullString{String: nodeID, Valid: true}
		lease.ClientClaimToken = sql.NullString{String: clientClaimToken, Valid: true}
		lease.Generation++
		lease.Phase = domain.LeaseSaga
		lease.ActiveRunID = sql.NullString{String: runID, Valid: true}
		lease.ClaimedAtMS = nowMS
		lease.LeaseTTLMS = ttlMS(ttl)
		lease.ExpiresAtMS = nowMS + lease.LeaseTTLMS
		lease.UpdatedAtMS = nowMS
		if _, err := tx.ExecContext(ctx,
			`UPDATE leases SET lease_id = ?, holder_node_id = ?, client_claim_token = ?,
			        generation = ?, phase = 'saga', active_run_id = ?,
			        claimed_at_ms = ?, lease_ttl_ms = ?, expires_at_ms = ?, updated_at_ms = ?
			  WHERE watch_id = ?`,
			lease.LeaseID, nodeID, clientClaimToken, lease.Generation, runID,
			lease.ClaimedAtMS, lease.LeaseTTLMS, lease.ExpiresAtMS, nowMS, watchID); err != nil {
			return fmt.Errorf("store: claim resume lease: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE runs SET lease_id = ?, lease_generation = ?, executor_node_id = ?,
			        status = 'running', updated_at_ms = ?
			  WHERE run_id = ?`,
			lease.LeaseID, lease.Generation, nodeID, nowMS, runID); err != nil {
			return fmt.Errorf("store: resume run: %w", err)
		}
		s.anchorLease(watchID, lease.LeaseID, lease.Generation)
		grant = grantFromLease(lease, nowMS, active.TighteningRev)
		return nil
	})
	if err != nil {
		return state.LeaseGrant{}, err
	}
	return grant, nil
}

// --- RenewLease ----------------------------------------------------------

// RenewLease extends a polling or saga lease. CAS on (lease_id,
// holder, generation, phase != idle, unexpired). When a saga's
// policy tightening_rev has been superseded by a tightening, the
// run is re-evaluated under the active policy; if it no longer
// passes, the lease is NOT extended, the anchor is NOT moved, and
// the grant returns ForceStopRun with the active tightening_rev and
// the remaining TTL, so the executor cancels the run ctx inside its
// existing fence (R5-2e). verify_only sagas are exempt from the
// floor/evaluate re-check: stopping a read-only orphan resolution
// would leave the orphan blocking forever; watch-disabled and
// executor-binding checks still apply.
func (s *Store) RenewLease(ctx context.Context, nodeID, leaseID string, gen int64, ttl time.Duration) (state.LeaseGrant, error) {
	if nodeID == "" || leaseID == "" || ttl <= 0 {
		return state.LeaseGrant{}, fmt.Errorf("%w: nodeID, leaseID and positive ttl required", ErrInvalidLeaseRequest)
	}
	nowMS := s.nowMS()
	now := domain.FromUnixMilliUTC(nowMS)
	var grant state.LeaseGrant
	err := s.writeTxNamed(ctx, "renew_lease", func(tx *sql.Tx) error {
		lease, err := loadLeaseByID(ctx, tx, leaseID)
		if err != nil {
			return err
		}
		if !lease.HolderNodeID.Valid || lease.HolderNodeID.String != nodeID ||
			lease.Generation != gen || lease.Phase == domain.LeaseIdle {
			return ErrLeaseFenced
		}
		if lease.ExpiresAtMS <= nowMS {
			return ErrLeaseExpired
		}
		watch, err := loadWatch(ctx, tx, lease.WatchID)
		if err != nil {
			return err
		}
		if _, err := requireExecutor(ctx, tx, nodeID, watch); err != nil {
			return err
		}
		active, err := loadActivePolicy(ctx, tx)
		if err != nil {
			return err
		}
		if lease.Phase == domain.LeaseSaga && lease.ActiveRunID.Valid {
			run, err := loadRun(ctx, tx, lease.ActiveRunID.String)
			if err != nil {
				return err
			}
			var runTighteningRev int64
			err = tx.QueryRowContext(ctx,
				`SELECT tightening_rev FROM policies WHERE version = ?`,
				run.PolicyVersion).Scan(&runTighteningRev)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("store: load run policy tightening_rev: %w", err)
			}
			if active.TighteningRev > runTighteningRev {
				allowed := true
				spec, specErr := activeWatchSpec(active, watch)
				if specErr != nil || !watch.Enabled {
					allowed = false
				} else if run.RunKind != domain.RunKindVerifyOnly {
					targetStarts := domain.FromUnixMilliUTC(run.TargetStartsAtMS)
					if !targetStarts.After(spec.FloorAt.UTC()) {
						allowed = false
					} else {
						decision := evalDecision(active, spec,
							run.RunKind == domain.RunKindChange, now)
						allowed = decision.Allowed || decision.RequiresAsk
					}
				}
				if !allowed {
					grant = grantFromLease(lease, nowMS, active.TighteningRev)
					grant.ForceStopRun = true
					return nil
				}
			}
		}
		lease.LeaseTTLMS = ttlMS(ttl)
		lease.ExpiresAtMS = nowMS + lease.LeaseTTLMS
		lease.UpdatedAtMS = nowMS
		if _, err := tx.ExecContext(ctx,
			`UPDATE leases SET lease_ttl_ms = ?, expires_at_ms = ?, updated_at_ms = ?
			  WHERE watch_id = ?`,
			lease.LeaseTTLMS, lease.ExpiresAtMS, nowMS, lease.WatchID); err != nil {
			return fmt.Errorf("store: renew lease: %w", err)
		}
		s.anchorLease(lease.WatchID, lease.LeaseID, lease.Generation)
		grant = grantFromLease(lease, nowMS, active.TighteningRev)
		return nil
	})
	if err != nil {
		return state.LeaseGrant{}, err
	}
	return grant, nil
}

// --- Release / ForceRelease / Sweep --------------------------------------

// ackResponse is the idempotency-cached body for void mutating
// lease/changer operations.
type ackResponse struct {
	OK bool `json:"ok"`
}

// releaseAckResponse is ReleasePollLease's cached body: the ack
// plus the watch binding snapshot the replay authz check needs
// once lease_id has been reminted (see ReleasePollLease).
type releaseAckResponse struct {
	OK        bool   `json:"ok"`
	AccountID string `json:"account_id,omitempty"`
	Provider  string `json:"provider,omitempty"`
}

// releaseReplayBinding resolves the binding for a release replay
// whose lease_id no longer exists, from the snapshot in the cached
// ack body. No cacheable row: silent, mutate reports the missing
// lease. Row without a snapshot (pre-B1-fix cache): fail closed.
func releaseReplayBinding(ctx context.Context, tx *sql.Tx, idem *IdemMeta) (string, string, bool, error) {
	if idem == nil || !idem.Cacheable {
		return "", "", false, nil
	}
	var storedJSON string
	err := tx.QueryRowContext(ctx,
		`SELECT response_json FROM idempotency_keys
		  WHERE principal_id = ? AND endpoint = ? AND idem_key = ?`,
		idem.PrincipalID, idem.Endpoint, idem.Key).Scan(&storedJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, fmt.Errorf("store: lookup idempotency key for authz: %w", err)
	}
	var ack releaseAckResponse
	if err := json.Unmarshal([]byte(storedJSON), &ack); err != nil || ack.AccountID == "" || ack.Provider == "" {
		return "", "", false, fmt.Errorf("%w: binding record gone, replay denied", ErrExecutorNotAuthorized)
	}
	return ack.AccountID, ack.Provider, true, nil
}

// executorAuthzCheck builds the writeTxIdempotent authzCheck for
// executor operations: the executor must still exist and be active,
// and — when the target (account, provider) binding is determinable —
// still bound to it. Runs before replay lookup, so a revoked or
// narrowed executor gets 403 even on an idempotent replay (§2.4
// step 6). Resolvers must derive the binding from a durable record
// (the run's provider/account snapshot), never the ephemeral lease
// row: lease_id is reminted on every fresh claim, so a lease-resolved
// check silently skips the account check on a replay after remint
// and a narrowed executor receives the cached success
// (design notes B1).
func executorAuthzCheck(ctx context.Context, nodeID string, bindingOf func(tx *sql.Tx) (accountID, provider string, ok bool, err error)) func(tx *sql.Tx) error {
	return func(tx *sql.Tx) error {
		e, err := loadExecutor(ctx, tx, nodeID)
		if err != nil {
			return err
		}
		if e.Status != "active" {
			return fmt.Errorf("%w: executor revoked", ErrExecutorNotAuthorized)
		}
		if bindingOf != nil {
			accountID, provider, ok, err := bindingOf(tx)
			if err != nil {
				return err
			}
			if ok && !e.allows(accountID, provider) {
				return fmt.Errorf("%w: account/provider not bound", ErrExecutorNotAuthorized)
			}
		}
		return nil
	}
}

// unresolvableBinding is the bindingOf result when the durable
// record that carries the (account, provider) binding is gone. If a
// cacheable idempotency row exists, a cached success could still be
// served, so fail closed with 403 rather than skip the account
// check. With no replay row, stay silent (ok=false) so mutate
// produces its usual not-found/fenced error for a first execution.
func unresolvableBinding(ctx context.Context, tx *sql.Tx, idem *IdemMeta) (string, string, bool, error) {
	if idem == nil || !idem.Cacheable {
		return "", "", false, nil
	}
	var n int64
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM idempotency_keys
		  WHERE principal_id = ? AND endpoint = ? AND idem_key = ?`,
		idem.PrincipalID, idem.Endpoint, idem.Key).Scan(&n); err != nil {
		return "", "", false, fmt.Errorf("store: lookup idempotency key for authz: %w", err)
	}
	if n > 0 {
		return "", "", false, fmt.Errorf("%w: binding record gone, replay denied", ErrExecutorNotAuthorized)
	}
	return "", "", false, nil
}

// runBindingOf resolves the (account, provider) binding from the
// run row's snapshot. Runs persist for retention, far beyond
// idempotency retention and any lease generation, and the snapshot
// is immune to later watch-identity retargeting.
func runBindingOf(ctx context.Context, runID string, idem *IdemMeta) func(tx *sql.Tx) (string, string, bool, error) {
	return func(tx *sql.Tx) (string, string, bool, error) {
		run, err := loadRun(ctx, tx, runID)
		if errors.Is(err, ErrRunNotFound) {
			return unresolvableBinding(ctx, tx, idem)
		}
		if err != nil {
			return "", "", false, err
		}
		return run.AccountID, run.Provider, true, nil
	}
}

// ReleasePollLease releases a polling lease back to idle. Saga
// leases cannot be released this way (CompleteRun/OpenPause/
// RequestApproval own saga exit). Releasing an already-idle lease
// with the same (lease_id, generation) is a no-op success so a
// retry without idempotency metadata is safe; once a new claim
// re-mints lease_id, the stale release is fenced. No clock-sync
// requirement: cleanup always works. A poll release carries no
// run_id to resolve the binding through after lease_id remints, so
// the cached ack body carries the watch (account, provider)
// snapshot (releaseAckResponse, internal only — coord returns a
// plain ack) and the authz resolver re-checks binding against it
// on replay: still-bound gets the cached success, narrowed gets
// 403 (review-t24b B1). A legacy cached ack without the snapshot
// fails closed.
func (s *Store) ReleasePollLease(ctx context.Context, nodeID, leaseID string, gen int64, idem *IdemMeta) (IdemReplay, error) {
	if nodeID == "" || leaseID == "" {
		return IdemReplay{}, fmt.Errorf("%w: nodeID and leaseID required", ErrInvalidLeaseRequest)
	}
	nowMS := s.nowMS()
	_, replay, err := writeTxIdempotent(s, ctx, idem,
		executorAuthzCheck(ctx, nodeID, func(tx *sql.Tx) (string, string, bool, error) {
			lease, err := loadLeaseByID(ctx, tx, leaseID)
			if errors.Is(err, ErrLeaseNotFound) {
				return releaseReplayBinding(ctx, tx, idem)
			}
			if err != nil {
				return "", "", false, err
			}
			watch, err := loadWatch(ctx, tx, lease.WatchID)
			if err != nil {
				return "", "", false, err
			}
			return watch.AccountID, watch.Provider, true, nil
		}),
		func(tx *sql.Tx) (int, releaseAckResponse, error) {
			lease, err := loadLeaseByID(ctx, tx, leaseID)
			if err != nil {
				return 0, releaseAckResponse{}, err
			}
			if lease.Generation != gen {
				return 0, releaseAckResponse{}, ErrLeaseFenced
			}
			watch, err := loadWatch(ctx, tx, lease.WatchID)
			if err != nil {
				return 0, releaseAckResponse{}, err
			}
			ack := releaseAckResponse{OK: true, AccountID: watch.AccountID, Provider: watch.Provider}
			if lease.Phase == domain.LeaseIdle {
				return 200, ack, nil
			}
			if lease.Phase != domain.LeasePolling ||
				!lease.HolderNodeID.Valid || lease.HolderNodeID.String != nodeID {
				return 0, releaseAckResponse{}, ErrLeaseFenced
			}
			if err := resetLeaseIdleTx(ctx, tx, lease.WatchID, nowMS); err != nil {
				return 0, releaseAckResponse{}, err
			}
			return 200, ack, nil
		})
	return replay, err
}

// ForceReleaseLease is the owner intervention: bypasses clock-sync,
// cancels an eligible active run (pending/running/verifying ->
// cancelled_by_owner with retention), bumps generation (fencing any
// stale holder), clears the claim token, resets to idle, and writes
// an audit row. Suspended/blocked run statuses are never overwritten.
func (s *Store) ForceReleaseLease(ctx context.Context, ownerID, watchID string, idem *IdemMeta) (IdemReplay, error) {
	if ownerID == "" || watchID == "" {
		return IdemReplay{}, fmt.Errorf("%w: ownerID and watchID required", ErrInvalidLeaseRequest)
	}
	nowMS := s.nowMS()
	var released leaseAnchor
	_, replay, err := writeTxIdempotent(s, ctx, idem, nil,
		func(tx *sql.Tx) (int, ackResponse, error) {
			if _, err := loadWatch(ctx, tx, watchID); err != nil {
				return 0, ackResponse{}, err
			}
			lease, err := loadLeaseByWatch(ctx, tx, watchID)
			if err != nil {
				return 0, ackResponse{}, err
			}
			released = leaseAnchor{leaseID: lease.LeaseID, generation: lease.Generation}
			cancelledRun := ""
			if lease.ActiveRunID.Valid && lease.ActiveRunID.String != "" {
				res, err := tx.ExecContext(ctx,
					`UPDATE runs SET status = 'cancelled_by_owner', updated_at_ms = ?,
					        retain_until_ms = ?
					  WHERE run_id = ? AND status IN ('pending','running','verifying')`,
					nowMS, nowMS+int64(s.retCfg.RunsDays)*int64(24*time.Hour/time.Millisecond),
					lease.ActiveRunID.String)
				if err != nil {
					return 0, ackResponse{}, fmt.Errorf("store: force-cancel active run: %w", err)
				}
				if n, err := res.RowsAffected(); err == nil && n == 1 {
					cancelledRun = lease.ActiveRunID.String
				}
				// G1: gate episodes die with the lease.
				if err := s.CancelRunGatesTx(ctx, tx, lease.ActiveRunID.String, "force_release", nowMS); err != nil {
					return 0, ackResponse{}, err
				}
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE leases SET phase = 'idle', holder_node_id = NULL, active_run_id = NULL,
				        client_claim_token = NULL, expires_at_ms = 0,
				        generation = generation + 1, updated_at_ms = ?
				  WHERE watch_id = ?`, nowMS, watchID); err != nil {
				return 0, ackResponse{}, fmt.Errorf("store: force release lease: %w", err)
			}
			if err := s.insertAuditTx(ctx, tx, ownerID, "force_release_lease", watchID,
				map[string]any{"cancelled_run_id": cancelledRun, "prior_generation": lease.Generation},
				nowMS); err != nil {
				return 0, ackResponse{}, err
			}
			return 200, ackResponse{OK: true}, nil
		})
	if err == nil && !replay.Replayed {
		s.clearAnchor(watchID, released.leaseID, released.generation)
	}
	return replay, err
}

// SweepExpiredLeases resets every non-idle lease that is dual-clock
// expired (wall expiry reached AND monotonic elapsed since anchor /
// process start >= lease TTL), orphaning eligible active runs and
// enqueueing orphan:<run_id> NOTICEs. Returns the orphaned run IDs
// in watch order. Requires a synchronized clock: sweeping on a
// jumped-forward unsynced clock is exactly the premature-takeover
// failure O3 exists to prevent (the monotonic half already guards
// it; the sync gate is belt and braces per PLAN).
func (s *Store) SweepExpiredLeases(ctx context.Context) ([]string, error) {
	if err := s.checkClockSync(); err != nil {
		return nil, err
	}
	nowMS := s.nowMS()
	var orphaned []string
	var swept []leaseRow
	err := s.writeTxNamed(ctx, "sweep_expired_leases", func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT `+leaseCols+` FROM leases
			  WHERE phase != 'idle' AND expires_at_ms <= ?
			  ORDER BY watch_id`, nowMS)
		if err != nil {
			return fmt.Errorf("store: sweep scan: %w", err)
		}
		var candidates []leaseRow
		for rows.Next() {
			l, err := scanLease(rows)
			if err != nil {
				_ = rows.Close()
				return fmt.Errorf("store: sweep scan row: %w", err)
			}
			candidates = append(candidates, l)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: sweep scan rows: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("store: sweep scan close: %w", err)
		}
		for _, lease := range candidates {
			if !s.dualClockExpired(lease, nowMS) {
				continue
			}
			runID, err := s.orphanEligibleActiveRunTx(ctx, tx, lease, nowMS)
			if err != nil {
				return err
			}
			if runID != "" {
				orphaned = append(orphaned, runID)
			}
			// G1: gate episodes die with the expired lease.
			if lease.ActiveRunID.Valid && lease.ActiveRunID.String != "" {
				if err := s.CancelRunGatesTx(ctx, tx, lease.ActiveRunID.String, "lease_expired", nowMS); err != nil {
					return err
				}
			}
			if err := resetLeaseIdleTx(ctx, tx, lease.WatchID, nowMS); err != nil {
				return err
			}
			swept = append(swept, lease)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, lease := range swept {
		s.clearAnchor(lease.WatchID, lease.LeaseID, lease.Generation)
	}
	return orphaned, nil
}
