// Package rpcclient implements state.Client for production
// executors (PLAN.md Rev 7, T3.2; B1, B10, R3-2, R5-7): HTTP+JSON
// rpc.Client paired with the execjournal dispatch-fact journal,
// enforcing the §1.3 partition table.
//
// Partition model: an RPC failure is either permanent (a
// coordinator 4xx verdict: the request was judged and rejected)
// or transient (transport error, 408, 429, 5xx: the coordinator
// may or may not have seen it). Transient failure is treated as
// "partitioned" for that operation:
//
//   - New leases, saga promotion, destructive changer/permit ops,
//     and budget reservation fail closed with ErrPartitioned.
//   - Step intents/attempts, completions, and budget usages are
//     journaled locally (fsync before dispatch) and reconciled on
//     reconnect via DrainAndReconcile. A partitioned step intent
//     is accepted only inside the 5-condition partition book
//     envelope (§1.3) for a non-destructive book saga.
//   - Pause/approval requests fail closed locally: a needs_human
//     completion is journaled and the watch halted, so the owner
//     sees stand_down on reconnect instead of a dead offline
//     pause queue.
//   - Observations are ephemeral (never journaled); compile-down
//     proposals are skipped; cache lookup falls back to the last
//     synced snapshot.
//
// Lease fencing is monotonic (O4): mono_send is captured on this
// client's monotonic clock immediately before each lease RPC
// (slightly earlier than the wire send, hence conservative), and
// the local hard deadline is mono_send + LeaseTTL - drift margin
// - safety margin. Executor wall clock is never compared against
// coordinator timestamps; estimated coordinator time is the last
// coord_now anchored to monotonic elapsed.
package rpcclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/execjournal"
	"slot-sniper/internal/rpc"
	"slot-sniper/internal/state"
)

// Sentinel errors. Callers distinguish "partitioned, facts
// journaled / fail closed" from a coordinator verdict with
// errors.Is; the wrapped RPC error is preserved for logging.
var (
	// ErrPartitioned: coordinator unreachable (transient failure)
	// and the operation's partition behavior is fail-closed or
	// locally completed. No new lease/permit/budget was granted.
	ErrPartitioned = errors.New("rpcclient: coordinator unreachable (partitioned)")
	// ErrLocallyHalted: the watch is in locally_halted_watches
	// (quarantined batch or unreconciled partitioned completion);
	// this executor must not claim or book it.
	ErrLocallyHalted = errors.New("rpcclient: watch locally halted")
	// ErrQuarantined: DrainAndReconcile quarantined at least one
	// permanent-4xx batch and halted its watch locally.
	ErrQuarantined = errors.New("rpcclient: reconcile batch quarantined")
	// ErrOutsideEnvelope: a partitioned step intent was refused
	// because the 5-condition partition book envelope does not
	// hold. The intent fact is journaled; the step must NOT be
	// dispatched.
	ErrOutsideEnvelope = errors.New("rpcclient: outside partition book envelope")
)

// Default margins from PLAN.md §1.3 when New receives
// non-positive values.
const (
	DefaultSafetyMargin = 10 * time.Second
	DefaultDriftMargin  = 5 * time.Second
)

type leaseInfo struct {
	leaseID      string
	watchID      string
	gen          int64
	phase        domain.LeasePhase
	runID        string
	deadlineMono time.Duration
}

// Client is a state.Client over rpc.Client + execjournal.
// Safe for concurrent use.
type Client struct {
	rpc     *rpc.Client
	journal *execjournal.Journal
	safety  time.Duration
	drift   time.Duration
	logger  *slog.Logger

	// nowMono is the monotonic source for lease fencing and ack
	// age; nowWall only renders LocalHardDeadline for display.
	// Tests substitute a fake monotonic clock.
	nowMono func() time.Duration
	nowWall func() time.Time

	mu sync.Mutex
	// partitionMu serializes partitioned envelope check + quota
	// consume so concurrent sagas cannot both pass condition (e)
	// against the same unspent quota.
	partitionMu   sync.Mutex
	leasesByWatch map[string]leaseInfo
	leasesByID    map[string]string // leaseID -> watchID
	snapshot      *state.ExecSyncSnapshot
	// Coordinator-clock anchor: estCoordNow = coordBase +
	// (nowMono - coordAnchorMono). Zero coordBase = never synced.
	coordBase       time.Time
	coordAnchorMono time.Duration
	// Last-acked ACTIVE policy anchor for the partition envelope.
	// Restored lazily from exec_state.json after restart, but the
	// monotonic anchor cannot survive a restart: ackedMonoKnown is
	// false until this process acks (or re-acks after sync), so a
	// cold-started partitioned executor never books (B10).
	ackedMono      time.Duration
	ackedMonoKnown bool
}

var _ state.Client = (*Client)(nil)

// New builds a Client. Non-positive margins take the §1.3
// defaults (safety 10s, drift 5s).
func New(rpcClient *rpc.Client, journal *execjournal.Journal, safetyMargin, driftMargin time.Duration, logger *slog.Logger) *Client {
	if safetyMargin <= 0 {
		safetyMargin = DefaultSafetyMargin
	}
	if driftMargin <= 0 {
		driftMargin = DefaultDriftMargin
	}
	if logger == nil {
		logger = slog.Default()
	}
	mono := domain.NewRealMonotonicClock()
	return &Client{
		rpc: rpcClient, journal: journal,
		safety: safetyMargin, drift: driftMargin, logger: logger,
		nowMono: mono.NowMono, nowWall: time.Now,
		leasesByWatch: map[string]leaseInfo{},
		leasesByID:    map[string]string{},
	}
}

func (c *Client) ready() error {
	if c == nil || c.rpc == nil || c.journal == nil {
		return errors.New("rpcclient: client not constructed with rpc client and journal")
	}
	return nil
}

// isTransient classifies an RPC error: transport failures and
// 408/429/5xx are transient (partitioned); other 4xx are
// coordinator verdicts.
func isTransient(err error) bool {
	var rpcErr *rpc.Error
	if !errors.As(err, &rpcErr) {
		return true
	}
	return rpcErr.Status == 408 || rpcErr.Status == 429 || rpcErr.Status >= 500
}

// isPermanentReconcileStatus is the R5-7 quarantine set.
func isPermanentReconcileStatus(err error) bool {
	var rpcErr *rpc.Error
	if !errors.As(err, &rpcErr) {
		return false
	}
	switch rpcErr.Status {
	case 400, 403, 409, 413, 422:
		return true
	default:
		return false
	}
}

func (c *Client) selfNodeID() string {
	st, err := c.journal.LoadState()
	if err != nil {
		return ""
	}
	return st.SelfNodeID
}

func (c *Client) halted(watchID string) bool {
	st, err := c.journal.LoadState()
	if err != nil {
		return true // unreadable state: fail closed
	}
	_, ok := st.LocallyHaltedWatches[watchID]
	return ok
}

func (c *Client) haltWatch(watchID, accountID string) error {
	if watchID == "" {
		return nil
	}
	return c.journal.UpdateState(func(st *execjournal.ExecState) error {
		st.LocallyHaltedWatches[watchID] = accountID
		return nil
	})
}

// opToken returns the persisted pending-operation token for key,
// minting and persisting a UUIDv4 nonce before first send
// (R4-6/R5-6). A retry after a lost response reuses the same
// token, so the coordinator dedupes instead of double-granting.
func (c *Client) opToken(key string) (string, error) {
	var token string
	err := c.journal.UpdateState(func(st *execjournal.ExecState) error {
		if existing := st.PendingOpTokens[key]; existing != "" {
			token = existing
			return nil
		}
		minted, err := rpc.NewIdempotencyKey()
		if err != nil {
			return err
		}
		st.PendingOpTokens[key] = minted
		token = minted
		return nil
	})
	return token, err
}

// clearOpToken drops a token after grant or terminal failure. A
// persist failure here is logged, not fatal: a stale token only
// causes the next same-key operation to reuse a nonce, which the
// coordinator dedupes; failing the completed operation would be
// worse.
func (c *Client) clearOpToken(key string) {
	err := c.journal.UpdateState(func(st *execjournal.ExecState) error {
		delete(st.PendingOpTokens, key)
		return nil
	})
	if err != nil {
		c.logger.Warn("rpcclient: clear pending op token", "key", key, "err", err)
	}
}

// finishOp clears the token on success or permanent failure and
// keeps it on transient failure for deduped retry.
func (c *Client) finishOp(key string, err error) {
	if err == nil || !isTransient(err) {
		c.clearOpToken(key)
	}
}

func (c *Client) anchorCoord(coordNow time.Time, monoSend time.Duration) {
	if coordNow.IsZero() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.coordBase = coordNow
	c.coordAnchorMono = monoSend
}

func (c *Client) estCoordNow() (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.coordBase.IsZero() {
		return time.Time{}, false
	}
	return c.coordBase.Add(c.nowMono() - c.coordAnchorMono), true
}

// trackLease records a grant and its monotonic hard deadline,
// updates max_seen_gen, and rejects a generation regression
// (a grant older than one already seen must never be used).
func (c *Client) trackLease(grant state.LeaseGrant, monoSend time.Duration) error {
	deadline := monoSend + grant.LeaseTTL - c.drift - c.safety
	err := c.journal.UpdateState(func(st *execjournal.ExecState) error {
		if grant.Generation < st.MaxSeenGenByWatch[grant.WatchID] {
			return fmt.Errorf("rpcclient: lease generation regression for watch %s: got %d, max seen %d",
				grant.WatchID, grant.Generation, st.MaxSeenGenByWatch[grant.WatchID])
		}
		st.MaxSeenGenByWatch[grant.WatchID] = grant.Generation
		return nil
	})
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.leasesByWatch[grant.WatchID]; ok && old.leaseID != grant.LeaseID {
		delete(c.leasesByID, old.leaseID)
	}
	c.leasesByWatch[grant.WatchID] = leaseInfo{
		leaseID: grant.LeaseID, watchID: grant.WatchID,
		gen: grant.Generation, phase: grant.Phase,
		runID: grant.ActiveRun, deadlineMono: deadline,
	}
	c.leasesByID[grant.LeaseID] = grant.WatchID
	return nil
}

func (c *Client) untrackLease(leaseID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if watchID, ok := c.leasesByID[leaseID]; ok {
		delete(c.leasesByWatch, watchID)
		delete(c.leasesByID, leaseID)
	}
}

func (c *Client) leaseForWatch(watchID string) (leaseInfo, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	info, ok := c.leasesByWatch[watchID]
	return info, ok
}

func (c *Client) watchForLease(leaseID string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.leasesByID[leaseID]
}

// LocalHardDeadline returns the monotonic self-fence instant for
// the watch's current lease, rendered as a wall time for display
// and timer arming: mono_send + LeaseTTL - drift - safety (O4).
// The executor must cancel the run context at this instant,
// strictly before the coordinator can expire the lease and grant
// generation+1 elsewhere. Internal envelope checks compare
// monotonic durations directly, never this rendered value.
func (c *Client) LocalHardDeadline(watchID string) (time.Time, bool) {
	info, ok := c.leaseForWatch(watchID)
	if !ok {
		return time.Time{}, false
	}
	return c.nowWall().Add(info.deadlineMono - c.nowMono()), true
}

// Sync fetches the executor snapshot, persists self_node_id and
// run references, and anchors the coordinator clock. Partitioned,
// it returns a snapshot synthesized from the last acked ACTIVE
// policy together with ErrPartitioned: the caller may inspect it
// for the partition envelope but must not claim new work.
func (c *Client) Sync(ctx context.Context) (state.ExecSyncSnapshot, error) {
	if err := c.ready(); err != nil {
		return state.ExecSyncSnapshot{}, err
	}
	monoSend := c.nowMono()
	snap, err := c.rpc.ExecSync(ctx)
	if err != nil {
		if !isTransient(err) {
			return state.ExecSyncSnapshot{}, err
		}
		return c.persistedSnapshot(), fmt.Errorf("%w: sync: %v", ErrPartitioned, err)
	}
	c.anchorCoord(snap.CoordNow, monoSend)
	c.mu.Lock()
	snapshotCopy := snap
	c.snapshot = &snapshotCopy
	c.mu.Unlock()
	err = c.journal.UpdateState(func(st *execjournal.ExecState) error {
		if snap.SelfNodeID != "" {
			st.SelfNodeID = snap.SelfNodeID
		}
		for _, run := range append(slicesClone(snap.ResumableRuns), snap.UnresolvedOrphans...) {
			existing := st.KnownRuns[run.RunID]
			st.KnownRuns[run.RunID] = execjournal.RunRef{
				WatchID: run.WatchID, AccountID: run.AccountID,
				LeaseID: run.LeaseID, LeaseGen: run.LeaseGeneration,
				RunKind:      run.RunKind,
				QuotaCounted: existing.QuotaCounted,
				QuotaWindow:  existing.QuotaWindow,
			}
		}
		return nil
	})
	if err != nil {
		return snap, fmt.Errorf("rpcclient: persist sync state: %w", err)
	}
	return snap, nil
}

func slicesClone[T any](in []T) []T {
	if in == nil {
		return nil
	}
	out := make([]T, len(in))
	copy(out, in)
	return out
}

func (c *Client) persistedSnapshot() state.ExecSyncSnapshot {
	st, err := c.journal.LoadState()
	if err != nil {
		return state.ExecSyncSnapshot{}
	}
	snap := state.ExecSyncSnapshot{
		SelfNodeID:          st.SelfNodeID,
		ActivePolicyVersion: st.LastAckedPolicyVersion,
		ActivePolicyHash:    st.LastAckedPolicyHash,
	}
	if st.LastAckedPolicyBody != nil {
		snap.ActivePolicy = *st.LastAckedPolicyBody
	}
	if est, ok := c.estCoordNow(); ok {
		snap.CoordNow = est
	} else if st.LastAckedCoordMS > 0 {
		snap.CoordNow = domain.FromUnixMilliUTC(st.LastAckedCoordMS)
	}
	return snap
}

// AckPolicy acks a policy version/hash and, on coordinator
// success, persists the ack. Acking the ACTIVE version persists
// version+hash+body as the partition-envelope authority and
// anchors ack monotonic time; acking a PENDING version records
// only the pending ack (the pending body must not authorize
// partitioned booking before ack-all promotion). A persist
// failure after a successful ack returns an error; retrying the
// ack is idempotent (deterministic UUIDv5 key).
func (c *Client) AckPolicy(ctx context.Context, version int64, hash string) error {
	if err := c.ready(); err != nil {
		return err
	}
	key := rpc.IdempotencyKeyFor(c.selfNodeID(), "POST /v1/policy/ack",
		fmt.Sprint(version), hash)
	if err := c.rpc.AckPolicy(ctx, version, hash, key); err != nil {
		if isTransient(err) {
			return fmt.Errorf("%w: ack policy: %v", ErrPartitioned, err)
		}
		return err
	}
	est, _ := c.estCoordNow()
	c.mu.Lock()
	snap := c.snapshot
	c.mu.Unlock()
	isActive := snap != nil && snap.ActivePolicyVersion == version && snap.ActivePolicyHash == hash
	err := c.journal.UpdateState(func(st *execjournal.ExecState) error {
		if isActive {
			body := snap.ActivePolicy
			st.LastAckedPolicyVersion = version
			st.LastAckedPolicyHash = hash
			st.LastAckedPolicyBody = &body
			if !est.IsZero() {
				st.LastAckedCoordMS = domain.UnixMilliUTC(est)
			}
			st.LastAckedPendingVersion = 0
			st.LastAckedPendingHash = ""
		} else {
			st.LastAckedPendingVersion = version
			st.LastAckedPendingHash = hash
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("rpcclient: persist policy ack: %w", err)
	}
	if isActive {
		c.mu.Lock()
		c.ackedMono = c.nowMono()
		c.ackedMonoKnown = true
		c.mu.Unlock()
	}
	return nil
}

// ClaimPollLease fails closed while partitioned or locally
// halted. The claim token is persisted before send so a lost
// response retries into the coordinator's remaining-TTL dedupe.
func (c *Client) ClaimPollLease(ctx context.Context, watchID string) (state.LeaseGrant, error) {
	if err := c.ready(); err != nil {
		return state.LeaseGrant{}, err
	}
	if c.halted(watchID) {
		return state.LeaseGrant{}, fmt.Errorf("%w: %s", ErrLocallyHalted, watchID)
	}
	tokenKey := "claim_poll:" + watchID
	token, err := c.opToken(tokenKey)
	if err != nil {
		return state.LeaseGrant{}, err
	}
	monoSend := c.nowMono()
	result, err := c.rpc.ClaimPoll(ctx, watchID, token)
	c.finishOp(tokenKey, err)
	if err != nil {
		if isTransient(err) {
			return state.LeaseGrant{}, fmt.Errorf("%w: claim poll: %v", ErrPartitioned, err)
		}
		return state.LeaseGrant{}, err
	}
	c.anchorCoord(result.Grant.CoordNow, monoSend)
	if err := c.trackLease(result.Grant, monoSend); err != nil {
		return state.LeaseGrant{}, err
	}
	return result.Grant, nil
}

// ClaimResumeLease is ClaimPollLease for a suspended run; same
// fail-closed partition behavior.
func (c *Client) ClaimResumeLease(ctx context.Context, watchID, runID string) (state.LeaseGrant, error) {
	if err := c.ready(); err != nil {
		return state.LeaseGrant{}, err
	}
	if c.halted(watchID) {
		return state.LeaseGrant{}, fmt.Errorf("%w: %s", ErrLocallyHalted, watchID)
	}
	tokenKey := "claim_resume:" + runID
	token, err := c.opToken(tokenKey)
	if err != nil {
		return state.LeaseGrant{}, err
	}
	monoSend := c.nowMono()
	result, err := c.rpc.ClaimResume(ctx, watchID, runID, token)
	c.finishOp(tokenKey, err)
	if err != nil {
		if isTransient(err) {
			return state.LeaseGrant{}, fmt.Errorf("%w: claim resume: %v", ErrPartitioned, err)
		}
		return state.LeaseGrant{}, err
	}
	c.anchorCoord(result.Grant.CoordNow, monoSend)
	grant := result.Grant
	if grant.ActiveRun == "" {
		grant.ActiveRun = runID
	}
	if err := c.trackLease(grant, monoSend); err != nil {
		return state.LeaseGrant{}, err
	}
	// Refresh the run reference under the new lease generation.
	if st, err := c.journal.LoadState(); err == nil {
		if ref, ok := st.KnownRuns[runID]; ok {
			ref.LeaseID = grant.LeaseID
			ref.LeaseGen = grant.Generation
			_ = c.journal.NoteRun(runID, ref)
		}
	}
	return result.Grant, nil
}

// RenewLease renews and re-anchors the monotonic deadline.
// Partitioned, it returns ErrPartitioned and leaves the existing
// deadline untouched: the caller retries until LocalHardDeadline
// and then self-fences. ForceStopRun in a successful grant is
// returned as-is for execnode to act on.
func (c *Client) RenewLease(ctx context.Context, leaseID string, gen int64) (state.LeaseGrant, error) {
	if err := c.ready(); err != nil {
		return state.LeaseGrant{}, err
	}
	monoSend := c.nowMono()
	result, err := c.rpc.RenewLease(ctx, leaseID, gen)
	if err != nil {
		if isTransient(err) {
			return state.LeaseGrant{}, fmt.Errorf("%w: renew lease: %v", ErrPartitioned, err)
		}
		return state.LeaseGrant{}, err
	}
	c.anchorCoord(result.Grant.CoordNow, monoSend)
	grant := result.Grant
	if grant.WatchID == "" {
		grant.WatchID = c.watchForLease(leaseID)
	}
	if grant.ActiveRun == "" {
		// Preserve the tracked run binding the partitioned
		// envelope identity check relies on.
		if info, ok := c.leaseForWatch(grant.WatchID); ok && info.leaseID == leaseID {
			grant.ActiveRun = info.runID
		}
	}
	if err := c.trackLease(grant, monoSend); err != nil {
		return state.LeaseGrant{}, err
	}
	return result.Grant, nil
}

// PromoteToSaga fails closed while partitioned or locally halted,
// and persists the run reference on success.
func (c *Client) PromoteToSaga(ctx context.Context, req state.PromoteToSagaReq) (state.LeaseGrant, state.RunRecord, error) {
	if err := c.ready(); err != nil {
		return state.LeaseGrant{}, state.RunRecord{}, err
	}
	if c.halted(req.WatchID) {
		return state.LeaseGrant{}, state.RunRecord{}, fmt.Errorf("%w: %s", ErrLocallyHalted, req.WatchID)
	}
	tokenKey := "promote:" + req.WatchID
	token, err := c.opToken(tokenKey)
	if err != nil {
		return state.LeaseGrant{}, state.RunRecord{}, err
	}
	monoSend := c.nowMono()
	result, err := c.rpc.PromoteSaga(ctx, req, token)
	c.finishOp(tokenKey, err)
	if err != nil {
		if isTransient(err) {
			return state.LeaseGrant{}, state.RunRecord{}, fmt.Errorf("%w: promote saga: %v", ErrPartitioned, err)
		}
		return state.LeaseGrant{}, state.RunRecord{}, err
	}
	c.anchorCoord(result.Grant.CoordNow, monoSend)
	grant := result.Grant
	if grant.ActiveRun == "" {
		grant.ActiveRun = result.Run.RunID
	}
	if err := c.trackLease(grant, monoSend); err != nil {
		return state.LeaseGrant{}, state.RunRecord{}, err
	}
	err = c.journal.NoteRun(result.Run.RunID, execjournal.RunRef{
		WatchID: result.Run.WatchID, AccountID: result.Run.AccountID,
		LeaseID: result.Run.LeaseID, LeaseGen: result.Run.LeaseGeneration,
		RunKind: result.Run.RunKind,
	})
	if err != nil {
		return state.LeaseGrant{}, state.RunRecord{}, fmt.Errorf("rpcclient: persist run reference: %w", err)
	}
	return result.Grant, result.Run, nil
}

// ReleasePollLease releases a poll lease. Partitioned, the lease
// simply expires coordinator-side; the error tells the caller the
// release was not confirmed.
func (c *Client) ReleasePollLease(ctx context.Context, leaseID string, gen int64) error {
	if err := c.ready(); err != nil {
		return err
	}
	key := rpc.IdempotencyKeyFor(c.selfNodeID(), "POST /v1/leases/release",
		leaseID, fmt.Sprint(gen))
	if err := c.rpc.ReleaseLease(ctx, leaseID, gen, key); err != nil {
		if isTransient(err) {
			return fmt.Errorf("%w: release lease: %v", ErrPartitioned, err)
		}
		return err
	}
	c.untrackLease(leaseID)
	return nil
}

// ReportObservation reports one observation. The local poll
// sequence is incremented and persisted before send (observation
// idempotency key, R5-6). Partitioned, the observation is
// ephemeral: dropped, never journaled (R5-7).
func (c *Client) ReportObservation(ctx context.Context, leaseID string, gen int64, obs state.ObservationInput) (state.ObservationAck, error) {
	if err := c.ready(); err != nil {
		return state.ObservationAck{}, err
	}
	var pollSeq int64
	err := c.journal.UpdateState(func(st *execjournal.ExecState) error {
		st.LocalPollSeqByWatch[obs.WatchID]++
		pollSeq = st.LocalPollSeqByWatch[obs.WatchID]
		return nil
	})
	if err != nil {
		return state.ObservationAck{}, fmt.Errorf("rpcclient: persist poll seq: %w", err)
	}
	key := rpc.IdempotencyKeyFor(c.selfNodeID(), "POST /v1/observations",
		obs.WatchID, fmt.Sprint(gen), fmt.Sprint(pollSeq))
	ack, err := c.rpc.ReportObservation(ctx, leaseID, gen, obs, key)
	if err != nil {
		if isTransient(err) {
			return state.ObservationAck{}, fmt.Errorf("%w: report observation: %v", ErrPartitioned, err)
		}
		return state.ObservationAck{}, err
	}
	return ack, nil
}

// IsWithinPartitionBookEnvelope checks the 5 §1.3 conditions for
// partitioned booking on watchID: (a) an unexpired saga lease
// before its monotonic hard deadline, (b) monotonic elapsed since
// the active-policy ack within PartitionTTL, (c) last-acked
// ACTIVE policy allows AUTO for an enabled, non-alert-only watch
// with fresh terms against estimated coordinator time, (d) the
// caller freshly re-read held state and confirmed no existing
// reservation (heldReReadFresh), and (e) persisted partition
// quota for the current window below the executor's cap. A
// locally halted watch is never inside the envelope. This mirrors
// policy.EvaluatePartition's non-destructive rows; rpcclient may
// not import policy (archtest DAG), so the terms-freshness check
// is duplicated here in miniature.
func (c *Client) IsWithinPartitionBookEnvelope(watchID string, heldReReadFresh bool) bool {
	return c.withinEnvelope(watchID, heldReReadFresh, false)
}

// withinEnvelope is IsWithinPartitionBookEnvelope with the quota
// condition optionally already satisfied by this run's earlier
// counted dispatch: quota is charged once per partitioned saga,
// so later steps of the same saga must not fail condition (e)
// against their own consumption.
func (c *Client) withinEnvelope(watchID string, heldReReadFresh, quotaAlreadyCounted bool) bool {
	if c.ready() != nil || !heldReReadFresh {
		return false
	}
	// (a) saga lease before monotonic hard deadline.
	info, ok := c.leaseForWatch(watchID)
	if !ok || info.phase != domain.LeaseSaga || c.nowMono() >= info.deadlineMono {
		return false
	}
	st, err := c.journal.LoadState()
	if err != nil {
		return false
	}
	if _, halted := st.LocallyHaltedWatches[watchID]; halted {
		return false
	}
	body := st.LastAckedPolicyBody
	if body == nil {
		return false
	}
	// (b) ack age within PartitionTTL, monotonic only. An ack
	// anchor from a previous process does not exist: cold start
	// partitioned never books.
	c.mu.Lock()
	ackedMono, ackedKnown := c.ackedMono, c.ackedMonoKnown
	c.mu.Unlock()
	if !ackedKnown {
		return false
	}
	elapsed := c.nowMono() - ackedMono
	if elapsed < 0 || elapsed > time.Duration(body.PartitionTTLSeconds)*time.Second {
		return false
	}
	// (c) AUTO + fresh terms at estimated coordinator time.
	est, ok := c.estCoordNow()
	if !ok {
		return false
	}
	var watch *domain.WatchSpec
	for i := range body.Watches {
		if body.Watches[i].WatchID != watchID {
			continue
		}
		if watch != nil {
			return false // duplicate watch in body: corrupt, fail closed
		}
		watch = &body.Watches[i]
	}
	if watch == nil || !watch.Enabled || watch.AlertOnly || watch.Mode != domain.PolicyModeAuto {
		return false
	}
	if !termsFresh(body.Terms[watch.Provider], est) {
		return false
	}
	// (e) partition quota for the current window below cap.
	if quotaAlreadyCounted {
		return true
	}
	cap := c.partitionQuotaCap(st, body)
	if cap <= 0 {
		return false
	}
	used := st.PartitionQuotaUsedByWindow[quotaWindowKey(watch.QuotaWindowKind, est)]
	return used >= 0 && used < cap
}

func (c *Client) partitionQuotaCap(st execjournal.ExecState, body *domain.PolicySpec) int64 {
	c.mu.Lock()
	snap := c.snapshot
	c.mu.Unlock()
	if snap != nil && snap.SelfPartitionQuotaCap > 0 {
		return snap.SelfPartitionQuotaCap
	}
	if body != nil && st.SelfNodeID != "" {
		if executor, ok := body.Executors[st.SelfNodeID]; ok {
			return executor.PartitionQuotaCap
		}
	}
	if snap != nil {
		return snap.SelfPartitionQuotaCap
	}
	return 0
}

// quotaWindowKey mirrors the store's budget window derivation.
func quotaWindowKey(windowKind string, now time.Time) string {
	if windowKind == domain.WindowKindUTCHour {
		return now.UTC().Format("2006-01-02T15")
	}
	return now.UTC().Format("2006-01-02")
}

// termsFresh mirrors policy's freshness rule: clear posture,
// reviewed in the past, age within MaxAgeDays (boundary fresh).
func termsFresh(terms domain.TermsRecord, now time.Time) bool {
	if terms.Posture != domain.TermsClear || terms.MaxAgeDays <= 0 {
		return false
	}
	if terms.ReviewedAt.IsZero() || terms.ReviewedAt.After(now) {
		return false
	}
	if int64(terms.MaxAgeDays) > (1<<62)/(24*60*60) {
		return true
	}
	capSeconds := int64(terms.MaxAgeDays) * 24 * 60 * 60
	ageSeconds := now.Unix() - terms.ReviewedAt.Unix()
	if ageSeconds != capSeconds {
		return ageSeconds < capSeconds
	}
	return now.Nanosecond() <= terms.ReviewedAt.Nanosecond()
}

// consumePartitionQuota increments the persisted partition quota
// once per run, fsynced before the partitioned dispatch it
// authorizes (§1.3 condition (e)).
func (c *Client) consumePartitionQuota(runID, watchID string) error {
	est, ok := c.estCoordNow()
	if !ok {
		return ErrOutsideEnvelope
	}
	return c.journal.UpdateState(func(st *execjournal.ExecState) error {
		ref, known := st.KnownRuns[runID]
		if known && ref.QuotaCounted {
			return nil
		}
		windowKind := domain.WindowKindUTCDay
		if st.LastAckedPolicyBody != nil {
			for _, watch := range st.LastAckedPolicyBody.Watches {
				if watch.WatchID == watchID {
					windowKind = watch.QuotaWindowKind
					break
				}
			}
		}
		window := quotaWindowKey(windowKind, est)
		st.PartitionQuotaUsedByWindow[window]++
		if known {
			ref.QuotaCounted = true
			ref.QuotaWindow = window
			st.KnownRuns[runID] = ref
		}
		return nil
	})
}

// RecordStepIntent journals the dispatch fact (fsync) BEFORE any
// dispatch, then records it with the coordinator. Connected
// success and partitioned-in-envelope acceptance both return nil
// (the engine may dispatch); partitioned outside the envelope,
// or a destructive change saga while partitioned, returns an
// error and the engine must NOT dispatch — the journaled intent
// then surfaces as UnconfirmedOnce for VERIFY, never blind retry.
// heldReReadFresh is not knowable here; the engine's fresh held
// re-read is its obligation before a book dispatch, and the
// envelope check here assumes it (see
// IsWithinPartitionBookEnvelope for the explicit form).
func (c *Client) RecordStepIntent(ctx context.Context, req state.StepIntentReq) error {
	if err := c.ready(); err != nil {
		return err
	}
	if err := c.journal.AppendIntent(req, c.nowMono().Nanoseconds()); err != nil {
		return err
	}
	key := rpc.IdempotencyKeyFor(c.selfNodeID(), "POST /v1/runs/step-intent",
		req.RunID, fmt.Sprint(req.Seq), fmt.Sprint(req.AttemptNo))
	err := c.rpc.StepIntent(ctx, req, key)
	if err == nil {
		return nil
	}
	if !isTransient(err) {
		return err
	}
	// Partitioned: only a known non-destructive book saga inside
	// the envelope may proceed. Envelope check and quota consume
	// hold partitionMu together (condition (e) atomicity), and the
	// intent's lease identity must be exactly the known run's and
	// the tracked saga lease's: a stale goroutine must not dispatch
	// under a replacement lease's deadline (condition (a) is a
	// lease for THIS booking).
	c.partitionMu.Lock()
	defer c.partitionMu.Unlock()
	st, stateErr := c.journal.LoadState()
	if stateErr != nil {
		return fmt.Errorf("%w: load state: %v", ErrPartitioned, stateErr)
	}
	ref, known := st.KnownRuns[req.RunID]
	if !known || ref.RunKind != domain.RunKindBook {
		return fmt.Errorf("%w: run kind %q is not a partitioned book saga", ErrOutsideEnvelope, ref.RunKind)
	}
	if req.LeaseID != ref.LeaseID || req.LeaseGen != ref.LeaseGen {
		return fmt.Errorf("%w: intent lease %s gen %d is not run %s lease %s gen %d",
			ErrOutsideEnvelope, req.LeaseID, req.LeaseGen, req.RunID, ref.LeaseID, ref.LeaseGen)
	}
	info, tracked := c.leaseForWatch(ref.WatchID)
	if !tracked || info.leaseID != req.LeaseID || info.gen != req.LeaseGen || info.runID != req.RunID {
		return fmt.Errorf("%w: tracked saga lease for watch %s is not lease %s gen %d run %s",
			ErrOutsideEnvelope, ref.WatchID, req.LeaseID, req.LeaseGen, req.RunID)
	}
	if !c.withinEnvelope(ref.WatchID, true, ref.QuotaCounted) {
		return fmt.Errorf("%w: watch %s", ErrOutsideEnvelope, ref.WatchID)
	}
	if err := c.consumePartitionQuota(req.RunID, ref.WatchID); err != nil {
		return err
	}
	c.logger.Warn("rpcclient: step intent accepted partitioned; queued for reconcile",
		"run_id", req.RunID, "watch_id", ref.WatchID)
	return nil
}

// RecordStepAttempt journals the outcome fact, then records it
// with the coordinator. Partitioned, the journaled fact queues
// for reconcile and nil is returned: the step already dispatched,
// so blocking the engine on coordinator reachability would only
// delay VERIFY/completion.
func (c *Client) RecordStepAttempt(ctx context.Context, req state.StepAttemptReq) error {
	if err := c.ready(); err != nil {
		return err
	}
	if err := c.journal.AppendAttempt(req, c.nowMono().Nanoseconds()); err != nil {
		return err
	}
	key := rpc.IdempotencyKeyFor(c.selfNodeID(), "POST /v1/runs/step-attempt",
		req.RunID, fmt.Sprint(req.Seq), fmt.Sprint(req.AttemptNo))
	err := c.rpc.StepAttempt(ctx, req, key)
	if err == nil {
		return nil
	}
	if isTransient(err) {
		c.logger.Warn("rpcclient: step attempt journaled partitioned; queued for reconcile",
			"run_id", req.RunID)
		return nil
	}
	return err
}

// CompleteRun journals the completion fact first, then completes
// with the coordinator. Partitioned, the watch is halted locally
// (it cannot re-book before reconcile) and nil is returned: the
// completion is durable locally and DrainAndReconcile uploads it
// on reconnect. A permanent coordinator rejection also halts the
// watch and returns the error.
func (c *Client) CompleteRun(ctx context.Context, leaseID string, gen int64, runID string, status domain.RunStatus, verify *state.VerifyResult, failure domain.FailureKind) error {
	if err := c.ready(); err != nil {
		return err
	}
	if failure == "" {
		failure = domain.FailureNone
	}
	if err := c.journal.AppendCompletion(runID, leaseID, gen, status, verify, failure); err != nil {
		return err
	}
	key := rpc.IdempotencyKeyFor(c.selfNodeID(), "POST /v1/runs/complete",
		runID, fmt.Sprint(gen))
	err := c.rpc.CompleteRun(ctx, leaseID, gen, runID, status, verify, failure, key)
	if err == nil {
		c.untrackLease(leaseID)
		return nil
	}
	// Halt locally either way: partitioned completion must not
	// re-book before reconcile, and a rejected completion needs
	// owner attention, not a retry loop.
	if st, stateErr := c.journal.LoadState(); stateErr == nil {
		if ref, known := st.KnownRuns[runID]; known {
			if haltErr := c.haltWatch(ref.WatchID, ref.AccountID); haltErr != nil {
				c.logger.Error("rpcclient: halt watch after completion", "err", haltErr)
			}
		}
	}
	c.untrackLease(leaseID)
	if isTransient(err) {
		c.logger.Warn("rpcclient: run completed partitioned; watch halted until reconcile",
			"run_id", runID, "status", string(status))
		return nil
	}
	return err
}

// ReconcileHistoricalRun uploads one historical batch directly.
// DrainAndReconcile is the journal-driven path; this satisfies
// state.Client for callers holding an explicit batch. The
// idempotency key binds the exact batch content.
func (c *Client) ReconcileHistoricalRun(ctx context.Context, req state.ReconcileBatchReq) (state.ReconcileBatchResp, error) {
	if err := c.ready(); err != nil {
		return state.ReconcileBatchResp{}, err
	}
	if req.Failure == "" {
		req.Failure = domain.FailureNone
	}
	data, err := json.Marshal(rpc.ReconcileToDTO(req))
	if err != nil {
		return state.ReconcileBatchResp{}, err
	}
	sum := sha256.Sum256(data)
	key := rpc.IdempotencyKeyFor(c.selfNodeID(), "POST /v1/runs/reconcile",
		req.RunID, fmt.Sprint(req.LeaseGeneration), hex.EncodeToString(sum[:]))
	resp, err := c.rpc.ReconcileRun(ctx, req, key)
	if err != nil && isTransient(err) {
		return state.ReconcileBatchResp{}, fmt.Errorf("%w: reconcile: %v", ErrPartitioned, err)
	}
	return resp, err
}

// DrainAndReconcile uploads every buffered journal batch in seq
// order, chunked to <=50 items, before the caller claims new
// work. 2xx compacts the chunk; permanent 4xx
// ({400,403,409,413,422}) quarantines it, halts its watch
// locally, compacts, and continues with other runs, returning
// ErrQuarantined at the end; transient failure stops the drain
// without compacting and returns ErrPartitioned for retry next
// tick.
func (c *Client) DrainAndReconcile(ctx context.Context) error {
	if err := c.ready(); err != nil {
		return err
	}
	items, err := c.journal.PendingReconcileBatches(execjournal.MaxReconcileItems)
	if err != nil {
		return err
	}
	var quarantineErr error
	for _, item := range items {
		key := rpc.IdempotencyKeyFor(c.selfNodeID(), "POST /v1/runs/reconcile",
			item.RunID, fmt.Sprint(item.Req.LeaseGeneration),
			fmt.Sprint(item.MinSeq), fmt.Sprint(item.MaxSeq))
		_, err := c.rpc.ReconcileRun(ctx, item.Req, key)
		switch {
		case err == nil:
			if err := c.journal.CompactBatch(item); err != nil {
				return fmt.Errorf("rpcclient: compact reconciled run %s: %w", item.RunID, err)
			}
		case isPermanentReconcileStatus(err):
			if qErr := c.journal.QuarantineBatch(item, err.Error()); qErr != nil {
				return fmt.Errorf("rpcclient: quarantine run %s: %w", item.RunID, qErr)
			}
			if cErr := c.journal.CompactBatch(item); cErr != nil {
				return fmt.Errorf("rpcclient: compact quarantined run %s: %w", item.RunID, cErr)
			}
			if quarantineErr == nil {
				quarantineErr = fmt.Errorf("%w: run %s watch %s: %v",
					ErrQuarantined, item.RunID, item.WatchID, err)
			}
		case isTransient(err):
			if quarantineErr != nil {
				return quarantineErr
			}
			return fmt.Errorf("%w: drain reconcile run %s: %v", ErrPartitioned, item.RunID, err)
		default:
			// Non-quarantine permanent status (e.g. 401/404):
			// stop without compacting; retrying or dropping
			// would both be wrong without owner diagnosis.
			if quarantineErr != nil {
				return quarantineErr
			}
			return err
		}
	}
	return quarantineErr
}

// failClosedCompletion journals a needs_human completion and
// halts the watch when a pause/approval cannot reach the
// coordinator (R5-7: no dead offline pause/approval queue).
func (c *Client) failClosedCompletion(leaseID string, gen int64, runID string, failure domain.FailureKind) {
	if err := c.journal.AppendCompletion(runID, leaseID, gen,
		domain.StatusNeedsHuman, nil, failure); err != nil {
		c.logger.Error("rpcclient: journal needs_human completion", "run_id", runID, "err", err)
	}
	if st, err := c.journal.LoadState(); err == nil {
		if ref, known := st.KnownRuns[runID]; known {
			if err := c.haltWatch(ref.WatchID, ref.AccountID); err != nil {
				c.logger.Error("rpcclient: halt watch", "err", err)
			}
		}
	}
	c.untrackLease(leaseID)
}

// RequestApproval fails closed partitioned: needs_human
// completion journaled, watch halted, ErrPartitioned returned.
// The token key carries the approval kind because
// state.Client's signature has no step discriminator (PLAN.md's
// "approval:<run>" shape); the token clears on success/terminal
// failure, and a lost-response retry reuses it for dedupe.
func (c *Client) RequestApproval(ctx context.Context, leaseID string, gen int64, req state.ApprovalRequestInput) (state.ApprovalRecord, error) {
	if err := c.ready(); err != nil {
		return state.ApprovalRecord{}, err
	}
	tokenKey := "approval:" + req.RunID + ":" + string(req.Kind)
	token, err := c.opToken(tokenKey)
	if err != nil {
		return state.ApprovalRecord{}, err
	}
	rec, err := c.rpc.RequestApproval(ctx, leaseID, gen, req, token)
	c.finishOp(tokenKey, err)
	if err != nil {
		if isTransient(err) {
			c.failClosedCompletion(leaseID, gen, req.RunID, domain.FailurePolicyBlocked)
			return state.ApprovalRecord{}, fmt.Errorf("%w: request approval (needs_human journaled): %v", ErrPartitioned, err)
		}
		return state.ApprovalRecord{}, err
	}
	c.untrackLease(leaseID)
	return rec, nil
}

// PollApproval is a coordinator read; partitioned it fails with
// ErrPartitioned (no local approval authority exists).
func (c *Client) PollApproval(ctx context.Context, approvalID string) (state.ApprovalRecord, error) {
	if err := c.ready(); err != nil {
		return state.ApprovalRecord{}, err
	}
	rec, err := c.rpc.PollApproval(ctx, approvalID)
	if err != nil && isTransient(err) {
		return state.ApprovalRecord{}, fmt.Errorf("%w: poll approval: %v", ErrPartitioned, err)
	}
	return rec, err
}

// OpenPause fails closed partitioned exactly like RequestApproval.
// The token key carries the gate as discriminator (no step in the
// state.Client signature).
func (c *Client) OpenPause(ctx context.Context, leaseID string, gen int64, req state.PauseOpenInput) (state.PauseRecord, error) {
	if err := c.ready(); err != nil {
		return state.PauseRecord{}, err
	}
	tokenKey := "pause:" + req.RunID + ":" + string(req.Gate)
	token, err := c.opToken(tokenKey)
	if err != nil {
		return state.PauseRecord{}, err
	}
	rec, err := c.rpc.OpenPause(ctx, leaseID, gen, req, token)
	c.finishOp(tokenKey, err)
	if err != nil {
		if isTransient(err) {
			c.failClosedCompletion(leaseID, gen, req.RunID, domain.FailureGateTriggered)
			return state.PauseRecord{}, fmt.Errorf("%w: open pause (needs_human journaled): %v", ErrPartitioned, err)
		}
		return state.PauseRecord{}, err
	}
	c.untrackLease(leaseID)
	return rec, nil
}

// PollPause is a coordinator read; partitioned it fails with
// ErrPartitioned.
func (c *Client) PollPause(ctx context.Context, pauseID string) (state.PauseRecord, error) {
	if err := c.ready(); err != nil {
		return state.PauseRecord{}, err
	}
	rec, err := c.rpc.PollPause(ctx, pauseID)
	if err != nil && isTransient(err) {
		return state.PauseRecord{}, fmt.Errorf("%w: poll pause: %v", ErrPartitioned, err)
	}
	return rec, err
}

// ReserveBudget always fails closed partitioned: the global
// window cap cannot be verified locally. The token key is
// "budget:<run>" (no step in the signature); it clears on
// success so the next reserve in the same run mints fresh, and a
// lost-response retry dedupes.
func (c *Client) ReserveBudget(ctx context.Context, leaseID string, gen int64, runID string) (state.BudgetReservation, error) {
	if err := c.ready(); err != nil {
		return state.BudgetReservation{}, err
	}
	tokenKey := "budget:" + runID
	token, err := c.opToken(tokenKey)
	if err != nil {
		return state.BudgetReservation{}, err
	}
	rec, err := c.rpc.ReserveBudget(ctx, leaseID, gen, runID, token)
	c.finishOp(tokenKey, err)
	if err != nil {
		if isTransient(err) {
			return state.BudgetReservation{}, fmt.Errorf("%w: reserve budget: %v", ErrPartitioned, err)
		}
		return state.BudgetReservation{}, err
	}
	return rec, nil
}

// ReconcileBudget queues the usage fact in the journal when
// partitioned (the coordinator also expires stale reservations at
// full reserved cost). A permanent rejection is returned without
// journaling: the reservation expiry path is the safe fallback.
func (c *Client) ReconcileBudget(ctx context.Context, leaseID string, gen int64, entryID string, usage state.AgentUsageInput) error {
	if err := c.ready(); err != nil {
		return err
	}
	key := rpc.IdempotencyKeyFor(c.selfNodeID(), "POST /v1/budgets/reconcile", entryID)
	err := c.rpc.ReconcileBudget(ctx, leaseID, gen, entryID, usage, key)
	if err == nil {
		return nil
	}
	if !isTransient(err) {
		return err
	}
	// The journal API keys usage by run; recover it from the
	// lease tracker / known runs.
	runID := ""
	if watchID := c.watchForLease(leaseID); watchID != "" {
		if info, ok := c.leaseForWatch(watchID); ok {
			runID = info.runID
		}
	}
	if runID == "" {
		if st, stateErr := c.journal.LoadState(); stateErr == nil {
			for id, ref := range st.KnownRuns {
				if ref.LeaseID == leaseID && ref.LeaseGen == gen {
					runID = id
					break
				}
			}
		}
	}
	if runID == "" {
		return fmt.Errorf("%w: reconcile budget (run unknown, usage not journaled): %v", ErrPartitioned, err)
	}
	if err := c.journal.AppendBudgetUsage(runID, entryID, usage); err != nil {
		return err
	}
	return nil
}

// PrepareChangerAndPermit always fails closed partitioned:
// destructive operations are prohibited without the coordinator.
func (c *Client) PrepareChangerAndPermit(ctx context.Context, leaseID string, gen int64, runID, obsID, targetSlotID, heldID string) (state.ChangerPrepResult, error) {
	if err := c.ready(); err != nil {
		return state.ChangerPrepResult{}, err
	}
	key := rpc.IdempotencyKeyFor(c.selfNodeID(), "POST /v1/changer/prepare", runID, heldID)
	rec, err := c.rpc.PrepareChanger(ctx, leaseID, gen, runID, obsID, targetSlotID, heldID, key)
	if err != nil && isTransient(err) {
		return state.ChangerPrepResult{}, fmt.Errorf("%w: prepare changer: %v", ErrPartitioned, err)
	}
	return rec, err
}

// ConsumeDeletePermit always fails closed partitioned.
func (c *Client) ConsumeDeletePermit(ctx context.Context, leaseID string, gen int64, runID, permitID, heldID string) (domain.ConsumedPermit, error) {
	if err := c.ready(); err != nil {
		return domain.ConsumedPermit{}, err
	}
	key := rpc.IdempotencyKeyFor(c.selfNodeID(), "POST /v1/permits/consume", permitID)
	rec, err := c.rpc.ConsumePermit(ctx, leaseID, gen, runID, permitID, heldID, key)
	if err != nil && isTransient(err) {
		return domain.ConsumedPermit{}, fmt.Errorf("%w: consume permit: %v", ErrPartitioned, err)
	}
	return rec, err
}

// ReleaseChangerOwn releases this run's changer lease.
func (c *Client) ReleaseChangerOwn(ctx context.Context, leaseID string, gen int64, runID, changerLeaseID string) error {
	if err := c.ready(); err != nil {
		return err
	}
	key := rpc.IdempotencyKeyFor(c.selfNodeID(), "POST /v1/changer/release", changerLeaseID)
	err := c.rpc.ReleaseChanger(ctx, leaseID, gen, runID, changerLeaseID, key)
	if err != nil && isTransient(err) {
		return fmt.Errorf("%w: release changer: %v", ErrPartitioned, err)
	}
	return err
}

// LookupBoundCache falls back partitioned to the last synced
// snapshot's bound cache entries (exact provider/account/action/
// params/target binding, R4-9). With no snapshot ever synced it
// fails with ErrPartitioned rather than inventing a miss.
func (c *Client) LookupBoundCache(ctx context.Context, leaseID string, gen int64, watchID, provider, accountID, actionKey, paramsHash, targetHash string) (*state.CacheEntry, bool, error) {
	if err := c.ready(); err != nil {
		return nil, false, err
	}
	entry, found, err := c.rpc.LookupCache(ctx, leaseID, gen, watchID, provider, accountID, actionKey, paramsHash, targetHash)
	if err == nil {
		return entry, found, nil
	}
	if !isTransient(err) {
		return nil, false, err
	}
	c.mu.Lock()
	snap := c.snapshot
	c.mu.Unlock()
	if snap == nil {
		return nil, false, fmt.Errorf("%w: lookup cache (no synced snapshot): %v", ErrPartitioned, err)
	}
	for i := range snap.CacheEntries {
		candidate := snap.CacheEntries[i]
		if candidate.Provider == provider && candidate.AccountID == accountID &&
			candidate.ActionKey == actionKey && candidate.ParamsHash == paramsHash &&
			candidate.TargetHash == targetHash {
			return &candidate, true, nil
		}
	}
	return nil, false, nil
}

// ProposeCompileDown is best-effort: partitioned it is skipped
// (ErrPartitioned, never journaled, never blocking, R5-7).
func (c *Client) ProposeCompileDown(ctx context.Context, runID string, stepSeq int, actionKey string, recipe state.CompileRecipe) (string, error) {
	if err := c.ready(); err != nil {
		return "", err
	}
	key := rpc.IdempotencyKeyFor(c.selfNodeID(), "POST /v1/cache/propose-compile",
		runID, fmt.Sprint(stepSeq), recipe.RecipeHash)
	approvalID, err := c.rpc.ProposeCompile(ctx, runID, stepSeq, actionKey, recipe, key)
	if err != nil && isTransient(err) {
		return "", fmt.Errorf("%w: propose compile skipped: %v", ErrPartitioned, err)
	}
	return approvalID, err
}

// --- G1 executor gate ops: fail closed partitioned, never
// journaled, never guessed offline ---

func (c *Client) OpenGate(ctx context.Context, req state.OpenGateReq) (state.GateEpisodeRecord, error) {
	if err := c.ready(); err != nil {
		return state.GateEpisodeRecord{}, err
	}
	req.RouteOverride = nil // coordinator-internal only; never on wire
	resp, err := c.rpc.OpenGate(ctx, rpc.OpenGateRequestFromState(req))
	if err != nil {
		if isTransient(err) {
			return state.GateEpisodeRecord{}, fmt.Errorf("%w: open gate: %v", ErrPartitioned, err)
		}
		return state.GateEpisodeRecord{}, err
	}
	return resp.Episode.ToRecord(), nil
}

func (c *Client) WaitGate(ctx context.Context, episodeID string, waitMS int64) (state.GateWaitResult, error) {
	if err := c.ready(); err != nil {
		return state.GateWaitResult{}, err
	}
	resp, err := c.rpc.WaitGate(ctx, episodeID, waitMS)
	if err != nil {
		if isTransient(err) {
			return state.GateWaitResult{}, fmt.Errorf("%w: wait gate: %v", ErrPartitioned, err)
		}
		return state.GateWaitResult{}, err
	}
	out := state.GateWaitResult{Episode: resp.Episode.ToRecord(), HasAnswerValue: resp.HasAnswerValue,
		EventSeq: resp.EventSeq, EventKind: resp.EventKind, PendingAction: resp.PendingAction}
	if resp.HasAnswerValue {
		out.AnswerValue = domain.GateSecretValue(resp.AnswerValue)
	}
	return out, nil
}

func (c *Client) CancelGate(ctx context.Context, episodeID, reason string) (state.GateEpisodeRecord, error) {
	if err := c.ready(); err != nil {
		return state.GateEpisodeRecord{}, err
	}
	resp, err := c.rpc.CancelGate(ctx, episodeID, reason)
	if err != nil {
		if isTransient(err) {
			return state.GateEpisodeRecord{}, fmt.Errorf("%w: cancel gate: %v", ErrPartitioned, err)
		}
		return state.GateEpisodeRecord{}, err
	}
	return resp.Episode.ToRecord(), nil
}

func (c *Client) GateCapabilities(ctx context.Context, gateType domain.GateType, provider, watchID string) (state.GateCapabilities, error) {
	if err := c.ready(); err != nil {
		return state.GateCapabilities{}, err
	}
	resp, err := c.rpc.GateCapabilities(ctx, rpc.GateCapabilitiesRequest{GateType: gateType, Provider: provider, WatchID: watchID})
	if err != nil {
		if isTransient(err) {
			return state.GateCapabilities{}, fmt.Errorf("%w: gate capabilities: %v", ErrPartitioned, err)
		}
		return state.GateCapabilities{}, err
	}
	return resp.ToState(), nil
}

func (c *Client) ReportFlowHealth(ctx context.Context, report state.FlowHealthReport) (bool, error) {
	if err := c.ready(); err != nil {
		return false, err
	}
	resp, err := c.rpc.ReportFlowHealth(ctx, rpc.FlowHealthRequest{
		Provider: report.Provider, StateID: report.StateID, Reason: report.Reason,
		IsCritical: report.IsCritical, Matched: report.Matched,
	})
	if err != nil {
		if isTransient(err) {
			return false, fmt.Errorf("%w: flow health: %v", ErrPartitioned, err)
		}
		return false, err
	}
	return resp.Demoted, nil
}

func (c *Client) RecordOnceIntent(ctx context.Context, leaseID string, gen int64, runID, stepKey string) (int64, error) {
	if err := c.ready(); err != nil {
		return 0, err
	}
	resp, err := c.rpc.RecordOnceIntent(ctx, rpc.OnceIntentRequest{LeaseID: leaseID, LeaseGen: gen, RunID: runID, StepKey: stepKey})
	if err != nil {
		if isTransient(err) {
			return 0, fmt.Errorf("%w: record once intent: %v", ErrPartitioned, err)
		}
		return 0, err
	}
	return resp.RecordedAtMS, nil
}

func (c *Client) GateReport(ctx context.Context, episodeID string, in state.GateReportInput) (state.GateEpisodeRecord, error) {
	if err := c.ready(); err != nil {
		return state.GateEpisodeRecord{}, err
	}
	resp, err := c.rpc.GateReport(ctx, episodeID, rpc.GateReportRequestFromState(in))
	if err != nil {
		if isTransient(err) {
			return state.GateEpisodeRecord{}, fmt.Errorf("%w: gate report: %v", ErrPartitioned, err)
		}
		return state.GateEpisodeRecord{}, err
	}
	return resp.Episode.ToRecord(), nil
}
