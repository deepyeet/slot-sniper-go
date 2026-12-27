// Policy activation sync, ack-all, single-authority executors,
// versioned watches, observations and the notification outbox
// (PLAN.md Rev 7, T1.3a1; B11, N2, N3, R4-2, R4-5, R4-10, R5-1,
// R5-2, R5-5a, R5-5d, R6-1, R6-2).
//
// Activation invariant: syncActivePolicyToTablesTx runs ONLY when a
// policy row becomes status='active', inside the same BEGIN
// IMMEDIATE tx that flips the row. A floor-lowering policy sits in
// pending_ack_all — watches/executors tables untouched, the lowered
// floor not effective anywhere — until every active executor has
// acked its exact (version, hash), or the non-acking executors are
// revoked. Policy rows are immutable: no body_json/hash is ever
// updated in place; revoke mints new active (and pending) rows with
// recomputed canonical hashes and carries exact-matching acks
// forward (R6-2), so CanonicalHash(ActivePolicy) == ActivePolicyHash
// and likewise for pending, always.
//
// Watch rows are never deleted (R6-1): removed watches stay
// disabled forever, preserving FKs from runs/observations/outbox
// and the permanent lease generation. Removals/disables sync BEFORE
// upserts so the partial unique index on enabled targets allows
// rename and remove-then-re-add under a new watch_id in one tx.
//
// Spec gaps resolved here (escalated in the T1.3a1 report):
//   - PLAN line 1303 (executor-removal lease transition) is
//     truncated mid-sentence; the transition implemented is the
//     lease-exit transition used everywhere else: orphan eligible
//     active saga, generation++, phase='idle', holder/active_run/
//     client_claim_token=NULL, expires_at_ms=0.
//   - A booked watch keeps lifecycle='booked' when removed or
//     paused (PLAN's literal removed->'paused' would lose the
//     booked state and let a later resume double-book); resume of
//     a booked watch is rejected with ErrWatchAlreadyBooked.
//   - GetExecSync Watches are the active-policy watches bound to
//     this executor's (account, provider), including disabled /
//     paused / stand_down ones so the executor halts locally.
//   - ListWatches fails closed: nil and empty allowedAccounts
//     both list none; only an explicit sole ["*"] lists all
//     accounts (owner view), matching the T2.2 authz convention.
//     A nil list is what an empty account binding becomes after
//     authz.Resolve, so nil must never mean "all" (review B1).
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/policy"
	"slot-sniper/internal/state"
)

// Policy/watch sentinel errors. Callers (rpc layer) map these to
// HTTP statuses; every rejection wraps exactly one sentinel.
var (
	// ErrPolicyMixedTightenAndFloorLower: a change that both
	// tightens and lowers a floor is rejected outright, so a
	// tightening is never delayed behind ack-all (R5-2a). The
	// owner splits it into two applies.
	ErrPolicyMixedTightenAndFloorLower = errors.New("store: policy both tightens and lowers a floor")
	// ErrUnknownPolicyVersionHash: ack (version, hash) matches
	// neither the active nor the pending_ack_all policy (400).
	ErrUnknownPolicyVersionHash = errors.New("store: ack version/hash matches no active or pending policy")
	// ErrPolicyAckRegression: ack version is below the executor's
	// recorded ack version; acks never regress (R5-2d).
	ErrPolicyAckRegression = errors.New("store: policy ack version regresses")
	// ErrWatchAlreadyBooked: resume of a booked watch (409).
	ErrWatchAlreadyBooked = errors.New("store: watch already booked")
	// ErrWatchIdentityLockedByActiveRun: (provider, account_id,
	// target_key) mutation on an existing watch_id while a
	// non-terminal/unresolved run exists on it (R5-3).
	ErrWatchIdentityLockedByActiveRun = errors.New("store: watch identity locked by active run")
	// ErrExecutorNotFound: revoke of an unknown node_id.
	ErrExecutorNotFound = errors.New("store: executor not found")
	// ErrExecutorPrincipalConflict: principal_id already belongs
	// to a different node_id. The schema's UNIQUE(principal_id)
	// has no partial-index escape, so a principal can never be
	// reused by another node, even after revocation.
	ErrExecutorPrincipalConflict = errors.New("store: executor principal_id belongs to another node")
	// ErrInvalidPolicyRequest: empty owner/node/watch identity.
	ErrInvalidPolicyRequest = errors.New("store: invalid policy request")
	// ErrOutboxNotFound / ErrOutboxNotPending: outbox mark
	// against a missing or already-terminal row.
	ErrOutboxNotFound   = errors.New("store: outbox record not found")
	ErrOutboxNotPending = errors.New("store: outbox record not pending")
)

// applyPolicyResponse is the idempotency-cached body for policy
// mutations that mint a version.
type applyPolicyResponse struct {
	Version int64  `json:"version"`
	Status  string `json:"status"`
	Hash    string `json:"hash"`
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// clonePolicySpec deep-copies a policy body via JSON (every field
// is JSON-tagged; SecretRef marshals as its reference string) and
// normalizes nil maps/slices to empty so stored body_json and
// executor/watch JSON columns never carry null collections.
// CanonicalHash already treats nil and empty identically, so
// normalization cannot change the hash.
func clonePolicySpec(spec domain.PolicySpec) (domain.PolicySpec, error) {
	body, err := json.Marshal(spec)
	if err != nil {
		return domain.PolicySpec{}, fmt.Errorf("store: clone policy: %w", err)
	}
	var out domain.PolicySpec
	if err := json.Unmarshal(body, &out); err != nil {
		return domain.PolicySpec{}, fmt.Errorf("store: clone policy: %w", err)
	}
	normalizePolicySpec(&out)
	return out, nil
}

func normalizePolicySpec(p *domain.PolicySpec) {
	if p.Terms == nil {
		p.Terms = map[string]domain.TermsRecord{}
	}
	if p.Budgets == nil {
		p.Budgets = map[string]domain.BudgetPolicy{}
	}
	if p.Executors == nil {
		p.Executors = map[string]domain.ExecutorPolicy{}
	}
	if p.Watches == nil {
		p.Watches = []domain.WatchSpec{}
	}
	for nodeID, ep := range p.Executors {
		if ep.Accounts == nil {
			ep.Accounts = []string{}
		}
		if ep.Providers == nil {
			ep.Providers = []string{}
		}
		p.Executors[nodeID] = ep
	}
	for i := range p.Watches {
		if p.Watches[i].AllowedDomains == nil {
			p.Watches[i].AllowedDomains = []string{}
		}
	}
}

// preparePolicySpec is the single store-side policy intake order
// (R5-1): ApplyPolicyDefaults -> Validate -> CanonicalHash, on a
// deep copy so later caller mutation cannot change the body that
// activates. Defaults are also applied to the caller's struct, as
// PLAN specifies for BootstrapPolicyIfEmpty/ApplyPolicy.
func preparePolicySpec(pol *domain.PolicySpec) (prepared domain.PolicySpec, hash, bodyJSON string, err error) {
	if pol == nil {
		return domain.PolicySpec{}, "", "", fmt.Errorf("%w: nil PolicySpec", ErrInvalidPolicyRequest)
	}
	domain.ApplyPolicyDefaults(pol)
	prepared, err = clonePolicySpec(*pol)
	if err != nil {
		return domain.PolicySpec{}, "", "", err
	}
	domain.ApplyPolicyDefaults(&prepared)
	normalizePolicySpec(&prepared)
	if err := prepared.Validate(); err != nil {
		return domain.PolicySpec{}, "", "", err
	}
	hash, err = prepared.CanonicalHash()
	if err != nil {
		return domain.PolicySpec{}, "", "", fmt.Errorf("store: canonical hash: %w", err)
	}
	body, err := json.Marshal(prepared)
	if err != nil {
		return domain.PolicySpec{}, "", "", fmt.Errorf("store: marshal policy body: %w", err)
	}
	return prepared, hash, string(body), nil
}

func insertPolicyTx(ctx context.Context, tx *sql.Tx, version int64, hash, status string,
	isTightening, floorLowered bool, tighteningRev int64, bodyJSON string, nowMS int64, activated bool) error {
	var activatedMS any
	if activated {
		activatedMS = nowMS
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO policies
		   (version, hash, status, is_tightening, floor_lowered, tightening_rev, body_json, applied_at_ms, activated_at_ms)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		version, hash, status, boolToInt(isTightening), boolToInt(floorLowered),
		tighteningRev, bodyJSON, nowMS, activatedMS)
	if err != nil {
		return fmt.Errorf("store: insert policy v%d: %w", version, err)
	}
	return nil
}

func supersedePolicyStatusTx(ctx context.Context, tx *sql.Tx, status string) error {
	if _, err := tx.ExecContext(ctx,
		`UPDATE policies SET status = 'superseded' WHERE status = ?`, status); err != nil {
		return fmt.Errorf("store: supersede %s policy: %w", status, err)
	}
	return nil
}

func maxPolicyVersionTx(ctx context.Context, tx *sql.Tx) (int64, error) {
	var v int64
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(version), 0) FROM policies`).Scan(&v); err != nil {
		return 0, fmt.Errorf("store: max policy version: %w", err)
	}
	return v, nil
}

func countActiveExecutorsTx(ctx context.Context, tx *sql.Tx) (int64, error) {
	var n int64
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM executors WHERE status = 'active'`).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count active executors: %w", err)
	}
	return n, nil
}

// allActiveExecutorsAckedTx reports whether every active executor
// has acked exactly (version, hash). Zero active executors is
// vacuously true (the revoke-to-zero auto-promotion case, R6-2).
func allActiveExecutorsAckedTx(ctx context.Context, tx *sql.Tx, version int64, hash string) (bool, error) {
	active, err := countActiveExecutorsTx(ctx, tx)
	if err != nil {
		return false, err
	}
	var acked int64
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM node_policy_acks a
		   JOIN executors e ON e.node_id = a.node_id
		  WHERE e.status = 'active' AND a.policy_version = ? AND a.policy_hash = ?`,
		version, hash).Scan(&acked); err != nil {
		return false, fmt.Errorf("store: count policy acks: %w", err)
	}
	return acked == active, nil
}

// releaseExecutorLeasesTx orphans eligible active sagas held by
// nodeID and releases every lease it holds: generation++ (fencing
// the stale holder), phase idle, holder/active_run/token cleared,
// expiry 0. This is the executor-removal transition of PLAN line
// 1303 (truncated in the plan; see package doc).
func (s *Store) releaseExecutorLeasesTx(ctx context.Context, tx *sql.Tx, nodeID string, nowMS int64) error {
	rows, err := tx.QueryContext(ctx,
		`SELECT `+leaseCols+` FROM leases WHERE holder_node_id = ? ORDER BY watch_id`, nodeID)
	if err != nil {
		return fmt.Errorf("store: scan executor leases: %w", err)
	}
	var held []leaseRow
	for rows.Next() {
		l, err := scanLease(rows)
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: scan executor lease: %w", err)
		}
		held = append(held, l)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("store: scan executor leases: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("store: scan executor leases close: %w", err)
	}
	for _, lease := range held {
		if _, err := s.orphanEligibleActiveRunTx(ctx, tx, lease, nowMS); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE leases SET phase = 'idle', holder_node_id = NULL, active_run_id = NULL,
			        client_claim_token = NULL, expires_at_ms = 0,
			        generation = generation + 1, updated_at_ms = ?
			  WHERE watch_id = ?`, nowMS, lease.WatchID); err != nil {
			return fmt.Errorf("store: release executor lease: %w", err)
		}
	}
	return nil
}

// watchIdentityLockedTx reports whether a non-terminal/unresolved
// run exists on watchID (R5-3): any status that is not terminal
// for retention, except an orphaned run already resolved/cleared.
func watchIdentityLockedTx(ctx context.Context, tx *sql.Tx, watchID string) (bool, error) {
	var n int64
	err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM runs
		  WHERE watch_id = ?
		    AND status NOT IN ('booked','verified_clear','failed','cancelled_by_owner','expired')
		    AND NOT (status = 'orphaned'
		             AND (orphan_resolved_by_run_id IS NOT NULL
		                  OR orphan_cleared_by_owner IS NOT NULL))`,
		watchID).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("store: watch identity lock check: %w", err)
	}
	return n > 0, nil
}

type dbWatchRow struct {
	watchRow
	UpdatedAtMS int64
	ConfigJSON  string
}

func loadAllWatchesTx(ctx context.Context, tx *sql.Tx) ([]dbWatchRow, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT watch_id, provider, account_id, target_key, enabled, lifecycle_state,
		        booked_held_id, mode, floor_at_ms, allow_change_risk, alert_only,
		        requires_takeover, config_json, updated_at_ms
		   FROM watches ORDER BY watch_id`)
	if err != nil {
		return nil, fmt.Errorf("store: load watches: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []dbWatchRow
	for rows.Next() {
		var w dbWatchRow
		var enabled, allowChange, alertOnly, requiresTakeover int
		var lifecycle, mode string
		if err := rows.Scan(&w.WatchID, &w.Provider, &w.AccountID, &w.TargetKey, &enabled,
			&lifecycle, &w.BookedHeldID, &mode, &w.FloorAtMS, &allowChange, &alertOnly,
			&requiresTakeover, &w.ConfigJSON, &w.UpdatedAtMS); err != nil {
			return nil, fmt.Errorf("store: scan watch: %w", err)
		}
		w.Enabled = enabled == 1
		w.Lifecycle = domain.WatchLifecycle(lifecycle)
		w.Mode = domain.PolicyMode(mode)
		w.AllowChangeRisk = allowChange == 1
		w.AlertOnly = alertOnly == 1
		w.RequiresTakeover = requiresTakeover == 1
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: load watches rows: %w", err)
	}
	return out, nil
}

type dbExecutorRow struct {
	NodeID         string
	PrincipalID    string
	Accounts       []string
	Providers      []string
	EnableTakeover bool
	QuotaCap       int64
	Status         string
}

func loadAllExecutorsTx(ctx context.Context, tx *sql.Tx) ([]dbExecutorRow, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT node_id, principal_id, accounts_json, providers_json,
		        enable_takeover, partition_quota_cap, status
		   FROM executors ORDER BY node_id`)
	if err != nil {
		return nil, fmt.Errorf("store: load executors: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []dbExecutorRow
	for rows.Next() {
		var e dbExecutorRow
		var accountsJSON, providersJSON string
		var takeover int
		if err := rows.Scan(&e.NodeID, &e.PrincipalID, &accountsJSON, &providersJSON,
			&takeover, &e.QuotaCap, &e.Status); err != nil {
			return nil, fmt.Errorf("store: scan executor: %w", err)
		}
		if err := json.Unmarshal([]byte(accountsJSON), &e.Accounts); err != nil {
			return nil, fmt.Errorf("store: decode executor accounts: %w", err)
		}
		if err := json.Unmarshal([]byte(providersJSON), &e.Providers); err != nil {
			return nil, fmt.Errorf("store: decode executor providers: %w", err)
		}
		if e.Accounts == nil {
			e.Accounts = []string{}
		}
		if e.Providers == nil {
			e.Providers = []string{}
		}
		e.EnableTakeover = takeover == 1
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: load executors rows: %w", err)
	}
	return out, nil
}

// syncActivePolicyToTablesTx reconciles watches/executors/leases
// with a policy body that has just become active. Called ONLY on
// activation, inside the activating tx (R4-2). pol must already be
// defaulted and validated (preparePolicySpec, or a stored body that
// was prepared at insert time).
func (s *Store) syncActivePolicyToTablesTx(ctx context.Context, tx *sql.Tx, pol *domain.PolicySpec, nowMS int64) error {
	specByID := make(map[string]domain.WatchSpec, len(pol.Watches))
	for _, w := range pol.Watches {
		specByID[w.WatchID] = w
	}
	dbWatches, err := loadAllWatchesTx(ctx, tx)
	if err != nil {
		return err
	}
	// Phase 1 (R6-1): removals/disables BEFORE upserts, so the
	// enabled-target partial unique index never sees the old and
	// new owner of a target enabled at once (rename, remove-then-
	// re-add, target swap between two watches). Watch rows are
	// never deleted.
	for _, w := range dbWatches {
		spec, inPolicy := specByID[w.WatchID]
		if inPolicy && (spec.Provider != w.Provider || spec.AccountID != w.AccountID || spec.TargetKey != w.TargetKey) {
			locked, err := watchIdentityLockedTx(ctx, tx, w.WatchID)
			if err != nil {
				return err
			}
			if locked {
				return fmt.Errorf("%w: watch %s", ErrWatchIdentityLockedByActiveRun, w.WatchID)
			}
		}
		switch {
		case !inPolicy:
			// Removed: disable + pause, preserving 'booked' (see
			// package doc) and booked_held_id/FKs/lease forever.
			lifecycle := string(domain.LifecyclePaused)
			if w.Lifecycle == domain.LifecycleBooked {
				lifecycle = string(domain.LifecycleBooked)
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE watches SET enabled = 0, lifecycle_state = ?, updated_at_ms = ?
				  WHERE watch_id = ?`, lifecycle, nowMS, w.WatchID); err != nil {
				return fmt.Errorf("store: disable removed watch: %w", err)
			}
		case !spec.Enabled:
			// Explicitly disabled: enabled=0 only; lifecycle is
			// coordinator state and is preserved (SetWatchEnabled
			// owns the pause/resume lifecycle transition).
			if _, err := tx.ExecContext(ctx,
				`UPDATE watches SET enabled = 0, updated_at_ms = ? WHERE watch_id = ?`,
				nowMS, w.WatchID); err != nil {
				return fmt.Errorf("store: disable watch: %w", err)
			}
		case spec.Provider != w.Provider || spec.AccountID != w.AccountID || spec.TargetKey != w.TargetKey:
			// Identity change on an enabled watch: temporarily
			// disable so a target swap cannot trip the partial
			// unique index mid-upsert; phase 2 re-enables.
			if _, err := tx.ExecContext(ctx,
				`UPDATE watches SET enabled = 0, updated_at_ms = ? WHERE watch_id = ?`,
				nowMS, w.WatchID); err != nil {
				return fmt.Errorf("store: pre-disable retargeted watch: %w", err)
			}
		}
	}

	// Phase 2: upsert every policy watch, preserving
	// lifecycle_state and booked_held_id on existing rows, and
	// create the permanent lease row for new watch_ids.
	sortedWatches := slices.Clone(pol.Watches)
	slices.SortFunc(sortedWatches, func(a, b domain.WatchSpec) int {
		switch {
		case a.WatchID < b.WatchID:
			return -1
		case a.WatchID > b.WatchID:
			return 1
		}
		return 0
	})
	for _, spec := range sortedWatches {
		configJSON, err := json.Marshal(spec)
		if err != nil {
			return fmt.Errorf("store: marshal watch config: %w", err)
		}
		lifecycle := string(domain.LifecycleWatching)
		if !spec.Enabled {
			lifecycle = string(domain.LifecyclePaused)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO watches
			   (watch_id, provider, account_id, target_key, enabled, lifecycle_state,
			    mode, floor_at_ms, allow_change_risk, alert_only, requires_takeover,
			    config_json, updated_at_ms)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(watch_id) DO UPDATE SET
			    provider = excluded.provider,
			    account_id = excluded.account_id,
			    target_key = excluded.target_key,
			    enabled = excluded.enabled,
			    mode = excluded.mode,
			    floor_at_ms = excluded.floor_at_ms,
			    allow_change_risk = excluded.allow_change_risk,
			    alert_only = excluded.alert_only,
			    requires_takeover = excluded.requires_takeover,
			    config_json = excluded.config_json,
			    updated_at_ms = excluded.updated_at_ms`,
			spec.WatchID, spec.Provider, spec.AccountID, spec.TargetKey,
			boolToInt(spec.Enabled), lifecycle, string(spec.Mode),
			domain.UnixMilliUTC(spec.FloorAt), boolToInt(spec.AllowChangeRisk),
			boolToInt(spec.AlertOnly), boolToInt(spec.RequiresTakeover),
			string(configJSON), nowMS); err != nil {
			return fmt.Errorf("store: upsert watch %s: %w", spec.WatchID, err)
		}
		leaseID, err := mintID("lease-")
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO leases
			   (watch_id, lease_id, holder_node_id, client_claim_token, generation,
			    saga_completed_gen, phase, active_run_id, claimed_at_ms, lease_ttl_ms,
			    expires_at_ms, updated_at_ms)
			 VALUES (?, ?, NULL, NULL, 0, -1, 'idle', NULL, 0, 30000, 0, ?)`,
			spec.WatchID, leaseID, nowMS); err != nil {
			return fmt.Errorf("store: create permanent lease for watch %s: %w", spec.WatchID, err)
		}
	}

	// Executors: upsert listed (resurrecting revoked nodes with
	// stale acks deleted, R6-2), revoke removed ones.
	dbExecutors, err := loadAllExecutorsTx(ctx, tx)
	if err != nil {
		return err
	}
	dbExecByID := make(map[string]dbExecutorRow, len(dbExecutors))
	principalOwner := make(map[string]string, len(dbExecutors))
	for _, e := range dbExecutors {
		dbExecByID[e.NodeID] = e
		principalOwner[e.PrincipalID] = e.NodeID
	}
	nodeIDs := make([]string, 0, len(pol.Executors))
	for nodeID := range pol.Executors {
		nodeIDs = append(nodeIDs, nodeID)
	}
	slices.Sort(nodeIDs)
	for _, nodeID := range nodeIDs {
		ep := pol.Executors[nodeID]
		owner, ok := principalOwner[ep.PrincipalID]
		if !ok || owner == nodeID {
			continue
		}
		// A listed owner vacating this principal (swap/rename in
		// the same policy) is fine: temp-staging below frees it.
		// An unlisted owner (removed/revoked) keeps the principal
		// forever under UNIQUE(principal_id): conflict.
		if _, listed := pol.Executors[owner]; !listed {
			return fmt.Errorf("%w: node %s", ErrExecutorPrincipalConflict, nodeID)
		}
	}
	// Free principals that move between listed executors first, so
	// a principal swap does not trip UNIQUE(principal_id) mid-sync.
	for _, nodeID := range nodeIDs {
		existing, ok := dbExecByID[nodeID]
		if !ok || existing.PrincipalID == pol.Executors[nodeID].PrincipalID {
			continue
		}
		tmp, err := mintID("principal-tmp-")
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE executors SET principal_id = ? WHERE node_id = ?`, tmp, nodeID); err != nil {
			return fmt.Errorf("store: stage executor principal: %w", err)
		}
	}
	for _, nodeID := range nodeIDs {
		ep := pol.Executors[nodeID]
		accounts := ep.Accounts
		if accounts == nil {
			accounts = []string{}
		}
		providers := ep.Providers
		if providers == nil {
			providers = []string{}
		}
		accountsJSON, _ := json.Marshal(accounts)
		providersJSON, _ := json.Marshal(providers)
		if existing, ok := dbExecByID[nodeID]; ok && existing.Status == "revoked" {
			// Resurrection (R6-2): stale ack deleted; the node
			// must explicitly re-ack the new active policy
			// before claiming leases.
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM node_policy_acks WHERE node_id = ?`, nodeID); err != nil {
				return fmt.Errorf("store: clear resurrected executor ack: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO executors
			   (node_id, principal_id, accounts_json, providers_json, enable_takeover,
			    partition_quota_cap, status, registered_at_ms, revoked_at_ms)
			 VALUES (?, ?, ?, ?, ?, ?, 'active', ?, NULL)
			 ON CONFLICT(node_id) DO UPDATE SET
			    principal_id = excluded.principal_id,
			    accounts_json = excluded.accounts_json,
			    providers_json = excluded.providers_json,
			    enable_takeover = excluded.enable_takeover,
			    partition_quota_cap = excluded.partition_quota_cap,
			    status = 'active',
			    registered_at_ms = CASE WHEN executors.status = 'revoked'
			                            THEN excluded.registered_at_ms
			                            ELSE executors.registered_at_ms END,
			    revoked_at_ms = NULL`,
			nodeID, ep.PrincipalID, string(accountsJSON), string(providersJSON),
			boolToInt(ep.EnableTakeover), ep.PartitionQuotaCap, nowMS); err != nil {
			return fmt.Errorf("store: upsert executor %s: %w", nodeID, err)
		}
	}
	for _, e := range dbExecutors {
		if _, listed := pol.Executors[e.NodeID]; listed {
			continue
		}
		if e.Status == "active" {
			if _, err := tx.ExecContext(ctx,
				`UPDATE executors SET status = 'revoked', revoked_at_ms = ? WHERE node_id = ?`,
				nowMS, e.NodeID); err != nil {
				return fmt.Errorf("store: revoke removed executor: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM node_policy_acks WHERE node_id = ?`, e.NodeID); err != nil {
			return fmt.Errorf("store: clear removed executor ack: %w", err)
		}
		if err := s.releaseExecutorLeasesTx(ctx, tx, e.NodeID, nowMS); err != nil {
			return err
		}
	}
	return nil
}

// applyPolicyTx is the shared activation core for ApplyPolicy,
// RegisterExecutor, UpsertWatch and SetWatchEnabled, so derived
// policies compose with idempotency and state writes in ONE tx.
// pol/hash/bodyJSON come from preparePolicySpec.
func (s *Store) applyPolicyTx(ctx context.Context, tx *sql.Tx, ownerID string,
	pol domain.PolicySpec, hash, bodyJSON string, nowMS int64) (applyPolicyResponse, error) {
	active, err := loadActivePolicy(ctx, tx)
	if err != nil {
		return applyPolicyResponse{}, err
	}
	diff := policy.ClassifyDiff(&active.Spec, &pol)
	if diff.IsTightening && diff.FloorLowered {
		return applyPolicyResponse{}, ErrPolicyMixedTightenAndFloorLower
	}
	maxVersion, err := maxPolicyVersionTx(ctx, tx)
	if err != nil {
		return applyPolicyResponse{}, err
	}
	version := maxVersion + 1
	tighteningRev := active.TighteningRev
	if diff.IsTightening {
		tighteningRev++
	}

	status := "active"
	if diff.FloorLowered {
		activeExecutors, err := countActiveExecutorsTx(ctx, tx)
		if err != nil {
			return applyPolicyResponse{}, err
		}
		if activeExecutors > 0 {
			// Pending ack-all: supersede any stale pending
			// first (unique partial index), insert pending,
			// and do NOT touch watches/executors. The lowered
			// floor is effective nowhere until ack-all.
			if err := supersedePolicyStatusTx(ctx, tx, "pending_ack_all"); err != nil {
				return applyPolicyResponse{}, err
			}
			if err := insertPolicyTx(ctx, tx, version, hash, "pending_ack_all",
				false, true, tighteningRev, bodyJSON, nowMS, false); err != nil {
				return applyPolicyResponse{}, err
			}
			status = "pending_ack_all"
		}
	}
	if status == "active" {
		// Immediate activation (tightening, loosening, mixed
		// without floor-lowering, or floor-lowering with zero
		// active executors): supersede pending AND prior active,
		// insert active, sync tables in the same tx.
		if err := supersedePolicyStatusTx(ctx, tx, "pending_ack_all"); err != nil {
			return applyPolicyResponse{}, err
		}
		if err := supersedePolicyStatusTx(ctx, tx, "active"); err != nil {
			return applyPolicyResponse{}, err
		}
		if err := insertPolicyTx(ctx, tx, version, hash, "active",
			diff.IsTightening, diff.FloorLowered, tighteningRev, bodyJSON, nowMS, true); err != nil {
			return applyPolicyResponse{}, err
		}
		if err := s.syncActivePolicyToTablesTx(ctx, tx, &pol, nowMS); err != nil {
			return applyPolicyResponse{}, err
		}
	}
	if err := s.insertAuditTx(ctx, tx, ownerID, "apply_policy", fmt.Sprintf("policy:%d", version),
		map[string]any{
			"version": version, "status": status, "hash": hash,
			"is_tightening": diff.IsTightening, "is_loosening": diff.IsLoosening,
			"floor_lowered": diff.FloorLowered, "tightening_rev": tighteningRev,
		}, nowMS); err != nil {
		return applyPolicyResponse{}, err
	}
	return applyPolicyResponse{Version: version, Status: status, Hash: hash}, nil
}

// GetActivePolicy returns the active policy version, body, hash
// and tightening_rev. ErrNoActivePolicy before bootstrap.
func (s *Store) GetActivePolicy(ctx context.Context) (version int64, pol *domain.PolicySpec, hash string, tighteningRev int64, err error) {
	var bodyJSON string
	err = s.reader.QueryRowContext(ctx,
		`SELECT version, hash, tightening_rev, body_json FROM policies WHERE status = 'active'`).
		Scan(&version, &hash, &tighteningRev, &bodyJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, "", 0, ErrNoActivePolicy
	}
	if err != nil {
		return 0, nil, "", 0, fmt.Errorf("store: load active policy: %w", err)
	}
	spec := &domain.PolicySpec{}
	if err := json.Unmarshal([]byte(bodyJSON), spec); err != nil {
		return 0, nil, "", 0, fmt.Errorf("store: decode active policy body: %w", err)
	}
	normalizePolicySpec(spec)
	return version, spec, hash, tighteningRev, nil
}

// BootstrapPolicyIfEmpty inserts version=1 status='active' and
// syncs tables, ONLY when the policies table is empty; otherwise
// it is a no-op. Defaults/validate/hash run internally (R5-1).
func (s *Store) BootstrapPolicyIfEmpty(ctx context.Context, pol *domain.PolicySpec) error {
	prepared, hash, bodyJSON, err := preparePolicySpec(pol)
	if err != nil {
		return err
	}
	nowMS := s.nowMS()
	return s.writeTxNamed(ctx, "bootstrap_policy", func(tx *sql.Tx) error {
		var n int64
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM policies`).Scan(&n); err != nil {
			return fmt.Errorf("store: count policies: %w", err)
		}
		if n > 0 {
			return nil
		}
		if err := insertPolicyTx(ctx, tx, 1, hash, "active", false, false, 0, bodyJSON, nowMS, true); err != nil {
			return err
		}
		return s.syncActivePolicyToTablesTx(ctx, tx, &prepared, nowMS)
	})
}

// ApplyPolicy versions a new policy body: floor-lowering goes to
// pending_ack_all until every active executor acks (or activates
// immediately with zero active executors); everything else
// activates immediately and syncs tables in the same tx, with
// tightening_rev incremented iff the diff tightens. Mixed
// tightening+floor-lowering is rejected. Returns the new version
// and its status ("active" or "pending_ack_all").
func (s *Store) ApplyPolicy(ctx context.Context, ownerID string, pol *domain.PolicySpec, idem *IdemMeta) (newVersion int64, status string, replay IdemReplay, err error) {
	if ownerID == "" {
		return 0, "", IdemReplay{}, fmt.Errorf("%w: ownerID required", ErrInvalidPolicyRequest)
	}
	prepared, hash, bodyJSON, err := preparePolicySpec(pol)
	if err != nil {
		return 0, "", IdemReplay{}, err
	}
	nowMS := s.nowMS()
	resp, replay, err := writeTxIdempotent(s, ctx, idem, nil,
		func(tx *sql.Tx) (int, applyPolicyResponse, error) {
			resp, err := s.applyPolicyTx(ctx, tx, ownerID, prepared, hash, bodyJSON, nowMS)
			return 200, resp, err
		})
	return resp.Version, resp.Status, replay, err
}

// RegisterExecutor derives a new policy from the active body with
// ep added/replaced and routes it through immediate activation in
// one tx, superseding any stale pending_ack_all so a newly
// registered executor can never be revoked by an old pending
// snapshot (R5-2a). Registering a revoked node resurrects it with
// its stale ack deleted (R6-2).
func (s *Store) RegisterExecutor(ctx context.Context, ownerID string, ep domain.ExecutorPolicy, idem *IdemMeta) (newVersion int64, status string, replay IdemReplay, err error) {
	if ownerID == "" {
		return 0, "", IdemReplay{}, fmt.Errorf("%w: ownerID required", ErrInvalidPolicyRequest)
	}
	if err := ep.Validate(); err != nil {
		return 0, "", IdemReplay{}, err
	}
	nowMS := s.nowMS()
	resp, replay, err := writeTxIdempotent(s, ctx, idem, nil,
		func(tx *sql.Tx) (int, applyPolicyResponse, error) {
			active, err := loadActivePolicy(ctx, tx)
			if err != nil {
				return 0, applyPolicyResponse{}, err
			}
			derived, err := clonePolicySpec(active.Spec)
			if err != nil {
				return 0, applyPolicyResponse{}, err
			}
			derived.Executors[ep.NodeID] = ep
			prepared, hash, bodyJSON, err := preparePolicySpec(&derived)
			if err != nil {
				return 0, applyPolicyResponse{}, err
			}
			resp, err := s.applyPolicyTx(ctx, tx, ownerID, prepared, hash, bodyJSON, nowMS)
			return 200, resp, err
		})
	return resp.Version, resp.Status, replay, err
}

// RevokeExecutor atomically revokes nodeID in ONE tx (R6-2, zero
// in-place policy mutation): marks the executor revoked, orphans
// eligible active sagas, releases its leases (generation++), and
// deletes its ack; inserts a NEW immutable active policy without
// nodeID (is_tightening=1, tightening_rev++), carrying remaining
// executors' exact-matching old-active acks forward; and if a
// pending_ack_all existed, supersedes it with a new immutable
// pending row without nodeID, carries exact-matching old-pending
// acks forward, and auto-promotes it (syncing tables) iff all
// remaining active executors have now acked it, including zero.
// Revoking an already-revoked node absent from both policy bodies
// is a no-op returning the current active version. Returns the
// final active version and status "active".
func (s *Store) RevokeExecutor(ctx context.Context, ownerID, nodeID string, idem *IdemMeta) (newVersion int64, status string, replay IdemReplay, err error) {
	if ownerID == "" || nodeID == "" {
		return 0, "", IdemReplay{}, fmt.Errorf("%w: ownerID and nodeID required", ErrInvalidPolicyRequest)
	}
	nowMS := s.nowMS()
	resp, replay, err := writeTxIdempotent(s, ctx, idem, nil,
		func(tx *sql.Tx) (int, applyPolicyResponse, error) {
			var execStatus string
			err := tx.QueryRowContext(ctx,
				`SELECT status FROM executors WHERE node_id = ?`, nodeID).Scan(&execStatus)
			if errors.Is(err, sql.ErrNoRows) {
				return 0, applyPolicyResponse{}, ErrExecutorNotFound
			}
			if err != nil {
				return 0, applyPolicyResponse{}, fmt.Errorf("store: load executor to revoke: %w", err)
			}
			active, err := loadActivePolicy(ctx, tx)
			if err != nil {
				return 0, applyPolicyResponse{}, err
			}
			pending, hasPending, err := loadPolicyByStatus(ctx, tx, "pending_ack_all")
			if err != nil {
				return 0, applyPolicyResponse{}, err
			}
			_, inActive := active.Spec.Executors[nodeID]
			_, inPending := pending.Spec.Executors[nodeID]
			if execStatus == "revoked" && !inActive && !inPending {
				return 200, applyPolicyResponse{
					Version: active.Version, Status: "active", Hash: active.Hash,
				}, nil
			}

			// 1. Revoke + orphan + release + delete ack.
			if _, err := tx.ExecContext(ctx,
				`UPDATE executors SET status = 'revoked', revoked_at_ms = ? WHERE node_id = ?`,
				nowMS, nodeID); err != nil {
				return 0, applyPolicyResponse{}, fmt.Errorf("store: revoke executor: %w", err)
			}
			if err := s.releaseExecutorLeasesTx(ctx, tx, nodeID, nowMS); err != nil {
				return 0, applyPolicyResponse{}, err
			}
			// G1: gate episodes die with the revoked executor.
			if err := s.CancelExecutorGatesTx(ctx, tx, nodeID, "executor_revoked", nowMS); err != nil {
				return 0, applyPolicyResponse{}, err
			}
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM node_policy_acks WHERE node_id = ?`, nodeID); err != nil {
				return 0, applyPolicyResponse{}, fmt.Errorf("store: delete revoked executor ack: %w", err)
			}

			// 2. New immutable active row without nodeID; carry
			// exact-matching old-active acks forward.
			newActivePol, err := clonePolicySpec(active.Spec)
			if err != nil {
				return 0, applyPolicyResponse{}, err
			}
			delete(newActivePol.Executors, nodeID)
			_, newActiveHash, newActiveBody, err := preparePolicySpec(&newActivePol)
			if err != nil {
				return 0, applyPolicyResponse{}, err
			}
			maxVersion, err := maxPolicyVersionTx(ctx, tx)
			if err != nil {
				return 0, applyPolicyResponse{}, err
			}
			newActiveVer := maxVersion + 1
			newTighteningRev := active.TighteningRev + 1
			if err := supersedePolicyStatusTx(ctx, tx, "active"); err != nil {
				return 0, applyPolicyResponse{}, err
			}
			if err := insertPolicyTx(ctx, tx, newActiveVer, newActiveHash, "active",
				true, false, newTighteningRev, newActiveBody, nowMS, true); err != nil {
				return 0, applyPolicyResponse{}, err
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE node_policy_acks SET policy_version = ?, policy_hash = ?
				  WHERE policy_version = ? AND policy_hash = ?
				    AND node_id IN (SELECT node_id FROM executors WHERE status = 'active')`,
				newActiveVer, newActiveHash, active.Version, active.Hash); err != nil {
				return 0, applyPolicyResponse{}, fmt.Errorf("store: carry active acks: %w", err)
			}
			// No sync for the new active row: tables already
			// match it (watches/other executors unchanged,
			// revoked executor already marked/released above).
			final := applyPolicyResponse{Version: newActiveVer, Status: "active", Hash: newActiveHash}

			// 3. Rewrite pending without nodeID; carry acks;
			// auto-promote iff ack-all now holds.
			promoted := false
			if hasPending {
				newPendingPol, err := clonePolicySpec(pending.Spec)
				if err != nil {
					return 0, applyPolicyResponse{}, err
				}
				delete(newPendingPol.Executors, nodeID)
				preparedPending, newPendingHash, newPendingBody, err := preparePolicySpec(&newPendingPol)
				if err != nil {
					return 0, applyPolicyResponse{}, err
				}
				newPendingVer := newActiveVer + 1
				if err := supersedePolicyStatusTx(ctx, tx, "pending_ack_all"); err != nil {
					return 0, applyPolicyResponse{}, err
				}
				if err := insertPolicyTx(ctx, tx, newPendingVer, newPendingHash, "pending_ack_all",
					false, true, newTighteningRev, newPendingBody, nowMS, false); err != nil {
					return 0, applyPolicyResponse{}, err
				}
				if _, err := tx.ExecContext(ctx,
					`UPDATE node_policy_acks SET policy_version = ?, policy_hash = ?
					  WHERE policy_version = ? AND policy_hash = ?
					    AND node_id IN (SELECT node_id FROM executors WHERE status = 'active')`,
					newPendingVer, newPendingHash, pending.Version, pending.Hash); err != nil {
					return 0, applyPolicyResponse{}, fmt.Errorf("store: carry pending acks: %w", err)
				}
				allAcked, err := allActiveExecutorsAckedTx(ctx, tx, newPendingVer, newPendingHash)
				if err != nil {
					return 0, applyPolicyResponse{}, err
				}
				if allAcked {
					if err := supersedePolicyStatusTx(ctx, tx, "active"); err != nil {
						return 0, applyPolicyResponse{}, err
					}
					if _, err := tx.ExecContext(ctx,
						`UPDATE policies SET status = 'active', activated_at_ms = ?
						  WHERE version = ?`, nowMS, newPendingVer); err != nil {
						return 0, applyPolicyResponse{}, fmt.Errorf("store: auto-promote pending policy: %w", err)
					}
					if err := s.syncActivePolicyToTablesTx(ctx, tx, &preparedPending, nowMS); err != nil {
						return 0, applyPolicyResponse{}, err
					}
					promoted = true
					final = applyPolicyResponse{Version: newPendingVer, Status: "active", Hash: newPendingHash}
				}
			}
			if err := s.insertAuditTx(ctx, tx, ownerID, "revoke_executor", nodeID,
				map[string]any{
					"new_active_version": newActiveVer, "final_version": final.Version,
					"auto_promoted_pending": promoted, "tightening_rev": newTighteningRev,
				}, nowMS); err != nil {
				return 0, applyPolicyResponse{}, err
			}
			return 200, final, nil
		})
	return resp.Version, resp.Status, replay, err
}

// RecordPolicyAck records an executor's ack of exactly the active
// or pending_ack_all (version, hash) (R5-2d). Wrong version/hash
// is ErrUnknownPolicyVersionHash; a version below the recorded
// ack is ErrPolicyAckRegression. Acking the pending policy
// promotes it to active (syncing tables in the same tx) once ALL
// active executors have acked it. Revoked/unknown executors are
// rejected in-tx before any idempotent replay.
func (s *Store) RecordPolicyAck(ctx context.Context, nodeID string, version int64, hash string, idem *IdemMeta) (IdemReplay, error) {
	if nodeID == "" || version <= 0 || hash == "" {
		return IdemReplay{}, fmt.Errorf("%w: nodeID, positive version and hash required", ErrInvalidPolicyRequest)
	}
	nowMS := s.nowMS()
	_, replay, err := writeTxIdempotent(s, ctx, idem,
		executorAuthzCheck(ctx, nodeID, nil),
		func(tx *sql.Tx) (int, ackResponse, error) {
			active, err := loadActivePolicy(ctx, tx)
			if err != nil {
				return 0, ackResponse{}, err
			}
			pending, hasPending, err := loadPolicyByStatus(ctx, tx, "pending_ack_all")
			if err != nil {
				return 0, ackResponse{}, err
			}
			matchesActive := version == active.Version && hash == active.Hash
			matchesPending := hasPending && version == pending.Version && hash == pending.Hash
			if !matchesActive && !matchesPending {
				return 0, ackResponse{}, ErrUnknownPolicyVersionHash
			}
			var existingVersion int64
			err = tx.QueryRowContext(ctx,
				`SELECT policy_version FROM node_policy_acks WHERE node_id = ?`, nodeID).
				Scan(&existingVersion)
			switch {
			case err == nil:
				if version < existingVersion {
					return 0, ackResponse{}, ErrPolicyAckRegression
				}
			case errors.Is(err, sql.ErrNoRows):
			default:
				return 0, ackResponse{}, fmt.Errorf("store: load existing ack: %w", err)
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO node_policy_acks (node_id, policy_version, policy_hash, acked_at_ms)
				 VALUES (?, ?, ?, ?)
				 ON CONFLICT(node_id) DO UPDATE SET
				    policy_version = excluded.policy_version,
				    policy_hash = excluded.policy_hash,
				    acked_at_ms = excluded.acked_at_ms`,
				nodeID, version, hash, nowMS); err != nil {
				return 0, ackResponse{}, fmt.Errorf("store: upsert policy ack: %w", err)
			}
			promoted := false
			if matchesPending {
				allAcked, err := allActiveExecutorsAckedTx(ctx, tx, pending.Version, pending.Hash)
				if err != nil {
					return 0, ackResponse{}, err
				}
				if allAcked {
					if err := supersedePolicyStatusTx(ctx, tx, "active"); err != nil {
						return 0, ackResponse{}, err
					}
					if _, err := tx.ExecContext(ctx,
						`UPDATE policies SET status = 'active', activated_at_ms = ?
						  WHERE version = ?`, nowMS, pending.Version); err != nil {
						return 0, ackResponse{}, fmt.Errorf("store: promote pending policy: %w", err)
					}
					preparedPending, err := clonePolicySpec(pending.Spec)
					if err != nil {
						return 0, ackResponse{}, err
					}
					if err := s.syncActivePolicyToTablesTx(ctx, tx, &preparedPending, nowMS); err != nil {
						return 0, ackResponse{}, err
					}
					promoted = true
				}
			}
			if err := s.insertAuditTx(ctx, tx, nodeID, "record_policy_ack",
				fmt.Sprintf("policy:%d", version),
				map[string]any{"version": version, "hash": hash, "promoted_pending": promoted},
				nowMS); err != nil {
				return 0, ackResponse{}, err
			}
			return 200, ackResponse{OK: true}, nil
		})
	return replay, err
}

// GetExecSync returns the executor's sync snapshot: active and
// full pending policy, tightening_rev, its own authoritative
// limits, bound active-policy watches with lifecycle state,
// resumable runs (awaiting_approval/needs_human bound to it),
// unresolved orphans bound to it, and per-account cache entries
// for its accounts/providers. Unknown or revoked executors are
// rejected. The snapshot is read in one reader tx.
func (s *Store) GetExecSync(ctx context.Context, nodeID string) (state.ExecSyncSnapshot, error) {
	if nodeID == "" {
		return state.ExecSyncSnapshot{}, fmt.Errorf("%w: nodeID required", ErrInvalidPolicyRequest)
	}
	tx, err := s.reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return state.ExecSyncSnapshot{}, fmt.Errorf("store: begin sync read tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	executors, err := loadAllExecutorsTx(ctx, tx)
	if err != nil {
		return state.ExecSyncSnapshot{}, err
	}
	var self *dbExecutorRow
	for i := range executors {
		if executors[i].NodeID == nodeID {
			self = &executors[i]
			break
		}
	}
	if self == nil {
		return state.ExecSyncSnapshot{}, fmt.Errorf("%w: unknown executor", ErrExecutorNotAuthorized)
	}
	if self.Status != "active" {
		return state.ExecSyncSnapshot{}, fmt.Errorf("%w: executor revoked", ErrExecutorNotAuthorized)
	}
	active, err := loadActivePolicy(ctx, tx)
	if err != nil {
		return state.ExecSyncSnapshot{}, err
	}
	pending, hasPending, err := loadPolicyByStatus(ctx, tx, "pending_ack_all")
	if err != nil {
		return state.ExecSyncSnapshot{}, err
	}
	nowMS := s.nowMS()
	snap := state.ExecSyncSnapshot{
		CoordNow:              domain.FromUnixMilliUTC(nowMS),
		SelfNodeID:            nodeID,
		ActivePolicyVersion:   active.Version,
		ActivePolicy:          active.Spec,
		ActivePolicyHash:      active.Hash,
		TighteningRev:         active.TighteningRev,
		SelfPartitionQuotaCap: self.QuotaCap,
		SelfEnableTakeover:    self.EnableTakeover,
		SelfAccounts:          slices.Clone(self.Accounts),
		SelfProviders:         slices.Clone(self.Providers),
		Watches:               []state.WatchRecord{},
		ResumableRuns:         []state.RunRecord{},
		UnresolvedOrphans:     []state.RunRecord{},
		CacheEntries:          []state.CacheEntry{},
	}
	normalizePolicySpec(&snap.ActivePolicy)
	if hasPending {
		pendingSpec, err := clonePolicySpec(pending.Spec)
		if err != nil {
			return state.ExecSyncSnapshot{}, err
		}
		snap.PendingPolicyVersion = pending.Version
		snap.PendingPolicy = &pendingSpec
		snap.PendingPolicyHash = pending.Hash
	}
	selfRow := executorRow{NodeID: self.NodeID, Accounts: self.Accounts, Providers: self.Providers,
		EnableTakeover: self.EnableTakeover, Status: self.Status}

	dbWatches, err := loadAllWatchesTx(ctx, tx)
	if err != nil {
		return state.ExecSyncSnapshot{}, err
	}
	dbWatchByID := make(map[string]dbWatchRow, len(dbWatches))
	for _, w := range dbWatches {
		dbWatchByID[w.WatchID] = w
	}
	sortedWatches := slices.Clone(snap.ActivePolicy.Watches)
	slices.SortFunc(sortedWatches, func(a, b domain.WatchSpec) int {
		switch {
		case a.WatchID < b.WatchID:
			return -1
		case a.WatchID > b.WatchID:
			return 1
		}
		return 0
	})
	for _, spec := range sortedWatches {
		if !selfRow.allows(spec.AccountID, spec.Provider) {
			continue
		}
		dbWatch, ok := dbWatchByID[spec.WatchID]
		if !ok {
			return state.ExecSyncSnapshot{}, fmt.Errorf(
				"store: active policy watch %s missing from watches table (sync corrupt)", spec.WatchID)
		}
		snap.Watches = append(snap.Watches, state.WatchRecord{
			Spec:           spec,
			LifecycleState: dbWatch.Lifecycle,
			BookedHeldID:   dbWatch.BookedHeldID.String,
			UpdatedAt:      domain.FromUnixMilliUTC(dbWatch.UpdatedAtMS),
		})
	}

	queryRuns := func(where string) ([]state.RunRecord, error) {
		rows, err := tx.QueryContext(ctx,
			`SELECT `+runCols+` FROM runs WHERE `+where+` ORDER BY created_at_ms, run_id`)
		if err != nil {
			return nil, fmt.Errorf("store: sync runs: %w", err)
		}
		defer func() { _ = rows.Close() }()
		out := []state.RunRecord{}
		for rows.Next() {
			r, err := scanRun(rows)
			if err != nil {
				return nil, fmt.Errorf("store: sync scan run: %w", err)
			}
			if selfRow.allows(r.AccountID, r.Provider) {
				out = append(out, r.record())
			}
		}
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("store: sync runs rows: %w", err)
		}
		return out, nil
	}
	if snap.ResumableRuns, err = queryRuns(
		`status IN ('awaiting_approval','needs_human')`); err != nil {
		return state.ExecSyncSnapshot{}, err
	}
	if snap.UnresolvedOrphans, err = queryRuns(
		`status = 'orphaned' AND orphan_resolved_by_run_id IS NULL
		   AND orphan_cleared_by_owner IS NULL`); err != nil {
		return state.ExecSyncSnapshot{}, err
	}

	cacheRows, err := tx.QueryContext(ctx,
		`SELECT cache_id, provider, account_id, action_key, params_hash, target_hash,
		        recipe_json, human_gates_json, approval_id, approval_hash
		   FROM observe_act_cache ORDER BY cache_id`)
	if err != nil {
		return state.ExecSyncSnapshot{}, fmt.Errorf("store: sync cache entries: %w", err)
	}
	defer func() { _ = cacheRows.Close() }()
	for cacheRows.Next() {
		var entry state.CacheEntry
		var recipeJSON, gatesJSON string
		if err := cacheRows.Scan(&entry.CacheID, &entry.Provider, &entry.AccountID,
			&entry.ActionKey, &entry.ParamsHash, &entry.TargetHash,
			&recipeJSON, &gatesJSON, &entry.ApprovalID, &entry.ApprovalHash); err != nil {
			return state.ExecSyncSnapshot{}, fmt.Errorf("store: sync scan cache entry: %w", err)
		}
		if !selfRow.allows(entry.AccountID, entry.Provider) {
			continue
		}
		if err := json.Unmarshal([]byte(recipeJSON), &entry.Recipe); err != nil {
			return state.ExecSyncSnapshot{}, fmt.Errorf("store: decode cache recipe: %w", err)
		}
		if gatesJSON != "" && gatesJSON != "null" {
			if err := json.Unmarshal([]byte(gatesJSON), &entry.CarriedGates); err != nil {
				return state.ExecSyncSnapshot{}, fmt.Errorf("store: decode cache gates: %w", err)
			}
		}
		if entry.CarriedGates == nil {
			entry.CarriedGates = []domain.GateKind{}
		}
		snap.CacheEntries = append(snap.CacheEntries, entry)
	}
	if err := cacheRows.Err(); err != nil {
		return state.ExecSyncSnapshot{}, fmt.Errorf("store: sync cache rows: %w", err)
	}
	// G1: demoted flow states ride the sync snapshot.
	demotedRows, err := tx.QueryContext(ctx,
		`SELECT provider, state_id FROM flow_state_health
		  WHERE runtime_status = 'demoted_rot' ORDER BY provider, state_id`)
	if err != nil {
		return state.ExecSyncSnapshot{}, fmt.Errorf("store: sync demoted flow states: %w", err)
	}
	defer func() { _ = demotedRows.Close() }()
	snap.DemotedFlowStates = []string{}
	for demotedRows.Next() {
		var p, st string
		if err := demotedRows.Scan(&p, &st); err != nil {
			return state.ExecSyncSnapshot{}, fmt.Errorf("store: sync demoted scan: %w", err)
		}
		snap.DemotedFlowStates = append(snap.DemotedFlowStates, p+"/"+st)
	}
	if err := demotedRows.Err(); err != nil {
		return state.ExecSyncSnapshot{}, fmt.Errorf("store: sync demoted rows: %w", err)
	}
	return snap, nil
}

// UpsertWatch inserts or replaces one watch in the active policy
// and routes the derived body through ApplyPolicy activation in
// ONE tx (R4-10): a lowered floor goes pending_ack_all and is not
// effective before ack-all (N3). The watch's provider must already
// have terms/budget entries in the active policy.
func (s *Store) UpsertWatch(ctx context.Context, ownerID string, w domain.WatchSpec, idem *IdemMeta) (newVersion int64, status string, replay IdemReplay, err error) {
	if ownerID == "" || w.WatchID == "" {
		return 0, "", IdemReplay{}, fmt.Errorf("%w: ownerID and watch_id required", ErrInvalidPolicyRequest)
	}
	nowMS := s.nowMS()
	resp, replay, err := writeTxIdempotent(s, ctx, idem, nil,
		func(tx *sql.Tx) (int, applyPolicyResponse, error) {
			active, err := loadActivePolicy(ctx, tx)
			if err != nil {
				return 0, applyPolicyResponse{}, err
			}
			derived, err := clonePolicySpec(active.Spec)
			if err != nil {
				return 0, applyPolicyResponse{}, err
			}
			replaced := false
			for i := range derived.Watches {
				if derived.Watches[i].WatchID == w.WatchID {
					derived.Watches[i] = w
					replaced = true
					break
				}
			}
			if !replaced {
				derived.Watches = append(derived.Watches, w)
			}
			prepared, hash, bodyJSON, err := preparePolicySpec(&derived)
			if err != nil {
				return 0, applyPolicyResponse{}, err
			}
			resp, err := s.applyPolicyTx(ctx, tx, ownerID, prepared, hash, bodyJSON, nowMS)
			return 200, resp, err
		})
	return resp.Version, resp.Status, replay, err
}

// SetWatchEnabled implements watch pause/resume as versioned
// policy changes in one tx (R5-5a): pause is a tightening
// (enabled=0, tightening_rev++, lifecycle 'paused' unless booked/
// stand_down is preserved) so RenewLease re-gates an active saga
// to ForceStopRun; resume is a loosening (enabled=1, lifecycle
// 'watching' from paused/stand_down) and rejects a booked watch
// with ErrWatchAlreadyBooked. The watch must be in the active
// policy; a removed watch cannot be resumed.
func (s *Store) SetWatchEnabled(ctx context.Context, ownerID, watchID string, enabled bool, idem *IdemMeta) (newVersion int64, status string, replay IdemReplay, err error) {
	if ownerID == "" || watchID == "" {
		return 0, "", IdemReplay{}, fmt.Errorf("%w: ownerID and watchID required", ErrInvalidPolicyRequest)
	}
	nowMS := s.nowMS()
	resp, replay, err := writeTxIdempotent(s, ctx, idem, nil,
		func(tx *sql.Tx) (int, applyPolicyResponse, error) {
			watch, err := loadWatch(ctx, tx, watchID)
			if err != nil {
				return 0, applyPolicyResponse{}, err
			}
			active, err := loadActivePolicy(ctx, tx)
			if err != nil {
				return 0, applyPolicyResponse{}, err
			}
			derived, err := clonePolicySpec(active.Spec)
			if err != nil {
				return 0, applyPolicyResponse{}, err
			}
			found := false
			for i := range derived.Watches {
				if derived.Watches[i].WatchID == watchID {
					derived.Watches[i].Enabled = enabled
					found = true
					break
				}
			}
			if !found {
				return 0, applyPolicyResponse{}, fmt.Errorf(
					"%w: watch %s not in active policy", ErrWatchNotFound, watchID)
			}
			if enabled && watch.Lifecycle == domain.LifecycleBooked {
				return 0, applyPolicyResponse{}, ErrWatchAlreadyBooked
			}
			prepared, hash, bodyJSON, err := preparePolicySpec(&derived)
			if err != nil {
				return 0, applyPolicyResponse{}, err
			}
			resp, err := s.applyPolicyTx(ctx, tx, ownerID, prepared, hash, bodyJSON, nowMS)
			if err != nil {
				return 0, applyPolicyResponse{}, err
			}
			if resp.Status != "active" {
				// Flipping Enabled alone can neither lower a
				// floor nor pend; fail closed if that invariant
				// is ever broken rather than half-applying the
				// lifecycle transition.
				return 0, applyPolicyResponse{}, fmt.Errorf(
					"store: watch enable change unexpectedly %s", resp.Status)
			}
			lifecycle := watch.Lifecycle
			if enabled {
				lifecycle = domain.LifecycleWatching
			} else if lifecycle == domain.LifecycleWatching || lifecycle == domain.LifecyclePaused {
				lifecycle = domain.LifecyclePaused
			}
			// Pause preserves booked/stand_down lifecycle (see
			// package doc); resume above already rejected booked.
			if _, err := tx.ExecContext(ctx,
				`UPDATE watches SET lifecycle_state = ?, updated_at_ms = ? WHERE watch_id = ?`,
				string(lifecycle), nowMS, watchID); err != nil {
				return 0, applyPolicyResponse{}, fmt.Errorf("store: set watch lifecycle: %w", err)
			}
			if err := s.insertAuditTx(ctx, tx, ownerID, "set_watch_enabled", watchID,
				map[string]any{"enabled": enabled, "lifecycle": string(lifecycle),
					"policy_version": resp.Version}, nowMS); err != nil {
				return 0, applyPolicyResponse{}, err
			}
			return 200, resp, nil
		})
	return resp.Version, resp.Status, replay, err
}

// ListWatches returns every watch row (including removed/disabled
// historical watches, with Spec.Enabled reflecting the DB row)
// whose account is allowed, ordered by watch_id. Fail closed:
// a nil or empty allowedAccounts lists none (nil is what an
// empty authz account binding resolves to — review B1). Only an
// explicit sole ["*"] lists all accounts (owner view); a "*"
// mixed with named accounts is not a wildcard and matches only
// the named accounts literally, per the T2.2 authz convention.
func (s *Store) ListWatches(ctx context.Context, allowedAccounts []string) ([]state.WatchRecord, error) {
	tx, err := s.reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("store: begin list watches read tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	dbWatches, err := loadAllWatchesTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	out := []state.WatchRecord{}
	wildcard := len(allowedAccounts) == 1 && allowedAccounts[0] == "*"
	for _, w := range dbWatches {
		if !wildcard && !slices.Contains(allowedAccounts, w.AccountID) {
			continue
		}
		var spec domain.WatchSpec
		if err := json.Unmarshal([]byte(w.ConfigJSON), &spec); err != nil {
			return nil, fmt.Errorf("store: decode watch config %s: %w", w.WatchID, err)
		}
		spec.Enabled = w.Enabled
		out = append(out, state.WatchRecord{
			Spec:           spec,
			LifecycleState: w.Lifecycle,
			BookedHeldID:   w.BookedHeldID.String,
			UpdatedAt:      domain.FromUnixMilliUTC(w.UpdatedAtMS),
		})
	}
	return out, nil
}

// --- outbox dedupe keys (R5-5d) ------------------------------------
//
// Exact formulas; no escaping, per plan. IDs containing ':' could
// in theory collide across fields — watch/run/held IDs are
// owner/coordinator-minted without ':' in practice; escalated as
// a spec note in the T1.3a1 report.

func obsOutboxDedupeKey(watchID string, verdict domain.ObserveVerdict, rawHash string) string {
	return "obs:" + watchID + ":" + string(verdict) + ":" + rawHash
}

func bookedOutboxDedupeKey(watchID, runID string) string {
	return "booked:" + watchID + ":" + runID
}

func driftOutboxDedupeKey(watchID, runOrObsID, kind string) string {
	return "drift:" + watchID + ":" + runOrObsID + ":" + kind
}

func approvalOutboxDedupeKey(approvalID string) string {
	return "approval:" + approvalID
}

func pauseOutboxDedupeKey(pauseID string) string {
	return "pause:" + pauseID
}

func orphanOutboxDedupeKey(runID string) string {
	return "orphan:" + runID
}

func dupHeldOutboxDedupeKey(watchID, heldID string) string {
	return "dupheld:" + watchID + ":" + heldID
}

func changerAlertOutboxDedupeKey(provider, accountID string, day time.Time) string {
	return "changer_alert:" + provider + ":" + accountID + ":" +
		day.UTC().Format("2006-01-02")
}

// insertOutboxDedupeTx is insertOutboxTx reporting whether the row
// was inserted (false = dedupe_key already present, INSERT OR
// IGNORE). Retention: payload and dedupe windows from retCfg.
func (s *Store) insertOutboxDedupeTx(ctx context.Context, tx *sql.Tx, watchID, dedupeKey, kind string,
	severity domain.OutboxSeverity, payload any, nowMS int64) (bool, error) {
	id, err := mintID("outbox-")
	if err != nil {
		return false, err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return false, fmt.Errorf("store: marshal outbox payload: %w", err)
	}
	res, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO outbox
		   (outbox_id, dedupe_key, watch_id, kind, severity, payload_json, status,
		    attempt_count, next_retry_at_ms, created_at_ms,
		    retain_payload_until_ms, retain_dedupe_until_ms)
		 VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?, ?)`,
		id, dedupeKey, watchID, kind, string(severity), string(body), nowMS, nowMS,
		nowMS+int64(s.retCfg.OutboxPayloadDays)*int64(24*time.Hour/time.Millisecond),
		nowMS+int64(s.retCfg.OutboxDedupeDays)*int64(24*time.Hour/time.Millisecond))
	if err != nil {
		return false, fmt.Errorf("store: insert outbox: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: insert outbox rows: %w", err)
	}
	return n == 1, nil
}

// RecordObservationAndOutbox records one provider observation
// under a held (polling or saga) lease, fenced by
// (lease_id, holder, generation, unexpired), and enqueues outbox
// rows in the same tx: an INFO observation row deduped by
// obs:<watch>:<verdict>:<raw_hash> (DedupedOutbox reports that
// dedupe), a NOTICE drift row on maybe_site_changed, and — when a
// held slot's EventKey equals the watch TargetKey while effective
// allow-change is off (R6-3) — lifecycle stand_down (preserving
// booked) plus a NOTICE dupheld:<watch>:<held_id> row per held
// slot. RawHash is required: it is the dedupe identity.
func (s *Store) RecordObservationAndOutbox(ctx context.Context, nodeID, leaseID string, gen int64,
	obs state.ObservationInput, idem *IdemMeta) (state.ObservationAck, IdemReplay, error) {
	if nodeID == "" || leaseID == "" || obs.WatchID == "" || obs.RawHash == "" {
		return state.ObservationAck{}, IdemReplay{}, fmt.Errorf(
			"%w: nodeID, leaseID, watch_id and raw_hash required", ErrObservationInvalid)
	}
	if err := obs.Verdict.Validate(); err != nil {
		return state.ObservationAck{}, IdemReplay{}, fmt.Errorf("%w: verdict", ErrObservationInvalid)
	}
	if err := obs.Gate.Validate(); err != nil {
		return state.ObservationAck{}, IdemReplay{}, fmt.Errorf("%w: gate", ErrObservationInvalid)
	}
	for _, slot := range slices.Concat(obs.Slots, obs.HeldSlots) {
		if err := slot.Validate(); err != nil {
			return state.ObservationAck{}, IdemReplay{}, fmt.Errorf("%w: slot", ErrObservationInvalid)
		}
	}
	nowMS := s.nowMS()
	ack, replay, err := writeTxIdempotent(s, ctx, idem,
		executorAuthzCheck(ctx, nodeID, func(tx *sql.Tx) (string, string, bool, error) {
			watch, err := loadWatch(ctx, tx, obs.WatchID)
			if err != nil {
				return "", "", false, err
			}
			return watch.AccountID, watch.Provider, true, nil
		}),
		func(tx *sql.Tx) (int, state.ObservationAck, error) {
			lease, err := loadLeaseByID(ctx, tx, leaseID)
			if err != nil {
				return 0, state.ObservationAck{}, err
			}
			if lease.WatchID != obs.WatchID ||
				!lease.HolderNodeID.Valid || lease.HolderNodeID.String != nodeID ||
				lease.Generation != gen || lease.Phase == domain.LeaseIdle {
				return 0, state.ObservationAck{}, ErrLeaseFenced
			}
			if lease.ExpiresAtMS <= nowMS {
				return 0, state.ObservationAck{}, ErrLeaseExpired
			}
			watch, err := loadWatch(ctx, tx, obs.WatchID)
			if err != nil {
				return 0, state.ObservationAck{}, err
			}
			if _, err := requireExecutor(ctx, tx, nodeID, watch); err != nil {
				return 0, state.ObservationAck{}, err
			}
			active, err := loadActivePolicy(ctx, tx)
			if err != nil {
				return 0, state.ObservationAck{}, err
			}
			effectiveAllowChange := false
			for _, spec := range active.Spec.Watches {
				if spec.WatchID == watch.WatchID {
					effectiveAllowChange = active.Spec.GlobalAllowChangeRisk && spec.AllowChangeRisk
					break
				}
			}

			obsID, err := mintID("obs-")
			if err != nil {
				return 0, state.ObservationAck{}, err
			}
			slots := obs.Slots
			if slots == nil {
				slots = []domain.Slot{}
			}
			held := obs.HeldSlots
			if held == nil {
				held = []domain.Slot{}
			}
			slotsJSON, _ := json.Marshal(slots)
			heldJSON, _ := json.Marshal(held)
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO observations
				   (obs_id, watch_id, verdict, gate_kind, slots_json, held_slots_json,
				    observed_at_ms, retain_until_ms)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				obsID, obs.WatchID, string(obs.Verdict), string(obs.Gate),
				string(slotsJSON), string(heldJSON), nowMS,
				nowMS+int64(s.retCfg.ObservationsDays)*int64(24*time.Hour/time.Millisecond)); err != nil {
				return 0, state.ObservationAck{}, fmt.Errorf("store: insert observation: %w", err)
			}

			inserted, err := s.insertOutboxDedupeTx(ctx, tx, obs.WatchID,
				obsOutboxDedupeKey(obs.WatchID, obs.Verdict, obs.RawHash),
				"observation", domain.OutboxInfo,
				map[string]any{"obs_id": obsID, "watch_id": obs.WatchID,
					"verdict": string(obs.Verdict), "gate": string(obs.Gate),
					"raw_hash": obs.RawHash}, nowMS)
			if err != nil {
				return 0, state.ObservationAck{}, err
			}
			ack := state.ObservationAck{
				ObsID:          obsID,
				DedupedOutbox:  !inserted,
				WatchLifecycle: watch.Lifecycle,
			}

			if obs.Verdict == domain.ObserveMaybeSiteChanged {
				if _, err := s.insertOutboxDedupeTx(ctx, tx, obs.WatchID,
					driftOutboxDedupeKey(obs.WatchID, obsID, string(obs.Verdict)),
					"drift", domain.OutboxNotice,
					map[string]any{"obs_id": obsID, "watch_id": obs.WatchID,
						"kind": string(obs.Verdict), "raw_hash": obs.RawHash}, nowMS); err != nil {
					return 0, state.ObservationAck{}, err
				}
			}

			if !effectiveAllowChange {
				for _, h := range held {
					if h.EventKey != watch.TargetKey {
						continue
					}
					if _, err := s.insertOutboxDedupeTx(ctx, tx, obs.WatchID,
						dupHeldOutboxDedupeKey(obs.WatchID, h.SlotID),
						"duplicate_held", domain.OutboxNotice,
						map[string]any{"obs_id": obsID, "watch_id": obs.WatchID,
							"held_id": h.SlotID}, nowMS); err != nil {
						return 0, state.ObservationAck{}, err
					}
					if watch.Lifecycle != domain.LifecycleBooked {
						if _, err := tx.ExecContext(ctx,
							`UPDATE watches SET lifecycle_state = 'stand_down',
							        booked_held_id = COALESCE(NULLIF(booked_held_id, ''), ?),
							        updated_at_ms = ?
							  WHERE watch_id = ?`, h.SlotID, nowMS, obs.WatchID); err != nil {
							return 0, state.ObservationAck{}, fmt.Errorf(
								"store: duplicate-held stand_down: %w", err)
						}
						ack.WatchLifecycle = domain.LifecycleStandDown
					}
				}
			}
			return 200, ack, nil
		})
	return ack, replay, err
}

// ClaimPendingOutbox claims up to limit due pending outbox rows
// (next_retry reached, not already claimed) for claimDur, in
// creation order, atomically in one tx. Claimed rows stay
// status='pending' with claimed_until_ms set; a crashed
// dispatcher's claim expires and the row is claimable again.
func (s *Store) ClaimPendingOutbox(ctx context.Context, limit int, claimDur time.Duration) ([]state.OutboxRecord, error) {
	if limit <= 0 || claimDur <= 0 {
		return nil, fmt.Errorf("%w: limit and claimDur must be positive", ErrInvalidPolicyRequest)
	}
	nowMS := s.nowMS()
	claimedUntilMS := nowMS + ttlMS(claimDur)
	out := []state.OutboxRecord{}
	err := s.writeTxNamed(ctx, "claim_outbox", func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT outbox_id, dedupe_key, watch_id, kind, severity, payload_json,
			        status, attempt_count, next_retry_at_ms, created_at_ms
			   FROM outbox
			  WHERE status = 'pending' AND next_retry_at_ms <= ?
			    AND (claimed_until_ms IS NULL OR claimed_until_ms <= ?)
			  ORDER BY created_at_ms, outbox_id
			  LIMIT ?`, nowMS, nowMS, limit)
		if err != nil {
			return fmt.Errorf("store: claim outbox scan: %w", err)
		}
		for rows.Next() {
			var rec state.OutboxRecord
			var severity string
			var nextRetryMS, createdMS int64
			if err := rows.Scan(&rec.OutboxID, &rec.DedupeKey, &rec.WatchID, &rec.Kind,
				&severity, &rec.PayloadJSON, &rec.Status, &rec.AttemptCount,
				&nextRetryMS, &createdMS); err != nil {
				_ = rows.Close()
				return fmt.Errorf("store: claim outbox scan row: %w", err)
			}
			rec.Severity = domain.OutboxSeverity(severity)
			rec.NextRetryAt = domain.FromUnixMilliUTC(nextRetryMS)
			rec.CreatedAt = domain.FromUnixMilliUTC(createdMS)
			out = append(out, rec)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: claim outbox rows: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("store: claim outbox close: %w", err)
		}
		for _, rec := range out {
			if _, err := tx.ExecContext(ctx,
				`UPDATE outbox SET claimed_until_ms = ? WHERE outbox_id = ? AND status = 'pending'`,
				claimedUntilMS, rec.OutboxID); err != nil {
				return fmt.Errorf("store: claim outbox row: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// MarkOutboxSent marks a pending row sent. Already-sent is a
// no-op success (dispatcher crash/retry); missing is
// ErrOutboxNotFound; dead_letter/superseded is ErrOutboxNotPending.
func (s *Store) MarkOutboxSent(ctx context.Context, outboxID string) error {
	if outboxID == "" {
		return fmt.Errorf("%w: outboxID required", ErrInvalidPolicyRequest)
	}
	nowMS := s.nowMS()
	return s.writeTxNamed(ctx, "mark_outbox_sent", func(tx *sql.Tx) error {
		var status string
		err := tx.QueryRowContext(ctx,
			`SELECT status FROM outbox WHERE outbox_id = ?`, outboxID).Scan(&status)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrOutboxNotFound
		}
		if err != nil {
			return fmt.Errorf("store: load outbox: %w", err)
		}
		switch status {
		case "sent":
			return nil
		case "pending":
		default:
			return fmt.Errorf("%w: status %s", ErrOutboxNotPending, status)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE outbox SET status = 'sent', sent_at_ms = ?, claimed_until_ms = NULL
			  WHERE outbox_id = ?`, nowMS, outboxID); err != nil {
			return fmt.Errorf("store: mark outbox sent: %w", err)
		}
		return nil
	})
}

// MarkOutboxRetryOrDeadLetter increments attempt_count and either
// reschedules the row at nextRetry or, once attempt_count reaches
// maxAttempts, dead-letters it. Claim is cleared either way.
func (s *Store) MarkOutboxRetryOrDeadLetter(ctx context.Context, outboxID string, nextRetry time.Time, maxAttempts int) error {
	if outboxID == "" || maxAttempts <= 0 {
		return fmt.Errorf("%w: outboxID and positive maxAttempts required", ErrInvalidPolicyRequest)
	}
	return s.writeTxNamed(ctx, "mark_outbox_retry", func(tx *sql.Tx) error {
		var status string
		var attemptCount int
		err := tx.QueryRowContext(ctx,
			`SELECT status, attempt_count FROM outbox WHERE outbox_id = ?`, outboxID).
			Scan(&status, &attemptCount)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrOutboxNotFound
		}
		if err != nil {
			return fmt.Errorf("store: load outbox: %w", err)
		}
		if status != "pending" {
			return fmt.Errorf("%w: status %s", ErrOutboxNotPending, status)
		}
		attemptCount++
		if attemptCount >= maxAttempts {
			if _, err := tx.ExecContext(ctx,
				`UPDATE outbox SET status = 'dead_letter', attempt_count = ?,
				        claimed_until_ms = NULL
				  WHERE outbox_id = ?`, attemptCount, outboxID); err != nil {
				return fmt.Errorf("store: dead-letter outbox: %w", err)
			}
			return nil
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE outbox SET attempt_count = ?, next_retry_at_ms = ?,
			        claimed_until_ms = NULL
			  WHERE outbox_id = ?`,
			attemptCount, domain.UnixMilliUTC(nextRetry), outboxID); err != nil {
			return fmt.Errorf("store: reschedule outbox: %w", err)
		}
		return nil
	})
}

// CountPendingOutbox counts rows in status='pending' (including
// claimed and future-retry rows).
func (s *Store) CountPendingOutbox(ctx context.Context) (int64, error) {
	var n int64
	if err := s.reader.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM outbox WHERE status = 'pending'`).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count pending outbox: %w", err)
	}
	return n, nil
}

// EnqueueHelpOutbox enqueues one LOUD help-state notification,
// deduped by dedupeKey (INSERT OR IGNORE): repeated polls of
// the same help state notify once. Payload must carry typed
// state/binding IDs only — never codes or identity material.
func (s *Store) EnqueueHelpOutbox(ctx context.Context, watchID, dedupeKey, kind string, payload any) error {
	if watchID == "" || dedupeKey == "" || kind == "" {
		return fmt.Errorf("%w: help outbox requires watch, dedupe key, kind", ErrInvalidPolicyRequest)
	}
	nowMS := s.nowMS()
	return s.writeTxNamed(ctx, "help_outbox", func(tx *sql.Tx) error {
		return s.insertOutboxTx(ctx, tx, watchID, dedupeKey, kind, domain.OutboxLoud, payload, nowMS)
	})
}
