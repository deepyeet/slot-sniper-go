package store

// Read-side accessors the RPC/coord layer (T2.4b/T2.4c) needs but
// the M1 store tasks did not land: single run/pause reads for the
// owner/agent GET routes, the executor lookup behind
// authz.ExecutorLookup (single SQLite authority, R3-5), and the
// account-filtered aggregate behind GET /v1/status. All reads go
// through the query_only reader pool; none mutates state, and none
// performs authorization — callers (coord) check the resolved
// account against the principal before returning a record.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

// ExecutorRecord is one row of the executors authority: the policy
// binding plus its lifecycle status ("active" | "revoked").
type ExecutorRecord struct {
	Policy domain.ExecutorPolicy
	Status string
}

// LookupExecutor resolves nodeID against the executors table.
// found=false means unregistered; a found record with
// Status="revoked" is a revoked executor. Both deny in authz.
func (s *Store) LookupExecutor(ctx context.Context, nodeID string) (ExecutorRecord, bool, error) {
	if nodeID == "" {
		return ExecutorRecord{}, false, fmt.Errorf("%w: nodeID required", ErrInvalidLeaseRequest)
	}
	var (
		rec           ExecutorRecord
		accountsJSON  string
		providersJSON string
		takeover      int
	)
	err := s.reader.QueryRowContext(ctx,
		`SELECT principal_id, accounts_json, providers_json, enable_takeover,
		        partition_quota_cap, status
		   FROM executors WHERE node_id = ?`, nodeID).Scan(
		&rec.Policy.PrincipalID, &accountsJSON, &providersJSON, &takeover,
		&rec.Policy.PartitionQuotaCap, &rec.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return ExecutorRecord{}, false, nil
	}
	if err != nil {
		return ExecutorRecord{}, false, fmt.Errorf("store: lookup executor: %w", err)
	}
	rec.Policy.NodeID = nodeID
	rec.Policy.EnableTakeover = takeover == 1
	if err := json.Unmarshal([]byte(accountsJSON), &rec.Policy.Accounts); err != nil {
		return ExecutorRecord{}, false, fmt.Errorf("store: decode executor accounts: %w", err)
	}
	if err := json.Unmarshal([]byte(providersJSON), &rec.Policy.Providers); err != nil {
		return ExecutorRecord{}, false, fmt.Errorf("store: decode executor providers: %w", err)
	}
	if rec.Policy.Accounts == nil {
		rec.Policy.Accounts = []string{}
	}
	if rec.Policy.Providers == nil {
		rec.Policy.Providers = []string{}
	}
	return rec, true, nil
}

// GetRun returns one run by ID (owner/agent read view). The caller
// must authorize rec.AccountID against the principal.
func (s *Store) GetRun(ctx context.Context, runID string) (state.RunRecord, error) {
	if runID == "" {
		return state.RunRecord{}, fmt.Errorf("%w: runID required", ErrInvalidRunRequest)
	}
	r, err := scanRun(s.reader.QueryRowContext(ctx,
		`SELECT `+runCols+` FROM runs WHERE run_id = ?`, runID))
	if errors.Is(err, sql.ErrNoRows) {
		return state.RunRecord{}, ErrRunNotFound
	}
	if err != nil {
		return state.RunRecord{}, fmt.Errorf("store: load run: %w", err)
	}
	return r.record(), nil
}

// GetPause returns one pause by ID (owner read view; executor
// polling goes through PollPause, which enforces binding in-tx).
// The caller must authorize rec.AccountID against the principal.
func (s *Store) GetPause(ctx context.Context, pauseID string) (state.PauseRecord, error) {
	if pauseID == "" {
		return state.PauseRecord{}, fmt.Errorf("%w: pauseID required", ErrInvalidRunRequest)
	}
	p, err := scanPause(s.reader.QueryRowContext(ctx,
		`SELECT `+pauseCols+` FROM pauses WHERE pause_id = ?`, pauseID))
	if errors.Is(err, sql.ErrNoRows) {
		return state.PauseRecord{}, ErrPauseNotFound
	}
	if err != nil {
		return state.PauseRecord{}, fmt.Errorf("store: load pause: %w", err)
	}
	return p.record(), nil
}

// StatusCounts is the account-filtered aggregate behind
// GET /v1/status. Maps are always non-nil.
type StatusCounts struct {
	WatchesByLifecycle map[string]int64
	RunsByStatus       map[string]int64
	PendingApprovals   int64
	OpenPauses         int64
	OpenGateEpisodes   int64
	PendingOutbox      int64
	// Executor counts are global (executors are not account-scoped
	// rows); they are populated only for the sole-["*"] wildcard
	// (owner view) and left zero for account-filtered callers, so a
	// bounded agent learns nothing about executor population.
	ActiveExecutors  int64
	RevokedExecutors int64
}

// StatusCounts aggregates watches/runs/approvals/pauses/outbox over
// allowedAccounts with ListWatches semantics: nil/empty counts
// none, sole ["*"] counts all, a mixed "*" is literal.
func (s *Store) StatusCounts(ctx context.Context, allowedAccounts []string) (StatusCounts, error) {
	out := StatusCounts{
		WatchesByLifecycle: map[string]int64{},
		RunsByStatus:       map[string]int64{},
	}
	wildcard := len(allowedAccounts) == 1 && allowedAccounts[0] == "*"
	filter, args := accountFilter("account_id", allowedAccounts, wildcard)
	outboxFilter, outboxArgs := accountFilter("w.account_id", allowedAccounts, wildcard)

	grouped := []struct {
		query string
		args  []any
		dst   map[string]int64
	}{
		{`SELECT lifecycle_state, COUNT(*) FROM watches WHERE ` + filter + ` GROUP BY lifecycle_state`, args, out.WatchesByLifecycle},
		{`SELECT status, COUNT(*) FROM runs WHERE ` + filter + ` GROUP BY status`, args, out.RunsByStatus},
	}
	for _, g := range grouped {
		rows, err := s.reader.QueryContext(ctx, g.query, g.args...)
		if err != nil {
			return StatusCounts{}, fmt.Errorf("store: status counts: %w", err)
		}
		for rows.Next() {
			var key string
			var n int64
			if err := rows.Scan(&key, &n); err != nil {
				_ = rows.Close()
				return StatusCounts{}, fmt.Errorf("store: status counts scan: %w", err)
			}
			g.dst[key] = n
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return StatusCounts{}, fmt.Errorf("store: status counts: %w", err)
		}
		_ = rows.Close()
	}

	scalars := []struct {
		query string
		args  []any
		dst   *int64
	}{
		{`SELECT COUNT(*) FROM approvals WHERE status = 'pending' AND ` + filter, args, &out.PendingApprovals},
		{`SELECT COUNT(*) FROM pauses WHERE status = 'open' AND ` + filter, args, &out.OpenPauses},
		{`SELECT COUNT(*) FROM gate_episodes WHERE status IN ('open','claimed','suspended') AND ` + filter, args, &out.OpenGateEpisodes},
		{`SELECT COUNT(*) FROM outbox o JOIN watches w ON w.watch_id = o.watch_id
		   WHERE o.status = 'pending' AND ` + outboxFilter, outboxArgs, &out.PendingOutbox},
	}
	if wildcard {
		scalars = append(scalars,
			struct {
				query string
				args  []any
				dst   *int64
			}{`SELECT COUNT(*) FROM executors WHERE status = 'active'`, nil, &out.ActiveExecutors},
			struct {
				query string
				args  []any
				dst   *int64
			}{`SELECT COUNT(*) FROM executors WHERE status = 'revoked'`, nil, &out.RevokedExecutors},
		)
	}
	for _, sc := range scalars {
		if err := s.reader.QueryRowContext(ctx, sc.query, sc.args...).Scan(sc.dst); err != nil {
			return StatusCounts{}, fmt.Errorf("store: status counts: %w", err)
		}
	}
	return out, nil
}

// accountFilter builds a parameterized account predicate. An empty
// allowlist matches nothing (fail closed); values are always bound
// parameters, never interpolated.
func accountFilter(column string, allowedAccounts []string, wildcard bool) (string, []any) {
	if wildcard {
		return "1 = 1", nil
	}
	if len(allowedAccounts) == 0 {
		return "1 = 0", nil
	}
	placeholders := make([]string, len(allowedAccounts))
	args := make([]any, len(allowedAccounts))
	for i, account := range allowedAccounts {
		placeholders[i] = "?"
		args[i] = account
	}
	return column + " IN (" + strings.Join(placeholders, ",") + ")", args
}

// LookupLeasePhase returns a lease's current phase, so the RPC
// layer can renew polling leases at poll TTL and saga leases at
// saga TTL without the request carrying (untrusted) phase. The
// subsequent RenewLease re-validates holder/generation/phase in
// its transaction, so a phase change between lookup and renew
// fences or, at worst, renews at the other class's TTL once.
func (s *Store) LookupLeasePhase(ctx context.Context, leaseID string) (domain.LeasePhase, bool, error) {
	if leaseID == "" {
		return "", false, fmt.Errorf("%w: leaseID required", ErrInvalidLeaseRequest)
	}
	var phase string
	err := s.reader.QueryRowContext(ctx,
		`SELECT phase FROM leases WHERE lease_id = ?`, leaseID).Scan(&phase)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("store: lookup lease phase: %w", err)
	}
	return domain.LeasePhase(phase), true, nil
}
