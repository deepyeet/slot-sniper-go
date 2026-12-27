// Approvals (CAS) and assistance tokens (PLAN.md Rev 7, T1.3b; B4,
// B12, R4-9, R5-3, R5-5c).
//
// RequestApproval is a saga-suspend transition exactly like
// OpenPause: the run moves to awaiting_approval, the saga generation
// is burned, and the lease resets to idle in the same BEGIN
// IMMEDIATE tx that inserts the approval and its outbox row. The
// approval target_hash/preimage are derived coordinator-side from
// the DB run + active policy watch spec through
// approvalPreimageForRun (leases.go), binding EffectiveFloorAtUTC /
// EffectiveMode, so ClaimResumeLease re-derives the identical hash
// and any floor/mode/target change invalidates the approval.
//
// Spec gaps resolved here (escalated in the T1.3b report):
//   - Denied/expired ask_* approvals: PLAN never states the run's
//     fate, and leaving it awaiting_approval would block the watch
//     forever (OwnerClearRun does not accept that status). A denied
//     or expired approval therefore terminalizes the run as failed
//     with retention — unless a once step is unresolved, in which
//     case R5-4 forbids failed and the run goes needs_human with a
//     LOUD outbox row instead.
//   - ExpireApprovals sweeps approved-but-unconsumed approvals past
//     expiry as well as pending ones; an approved approval that
//     expires before resume otherwise wedges the run identically.
//   - PollApproval(nodeID, ...) is added beyond the PLAN signature
//     list: GetApproval has no principal and is the owner view, so
//     the executor poll path (state.Client.PollApproval, route
//     OpApprovalPoll) needs a binding-enforcing variant or
//     storeclient would leak approvals across accounts.
//   - Assistance tokens are 32 random bytes hex-encoded; only the
//     SHA-256 of the raw token is stored. Issue/consume are never
//     idempotency-cached (Cacheable=false): a replayed issue would
//     hand the raw token to whoever replayed the key.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

// Approval/token sentinel errors. Callers (rpc layer) map these to
// HTTP statuses; every rejection wraps exactly one sentinel.
var (
	// ErrInvalidApprovalRequest: empty IDs or an ask kind that does
	// not match the run kind (400).
	ErrInvalidApprovalRequest = errors.New("store: invalid approval request")
	ErrApprovalNotFound       = errors.New("store: approval not found")
	// ErrApprovalAlreadyPending: a second pending approval on the
	// same run (409). The executor must poll/decide the existing
	// one; two pending approvals would make "latest approval"
	// resume semantics ambiguous.
	ErrApprovalAlreadyPending = errors.New("store: run already has a pending approval")
	// ErrApprovalNotDecidable: CAS failed — already decided, or
	// pending but past expiry (409).
	ErrApprovalNotDecidable = errors.New("store: approval not pending and unexpired")
	// ErrUseCompileApproveEndpoint: DecideApproval on a compile_down
	// approval (R3-9). Compile approvals commit cache entries and
	// must go through ApproveAndCommitCompile.
	ErrUseCompileApproveEndpoint = errors.New("store: compile_down approval must use the compile approve endpoint")
	// ErrNotCompileApproval: ApproveAndCommitCompile on an ask_*
	// approval.
	ErrNotCompileApproval = errors.New("store: approval is not a compile_down approval")
	// ErrInvalidTokenRequest: empty owner/pause/token (400).
	ErrInvalidTokenRequest = errors.New("store: invalid assistance token request")
	// ErrTokenNotUsable: token unknown, already used, expired,
	// superseded by a re-issue, or the pause is not open within its
	// hard deadline. One sentinel for all: distinguishing them would
	// oracle token validity to a guesser.
	ErrTokenNotUsable = errors.New("store: assistance token not usable for this pause")
)

type approvalRow struct {
	ApprovalID       string
	RunID            sql.NullString
	WatchID          string
	AccountID        string
	Kind             domain.ApprovalKind
	TargetHash       string
	PreimageJSON     string
	RecipeJSON       sql.NullString
	CarriedGatesJSON sql.NullString
	Status           domain.ApprovalStatus
	RequestedAtMS    int64
	DecidedAtMS      sql.NullInt64
	DecidedBy        sql.NullString
	ExpiresAtMS      int64
}

const approvalCols = `approval_id, run_id, watch_id, account_id, kind, target_hash,
	preimage_json, recipe_json, carried_gates_json, status,
	requested_at_ms, decided_at_ms, decided_by, expires_at_ms`

func scanApproval(row interface{ Scan(...any) error }) (approvalRow, error) {
	var a approvalRow
	var kind, status string
	err := row.Scan(&a.ApprovalID, &a.RunID, &a.WatchID, &a.AccountID, &kind,
		&a.TargetHash, &a.PreimageJSON, &a.RecipeJSON, &a.CarriedGatesJSON,
		&status, &a.RequestedAtMS, &a.DecidedAtMS, &a.DecidedBy, &a.ExpiresAtMS)
	a.Kind = domain.ApprovalKind(kind)
	a.Status = domain.ApprovalStatus(status)
	return a, err
}

func loadApprovalTx(ctx context.Context, tx *sql.Tx, approvalID string) (approvalRow, error) {
	a, err := scanApproval(tx.QueryRowContext(ctx,
		`SELECT `+approvalCols+` FROM approvals WHERE approval_id = ?`, approvalID))
	if errors.Is(err, sql.ErrNoRows) {
		return approvalRow{}, ErrApprovalNotFound
	}
	if err != nil {
		return approvalRow{}, fmt.Errorf("store: load approval: %w", err)
	}
	return a, nil
}

// record converts to the state DTO, populating Recipe/CarriedGates
// for compile_down so the owner never approves blind (R4-9). A
// compile_down row whose recipe/gates JSON does not decode is store
// corruption and fails closed rather than presenting an empty
// recipe for approval.
func (a approvalRow) record() (state.ApprovalRecord, error) {
	rec := state.ApprovalRecord{
		ApprovalID: a.ApprovalID, RunID: a.RunID.String, WatchID: a.WatchID,
		Kind: a.Kind, AccountID: a.AccountID, TargetHash: a.TargetHash,
		PreimageJSON: a.PreimageJSON, Status: a.Status,
		RequestedAt: domain.FromUnixMilliUTC(a.RequestedAtMS),
		DecidedBy:   a.DecidedBy.String,
		ExpiresAt:   domain.FromUnixMilliUTC(a.ExpiresAtMS),
	}
	if a.DecidedAtMS.Valid {
		t := domain.FromUnixMilliUTC(a.DecidedAtMS.Int64)
		rec.DecidedAt = &t
	}
	if a.Kind == domain.ApprovalCompileDown {
		if !a.RecipeJSON.Valid || !a.CarriedGatesJSON.Valid {
			return state.ApprovalRecord{}, fmt.Errorf("store: compile_down approval %s missing recipe/gates", a.ApprovalID)
		}
		var recipe state.CompileRecipe
		if err := json.Unmarshal([]byte(a.RecipeJSON.String), &recipe); err != nil {
			return state.ApprovalRecord{}, fmt.Errorf("store: decode compile recipe: %w", err)
		}
		var gates []domain.GateKind
		if err := json.Unmarshal([]byte(a.CarriedGatesJSON.String), &gates); err != nil {
			return state.ApprovalRecord{}, fmt.Errorf("store: decode carried gates: %w", err)
		}
		rec.Recipe = &recipe
		rec.CarriedGates = gates
	}
	return rec, nil
}

func (s *Store) approvalsRetainUntilMS(nowMS int64) int64 {
	return nowMS + int64(s.retCfg.ApprovalsDays)*int64(24*time.Hour/time.Millisecond)
}

// RequestApproval suspends the saga awaiting an owner decision. The
// request carries IDs only; kind must match the run kind, the
// effective policy decision must be Allowed or RequiresAsk (asking
// the owner to approve a policy-blocked action would let the
// approval launder a NOTIFY/terms block into a resume, since
// ClaimResumeLease checks the preimage hash, not Evaluate), and no
// other pending approval may exist on the run.
func (s *Store) RequestApproval(ctx context.Context, nodeID, leaseID string, gen int64, req state.ApprovalRequestInput, idem *IdemMeta) (state.ApprovalRecord, IdemReplay, error) {
	if nodeID == "" || leaseID == "" || req.RunID == "" {
		return state.ApprovalRecord{}, IdemReplay{},
			fmt.Errorf("%w: nodeID, leaseID and run_id required", ErrInvalidApprovalRequest)
	}
	if req.Kind != domain.ApprovalAskBook && req.Kind != domain.ApprovalAskChange {
		return state.ApprovalRecord{}, IdemReplay{},
			fmt.Errorf("%w: kind must be ask_book or ask_change", ErrInvalidApprovalRequest)
	}
	nowMS := s.nowMS()
	now := domain.FromUnixMilliUTC(nowMS)
	var exited leaseAnchor
	exitedWatch := ""
	rec, replay, err := writeTxIdempotent(s, ctx, idem, sagaAuthzCheck(ctx, nodeID, req.RunID, idem),
		func(tx *sql.Tx) (int, state.ApprovalRecord, error) {
			lease, watch, run, err := requireSagaLease(ctx, tx, nodeID, leaseID, gen, req.RunID, nowMS)
			if err != nil {
				return 0, state.ApprovalRecord{}, err
			}
			if run.Status != domain.StatusRunning && run.Status != domain.StatusVerifying {
				return 0, state.ApprovalRecord{}, fmt.Errorf("%w: run status %s", ErrInvalidRunTransition, run.Status)
			}
			wantKind := domain.ApprovalAskBook
			if run.RunKind == domain.RunKindChange {
				wantKind = domain.ApprovalAskChange
			} else if run.RunKind != domain.RunKindBook {
				return 0, state.ApprovalRecord{}, fmt.Errorf("%w: verify_only runs never await approval", ErrInvalidApprovalRequest)
			}
			if req.Kind != wantKind {
				return 0, state.ApprovalRecord{}, fmt.Errorf("%w: kind %s does not match run kind %s", ErrInvalidApprovalRequest, req.Kind, run.RunKind)
			}
			var pending int64
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM approvals WHERE run_id = ? AND status = 'pending'`,
				req.RunID).Scan(&pending); err != nil {
				return 0, state.ApprovalRecord{}, fmt.Errorf("store: pending approval check: %w", err)
			}
			if pending > 0 {
				return 0, state.ApprovalRecord{}, ErrApprovalAlreadyPending
			}
			active, err := loadActivePolicy(ctx, tx)
			if err != nil {
				return 0, state.ApprovalRecord{}, err
			}
			spec, err := activeWatchSpec(active, watch)
			if err != nil {
				return 0, state.ApprovalRecord{}, err
			}
			decision := evalDecision(active, spec, run.RunKind == domain.RunKindChange, now)
			if !decision.Allowed && !decision.RequiresAsk {
				return 0, state.ApprovalRecord{}, fmt.Errorf("%w: effective mode %s reason %s", ErrPolicyBlocked, decision.EffectiveMode, decision.Reason)
			}
			preimage, err := approvalPreimageForRun(active, spec, run, now)
			if err != nil {
				return 0, state.ApprovalRecord{}, err
			}
			preimageJSON, err := json.Marshal(preimage)
			if err != nil {
				return 0, state.ApprovalRecord{}, fmt.Errorf("store: marshal approval preimage: %w", err)
			}
			approvalID, err := mintID("approval-")
			if err != nil {
				return 0, state.ApprovalRecord{}, err
			}
			expiresMS := nowMS + ttlMS(s.ttlCfg.ApprovalTTL)
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO approvals
				   (approval_id, run_id, watch_id, account_id, kind, target_hash,
				    preimage_json, status, requested_at_ms, expires_at_ms, retain_until_ms)
				 VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)`,
				approvalID, run.RunID, run.WatchID, run.AccountID, string(req.Kind),
				hashApprovalPreimage(preimage), string(preimageJSON),
				nowMS, expiresMS, s.approvalsRetainUntilMS(nowMS)); err != nil {
				return 0, state.ApprovalRecord{}, fmt.Errorf("store: insert approval: %w", err)
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE runs SET status = 'awaiting_approval', max_tier_reached = 'human_pause',
				        updated_at_ms = ?
				  WHERE run_id = ?`, nowMS, run.RunID); err != nil {
				return 0, state.ApprovalRecord{}, fmt.Errorf("store: run awaiting_approval: %w", err)
			}
			if err := burnAndResetLeaseTx(ctx, tx, run.WatchID, nowMS); err != nil {
				return 0, state.ApprovalRecord{}, err
			}
			if err := s.insertOutboxTx(ctx, tx, run.WatchID, approvalOutboxDedupeKey(approvalID),
				"approval", domain.OutboxNotice,
				map[string]string{"approval_id": approvalID, "run_id": run.RunID,
					"watch_id": run.WatchID, "kind": string(req.Kind)}, nowMS); err != nil {
				return 0, state.ApprovalRecord{}, err
			}
			exited = leaseAnchor{leaseID: lease.LeaseID, generation: lease.Generation}
			exitedWatch = run.WatchID
			row, err := loadApprovalTx(ctx, tx, approvalID)
			if err != nil {
				return 0, state.ApprovalRecord{}, err
			}
			rec, err := row.record()
			return 200, rec, err
		})
	if err == nil && !replay.Replayed && exitedWatch != "" {
		s.clearAnchor(exitedWatch, exited.leaseID, exited.generation)
	}
	return rec, replay, err
}

// GetApproval is the owner view: full record including preimage and,
// for compile_down, recipe + carried gates. Executor polling goes
// through PollApproval, which enforces account binding.
func (s *Store) GetApproval(ctx context.Context, approvalID string) (state.ApprovalRecord, error) {
	if approvalID == "" {
		return state.ApprovalRecord{}, fmt.Errorf("%w: approvalID required", ErrInvalidApprovalRequest)
	}
	a, err := scanApproval(s.reader.QueryRowContext(ctx,
		`SELECT `+approvalCols+` FROM approvals WHERE approval_id = ?`, approvalID))
	if errors.Is(err, sql.ErrNoRows) {
		return state.ApprovalRecord{}, ErrApprovalNotFound
	}
	if err != nil {
		return state.ApprovalRecord{}, fmt.Errorf("store: load approval: %w", err)
	}
	return a.record()
}

// PollApproval returns one approval for a bound, active executor.
// The executor must still be bound to the approval watch's
// (account, provider), re-read in-tx, so revocation/narrowing cuts
// off polling immediately.
func (s *Store) PollApproval(ctx context.Context, nodeID, approvalID string) (state.ApprovalRecord, error) {
	if nodeID == "" || approvalID == "" {
		return state.ApprovalRecord{}, fmt.Errorf("%w: nodeID and approvalID required", ErrInvalidApprovalRequest)
	}
	var rec state.ApprovalRecord
	err := s.writeTxNamed(ctx, "poll_approval", func(tx *sql.Tx) error {
		a, err := loadApprovalTx(ctx, tx, approvalID)
		if err != nil {
			return err
		}
		watch, err := loadWatch(ctx, tx, a.WatchID)
		if err != nil {
			return err
		}
		if _, err := requireExecutor(ctx, tx, nodeID, watch); err != nil {
			return err
		}
		rec, err = a.record()
		return err
	})
	if err != nil {
		return state.ApprovalRecord{}, err
	}
	return rec, nil
}

// settleDeniedOrExpiredApprovalTx applies the run fate for an
// ask_* approval that will never authorize a resume (denied or
// expired): failed + retention, or needs_human + LOUD when a once
// step is unresolved (R5-4). Compile_down approvals and runs no
// longer awaiting approval are untouched.
func (s *Store) settleDeniedOrExpiredApprovalTx(ctx context.Context, tx *sql.Tx, a approvalRow, nowMS int64) error {
	if a.Kind == domain.ApprovalCompileDown || !a.RunID.Valid {
		return nil
	}
	run, err := loadRun(ctx, tx, a.RunID.String)
	if err != nil {
		return err
	}
	if run.Status != domain.StatusAwaitingApproval {
		return nil
	}
	unresolved, err := hasUnresolvedOnceTx(ctx, tx, run.RunID)
	if err != nil {
		return err
	}
	if unresolved {
		if _, err := tx.ExecContext(ctx,
			`UPDATE runs SET status = 'needs_human', updated_at_ms = ? WHERE run_id = ?`,
			nowMS, run.RunID); err != nil {
			return fmt.Errorf("store: denied approval run needs_human: %w", err)
		}
		return s.insertOutboxTx(ctx, tx, run.WatchID,
			driftOutboxDedupeKey(run.WatchID, run.RunID, "approval_denied_unresolved_once"),
			"approval_denied_unresolved_once", domain.OutboxLoud,
			map[string]string{"approval_id": a.ApprovalID, "run_id": run.RunID, "watch_id": run.WatchID},
			nowMS)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE runs SET status = 'failed', updated_at_ms = ?, retain_until_ms = ?
		  WHERE run_id = ?`, nowMS, s.runsRetainUntilMS(nowMS), run.RunID); err != nil {
		return fmt.Errorf("store: denied approval run failed: %w", err)
	}
	return nil
}

// DecideApproval CAS-decides a pending, unexpired ask_* approval.
// Compile_down approvals are rejected (ErrUseCompileApproveEndpoint)
// before any state change. Denial settles the run (see
// settleDeniedOrExpiredApprovalTx); approval leaves it
// awaiting_approval for ClaimResumeLease to consume exactly once.
func (s *Store) DecideApproval(ctx context.Context, ownerID, approvalID string, approve bool, reason string, idem *IdemMeta) (state.ApprovalRecord, IdemReplay, error) {
	if ownerID == "" || approvalID == "" {
		return state.ApprovalRecord{}, IdemReplay{},
			fmt.Errorf("%w: ownerID and approvalID required", ErrInvalidApprovalRequest)
	}
	nowMS := s.nowMS()
	return writeTxIdempotent(s, ctx, idem, nil,
		func(tx *sql.Tx) (int, state.ApprovalRecord, error) {
			a, err := loadApprovalTx(ctx, tx, approvalID)
			if err != nil {
				return 0, state.ApprovalRecord{}, err
			}
			if a.Kind == domain.ApprovalCompileDown {
				return 0, state.ApprovalRecord{}, ErrUseCompileApproveEndpoint
			}
			status := domain.ApprovalDenied
			if approve {
				status = domain.ApprovalApproved
			}
			res, err := tx.ExecContext(ctx,
				`UPDATE approvals SET status = ?, decided_at_ms = ?, decided_by = ?
				  WHERE approval_id = ? AND status = 'pending' AND expires_at_ms > ?`,
				string(status), nowMS, ownerID, approvalID, nowMS)
			if err != nil {
				return 0, state.ApprovalRecord{}, fmt.Errorf("store: decide approval: %w", err)
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				return 0, state.ApprovalRecord{}, ErrApprovalNotDecidable
			}
			if !approve {
				if err := s.settleDeniedOrExpiredApprovalTx(ctx, tx, a, nowMS); err != nil {
					return 0, state.ApprovalRecord{}, err
				}
			}
			if err := s.insertAuditTx(ctx, tx, ownerID, "decide_approval", approvalID,
				map[string]any{"approve": approve, "reason": reason, "kind": string(a.Kind)}, nowMS); err != nil {
				return 0, state.ApprovalRecord{}, err
			}
			row, err := loadApprovalTx(ctx, tx, approvalID)
			if err != nil {
				return 0, state.ApprovalRecord{}, err
			}
			rec, err := row.record()
			return 200, rec, err
		})
}

// ExpireApprovals is the watchdog sweep: pending approvals and
// approved-but-unconsumed approvals past expiry become expired, and
// ask_* runs settle exactly as on denial. Returns the number
// expired. Requires a synchronized clock, like the other sweeps:
// expiring on a jumped-forward unsynced clock would kill live
// approvals.
func (s *Store) ExpireApprovals(ctx context.Context) (int, error) {
	if err := s.checkClockSync(); err != nil {
		return 0, err
	}
	nowMS := s.nowMS()
	expired := 0
	err := s.writeTxNamed(ctx, "expire_approvals", func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT `+approvalCols+` FROM approvals
			  WHERE expires_at_ms <= ?
			    AND (status = 'pending'
			         OR (status = 'approved' AND consumed_at_ms IS NULL))
			  ORDER BY expires_at_ms, approval_id`, nowMS)
		if err != nil {
			return fmt.Errorf("store: expired approval scan: %w", err)
		}
		var candidates []approvalRow
		for rows.Next() {
			a, err := scanApproval(rows)
			if err != nil {
				_ = rows.Close()
				return fmt.Errorf("store: expired approval scan row: %w", err)
			}
			candidates = append(candidates, a)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: expired approval rows: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("store: expired approval close: %w", err)
		}
		for _, a := range candidates {
			res, err := tx.ExecContext(ctx,
				`UPDATE approvals SET status = 'expired'
				  WHERE approval_id = ? AND expires_at_ms <= ?
				    AND (status = 'pending'
				         OR (status = 'approved' AND consumed_at_ms IS NULL))`,
				a.ApprovalID, nowMS)
			if err != nil {
				return fmt.Errorf("store: expire approval: %w", err)
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				continue
			}
			expired++
			if err := s.settleDeniedOrExpiredApprovalTx(ctx, tx, a, nowMS); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return expired, nil
}

// --- assistance tokens ---------------------------------------------------
//
// A token authorizes exactly one pause resume. Issue expires every
// prior unused token on the pause (re-issue is how the owner rotates
// a token they may have exposed), stores only SHA-256(raw), and
// returns the raw token once. Neither issue nor consume takes an
// IdemMeta: both are Cacheable=false endpoints, and the raw token
// must never land in idempotency_keys.response_json.

func loadPauseTx(ctx context.Context, tx *sql.Tx, pauseID string) (pauseRow, error) {
	p, err := scanPause(tx.QueryRowContext(ctx,
		`SELECT `+pauseCols+` FROM pauses WHERE pause_id = ?`, pauseID))
	if errors.Is(err, sql.ErrNoRows) {
		return pauseRow{}, ErrPauseNotFound
	}
	if err != nil {
		return pauseRow{}, fmt.Errorf("store: load pause: %w", err)
	}
	return p, nil
}

// IssueAssistanceToken mints a single-use resume token for an open
// pause still inside its hard deadline.
func (s *Store) IssueAssistanceToken(ctx context.Context, ownerID, pauseID string) (string, time.Time, error) {
	if ownerID == "" || pauseID == "" {
		return "", time.Time{}, fmt.Errorf("%w: ownerID and pauseID required", ErrInvalidTokenRequest)
	}
	nowMS := s.nowMS()
	var rawToken string
	var expiresMS int64
	err := s.writeTxNamed(ctx, "issue_assistance_token", func(tx *sql.Tx) error {
		p, err := loadPauseTx(ctx, tx, pauseID)
		if err != nil {
			return err
		}
		if p.Status != domain.PauseOpen || nowMS > p.HardDeadlineMS {
			return ErrTokenNotUsable
		}
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return fmt.Errorf("store: mint assistance token: %w", err)
		}
		rawToken = hex.EncodeToString(raw[:])
		expiresMS = nowMS + ttlMS(s.ttlCfg.TokenTTL)
		// Expire prior unused tokens: their expires_at_ms collapses
		// to now, so a superseded token can never resume even if it
		// was copied before re-issue.
		if _, err := tx.ExecContext(ctx,
			`UPDATE assistance_tokens SET expires_at_ms = ?
			  WHERE pause_id = ? AND used_at_ms IS NULL AND expires_at_ms > ?`,
			nowMS, pauseID, nowMS); err != nil {
			return fmt.Errorf("store: expire prior assistance tokens: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO assistance_tokens
			   (token_hash, pause_id, run_id, scope, issued_at_ms, expires_at_ms, retain_until_ms)
			 VALUES (?, ?, ?, 'pause_resume', ?, ?, ?)`,
			sha256Hex(rawToken), pauseID, p.RunID, nowMS, expiresMS,
			nowMS+int64(s.retCfg.TokensDays)*int64(24*time.Hour/time.Millisecond)); err != nil {
			return fmt.Errorf("store: insert assistance token: %w", err)
		}
		return s.insertAuditTx(ctx, tx, ownerID, "issue_assistance_token", pauseID,
			map[string]any{"run_id": p.RunID}, nowMS)
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return rawToken, domain.FromUnixMilliUTC(expiresMS), nil
}

// ConsumeAssistanceTokenAndResumePause verifies the token hash
// against an unused, unexpired token for this pause, marks it used,
// resumes the pause, accumulates the run's total_paused_ms, and
// records the single coordinator ObserveHumanWait — all or nothing.
// The pause must still be open and inside its immutable hard
// deadline; a late resume would exceed the run pause cap the
// deadline encodes.
func (s *Store) ConsumeAssistanceTokenAndResumePause(ctx context.Context, ownerID, pauseID, rawToken string) (state.PauseRecord, error) {
	if ownerID == "" || pauseID == "" || rawToken == "" {
		return state.PauseRecord{}, fmt.Errorf("%w: ownerID, pauseID and token required", ErrInvalidTokenRequest)
	}
	nowMS := s.nowMS()
	var rec state.PauseRecord
	var waitProvider string
	var waitMS int64
	err := s.writeTxNamed(ctx, "consume_assistance_token", func(tx *sql.Tx) error {
		p, err := loadPauseTx(ctx, tx, pauseID)
		if err != nil {
			return err
		}
		if p.Status != domain.PauseOpen || nowMS > p.HardDeadlineMS {
			return ErrTokenNotUsable
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE assistance_tokens SET used_at_ms = ?
			  WHERE token_hash = ? AND pause_id = ? AND scope = 'pause_resume'
			    AND used_at_ms IS NULL AND expires_at_ms > ?`,
			nowMS, sha256Hex(rawToken), pauseID, nowMS)
		if err != nil {
			return fmt.Errorf("store: consume assistance token: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return ErrTokenNotUsable
		}
		res, err = tx.ExecContext(ctx,
			`UPDATE pauses SET status = 'resumed_by_owner', resumed_at_ms = ?, resumed_by = ?
			  WHERE pause_id = ? AND status = 'open'`,
			nowMS, ownerID, pauseID)
		if err != nil {
			return fmt.Errorf("store: resume pause: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return ErrTokenNotUsable
		}
		waitMS = nowMS - p.CreatedAtMS
		if waitMS < 0 {
			waitMS = 0
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE runs SET total_paused_ms = total_paused_ms + ?, updated_at_ms = ?
			  WHERE run_id = ?`, waitMS, nowMS, p.RunID); err != nil {
			return fmt.Errorf("store: accumulate paused ms: %w", err)
		}
		if err := s.insertAuditTx(ctx, tx, ownerID, "resume_pause", pauseID,
			map[string]any{"run_id": p.RunID, "wait_ms": waitMS}, nowMS); err != nil {
			return err
		}
		waitProvider = p.Provider
		p.Status = domain.PauseResumedByOwner
		p.ResumedAtMS = sql.NullInt64{Int64: nowMS, Valid: true}
		rec = p.record()
		return nil
	})
	if err != nil {
		return state.PauseRecord{}, err
	}
	s.metrics.ObserveHumanWait(waitProvider, time.Duration(waitMS)*time.Millisecond)
	return rec, nil
}
