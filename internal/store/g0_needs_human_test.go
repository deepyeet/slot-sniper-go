package store

import (
	"context"
	"testing"
)

// G0: OwnerClearRun accepts needs_human and cancels its open pause
// + invalidates unused assistance tokens in the same tx.
func TestOwnerClearRunAcceptsNeedsHumanAndCancelsOpenPauseAndTokens(t *testing.T) {
	ctx := context.Background()
	s, _, _ := openLeaseStore(t)
	insertRun(t, s, "run-nh", fixtureWatchID, "needs_human")
	now := s.nowMS()
	execSQL(t, s, `INSERT INTO pauses
		(pause_id, run_id, watch_id, provider, account_id, gate_kind,
		 status, created_at_ms, hard_deadline_ms, retain_until_ms)
		VALUES ('pause-nh', 'run-nh', ?, ?, ?, 'captcha', 'open', ?, ?, ?)`,
		fixtureWatchID, fixtureProvider, fixtureAccountID, now, now+600000, now+86400000)
	execSQL(t, s, `INSERT INTO assistance_tokens
		(token_hash, pause_id, run_id, scope, issued_at_ms, expires_at_ms, retain_until_ms)
		VALUES ('hash-nh', 'pause-nh', 'run-nh', 'pause_resume', ?, ?, ?)`,
		now, now+600000, now+86400000)
	execSQL(t, s, `INSERT INTO run_steps
		(step_id, run_id, seq, step_key, idempotency_class, current_tier,
		 pre_fingerprint, params_json, status, created_at_ms)
		VALUES ('step-nh', 'run-nh', 1, 'submit', 'once', 'deterministic',
		        'fp', '{}', 'ambiguous', ?)`, now)
	// Changer lease + delete permit must be untouched by the clear.
	execSQL(t, s, `INSERT INTO changer_leases
		(provider, account_id, lease_id, holder_run_id, acquired_at_ms)
		VALUES (?, ?, 'chg-1', 'run-nh', ?)`, fixtureProvider, fixtureAccountID, now)
	execSQL(t, s, `INSERT INTO delete_permits
		(permit_id, provider, account_id, held_id, run_id, status, issued_at_ms)
		VALUES ('permit-1', ?, ?, 'held-1', 'run-nh', 'issued', ?)`,
		fixtureProvider, fixtureAccountID, now)

	if _, err := s.OwnerClearRun(ctx, "owner-1", "run-nh", "verified_manually", false, nil); err != nil {
		t.Fatalf("OwnerClearRun needs_human: %v", err)
	}
	if got := runStatus(t, s, "run-nh"); got != "cancelled_by_owner" {
		t.Errorf("run = %s, want cancelled_by_owner", got)
	}
	if got := queryString(t, s, `SELECT status FROM pauses WHERE pause_id = 'pause-nh'`); got != "cancelled" {
		t.Errorf("pause = %s, want cancelled", got)
	}
	if got := queryInt(t, s, `SELECT expires_at_ms FROM assistance_tokens WHERE token_hash = 'hash-nh'`); got > now {
		t.Errorf("token expires_at_ms = %d, want <= now %d (invalidated)", got, now)
	}
	if got := queryString(t, s, `SELECT status FROM run_steps WHERE step_id = 'step-nh'`); got != "failed" {
		t.Errorf("step = %s, want failed", got)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM changer_leases WHERE lease_id = 'chg-1'`); n != 1 {
		t.Errorf("changer lease rows = %d, want 1 (untouched)", n)
	}
	if got := queryString(t, s, `SELECT status FROM delete_permits WHERE permit_id = 'permit-1'`); got != "issued" {
		t.Errorf("delete permit = %s, want issued (untouched)", got)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM audit_log WHERE action = 'owner_clear_run' AND target_id = 'run-nh'`); n != 1 {
		t.Errorf("audit rows = %d, want 1", n)
	}
}

// G0: expired pause unblocks a needs_human run with zero unresolved
// once steps (expired + NOTICE); with an unresolved once step it
// holds needs_human (+ LOUD), never auto-clearing.
func TestExpirePausesUnblocksNeedsHumanWithZeroUnresolvedOnceAndHoldsWithUnresolvedOnce(t *testing.T) {
	ctx := context.Background()
	s, _, _ := openLeaseStore(t)
	now := s.nowMS()
	stage := func(runID, pauseID string, unresolvedOnce bool) {
		insertRun(t, s, runID, fixtureWatchID, "needs_human")
		execSQL(t, s, `INSERT INTO pauses
			(pause_id, run_id, watch_id, provider, account_id, gate_kind,
			 status, created_at_ms, hard_deadline_ms, retain_until_ms)
			VALUES (?, ?, ?, ?, ?, 'captcha', 'open', ?, ?, ?)`,
			pauseID, runID, fixtureWatchID, fixtureProvider, fixtureAccountID,
			now-600000, now-1, now+86400000)
		if unresolvedOnce {
			execSQL(t, s, `INSERT INTO run_steps
				(step_id, run_id, seq, step_key, idempotency_class, current_tier,
				 pre_fingerprint, params_json, status, created_at_ms)
				VALUES (?, ?, 1, 'submit', 'once', 'deterministic',
				        'fp', '{}', 'ambiguous', ?)`, "step-"+runID, runID, now)
		}
	}
	stage("run-free", "pause-free", false)
	stage("run-blocked", "pause-blocked", true)
	// A succeeded once step does not block.
	execSQL(t, s, `INSERT INTO run_steps
		(step_id, run_id, seq, step_key, idempotency_class, current_tier,
		 pre_fingerprint, params_json, status, created_at_ms)
		VALUES ('step-done', 'run-free', 1, 'submit', 'once', 'deterministic',
		        'fp', '{}', 'succeeded', ?)`, now)

	expired, err := s.ExpireOverduePauses(ctx)
	if err != nil {
		t.Fatalf("ExpireOverduePauses: %v", err)
	}
	if len(expired) != 2 {
		t.Fatalf("expired = %v, want both pauses", expired)
	}
	if got := runStatus(t, s, "run-free"); got != "expired" {
		t.Errorf("run-free = %s, want expired (unblocked)", got)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM runs WHERE run_id = 'run-free' AND retain_until_ms IS NOT NULL`); n != 1 {
		t.Error("run-free retain_until_ms not set")
	}
	if n := outboxCount(t, s, "pause_expired_run_unblocked:run-free"); n != 1 {
		t.Errorf("unblocked NOTICE count = %d, want 1", n)
	}
	if got := queryString(t, s, `SELECT severity FROM outbox WHERE dedupe_key = 'pause_expired_run_unblocked:run-free'`); got != "NOTICE" {
		t.Errorf("unblocked severity = %s, want NOTICE", got)
	}
	if got := runStatus(t, s, "run-blocked"); got != "needs_human" {
		t.Errorf("run-blocked = %s, want needs_human (unresolved once holds)", got)
	}
	if n := outboxCount(t, s, "pause_expired_once_blocked:run-blocked"); n != 1 {
		t.Errorf("once-blocked LOUD count = %d, want 1", n)
	}
	if got := queryString(t, s, `SELECT severity FROM outbox WHERE dedupe_key = 'pause_expired_once_blocked:run-blocked'`); got != "LOUD" {
		t.Errorf("once-blocked severity = %s, want LOUD", got)
	}
	// Second sweep is a no-op (pauses already expired).
	expired, err = s.ExpireOverduePauses(ctx)
	if err != nil || len(expired) != 0 {
		t.Errorf("second sweep = %v, %v; want none", expired, err)
	}
}
