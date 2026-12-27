// T1.3b tests (PLAN.md Rev 7): PLAN-named
// TestRunRetentionFKSafeWithForeignKeysOn,
// TestRetentionDay14ObservationReferencedByDay30RunNoFKError,
// TestCacheAccountIsolationAndCompileApprovalRecipeExposed,
// TestWriteTxIdempotentGenericReplayAndRevokeInTx,
// TestIdempotencyReplayAfterLeaseReleaseSucceeds,
// TestBudgetCapOverflowAndFallbackDefault, plus approval/token
// lifecycle coverage.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

func TestApprovalRequestDecideResumeAndDenySettlesRun(t *testing.T) {
	ctx := context.Background()

	// Approve path: request suspends, decide approves, resume
	// consumes exactly once.
	s, clk, _ := openLeaseStore(t)
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	rec, _, err := s.RequestApproval(ctx, fixtureNodeID, saga.LeaseID, saga.Generation,
		state.ApprovalRequestInput{RunID: run.RunID, Kind: domain.ApprovalAskBook}, nil)
	if err != nil {
		t.Fatalf("RequestApproval: %v", err)
	}
	if rec.Status != domain.ApprovalPending || rec.Kind != domain.ApprovalAskBook {
		t.Fatalf("approval = %+v, want pending ask_book", rec)
	}
	if !strings.Contains(rec.PreimageJSON, `"effective_mode":"ASK"`) {
		t.Errorf("preimage %s does not bind effective_mode ASK", rec.PreimageJSON)
	}
	if got := runStatus(t, s, run.RunID); got != "awaiting_approval" {
		t.Errorf("run status = %s, want awaiting_approval", got)
	}
	if got := queryString(t, s, `SELECT phase FROM leases WHERE watch_id = ?`, fixtureWatchID); got != "idle" {
		t.Errorf("lease phase = %s, want idle after suspend", got)
	}
	if n := outboxCount(t, s, "approval:"+rec.ApprovalID); n != 1 {
		t.Errorf("approval outbox rows = %d, want 1", n)
	}
	// Wrong-kind and duplicate requests are fenced by the burned
	// lease; the kind check itself is exercised on a fresh saga in
	// the deny store below.
	decided, _, err := s.DecideApproval(ctx, "owner-1", rec.ApprovalID, true, "ok", nil)
	if err != nil {
		t.Fatalf("DecideApproval approve: %v", err)
	}
	if decided.Status != domain.ApprovalApproved || decided.DecidedBy != "owner-1" {
		t.Fatalf("decided = %+v, want approved by owner-1", decided)
	}
	if _, _, err := s.DecideApproval(ctx, "owner-1", rec.ApprovalID, true, "again", nil); !errors.Is(err, ErrApprovalNotDecidable) {
		t.Errorf("second decide err = %v, want ErrApprovalNotDecidable", err)
	}
	grant, err := s.ClaimResumeLease(ctx, fixtureNodeID, fixtureWatchID, run.RunID, "tok-resume", time.Minute)
	if err != nil {
		t.Fatalf("ClaimResumeLease after approval: %v", err)
	}
	if grant.Phase != domain.LeaseSaga || grant.ActiveRun != run.RunID {
		t.Errorf("resume grant = %+v, want saga for run", grant)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM approvals WHERE approval_id = ? AND consumed_at_ms IS NOT NULL`, rec.ApprovalID); n != 1 {
		t.Errorf("consumed approvals = %d, want 1", n)
	}

	// Deny path: run settles failed with retention, watch unblocks.
	s2, clk2, _ := openLeaseStore(t)
	saga2, run2 := promoteBook(t, s2, clk2, state.LeaseGrant{})
	if _, _, err := s2.RequestApproval(ctx, fixtureNodeID, saga2.LeaseID, saga2.Generation,
		state.ApprovalRequestInput{RunID: run2.RunID, Kind: domain.ApprovalAskChange}, nil); !errors.Is(err, ErrInvalidApprovalRequest) {
		t.Errorf("ask_change on book run err = %v, want ErrInvalidApprovalRequest", err)
	}
	rec2, _, err := s2.RequestApproval(ctx, fixtureNodeID, saga2.LeaseID, saga2.Generation,
		state.ApprovalRequestInput{RunID: run2.RunID, Kind: domain.ApprovalAskBook}, nil)
	if err != nil {
		t.Fatalf("RequestApproval deny store: %v", err)
	}
	if _, _, err := s2.DecideApproval(ctx, "owner-1", rec2.ApprovalID, false, "no", nil); err != nil {
		t.Fatalf("DecideApproval deny: %v", err)
	}
	if got := runStatus(t, s2, run2.RunID); got != "failed" {
		t.Errorf("denied run status = %s, want failed", got)
	}
	if n := queryInt(t, s2, `SELECT COUNT(*) FROM runs WHERE run_id = ? AND retain_until_ms IS NOT NULL`, run2.RunID); n != 1 {
		t.Errorf("denied run retain_until set rows = %d, want 1", n)
	}
	// Watch is claimable again (no blocking run).
	claimPoll(t, s2, "tok-after-deny", time.Minute)
}

func TestApprovalExpireSweepSettlesRun(t *testing.T) {
	ctx := context.Background()
	s, clk, _ := openLeaseStore(t)
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	rec, _, err := s.RequestApproval(ctx, fixtureNodeID, saga.LeaseID, saga.Generation,
		state.ApprovalRequestInput{RunID: run.RunID, Kind: domain.ApprovalAskBook}, nil)
	if err != nil {
		t.Fatalf("RequestApproval: %v", err)
	}
	clk.Advance(6 * time.Minute) // ApprovalTTL default 5m
	n, err := s.ExpireApprovals(ctx)
	if err != nil {
		t.Fatalf("ExpireApprovals: %v", err)
	}
	if n != 1 {
		t.Errorf("expired = %d, want 1", n)
	}
	got, err := s.GetApproval(ctx, rec.ApprovalID)
	if err != nil {
		t.Fatalf("GetApproval: %v", err)
	}
	if got.Status != domain.ApprovalExpired {
		t.Errorf("approval status = %s, want expired", got.Status)
	}
	if got := runStatus(t, s, run.RunID); got != "failed" {
		t.Errorf("run status = %s, want failed after approval expiry", got)
	}
	// Idempotent sweep.
	if n, err := s.ExpireApprovals(ctx); err != nil || n != 0 {
		t.Errorf("second ExpireApprovals = %d, %v; want 0, nil", n, err)
	}
}

func TestAssistanceTokenSingleUseAndReissue(t *testing.T) {
	ctx := context.Background()
	s, clk, _ := openLeaseStore(t)
	stageSagaRun(t, s, "run-pause", "book", "running")
	pause, _, err := s.OpenPause(ctx, fixtureNodeID, "lease-x", 1,
		state.PauseOpenInput{RunID: "run-pause", Gate: domain.GateCaptcha}, nil)
	if err != nil {
		t.Fatalf("OpenPause: %v", err)
	}
	raw1, _, err := s.IssueAssistanceToken(ctx, "owner-1", pause.PauseID)
	if err != nil {
		t.Fatalf("IssueAssistanceToken 1: %v", err)
	}
	if len(raw1) != 64 {
		t.Errorf("raw token len = %d, want 64 hex chars (32 bytes)", len(raw1))
	}
	// Raw token is never stored; only its hash.
	if n := queryInt(t, s, `SELECT COUNT(*) FROM assistance_tokens WHERE token_hash = ?`, raw1); n != 0 {
		t.Errorf("raw token stored in DB")
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM assistance_tokens WHERE token_hash = ?`, sha256Hex(raw1)); n != 1 {
		t.Errorf("token hash rows = %d, want 1", n)
	}
	raw2, _, err := s.IssueAssistanceToken(ctx, "owner-1", pause.PauseID)
	if err != nil {
		t.Fatalf("IssueAssistanceToken 2: %v", err)
	}
	clk.Advance(time.Minute)
	if _, err := s.ConsumeAssistanceTokenAndResumePause(ctx, "owner-1", pause.PauseID, raw1); !errors.Is(err, ErrTokenNotUsable) {
		t.Errorf("consume superseded token err = %v, want ErrTokenNotUsable", err)
	}
	if _, err := s.ConsumeAssistanceTokenAndResumePause(ctx, "owner-1", pause.PauseID, "wrong-token"); !errors.Is(err, ErrTokenNotUsable) {
		t.Errorf("consume wrong token err = %v, want ErrTokenNotUsable", err)
	}
	resumed, err := s.ConsumeAssistanceTokenAndResumePause(ctx, "owner-1", pause.PauseID, raw2)
	if err != nil {
		t.Fatalf("ConsumeAssistanceTokenAndResumePause: %v", err)
	}
	if resumed.Status != domain.PauseResumedByOwner || resumed.ResumedAt == nil {
		t.Errorf("resumed pause = %+v, want resumed_by_owner with ResumedAt", resumed)
	}
	if got := queryInt(t, s, `SELECT total_paused_ms FROM runs WHERE run_id = 'run-pause'`); got != 60000 {
		t.Errorf("total_paused_ms = %d, want 60000", got)
	}
	if _, err := s.ConsumeAssistanceTokenAndResumePause(ctx, "owner-1", pause.PauseID, raw2); !errors.Is(err, ErrTokenNotUsable) {
		t.Errorf("second consume err = %v, want ErrTokenNotUsable", err)
	}
	if _, _, err := s.IssueAssistanceToken(ctx, "owner-1", pause.PauseID); !errors.Is(err, ErrTokenNotUsable) {
		t.Errorf("issue on resumed pause err = %v, want ErrTokenNotUsable", err)
	}
}

func TestBudgetCapOverflowAndFallbackDefault(t *testing.T) {
	ctx := context.Background()
	s, clk, _ := openLeaseStore(t)
	// Only a "default" budget: provider falls back to it.
	setPolicy(t, s, 0, func(spec *domain.PolicySpec) {
		spec.Budgets = map[string]domain.BudgetPolicy{
			"default": {
				WindowKind: domain.WindowKindUTCDay, CapMicros: 100000,
				DefaultReserveMicros: 60000, MinCostFloorMicros: 5000,
				InputTokenMicrosPer1K: 2000, OutputTokenMicrosPer1K: 4000,
			},
		}
	})
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	res, _, err := s.ReserveBudget(ctx, fixtureNodeID, saga.LeaseID, saga.Generation, run.RunID, nil)
	if err != nil {
		t.Fatalf("ReserveBudget fallback: %v", err)
	}
	if res.Scope != "default" || res.ReservedMicros != 60000 || res.CapMicros != 100000 {
		t.Errorf("reservation = %+v, want default scope 60000/100000", res)
	}
	if res.WindowKey != "2026-12-20" {
		t.Errorf("window_key = %s, want 2026-12-20", res.WindowKey)
	}
	// used 60000 > cap 100000 - reserve 60000: overflow.
	if _, _, err := s.ReserveBudget(ctx, fixtureNodeID, saga.LeaseID, saga.Generation, run.RunID, nil); !errors.Is(err, ErrBudgetExceeded) {
		t.Errorf("second reserve err = %v, want ErrBudgetExceeded", err)
	}
	// Negative usage rejected.
	if _, err := s.ReconcileBudget(ctx, fixtureNodeID, saga.LeaseID, saga.Generation, res.EntryID,
		state.AgentUsageInput{InputTokens: -1}, nil); !errors.Is(err, ErrInvalidBudgetRequest) {
		t.Errorf("negative usage err = %v, want ErrInvalidBudgetRequest", err)
	}
	// Token floor = ceil(1000*2000/1000)+ceil(500*4000/1000) = 4000;
	// min floor 5000 wins over reported cost 1.
	if _, err := s.ReconcileBudget(ctx, fixtureNodeID, saga.LeaseID, saga.Generation, res.EntryID,
		state.AgentUsageInput{InputTokens: 1000, OutputTokens: 500, CostMicros: 1}, nil); err != nil {
		t.Fatalf("ReconcileBudget: %v", err)
	}
	if got := queryInt(t, s, `SELECT actual_micros FROM budget_ledger WHERE entry_id = ?`, res.EntryID); got != 5000 {
		t.Errorf("actual_micros = %d, want 5000 (min floor)", got)
	}
	if _, err := s.ReconcileBudget(ctx, fixtureNodeID, saga.LeaseID, saga.Generation, res.EntryID,
		state.AgentUsageInput{CostMicros: 1}, nil); !errors.Is(err, ErrBudgetAlreadyReconciled) {
		t.Errorf("second reconcile err = %v, want ErrBudgetAlreadyReconciled", err)
	}

	// Provider-specific policy takes precedence over default, and
	// an unreconciled reservation expires at full reserved cost.
	setPolicy(t, s, 0, func(spec *domain.PolicySpec) {
		spec.Budgets = map[string]domain.BudgetPolicy{
			"default":       {WindowKind: domain.WindowKindUTCDay, CapMicros: 100000, DefaultReserveMicros: 60000},
			fixtureProvider: {WindowKind: domain.WindowKindUTCHour, CapMicros: 200000, DefaultReserveMicros: 70000},
		}
	})
	res2, _, err := s.ReserveBudget(ctx, fixtureNodeID, saga.LeaseID, saga.Generation, run.RunID, nil)
	if err != nil {
		t.Fatalf("ReserveBudget provider scope: %v", err)
	}
	if res2.Scope != fixtureProvider || res2.WindowKey != "2026-12-20T00" {
		t.Errorf("reservation2 = %+v, want provider scope hourly window", res2)
	}
	clk.Advance(6 * time.Minute) // BudgetReserveTTL default 5m
	n, err := s.ExpireBudgetReservations(ctx)
	if err != nil {
		t.Fatalf("ExpireBudgetReservations: %v", err)
	}
	if n != 1 {
		t.Errorf("expired reservations = %d, want 1", n)
	}
	if got := queryString(t, s, `SELECT status FROM budget_ledger WHERE entry_id = ?`, res2.EntryID); got != "expired_assumed_full" {
		t.Errorf("entry status = %s, want expired_assumed_full", got)
	}
	if got := queryInt(t, s, `SELECT actual_micros FROM budget_ledger WHERE entry_id = ?`, res2.EntryID); got != 70000 {
		t.Errorf("expired actual_micros = %d, want full reserved 70000", got)
	}
}

func compileRecipeFixture() state.CompileRecipe {
	recipe := state.CompileRecipe{
		ActionKey: "observe_act_book",
		Steps: []state.RecipeAction{
			{Kind: "navigate", EndpointName: "benefit_page"},
			{Kind: "click", EndpointName: "slot_select", Selector: "#slot"},
		},
	}
	recipe.RecipeHash = domain.ComputeRecipeHash(recipe.ActionKey, recipe.Steps)
	return recipe
}

// stageBookedAgentRun inserts a booked+verified run with an
// agent_step at seq 0 and an unknown-gate pause, compile-eligible.
func stageBookedAgentRun(t *testing.T, s *Store, runID string) (paramsHash, targetHash string) {
	t.Helper()
	now := s.nowMS()
	insertRun(t, s, runID, fixtureWatchID, "booked")
	execSQL(t, s, `UPDATE runs SET verified_at_ms = ?, verified_held_id = 'held-1',
		retain_until_ms = ? WHERE run_id = ?`, now, now+1000, runID)
	params := domain.StepParams{EndpointName: "observe_act", TargetSlotID: "slot-target"}
	paramsJSON, _ := json.Marshal(params)
	execSQL(t, s, `INSERT INTO run_steps
		(step_id, run_id, seq, step_key, idempotency_class, current_tier,
		 pre_fingerprint, params_json, status, created_at_ms)
		VALUES (?, ?, 0, 'agent-step', 'read', 'agent_step', 'fp', ?, 'succeeded', ?)`,
		"step-"+runID, runID, string(paramsJSON), now)
	execSQL(t, s, `INSERT INTO pauses
		(pause_id, run_id, watch_id, provider, account_id, gate_kind, status,
		 created_at_ms, hard_deadline_ms, retain_until_ms)
		VALUES (?, ?, ?, ?, ?, 'unknown', 'resumed_by_owner', ?, ?, ?)`,
		"pause-"+runID, runID, fixtureWatchID, fixtureProvider, fixtureAccountID,
		now, now+600000, now+1000)
	return params.CanonicalHash(),
		cacheTargetHash(fixtureProvider, fixtureAccountID, fixtureTargetKey, "slot-target")
}

func TestCacheAccountIsolationAndCompileApprovalRecipeExposed(t *testing.T) {
	ctx := context.Background()
	s, _, _ := openLeaseStore(t)
	paramsHash, targetHash := stageBookedAgentRun(t, s, "run-compile")
	recipe := compileRecipeFixture()

	// Unsafe recipes rejected before any approval exists.
	unsafe := recipe
	unsafe.Steps = []state.RecipeAction{{Kind: "click", EndpointName: "reservation_delete"}}
	unsafe.RecipeHash = domain.ComputeRecipeHash(unsafe.ActionKey, unsafe.Steps)
	if _, _, err := s.ProposeCompileDown(ctx, fixtureNodeID, "run-compile", 0, recipe.ActionKey, unsafe, nil); !errors.Is(err, ErrUnsafeCompileRecipe) {
		t.Errorf("destructive recipe err = %v, want ErrUnsafeCompileRecipe", err)
	}
	// Rev 8 code review N4: a recipe step naming a captcha
	// endpoint never compiles down, even on a non-solve step row
	// with a non-solve action key.
	captchaRecipe := recipe
	captchaRecipe.Steps = []state.RecipeAction{{Kind: "click", EndpointName: "solve_captcha"}}
	captchaRecipe.RecipeHash = domain.ComputeRecipeHash(captchaRecipe.ActionKey, captchaRecipe.Steps)
	if _, _, err := s.ProposeCompileDown(ctx, fixtureNodeID, "run-compile", 0, recipe.ActionKey, captchaRecipe, nil); !errors.Is(err, ErrUnsafeCompileRecipe) {
		t.Errorf("captcha-endpoint recipe err = %v, want ErrUnsafeCompileRecipe", err)
	}
	empty := recipe
	empty.Steps = nil
	empty.RecipeHash = domain.ComputeRecipeHash(empty.ActionKey, empty.Steps)
	if _, _, err := s.ProposeCompileDown(ctx, fixtureNodeID, "run-compile", 0, recipe.ActionKey, empty, nil); !errors.Is(err, ErrUnsafeCompileRecipe) {
		t.Errorf("empty recipe err = %v, want ErrUnsafeCompileRecipe", err)
	}
	badHash := recipe
	badHash.RecipeHash = "deadbeef"
	if _, _, err := s.ProposeCompileDown(ctx, fixtureNodeID, "run-compile", 0, recipe.ActionKey, badHash, nil); !errors.Is(err, ErrCompileNotEligible) {
		t.Errorf("bad hash err = %v, want ErrCompileNotEligible", err)
	}

	approvalID, _, err := s.ProposeCompileDown(ctx, fixtureNodeID, "run-compile", 0, recipe.ActionKey, recipe, nil)
	if err != nil {
		t.Fatalf("ProposeCompileDown: %v", err)
	}
	// Owner sees the exact recipe and carried gates (mandatory
	// baseline + the run's unknown gate) before deciding.
	rec, err := s.GetApproval(ctx, approvalID)
	if err != nil {
		t.Fatalf("GetApproval compile: %v", err)
	}
	if rec.Recipe == nil || rec.Recipe.RecipeHash != recipe.RecipeHash || len(rec.Recipe.Steps) != 2 {
		t.Fatalf("exposed recipe = %+v, want proposed recipe", rec.Recipe)
	}
	for _, want := range []domain.GateKind{domain.GateCaptcha, domain.GateOTP, domain.GatePayment, domain.GateConsent, domain.GateAuth, domain.GateUnknown} {
		found := false
		for _, g := range rec.CarriedGates {
			if g == want {
				found = true
			}
		}
		if !found {
			t.Errorf("carried gates %v missing %s", rec.CarriedGates, want)
		}
	}
	// Generic decide cannot commit a compile approval.
	if _, _, err := s.DecideApproval(ctx, "owner-1", approvalID, true, "", nil); !errors.Is(err, ErrUseCompileApproveEndpoint) {
		t.Errorf("DecideApproval compile err = %v, want ErrUseCompileApproveEndpoint", err)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM observe_act_cache`); n != 0 {
		t.Errorf("cache rows before approve = %d, want 0", n)
	}
	if _, _, err := s.ApproveAndCommitCompile(ctx, "owner-1", approvalID, true, "ok", nil); err != nil {
		t.Fatalf("ApproveAndCommitCompile: %v", err)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM observe_act_cache WHERE account_id = ?`, fixtureAccountID); n != 1 {
		t.Errorf("cache rows after approve = %d, want 1", n)
	}

	grant := claimPoll(t, s, "tok-cache", 2*time.Minute)
	entry, found, err := s.LookupBoundCache(ctx, fixtureNodeID, grant.LeaseID, grant.Generation,
		fixtureWatchID, fixtureProvider, fixtureAccountID, recipe.ActionKey, paramsHash, targetHash)
	if err != nil || !found || entry == nil {
		t.Fatalf("LookupBoundCache own account = %v, %v, %v; want hit", entry, found, err)
	}
	if entry.AccountID != fixtureAccountID || entry.Recipe.RecipeHash != recipe.RecipeHash {
		t.Errorf("cache entry = %+v, want bound recipe", entry)
	}
	// Cross-account lookup is a miss, never the other account's recipe.
	if _, found, err := s.LookupBoundCache(ctx, fixtureNodeID, grant.LeaseID, grant.Generation,
		fixtureWatchID, fixtureProvider, "acct-other", recipe.ActionKey, paramsHash, targetHash); err != nil || found {
		t.Errorf("cross-account lookup found=%v err=%v, want miss", found, err)
	}
	if _, found, err := s.LookupBoundCache(ctx, fixtureNodeID, grant.LeaseID, grant.Generation,
		fixtureWatchID, fixtureProvider, fixtureAccountID, recipe.ActionKey, "wrong-params", targetHash); err != nil || found {
		t.Errorf("wrong params lookup found=%v err=%v, want miss", found, err)
	}
}

func TestWriteTxIdempotentGenericReplayAndRevokeInTx(t *testing.T) {
	ctx := context.Background()
	s, clk, _ := openLeaseStore(t)
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	idem := &IdemMeta{
		PrincipalID: fixtureNodeID, Endpoint: "POST /v1/approvals/request",
		Key: "key-1", RequestHash: sha256Hex("POST /v1/approvals/request\n{}"), Cacheable: true,
	}
	req := state.ApprovalRequestInput{RunID: run.RunID, Kind: domain.ApprovalAskBook}
	first, replay, err := s.RequestApproval(ctx, fixtureNodeID, saga.LeaseID, saga.Generation, req, idem)
	if err != nil {
		t.Fatalf("RequestApproval idem: %v", err)
	}
	if replay.Replayed {
		t.Errorf("first call replayed = true, want false")
	}
	// Replay after the saga lease burned: state preconditions would
	// now fail, but the cached response returns verbatim.
	second, replay, err := s.RequestApproval(ctx, fixtureNodeID, saga.LeaseID, saga.Generation, req, idem)
	if err != nil {
		t.Fatalf("RequestApproval replay: %v", err)
	}
	if !replay.Replayed || second.ApprovalID != first.ApprovalID {
		t.Errorf("replay = %+v id %s, want replayed %s", replay, second.ApprovalID, first.ApprovalID)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM approvals WHERE run_id = ?`, run.RunID); n != 1 {
		t.Errorf("approvals = %d, want exactly 1 after replay", n)
	}
	// Same key, different request hash: 409 conflict.
	conflict := *idem
	conflict.RequestHash = sha256Hex("different")
	if _, _, err := s.RequestApproval(ctx, fixtureNodeID, saga.LeaseID, saga.Generation, req, &conflict); !errors.Is(err, ErrIdempotencyConflict) {
		t.Errorf("conflicting replay err = %v, want ErrIdempotencyConflict", err)
	}
	// Revoked executor gets 403 even on replay: authz re-checks
	// in-tx before the idempotency lookup.
	execSQL(t, s, `UPDATE executors SET status = 'revoked' WHERE node_id = ?`, fixtureNodeID)
	if _, _, err := s.RequestApproval(ctx, fixtureNodeID, saga.LeaseID, saga.Generation, req, idem); !errors.Is(err, ErrExecutorNotAuthorized) {
		t.Errorf("revoked replay err = %v, want ErrExecutorNotAuthorized", err)
	}
}

func TestIdempotencyReplayAfterLeaseReleaseSucceeds(t *testing.T) {
	ctx := context.Background()
	s, _, _ := openLeaseStore(t)
	grant := claimPoll(t, s, "tok-1", 2*time.Minute)
	idem := &IdemMeta{
		PrincipalID: fixtureNodeID, Endpoint: "POST /v1/leases/release-poll",
		Key: "rel-1", RequestHash: sha256Hex("release"), Cacheable: true,
	}
	replay, err := s.ReleasePollLease(ctx, fixtureNodeID, grant.LeaseID, grant.Generation, idem)
	if err != nil || replay.Replayed {
		t.Fatalf("ReleasePollLease = %+v, %v; want fresh success", replay, err)
	}
	// A new claim takes the watch; replaying the old release must
	// return the cached success WITHOUT releasing the new lease.
	grant2 := claimPoll(t, s, "tok-2", 2*time.Minute)
	replay, err = s.ReleasePollLease(ctx, fixtureNodeID, grant.LeaseID, grant.Generation, idem)
	if err != nil {
		t.Fatalf("release replay after re-claim: %v", err)
	}
	if !replay.Replayed {
		t.Errorf("replay.Replayed = false, want true")
	}
	if got := queryString(t, s, `SELECT lease_id FROM leases WHERE watch_id = ?`, fixtureWatchID); got != grant2.LeaseID {
		t.Errorf("lease_id = %s, want new claim %s untouched by replay", got, grant2.LeaseID)
	}
	if got := queryString(t, s, `SELECT phase FROM leases WHERE watch_id = ?`, fixtureWatchID); got != "polling" {
		t.Errorf("lease phase = %s, want polling", got)
	}
}

func TestRetentionDay14ObservationReferencedByDay30RunNoFKError(t *testing.T) {
	ctx := context.Background()
	s, clk, _ := openLeaseStore(t)
	now := s.nowMS()
	insertObs(t, s, "obs-old", fixtureWatchID, clk.Now(), []domain.Slot{targetSlot()}, nil)
	execSQL(t, s, `UPDATE observations SET retain_until_ms = ? WHERE obs_id = 'obs-old'`, now-1000)
	insertRun(t, s, "run-ref", fixtureWatchID, "booked")
	execSQL(t, s, `UPDATE runs SET obs_id = 'obs-old', retain_until_ms = ? WHERE run_id = 'run-ref'`, now+100000)

	rep, err := s.RunRetention(ctx, 200)
	if err != nil {
		t.Fatalf("RunRetention with referenced obs: %v", err)
	}
	if rep.ObsDeleted != 0 {
		t.Errorf("ObsDeleted = %d, want 0 while run references it", rep.ObsDeleted)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM observations WHERE obs_id = 'obs-old'`); n != 1 {
		t.Errorf("referenced observation deleted early")
	}
	// Run becomes retention-due: run goes first, observation on a
	// later tick (obs step precedes runs step within a tick).
	execSQL(t, s, `UPDATE runs SET retain_until_ms = ? WHERE run_id = 'run-ref'`, now-1000)
	rep, err = s.RunRetention(ctx, 200)
	if err != nil {
		t.Fatalf("RunRetention run due: %v", err)
	}
	if rep.RunsDeleted != 1 {
		t.Errorf("RunsDeleted = %d, want 1", rep.RunsDeleted)
	}
	rep, err = s.RunRetention(ctx, 200)
	if err != nil {
		t.Fatalf("RunRetention obs cleanup: %v", err)
	}
	if rep.ObsDeleted != 1 {
		t.Errorf("ObsDeleted after run deletion = %d, want 1", rep.ObsDeleted)
	}
}

func TestRunRetentionFKSafeWithForeignKeysOn(t *testing.T) {
	ctx := context.Background()
	s, _, _ := openLeaseStore(t)
	if fk := queryInt(t, s, `PRAGMA foreign_keys`); fk != 1 {
		t.Fatalf("foreign_keys pragma = %d, want 1", fk)
	}
	now := s.nowMS()
	past := now - 1000
	dayMS := int64(24 * time.Hour / time.Millisecond)

	// Expired idempotency keys (3, batch cap exercised below).
	for _, k := range []string{"k1", "k2", "k3"} {
		execSQL(t, s, `INSERT INTO idempotency_keys
			(principal_id, endpoint, idem_key, request_hash, response_code, response_json, created_at_ms, expires_at_ms)
			VALUES ('p', 'POST /x', ?, 'h', 200, '{}', ?, ?)`, k, past, past)
	}
	// Settled budget past retention; reserved one must survive.
	execSQL(t, s, `INSERT INTO budget_ledger
		(entry_id, scope, window_key, reserved_micros, actual_micros, status, expires_at_ms, created_at_ms, updated_at_ms, retain_until_ms)
		VALUES ('bud-done', 'default', '2026-12-20', 100, 90, 'reconciled', ?, ?, ?, ?)`, past, past, past, past)
	execSQL(t, s, `INSERT INTO budget_ledger
		(entry_id, scope, window_key, reserved_micros, status, expires_at_ms, created_at_ms, updated_at_ms, retain_until_ms)
		VALUES ('bud-reserved', 'default', '2026-12-20', 100, 'reserved', ?, ?, ?, ?)`, past, past, past, past)

	// Terminal run past retention with full child set.
	insertRun(t, s, "run-old", fixtureWatchID, "failed")
	execSQL(t, s, `UPDATE runs SET retain_until_ms = ? WHERE run_id = 'run-old'`, past)
	execSQL(t, s, `INSERT INTO run_steps
		(step_id, run_id, seq, step_key, idempotency_class, current_tier, pre_fingerprint, params_json, status, created_at_ms)
		VALUES ('step-old', 'run-old', 0, 'k', 'read', 'deterministic', 'fp', '{}', 'succeeded', ?)`, past)
	execSQL(t, s, `INSERT INTO step_attempts
		(attempt_id, step_id, attempt_no, tier, intent_written_at_ms, failure_kind, gate_kind)
		VALUES ('att-old', 'step-old', 1, 'deterministic', ?, 'none', 'none')`, past)
	execSQL(t, s, `INSERT INTO pauses
		(pause_id, run_id, watch_id, provider, account_id, gate_kind, status, created_at_ms, hard_deadline_ms, retain_until_ms)
		VALUES ('pause-old', 'run-old', ?, ?, ?, 'captcha', 'expired', ?, ?, ?)`,
		fixtureWatchID, fixtureProvider, fixtureAccountID, past, past, past)
	execSQL(t, s, `INSERT INTO assistance_tokens
		(token_hash, pause_id, run_id, scope, issued_at_ms, expires_at_ms, used_at_ms, retain_until_ms)
		VALUES ('hash-old', 'pause-old', 'run-old', 'pause_resume', ?, ?, ?, ?)`, past, past, past, past)
	execSQL(t, s, `INSERT INTO approvals
		(approval_id, run_id, watch_id, account_id, kind, target_hash, preimage_json, status, requested_at_ms, expires_at_ms, retain_until_ms)
		VALUES ('appr-old', 'run-old', ?, ?, 'ask_book', 'h', '{}', 'denied', ?, ?, ?)`,
		fixtureWatchID, fixtureAccountID, past, past, past)
	// B1 regression: budget rows referencing the eligible run that
	// step 3 cannot delete — a still-reserved entry (budget sweep
	// never settled it, e.g. clock unsynced) and a settled entry
	// whose retain_until was stamped under a longer pre-shrink
	// retention. Either FK-failed the runs delete and wedged the
	// whole tick; both must go with the run.
	execSQL(t, s, `INSERT INTO budget_ledger
		(entry_id, scope, window_key, run_id, reserved_micros, status, expires_at_ms, created_at_ms, updated_at_ms, retain_until_ms)
		VALUES ('bud-run-reserved', 'default', '2026-12-20', 'run-old', 100, 'reserved', ?, ?, ?, ?)`, past, past, past, past)
	execSQL(t, s, `INSERT INTO budget_ledger
		(entry_id, scope, window_key, run_id, reserved_micros, actual_micros, status, expires_at_ms, created_at_ms, updated_at_ms, retain_until_ms)
		VALUES ('bud-run-settled-future', 'default', '2026-12-20', 'run-old', 100, 90, 'reconciled', ?, ?, ?, ?)`,
		past, past, past, now+30*dayMS)

	// Cache-pinned approval + parent run: immortal despite retention.
	stageBookedAgentRun(t, s, "run-pinned")
	recipe := compileRecipeFixture()
	approvalID, _, err := s.ProposeCompileDown(ctx, fixtureNodeID, "run-pinned", 0, recipe.ActionKey, recipe, nil)
	if err != nil {
		t.Fatalf("ProposeCompileDown pinned: %v", err)
	}
	if _, _, err := s.ApproveAndCommitCompile(ctx, "owner-1", approvalID, true, "", nil); err != nil {
		t.Fatalf("ApproveAndCommitCompile pinned: %v", err)
	}
	execSQL(t, s, `UPDATE runs SET retain_until_ms = ? WHERE run_id = 'run-pinned'`, past)
	execSQL(t, s, `UPDATE approvals SET retain_until_ms = ? WHERE approval_id = ?`, past, approvalID)
	// Scoped deletion only: a reserved budget row on the pinned
	// (ineligible) run must survive.
	execSQL(t, s, `INSERT INTO budget_ledger
		(entry_id, scope, window_key, run_id, reserved_micros, status, expires_at_ms, created_at_ms, updated_at_ms, retain_until_ms)
		VALUES ('bud-pinned-reserved', 'default', '2026-12-20', 'run-pinned', 100, 'reserved', ?, ?, ?, ?)`, past, past, past, past)

	// Changer/permit-pinned runs survive.
	insertRun(t, s, "run-changer", fixtureWatchID, "failed")
	execSQL(t, s, `UPDATE runs SET retain_until_ms = ? WHERE run_id = 'run-changer'`, past)
	execSQL(t, s, `INSERT INTO changer_leases (provider, account_id, lease_id, holder_run_id, acquired_at_ms)
		VALUES (?, ?, 'changer-1', 'run-changer', ?)`, fixtureProvider, fixtureAccountID, past)
	insertRun(t, s, "run-permit", fixtureWatchID, "failed")
	execSQL(t, s, `UPDATE runs SET retain_until_ms = ? WHERE run_id = 'run-permit'`, past)
	execSQL(t, s, `INSERT INTO delete_permits (permit_id, provider, account_id, held_id, run_id, status, issued_at_ms)
		VALUES ('permit-1', ?, ?, 'held-x', 'run-permit', 'consumed', ?)`, fixtureProvider, fixtureAccountID, past)

	// Outbox: sent row past payload+dedupe; pending row untouched.
	execSQL(t, s, `INSERT INTO outbox
		(outbox_id, dedupe_key, watch_id, kind, severity, payload_json, status, next_retry_at_ms, created_at_ms, retain_payload_until_ms, retain_dedupe_until_ms)
		VALUES ('out-sent', 'dedupe-sent', ?, 'booked', 'NOTICE', '{"x":1}', 'sent', ?, ?, ?, ?)`,
		fixtureWatchID, past, past, past, past)
	execSQL(t, s, `INSERT INTO outbox
		(outbox_id, dedupe_key, watch_id, kind, severity, payload_json, status, next_retry_at_ms, created_at_ms, retain_payload_until_ms, retain_dedupe_until_ms)
		VALUES ('out-pending', 'dedupe-pending', ?, 'booked', 'NOTICE', '{"x":1}', 'pending', ?, ?, ?, ?)`,
		fixtureWatchID, past, past, past, past)
	// Audit: old enough; and a recent one that must survive the
	// 30-day floor even with retain_until in the past.
	execSQL(t, s, `INSERT INTO audit_log (audit_id, principal_id, action, target_id, outcome, meta_json, created_at_ms, retain_until_ms)
		VALUES ('audit-old', 'owner', 'x', 'y', 'ok', '{}', ?, ?)`, now-40*dayMS, past)
	execSQL(t, s, `INSERT INTO audit_log (audit_id, principal_id, action, target_id, outcome, meta_json, created_at_ms, retain_until_ms)
		VALUES ('audit-recent', 'owner', 'x', 'y', 'ok', '{}', ?, ?)`, now-dayMS, past)

	rep, err := s.RunRetention(ctx, 200)
	if err != nil {
		t.Fatalf("RunRetention: %v", err)
	}
	// BudgetsDeleted 3 = 1 settled standalone (step 3) + 2 scoped
	// to run-old (step 4, B1); other steps' counts intact.
	if rep.IdemDeleted != 3 || rep.BudgetsDeleted != 3 || rep.RunsDeleted != 1 ||
		rep.OutboxDeleted != 1 || rep.AuditDeleted != 1 {
		t.Errorf("report = %+v, want idem3 budgets3 runs1 outbox1 audit1", rep)
	}
	for _, q := range []string{
		`SELECT COUNT(*) FROM runs WHERE run_id = 'run-old'`,
		`SELECT COUNT(*) FROM run_steps WHERE run_id = 'run-old'`,
		`SELECT COUNT(*) FROM step_attempts WHERE step_id = 'step-old'`,
		`SELECT COUNT(*) FROM pauses WHERE pause_id = 'pause-old'`,
		`SELECT COUNT(*) FROM assistance_tokens WHERE token_hash = 'hash-old'`,
		`SELECT COUNT(*) FROM approvals WHERE approval_id = 'appr-old'`,
		`SELECT COUNT(*) FROM budget_ledger WHERE entry_id = 'bud-done'`,
		`SELECT COUNT(*) FROM budget_ledger WHERE entry_id = 'bud-run-reserved'`,
		`SELECT COUNT(*) FROM budget_ledger WHERE entry_id = 'bud-run-settled-future'`,
		`SELECT COUNT(*) FROM outbox WHERE outbox_id = 'out-sent'`,
		`SELECT COUNT(*) FROM audit_log WHERE audit_id = 'audit-old'`,
	} {
		if n := queryInt(t, s, q); n != 0 {
			t.Errorf("%s = %d, want 0", q, n)
		}
	}
	for _, q := range []string{
		`SELECT COUNT(*) FROM runs WHERE run_id = 'run-pinned'`,
		`SELECT COUNT(*) FROM approvals WHERE approval_id = '` + approvalID + `'`,
		`SELECT COUNT(*) FROM observe_act_cache`,
		`SELECT COUNT(*) FROM runs WHERE run_id = 'run-changer'`,
		`SELECT COUNT(*) FROM runs WHERE run_id = 'run-permit'`,
		`SELECT COUNT(*) FROM budget_ledger WHERE entry_id = 'bud-reserved'`,
		`SELECT COUNT(*) FROM budget_ledger WHERE entry_id = 'bud-pinned-reserved'`,
		`SELECT COUNT(*) FROM outbox WHERE outbox_id = 'out-pending'`,
		`SELECT COUNT(*) FROM audit_log WHERE audit_id = 'audit-recent'`,
	} {
		if n := queryInt(t, s, q); n != 1 {
			t.Errorf("%s = %d, want 1 (pinned/protected)", q, n)
		}
	}
	// Pending outbox payload never scrubbed.
	if got := queryString(t, s, `SELECT payload_json FROM outbox WHERE outbox_id = 'out-pending'`); got != `{"x":1}` {
		t.Errorf("pending payload = %s, want untouched", got)
	}
}

func TestRunRetentionBatchCapPerStep(t *testing.T) {
	ctx := context.Background()
	s, _, _ := openLeaseStore(t)
	past := s.nowMS() - 1000
	for _, k := range []string{"b1", "b2", "b3"} {
		execSQL(t, s, `INSERT INTO idempotency_keys
			(principal_id, endpoint, idem_key, request_hash, response_code, response_json, created_at_ms, expires_at_ms)
			VALUES ('p', 'POST /x', ?, 'h', 200, '{}', ?, ?)`, k, past, past)
	}
	rep, err := s.RunRetention(ctx, 1)
	if err != nil {
		t.Fatalf("RunRetention batch 1: %v", err)
	}
	if rep.IdemDeleted != 1 {
		t.Errorf("batch-1 IdemDeleted = %d, want 1", rep.IdemDeleted)
	}
	rep, err = s.RunRetention(ctx, 0) // default 200
	if err != nil {
		t.Fatalf("RunRetention default batch: %v", err)
	}
	if rep.IdemDeleted != 2 {
		t.Errorf("default-batch IdemDeleted = %d, want remaining 2", rep.IdemDeleted)
	}
}

// Rev 8 (adversarial reviewer C8-B8): ProposeCompileDown must reject a
// solve_captcha step row store-side, even with an otherwise
// eligible booked+verified run and a well-formed recipe — the
// engine dropping solve recipes is not the only guard.
func TestProposeCompileDownRejectsSolveCaptchaStep(t *testing.T) {
	ctx := context.Background()
	s, _, _ := openLeaseStore(t)
	stageBookedAgentRun(t, s, "run-solve-compile")
	execSQL(t, s, `UPDATE run_steps SET step_key = 'solve_captcha'
		WHERE run_id = 'run-solve-compile' AND seq = 0`)
	recipe := compileRecipeFixture()
	if _, _, err := s.ProposeCompileDown(ctx, fixtureNodeID, "run-solve-compile", 0, recipe.ActionKey, recipe, nil); !errors.Is(err, ErrCompileNotEligible) {
		t.Errorf("solve_captcha step propose err = %v, want ErrCompileNotEligible", err)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM observe_act_cache`); n != 0 {
		t.Errorf("cache rows = %d, want 0", n)
	}
	// The named action is rejected too, on an ordinary step.
	stageBookedAgentRun(t, s, "run-solve-action")
	solveRecipe := recipe
	solveRecipe.ActionKey = "solve_captcha"
	solveRecipe.RecipeHash = domain.ComputeRecipeHash(solveRecipe.ActionKey, solveRecipe.Steps)
	if _, _, err := s.ProposeCompileDown(ctx, fixtureNodeID, "run-solve-action", 0, "solve_captcha", solveRecipe, nil); !errors.Is(err, ErrCompileNotEligible) {
		t.Errorf("solve_captcha action propose err = %v, want ErrCompileNotEligible", err)
	}
}
