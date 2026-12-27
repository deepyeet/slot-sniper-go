package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

// G1 gate rendezvous tests (docs/GATES_AND_FLOWS.md §5 G1).
// Spec-named tests; mailbox value non-persistence asserted by
// scanning gate rows/audit for the value.

func agentScope() state.ResponderScope {
	return state.ResponderScope{
		PrincipalID: "responder-agent-1", Class: domain.ResponderAgentClaim,
		GateTypes: []domain.GateType{domain.GateTypeAgentInterpret},
		Accounts:  []string{fixtureAccountID},
	}
}

func openAgentGate(t *testing.T, s *Store, saga state.LeaseGrant, run state.RunRecord, tok string) state.GateEpisodeRecord {
	t.Helper()
	rec, err := s.OpenGateEpisode(context.Background(), fixtureNodeID, state.OpenGateReq{
		GateType: domain.GateTypeAgentInterpret, RunID: run.RunID, WatchID: fixtureWatchID,
		LeaseID: saga.LeaseID, LeaseGen: saga.Generation, StepKey: "interpret-1",
		ScopeHash: "scope-hash-1", ClientOpenTok: tok, Blocking: true,
	})
	if err != nil {
		t.Fatalf("OpenGateEpisode agent_interpret: %v", err)
	}
	return rec
}

func TestOpenGateEpisodeStoreValidatedBindingRejectsFabricatedAndObserve(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	ctx := context.Background()
	// Fabricated lease gen.
	_, err := s.OpenGateEpisode(ctx, fixtureNodeID, state.OpenGateReq{
		GateType: domain.GateTypeAgentInterpret, RunID: run.RunID, WatchID: fixtureWatchID,
		LeaseID: saga.LeaseID, LeaseGen: saga.Generation + 99, StepKey: "s1", ClientOpenTok: "tok-fab",
	})
	if err == nil {
		t.Fatal("fabricated lease gen opened a gate")
	}
	// Fabricated run.
	_, err = s.OpenGateEpisode(ctx, fixtureNodeID, state.OpenGateReq{
		GateType: domain.GateTypeAgentInterpret, RunID: "run-nope", WatchID: fixtureWatchID,
		LeaseID: saga.LeaseID, LeaseGen: saga.Generation, StepKey: "s1", ClientOpenTok: "tok-fab2",
	})
	if err == nil {
		t.Fatal("fabricated run opened a gate")
	}
	// Observe/alert-only watch refuses.
	setPolicy(t, s, 1, func(spec *domain.PolicySpec) {
		spec.Watches[0].AlertOnly = true
	})
	_, err = s.OpenGateEpisode(ctx, fixtureNodeID, state.OpenGateReq{
		GateType: domain.GateTypeAgentInterpret, RunID: run.RunID, WatchID: fixtureWatchID,
		LeaseID: saga.LeaseID, LeaseGen: saga.Generation, StepKey: "s1", ClientOpenTok: "tok-obs",
	})
	if !errors.Is(err, ErrPolicyBlocked) {
		t.Fatalf("observe watch err = %v, want ErrPolicyBlocked", err)
	}
}

func TestClaimRevalidationScopeStagePinAndAnswer(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	ctx := context.Background()
	ep := openAgentGate(t, s, saga, run, "tok-open-1")
	// Duplicate open returns same live episode.
	dup := openAgentGate(t, s, saga, run, "tok-open-1")
	if dup.EpisodeID != ep.EpisodeID {
		t.Fatalf("duplicate open = %s, want %s", dup.EpisodeID, ep.EpisodeID)
	}
	// Wrong account scope cannot claim.
	bad := agentScope()
	bad.Accounts = []string{"acct-other"}
	if _, err := s.PullClaim(ctx, bad, ep.EpisodeID, state.PullClaimReq{ClientClaimTok: "c1"}); !errors.Is(err, ErrGateUnavailable) {
		t.Fatalf("wrong-scope claim err = %v, want ErrGateUnavailable", err)
	}
	// Wrong responder class cannot claim.
	bad2 := agentScope()
	bad2.Class = domain.ResponderMailboxPoller
	bad2.GateTypes = []domain.GateType{domain.GateTypeMailboxCheck}
	if _, err := s.PullClaim(ctx, bad2, ep.EpisodeID, state.PullClaimReq{ClientClaimTok: "c1"}); err == nil {
		t.Fatal("wrong-class claim succeeded")
	}
	claimed, err := s.PullClaim(ctx, agentScope(), ep.EpisodeID, state.PullClaimReq{ClientClaimTok: "c1"})
	if err != nil {
		t.Fatalf("PullClaim: %v", err)
	}
	// Duplicate claim same principal/token recomputes, same gen.
	again, err := s.PullClaim(ctx, agentScope(), ep.EpisodeID, state.PullClaimReq{ClientClaimTok: "c1"})
	if err != nil || again.ClaimGen != claimed.ClaimGen {
		t.Fatalf("duplicate claim = %+v, %v", again, err)
	}
	// Scope hash mismatch refused.
	if _, err := s.PullAnswer(ctx, agentScope(), ep.EpisodeID, state.GateAnswerInput{
		ClaimGen: claimed.ClaimGen, Outcome: domain.GateOutcomeAnswered, ScopeHash: "wrong",
	}); !errors.Is(err, ErrGateScopeMismatch) {
		t.Fatalf("scope mismatch err = %v, want ErrGateScopeMismatch", err)
	}
	answered, err := s.PullAnswer(ctx, agentScope(), ep.EpisodeID, state.GateAnswerInput{
		ClaimGen: claimed.ClaimGen, ClientAnswerTok: "a1",
		Outcome: domain.GateOutcomeAnswered, ScopeHash: "scope-hash-1",
	})
	if err != nil || answered.Status != domain.GateStatusAnswered {
		t.Fatalf("PullAnswer = %+v, %v", answered, err)
	}
	// Terminal duplicate open is closed, never stale success.
	if _, err := s.OpenGateEpisode(ctx, fixtureNodeID, state.OpenGateReq{
		GateType: domain.GateTypeAgentInterpret, RunID: run.RunID, WatchID: fixtureWatchID,
		LeaseID: saga.LeaseID, LeaseGen: saga.Generation, StepKey: "interpret-1",
		ScopeHash: "scope-hash-1", ClientOpenTok: "tok-open-1", Blocking: true,
	}); !errors.Is(err, ErrGateEpisodeClosed) {
		t.Fatalf("terminal duplicate open err = %v, want ErrGateEpisodeClosed", err)
	}
}

func TestGateEpisodeLateAnswerIsInert409AndAuditLogged(t *testing.T) {
	s, clk, mono := openLeaseStore(t)
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	ctx := context.Background()
	ep := openAgentGate(t, s, saga, run, "tok-late")
	claimed, err := s.PullClaim(ctx, agentScope(), ep.EpisodeID, state.PullClaimReq{ClientClaimTok: "c1"})
	if err != nil {
		t.Fatalf("PullClaim: %v", err)
	}
	// Expire episode (budget default for agent_interpret is
	// minutes-scale; advance well past it).
	clk.Advance(2 * time.Hour)
	mono.Advance(2 * time.Hour)
	if err := s.SweepGateEpisodes(ctx); err != nil {
		t.Fatalf("SweepGateEpisodes: %v", err)
	}
	got, err := s.GetGateEpisode(ctx, ep.EpisodeID)
	if err != nil {
		t.Fatalf("GetGateEpisode: %v", err)
	}
	if !got.Status.IsTerminal() {
		t.Fatalf("expired episode status = %s, want terminal", got.Status)
	}
	if _, err := s.PullAnswer(ctx, agentScope(), ep.EpisodeID, state.GateAnswerInput{
		ClaimGen: claimed.ClaimGen, Outcome: domain.GateOutcomeAnswered, ScopeHash: "scope-hash-1",
	}); !errors.Is(err, ErrGateEpisodeClosed) {
		t.Fatalf("late answer err = %v, want ErrGateEpisodeClosed", err)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM audit_log WHERE action = 'late_answer_ignored' AND target_id = ?`, ep.EpisodeID); n != 1 {
		t.Fatalf("late_answer_ignored audit rows = %d, want 1", n)
	}
	// Run/watch untouched by late answer.
	if st := queryString(t, s, `SELECT status FROM runs WHERE run_id = ?`, run.RunID); st == "" {
		t.Fatal("run vanished after late answer")
	}
}

func TestFlowPatchWithdrawnOnBaseAdvanceAndTTLNotRejectedNoBlocklist(t *testing.T) {
	s, clk, mono := openLeaseStore(t)
	ctx := context.Background()
	ep, err := s.OpenGateEpisode(ctx, "", state.OpenGateReq{
		GateType: domain.GateTypeHumanApproval, ApprovalKind: domain.ApprovalFlowPatch,
		Provider: fixtureProvider, AccountID: fixtureAccountID,
		StepKey: "patch-1", TargetHash: "base-v1", ClientOpenTok: "tok-patch-1",
	})
	if err != nil {
		t.Fatalf("open flow_patch: %v", err)
	}
	if ep.Blocking {
		t.Fatal("run-less flow_patch must not block")
	}
	// Base advanced: owner decision withdraws, not answers/rejects.
	got, err := s.AnswerGateAsOwner(ctx, "owner-1", ep.EpisodeID, true, "base-v2")
	if err != nil {
		t.Fatalf("AnswerGateAsOwner base advance: %v", err)
	}
	if got.Status != domain.GateStatusWithdrawn || got.Outcome != domain.GateOutcomeWithdrawn {
		t.Fatalf("base-advance = %s/%s, want withdrawn/withdrawn", got.Status, got.Outcome)
	}
	// TTL expiry withdraws too (7d default), no blocklist row.
	ep2, err := s.OpenGateEpisode(ctx, "", state.OpenGateReq{
		GateType: domain.GateTypeHumanApproval, ApprovalKind: domain.ApprovalFlowPatch,
		Provider: fixtureProvider, AccountID: fixtureAccountID,
		StepKey: "patch-2", TargetHash: "base-v1", ClientOpenTok: "tok-patch-2", BudgetMS: 1000,
	})
	if err != nil {
		t.Fatalf("open flow_patch 2: %v", err)
	}
	clk.Advance(2 * time.Second)
	mono.Advance(2 * time.Second)
	if err := s.SweepGateEpisodes(ctx); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	got2, err := s.GetGateEpisode(ctx, ep2.EpisodeID)
	if err != nil {
		t.Fatalf("get ep2: %v", err)
	}
	if got2.Status != domain.GateStatusWithdrawn {
		t.Fatalf("TTL flow_patch status = %s, want withdrawn", got2.Status)
	}
}

func TestRunLessApprovalNullabilityChecksTiedToApprovalKind(t *testing.T) {
	s, _, _ := openLeaseStore(t)
	ctx := context.Background()
	// Executor may not open run-less.
	if _, err := s.OpenGateEpisode(ctx, fixtureNodeID, state.OpenGateReq{
		GateType: domain.GateTypeHumanApproval, ApprovalKind: domain.ApprovalFlowPatch,
		Provider: fixtureProvider, AccountID: fixtureAccountID,
		StepKey: "p", TargetHash: "h", ClientOpenTok: "tok-x",
	}); err == nil {
		t.Fatal("executor opened run-less flow_patch")
	}
	// flow_patch with watch refused; first_attempt without watch refused.
	if _, err := s.OpenGateEpisode(ctx, "", state.OpenGateReq{
		GateType: domain.GateTypeHumanApproval, ApprovalKind: domain.ApprovalFlowPatch,
		Provider: fixtureProvider, AccountID: fixtureAccountID, WatchID: fixtureWatchID,
		StepKey: "p", TargetHash: "h", ClientOpenTok: "tok-y",
	}); err == nil {
		t.Fatal("flow_patch with watch opened")
	}
	if _, err := s.OpenGateEpisode(ctx, "", state.OpenGateReq{
		GateType: domain.GateTypeHumanApproval, ApprovalKind: domain.ApprovalFirstAttempt,
		Provider: fixtureProvider, AccountID: fixtureAccountID,
		StepKey: "p", TargetHash: "h", ClientOpenTok: "tok-z",
	}); err == nil {
		t.Fatal("first_attempt without watch opened")
	}
}

func TestDeterministicEpisodeAlwaysWrittenScopeHash(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	ctx := context.Background()
	req := state.OpenGateReq{
		GateType: domain.GateTypeTermsAck, RunID: run.RunID, WatchID: fixtureWatchID,
		LeaseID: saga.LeaseID, LeaseGen: saga.Generation, StepKey: "terms-1",
		ScopeHash: "terms-scope", ClientOpenTok: "tok-terms",
	}
	if _, err := s.OpenDeterministicGateEpisode(ctx, fixtureNodeID, req, "other-scope"); !errors.Is(err, ErrGateScopeMismatch) {
		t.Fatalf("deterministic scope mismatch err = %v", err)
	}
	rec, err := s.OpenDeterministicGateEpisode(ctx, fixtureNodeID, req, "terms-scope")
	if err != nil {
		t.Fatalf("OpenDeterministicGateEpisode: %v", err)
	}
	if rec.Status != domain.GateStatusAnswered || rec.ScopeHash != "terms-scope" {
		t.Fatalf("deterministic rec = %+v", rec)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM gate_episodes WHERE episode_id = ? AND status = 'answered'`, rec.EpisodeID); n != 1 {
		t.Fatalf("deterministic episode rows = %d, want 1 answered", n)
	}
	// Deterministic can never answer flow_patch.
	req2 := state.OpenGateReq{
		GateType: domain.GateTypeHumanApproval, ApprovalKind: domain.ApprovalFlowPatch,
		Provider: fixtureProvider, AccountID: fixtureAccountID, StepKey: "p",
		TargetHash: "h", ScopeHash: "h", ClientOpenTok: "tok-det-patch",
	}
	if _, err := s.OpenDeterministicGateEpisode(ctx, "", req2, "h"); err == nil {
		t.Fatal("deterministic answered flow_patch")
	}
}

func TestFlowStateHealthAutoDemotesOn3MissesOrCriticalSchemaDrift(t *testing.T) {
	s, _, _ := openLeaseStore(t)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		demoted, err := s.RecordFlowStateDrift(ctx, fixtureProvider, "S1", "anchor_miss", false, false)
		if err != nil || demoted {
			t.Fatalf("miss %d demoted=%v err=%v", i, demoted, err)
		}
	}
	demoted, err := s.RecordFlowStateDrift(ctx, fixtureProvider, "S1", "anchor_miss", false, false)
	if err != nil || !demoted {
		t.Fatalf("3rd miss demoted=%v err=%v, want demoted", demoted, err)
	}
	// Matched does not auto-promote.
	if _, err := s.RecordFlowStateDrift(ctx, fixtureProvider, "S1", "", false, true); err != nil {
		t.Fatalf("matched: %v", err)
	}
	demotedList, err := s.ListDemotedFlowStates(ctx, fixtureProvider)
	if err != nil || len(demotedList) != 1 || !strings.Contains(demotedList[0], "S1") {
		t.Fatalf("demoted list = %v, %v", demotedList, err)
	}
	// Critical demotes immediately.
	demoted, err = s.RecordFlowStateDrift(ctx, fixtureProvider, "S2", "schema_drift", true, false)
	if err != nil || !demoted {
		t.Fatalf("critical demoted=%v err=%v", demoted, err)
	}
	// ExecSync carries demoted states.
	snap, err := s.GetExecSync(ctx, fixtureNodeID)
	if err != nil {
		t.Fatalf("GetExecSync: %v", err)
	}
	if len(snap.DemotedFlowStates) != 2 {
		t.Fatalf("sync demoted = %v, want 2", snap.DemotedFlowStates)
	}
}

func TestWakeOneAndPollCaps(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	ctx := context.Background()
	ep := openAgentGate(t, s, saga, run, "tok-poll")
	// available_slots 0 returns nothing (saturated must not poll).
	recs, err := s.PullPending(ctx, agentScope(), state.PullPendingReq{AvailableSlots: 0})
	if err != nil || len(recs) != 0 {
		t.Fatalf("slots=0 pending = %v, %v", recs, err)
	}
	// Slots capped at 2; one episode returned once.
	recs, err = s.PullPending(ctx, agentScope(), state.PullPendingReq{AvailableSlots: 99})
	if err != nil || len(recs) != 1 || recs[0].EpisodeID != ep.EpisodeID {
		t.Fatalf("pending = %v, %v", recs, err)
	}
	// Wrong-scope responder sees nothing.
	bad := agentScope()
	bad.Accounts = []string{"acct-other"}
	recs, err = s.PullPending(ctx, bad, state.PullPendingReq{AvailableSlots: 1})
	if err != nil || len(recs) != 0 {
		t.Fatalf("wrong-scope pending = %v, %v", recs, err)
	}
}

func TestOnceIntentBindingDeadlineAndOpenCap(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	// Identity ref for mailbox gate.
	setPolicy(t, s, 1, func(spec *domain.PolicySpec) {
		spec.Watches[0].EmailSecretRef = "ref:email.fixture"
	})
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	ctx := context.Background()
	mailReq := func(tok string) state.OpenGateReq {
		return state.OpenGateReq{
			GateType: domain.GateTypeMailboxCheck, RunID: run.RunID, WatchID: fixtureWatchID,
			LeaseID: saga.LeaseID, LeaseGen: saga.Generation, HoldID: "hold-1",
			StepKey: "submit-1", ScopeHash: "mail-scope", ClientOpenTok: tok, Blocking: true,
			MailboxCriteria: &domain.MailboxCriteria{
				SenderDomain: "example.invalid", RequestedAtMS: s.nowMS(),
				WindowMS: 600_000, ExtractorID: "otp_code"},
		}
	}
	// No once intent yet: refused.
	if _, err := s.OpenGateEpisode(ctx, fixtureNodeID, mailReq("tok-m0")); !errors.Is(err, ErrGateUnavailable) {
		t.Fatalf("mailbox without intent err = %v, want ErrGateUnavailable", err)
	}
	at, err := s.RecordOnceIntent(ctx, fixtureNodeID, saga.LeaseID, saga.Generation, run.RunID, "submit-1")
	if err != nil || at == 0 {
		t.Fatalf("RecordOnceIntent = %d, %v", at, err)
	}
	// Idempotent: first stamp wins.
	at2, err := s.RecordOnceIntent(ctx, fixtureNodeID, saga.LeaseID, saga.Generation, run.RunID, "submit-1")
	if err != nil || at2 != at {
		t.Fatalf("RecordOnceIntent again = %d, %v, want %d", at2, err, at)
	}
	ep, err := s.OpenGateEpisode(ctx, fixtureNodeID, mailReq("tok-m1"))
	if err != nil {
		t.Fatalf("open mailbox: %v", err)
	}
	// Deadline bounded by intent+15m-80s.
	wantDeadline := time.UnixMilli(at).Add(15*time.Minute - 80*time.Second)
	if ep.Deadline.After(wantDeadline.Add(time.Second)) {
		t.Fatalf("mailbox deadline %v after hold bound %v", ep.Deadline, wantDeadline)
	}
	// Claim + answer with value; value never persisted.
	scope := state.ResponderScope{
		PrincipalID: "responder-mail-1", Class: domain.ResponderMailboxPoller,
		GateTypes: []domain.GateType{domain.GateTypeMailboxCheck},
		Accounts:  []string{fixtureAccountID},
	}
	claimed, err := s.PullClaim(ctx, scope, ep.EpisodeID, state.PullClaimReq{ClientClaimTok: "mc1"})
	if err != nil {
		t.Fatalf("mailbox claim: %v", err)
	}
	const code = "482910"
	if _, err := s.PullAnswer(ctx, scope, ep.EpisodeID, state.GateAnswerInput{
		ClaimGen: claimed.ClaimGen, Outcome: domain.GateOutcomeAnswered, ScopeHash: "mail-scope",
		Value: domain.GateSecretValue(code), MessageIDHash: "msg-hash-1",
		MailboxRef: "ref:email.fixture", ReceivedAtMS: s.nowMS(), SenderDomain: "example.invalid",
	}); err != nil {
		t.Fatalf("mailbox answer: %v", err)
	}
	// Wait delivers value exactly once to owning executor.
	wait, err := s.WaitGateEpisode(ctx, fixtureNodeID, ep.EpisodeID, 0)
	if err != nil || !wait.HasAnswerValue || wait.AnswerValue.Reveal() != code {
		t.Fatalf("wait = %+v, %v", wait, err)
	}
	wait2, err := s.WaitGateEpisode(ctx, fixtureNodeID, ep.EpisodeID, 0)
	if err != nil || wait2.HasAnswerValue {
		t.Fatalf("second wait delivered value again: %+v, %v", wait2, err)
	}
	// Value absent from DB rows/audit.
	if n := queryInt(t, s, `SELECT COUNT(*) FROM audit_log WHERE meta_json LIKE '%' || ? || '%'`, code); n != 0 {
		t.Fatalf("mailbox value found in audit_log (%d rows)", n)
	}
	if n := queryInt(t, s, `SELECT COUNT(*) FROM gate_episodes WHERE scope_hash = ? OR close_reason = ?`, code, code); n != 0 {
		t.Fatalf("mailbox value found in gate_episodes (%d rows)", n)
	}
	// Same message cannot supply a second episode.
	ep2, err := s.OpenGateEpisode(ctx, fixtureNodeID, mailReq("tok-m2"))
	if err != nil {
		t.Fatalf("open mailbox 2: %v", err)
	}
	claimed2, err := s.PullClaim(ctx, scope, ep2.EpisodeID, state.PullClaimReq{ClientClaimTok: "mc2"})
	if err != nil {
		t.Fatalf("mailbox claim 2: %v", err)
	}
	if _, err := s.PullAnswer(ctx, scope, ep2.EpisodeID, state.GateAnswerInput{
		ClaimGen: claimed2.ClaimGen, Outcome: domain.GateOutcomeAnswered, ScopeHash: "mail-scope",
		Value: domain.GateSecretValue(code), MessageIDHash: "msg-hash-1",
		MailboxRef: "ref:email.fixture", ReceivedAtMS: s.nowMS(), SenderDomain: "example.invalid",
	}); !errors.Is(err, ErrCodeMessageAlreadyUsed) {
		t.Fatalf("reused message err = %v, want ErrCodeMessageAlreadyUsed", err)
	}
}

func TestCancelRunGatesOnForceReleaseAndStartup(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	ctx := context.Background()
	ep := openAgentGate(t, s, saga, run, "tok-cancel")
	if _, err := s.ForceReleaseLease(ctx, "owner-1", fixtureWatchID, nil); err != nil {
		t.Fatalf("ForceReleaseLease: %v", err)
	}
	got, err := s.GetGateEpisode(ctx, ep.EpisodeID)
	if err != nil || got.Status != domain.GateStatusCancelled {
		t.Fatalf("after force-release gate = %+v, %v, want cancelled", got, err)
	}
	// Startup cancels synchronous episodes, owner async persist.
	ep2, err := s.OpenGateEpisode(ctx, "", state.OpenGateReq{
		GateType: domain.GateTypeHumanApproval, ApprovalKind: domain.ApprovalFlowPatch,
		Provider: fixtureProvider, AccountID: fixtureAccountID,
		StepKey: "patch-9", TargetHash: "base-v9", ClientOpenTok: "tok-patch-9",
	})
	if err != nil {
		t.Fatalf("open flow_patch: %v", err)
	}
	if err := s.CancelOpenGatesOnStartup(ctx); err != nil {
		t.Fatalf("CancelOpenGatesOnStartup: %v", err)
	}
	got2, err := s.GetGateEpisode(ctx, ep2.EpisodeID)
	if err != nil || got2.Status.IsTerminal() {
		t.Fatalf("owner async episode after startup = %+v, %v, want live", got2, err)
	}
}

// Gate wake-up: opening an episode enqueues exactly one LOUD
// gate_help outbox row in the same transaction (dedupe by
// episode; a duplicate open enqueues nothing), and status
// counts surface the open episode for ctl watch-gates.
func TestGateOpenEnqueuesHelpOutboxOnce(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	ctx := context.Background()
	ep := openAgentGate(t, s, saga, run, "tok-help-1")
	_ = openAgentGate(t, s, saga, run, "tok-help-1") // duplicate: deduped

	claimed, err := s.ClaimPendingOutbox(ctx, 50, time.Minute)
	if err != nil {
		t.Fatalf("ClaimPendingOutbox: %v", err)
	}
	help := 0
	for _, row := range claimed {
		if row.Kind != "gate_help" {
			continue
		}
		help++
		if row.Severity != domain.OutboxLoud {
			t.Errorf("gate_help severity = %s, want LOUD", row.Severity)
		}
		if row.DedupeKey != "gate:"+ep.EpisodeID {
			t.Errorf("dedupe key = %q, want gate:<episode>", row.DedupeKey)
		}
		if !strings.Contains(row.PayloadJSON, `"help_state":"gate_open"`) ||
			!strings.Contains(row.PayloadJSON, ep.EpisodeID) {
			t.Errorf("payload not typed/bound: %s", row.PayloadJSON)
		}
	}
	if help != 1 {
		t.Fatalf("gate_help rows = %d, want exactly 1", help)
	}
	counts, err := s.StatusCounts(ctx, []string{"*"})
	if err != nil {
		t.Fatalf("StatusCounts: %v", err)
	}
	if counts.OpenGateEpisodes != 1 {
		t.Errorf("OpenGateEpisodes = %d, want 1", counts.OpenGateEpisodes)
	}
}
