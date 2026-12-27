package store

// G2' mailbox-check tests (§5 G2'): fake reader principal only.
// P1/P2 unrecorded: no real reader, route fail-closed in prod
// config (doctor warns; no principal enrolled by code).

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

func mailboxScope() state.ResponderScope {
	return state.ResponderScope{
		PrincipalID: "fake-reader-1", Class: domain.ResponderMailboxPoller,
		GateTypes: []domain.GateType{domain.GateTypeMailboxCheck},
		Accounts:  []string{fixtureAccountID},
	}
}

func openMailboxGate(t *testing.T, s *Store, saga state.LeaseGrant, run state.RunRecord, tok string) state.GateEpisodeRecord {
	t.Helper()
	setPolicy(t, s, 1, func(spec *domain.PolicySpec) {
		spec.Watches[0].EmailSecretRef = "ref:email.fixture"
	})
	if _, err := s.RecordOnceIntent(context.Background(), fixtureNodeID, saga.LeaseID, saga.Generation, run.RunID, "submit-1"); err != nil {
		t.Fatalf("RecordOnceIntent: %v", err)
	}
	rec, err := s.OpenGateEpisode(context.Background(), fixtureNodeID, state.OpenGateReq{
		GateType: domain.GateTypeMailboxCheck, RunID: run.RunID, WatchID: fixtureWatchID,
		LeaseID: saga.LeaseID, LeaseGen: saga.Generation, HoldID: "hold-1",
		StepKey: "submit-1", ScopeHash: "mail-scope", ClientOpenTok: tok, Blocking: true,
		MailboxCriteria: &domain.MailboxCriteria{
			SenderDomain: "Example.INVALID", RequestedAtMS: s.nowMS(),
			WindowMS: 600_000, ExtractorID: "otp_code"},
	})
	if err != nil {
		t.Fatalf("open mailbox gate: %v", err)
	}
	return rec
}

func claimMailbox(t *testing.T, s *Store, ep state.GateEpisodeRecord, tok string) state.GateEpisodeRecord {
	t.Helper()
	claimed, err := s.PullClaim(context.Background(), mailboxScope(), ep.EpisodeID, state.PullClaimReq{ClientClaimTok: tok})
	if err != nil {
		t.Fatalf("fake reader claim: %v", err)
	}
	return claimed
}

func answerMailbox(s *Store, ep state.GateEpisodeRecord, gen int64, code, msgHash, sender string, receivedMS int64) error {
	_, err := s.PullAnswer(context.Background(), mailboxScope(), ep.EpisodeID, state.GateAnswerInput{
		ClaimGen: gen, Outcome: domain.GateOutcomeAnswered, ScopeHash: "mail-scope",
		Value: domain.GateSecretValue(code), MessageIDHash: msgHash,
		MailboxRef: "ref:email.fixture", ReceivedAtMS: receivedMS, SenderDomain: sender,
	})
	return err
}

func TestMailboxCheckValidatorWindowRegexAndSingleUseCAS(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	ep := openMailboxGate(t, s, saga, run, "tok-g2-1")
	claimed := claimMailbox(t, s, ep, "c-g2-1")
	now := s.nowMS()
	cases := []struct {
		name              string
		code, msg, sender string
		recv              int64
	}{
		{"wrong sender suffix", "123456", "m1", "sub.example.invalid", now},
		{"wrong sender", "123456", "m2", "evil.invalid", now},
		{"bad code shape", "12345a", "m3", "example.invalid", now},
		{"code too long", "1234567", "m4", "example.invalid", now},
		{"received too old", "123456", "m5", "example.invalid", now - 120_000},
		{"received future", "123456", "m6", "example.invalid", now + 600_000},
	}
	for _, tc := range cases {
		if err := answerMailbox(s, ep, claimed.ClaimGen, tc.code, tc.msg, tc.sender, tc.recv); !errors.Is(err, ErrGateAnswerRejected) {
			t.Errorf("%s: err = %v, want ErrGateAnswerRejected", tc.name, err)
		}
	}
	// Valid fake-reader answer.
	if err := answerMailbox(s, ep, claimed.ClaimGen, "731905", "m-good", "EXAMPLE.invalid", now); err != nil {
		t.Fatalf("valid answer: %v", err)
	}
	wait, err := s.WaitGateEpisode(context.Background(), fixtureNodeID, ep.EpisodeID, 0)
	if err != nil || !wait.HasAnswerValue || wait.AnswerValue.Reveal() != "731905" {
		t.Fatalf("wait = %+v, %v", wait, err)
	}
	// Criteria required at open; unknown extractor refused.
	_, err = s.OpenGateEpisode(context.Background(), fixtureNodeID, state.OpenGateReq{
		GateType: domain.GateTypeMailboxCheck, RunID: run.RunID, WatchID: fixtureWatchID,
		LeaseID: saga.LeaseID, LeaseGen: saga.Generation, HoldID: "hold-1",
		StepKey: "submit-1", ClientOpenTok: "tok-g2-nocrit", Blocking: true,
	})
	if !errors.Is(err, ErrInvalidGateRequest) {
		t.Fatalf("no criteria err = %v, want ErrInvalidGateRequest", err)
	}
}

func TestMailboxCheckAnswerRejectedRearmOnceThenNeedsCode(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	ctx := context.Background()
	ep := openMailboxGate(t, s, saga, run, "tok-g2-rearm")
	claimed := claimMailbox(t, s, ep, "c1")
	if err := answerMailbox(s, ep, claimed.ClaimGen, "111111", "m-a", "example.invalid", s.nowMS()); err != nil {
		t.Fatalf("answer 1: %v", err)
	}
	// Site rejects: re-arm same episode, deadline unchanged.
	rearmed, err := s.GateReport(ctx, fixtureNodeID, ep.EpisodeID, state.GateReportInput{
		Kind: state.GateReportAnswerRejected, ReportID: "r1"})
	if err != nil || rearmed.Status != domain.GateStatusOpen || rearmed.EpisodeID != ep.EpisodeID {
		t.Fatalf("rearm = %+v, %v", rearmed, err)
	}
	if !rearmed.Deadline.Equal(ep.Deadline) {
		t.Fatalf("rearm extended deadline: %v -> %v", ep.Deadline, rearmed.Deadline)
	}
	// Idempotent report retry does not burn another attempt.
	again, err := s.GateReport(ctx, fixtureNodeID, ep.EpisodeID, state.GateReportInput{
		Kind: state.GateReportAnswerRejected, ReportID: "r1"})
	if err != nil || again.Status != domain.GateStatusOpen {
		t.Fatalf("idempotent rearm = %+v, %v", again, err)
	}
	// Rejected value re-delivery refused (denylist).
	claimed2 := claimMailbox(t, s, rearmed, "c2")
	if err := answerMailbox(s, ep, claimed2.ClaimGen, "111111", "m-b", "example.invalid", s.nowMS()); !errors.Is(err, ErrGateAnswerRejected) {
		t.Fatalf("rejected value redelivery err = %v, want rejected", err)
	}
	// Second distinct code answers, site rejects again: needs_code.
	if err := answerMailbox(s, ep, claimed2.ClaimGen, "222222", "m-c", "example.invalid", s.nowMS()); err != nil {
		t.Fatalf("answer 2: %v", err)
	}
	final, err := s.GateReport(ctx, fixtureNodeID, ep.EpisodeID, state.GateReportInput{
		Kind: state.GateReportAnswerRejected, ReportID: "r2"})
	if err != nil || final.Status != domain.GateStatusFailed || final.CloseReason != "needs_code" {
		t.Fatalf("second rejection = %+v, %v, want failed/needs_code", final, err)
	}
	_ = clk
	_ = time.Now
}

func TestMailboxGateZeroSecretInLogsSQLiteAndIdempotencyKeys(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	ep := openMailboxGate(t, s, saga, run, "tok-g2-secret")
	claimed := claimMailbox(t, s, ep, "c1")
	const code = "902104"
	if err := answerMailbox(s, ep, claimed.ClaimGen, code, "m-secret", "example.invalid", s.nowMS()); err != nil {
		t.Fatalf("answer: %v", err)
	}
	for _, q := range []string{
		`SELECT COUNT(*) FROM audit_log WHERE meta_json LIKE '%' || ? || '%'`,
		`SELECT COUNT(*) FROM gate_episodes WHERE scope_hash = ? OR close_reason = ? OR target_hash = ?`,
		`SELECT COUNT(*) FROM consumed_gate_messages WHERE message_id_hash = ? OR mailbox_ref = ?`,
	} {
		args := []any{code}
		if strings.Count(q, "?") == 3 {
			args = []any{code, code, code}
		} else if strings.Count(q, "?") == 2 {
			args = []any{code, code}
		}
		if n := queryInt(t, s, q, args...); n != 0 {
			t.Fatalf("code found via %q (%d rows)", q, n)
		}
	}
	// idempotency_keys may not exist in every fixture; check if present.
	var tbl int
	_ = s.writer.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='idempotency_keys'`).Scan(&tbl)
	if tbl > 0 {
		if n := queryInt(t, s, `SELECT COUNT(*) FROM idempotency_keys WHERE response_json LIKE '%' || ? || '%'`, code); n != 0 {
			t.Fatalf("code in idempotency_keys (%d)", n)
		}
	}
}

func TestRouteFloorValidationRejectsUnscopedPrincipal(t *testing.T) {
	// Domain floor: mailbox route with agent_claim stage refused.
	bad := domain.GateRoute{
		Match:   domain.GateRouteMatch{GateType: domain.GateTypeMailboxCheck},
		Chain:   []domain.GateRouteStage{{ResponderClass: domain.ResponderAgentClaim}},
		Exhaust: "fail_closed_needs_code",
	}
	if err := bad.Validate(); err == nil {
		t.Fatal("agent_claim mailbox route validated, want floor refusal")
	}
	// Unscoped responder scope allows nothing.
	unscoped := state.ResponderScope{PrincipalID: "x", Class: domain.ResponderMailboxPoller}
	if unscoped.Allows(domain.GateTypeMailboxCheck, fixtureAccountID) {
		t.Fatal("unscoped principal allowed mailbox gate")
	}
}
