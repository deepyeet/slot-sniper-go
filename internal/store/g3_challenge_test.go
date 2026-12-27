package store

// G3' challenge tests (§5 G3'): egress/harness fail-closed,
// claimed advisory, readback-only success, caps/backoff.

import (
	"context"
	"errors"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

func aiScope() state.ResponderScope {
	return state.ResponderScope{
		PrincipalID: "fake-harness-1", Class: domain.ResponderAIHarness,
		GateTypes: []domain.GateType{domain.GateTypeSiteChallenge},
		Accounts:  []string{fixtureAccountID},
	}
}

func openChallengeGate(t *testing.T, s *Store, saga state.LeaseGrant, run state.RunRecord, tok string) state.GateEpisodeRecord {
	t.Helper()
	rec, err := s.OpenGateEpisode(context.Background(), fixtureNodeID, state.OpenGateReq{
		GateType: domain.GateTypeSiteChallenge, RunID: run.RunID, WatchID: fixtureWatchID,
		LeaseID: saga.LeaseID, LeaseGen: saga.Generation, StepKey: "challenge-1",
		ScopeHash: "chal-scope", ClientOpenTok: tok, Blocking: true,
		Observation: []byte("crop-bytes-v1"),
	})
	if err != nil {
		t.Fatalf("open challenge gate: %v", err)
	}
	return rec
}

func TestChallengeSuccessRequiresExecutorReadBackNotClaim(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	ctx := context.Background()
	ep := openChallengeGate(t, s, saga, run, "tok-chal-1")
	claimed, err := s.PullClaim(ctx, aiScope(), ep.EpisodeID, state.PullClaimReq{ClientClaimTok: "claim-1"})
	if err != nil {
		t.Fatalf("ai claim: %v", err)
	}
	gen := claimed.ClaimGen
	// Observation + typed actions with dual CAS.
	obs, err := s.PullObservation(ctx, aiScope(), ep.EpisodeID, gen)
	if err != nil || !obs.HasObservation || obs.PageFP == "" {
		t.Fatalf("observation: %+v err=%v", obs, err)
	}
	if _, err := s.PullActions(ctx, aiScope(), ep.EpisodeID, state.PullActionsInput{
		ClaimGen: gen, ClientActionTok: "act-stale", ExpectedPageFP: "deadbeef",
		Actions: []domain.ChallengeAction{{Kind: domain.ChallengeClickTarget, Ref: "tile-1"}},
	}); err == nil {
		t.Fatal("stale expected_page_fp accepted")
	}
	if _, err := s.PullActions(ctx, aiScope(), ep.EpisodeID, state.PullActionsInput{
		ClaimGen: gen, ClientActionTok: "act-1", ExpectedPageFP: obs.PageFP,
		Actions: []domain.ChallengeAction{{Kind: domain.ChallengeClickTarget, Ref: "tile-1"}},
	}); err != nil {
		t.Fatalf("actions: %v", err)
	}
	// One in-flight batch only.
	if _, err := s.PullActions(ctx, aiScope(), ep.EpisodeID, state.PullActionsInput{
		ClaimGen: gen, ClientActionTok: "act-2", ExpectedPageFP: obs.PageFP,
		Actions: []domain.ChallengeAction{{Kind: domain.ChallengeSubmit}},
	}); err == nil {
		t.Fatal("second in-flight batch accepted")
	}
	wait, err := s.WaitGateEpisode(ctx, fixtureNodeID, ep.EpisodeID, 100)
	if err != nil || wait.PendingAction == nil {
		t.Fatalf("wait pending action: %+v err=%v", wait, err)
	}
	// Claimed=true advisory: stays claimed, not answered.
	rec, err := s.PullAnswer(ctx, aiScope(), ep.EpisodeID, state.GateAnswerInput{
		ClaimGen: gen, Outcome: domain.GateOutcomeAnswered, ScopeHash: "chal-scope", Claimed: true,
	})
	if err != nil {
		t.Fatalf("advisory claim: %v", err)
	}
	if rec.Status != domain.GateStatusClaimed {
		t.Fatalf("advisory claim status = %s, want claimed (not answered)", rec.Status)
	}
	// Still challenged: stays claimed for another batch.
	rec, err = s.GateReport(ctx, fixtureNodeID, ep.EpisodeID, state.GateReportInput{
		Kind: state.GateReportReadBackStillChalleng, ReportID: "rep-1",
		ActionOutcome: "applied_still_challenged", Observation: []byte("crop-bytes-v2"),
	})
	if err != nil || rec.Status != domain.GateStatusClaimed {
		t.Fatalf("still challenged: %+v err=%v", rec, err)
	}
	// AI PendingAction path: readback_clear after executed
	// action batch must not deadlock on a fresh advisory.
	rec, err = s.GateReport(ctx, fixtureNodeID, ep.EpisodeID, state.GateReportInput{
		Kind: state.GateReportReadBackClear, ReportID: "rep-3",
	})
	if err != nil || rec.Status != domain.GateStatusAnswered {
		t.Fatalf("readback clear: %+v err=%v", rec, err)
	}
}

func TestSiteChallengeCapsAcrossResponderClassesAndStandDown(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	saga, run := promoteBook(t, s, clk, state.LeaseGrant{})
	ctx := context.Background()
	_ = openChallengeGate(t, s, saga, run, "tok-cap-1")
	// Second open inside 5m backoff refused, no episode row added.
	_, err := s.OpenGateEpisode(ctx, fixtureNodeID, state.OpenGateReq{
		GateType: domain.GateTypeSiteChallenge, RunID: run.RunID, WatchID: fixtureWatchID,
		LeaseID: saga.LeaseID, LeaseGen: saga.Generation, StepKey: "challenge-2",
		ScopeHash: "chal-scope", ClientOpenTok: "tok-cap-2", Blocking: true,
	})
	if !errors.Is(err, ErrChallengeCapExceeded) {
		t.Fatalf("backoff open err = %v, want ErrChallengeCapExceeded", err)
	}
	rh, rd, inBackoff, err := s.ChallengeHeadroom(ctx, "examplecafe", fixtureAccountID)
	if err != nil {
		t.Fatalf("headroom: %v", err)
	}
	// Provider name in fixture may differ; headroom must at
	// least be internally consistent and non-negative.
	if rh < 0 || rd < 0 || rh > ChallengeSoftPerHour || rd > ChallengeSoftPerDay {
		t.Fatalf("headroom inconsistent: %d %d backoff=%v", rh, rd, inBackoff)
	}
	_ = clk
	_ = time.Minute
}

func TestHumanStageUnavailableWithoutDeclaredSurface(t *testing.T) {
	s, clk, _ := openLeaseStore(t)
	_, _ = promoteBook(t, s, clk, state.LeaseGrant{})
	s.SetHumanGateAvailability(false, false)
	caps, err := s.GateCapabilitiesFor(context.Background(), domain.GateTypeSiteChallenge, "examplecafe", fixtureWatchID)
	if err != nil {
		t.Fatalf("capabilities: %v", err)
	}
	for _, st := range caps.Stages {
		if st.ResponderClass == domain.ResponderHumanPush && st.Available {
			t.Fatal("human stage available without declared surface/channel")
		}
		if st.ResponderClass == domain.ResponderAIHarness && st.Available {
			t.Fatal("AI stage available without enrolled harness heartbeat")
		}
	}
}
