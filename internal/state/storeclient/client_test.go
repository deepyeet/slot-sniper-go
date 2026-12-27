package storeclient

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
	"slot-sniper/internal/store"
)

type fakeSync struct{}

func (fakeSync) IsSynchronized() (bool, error) { return true, nil }

// TestStoreClientEndToEnd drives the full executor flow through
// state.Client only: sync, ack, claim, observe, promote, budget,
// approval suspend/resume, complete.
func TestStoreClientEndToEnd(t *testing.T) {
	ctx := context.Background()
	clk := domain.NewFakeClock(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "data", "store.db"),
		clk, domain.NewFakeMonotonicClock(0), fakeSync{},
		domain.RetentionConfig{}, store.TTLConfig{}, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	floor := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	spec := domain.PolicySpec{
		DefaultMode: domain.PolicyModeAsk,
		Terms: map[string]domain.TermsRecord{
			"weversejp": {Posture: domain.TermsClear, ReviewedAt: clk.Now()},
		},
		Budgets: map[string]domain.BudgetPolicy{
			"default": {WindowKind: domain.WindowKindUTCDay, CapMicros: 100000, DefaultReserveMicros: 1000},
		},
		Executors: map[string]domain.ExecutorPolicy{
			"node-1": {
				PrincipalID: "exec-1", NodeID: "node-1",
				Accounts: []string{"acct-1"}, Providers: []string{"weversejp"},
				EnableTakeover: true, PartitionQuotaCap: 1,
			},
		},
		Watches: []domain.WatchSpec{{
			WatchID: "watch-1", Provider: "weversejp", AccountID: "acct-1",
			TargetKey: "event-1", Enabled: true, Mode: domain.PolicyModeAsk,
			FloorAt: floor, RequiresTakeover: true,
		}},
	}
	if err := st.BootstrapPolicyIfEmpty(ctx, &spec); err != nil {
		t.Fatalf("BootstrapPolicyIfEmpty: %v", err)
	}

	var client state.Client = New(st, "node-1", 30*time.Second, 60*time.Second)
	snap, err := client.Sync(ctx)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if snap.SelfNodeID != "node-1" || len(snap.Watches) != 1 {
		t.Fatalf("snapshot = %+v, want self node-1 with 1 watch", snap)
	}
	if err := client.AckPolicy(ctx, snap.ActivePolicyVersion, snap.ActivePolicyHash); err != nil {
		t.Fatalf("AckPolicy: %v", err)
	}
	grant, err := client.ClaimPollLease(ctx, "watch-1")
	if err != nil {
		t.Fatalf("ClaimPollLease: %v", err)
	}
	ack, err := client.ReportObservation(ctx, grant.LeaseID, grant.Generation, state.ObservationInput{
		WatchID: "watch-1", Verdict: domain.ObserveOpenReservable, Gate: domain.GateNone,
		Slots: []domain.Slot{{
			SlotID: "slot-1", EventKey: "event-1", StartsAt: floor.Add(24 * time.Hour),
			Capacity: 1, Reservable: true, RawHash: "raw-1",
		}},
		RawHash: "raw-obs",
	})
	if err != nil {
		t.Fatalf("ReportObservation: %v", err)
	}
	saga, run, err := client.PromoteToSaga(ctx, state.PromoteToSagaReq{
		WatchID: "watch-1", LeaseID: grant.LeaseID, LeaseGen: grant.Generation,
		RunKind: domain.RunKindBook, ObsID: ack.ObsID, TargetSlotID: "slot-1",
	})
	if err != nil {
		t.Fatalf("PromoteToSaga: %v", err)
	}
	res, err := client.ReserveBudget(ctx, saga.LeaseID, saga.Generation, run.RunID)
	if err != nil {
		t.Fatalf("ReserveBudget: %v", err)
	}
	if err := client.ReconcileBudget(ctx, saga.LeaseID, saga.Generation, res.EntryID,
		state.AgentUsageInput{CostMicros: 500}); err != nil {
		t.Fatalf("ReconcileBudget: %v", err)
	}
	approval, err := client.RequestApproval(ctx, saga.LeaseID, saga.Generation,
		state.ApprovalRequestInput{RunID: run.RunID, Kind: domain.ApprovalAskBook})
	if err != nil {
		t.Fatalf("RequestApproval: %v", err)
	}
	polled, err := client.PollApproval(ctx, approval.ApprovalID)
	if err != nil {
		t.Fatalf("PollApproval: %v", err)
	}
	if polled.Status != domain.ApprovalPending {
		t.Fatalf("polled approval = %s, want pending", polled.Status)
	}
	if _, _, err := st.DecideApproval(ctx, "owner-1", approval.ApprovalID, true, "", nil); err != nil {
		t.Fatalf("DecideApproval: %v", err)
	}
	resumed, err := client.ClaimResumeLease(ctx, "watch-1", run.RunID)
	if err != nil {
		t.Fatalf("ClaimResumeLease: %v", err)
	}
	renewed, err := client.RenewLease(ctx, resumed.LeaseID, resumed.Generation)
	if err != nil {
		t.Fatalf("RenewLease: %v", err)
	}
	if renewed.LeaseTTL <= 0 || renewed.LeaseTTL > 60*time.Second {
		t.Errorf("renewed LeaseTTL = %s, want within saga TTL 60s", renewed.LeaseTTL)
	}
	if err := client.CompleteRun(ctx, resumed.LeaseID, resumed.Generation, run.RunID,
		domain.StatusFailed, nil, domain.FailureSlotUnavailable); err != nil {
		t.Fatalf("CompleteRun: %v", err)
	}
	// Cache lookup on a fresh poll lease: miss, not error.
	grant2, err := client.ClaimPollLease(ctx, "watch-1")
	if err != nil {
		t.Fatalf("ClaimPollLease 2: %v", err)
	}
	if _, found, err := client.LookupBoundCache(ctx, grant2.LeaseID, grant2.Generation,
		"watch-1", "weversejp", "acct-1", "act", "p", "t"); err != nil || found {
		t.Errorf("LookupBoundCache = found %v err %v, want miss", found, err)
	}
	if err := client.ReleasePollLease(ctx, grant2.LeaseID, grant2.Generation); err != nil {
		t.Fatalf("ReleasePollLease: %v", err)
	}
}
