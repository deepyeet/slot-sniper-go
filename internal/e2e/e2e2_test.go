package e2e_test

// T5.4 scenarios 7-11 (PLAN.md Rev 7 lines 2315-2319).

import (
	"context"
	"errors"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/engine"
	"slot-sniper/internal/provider"
	"slot-sniper/internal/rpc"
	"slot-sniper/internal/state"
	"slot-sniper/internal/testutil/fakesite"
	"slot-sniper/internal/testutil/faketsnet"
	"slot-sniper/internal/transport"
)

// Scenario 7: ambiguous timeout on the once POST -> VERIFY grace
// window (with lagging read model) discovers the server booking
// -> booked cleanly, no duplicate POST.
func TestE2E07AmbiguousTimeoutVerifyGrace(t *testing.T) {
	f := newFixture(t, options{engineOpts: []engine.Option{
		engine.WithStepTimeouts(5*time.Second, 200*time.Millisecond, time.Second),
	}})
	f.site.SetFault(fakesite.FaultAmbiguousTimeout)
	f.site.SetAmbiguousStall(1500 * time.Millisecond)
	f.site.SetReadModelLag(2)
	e1 := f.exec("exec-node")
	f.mustStep(e1)

	if n := f.reservePOSTs(); n != 1 {
		t.Fatalf("reserve POSTs = %d, want exactly 1 (no blind retry)", n)
	}
	if held := f.site.HeldReservations(); len(held) != 1 || held[0].SlotID != slotTarget.SlotID {
		t.Fatalf("held = %+v, want committed target booking", held)
	}
	if w := f.watch(); w.LifecycleState != domain.LifecycleBooked {
		t.Fatalf("lifecycle = %s, want booked via VERIFY grace", w.LifecycleState)
	}
	runID := f.bookedRunID()
	if run := f.run(runID); run.Status != domain.StatusBooked {
		t.Fatalf("run status = %s, want booked", run.Status)
	}
}

// Scenario 8: partial-effects mutation + error ->
// replay_forbidden=1, LOUD drift alert in outbox, automated
// resume refused.
func TestE2E08PartialEffectsBlocked(t *testing.T) {
	f := newFixture(t, options{})
	f.site.SetFault(fakesite.FaultPartialEffectErr)
	e1 := f.exec("exec-node")
	f.mustStep(e1)

	if n := f.reservePOSTs(); n != 1 {
		t.Fatalf("reserve POSTs = %d, want 1", n)
	}
	f.flushOutbox()
	var loud []state.OutboxRecord
	for _, m := range f.sink.all() {
		if m.Severity == domain.OutboxLoud {
			loud = append(loud, m)
		}
	}
	if len(loud) == 0 {
		t.Fatalf("no LOUD outbox alert; delivered=%v", kindsOf(f.sink.all()))
	}
	runID := f.sink.payloadField("partial_effects", "run_id")
	if runID == "" {
		t.Fatalf("no partial_effects outbox row; delivered=%v", kindsOf(f.sink.all()))
	}
	run := f.run(runID)
	if run.Status != domain.StatusPartialEffectsBlocked {
		t.Fatalf("run status = %s, want partial_effects_blocked", run.Status)
	}
	if !run.ReplayForbidden {
		t.Fatal("replay_forbidden = false, want true")
	}

	// Automated resume refused: neither resume polling nor a
	// fresh poll may dispatch another POST.
	f.site.SetFault(fakesite.FaultNone)
	if err := e1.node.PollResumableOnce(context.Background()); err != nil {
		t.Fatalf("PollResumableOnce: %v", err)
	}
	f.advance(2 * time.Minute)
	f.mustStep(e1)
	if n := f.reservePOSTs(); n != 1 {
		t.Fatalf("reserve POSTs after automated resume attempts = %d, want still 1", n)
	}
	if run := f.run(runID); run.Status != domain.StatusPartialEffectsBlocked || !run.ReplayForbidden {
		t.Fatalf("run after resume attempts = %+v, want still partial_effects_blocked/replay_forbidden", run)
	}
	// Direct resume-lease claim is refused too.
	if _, err := e1.rpc.ClaimResume(context.Background(), "watch-1", runID, "e2e8-resume-1"); err == nil {
		t.Fatal("ClaimResume succeeded for partial_effects_blocked run; want refusal")
	}
}

// Scenario 9: destructive change.
// (a) happy: changer/prepare -> permit/consume -> single-request
// PermitBinding DELETE -> book+verify releases changer.
// (b) delete succeeds + book fails -> change_slot_lost_needs_human,
// changer HELD until owner force-release.
// (c) delete fails after permit consumed -> burned permit routes
// to needs_human, no auto-reissue.
func TestE2E09DestructiveChange(t *testing.T) {
	changePolicy := func(p *domain.PolicySpec) {
		p.GlobalAllowChangeRisk = true
		p.Watches[0].AllowChangeRisk = true
	}
	slots := []domain.Slot{slotTarget, slotHeld}

	t.Run("a_happy_delete_book_verify_releases_changer", func(t *testing.T) {
		f := newFixture(t, options{mutatePolicy: changePolicy, slots: slots})
		f.humanReserve(slotHeld.SlotID)
		e1 := f.exec("exec-node")
		f.mustStep(e1)

		held := f.site.HeldReservations()
		if len(held) != 1 || held[0].SlotID != slotTarget.SlotID {
			t.Fatalf("held = %+v, want only target after change", held)
		}
		if n := f.deleteCount(); n != 1 {
			t.Fatalf("DELETEs = %d, want exactly 1 (single-use permit binding)", n)
		}
		if w := f.watch(); w.LifecycleState != domain.LifecycleBooked {
			t.Fatalf("lifecycle = %s, want booked", w.LifecycleState)
		}
		runID := f.bookedRunID()
		if run := f.run(runID); run.RunKind != domain.RunKindChange || run.Status != domain.StatusBooked {
			t.Fatalf("run = %+v, want booked change", run)
		}
		// Changer released: no stale-changer alert even when any
		// held lease would count as stale.
		alerted, err := f.store.AlertStaleChangerLeases(context.Background(), time.Nanosecond)
		if err != nil || alerted != 0 {
			t.Fatalf("stale changer alerts = %d, %v; want 0 (changer released)", alerted, err)
		}
	})

	t.Run("b_delete_ok_book_fails_slot_lost_changer_held", func(t *testing.T) {
		f := newFixture(t, options{mutatePolicy: changePolicy, slots: slots})
		f.humanReserve(slotHeld.SlotID)
		// Reserve POST loses the optimistic-lock race; DELETE is
		// unaffected by this fault.
		f.site.SetFault(fakesite.FaultOptimisticRace)
		e1 := f.exec("exec-node")
		f.mustStep(e1)

		if n := f.deleteCount(); n != 1 {
			t.Fatalf("DELETEs = %d, want 1", n)
		}
		if held := f.site.HeldReservations(); len(held) != 0 {
			t.Fatalf("held = %+v, want none (held deleted, target not booked)", held)
		}
		f.flushOutbox()
		runID := ""
		for _, kind := range []string{"change_slot_lost", "drift", "partial_effects"} {
			if id := f.sink.payloadField(kind, "run_id"); id != "" {
				runID = id
				break
			}
		}
		if runID == "" {
			// Fall back to the sync snapshot's resumable/orphan view.
			snap, err := e1.rpc.ExecSync(context.Background())
			if err != nil {
				t.Fatalf("ExecSync: %v", err)
			}
			for _, r := range append(snap.ResumableRuns, snap.UnresolvedOrphans...) {
				runID = r.RunID
			}
		}
		if runID == "" {
			t.Fatalf("cannot discover change run id; delivered=%v", kindsOf(f.sink.all()))
		}
		if run := f.run(runID); run.Status != domain.StatusChangeSlotLostNeedsHuman {
			t.Fatalf("run status = %s, want change_slot_lost_needs_human", run.Status)
		}
		// Changer lease HELD: stale-changer alert fires...
		alerted, err := f.store.AlertStaleChangerLeases(context.Background(), time.Nanosecond)
		if err != nil || alerted != 1 {
			t.Fatalf("stale changer alerts = %d, %v; want 1 (changer held)", alerted, err)
		}
		// ...until owner force-release.
		if err := f.owner.ForceReleaseChanger(context.Background(), "weversejp", "acct-1", "e2e9b-force-1"); err != nil {
			t.Fatalf("ForceReleaseChanger: %v", err)
		}
		f.advance(24 * time.Hour) // new dedupe day
		alerted, err = f.store.AlertStaleChangerLeases(context.Background(), time.Nanosecond)
		if err != nil || alerted != 0 {
			t.Fatalf("stale changer alerts after force-release = %d, %v; want 0", alerted, err)
		}
	})

	t.Run("c_delete_fails_burned_permit_needs_human", func(t *testing.T) {
		var siteRef *fakesite.Server
		f := newFixture(t, options{
			mutatePolicy: changePolicy, slots: slots,
			wrapProvider: func(nodeID string, p provider.Provider) provider.Provider {
				return &deleteExternallyFirst{providerWrapper: providerWrapper{p}, site: siteRef}
			},
		})
		siteRef = f.site
		f.humanReserve(slotHeld.SlotID)
		e1 := f.exec("exec-node")
		f.mustStep(e1)

		// External DELETE + provider's permitted DELETE (404).
		if n := f.deleteCount(); n != 2 {
			t.Fatalf("DELETEs = %d, want 2 (external + permitted attempt)", n)
		}
		if n := f.reservePOSTs(); n != 1 {
			t.Fatalf("reserve POSTs = %d, want 1 (seed only; no book after burned permit)", n)
		}
		f.flushOutbox()
		runID := f.sink.payloadField("pause", "run_id")
		if runID == "" {
			snap, err := e1.rpc.ExecSync(context.Background())
			if err != nil {
				t.Fatalf("ExecSync: %v", err)
			}
			for _, r := range snap.ResumableRuns {
				runID = r.RunID
			}
		}
		if runID == "" {
			t.Fatalf("cannot discover change run id; delivered=%v", kindsOf(f.sink.all()))
		}
		if run := f.run(runID); run.Status != domain.StatusNeedsHuman {
			t.Fatalf("run status = %s, want needs_human (burned permit, B15)", run.Status)
		}
		// No auto-reissue: further polls dispatch no DELETE/POST.
		f.advance(2 * time.Minute)
		f.mustStep(e1)
		if err := e1.node.PollResumableOnce(context.Background()); err != nil {
			t.Fatalf("PollResumableOnce: %v", err)
		}
		if n := f.deleteCount(); n != 2 {
			t.Fatalf("DELETEs after re-poll = %d, want still 2 (no permit reissue)", n)
		}
		if n := f.reservePOSTs(); n != 1 {
			t.Fatalf("reserve POSTs after re-poll = %d, want still 1", n)
		}
	})
}

// Scenario 10: policy tightening re-gates an active run within
// one heartbeat; floor lowering stays pending_ack_all until both
// executors ack (revoking exec-2 unblocks ack-all).
func TestE2E10PolicyTighteningAndFloorLowering(t *testing.T) {
	t.Run("tightening_force_stops_active_run", func(t *testing.T) {
		block := &blockPrepare{entered: make(chan struct{})}
		// Saga TTL 9s -> renew heartbeat every 3s real time.
		f := newFixture(t, options{pollTTL: 9, sagaTTL: 9,
			wrapProvider: func(nodeID string, p provider.Provider) provider.Provider {
				block.Provider = p
				return block
			}})
		e1 := f.exec("exec-node")
		stepErr := make(chan error, 1)
		go func() { stepErr <- f.step(e1) }()
		<-block.entered // saga active, prepare in flight

		// Owner tightens: AUTO -> NOTIFY.
		tightened := defaultPolicy()
		tightened.Watches[0].Mode = domain.PolicyModeNotify
		domain.ApplyPolicyDefaults(&tightened)
		resp, err := f.owner.ApplyPolicy(context.Background(), tightened, "e2e10-tighten-1")
		if err != nil {
			t.Fatalf("ApplyPolicy tightening: %v", err)
		}
		if resp.Status == "pending_ack_all" {
			t.Fatalf("tightening went pending_ack_all; tightening must activate immediately")
		}
		select {
		case err := <-stepErr:
			t.Logf("active run stopped after tightening heartbeat: err=%v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("active run not re-gated within one heartbeat (10s bound)")
		}
		if n := f.reservePOSTs(); n != 0 {
			t.Fatalf("reserve POSTs = %d, want 0 after tightening", n)
		}
		if w := f.watch(); w.LifecycleState == domain.LifecycleBooked {
			t.Fatal("watch booked despite tightening")
		}
	})

	t.Run("floor_lowering_pending_ack_all_until_revoke", func(t *testing.T) {
		f := newFixture(t, options{slots: []domain.Slot{}}) // sold out: polls only
		e1 := f.exec("exec-node")
		_ = f.exec("exec-node-2")
		f.mustStep(e1) // exec-1 acks active v1

		lowered := f.watch().Spec
		lowered.FloorAt = floorAt.Add(-48 * time.Hour)
		resp, err := f.owner.UpsertWatch(context.Background(), lowered, "e2e10-lower-1")
		if err != nil {
			t.Fatalf("UpsertWatch floor lowering: %v", err)
		}
		if resp.Status != "pending_ack_all" {
			t.Fatalf("floor lowering status = %q, want pending_ack_all", resp.Status)
		}
		if got := f.watch().Spec.FloorAt; !got.Equal(floorAt) {
			t.Fatalf("active floor = %v, want unchanged %v while pending", got, floorAt)
		}
		// Exec-1 syncs and acks the pending policy; exec-2 has
		// not acked, so it must stay pending.
		f.advance(11 * time.Second)
		f.mustStep(e1)
		snap, err := e1.rpc.ExecSync(context.Background())
		if err != nil {
			t.Fatalf("exec-1 ExecSync: %v", err)
		}
		if snap.PendingPolicyVersion == 0 {
			t.Fatal("pending policy vanished after only exec-1 ack; want still pending_ack_all")
		}
		if got := f.watch().Spec.FloorAt; !got.Equal(floorAt) {
			t.Fatalf("active floor = %v after one ack, want unchanged %v", got, floorAt)
		}
		// Revoking exec-2 unblocks ack-all: pending auto-promotes.
		if _, err := f.owner.RevokeExecutor(context.Background(), "exec-node-2", "e2e10-revoke-1"); err != nil {
			t.Fatalf("RevokeExecutor: %v", err)
		}
		if got := f.watch().Spec.FloorAt; !got.Equal(lowered.FloorAt) {
			t.Fatalf("active floor = %v after revoke, want lowered %v (auto-promoted)", got, lowered.FloorAt)
		}
		snap, err = e1.rpc.ExecSync(context.Background())
		if err != nil {
			t.Fatalf("exec-1 ExecSync after revoke: %v", err)
		}
		if snap.PendingPolicyVersion != 0 {
			t.Fatalf("pending version = %d after revoke, want 0 (promoted)", snap.PendingPolicyVersion)
		}
	})
}

// Scenario 11: (a) coordinator forward wall-clock jump (+40m)
// does not cause premature lease takeover; (b) orphaned
// in-flight once step blocks a new mutating saga until a
// verify-only run resolves it; (c) impostor coordinator missing
// tag:r-ss-coord is refused.
func TestE2E11ClockJumpOrphanBlockImpostor(t *testing.T) {
	t.Run("a_forward_clock_jump_no_premature_takeover", func(t *testing.T) {
		block := &blockObserve{entered: make(chan struct{}), release: make(chan struct{})}
		f := newFixture(t, options{wrapProvider: func(nodeID string, p provider.Provider) provider.Provider {
			if nodeID == "exec-node" {
				block.Provider = p
				return block
			}
			return p
		}})
		e1 := f.exec("exec-node")
		e2 := f.exec("exec-node-2")
		stepErr := make(chan error, 1)
		go func() { stepErr <- f.step(e1) }()
		<-block.entered

		// Wall clock jumps +40m; monotonic time does not move.
		f.clock.Advance(40 * time.Minute)
		f.tickWatchdog() // sweep must not orphan/take over
		if err := f.step(e2); err == nil {
			t.Fatal("exec-2 claimed lease after wall jump; dual-clock expiry must refuse")
		}
		if n := f.reservePOSTs(); n != 0 {
			t.Fatalf("reserve POSTs = %d, want 0 (no premature takeover)", n)
		}
		// Exec-1's lease is still valid coordinator-side: its
		// observation report lands once observe returns. (Wall
		// expiry alone must not fence it; restore wall first so
		// downstream timestamps stay sane.)
		f.clock.Advance(-40 * time.Minute)
		close(block.release)
		if err := <-stepErr; err != nil {
			t.Fatalf("exec-1 StepOnce after clock jump: %v", err)
		}
		if n := f.reservePOSTs(); n != 1 {
			t.Fatalf("reserve POSTs = %d, want 1 (original holder books)", n)
		}
	})

	t.Run("b_orphan_blocks_mutating_saga_until_verify_only", func(t *testing.T) {
		crash := &crashAfterBook{crashed: make(chan struct{})}
		f := newFixture(t, options{wrapProvider: func(nodeID string, p provider.Provider) provider.Provider {
			if nodeID == "exec-node" {
				crash.Provider = p
				return crash
			}
			return p
		}})
		e1 := f.exec("exec-node")
		e2 := f.exec("exec-node-2")
		done := make(chan struct{})
		go func() { defer close(done); _ = f.step(e1) }()
		<-crash.crashed
		<-done
		f.advance(61 * time.Second)
		f.tickWatchdog()

		// Exec-2 attempts a fresh mutating book saga directly:
		// claim + observation + promote must be refused by the
		// orphan guard.
		ctx := context.Background()
		snap, err := e2.rpc.ExecSync(ctx)
		if err != nil {
			t.Fatalf("exec-2 ExecSync: %v", err)
		}
		if len(snap.UnresolvedOrphans) != 1 {
			t.Fatalf("unresolved orphans = %+v, want 1", snap.UnresolvedOrphans)
		}
		if err := e2.rpc.AckPolicy(ctx, snap.ActivePolicyVersion, snap.ActivePolicyHash, "e2e11-ack-1"); err != nil {
			t.Fatalf("exec-2 AckPolicy: %v", err)
		}
		claim, err := e2.rpc.ClaimPoll(ctx, "watch-1", "e2e11-claim-1")
		if err != nil {
			t.Fatalf("exec-2 ClaimPoll: %v", err)
		}
		ack, err := e2.rpc.ReportObservation(ctx, claim.Grant.LeaseID, claim.Grant.Generation, state.ObservationInput{
			WatchID: "watch-1", Verdict: domain.ObserveOpenReservable, Gate: domain.GateNone,
			Slots: []domain.Slot{slotTarget}, RawHash: "e2e11-raw",
		}, "e2e11-obs-1")
		if err != nil {
			t.Fatalf("exec-2 ReportObservation: %v", err)
		}
		if _, err := e2.rpc.PromoteSaga(ctx, state.PromoteToSagaReq{
			WatchID: "watch-1", LeaseID: claim.Grant.LeaseID, LeaseGen: claim.Grant.Generation,
			RunKind: domain.RunKindBook, ObsID: ack.ObsID, TargetSlotID: slotTarget.SlotID,
		}, "e2e11-promote-book-1"); err == nil {
			t.Fatal("mutating book promote succeeded despite unresolved orphan; want orphan guard refusal")
		}
		if err := e2.rpc.ReleaseLease(ctx, claim.Grant.LeaseID, claim.Grant.Generation, "e2e11-release-1"); err != nil {
			t.Fatalf("exec-2 ReleaseLease: %v", err)
		}
		// The production path resolves it verify-only, no POST.
		f.mustStep(e2)
		if n := f.reservePOSTs(); n != 1 {
			t.Fatalf("reserve POSTs = %d, want still 1", n)
		}
		if w := f.watch(); w.LifecycleState != domain.LifecycleBooked {
			t.Fatalf("lifecycle = %s, want booked via verify-only", w.LifecycleState)
		}
	})

	t.Run("c_impostor_coordinator_refused", func(t *testing.T) {
		network := faketsnet.NewNetwork()
		defer func() { _ = network.Close() }()
		// Impostor: right hostname, no tag:r-ss-coord.
		impostor := network.NewServer(transport.PeerIdentity{
			NodeID: "impostor-node", NodeName: "ss-coord", Tags: []string{transport.TagExec},
		})
		listener, err := impostor.Listen(context.Background(), "ss-coord:443")
		if err != nil {
			t.Fatalf("impostor Listen: %v", err)
		}
		served := make(chan struct{}, 1)
		go func() {
			conn, err := listener.Accept()
			if err == nil {
				served <- struct{}{}
				_ = conn.Close()
			}
		}()
		client := network.NewClient(transport.PeerIdentity{NodeID: "exec-node", Tags: []string{transport.TagExec}})
		_, err = client.DialContext(context.Background(), "tcp", "ss-coord:443")
		if !errors.Is(err, transport.ErrImpostorCoordinator) {
			t.Fatalf("dial impostor err = %v, want ErrImpostorCoordinator", err)
		}
		select {
		case <-served:
			t.Fatal("impostor received a connection; refusal must happen before connect")
		case <-time.After(100 * time.Millisecond):
		}
		// And through the rpc client surface.
		rpcClient, err := rpc.NewClient("http://ss-coord:443", client.HTTPClient(), nil)
		if err != nil {
			t.Fatalf("rpc client: %v", err)
		}
		if _, err := rpcClient.Health(context.Background()); err == nil {
			t.Fatal("Health against impostor succeeded; want refusal")
		}
	})
}
