package e2e_test

// T5.4 scenarios 1-6 (PLAN.md Rev 7 lines 2309-2314).

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/provider"
	"slot-sniper/internal/rpc"
	"slot-sniper/internal/state"
	"slot-sniper/internal/testutil/fakesite"
	"slot-sniper/internal/transport"
)

// Scenario 1: happy-path book -> VERIFY read-back ->
// lifecycle booked -> next poll does not re-book -> booked outbox
// supersedes pending watching. Run over both transports:
// faketsnet and the guarded loopback production path.
func TestE2E01HappyPathBook(t *testing.T) {
	for _, transportName := range []string{"faketsnet", "loopback"} {
		t.Run(transportName, func(t *testing.T) {
			f := newFixture(t, options{transport: transportName})
			e1 := f.exec("exec-node")
			f.mustStep(e1)

			if held := f.site.HeldReservations(); len(held) != 1 || held[0].SlotID != slotTarget.SlotID {
				t.Fatalf("held = %+v, want one %s reservation", held, slotTarget.SlotID)
			}
			if n := f.reservePOSTs(); n != 1 {
				t.Fatalf("reserve POSTs = %d, want exactly 1", n)
			}
			if n := f.countReq(http.MethodGet, fakesite.PathReservations); n == 0 {
				t.Fatal("no VERIFY read-back GET /reservations")
			}
			w := f.watch()
			if w.LifecycleState != domain.LifecycleBooked {
				t.Fatalf("lifecycle = %s, want booked", w.LifecycleState)
			}
			if w.BookedHeldID == "" || w.BookedHeldID != f.site.HeldReservations()[0].ReservationID {
				t.Fatalf("booked_held_id = %q, want %q", w.BookedHeldID, f.site.HeldReservations()[0].ReservationID)
			}
			runID := f.bookedRunID()
			if run := f.run(runID); run.Status != domain.StatusBooked || run.VerifiedHeldID != w.BookedHeldID {
				t.Fatalf("run = %+v, want booked with verified held id", run)
			}

			// Booked outbox supersedes pending watching: the
			// pending observation ("watching") row must not be
			// delivered once the booked NOTICE exists.
			for _, m := range f.sink.all() {
				if m.Kind == "observation" {
					t.Errorf("pending watching observation outbox delivered after booked (kind=%s severity=%s); booked must supersede it", m.Kind, m.Severity)
				}
			}
			if len(f.sink.byKind("booked")) != 1 {
				t.Errorf("booked outbox rows = %d, want 1; delivered=%v", len(f.sink.byKind("booked")), kindsOf(f.sink.all()))
			}

			// Next poll (well past cadence) must not re-book.
			f.advance(2 * time.Minute)
			f.mustStep(e1)
			if n := f.reservePOSTs(); n != 1 {
				t.Fatalf("reserve POSTs after second poll = %d, want still 1", n)
			}
		})
	}
}

// Scenario 2: duplicate-held detection with
// allow_change_risk=false -> watch stand_down, no booking.
func TestE2E02DuplicateHeldStandDown(t *testing.T) {
	f := newFixture(t, options{slots: []domain.Slot{slotTarget, slotHeld, slotOther}})
	// Two reservations already held on the account (seeded as the
	// human); a better target is open but change risk is off.
	f.humanReserve(slotHeld.SlotID)
	f.humanReserve(slotOther.SlotID)
	seedPOSTs := f.reservePOSTs()

	e1 := f.exec("exec-node")
	f.mustStep(e1)

	if w := f.watch(); w.LifecycleState != domain.LifecycleStandDown {
		t.Fatalf("lifecycle = %s, want stand_down on duplicate held", w.LifecycleState)
	}
	if n := f.reservePOSTs(); n != seedPOSTs {
		t.Fatalf("reserve POSTs = %d, want %d (executor must not book over duplicate held)", n, seedPOSTs)
	}
	f.flushOutbox()
	if len(f.sink.byKind("duplicate_held")) == 0 {
		t.Errorf("no duplicate_held outbox row; delivered=%v", kindsOf(f.sink.all()))
	}
	// Stand-down is sticky: another poll still does not book.
	f.advance(2 * time.Minute)
	f.mustStep(e1)
	if n := f.reservePOSTs(); n != seedPOSTs {
		t.Fatalf("reserve POSTs after stand-down poll = %d, want %d", n, seedPOSTs)
	}
}

// Scenario 3: two executors compete -> one claims; exec-1
// partitioned mid-observe -> local hard deadline self-fences
// strictly before coordinator lease expiry grants gen+1 to
// exec-2 -> zero double-POST.
func TestE2E03PartitionSelfFenceNoDoublePost(t *testing.T) {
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
	<-block.entered // exec-1 holds the poll lease, observe in flight

	grant, deadline, ok := e1.node.Tracker().Snapshot("watch-1")
	if !ok {
		t.Fatal("exec-1 tracker has no watch-1 lease")
	}
	// Local hard deadline = mono_send + TTL - safety - drift,
	// strictly before the coordinator expiry instant (mono_send +
	// TTL on the same epoch): margins are 1s+1s.
	if want := grant.LeaseTTL - 2*time.Second; deadline != want {
		t.Fatalf("local deadline mono = %v, want %v (TTL %v - 2s margins)", deadline, want, grant.LeaseTTL)
	}
	if deadline >= grant.LeaseTTL {
		t.Fatalf("local deadline %v not strictly before coordinator expiry %v", deadline, grant.LeaseTTL)
	}

	// Partition exec-1: pooled conns close, new dials refuse.
	f.network.SetPartitioned("exec-node", true)
	// Exec-2 cannot claim while exec-1's lease is live.
	if err := f.step(e2); err == nil {
		t.Fatal("exec-2 StepOnce succeeded while exec-1 lease live; want claim contention error")
	}
	if n := f.reservePOSTs(); n != 0 {
		t.Fatalf("reserve POSTs = %d before takeover, want 0", n)
	}

	// Time passes: exec-1's local deadline passes first (fence),
	// then the coordinator lease expires and is swept.
	f.advance(grant.LeaseTTL - time.Second) // past local deadline, before expiry
	e1.node.Tracker().CheckDeadlines()
	f.advance(2 * time.Second) // now past coordinator expiry too
	f.tickWatchdog()

	// Exec-2 takes over at generation+1 and books exactly once.
	// (Advance past exec-2's poll cadence from its failed claim.)
	f.advance(11 * time.Second)
	f.mustStep(e2)
	if n := f.reservePOSTs(); n != 1 {
		t.Fatalf("reserve POSTs after exec-2 takeover = %d, want exactly 1", n)
	}
	if w := f.watch(); w.LifecycleState != domain.LifecycleBooked {
		t.Fatalf("lifecycle = %s, want booked by exec-2", w.LifecycleState)
	}
	snap, err := e2.rpc.ExecSync(context.Background())
	if err != nil {
		t.Fatalf("exec-2 ExecSync: %v", err)
	}
	_ = snap

	// Release exec-1's in-flight observe: partitioned + fenced,
	// it must error and must not POST.
	close(block.release)
	if err := <-stepErr; err == nil {
		t.Fatal("partitioned/fenced exec-1 StepOnce succeeded; want error")
	}
	if n := f.reservePOSTs(); n != 1 {
		t.Fatalf("reserve POSTs after exec-1 release = %d, want still 1 (zero double-POST)", n)
	}
}

// Scenario 4: crash after the once POST (kill mid-write, attempt
// fact never journaled) -> restarted exec-1 scans execjournal,
// enters VERIFY read-back via verify-only, confirms booking,
// no duplicate POST.
func TestE2E04CrashAfterOncePostVerifyOnly(t *testing.T) {
	crash := &crashAfterBook{crashed: make(chan struct{})}
	f := newFixture(t, options{wrapProvider: func(nodeID string, p provider.Provider) provider.Provider {
		crash.Provider = p
		return crash
	}})
	e1 := f.exec("exec-node")
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = f.step(e1) // goroutine Goexits inside the book step
	}()
	<-crash.crashed
	<-done
	if n := f.reservePOSTs(); n != 1 {
		t.Fatalf("reserve POSTs = %d, want 1 (POST committed before crash)", n)
	}
	if held := f.site.HeldReservations(); len(held) != 1 {
		t.Fatalf("held = %+v, want the committed booking", held)
	}
	// Journal holds the once intent with no attempt: unconfirmed.
	unconfirmed, err := e1.journal.ScanUnconfirmedOnce()
	if err != nil {
		t.Fatalf("ScanUnconfirmedOnce: %v", err)
	}
	if len(unconfirmed) != 1 {
		t.Fatalf("unconfirmed once steps = %+v, want exactly 1", unconfirmed)
	}
	orphanRunID := unconfirmed[0].RunID

	// Saga lease expires; watchdog orphans the run.
	f.advance(61 * time.Second)
	f.tickWatchdog()
	if run := f.run(orphanRunID); run.Status != domain.StatusOrphaned {
		t.Fatalf("run status = %s, want orphaned after lease sweep", run.Status)
	}

	// Restart same executor: drain/reconcile + journal scan, then
	// StepOnce must promote verify-only (orphan outranks poll).
	e1 = f.restartExec("exec-node")
	f.mustStep(e1)
	if n := f.reservePOSTs(); n != 1 {
		t.Fatalf("reserve POSTs after restart = %d, want still 1 (no blind retry)", n)
	}
	if w := f.watch(); w.LifecycleState != domain.LifecycleBooked {
		t.Fatalf("lifecycle = %s, want booked via verify-only read-back", w.LifecycleState)
	}
	run := f.run(orphanRunID)
	if run.OrphanResolvedByRunID == "" {
		t.Fatalf("orphan run not resolved: %+v", run)
	}
	if resolved := f.run(run.OrphanResolvedByRunID); resolved.Status != domain.StatusBooked || resolved.RunKind != domain.RunKindVerifyOnly {
		t.Fatalf("resolving run = %+v, want booked verify_only", resolved)
	}
}

// Scenario 5: captcha gate in AUTO -> pause row -> owner
// issue-token (raw token never in DB) -> human resolves on
// fakesite -> owner pause/resume with token -> exec polls resume
// -> VerifyReadBack confirms booked -> human_wait_seconds
// recorded exactly once.
func TestE2E05CaptchaPauseTokenResume(t *testing.T) {
	var siteRef *fakesite.Server
	f := newFixture(t, options{wrapProvider: func(nodeID string, p provider.Provider) provider.Provider {
		return &gateAfterObserve{providerWrapper: providerWrapper{p}, site: siteRef}
	}})
	siteRef = f.site
	e1 := f.exec("exec-node")
	f.mustStep(e1)

	if n := f.reservePOSTs(); n != 0 {
		t.Fatalf("reserve POSTs behind captcha = %d, want 0", n)
	}
	f.flushOutbox()
	pauseID := f.sink.payloadField("pause", "pause_id")
	runID := f.sink.payloadField("pause", "run_id")
	if pauseID == "" || runID == "" {
		t.Fatalf("no pause outbox payload; delivered=%v", kindsOf(f.sink.all()))
	}
	if run := f.run(runID); run.Status != domain.StatusNeedsHuman {
		t.Fatalf("run status = %s, want needs_human", run.Status)
	}
	// Takeover handoff happened (fake browser hooks).
	if len(e1.hooks.events) == 0 {
		t.Error("takeover handoff never invoked")
	}
	pause, err := f.owner.PollPause(context.Background(), pauseID)
	if err != nil || pause.Status != domain.PauseOpen {
		t.Fatalf("owner PollPause = %+v, %v; want open pause", pause, err)
	}
	if pause.Gate != domain.GateCaptcha {
		t.Errorf("pause gate = %s, want captcha (structured gate kind must reach the pause row)", pause.Gate)
	}

	issued, err := f.owner.IssuePauseToken(context.Background(), pauseID)
	if err != nil || issued.Token == "" {
		t.Fatalf("IssuePauseToken = %+v, %v", issued, err)
	}
	if f.dbContains(issued.Token) {
		t.Fatal("raw pause token found in SQLite files; only its hash may persist")
	}

	// Human resolves the gate in-session and books; 90s pass.
	f.advance(90 * time.Second)
	f.humanTakeoverComplete()
	f.humanReserve(slotTarget.SlotID)
	resumed, err := f.owner.ResumePause(context.Background(), pauseID, issued.Token)
	if err != nil || resumed.Status != domain.PauseResumedByOwner {
		t.Fatalf("ResumePause = %+v, %v", resumed, err)
	}
	if f.dbContains(issued.Token) {
		t.Fatal("raw pause token found in SQLite files after resume")
	}
	// Token is single-use.
	if _, err := f.owner.ResumePause(context.Background(), pauseID, issued.Token); err == nil {
		t.Fatal("second ResumePause with same token succeeded")
	}

	// Executor polls resume; VerifyReadBack confirms the human's
	// booking without another POST.
	postsBefore := f.reservePOSTs()
	if err := e1.node.PollResumableOnce(context.Background()); err != nil {
		t.Fatalf("PollResumableOnce: %v", err)
	}
	if n := f.reservePOSTs(); n != postsBefore {
		t.Fatalf("reserve POSTs after resume = %d, want %d (verify only)", n, postsBefore)
	}
	if run := f.run(runID); run.Status != domain.StatusBooked {
		t.Fatalf("run status = %s, want booked after resume verify", run.Status)
	}
	if w := f.watch(); w.LifecycleState != domain.LifecycleBooked {
		t.Fatalf("lifecycle = %s, want booked", w.LifecycleState)
	}
	count, sum := f.humanWaitCount()
	if count != 1 {
		t.Fatalf("human_wait_seconds count = %d, want exactly 1", count)
	}
	if sum < 89 || sum > 91 {
		t.Fatalf("human_wait_seconds sum = %v, want ~90", sum)
	}
	// Resuming again records nothing more.
	if err := e1.node.PollResumableOnce(context.Background()); err != nil {
		t.Fatalf("second PollResumableOnce: %v", err)
	}
	if count, _ := f.humanWaitCount(); count != 1 {
		t.Fatalf("human_wait_seconds count after re-poll = %d, want still 1", count)
	}
}

// Scenario 6: ASK mode (and stale-terms cap) -> approval
// requested + outbox prompt -> owner CAS approves ->
// approval_requery re-reads fresh state -> books & verifies.
func TestE2E06AskApprovalRequeryBook(t *testing.T) {
	t.Run("ask_mode", func(t *testing.T) {
		f := newFixture(t, options{mutatePolicy: func(p *domain.PolicySpec) {
			p.Watches[0].Mode = domain.PolicyModeAsk
		}})
		e1 := f.exec("exec-node")
		f.mustStep(e1)
		if n := f.reservePOSTs(); n != 0 {
			t.Fatalf("reserve POSTs before approval = %d, want 0", n)
		}
		f.flushOutbox()
		approvalID := f.sink.payloadField("approval", "approval_id")
		runID := f.sink.payloadField("approval", "run_id")
		if approvalID == "" || runID == "" {
			t.Fatalf("no approval outbox payload; delivered=%v", kindsOf(f.sink.all()))
		}
		if run := f.run(runID); run.Status != domain.StatusAwaitingApproval {
			t.Fatalf("run status = %s, want awaiting_approval", run.Status)
		}
		approval, err := f.owner.PollApproval(context.Background(), approvalID)
		if err != nil || approval.Status != domain.ApprovalPending || approval.PreimageJSON == "" {
			t.Fatalf("owner PollApproval = %+v, %v; want pending with preimage", approval, err)
		}
		decided, err := f.owner.DecideApproval(context.Background(), approvalID, true, "ok", "e2e6-decide-1")
		if err != nil || decided.Status != domain.ApprovalApproved {
			t.Fatalf("DecideApproval = %+v, %v", decided, err)
		}
		// CAS: a second decision must not flip the outcome.
		if _, err := f.owner.DecideApproval(context.Background(), approvalID, false, "flip", "e2e6-decide-2"); err == nil {
			if after, _ := f.owner.PollApproval(context.Background(), approvalID); after.Status != domain.ApprovalApproved {
				t.Fatalf("approval flipped to %s after CAS decide", after.Status)
			}
		}
		readsBefore := f.countReq(http.MethodGet, fakesite.PathReservations)
		if err := e1.node.PollResumableOnce(context.Background()); err != nil {
			t.Fatalf("PollResumableOnce: %v", err)
		}
		if n := f.countReq(http.MethodGet, fakesite.PathReservations); n <= readsBefore {
			t.Error("approval resume did not re-read fresh held state (approval_requery)")
		}
		if n := f.reservePOSTs(); n != 1 {
			t.Fatalf("reserve POSTs after approval = %d, want 1", n)
		}
		if run := f.run(runID); run.Status != domain.StatusBooked {
			t.Fatalf("run status = %s, want booked", run.Status)
		}
		if w := f.watch(); w.LifecycleState != domain.LifecycleBooked {
			t.Fatalf("lifecycle = %s, want booked", w.LifecycleState)
		}
	})

	t.Run("stale_terms_caps_auto_to_ask", func(t *testing.T) {
		f := newFixture(t, options{mutatePolicy: func(p *domain.PolicySpec) {
			terms := p.Terms["weversejp"]
			terms.ReviewedAt = now0.Add(-40 * 24 * time.Hour) // > MaxAgeDays 30
			p.Terms["weversejp"] = terms
		}})
		e1 := f.exec("exec-node")
		f.mustStep(e1)
		if n := f.reservePOSTs(); n != 0 {
			t.Fatalf("reserve POSTs with stale terms = %d, want 0 (AUTO capped to ASK)", n)
		}
		f.flushOutbox()
		if f.sink.payloadField("approval", "approval_id") == "" {
			t.Fatalf("stale terms produced no approval prompt; delivered=%v", kindsOf(f.sink.all()))
		}
	})
}

var (
	_ = errors.Is
	_ = rpc.IdempotencyKeyFor
	_ = transport.TagExec
	_ state.WatchRecord
)
