package rpcclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/execjournal"
	"slot-sniper/internal/rpc"
	"slot-sniper/internal/state"
)

var coordBase = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// fakeCoord is a programmable coordinator stand-in: 200s with
// typed DTO bodies, or a forced failure status for partition
// simulation. It records idempotency keys per path.
type fakeCoord struct {
	mu            sync.Mutex
	failStatus    int            // 0 = healthy; else every request fails with it
	pathStatus    map[string]int // per-path override
	idemKeys      map[string][]string
	reconcileReqs []rpc.ReconcileRunRequest
	leaseTTL      time.Duration
	gen           int64
}

func newFakeCoord() *fakeCoord {
	return &fakeCoord{
		pathStatus: map[string]int{},
		idemKeys:   map[string][]string{},
		leaseTTL:   10 * time.Minute,
		gen:        2,
	}
}

func (f *fakeCoord) setFail(status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failStatus = status
}

func (f *fakeCoord) setPathStatus(path string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pathStatus[path] = status
}

func testPolicy() domain.PolicySpec {
	return domain.PolicySpec{
		DefaultMode:         domain.PolicyModeAuto,
		PartitionTTLSeconds: 180,
		Terms: map[string]domain.TermsRecord{
			"provider-1": {
				Posture:    domain.TermsClear,
				ReviewedAt: coordBase.Add(-24 * time.Hour),
				MaxAgeDays: 30,
			},
		},
		Executors: map[string]domain.ExecutorPolicy{
			"node-1": {
				PrincipalID: "exec-1", NodeID: "node-1",
				Accounts: []string{"acct-1"}, Providers: []string{"provider-1"},
				PartitionQuotaCap: 1,
			},
		},
		Watches: []domain.WatchSpec{{
			WatchID: "watch-1", Provider: "provider-1", AccountID: "acct-1",
			TargetKey: "target-1", Enabled: true, Mode: domain.PolicyModeAuto,
			FloorAt: coordBase, QuotaWindowKind: domain.WindowKindUTCDay,
		}},
	}
}

func (f *fakeCoord) grant(phase domain.LeasePhase, runID string) state.LeaseGrant {
	return state.LeaseGrant{
		LeaseID: "lease-1", WatchID: "watch-1", NodeID: "node-1",
		Generation: f.gen, Phase: phase, ActiveRun: runID,
		CoordNow: coordBase, LeaseTTL: f.leaseTTL,
		ExpiresAt: coordBase.Add(f.leaseTTL),
	}
}

func (f *fakeCoord) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		status := f.failStatus
		if override, ok := f.pathStatus[r.URL.Path]; ok {
			status = override
		}
		f.idemKeys[r.URL.Path] = append(f.idemKeys[r.URL.Path], r.Header.Get("Idempotency-Key"))
		f.mu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]string{"code": "internal", "message": "forced failure"},
			})
			return
		}
		write := func(v any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(v)
		}
		switch r.URL.Path {
		case "/v1/exec/sync":
			write(rpc.ExecSyncToDTO(state.ExecSyncSnapshot{
				CoordNow: coordBase, SelfNodeID: "node-1",
				ActivePolicyVersion: 1, ActivePolicy: testPolicy(),
				ActivePolicyHash: "hash-1", SelfPartitionQuotaCap: 1,
				SelfAccounts: []string{"acct-1"}, SelfProviders: []string{"provider-1"},
				Watches: []state.WatchRecord{{Spec: testPolicy().Watches[0], LifecycleState: domain.LifecycleWatching}},
				CacheEntries: []state.CacheEntry{{
					CacheID: "cache-1", Provider: "provider-1", AccountID: "acct-1",
					ActionKey: "book", ParamsHash: "ph", TargetHash: "th",
					Recipe: state.CompileRecipe{ActionKey: "book", RecipeHash: "rh"},
				}},
			}))
		case "/v1/leases/claim-poll", "/v1/leases/claim-resume", "/v1/leases/renew":
			phase := domain.LeasePolling
			if r.URL.Path == "/v1/leases/claim-resume" {
				phase = domain.LeaseSaga
			}
			write(rpc.LeaseGrantResponse{Grant: rpc.LeaseGrantToDTO(f.grant(phase, ""))})
		case "/v1/leases/promote-saga":
			run := state.RunRecord{
				RunID: "run-1", WatchID: "watch-1", RunKind: domain.RunKindBook,
				ExecutorNodeID: "node-1", Provider: "provider-1", AccountID: "acct-1",
				LeaseID: "lease-1", LeaseGeneration: f.gen,
				PolicyVersion: 1, PolicyHash: "hash-1",
				FloorAt: coordBase, TargetSlotID: "slot-1",
				TargetStartsAt: coordBase.Add(time.Hour),
				Status:         domain.StatusRunning, MaxTierReached: domain.TierDeterministic,
				MaxTotalPauseMS: 600000, CreatedAt: coordBase, UpdatedAt: coordBase,
			}
			write(rpc.PromoteSagaResponse{
				Grant: rpc.LeaseGrantToDTO(f.grant(domain.LeaseSaga, "run-1")),
				Run:   rpc.RunToDTO(run),
			})
		case "/v1/observations":
			write(rpc.ObservationAckToDTO(state.ObservationAck{
				ObsID: "obs-1", WatchLifecycle: domain.LifecycleWatching,
			}))
		case "/v1/runs/reconcile":
			var req rpc.ReconcileRunRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			f.mu.Lock()
			f.reconcileReqs = append(f.reconcileReqs, req)
			f.mu.Unlock()
			write(rpc.ReconcileRunResponse{AcceptedCount: len(req.Intents) + len(req.Attempts)})
		case "/v1/pauses/open":
			write(rpc.PauseResponse{Pause: rpc.PauseToDTO(state.PauseRecord{
				PauseID: "pause-1", RunID: "run-1", WatchID: "watch-1",
				Gate: domain.GateCaptcha, Status: domain.PauseOpen,
				CreatedAt: coordBase, HardDeadline: coordBase.Add(time.Hour),
			})})
		case "/v1/approvals/request":
			write(rpc.ApprovalResponse{Approval: rpc.ApprovalToDTO(state.ApprovalRecord{
				ApprovalID: "approval-1", RunID: "run-1", WatchID: "watch-1",
				Kind: domain.ApprovalAskBook, Status: domain.ApprovalPending,
				RequestedAt: coordBase, ExpiresAt: coordBase.Add(time.Hour),
			})})
		case "/v1/budgets/reserve":
			write(rpc.ReserveBudgetResponse{Reservation: rpc.BudgetReservationToDTO(state.BudgetReservation{
				EntryID: "entry-1", Scope: "provider-1", WindowKey: "2026-12-20",
				ReservedMicros: 100, CapMicros: 1000, ExpiresAt: coordBase.Add(5 * time.Minute),
			})})
		case "/v1/changer/prepare":
			write(rpc.PrepareChangerResponse{ChangerLeaseID: "changer-1", PermitID: "permit-1"})
		case "/v1/permits/consume":
			write(rpc.ConsumePermitResponse{Permit: domain.ConsumedPermit{PermitID: "permit-1", HeldID: "held-1"}})
		case "/v1/cache/lookup":
			entry := rpc.CacheEntryToDTO(state.CacheEntry{
				CacheID: "cache-1", Provider: "provider-1", AccountID: "acct-1",
				ActionKey: "book", ParamsHash: "ph", TargetHash: "th",
			})
			write(rpc.LookupCacheResponse{Found: true, Entry: &entry})
		case "/v1/cache/propose-compile":
			write(rpc.ProposeCompileResponse{ApprovalID: "approval-2"})
		default:
			// ack, step-intent, step-attempt, complete, release,
			// budgets/reconcile, changer/release
			write(rpc.AckResponse{OK: true})
		}
	})
}

type testRig struct {
	client  *Client
	journal *execjournal.Journal
	coord   *fakeCoord
	mono    *domain.FakeMonotonicClock
	dir     string
}

func newRig(t *testing.T) *testRig {
	t.Helper()
	coord := newFakeCoord()
	server := httptest.NewServer(coord.handler())
	t.Cleanup(server.Close)
	dir := filepath.Join(t.TempDir(), "exec-state")
	journal, err := execjournal.Open(dir, domain.NewFakeClock(coordBase), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { journal.Close() })
	rpcClient, err := rpc.NewClient(server.URL, server.Client(), nil)
	if err != nil {
		t.Fatal(err)
	}
	client := New(rpcClient, journal, time.Second, time.Second, nil)
	mono := domain.NewFakeMonotonicClock(0)
	client.nowMono = mono.NowMono
	return &testRig{client: client, journal: journal, coord: coord, mono: mono, dir: dir}
}

// syncAckPromote drives the connected happy path to a book saga.
func (r *testRig) syncAckPromote(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	if _, err := r.client.Sync(ctx); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if err := r.client.AckPolicy(ctx, 1, "hash-1"); err != nil {
		t.Fatalf("AckPolicy: %v", err)
	}
	if _, err := r.client.ClaimPollLease(ctx, "watch-1"); err != nil {
		t.Fatalf("ClaimPollLease: %v", err)
	}
	_, run, err := r.client.PromoteToSaga(ctx, state.PromoteToSagaReq{
		WatchID: "watch-1", LeaseID: "lease-1", LeaseGen: 2,
		RunKind: domain.RunKindBook, ObsID: "obs-1", TargetSlotID: "slot-1",
	})
	if err != nil {
		t.Fatalf("PromoteToSaga: %v", err)
	}
	if run.RunID != "run-1" {
		t.Fatalf("run = %+v", run)
	}
}

func bookIntent(seq int) state.StepIntentReq {
	return state.StepIntentReq{
		LeaseID: "lease-1", LeaseGen: 2, RunID: "run-1", Seq: seq, AttemptNo: 1,
		StepKey: "book", IdempotencyClass: domain.IdempotencyOnce,
		Tier: domain.TierDeterministic, PreFingerprint: "pre",
		Params: domain.StepParams{EndpointName: "book", TargetSlotID: "slot-1", Quantity: 1},
	}
}

func TestAckPersistenceAndPartitionedSync(t *testing.T) {
	rig := newRig(t)
	ctx := context.Background()
	if _, err := rig.client.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := rig.client.AckPolicy(ctx, 1, "hash-1"); err != nil {
		t.Fatal(err)
	}
	st, err := rig.journal.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if st.SelfNodeID != "node-1" || st.LastAckedPolicyVersion != 1 ||
		st.LastAckedPolicyHash != "hash-1" || st.LastAckedPolicyBody == nil ||
		len(st.LastAckedPolicyBody.Watches) != 1 {
		t.Fatalf("ack not persisted: %+v", st)
	}

	rig.coord.setFail(503)
	snap, err := rig.client.Sync(ctx)
	if !errors.Is(err, ErrPartitioned) {
		t.Fatalf("partitioned Sync err = %v, want ErrPartitioned", err)
	}
	if snap.ActivePolicyVersion != 1 || len(snap.ActivePolicy.Watches) != 1 {
		t.Fatalf("partitioned snapshot = %+v", snap)
	}
	if err := rig.client.AckPolicy(ctx, 2, "hash-2"); !errors.Is(err, ErrPartitioned) {
		t.Fatalf("partitioned AckPolicy err = %v", err)
	}
	st, _ = rig.journal.LoadState()
	if st.LastAckedPolicyVersion != 1 {
		t.Fatalf("partitioned ack mutated state: %+v", st)
	}
}

func TestMonoDeadlineAndEnvelope(t *testing.T) {
	rig := newRig(t)
	rig.syncAckPromote(t)

	deadline, ok := rig.client.LocalHardDeadline("watch-1")
	if !ok {
		t.Fatal("no local hard deadline after promote")
	}
	// mono_send=0, TTL=10m, margins 1s+1s: deadline ~9m58s out.
	if until := time.Until(deadline); until < 9*time.Minute+50*time.Second || until > 10*time.Minute {
		t.Fatalf("deadline in %v, want ~9m58s", until)
	}
	if !rig.client.IsWithinPartitionBookEnvelope("watch-1", true) {
		t.Fatal("envelope false inside all conditions")
	}
	if rig.client.IsWithinPartitionBookEnvelope("watch-1", false) {
		t.Fatal("envelope true without fresh held re-read")
	}
	// Ack age beyond PartitionTTL (180s) closes the envelope even
	// though the lease deadline is far away.
	rig.mono.Advance(181 * time.Second)
	if rig.client.IsWithinPartitionBookEnvelope("watch-1", true) {
		t.Fatal("envelope true after PartitionTTL")
	}
	// Past the monotonic hard deadline: self-fenced.
	rig.mono.Advance(10 * time.Minute)
	if rig.client.IsWithinPartitionBookEnvelope("watch-1", true) {
		t.Fatal("envelope true past hard deadline")
	}
}

func TestPartitionedIntentEnvelopeAndQuota(t *testing.T) {
	rig := newRig(t)
	rig.syncAckPromote(t)
	ctx := context.Background()
	rig.coord.setFail(503)

	// Book saga inside envelope: accepted, quota charged once.
	if err := rig.client.RecordStepIntent(ctx, bookIntent(0)); err != nil {
		t.Fatalf("partitioned book intent: %v", err)
	}
	if err := rig.client.RecordStepIntent(ctx, bookIntent(1)); err != nil {
		t.Fatalf("second partitioned step same saga: %v", err)
	}
	st, err := rig.journal.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if used := st.PartitionQuotaUsedByWindow["2026-12-20"]; used != 1 {
		t.Fatalf("quota used = %d, want 1 (once per saga)", used)
	}
	// Quota cap reached: a fresh envelope check now fails.
	if rig.client.IsWithinPartitionBookEnvelope("watch-1", true) {
		t.Fatal("envelope true with quota exhausted")
	}
	// Attempt facts queue without envelope.
	if err := rig.client.RecordStepAttempt(ctx, state.StepAttemptReq{
		LeaseID: "lease-1", LeaseGen: 2, RunID: "run-1", Seq: 0, AttemptNo: 1,
		Failure: domain.FailureNone, Gate: domain.GateNone,
	}); err != nil {
		t.Fatalf("partitioned attempt: %v", err)
	}
	// Unknown run: fail closed.
	unknown := bookIntent(0)
	unknown.RunID = "run-unknown"
	if err := rig.client.RecordStepIntent(ctx, unknown); !errors.Is(err, ErrOutsideEnvelope) {
		t.Fatalf("unknown run intent err = %v, want ErrOutsideEnvelope", err)
	}
	// Journal holds the dispatch facts for reconcile.
	items, err := rig.journal.PendingReconcileBatches(50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range items {
		if item.RunID == "run-1" && len(item.Req.Intents) == 2 && len(item.Req.Attempts) == 1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("journal batches = %+v", items)
	}
}

func TestPartitionedChangeSagaIntentRejected(t *testing.T) {
	rig := newRig(t)
	rig.syncAckPromote(t)
	// Reclassify the run as a destructive change saga.
	if err := rig.journal.NoteRun("run-1", execjournal.RunRef{
		WatchID: "watch-1", AccountID: "acct-1", LeaseID: "lease-1",
		LeaseGen: 2, RunKind: domain.RunKindChange,
	}); err != nil {
		t.Fatal(err)
	}
	rig.coord.setFail(503)
	if err := rig.client.RecordStepIntent(context.Background(), bookIntent(0)); !errors.Is(err, ErrOutsideEnvelope) {
		t.Fatalf("change intent partitioned err = %v, want ErrOutsideEnvelope", err)
	}
}

// B1 regression: a partitioned intent under a stale lease identity
// must not dispatch under the tracked saga lease's deadline, even
// though some saga lease for the watch is inside the envelope.
func TestPartitionedIntentStaleLeaseRejected(t *testing.T) {
	rig := newRig(t)
	rig.syncAckPromote(t) // lease-1, gen 2, run-1
	ctx := context.Background()
	rig.coord.setFail(503)

	stale := bookIntent(0)
	stale.LeaseID, stale.LeaseGen = "lease-OLD", 1
	if err := rig.client.RecordStepIntent(ctx, stale); !errors.Is(err, ErrOutsideEnvelope) {
		t.Fatalf("stale-lease intent err = %v, want ErrOutsideEnvelope", err)
	}
	// Identity matching the known run ref but not the tracked saga
	// lease is likewise refused.
	if err := rig.journal.NoteRun("run-1", execjournal.RunRef{
		WatchID: "watch-1", AccountID: "acct-1", LeaseID: "lease-OLD",
		LeaseGen: 1, RunKind: domain.RunKindBook,
	}); err != nil {
		t.Fatal(err)
	}
	if err := rig.client.RecordStepIntent(ctx, stale); !errors.Is(err, ErrOutsideEnvelope) {
		t.Fatalf("untracked-lease intent err = %v, want ErrOutsideEnvelope", err)
	}
	st, err := rig.journal.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if used := st.PartitionQuotaUsedByWindow["2026-12-20"]; used != 0 {
		t.Fatalf("quota used = %d, want 0 (rejected intents charge nothing)", used)
	}
}

func TestPartitionedFailClosedOps(t *testing.T) {
	rig := newRig(t)
	rig.syncAckPromote(t)
	ctx := context.Background()
	rig.coord.setFail(503)

	if _, err := rig.client.ClaimPollLease(ctx, "watch-1"); !errors.Is(err, ErrPartitioned) {
		t.Fatalf("claim partitioned err = %v", err)
	}
	if _, _, err := rig.client.PromoteToSaga(ctx, state.PromoteToSagaReq{WatchID: "watch-1"}); !errors.Is(err, ErrPartitioned) {
		t.Fatalf("promote partitioned err = %v", err)
	}
	if _, err := rig.client.ReserveBudget(ctx, "lease-1", 2, "run-1"); !errors.Is(err, ErrPartitioned) {
		t.Fatalf("reserve partitioned err = %v", err)
	}
	if _, err := rig.client.PrepareChangerAndPermit(ctx, "lease-1", 2, "run-1", "obs-1", "slot-1", "held-1"); !errors.Is(err, ErrPartitioned) {
		t.Fatalf("prepare partitioned err = %v", err)
	}
	if _, err := rig.client.ConsumeDeletePermit(ctx, "lease-1", 2, "run-1", "permit-1", "held-1"); !errors.Is(err, ErrPartitioned) {
		t.Fatalf("consume partitioned err = %v", err)
	}
	if _, err := rig.client.ReportObservation(ctx, "lease-1", 2, state.ObservationInput{
		WatchID: "watch-1", Verdict: domain.ObserveSoldOut, Gate: domain.GateNone,
	}); !errors.Is(err, ErrPartitioned) {
		t.Fatalf("observation partitioned err = %v", err)
	}
	// Pause partitioned: needs_human journaled + watch halted.
	if _, err := rig.client.OpenPause(ctx, "lease-1", 2, state.PauseOpenInput{
		RunID: "run-1", Gate: domain.GateCaptcha,
	}); !errors.Is(err, ErrPartitioned) {
		t.Fatalf("pause partitioned err = %v", err)
	}
	items, err := rig.journal.PendingReconcileBatches(50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range items {
		if item.RunID == "run-1" && item.Req.FinalStatus == domain.StatusNeedsHuman {
			found = true
		}
	}
	if !found {
		t.Fatalf("needs_human completion not journaled: %+v", items)
	}
	// Halted watch refuses claims even when reconnected.
	rig.coord.setFail(0)
	if _, err := rig.client.ClaimPollLease(ctx, "watch-1"); !errors.Is(err, ErrLocallyHalted) {
		t.Fatalf("claim halted err = %v, want ErrLocallyHalted", err)
	}
}

func TestDrainReconcileCompactQuarantineTransient(t *testing.T) {
	rig := newRig(t)
	rig.syncAckPromote(t)
	ctx := context.Background()

	// Buffer facts while partitioned.
	rig.coord.setFail(503)
	if err := rig.client.RecordStepIntent(ctx, bookIntent(0)); err != nil {
		t.Fatal(err)
	}
	if err := rig.client.CompleteRun(ctx, "lease-1", 2, "run-1",
		domain.StatusBooked, &state.VerifyResult{Verified: true, HeldID: "held-1", ObservedSlotID: "slot-1"},
		domain.FailureNone); err != nil {
		t.Fatalf("partitioned complete: %v", err)
	}
	// Transient drain: nothing compacted.
	if err := rig.client.DrainAndReconcile(ctx); !errors.Is(err, ErrPartitioned) {
		t.Fatalf("transient drain err = %v", err)
	}
	items, _ := rig.journal.PendingReconcileBatches(50)
	if len(items) == 0 {
		t.Fatal("transient drain compacted facts")
	}
	// Reconnected drain: uploads + compacts.
	rig.coord.setFail(0)
	if err := rig.client.DrainAndReconcile(ctx); err != nil {
		t.Fatalf("drain: %v", err)
	}
	items, _ = rig.journal.PendingReconcileBatches(50)
	if len(items) != 0 {
		t.Fatalf("journal not compacted after drain: %+v", items)
	}
	if len(rig.coord.reconcileReqs) != 1 ||
		rig.coord.reconcileReqs[0].FinalStatus != domain.StatusBooked {
		t.Fatalf("reconcile uploads = %+v", rig.coord.reconcileReqs)
	}
	// Partitioned completion halted the watch; drain does not
	// clear the halt (owner resolves).
	if _, err := rig.client.ClaimPollLease(ctx, "watch-1"); !errors.Is(err, ErrLocallyHalted) {
		t.Fatalf("claim after drain err = %v, want halted", err)
	}

	// Permanent 409: quarantine + halt + compact, ErrQuarantined.
	if err := rig.journal.AppendAttempt(state.StepAttemptReq{
		LeaseID: "lease-1", LeaseGen: 2, RunID: "run-1", Seq: 9, AttemptNo: 1,
		Failure: domain.FailureUnknown, Gate: domain.GateNone,
	}, 999); err != nil {
		t.Fatal(err)
	}
	rig.coord.setPathStatus("/v1/runs/reconcile", 409)
	if err := rig.client.DrainAndReconcile(ctx); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("quarantine drain err = %v, want ErrQuarantined", err)
	}
	items, _ = rig.journal.PendingReconcileBatches(50)
	if len(items) != 0 {
		t.Fatalf("quarantined batch not compacted: %+v", items)
	}
	st, _ := rig.journal.LoadState()
	if st.LocallyHaltedWatches["watch-1"] != "acct-1" {
		t.Fatalf("halted = %v", st.LocallyHaltedWatches)
	}
}

func TestTokenPersistenceAcrossRetry(t *testing.T) {
	rig := newRig(t)
	ctx := context.Background()
	if _, err := rig.client.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	rig.coord.setFail(503)
	if _, err := rig.client.ClaimPollLease(ctx, "watch-1"); !errors.Is(err, ErrPartitioned) {
		t.Fatalf("claim partitioned err = %v", err)
	}
	st, _ := rig.journal.LoadState()
	token := st.PendingOpTokens["claim_poll:watch-1"]
	if token == "" {
		t.Fatal("claim token not persisted before send")
	}
	rig.coord.setFail(0)
	if _, err := rig.client.ClaimPollLease(ctx, "watch-1"); err != nil {
		t.Fatal(err)
	}
	keys := rig.coord.idemKeys["/v1/leases/claim-poll"]
	if len(keys) != 2 || keys[0] != token || keys[1] != token {
		t.Fatalf("claim idem keys = %v, want persisted token %q twice", keys, token)
	}
	st, _ = rig.journal.LoadState()
	if _, ok := st.PendingOpTokens["claim_poll:watch-1"]; ok {
		t.Fatal("claim token not cleared after grant")
	}
	if st.MaxSeenGenByWatch["watch-1"] != 2 {
		t.Fatalf("max_seen_gen = %v", st.MaxSeenGenByWatch)
	}
}

func TestCacheFallbackAndCompileSkipPartitioned(t *testing.T) {
	rig := newRig(t)
	rig.syncAckPromote(t)
	ctx := context.Background()
	rig.coord.setFail(503)

	entry, found, err := rig.client.LookupBoundCache(ctx, "lease-1", 2,
		"watch-1", "provider-1", "acct-1", "book", "ph", "th")
	if err != nil || !found || entry.CacheID != "cache-1" {
		t.Fatalf("cache fallback = %+v found=%v err=%v", entry, found, err)
	}
	// Wrong account binding must not hit the snapshot entry.
	_, found, err = rig.client.LookupBoundCache(ctx, "lease-1", 2,
		"watch-1", "provider-1", "acct-other", "book", "ph", "th")
	if err != nil || found {
		t.Fatalf("cross-account cache hit: found=%v err=%v", found, err)
	}
	if _, err := rig.client.ProposeCompileDown(ctx, "run-1", 0, "book",
		state.CompileRecipe{ActionKey: "book", RecipeHash: "rh"}); !errors.Is(err, ErrPartitioned) {
		t.Fatalf("propose partitioned err = %v", err)
	}
	// Budget reconcile queues usage in the journal.
	if err := rig.client.ReconcileBudget(ctx, "lease-1", 2, "entry-1",
		state.AgentUsageInput{InputTokens: 3, CostMicros: 7}); err != nil {
		t.Fatalf("reconcile budget partitioned: %v", err)
	}
	items, err := rig.journal.PendingReconcileBatches(50)
	if err != nil {
		t.Fatal(err)
	}
	found = false
	for _, item := range items {
		if item.Req.BudgetUsages["entry-1"].CostMicros == 7 {
			found = true
		}
	}
	if !found {
		t.Fatalf("budget usage not journaled: %+v", items)
	}
}

func TestRenewPartitionedKeepsDeadline(t *testing.T) {
	rig := newRig(t)
	rig.syncAckPromote(t)
	ctx := context.Background()
	before, ok := rig.client.LocalHardDeadline("watch-1")
	if !ok {
		t.Fatal("no deadline")
	}
	rig.mono.Advance(time.Minute)
	rig.coord.setFail(503)
	if _, err := rig.client.RenewLease(ctx, "lease-1", 2); !errors.Is(err, ErrPartitioned) {
		t.Fatalf("renew partitioned err = %v", err)
	}
	after, ok := rig.client.LocalHardDeadline("watch-1")
	if !ok {
		t.Fatal("deadline lost after partitioned renew")
	}
	// Rendered wall deadline moves with mono elapsed; the mono
	// deadline itself is unchanged, so wall rendering shifts by
	// roughly the elapsed minute.
	if diff := before.Sub(after); diff < 55*time.Second || diff > 65*time.Second {
		t.Fatalf("deadline rendering shift = %v, want ~1m (mono deadline unchanged)", diff)
	}
	rig.coord.setFail(0)
	if _, err := rig.client.RenewLease(ctx, "lease-1", 2); err != nil {
		t.Fatalf("renew reconnected: %v", err)
	}
	renewed, _ := rig.client.LocalHardDeadline("watch-1")
	if !renewed.After(after) {
		t.Fatal("renew did not extend deadline")
	}
}
