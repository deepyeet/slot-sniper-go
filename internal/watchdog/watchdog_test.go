package watchdog_test

// T3.1 watchdog tests over a real store: pause-cap total enforced
// by the tick (hard deadline immutable, total_paused_ms capped at
// max_total_pause_ms, single accumulation), retention cursor
// cadence, sweep error isolation on an unsynced clock, Run cancel.

import (
	"context"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/state"
	"slot-sniper/internal/store"
	"slot-sniper/internal/watchdog"
)

type syncedChecker struct{ ok bool }

func (c syncedChecker) IsSynchronized() (bool, error) { return c.ok, nil }

var (
	testNow  = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	floorAt  = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	slotAt   = time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	pauseCap = 60 * time.Second
)

func openStore(t *testing.T, synced bool) (*store.Store, *domain.FakeClock, *domain.FakeMonotonicClock) {
	t.Helper()
	clk := domain.NewFakeClock(testNow)
	mono := domain.NewFakeMonotonicClock(0)
	st, err := store.Open(context.Background(),
		filepath.Join(t.TempDir(), "data", "store.db"),
		clk, mono, syncedChecker{ok: synced},
		domain.RetentionConfig{}, store.TTLConfig{},
		obs.NewMetrics([]string{"weversejp"}))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	spec := domain.PolicySpec{
		DefaultMode:          domain.PolicyModeAuto,
		MaxTotalPauseSeconds: int(pauseCap / time.Second),
		Terms: map[string]domain.TermsRecord{
			"weversejp": {Posture: domain.TermsClear, ReviewedAt: testNow.Add(-24 * time.Hour)},
		},
		Budgets: map[string]domain.BudgetPolicy{
			"default": {WindowKind: domain.WindowKindUTCDay, CapMicros: 1_000_000, DefaultReserveMicros: 1000},
		},
		Executors: map[string]domain.ExecutorPolicy{
			"exec-node": {
				PrincipalID: "exec-1", NodeID: "exec-node",
				Accounts: []string{"acct-1"}, Providers: []string{"weversejp"},
				EnableTakeover: true, PartitionQuotaCap: 1,
			},
		},
		Watches: []domain.WatchSpec{{
			WatchID: "watch-1", Provider: "weversejp", AccountID: "acct-1",
			TargetKey: "event-1", Enabled: true, Mode: domain.PolicyModeAuto,
			FloorAt: floorAt, RequiresTakeover: true,
		}},
	}
	domain.ApplyPolicyDefaults(&spec)
	if err := st.BootstrapPolicyIfEmpty(context.Background(), &spec); err != nil {
		t.Fatalf("BootstrapPolicyIfEmpty: %v", err)
	}
	version, _, hash, _, err := st.GetActivePolicy(context.Background())
	if err != nil {
		t.Fatalf("GetActivePolicy: %v", err)
	}
	if _, err := st.RecordPolicyAck(context.Background(), "exec-node", version, hash, nil); err != nil {
		t.Fatalf("RecordPolicyAck: %v", err)
	}
	return st, clk, mono
}

func newWatchdog(st *store.Store, clk *domain.FakeClock) *watchdog.Watchdog {
	return watchdog.New(watchdog.Config{
		TickInterval: time.Second, RetentionInterval: time.Hour,
		ChangerAlertAfter: 30 * time.Minute, RetentionBatchSize: 200,
	}, st, clk, obs.NewMetrics([]string{"weversejp"}), slog.New(slog.DiscardHandler))
}

// stagePausedRun drives claim -> observe -> promote -> open pause
// through the public store API and returns the run and pause.
func stagePausedRun(t *testing.T, st *store.Store) (state.RunRecord, state.PauseRecord) {
	t.Helper()
	ctx := context.Background()
	grant, err := st.ClaimPollLease(ctx, "exec-node", "watch-1", "claim-1", 2*time.Minute)
	if err != nil {
		t.Fatalf("ClaimPollLease: %v", err)
	}
	ack, _, err := st.RecordObservationAndOutbox(ctx, "exec-node", grant.LeaseID, grant.Generation,
		state.ObservationInput{
			WatchID: "watch-1", Verdict: domain.ObserveOpenReservable, Gate: domain.GateNone,
			Slots: []domain.Slot{{
				SlotID: "slot-1", EventKey: "event-1", StartsAt: slotAt,
				Capacity: 1, Reservable: true, RawHash: "raw-1",
			}},
			RawHash: "raw-1",
		}, nil)
	if err != nil {
		t.Fatalf("RecordObservationAndOutbox: %v", err)
	}
	saga, run, err := st.PromoteToSaga(ctx, "exec-node", "promote-1", state.PromoteToSagaReq{
		WatchID: "watch-1", LeaseID: grant.LeaseID, LeaseGen: grant.Generation,
		RunKind: domain.RunKindBook, ObsID: ack.ObsID, TargetSlotID: "slot-1",
	}, 2*time.Minute)
	if err != nil {
		t.Fatalf("PromoteToSaga: %v", err)
	}
	if run.MaxTotalPauseMS != pauseCap.Milliseconds() {
		t.Fatalf("run MaxTotalPauseMS = %d; want %d (policy cap derived at promote)",
			run.MaxTotalPauseMS, pauseCap.Milliseconds())
	}
	pause, _, err := st.OpenPause(ctx, "exec-node", saga.LeaseID, saga.Generation,
		state.PauseOpenInput{RunID: run.RunID, Gate: domain.GateCaptcha}, nil)
	if err != nil {
		t.Fatalf("OpenPause: %v", err)
	}
	if want := testNow.Add(pauseCap); !pause.HardDeadline.Equal(want) {
		t.Fatalf("pause HardDeadline = %s; want %s (now + full remaining cap)", pause.HardDeadline, want)
	}
	return run, pause
}

func TestTickExpiresPauseAtCapTotal(t *testing.T) {
	ctx := context.Background()
	st, clk, _ := openStore(t, true)
	run, pause := stagePausedRun(t, st)
	w := newWatchdog(st, clk)

	// Before the deadline: no expiry, total untouched. (Retention
	// runs on this first tick: cursor missing = due.)
	report, err := w.TickOnce(ctx)
	if err != nil {
		t.Fatalf("TickOnce before deadline: %v", err)
	}
	if len(report.ExpiredPauseIDs) != 0 {
		t.Fatalf("expired before deadline = %v; want none", report.ExpiredPauseIDs)
	}
	if !report.RetentionRan {
		t.Error("first tick RetentionRan = false; want true (missing cursor is due)")
	}
	if got, err := st.GetRun(ctx, run.RunID); err != nil || got.TotalPausedMS != 0 {
		t.Fatalf("run before deadline = %+v, %v; want TotalPausedMS 0", got, err)
	}

	// Way past the deadline (watchdog down for an hour): expiry
	// accumulates exactly the capped wait, never the overshoot.
	clk.Advance(time.Hour)
	report, err = w.TickOnce(ctx)
	if err != nil {
		t.Fatalf("TickOnce after deadline: %v", err)
	}
	if len(report.ExpiredPauseIDs) != 1 || report.ExpiredPauseIDs[0] != pause.PauseID {
		t.Fatalf("ExpiredPauseIDs = %v; want [%s]", report.ExpiredPauseIDs, pause.PauseID)
	}
	got, err := st.GetRun(ctx, run.RunID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if got.TotalPausedMS != pauseCap.Milliseconds() {
		t.Errorf("TotalPausedMS = %d; want exactly cap %d (overshoot must not accumulate)",
			got.TotalPausedMS, pauseCap.Milliseconds())
	}
	// G0: no unresolved once step on this run, so pause expiry
	// terminalizes it as expired (unblocking the account) instead
	// of wedging needs_human forever. Expiry still never resumes.
	if got.Status != domain.StatusExpired {
		t.Errorf("run status = %s; want expired (G0 zero-unresolved-once exit)", got.Status)
	}

	// Second tick: no double accumulation, retention not due again
	// inside its interval (cursor persisted by the first tick,
	// and the hour advance made it due exactly once more).
	report, err = w.TickOnce(ctx)
	if err != nil {
		t.Fatalf("second TickOnce: %v", err)
	}
	if len(report.ExpiredPauseIDs) != 0 {
		t.Errorf("second tick expired = %v; want none", report.ExpiredPauseIDs)
	}
	if got, _ := st.GetRun(ctx, run.RunID); got.TotalPausedMS != pauseCap.Milliseconds() {
		t.Errorf("TotalPausedMS after second tick = %d; want %d", got.TotalPausedMS, pauseCap.Milliseconds())
	}
	if !report.OutboxPendingKnown || report.OutboxPending == 0 {
		t.Errorf("OutboxPending = %d known=%v; want >0 (pause + pause_expired LOUD rows)",
			report.OutboxPending, report.OutboxPendingKnown)
	}
}

func TestTickRetentionCadencePersisted(t *testing.T) {
	ctx := context.Background()
	st, clk, _ := openStore(t, true)
	w := newWatchdog(st, clk)

	report, err := w.TickOnce(ctx)
	if err != nil || !report.RetentionRan {
		t.Fatalf("first tick = %+v, %v; want RetentionRan", report, err)
	}
	// A fresh watchdog over the same store (coordinator restart)
	// must not re-run retention inside the interval: the cursor
	// is persisted, not in-memory.
	w2 := newWatchdog(st, clk)
	report, err = w2.TickOnce(ctx)
	if err != nil || report.RetentionRan {
		t.Fatalf("restart tick = %+v, %v; want RetentionRan=false", report, err)
	}
	clk.Advance(time.Hour)
	report, err = w2.TickOnce(ctx)
	if err != nil || !report.RetentionRan {
		t.Fatalf("due tick = %+v, %v; want RetentionRan", report, err)
	}
}

func TestTickUnsyncedClockIsolatesSweepErrors(t *testing.T) {
	ctx := context.Background()
	st, clk, _ := openStore(t, false)
	w := newWatchdog(st, clk)
	report, err := w.TickOnce(ctx)
	if err == nil {
		t.Fatal("TickOnce unsynced = nil error; want joined sweep errors")
	}
	// Clock-gated sweeps failed closed, but retention (retain_until
	// stamps) and the pending count still ran: one failing sweep
	// never blocks the rest.
	if !report.RetentionRan {
		t.Error("RetentionRan = false on unsynced clock; want true (error isolation)")
	}
	if !report.OutboxPendingKnown {
		t.Error("OutboxPendingKnown = false; want true (count still ran)")
	}
	if len(report.OrphanedRunIDs) != 0 || len(report.ExpiredPauseIDs) != 0 {
		t.Errorf("orphaned=%v expiredPauses=%v; want none on unsynced clock",
			report.OrphanedRunIDs, report.ExpiredPauseIDs)
	}
}

func TestRunTicksAndStopsOnCancel(t *testing.T) {
	st, clk, _ := openStore(t, true)
	w := watchdog.New(watchdog.Config{TickInterval: 10 * time.Millisecond},
		st, clk, nil, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run = %v; want nil on cancel", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop on cancel")
	}
	// Defaults applied for zero config.
	if cfg := w.Config(); cfg.RetentionInterval != watchdog.DefaultRetentionInterval ||
		cfg.ChangerAlertAfter != watchdog.DefaultChangerAlertAfter ||
		cfg.RetentionBatchSize != watchdog.DefaultRetentionBatchSize {
		t.Errorf("effective config = %+v; want defaults filled", cfg)
	}
}

func TestNilStoreFailsClosed(t *testing.T) {
	w := watchdog.New(watchdog.Config{}, nil, nil, nil, nil)
	if _, err := w.TickOnce(context.Background()); err == nil {
		t.Fatal("TickOnce nil store = nil; want error")
	}
	if err := w.Run(context.Background()); err == nil {
		t.Fatal("Run nil store = nil; want error")
	}
}
