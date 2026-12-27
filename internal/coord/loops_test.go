package coord_test

// T3.1 wiring: Serve runs the notify dispatcher and watchdog
// loops for its lifetime and stops them before returning.

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"slot-sniper/internal/coord"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/state"
	"slot-sniper/internal/store"
	"slot-sniper/internal/testutil/faketsnet"
	"slot-sniper/internal/transport"
	"slot-sniper/internal/watchdog"
)

type captureSink struct {
	mu   sync.Mutex
	msgs []state.OutboxRecord
}

func (s *captureSink) Deliver(_ context.Context, msg state.OutboxRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.msgs = append(s.msgs, msg)
	return nil
}

func (s *captureSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.msgs)
}

func TestCoordServeRunsNotifyAndWatchdogLoops(t *testing.T) {
	ctx := context.Background()
	clock := domain.NewFakeClock(coordNow)
	mono := domain.NewFakeMonotonicClock(0)
	metrics := obs.NewMetrics([]string{"weversejp"})
	cfg := testCoordConfig(t)
	st, err := store.Open(ctx, cfg.DBPath, clock, mono, syncedChecker{},
		domain.RetentionConfig{}, store.TTLConfig{}, metrics)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	policy := testPolicy()
	if err := st.BootstrapPolicyIfEmpty(ctx, &policy); err != nil {
		t.Fatalf("BootstrapPolicyIfEmpty: %v", err)
	}
	version, _, hash, _, err := st.GetActivePolicy(ctx)
	if err != nil {
		t.Fatalf("GetActivePolicy: %v", err)
	}
	if _, err := st.RecordPolicyAck(ctx, "exec-node", version, hash, nil); err != nil {
		t.Fatalf("RecordPolicyAck: %v", err)
	}
	// Stage one pending outbox row (observation INFO row).
	grant, err := st.ClaimPollLease(ctx, "exec-node", "watch-1", "claim-1", 2*time.Minute)
	if err != nil {
		t.Fatalf("ClaimPollLease: %v", err)
	}
	if _, _, err := st.RecordObservationAndOutbox(ctx, "exec-node", grant.LeaseID, grant.Generation,
		state.ObservationInput{
			WatchID: "watch-1", Verdict: domain.ObserveSoldOut, Gate: domain.GateNone,
			RawHash: "raw-loops",
		}, nil); err != nil {
		t.Fatalf("RecordObservationAndOutbox: %v", err)
	}
	if pending, err := st.CountPendingOutbox(ctx); err != nil || pending != 1 {
		t.Fatalf("pending before Serve = %d, %v; want 1", pending, err)
	}

	network := faketsnet.NewNetwork()
	t.Cleanup(func() { _ = network.Close() })
	server := network.NewServer(transport.PeerIdentity{
		NodeID: "coord-node", NodeName: "ss-coord", Tags: []string{transport.TagCoord},
	})
	sink := &captureSink{}
	svc, err := coord.NewWithStore(coord.Config{
		Coord: cfg, Logger: slog.New(slog.DiscardHandler),
		Clock: clock, Mono: mono, Metrics: metrics,
		Sink: sink, DispatcherInterval: 10 * time.Millisecond,
		Watchdog: watchdog.Config{TickInterval: 10 * time.Millisecond},
	}, st, server)
	if err != nil {
		t.Fatalf("coord.NewWithStore: %v", err)
	}
	listener, err := server.Listen(ctx, "ss-coord:443")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	serveCtx, cancel := context.WithCancel(ctx)
	serveErr := make(chan error, 1)
	go func() { serveErr <- svc.Serve(serveCtx, listener) }()

	// Dispatcher loop delivers the staged row; watchdog loop runs
	// retention and persists its cursor.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		due, err := st.WatchdogCursorDue(ctx, watchdog.RetentionCursorKey, time.Hour)
		if sink.count() == 1 && err == nil && !due {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if sink.count() != 1 {
		t.Fatalf("sink delivered = %d; want 1 via Serve dispatcher loop", sink.count())
	}
	if pending, err := st.CountPendingOutbox(ctx); err != nil || pending != 0 {
		t.Fatalf("pending after loop flush = %d, %v; want 0", pending, err)
	}
	if due, err := st.WatchdogCursorDue(ctx, watchdog.RetentionCursorKey, time.Hour); err != nil || due {
		t.Fatalf("retention cursor due = %v, %v; want false (watchdog loop marked it)", due, err)
	}

	cancel()
	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after cancel (loops wedged shutdown)")
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
