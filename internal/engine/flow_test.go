package engine

import (
	"context"
	"errors"
	"testing"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/flow"
	"slot-sniper/internal/provider/examplecafe"
)

type fakeFlowExec struct {
	fixtures   map[string]flow.ObservedSurface
	dispatched []string
	observed   int
	failAt     string
}

func (f *fakeFlowExec) Observe(ctx context.Context, stateID string) (flow.ObservedSurface, error) {
	f.observed++
	return f.fixtures[stateID], nil
}

func (f *fakeFlowExec) Dispatch(ctx context.Context, st flow.FlowState) error {
	f.dispatched = append(f.dispatched, st.ID)
	if st.ID == f.failAt {
		return errors.New("dispatch boom")
	}
	return nil
}

func cafeFakeExec() *fakeFlowExec {
	m := map[string]flow.ObservedSurface{}
	for _, fx := range examplecafe.FlowFixtures() {
		if !fx.HeldOut {
			m[fx.StateID] = fx.Surface
		}
	}
	return &fakeFlowExec{fixtures: m}
}

func goodPreHold() PreHoldInputs {
	return PreHoldInputs{
		GateFeasible: map[domain.GateType]bool{
			domain.GateTypeSiteChallenge: true, domain.GateTypeMailboxCheck: true},
		RemainingHour: 2, RemainingDay: 5,
		IdentityJSON:     []byte(`{"name":"A","phone":"09000000000"}`),
		ValidateIdentity: func(b []byte) error { _, err := examplecafe.ParseIdentity(b); return err },
	}
}

func TestEngineExecuteFlowExampleCafeEndToEndFakesite(t *testing.T) {
	g := examplecafe.FlowGraph()
	exec := cafeFakeExec()
	gates := 0
	res, err := ExecuteFlow(context.Background(), g, exec, FlowOptions{
		Live: false, PreHold: goodPreHold(),
		GateHandler: func(ctx context.Context, st flow.FlowState) error { gates++; return nil },
	})
	if err != nil {
		t.Fatalf("fakesite flow: %v visited=%v", err, res.Visited)
	}
	if res.TerminalState != "S11" || gates != 2 {
		t.Fatalf("terminal=%s gates=%d visited=%v", res.TerminalState, gates, res.Visited)
	}
	if len(res.ExecutedOnce) != 2 {
		t.Fatalf("executed once = %v, want S5+S8", res.ExecutedOnce)
	}
	// Live: hard block, zero observation/dispatch.
	liveExec := cafeFakeExec()
	if _, err := ExecuteFlow(context.Background(), g, liveExec, FlowOptions{
		Live: true, PreHold: goodPreHold(),
		GateHandler: func(ctx context.Context, st flow.FlowState) error { return nil },
	}); !errors.Is(err, ErrHypothesisLiveBlocked) {
		t.Fatalf("live err = %v, want hypothesis block", err)
	}
	if liveExec.observed != 0 || len(liveExec.dispatched) != 0 {
		t.Fatalf("live block touched executor: observed=%d dispatched=%v", liveExec.observed, liveExec.dispatched)
	}
	// PreHold failure blocks before first once.
	bad := goodPreHold()
	bad.RemainingHour = 0
	exec2 := cafeFakeExec()
	if _, err := ExecuteFlow(context.Background(), g, exec2, FlowOptions{
		PreHold: bad, GateHandler: func(ctx context.Context, st flow.FlowState) error { return nil },
	}); !errors.Is(err, ErrPreHoldCheck) {
		t.Fatalf("prehold err = %v", err)
	}
	for _, d := range exec2.dispatched {
		if d == "S5" {
			t.Fatal("once dispatched despite PreHoldCheck failure")
		}
	}
	// Post-once dispatch failure = uncertain, never retry.
	exec3 := cafeFakeExec()
	exec3.failAt = "S8"
	if _, err := ExecuteFlow(context.Background(), g, exec3, FlowOptions{
		PreHold: goodPreHold(), GateHandler: func(ctx context.Context, st flow.FlowState) error { return nil },
	}); !errors.Is(err, ErrPostOnceUncertain) {
		t.Fatalf("post-once err = %v, want ErrPostOnceUncertain", err)
	}
}
