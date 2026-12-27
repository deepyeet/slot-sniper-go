package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"slot-sniper/internal/rpc"
)

func TestWatchGatesLoopDedupesAndTypesStates(t *testing.T) {
	seq := []rpc.StatusResponse{
		{CoordNow: time.Unix(1, 0).UTC()},
		{CoordNow: time.Unix(2, 0).UTC()}, // unchanged signature: suppressed
		{CoordNow: time.Unix(3, 0).UTC(), OpenGateEpisodes: 1, NeedsCodeRequests: 1, PendingOutbox: 1},
		{CoordNow: time.Unix(4, 0).UTC(), OpenGateEpisodes: 1, NeedsCodeRequests: 1, PendingOutbox: 1},
		{CoordNow: time.Unix(5, 0).UTC()},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	i := 0
	fetch := func() (rpc.StatusResponse, error) {
		if i >= len(seq) {
			cancel()
			return seq[len(seq)-1], nil
		}
		s := seq[i]
		i++
		return s, nil
	}
	var out bytes.Buffer
	err := watchGatesLoop(ctx, fetch, &out, true, time.Millisecond)
	if err == nil {
		t.Fatal("follow loop should end on ctx cancel")
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("lines = %d, want 3 (initial, help, cleared): %s", len(lines), out.String())
	}
	if !strings.Contains(lines[1], `"help":true`) ||
		!strings.Contains(lines[1], `"needs_code"`) ||
		!strings.Contains(lines[1], `"gate_open"`) {
		t.Errorf("help line not typed: %s", lines[1])
	}
	if !strings.Contains(lines[2], `"help":false`) {
		t.Errorf("cleared line: %s", lines[2])
	}
}

func TestWatchGatesOneShot(t *testing.T) {
	var out bytes.Buffer
	err := watchGatesLoop(context.Background(), func() (rpc.StatusResponse, error) {
		return rpc.StatusResponse{OpenPauses: 2}, nil
	}, &out, false, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"pause_open"`) {
		t.Errorf("one-shot output: %s", out.String())
	}
}
