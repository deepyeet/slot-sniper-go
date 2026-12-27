package agent

import (
	"context"
	"errors"
	"testing"
)

func TestAIHarnessConfigGatedNoEndpointUnavailable(t *testing.T) {
	if _, err := NewChallengeHarness("", 100, nil); !errors.Is(err, ErrHarnessUnavailable) {
		t.Fatalf("empty endpoint err = %v, want unavailable", err)
	}
	if _, err := NewChallengeHarness("https://harness.example.invalid", 0, nil); err == nil {
		t.Fatal("endpoint without cost cap accepted (OD-2)")
	}
	h, err := NewChallengeHarness("https://harness.example.invalid", 100, nil)
	if err != nil {
		t.Fatalf("harness: %v", err)
	}
	if err := h.ReserveCost(60); err != nil {
		t.Fatalf("reserve 60: %v", err)
	}
	if err := h.ReserveCost(60); err == nil {
		t.Fatal("cost cap overrun accepted")
	}
	if _, err := h.Solve(context.Background(), "ep-1", []byte("crop"), 10); !errors.Is(err, ErrHarnessUnavailable) {
		t.Fatalf("solve err = %v, want typed unavailable (not enrolled)", err)
	}
}
