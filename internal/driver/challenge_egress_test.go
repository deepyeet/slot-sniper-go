package driver

import (
	"errors"
	"testing"
	"time"
)

func TestChallengeEgressScopedToClaimedEpisodeRevokedOnClose(t *testing.T) {
	g := NewChallengeEgressGate()
	// Default deny (P3 unprobed production posture).
	if err := g.Check("ep-1", "challenge.example.invalid"); !errors.Is(err, ErrChallengeEgressDenied) {
		t.Fatalf("default egress err = %v, want denied", err)
	}
	if err := g.Grant("ep-1", []string{"challenge.example.invalid"}, time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("grant: %v", err)
	}
	if err := g.Check("ep-1", "challenge.example.invalid"); err != nil {
		t.Fatalf("granted host refused: %v", err)
	}
	if err := g.Check("ep-1", "other.example.invalid"); err == nil {
		t.Fatal("unlisted host allowed")
	}
	if err := g.Check("ep-2", "challenge.example.invalid"); err == nil {
		t.Fatal("grant leaked to another episode")
	}
	if err := g.Grant("ep-3", []string{"*.example.invalid"}, time.Now().Add(time.Minute)); err == nil {
		t.Fatal("wildcard challenge host accepted")
	}
	g.Revoke("ep-1")
	if err := g.Check("ep-1", "challenge.example.invalid"); err == nil {
		t.Fatal("egress allowed after revoke")
	}
	// Expired grant denies.
	if err := g.Grant("ep-4", []string{"challenge.example.invalid"}, time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("grant expired: %v", err)
	}
	if err := g.Check("ep-4", "challenge.example.invalid"); err == nil {
		t.Fatal("expired grant allowed")
	}
}
