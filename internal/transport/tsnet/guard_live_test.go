//go:build live_tsnet

package tsnettransport

import (
	"errors"
	"path/filepath"
	"testing"
)

// TestLiveBuildStillRefusesImplicitEnrollment proves the runtime
// half of the dual guard (O8) in a live build without enrolling
// anything: no existing node state and no AllowEnroll refuses
// before any tsnet.Server is started. There is deliberately no
// test that constructs a live transport successfully — that would
// require a real tailnet identity, which prep must never create.
func TestLiveBuildStillRefusesImplicitEnrollment(t *testing.T) {
	cfg := clientConfig(t)
	cfg.StateDir = filepath.Join(t.TempDir(), "never-enrolled")
	if _, err := NewClientTransport(cfg, nil); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("live client without state err = %v, want ErrNotEnrolled", err)
	}
	scfg := serverConfig(t)
	scfg.StateDir = filepath.Join(t.TempDir(), "never-enrolled")
	if _, err := NewServerTransport(scfg, nil); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("live server without state err = %v, want ErrNotEnrolled", err)
	}
}
