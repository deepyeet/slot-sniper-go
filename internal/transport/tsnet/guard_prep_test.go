//go:build !live_tsnet

package tsnettransport

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestPrepBuildRefusesLiveConstruction is the compile-time half of
// the dual enrollment guard (O8): in a prep build the public
// constructors refuse unconditionally — even with AllowEnroll, even
// with enrolled state, even with TS_AUTHKEY/TS_AUTH_KEY set — and
// touch neither disk nor network doing so.
func TestPrepBuildRefusesLiveConstruction(t *testing.T) {
	for _, allowEnroll := range []bool{false, true} {
		cfg := clientConfig(t)
		cfg.AllowEnroll = allowEnroll
		t.Setenv(authKeyEnv, "tskey-auth-fakefakefake")
		t.Setenv("TS_AUTH_KEY", "tskey-auth-fakefakefake")
		if _, err := NewClientTransport(cfg, nil); !errors.Is(err, ErrLiveEnrollmentDisabled) {
			t.Fatalf("AllowEnroll=%v client err = %v, want ErrLiveEnrollmentDisabled", allowEnroll, err)
		}
		scfg := serverConfig(t)
		scfg.AllowEnroll = allowEnroll
		t.Setenv(authKeyEnv, "tskey-auth-fakefakefake")
		t.Setenv("TS_AUTH_KEY", "tskey-auth-fakefakefake")
		if _, err := NewServerTransport(scfg, nil); !errors.Is(err, ErrLiveEnrollmentDisabled) {
			t.Fatalf("AllowEnroll=%v server err = %v, want ErrLiveEnrollmentDisabled", allowEnroll, err)
		}
	}
	// Refusal happens before any filesystem touch: a nonexistent
	// state dir stays nonexistent.
	cfg := clientConfig(t)
	t.Setenv(authKeyEnv, "tskey-auth-fakefakefake")
	cfg.StateDir = filepath.Join(t.TempDir(), "must-not-be-created")
	cfg.AllowEnroll = true
	if _, err := NewClientTransport(cfg, nil); !errors.Is(err, ErrLiveEnrollmentDisabled) {
		t.Fatalf("err = %v, want ErrLiveEnrollmentDisabled", err)
	}
	if _, err := os.Lstat(cfg.StateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("prep refusal touched disk: %v", err)
	}
}
