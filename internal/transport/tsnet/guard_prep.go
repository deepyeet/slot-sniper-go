//go:build !live_tsnet

package tsnettransport

import "log/slog"

// liveGuard is the compile-time half of the dual enrollment guard
// (PLAN.md Rev 7, T2.3, O8). Prep builds contain no tailscale.com
// import anywhere in this package, and the public constructors
// refuse before validating config, reading the environment, or
// touching the state dir: there is no code path from a prep binary
// to enrollment, an auth key, or a tailnet connection. The offline
// fake-backend seam remains available to tests.
func liveGuard() error {
	return ErrLiveEnrollmentDisabled
}

// newLiveBackend is unreachable in prep builds (liveGuard refuses
// first); it exists so the shared constructors compile identically
// in both flavors.
func newLiveBackend(cfg normalizedConfig, logger *slog.Logger) (tsBackend, error) {
	return nil, ErrLiveEnrollmentDisabled
}
