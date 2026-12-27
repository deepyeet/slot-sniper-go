//go:build live_tsnet

package tsnettransport

import (
	"context"
	"fmt"
	"log/slog"
	"net"

	"tailscale.com/ipn"
	"tailscale.com/tsnet"

	"slot-sniper/internal/transport"
)

// liveGuard passes in live builds; the runtime enrollment guard
// (checkEnrollment: existing node state or explicit AllowEnroll,
// enrollment-credential env only with AllowEnroll,
// TSNET_FORCE_LOGIN/TS_CONTROL_URL never) still applies in full,
// at construction and again at bring-up. Building
// with -tags=live_tsnet grants the capability to connect, never a
// license to enroll implicitly.
func liveGuard() error { return nil }

// liveBackend adapts tsnet.Server to the tsBackend seam. This file
// is the only place in the module that imports tailscale.com
// (archtest-enforced).
type liveBackend struct {
	server *tsnet.Server
	tags   []string // resolved AdvertiseTags; nil = untagged ctl
}

// newLiveBackend constructs (but does not start) the tsnet.Server.
// No AuthKey (and no ControlURL) is set: enrollment, when
// explicitly allowed, uses TS_AUTHKEY/TS_AUTH_KEY from the
// environment or the interactive login flow, never a config
// value. Ephemeral is hard false (validated), and
// Logf/UserLogf are the scrubbing wrappers from logfFuncs, so an
// AuthURL cannot reach structured logs (B7).
func newLiveBackend(cfg normalizedConfig, logger *slog.Logger) (tsBackend, error) {
	logf, userLogf := logfFuncs(cfg, logger)
	return &liveBackend{
		server: &tsnet.Server{
			Dir:       cfg.StateDir,
			Hostname:  cfg.Hostname,
			Ephemeral: false,
			Logf:      logf,
			UserLogf:  userLogf,
		},
		tags: cfg.advertiseTags,
	}, nil
}

// Up starts the node and waits for it to be running, bounded by
// ctx (the caller applies UpTimeout; O8). AdvertiseTags are applied
// via EditPrefs before Up: tsnet.Server in tailscale.com v1.86.5
// has no AdvertiseTags field, so prefs are the mechanism, and they
// must be in place before registration/running so the node comes up
// with its role tags rather than briefly untagged. For untagged
// ctl (tags nil) prefs are left untouched.
func (b *liveBackend) Up(ctx context.Context) error {
	if len(b.tags) > 0 {
		localClient, err := b.server.LocalClient()
		if err != nil {
			return fmt.Errorf("tsnettransport: local client: %w", err)
		}
		prefs := &ipn.MaskedPrefs{AdvertiseTagsSet: true}
		prefs.AdvertiseTags = append([]string(nil), b.tags...)
		if _, err := localClient.EditPrefs(ctx, prefs); err != nil {
			return fmt.Errorf("tsnettransport: advertise tags: %w", err)
		}
	}
	if _, err := b.server.Up(ctx); err != nil {
		return err
	}
	return nil
}

func (b *liveBackend) Listen(network, addr string) (net.Listener, error) {
	return b.server.Listen(network, addr)
}

func (b *liveBackend) ListenTLS(network, addr string) (net.Listener, error) {
	return b.server.ListenTLS(network, addr)
}

func (b *liveBackend) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return b.server.Dial(ctx, network, addr)
}

// WhoIs resolves remoteAddr via the local API and converts the
// response through convertWhoIs (O9). A nil node or empty StableID
// is an unknown peer, never a guessed identity.
func (b *liveBackend) WhoIs(ctx context.Context, remoteAddr string) (transport.PeerIdentity, error) {
	localClient, err := b.server.LocalClient()
	if err != nil {
		return transport.PeerIdentity{}, err
	}
	resp, err := localClient.WhoIs(ctx, remoteAddr)
	if err != nil {
		return transport.PeerIdentity{}, err
	}
	if resp == nil || resp.Node == nil {
		return transport.PeerIdentity{}, fmt.Errorf("tsnettransport: WhoIs returned no node")
	}
	raw := rawWhoIs{
		NodeID:   string(resp.Node.StableID),
		NodeName: resp.Node.ComputedName,
		Tags:     resp.Node.Tags,
	}
	if resp.UserProfile != nil {
		raw.UserLogin = resp.UserProfile.LoginName
	}
	return convertWhoIs(raw)
}

func (b *liveBackend) Close() error {
	return b.server.Close()
}
