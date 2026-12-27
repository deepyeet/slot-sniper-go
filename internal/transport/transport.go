// Package transport is the stdlib-only seam between the coordinator /
// executor RPC layers and the tailnet. It defines the peer identity
// shape, the WhoIs resolver, and the server/client transport
// interfaces. The real tsnet adapter lives in internal/transport/tsnet
// (the only package allowed to import tailscale.com, and only imported
// by internal/cli); tests use internal/testutil/faketsnet. Nothing in
// this package imports tailscale.com or any other internal package.
//
// Identity model (PLAN §1.5/§1.6, O7/O9):
//
//   - Coordinator: tagged node, tag:r-ss-coord.
//   - Executor: tagged node, tag:p-ss-exec, bound by exact StableID
//     (NodeID here), which is also the sole lease-holder identity.
//   - Owner (ctl): untagged user device; UserLogin AND a StableID
//     allowlist, len(Tags) == 0.
//   - Bounded agent (ctl): tagged node, tag:p-ss-agent-ctl, exact
//     StableID, read-only only.
//
// Authentication is mutual. The coordinator resolves every caller via
// WhoIsResolver on the connection's RemoteAddr; clients verify the
// coordinator inside DialContext via VerifyCoordPeer (tag:r-ss-coord
// required, pinned StableID optional) so a node that merely holds the
// coordinator's MagicDNS hostname is refused (O7).
package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
)

// Tailnet tags for the principal classes in PLAN §1.6. Naming
// follows the tailnet convention (owner, 2026-12-20): tag:p-* are
// principals (initiators: exec, agent-ctl), tag:r-* are resources
// (targets: the coordinator everything dials). Grants therefore
// read p-ss-exec / p-ss-agent-ctl -> r-ss-coord. Applying tags to
// a real tailnet is an owner-only live step, never done by prep
// code.
const (
	TagCoord    = "tag:r-ss-coord"
	TagExec     = "tag:p-ss-exec"
	TagAgentCtl = "tag:p-ss-agent-ctl"
	// TagGateResponder is the scoped pull-responder principal
	// (G1 OD-1 prep; enrollment is an owner action).
	TagGateResponder = "tag:p-ss-gate-responder"
)

// taggedDevicesLogin is the UserProfile.LoginName Tailscale reports
// for tagged nodes (O9). It is not a user identity: treating it as one
// would grant owner to every tagged node. NormalizePeerIdentity
// blanks it, and config (T0.3) rejects it as an owner login.
const taggedDevicesLogin = "tagged-devices"

// ErrUnknownPeer is returned by WhoIsResolver.WhoIs when the remote
// address does not map to any known peer. Callers must fail closed
// (the RPC middleware maps it to 401); an unknown peer is never
// defaulted to a permissive identity.
var ErrUnknownPeer = errors.New("transport: unknown peer")

// ErrImpostorCoordinator is returned by VerifyCoordPeer when the
// server peer is not the expected coordinator: missing required tag,
// pinned StableID mismatch, or empty NodeID. Clients must refuse the
// connection and send no request bytes to such a peer (O7).
var ErrImpostorCoordinator = errors.New("transport: impostor coordinator")

// PeerIdentity is the WhoIs-derived identity of one tailnet peer.
//
// NodeID is the Tailscale StableID: stable across re-enrollment of
// the same node state, and the only field lease/account binding may
// key on. NodeName is the MagicDNS hostname and is display/routing
// only — names are first-come and must never authorize anything (O7).
// UserLogin is meaningful only for untagged user devices; for tagged
// nodes it is always "" after NormalizePeerIdentity (O9). Tags holds
// the node's ACL tags (e.g. "tag:p-ss-exec"); nil/empty means untagged.
type PeerIdentity struct {
	NodeID    string
	NodeName  string
	UserLogin string
	Tags      []string
}

// Clone returns a deep copy of p (Tags is copied), so callers can
// never mutate an identity another goroutine is authorizing against.
func (p PeerIdentity) Clone() PeerIdentity {
	out := p
	if p.Tags != nil {
		out.Tags = append([]string(nil), p.Tags...)
	}
	return out
}

// HasTag reports whether p carries exactly tag. Matching is exact and
// case-sensitive, as Tailscale tags are; no prefix or wildcard
// semantics exist here.
func (p PeerIdentity) HasTag(tag string) bool {
	for _, t := range p.Tags {
		if t == tag {
			return true
		}
	}
	return false
}

// NormalizePeerIdentity applies the O9 conversion rule to a raw WhoIs
// result: whenever the node carries any tag, UserLogin is blanked.
// Tailscale reports LoginName "tagged-devices" for tagged nodes, and
// copying it through would let one config mistake
// (owner_login = "tagged-devices") grant owner to every tagged node,
// executors and agent included. The literal "tagged-devices" login
// is blanked even if Tags is empty, since it can never be a real
// user login and failing closed costs nothing.
//
// This is the transport-level pure function; the tsnet adapter's
// ConvertWhoIs (T2.3, the only place apitype.WhoIsResponse exists)
// must build a PeerIdentity and pass it through here. The input is
// not mutated; the result owns a fresh Tags slice.
func NormalizePeerIdentity(raw PeerIdentity) PeerIdentity {
	out := raw.Clone()
	if len(out.Tags) > 0 || strings.EqualFold(out.UserLogin, taggedDevicesLogin) {
		out.UserLogin = ""
	}
	return out
}

// CoordExpectation is what a client requires of the coordinator it
// dials (O7). RequiredTag defaults to TagCoord when empty: the tag
// check cannot be disabled by leaving the field blank, because a
// client that skips it takes policy, leases, and approvals from
// whoever holds the coordinator's hostname. PinnedNodeID is the
// optional pinned coordinator StableID from config; empty means
// tag-only verification.
type CoordExpectation struct {
	RequiredTag  string
	PinnedNodeID string
}

// Verify reports whether peer is an acceptable coordinator under e.
// It fails closed: an empty NodeID, a missing required tag, or a
// pinned-StableID mismatch all return an error wrapping
// ErrImpostorCoordinator. The error names the failure category only;
// peer field values are not echoed into it.
func (e CoordExpectation) Verify(peer PeerIdentity) error {
	requiredTag := e.RequiredTag
	if requiredTag == "" {
		requiredTag = TagCoord
	}
	if peer.NodeID == "" {
		return fmt.Errorf("%w: empty NodeID", ErrImpostorCoordinator)
	}
	if !peer.HasTag(requiredTag) {
		return fmt.Errorf("%w: missing required tag %q", ErrImpostorCoordinator, requiredTag)
	}
	if e.PinnedNodeID != "" && peer.NodeID != e.PinnedNodeID {
		return fmt.Errorf("%w: pinned StableID mismatch", ErrImpostorCoordinator)
	}
	return nil
}

// VerifyCoordPeer is the package-level form of CoordExpectation.Verify
// for callers holding the two config values directly (expected tag,
// optional pinned coordinator StableID). An empty expectedTag means
// TagCoord, never "no check".
func VerifyCoordPeer(peer PeerIdentity, expectedTag, pinnedNodeID string) error {
	return CoordExpectation{RequiredTag: expectedTag, PinnedNodeID: pinnedNodeID}.Verify(peer)
}

// WhoIsResolver maps a connection's remote address to the peer
// identity behind it. remoteAddr is the string form of
// net.Conn.RemoteAddr (for HTTP, r.RemoteAddr). Implementations must
// be safe for concurrent use and must return an error wrapping
// ErrUnknownPeer for any address they cannot attribute — never a
// zero or guessed identity.
type WhoIsResolver interface {
	WhoIs(ctx context.Context, remoteAddr string) (PeerIdentity, error)
}

// ServerTransport is the coordinator side: listen for RPC connections
// and resolve caller identity. The live adapter is plain tsnet.Listen
// over WireGuard AEAD by default (O8); TLS is optional and does not
// replace WhoIs identity.
type ServerTransport interface {
	// Listen binds addr (host:port; host may be empty, e.g. ":443")
	// and returns a listener whose accepted connections carry a
	// RemoteAddr that WhoIsResolver can attribute to the dialing
	// peer. ctx bounds the bind operation only; cancelling it after
	// Listen returns does not close the listener.
	Listen(ctx context.Context, addr string) (net.Listener, error)
	// WhoIsResolver returns the resolver for connections accepted
	// from listeners this transport created.
	WhoIsResolver() WhoIsResolver
	// Close shuts the transport down: listeners stop accepting and
	// open connections are closed. It is idempotent.
	Close() error
}

// ClientTransport is the executor/ctl side: an HTTP client whose
// DialContext verifies the coordinator's WhoIs identity on every new
// connection (VerifyCoordPeer: tag:r-ss-coord plus optional pinned
// StableID, O7) before any request bytes are sent. Pooled keep-alive
// connections were verified when dialed and are not re-verified on
// reuse, matching the live tsnet adapter.
type ClientTransport interface {
	// HTTPClient returns the shared client (same instance on every
	// call, so connection pooling is preserved across requests).
	HTTPClient() *http.Client
	// Close shuts the transport down: idle pooled connections are
	// closed and open connections are torn down. It is idempotent.
	Close() error
}
