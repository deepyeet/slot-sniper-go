// Package loopback is the guarded --unsafe-loopback-test transport
// (PLAN T2.1, R3-8): a plain-HTTP transport that binds and dials
// 127.0.0.1 only and takes peer identity from the X-Test-Peer-ID
// header, mapped through a configured table of synthetic
// transport.PeerIdentity values. It exists for prep and local
// development before live tsnet enrollment is authorized, and for
// nothing else. It is imported only by internal/cli.
//
// This transport provides NO authentication. Anyone who can open a
// TCP connection to 127.0.0.1 on the host can claim any configured
// peer, including the owner, by setting one header. The guards below
// exist to keep that hole from ever coexisting with a real tailnet
// identity on the same host or in the same process environment:
//
//   - Construction refuses to start if TS_AUTHKEY is present in the
//     environment (set at all, even empty: its presence means a real
//     enrollment was intended here) or if the configured
//     tsnet_state_dir exists on disk (a real node private key lives
//     there; N13). The state-dir path is required config, so the
//     check cannot be bypassed by omitting it. An unreadable or
//     otherwise unprovable-absent path also refuses (fail closed).
//   - The guard is re-checked on Listen, on every server request,
//     and on every client request, so a state dir or auth key
//     appearing after startup stops the transport instead of
//     silently coexisting with it.
//   - The server binds 127.0.0.1 only. An empty listen host
//     (":443", the production ListenAddr shape) is rewritten to
//     127.0.0.1 rather than Go's all-interfaces default; any other
//     host, including "localhost", "::1", and "0.0.0.0", is
//     refused. The client dials 127.0.0.1 only, by literal address.
//   - Construction logs a prominent warning. There is no quiet mode.
//
// Identity flow: the client stamps X-Test-Peer-ID on every request
// (overwriting any value already present). Server.Wrap must wrap the
// RPC handler: it rejects requests whose RemoteAddr is not
// 127.0.0.1, whose header is missing, duplicated, or not a
// configured peer ID, strips the header so nothing downstream can
// trust it directly, and injects the synthetic identity into the
// request context. Server.WhoIs then answers the RPC middleware's
// WhoIs(ctx, r.RemoteAddr) from that context, requiring a loopback
// remote address as well. Without Wrap, WhoIs attributes nothing
// and every request fails closed with transport.ErrUnknownPeer —
// forgetting the middleware is a loud 401, never a permissive
// default.
//
// Configured identities pass through
// transport.NormalizePeerIdentity, so a tagged synthetic peer's
// UserLogin is blanked exactly as the real ConvertWhoIs blanks
// "tagged-devices" (O9).
package loopback

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"slot-sniper/internal/obs"
	"slot-sniper/internal/transport"
)

// HeaderPeerID is the request header carrying the synthetic peer ID
// the client claims. It is a claim, not a credential: see the
// package comment.
const HeaderPeerID = "X-Test-Peer-ID"

// authKeyEnv is the Tailscale auth-key environment variable whose
// mere presence refuses loopback startup.
const authKeyEnv = "TS_AUTHKEY"

// loopbackIP is the only address this transport binds or dials.
const loopbackIP = "127.0.0.1"

// ErrGuardRefused is returned when the loopback guard refuses to
// start or continue: TS_AUTHKEY present, the tsnet_state_dir
// existing or unprovable-absent, or the state-dir path missing from
// config. The wrapped message names the reason; it never contains
// the TS_AUTHKEY value.
var ErrGuardRefused = errors.New("loopback: unsafe-loopback-test guard refused")

// ErrNonLoopbackAddr is returned when a listen or dial address is
// not 127.0.0.1 (or, for Listen only, an empty host that is
// rewritten to 127.0.0.1).
var ErrNonLoopbackAddr = errors.New("loopback: address is not 127.0.0.1")

// ErrInvalidConfig is returned for malformed server/client config:
// no peers, an unusable peer ID, an empty or duplicate NodeID.
var ErrInvalidConfig = errors.New("loopback: invalid config")

// checkGuard enforces the coexistence guard described in the package
// comment. stateDir is the configured tsnet_state_dir; it is
// required so the existence check cannot be skipped by omission.
func checkGuard(stateDir string) error {
	if _, present := os.LookupEnv(authKeyEnv); present {
		return fmt.Errorf("%w: %s is set in the environment; unset it to use --unsafe-loopback-test", ErrGuardRefused, authKeyEnv)
	}
	if stateDir == "" {
		return fmt.Errorf("%w: tsnet_state_dir is required so its absence can be verified", ErrGuardRefused)
	}
	// Lstat, not Stat: a dangling symlink at the state-dir path is
	// still something occupying the credential location, and must
	// refuse rather than read as absent.
	if _, err := os.Lstat(stateDir); err == nil {
		return fmt.Errorf("%w: tsnet_state_dir %q exists; a real tailnet identity must never coexist with --unsafe-loopback-test", ErrGuardRefused, stateDir)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: cannot prove tsnet_state_dir %q absent: %v", ErrGuardRefused, stateDir, err)
	}
	return nil
}

// validPeerID reports whether id can serve as an X-Test-Peer-ID
// value: non-empty, no whitespace or control characters (header
// values are trimmed in transit, so such an ID could never match
// reliably), restricted to letters, digits, '.', '_' and '-'.
func validPeerID(id string) bool {
	if id == "" {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '_' || r == '-':
		default:
			return false
		}
	}
	return true
}

func loggerOrDefault(logger *slog.Logger) *slog.Logger {
	if logger != nil {
		return logger
	}
	return obs.NewLogger(os.Stderr, slog.LevelWarn, nil)
}

func logLoudWarning(logger *slog.Logger, role string) {
	logger.Warn("UNSAFE LOOPBACK TEST TRANSPORT ENABLED (--unsafe-loopback-test): "+
		"peer identity is taken from the "+HeaderPeerID+" header with no authentication; "+
		"127.0.0.1 only; never use alongside a real tailnet identity",
		"role", role)
}

// parsePort validates a numeric port (0 = ephemeral, Listen only in
// practice; a dial to port 0 simply fails to connect).
func parsePort(port string) (int, error) {
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return 0, fmt.Errorf("%w: invalid port %q", ErrNonLoopbackAddr, port)
	}
	return n, nil
}

// normalizeListenAddr validates a Listen address and returns the
// 127.0.0.1 address to actually bind. The empty host (production
// ListenAddr ":443") is rewritten to 127.0.0.1; every other host
// except the literal 127.0.0.1 is refused, including names that
// would resolve to loopback, so resolution can never widen the bind.
func normalizeListenAddr(addr string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", fmt.Errorf("%w: invalid listen address %q", ErrNonLoopbackAddr, addr)
	}
	if host != "" && host != loopbackIP {
		return "", fmt.Errorf("%w: listen host %q", ErrNonLoopbackAddr, host)
	}
	portNum, err := parsePort(port)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(loopbackIP, strconv.Itoa(portNum)), nil
}

// validateDialAddr validates a client dial address: literal
// 127.0.0.1 host only. Unlike Listen, an empty host is refused — a
// client must name the loopback coordinator explicitly, never a
// tailnet hostname that happens to resolve locally.
func validateDialAddr(addr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("%w: invalid dial address %q", ErrNonLoopbackAddr, addr)
	}
	if host != loopbackIP {
		return fmt.Errorf("%w: dial host %q", ErrNonLoopbackAddr, host)
	}
	_, err = parsePort(port)
	return err
}

// isLoopbackRemoteAddr reports whether remoteAddr ("ip:port", as in
// http.Request.RemoteAddr) is exactly 127.0.0.1. The rest of
// 127.0.0.0/8 is refused: the bind is 127.0.0.1, so a peer from
// 127.0.0.2 did not arrive through the intended path.
func isLoopbackRemoteAddr(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.Equal(net.ParseIP(loopbackIP))
}

// identityContextKey keys the synthetic identity Wrap injects.
type identityContextKey struct{}

// IdentityFromContext returns the synthetic identity Wrap injected
// into ctx, if any. The RPC path should normally go through
// Server.WhoIs; this is for cli wiring and tests.
func IdentityFromContext(ctx context.Context) (transport.PeerIdentity, bool) {
	identity, ok := ctx.Value(identityContextKey{}).(transport.PeerIdentity)
	if !ok {
		return transport.PeerIdentity{}, false
	}
	return identity.Clone(), true
}

// trackedConn deregisters itself from its owner's open-connection
// set on first Close, so Server.Close / Client.Close can tear down
// every open connection, pooled and in-flight alike.
type trackedConn struct {
	net.Conn
	onClose func(*trackedConn)
	once    sync.Once
	err     error
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		c.err = c.Conn.Close()
		c.onClose(c)
	})
	return c.err
}

// ServerConfig configures a loopback Server.
type ServerConfig struct {
	// Peers maps X-Test-Peer-ID values to the synthetic identity
	// each claims. Required, non-empty. Every identity needs a
	// non-empty NodeID, unique across the map; identities are
	// normalized (O9) and cloned at construction.
	Peers map[string]transport.PeerIdentity
	// TSNetStateDir is the configured tsnet_state_dir. Required,
	// and must not exist: see the package comment.
	TSNetStateDir string
	// Logger receives the loud startup warning. Nil means a
	// redacting obs logger to stderr at Warn level.
	Logger *slog.Logger
}

// Server is the coordinator side of the loopback transport. It
// implements transport.ServerTransport and transport.WhoIsResolver.
// Safe for concurrent use.
type Server struct {
	peers    map[string]transport.PeerIdentity
	stateDir string
	logger   *slog.Logger

	mu        sync.Mutex
	listeners map[*loopbackListener]struct{}
	conns     map[*trackedConn]struct{}
	closed    bool
}

var (
	_ transport.ServerTransport = (*Server)(nil)
	_ transport.WhoIsResolver   = (*Server)(nil)
)

// NewServer validates cfg, enforces the guard, logs the loud
// warning, and returns a Server ready to Listen. No socket is bound
// until Listen.
func NewServer(cfg ServerConfig) (*Server, error) {
	if err := checkGuard(cfg.TSNetStateDir); err != nil {
		return nil, err
	}
	if len(cfg.Peers) == 0 {
		return nil, fmt.Errorf("%w: at least one synthetic peer is required", ErrInvalidConfig)
	}
	peers := make(map[string]transport.PeerIdentity, len(cfg.Peers))
	seenNodeIDs := make(map[string]string, len(cfg.Peers))
	for peerID, identity := range cfg.Peers {
		if !validPeerID(peerID) {
			return nil, fmt.Errorf("%w: peer ID %q is not a usable %s value", ErrInvalidConfig, peerID, HeaderPeerID)
		}
		if identity.NodeID == "" {
			return nil, fmt.Errorf("%w: peer %q has an empty NodeID", ErrInvalidConfig, peerID)
		}
		if other, dup := seenNodeIDs[identity.NodeID]; dup {
			return nil, fmt.Errorf("%w: peers %q and %q share NodeID %q", ErrInvalidConfig, other, peerID, identity.NodeID)
		}
		seenNodeIDs[identity.NodeID] = peerID
		peers[peerID] = transport.NormalizePeerIdentity(identity)
	}
	logger := loggerOrDefault(cfg.Logger)
	logLoudWarning(logger, "server")
	return &Server{
		peers:     peers,
		stateDir:  cfg.TSNetStateDir,
		logger:    logger,
		listeners: make(map[*loopbackListener]struct{}),
		conns:     make(map[*trackedConn]struct{}),
	}, nil
}

// Listen binds addr on 127.0.0.1 only (empty host rewritten to
// 127.0.0.1; see normalizeListenAddr) and returns the listener.
// The guard is re-checked first. ctx bounds the bind only.
func (s *Server) Listen(ctx context.Context, addr string) (net.Listener, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := checkGuard(s.stateDir); err != nil {
		return nil, err
	}
	bindAddr, err := normalizeListenAddr(addr)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	raw, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", bindAddr)
	if err != nil {
		return nil, err
	}
	listener := &loopbackListener{Listener: raw, server: s}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = raw.Close()
		return nil, net.ErrClosed
	}
	s.listeners[listener] = struct{}{}
	s.mu.Unlock()
	return listener, nil
}

// Wrap returns middleware that must wrap the RPC handler. It
// enforces the guard, requires a 127.0.0.1 RemoteAddr and exactly
// one X-Test-Peer-ID value naming a configured peer, strips the
// header, and injects the synthetic identity into the request
// context for WhoIs. Failures are 401 (unknown peer) or 503 (guard
// tripped after startup); next is not called.
func (s *Server) Wrap(next http.Handler) http.Handler {
	if next == nil {
		panic("loopback: Wrap requires a non-nil handler")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := checkGuard(s.stateDir); err != nil {
			s.logger.Warn("loopback guard tripped; refusing request", "error", err.Error())
			http.Error(w, "loopback transport refused", http.StatusServiceUnavailable)
			return
		}
		if !isLoopbackRemoteAddr(r.RemoteAddr) {
			http.Error(w, "unknown peer", http.StatusUnauthorized)
			return
		}
		values := r.Header.Values(HeaderPeerID)
		if len(values) != 1 {
			http.Error(w, "unknown peer", http.StatusUnauthorized)
			return
		}
		identity, ok := s.peers[values[0]]
		if !ok {
			http.Error(w, "unknown peer", http.StatusUnauthorized)
			return
		}
		ctx := context.WithValue(r.Context(), identityContextKey{}, identity.Clone())
		r2 := r.WithContext(ctx)
		r2.Header = r.Header.Clone()
		r2.Header.Del(HeaderPeerID)
		next.ServeHTTP(w, r2)
	})
}

// WhoIsResolver returns the resolver for accepted connections. The
// Server itself is the resolver.
func (s *Server) WhoIsResolver() transport.WhoIsResolver { return s }

// WhoIs answers the RPC middleware's WhoIs(ctx, r.RemoteAddr) from
// the identity Wrap injected into ctx. It fails closed with
// transport.ErrUnknownPeer when Wrap did not run (no identity in
// ctx) or when remoteAddr is not 127.0.0.1: the header is the only
// identity source this transport has, and it is never guessed from
// the address alone.
func (s *Server) WhoIs(ctx context.Context, remoteAddr string) (transport.PeerIdentity, error) {
	identity, ok := IdentityFromContext(ctx)
	if !ok || !isLoopbackRemoteAddr(remoteAddr) {
		return transport.PeerIdentity{}, transport.ErrUnknownPeer
	}
	return identity, nil
}

// Close stops the server: listeners stop accepting and open
// connections are closed. Idempotent.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	listeners := make([]*loopbackListener, 0, len(s.listeners))
	for l := range s.listeners {
		listeners = append(listeners, l)
	}
	conns := make([]*trackedConn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.listeners = make(map[*loopbackListener]struct{})
	s.mu.Unlock()
	for _, l := range listeners {
		_ = l.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	return nil
}

// registerConn tracks an accepted connection, or reports false if
// the server is already closed (the caller then closes the conn).
func (s *Server) registerConn(conn *trackedConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[conn] = struct{}{}
	return true
}

func (s *Server) deregisterConn(conn *trackedConn) {
	s.mu.Lock()
	delete(s.conns, conn)
	s.mu.Unlock()
}

func (s *Server) deregisterListener(l *loopbackListener) {
	s.mu.Lock()
	delete(s.listeners, l)
	s.mu.Unlock()
}

// loopbackListener wraps the bound listener: Accept verifies each
// peer is 127.0.0.1 (defense in depth behind the loopback bind;
// a non-loopback peer is closed and skipped, never handed to the
// HTTP server) and tracks accepted connections for Server.Close.
type loopbackListener struct {
	net.Listener
	server *Server
	once   sync.Once
}

func (l *loopbackListener) Accept() (net.Conn, error) {
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if !isLoopbackRemoteAddr(raw.RemoteAddr().String()) {
			_ = raw.Close()
			continue
		}
		conn := &trackedConn{Conn: raw, onClose: l.server.deregisterConn}
		if !l.server.registerConn(conn) {
			_ = raw.Close()
			return nil, net.ErrClosed
		}
		return conn, nil
	}
}

func (l *loopbackListener) Close() error {
	var err error
	l.once.Do(func() {
		err = l.Listener.Close()
		l.server.deregisterListener(l)
	})
	return err
}

// ClientConfig configures a loopback Client.
type ClientConfig struct {
	// PeerID is the X-Test-Peer-ID value this client claims on
	// every request. Required; must name a peer in the server's
	// configured table or every request is 401.
	PeerID string
	// TSNetStateDir is the configured tsnet_state_dir. Required,
	// and must not exist: see the package comment.
	TSNetStateDir string
	// Logger receives the loud startup warning. Nil means a
	// redacting obs logger to stderr at Warn level.
	Logger *slog.Logger
}

// Client is the executor/ctl side of the loopback transport. It
// implements transport.ClientTransport. There is no coordinator
// verification to model here (no WhoIs exists on loopback); the
// equivalent fail-closed property is that the client can only ever
// dial literal 127.0.0.1, so it cannot be pointed at a real
// coordinator or any other host by config. Safe for concurrent use.
type Client struct {
	peerID   string
	stateDir string
	logger   *slog.Logger

	mu         sync.Mutex
	httpClient *http.Client
	conns      map[*trackedConn]struct{}
	closed     bool
}

var _ transport.ClientTransport = (*Client)(nil)

// NewClient validates cfg, enforces the guard, logs the loud
// warning, and returns a Client. No connection is made until the
// first request.
func NewClient(cfg ClientConfig) (*Client, error) {
	if err := checkGuard(cfg.TSNetStateDir); err != nil {
		return nil, err
	}
	if !validPeerID(cfg.PeerID) {
		return nil, fmt.Errorf("%w: peer ID %q is not a usable %s value", ErrInvalidConfig, cfg.PeerID, HeaderPeerID)
	}
	logger := loggerOrDefault(cfg.Logger)
	logLoudWarning(logger, "client")
	return &Client{
		peerID:   cfg.PeerID,
		stateDir: cfg.TSNetStateDir,
		logger:   logger,
		conns:    make(map[*trackedConn]struct{}),
	}, nil
}

// HTTPClient returns the client's shared HTTP client (same instance
// every call, so keep-alive pooling spans requests). Requests must
// be plain http to 127.0.0.1; the peer-ID header is stamped,
// overwriting any existing value, on every request.
func (c *Client) HTTPClient() *http.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.httpClient == nil {
		c.httpClient = &http.Client{
			Transport: &clientTransport{
				client: c,
				base: &http.Transport{
					DialContext:         c.dialContext,
					MaxIdleConnsPerHost: 32,
					IdleConnTimeout:     90 * time.Second,
				},
			},
		}
	}
	return c.httpClient
}

// dialContext dials literal 127.0.0.1 only, after re-checking the
// guard and the closed flag, and tracks the connection for Close.
func (c *Client) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4":
	default:
		return nil, fmt.Errorf("%w: unsupported network %q", ErrNonLoopbackAddr, network)
	}
	if err := checkGuard(c.stateDir); err != nil {
		return nil, err
	}
	if err := validateDialAddr(addr); err != nil {
		return nil, err
	}
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
	if err != nil {
		return nil, err
	}
	conn := &trackedConn{Conn: raw, onClose: c.deregisterConn}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = raw.Close()
		return nil, net.ErrClosed
	}
	c.conns[conn] = struct{}{}
	c.mu.Unlock()
	return conn, nil
}

func (c *Client) deregisterConn(conn *trackedConn) {
	c.mu.Lock()
	delete(c.conns, conn)
	c.mu.Unlock()
}

// isClosed reports whether Close has run.
func (c *Client) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// Close tears the client down: idle pooled connections are closed,
// open connections are closed, and later requests fail. Idempotent.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	httpClient := c.httpClient
	conns := make([]*trackedConn, 0, len(c.conns))
	for conn := range c.conns {
		conns = append(conns, conn)
	}
	c.mu.Unlock()
	if httpClient != nil {
		httpClient.CloseIdleConnections()
	}
	for _, conn := range conns {
		_ = conn.Close()
	}
	return nil
}

// clientTransport stamps the peer-ID header and enforces the
// per-request guard, scheme, and closed checks before delegating.
type clientTransport struct {
	client *Client
	base   http.RoundTripper
}

func (t *clientTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := checkGuard(t.client.stateDir); err != nil {
		t.client.logger.Warn("loopback guard tripped; refusing request", "error", err.Error())
		return nil, err
	}
	if t.client.isClosed() {
		return nil, net.ErrClosed
	}
	if req.URL == nil || req.URL.Scheme != "http" {
		return nil, fmt.Errorf("%w: loopback transport is plain http only", ErrNonLoopbackAddr)
	}
	// Clone before mutating: RoundTrip must not modify the
	// caller's request. Set overwrites any pre-existing header,
	// so a request built for one peer cannot be replayed as
	// another through this client.
	r2 := req.Clone(req.Context())
	r2.Header.Set(HeaderPeerID, t.client.peerID)
	return t.base.RoundTrip(r2)
}
