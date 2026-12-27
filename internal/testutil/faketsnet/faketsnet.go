// Package faketsnet is an in-memory fake tailnet for tests: servers
// and clients with synthetic PeerIdentity values, connected by
// net.Pipe, implementing transport.ServerTransport and
// transport.ClientTransport. It models the three identity properties
// the real tsnet adapter must provide, and nothing else — no
// enrollment, no ACLs, no network I/O.
//
// Race-free identity (B8): every DialContext mints a unique,
// never-reused connID and registers connID -> dialing client's
// PeerIdentity in the Network before the server end of the pipe is
// handed to the listener. The server end's RemoteAddr embeds that
// connID, so WhoIs(r.RemoteAddr) maps 1-to-1 to the dialing client.
// Identity is never derived from a TCP port (there are no ports, so
// port reuse cannot bleed one peer's identity into another's
// request) and never from a TLS certificate CN. Registrations are
// immutable and live for the Network's lifetime: a connID, once
// issued, resolves to the same peer forever or, after Network.Close,
// to ErrUnknownPeer — never to a different peer.
//
// Mutual identity (O7): each Server carries a ServerIdentity, and
// each Client verifies it inside DialContext via
// transport.VerifyCoordPeer (tag:r-ss-coord required, pinned StableID
// optional) before the connection exists, so an impostor server
// presenting the right hostname but the wrong tag or StableID is
// refused and never sees a request. Verification happens on every
// new connection; pooled keep-alive connections were verified when
// dialed.
//
// Partition: SetPartitioned(nodeID, true) immediately closes every
// open connection (pooled keep-alive and in-flight alike) involving
// that NodeID, on either end, and new dials to or from it fail with
// ErrPartitioned until healed. Healing does not resurrect closed
// connections; clients redial, as they would after a real partition.
//
// Addressing models the production pair: the coordinator listens on
// the wildcard ":443" (ListenAddr) and clients dial "ss-coord:443"
// (CoordAddr). A wildcard listen host ("", "0.0.0.0", "::") matches
// a dial to any host on that port, and conflicts with every other
// listener on the port — specific or wildcard, in either bind
// order — exactly as a real wildcard bind would. Distinct specific
// hosts on one port coexist; a dial prefers the exact specific
// listener and falls back to the wildcard.
//
// Identities are passed through transport.NormalizePeerIdentity at
// construction, so a tagged peer's UserLogin is blanked exactly as
// the real ConvertWhoIs blanks "tagged-devices" (O9).
package faketsnet

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"slot-sniper/internal/transport"
)

// ErrPartitioned is returned by Client.DialContext while either the
// dialing client or the target server is partitioned via
// Network.SetPartitioned.
var ErrPartitioned = errors.New("faketsnet: partitioned")

// ErrUnknownServer is returned by Client.DialContext when no server
// in the Network is listening on the dialed address.
var ErrUnknownServer = errors.New("faketsnet: unknown server")

// ErrAddrInUse is returned by Server.Listen when another listener in
// the Network already holds the address, or when a wildcard and a
// specific listener would share a port (in either bind order).
var ErrAddrInUse = errors.New("faketsnet: address already in use")

// Network is one fake tailnet. Servers and clients created from the
// same Network can reach each other; separate Networks are fully
// isolated. A Network is safe for concurrent use. Call Close when
// the test is done to tear down every listener and connection.
type Network struct {
	mu          sync.Mutex
	token       string
	seq         uint64
	listeners   map[string]*memListener
	identities  map[string]transport.PeerIdentity
	partitioned map[string]bool
	pairs       map[*connPair]struct{}
	closed      bool
}

// NewNetwork returns an empty fake tailnet.
func NewNetwork() *Network {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		// crypto/rand failure is unrecoverable for unique connIDs;
		// this is test infrastructure, so fail loudly.
		panic(fmt.Sprintf("faketsnet: crypto/rand: %v", err))
	}
	return &Network{
		token:       hex.EncodeToString(raw[:]),
		listeners:   make(map[string]*memListener),
		identities:  make(map[string]transport.PeerIdentity),
		partitioned: make(map[string]bool),
		pairs:       make(map[*connPair]struct{}),
	}
}

// NewServer creates a server peer with the given identity. The
// identity is normalized (tagged peers lose UserLogin, O9) and
// cloned; later mutation of the caller's struct or Tags slice has
// no effect. NodeID must be non-empty: it is the partition and
// binding key, and an empty one would collide across peers. Like
// httptest, misuse panics rather than silently modeling a broken
// tailnet.
func (n *Network) NewServer(identity transport.PeerIdentity) *Server {
	return &Server{
		network:   n,
		identity:  checkedIdentity(identity),
		listeners: make(map[*memListener]struct{}),
	}
}

// NewClient creates a client peer with the given identity (same
// normalization and NodeID rule as NewServer). By default the client
// requires tag:r-ss-coord from any server it dials (O7); use
// WithPinnedCoordNodeID to also pin the coordinator StableID.
func (n *Network) NewClient(identity transport.PeerIdentity, opts ...ClientOption) *Client {
	c := &Client{
		network:  n,
		identity: checkedIdentity(identity),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

func checkedIdentity(identity transport.PeerIdentity) transport.PeerIdentity {
	if identity.NodeID == "" {
		panic("faketsnet: PeerIdentity.NodeID must be non-empty")
	}
	return transport.NormalizePeerIdentity(identity)
}

// SetPartitioned partitions or heals a peer by NodeID. Partitioning
// takes effect immediately: every open connection involving that
// NodeID (as client or as server, pooled or in-flight) is closed
// before SetPartitioned returns, and subsequent dials involving it
// fail with ErrPartitioned. A dial racing SetPartitioned either
// registers before the partition snapshot (and is closed by it) or
// observes the flag (and is refused); it never slips a live
// connection past the partition. Healing only re-enables new dials.
func (n *Network) SetPartitioned(nodeID string, partitioned bool) {
	n.mu.Lock()
	if !partitioned {
		delete(n.partitioned, nodeID)
		n.mu.Unlock()
		return
	}
	n.partitioned[nodeID] = true
	var doomed []*connPair
	for pair := range n.pairs {
		if pair.clientNodeID == nodeID || pair.serverNodeID == nodeID {
			doomed = append(doomed, pair)
		}
	}
	n.mu.Unlock()
	for _, pair := range doomed {
		pair.close()
	}
}

// IsPartitioned reports whether nodeID is currently partitioned.
func (n *Network) IsPartitioned(nodeID string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.partitioned[nodeID]
}

// Close tears down the whole fake tailnet: listeners stop accepting,
// open connections are closed, and WhoIs stops resolving (fail
// closed). It is idempotent.
func (n *Network) Close() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil
	}
	n.closed = true
	listeners := make([]*memListener, 0, len(n.listeners))
	for _, l := range n.listeners {
		listeners = append(listeners, l)
	}
	pairs := make([]*connPair, 0, len(n.pairs))
	for pair := range n.pairs {
		pairs = append(pairs, pair)
	}
	n.identities = make(map[string]transport.PeerIdentity)
	n.mu.Unlock()
	for _, l := range listeners {
		_ = l.Close()
	}
	for _, pair := range pairs {
		pair.close()
	}
	return nil
}

// whoIs resolves a connID-bearing remote address to the identity
// registered for it at dial time.
func (n *Network) whoIs(remoteAddr string) (transport.PeerIdentity, error) {
	const prefix = "faketsnet://conn/"
	if !strings.HasPrefix(remoteAddr, prefix) {
		return transport.PeerIdentity{}, transport.ErrUnknownPeer
	}
	connID := strings.TrimPrefix(remoteAddr, prefix)
	if connID == "" || strings.Contains(connID, "/") {
		return transport.PeerIdentity{}, transport.ErrUnknownPeer
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	identity, ok := n.identities[connID]
	if !ok {
		return transport.PeerIdentity{}, transport.ErrUnknownPeer
	}
	return identity.Clone(), nil
}

func (n *Network) removePair(pair *connPair) {
	n.mu.Lock()
	delete(n.pairs, pair)
	n.mu.Unlock()
}

// closePairs closes every open pair matching pred. The snapshot is
// taken under the lock; closing happens outside it so conn Close
// callbacks (which deregister pairs) cannot deadlock.
func (n *Network) closePairs(pred func(*connPair) bool) {
	n.mu.Lock()
	var doomed []*connPair
	for pair := range n.pairs {
		if pred(pair) {
			doomed = append(doomed, pair)
		}
	}
	n.mu.Unlock()
	for _, pair := range doomed {
		pair.close()
	}
}

// Server is one fake tailnet server peer. It implements
// transport.ServerTransport and transport.WhoIsResolver.
type Server struct {
	network  *Network
	identity transport.PeerIdentity

	mu        sync.Mutex
	listeners map[*memListener]struct{}
	closed    bool
}

var (
	_ transport.ServerTransport = (*Server)(nil)
	_ transport.WhoIsResolver   = (*Server)(nil)
)

// Identity returns a copy of the server's (normalized) identity —
// the ServerIdentity clients verify against (O7).
func (s *Server) Identity() transport.PeerIdentity {
	return s.identity.Clone()
}

// Listen binds addr ("host:port", ":port", or bare "host" for port
// 443; host is case-insensitive) in the fake tailnet and returns
// the listener. A wildcard host ("", "0.0.0.0", "::" — production
// ListenAddr ":443") matches dials to any host on the port and
// conflicts with every other listener on that port; a specific
// host conflicts with an existing wildcard on its port and with
// the same specific address, but coexists with other specific
// hosts. Accepted connections carry a RemoteAddr embedding the
// dialing client's unique connID. ctx bounds the bind only;
// cancelling it later does not close the listener.
func (s *Server) Listen(ctx context.Context, addr string) (net.Listener, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	normalized, err := normalizeAddr(addr)
	if err != nil {
		return nil, err
	}
	host, port := splitNormalized(normalized)
	l := &memListener{
		network:  s.network,
		server:   s,
		addr:     normalized,
		host:     host,
		port:     port,
		acceptCh: make(chan net.Conn, 128),
		done:     make(chan struct{}),
	}
	n := s.network
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil, net.ErrClosed
	}
	for _, existing := range n.listeners {
		if existing.port == port && (host == "" || existing.host == "" || existing.host == host) {
			n.mu.Unlock()
			return nil, fmt.Errorf("%w: %s conflicts with %s", ErrAddrInUse, normalized, existing.addr)
		}
	}
	n.listeners[normalized] = l
	n.mu.Unlock()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = l.Close()
		return nil, net.ErrClosed
	}
	s.listeners[l] = struct{}{}
	s.mu.Unlock()
	return l, nil
}

// WhoIsResolver returns the resolver attributing accepted
// connections to their dialing peers. The Server itself is the
// resolver.
func (s *Server) WhoIsResolver() transport.WhoIsResolver { return s }

// WhoIs maps a remote address (r.RemoteAddr on an accepted
// connection) to the dialing client's identity. Any address that
// was not minted by a DialContext in this Network — garbage, a
// listen address, a connID from another Network — returns an error
// wrapping transport.ErrUnknownPeer.
func (s *Server) WhoIs(_ context.Context, remoteAddr string) (transport.PeerIdentity, error) {
	return s.network.whoIs(remoteAddr)
}

// Close stops the server: its listeners stop accepting and its open
// connections are closed. Other servers, even with the same NodeID
// (an impostor), are unaffected. Idempotent.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	listeners := make([]*memListener, 0, len(s.listeners))
	for l := range s.listeners {
		listeners = append(listeners, l)
	}
	s.listeners = make(map[*memListener]struct{})
	s.mu.Unlock()
	for _, l := range listeners {
		_ = l.Close()
	}
	s.network.closePairs(func(pair *connPair) bool { return pair.server == s })
	return nil
}

// ClientOption configures a Client at construction.
type ClientOption func(*Client)

// WithCoordExpectation sets the full coordinator expectation the
// client verifies on every dial (O7). An empty RequiredTag still
// means tag:r-ss-coord; the tag check cannot be disabled.
func WithCoordExpectation(expectation transport.CoordExpectation) ClientOption {
	return func(c *Client) { c.expectation = expectation }
}

// WithPinnedCoordNodeID pins the coordinator StableID the client
// requires, in addition to tag:r-ss-coord (O7).
func WithPinnedCoordNodeID(nodeID string) ClientOption {
	return func(c *Client) { c.expectation.PinnedNodeID = nodeID }
}

// WithExpectedCoordTag overrides the required coordinator tag
// (default tag:r-ss-coord). It exists for tests of the verification
// helper itself; production-shaped tests should keep the default.
func WithExpectedCoordTag(tag string) ClientOption {
	return func(c *Client) { c.expectation.RequiredTag = tag }
}

// Client is one fake tailnet client peer. It implements
// transport.ClientTransport. Each Client has its own HTTP
// connection pool, as separate executor/ctl nodes would.
type Client struct {
	network     *Network
	identity    transport.PeerIdentity
	expectation transport.CoordExpectation

	mu         sync.Mutex
	httpClient *http.Client
	closed     bool
}

var _ transport.ClientTransport = (*Client)(nil)

// Identity returns a copy of the client's (normalized) identity —
// what the server's WhoIs will report for its connections.
func (c *Client) Identity() transport.PeerIdentity {
	return c.identity.Clone()
}

// HTTPClient returns the client's shared HTTP client (same instance
// every call, so keep-alive pooling spans requests). Its transport
// dials through DialContext, so coordinator verification (O7) and
// partition behavior apply to every pooled connection.
func (c *Client) HTTPClient() *http.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.httpClient == nil {
		c.httpClient = &http.Client{
			Transport: &http.Transport{
				DialContext:         c.DialContext,
				MaxIdleConnsPerHost: 32,
				IdleConnTimeout:     90 * time.Second,
			},
		}
	}
	return c.httpClient
}

// DialContext dials the server listening on addr in the fake
// tailnet. network must be "tcp", "tcp4", "tcp6", or "" — the fake
// has no other protocols and refuses rather than pretending.
//
// Order of checks, all before any connection exists: partition
// (either end) -> server lookup -> coordinator identity
// verification (O7). An impostor is therefore refused without its
// listener ever accepting and without any bytes being sent. On
// success the connID -> client identity registration is already in
// place before the server end reaches the listener, so the server
// can WhoIs the connection the instant it accepts it; there is no
// registration race for a fast first request to lose.
func (c *Client) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6", "":
	default:
		return nil, fmt.Errorf("faketsnet: unsupported network %q", network)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	normalized, err := normalizeAddr(addr)
	if err != nil {
		return nil, err
	}

	n := c.network
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil, net.ErrClosed
	}
	c.mu.Lock()
	clientClosed := c.closed
	c.mu.Unlock()
	if clientClosed {
		n.mu.Unlock()
		return nil, net.ErrClosed
	}
	if n.partitioned[c.identity.NodeID] {
		n.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrPartitioned, c.identity.NodeID)
	}
	// Exact specific listener first, then the wildcard listener on
	// the port (production: Listen ":443", dial "ss-coord:443").
	// Conflict semantics guarantee both cannot exist on one port,
	// but exact-first keeps the rule obvious if that ever changes.
	listener, ok := n.listeners[normalized]
	if !ok {
		_, port := splitNormalized(normalized)
		listener, ok = n.listeners[net.JoinHostPort("", port)]
	}
	if !ok {
		n.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrUnknownServer, normalized)
	}
	server := listener.server
	if n.partitioned[server.identity.NodeID] {
		n.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrPartitioned, server.identity.NodeID)
	}
	if err := c.expectation.Verify(server.identity); err != nil {
		n.mu.Unlock()
		return nil, err
	}

	rawClient, rawServer := net.Pipe()
	n.seq++
	connID := n.token + "-" + strconv.FormatUint(n.seq, 10)
	n.identities[connID] = c.identity.Clone()
	pair := &connPair{
		network:      n,
		client:       c,
		server:       server,
		clientNodeID: c.identity.NodeID,
		serverNodeID: server.identity.NodeID,
		rawClient:    rawClient,
		rawServer:    rawServer,
		done:         make(chan struct{}),
	}
	n.pairs[pair] = struct{}{}
	clientEnd := &wrappedConn{
		Conn:   rawClient,
		pair:   pair,
		local:  fakeAddr{s: "faketsnet://conn/" + connID},
		remote: fakeAddr{s: normalized},
	}
	serverEnd := &wrappedConn{
		Conn: rawServer,
		pair: pair,
		// LocalAddr is the bound address (":443" for a wildcard
		// listener); the client's RemoteAddr stays the dialed
		// address ("ss-coord:443").
		local:  fakeAddr{s: listener.addr},
		remote: fakeAddr{s: "faketsnet://conn/" + connID},
	}
	n.mu.Unlock()

	// Hand the server end to the listener. A partition, close, or
	// ctx cancellation landing while the accept queue is full
	// aborts the dial instead of delivering a dead connection.
	select {
	case listener.acceptCh <- serverEnd:
		// If the listener closed concurrently, its drain may have
		// already run past this connection; do not hand back a
		// client end whose server end will never be accepted.
		// Likewise, a partition or close that landed while the
		// send was racing must not deliver a dead connection with
		// a nil error: both checks are re-run after the send.
		select {
		case <-pair.done:
			if n.IsPartitioned(c.identity.NodeID) || n.IsPartitioned(server.identity.NodeID) {
				return nil, fmt.Errorf("%w: %s", ErrPartitioned, c.identity.NodeID)
			}
			return nil, net.ErrClosed
		case <-listener.done:
			pair.close()
			return nil, fmt.Errorf("%w: %s", ErrUnknownServer, normalized)
		default:
		}
		return clientEnd, nil
	case <-pair.done:
		// Partitioned or closed mid-dial; pair.close already ran.
		if n.IsPartitioned(c.identity.NodeID) || n.IsPartitioned(server.identity.NodeID) {
			return nil, fmt.Errorf("%w: %s", ErrPartitioned, c.identity.NodeID)
		}
		return nil, net.ErrClosed
	case <-listener.done:
		pair.close()
		return nil, fmt.Errorf("%w: %s", ErrUnknownServer, normalized)
	case <-ctx.Done():
		pair.close()
		return nil, ctx.Err()
	}
}

// Close tears the client down: idle pooled connections are closed,
// open connections are closed, and later dials fail. Other clients,
// even with the same NodeID, are unaffected. Idempotent.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	httpClient := c.httpClient
	c.mu.Unlock()
	if httpClient != nil {
		httpClient.CloseIdleConnections()
	}
	c.network.closePairs(func(pair *connPair) bool { return pair.client == c })
	return nil
}

// connPair is one established fake connection: both pipe ends plus
// the identities of the peers holding them. Closing either end
// closes the pair — net.Pipe has no half-close, and neither does
// the partition model: a torn-down connection is gone for both
// sides, pooled or in-flight.
type connPair struct {
	network      *Network
	client       *Client
	server       *Server
	clientNodeID string
	serverNodeID string
	rawClient    net.Conn
	rawServer    net.Conn
	done         chan struct{}
	once         sync.Once
}

func (p *connPair) close() {
	p.once.Do(func() {
		close(p.done)
		_ = p.rawClient.Close()
		_ = p.rawServer.Close()
		p.network.removePair(p)
	})
}

// wrappedConn overrides the pipe's addresses with the connID-bearing
// fake addresses and routes Close through the pair.
type wrappedConn struct {
	net.Conn
	pair   *connPair
	local  fakeAddr
	remote fakeAddr
}

func (c *wrappedConn) LocalAddr() net.Addr  { return c.local }
func (c *wrappedConn) RemoteAddr() net.Addr { return c.remote }

func (c *wrappedConn) Close() error {
	c.pair.close()
	return nil
}

// fakeAddr is an immutable net.Addr. For a client connection the
// string is "faketsnet://conn/<connID>" — unique per connection,
// never reused, and the WhoIs lookup key. It deliberately contains
// no port: identity must never be keyed on one (B8).
type fakeAddr struct{ s string }

func (a fakeAddr) Network() string { return "faketsnet" }
func (a fakeAddr) String() string  { return a.s }

// memListener is the net.Pipe-backed listener for one bound address.
// host is "" for a wildcard listener; addr is the canonical
// normalized form (":443" for wildcard).
type memListener struct {
	network  *Network
	server   *Server
	addr     string
	host     string
	port     string
	acceptCh chan net.Conn
	done     chan struct{}

	mu     sync.Mutex
	closed bool
	once   sync.Once
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.acceptCh:
		l.mu.Lock()
		closed := l.closed
		l.mu.Unlock()
		if closed {
			_ = conn.Close()
			return nil, net.ErrClosed
		}
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *memListener) Close() error {
	l.once.Do(func() {
		l.mu.Lock()
		l.closed = true
		l.mu.Unlock()
		close(l.done)
		l.network.mu.Lock()
		if l.network.listeners[l.addr] == l {
			delete(l.network.listeners, l.addr)
		}
		l.network.mu.Unlock()
		// Close connections still queued for Accept so their
		// dialers and pairs do not leak.
		for {
			select {
			case conn := <-l.acceptCh:
				_ = conn.Close()
			default:
				return
			}
		}
	})
	return nil
}

func (l *memListener) Addr() net.Addr { return fakeAddr{s: l.addr} }

// normalizeAddr canonicalizes "host:port", ":port", or bare "host"
// (port 443) to lowercased "host:port" so Listen and DialContext
// agree on the registry key regardless of hostname case. Wildcard
// hosts ("", "0.0.0.0", "::") canonicalize to the empty host, so
// every wildcard spelling is the same listener key (":443") and
// conflicts with the others.
func normalizeAddr(addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", fmt.Errorf("faketsnet: empty address")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		// Maybe a bare host with no port.
		host, port, err = net.SplitHostPort(addr + ":443")
		if err != nil {
			return "", fmt.Errorf("faketsnet: invalid address %q", addr)
		}
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", fmt.Errorf("faketsnet: invalid port in address %q", addr)
	}
	host = strings.ToLower(host)
	if host == "0.0.0.0" || host == "::" {
		host = ""
	}
	return net.JoinHostPort(host, strconv.Itoa(portNum)), nil
}

// splitNormalized splits an address normalizeAddr produced. It
// cannot fail on such input; the zero values are returned only for
// defensive completeness.
func splitNormalized(normalized string) (host, port string) {
	host, port, err := net.SplitHostPort(normalized)
	if err != nil {
		return "", ""
	}
	return host, port
}
