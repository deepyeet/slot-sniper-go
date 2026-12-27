package faketsnet_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"slot-sniper/internal/testutil/faketsnet"
	"slot-sniper/internal/transport"
)

const coordAddr = "ss-coord:443"
const coordURL = "http://ss-coord:443/"

func coordIdentity() transport.PeerIdentity {
	return transport.PeerIdentity{
		NodeID:   "coord-stable-1",
		NodeName: "ss-coord",
		Tags:     []string{transport.TagCoord},
	}
}

func ownerIdentity() transport.PeerIdentity {
	return transport.PeerIdentity{
		NodeID:    "owner-stable-1",
		NodeName:  "owner-laptop",
		UserLogin: "owner@example.invalid",
	}
}

func execIdentity(nodeID string) transport.PeerIdentity {
	// UserLogin deliberately set to the tagged-devices literal:
	// construction must blank it (O9), so the server never sees it.
	return transport.PeerIdentity{
		NodeID:    nodeID,
		NodeName:  nodeID,
		UserLogin: "tagged-devices",
		Tags:      []string{transport.TagExec},
	}
}

func agentIdentity() transport.PeerIdentity {
	return transport.PeerIdentity{
		NodeID:   "agent-stable-1",
		NodeName: "agent-vm",
		Tags:     []string{transport.TagAgentCtl},
	}
}

// identityHandler echoes the WhoIs identity of the caller as
// "NodeID|UserLogin|tag1,tag2", or 401 if WhoIs fails.
func identityHandler(server *faketsnet.Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, err := server.WhoIsResolver().WhoIs(r.Context(), r.RemoteAddr)
		if err != nil {
			http.Error(w, "unknown peer", http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, "%s|%s|%s", identity.NodeID, identity.UserLogin, strings.Join(identity.Tags, ","))
	})
}

// serve starts an HTTP server for identity on coordAddr and returns
// the faketsnet server. The HTTP server is shut down via the
// Network cleanup registered by the caller.
func serve(t *testing.T, network *faketsnet.Network, identity transport.PeerIdentity, handler func(*faketsnet.Server) http.Handler) *faketsnet.Server {
	t.Helper()
	return serveOn(t, network, identity, coordAddr, handler)
}

// serveOn is serve with an explicit listen address (e.g. the
// production wildcard ":443").
func serveOn(t *testing.T, network *faketsnet.Network, identity transport.PeerIdentity, addr string, handler func(*faketsnet.Server) http.Handler) *faketsnet.Server {
	t.Helper()
	server := network.NewServer(identity)
	listener, err := server.Listen(context.Background(), addr)
	if err != nil {
		t.Fatalf("Listen(%s): %v", addr, err)
	}
	httpServer := &http.Server{Handler: handler(server)}
	go func() { _ = httpServer.Serve(listener) }()
	t.Cleanup(func() { _ = httpServer.Close() })
	return server
}

func doGet(client *faketsnet.Client, url string) (int, string, error) {
	resp, err := client.HTTPClient().Get(url)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(body), nil
}

func mustGet(t *testing.T, client *faketsnet.Client, url string) string {
	t.Helper()
	status, body, err := doGet(client, url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	if status != http.StatusOK {
		t.Fatalf("GET %s: status %d, body %q", url, status, body)
	}
	return body
}

// Three distinct peers firing concurrent pooled requests at one
// server must never see each other's identity (B8), and a tagged
// peer's login must arrive blanked (O9) while the owner's survives.
func TestIdentityIsolationConcurrentPooled(t *testing.T) {
	network := faketsnet.NewNetwork()
	t.Cleanup(func() { _ = network.Close() })
	serve(t, network, coordIdentity(), identityHandler)

	peers := []struct {
		client *faketsnet.Client
		want   string
	}{
		{network.NewClient(ownerIdentity()), "owner-stable-1|owner@example.invalid|"},
		{network.NewClient(execIdentity("exec-1")), "exec-1||tag:p-ss-exec"},
		{network.NewClient(agentIdentity()), "agent-stable-1||tag:p-ss-agent-ctl"},
	}

	const perPeer = 24
	var wg sync.WaitGroup
	errs := make(chan error, len(peers)*perPeer)
	for _, peer := range peers {
		for i := 0; i < perPeer; i++ {
			wg.Add(1)
			go func(client *faketsnet.Client, want string) {
				defer wg.Done()
				status, body, err := doGet(client, coordURL)
				if err != nil {
					errs <- err
					return
				}
				if status != http.StatusOK || body != want {
					errs <- fmt.Errorf("status %d body %q, want %q", status, body, want)
				}
			}(peer.client, peer.want)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// Every connection gets a unique connID RemoteAddr that is never
// reused: sequential short-lived connections from alternating peers
// (the port-reuse scenario, B8) each resolve to their own peer,
// including after the connection has closed.
func TestConnIDUniqueNoReuse(t *testing.T) {
	network := faketsnet.NewNetwork()
	t.Cleanup(func() { _ = network.Close() })

	var mu sync.Mutex
	var remoteAddrs []string
	server := serve(t, network, coordIdentity(), func(s *faketsnet.Server) http.Handler {
		inner := identityHandler(s)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			remoteAddrs = append(remoteAddrs, r.RemoteAddr)
			mu.Unlock()
			inner.ServeHTTP(w, r)
		})
	})

	clients := []*faketsnet.Client{
		network.NewClient(ownerIdentity()),
		network.NewClient(execIdentity("exec-1")),
	}
	wantNodeIDs := []string{"owner-stable-1", "exec-1"}

	const rounds = 10
	for i := 0; i < rounds; i++ {
		for j, client := range clients {
			req, err := http.NewRequest(http.MethodGet, coordURL, nil)
			if err != nil {
				t.Fatal(err)
			}
			// Force a fresh connection per request so connIDs
			// churn the way ephemeral ports would.
			req.Header.Set("Connection", "close")
			resp, err := client.HTTPClient().Do(req)
			if err != nil {
				t.Fatalf("round %d client %d: %v", i, j, err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatalf("round %d client %d: read: %v", i, j, err)
			}
			if !strings.HasPrefix(string(body), wantNodeIDs[j]+"|") {
				t.Fatalf("round %d client %d: body %q, want NodeID %s", i, j, body, wantNodeIDs[j])
			}
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(remoteAddrs) != rounds*len(clients) {
		t.Fatalf("recorded %d remote addrs, want %d", len(remoteAddrs), rounds*len(clients))
	}
	seen := make(map[string]bool, len(remoteAddrs))
	for i, addr := range remoteAddrs {
		if seen[addr] {
			t.Fatalf("remote addr %q reused at request %d", addr, i)
		}
		seen[addr] = true
		// The mapping survives connection close and still names
		// the original peer — never the next peer to dial.
		identity, err := server.WhoIs(context.Background(), addr)
		if err != nil {
			t.Fatalf("WhoIs(%q) after close: %v", addr, err)
		}
		if want := wantNodeIDs[i%len(clients)]; identity.NodeID != want {
			t.Fatalf("WhoIs(%q) = %s, want %s", addr, identity.NodeID, want)
		}
	}
}

func TestUnknownPeer(t *testing.T) {
	network := faketsnet.NewNetwork()
	t.Cleanup(func() { _ = network.Close() })
	server := serve(t, network, coordIdentity(), identityHandler)

	for _, addr := range []string{"", "garbage", coordAddr, "faketsnet://conn/", "faketsnet://conn/nope-1", "100.64.0.1:51234"} {
		if _, err := server.WhoIs(context.Background(), addr); !errors.Is(err, transport.ErrUnknownPeer) {
			t.Errorf("WhoIs(%q) err = %v, want ErrUnknownPeer", addr, err)
		}
	}

	// A connID minted by a different Network must not resolve here.
	other := faketsnet.NewNetwork()
	t.Cleanup(func() { _ = other.Close() })
	var foreignAddr string
	serve(t, other, coordIdentity(), func(s *faketsnet.Server) http.Handler {
		inner := identityHandler(s)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			foreignAddr = r.RemoteAddr
			inner.ServeHTTP(w, r)
		})
	})
	foreignClient := other.NewClient(execIdentity("exec-1"))
	mustGet(t, foreignClient, coordURL)
	if _, err := server.WhoIs(context.Background(), foreignAddr); !errors.Is(err, transport.ErrUnknownPeer) {
		t.Errorf("WhoIs(foreign %q) err = %v, want ErrUnknownPeer", foreignAddr, err)
	}

	// Dialing where nothing listens, and dialing a non-TCP network,
	// both fail rather than fabricating a connection.
	client := network.NewClient(execIdentity("exec-1"))
	if _, err := client.DialContext(context.Background(), "tcp", "no-such-host:443"); !errors.Is(err, faketsnet.ErrUnknownServer) {
		t.Errorf("dial unknown server err = %v, want ErrUnknownServer", err)
	}
	if _, err := client.DialContext(context.Background(), "udp", coordAddr); err == nil {
		t.Error("dial udp succeeded, want error")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.DialContext(ctx, "tcp", coordAddr); !errors.Is(err, context.Canceled) {
		t.Errorf("dial cancelled ctx err = %v, want context.Canceled", err)
	}
}

// O7: a server presenting the coordinator's hostname but the wrong
// tag, no tag, or the wrong pinned StableID is refused inside
// DialContext, before its handler ever runs.
func TestImpostorCoordinatorRefused(t *testing.T) {
	cases := []struct {
		name       string
		serverID   transport.PeerIdentity
		clientOpts []faketsnet.ClientOption
	}{
		{
			name:     "executor tag",
			serverID: transport.PeerIdentity{NodeID: "exec-9", NodeName: "ss-coord", Tags: []string{transport.TagExec}},
		},
		{
			name:     "untagged owner device",
			serverID: transport.PeerIdentity{NodeID: "owner-9", NodeName: "ss-coord", UserLogin: "owner@example.invalid"},
		},
		{
			name:       "coord tag wrong pinned StableID",
			serverID:   transport.PeerIdentity{NodeID: "coord-stable-2", NodeName: "ss-coord", Tags: []string{transport.TagCoord}},
			clientOpts: []faketsnet.ClientOption{faketsnet.WithPinnedCoordNodeID("coord-stable-1")},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			network := faketsnet.NewNetwork()
			t.Cleanup(func() { _ = network.Close() })
			var hits atomic.Int64
			serve(t, network, tc.serverID, func(s *faketsnet.Server) http.Handler {
				inner := identityHandler(s)
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					inner.ServeHTTP(w, r)
				})
			})
			client := network.NewClient(execIdentity("exec-1"), tc.clientOpts...)
			if _, _, err := doGet(client, coordURL); !errors.Is(err, transport.ErrImpostorCoordinator) {
				t.Fatalf("GET impostor err = %v, want ErrImpostorCoordinator", err)
			}
			if hits.Load() != 0 {
				t.Fatalf("impostor handler hit %d times, want 0", hits.Load())
			}
		})
	}

	// The pinned real coordinator is accepted.
	t.Run("pinned real coordinator accepted", func(t *testing.T) {
		network := faketsnet.NewNetwork()
		t.Cleanup(func() { _ = network.Close() })
		serve(t, network, coordIdentity(), identityHandler)
		client := network.NewClient(execIdentity("exec-1"),
			faketsnet.WithPinnedCoordNodeID("coord-stable-1"))
		if body := mustGet(t, client, coordURL); body != "exec-1||tag:p-ss-exec" {
			t.Fatalf("body %q", body)
		}
	})

	// Hostname takeover: the real coordinator goes away and an
	// impostor binds the same address. A client with a pooled
	// connection to the real coordinator must refuse the impostor
	// on redial, not silently start taking policy from it.
	t.Run("hostname takeover after real coordinator closes", func(t *testing.T) {
		network := faketsnet.NewNetwork()
		t.Cleanup(func() { _ = network.Close() })
		real := serve(t, network, coordIdentity(), identityHandler)
		client := network.NewClient(execIdentity("exec-1"),
			faketsnet.WithPinnedCoordNodeID("coord-stable-1"))
		mustGet(t, client, coordURL) // warm the pool

		if err := real.Close(); err != nil {
			t.Fatalf("real.Close: %v", err)
		}
		var hits atomic.Int64
		serve(t, network, transport.PeerIdentity{
			NodeID:   "coord-stable-2",
			NodeName: "ss-coord",
			Tags:     []string{transport.TagCoord},
		}, func(s *faketsnet.Server) http.Handler {
			inner := identityHandler(s)
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				inner.ServeHTTP(w, r)
			})
		})
		if _, _, err := doGet(client, coordURL); !errors.Is(err, transport.ErrImpostorCoordinator) {
			t.Fatalf("GET takeover impostor err = %v, want ErrImpostorCoordinator", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("impostor handler hit %d times, want 0", hits.Load())
		}
	})
}

// Partitioning exec-1 closes its pooled keep-alive connections and
// refuses new dials, while exec-2 keeps working; healing restores
// exec-1 via fresh connections.
func TestPartitionClosesPooledConns(t *testing.T) {
	network := faketsnet.NewNetwork()
	t.Cleanup(func() { _ = network.Close() })
	serve(t, network, coordIdentity(), identityHandler)
	exec1 := network.NewClient(execIdentity("exec-1"))
	exec2 := network.NewClient(execIdentity("exec-2"))

	mustGet(t, exec1, coordURL) // warm pooled conn
	mustGet(t, exec2, coordURL)

	// A raw open connection for exec-1 must die with the partition.
	raw, err := exec1.DialContext(context.Background(), "tcp", coordAddr)
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	defer raw.Close()

	network.SetPartitioned("exec-1", true)
	if !network.IsPartitioned("exec-1") {
		t.Fatal("IsPartitioned(exec-1) = false after SetPartitioned(true)")
	}

	_ = raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := raw.Read(make([]byte, 1)); err == nil {
		t.Fatal("raw conn still readable after partition")
	}
	if _, _, err := doGet(exec1, coordURL); !errors.Is(err, faketsnet.ErrPartitioned) {
		t.Fatalf("partitioned GET err = %v, want ErrPartitioned", err)
	}
	if _, err := exec1.DialContext(context.Background(), "tcp", coordAddr); !errors.Is(err, faketsnet.ErrPartitioned) {
		t.Fatalf("partitioned dial err = %v, want ErrPartitioned", err)
	}

	// exec-2 is unaffected, pooled conn and all.
	if body := mustGet(t, exec2, coordURL); body != "exec-2||tag:p-ss-exec" {
		t.Fatalf("exec-2 body %q", body)
	}

	network.SetPartitioned("exec-1", false)
	if body := mustGet(t, exec1, coordURL); body != "exec-1||tag:p-ss-exec" {
		t.Fatalf("healed exec-1 body %q", body)
	}
}

// Partitioning mid-request breaks the in-flight request promptly
// instead of letting it complete against a coordinator the executor
// is supposed to be cut off from.
func TestPartitionBreaksInFlight(t *testing.T) {
	network := faketsnet.NewNetwork()
	t.Cleanup(func() { _ = network.Close() })

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	serve(t, network, coordIdentity(), func(s *faketsnet.Server) http.Handler {
		inner := identityHandler(s)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/block" {
				once.Do(func() { close(entered) })
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
			}
			inner.ServeHTTP(w, r)
		})
	})
	exec1 := network.NewClient(execIdentity("exec-1"))
	exec2 := network.NewClient(execIdentity("exec-2"))

	result := make(chan error, 1)
	go func() {
		_, _, err := doGet(exec1, coordURL+"block")
		result <- err
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("handler never entered")
	}
	network.SetPartitioned("exec-1", true)
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("in-flight GET succeeded across partition")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight GET did not fail after partition")
	}
	close(release)

	// exec-2 still reaches the coordinator while exec-1 is cut off.
	if body := mustGet(t, exec2, coordURL); body != "exec-2||tag:p-ss-exec" {
		t.Fatalf("exec-2 body %q", body)
	}
	network.SetPartitioned("exec-1", false)
	mustGet(t, exec1, coordURL)
}

// Partitioning the coordinator's NodeID cuts off dials to it from
// every client.
func TestPartitionServerSide(t *testing.T) {
	network := faketsnet.NewNetwork()
	t.Cleanup(func() { _ = network.Close() })
	serve(t, network, coordIdentity(), identityHandler)
	exec1 := network.NewClient(execIdentity("exec-1"))
	mustGet(t, exec1, coordURL)

	network.SetPartitioned("coord-stable-1", true)
	if _, _, err := doGet(exec1, coordURL); !errors.Is(err, faketsnet.ErrPartitioned) {
		t.Fatalf("GET partitioned coordinator err = %v, want ErrPartitioned", err)
	}
	network.SetPartitioned("coord-stable-1", false)
	mustGet(t, exec1, coordURL)
}

// Concurrent dials/requests racing partition toggles: no deadlock,
// no identity bleed, and the client works after the final heal.
// Meaningful under -race on the Pi gate.
func TestConcurrentDialAndPartitionToggle(t *testing.T) {
	network := faketsnet.NewNetwork()
	t.Cleanup(func() { _ = network.Close() })
	serve(t, network, coordIdentity(), identityHandler)
	exec1 := network.NewClient(execIdentity("exec-1"))

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				status, body, err := doGet(exec1, coordURL)
				if err == nil && (status != http.StatusOK || body != "exec-1||tag:p-ss-exec") {
					t.Errorf("status %d body %q", status, body)
					return
				}
			}
		}()
	}
	for i := 0; i < 50; i++ {
		network.SetPartitioned("exec-1", i%2 == 0)
	}
	wg.Wait()
	network.SetPartitioned("exec-1", false)
	mustGet(t, exec1, coordURL)
}

func TestCloseSemantics(t *testing.T) {
	network := faketsnet.NewNetwork()
	server := serve(t, network, coordIdentity(), identityHandler)
	exec1 := network.NewClient(execIdentity("exec-1"))
	mustGet(t, exec1, coordURL)

	// Second listen on the same address is refused.
	other := network.NewServer(coordIdentity())
	if _, err := other.Listen(context.Background(), coordAddr); !errors.Is(err, faketsnet.ErrAddrInUse) {
		t.Fatalf("duplicate Listen err = %v, want ErrAddrInUse", err)
	}

	if err := exec1.Close(); err != nil {
		t.Fatalf("client Close: %v", err)
	}
	if err := exec1.Close(); err != nil {
		t.Fatalf("client second Close: %v", err)
	}
	if _, err := exec1.DialContext(context.Background(), "tcp", coordAddr); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("dial after client Close err = %v, want net.ErrClosed", err)
	}

	if err := server.Close(); err != nil {
		t.Fatalf("server Close: %v", err)
	}
	if err := server.Close(); err != nil {
		t.Fatalf("server second Close: %v", err)
	}
	exec2 := network.NewClient(execIdentity("exec-2"))
	if _, err := exec2.DialContext(context.Background(), "tcp", coordAddr); !errors.Is(err, faketsnet.ErrUnknownServer) {
		t.Fatalf("dial after server Close err = %v, want ErrUnknownServer", err)
	}

	if err := network.Close(); err != nil {
		t.Fatalf("network Close: %v", err)
	}
	if err := network.Close(); err != nil {
		t.Fatalf("network second Close: %v", err)
	}
	// WhoIs fails closed after Network.Close.
	if _, err := server.WhoIs(context.Background(), "faketsnet://conn/anything-1"); !errors.Is(err, transport.ErrUnknownPeer) {
		t.Fatalf("WhoIs after network Close err = %v, want ErrUnknownPeer", err)
	}
}

func TestEmptyNodeIDPanics(t *testing.T) {
	network := faketsnet.NewNetwork()
	defer func() { _ = network.Close() }()
	for _, makePeer := range []func(){
		func() { network.NewServer(transport.PeerIdentity{NodeName: "x"}) },
		func() { network.NewClient(transport.PeerIdentity{NodeName: "x"}) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Error("empty NodeID did not panic")
				}
			}()
			makePeer()
		}()
	}
}

// WhoIs returns a copy: mutating it must not corrupt the registry
// entry other requests authorize against.
func TestWhoIsReturnsCopy(t *testing.T) {
	network := faketsnet.NewNetwork()
	t.Cleanup(func() { _ = network.Close() })
	var remoteAddr string
	server := serve(t, network, coordIdentity(), func(s *faketsnet.Server) http.Handler {
		inner := identityHandler(s)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			remoteAddr = r.RemoteAddr
			inner.ServeHTTP(w, r)
		})
	})
	exec1 := network.NewClient(execIdentity("exec-1"))
	mustGet(t, exec1, coordURL)

	first, err := server.WhoIs(context.Background(), remoteAddr)
	if err != nil {
		t.Fatalf("WhoIs: %v", err)
	}
	first.Tags[0] = transport.TagCoord
	first.NodeID = "coord-stable-1"
	second, err := server.WhoIs(context.Background(), remoteAddr)
	if err != nil {
		t.Fatalf("WhoIs again: %v", err)
	}
	if second.NodeID != "exec-1" || len(second.Tags) != 1 || second.Tags[0] != transport.TagExec {
		t.Fatalf("registry corrupted via returned copy: %+v", second)
	}
}

// Production address pair (B-T21-2): the coordinator listens on the
// wildcard ":443" (ListenAddr) and clients dial "ss-coord:443"
// (CoordAddr). The wildcard must match any dial host on the port —
// the configured hostname, another hostname, a bare host, and the
// wildcard itself — while other ports stay unknown and identity
// resolution is unchanged.
func TestWildcardListenMatchesDialHost(t *testing.T) {
	network := faketsnet.NewNetwork()
	t.Cleanup(func() { _ = network.Close() })
	serveOn(t, network, coordIdentity(), ":443", identityHandler)
	exec1 := network.NewClient(execIdentity("exec-1"))

	for _, url := range []string{
		"http://ss-coord:443/",
		"http://SS-COORD:443/",
		"http://some-other-host:443/",
	} {
		if body := mustGet(t, exec1, url); body != "exec-1||tag:p-ss-exec" {
			t.Fatalf("GET %s body %q", url, body)
		}
	}
	// Raw dials: bare host (port 443 implied) and the wildcard
	// address itself reach the same listener.
	for _, addr := range []string{"ss-coord", ":443", "0.0.0.0:443"} {
		conn, err := exec1.DialContext(context.Background(), "tcp", addr)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		_ = conn.Close()
	}
	// A different port has no listener, wildcard or otherwise.
	if _, err := exec1.DialContext(context.Background(), "tcp", "ss-coord:8443"); !errors.Is(err, faketsnet.ErrUnknownServer) {
		t.Fatalf("dial ss-coord:8443 err = %v, want ErrUnknownServer", err)
	}
}

// Wildcard conflict semantics mirror a real bind: wildcard vs
// specific on one port conflicts in either order, wildcard vs
// wildcard conflicts across spellings, the same specific address
// conflicts, and distinct specific hosts on one port coexist and
// each receive only their own dials.
func TestWildcardListenConflicts(t *testing.T) {
	listen := func(t *testing.T, network *faketsnet.Network, addr string) error {
		t.Helper()
		server := network.NewServer(coordIdentity())
		listener, err := server.Listen(context.Background(), addr)
		if err == nil {
			t.Cleanup(func() { _ = listener.Close() })
		}
		return err
	}

	t.Run("wildcard then specific", func(t *testing.T) {
		network := faketsnet.NewNetwork()
		t.Cleanup(func() { _ = network.Close() })
		if err := listen(t, network, ":443"); err != nil {
			t.Fatalf("Listen(:443): %v", err)
		}
		if err := listen(t, network, coordAddr); !errors.Is(err, faketsnet.ErrAddrInUse) {
			t.Fatalf("Listen(ss-coord:443) after wildcard err = %v, want ErrAddrInUse", err)
		}
		// A wildcard on another port is fine.
		if err := listen(t, network, ":8443"); err != nil {
			t.Fatalf("Listen(:8443): %v", err)
		}
	})

	t.Run("specific then wildcard", func(t *testing.T) {
		network := faketsnet.NewNetwork()
		t.Cleanup(func() { _ = network.Close() })
		if err := listen(t, network, coordAddr); err != nil {
			t.Fatalf("Listen(ss-coord:443): %v", err)
		}
		for _, addr := range []string{":443", "0.0.0.0:443", "[::]:443"} {
			if err := listen(t, network, addr); !errors.Is(err, faketsnet.ErrAddrInUse) {
				t.Fatalf("Listen(%s) after specific err = %v, want ErrAddrInUse", addr, err)
			}
		}
	})

	t.Run("wildcard then wildcard spelling", func(t *testing.T) {
		network := faketsnet.NewNetwork()
		t.Cleanup(func() { _ = network.Close() })
		if err := listen(t, network, "0.0.0.0:443"); err != nil {
			t.Fatalf("Listen(0.0.0.0:443): %v", err)
		}
		if err := listen(t, network, ":443"); !errors.Is(err, faketsnet.ErrAddrInUse) {
			t.Fatalf("Listen(:443) after 0.0.0.0:443 err = %v, want ErrAddrInUse", err)
		}
	})

	t.Run("distinct specific hosts coexist", func(t *testing.T) {
		network := faketsnet.NewNetwork()
		t.Cleanup(func() { _ = network.Close() })
		serveOn(t, network, coordIdentity(), coordAddr, func(s *faketsnet.Server) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, "coord")
			})
		})
		other := transport.PeerIdentity{
			NodeID:   "coord-stable-2",
			NodeName: "ss-other",
			Tags:     []string{transport.TagCoord},
		}
		serveOn(t, network, other, "ss-other:443", func(s *faketsnet.Server) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, "other")
			})
		})
		if err := listen(t, network, coordAddr); !errors.Is(err, faketsnet.ErrAddrInUse) {
			t.Fatalf("duplicate Listen(ss-coord:443) err = %v, want ErrAddrInUse", err)
		}
		exec1 := network.NewClient(execIdentity("exec-1"))
		if body := mustGet(t, exec1, coordURL); body != "coord" {
			t.Fatalf("GET ss-coord body %q, want coord", body)
		}
		if body := mustGet(t, exec1, "http://ss-other:443/"); body != "other" {
			t.Fatalf("GET ss-other body %q, want other", body)
		}
		// With only specific listeners, an unrelated host and the
		// wildcard address itself stay unknown.
		if _, err := exec1.DialContext(context.Background(), "tcp", "no-such-host:443"); !errors.Is(err, faketsnet.ErrUnknownServer) {
			t.Fatalf("dial no-such-host:443 err = %v, want ErrUnknownServer", err)
		}
		if _, err := exec1.DialContext(context.Background(), "tcp", ":443"); !errors.Is(err, faketsnet.ErrUnknownServer) {
			t.Fatalf("dial :443 with only specific listeners err = %v, want ErrUnknownServer", err)
		}
	})

	// Closing the wildcard frees the port for a specific bind, and
	// vice versa.
	t.Run("close frees port", func(t *testing.T) {
		network := faketsnet.NewNetwork()
		t.Cleanup(func() { _ = network.Close() })
		server := network.NewServer(coordIdentity())
		listener, err := server.Listen(context.Background(), ":443")
		if err != nil {
			t.Fatalf("Listen(:443): %v", err)
		}
		if err := listener.Close(); err != nil {
			t.Fatalf("listener Close: %v", err)
		}
		if err := listen(t, network, coordAddr); err != nil {
			t.Fatalf("Listen(ss-coord:443) after wildcard Close: %v", err)
		}
	})
}

// Wildcard matching does not weaken O7: an impostor on the
// wildcard listen address is still refused inside DialContext
// when the client dials the coordinator hostname.
func TestWildcardImpostorRefused(t *testing.T) {
	network := faketsnet.NewNetwork()
	t.Cleanup(func() { _ = network.Close() })
	var hits atomic.Int64
	serveOn(t, network, transport.PeerIdentity{
		NodeID:   "exec-9",
		NodeName: "ss-coord",
		Tags:     []string{transport.TagExec},
	}, ":443", func(s *faketsnet.Server) http.Handler {
		inner := identityHandler(s)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			inner.ServeHTTP(w, r)
		})
	})
	exec1 := network.NewClient(execIdentity("exec-1"))
	if _, _, err := doGet(exec1, coordURL); !errors.Is(err, transport.ErrImpostorCoordinator) {
		t.Fatalf("GET wildcard impostor err = %v, want ErrImpostorCoordinator", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("impostor handler hit %d times, want 0", hits.Load())
	}
}
