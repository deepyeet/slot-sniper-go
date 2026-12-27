package loopback_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"slot-sniper/internal/transport"
	"slot-sniper/internal/transport/loopback"
)

// unsetAuthKey removes TS_AUTHKEY for the test (restoring it after),
// so guard tests control its presence explicitly. Tests in this
// package must not run in parallel: the guard reads process env.
func unsetAuthKey(t *testing.T) {
	t.Helper()
	if value, present := os.LookupEnv("TS_AUTHKEY"); present {
		if err := os.Unsetenv("TS_AUTHKEY"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Setenv("TS_AUTHKEY", value) })
	}
}

// absentStateDir returns a tsnet_state_dir path that does not exist.
func absentStateDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "tsnet-state")
}

func discardLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func testPeers() map[string]transport.PeerIdentity {
	return map[string]transport.PeerIdentity{
		"owner": {
			NodeID:    "owner-stable-1",
			NodeName:  "owner-laptop",
			UserLogin: "owner@example.invalid",
		},
		// Tagged with the tagged-devices literal: construction
		// must blank the login (O9).
		"exec-1": {
			NodeID:    "exec-1",
			NodeName:  "exec-1",
			UserLogin: "tagged-devices",
			Tags:      []string{transport.TagExec},
		},
		"agent-ctl": {
			NodeID:   "agent-stable-1",
			NodeName: "agent-vm",
			Tags:     []string{transport.TagAgentCtl},
		},
	}
}

func newServer(t *testing.T) (*loopback.Server, string) {
	t.Helper()
	unsetAuthKey(t)
	stateDir := absentStateDir(t)
	server, err := loopback.NewServer(loopback.ServerConfig{
		Peers:         testPeers(),
		TSNetStateDir: stateDir,
		Logger:        discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return server, stateDir
}

func newClient(t *testing.T, peerID, stateDir string) *loopback.Client {
	t.Helper()
	client, err := loopback.NewClient(loopback.ClientConfig{
		PeerID:        peerID,
		TSNetStateDir: stateDir,
		Logger:        discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewClient(%s): %v", peerID, err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// identityHandler echoes the WhoIs identity as
// "NodeID|UserLogin|tag1,tag2", 401 if WhoIs fails, and records
// whether the peer-ID header leaked past Wrap.
func identityHandler(server *loopback.Server, hits *atomic.Int64, headerLeaked *atomic.Bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get(loopback.HeaderPeerID) != "" {
			headerLeaked.Store(true)
		}
		identity, err := server.WhoIsResolver().WhoIs(r.Context(), r.RemoteAddr)
		if err != nil {
			http.Error(w, "unknown peer", http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, "%s|%s|%s", identity.NodeID, identity.UserLogin, strings.Join(identity.Tags, ","))
	})
}

// serveLoopback starts server.Wrap(identityHandler) on an ephemeral
// 127.0.0.1 port and returns the base URL.
func serveLoopback(t *testing.T, server *loopback.Server, hits *atomic.Int64, headerLeaked *atomic.Bool) string {
	t.Helper()
	listener, err := server.Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	httpServer := &http.Server{Handler: server.Wrap(identityHandler(server, hits, headerLeaked))}
	go func() { _ = httpServer.Serve(listener) }()
	t.Cleanup(func() { _ = httpServer.Close() })
	return "http://" + listener.Addr().String() + "/"
}

func doGet(client *http.Client, url string) (int, string, error) {
	resp, err := client.Get(url)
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

func mustGet(t *testing.T, client *http.Client, url, want string) {
	t.Helper()
	status, body, err := doGet(client, url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	if status != http.StatusOK || body != want {
		t.Fatalf("GET %s: status %d body %q, want 200 %q", url, status, body, want)
	}
}

// The guard refuses startup when TS_AUTHKEY is present at all —
// a real key or an empty leftover — for both server and client,
// and never echoes the key value into the error.
func TestGuardRefusesTSAuthKey(t *testing.T) {
	for _, value := range []string{"tskey-api-SECRETVALUE", ""} {
		t.Run(fmt.Sprintf("value %q", value), func(t *testing.T) {
			unsetAuthKey(t)
			t.Setenv("TS_AUTHKEY", value)
			stateDir := absentStateDir(t)

			_, err := loopback.NewServer(loopback.ServerConfig{
				Peers: testPeers(), TSNetStateDir: stateDir, Logger: discardLogger(),
			})
			if !errors.Is(err, loopback.ErrGuardRefused) {
				t.Fatalf("NewServer err = %v, want ErrGuardRefused", err)
			}
			if value != "" && strings.Contains(err.Error(), value) {
				t.Fatalf("NewServer error leaks TS_AUTHKEY value: %v", err)
			}

			_, err = loopback.NewClient(loopback.ClientConfig{
				PeerID: "exec-1", TSNetStateDir: stateDir, Logger: discardLogger(),
			})
			if !errors.Is(err, loopback.ErrGuardRefused) {
				t.Fatalf("NewClient err = %v, want ErrGuardRefused", err)
			}
			if value != "" && strings.Contains(err.Error(), value) {
				t.Fatalf("NewClient error leaks TS_AUTHKEY value: %v", err)
			}
		})
	}
}

// The guard refuses startup when tsnet_state_dir exists in any
// form — directory, file, or dangling symlink — and when the path
// is omitted from config entirely.
func TestGuardRefusesExistingStateDir(t *testing.T) {
	unsetAuthKey(t)

	t.Run("directory", func(t *testing.T) {
		stateDir := filepath.Join(t.TempDir(), "tsnet-state")
		if err := os.Mkdir(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := loopback.NewServer(loopback.ServerConfig{
			Peers: testPeers(), TSNetStateDir: stateDir, Logger: discardLogger(),
		}); !errors.Is(err, loopback.ErrGuardRefused) {
			t.Fatalf("NewServer err = %v, want ErrGuardRefused", err)
		}
		if _, err := loopback.NewClient(loopback.ClientConfig{
			PeerID: "exec-1", TSNetStateDir: stateDir, Logger: discardLogger(),
		}); !errors.Is(err, loopback.ErrGuardRefused) {
			t.Fatalf("NewClient err = %v, want ErrGuardRefused", err)
		}
	})

	t.Run("file", func(t *testing.T) {
		stateDir := filepath.Join(t.TempDir(), "tsnet-state")
		if err := os.WriteFile(stateDir, []byte("state"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loopback.NewServer(loopback.ServerConfig{
			Peers: testPeers(), TSNetStateDir: stateDir, Logger: discardLogger(),
		}); !errors.Is(err, loopback.ErrGuardRefused) {
			t.Fatalf("NewServer err = %v, want ErrGuardRefused", err)
		}
	})

	t.Run("dangling symlink", func(t *testing.T) {
		stateDir := filepath.Join(t.TempDir(), "tsnet-state")
		if err := os.Symlink(filepath.Join(t.TempDir(), "nowhere"), stateDir); err != nil {
			t.Fatal(err)
		}
		if _, err := loopback.NewServer(loopback.ServerConfig{
			Peers: testPeers(), TSNetStateDir: stateDir, Logger: discardLogger(),
		}); !errors.Is(err, loopback.ErrGuardRefused) {
			t.Fatalf("NewServer err = %v, want ErrGuardRefused", err)
		}
	})

	t.Run("omitted", func(t *testing.T) {
		if _, err := loopback.NewServer(loopback.ServerConfig{
			Peers: testPeers(), Logger: discardLogger(),
		}); !errors.Is(err, loopback.ErrGuardRefused) {
			t.Fatalf("NewServer err = %v, want ErrGuardRefused", err)
		}
		if _, err := loopback.NewClient(loopback.ClientConfig{
			PeerID: "exec-1", Logger: discardLogger(),
		}); !errors.Is(err, loopback.ErrGuardRefused) {
			t.Fatalf("NewClient err = %v, want ErrGuardRefused", err)
		}
	})
}

func TestInvalidConfig(t *testing.T) {
	unsetAuthKey(t)
	stateDir := absentStateDir(t)

	serverCases := []struct {
		name  string
		peers map[string]transport.PeerIdentity
	}{
		{"no peers", nil},
		{"empty peer ID", map[string]transport.PeerIdentity{"": {NodeID: "n1"}}},
		{"peer ID with space", map[string]transport.PeerIdentity{"exec 1": {NodeID: "n1"}}},
		{"empty NodeID", map[string]transport.PeerIdentity{"exec-1": {NodeName: "x"}}},
		{"duplicate NodeID", map[string]transport.PeerIdentity{
			"a": {NodeID: "same"}, "b": {NodeID: "same"},
		}},
	}
	for _, tc := range serverCases {
		t.Run("server/"+tc.name, func(t *testing.T) {
			if _, err := loopback.NewServer(loopback.ServerConfig{
				Peers: tc.peers, TSNetStateDir: stateDir, Logger: discardLogger(),
			}); !errors.Is(err, loopback.ErrInvalidConfig) {
				t.Fatalf("NewServer err = %v, want ErrInvalidConfig", err)
			}
		})
	}
	for _, peerID := range []string{"", "exec 1", "exec/1"} {
		t.Run("client/peer "+peerID, func(t *testing.T) {
			if _, err := loopback.NewClient(loopback.ClientConfig{
				PeerID: peerID, TSNetStateDir: stateDir, Logger: discardLogger(),
			}); !errors.Is(err, loopback.ErrInvalidConfig) {
				t.Fatalf("NewClient err = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

// Construction logs the loud warning for both roles; there is no
// quiet mode.
func TestLoudWarningLogged(t *testing.T) {
	unsetAuthKey(t)
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	stateDir := absentStateDir(t)

	server, err := loopback.NewServer(loopback.ServerConfig{
		Peers: testPeers(), TSNetStateDir: stateDir, Logger: logger,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = server.Close() }()
	client, err := loopback.NewClient(loopback.ClientConfig{
		PeerID: "exec-1", TSNetStateDir: stateDir, Logger: logger,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	out := buf.String()
	if strings.Count(out, "UNSAFE LOOPBACK TEST TRANSPORT") != 2 {
		t.Fatalf("warning logged %d times, want 2 (server+client):\n%s",
			strings.Count(out, "UNSAFE LOOPBACK TEST TRANSPORT"), out)
	}
	if !strings.Contains(out, loopback.HeaderPeerID) {
		t.Fatalf("warning does not name the identity header:\n%s", out)
	}
}

// End to end: three synthetic peers over real 127.0.0.1 HTTP each
// resolve to their own identity (tagged login blanked, O9), the
// header is stripped before the handler, and concurrent pooled
// requests do not bleed identity.
func TestIdentityRoundTrip(t *testing.T) {
	server, stateDir := newServer(t)
	var hits atomic.Int64
	var headerLeaked atomic.Bool
	url := serveLoopback(t, server, &hits, &headerLeaked)

	peers := []struct {
		client *loopback.Client
		want   string
	}{
		{newClient(t, "owner", stateDir), "owner-stable-1|owner@example.invalid|"},
		{newClient(t, "exec-1", stateDir), "exec-1||tag:p-ss-exec"},
		{newClient(t, "agent-ctl", stateDir), "agent-stable-1||tag:p-ss-agent-ctl"},
	}
	for _, peer := range peers {
		mustGet(t, peer.client.HTTPClient(), url, peer.want)
	}

	const perPeer = 16
	var wg sync.WaitGroup
	errs := make(chan error, len(peers)*perPeer)
	for _, peer := range peers {
		for i := 0; i < perPeer; i++ {
			wg.Add(1)
			go func(client *loopback.Client, want string) {
				defer wg.Done()
				status, body, err := doGet(client.HTTPClient(), url)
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
	if headerLeaked.Load() {
		t.Fatal("X-Test-Peer-ID header reached the handler; Wrap must strip it")
	}
}

// Listen binds 127.0.0.1 only: the production empty-host shape
// (":port") is rewritten to 127.0.0.1, and every other host —
// wildcard, IPv6 loopback, names, other loopback addresses — is
// refused.
func TestListenBindsLoopbackOnly(t *testing.T) {
	server, stateDir := newServer(t)
	var hits atomic.Int64
	var headerLeaked atomic.Bool

	listener, err := server.Listen(context.Background(), ":0")
	if err != nil {
		t.Fatalf("Listen(:0): %v", err)
	}
	host, _, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if host != "127.0.0.1" {
		t.Fatalf("Listen(:0) bound host %q, want 127.0.0.1", host)
	}
	httpServer := &http.Server{Handler: server.Wrap(identityHandler(server, &hits, &headerLeaked))}
	go func() { _ = httpServer.Serve(listener) }()
	t.Cleanup(func() { _ = httpServer.Close() })
	client := newClient(t, "exec-1", stateDir)
	mustGet(t, client.HTTPClient(), "http://"+listener.Addr().String()+"/", "exec-1||tag:p-ss-exec")

	for _, addr := range []string{
		"0.0.0.0:0", "[::]:0", "[::1]:0", "localhost:0",
		"127.0.0.2:0", "192.168.1.1:0", "ss-coord:443",
		"127.0.0.1", "127.0.0.1:http", "127.0.0.1:99999", "",
	} {
		if _, err := server.Listen(context.Background(), addr); !errors.Is(err, loopback.ErrNonLoopbackAddr) {
			t.Errorf("Listen(%q) err = %v, want ErrNonLoopbackAddr", addr, err)
		}
	}
}

// Wrap rejects missing, unknown, and duplicated peer IDs and
// non-loopback remotes with 401, without calling the handler; and
// WhoIs without Wrap attributes nothing.
func TestWrapRejectsBadPeerClaims(t *testing.T) {
	server, _ := newServer(t)
	var hits atomic.Int64
	var headerLeaked atomic.Bool
	url := serveLoopback(t, server, &hits, &headerLeaked)
	raw := &http.Client{Timeout: 5 * time.Second}

	get := func(t *testing.T, mutate func(*http.Request)) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if mutate != nil {
			mutate(req)
		}
		resp, err := raw.Do(req)
		if err != nil {
			t.Fatalf("raw GET: %v", err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}

	if status := get(t, nil); status != http.StatusUnauthorized {
		t.Errorf("no header: status %d, want 401", status)
	}
	if status := get(t, func(r *http.Request) {
		r.Header.Set(loopback.HeaderPeerID, "no-such-peer")
	}); status != http.StatusUnauthorized {
		t.Errorf("unknown peer: status %d, want 401", status)
	}
	if status := get(t, func(r *http.Request) {
		r.Header.Add(loopback.HeaderPeerID, "owner")
		r.Header.Add(loopback.HeaderPeerID, "exec-1")
	}); status != http.StatusUnauthorized {
		t.Errorf("duplicate header: status %d, want 401", status)
	}
	if hits.Load() != 0 {
		t.Fatalf("handler hit %d times on rejected claims, want 0", hits.Load())
	}

	// Non-loopback RemoteAddr is rejected even with a valid claim
	// (exercised directly: a real non-loopback peer cannot reach
	// the 127.0.0.1 listener).
	handler := server.Wrap(identityHandler(server, &hits, &headerLeaked))
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
	req.RemoteAddr = "192.168.1.5:12345"
	req.Header.Set(loopback.HeaderPeerID, "owner")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("non-loopback remote: status %d, want 401", rec.Code)
	}
	if hits.Load() != 0 {
		t.Fatalf("handler hit %d times, want 0", hits.Load())
	}

	// WhoIs without Wrap (no identity in ctx) fails closed, as
	// does WhoIs with a non-loopback remote address.
	if _, err := server.WhoIs(context.Background(), "127.0.0.1:12345"); !errors.Is(err, transport.ErrUnknownPeer) {
		t.Errorf("WhoIs without Wrap err = %v, want ErrUnknownPeer", err)
	}
}

// The client stamps its own peer ID over any pre-existing header
// and refuses to dial anything but literal 127.0.0.1 over plain
// http — a tailnet hostname or https URL fails before any dial.
func TestClientStampsHeaderAndRefusesNonLoopback(t *testing.T) {
	server, stateDir := newServer(t)
	var hits atomic.Int64
	var headerLeaked atomic.Bool
	url := serveLoopback(t, server, &hits, &headerLeaked)
	client := newClient(t, "exec-1", stateDir)

	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(loopback.HeaderPeerID, "owner")
	resp, err := client.HTTPClient().Do(req)
	if err != nil {
		t.Fatalf("GET with preset header: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "exec-1||tag:p-ss-exec" {
		t.Fatalf("body %q, want exec-1 identity (client header must overwrite)", body)
	}
	if got := req.Header.Get(loopback.HeaderPeerID); got != "owner" {
		t.Fatalf("caller request mutated: header = %q, want owner", got)
	}

	for _, badURL := range []string{
		"http://ss-coord:443/",
		"http://localhost:443/",
		"http://[::1]:443/",
		"http://127.0.0.2:443/",
		"https://127.0.0.1:443/",
	} {
		if _, _, err := doGet(client.HTTPClient(), badURL); err == nil {
			t.Errorf("GET %s succeeded, want refusal", badURL)
		}
	}
}

// The guard is not startup-only: a state dir or TS_AUTHKEY
// appearing after construction stops both sides. The server is
// probed with a raw client so its 503 is observed independently of
// the loopback client's own refusal.
func TestGuardRecheckedAfterStartup(t *testing.T) {
	t.Run("state dir appears", func(t *testing.T) {
		server, stateDir := newServer(t)
		var hits atomic.Int64
		var headerLeaked atomic.Bool
		url := serveLoopback(t, server, &hits, &headerLeaked)
		client := newClient(t, "exec-1", stateDir)
		mustGet(t, client.HTTPClient(), url, "exec-1||tag:p-ss-exec")

		if err := os.Mkdir(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, _, err := doGet(client.HTTPClient(), url); err == nil ||
			!strings.Contains(err.Error(), "guard refused") {
			t.Fatalf("client GET after state dir appeared err = %v, want guard refusal", err)
		}
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(loopback.HeaderPeerID, "exec-1")
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatalf("raw GET after state dir appeared: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("server status after state dir appeared = %d, want 503", resp.StatusCode)
		}
		if _, err := server.Listen(context.Background(), "127.0.0.1:0"); !errors.Is(err, loopback.ErrGuardRefused) {
			t.Fatalf("Listen after state dir appeared err = %v, want ErrGuardRefused", err)
		}
	})

	t.Run("TS_AUTHKEY appears", func(t *testing.T) {
		server, stateDir := newServer(t)
		var hits atomic.Int64
		var headerLeaked atomic.Bool
		url := serveLoopback(t, server, &hits, &headerLeaked)
		client := newClient(t, "exec-1", stateDir)
		mustGet(t, client.HTTPClient(), url, "exec-1||tag:p-ss-exec")

		t.Setenv("TS_AUTHKEY", "tskey-api-late")
		if _, _, err := doGet(client.HTTPClient(), url); err == nil ||
			!strings.Contains(err.Error(), "guard refused") {
			t.Fatalf("client GET after TS_AUTHKEY appeared err = %v, want guard refusal", err)
		}
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(loopback.HeaderPeerID, "exec-1")
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatalf("raw GET after TS_AUTHKEY appeared: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("server status after TS_AUTHKEY appeared = %d, want 503", resp.StatusCode)
		}
	})
}

func TestCloseSemantics(t *testing.T) {
	server, stateDir := newServer(t)
	var hits atomic.Int64
	var headerLeaked atomic.Bool
	url := serveLoopback(t, server, &hits, &headerLeaked)
	client := newClient(t, "exec-1", stateDir)
	mustGet(t, client.HTTPClient(), url, "exec-1||tag:p-ss-exec")

	if err := client.Close(); err != nil {
		t.Fatalf("client Close: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("client second Close: %v", err)
	}
	if _, _, err := doGet(client.HTTPClient(), url); err == nil {
		t.Fatal("GET after client Close succeeded")
	}

	// An open raw connection dies with Server.Close.
	host := strings.TrimPrefix(strings.TrimSuffix(url, "/"), "http://")
	rawConn, err := net.DialTimeout("tcp", host, 5*time.Second)
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	defer rawConn.Close()
	if err := server.Close(); err != nil {
		t.Fatalf("server Close: %v", err)
	}
	if err := server.Close(); err != nil {
		t.Fatalf("server second Close: %v", err)
	}
	_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := rawConn.Read(make([]byte, 1)); err == nil {
		t.Fatal("raw conn still readable after server Close")
	}
	if _, err := server.Listen(context.Background(), "127.0.0.1:0"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Listen after Close err = %v, want net.ErrClosed", err)
	}
}
