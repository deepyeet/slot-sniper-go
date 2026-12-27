package tsnettransport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"slot-sniper/internal/transport"
)

// fakeBackend is the offline tsBackend: every invariant is tested
// against it, in both build flavors, with no enrollment, no auth
// key, and no tailnet. It records call order and the Up deadline,
// can block Up until ctx cancellation, and serves WhoIs from a
// table keyed by remote address (falling back to defaultPeer).
type fakeBackend struct {
	mu          sync.Mutex
	calls       []string
	upDeadline  time.Time
	upHasDL     bool
	upBlock     bool // block Up until ctx done, then return ctx.Err()
	upErr       error
	peers       map[string]transport.PeerIdentity
	defaultPeer *transport.PeerIdentity
	whoIsErr    error
	dialTarget  string // real TCP target for Dial (httptest server)
	closed      bool
	lastConn    *trackedTestConn
}

func (f *fakeBackend) record(call string) {
	f.mu.Lock()
	f.calls = append(f.calls, call)
	f.mu.Unlock()
}

func (f *fakeBackend) callLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeBackend) Up(ctx context.Context) error {
	f.record("up")
	f.mu.Lock()
	f.upDeadline, f.upHasDL = ctx.Deadline()
	block, upErr := f.upBlock, f.upErr
	f.mu.Unlock()
	if block {
		<-ctx.Done()
		return ctx.Err()
	}
	return upErr
}

func (f *fakeBackend) Listen(network, addr string) (net.Listener, error) {
	f.record("listen")
	return net.Listen("tcp", "127.0.0.1:0")
}

func (f *fakeBackend) ListenTLS(network, addr string) (net.Listener, error) {
	f.record("listenTLS")
	return net.Listen("tcp", "127.0.0.1:0")
}

func (f *fakeBackend) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	f.record("dial:" + addr)
	target := f.dialTarget
	if target == "" {
		target = addr
	}
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	conn := &trackedTestConn{Conn: raw}
	f.mu.Lock()
	f.lastConn = conn
	f.mu.Unlock()
	return conn, nil
}

func (f *fakeBackend) WhoIs(ctx context.Context, remoteAddr string) (transport.PeerIdentity, error) {
	f.record("whois:" + remoteAddr)
	if f.whoIsErr != nil {
		return transport.PeerIdentity{}, f.whoIsErr
	}
	if peer, ok := f.peers[remoteAddr]; ok {
		return peer, nil
	}
	if f.defaultPeer != nil {
		return *f.defaultPeer, nil
	}
	return transport.PeerIdentity{}, errors.New("fake: unknown peer")
}

func (f *fakeBackend) Close() error {
	f.record("close")
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	return nil
}

// trackedTestConn records whether the transport closed it (the
// impostor-coordinator path must).
type trackedTestConn struct {
	net.Conn
	mu     sync.Mutex
	closed bool
}

func (c *trackedTestConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return c.Conn.Close()
}

func (c *trackedTestConn) wasClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// enrolledStateDir returns a temp state dir containing a plausible
// existing node state file, i.e. a node the owner already enrolled.
func enrolledStateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "tsnet-state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, stateFileName), []byte(`{"fake":"state"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// clearEnrollmentEnv blanks every enrollment-affecting variable
// the guard consults, so ambient environment on the test host can
// neither refuse construction nor leak into a later subtest.
// Empty is treated as unset by checkEnrollment (and by tsnet).
func clearEnrollmentEnv(t *testing.T) {
	t.Helper()
	for _, name := range enrollmentCredentialEnv {
		t.Setenv(name, "")
	}
	for _, name := range alwaysRefusedEnv {
		t.Setenv(name, "")
	}
}

func serverConfig(t *testing.T) Config {
	t.Helper()
	clearEnrollmentEnv(t)
	return Config{Role: RoleCoord, Hostname: "ss-coord", StateDir: enrolledStateDir(t)}
}

func clientConfig(t *testing.T) Config {
	t.Helper()
	clearEnrollmentEnv(t)
	return Config{
		Role:      RoleExec,
		Hostname:  "ss-exec-1",
		StateDir:  enrolledStateDir(t),
		CoordAddr: "ss-coord.example.ts.net:443",
	}
}

func coordPeer() transport.PeerIdentity {
	return transport.PeerIdentity{
		NodeID:   "coord-stable-id",
		NodeName: "ss-coord",
		Tags:     []string{transport.TagCoord},
	}
}

func TestConvertWhoIsTaggedDevicesBlanked(t *testing.T) {
	// O9: tagged node, "tagged-devices" login — blanked.
	got, err := convertWhoIs(rawWhoIs{
		NodeID: "exec-1", NodeName: "ss-exec-1",
		UserLogin: "tagged-devices", Tags: []string{transport.TagExec},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.UserLogin != "" || got.NodeID != "exec-1" || !got.HasTag(transport.TagExec) {
		t.Fatalf("tagged convert = %+v, want blank login, exec tag kept", got)
	}
	// Any login on a tagged node is blanked, not just the literal.
	got, err = convertWhoIs(rawWhoIs{
		NodeID: "exec-1", UserLogin: "owner@example.invalid",
		Tags: []string{transport.TagExec},
	})
	if err != nil || got.UserLogin != "" {
		t.Fatalf("tagged real login = %+v, %v; want blank", got, err)
	}
	// Untagged owner device keeps its login.
	got, err = convertWhoIs(rawWhoIs{NodeID: "owner-1", UserLogin: "owner@example.invalid"})
	if err != nil || got.UserLogin != "owner@example.invalid" {
		t.Fatalf("owner convert = %+v, %v; want login kept", got, err)
	}
	// No StableID: unknown peer, never a guessed identity.
	if _, err := convertWhoIs(rawWhoIs{UserLogin: "owner@example.invalid"}); !errors.Is(err, transport.ErrUnknownPeer) {
		t.Fatalf("empty NodeID err = %v, want ErrUnknownPeer", err)
	}
}

func TestNoStateKeyRefusedWithoutEnroll(t *testing.T) {
	cfg := clientConfig(t)
	cfg.StateDir = filepath.Join(t.TempDir(), "never-enrolled")
	if _, err := newClientTransportWithBackend(cfg, &fakeBackend{}, nil); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("no state err = %v, want ErrNotEnrolled", err)
	}
	// The refusal must not create the state dir as a side effect:
	// prep/ordinary starts touch nothing.
	if _, err := os.Lstat(cfg.StateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state dir created by refused start: %v", err)
	}
	// Explicit AllowEnroll (owner --enroll, live build) passes the
	// guard against the fake backend and creates a private dir.
	cfg.AllowEnroll = true
	client, err := newClientTransportWithBackend(cfg, &fakeBackend{}, nil)
	if err != nil {
		t.Fatalf("AllowEnroll construction: %v", err)
	}
	defer client.Close()
	if runtime.GOOS != "windows" {
		info, err := os.Stat(cfg.StateDir)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("created state dir perm = %v, want 0700", info.Mode().Perm())
		}
	}
}

func TestEmptyOrSymlinkStateRefusedWithoutEnroll(t *testing.T) {
	for _, setup := range []struct {
		name string
		make func(t *testing.T, dir string)
	}{
		{"empty file", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, stateFileName), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"directory", func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, stateFileName), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(setup.name, func(t *testing.T) {
			cfg := clientConfig(t)
			if err := os.Remove(filepath.Join(cfg.StateDir, stateFileName)); err != nil {
				t.Fatal(err)
			}
			setup.make(t, cfg.StateDir)
			if _, err := newClientTransportWithBackend(cfg, &fakeBackend{}, nil); !errors.Is(err, ErrNotEnrolled) {
				t.Fatalf("err = %v, want ErrNotEnrolled", err)
			}
		})
	}
}

func TestAuthKeyRefusedWithoutEnroll(t *testing.T) {
	cfg := clientConfig(t) // enrolled state exists
	t.Setenv(authKeyEnv, "tskey-auth-fakefakefake")
	_, err := newClientTransportWithBackend(cfg, &fakeBackend{}, nil)
	if !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("TS_AUTHKEY without AllowEnroll err = %v, want ErrNotEnrolled", err)
	}
	if strings.Contains(err.Error(), "fakefakefake") {
		t.Fatalf("refusal echoed the auth key value: %v", err)
	}
	// With explicit AllowEnroll the same environment is the
	// owner's enrollment action and passes (fake backend: nothing
	// is actually enrolled).
	cfg.AllowEnroll = true
	client, err := newClientTransportWithBackend(cfg, &fakeBackend{}, nil)
	if err != nil {
		t.Fatalf("AllowEnroll with TS_AUTHKEY: %v", err)
	}
	client.Close()
}

// TestEnrollmentCredentialEnvRefusedWithoutEnroll is the B1 table:
// every credential variable tsnet can consult — TS_AUTHKEY, its
// TS_AUTH_KEY alias, and the OAuth/WIF names — refuses an ordinary
// start even with enrolled state present, names itself without
// echoing its value, and passes under explicit AllowEnroll.
func TestEnrollmentCredentialEnvRefusedWithoutEnroll(t *testing.T) {
	for _, name := range enrollmentCredentialEnv {
		t.Run(name, func(t *testing.T) {
			cfg := clientConfig(t) // enrolled state exists
			t.Setenv(name, "sentinel-secret-value")
			_, err := newClientTransportWithBackend(cfg, &fakeBackend{}, nil)
			if !errors.Is(err, ErrNotEnrolled) {
				t.Fatalf("%s without AllowEnroll err = %v, want ErrNotEnrolled", name, err)
			}
			if !strings.Contains(err.Error(), name) {
				t.Fatalf("%s refusal does not name the variable: %v", name, err)
			}
			if strings.Contains(err.Error(), "sentinel-secret-value") {
				t.Fatalf("%s refusal echoed the value: %v", name, err)
			}
			cfg.AllowEnroll = true
			client, err := newClientTransportWithBackend(cfg, &fakeBackend{}, nil)
			if err != nil {
				t.Fatalf("AllowEnroll with %s: %v", name, err)
			}
			client.Close()
		})
	}
}

// TestAlwaysRefusedEnvRefusedEvenWithEnroll: TSNET_FORCE_LOGIN
// (forced re-login) and TS_CONTROL_URL (control-plane repoint)
// have no Config counterpart, so AllowEnroll does not excuse them.
func TestAlwaysRefusedEnvRefusedEvenWithEnroll(t *testing.T) {
	for _, name := range alwaysRefusedEnv {
		for _, allowEnroll := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/AllowEnroll=%v", name, allowEnroll), func(t *testing.T) {
				cfg := clientConfig(t) // enrolled state exists
				cfg.AllowEnroll = allowEnroll
				t.Setenv(name, "sentinel-secret-value")
				_, err := newClientTransportWithBackend(cfg, &fakeBackend{}, nil)
				if !errors.Is(err, ErrNotEnrolled) {
					t.Fatalf("%s AllowEnroll=%v err = %v, want ErrNotEnrolled", name, allowEnroll, err)
				}
				if !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "sentinel-secret-value") {
					t.Fatalf("%s refusal must name the variable, never its value: %v", name, err)
				}
			})
		}
	}
}

// TestEnrollmentRecheckedAtBringUp closes the construction-to-Up
// window: tsnet reads enrollment environment at first Up, so env
// set (or state deleted) after construction must refuse in
// ensureUp before the backend is started.
func TestEnrollmentRecheckedAtBringUp(t *testing.T) {
	cfg := serverConfig(t) // enrolled state, clean env
	backend := &fakeBackend{}
	server, err := newServerTransportWithBackend(cfg, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	// TS_AUTH_KEY appears after construction: Listen must refuse
	// without ever calling backend Up.
	t.Setenv("TS_AUTH_KEY", "tskey-auth-latefake")
	if _, err := server.Listen(context.Background(), ":443"); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("late TS_AUTH_KEY Listen err = %v, want ErrNotEnrolled", err)
	}
	if log := backend.callLog(); len(log) != 0 {
		t.Fatalf("backend touched despite bring-up refusal: %v", log)
	}

	// Env clean again but the state file is gone: still refuse,
	// still no backend start.
	t.Setenv("TS_AUTH_KEY", "")
	statePath := filepath.Join(cfg.StateDir, stateFileName)
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Listen(context.Background(), ":443"); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("deleted state Listen err = %v, want ErrNotEnrolled", err)
	}
	if log := backend.callLog(); len(log) != 0 {
		t.Fatalf("backend touched despite bring-up refusal: %v", log)
	}

	// Restored enrolled state: bring-up proceeds normally (a
	// refused ensureUp does not wedge the transport).
	if err := os.WriteFile(statePath, []byte(`{"fake":"state"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	listener, err := server.Listen(context.Background(), ":443")
	if err != nil {
		t.Fatalf("Listen after restoring state: %v", err)
	}
	listener.Close()
	if log := backend.callLog(); len(log) != 2 || log[0] != "up" || log[1] != "listen" {
		t.Fatalf("call order = %v, want [up listen]", log)
	}
}

func TestClientRefusesImpostorCoordinator(t *testing.T) {
	// Real TCP target so Dial succeeds; identity is what fails.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request reached impostor coordinator")
	}))
	defer srv.Close()
	target := strings.TrimPrefix(srv.URL, "http://")

	cases := []struct {
		name   string
		peer   *transport.PeerIdentity
		whoErr error
		pin    string
	}{
		{"missing coord tag", &transport.PeerIdentity{NodeID: "exec-9", Tags: []string{transport.TagExec}}, nil, ""},
		{"untagged namesake", &transport.PeerIdentity{NodeID: "owner-1", UserLogin: "owner@example.invalid"}, nil, ""},
		{"pinned StableID mismatch", &transport.PeerIdentity{NodeID: "other-coord", Tags: []string{transport.TagCoord}}, nil, "coord-stable-id"},
		{"whois error", nil, errors.New("fake whois failure"), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := clientConfig(t)
			cfg.ExpectedCoordNodeID = tc.pin
			backend := &fakeBackend{dialTarget: target, defaultPeer: tc.peer, whoIsErr: tc.whoErr}
			client, err := newClientTransportWithBackend(cfg, backend, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			resp, err := client.HTTPClient().Get("http://" + cfg.CoordAddr + "/v1/health")
			if err == nil {
				resp.Body.Close()
				t.Fatal("request to impostor coordinator succeeded")
			}
			if !errors.Is(err, transport.ErrImpostorCoordinator) {
				t.Fatalf("err = %v, want ErrImpostorCoordinator", err)
			}
			if backend.lastConn == nil || !backend.lastConn.wasClosed() {
				t.Fatal("impostor connection was not closed")
			}
		})
	}
}

func TestClientAcceptsVerifiedCoordinator(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	cfg := clientConfig(t)
	cfg.ExpectedCoordNodeID = "coord-stable-id"
	peer := coordPeer()
	backend := &fakeBackend{
		dialTarget:  strings.TrimPrefix(srv.URL, "http://"),
		defaultPeer: &peer,
	}
	client, err := newClientTransportWithBackend(cfg, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if client.HTTPClient() != client.HTTPClient() {
		t.Fatal("HTTPClient must return the shared instance")
	}
	resp, err := client.HTTPClient().Get("http://" + cfg.CoordAddr + "/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body = %q, want ok", body)
	}
	// Up ran before Dial, WhoIs after Dial (O7 ordering).
	log := backend.callLog()
	if len(log) < 3 || log[0] != "up" || !strings.HasPrefix(log[1], "dial:") || !strings.HasPrefix(log[2], "whois:") {
		t.Fatalf("call order = %v, want up, dial, whois", log)
	}
}

func TestClientRefusesNonCoordAddrAndHTTPS(t *testing.T) {
	cfg := clientConfig(t)
	peer := coordPeer()
	backend := &fakeBackend{defaultPeer: &peer}
	client, err := newClientTransportWithBackend(cfg, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, url := range []string{
		"http://evil.example.ts.net:443/v1/health",
		"http://ss-coord.example.ts.net:8443/v1/health",
		"https://" + cfg.CoordAddr + "/v1/health",
	} {
		resp, err := client.HTTPClient().Get(url)
		if err == nil {
			resp.Body.Close()
			t.Fatalf("GET %s succeeded, want refusal", url)
		}
	}
	for _, call := range backend.callLog() {
		if strings.HasPrefix(call, "dial:") {
			t.Fatalf("backend dialed despite refusal: %v", backend.callLog())
		}
	}
}

func TestUpContextCancelledCleanly(t *testing.T) {
	cfg := serverConfig(t)
	cfg.UpTimeout = 50 * time.Millisecond
	backend := &fakeBackend{upBlock: true}
	server, err := newServerTransportWithBackend(cfg, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	start := time.Now()
	if _, err := server.Listen(context.Background(), ":443"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("blocked Up err = %v, want DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Up cancellation took %v; deadline not honored", elapsed)
	}
	// A failed/cancelled Up does not wedge the transport: retry
	// with a healthy backend succeeds.
	backend.mu.Lock()
	backend.upBlock = false
	backend.mu.Unlock()
	listener, err := server.Listen(context.Background(), ":443")
	if err != nil {
		t.Fatalf("retry Listen after cancelled Up: %v", err)
	}
	listener.Close()
}

func TestUpDeadlineAppliedAndListenOrder(t *testing.T) {
	cfg := serverConfig(t)
	cfg.UpTimeout = 7 * time.Second
	backend := &fakeBackend{}
	server, err := newServerTransportWithBackend(cfg, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	before := time.Now()
	listener, err := server.Listen(context.Background(), ":443")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	backend.mu.Lock()
	deadline, hasDL := backend.upDeadline, backend.upHasDL
	backend.mu.Unlock()
	if !hasDL {
		t.Fatal("Up called without a deadline (O8)")
	}
	if deadline.Before(before.Add(6*time.Second)) || deadline.After(before.Add(8*time.Second)) {
		t.Fatalf("Up deadline = %v, want ~7s from %v", deadline, before)
	}
	if log := backend.callLog(); len(log) != 2 || log[0] != "up" || log[1] != "listen" {
		t.Fatalf("call order = %v, want [up listen] (plain Listen default)", log)
	}
}

func TestServerUseTLSSelectsListenTLSAfterUp(t *testing.T) {
	cfg := serverConfig(t)
	cfg.UseTLS = true
	backend := &fakeBackend{}
	server, err := newServerTransportWithBackend(cfg, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	listener, err := server.Listen(context.Background(), ":443")
	if err != nil {
		t.Fatal(err)
	}
	listener.Close()
	if log := backend.callLog(); len(log) != 2 || log[0] != "up" || log[1] != "listenTLS" {
		t.Fatalf("call order = %v, want [up listenTLS]", log)
	}
}

func TestServerWhoIsFailClosed(t *testing.T) {
	cfg := serverConfig(t)
	execPeer := transport.PeerIdentity{
		NodeID: "exec-1", UserLogin: "tagged-devices",
		Tags: []string{transport.TagExec},
	}
	backend := &fakeBackend{peers: map[string]transport.PeerIdentity{
		"100.64.0.2:12345": execPeer,
	}}
	server, err := newServerTransportWithBackend(cfg, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	// Before Listen/Up, WhoIs attributes nothing.
	if _, err := server.WhoIsResolver().WhoIs(context.Background(), "100.64.0.2:12345"); !errors.Is(err, transport.ErrUnknownPeer) {
		t.Fatalf("pre-Up WhoIs err = %v, want ErrUnknownPeer", err)
	}
	listener, err := server.Listen(context.Background(), ":443")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	identity, err := server.WhoIsResolver().WhoIs(context.Background(), "100.64.0.2:12345")
	if err != nil {
		t.Fatal(err)
	}
	if identity.NodeID != "exec-1" || identity.UserLogin != "" {
		t.Fatalf("WhoIs = %+v, want exec-1 with blanked login (O9)", identity)
	}
	for _, addr := range []string{"100.64.0.99:12345", "not-an-addr", ""} {
		if _, err := server.WhoIsResolver().WhoIs(context.Background(), addr); !errors.Is(err, transport.ErrUnknownPeer) {
			t.Fatalf("WhoIs(%q) err = %v, want ErrUnknownPeer", addr, err)
		}
	}
}

func TestConfigValidation(t *testing.T) {
	base := clientConfig(t)
	cases := []struct {
		name   string
		mutate func(*Config)
		server bool
	}{
		{"unknown role", func(c *Config) { c.Role = "admin" }, false},
		{"coord as client", func(c *Config) { c.Role = RoleCoord }, false},
		{"exec as server", func(c *Config) {}, true},
		{"ephemeral", func(c *Config) { c.Ephemeral = true }, false},
		{"empty hostname", func(c *Config) { c.Hostname = "" }, false},
		{"dotted hostname", func(c *Config) { c.Hostname = "a.b" }, false},
		{"empty state dir", func(c *Config) { c.StateDir = "" }, false},
		{"missing coord addr", func(c *Config) { c.CoordAddr = "" }, false},
		{"coord addr no port", func(c *Config) { c.CoordAddr = "ss-coord" }, false},
		{"coord addr bad port", func(c *Config) { c.CoordAddr = "ss-coord:99999" }, false},
		{"negative up timeout", func(c *Config) { c.UpTimeout = -time.Second }, false},
		{"client TLS", func(c *Config) { c.UseTLS = true }, false},
		{"exec without exec tag", func(c *Config) { c.AdvertiseTags = []string{"tag:other"} }, false},
		{"exec with coord tag", func(c *Config) {
			c.AdvertiseTags = []string{transport.TagExec, transport.TagCoord}
		}, false},
		{"ctl with exec tag", func(c *Config) {
			c.Role = RoleCtl
			c.AdvertiseTags = []string{transport.TagExec}
		}, false},
		{"malformed tag", func(c *Config) { c.AdvertiseTags = []string{"ss-exec"} }, false},
		{"duplicate tag", func(c *Config) {
			c.AdvertiseTags = []string{transport.TagExec, transport.TagExec}
		}, false},
		{"malformed expected tag", func(c *Config) { c.ExpectedCoordTag = "ss-coord" }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mutate(&cfg)
			var err error
			if tc.server {
				_, err = newServerTransportWithBackend(cfg, &fakeBackend{}, nil)
			} else {
				_, err = newClientTransportWithBackend(cfg, &fakeBackend{}, nil)
			}
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("err = %v, want ErrInvalidConfig", err)
			}
		})
	}

	// Role tag defaults resolve as PLAN §1.6 specifies.
	for _, tc := range []struct {
		role   Role
		server bool
		want   []string
	}{
		{RoleCoord, true, []string{transport.TagCoord}},
		{RoleExec, false, []string{transport.TagExec}},
		{RoleCtl, false, nil},
	} {
		cfg := base
		cfg.Role = tc.role
		if tc.server {
			cfg.CoordAddr = ""
		}
		normalized, err := normalizeConfig(cfg, tc.server)
		if err != nil {
			t.Fatalf("role %s: %v", tc.role, err)
		}
		if fmt.Sprint(normalized.advertiseTags) != fmt.Sprint(tc.want) {
			t.Fatalf("role %s tags = %v, want %v", tc.role, normalized.advertiseTags, tc.want)
		}
		if normalized.upTimeout != DefaultUpTimeout || normalized.expectedTag != transport.TagCoord {
			t.Fatalf("defaults = %v/%q, want 30s/tag:r-ss-coord", normalized.upTimeout, normalized.expectedTag)
		}
	}
	// Bounded-agent ctl may advertise its read-only tag explicitly.
	cfg := base
	cfg.Role = RoleCtl
	cfg.AdvertiseTags = []string{transport.TagAgentCtl}
	if _, err := normalizeConfig(cfg, false); err != nil {
		t.Fatalf("agent ctl tags: %v", err)
	}
}

func TestLogfScrubbing(t *testing.T) {
	var lines []string
	cfg := clientConfig(t)
	cfg.Logf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	cfg.UserLogf = cfg.Logf
	normalized, err := normalizeConfig(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	logf, userLogf := logfFuncs(normalized, nil)
	userLogf("To authenticate, visit: https://login.tailscale.com/a/abc123secret")
	logf("authkey tskey-auth-0123456789abcdef rejected")
	joined := strings.Join(lines, "\n")
	for _, leaked := range []string{"login.tailscale.com", "abc123secret", "tskey-"} {
		if strings.Contains(joined, leaked) {
			t.Fatalf("log output leaked %q: %s", leaked, joined)
		}
	}
	if !strings.Contains(joined, "[redacted-auth-url]") || !strings.Contains(joined, "[redacted-auth-key]") {
		t.Fatalf("scrub markers missing: %s", joined)
	}
}

func TestStateDirTightenedAndSymlinkRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX perm assertions; Windows DACL path is cross-compile checked")
	}
	cfg := clientConfig(t)
	if err := os.Chmod(cfg.StateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	client, err := newClientTransportWithBackend(cfg, &fakeBackend{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	client.Close()
	info, err := os.Stat(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("state dir perm = %v, want tightened to 0700", info.Mode().Perm())
	}

	link := filepath.Join(t.TempDir(), "state-link")
	if err := os.Symlink(cfg.StateDir, link); err != nil {
		t.Fatal(err)
	}
	cfg.StateDir = link
	if _, err := newClientTransportWithBackend(cfg, &fakeBackend{}, nil); !errors.Is(err, ErrStateDir) {
		t.Fatalf("symlink state dir err = %v, want ErrStateDir", err)
	}
}

func TestCloseIdempotentAndUseAfterClose(t *testing.T) {
	cfg := serverConfig(t)
	backend := &fakeBackend{}
	server, err := newServerTransportWithBackend(cfg, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := server.Listen(context.Background(), ":443")
	if err != nil {
		t.Fatal(err)
	}
	listener.Close()
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if err := server.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := server.Listen(context.Background(), ":443"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Listen after Close err = %v, want ErrClosed", err)
	}
	if _, err := server.WhoIsResolver().WhoIs(context.Background(), "100.64.0.2:1"); !errors.Is(err, transport.ErrUnknownPeer) {
		t.Fatalf("WhoIs after Close err = %v, want ErrUnknownPeer", err)
	}
}
