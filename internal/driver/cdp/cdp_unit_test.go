package cdp

// Unit tests: always run, no Chromium required. The Fetch-gate
// decision logic is exercised against a fake gate and fake
// requestExecutor; flag/option compilation is pure. Real-browser
// behavior lives in cdp_browser_test.go behind //go:build browser
// and is NOT proven by anything in this file.

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/target"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
)

// --- fakes ---

type fakeGate struct {
	mu      sync.Mutex
	err     error
	delay   time.Duration
	network []driver.ActionIntent
	action  []driver.ActionIntent
}

func (g *fakeGate) CheckAction(_ context.Context, intent driver.ActionIntent) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.action = append(g.action, intent)
	return g.err
}

func (g *fakeGate) CheckNetwork(ctx context.Context, intent driver.ActionIntent) error {
	if g.delay > 0 {
		select {
		case <-time.After(g.delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.network = append(g.network, intent)
	return g.err
}

type fakeExec struct {
	mu        sync.Mutex
	continued []fetch.RequestID
	failed    []fetch.RequestID
	contErr   error
}

func (e *fakeExec) continueRequest(_ context.Context, id fetch.RequestID) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.continued = append(e.continued, id)
	return e.contErr
}

func (e *fakeExec) failRequest(_ context.Context, id fetch.RequestID) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.failed = append(e.failed, id)
	return nil
}

func decide(gate driver.PreActionGate, allowLoopback bool, exec *fakeExec, req pausedRequest) {
	if req.requestID == "" {
		req.requestID = "req-1"
	}
	decidePaused(context.Background(), gate, allowLoopback, nil, exec, req)
}

// --- Fetch gate decisions ---

func TestDecidePausedAllowAndDeny(t *testing.T) {
	allow := &fakeGate{}
	exec := &fakeExec{}
	decide(allow, false, exec, pausedRequest{
		method: "GET", rawURL: "https://example.com/weversejp/benefits",
		resourceType: network.ResourceTypeDocument,
	})
	if len(exec.continued) != 1 || len(exec.failed) != 0 {
		t.Fatalf("allowed request: continued=%v failed=%v", exec.continued, exec.failed)
	}
	if len(allow.network) != 1 || allow.network[0].Kind != driver.ActionNavigate {
		t.Fatalf("gate saw %+v, want one navigate intent", allow.network)
	}

	deny := &fakeGate{err: driver.ErrGateDenied}
	exec = &fakeExec{}
	decide(deny, false, exec, pausedRequest{
		method: "DELETE", rawURL: "https://example.com/api/v1/reservations/held-1",
		resourceType: network.ResourceTypeFetch,
	})
	if len(exec.failed) != 1 || len(exec.continued) != 0 {
		t.Fatalf("denied destructive request: continued=%v failed=%v", exec.continued, exec.failed)
	}
	if deny.network[0].Kind != driver.ActionHTTPRequest || deny.network[0].Method != "DELETE" {
		t.Fatalf("gate saw %+v", deny.network[0])
	}
}

func TestDecidePausedSchemeFloor(t *testing.T) {
	cases := []struct {
		name          string
		rawURL        string
		allowLoopback bool
		wantContinue  bool
		wantGateCalls int
	}{
		{"about blank", "about:blank", false, true, 0},
		{"data", "data:text/html,hi", false, true, 0},
		{"blob", "blob:https://example.com/1234", false, true, 0},
		{"file", "file:///etc/passwd", false, false, 0},
		{"chrome", "chrome://settings", false, false, 0},
		{"extension", "chrome-extension://abc/page.html", false, false, 0},
		{"ftp", "ftp://example.com/x", false, false, 0},
		{"plain http remote", "http://example.com/", true, false, 0},
		{"plain http loopback denied", "http://127.0.0.1:8080/", false, false, 0},
		{"plain http loopback allowed", "http://127.0.0.1:8080/weversejp/benefits", true, true, 1},
		{"userinfo", "https://user:pass@example.com/", false, false, 0},
		{"relative", "/weversejp/benefits", false, false, 0},
		{"garbage", "://nope", false, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gate := &fakeGate{}
			exec := &fakeExec{}
			decide(gate, tc.allowLoopback, exec, pausedRequest{
				method: "GET", rawURL: tc.rawURL, resourceType: network.ResourceTypeDocument,
			})
			if tc.wantContinue && len(exec.continued) != 1 {
				t.Fatalf("continued=%v failed=%v, want continue", exec.continued, exec.failed)
			}
			if !tc.wantContinue && len(exec.failed) != 1 {
				t.Fatalf("continued=%v failed=%v, want fail", exec.continued, exec.failed)
			}
			if len(gate.network) != tc.wantGateCalls {
				t.Fatalf("gate calls=%d want %d", len(gate.network), tc.wantGateCalls)
			}
		})
	}
}

func TestDecidePausedClassification(t *testing.T) {
	cases := []struct {
		name string
		req  pausedRequest
		want driver.ActionKind
	}{
		{"document", pausedRequest{method: "GET", rawURL: "https://example.com/", resourceType: network.ResourceTypeDocument}, driver.ActionNavigate},
		{"xhr", pausedRequest{method: "POST", rawURL: "https://example.com/api", resourceType: network.ResourceTypeXHR}, driver.ActionHTTPRequest},
		{"image subresource", pausedRequest{method: "GET", rawURL: "https://example.com/x.png", resourceType: network.ResourceTypeImage}, driver.ActionHTTPRequest},
		{"websocket type", pausedRequest{method: "GET", rawURL: "wss://example.com/ws", resourceType: network.ResourceTypeWebSocket}, driver.ActionWebSocket},
		{"websocket upgrade header", pausedRequest{
			method: "GET", rawURL: "https://example.com/ws", resourceType: network.ResourceTypeOther,
			headers: network.Headers{"Upgrade": "websocket"},
		}, driver.ActionWebSocket},
		{"websocket upgrade case", pausedRequest{
			method: "GET", rawURL: "https://example.com/ws", resourceType: network.ResourceTypeOther,
			headers: network.Headers{"upgrade": "WebSocket"},
		}, driver.ActionWebSocket},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gate := &fakeGate{}
			exec := &fakeExec{}
			decide(gate, false, exec, tc.req)
			if len(gate.network) != 1 || gate.network[0].Kind != tc.want {
				t.Fatalf("gate saw %+v want kind %s", gate.network, tc.want)
			}
		})
	}
}

func TestDecidePausedFailClosedEdges(t *testing.T) {
	// Nil gate: automated mode must never wave a request through.
	exec := &fakeExec{}
	decide(nil, false, exec, pausedRequest{method: "GET", rawURL: "https://example.com/"})
	if len(exec.failed) != 1 {
		t.Fatalf("nil gate: continued=%v failed=%v", exec.continued, exec.failed)
	}
	// Missing method.
	exec = &fakeExec{}
	decide(&fakeGate{}, false, exec, pausedRequest{method: "", rawURL: "https://example.com/"})
	if len(exec.failed) != 1 {
		t.Fatalf("empty method: continued=%v failed=%v", exec.continued, exec.failed)
	}
	// Continue delivery failure falls back to an explicit fail.
	exec = &fakeExec{contErr: errors.New("cdp gone")}
	decide(&fakeGate{}, false, exec, pausedRequest{method: "GET", rawURL: "https://example.com/"})
	if len(exec.continued) != 1 || len(exec.failed) != 1 {
		t.Fatalf("continue error: continued=%v failed=%v", exec.continued, exec.failed)
	}
}

func TestDecidePausedGateTimeoutFailsClosed(t *testing.T) {
	// A gate that blocks past the 2s budget: the request must be
	// failed at the budget, not held open and not continued. The
	// fake gate honors ctx, so this also covers the ctx path; the
	// select in decidePaused covers a ctx-ignoring gate.
	gate := &fakeGate{delay: 10 * time.Second}
	exec := &fakeExec{}
	start := time.Now()
	decide(gate, false, exec, pausedRequest{method: "GET", rawURL: "https://example.com/"})
	elapsed := time.Since(start)
	if len(exec.failed) != 1 || len(exec.continued) != 0 {
		t.Fatalf("timeout: continued=%v failed=%v", exec.continued, exec.failed)
	}
	if elapsed < fetchGateTimeout || elapsed > fetchGateTimeout+time.Second {
		t.Fatalf("timeout decision took %v, want ~%v", elapsed, fetchGateTimeout)
	}
}

// Real PolicyGate integration: the destructive signature burns its
// permit exactly once across two paused requests, and a payment
// signature is always blocked. This is the unit-level half of
// TestRealBrowserPreActionFetchGate.
func TestDecidePausedWithRealPolicyGate(t *testing.T) {
	rules := []driver.EndpointRule{
		{Name: "benefits", Method: "GET", Host: "127.0.0.1:54321", PathPattern: "/weversejp/benefits"},
		{Name: "delete", Method: "DELETE", Host: "127.0.0.1:54321", PathPattern: "/api/v1/reservations/{held_id}", IsDestructive: true},
		{Name: "pay", Method: "POST", Host: "127.0.0.1:54322", PathPattern: "/payment/submit", IsPayment: true},
	}
	gate, err := driver.NewPolicyGate(rules, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	del := pausedRequest{method: "DELETE", rawURL: "http://127.0.0.1:54321/api/v1/reservations/held-1", resourceType: network.ResourceTypeFetch}

	// No permit: blocked.
	exec := &fakeExec{}
	decide(gate, true, exec, del)
	if len(exec.failed) != 1 {
		t.Fatalf("delete without permit: continued=%v failed=%v", exec.continued, exec.failed)
	}
	// Bind a permit: first delete continues, second is blocked
	// (single-use burn at egress).
	if _, err := gate.BindSingleUsePermit(domain.ConsumedPermit{
		PermitID: "permit-1", HeldID: "held-1", ConsumedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	exec = &fakeExec{}
	decide(gate, true, exec, del)
	if len(exec.continued) != 1 {
		t.Fatalf("delete with permit: continued=%v failed=%v", exec.continued, exec.failed)
	}
	exec = &fakeExec{}
	decide(gate, true, exec, del)
	if len(exec.failed) != 1 {
		t.Fatalf("second delete after burn: continued=%v failed=%v", exec.continued, exec.failed)
	}
	// Payment: always blocked, cross-origin port included.
	exec = &fakeExec{}
	decide(gate, true, exec, pausedRequest{
		method: "POST", rawURL: "http://127.0.0.1:54322/payment/submit",
		resourceType: network.ResourceTypeFetch,
	})
	if len(exec.failed) != 1 {
		t.Fatalf("payment submit: continued=%v failed=%v", exec.continued, exec.failed)
	}
	// Off-allowlist trap on the allowlisted host.
	exec = &fakeExec{}
	decide(gate, true, exec, pausedRequest{
		method: "GET", rawURL: "http://127.0.0.1:54321/forbidden-third-party",
		resourceType: network.ResourceTypeFetch,
	})
	if len(exec.failed) != 1 {
		t.Fatalf("trap route: continued=%v failed=%v", exec.continued, exec.failed)
	}
}

func TestGatekeeperQueueOverflowDropsFailClosed(t *testing.T) {
	var wg sync.WaitGroup
	gk := newFetchGatekeeper(&fakeGate{}, false, discardLogger(), context.Background(), &wg)
	// Fill the queue without starting workers; the next enqueue must
	// drop (request left paused) rather than block the listener.
	for i := 0; i < gateQueueSize; i++ {
		gk.enqueue(gateJob{exec: &fakeExec{}, req: pausedRequest{requestID: "x"}})
	}
	done := make(chan struct{})
	go func() {
		gk.enqueue(gateJob{exec: &fakeExec{}, req: pausedRequest{requestID: "overflow"}})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("enqueue blocked on full queue")
	}
	if len(gk.queue) != gateQueueSize {
		t.Fatalf("queue len=%d want %d", len(gk.queue), gateQueueSize)
	}
}

func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// --- options / flags ---

func TestValidateOptions(t *testing.T) {
	gate := &fakeGate{}
	cases := []struct {
		name    string
		opts    Options
		gate    driver.PreActionGate
		wantErr error
	}{
		{"automated ok", Options{ProfileDir: "/tmp/p", AllowedHosts: []string{"example.com"}}, gate, nil},
		{"automated no gate", Options{ProfileDir: "/tmp/p", AllowedHosts: []string{"example.com"}}, nil, ErrGateRequired},
		{"automated no hosts", Options{ProfileDir: "/tmp/p"}, gate, ErrInvalidOptions},
		{"automated bad host", Options{ProfileDir: "/tmp/p", AllowedHosts: []string{"https://example.com/"}}, gate, ErrInvalidOptions},
		{"spawn no profile", Options{AllowedHosts: []string{"example.com"}}, gate, ErrInvalidOptions},
		{"takeover no gate ok", Options{ProfileDir: "/tmp/p", TakeoverMode: true}, nil, nil},
		{"takeover hosts ignored", Options{ProfileDir: "/tmp/p", TakeoverMode: true, AllowedHosts: []string{"example.com"}}, nil, nil},
		{"remote ok", Options{RemoteDebugURL: "http://127.0.0.1:9222"}, gate, nil},
		{"remote takeover ok", Options{RemoteDebugURL: "http://127.0.0.1:9222", TakeoverMode: true}, nil, nil},
		{"remote non-loopback", Options{RemoteDebugURL: "http://192.168.1.10:9222"}, gate, ErrInvalidOptions},
		{"remote hostname", Options{RemoteDebugURL: "http://evil.example.com:9222"}, gate, ErrInvalidOptions},
		{"remote no port", Options{RemoteDebugURL: "http://127.0.0.1"}, gate, ErrInvalidOptions},
		{"remote userinfo", Options{RemoteDebugURL: "http://user@127.0.0.1:9222"}, gate, ErrInvalidOptions},
		{"remote bad scheme", Options{RemoteDebugURL: "ftp://127.0.0.1:9222"}, gate, ErrInvalidOptions},
		{"remote localhost ok", Options{RemoteDebugURL: "ws://localhost:9222/devtools/browser/x"}, gate, nil},
		{"remote ipv6 loopback ok", Options{RemoteDebugURL: "http://[::1]:9222"}, gate, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateOptions(tc.opts, tc.gate)
			if tc.wantErr == nil && err != nil {
				t.Fatalf("err=%v want nil", err)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("err=%v want %v", err, tc.wantErr)
			}
		})
	}
}

func TestHostResolverRules(t *testing.T) {
	rules, err := hostResolverRules([]string{
		"Example.COM", "*.example.com", "127.0.0.1:54321", "example.com", "[::1]:9222",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "MAP * ~NOTFOUND, EXCLUDE *.example.com, EXCLUDE 127.0.0.1, EXCLUDE example.com" // ::1 omitted: IP literals bypass DNS
	if rules != want {
		t.Fatalf("rules=%q want %q", rules, want)
	}
	for _, bad := range []string{
		"", " ", "https://example.com", "example.com/path", "user@example.com",
		"exam ple.com", "example.com:0", "example.com:99999", "example.com:abc",
		"*example.com", "*.127.0.0.1", "-bad.com", "bad-.com", ".example.com",
		"example.com.", "exa_mple.com", "example.com,evil.com", "[::1", "[notip]",
	} {
		if _, err := hostResolverRules([]string{bad}); err == nil {
			t.Fatalf("hostResolverRules(%q) = nil error, want error", bad)
		}
	}
	if _, err := hostResolverRules(nil); err == nil {
		t.Fatal("hostResolverRules(nil) = nil error")
	}
}

func flagMap(flags []allocatorFlag) map[string]any {
	m := make(map[string]any, len(flags))
	for _, f := range flags {
		m[f.name] = f.value
	}
	return m
}

func TestAllocatorFlagsAutomated(t *testing.T) {
	flags, err := allocatorFlags(Options{
		ProfileDir: "/tmp/profile", AllowedHosts: []string{"example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := flagMap(flags)
	if m["host-resolver-rules"] != "MAP * ~NOTFOUND, EXCLUDE example.com" {
		t.Fatalf("host-resolver-rules=%v", m["host-resolver-rules"])
	}
	if m["headless"] != true || m["remote-debugging-address"] != "127.0.0.1" ||
		m["remote-debugging-port"] != "0" || m["user-data-dir"] != "/tmp/profile" {
		t.Fatalf("flags=%v", m)
	}
	// The chromedp default that would collapse OOPIF isolation must
	// never appear.
	for _, f := range flags {
		if s, ok := f.value.(string); ok && strings.Contains(s, "site-per-process") &&
			f.name == "disable-features" {
			t.Fatalf("site-per-process disabled via %v", f)
		}
	}
	if m["site-per-process"] != true {
		t.Fatalf("site-per-process=%v want true", m["site-per-process"])
	}
}

func TestAllocatorFlagsTakeoverHasNoGateLayers(t *testing.T) {
	flags, err := allocatorFlags(Options{
		ProfileDir: "/tmp/profile", TakeoverMode: true,
		AllowedHosts: []string{"example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := flagMap(flags)
	if _, ok := m["host-resolver-rules"]; ok {
		t.Fatal("takeover flags carry host-resolver-rules")
	}
	if _, ok := m["headless"]; ok {
		t.Fatal("takeover flags are headless; want headful")
	}
	if m["remote-debugging-address"] != "127.0.0.1" || m["remote-debugging-port"] != "0" {
		t.Fatalf("takeover debug flags=%v", m)
	}
}

func TestCheckAutomatedScheme(t *testing.T) {
	cases := []struct {
		url           string
		allowLoopback bool
		wantErr       bool
	}{
		{"https://example.com/", false, false},
		{"wss://example.com/ws", false, false},
		{"http://127.0.0.1:8080/", true, false},
		{"http://127.0.0.1:8080/", false, true},
		{"http://example.com/", true, true},
		{"file:///etc/passwd", true, true},
		{"about:blank", true, true},
		{"/relative", true, true},
		{"https://user@example.com/", false, true},
	}
	for _, tc := range cases {
		err := checkAutomatedScheme(tc.url, tc.allowLoopback)
		if tc.wantErr && err == nil {
			t.Fatalf("checkAutomatedScheme(%q,%v)=nil want error", tc.url, tc.allowLoopback)
		}
		if !tc.wantErr && err != nil {
			t.Fatalf("checkAutomatedScheme(%q,%v)=%v want nil", tc.url, tc.allowLoopback, err)
		}
	}
}

func TestParseDevToolsActivePort(t *testing.T) {
	got, err := parseDevToolsActivePort("9222\n/devtools/browser/abc\n")
	if err != nil || got != "http://127.0.0.1:9222" {
		t.Fatalf("got=%q err=%v", got, err)
	}
	for _, bad := range []string{"", "abc\n/x", "0\n/x", "99999\n/x", "-1\n/x"} {
		if _, err := parseDevToolsActivePort(bad); err == nil {
			t.Fatalf("parseDevToolsActivePort(%q)=nil error", bad)
		}
	}
}

func TestResolveBrowserBinExplicitMissing(t *testing.T) {
	if _, err := resolveBrowserBin("/nonexistent/chromium-xyz"); !errors.Is(err, ErrBrowserNotFound) {
		t.Fatalf("err=%v want ErrBrowserNotFound", err)
	}
}

func TestLaunchValidationFailsBeforeSpawn(t *testing.T) {
	ctx := context.Background()
	// Bogus binary: must fail with ErrBrowserNotFound, not hang.
	_, err := Launch(ctx, Options{
		BrowserBin: "/nonexistent/chromium-xyz", ProfileDir: t.TempDir(),
		AllowedHosts: []string{"example.com"},
	}, &fakeGate{}, nil, nil)
	if !errors.Is(err, ErrBrowserNotFound) {
		t.Fatalf("err=%v want ErrBrowserNotFound", err)
	}
	// Automated without gate.
	if _, err := Launch(ctx, Options{
		ProfileDir: t.TempDir(), AllowedHosts: []string{"example.com"},
	}, nil, nil, nil); !errors.Is(err, ErrGateRequired) {
		t.Fatalf("err=%v want ErrGateRequired", err)
	}
	// Non-loopback remote.
	if _, err := Launch(ctx, Options{
		RemoteDebugURL: "http://10.0.0.5:9222",
	}, &fakeGate{}, nil, nil); !errors.Is(err, ErrInvalidOptions) {
		t.Fatalf("err=%v want ErrInvalidOptions", err)
	}
}

func TestPrepareProfileDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "profile")
	if err := prepareProfileDir(dir); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		t.Fatalf("stat=%v err=%v", info, err)
	}
	if runtime.GOOS != "windows" {
		if got := info.Mode().Perm(); got != 0o700 {
			t.Fatalf("profile mode=%o want 700", got)
		}
		// A loosened existing dir is re-restricted.
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := prepareProfileDir(dir); err != nil {
			t.Fatal(err)
		}
		info, _ = os.Stat(dir)
		if got := info.Mode().Perm(); got != 0o700 {
			t.Fatalf("after re-prepare mode=%o want 700", got)
		}
		// Symlink refused.
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(dir, link); err != nil {
			t.Fatal(err)
		}
		if err := prepareProfileDir(link); err == nil {
			t.Fatal("symlinked profile dir accepted")
		}
	}
	// Regular file refused.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := prepareProfileDir(file); err == nil {
		t.Fatal("file profile dir accepted")
	}
}

// --- session conversion ---

func TestCookieConversionRoundTrip(t *testing.T) {
	expires := time.Unix(1893456000, 0).UTC()
	snap := cookiesToSnapshot([]*network.Cookie{
		{Name: "sess", Value: "v1", Domain: "127.0.0.1", Path: "/", HTTPOnly: true, Session: true, Expires: -1},
		{Name: "persist", Value: "v2", Domain: ".example.com", Path: "/x", Secure: true, Expires: float64(expires.Unix())},
		nil,
		{Name: "", Value: "skip"},
	})
	if len(snap) != 2 {
		t.Fatalf("snap=%+v", snap)
	}
	if !snap[0].Expires.IsZero() {
		t.Fatalf("session cookie expires=%v want zero", snap[0].Expires)
	}
	if !snap[1].Expires.Equal(expires) {
		t.Fatalf("persistent expires=%v want %v", snap[1].Expires, expires)
	}
	params, err := snapshotToCookieParams(snap)
	if err != nil {
		t.Fatal(err)
	}
	if params[0].Expires != nil {
		t.Fatalf("session param expires=%v want nil", *params[0].Expires)
	}
	if params[1].Expires == nil || params[1].Expires.Time().Unix() != expires.Unix() {
		t.Fatalf("persistent param expires=%v", params[1].Expires)
	}
	if _, err := snapshotToCookieParams([]driver.SessionCookie{{Name: "x"}}); err == nil {
		t.Fatal("domainless cookie accepted")
	}
}

func TestGatedTargetType(t *testing.T) {
	for _, typ := range []string{"page", "iframe", "worker", "service_worker", "shared_worker"} {
		if !gatedTargetType(typ) {
			t.Fatalf("%q not gated", typ)
		}
	}
	for _, typ := range []string{"browser", "tab", "other", ""} {
		if gatedTargetType(typ) {
			t.Fatalf("%q gated, want not", typ)
		}
	}
}

func TestOriginOf(t *testing.T) {
	if got := originOf("http://127.0.0.1:8080/weversejp/benefits?x=1"); got != "http://127.0.0.1:8080" {
		t.Fatalf("origin=%q", got)
	}
	if got := originOf("about:blank"); got != "" {
		t.Fatalf("origin=%q want empty", got)
	}
}

// T4.3-B2: child tracking evicts on detach/destroy/crash, so the cap
// counts concurrent children, not cumulative. Detaching a secondary
// (duplicate) session never evicts the primary target.
func TestChildTargetEviction(t *testing.T) {
	b := &Browser{
		logger:          discardLogger(),
		children:        make(map[target.ID]*childTarget),
		sessionToTarget: make(map[target.SessionID]target.ID),
		workerGates:     make(map[target.SessionID]*workerGateSession),
	}
	add := func(id string) {
		sessID := target.SessionID("sess-" + id)
		b.children[target.ID(id)] = &childTarget{
			targetID:   target.ID(id),
			sessionID:  sessID,
			targetType: "page",
			state:      childArmed,
		}
		b.sessionToTarget[sessID] = target.ID(id)
	}
	add("a")
	add("b")
	add("c")

	// Detaching an unknown/duplicate session does not evict primary targets.
	b.onSidecarDetached("sess-dup-a")
	if len(b.children) != 3 {
		t.Fatalf("children after dup detach = %d, want 3", len(b.children))
	}
	b.onSidecarDetached("sess-a")
	b.evictChild("c")
	if len(b.children) != 1 || len(b.sessionToTarget) != 1 {
		t.Fatalf("children=%d sessions=%d after detach+destroy, want 1/1", len(b.children), len(b.sessionToTarget))
	}
	b.evictChild("b")
	if len(b.children) != 0 || len(b.sessionToTarget) != 0 {
		t.Fatalf("children=%d sessions=%d after evict b, want 0/0", len(b.children), len(b.sessionToTarget))
	}

	// Cap is concurrent: fill, evict all via targetCrashed, refill fits.
	for i := 0; i < maxChildTargets; i++ {
		add(string(rune('a'+i%26)) + string(rune('0'+i/26)))
	}
	if len(b.children) != maxChildTargets {
		t.Fatalf("filled children = %d, want %d", len(b.children), maxChildTargets)
	}
	for id := range b.children {
		b.onSidecarEvent(cdpEvent{
			Method: "Target.targetCrashed",
			Params: []byte(`{"targetId":"` + string(id) + `"}`),
		})
	}
	if len(b.children) != 0 || len(b.sessionToTarget) != 0 {
		t.Fatalf("children=%d sessions=%d after crashes, want 0/0", len(b.children), len(b.sessionToTarget))
	}
}
