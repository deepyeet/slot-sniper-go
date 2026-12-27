package cdp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	cdpruntime "github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/target"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
)

// fakeTransport is an in-memory bidirectional sidecarTransport for unit
// tests. Outgoing CDP commands are recorded and routed to an optional
// responder function; incoming CDP frames (responses or events) are
// pushed via push().
type fakeTransport struct {
	mu       sync.Mutex
	closed   bool
	readCh   chan []byte
	closeCh  chan struct{}
	sent     []cdpRequest
	onWrite  func(req cdpRequest)
	writeErr error
	readErr  error
}

func newFakeTransport(onWrite func(req cdpRequest)) *fakeTransport {
	return &fakeTransport{
		readCh:  make(chan []byte, 256),
		closeCh: make(chan struct{}),
		onWrite: onWrite,
	}
}

func (f *fakeTransport) read(ctx context.Context) ([]byte, error) {
	select {
	case data := <-f.readCh:
		return data, nil
	case <-f.closeCh:
		f.mu.Lock()
		err := f.readErr
		f.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("fake transport closed")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (f *fakeTransport) write(_ context.Context, payload []byte) error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return errors.New("fake transport closed")
	}
	if f.writeErr != nil {
		err := f.writeErr
		f.mu.Unlock()
		return err
	}
	var req cdpRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		f.mu.Unlock()
		return err
	}
	f.sent = append(f.sent, req)
	cb := f.onWrite
	f.mu.Unlock()
	if cb != nil {
		cb(req)
	}
	return nil
}

func (f *fakeTransport) close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.closed = true
		close(f.closeCh)
	}
	return nil
}

func (f *fakeTransport) dropWithError(err error) {
	f.mu.Lock()
	f.readErr = err
	if !f.closed {
		f.closed = true
		close(f.closeCh)
	}
	f.mu.Unlock()
}

func (f *fakeTransport) push(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	f.readCh <- b
}

func (f *fakeTransport) pushResult(id int64, res any) {
	msg := map[string]any{"id": id}
	if res == nil {
		msg["result"] = map[string]any{}
	} else {
		msg["result"] = res
	}
	f.push(msg)
}

func (f *fakeTransport) pushError(id int64, code int64, message string) {
	f.push(map[string]any{
		"id":    id,
		"error": map[string]any{"code": code, "message": message},
	})
}

func (f *fakeTransport) pushEvent(sessionID target.SessionID, method string, params any) {
	msg := map[string]any{
		"method": method,
		"params": params,
	}
	if sessionID != "" {
		msg["sessionId"] = sessionID
	}
	f.push(msg)
}

func (f *fakeTransport) commands() []cdpRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]cdpRequest, len(f.sent))
	copy(out, f.sent)
	return out
}

func waitUntil(t *testing.T, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// --- sidecarClient transport tests ---

func TestSidecarClientCallDispatchAndTimeoutIsolation(t *testing.T) {
	var tr *fakeTransport
	var eventsMu sync.Mutex
	var gotEvents []cdpEvent
	var disconnected atomic.Bool

	tr = newFakeTransport(func(req cdpRequest) {
		switch req.Method {
		case "Echo":
			tr.pushResult(req.ID, map[string]any{"session": req.SessionID, "method": req.Method})
		case "Fail":
			tr.pushError(req.ID, -32601, "'Fetch.enable' wasn't found")
		case "Slow":
			// Deliberately never respond so caller's ctx times out.
		}
	})

	sc := newSidecarClient(tr, func(ev cdpEvent) {
		eventsMu.Lock()
		gotEvents = append(gotEvents, ev)
		eventsMu.Unlock()
	}, func(error) {
		disconnected.Store(true)
	})
	defer sc.close()

	// Normal call with sessionId.
	var res struct {
		Session string `json:"session"`
		Method  string `json:"method"`
	}
	if err := sc.call(context.Background(), "sess-42", "Echo", map[string]string{"a": "b"}, &res); err != nil {
		t.Fatalf("Echo call: %v", err)
	}
	if res.Session != "sess-42" || res.Method != "Echo" {
		t.Fatalf("unexpected Echo response: %+v", res)
	}

	// CDP error response.
	err := sc.call(context.Background(), "sess-42", "Fail", nil, nil)
	var cdpErr *cdpError
	if !errors.As(err, &cdpErr) || cdpErr.Code != -32601 {
		t.Fatalf("Fail err=%v, want *cdpError(-32601)", err)
	}

	// Per-call timeout MUST cancel only that call, NOT kill the transport.
	shortCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := sc.call(shortCtx, "sess-42", "Slow", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Slow err=%v, want DeadlineExceeded", err)
	}
	if err := sc.call(context.Background(), "sess-99", "Echo", nil, &res); err != nil {
		t.Fatalf("Echo after timeout failed (transport killed?): %v", err)
	}
	if res.Session != "sess-99" {
		t.Fatalf("post-timeout Echo session=%q want sess-99", res.Session)
	}

	// Event routing.
	tr.pushEvent("sess-7", "Fetch.requestPaused", map[string]any{"requestId": "r1"})
	waitUntil(t, "event delivery", func() bool {
		eventsMu.Lock()
		defer eventsMu.Unlock()
		return len(gotEvents) == 1
	})
	eventsMu.Lock()
	ev := gotEvents[0]
	eventsMu.Unlock()
	if ev.SessionID != "sess-7" || ev.Method != "Fetch.requestPaused" {
		t.Fatalf("got event %+v", ev)
	}

	// Intentional close must NOT fire onDisconnect and must be idempotent.
	sc.close()
	sc.close()
	time.Sleep(20 * time.Millisecond)
	if disconnected.Load() {
		t.Fatal("intentional close fired onDisconnect")
	}
}

func TestSidecarClientUnexpectedDisconnectUnblocksCallers(t *testing.T) {
	tr := newFakeTransport(nil) // never replies
	disconnectCh := make(chan error, 1)
	sc := newSidecarClient(tr, nil, func(err error) {
		disconnectCh <- err
	})
	defer sc.close()

	callErr := make(chan error, 1)
	go func() {
		callErr <- sc.call(context.Background(), "", "NeverReplies", nil, nil)
	}()
	waitUntil(t, "pending call sent", func() bool { return len(tr.commands()) == 1 })

	tr.dropWithError(errors.New("websocket EOF"))

	select {
	case err := <-callErr:
		if !errors.Is(err, errSidecarClosed) {
			t.Fatalf("call err=%v want errSidecarClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending call did not unblock on disconnect")
	}
	select {
	case err := <-disconnectCh:
		if err == nil || !strings.Contains(err.Error(), "EOF") {
			t.Fatalf("onDisconnect err=%v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("onDisconnect not invoked")
	}
}

func TestSidecarClientPendingBound(t *testing.T) {
	tr := newFakeTransport(nil)
	sc := newSidecarClient(tr, nil, nil)
	defer sc.close()

	// Fill the pending map directly to test the bound deterministically.
	sc.pendingMu.Lock()
	for i := 1; i <= maxSidecarPending; i++ {
		sc.pending[int64(i)] = make(chan cdpResponse, 1)
	}
	sc.pendingMu.Unlock()

	err := sc.call(context.Background(), "", "Overflow", nil, nil)
	if !errors.Is(err, errSidecarPendingFull) {
		t.Fatalf("overflow err=%v want errSidecarPendingFull", err)
	}
}

// --- endpoint discovery tests ---

func TestParseDevToolsActivePortEndpoint(t *testing.T) {
	ep, err := parseDevToolsActivePortEndpoint("41235\n/devtools/browser/abc-123\n")
	if err != nil {
		t.Fatal(err)
	}
	if ep.httpURL != "http://127.0.0.1:41235" || ep.wsURL != "ws://127.0.0.1:41235/devtools/browser/abc-123" {
		t.Fatalf("ep=%+v", ep)
	}
	// CRLF tolerated.
	ep, err = parseDevToolsActivePortEndpoint("9222\r\n/devtools/browser/def\r\n")
	if err != nil || ep.wsURL != "ws://127.0.0.1:9222/devtools/browser/def" {
		t.Fatalf("crlf ep=%+v err=%v", ep, err)
	}
	for _, bad := range []string{
		"",
		"9222\n",
		"0\n/devtools/browser/abc",
		"99999\n/devtools/browser/abc",
		"9222\nno-leading-slash",
		"9222\n/devtools/browser/a b",
		"9222\n/devtools/browser/a@evil.com",
		"9222\n/devtools/browser/a?q=1",
	} {
		if _, err := parseDevToolsActivePortEndpoint(bad); err == nil {
			t.Fatalf("parseDevToolsActivePortEndpoint(%q)=nil error", bad)
		}
	}
}

func TestResolveRemoteWSURL(t *testing.T) {
	// Direct ws:// loopback passes through.
	got, err := resolveRemoteWSURL(context.Background(), "ws://127.0.0.1:9222/devtools/browser/abc")
	if err != nil || got != "ws://127.0.0.1:9222/devtools/browser/abc" {
		t.Fatalf("direct ws: got=%q err=%v", got, err)
	}

	// HTTP /json/version returning loopback ws URL succeeds.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json/version":
			_, _ = w.Write([]byte(`{"webSocketDebuggerUrl":"ws://127.0.0.1:9222/devtools/browser/guid-1"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	got, err = resolveRemoteWSURL(context.Background(), srv.URL)
	if err != nil || got != "ws://127.0.0.1:9222/devtools/browser/guid-1" {
		t.Fatalf("http discovery: got=%q err=%v", got, err)
	}

	// Non-loopback webSocketDebuggerUrl MUST be rejected.
	badHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"webSocketDebuggerUrl":"ws://192.168.1.9:9222/devtools/browser/evil"}`))
	}))
	defer badHost.Close()
	if _, err := resolveRemoteWSURL(context.Background(), badHost.URL); err == nil {
		t.Fatal("non-loopback webSocketDebuggerUrl accepted")
	}

	// Redirect MUST be refused.
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/other", http.StatusFound)
	}))
	defer redir.Close()
	if _, err := resolveRemoteWSURL(context.Background(), redir.URL); err == nil {
		t.Fatal("redirect from /json/version accepted")
	}
}

// --- filter wire format tests ---

func TestTargetAttachFilterSerialization(t *testing.T) {
	bParams := target.SetAutoAttach(true, true).WithFlatten(true).WithFilter(browserAttachFilter)
	bJSON, err := json.Marshal(bParams)
	if err != nil {
		t.Fatal(err)
	}
	wantBrowser := `{"autoAttach":true,"waitForDebuggerOnStart":true,"flatten":true,"filter":[{"exclude":false,"type":"page"},{"exclude":false,"type":"service_worker"},{"exclude":false,"type":"shared_worker"},{"exclude":true}]}`
	if string(bJSON) != wantBrowser {
		t.Fatalf("browser filter JSON:\ngot:  %s\nwant: %s", bJSON, wantBrowser)
	}

	cParams := target.SetAutoAttach(true, true).WithFlatten(true).WithFilter(chainAttachFilter)
	cJSON, err := json.Marshal(cParams)
	if err != nil {
		t.Fatal(err)
	}
	wantChain := `{"autoAttach":true,"waitForDebuggerOnStart":true,"flatten":true,"filter":[{"exclude":false,"type":"worker"},{"exclude":false,"type":"iframe"},{"exclude":true}]}`
	if string(cJSON) != wantChain {
		t.Fatalf("chain filter JSON:\ngot:  %s\nwant: %s", cJSON, wantChain)
	}
}

// --- worker binding payload & PolicyGate integration tests ---

func TestParseWorkerGatePayload(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	const reqID = "fedcba9876543210fedcba9876543210"

	// Valid http_request.
	raw := fmt.Sprintf(`{"s":%q,"id":%q,"k":"http_request","m":"POST","u":"https://example.com/api"}`, secret, reqID)
	req, id, err := parseWorkerGatePayload(raw, secret)
	if err != nil {
		t.Fatalf("valid http_request: %v", err)
	}
	if id != reqID || req.requestID != fetch.RequestID(reqID) || req.method != "POST" ||
		req.rawURL != "https://example.com/api" || req.resourceType != network.ResourceTypeFetch {
		t.Fatalf("unexpected req: %+v", req)
	}

	// Valid websocket.
	raw = fmt.Sprintf(`{"s":%q,"id":%q,"k":"websocket","m":"GET","u":"wss://example.com/ws"}`, secret, reqID)
	req, _, err = parseWorkerGatePayload(raw, secret)
	if err != nil || req.resourceType != network.ResourceTypeWebSocket {
		t.Fatalf("valid websocket: req=%+v err=%v", req, err)
	}

	// Secret mismatch.
	raw = fmt.Sprintf(`{"s":"wrong","id":%q,"k":"http_request","m":"GET","u":"https://example.com/"}`, reqID)
	if _, _, err := parseWorkerGatePayload(raw, secret); !errors.Is(err, errWorkerSecretMismatch) {
		t.Fatalf("wrong secret err=%v want errWorkerSecretMismatch", err)
	}

	// Invalid request token (non-hex / injection attempt).
	raw = fmt.Sprintf(`{"s":%q,"id":"1);alert(1)//","k":"http_request","m":"GET","u":"https://example.com/"}`, secret)
	if _, _, err := parseWorkerGatePayload(raw, secret); !errors.Is(err, errWorkerPayloadInvalid) {
		t.Fatalf("bad id err=%v want errWorkerPayloadInvalid", err)
	}

	// Unknown kind returns errWorkerPayloadInvalid + valid reqID so host can fail fast.
	raw = fmt.Sprintf(`{"s":%q,"id":%q,"k":"weird","m":"GET","u":"https://example.com/"}`, secret, reqID)
	_, gotID, err := parseWorkerGatePayload(raw, secret)
	if !errors.Is(err, errWorkerPayloadInvalid) || gotID != reqID {
		t.Fatalf("unknown kind: id=%q err=%v", gotID, err)
	}

	// Oversized payload.
	big := strings.Repeat("a", maxWorkerBindingPayloadBytes+1)
	if _, _, err := parseWorkerGatePayload(big, secret); !errors.Is(err, errWorkerPayloadTooLarge) {
		t.Fatalf("oversized err=%v want errWorkerPayloadTooLarge", err)
	}
}

// --- helper for fake-transport Browser state-machine tests ---

func newTestSidecarBrowser(t *testing.T, gate driver.PreActionGate, allowLoopback bool, onWrite func(tr *fakeTransport, req cdpRequest)) (*Browser, *fakeTransport) {
	t.Helper()
	workerCtx, workerCancel := context.WithCancel(context.Background())
	tabCtx, tabCancel := context.WithCancel(context.Background())
	allocCtx, allocStop := context.WithCancel(context.Background())
	_ = allocCtx

	b := &Browser{
		opts:            Options{AllowLoopbackHTTP: allowLoopback},
		gate:            gate,
		logger:          discardLogger(),
		workerCtx:       workerCtx,
		workerCancel:    workerCancel,
		tabCtx:          tabCtx,
		tabCancel:       tabCancel,
		allocStop:       allocStop,
		mainTargetID:    "main-target",
		mainArmedCh:     make(chan error, 1),
		children:        make(map[target.ID]*childTarget),
		sessionToTarget: make(map[target.SessionID]target.ID),
		workerGates:     make(map[target.SessionID]*workerGateSession),
	}
	b.gatekeeper = newFetchGatekeeper(gate, allowLoopback, b.logger, b.workerCtx, &b.wg)
	b.gatekeeper.start()

	var tr *fakeTransport
	tr = newFakeTransport(func(req cdpRequest) {
		if onWrite != nil {
			onWrite(tr, req)
			return
		}
		// Default responder: succeed all commands; Runtime.evaluate returns "ok".
		if req.Method == cdpruntime.CommandEvaluate {
			tr.pushResult(req.ID, map[string]any{
				"result": map[string]any{"type": "string", "value": "ok"},
			})
			return
		}
		tr.pushResult(req.ID, nil)
	})

	b.sidecar = newSidecarClient(tr, b.onSidecarEvent, b.onSidecarDisconnect)
	t.Cleanup(func() {
		_ = b.Close()
	})
	return b, tr
}

// --- child-target state machine tests ---

func TestSidecarMainTargetArmsChainOnly(t *testing.T) {
	b, tr := newTestSidecarBrowser(t, &fakeGate{}, false, nil)

	tr.pushEvent("", "Target.attachedToTarget", target.EventAttachedToTarget{
		SessionID:          "sess-main",
		WaitingForDebugger: false,
		TargetInfo:         &target.Info{TargetID: "main-target", Type: "page"},
	})

	select {
	case err := <-b.mainArmedCh:
		if err != nil {
			t.Fatalf("mainArmedCh err=%v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("mainArmedCh did not signal")
	}

	cmds := tr.commands()
	if len(cmds) != 1 || cmds[0].Method != target.CommandSetAutoAttach || cmds[0].SessionID != "sess-main" {
		t.Fatalf("main target commands=%+v, want single Target.setAutoAttach on sess-main (no Fetch.enable)", cmds)
	}
}

func TestSidecarChildSetupOrderPerTargetType(t *testing.T) {
	// 1. Dedicated worker: chain setAutoAttach -> Runtime.enable ->
	//    Runtime.addBinding -> Runtime.evaluate -> Runtime.runIfWaitingForDebugger.
	//    NEVER calls Fetch.enable.
	b, tr := newTestSidecarBrowser(t, &fakeGate{}, false, nil)
	tr.pushEvent("sess-main", "Target.attachedToTarget", target.EventAttachedToTarget{
		SessionID:          "sess-w1",
		WaitingForDebugger: true,
		TargetInfo:         &target.Info{TargetID: "worker-1", Type: "worker"},
	})
	waitUntil(t, "worker resumed", func() bool {
		for _, c := range tr.commands() {
			if c.SessionID == "sess-w1" && c.Method == cdpruntime.CommandRunIfWaitingForDebugger {
				return true
			}
		}
		return false
	})
	var workerMethods []string
	for _, c := range tr.commands() {
		if c.SessionID == "sess-w1" {
			workerMethods = append(workerMethods, c.Method)
		}
	}
	wantWorker := []string{
		target.CommandSetAutoAttach,
		cdpruntime.CommandEnable,
		cdpruntime.CommandAddBinding,
		cdpruntime.CommandEvaluate,
		cdpruntime.CommandRunIfWaitingForDebugger,
	}
	if strings.Join(workerMethods, ",") != strings.Join(wantWorker, ",") {
		t.Fatalf("worker setup order=%v want %v", workerMethods, wantWorker)
	}

	// 2. Popup, iframe, service_worker, shared_worker:
	//    chain setAutoAttach -> Fetch.enable -> Runtime.runIfWaitingForDebugger.
	for i, typ := range []string{"page", "iframe", "service_worker", "shared_worker"} {
		sessID := target.SessionID(fmt.Sprintf("sess-c%d", i))
		targID := target.ID(fmt.Sprintf("child-%d", i))
		tr.pushEvent("", "Target.attachedToTarget", target.EventAttachedToTarget{
			SessionID:          sessID,
			WaitingForDebugger: true,
			TargetInfo:         &target.Info{TargetID: targID, Type: typ},
		})
		waitUntil(t, typ+" resumed", func() bool {
			for _, c := range tr.commands() {
				if c.SessionID == sessID && c.Method == cdpruntime.CommandRunIfWaitingForDebugger {
					return true
				}
			}
			return false
		})
		var methods []string
		for _, c := range tr.commands() {
			if c.SessionID == sessID {
				methods = append(methods, c.Method)
			}
		}
		want := []string{
			target.CommandSetAutoAttach,
			fetch.CommandEnable,
			cdpruntime.CommandRunIfWaitingForDebugger,
		}
		if strings.Join(methods, ",") != strings.Join(want, ",") {
			t.Fatalf("%s setup order=%v want %v", typ, methods, want)
		}
	}
	_ = b
}

func TestSidecarChildSetupFailureFailsClosedNeverResumesOrDetaches(t *testing.T) {
	_, tr := newTestSidecarBrowser(t, &fakeGate{}, false, func(tr *fakeTransport, req cdpRequest) {
		if req.Method == fetch.CommandEnable {
			tr.pushError(req.ID, -32601, "Fetch.enable failed")
			return
		}
		if req.Method == cdpruntime.CommandEvaluate {
			tr.pushResult(req.ID, map[string]any{
				"exceptionDetails": map[string]any{"exceptionId": 1, "text": "bootstrap failed"},
			})
			return
		}
		tr.pushResult(req.ID, nil)
	})

	// Failing popup (Fetch.enable error) + failing dedicated worker (evaluate exception).
	tr.pushEvent("", "Target.attachedToTarget", target.EventAttachedToTarget{
		SessionID: "sess-p1", WaitingForDebugger: true,
		TargetInfo: &target.Info{TargetID: "popup-1", Type: "page"},
	})
	tr.pushEvent("sess-main", "Target.attachedToTarget", target.EventAttachedToTarget{
		SessionID: "sess-w1", WaitingForDebugger: true,
		TargetInfo: &target.Info{TargetID: "worker-1", Type: "worker"},
	})

	waitUntil(t, "both closeTarget calls", func() bool {
		closes := 0
		for _, c := range tr.commands() {
			if c.Method == target.CommandCloseTarget {
				closes++
			}
		}
		return closes == 2
	})

	for _, c := range tr.commands() {
		if c.Method == cdpruntime.CommandRunIfWaitingForDebugger {
			t.Fatalf("failed child was resumed ungated: %+v", c)
		}
		if c.Method == target.CommandDetachFromTarget {
			t.Fatalf("failed paused child was detached (would resume ungated): %+v", c)
		}
	}
}

func TestSidecarDuplicateAttachDedupeStateMachine(t *testing.T) {
	// Gate Fetch.enable for primary session so we can deliver a duplicate
	// attachedToTarget deterministically WHILE primary is still childArming.
	fetchStarted := make(chan int64, 1)
	releaseFetch := make(chan struct{})

	b, tr := newTestSidecarBrowser(t, &fakeGate{}, false, func(tr *fakeTransport, req cdpRequest) {
		if req.Method == fetch.CommandEnable && req.SessionID == "sess-1" {
			fetchStarted <- req.ID
			go func(id int64) {
				<-releaseFetch
				tr.pushResult(id, nil)
			}(req.ID)
			return
		}
		tr.pushResult(req.ID, nil)
	})

	// Primary attach.
	tr.pushEvent("", "Target.attachedToTarget", target.EventAttachedToTarget{
		SessionID: "sess-1", WaitingForDebugger: true,
		TargetInfo: &target.Info{TargetID: "popup-dup", Type: "page"},
	})
	<-fetchStarted

	// Duplicate attach arrives while primary is still arming!
	tr.pushEvent("", "Target.attachedToTarget", target.EventAttachedToTarget{
		SessionID: "sess-2", WaitingForDebugger: true,
		TargetInfo: &target.Info{TargetID: "popup-dup", Type: "page"},
	})
	time.Sleep(40 * time.Millisecond)

	// Verify sess-2 has NOT been resumed, detached, or Fetch-enabled while primary is arming.
	for _, c := range tr.commands() {
		if c.SessionID == "sess-2" {
			t.Fatalf("duplicate sess-2 touched before primary armed: %+v", c)
		}
		if c.Method == target.CommandDetachFromTarget {
			t.Fatalf("duplicate detached before primary armed: %+v", c)
		}
	}

	// Complete primary Fetch.enable -> primary resumes, THEN sess-2 resumes + detaches.
	close(releaseFetch)
	waitUntil(t, "duplicate detached after primary armed", func() bool {
		for _, c := range tr.commands() {
			if c.Method == target.CommandDetachFromTarget {
				return true
			}
		}
		return false
	})

	fetchEnables := 0
	var primaryResumeIdx, dupResumeIdx int = -1, -1
	for i, c := range tr.commands() {
		if c.Method == fetch.CommandEnable {
			fetchEnables++
		}
		if c.Method == cdpruntime.CommandRunIfWaitingForDebugger && c.SessionID == "sess-1" {
			primaryResumeIdx = i
		}
		if c.Method == cdpruntime.CommandRunIfWaitingForDebugger && c.SessionID == "sess-2" {
			dupResumeIdx = i
		}
	}
	if fetchEnables != 1 {
		t.Fatalf("Fetch.enable called %d times, want 1 (no double pause)", fetchEnables)
	}
	if primaryResumeIdx < 0 || dupResumeIdx < 0 || dupResumeIdx < primaryResumeIdx {
		t.Fatalf("resume order wrong: primary=%d dup=%d", primaryResumeIdx, dupResumeIdx)
	}

	// Detach event for sess-2 MUST NOT evict primary target popup-dup.
	tr.pushEvent("", "Target.detachedFromTarget", target.EventDetachedFromTarget{SessionID: "sess-2"})
	time.Sleep(30 * time.Millisecond)
	b.childrenMu.Lock()
	_, stillTracked := b.children["popup-dup"]
	b.childrenMu.Unlock()
	if !stillTracked {
		t.Fatal("detaching duplicate session evicted primary child target")
	}

	// A third duplicate arriving AFTER childArmed is immediately resumed + detached.
	tr.pushEvent("", "Target.attachedToTarget", target.EventAttachedToTarget{
		SessionID: "sess-3", WaitingForDebugger: true,
		TargetInfo: &target.Info{TargetID: "popup-dup", Type: "page"},
	})
	waitUntil(t, "post-arm duplicate detached", func() bool {
		detaches := 0
		for _, c := range tr.commands() {
			if c.Method == target.CommandDetachFromTarget {
				detaches++
			}
		}
		return detaches == 2
	})
}

func TestSidecarChildCapFailClosedAndEviction(t *testing.T) {
	b, tr := newTestSidecarBrowser(t, &fakeGate{}, false, nil)

	// Fill up to maxChildTargets.
	for i := 0; i < maxChildTargets; i++ {
		tr.pushEvent("", "Target.attachedToTarget", target.EventAttachedToTarget{
			SessionID: target.SessionID(fmt.Sprintf("sess-%d", i)), WaitingForDebugger: true,
			TargetInfo: &target.Info{TargetID: target.ID(fmt.Sprintf("t-%d", i)), Type: "page"},
		})
	}
	waitUntil(t, "cap filled", func() bool {
		b.childrenMu.Lock()
		defer b.childrenMu.Unlock()
		return len(b.children) == maxChildTargets
	})

	// 65th target exceeds cap: closeTarget attempted, NEVER resumed or detached.
	tr.pushEvent("", "Target.attachedToTarget", target.EventAttachedToTarget{
		SessionID: "sess-over", WaitingForDebugger: true,
		TargetInfo: &target.Info{TargetID: "t-over", Type: "page"},
	})
	waitUntil(t, "overflow target closed", func() bool {
		for _, c := range tr.commands() {
			if c.Method == target.CommandCloseTarget {
				return true
			}
		}
		return false
	})
	for _, c := range tr.commands() {
		if c.SessionID == "sess-over" {
			t.Fatalf("capped target was touched/resumed: %+v", c)
		}
	}

	// Evict one slot -> new target fits and arms.
	tr.pushEvent("", "Target.detachedFromTarget", target.EventDetachedFromTarget{SessionID: "sess-0"})
	waitUntil(t, "slot freed", func() bool {
		b.childrenMu.Lock()
		defer b.childrenMu.Unlock()
		return len(b.children) == maxChildTargets-1
	})
	tr.pushEvent("", "Target.attachedToTarget", target.EventAttachedToTarget{
		SessionID: "sess-fit", WaitingForDebugger: true,
		TargetInfo: &target.Info{TargetID: "t-fit", Type: "page"},
	})
	waitUntil(t, "post-eviction child resumed", func() bool {
		for _, c := range tr.commands() {
			if c.SessionID == "sess-fit" && c.Method == cdpruntime.CommandRunIfWaitingForDebugger {
				return true
			}
		}
		return false
	})
}

func TestSidecarFetchAndWorkerBindingWithRealPolicyGate(t *testing.T) {
	rules := []driver.EndpointRule{
		{Name: "slots", Method: "GET", Host: "127.0.0.1:54321", PathPattern: "/weversejp/api/slots"},
		{Name: "delete", Method: "DELETE", Host: "127.0.0.1:54321", PathPattern: "/api/v1/reservations/{held_id}", IsDestructive: true},
		{Name: "ws", Method: "GET", Host: "127.0.0.1:54321", PathPattern: "/ws"},
	}
	gate, err := driver.NewPolicyGate(rules, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	b, tr := newTestSidecarBrowser(t, gate, true, nil)

	// 1. Sidecar Fetch.requestPaused on a popup session (allow + deny) and authRequired.
	tr.pushEvent("sess-popup", "Fetch.requestPaused", fetch.EventRequestPaused{
		RequestID:    "p-allow",
		ResourceType: network.ResourceTypeFetch,
		Request:      &network.Request{Method: "GET", URL: "http://127.0.0.1:54321/weversejp/api/slots"},
	})
	tr.pushEvent("sess-popup", "Fetch.requestPaused", fetch.EventRequestPaused{
		RequestID:    "p-deny",
		ResourceType: network.ResourceTypeFetch,
		Request:      &network.Request{Method: "GET", URL: "http://127.0.0.1:54321/forbidden-third-party"},
	})
	tr.pushEvent("sess-popup", "Fetch.authRequired", fetch.EventAuthRequired{RequestID: "p-auth"})

	waitUntil(t, "popup fetch decisions", func() bool {
		var cont, fail, auth bool
		for _, c := range tr.commands() {
			if c.SessionID != "sess-popup" {
				continue
			}
			switch c.Method {
			case fetch.CommandContinueRequest:
				cont = true
			case fetch.CommandFailRequest:
				fail = true
			case fetch.CommandContinueWithAuth:
				auth = true
			}
		}
		return cont && fail && auth
	})

	// 2. Attach dedicated worker so workerGates entry is created.
	tr.pushEvent("sess-main", "Target.attachedToTarget", target.EventAttachedToTarget{
		SessionID: "sess-w1", WaitingForDebugger: true,
		TargetInfo: &target.Info{TargetID: "worker-1", Type: "worker"},
	})
	waitUntil(t, "worker armed", func() bool {
		return b.lookupWorkerGate("sess-w1") != nil
	})
	wg := b.lookupWorkerGate("sess-w1")

	// Bind a single-use permit for held-1.
	binding, err := gate.BindSingleUsePermit(domain.ConsumedPermit{
		PermitID: "perm-1", HeldID: "held-1", ConsumedAt: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Forged binding payload with WRONG secret MUST NOT call CheckNetwork or burn the permit!
	forgedToken := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	tr.pushEvent("sess-w1", "Runtime.bindingCalled", cdpruntime.EventBindingCalled{
		Name:    wg.bindingName,
		Payload: fmt.Sprintf(`{"s":"wrong-secret","id":%q,"k":"http_request","m":"DELETE","u":"http://127.0.0.1:54321/api/v1/reservations/held-1"}`, forgedToken),
	})
	time.Sleep(40 * time.Millisecond)
	if binding.Consumed() {
		t.Fatal("forged worker binding payload burned single-use permit")
	}

	// Helper to collect Runtime.evaluate resolve expressions for a request token.
	resolveExprFor := func(tok string) string {
		for _, c := range tr.commands() {
			if c.SessionID != "sess-w1" || c.Method != cdpruntime.CommandEvaluate {
				continue
			}
			raw, _ := json.Marshal(c.Params)
			if strings.Contains(string(raw), tok) {
				return string(raw)
			}
		}
		return ""
	}

	// Authentic DELETE #1 burns permit and resolves true.
	tokDel1 := "11111111111111111111111111111111"
	tr.pushEvent("sess-w1", "Runtime.bindingCalled", cdpruntime.EventBindingCalled{
		Name:    wg.bindingName,
		Payload: fmt.Sprintf(`{"s":%q,"id":%q,"k":"http_request","m":"DELETE","u":"http://127.0.0.1:54321/api/v1/reservations/held-1"}`, wg.sessionSecret, tokDel1),
	})
	waitUntil(t, "delete #1 resolved", func() bool { return resolveExprFor(tokDel1) != "" })
	if !strings.Contains(resolveExprFor(tokDel1), ",true)") {
		t.Fatalf("delete #1 expected true, got %s", resolveExprFor(tokDel1))
	}
	if !binding.Consumed() {
		t.Fatal("delete #1 did not burn single-use permit")
	}

	// Authentic DELETE #2 after burn resolves false.
	tokDel2 := "22222222222222222222222222222222"
	tr.pushEvent("sess-w1", "Runtime.bindingCalled", cdpruntime.EventBindingCalled{
		Name:    wg.bindingName,
		Payload: fmt.Sprintf(`{"s":%q,"id":%q,"k":"http_request","m":"DELETE","u":"http://127.0.0.1:54321/api/v1/reservations/held-1"}`, wg.sessionSecret, tokDel2),
	})
	waitUntil(t, "delete #2 resolved", func() bool { return resolveExprFor(tokDel2) != "" })
	if !strings.Contains(resolveExprFor(tokDel2), ",false)") {
		t.Fatalf("delete #2 expected false, got %s", resolveExprFor(tokDel2))
	}

	// WebSocket allowlisted on loopback ws:// resolves true.
	tokWS := "33333333333333333333333333333333"
	tr.pushEvent("sess-w1", "Runtime.bindingCalled", cdpruntime.EventBindingCalled{
		Name:    wg.bindingName,
		Payload: fmt.Sprintf(`{"s":%q,"id":%q,"k":"websocket","m":"GET","u":"ws://127.0.0.1:54321/ws"}`, wg.sessionSecret, tokWS),
	})
	waitUntil(t, "ws resolved", func() bool { return resolveExprFor(tokWS) != "" })
	if !strings.Contains(resolveExprFor(tokWS), ",true)") {
		t.Fatalf("ws expected true, got %s", resolveExprFor(tokWS))
	}

	// Trap route resolves false.
	tokTrap := "44444444444444444444444444444444"
	tr.pushEvent("sess-w1", "Runtime.bindingCalled", cdpruntime.EventBindingCalled{
		Name:    wg.bindingName,
		Payload: fmt.Sprintf(`{"s":%q,"id":%q,"k":"http_request","m":"GET","u":"http://127.0.0.1:54321/forbidden-third-party"}`, wg.sessionSecret, tokTrap),
	})
	waitUntil(t, "trap resolved", func() bool { return resolveExprFor(tokTrap) != "" })
	if !strings.Contains(resolveExprFor(tokTrap), ",false)") {
		t.Fatalf("trap expected false, got %s", resolveExprFor(tokTrap))
	}
}

func TestSidecarDisconnectFailsClosedAndCloseDoesNotDeadlock(t *testing.T) {
	b, tr := newTestSidecarBrowser(t, &fakeGate{}, false, nil)

	tr.dropWithError(errors.New("sidecar died mid-operation"))

	waitUntil(t, "workerCtx cancelled on disconnect", func() bool {
		return b.workerCtx.Err() != nil && b.tabCtx.Err() != nil
	})
	if err := b.run(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("run after sidecar death err=%v want ErrClosed", err)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("Close after sidecar death err=%v want nil", err)
	}
}

func TestBuildWorkerGateBootstrapNoBlockingAccessAndBaseEncoding(t *testing.T) {
	// Static regression guard: bootstrap must NEVER access G.location,
	// self.location, G.navigator, or G.caches at top level (these
	// WorkerGlobalScope attribute getters can hang on a
	// waitForDebuggerOnStart-paused dedicated worker).
	for _, forbidden := range []string{"G.location", "self.location", "G.navigator", "self.navigator", "G.caches", "self.caches"} {
		// Strip line comments so explanatory comments don't trigger false positives.
		var codeLines []string
		for _, line := range strings.Split(workerGateBootstrapTemplate, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			codeLines = append(codeLines, line)
		}
		code := strings.Join(codeLines, "\n")
		if strings.Contains(code, forbidden) {
			t.Fatalf("workerGateBootstrapTemplate accesses blocking attribute %q", forbidden)
		}
	}

	// Verify baseHref JSON encoding for HTTP, blob, empty, and special-char inputs.
	cases := []struct {
		name    string
		baseURL string
		wantLit string
	}{
		{"http", "http://127.0.0.1:54321/static/worker.js", `"http://127.0.0.1:54321/static/worker.js"`},
		{"blob", "blob:http://127.0.0.1:54321/01234567-89ab-cdef", `"blob:http://127.0.0.1:54321/01234567-89ab-cdef"`},
		{"empty", "", `""`},
		{"special", "https://example.com/w.js?a=\"1\"&b='2'\n", `"https://example.com/w.js?a=\"1\"\u0026b='2'\n"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expr := buildWorkerGateBootstrap("__b", "__r", "0123456789abcdef0123456789abcdef", tc.baseURL, 5*time.Second)
			wantSuffix := `("__b","__r","0123456789abcdef0123456789abcdef",` + tc.wantLit + `,5000);`
			if !strings.HasSuffix(expr, wantSuffix) {
				t.Fatalf("bootstrap suffix mismatch:\ngot tail:  %s\nwant tail: %s", expr[max(0, len(expr)-len(wantSuffix)-20):], wantSuffix)
			}
		})
	}
}

func TestSidecarWorkerThreadsTargetURLToBootstrap(t *testing.T) {
	_, tr := newTestSidecarBrowser(t, &fakeGate{}, false, nil)
	const workerURL = "blob:http://127.0.0.1:54321/abcdef-1234"

	tr.pushEvent("sess-main", "Target.attachedToTarget", target.EventAttachedToTarget{
		SessionID:          "sess-w-url",
		WaitingForDebugger: true,
		TargetInfo:         &target.Info{TargetID: "worker-url", Type: "worker", URL: workerURL},
	})
	waitUntil(t, "worker-url resumed", func() bool {
		for _, c := range tr.commands() {
			if c.SessionID == "sess-w-url" && c.Method == cdpruntime.CommandRunIfWaitingForDebugger {
				return true
			}
		}
		return false
	})

	var evalExpr string
	for _, c := range tr.commands() {
		if c.SessionID == "sess-w-url" && c.Method == cdpruntime.CommandEvaluate {
			b, _ := json.Marshal(c.Params)
			var p struct {
				Expression string `json:"expression"`
			}
			if err := json.Unmarshal(b, &p); err == nil {
				evalExpr = p.Expression
				break
			}
		}
	}
	if evalExpr == "" {
		t.Fatal("missing Runtime.evaluate for worker bootstrap")
	}
	wantEncoded, _ := json.Marshal(workerURL)
	if !strings.Contains(evalExpr, ","+string(wantEncoded)+",5000);") {
		t.Fatalf("worker bootstrap did not embed targetInfo.url %s", wantEncoded)
	}
}
