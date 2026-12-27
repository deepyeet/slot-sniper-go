package cdp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/target"
	"github.com/coder/websocket"
)

const (
	// sidecarReadLimit bounds one incoming CDP WebSocket frame.
	// Fetch.requestPaused payloads can include POST bodies and
	// headers, so 16 MiB gives ample headroom while staying bounded.
	sidecarReadLimit int64 = 16 << 20

	// maxSidecarPending bounds concurrently in-flight RPC calls on the
	// sidecar so a stalled browser cannot cause unbounded map growth.
	maxSidecarPending = 512

	// sidecarWriteTimeout bounds one loopback WebSocket write. We bind
	// writes to the sidecar's own connection context rather than the
	// caller's per-RPC context because coder/websocket closes the whole
	// connection if any Write context expires.
	sidecarWriteTimeout = 10 * time.Second

	// maxVersionBodyBytes bounds the HTTP /json/version response body
	// when discovering a remote browser's WebSocket URL.
	maxVersionBodyBytes int64 = 64 << 10
)

var (
	errSidecarClosed      = errors.New("cdp: sidecar connection closed")
	errSidecarPendingFull = errors.New("cdp: sidecar pending call limit reached")
)

// cdpEvent is one incoming CDP event routed by the sidecar read loop.
type cdpEvent struct {
	SessionID target.SessionID
	Method    string
	Params    json.RawMessage
}

// cdpRequest is one outgoing CDP JSON-RPC command.
type cdpRequest struct {
	ID        int64            `json:"id"`
	Method    string           `json:"method"`
	Params    any              `json:"params,omitempty"`
	SessionID target.SessionID `json:"sessionId,omitempty"`
}

// cdpError is a protocol-level CDP error returned in a response frame.
type cdpError struct {
	Code    int64  `json:"code"`
	Message string `json:"message"`
	Data    string `json:"data,omitempty"`
}

func (e *cdpError) Error() string {
	if e == nil {
		return ""
	}
	if e.Data != "" {
		return fmt.Sprintf("cdp error %d: %s (%s)", e.Code, e.Message, e.Data)
	}
	return fmt.Sprintf("cdp error %d: %s", e.Code, e.Message)
}

// cdpMessage is the union of CDP response and event frames.
type cdpMessage struct {
	ID        int64            `json:"id,omitempty"`
	Method    string           `json:"method,omitempty"`
	Params    json.RawMessage  `json:"params,omitempty"`
	Result    json.RawMessage  `json:"result,omitempty"`
	Error     *cdpError        `json:"error,omitempty"`
	SessionID target.SessionID `json:"sessionId,omitempty"`
}

type cdpResponse struct {
	result json.RawMessage
	err    error
}

// sidecarTransport abstracts the raw message transport underneath
// sidecarClient so the client and child-gating state machine can be
// unit-tested without Chromium or network sockets.
type sidecarTransport interface {
	read(ctx context.Context) ([]byte, error)
	write(ctx context.Context, payload []byte) error
	close() error
}

// wsTransport adapts github.com/coder/websocket to sidecarTransport.
type wsTransport struct {
	conn *websocket.Conn
}

func dialWSTransport(ctx context.Context, wsURL string) (sidecarTransport, error) {
	if err := validateLoopbackWSURL(wsURL); err != nil {
		return nil, err
	}
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		return nil, fmt.Errorf("cdp: dial sidecar: %w", err)
	}
	conn.SetReadLimit(sidecarReadLimit)
	return &wsTransport{conn: conn}, nil
}

func (t *wsTransport) read(ctx context.Context) ([]byte, error) {
	_, data, err := t.conn.Read(ctx)
	return data, err
}

func (t *wsTransport) write(ctx context.Context, payload []byte) error {
	return t.conn.Write(ctx, websocket.MessageText, payload)
}

func (t *wsTransport) close() error {
	return t.conn.CloseNow()
}

// sidecarClient is a minimal, flat-session CDP JSON-RPC client over
// its own WebSocket connection to the browser endpoint. chromedp drops
// events for auto-attach session IDs it did not create and cannot send
// commands on an arbitrary sessionId, so child target gating runs over
// this sidecar connection instead.
//
// Invariant: onEvent is invoked synchronously on the read loop
// goroutine and MUST NOT block or call back into sidecarClient.call;
// handlers enqueue or spawn goroutines for any outbound CDP work.
type sidecarClient struct {
	transport    sidecarTransport
	onEvent      func(cdpEvent)
	onDisconnect func(error)

	connCtx    context.Context
	connCancel context.CancelFunc

	nextID atomic.Int64

	writeMu sync.Mutex

	pendingMu sync.Mutex
	pending   map[int64]chan cdpResponse
	closing   bool
	closed    bool

	doneOnce sync.Once
	done     chan struct{}
	readDone chan struct{}
	closeErr atomic.Value // stores error
}

func newSidecarClient(transport sidecarTransport, onEvent func(cdpEvent), onDisconnect func(error)) *sidecarClient {
	connCtx, connCancel := context.WithCancel(context.Background())
	sc := &sidecarClient{
		transport:    transport,
		onEvent:      onEvent,
		onDisconnect: onDisconnect,
		connCtx:      connCtx,
		connCancel:   connCancel,
		pending:      make(map[int64]chan cdpResponse),
		done:         make(chan struct{}),
		readDone:     make(chan struct{}),
	}
	go sc.readLoop()
	return sc
}

func dialSidecar(ctx context.Context, wsURL string, onEvent func(cdpEvent), onDisconnect func(error)) (*sidecarClient, error) {
	tr, err := dialWSTransport(ctx, wsURL)
	if err != nil {
		return nil, err
	}
	return newSidecarClient(tr, onEvent, onDisconnect), nil
}

// call sends one CDP command (optionally scoped to sessionID) and waits
// for its response, respecting ctx. A per-call ctx timeout cancels only
// this call and does NOT tear down the shared WebSocket transport.
func (s *sidecarClient) call(ctx context.Context, sessionID target.SessionID, method string, params any, out any) error {
	if ctx == nil {
		return fmt.Errorf("%w: nil context", ErrInvalidOptions)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	id := s.nextID.Add(1)
	req := cdpRequest{
		ID:        id,
		Method:    method,
		Params:    params,
		SessionID: sessionID,
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("cdp: marshal %s: %w", method, err)
	}

	ch := make(chan cdpResponse, 1)
	s.pendingMu.Lock()
	if s.closed || s.closing {
		s.pendingMu.Unlock()
		return errSidecarClosed
	}
	if len(s.pending) >= maxSidecarPending {
		s.pendingMu.Unlock()
		return errSidecarPendingFull
	}
	s.pending[id] = ch
	s.pendingMu.Unlock()

	writeErr := s.writeFrame(payload)
	if writeErr != nil {
		s.deletePending(id)
		return fmt.Errorf("cdp: write %s: %w", method, writeErr)
	}

	select {
	case resp := <-ch:
		if resp.err != nil {
			return resp.err
		}
		if out != nil && len(resp.result) > 0 {
			if err := json.Unmarshal(resp.result, out); err != nil {
				return fmt.Errorf("cdp: decode %s result: %w", method, err)
			}
		}
		return nil
	case <-ctx.Done():
		s.deletePending(id)
		return ctx.Err()
	case <-s.done:
		s.deletePending(id)
		if v := s.closeErr.Load(); v != nil {
			if err, ok := v.(error); ok && err != nil {
				return fmt.Errorf("%w: %v", errSidecarClosed, err)
			}
		}
		return errSidecarClosed
	}
}

func (s *sidecarClient) writeFrame(payload []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.pendingMu.Lock()
	dead := s.closed || s.closing
	s.pendingMu.Unlock()
	if dead {
		return errSidecarClosed
	}

	writeCtx, cancel := context.WithTimeout(s.connCtx, sidecarWriteTimeout)
	defer cancel()
	return s.transport.write(writeCtx, payload)
}

func (s *sidecarClient) deletePending(id int64) {
	s.pendingMu.Lock()
	delete(s.pending, id)
	s.pendingMu.Unlock()
}

func (s *sidecarClient) readLoop() {
	defer close(s.readDone)
	var readErr error
	for {
		data, err := s.transport.read(s.connCtx)
		if err != nil {
			readErr = err
			break
		}
		var msg cdpMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			// Malformed JSON from the browser is unexpected; treat as
			// transport corruption and fail closed.
			readErr = fmt.Errorf("cdp: decode sidecar frame: %w", err)
			break
		}
		if msg.ID != 0 {
			s.pendingMu.Lock()
			ch, ok := s.pending[msg.ID]
			if ok {
				delete(s.pending, msg.ID)
			}
			s.pendingMu.Unlock()
			if ok {
				if msg.Error != nil {
					ch <- cdpResponse{err: msg.Error}
				} else {
					ch <- cdpResponse{result: msg.Result}
				}
			}
			continue
		}
		if msg.Method != "" && s.onEvent != nil {
			s.onEvent(cdpEvent{
				SessionID: msg.SessionID,
				Method:    msg.Method,
				Params:    msg.Params,
			})
		}
	}

	// Mark closed and unblock every pending caller.
	s.pendingMu.Lock()
	intentional := s.closing
	s.closed = true
	for id := range s.pending {
		delete(s.pending, id)
	}
	s.pendingMu.Unlock()

	if readErr != nil {
		s.closeErr.Store(readErr)
	}
	s.doneOnce.Do(func() { close(s.done) })
	s.connCancel()
	_ = s.transport.close()

	if !intentional && s.onDisconnect != nil {
		// Dispatch asynchronously so onDisconnect can never deadlock
		// trying to close the sidecar or join readDone.
		go s.onDisconnect(readErr)
	}
}

// close intentionally shuts down the sidecar transport, unblocks all
// pending RPCs, and waits for the read loop to exit. It is idempotent
// and does not invoke onDisconnect.
func (s *sidecarClient) close() {
	if s == nil {
		return
	}
	s.pendingMu.Lock()
	s.closing = true
	s.closed = true
	s.pendingMu.Unlock()

	s.doneOnce.Do(func() { close(s.done) })
	s.connCancel()
	_ = s.transport.close()
	<-s.readDone
}

// sidecarFetchExecutor implements requestExecutor for Fetch.requestPaused
// events arriving on a sidecar child session (popup, iframe, service_worker,
// shared_worker).
type sidecarFetchExecutor struct {
	sc        *sidecarClient
	sessionID target.SessionID
}

func (e sidecarFetchExecutor) continueRequest(ctx context.Context, id fetch.RequestID) error {
	return e.sc.call(ctx, e.sessionID, fetch.CommandContinueRequest, fetch.ContinueRequest(id), nil)
}

func (e sidecarFetchExecutor) failRequest(ctx context.Context, id fetch.RequestID) error {
	return e.sc.call(ctx, e.sessionID, fetch.CommandFailRequest,
		fetch.FailRequest(id, network.ErrorReasonBlockedByClient), nil)
}

// --- endpoint discovery ---

// devToolsEndpoint holds both the http base URL (for takeover DebugURL)
// and the browser WebSocket debugger URL (for sidecar dialing).
type devToolsEndpoint struct {
	httpURL string
	wsURL   string
}

// parseDevToolsActivePortEndpoint parses Chromium's DevToolsActivePort
// file: line 1 is the ephemeral port, line 2 is the /devtools/browser/...
// WebSocket path.
func parseDevToolsActivePortEndpoint(content string) (devToolsEndpoint, error) {
	rawLines := strings.Split(strings.TrimSpace(content), "\n")
	if len(rawLines) < 2 {
		return devToolsEndpoint{}, ErrDebugURLUnknown
	}
	port := strings.TrimSpace(rawLines[0])
	wsPath := strings.TrimSpace(rawLines[1])
	if !validPort(port) {
		return devToolsEndpoint{}, ErrDebugURLUnknown
	}
	if !strings.HasPrefix(wsPath, "/") || strings.ContainsAny(wsPath, " \t\r\n@#?") {
		return devToolsEndpoint{}, ErrDebugURLUnknown
	}
	wsURL := "ws://127.0.0.1:" + port + wsPath
	if err := validateLoopbackWSURL(wsURL); err != nil {
		return devToolsEndpoint{}, ErrDebugURLUnknown
	}
	return devToolsEndpoint{
		httpURL: "http://127.0.0.1:" + port,
		wsURL:   wsURL,
	}, nil
}

// readDevToolsEndpoint polls <profile>/DevToolsActivePort until both
// port and WebSocket path are readable, or ctx/timeout expires.
func readDevToolsEndpoint(ctx context.Context, profileDir string, timeout time.Duration) (devToolsEndpoint, error) {
	path := filepath.Join(profileDir, "DevToolsActivePort")
	deadline := time.Now().Add(timeout)
	for {
		data, err := os.ReadFile(path)
		if err == nil {
			if ep, perr := parseDevToolsActivePortEndpoint(string(data)); perr == nil {
				return ep, nil
			}
		}
		if time.Now().After(deadline) {
			return devToolsEndpoint{}, fmt.Errorf("%w: %s", ErrDebugURLUnknown, path)
		}
		select {
		case <-ctx.Done():
			return devToolsEndpoint{}, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// validateLoopbackWSURL ensures a WebSocket debugger URL uses ws/wss
// with a loopback host, explicit port, and no userinfo.
func validateLoopbackWSURL(raw string) error {
	if err := validateRemoteDebugURL(raw); err != nil {
		return err
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("%w: unparseable websocket URL", ErrInvalidOptions)
	}
	switch strings.ToLower(u.Scheme) {
	case "ws", "wss":
		return nil
	default:
		return fmt.Errorf("%w: expected ws/wss debugger URL, got %q", ErrInvalidOptions, u.Scheme)
	}
}

// resolveRemoteWSURL turns Options.RemoteDebugURL (already validated as
// loopback) into a loopback ws/wss browser debugger URL. If remoteURL
// is already ws/wss it is returned directly; if http/https, we query
// <remoteURL>/json/version without following redirects and validate
// that webSocketDebuggerUrl is also loopback before returning it.
func resolveRemoteWSURL(ctx context.Context, remoteURL string) (string, error) {
	if err := validateRemoteDebugURL(remoteURL); err != nil {
		return "", err
	}
	u, err := url.Parse(strings.TrimSpace(remoteURL))
	if err != nil {
		return "", fmt.Errorf("%w: unparseable RemoteDebugURL", ErrInvalidOptions)
	}
	switch strings.ToLower(u.Scheme) {
	case "ws", "wss":
		return u.String(), nil
	case "http", "https":
	default:
		return "", fmt.Errorf("%w: unsupported RemoteDebugURL scheme %q", ErrInvalidOptions, u.Scheme)
	}

	versionURL := u.Scheme + "://" + u.Host + "/json/version"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, versionURL, nil)
	if err != nil {
		return "", fmt.Errorf("cdp: build remote version request: %w", err)
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("cdp: query remote /json/version: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("cdp: remote /json/version returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxVersionBodyBytes+1))
	if err != nil {
		return "", fmt.Errorf("cdp: read remote /json/version: %w", err)
	}
	if int64(len(body)) > maxVersionBodyBytes {
		return "", fmt.Errorf("cdp: remote /json/version body too large")
	}
	var meta struct {
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	if err := json.Unmarshal(body, &meta); err != nil {
		return "", fmt.Errorf("cdp: parse remote /json/version: %w", err)
	}
	wsURL := strings.TrimSpace(meta.WebSocketDebuggerURL)
	if err := validateLoopbackWSURL(wsURL); err != nil {
		return "", fmt.Errorf("cdp: invalid remote webSocketDebuggerUrl: %w", err)
	}
	return wsURL, nil
}
