package cdp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	cdpruntime "github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"

	"slot-sniper/internal/driver"
)

// This file is the policy-gate layer (PLAN B17/N9): every request from
// the main target and from every child target (popups, OOPIF iframes,
// service workers, shared workers, dedicated workers, and nested
// workers) is decided by gate.CheckNetwork on a bounded worker pool,
// never synchronously inside an event listener (which would deadlock
// CDP dispatch), with a 2-second fail-closed budget.
//
// Why child targets run over a dedicated sidecar WebSocket connection
// (see docs/CDP_WORKER_FIX.md for empirical Chrome 159 measurements):
//
//  1. chromedp drops events for auto-attach session IDs it did not
//     create and cannot send commands on an arbitrary flat sessionId.
//     A dedicated sidecar CDP connection (sidecar.go) therefore owns
//     child auto-attach while chromedp's main session owns main-tab
//     Fetch.enable (with Target.setAutoAttach disabled on chromedp's
//     session to avoid double-pausing children).
//  2. Browser-level Target.setAutoAttach(waitForDebuggerOnStart=true,
//     flatten=true, filter=browserAttachFilter) captures pages
//     (popups), service_worker, and shared_worker targets. A recursive
//     session-chain Target.setAutoAttach(filter=chainAttachFilter)
//     armed on the main page's sidecar session and on every attached
//     child captures dedicated workers (including nested workers) and
//     OOPIF iframes.
//  3. Dedicated worker targets do NOT implement the CDP Fetch domain
//     (Fetch.enable returns -32601). Page/iframe/service_worker/
//     shared_worker sessions use native Fetch.enable on the sidecar;
//     dedicated workers install a tamper-resistant JS binding gate
//     (worker_gate.go) while paused at waitForDebuggerOnStart, routing
//     every network request through the exact same decidePaused /
//     gate.CheckNetwork policy before resuming.
//  4. Any child whose gate setup fails is closed via Target.closeTarget
//     and never resumed (nor detached while paused), failing closed.

// maxChildTargets bounds concurrently tracked child targets per
// browser (review T4.3-B2: detach/destroy/crash evict, so the cap is
// concurrent, not cumulative). Beyond it, new children are failed
// closed (closeTarget attempted; never resumed or detached while
// paused) and logged.
const maxChildTargets = 64

// browserAttachFilter attaches browser-scoped targets on the sidecar:
// popups/pages, service workers, and shared workers. Dedicated workers
// and OOPIF iframes are attached exclusively by chainAttachFilter,
// keeping the two filters disjoint.
var browserAttachFilter = target.Filter{
	{Type: "page", Exclude: false},
	{Type: "service_worker", Exclude: false},
	{Type: "shared_worker", Exclude: false},
	{Exclude: true},
}

// chainAttachFilter attaches session-scoped descendants on the main
// page's sidecar session and recursively on every child session:
// dedicated workers (including nested workers) and OOPIF iframes.
var chainAttachFilter = target.Filter{
	{Type: "worker", Exclude: false},
	{Type: "iframe", Exclude: false},
	{Exclude: true},
}

type childState int

const (
	childArming childState = iota
	childArmed
	childFailed
)

type dupSession struct {
	sessionID          target.SessionID
	waitingForDebugger bool
}

// childTarget is one tracked sidecar-attached child target.
type childTarget struct {
	targetID    target.ID
	sessionID   target.SessionID
	targetType  string
	state       childState
	dupSessions []dupSession
}

// evictChild removes one tracked child by targetID along with its
// primary session and worker-gate mappings (no-op if absent).
func (b *Browser) evictChild(id target.ID) {
	b.childrenMu.Lock()
	child, ok := b.children[id]
	if ok {
		delete(b.children, id)
		delete(b.sessionToTarget, child.sessionID)
		delete(b.workerGates, child.sessionID)
	}
	b.childrenMu.Unlock()
}

// onSidecarDetached removes the child owned by sessionID. Detaching a
// secondary/duplicate session does not evict the primary target.
func (b *Browser) onSidecarDetached(sessionID target.SessionID) {
	if sessionID == "" {
		return
	}
	b.childrenMu.Lock()
	if id, ok := b.sessionToTarget[sessionID]; ok {
		delete(b.sessionToTarget, sessionID)
		delete(b.workerGates, sessionID)
		if child, exists := b.children[id]; exists && child.sessionID == sessionID {
			delete(b.children, id)
		}
		b.childrenMu.Unlock()
		return
	}
	isMain := b.mainSidecarSession != "" && sessionID == b.mainSidecarSession
	b.childrenMu.Unlock()
	if isMain {
		b.logger.Debug("cdp: sidecar main session detached")
	}
}

func (b *Browser) lookupWorkerGate(sessionID target.SessionID) *workerGateSession {
	b.childrenMu.Lock()
	defer b.childrenMu.Unlock()
	return b.workerGates[sessionID]
}

// pausedRequest is the gate-relevant slice of a Fetch.requestPaused
// event (or dedicated-worker binding request), extracted so the
// decision logic is unit-testable with a fake gate and fake executor,
// no Chromium required.
type pausedRequest struct {
	requestID    fetch.RequestID
	method       string
	rawURL       string
	resourceType network.ResourceType
	headers      network.Headers
}

// requestExecutor continues or fails one paused request on the
// session it was paused on.
type requestExecutor interface {
	continueRequest(ctx context.Context, id fetch.RequestID) error
	failRequest(ctx context.Context, id fetch.RequestID) error
}

// sessionExecutor is the production requestExecutor for the main
// chromedp target context.
type sessionExecutor struct{ ctx context.Context }

func (e sessionExecutor) continueRequest(ctx context.Context, id fetch.RequestID) error {
	return fetch.ContinueRequest(id).Do(withExecutorCtx(ctx, e.ctx))
}

func (e sessionExecutor) failRequest(ctx context.Context, id fetch.RequestID) error {
	return fetch.FailRequest(id, network.ErrorReasonBlockedByClient).Do(withExecutorCtx(ctx, e.ctx))
}

// withExecutorCtx runs a CDP action under the caller's deadline but
// with the target session's executor. chromedp actions take their
// executor from the context value, so we transplant it.
func withExecutorCtx(ctx, sessionCtx context.Context) context.Context {
	// cdp.WithExecutor is the public transplant; the executor itself
	// is the session's Target, obtained via chromedp.FromContext.
	if c := chromedp.FromContext(sessionCtx); c != nil && c.Target != nil {
		return cdp.WithExecutor(ctx, c.Target)
	}
	return ctx
}

// decidePaused applies the gate to one paused request and continues
// or fails it. It is the whole policy in one place:
//
//   - about:/data:/blob: URLs carry no network egress and continue
//     ungated (the initial about:blank tab, inline data, object
//     URLs). Everything else non-http(s)/ws(s) — file:, ftp:,
//     chrome:, extensions — fails closed.
//   - Plain http/ws is allowed only to loopback and only when
//     allowLoopbackHTTP is set, mirroring the gate's own rule as
//     defense in depth against a misconfigured gate.
//   - Otherwise the intent (document=navigate, websocket upgrade or
//     resource type=websocket, everything else=http_request) goes to
//     gate.CheckNetwork, which is where a destructive PermitBinding
//     burns. Denial, gate timeout, or a missing method fails the
//     request; it never reaches the network.
//
// The 2-second budget covers the gate decision and the
// continue/fail round-trip. A gate that ignores its context cannot
// hold the request open past the budget: the request is failed and
// the late gate goroutine's result is discarded (a permit it burns
// late is wasted, never spent on a sent request — fail-closed).
func decidePaused(ctx context.Context, gate driver.PreActionGate, allowLoopbackHTTP bool, logger *slog.Logger, exec requestExecutor, req pausedRequest) {
	budgetCtx, cancel := context.WithTimeout(ctx, fetchGateTimeout)
	defer cancel()

	fail := func(reason string) {
		if logger != nil {
			// Method and reason only: URLs may carry tokens and are
			// never logged by the gate path.
			logger.Debug("cdp: fetch gate failed request", "method", req.method, "reason", reason)
		}
		// Deliver the fail on a fresh budget: the decision budget
		// may already be expired (gate timeout), and a fail sent on
		// an expired context never reaches Chromium, leaving the
		// page hanging on a paused request. If even this cannot be
		// delivered the request stays paused; still fail-closed
		// (no egress), only availability suffers.
		failCtx, failCancel := context.WithTimeout(context.WithoutCancel(ctx), fetchGateTimeout)
		defer failCancel()
		_ = exec.failRequest(failCtx, req.requestID)
	}

	u, err := url.Parse(req.rawURL)
	if err != nil || u.Scheme == "" {
		fail("unparseable")
		return
	}
	switch strings.ToLower(u.Scheme) {
	case "about", "data", "blob":
		_ = exec.continueRequest(budgetCtx, req.requestID)
		return
	case "https", "wss":
		// gated below
	case "http", "ws":
		if !allowLoopbackHTTP || !isLoopbackHost(u.Hostname()) {
			fail("plain-http")
			return
		}
	default:
		fail("scheme")
		return
	}
	if u.Host == "" || u.User != nil {
		fail("host")
		return
	}
	method := strings.ToUpper(strings.TrimSpace(req.method))
	if method == "" {
		fail("method")
		return
	}
	if gate == nil {
		fail("no-gate")
		return
	}
	intent := driver.ActionIntent{
		Kind:   intentKind(req),
		Method: method,
		URL:    req.rawURL,
	}

	decision := make(chan error, 1)
	go func() { decision <- gate.CheckNetwork(budgetCtx, intent) }()
	select {
	case err := <-decision:
		if err != nil {
			fail("gate-denied")
			return
		}
	case <-budgetCtx.Done():
		fail("gate-timeout")
		return
	}
	if err := exec.continueRequest(budgetCtx, req.requestID); err != nil {
		// Continue could not be delivered within budget; try to fail
		// explicitly so the page is not left hanging on a request we
		// approved but could not release. Either way nothing was
		// sent: a paused request has not reached the network.
		failCtx, failCancel := context.WithTimeout(context.Background(), fetchGateTimeout)
		defer failCancel()
		_ = exec.failRequest(failCtx, req.requestID)
	}
}

// intentKind classifies a paused request for the gate. A websocket
// is recognized by resource type or by the Upgrade header on the
// handshake request; documents are navigations; everything else
// (XHR/fetch, subresources, form posts) is a plain HTTP request
// signature-checked by method/host/path.
func intentKind(req pausedRequest) driver.ActionKind {
	if req.resourceType == network.ResourceTypeWebSocket || hasWebSocketUpgrade(req.headers) {
		return driver.ActionWebSocket
	}
	if req.resourceType == network.ResourceTypeDocument {
		return driver.ActionNavigate
	}
	return driver.ActionHTTPRequest
}

func hasWebSocketUpgrade(headers network.Headers) bool {
	for name, value := range headers {
		if !strings.EqualFold(name, "upgrade") {
			continue
		}
		s, ok := value.(string)
		if !ok {
			continue
		}
		for _, token := range strings.Split(s, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "websocket") {
				return true
			}
		}
	}
	return false
}

// fetchGatekeeper owns the bounded worker pool that decides paused
// requests (from main Fetch, sidecar Fetch, and dedicated-worker JS
// bindings). Listeners only enqueue; they never block and never call
// CDP synchronously.
type fetchGatekeeper struct {
	gate              driver.PreActionGate
	allowLoopbackHTTP bool
	logger            *slog.Logger
	ctx               context.Context
	wg                *sync.WaitGroup

	queue chan gateJob
	once  sync.Once
}

type gateJob struct {
	exec requestExecutor
	req  pausedRequest
}

const (
	gateWorkers   = 16
	gateQueueSize = 256
)

func newFetchGatekeeper(gate driver.PreActionGate, allowLoopbackHTTP bool, logger *slog.Logger, ctx context.Context, wg *sync.WaitGroup) *fetchGatekeeper {
	return &fetchGatekeeper{
		gate: gate, allowLoopbackHTTP: allowLoopbackHTTP,
		logger: logger, ctx: ctx, wg: wg,
		queue: make(chan gateJob, gateQueueSize),
	}
}

func (g *fetchGatekeeper) start() {
	g.once.Do(func() {
		for i := 0; i < gateWorkers; i++ {
			g.wg.Add(1)
			go func() {
				defer g.wg.Done()
				for {
					select {
					case <-g.ctx.Done():
						return
					case job := <-g.queue:
						decidePaused(g.ctx, g.gate, g.allowLoopbackHTTP, g.logger, job.exec, job.req)
					}
				}
			}()
		}
	})
}

// enqueue offers a paused request to the pool without blocking the
// listener. A full queue drops the job: the request stays paused in
// Chromium (or hits the JS wrapper's fail-closed timeout) rather than
// being waved through or stalling CDP event dispatch.
func (g *fetchGatekeeper) enqueue(job gateJob) {
	select {
	case g.queue <- job:
	default:
		g.logger.Warn("cdp: fetch gate queue full, request left paused (fail closed)",
			"method", job.req.method)
	}
}

// onMainTargetEvent returns the chromedp listener for the main tab
// session. Child targets are owned exclusively by the sidecar, so this
// listener only routes main-session Fetch events.
func (b *Browser) onMainTargetEvent(sessionCtx context.Context) func(ev any) {
	exec := sessionExecutor{ctx: sessionCtx}
	return func(ev any) {
		switch ev := ev.(type) {
		case *fetch.EventRequestPaused:
			req := pausedRequest{
				requestID:    ev.RequestID,
				resourceType: ev.ResourceType,
			}
			if ev.Request != nil {
				req.method = ev.Request.Method
				req.rawURL = ev.Request.URL
				req.headers = ev.Request.Headers
			}
			b.gatekeeper.enqueue(gateJob{exec: exec, req: req})
		case *fetch.EventAuthRequired:
			// HandleAuthRequests is false, so this should not fire.
			// If it ever does, cancel the auth challenge rather than
			// leaving the request paused or answering it.
			if !b.addWorker() {
				return
			}
			go func() {
				defer b.wg.Done()
				ctx, cancel := context.WithTimeout(b.workerCtx, fetchGateTimeout)
				defer cancel()
				_ = fetch.ContinueWithAuth(ev.RequestID,
					&fetch.AuthChallengeResponse{Response: fetch.AuthChallengeResponseResponseCancelAuth}).
					Do(withExecutorCtx(ctx, sessionCtx))
			}()
		}
	}
}

// Forward-compatible sidecar event wire structs. Using plain string
// fields avoids cdproto's strict enum UnmarshalJSON errors when running
// against newer Chrome milestones (e.g. Chrome 159) or partial fields.
type sidecarRequestPausedEvent struct {
	RequestID    fetch.RequestID `json:"requestId"`
	ResourceType string          `json:"resourceType"`
	Request      *struct {
		URL     string          `json:"url"`
		Method  string          `json:"method"`
		Headers network.Headers `json:"headers"`
	} `json:"request"`
}

type sidecarAuthRequiredEvent struct {
	RequestID fetch.RequestID `json:"requestId"`
}

type sidecarAttachedEvent struct {
	SessionID          target.SessionID `json:"sessionId"`
	WaitingForDebugger bool             `json:"waitingForDebugger"`
	TargetInfo         *struct {
		TargetID target.ID `json:"targetId"`
		Type     string    `json:"type"`
		URL      string    `json:"url"`
	} `json:"targetInfo"`
}

type sidecarBindingCalledEvent struct {
	Name    string `json:"name"`
	Payload string `json:"payload"`
}

// onSidecarEvent dispatches incoming CDP events from the sidecar read
// loop. It MUST NEVER block or call sidecar.call synchronously; any
// outbound CDP call happens on a worker or gatekeeper goroutine.
func (b *Browser) onSidecarEvent(ev cdpEvent) {
	switch ev.Method {
	case "Target.attachedToTarget":
		var attached sidecarAttachedEvent
		if err := json.Unmarshal(ev.Params, &attached); err != nil {
			b.logger.Warn("cdp: decode Target.attachedToTarget failed", "error", err.Error())
			return
		}
		b.onSidecarAttached(&attached)

	case "Target.detachedFromTarget":
		var detached struct {
			SessionID target.SessionID `json:"sessionId"`
		}
		if err := json.Unmarshal(ev.Params, &detached); err != nil {
			return
		}
		b.onSidecarDetached(detached.SessionID)

	case "Target.targetDestroyed":
		var destroyed struct {
			TargetID target.ID `json:"targetId"`
		}
		if err := json.Unmarshal(ev.Params, &destroyed); err != nil {
			return
		}
		b.evictChild(destroyed.TargetID)

	case "Target.targetCrashed":
		var crashed struct {
			TargetID target.ID `json:"targetId"`
		}
		if err := json.Unmarshal(ev.Params, &crashed); err != nil {
			return
		}
		b.evictChild(crashed.TargetID)

	case "Fetch.requestPaused":
		if ev.SessionID == "" || b.gatekeeper == nil {
			return
		}
		var paused sidecarRequestPausedEvent
		if err := json.Unmarshal(ev.Params, &paused); err != nil {
			b.logger.Warn("cdp: decode Fetch.requestPaused failed", "error", err.Error())
			return
		}
		sc := b.currentSidecar()
		if sc == nil {
			return
		}
		req := pausedRequest{
			requestID:    paused.RequestID,
			resourceType: network.ResourceType(paused.ResourceType),
		}
		if paused.Request != nil {
			req.method = paused.Request.Method
			req.rawURL = paused.Request.URL
			req.headers = paused.Request.Headers
		}
		b.gatekeeper.enqueue(gateJob{
			exec: sidecarFetchExecutor{sc: sc, sessionID: ev.SessionID},
			req:  req,
		})

	case "Fetch.authRequired":
		if ev.SessionID == "" {
			return
		}
		var auth sidecarAuthRequiredEvent
		if err := json.Unmarshal(ev.Params, &auth); err != nil {
			return
		}
		sc := b.currentSidecar()
		if sc == nil || !b.addWorker() {
			return
		}
		go func() {
			defer b.wg.Done()
			ctx, cancel := context.WithTimeout(b.workerCtx, fetchGateTimeout)
			defer cancel()
			_ = sc.call(ctx, ev.SessionID, fetch.CommandContinueWithAuth,
				fetch.ContinueWithAuth(auth.RequestID,
					&fetch.AuthChallengeResponse{Response: fetch.AuthChallengeResponseResponseCancelAuth}),
				nil)
		}()

	case "Runtime.bindingCalled":
		if ev.SessionID == "" || b.gatekeeper == nil {
			return
		}
		var called sidecarBindingCalledEvent
		if err := json.Unmarshal(ev.Params, &called); err != nil {
			return
		}
		b.onWorkerBindingCalled(ev.SessionID, &called)
	}
}

// onSidecarAttached implements the child-target state machine:
//   - Main target (spawn mode): never double-enables Fetch (chromedp
//     owns main Fetch); arms chainAttachFilter on the main sidecar
//     session and signals Launch readiness.
//   - Main target (remote mode): ignored here because setup() attaches
//     and arms it directly via Target.attachToTarget.
//   - Non-gated target types: logged loudly and never resumed ungated.
//   - Duplicate targetID while arming: queued untouched (never double
//     Fetch.enable, never resumed before primary gate is armed).
//   - Duplicate targetID after armed: resumed (if paused) and detached.
//   - Duplicate targetID after failed: left paused (fail closed).
//   - Cap reached (>= maxChildTargets): Target.closeTarget attempted;
//     never resumed or detached while paused (fail closed).
func (b *Browser) onSidecarAttached(ev *sidecarAttachedEvent) {
	if ev == nil || ev.TargetInfo == nil || ev.TargetInfo.TargetID == "" || ev.SessionID == "" {
		return
	}
	id := ev.TargetInfo.TargetID
	typ := ev.TargetInfo.Type
	targetURL := ev.TargetInfo.URL
	sessID := ev.SessionID

	if id == b.getMainTargetID() {
		if b.remote {
			// Remote automated mode attaches and arms mainTargetID directly
			// in setup() via Target.attachToTarget.
			return
		}
		b.childrenMu.Lock()
		if b.mainSidecarSession == "" {
			b.mainSidecarSession = sessID
			b.childrenMu.Unlock()
			if !b.addWorker() {
				b.signalMainArmed(ErrClosed)
				return
			}
			go func() {
				defer b.wg.Done()
				b.armMainSidecarSession(sessID, ev.WaitingForDebugger)
			}()
			return
		}
		isDup := b.mainSidecarSession != sessID
		b.childrenMu.Unlock()
		if isDup && b.addWorker() {
			go func() {
				defer b.wg.Done()
				b.releaseDuplicateSession(dupSession{sessionID: sessID, waitingForDebugger: ev.WaitingForDebugger})
			}()
		}
		return
	}

	if !gatedTargetType(typ) {
		b.logger.Warn("cdp: auto-attached target type not fetch-gated",
			"type", typ, "waiting_for_debugger", ev.WaitingForDebugger)
		return
	}

	b.childrenMu.Lock()
	if existing, exists := b.children[id]; exists {
		if existing.sessionID == sessID {
			b.childrenMu.Unlock()
			return
		}
		switch existing.state {
		case childArming:
			existing.dupSessions = append(existing.dupSessions, dupSession{
				sessionID:          sessID,
				waitingForDebugger: ev.WaitingForDebugger,
			})
			b.childrenMu.Unlock()
			return
		case childArmed:
			b.childrenMu.Unlock()
			if b.addWorker() {
				go func() {
					defer b.wg.Done()
					b.releaseDuplicateSession(dupSession{sessionID: sessID, waitingForDebugger: ev.WaitingForDebugger})
				}()
			}
			return
		default: // childFailed
			b.childrenMu.Unlock()
			return
		}
	}
	if len(b.children) >= maxChildTargets {
		b.childrenMu.Unlock()
		b.logger.Warn("cdp: child target cap reached, failing closed", "type", typ)
		if b.addWorker() {
			go func() {
				defer b.wg.Done()
				b.closeTargetBestEffort(id)
			}()
		}
		return
	}
	b.children[id] = &childTarget{
		targetID:   id,
		sessionID:  sessID,
		targetType: typ,
		state:      childArming,
	}
	b.sessionToTarget[sessID] = id
	b.childrenMu.Unlock()

	if !b.addWorker() {
		b.evictChild(id)
		return
	}
	go func() {
		defer b.wg.Done()
		b.setupSidecarChild(sessID, id, typ, targetURL)
	}()
}

// armMainSidecarSession arms chainAttachFilter (worker/iframe) on the
// main page's sidecar session and signals Launch readiness. Main-page
// Fetch is already owned by chromedp's session, so Fetch.enable is
// deliberately NOT called here.
func (b *Browser) armMainSidecarSession(sessionID target.SessionID, waitingForDebugger bool) {
	sc := b.currentSidecar()
	if sc == nil {
		b.signalMainArmed(errSidecarClosed)
		return
	}
	ctx, cancel := context.WithTimeout(b.workerCtx, 10*time.Second)
	defer cancel()

	err := sc.call(ctx, sessionID, target.CommandSetAutoAttach,
		target.SetAutoAttach(true, true).WithFlatten(true).WithFilter(chainAttachFilter), nil)
	if err != nil {
		b.signalMainArmed(fmt.Errorf("main session setAutoAttach: %w", err))
		return
	}
	if waitingForDebugger {
		if rerr := sc.call(ctx, sessionID, cdpruntime.CommandRunIfWaitingForDebugger, nil, nil); rerr != nil {
			b.signalMainArmed(fmt.Errorf("main session resume: %w", rerr))
			return
		}
	}
	b.signalMainArmed(nil)
}

// gatedTargetType is the set of target types whose network the gate
// covers: pages (popups), OOPIF iframes, dedicated workers, service
// workers, and shared workers.
func gatedTargetType(typ string) bool {
	switch typ {
	case "page", "iframe", "worker", "service_worker", "shared_worker":
		return true
	default:
		return false
	}
}

// setupSidecarChild arms recursive chain auto-attach and either native
// Fetch.enable (page/iframe/service_worker/shared_worker) or the
// dedicated-worker JS binding gate (worker), then resumes the target.
// Any failure closes the target and leaves it unresumed (fail closed).
func (b *Browser) setupSidecarChild(sessionID target.SessionID, id target.ID, typ, targetURL string) {
	sc := b.currentSidecar()
	if sc == nil {
		b.failClosedChild(id, typ, errSidecarClosed)
		return
	}
	ctx, cancel := context.WithTimeout(b.workerCtx, 10*time.Second)
	defer cancel()

	// 1. Arm recursive chain auto-attach before enabling the gate or
	// resuming so nested workers/iframes cannot escape.
	if err := sc.call(ctx, sessionID, target.CommandSetAutoAttach,
		target.SetAutoAttach(true, true).WithFlatten(true).WithFilter(chainAttachFilter), nil); err != nil {
		b.failClosedChild(id, typ, fmt.Errorf("child set auto-attach: %w", err))
		return
	}

	// 2. Arm the target-appropriate egress gate.
	if typ == "worker" {
		if err := b.setupDedicatedWorkerGate(ctx, sc, sessionID, id, targetURL); err != nil {
			b.failClosedChild(id, typ, fmt.Errorf("worker js gate setup: %w", err))
			return
		}
	} else {
		if err := sc.call(ctx, sessionID, fetch.CommandEnable,
			fetch.Enable().
				WithPatterns([]*fetch.RequestPattern{{URLPattern: "*", RequestStage: fetch.RequestStageRequest}}).
				WithHandleAuthRequests(false),
			nil); err != nil {
			b.failClosedChild(id, typ, fmt.Errorf("child enable fetch gate: %w", err))
			return
		}
	}

	// 3. Mark child armed and collect any duplicate sessions that
	// arrived while arming.
	b.childrenMu.Lock()
	child, ok := b.children[id]
	var dups []dupSession
	if ok && child.sessionID == sessionID && child.state == childArming {
		child.state = childArmed
		dups = child.dupSessions
		child.dupSessions = nil
	} else {
		ok = false
	}
	b.childrenMu.Unlock()
	if !ok {
		return
	}

	// 4. Resume ONLY after the gate is armed on this session.
	if err := sc.call(ctx, sessionID, cdpruntime.CommandRunIfWaitingForDebugger, nil, nil); err != nil {
		b.failClosedChild(id, typ, fmt.Errorf("child resume: %w", err))
		return
	}

	// 5. Release and detach any duplicate sessions queued while arming.
	for _, dup := range dups {
		b.releaseDuplicateSession(dup)
	}
}

func (b *Browser) setupDedicatedWorkerGate(ctx context.Context, sc *sidecarClient, sessionID target.SessionID, id target.ID, targetURL string) error {
	wg, err := newWorkerGateSession(sessionID, id)
	if err != nil {
		return err
	}
	if err := sc.call(ctx, sessionID, cdpruntime.CommandEnable, nil, nil); err != nil {
		return fmt.Errorf("runtime enable: %w", err)
	}
	if err := sc.call(ctx, sessionID, cdpruntime.CommandAddBinding,
		cdpruntime.AddBinding(wg.bindingName), nil); err != nil {
		return fmt.Errorf("runtime addBinding: %w", err)
	}

	// Register session before evaluating the bootstrap so binding calls
	// can be matched immediately once the worker resumes.
	b.childrenMu.Lock()
	b.workerGates[sessionID] = wg
	b.childrenMu.Unlock()

	expr := buildWorkerGateBootstrap(wg.bindingName, wg.resolverName, wg.sessionSecret, targetURL, workerGateWrapperTimeout)
	evalParams := cdpruntime.Evaluate(expr).
		WithSilent(true).
		WithReturnByValue(true).
		WithAllowUnsafeEvalBlockedByCSP(true)
	var evalOut sidecarEvaluateResult
	if err := sc.call(ctx, sessionID, cdpruntime.CommandEvaluate, evalParams, &evalOut); err != nil {
		return fmt.Errorf("install worker wrapper: %w", err)
	}
	if evalOut.ExceptionDetails != nil {
		return fmt.Errorf("worker wrapper exception: %s", evalOut.ExceptionDetails.Text)
	}
	if evalOut.Result == nil || strings.TrimSpace(string(evalOut.Result.Value)) != `"ok"` {
		return fmt.Errorf("worker wrapper returned unexpected sentinel")
	}
	return nil
}

// failClosedChild marks the child failed, clears any worker gate entry,
// and attempts Target.closeTarget. It deliberately NEVER calls
// Runtime.runIfWaitingForDebugger and NEVER detaches the auto-attach
// session (detaching a paused worker/iframe session would let Chromium
// resume it ungated).
func (b *Browser) failClosedChild(id target.ID, typ string, err error) {
	b.logger.Warn("cdp: child target gate setup failed, failing closed",
		"type", typ, "error", err.Error())
	b.childrenMu.Lock()
	if child, ok := b.children[id]; ok {
		child.state = childFailed
		delete(b.workerGates, child.sessionID)
	}
	b.childrenMu.Unlock()
	b.closeTargetBestEffort(id)
}

func (b *Browser) closeTargetBestEffort(id target.ID) {
	sc := b.currentSidecar()
	if sc == nil {
		return
	}
	ctx, cancel := context.WithTimeout(b.workerCtx, fetchGateTimeout)
	defer cancel()
	_ = sc.call(ctx, "", target.CommandCloseTarget, target.CloseTarget(id), nil)
}

// releaseDuplicateSession resumes (if paused) and detaches a duplicate
// auto-attach session AFTER the primary session's gate is already armed.
func (b *Browser) releaseDuplicateSession(dup dupSession) {
	sc := b.currentSidecar()
	if sc == nil {
		return
	}
	ctx, cancel := context.WithTimeout(b.workerCtx, fetchGateTimeout)
	defer cancel()
	if dup.waitingForDebugger {
		_ = sc.call(ctx, dup.sessionID, cdpruntime.CommandRunIfWaitingForDebugger, nil, nil)
	}
	_ = sc.call(ctx, "", target.CommandDetachFromTarget,
		target.DetachFromTarget().WithSessionID(dup.sessionID), nil)
}

// onWorkerBindingCalled validates a dedicated-worker binding payload
// and routes it through the shared fetchGatekeeper / decidePaused path.
func (b *Browser) onWorkerBindingCalled(sessionID target.SessionID, ev *sidecarBindingCalledEvent) {
	wg := b.lookupWorkerGate(sessionID)
	if wg == nil || ev.Name != wg.bindingName {
		return
	}
	sc := b.currentSidecar()
	if sc == nil {
		return
	}
	req, reqID, err := parseWorkerGatePayload(ev.Payload, wg.sessionSecret)
	if err != nil {
		if errors.Is(err, errWorkerSecretMismatch) {
			// Forged payload without closure secret: ignore without
			// calling gate.CheckNetwork (prevents permit-burn DoS).
			b.logger.Warn("cdp: worker binding rejected (secret mismatch)")
			return
		}
		b.logger.Warn("cdp: worker binding payload invalid, failing closed", "error", err.Error())
		if isHex32(reqID) && b.addWorker() {
			go func() {
				defer b.wg.Done()
				ctx, cancel := context.WithTimeout(b.workerCtx, fetchGateTimeout)
				defer cancel()
				_ = workerBindingExecutor{sc: sc, session: wg}.failRequest(ctx, fetch.RequestID(reqID))
			}()
		}
		return
	}
	b.gatekeeper.enqueue(gateJob{
		exec: workerBindingExecutor{sc: sc, session: wg},
		req:  req,
	})
}
