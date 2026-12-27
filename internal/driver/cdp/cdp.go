// Package cdp is the chromedp browser driver (PLAN Rev 7 T4.3,
// B16/B17, #15, N9/N10/N11, R3-11/R3-12): an endpoint-gated automated
// Chromium plus a dedicated, ungated headful takeover Chromium.
//
// Automated mode is two-layer gated. The hard egress layer is
// Chromium's --host-resolver-rules ("MAP * ~NOTFOUND, EXCLUDE
// <AllowedHosts>"), which fails DNS for every non-allowlisted host
// before any preconnect. The policy layer is the CDP Fetch domain
// (fetch_gate.go): every request on the main target and on every
// auto-attached child target (cross-origin OOPIF iframes, popups,
// workers) is paused at the request stage and presented to
// driver.PreActionGate.CheckNetwork, where a destructive signature
// burns its single-use PermitBinding exactly once at egress. Denied,
// timed-out, or unclassifiable requests are failed closed; they never
// reach the network.
//
// Takeover mode (Options.TakeoverMode) spawns a separate headful
// Chromium into a dedicated profile directory with NO
// --host-resolver-rules and NO Fetch.enable, so human captcha/OTP/3DS
// flows work and an executor crash mid-takeover can never freeze the
// human's tabs on a paused Fetch request (N10). The takeover browser's
// lifetime is deliberately detached from the Launch context:
// cancelling that context (the simulated executor death) leaves the
// human browser running. Close/KillProcessGroup still terminate it
// explicitly. After the owner resumes, the executor re-attaches with
// Options.RemoteDebugURL (loopback only), verifies read-back in a new
// tab it owns, and transfers the session back via SaveSession /
// RestoreSession; closing a remote-attach Browser closes only that
// tab, never the human's browser or tabs.
//
// Deviations from the literal PLAN text, forced by chromedp v0.14.2
// and recorded here rather than silently claimed:
//
//   - No --remote-debugging-pipe. chromedp's ExecAllocator only
//     speaks the websocket DevTools protocol: it parses the
//     "DevTools listening on ws://..." line and adds
//     --remote-debugging-port=0 itself. Automated mode therefore also
//     listens on an ephemeral 127.0.0.1 port (we pin
//     --remote-debugging-address=127.0.0.1). The local-user exposure
//     PLAN documents for takeover CDP thus applies to automated mode
//     too: any local process that learns the port can drive the
//     browser ungated. That is a workstation trust-boundary fact, not
//     something this package can remove without forking chromedp's
//     transport.
//   - PID capture is not inside ModifyCmdFunc: chromedp invokes it
//     before cmd.Start, when cmd.Process is still nil. ModifyCmdFunc
//     installs the process-group / job-object setup; the PID is
//     captured from chromedp's Browser.Process() immediately after
//     allocation, before Launch returns.
//   - Child-target gating runs over a dedicated flat-session CDP
//     WebSocket connection ("sidecar", sidecar.go) to the same browser
//     endpoint. chromedp's Browser dispatch drops events for
//     auto-attach session IDs it did not create and cannot send
//     commands on an arbitrary sessionId, so chromedp's main session
//     disables Target.setAutoAttach and owns only main-tab
//     Fetch.enable while the sidecar owns child targets. In automated
//     spawn mode, the sidecar arms browser-level Target.setAutoAttach
//     (filtered to page/service_worker/shared_worker) plus a recursive
//     session-chain Target.setAutoAttach (filtered to worker/iframe)
//     on the main page's sidecar session and every child session.
//     Because Chromium dedicated worker targets do not implement the
//     CDP Fetch domain (Fetch.enable returns -32601), dedicated
//     workers are gated by a tamper-resistant JS binding wrapper
//     (worker_gate.go) installed while paused at
//     waitForDebuggerOnStart, routing every request through the same
//     decidePaused / gate.CheckNetwork policy as native Fetch.enable
//     on page/iframe/service_worker/shared_worker targets. In
//     remote-attach automated mode, the sidecar uses session-chain
//     auto-attach on the driver-owned tab only (no browser-level
//     auto-attach) so it cannot pause or disrupt other tabs in a
//     remote browser it does not own; popups, service workers, and
//     shared workers are therefore not gated in automated-remote mode
//     (logged loudly at Launch; see docs/CDP_WORKER_FIX.md).
//
// EvalStructured is raw JavaScript evaluation for the deterministic
// tier only. It must never be exposed on the agent tier's tool proxy
// (PLAN O6): network egress from evaluated JS still passes the Fetch
// gate, but DOM access is unrestricted.
package cdp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	cdpruntime "github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/storage"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
)

// Options configures one Browser. Exactly one of spawn mode (default)
// or remote-attach mode (RemoteDebugURL set) applies.
type Options struct {
	// BrowserBin is the Chromium executable. Empty means search the
	// usual names/locations; Launch fails with ErrBrowserNotFound if
	// none exists. Ignored in remote-attach mode.
	BrowserBin string
	// ProfileDir is the dedicated --user-data-dir (Chrome 136+
	// requires a non-default profile for remote debugging). It is
	// created if missing and restricted to 0700 on Unix; callers
	// should obtain it from driver.SessionStore.NewProfileDir so the
	// whole session tree is owner-restricted (N12). Required in spawn
	// mode, ignored in remote-attach mode.
	ProfileDir string
	// AllowedHosts are the hosts compiled into --host-resolver-rules
	// EXCLUDE entries in automated spawn mode: exact hostnames, IP
	// literals, or "*.suffix" wildcards, each optionally carrying a
	// port (the port is validated, then dropped: resolver rules are
	// host-only). Required non-empty in automated spawn mode — an
	// empty list would either block everything or, if the flag were
	// omitted, open egress, and neither is a safe default. Ignored in
	// takeover mode (no resolver rules by design, R3-12) and in
	// remote-attach mode (the browser is already running; only the
	// Fetch policy layer can still be added).
	AllowedHosts []string
	// TakeoverMode selects the dedicated headful takeover browser:
	// no --host-resolver-rules, no Fetch.enable, lifetime detached
	// from the Launch context. The gate may be nil in this mode;
	// Navigate/Click then run ungated (it is the human's browser),
	// while InputSecret still requires a gate for its secret-domain
	// check.
	TakeoverMode bool
	// RemoteDebugURL attaches to an already-running Chromium instead
	// of spawning one. It must be a loopback http/https/ws/wss URL
	// with an explicit port, e.g. the DebugURL of a takeover
	// Browser. KillProcessGroup is unavailable in this mode
	// (ErrNotOwnedProcess): the process is not ours to kill.
	RemoteDebugURL string
	// Headless forces --headless in takeover mode. Production
	// takeover must be headful (a human has to see and drive it);
	// this exists so the //go:build browser tests can prove the
	// takeover invariants (no resolver rules, no Fetch, crash
	// survival) on a display-less Chromium gate host. Automated
	// mode is always headless regardless.
	Headless bool
	// AllowLoopbackHTTP permits plain http/ws to loopback hosts in
	// automated mode (the fakesite test path). It must agree with the
	// gate's own allowLoopbackHTTP setting; the Fetch gate enforces
	// it independently as defense in depth.
	AllowLoopbackHTTP bool
}

// Errors returned by this package. Callers branch with errors.Is.
var (
	ErrInvalidOptions   = errors.New("cdp: invalid options")
	ErrBrowserNotFound  = errors.New("cdp: chromium executable not found")
	ErrClosed           = errors.New("cdp: browser is closed")
	ErrNotOwnedProcess  = errors.New("cdp: browser process is not owned by this driver")
	ErrNoSessionStore   = errors.New("cdp: no session store configured")
	ErrGateRequired     = errors.New("cdp: a pre-action gate is required")
	ErrDebugURLUnknown  = errors.New("cdp: could not determine remote debugging URL")
	ErrInvalidSelector  = errors.New("cdp: invalid selector")
	ErrSecretInputShape = errors.New("cdp: secret input target is not a text-like input")
)

// fetchGateTimeout is the PLAN-mandated fail-closed budget for one
// paused request: gate decision plus continue/fail round-trip.
const fetchGateTimeout = 2 * time.Second

// Browser is one gated (or takeover) Chromium tab plus its process
// and Fetch-gate machinery. Methods are safe for concurrent use;
// page operations serialize on an internal mutex because they share
// one tab. The Fetch gate runs independently on its worker pool.
type Browser struct {
	opts   Options
	gate   driver.PreActionGate
	ss     *driver.SessionStore
	logger *slog.Logger
	remote bool

	tabCtx    context.Context
	tabCancel context.CancelFunc
	allocCtx  context.Context
	allocStop context.CancelFunc

	// workerCtx bounds the Fetch-gate workers and child-target setup
	// goroutines. It is cancelled by Close/KillProcessGroup, never by
	// the Launch context (takeover crash must not freeze the human).
	workerCtx    context.Context
	workerCancel context.CancelFunc
	wg           sync.WaitGroup

	gatekeeper *fetchGatekeeper // nil in takeover mode
	sidecar    *sidecarClient   // nil in takeover mode; guarded by mu

	pid      atomic.Int64
	proc     *procHandle // windows job object; nil elsewhere/remote
	procOnce sync.Once
	debugURL string

	opMu        sync.Mutex // serializes tab operations
	mu          sync.Mutex // guards closed/killed/sidecar/sidecarDead transitions
	closed      bool
	killed      bool
	sidecarDead bool

	mainArmedCh   chan error
	mainArmedOnce sync.Once

	childrenMu         sync.Mutex
	mainTargetID       target.ID
	mainSidecarSession target.SessionID
	children           map[target.ID]*childTarget
	sessionToTarget    map[target.SessionID]target.ID
	workerGates        map[target.SessionID]*workerGateSession
}

// Launch spawns (or attaches to) a Chromium browser and returns it
// ready for Navigate. In automated mode the Fetch gate and
// auto-attach are armed before Launch returns, and no navigation has
// happened yet, so there is no ungated window with page content.
//
// ctx bounds startup. In automated spawn mode it also parents the
// browser: cancelling ctx kills Chromium. In takeover mode ctx
// bounds startup only; the browser outlives it by design (N10). In
// remote-attach mode ctx bounds startup only.
func Launch(ctx context.Context, opts Options, gate driver.PreActionGate, ss *driver.SessionStore, logger *slog.Logger) (*Browser, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: nil context", ErrInvalidOptions)
	}
	if err := validateOptions(opts, gate); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	b := &Browser{
		opts:            opts,
		gate:            gate,
		ss:              ss,
		logger:          logger,
		remote:          opts.RemoteDebugURL != "",
		mainArmedCh:     make(chan error, 1),
		children:        make(map[target.ID]*childTarget),
		sessionToTarget: make(map[target.SessionID]target.ID),
		workerGates:     make(map[target.SessionID]*workerGateSession),
	}
	b.workerCtx, b.workerCancel = context.WithCancel(context.Background())

	// Parenting: automated spawn dies with the caller's context;
	// takeover and remote-attach are detached so an executor crash
	// (context death) cannot kill or freeze the human's browser.
	parent := ctx
	if opts.TakeoverMode || b.remote {
		parent = context.Background()
	}

	var allocOpts []chromedp.ExecAllocatorOption
	if !b.remote {
		bin, err := resolveBrowserBin(opts.BrowserBin)
		if err != nil {
			b.workerCancel()
			return nil, err
		}
		if err := prepareProfileDir(opts.ProfileDir); err != nil {
			b.workerCancel()
			return nil, err
		}
		// A stale DevToolsActivePort from a previous occupant of this
		// profile must never be mistaken for ours.
		_ = os.Remove(filepath.Join(opts.ProfileDir, "DevToolsActivePort"))
		flags, err := allocatorFlags(opts)
		if err != nil {
			b.workerCancel()
			return nil, err
		}
		allocOpts = append(allocOpts, chromedp.ExecPath(bin))
		for _, f := range flags {
			allocOpts = append(allocOpts, chromedp.Flag(f.name, f.value))
		}
		b.proc = newProcHandle(opts.TakeoverMode)
		proc := b.proc
		allocOpts = append(allocOpts, chromedp.ModifyCmdFunc(func(cmd *exec.Cmd) {
			modifyCmd(cmd, proc)
		}))
		b.allocCtx, b.allocStop = chromedp.NewExecAllocator(parent, allocOpts...)
	} else {
		b.allocCtx, b.allocStop = chromedp.NewRemoteAllocator(parent, opts.RemoteDebugURL)
		b.debugURL = opts.RemoteDebugURL
	}
	b.tabCtx, b.tabCancel = chromedp.NewContext(b.allocCtx)

	if !opts.TakeoverMode {
		b.gatekeeper = newFetchGatekeeper(gate, opts.AllowLoopbackHTTP, logger, b.workerCtx, &b.wg)
		// Register before the first Run so no paused request on the
		// main target can slip past unlistened. Child targets are owned
		// by the sidecar connection armed in setup().
		chromedp.ListenTarget(b.tabCtx, b.onMainTargetEvent(b.tabCtx))
		b.gatekeeper.start()
	}

	// Startup runs in a goroutine so a caller deadline can abort it;
	// aborting tears the browser down, which unblocks the Run and
	// sidecar arming.
	setupErr := make(chan error, 1)
	go func() { setupErr <- b.setup(ctx) }()
	select {
	case err := <-setupErr:
		if err != nil {
			b.teardown()
			return nil, err
		}
	case <-ctx.Done():
		b.teardown()
		<-setupErr
		return nil, fmt.Errorf("cdp: launch: %w", ctx.Err())
	}

	if !b.remote {
		if c := chromedp.FromContext(b.tabCtx); c != nil && c.Browser != nil {
			if p := c.Browser.Process(); p != nil {
				b.pid.Store(int64(p.Pid))
			}
		}
		if b.pid.Load() == 0 {
			b.teardown()
			return nil, fmt.Errorf("cdp: launch: browser process handle unavailable")
		}
		// The job-object assignment (Windows) can only happen now
		// that the process exists; see proc_windows.go.
		if err := b.proc.assign(int(b.pid.Load())); err != nil {
			b.teardown()
			return nil, err
		}
		if opts.TakeoverMode {
			debugURL, err := readDevToolsActivePort(opts.ProfileDir, 5*time.Second)
			if err != nil {
				b.teardown()
				return nil, err
			}
			b.debugURL = debugURL
		}
	}
	logger.Info("cdp: browser launched",
		"takeover", opts.TakeoverMode, "remote", b.remote, "pid", b.pid.Load())
	return b, nil
}

// setup performs the first Run (allocating the browser / tab) and,
// in automated mode, arms main-tab Fetch on chromedp's session (with
// chromedp auto-attach disabled), dials the CDP sidecar, and arms
// child-target gating before Launch returns.
func (b *Browser) setup(ctx context.Context) error {
	if b.opts.TakeoverMode {
		// No Fetch, no sidecar, no auto-attach override: chromedp's
		// default SetAutoAttach(true,false) attaches without pausing,
		// so nothing can freeze the human's tabs if we die.
		if err := chromedp.Run(b.tabCtx); err != nil {
			return fmt.Errorf("cdp: launch takeover browser: %w", err)
		}
		return nil
	}
	err := chromedp.Run(b.tabCtx, chromedp.ActionFunc(func(ctx context.Context) error {
		// Disable chromedp's own auto-attach so only the sidecar owns
		// child target attachment (avoids double-pausing children).
		if err := target.SetAutoAttach(false, false).Do(ctx); err != nil {
			return fmt.Errorf("disable chromedp auto-attach: %w", err)
		}
		if err := fetch.Enable().
			WithPatterns([]*fetch.RequestPattern{{URLPattern: "*", RequestStage: fetch.RequestStageRequest}}).
			WithHandleAuthRequests(false).
			Do(ctx); err != nil {
			return fmt.Errorf("enable fetch gate: %w", err)
		}
		return nil
	}))
	if err != nil {
		return fmt.Errorf("cdp: launch automated browser: %w", err)
	}

	c := chromedp.FromContext(b.tabCtx)
	if c == nil || c.Target == nil || c.Target.TargetID == "" {
		return fmt.Errorf("cdp: launch automated browser: main target ID unavailable")
	}
	mainID := c.Target.TargetID
	b.childrenMu.Lock()
	b.mainTargetID = mainID
	b.childrenMu.Unlock()

	var wsURL string
	if !b.remote {
		ep, err := readDevToolsEndpoint(ctx, b.opts.ProfileDir, 5*time.Second)
		if err != nil {
			return fmt.Errorf("cdp: discover sidecar endpoint: %w", err)
		}
		wsURL = ep.wsURL
	} else {
		var err error
		wsURL, err = resolveRemoteWSURL(ctx, b.opts.RemoteDebugURL)
		if err != nil {
			return fmt.Errorf("cdp: resolve remote sidecar endpoint: %w", err)
		}
	}

	sc, err := dialSidecar(ctx, wsURL, b.onSidecarEvent, b.onSidecarDisconnect)
	if err != nil {
		return fmt.Errorf("cdp: connect sidecar: %w", err)
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		sc.close()
		return ErrClosed
	}
	b.sidecar = sc
	b.mu.Unlock()

	armCtx, armCancel := context.WithTimeout(ctx, 10*time.Second)
	defer armCancel()

	if !b.remote {
		// Spawn mode: browser-level filtered auto-attach captures
		// popups, service workers, and shared workers, plus delivers
		// an attachedToTarget for the existing main page whose sidecar
		// session arms chainAttachFilter (worker/iframe).
		if err := sc.call(armCtx, "", target.CommandSetAutoAttach,
			target.SetAutoAttach(true, true).WithFlatten(true).WithFilter(browserAttachFilter),
			nil); err != nil {
			return fmt.Errorf("cdp: sidecar browser setAutoAttach: %w", err)
		}
		select {
		case err := <-b.mainArmedCh:
			if err != nil {
				return fmt.Errorf("cdp: arm main target child gate: %w", err)
			}
		case <-armCtx.Done():
			return fmt.Errorf("cdp: timed out waiting for main target sidecar attach: %w", armCtx.Err())
		case <-sc.done:
			return fmt.Errorf("cdp: sidecar disconnected during startup: %w", errSidecarClosed)
		}
		return nil
	}

	// Remote-attach automated mode: attach ONLY to our own tab so we
	// never pause or disrupt other tabs in a browser we do not own.
	// Popups, service workers, and shared workers require browser-level
	// auto-attach and are therefore not gated in this mode.
	b.logger.Warn("cdp: remote automated mode uses session-chain auto-attach only; popups, service workers, and shared workers are not gated")
	var attachRes target.AttachToTargetReturns
	if err := sc.call(armCtx, "", target.CommandAttachToTarget,
		target.AttachToTarget(mainID).WithFlatten(true), &attachRes); err != nil {
		return fmt.Errorf("cdp: sidecar attach main target: %w", err)
	}
	if attachRes.SessionID == "" {
		return fmt.Errorf("cdp: sidecar attach main target returned empty sessionId")
	}
	b.childrenMu.Lock()
	b.mainSidecarSession = attachRes.SessionID
	b.childrenMu.Unlock()
	if err := sc.call(armCtx, attachRes.SessionID, target.CommandSetAutoAttach,
		target.SetAutoAttach(true, true).WithFlatten(true).WithFilter(chainAttachFilter),
		nil); err != nil {
		return fmt.Errorf("cdp: sidecar remote chain setAutoAttach: %w", err)
	}
	return nil
}

func (b *Browser) currentSidecar() *sidecarClient {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sidecar
}

func (b *Browser) getMainTargetID() target.ID {
	b.childrenMu.Lock()
	defer b.childrenMu.Unlock()
	return b.mainTargetID
}

func (b *Browser) signalMainArmed(err error) {
	b.mainArmedOnce.Do(func() {
		b.mainArmedCh <- err
	})
}

// onSidecarDisconnect fails closed if the automated sidecar WebSocket
// dies unexpectedly mid-operation: log the error and tear down the
// automated browser immediately so no child target can continue ungated.
// Close() and KillProcessGroup() remain safe and deadlock-free afterward.
func (b *Browser) onSidecarDisconnect(err error) {
	b.mu.Lock()
	if b.closed || b.sidecarDead {
		b.mu.Unlock()
		return
	}
	b.sidecarDead = true
	b.mu.Unlock()

	errMsg := "eof"
	if err != nil {
		errMsg = err.Error()
	}
	b.logger.Error("cdp: sidecar disconnected unexpectedly, tearing down browser (fail closed)",
		"error", errMsg)
	b.signalMainArmed(errSidecarClosed)
	b.workerCancel()
	if b.tabCancel != nil {
		b.tabCancel()
	}
	if !b.remote && b.allocStop != nil {
		b.allocStop()
	}
}

func (b *Browser) closeProc() {
	b.procOnce.Do(func() {
		if b.proc != nil {
			b.proc.close()
		}
	})
}

// teardown releases everything Launch acquired, for launch-failure
// paths. It never waits indefinitely: closing the sidecar and
// cancelling the tab/allocator contexts unblocks all workers and reaps
// the process (exec.CommandContext kills it).
func (b *Browser) teardown() {
	b.mu.Lock()
	b.closed = true
	sc := b.sidecar
	b.mu.Unlock()

	b.signalMainArmed(ErrClosed)
	b.workerCancel()
	if sc != nil {
		sc.close()
	}
	if b.tabCancel != nil {
		b.tabCancel()
	}
	if b.allocStop != nil {
		b.allocStop()
	}
	b.closeProc()
	b.clearChildren()
	b.wg.Wait()
}

// PID returns the Chromium process ID, or 0 in remote-attach mode.
func (b *Browser) PID() int { return int(b.pid.Load()) }

// DebugURL returns the loopback remote-debugging base URL
// (http://127.0.0.1:<ephemeral>) in takeover and remote-attach
// modes, suitable for a later Launch with Options.RemoteDebugURL.
// It returns "" in automated spawn mode: the endpoint exists (see
// package doc) but is not handed out, so no caller can accidentally
// drive the gated browser around the Fetch gate.
func (b *Browser) DebugURL() string {
	if b.opts.TakeoverMode || b.remote {
		return b.debugURL
	}
	return ""
}

// run merges the caller's context with the tab context and executes
// actions. Cancelling ctx aborts the operation, not the browser
// (except that automated spawn already parents the browser on the
// Launch context).
func (b *Browser) run(ctx context.Context, actions ...chromedp.Action) error {
	if ctx == nil {
		return fmt.Errorf("%w: nil context", ErrInvalidOptions)
	}
	b.mu.Lock()
	closed := b.closed || b.sidecarDead
	b.mu.Unlock()
	if closed {
		return ErrClosed
	}
	runCtx, cancel := context.WithCancel(b.tabCtx)
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	defer cancel()
	if err := chromedp.Run(runCtx, actions...); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	return nil
}

// location returns the main tab's current URL.
func (b *Browser) location(ctx context.Context) (string, error) {
	var cur string
	if err := b.run(ctx, chromedp.Location(&cur)); err != nil {
		return "", fmt.Errorf("cdp: read current location: %w", err)
	}
	return cur, nil
}

// checkAction presents an intent to the gate's read-only peek. A nil
// gate is only possible in takeover mode, where page operations are
// the human's and run ungated.
func (b *Browser) checkAction(ctx context.Context, intent driver.ActionIntent) error {
	if b.gate == nil {
		return nil
	}
	return b.gate.CheckAction(ctx, intent)
}

// Navigate loads rawURL in the main tab, waiting for the load event.
// The intent is peek-checked with CheckAction first; the document
// request itself is then gated at egress by the Fetch domain
// (CheckNetwork), as is every subresource and redirect hop.
func (b *Browser) Navigate(ctx context.Context, rawURL string) error {
	b.opMu.Lock()
	defer b.opMu.Unlock()
	if !b.opts.TakeoverMode {
		if err := checkAutomatedScheme(rawURL, b.opts.AllowLoopbackHTTP); err != nil {
			return err
		}
	} else if err := checkTakeoverScheme(rawURL); err != nil {
		// Executor-initiated navigation in the human's browser is
		// still restricted to web schemes; the human can type
		// file:// themselves, we never drive there.
		return err
	}
	if err := b.checkAction(ctx, driver.ActionIntent{
		Kind: driver.ActionNavigate, Method: "GET", URL: rawURL,
	}); err != nil {
		return err
	}
	if err := b.run(ctx, chromedp.Navigate(rawURL)); err != nil {
		return fmt.Errorf("cdp: navigate: %w", err)
	}
	return nil
}

// Click clicks the first element matching selector. The current page
// URL is peek-checked first; whatever request the click triggers is
// gated at egress by the Fetch domain.
func (b *Browser) Click(ctx context.Context, selector string) error {
	if strings.TrimSpace(selector) == "" {
		return ErrInvalidSelector
	}
	b.opMu.Lock()
	defer b.opMu.Unlock()
	cur, err := b.location(ctx)
	if err != nil {
		return err
	}
	if err := b.checkAction(ctx, driver.ActionIntent{
		Kind: driver.ActionClick, URL: cur, Selector: selector,
	}); err != nil {
		return err
	}
	if err := b.run(ctx, chromedp.Click(selector, chromedp.ByQuery)); err != nil {
		return fmt.Errorf("cdp: click: %w", err)
	}
	return nil
}

// WaitLoaded waits until readySelector matches a ready element, e.g.
// `#slot-list[data-loaded="true"]`. It is a DOM observation only; no
// request is issued and no gate check applies.
func (b *Browser) WaitLoaded(ctx context.Context, readySelector string) error {
	if strings.TrimSpace(readySelector) == "" {
		return ErrInvalidSelector
	}
	b.opMu.Lock()
	defer b.opMu.Unlock()
	if err := b.run(ctx, chromedp.WaitReady(readySelector, chromedp.ByQuery)); err != nil {
		return fmt.Errorf("cdp: wait loaded: %w", err)
	}
	return nil
}

// EvalStructured evaluates js in the main tab and decodes the result
// into out (which may be nil to discard). Deterministic tier only;
// never expose on the agent tool proxy (PLAN O6).
func (b *Browser) EvalStructured(ctx context.Context, js string, out any) error {
	if strings.TrimSpace(js) == "" {
		return fmt.Errorf("%w: empty script", ErrInvalidOptions)
	}
	b.opMu.Lock()
	defer b.opMu.Unlock()
	if out == nil {
		var discard any
		out = &discard
	}
	// AwaitPromise: structured extraction commonly returns a promise
	// (fetch-then-parse); without it the result is a Promise object,
	// not the value.
	await := func(p *cdpruntime.EvaluateParams) *cdpruntime.EvaluateParams {
		return p.WithAwaitPromise(true)
	}
	if err := b.run(ctx, chromedp.Evaluate(js, out, await)); err != nil {
		return fmt.Errorf("cdp: evaluate: %w", err)
	}
	return nil
}

// InputSecret types the secret behind ref into the element matching
// selector. TOCTOU discipline (PLAN T4.3): the active frame URL is
// read and peek-checked with the SecretRef (which enforces the
// secret's configured domains) before resolving, the element shape
// is verified to be a text-like input (never a file input, where
// SendKeys would treat the secret as a path), the secret is
// resolved, and the location is re-read and re-checked immediately
// before typing. A cross-domain form submit the typing might trigger
// is still rejected at egress by the Fetch gate's CheckNetwork.
// The secret value is never logged.
func (b *Browser) InputSecret(ctx context.Context, selector string, ref domain.SecretRef, resolver driver.SecretResolver) error {
	if strings.TrimSpace(selector) == "" {
		return ErrInvalidSelector
	}
	if err := ref.Validate(); err != nil {
		return fmt.Errorf("%w: invalid secret reference", ErrInvalidOptions)
	}
	if resolver == nil {
		return fmt.Errorf("%w: nil secret resolver", ErrInvalidOptions)
	}
	if b.gate == nil {
		// Without a gate there is no secret-domain check; typing a
		// secret into an unverified origin is never acceptable, even
		// in the human's takeover browser.
		return ErrGateRequired
	}
	b.opMu.Lock()
	defer b.opMu.Unlock()

	cur, err := b.location(ctx)
	if err != nil {
		return err
	}
	intent := driver.ActionIntent{
		Kind: driver.ActionInput, URL: cur, Selector: selector, SecretRef: ref,
	}
	if err := b.gate.CheckAction(ctx, intent); err != nil {
		return err
	}
	shape, err := b.inputShape(ctx, selector)
	if err != nil {
		return err
	}
	if !shape {
		return ErrSecretInputShape
	}
	secret, err := resolver.Resolve(ref)
	if err != nil {
		return err
	}
	if secret == "" {
		return fmt.Errorf("cdp: resolved secret is empty")
	}
	if strings.ContainsAny(secret, "\r\n\x00") {
		// A newline in synthesized keystrokes is a form submit, not
		// typing; refuse rather than submit an unverified form.
		return fmt.Errorf("cdp: resolved secret contains control characters")
	}
	// Re-verify the origin after resolution, immediately before the
	// keystrokes: the page may have navigated while we resolved.
	cur, err = b.location(ctx)
	if err != nil {
		return err
	}
	intent.URL = cur
	if err := b.gate.CheckAction(ctx, intent); err != nil {
		return err
	}
	if err := b.run(ctx, chromedp.SendKeys(selector, secret, chromedp.ByQuery)); err != nil {
		return fmt.Errorf("cdp: input secret: %w", err)
	}
	return nil
}

// inputShape reports whether selector matches exactly a text-like
// input/textarea element. The selector is JSON-encoded into the
// script, never interpolated raw.
func (b *Browser) inputShape(ctx context.Context, selector string) (bool, error) {
	encoded, err := json.Marshal(selector)
	if err != nil {
		return false, err
	}
	js := `(function(){var el=document.querySelector(` + string(encoded) + `);` +
		`if(!el)return false;var tag=el.tagName.toLowerCase();` +
		`if(tag==="textarea")return true;if(tag!=="input")return false;` +
		`var t=(el.getAttribute("type")||"text").toLowerCase();` +
		`return ["text","password","email","tel","search","url","number",""].indexOf(t)>=0;})()`
	var ok bool
	if err := b.run(ctx, chromedp.Evaluate(js, &ok)); err != nil {
		return false, fmt.Errorf("cdp: inspect secret input: %w", err)
	}
	return ok, nil
}

// SaveSession snapshots all browser cookies plus the current
// origin's localStorage into the session store (0600 atomic via
// driver.SessionStore.SaveAtomic).
func (b *Browser) SaveSession(ctx context.Context, provider, accountID, taskID string) error {
	if b.ss == nil {
		return ErrNoSessionStore
	}
	b.opMu.Lock()
	defer b.opMu.Unlock()
	var cookies []*network.Cookie
	err := b.run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		var err error
		cookies, err = storage.GetCookies().Do(ctx)
		return err
	}))
	if err != nil {
		return fmt.Errorf("cdp: read cookies: %w", err)
	}
	snap := driver.SessionSnapshot{
		UpdatedAt: time.Now().UTC(),
		Cookies:   cookiesToSnapshot(cookies),
	}
	if ls, origin, err := b.currentLocalStorage(ctx); err == nil && origin != "" && len(ls) > 0 {
		snap.OriginLS = map[string]map[string]string{origin: ls}
	} else if err != nil {
		b.logger.Warn("cdp: localStorage snapshot skipped", "error", err.Error())
	}
	return b.ss.SaveAtomic(provider, accountID, taskID, snap)
}

// RestoreSession loads the stored snapshot and installs its cookies
// into the browser. localStorage is restored only for the origin the
// tab is currently on: writing another origin's storage would
// require navigating there, which is a gated provider action the
// caller must perform explicitly (then call RestoreSession again).
// Skipped origins are logged, never silently claimed restored.
func (b *Browser) RestoreSession(ctx context.Context, provider, accountID, taskID string) error {
	if b.ss == nil {
		return ErrNoSessionStore
	}
	snap, err := b.ss.Load(provider, accountID, taskID)
	if err != nil {
		return err
	}
	params, err := snapshotToCookieParams(snap.Cookies)
	if err != nil {
		return err
	}
	b.opMu.Lock()
	defer b.opMu.Unlock()
	if len(params) > 0 {
		err := b.run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
			return storage.SetCookies(params).Do(ctx)
		}))
		if err != nil {
			return fmt.Errorf("cdp: restore cookies: %w", err)
		}
	}
	if len(snap.OriginLS) > 0 {
		cur, err := b.location(ctx)
		if err != nil {
			return err
		}
		origin := originOf(cur)
		for lsOrigin, kv := range snap.OriginLS {
			if lsOrigin != origin {
				b.logger.Warn("cdp: localStorage restore skipped for non-current origin",
					"origin", lsOrigin)
				continue
			}
			if err := b.writeLocalStorage(ctx, kv); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *Browser) currentLocalStorage(ctx context.Context) (map[string]string, string, error) {
	var out struct {
		Origin string            `json:"origin"`
		Items  map[string]string `json:"items"`
	}
	js := `(function(){var items={};for(var i=0;i<localStorage.length;i++){var k=localStorage.key(i);items[k]=localStorage.getItem(k);}return {origin:location.origin,items:items};})()`
	if err := b.run(ctx, chromedp.Evaluate(js, &out)); err != nil {
		return nil, "", err
	}
	if out.Origin == "" || out.Origin == "null" {
		return nil, "", nil
	}
	return out.Items, out.Origin, nil
}

func (b *Browser) writeLocalStorage(ctx context.Context, kv map[string]string) error {
	encoded, err := json.Marshal(kv)
	if err != nil {
		return err
	}
	js := `(function(){var items=` + string(encoded) +
		`;Object.keys(items).forEach(function(k){localStorage.setItem(k,items[k]);});return true;})()`
	var ok bool
	if err := b.run(ctx, chromedp.Evaluate(js, &ok)); err != nil {
		return fmt.Errorf("cdp: restore localStorage: %w", err)
	}
	return nil
}

// KillProcessGroup hard-kills the whole Chromium process group
// (SIGKILL to -pid on Unix; job-object termination on Windows) and
// releases driver resources. It is the kill half of the PLAN
// kill/restart proof: session state must already have been saved
// with SaveSession. Remote-attach mode returns ErrNotOwnedProcess.
func (b *Browser) KillProcessGroup() error {
	b.mu.Lock()
	if b.killed {
		b.mu.Unlock()
		return nil
	}
	if b.remote {
		b.mu.Unlock()
		return ErrNotOwnedProcess
	}
	b.killed = true
	b.closed = true
	sc := b.sidecar
	b.mu.Unlock()

	b.workerCancel()
	if sc != nil {
		sc.close()
	}
	pid := b.PID()
	var killErr error
	if pid > 0 {
		killErr = killProcessGroup(pid, b.proc)
	}
	// Reap: cancelling the tab/allocator contexts waits for the
	// process exit chromedp is tracking.
	b.clearChildren()
	if b.tabCancel != nil {
		b.tabCancel()
	}
	if b.allocStop != nil {
		b.allocStop()
	}
	b.closeProc()
	b.wg.Wait()
	return killErr
}

// Close gracefully closes the browser (spawn mode) or detaches
// (remote-attach mode, closing only the tab this driver created).
// It is idempotent. A graceful close that does not complete within
// the timeout falls back to cancelling the allocator, which kills
// the process via exec.CommandContext.
func (b *Browser) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	sc := b.sidecar
	dead := b.sidecarDead
	b.mu.Unlock()

	b.workerCancel()
	if sc != nil {
		sc.close()
	}
	var closeErr error
	if !b.remote && !dead {
		ctx, cancel := context.WithTimeout(b.tabCtx, 10*time.Second)
		closeErr = chromedp.Cancel(ctx)
		cancel()
	}
	b.clearChildren()
	if b.tabCancel != nil {
		b.tabCancel()
	}
	if b.allocStop != nil {
		b.allocStop()
	}
	b.closeProc()
	b.wg.Wait()
	return closeErr
}

// addWorker registers a goroutine on b.wg unless teardown or sidecar
// death has begun. Listeners call this instead of wg.Add directly: an
// unguarded Add racing Close's wg.Wait is a WaitGroup misuse panic.
func (b *Browser) addWorker() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.sidecarDead {
		return false
	}
	b.wg.Add(1)
	return true
}

// clearChildren clears all tracked child-target, session, and
// worker-gate state during browser teardown.
func (b *Browser) clearChildren() {
	b.childrenMu.Lock()
	defer b.childrenMu.Unlock()
	clear(b.children)
	clear(b.sessionToTarget)
	clear(b.workerGates)
}

// --- validation and pure helpers (unit-tested without Chromium) ---

func validateOptions(opts Options, gate driver.PreActionGate) error {
	if opts.RemoteDebugURL != "" {
		if err := validateRemoteDebugURL(opts.RemoteDebugURL); err != nil {
			return err
		}
	} else if strings.TrimSpace(opts.ProfileDir) == "" {
		return fmt.Errorf("%w: ProfileDir is required in spawn mode", ErrInvalidOptions)
	}
	if !opts.TakeoverMode && gate == nil {
		return fmt.Errorf("%w: automated mode requires a gate", ErrGateRequired)
	}
	if !opts.TakeoverMode && opts.RemoteDebugURL == "" {
		if len(opts.AllowedHosts) == 0 {
			return fmt.Errorf("%w: AllowedHosts is required in automated spawn mode", ErrInvalidOptions)
		}
		if _, err := hostResolverRules(opts.AllowedHosts); err != nil {
			return err
		}
	}
	return nil
}

// validateRemoteDebugURL accepts only loopback debugging endpoints:
// the CDP socket is full browser control, so a non-loopback URL is
// never acceptable input.
func validateRemoteDebugURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("%w: unparseable RemoteDebugURL", ErrInvalidOptions)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "ws", "wss":
	default:
		return fmt.Errorf("%w: RemoteDebugURL scheme %q", ErrInvalidOptions, u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("%w: RemoteDebugURL must not carry userinfo", ErrInvalidOptions)
	}
	if !isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("%w: RemoteDebugURL host is not loopback", ErrInvalidOptions)
	}
	port := u.Port()
	if port == "" {
		return fmt.Errorf("%w: RemoteDebugURL requires an explicit port", ErrInvalidOptions)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("%w: RemoteDebugURL port %q", ErrInvalidOptions, port)
	}
	return nil
}

func isLoopbackHost(hostname string) bool {
	h := strings.ToLower(strings.Trim(hostname, "[]"))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// checkAutomatedScheme enforces the scheme floor before the gate:
// https/wss always, http/ws only to loopback when explicitly
// allowed, everything else denied. The Fetch gate re-enforces this
// at egress for requests the page itself initiates.
func checkAutomatedScheme(rawURL string, allowLoopbackHTTP bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("%w: unparseable or relative URL", ErrInvalidOptions)
	}
	if u.User != nil {
		return fmt.Errorf("%w: URL userinfo is not allowed", ErrInvalidOptions)
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		return nil
	case "http", "ws":
		if allowLoopbackHTTP && isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("%w: plain %s is not allowed here", ErrInvalidOptions, u.Scheme)
	default:
		return fmt.Errorf("%w: scheme %q is not allowed", ErrInvalidOptions, u.Scheme)
	}
}

// checkTakeoverScheme restricts executor-initiated takeover
// navigation to http/https (plus about:blank).
func checkTakeoverScheme(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" {
		return fmt.Errorf("%w: unparseable or relative URL", ErrInvalidOptions)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		if u.Host == "" || u.User != nil {
			return fmt.Errorf("%w: invalid takeover URL", ErrInvalidOptions)
		}
		return nil
	case "about":
		return nil
	default:
		return fmt.Errorf("%w: scheme %q is not allowed", ErrInvalidOptions, u.Scheme)
	}
}

// hostResolverRules compiles AllowedHosts into the
// --host-resolver-rules value: block every host at DNS, exclude the
// allowlist. Entries are validated strictly (a malformed entry that
// Chromium silently ignored would open egress), lowercased, stripped
// of any port, deduplicated, and sorted for determinism.
func hostResolverRules(allowed []string) (string, error) {
	if len(allowed) == 0 {
		return "", fmt.Errorf("%w: no allowed hosts", ErrInvalidOptions)
	}
	seen := make(map[string]struct{}, len(allowed))
	var hosts []string
	for _, entry := range allowed {
		host, err := normalizeAllowedHost(entry)
		if err != nil {
			return "", err
		}
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	var b strings.Builder
	b.WriteString("MAP * ~NOTFOUND")
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil && ip.To4() == nil {
			// IPv6 literals bypass DNS resolution (and the
			// EXCLUDE syntax for them is not documented); emitting
			// a possibly-invalid rule could make Chromium ignore
			// the whole flag, so omit the literal. The Fetch gate
			// still signature-checks every request to it.
			continue
		}
		b.WriteString(", EXCLUDE ")
		b.WriteString(h)
	}
	return b.String(), nil
}

func normalizeAllowedHost(entry string) (string, error) {
	h := strings.TrimSpace(entry)
	if h == "" || strings.ContainsAny(h, "/?#@\\ \t\r\n,") {
		return "", fmt.Errorf("%w: invalid allowed host %q", ErrInvalidOptions, entry)
	}
	// Strip an explicit port (resolver rules are host-only), handling
	// bracketed IPv6 literals.
	if strings.HasPrefix(h, "[") {
		end := strings.Index(h, "]")
		if end < 0 {
			return "", fmt.Errorf("%w: invalid allowed host %q", ErrInvalidOptions, entry)
		}
		rest := h[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") || !validPort(rest[1:]) {
				return "", fmt.Errorf("%w: invalid allowed host %q", ErrInvalidOptions, entry)
			}
		}
		h = h[1:end]
		if ip := net.ParseIP(h); ip == nil {
			return "", fmt.Errorf("%w: invalid allowed host %q", ErrInvalidOptions, entry)
		}
		return strings.ToLower(h), nil
	}
	if i := strings.LastIndex(h, ":"); i >= 0 {
		if strings.Contains(h[:i], ":") || !validPort(h[i+1:]) {
			return "", fmt.Errorf("%w: invalid allowed host %q", ErrInvalidOptions, entry)
		}
		h = h[:i]
	}
	h = strings.ToLower(h)
	name := strings.TrimPrefix(h, "*.")
	if strings.HasPrefix(h, "*") && !strings.HasPrefix(h, "*.") {
		return "", fmt.Errorf("%w: invalid allowed host %q", ErrInvalidOptions, entry)
	}
	if ip := net.ParseIP(name); ip != nil {
		if strings.HasPrefix(h, "*.") {
			return "", fmt.Errorf("%w: wildcard IP allowed host %q", ErrInvalidOptions, entry)
		}
		return h, nil
	}
	if !validHostname(name) {
		return "", fmt.Errorf("%w: invalid allowed host %q", ErrInvalidOptions, entry)
	}
	return h, nil
}

func validPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == s
}

func validHostname(h string) bool {
	if h == "" || len(h) > 253 || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 ||
			strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// allocatorFlag is one Chromium command-line flag, kept as data so
// the flag policy is unit-testable without launching anything.
type allocatorFlag struct {
	name  string
	value any // string or bool, as chromedp.Flag accepts
}

// allocatorFlags builds the spawn-mode flag set. It deliberately
// does NOT use chromedp.DefaultExecAllocatorOptions: those include
// --disable-features=site-per-process, which would collapse OOPIF
// isolation and defeat the per-target Fetch gate this package
// exists to provide.
func allocatorFlags(opts Options) ([]allocatorFlag, error) {
	flags := []allocatorFlag{
		{"user-data-dir", opts.ProfileDir},
		{"remote-debugging-address", "127.0.0.1"},
		{"remote-debugging-port", "0"},
		{"no-first-run", true},
		{"no-default-browser-check", true},
		{"disable-extensions", true},
		{"disable-sync", true},
		{"disable-background-networking", true},
		{"disable-dev-shm-usage", true},
		{"disable-breakpad", true},
		{"metrics-recording-only", true},
		{"password-store", "basic"},
		{"use-mock-keychain", true},
		// Site isolation stays ON: cross-origin iframes must be
		// separate targets so auto-attach + per-session Fetch can
		// gate them (N9).
		{"site-per-process", true},
	}
	if opts.TakeoverMode {
		// Headful (unless Headless is forced for tests), no resolver
		// rules, no Fetch: the human's browser.
		if opts.Headless {
			flags = append(flags,
				allocatorFlag{"headless", true},
				allocatorFlag{"hide-scrollbars", true},
				allocatorFlag{"mute-audio", true},
				allocatorFlag{"disable-gpu", true},
			)
		}
		return flags, nil
	}
	rules, err := hostResolverRules(opts.AllowedHosts)
	if err != nil {
		return nil, err
	}
	flags = append(flags,
		allocatorFlag{"headless", true},
		allocatorFlag{"hide-scrollbars", true},
		allocatorFlag{"mute-audio", true},
		allocatorFlag{"disable-gpu", true},
		allocatorFlag{"host-resolver-rules", rules},
	)
	return flags, nil
}

// childEnvAllowlist is the minimal environment Chromium needs
// (T10.0 spec): everything else — SLOT_SNIPER_SECRET_*, TS_AUTHKEY
// and friends, SSLKEYLOGFILE, proxy/credential vars — is stripped.
var childEnvAllowlist = map[string]bool{
	"PATH": true, "HOME": true, "USER": true, "LOGNAME": true,
	"TMPDIR": true, "TEMP": true, "TMP": true, "LOCALAPPDATA": true,
	"USERPROFILE": true, "SYSTEMROOT": true, "XDG_RUNTIME_DIR": true,
	"DISPLAY": true, "WAYLAND_DISPLAY": true,
	"DBUS_SESSION_BUS_ADDRESS": true, "LANG": true, "TZ": true,
}

// scrubChildEnv restricts the Chromium child environment to the
// allowlist above. A nil cmd.Env means "inherit parent" in os/exec,
// so it is materialized from os.Environ first. Stripped names are
// appended as empty overrides (NAME=): chromedp's allocator
// prepends the full unscrubbed os.Environ() before cmd.Env when
// cmd.Env is non-empty, and os/exec dedup keeps the last
// occurrence, so the empty values win on Unix and Windows.
func scrubChildEnv(cmd *exec.Cmd) {
	env := cmd.Env
	if env == nil {
		env = os.Environ()
	}
	kept := make([]string, 0, len(env))
	var stripped []string
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		upper := strings.ToUpper(name)
		if childEnvAllowlist[upper] || strings.HasPrefix(upper, "LC_") {
			kept = append(kept, kv)
		} else {
			stripped = append(stripped, name+"=")
		}
	}
	cmd.Env = append(kept, stripped...)
}

// resolveBrowserBin finds the Chromium executable or fails with
// ErrBrowserNotFound. An explicit path that does not resolve is an
// error, never a silent fallback to a different browser.
func resolveBrowserBin(explicit string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		path, err := exec.LookPath(explicit)
		if err != nil {
			return "", fmt.Errorf("%w: %q", ErrBrowserNotFound, explicit)
		}
		return path, nil
	}
	for _, candidate := range browserCandidates() {
		if path, err := exec.LookPath(candidate); err == nil {
			return path, nil
		}
	}
	return "", ErrBrowserNotFound
}

func browserCandidates() []string {
	switch runtime.GOOS {
	case "windows":
		candidates := []string{"chrome", "chrome.exe", "chromium", "chromium.exe"}
		if pf := os.Getenv("ProgramFiles"); pf != "" {
			candidates = append(candidates,
				filepath.Join(pf, "Google", "Chrome", "Application", "chrome.exe"))
		}
		if pf := os.Getenv("ProgramFiles(x86)"); pf != "" {
			candidates = append(candidates,
				filepath.Join(pf, "Google", "Chrome", "Application", "chrome.exe"))
		}
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			candidates = append(candidates,
				filepath.Join(local, "Google", "Chrome", "Application", "chrome.exe"),
				filepath.Join(local, "Chromium", "Application", "chrome.exe"))
		}
		return candidates
	case "darwin":
		return []string{
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"chromium", "google-chrome",
		}
	default:
		return []string{
			"headless_shell", "headless-shell", "chromium", "chromium-browser",
			"google-chrome", "google-chrome-stable", "google-chrome-beta",
			"google-chrome-unstable", "/usr/bin/google-chrome",
			"/usr/local/bin/chrome", "/snap/bin/chromium", "chrome",
		}
	}
}

// prepareProfileDir creates the profile directory if missing and
// restricts it. A symlinked profile dir is refused: session cookies
// will live under it.
func prepareProfileDir(dir string) error {
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("%w: ProfileDir is not a directory", ErrInvalidOptions)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("cdp: create profile dir: %w", err)
	}
	return restrictProfileDir(dir)
}

// readDevToolsActivePort polls <profile>/DevToolsActivePort, which
// Chromium writes when --remote-debugging-port=0 picks an ephemeral
// port, and returns the http://127.0.0.1:<port> base URL.
func readDevToolsActivePort(profileDir string, timeout time.Duration) (string, error) {
	path := filepath.Join(profileDir, "DevToolsActivePort")
	deadline := time.Now().Add(timeout)
	for {
		data, err := os.ReadFile(path)
		if err == nil {
			if debugURL, perr := parseDevToolsActivePort(string(data)); perr == nil {
				return debugURL, nil
			}
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("%w: %s", ErrDebugURLUnknown, path)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func parseDevToolsActivePort(content string) (string, error) {
	lines := strings.Split(strings.TrimSpace(content), "\n")
	if len(lines) == 0 {
		return "", ErrDebugURLUnknown
	}
	port := strings.TrimSpace(lines[0])
	if !validPort(port) {
		return "", ErrDebugURLUnknown
	}
	return "http://127.0.0.1:" + port, nil
}

func originOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// cookiesToSnapshot converts CDP cookies to the persisted shape.
// Session cookies (no expiry) keep a zero Expires.
func cookiesToSnapshot(cookies []*network.Cookie) []driver.SessionCookie {
	out := make([]driver.SessionCookie, 0, len(cookies))
	for _, c := range cookies {
		if c == nil || c.Name == "" {
			continue
		}
		sc := driver.SessionCookie{
			Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path,
			HTTPOnly: c.HTTPOnly, Secure: c.Secure,
		}
		if !c.Session && c.Expires > 0 && !math.IsInf(c.Expires, 0) {
			sec, frac := math.Modf(c.Expires)
			sc.Expires = time.Unix(int64(sec), int64(frac*1e9)).UTC()
		}
		out = append(out, sc)
	}
	return out
}

// snapshotToCookieParams converts persisted cookies back to CDP
// params. A cookie without a domain cannot be placed and fails the
// restore closed rather than being silently dropped.
func snapshotToCookieParams(cookies []driver.SessionCookie) ([]*network.CookieParam, error) {
	out := make([]*network.CookieParam, 0, len(cookies))
	for _, c := range cookies {
		if c.Name == "" || c.Domain == "" {
			return nil, fmt.Errorf("cdp: stored cookie %q has no domain", c.Name)
		}
		path := c.Path
		if path == "" {
			path = "/"
		}
		p := &network.CookieParam{
			Name: c.Name, Value: c.Value, Domain: c.Domain, Path: path,
			Secure: c.Secure, HTTPOnly: c.HTTPOnly,
		}
		if !c.Expires.IsZero() {
			expires := cdp.TimeSinceEpoch(c.Expires)
			p.Expires = &expires
		}
		out = append(out, p)
	}
	return out, nil
}
