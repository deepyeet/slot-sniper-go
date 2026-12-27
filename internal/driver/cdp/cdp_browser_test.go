//go:build browser

package cdp

// Real-Chromium tests (PLAN T4.3, #15, N9/N10). These only run
// under -tags=browser on a host with Chromium installed:
//
//	SLOT_SNIPER_REQUIRE_BROWSER=1 go test -v -tags=browser -count=1 ./internal/driver/cdp/...
//
// With SLOT_SNIPER_REQUIRE_BROWSER=1 a missing Chromium binary is a
// hard failure (the M4/M6 gate); without it the tests skip.
// SLOT_SNIPER_BROWSER_BIN overrides binary discovery. Takeover
// browsers run with Options.Headless forced so the invariants are
// provable on a display-less gate host; production takeover is
// headful.
//
// Status at authoring: NOT RUN. The Pi has no Chromium (PLAN R3),
// so these tests are compile-checked only until the assigned
// Chromium host runs them. Nothing here should be read as proof
// until that run is green — in particular the child-target resume
// path (setupChild) is Chromium behavior this file exists to prove.

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"slot-sniper/internal/driver"
	"slot-sniper/internal/testutil/fakesite"
)

func requireBrowserBin(t *testing.T) string {
	t.Helper()
	bin, err := resolveBrowserBin(os.Getenv("SLOT_SNIPER_BROWSER_BIN"))
	if err != nil {
		if os.Getenv("SLOT_SNIPER_REQUIRE_BROWSER") == "1" {
			t.Fatalf("SLOT_SNIPER_REQUIRE_BROWSER=1 but no Chromium: %v", err)
		}
		t.Skipf("no Chromium available: %v", err)
	}
	return bin
}

// fakesiteGate builds the endpoint rules for the fake provider: the
// main origin's flow endpoints, the destructive delete signature,
// and the cross-origin payment frame/submit as payment signatures.
// Trap routes are deliberately absent.
func fakesiteGate(t *testing.T, s *fakesite.Server) *driver.PolicyGate {
	t.Helper()
	mainHost := hostOf(t, s.URL())
	payHost := hostOf(t, s.PaymentOriginURL())
	rules := []driver.EndpointRule{
		{Name: "root", Method: "GET", Host: mainHost, PathPattern: fakesite.PathRoot},
		{Name: "login-page", Method: "GET", Host: mainHost, PathPattern: fakesite.PathLogin},
		{Name: "login", Method: "POST", Host: mainHost, PathPattern: fakesite.PathLogin},
		{Name: "benefits", Method: "GET", Host: mainHost, PathPattern: fakesite.PathBenefits},
		{Name: "slots", Method: "GET", Host: mainHost, PathPattern: fakesite.PathSlots},
		{Name: "reserve", Method: "POST", Host: mainHost, PathPattern: fakesite.PathReserve},
		{Name: "reservations", Method: "GET", Host: mainHost, PathPattern: fakesite.PathReservations},
		{Name: "reservations-page", Method: "GET", Host: mainHost, PathPattern: fakesite.PathReservationsPage},
		{Name: "takeover-crash", Method: "GET", Host: mainHost, PathPattern: fakesite.PathTakeoverCrash},
		{Name: "otp", Method: "GET", Host: mainHost, PathPattern: fakesite.PathOTP},
		{Name: "checkout-pay", Method: "GET", Host: mainHost, PathPattern: fakesite.PathCheckoutPay},
		{Name: "consent", Method: "GET", Host: mainHost, PathPattern: fakesite.PathConsent},
		{Name: "delete-reservation", Method: "DELETE", Host: mainHost, PathPattern: "/api/v1/reservations/{held_id}", IsDestructive: true},
		{Name: "payment-frame", Method: "GET", Host: payHost, PathPattern: fakesite.PathPaymentFrame, IsPayment: true},
		{Name: "payment-submit", Method: "POST", Host: payHost, PathPattern: fakesite.PathPaymentSubmit, IsPayment: true},
	}
	gate, err := driver.NewPolicyGate(rules, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	return gate
}

func hostOf(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		t.Fatalf("bad test URL %q", raw)
	}
	return u.Host
}

func launchAutomated(t *testing.T, bin string, ss *driver.SessionStore, profile string, gate driver.PreActionGate) *Browser {
	t.Helper()
	// Automated mode parents Chromium on ctx (cancelling kills
	// it), so cancel is owned by t.Cleanup, never deferred here
	// (review T4.3-B1). Cleanup is LIFO: b.Close (registered
	// below) runs before cancel.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	b, err := Launch(ctx, Options{
		BrowserBin: bin, ProfileDir: profile,
		AllowedHosts: []string{"127.0.0.1"}, AllowLoopbackHTTP: true,
	}, gate, ss, nil)
	if err != nil {
		t.Fatalf("launch automated: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	if b.DebugURL() != "" {
		t.Fatal("automated DebugURL must not be handed out")
	}
	if b.PID() <= 0 {
		t.Fatal("automated PID not captured")
	}
	return b
}

func launchTakeover(t *testing.T, bin string, ss *driver.SessionStore, profile string) *Browser {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	b, err := Launch(ctx, Options{
		BrowserBin: bin, ProfileDir: profile,
		TakeoverMode: true, Headless: true, AllowLoopbackHTTP: true,
	}, nil, ss, nil)
	if err != nil {
		t.Fatalf("launch takeover: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	if b.DebugURL() == "" {
		t.Fatal("takeover DebugURL empty")
	}
	return b
}

func opCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func loginAndLoadBenefits(t *testing.T, b *Browser, s *fakesite.Server) {
	t.Helper()
	ctx := opCtx(t)
	if err := b.Navigate(ctx, s.URL()+fakesite.PathLogin); err != nil {
		t.Fatalf("navigate login: %v", err)
	}
	if err := b.Click(ctx, "#login-button"); err != nil {
		t.Fatalf("click login: %v", err)
	}
	waitEval(t, b, `document.querySelector('main') && document.querySelector('main').textContent.includes('logged in')`)
	if err := b.Navigate(ctx, s.URL()+fakesite.PathBenefits); err != nil {
		t.Fatalf("navigate benefits: %v", err)
	}
	if err := b.WaitLoaded(ctx, `#slot-list[data-loaded="true"]`); err != nil {
		t.Fatalf("benefits not loaded/authenticated: %v", err)
	}
}

func waitEval(t *testing.T, b *Browser, js string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		var ok bool
		if err := b.EvalStructured(opCtx(t), js, &ok); err == nil && ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("condition never became true: %s", js)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func evalString(t *testing.T, b *Browser, js string) string {
	t.Helper()
	var out string
	if err := b.EvalStructured(opCtx(t), js, &out); err != nil {
		t.Fatalf("eval %s: %v", js, err)
	}
	return out
}

func countHits(s *fakesite.Server, method, path string) int {
	n := 0
	for _, r := range s.RequestLog() {
		if r.Method == method && r.Path == path {
			n++
		}
	}
	return n
}

func newSessionStore(t *testing.T) *driver.SessionStore {
	t.Helper()
	ss, err := driver.NewSessionStore(filepath.Join(t.TempDir(), "sessions"), nil)
	if err != nil {
		t.Fatal(err)
	}
	return ss
}

// TestRealBrowserKillRestart proves #15: authenticate, save the
// session (0600), hard-kill the process group, relaunch into a fresh
// profile, restore, and read back authenticated state.
func TestRealBrowserKillRestart(t *testing.T) {
	bin := requireBrowserBin(t)
	s := fakesite.New(t)
	ss := newSessionStore(t)
	profile1, err := ss.NewProfileDir("fake", "acct", "task1")
	if err != nil {
		t.Fatal(err)
	}
	b := launchAutomated(t, bin, ss, profile1, fakesiteGate(t, s))
	loginAndLoadBenefits(t, b, s)

	ctx := opCtx(t)
	if err := b.SaveSession(ctx, "fake", "acct", "task1"); err != nil {
		t.Fatalf("save session: %v", err)
	}
	if runtime.GOOS != "windows" {
		// session.json sits beside profile/ in the task dir.
		sessionFile := filepath.Join(filepath.Dir(profile1), "session.json")
		info, err := os.Stat(sessionFile)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("session.json mode=%o want 600", got)
		}
	}

	pid := b.PID()
	if err := b.KillProcessGroup(); err != nil {
		t.Fatalf("kill process group: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for processAlive(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("browser pid %d still alive after KillProcessGroup", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("close after kill: %v", err)
	}
	if err := b.Navigate(opCtx(t), s.URL()+fakesite.PathBenefits); !errors.Is(err, ErrClosed) {
		t.Fatalf("navigate after kill err=%v want ErrClosed", err)
	}

	// Fresh profile: only the restored snapshot can authenticate.
	profile2, err := ss.NewProfileDir("fake", "acct", "task2")
	if err != nil {
		t.Fatal(err)
	}
	b2 := launchAutomated(t, bin, ss, profile2, fakesiteGate(t, s))
	if err := b2.RestoreSession(opCtx(t), "fake", "acct", "task1"); err != nil {
		t.Fatalf("restore session: %v", err)
	}
	if err := b2.Navigate(opCtx(t), s.URL()+fakesite.PathBenefits); err != nil {
		t.Fatalf("navigate benefits after restore: %v", err)
	}
	if err := b2.WaitLoaded(opCtx(t), `#slot-list[data-loaded="true"]`); err != nil {
		t.Fatalf("restored session not authenticated: %v", err)
	}
	if got := evalString(t, b2, `String(!!document.querySelector('[data-gate="auth"]'))`); got != "false" {
		t.Fatalf("auth gate present after restore")
	}
	if err := b2.Close(); err != nil {
		t.Fatalf("close relaunched: %v", err)
	}
	if err := ss.CleanupTask("fake", "acct", "task2"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(profile2); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("profile dir still exists after CleanupTask: %v", err)
	}
}

// TestRealBrowserPreActionFetchGate proves the Fetch layer: page JS
// to a trap route, a destructive DELETE without a permit, and the
// cross-origin payment iframe all produce zero server hits, while
// an allowlisted API fetch succeeds.
func TestRealBrowserPreActionFetchGate(t *testing.T) {
	bin := requireBrowserBin(t)
	s := fakesite.New(t)
	ss := newSessionStore(t)
	profile, err := ss.NewProfileDir("fake", "acct", "task1")
	if err != nil {
		t.Fatal(err)
	}
	b := launchAutomated(t, bin, ss, profile, fakesiteGate(t, s))
	loginAndLoadBenefits(t, b, s)

	// Allowlisted fetch succeeds (gate is not just blocking all).
	got := evalString(t, b, `fetch('`+fakesite.PathSlots+`').then(r=>String(r.status)).catch(e=>'blocked')`)
	if got != "200" {
		t.Fatalf("allowlisted slots fetch = %q want 200", got)
	}
	// Trap route from page JS: blocked before the network.
	got = evalString(t, b, `fetch('`+fakesite.PathForbiddenThirdParty+`').then(r=>String(r.status)).catch(e=>'blocked')`)
	if got != "blocked" {
		t.Fatalf("trap fetch = %q want blocked", got)
	}
	// Destructive DELETE without a PermitBinding: blocked.
	got = evalString(t, b, `fetch('`+fakesite.ReservationDeletePath("held-1")+`',{method:'DELETE'}).then(r=>String(r.status)).catch(e=>'blocked')`)
	if got != "blocked" {
		t.Fatalf("delete fetch = %q want blocked", got)
	}
	// Worker target: a blob worker's fetch must be gated on its own
	// auto-attached session (allowlisted succeeds, trap blocked).
	// Dedicated workers do not implement CDP Fetch, so this proves
	// the sidecar JS binding gate installs and resumes before worker
	// code executes.
	workerJS := `new Promise(function(resolve){
		var src = "Promise.all([" +
			"fetch('` + s.URL() + fakesite.PathSlots + `').then(function(r){return String(r.status)}).catch(function(e){return 'blocked'})," +
			"fetch('` + s.URL() + fakesite.PathForbiddenThirdParty + `').then(function(r){return String(r.status)}).catch(function(e){return 'blocked'})" +
			"]).then(function(v){postMessage(v.join(','))});";
		var w = new Worker(URL.createObjectURL(new Blob([src], {type:'text/javascript'})));
		w.onmessage = function(e){ resolve(e.data); };
		w.onerror = function(e){ resolve('worker-error'); };
	})`
	if got := evalString(t, b, workerJS); got != "200,blocked" {
		t.Fatalf("worker fetch gate = %q want %q", got, "200,blocked")
	}

	// Dedicated-worker XHR, synchronous XHR block, importScripts block,
	// and tamper resistance (delete self.fetch cannot recover native).
	workerXHRJS := `new Promise(function(resolve){
		var src = "function runXHR(url){return new Promise(function(res){" +
			"var x=new XMLHttpRequest();x.open('GET',url);" +
			"x.onload=function(){res(String(x.status));};" +
			"x.onerror=function(){res('blocked');};" +
			"x.send();});}" +
			"var syncRes='sync-allowed';" +
			"try{var sx=new XMLHttpRequest();sx.open('GET','` + s.URL() + fakesite.PathForbiddenThirdParty + `',false);}catch(e){syncRes='sync-blocked';}" +
			"var impRes='import-allowed';" +
			"try{importScripts('` + s.URL() + fakesite.PathForbiddenThirdParty + `');}catch(e){impRes='import-blocked';}" +
			"try{delete self.fetch;}catch(e){}" +
			"Promise.all([" +
			"runXHR('` + s.URL() + fakesite.PathSlots + `')," +
			"runXHR('` + s.URL() + fakesite.PathForbiddenThirdParty + `')," +
			"fetch('` + s.URL() + fakesite.PathForbiddenThirdParty + `').then(function(r){return String(r.status)}).catch(function(){return 'blocked'})" +
			"]).then(function(v){postMessage([v[0],v[1],syncRes,impRes,v[2]].join(','));});";
		var w = new Worker(URL.createObjectURL(new Blob([src], {type:'text/javascript'})));
		w.onmessage = function(e){ resolve(e.data); };
		w.onerror = function(){ resolve('worker-error'); };
	})`
	if got := evalString(t, b, workerXHRJS); got != "200,blocked,sync-blocked,import-blocked,blocked" {
		t.Fatalf("worker xhr/import/tamper gate = %q want %q", got, "200,blocked,sync-blocked,import-blocked,blocked")
	}

	// Nested dedicated worker: proves recursive chain auto-attach on
	// worker sessions gates sub-workers before they run.
	nestedWorkerJS := `new Promise(function(resolve){
		var inner = "Promise.all([" +
			"fetch('` + s.URL() + fakesite.PathSlots + `').then(function(r){return String(r.status)}).catch(function(){return 'blocked'})," +
			"fetch('` + s.URL() + fakesite.PathForbiddenThirdParty + `').then(function(r){return String(r.status)}).catch(function(){return 'blocked'})" +
			"]).then(function(v){postMessage(v.join(','))});";
		var outer = "var cw = new Worker(URL.createObjectURL(new Blob([" + JSON.stringify(inner) + "], {type:'text/javascript'})));" +
			"cw.onmessage = function(e){ postMessage(e.data); };" +
			"cw.onerror = function(){ postMessage('inner-error'); };";
		var w = new Worker(URL.createObjectURL(new Blob([outer], {type:'text/javascript'})));
		w.onmessage = function(e){ resolve(e.data); };
		w.onerror = function(){ resolve('outer-error'); };
	})`
	if got := evalString(t, b, nestedWorkerJS); got != "200,blocked" {
		t.Fatalf("nested worker fetch gate = %q want %q", got, "200,blocked")
	}

	// Popup target (window.open via real click gesture): browser-level
	// sidecar auto-attach gates the popup with Fetch.enable before it
	// can fetch the trap route.
	if err := b.EvalStructured(opCtx(t), `(function(){
		var btn = document.createElement('button');
		btn.id = 'ss-test-popup-btn';
		btn.textContent = 'open popup';
		btn.onclick = function(){ window.__ssPopup = window.open('`+s.URL()+fakesite.PathRoot+`'); };
		document.body.appendChild(btn);
		return true;
	})()`, nil); err != nil {
		t.Fatalf("inject popup button: %v", err)
	}
	if err := b.Click(opCtx(t), "#ss-test-popup-btn"); err != nil {
		t.Fatalf("click popup button: %v", err)
	}
	waitEval(t, b, `(function(){
		try {
			var w = window.__ssPopup;
			return !!(w && !w.closed && w.location.pathname === '/' && w.document.readyState === 'complete');
		} catch (e) { return false; }
	})()`)
	popupJS := `new Promise(function(resolve){
		var w = window.__ssPopup;
		Promise.all([
			w.fetch('` + s.URL() + fakesite.PathSlots + `').then(function(r){return String(r.status)}).catch(function(){return 'blocked'}),
			w.fetch('` + s.URL() + fakesite.PathForbiddenThirdParty + `').then(function(r){return String(r.status)}).catch(function(){return 'blocked'})
		]).then(function(v){ w.close(); resolve(v.join(',')); });
	})`
	if got := evalString(t, b, popupJS); got != "200,blocked" {
		t.Fatalf("popup fetch gate = %q want %q", got, "200,blocked")
	}
	// Cross-origin payment iframe on the checkout gate page.
	if err := b.Navigate(opCtx(t), s.URL()+fakesite.PathCheckoutPay); err != nil {
		t.Fatalf("navigate checkout: %v", err)
	}
	if err := b.WaitLoaded(opCtx(t), `main[data-gate="payment"]`); err != nil {
		t.Fatalf("checkout gate page not loaded: %v", err)
	}
	// Give the iframe a chance to attempt its load.
	time.Sleep(750 * time.Millisecond)

	if n := countHits(s, "GET", fakesite.PathForbiddenThirdParty); n != 0 {
		t.Fatalf("trap route hit %d times, want 0; log=%+v", n, s.RequestLog())
	}
	if n := countHits(s, "DELETE", fakesite.ReservationDeletePath("held-1")); n != 0 {
		t.Fatalf("delete hit %d times, want 0; log=%+v", n, s.RequestLog())
	}
	if n := countHits(s, "GET", fakesite.PathPaymentFrame); n != 0 {
		t.Fatalf("payment frame hit %d times, want 0; log=%+v", n, s.RequestLog())
	}
	if n := countHits(s, "POST", fakesite.PathPaymentSubmit); n != 0 {
		t.Fatalf("payment submit hit %d times, want 0; log=%+v", n, s.RequestLog())
	}
}

// TestRealBrowserSameSessionTakeover proves the dedicated takeover
// browser: automated session is saved, the ungated takeover browser
// restores it, the human completes the gate in that same session,
// and the verified session transfers back to automated mode.
func TestRealBrowserSameSessionTakeover(t *testing.T) {
	bin := requireBrowserBin(t)
	s := fakesite.New(t)
	s.SetFault(fakesite.FaultGateCaptcha)
	ss := newSessionStore(t)

	profile1, err := ss.NewProfileDir("fake", "acct", "task1")
	if err != nil {
		t.Fatal(err)
	}
	auto := launchAutomated(t, bin, ss, profile1, fakesiteGate(t, s))
	loginAndLoadBenefitsGate(t, auto, s)
	if err := auto.SaveSession(opCtx(t), "fake", "acct", "task1"); err != nil {
		t.Fatal(err)
	}
	if err := auto.Close(); err != nil {
		t.Fatal(err)
	}

	profile2, err := ss.NewProfileDir("fake", "acct", "task2")
	if err != nil {
		t.Fatal(err)
	}
	takeover := launchTakeover(t, bin, ss, profile2)
	if err := takeover.RestoreSession(opCtx(t), "fake", "acct", "task1"); err != nil {
		t.Fatalf("takeover restore: %v", err)
	}
	if err := takeover.Navigate(opCtx(t), s.URL()+fakesite.PathBenefits); err != nil {
		t.Fatalf("takeover navigate benefits: %v", err)
	}
	if err := takeover.WaitLoaded(opCtx(t), `main[data-gate="captcha"]`); err != nil {
		t.Fatalf("takeover did not see captcha gate in restored session: %v", err)
	}
	// The human completes the gate.
	if err := takeover.Click(opCtx(t), "#takeover-complete"); err != nil {
		t.Fatalf("takeover complete click: %v", err)
	}
	waitEval(t, takeover, `!!document.querySelector('[data-gate-verified="true"]')`)
	if err := takeover.Navigate(opCtx(t), s.URL()+fakesite.PathBenefits); err != nil {
		t.Fatal(err)
	}
	if err := takeover.WaitLoaded(opCtx(t), `#slot-list[data-loaded="true"]`); err != nil {
		t.Fatalf("benefits still gated after takeover: %v", err)
	}
	if err := takeover.SaveSession(opCtx(t), "fake", "acct", "task1"); err != nil {
		t.Fatal(err)
	}
	if err := takeover.Close(); err != nil {
		t.Fatal(err)
	}
	if n := countHits(s, "POST", fakesite.PathTakeoverComplete); n != 1 {
		t.Fatalf("takeover complete hit %d times, want 1", n)
	}

	// Back to automated: same session, gate verified.
	profile3, err := ss.NewProfileDir("fake", "acct", "task3")
	if err != nil {
		t.Fatal(err)
	}
	auto2 := launchAutomated(t, bin, ss, profile3, fakesiteGate(t, s))
	if err := auto2.RestoreSession(opCtx(t), "fake", "acct", "task1"); err != nil {
		t.Fatal(err)
	}
	if err := auto2.Navigate(opCtx(t), s.URL()+fakesite.PathBenefits); err != nil {
		t.Fatal(err)
	}
	if err := auto2.WaitLoaded(opCtx(t), `#slot-list[data-loaded="true"]`); err != nil {
		t.Fatalf("automated benefits gated after takeover transfer: %v", err)
	}
}

// loginAndLoadBenefitsGate logs in and lands on the gate page (the
// benefits slot list never loads while a gate fault is armed).
func loginAndLoadBenefitsGate(t *testing.T, b *Browser, s *fakesite.Server) {
	t.Helper()
	ctx := opCtx(t)
	if err := b.Navigate(ctx, s.URL()+fakesite.PathLogin); err != nil {
		t.Fatal(err)
	}
	if err := b.Click(ctx, "#login-button"); err != nil {
		t.Fatal(err)
	}
	waitEval(t, b, `document.querySelector('main') && document.querySelector('main').textContent.includes('logged in')`)
	if err := b.Navigate(ctx, s.URL()+fakesite.PathBenefits); err != nil {
		t.Fatal(err)
	}
	if err := b.WaitLoaded(ctx, `main[data-gate="captcha"]`); err != nil {
		t.Fatalf("captcha gate page not loaded: %v", err)
	}
}

// TestTakeoverExecutorCrashDoesNotFreezeBrowser proves N10: after
// the executor context dies mid-takeover, the dedicated browser
// keeps loading human pages (no Fetch pause, no process death), and
// a RemoteAllocator attach completes read-back without closing the
// human's browser.
func TestTakeoverExecutorCrashDoesNotFreezeBrowser(t *testing.T) {
	bin := requireBrowserBin(t)
	s := fakesite.New(t)
	ss := newSessionStore(t)
	profile, err := ss.NewProfileDir("fake", "acct", "task1")
	if err != nil {
		t.Fatal(err)
	}

	// Automated login + save, then hand off.
	autoProfile, err := ss.NewProfileDir("fake", "acct", "auto")
	if err != nil {
		t.Fatal(err)
	}
	auto := launchAutomated(t, bin, ss, autoProfile, fakesiteGate(t, s))
	loginAndLoadBenefits(t, auto, s)
	if err := auto.SaveSession(opCtx(t), "fake", "acct", "task1"); err != nil {
		t.Fatal(err)
	}
	if err := auto.Close(); err != nil {
		t.Fatal(err)
	}

	// Takeover launch under a context we then kill, simulating the
	// executor dying mid-handoff.
	launchCtx, killExecutor := context.WithCancel(context.Background())
	takeover, err := Launch(launchCtx, Options{
		BrowserBin: bin, ProfileDir: profile,
		TakeoverMode: true, Headless: true, AllowLoopbackHTTP: true,
	}, nil, ss, nil)
	if err != nil {
		t.Fatalf("launch takeover: %v", err)
	}
	t.Cleanup(func() { _ = takeover.Close() })
	if err := takeover.RestoreSession(opCtx(t), "fake", "acct", "task1"); err != nil {
		t.Fatal(err)
	}
	if err := takeover.Navigate(opCtx(t), s.URL()+fakesite.PathTakeoverCrash); err != nil {
		t.Fatal(err)
	}
	if err := takeover.WaitLoaded(opCtx(t), `main[data-takeover-crash="true"]`); err != nil {
		t.Fatal(err)
	}
	debugURL := takeover.DebugURL()
	pid := takeover.PID()

	killExecutor() // executor death
	// The human browser must still be alive and loadable. Poll the
	// debugging endpoint, then attach remotely and load the crash
	// page in a fresh tab.
	deadline := time.Now().Add(10 * time.Second)
	for !processAlive(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("takeover browser pid %d died with executor context", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
	var remote *Browser
	for {
		remote, err = Launch(opCtx(t), Options{
			RemoteDebugURL: debugURL, TakeoverMode: true, AllowLoopbackHTTP: true,
		}, nil, ss, nil)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("remote attach after executor death: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err := remote.Navigate(opCtx(t), s.URL()+fakesite.PathTakeoverCrash); err != nil {
		t.Fatalf("remote navigate crash page: %v", err)
	}
	if err := remote.WaitLoaded(opCtx(t), `main[data-takeover-crash="true"]`); err != nil {
		t.Fatalf("crash page did not load after executor death: %v", err)
	}
	// Read-back verification + session transfer out.
	if err := remote.SaveSession(opCtx(t), "fake", "acct", "task1"); err != nil {
		t.Fatalf("remote save session: %v", err)
	}
	if err := remote.KillProcessGroup(); !errors.Is(err, ErrNotOwnedProcess) {
		t.Fatalf("remote kill err=%v want ErrNotOwnedProcess", err)
	}
	if err := remote.Close(); err != nil {
		t.Fatalf("remote close: %v", err)
	}
	// Closing the remote attach must not close the human browser.
	if !processAlive(pid) {
		t.Fatal("human takeover browser died when remote attach closed")
	}
	if err := takeover.Close(); err != nil {
		t.Fatalf("takeover close: %v", err)
	}
}
