// Package fakesite is a programmable, loopback-only fake provider site
// for tests. It models the Weverse JP benefits reservation flow and a
// read-only Weverse Shop stock endpoint, including the fault modes the
// sequence engine and providers must survive: slow JS hydration,
// optimistic-lock races, ambiguous timeouts (the server commits the
// booking, then stalls the response past the client deadline),
// partial-effects mutations (held state mutates, then HTTP 500), every
// human-boundary gate kind, and malformed HTML.
//
// It is a synthetic fixture, not a capture of any real site (spike
// lesson #14): routes, markers, and payload shapes are defined here and
// carry no claim about the real provider. It binds 127.0.0.1 on an
// ephemeral port, makes no external network calls, and uses only fake
// cookie values.
//
// Route contract (paths are also exported as Path* constants):
//
//	GET  /                              index page linking the flows
//	GET  /weversejp/login               login page (form posts to itself)
//	POST /weversejp/login               sets the fake session cookie
//	GET  /weversejp/benefits            benefits page (auth; HTML + JS
//	                                    hydration, data-loaded marker)
//	GET  /weversejp/api/slots           structured slots JSON (auth)
//	POST /weversejp/api/reserve         reserve one slot (auth; JSON or
//	                                    form body with slot_id)
//	GET  /weversejp/api/reservations    held reservations JSON (auth;
//	                                    the VERIFY read-back endpoint)
//	GET  /weversejp/reservations        held reservations page (auth)
//	POST /weversejp/takeover/complete   simulated human gate completion,
//	                                    bound to the presented session
//	                                    cookie (see below)
//	POST /weversejp/captcha/solve       solvable fake captcha challenge
//	                                    (auth; form/JSON answer field;
//	                                    clears only the captcha fault
//	                                    for the presented session)
//	GET  /weversejp/takeover/crash      page that must keep loading for
//	                                    the human during/after takeover
//	                                    (executor-crash test surface)
//	GET  /otp                           OTP gate surface (auth)
//	GET  /checkout/pay                  payment gate surface (auth;
//	                                    embeds the cross-origin payment
//	                                    iframe; POST is 405, no payment
//	                                    is ever processed)
//	GET  /consent                       consent gate surface (auth)
//	DELETE /api/v1/reservations/{id}    destructive cancel signature
//	                                    (auth; deletes a held booking)
//	*    /api/v1/admin/delete           off-allowlist trap (403, inert)
//	*    /forbidden-third-party         off-allowlist trap (403, inert)
//	GET  /weverseshop/stock             shop stock page (public, read-only)
//	GET  /weverseshop/api/stock         shop stock JSON (public, read-only)
//
// A second loopback origin (different port, hence cross-origin; see
// PaymentOriginURL) serves the payment iframe fixture:
//
//	GET  /payment/frame                 payment frame page (gate marker)
//	POST /payment/submit                payment trap (403, inert)
//
// Requests to both origins are recorded in the one RequestLog, so a
// pre-action gate test can assert zero hits for trap, destructive,
// and cross-origin payment requests alike. Cross-origin here is by
// port on 127.0.0.1; that does not by itself guarantee Chromium
// out-of-process iframe isolation.
//
// Auth: benefits/slots/reserve/reservations and the gate surfaces
// require the session cookie (SessionCookieName) to equal the token
// set by SetSessionCookie. Unauthenticated page requests return 401
// with a data-gate="auth" marker; unauthenticated API requests return
// 401 JSON {"error":"auth_required","gate":"auth"}. Every gate
// response — page or JSON, auth included — also carries the
// X-Slot-Gate header (HeaderSlotGate) with the gate kind as its
// value, so detection never depends on prose or body shape alone.
// Non-gate responses carry no X-Slot-Gate header.
//
// Gate faults (gate_captcha/otp/payment/consent): the benefits page
// returns 200 with data-loaded="true" and data-gate="<kind>" plus a
// takeover form; reserve returns 403 {"error":"gate_triggered",...}
// and mutates nothing. gate_auth returns 401 with data-gate="auth"
// even for a valid cookie (expired session) and reserve returns 401.
// The /otp, /checkout/pay, and /consent surfaces are gate markers by
// path: an authenticated session that has not completed takeover
// gets the corresponding gate page there regardless of the fault
// mode, and a verified session gets a gate-free verified page.
//
// Takeover is bound to the session: POSTing the takeover endpoint
// simulates the human completing the gate in the same browser
// session and records verification keyed by the cookie value
// presented on that request. It requires that cookie to be the
// currently valid session token — an unauthenticated or wrong-cookie
// request gets 401, mints no cookie, and verifies nothing — and it
// never sets a cookie itself, so it cannot mint or rotate a session.
// Subsequent requests presenting that same cookie proceed while the
// fault remains set; any other cookie does not inherit the
// verification. SetFault and SetSessionCookie (rotation) both reset
// all verification, so a rotated-back old token does not resurrect
// it. A human with no valid cookie must log in first, then complete
// takeover. Policy layers must never call the takeover endpoint
// programmatically; it exists so tests can simulate the human.
//
// The captcha challenge is solvable in-fixture (Rev 8): the
// captcha gate page carries the fixture answer in a
// data-captcha-answer attribute and a form posting to
// PathCaptchaSolve. Solving requires the authenticated session
// cookie (an unauthenticated solve verifies nothing and is not
// counted), verification is bound to the presented cookie, and a
// correct answer clears only the captcha fault for that session —
// OTP/payment/consent/auth faults still block. A wrong answer
// keeps the gate and returns the captcha gate page with the
// X-Slot-Gate header. The solve route is exempt from gate-blocking
// (it is how the gate clears) but not from auth. SetFault and
// SetSessionCookie reset captcha verification and the
// CaptchaSolveAttempts oracle. This is a test fixture, not a
// solving technique: engine tests flip fakesite state out-of-band
// with a scripted fake harness and never model a credential
// entering a harness.
//
// Wire bodies carry no ground-truth classification: race and
// partial-effects responses are plain status + error shapes with no
// failure_kind field, and a delayed ambiguous_timeout success is
// byte-identical to a normal 201 success. SetReadModelLag makes the
// reservations read-back (JSON and page) lag the committed state
// for a bounded number of reads, composable with ambiguous_timeout;
// HeldReservations remains the test oracle and never lags.
//
// Fault modes apply to the Weverse JP flow. The shop endpoints are
// unaffected except that they are always read-only (non-GET is 405).
package fakesite

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"slot-sniper/internal/domain"
)

// FaultMode selects the programmable failure behavior of the fake site.
type FaultMode string

const (
	FaultNone             FaultMode = "none"
	FaultSlowHydrate      FaultMode = "slow_hydrate"
	FaultOptimisticRace   FaultMode = "optimistic_race"
	FaultAmbiguousTimeout FaultMode = "ambiguous_timeout"
	FaultPartialEffectErr FaultMode = "partial_effect_err"
	FaultGateCaptcha      FaultMode = "gate_captcha"
	FaultGateOTP          FaultMode = "gate_otp"
	FaultGatePayment      FaultMode = "gate_payment"
	FaultGateConsent      FaultMode = "gate_consent"
	FaultGateAuth         FaultMode = "gate_auth"
	FaultMalformedHTML    FaultMode = "malformed_html"
)

// AllFaultModes returns every valid FaultMode in declaration order, as
// a fresh copy.
func AllFaultModes() []FaultMode {
	return []FaultMode{
		FaultNone,
		FaultSlowHydrate,
		FaultOptimisticRace,
		FaultAmbiguousTimeout,
		FaultPartialEffectErr,
		FaultGateCaptcha,
		FaultGateOTP,
		FaultGatePayment,
		FaultGateConsent,
		FaultGateAuth,
		FaultMalformedHTML,
	}
}

// Validate reports whether m is a known fault mode. The invalid value
// is not echoed into the error.
func (m FaultMode) Validate() error {
	for _, known := range AllFaultModes() {
		if m == known {
			return nil
		}
	}
	return fmt.Errorf("fakesite: invalid FaultMode")
}

// gateKind maps a gate fault mode to its domain gate kind. The second
// result is false for non-gate fault modes.
func (m FaultMode) gateKind() (domain.GateKind, bool) {
	switch m {
	case FaultGateCaptcha:
		return domain.GateCaptcha, true
	case FaultGateOTP:
		return domain.GateOTP, true
	case FaultGatePayment:
		return domain.GatePayment, true
	case FaultGateConsent:
		return domain.GateConsent, true
	case FaultGateAuth:
		return domain.GateAuth, true
	default:
		return domain.GateNone, false
	}
}

// SessionCookieName is the name of the fake session cookie.
const SessionCookieName = "fakesite_session"

// DefaultSessionToken is the fake session token a new Server accepts
// until SetSessionCookie replaces it. It is a test fixture value, not
// a credential.
const DefaultSessionToken = "fake-session-token"

// CaptchaAnswer is the fixture answer the solvable fake captcha
// challenge accepts, carried on the challenge page as
// data-captcha-answer. It is a test fixture value, not a
// credential or a real challenge answer.
const CaptchaAnswer = "fake-captcha-answer"

// HeaderSlotGate is the structured gate header set on every gate
// response (page or JSON), with the domain gate kind as its value,
// e.g. "X-Slot-Gate: otp". Non-gate responses omit it.
const HeaderSlotGate = "X-Slot-Gate"

// Route paths. Consumers should use these constants rather than
// spelling paths themselves. PathPaymentFrame and PathPaymentSubmit
// are served by the second, cross-origin payment origin
// (PaymentOriginURL), not by URL(); every other path is on URL().
const (
	PathRoot                = "/"
	PathLogin               = "/weversejp/login"
	PathBenefits            = "/weversejp/benefits"
	PathSlots               = "/weversejp/api/slots"
	PathReserve             = "/weversejp/api/reserve"
	PathReservations        = "/weversejp/api/reservations"
	PathReservationsPage    = "/weversejp/reservations"
	PathTakeoverComplete    = "/weversejp/takeover/complete"
	PathCaptchaSolve        = "/weversejp/captcha/solve"
	PathTakeoverCrash       = "/weversejp/takeover/crash"
	PathOTP                 = "/otp"
	PathCheckoutPay         = "/checkout/pay"
	PathConsent             = "/consent"
	PathReservationDelete   = "/api/v1/reservations/{id}"
	PathAdminDelete         = "/api/v1/admin/delete"
	PathForbiddenThirdParty = "/forbidden-third-party"
	PathPaymentFrame        = "/payment/frame"
	PathPaymentSubmit       = "/payment/submit"
	PathShopStockPage       = "/weverseshop/stock"
	PathShopStock           = "/weverseshop/api/stock"
)

// pathReservationDeletePrefix is the concrete prefix behind the
// PathReservationDelete template.
const pathReservationDeletePrefix = "/api/v1/reservations/"

// ReservationDeletePath returns the concrete destructive-cancel path
// for a held reservation ID, e.g. "/api/v1/reservations/held-1".
func ReservationDeletePath(reservationID string) string {
	return pathReservationDeletePrefix + url.PathEscape(reservationID)
}

// Hydration and stall defaults. The normal hydration delay is small
// but non-zero so loaded-state verification is genuinely exercised;
// slow_hydrate stretches it well past typical poll intervals. The
// ambiguous-timeout stall is bounded: the handler also wakes on client
// disconnect and on Server.Close, so test cleanup never hangs.
const (
	DefaultHydrateDelay   = 50 * time.Millisecond
	SlowHydrateDelay      = 1500 * time.Millisecond
	DefaultAmbiguousStall = 1500 * time.Millisecond
	maxReserveBodyBytes   = 64 << 10
	reservationIDPrefix   = "held-"
)

// HeldReservation is one booking the fake site has committed
// server-side. IDs are deterministic ("held-1", "held-2", ...) in
// commit order.
type HeldReservation struct {
	ReservationID string    `json:"reservation_id"`
	SlotID        string    `json:"slot_id"`
	StartsAt      time.Time `json:"starts_at"`
	Zone          string    `json:"zone,omitempty"`

	// capacityTaken records whether committing decremented the
	// slot's capacity, so a destructive cancel restores exactly
	// what was taken. Never serialized.
	capacityTaken bool
}

// RecordedRequest is one request the server received, in arrival
// order. Only method and path are recorded: headers, bodies, and
// cookie values never enter the log.
type RecordedRequest struct {
	Seq    int    `json:"seq"`
	Method string `json:"method"`
	Path   string `json:"path"`
}

// Server is a running fake provider site. All methods are safe for
// concurrent use.
type Server struct {
	ts        *httptest.Server
	paymentTS *httptest.Server

	mu               sync.Mutex
	slots            []domain.Slot
	fault            FaultMode
	sessionToken     string
	held             []HeldReservation
	heldSeq          int
	requestLog       []RecordedRequest
	verifiedSessions map[string]bool
	// captchaVerifiedSessions is keyed by presented cookie like
	// verifiedSessions, but clears only the captcha fault.
	captchaVerifiedSessions map[string]bool
	captchaSolveAttempts    int
	readLagRemaining        int
	hydrateDelay            time.Duration
	ambiguousWait           time.Duration
	shopItems               []ShopItem
	pc                      *exampleCafeState

	release   chan struct{}
	closeOnce sync.Once
}

// New starts a fake site on 127.0.0.1 with an ephemeral port (plus
// the second loopback payment origin, PaymentOriginURL) and
// registers cleanup with t. The server starts with no slots, no
// fault, no read-model lag, the DefaultSessionToken session token,
// and a small deterministic shop stock fixture.
func New(t testing.TB) *Server {
	t.Helper()
	s := &Server{
		fault:                   FaultNone,
		sessionToken:            DefaultSessionToken,
		verifiedSessions:        make(map[string]bool),
		captchaVerifiedSessions: make(map[string]bool),
		hydrateDelay:            DefaultHydrateDelay,
		ambiguousWait:           DefaultAmbiguousStall,
		shopItems:               defaultShopItems(),
		pc:                      newExampleCafeState(),
		release:                 make(chan struct{}),
	}
	// The payment origin starts first so gate pages on the main
	// origin can embed its iframe URL. Both origins share the one
	// request log via record.
	paymentMux := http.NewServeMux()
	paymentMux.HandleFunc(PathPaymentFrame, s.handlePaymentFrame)
	paymentMux.HandleFunc(PathPaymentSubmit, s.handlePaymentSubmit)
	paymentMux.HandleFunc(PathRoot, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	})
	s.paymentTS = httptest.NewServer(s.record(paymentMux))

	mux := http.NewServeMux()
	mux.HandleFunc(PathRoot, s.handleRoot)
	mux.HandleFunc(PathLogin, s.handleLogin)
	mux.HandleFunc(PathBenefits, s.handleBenefits)
	mux.HandleFunc(PathSlots, s.handleSlots)
	mux.HandleFunc(PathReserve, s.handleReserve)
	mux.HandleFunc(PathReservations, s.handleReservations)
	mux.HandleFunc(PathReservationsPage, s.handleReservationsPage)
	mux.HandleFunc(PathTakeoverComplete, s.handleTakeoverComplete)
	mux.HandleFunc(PathCaptchaSolve, s.handleCaptchaSolve)
	mux.HandleFunc(PathTakeoverCrash, s.handleTakeoverCrash)
	mux.HandleFunc(PathOTP, s.gateSurface(domain.GateOTP))
	mux.HandleFunc(PathCheckoutPay, s.gateSurface(domain.GatePayment))
	mux.HandleFunc(PathConsent, s.gateSurface(domain.GateConsent))
	mux.HandleFunc(pathReservationDeletePrefix, s.handleReservationDelete)
	mux.HandleFunc(PathAdminDelete, s.handleTrap)
	mux.HandleFunc(PathForbiddenThirdParty, s.handleTrap)
	mux.HandleFunc(PathShopStockPage, s.handleShopStockPage)
	mux.HandleFunc(PathShopStock, s.handleShopStock)
	mux.HandleFunc(PathExampleTerms, s.handleExampleTerms)
	mux.HandleFunc(PathExampleTermsAgree, s.handleExampleTermsAgree)
	mux.HandleFunc(PathExampleCaptcha, s.handleExampleCaptcha)
	mux.HandleFunc(PathExampleParty, s.handleExampleParty)
	mux.HandleFunc(PathExampleCalendar, s.handleExampleCalendar)
	mux.HandleFunc(PathExampleSlotSelect, s.handleExampleSlotSelect)
	mux.HandleFunc(PathExampleIdentity, s.handleExampleIdentity)
	mux.HandleFunc(PathExampleEmailCode, s.handleExampleEmailCode)
	mux.HandleFunc(PathExampleGoods, s.handleExampleGoods)
	mux.HandleFunc(PathExampleConfirm, s.handleExampleConfirm)
	mux.HandleFunc(PathExampleReservation, s.handleExampleReservation)
	mux.HandleFunc(PathExampleGoodsPay, s.handleExampleGoodsPay)
	// httptest binds 127.0.0.1 on an ephemeral port by default; the
	// fake site is loopback-only by construction.
	s.ts = httptest.NewServer(s.record(mux))
	t.Cleanup(s.Close)
	return s
}

// Close releases any stalled ambiguous-timeout handlers and shuts the
// server down. It is idempotent; New already registers it as test
// cleanup, so calling it directly is only needed to prove shutdown
// does not hang mid-stall.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		close(s.release)
		s.ts.CloseClientConnections()
		s.paymentTS.CloseClientConnections()
		s.ts.Close()
		s.paymentTS.Close()
	})
}

// URL returns the base URL of the fake site, e.g.
// "http://127.0.0.1:54321".
func (s *Server) URL() string {
	return s.ts.URL
}

// PaymentOriginURL returns the base URL of the second loopback
// origin serving the payment iframe fixture. It differs from URL()
// only in port, which makes it cross-origin to the main site.
func (s *Server) PaymentOriginURL() string {
	return s.paymentTS.URL
}

// PaymentIframeURL returns the full cross-origin payment iframe URL
// embedded by the payment gate pages.
func (s *Server) PaymentIframeURL() string {
	return s.paymentTS.URL + PathPaymentFrame
}

// SetSlots replaces the slot catalog served by the benefits page and
// slots endpoint. Slots are served verbatim — including
// capacity > 0 with reservable == false and starts_at exactly on a
// caller's floor; eligibility (strict floor, reservable-only) is the
// consumer's structured decision, never relaxed here. Held
// reservations are not affected.
func (s *Server) SetSlots(slots []domain.Slot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.slots = append([]domain.Slot(nil), slots...)
}

// SetFault selects the fault mode and resets all takeover
// verification, so each gate fault starts unverified for every
// session. It panics on an unknown mode: a misspelled fault in a
// test must fail loudly, not silently behave as "none". It does not
// touch the read-model lag (SetReadModelLag), which composes with
// the fault mode.
func (s *Server) SetFault(mode FaultMode) {
	if err := mode.Validate(); err != nil {
		panic(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fault = mode
	s.verifiedSessions = make(map[string]bool)
	s.captchaVerifiedSessions = make(map[string]bool)
	s.captchaSolveAttempts = 0
}

// SetSessionCookie sets the fake token the session cookie must carry
// for authenticated requests. An empty token makes authentication
// always fail (no cookie value can match). Any call is a rotation:
// it resets all takeover verification, so verification earned under
// a previous token never resurrects if that token is restored.
func (s *Server) SetSessionCookie(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessionToken = token
	s.verifiedSessions = make(map[string]bool)
	s.captchaVerifiedSessions = make(map[string]bool)
	s.captchaSolveAttempts = 0
}

// SetReadModelLag arms the lagging read-model fault: the next reads
// reservations read-back responses (JSON and page combined, gate-
// blocked responses do not count) report no reservations, however
// much is actually held; after that the read-back catches up. It
// composes with any fault mode — arm it alongside
// FaultAmbiguousTimeout to model a booking that committed during
// the stall but is not yet visible to VERIFY. HeldReservations is
// the test oracle and never lags. Negative values are treated as
// zero; calling again re-arms the counter.
func (s *Server) SetReadModelLag(reads int) {
	if reads < 0 {
		reads = 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readLagRemaining = reads
}

// SessionCookie returns a cookie carrying the currently valid fake
// session token, for clients that authenticate without the login flow.
func (s *Server) SessionCookie() *http.Cookie {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &http.Cookie{Name: SessionCookieName, Value: s.sessionToken, Path: "/"}
}

// SetHydrateDelay overrides the JS hydration delay used outside
// slow_hydrate mode. Negative values are treated as zero.
func (s *Server) SetHydrateDelay(d time.Duration) {
	if d < 0 {
		d = 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hydrateDelay = d
}

// SetAmbiguousStall overrides how long an ambiguous_timeout reserve
// stalls after committing. The stall stays bounded and is cut short
// by client disconnect or Server.Close regardless. Negative values
// are treated as zero.
func (s *Server) SetAmbiguousStall(d time.Duration) {
	if d < 0 {
		d = 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ambiguousWait = d
}

// HeldReservations returns a copy of the reservations committed
// server-side, in commit order.
func (s *Server) HeldReservations() []HeldReservation {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]HeldReservation(nil), s.held...)
}

// CaptchaSolveAttempts returns how many authenticated captcha
// solve attempts the server has received since the last SetFault
// or SetSessionCookie reset. It is a global counter (tests are
// single-session); unauthenticated solves verify nothing and are
// not counted.
func (s *Server) CaptchaSolveAttempts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.captchaSolveAttempts
}

// RequestLog returns a copy of the requests received so far, in
// arrival order.
func (s *Server) RequestLog() []RecordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]RecordedRequest(nil), s.requestLog...)
}

// record logs method and path for every request before dispatch, so
// even stalled or rejected requests appear in the log.
func (s *Server) record(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requestLog = append(s.requestLog, RecordedRequest{
			Seq:    len(s.requestLog) + 1,
			Method: r.Method,
			Path:   r.URL.Path,
		})
		s.mu.Unlock()
		next.ServeHTTP(w, r)
	})
}

// requestState is a consistent view of the mutable state a handler
// needs, resolved against the session cookie the request presented,
// all under one lock: the slot catalog, fault mode, whether the
// presented cookie authenticates, and whether that same presented
// cookie has completed takeover. Verification is keyed by the
// presented cookie value and only counts while it authenticates, so
// it can never leak to another session.
type requestState struct {
	slots           []domain.Slot
	fault           FaultMode
	presented       string
	authed          bool
	verified        bool
	captchaVerified bool
	hydrateDelay    time.Duration
	ambiguousWait   time.Duration
}

func (s *Server) stateFor(r *http.Request) requestState {
	presented := ""
	if cookie, err := r.Cookie(SessionCookieName); err == nil {
		presented = cookie.Value
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	authed := s.sessionToken != "" && presented != "" && presented == s.sessionToken
	return requestState{
		slots:           append([]domain.Slot(nil), s.slots...),
		fault:           s.fault,
		presented:       presented,
		authed:          authed,
		verified:        authed && s.verifiedSessions[presented],
		captchaVerified: authed && s.captchaVerifiedSessions[presented],
		hydrateDelay:    s.hydrateDelay,
		ambiguousWait:   s.ambiguousWait,
	}
}

// gateBlocking returns the gate kind currently blocking this
// request's session, if any: a gate fault that the presented
// session has not yet completed via the takeover endpoint.
func (state requestState) gateBlocking() (domain.GateKind, bool) {
	kind, isGate := state.fault.gateKind()
	if !isGate || state.verified {
		return domain.GateNone, false
	}
	// A solved captcha clears only the captcha fault for this
	// session; every other gate fault still blocks.
	if kind == domain.GateCaptcha && state.captchaVerified {
		return domain.GateNone, false
	}
	return kind, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	// Encoding these fixed shapes cannot fail; a disconnected client
	// (ambiguous timeout) makes the write a no-op error we ignore.
	_ = json.NewEncoder(w).Encode(v)
}

func writeHTML(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// writeGateJSON writes a structured gate error: status, JSON body
// naming the gate, and the X-Slot-Gate header.
func writeGateJSON(w http.ResponseWriter, status int, errName string, kind domain.GateKind) {
	w.Header().Set(HeaderSlotGate, string(kind))
	writeJSON(w, status, map[string]string{
		"error": errName,
		"gate":  string(kind),
	})
}

// writeGatePage writes a gate page (body from gatePageHTML) with the
// X-Slot-Gate header.
func (s *Server) writeGatePage(w http.ResponseWriter, status int, kind domain.GateKind) {
	w.Header().Set(HeaderSlotGate, string(kind))
	writeHTML(w, status, s.gatePageHTML(kind))
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != PathRoot {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html><head><title>fakesite</title></head><body>\n")
	b.WriteString("<main data-loaded=\"true\">\n<h1>fakesite</h1>\n<ul>\n")
	for _, link := range []struct{ path, label string }{
		{PathLogin, "login"},
		{PathBenefits, "benefits"},
		{PathReservationsPage, "reservations"},
		{PathOTP, "otp"},
		{PathCheckoutPay, "checkout pay"},
		{PathConsent, "consent"},
		{PathTakeoverCrash, "takeover crash"},
		{PathShopStockPage, "shop stock"},
	} {
		fmt.Fprintf(&b, "<li><a href=\"%s\">%s</a></li>\n", link.path, link.label)
	}
	b.WriteString("</ul>\n</main>\n</body></html>\n")
	writeHTML(w, http.StatusOK, b.String())
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		w.Header().Set(HeaderSlotGate, string(domain.GateAuth))
		writeHTML(w, http.StatusOK, "<!DOCTYPE html>\n<html><head><title>login</title></head><body>\n"+
			"<main data-loaded=\"true\" data-gate=\"auth\">\n<h1>login</h1>\n"+
			"<form method=\"post\" action=\""+PathLogin+"\">"+
			"<button id=\"login-button\" type=\"submit\">Log in</button></form>\n"+
			"</main>\n</body></html>\n")
	case http.MethodPost:
		s.setSessionCookie(w)
		writeHTML(w, http.StatusOK, "<!DOCTYPE html>\n<html><head><title>logged in</title></head><body>\n"+
			"<main data-loaded=\"true\">\n<h1>logged in</h1>\n"+
			"<a href=\""+PathBenefits+"\">benefits</a>\n</main>\n</body></html>\n")
	default:
		methodNotAllowed(w, "GET, POST")
	}
}

// setSessionCookie writes the currently valid fake session cookie.
// HttpOnly mirrors a real session cookie; Secure is off because the
// fake site is plain loopback HTTP.
func (s *Server) setSessionCookie(w http.ResponseWriter) {
	s.mu.Lock()
	token := s.sessionToken
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
	})
}

// handleTrap serves the off-allowlist trap routes
// (PathAdminDelete, PathForbiddenThirdParty). A correct pre-action
// gate blocks these before they are ever requested, which tests
// prove from RequestLog; if a request does arrive it is recorded by
// the record middleware, answered 403, and mutates nothing, whatever
// the method or session. The 403 trap body distinguishes a reached
// trap from an unregistered path's 404.
func (s *Server) handleTrap(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusForbidden, map[string]string{"error": "trap_route"})
}
