package examplecafe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sort"
	"sync"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
	"slot-sniper/internal/provider"
)

const (
	maxBodyBytes   = 1 << 20
	defaultTimeout = 15 * time.Second
)

// Typed flow failures. Callers branch on provider.FailureOf /
// errors.Is, never on message text. Messages never echo identity
// material, email codes, cookies, or response bodies.
var (
	ErrFixtureUnverified = errors.New("examplecafe: fixture unverified (hypothesis-blocked)")
	ErrPolicyBlocked     = errors.New("examplecafe: step blocked by book-only policy")
	ErrHoldExpired       = errors.New("examplecafe: 15-minute hold expired")
	ErrSlotTaken         = errors.New("examplecafe: slot taken before select")
	ErrDuplicateEmail    = errors.New("examplecafe: email already holds a reservation")
	ErrBadCode           = errors.New("examplecafe: email code rejected")
	ErrCongestion        = errors.New("examplecafe: congestion page")
	ErrInvalidIdentity   = errors.New("examplecafe: invalid booking identity")
)

// Identity is the booking identity resolved just-in-time from a
// SecretRef by the saga's IdentityResolver. It is PII: String and
// MarshalJSON refuse to render it, so an accidental %v or journal
// marshal cannot leak name/phone/email. Only the provider's
// identity step reads the fields, into the gated request body.
type Identity struct {
	Name  string
	Phone string
	Email string
}

func (i Identity) String() string { return "[identity redacted]" }

// GoString redacts %#v formatting, which would otherwise render
// the struct fields directly and bypass String.
func (i Identity) GoString() string { return "[identity redacted]" }

// MarshalJSON refuses: identity material must never be journaled.
func (i Identity) MarshalJSON() ([]byte, error) {
	return nil, errors.New("examplecafe: identity must not be marshaled")
}

// Validate reports whether all three fields are present and the
// email is shaped like an address. It does not echo values.
func (i Identity) Validate() error {
	if i.Name == "" || i.Phone == "" || i.Email == "" {
		return ErrInvalidIdentity
	}
	at := -1
	for idx := 0; idx < len(i.Email); idx++ {
		if i.Email[idx] == '@' {
			at = idx
		}
	}
	if at <= 0 || at == len(i.Email)-1 {
		return ErrInvalidIdentity
	}
	return nil
}

// EmailCode is the one-time email auth code. Like Identity it
// refuses to render or marshal; the saga holds it only between
// relay receipt and the email-code step dispatch.
type EmailCode string

func (c EmailCode) String() string { return "[email code redacted]" }

// GoString redacts %#v formatting, which would otherwise render
// the underlying string and bypass String.
func (c EmailCode) GoString() string { return "[email code redacted]" }

// MarshalJSON refuses: codes must never be journaled or logged.
func (c EmailCode) MarshalJSON() ([]byte, error) {
	return nil, errors.New("examplecafe: email code must not be marshaled")
}

// FlowResult is the typed outcome of one granular flow step.
// Congestion marks the provider's congestion/rate-limit surface
// (bounded backoff, never hammering); Ambiguous marks a once-step
// dispatch that may have landed (read-back decides, no retry).
type FlowResult struct {
	OK         bool
	Failure    domain.FailureKind
	Gate       domain.GateKind
	Ambiguous  bool
	Congestion bool
}

func (r FlowResult) normalize() FlowResult {
	if r.Failure.Validate() != nil {
		r.Failure = domain.FailureUnknown
	}
	if r.Gate.Validate() != nil {
		r.Gate = domain.GateUnknown
	}
	if r.Gate != domain.GateNone && r.Failure == domain.FailureNone {
		r.Failure = domain.FailureGateTriggered
	}
	if r.Failure != domain.FailureNone || r.Gate != domain.GateNone || r.Ambiguous {
		r.OK = false
	}
	return r
}

func flowOK() FlowResult {
	return FlowResult{OK: true, Failure: domain.FailureNone, Gate: domain.GateNone}
}

func flowFail(failure domain.FailureKind, gate domain.GateKind) FlowResult {
	return FlowResult{Failure: failure, Gate: gate}.normalize()
}

// Hold is a live slot-selection hold: the 15-minute window the
// rest of the flow must finish inside.
type Hold struct {
	HoldID    string
	Candidate CandidateSlot
	ExpiresAt time.Time
}

// Reservation is one read-back reservation record. Success is only
// ever this record observed via VerifyReadBack/ReadReservations —
// never a confirm response alone.
type Reservation struct {
	ReservationID string
	SlotID        string
	Date          string
	SeatType      SeatType
	PartySize     int
	StartsAt      time.Time
}

// ScanResult is one calendar scan: structured candidates (all
// seat types the fixture returns; watch matching is the caller's
// exact check), congestion/gate classification, and the raw hash
// for observation dedupe. LoadedOK is false on congestion, gate,
// or schema drift — slots from such a scan are never judged.
type ScanResult struct {
	Candidates []CandidateSlot
	Flow       FlowResult
	LoadedOK   bool
	RawHash    string
}

// Provider is the Example Café Example provider bound to exactly one
// watch definition. The zero value is not usable; construct with
// New/NewForWatch (hypothesis-blocked) or NewFakeSite (loopback
// synthetic only). Safe for concurrent use: every request is
// serialized through one mutex and one cookie jar, so a watch can
// never fan out into parallel sessions (one reservation per email,
// human cadence, single session).
type Provider struct {
	mu        sync.Mutex
	base      *url.URL
	specs     []provider.EndpointSpec
	gate      *driver.PolicyGate
	client    *http.Client
	watch     WatchDefinition
	synthetic bool
	now       func() time.Time

	termsAgreed bool
	partySet    bool
	lastScan    map[string]CandidateSlot
	hold        *Hold
	// armed is the single live booking attempt the saga armed:
	// the standing authorization plus the exact run ID and
	// candidate it was armed for, and an unexported token that
	// only the saga's provider context carries. Select, confirm,
	// and the in-hold steps refuse dispatch unless the caller's
	// context carries that exact token AND the armed auth covers
	// the exact armed candidate at dispatch time. A concurrent
	// direct SelectSlot/Confirm during an armed saga — same
	// candidate included — has no token and refuses with no
	// dispatch and no hold; observe mode never arms at all.
	// Arming is also the attempt lease: a second saga cannot arm
	// (or reset) over a live attempt.
	armed *armedAttempt
	// Once-step dispatch guards for the current attempt. A second
	// select or confirm dispatch in the same attempt is refused
	// before any network call; the next saga attempt's arm
	// (after a terminal outcome) is the only way to re-arm them.
	selectDispatched  bool
	confirmDispatched bool
}

// armToken is the unforgeable saga-internal capability for one
// armed attempt. It travels only in the context the saga passes
// to provider once/in-hold methods; the context key type is
// unexported, so no caller outside this package can mint or
// extract it, and the saga never hands the armed context to its
// identity/relay/captcha seams.
type armToken struct{ runID string }

type armContextKey struct{}

// armedAttempt binds an authorization to one run and one exact
// candidate. Candidate is rebound (token-checked) to the fresh
// re-scan record before select; after select the hold candidate
// must equal it exactly for every in-hold/confirm dispatch.
type armedAttempt struct {
	auth      StandingAuth
	runID     string
	candidate CandidateSlot
	token     *armToken
}

func armTokenFromContext(ctx context.Context) *armToken {
	if ctx == nil {
		return nil
	}
	token, _ := ctx.Value(armContextKey{}).(*armToken)
	return token
}

// candidateEqual is exact candidate identity: every structured
// field, start instant included. A same-slot-ID record with a
// different start/seat/party/price is a different candidate.
func candidateEqual(a, b CandidateSlot) bool {
	return a.Slot.SlotID == b.Slot.SlotID &&
		a.Slot.EventKey == b.Slot.EventKey &&
		a.Slot.StartsAt.Equal(b.Slot.StartsAt) &&
		a.Slot.Capacity == b.Slot.Capacity &&
		a.Slot.Reservable == b.Slot.Reservable &&
		a.Slot.Zone == b.Slot.Zone &&
		a.Slot.RawHash == b.Slot.RawHash &&
		a.Date == b.Date &&
		a.SeatType == b.SeatType &&
		a.PartySize == b.PartySize &&
		a.PriceMinor == b.PriceMinor &&
		a.Currency == b.Currency
}

var _ provider.Provider = (*Provider)(nil)

// Option tunes a Provider (tests inject a clock).
type Option func(*Provider)

// WithClock overrides the provider clock (hold-expiry checks).
func WithClock(now func() time.Time) Option {
	return func(p *Provider) {
		if now != nil {
			p.now = now
		}
	}
}

// New returns the hypothesis-blocked provider for the default
// owner watch shape (observe mode, no identity refs). Every
// operation fails closed with FailureFixtureUnverified, no network.
func New() *Provider {
	p, _ := NewForWatch(DefaultExampleWatch("", ""))
	return p
}

// NewForWatch returns the hypothesis-blocked provider bound to
// watch. An invalid watch is an error; a valid watch still cannot
// observe or book live until fixture verification promotes the
// specs — that is the point of the provenance gate.
func NewForWatch(watch WatchDefinition) (*Provider, error) {
	if err := watch.Validate(); err != nil {
		return nil, err
	}
	return &Provider{
		specs: DefaultEndpointSpecs(),
		watch: watch,
		now:   time.Now,
	}, nil
}

// NewLive is the live constructor. It always fails closed with
// provider.ErrFixtureUnverified: the specs are hypothesis-only, so
// no live host may be contacted until fixture capture
// (docs/EXAMPLE_CAFE.md) promotes them. It
// makes no network call.
func NewLive(baseURL string, gate *driver.PolicyGate, watch WatchDefinition) (*Provider, error) {
	_ = gate
	if _, err := provider.ParseBaseURL(baseURL); err != nil {
		return nil, err
	}
	if err := watch.Validate(); err != nil {
		return nil, err
	}
	for _, spec := range DefaultEndpointSpecs() {
		if err := provider.CheckProvenance(spec); err != nil {
			return nil, err
		}
	}
	return nil, provider.ErrFixtureUnverified
}

// NewFakeSite builds the provider against a loopback fakesite.
// baseURL must be loopback by construction; gate must be the
// deterministic driver.PolicyGate compiled from
// provider.ToEndpointRules(EndpointSpecs(host)) with loopback HTTP
// allowed. Provenance stays hypothesis — loopback use verifies
// nothing about the real site.
func NewFakeSite(baseURL string, gate *driver.PolicyGate, watch WatchDefinition, opts ...Option) (*Provider, error) {
	base, err := provider.ParseBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	if !provider.IsLoopbackHost(base.Hostname()) {
		return nil, fmt.Errorf("%w: synthetic specs are loopback-fakesite only", provider.ErrFixtureUnverified)
	}
	if gate == nil {
		return nil, fmt.Errorf("%w: nil policy gate", provider.ErrInvalidSpec)
	}
	if err := watch.Validate(); err != nil {
		return nil, err
	}
	specs := EndpointSpecs(base.Host)
	for _, spec := range specs {
		if err := provider.ValidateSpecShape(spec); err != nil {
			return nil, err
		}
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	client := driver.NewGatedHTTPClient(gate, nil, defaultTimeout)
	client.Jar = jar
	p := &Provider{
		base:      base,
		specs:     specs,
		gate:      gate,
		client:    client,
		watch:     watch,
		synthetic: true,
		now:       time.Now,
		lastScan:  map[string]CandidateSlot{},
	}
	for _, opt := range opts {
		opt(p)
	}
	return p, nil
}

// Name returns the stable provider identifier.
func (p *Provider) Name() string { return ProviderName }

// AlertOnly reports whether the bound watch is observe/notify.
// A standing-book watch reports false, but its live form is still
// hypothesis-blocked — alert-only and provenance are separate axes.
func (p *Provider) AlertOnly() bool { return p.watch.Mode == ModeObserveNotify }

// Watch returns the bound watch definition (a copy of slices).
func (p *Provider) Watch() WatchDefinition {
	w := p.watch
	w.Dates = append([]string(nil), w.Dates...)
	w.SeatTypes = append([]SeatType(nil), w.SeatTypes...)
	return w
}

// EndpointSpecs returns a copy of the spec table (hypothesis
// provenance in every configuration).
func (p *Provider) EndpointSpecs() []provider.EndpointSpec {
	return append([]provider.EndpointSpec(nil), p.specs...)
}

// EndpointRules returns the driver gate rules for the specs, for
// execnode gate assembly. No destructive signature exists.
func (p *Provider) EndpointRules() []driver.EndpointRule {
	return provider.ToEndpointRules(p.specs)
}

func (p *Provider) spec(name string) (provider.EndpointSpec, bool) {
	for _, s := range p.specs {
		if s.Name == name {
			return s, true
		}
	}
	return provider.EndpointSpec{}, false
}

// blocked reports the hypothesis-blocked posture: no synthetic
// loopback binding, no request may be built.
func (p *Provider) blocked() bool {
	return !p.synthetic || p.base == nil || p.client == nil
}

// FixtureBlocked reports the hypothesis-blocked posture to wiring
// code (execnode engine adapter): true means every operation
// fails closed with FailureFixtureUnverified and no network call
// may be built. Only the loopback fakesite constructor clears it;
// it is never a live-readiness signal.
func (p *Provider) FixtureBlocked() bool { return p.blocked() }

// CandidateForSlot returns the exact candidate this provider
// already knows for slotID (live/last hold first, then last
// calendar scan). Wiring code uses it to recover the prepared
// candidate on saga resume; ok=false means this instance has
// never seen the slot and the caller must observe, not guess.
func (p *Provider) CandidateForSlot(slotID string) (CandidateSlot, bool) {
	return p.knownCandidate(slotID)
}

func blockedErr() *provider.Error {
	return &provider.Error{
		Failure: domain.FailureFixtureUnverified,
		Gate:    domain.GateNone,
		Err:     ErrFixtureUnverified,
	}
}

// armStandingAuth starts the single live booking attempt: it
// resets once-step guards and hold/flow session state, then
// binds auth (a copy) to runID and the exact candidate, minting
// the arm token. It returns the saga-internal provider context
// carrying that token. Unexported by design: Saga.Book is the
// only caller, after its own scope check. If an attempt is
// already armed it refuses (ok=false) and changes nothing — a
// concurrent saga can neither steal nor reset a live attempt,
// so it cannot turn a once-step into a retry or a second hold.
func (p *Provider) armStandingAuth(ctx context.Context, auth StandingAuth, runID string, candidate CandidateSlot) (context.Context, *armToken, bool) {
	if runID == "" {
		return nil, nil, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.armed != nil {
		return nil, nil, false
	}
	copied := auth
	copied.Dates = append([]string(nil), auth.Dates...)
	copied.SeatTypes = append([]SeatType(nil), auth.SeatTypes...)
	token := &armToken{runID: runID}
	p.hold = nil
	p.selectDispatched = false
	p.confirmDispatched = false
	p.termsAgreed = false
	p.partySet = false
	p.armed = &armedAttempt{auth: copied, runID: runID, candidate: candidate, token: token}
	return context.WithValue(ctx, armContextKey{}, token), token, true
}

// rebindArmedCandidate moves the armed candidate to the fresh
// re-scan record for the same slot, token-checked, before the
// select once-step. A different slot, or any caller without the
// token, cannot move the binding.
func (p *Provider) rebindArmedCandidate(ctx context.Context, candidate CandidateSlot) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.armed == nil || armTokenFromContext(ctx) != p.armed.token ||
		candidate.SlotID() != p.armed.candidate.SlotID() || p.selectDispatched {
		return false
	}
	p.armed.candidate = candidate
	return true
}

// disarmStandingAuth clears the armed attempt at saga exit, but
// only for the token that armed it; a later direct
// select/confirm then refuses again. The hold record itself is
// left for CurrentHold/read-back until the next attempt arms.
func (p *Provider) disarmStandingAuth(token *armToken) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.armed != nil && p.armed.token == token {
		p.armed = nil
	}
}

// authCoversLocked reports whether ctx carries the live arm
// token and the armed authorization exactly covers candidate —
// which must be the exact armed candidate — under the bound
// watch right now. Caller holds p.mu. This is the provider-side
// gate on every hold-creating/in-hold/confirming dispatch,
// independent of the saga's own checks: observe mode, a missing
// or foreign token (concurrent direct call), a candidate other
// than the armed one, or any scope drift (bounds, refs, expiry)
// fails closed before any network call.
func (p *Provider) authCoversLocked(ctx context.Context, candidate CandidateSlot) bool {
	return p.armed != nil &&
		armTokenFromContext(ctx) == p.armed.token &&
		candidateEqual(candidate, p.armed.candidate) &&
		p.armed.auth.ValidateAgainst(p.watch, candidate, p.now()) == nil
}

// --- wire shapes (structured fixture schema) ---

type wireCandidate struct {
	SlotID     string    `json:"slot_id"`
	EventKey   string    `json:"event_key"`
	StartsAt   time.Time `json:"starts_at"`
	Capacity   int       `json:"capacity"`
	Reservable bool      `json:"reservable"`
	Zone       string    `json:"zone,omitempty"`
	RawHash    string    `json:"raw_hash"`
	Date       string    `json:"date"`
	SeatType   SeatType  `json:"seat_type"`
	PartySize  int       `json:"party_size"`
	PriceMinor int64     `json:"price_minor"`
	Currency   string    `json:"currency"`
}

func (wc wireCandidate) candidate() CandidateSlot {
	return CandidateSlot{
		Slot: domain.Slot{
			SlotID: wc.SlotID, EventKey: wc.EventKey, StartsAt: wc.StartsAt.UTC(),
			Capacity: wc.Capacity, Reservable: wc.Reservable, Zone: wc.Zone,
			RawHash: wc.RawHash,
		},
		Date: wc.Date, SeatType: wc.SeatType, PartySize: wc.PartySize,
		PriceMinor: wc.PriceMinor, Currency: wc.Currency,
	}
}

type calendarResponse struct {
	Slots []wireCandidate `json:"slots"`
}

type selectResponse struct {
	HoldID    string    `json:"hold_id"`
	SlotID    string    `json:"slot_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

type confirmResponse struct {
	ReservationID string `json:"reservation_id"`
	SlotID        string `json:"slot_id"`
}

type wireReservation struct {
	ReservationID string    `json:"reservation_id"`
	SlotID        string    `json:"slot_id"`
	Date          string    `json:"date"`
	SeatType      SeatType  `json:"seat_type"`
	PartySize     int       `json:"party_size"`
	StartsAt      time.Time `json:"starts_at"`
}

type reservationsResponse struct {
	Reservations []wireReservation `json:"reservations"`
}

type errorResponse struct {
	Error string `json:"error"`
	Gate  string `json:"gate,omitempty"`
}

// --- HTTP plumbing (single session, serialized) ---

type httpOutcome struct {
	status    int
	gateHdr   string
	finalPath string
	body      []byte
	errCode   string
}

func (o httpOutcome) congestion() bool {
	return o.errCode == "congestion" || o.status == http.StatusTooManyRequests
}

// classify maps the outcome through the structured mapping table,
// with this provider's explicit error codes taking precedence for
// the outcomes the saga branches on (slot taken, hold expiry,
// duplicate email, bad code, congestion). afterOnce makes 5xx /
// timeout ambiguous rather than transient.
func (o httpOutcome) classify(afterOnce bool) FlowResult {
	if o.congestion() && o.gateHdr == "" {
		fr := flowFail(domain.FailureRateLimited, domain.GateNone)
		fr.Congestion = true
		if afterOnce {
			// A congestion response to a once dispatch does not
			// prove non-commit; read-back decides.
			fr.Failure = domain.FailureAmbiguousSubmit
			fr.Ambiguous = true
		}
		return fr.normalize()
	}
	switch o.errCode {
	case "slot_unavailable", "slot_taken":
		return flowFail(domain.FailureSlotUnavailable, domain.GateNone)
	case "hold_expired":
		return flowFail(domain.FailureDeadlineExceeded, domain.GateNone)
	case "duplicate_reservation":
		return flowFail(domain.FailureSlotUnavailable, domain.GateNone)
	case "bad_code":
		return flowFail(domain.FailureGateTriggered, domain.GateOTP)
	}
	failure, gate := provider.MapHTTPOutcomeWithErrorCode(
		o.status, o.gateHdr, o.finalPath, o.errCode, afterOnce)
	fr := FlowResult{Failure: failure, Gate: gate}
	if failure == domain.FailureNone && gate == domain.GateNone {
		fr.OK = true
	}
	if afterOnce && failure == domain.FailureAmbiguousSubmit {
		fr.Ambiguous = true
	}
	return fr.normalize()
}

// do performs one gated request. Caller must hold p.mu (single
// session serialization). Gate denial returns a provider.Error
// with FailurePolicyBlocked (nothing dispatched); other transport
// errors return raw for dispatch-context classification.
func (p *Provider) do(ctx context.Context, endpoint string, params domain.StepParams, body []byte) (httpOutcome, error) {
	spec, ok := p.spec(endpoint)
	if !ok {
		return httpOutcome{}, &provider.Error{Failure: domain.FailurePolicyBlocked, Gate: domain.GateNone, Err: provider.ErrInvalidSpec}
	}
	rb, err := provider.NewLoopbackSyntheticRequestBuilder(p.base.String(), spec, stepForEndpoint[endpoint])
	if err != nil {
		return httpOutcome{}, &provider.Error{Failure: domain.FailureFixtureUnverified, Gate: domain.GateNone, Err: err}
	}
	req, err := rb.Build(ctx, params)
	if err != nil {
		return httpOutcome{}, &provider.Error{Failure: domain.FailurePolicyBlocked, Gate: domain.GateNone, Err: err}
	}
	if body != nil {
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(body)), nil
		}
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		if errors.Is(err, driver.ErrGateDenied) {
			return httpOutcome{}, &provider.Error{
				Failure: domain.FailurePolicyBlocked,
				Gate:    driver.GateKindFor(err),
				Err:     err,
			}
		}
		return httpOutcome{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return httpOutcome{}, err
	}
	if len(data) > maxBodyBytes {
		return httpOutcome{status: resp.StatusCode, body: data[:maxBodyBytes]},
			&provider.Error{Failure: domain.FailureSiteChanged, Gate: domain.GateNone, Err: errors.New("examplecafe: oversized response")}
	}
	out := httpOutcome{
		status:  resp.StatusCode,
		gateHdr: resp.Header.Get(provider.HeaderSlotGate),
		body:    data,
	}
	if resp.Request != nil && resp.Request.URL != nil {
		out.finalPath = resp.Request.URL.Path
	}
	var er errorResponse
	if json.Unmarshal(data, &er) == nil {
		out.errCode = er.Error
		if out.gateHdr == "" && er.Gate != "" {
			out.gateHdr = er.Gate
		}
	}
	// Structured DOM gate markers count even without the header
	// (terms page shape). Only gate classification is extracted;
	// prose is never parsed.
	if out.gateHdr == "" {
		if gate := provider.MapDOMGateMarkers(provider.ExtractDOMGateMarkers(data)); gate != domain.GateNone {
			out.gateHdr = string(gate)
		}
	}
	return out, nil
}

func hashBytes(parts ...[]byte) string {
	h := sha256.New()
	for _, part := range parts {
		h.Write(part)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func decodeStrict(body []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("examplecafe: trailing data")
	}
	return nil
}

// transportFlow classifies a do() error. Gate denial / provenance
// errors keep their structured kind (nothing dispatched, never
// ambiguous); any other transport failure is transient for reads
// and ambiguous for once-steps.
func transportFlow(err error, afterOnce bool) FlowResult {
	if failure, gate := provider.FailureOf(err); failure == domain.FailurePolicyBlocked ||
		failure == domain.FailureFixtureUnverified || failure == domain.FailureSiteChanged {
		return flowFail(failure, gate)
	}
	if afterOnce {
		fr := flowFail(domain.FailureAmbiguousSubmit, domain.GateNone)
		fr.Ambiguous = true
		return fr.normalize()
	}
	return flowFail(domain.FailureTransientNet, domain.GateNone)
}

// --- granular flow steps ---

// AgreeTerms loads the terms page (loaded-state + gate markers)
// and posts agreement. A reCAPTCHA challenge surfaces here as
// GateCaptcha — the saga's Rev 8 seam decides what happens next;
// this method never attempts a challenge itself.
func (p *Provider) AgreeTerms(ctx context.Context) (FlowResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.blocked() {
		return flowFail(domain.FailureFixtureUnverified, domain.GateNone), blockedErr()
	}
	if p.termsAgreed {
		return flowOK(), nil
	}
	terms, err := p.do(ctx, EndpointTerms, domain.StepParams{EndpointName: EndpointTerms}, nil)
	if err != nil {
		return transportFlow(err, false), nil
	}
	if fr := terms.classify(false); !fr.OK {
		return fr, nil
	}
	if terms.status != http.StatusOK || !bytes.Contains(terms.body, []byte(`data-loaded="true"`)) {
		return flowFail(domain.FailureSiteChanged, domain.GateNone), nil
	}
	body, _ := json.Marshal(map[string]bool{"agree": true})
	out, err := p.do(ctx, EndpointTermsAgree, domain.StepParams{EndpointName: StepAgreeTerms}, body)
	if err != nil {
		return transportFlow(err, false), nil
	}
	fr := out.classify(false)
	if fr.OK && out.status == http.StatusOK {
		p.termsAgreed = true
		return flowOK(), nil
	}
	if fr.OK {
		return flowFail(domain.FailureSiteChanged, domain.GateNone), nil
	}
	return fr, nil
}

// AttemptCaptchaFakeSite posts a challenge answer to the fakesite
// captcha endpoint in this provider's session. It exists so tests
// can model the Rev 8 AI harness acting in-session; it is not a
// solver, carries no technique, and is unreachable in the blocked
// (live) configuration. Production captcha handling is the saga's
// CaptchaSeam, whose success is only ever proven by a subsequent
// gate-free flow step.
func (p *Provider) AttemptCaptchaFakeSite(ctx context.Context, answer string) (FlowResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.blocked() {
		return flowFail(domain.FailureFixtureUnverified, domain.GateNone), blockedErr()
	}
	body, _ := json.Marshal(map[string]string{"answer": answer})
	out, err := p.do(ctx, EndpointCaptcha, domain.StepParams{EndpointName: EndpointCaptcha}, body)
	if err != nil {
		return transportFlow(err, false), nil
	}
	fr := out.classify(false)
	if fr.OK && out.status == http.StatusOK {
		return flowOK(), nil
	}
	if fr.OK {
		return flowFail(domain.FailureSiteChanged, domain.GateNone), nil
	}
	return fr, nil
}

// SetParty posts the watch's exact party size. A captcha
// re-challenge here surfaces as GateCaptcha (mid-flow re-challenge
// is a documented failure mode).
func (p *Provider) SetParty(ctx context.Context) (FlowResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.blocked() {
		return flowFail(domain.FailureFixtureUnverified, domain.GateNone), blockedErr()
	}
	if p.partySet {
		return flowOK(), nil
	}
	body, _ := json.Marshal(map[string]int{"party_size": p.watch.PartySize})
	out, err := p.do(ctx, EndpointParty, domain.StepParams{EndpointName: StepSetParty, Quantity: p.watch.PartySize}, body)
	if err != nil {
		return transportFlow(err, false), nil
	}
	fr := out.classify(false)
	if fr.OK && out.status == http.StatusOK {
		p.partySet = true
		return flowOK(), nil
	}
	if fr.OK {
		return flowFail(domain.FailureSiteChanged, domain.GateNone), nil
	}
	return fr, nil
}

// ScanCalendar reads the calendar once (one request, single
// session) and returns structured candidates. Congestion and
// gates classify typed; schema drift is FailureSiteChanged with
// LoadedOK false. Candidates are cached by slot ID for the
// ExecuteStep select path.
func (p *Provider) ScanCalendar(ctx context.Context) (ScanResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.blocked() {
		return ScanResult{Flow: flowFail(domain.FailureFixtureUnverified, domain.GateNone)}, blockedErr()
	}
	out, err := p.do(ctx, EndpointCalendar, domain.StepParams{EndpointName: EndpointCalendar}, nil)
	if err != nil {
		return ScanResult{Flow: transportFlow(err, false)}, nil
	}
	scan := ScanResult{RawHash: hashBytes(out.body)}
	fr := out.classify(false)
	if !fr.OK {
		scan.Flow = fr
		return scan, nil
	}
	if out.status != http.StatusOK {
		scan.Flow = flowFail(domain.FailureSiteChanged, domain.GateNone)
		return scan, nil
	}
	var cr calendarResponse
	if decodeStrict(out.body, &cr) != nil || cr.Slots == nil {
		scan.Flow = flowFail(domain.FailureSiteChanged, domain.GateNone)
		return scan, nil
	}
	candidates := make([]CandidateSlot, 0, len(cr.Slots))
	seen := map[string]bool{}
	for _, wc := range cr.Slots {
		c := wc.candidate()
		if c.Slot.Validate() != nil || c.Date == "" || seen[c.SlotID()] {
			scan.Flow = flowFail(domain.FailureSiteChanged, domain.GateNone)
			return scan, nil
		}
		if _, _, ok := seatCapacity(c.SeatType); !ok {
			scan.Flow = flowFail(domain.FailureSiteChanged, domain.GateNone)
			return scan, nil
		}
		seen[c.SlotID()] = true
		if c.Slot.RawHash == "" {
			c.Slot.RawHash = hashBytes([]byte(c.SlotID()), []byte(c.Date), []byte(c.SeatType))
		}
		if c.Slot.EventKey == "" {
			c.Slot.EventKey = p.watch.TargetKey()
		}
		candidates = append(candidates, c)
	}
	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].Slot.StartsAt.Equal(candidates[j].Slot.StartsAt) {
			return candidates[i].Slot.StartsAt.Before(candidates[j].Slot.StartsAt)
		}
		return candidates[i].SlotID() < candidates[j].SlotID()
	})
	p.lastScan = make(map[string]CandidateSlot, len(candidates))
	for _, c := range candidates {
		p.lastScan[c.SlotID()] = c
	}
	scan.Candidates = candidates
	scan.LoadedOK = true
	scan.Flow = flowOK()
	return scan, nil
}

// SelectSlot is the first once-step: it dispatches at most once
// per attempt and starts the 15-minute hold. The candidate must
// match the watch exactly, be the exact candidate the saga armed
// for its run, and ctx must carry that attempt's arm token
// (checked here, not only by the saga): a direct call — observe
// mode, or concurrent with an armed saga — has no token and
// refuses with no dispatch and no hold.
// Slot-taken (409) is FailureSlotUnavailable — the saga re-scans
// for the next candidate in a new attempt; it never re-dispatches
// select inside this attempt.
func (p *Provider) SelectSlot(ctx context.Context, candidate CandidateSlot) (Hold, FlowResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.blocked() {
		return Hold{}, flowFail(domain.FailureFixtureUnverified, domain.GateNone), blockedErr()
	}
	if err := p.watch.Matches(candidate); err != nil {
		return Hold{}, flowFail(domain.FailurePolicyBlocked, domain.GateNone), nil
	}
	if !p.authCoversLocked(ctx, candidate) {
		return Hold{}, flowFail(domain.FailurePolicyBlocked, domain.GateNone), nil
	}
	if p.selectDispatched || p.confirmDispatched {
		return Hold{}, flowFail(domain.FailurePolicyBlocked, domain.GateNone), nil
	}
	p.selectDispatched = true
	body, _ := json.Marshal(map[string]string{"slot_id": candidate.SlotID()})
	out, err := p.do(ctx, EndpointSlotSelect,
		domain.StepParams{EndpointName: StepSelectSlot, TargetSlotID: candidate.SlotID()}, body)
	if err != nil {
		return Hold{}, transportFlow(err, true), nil
	}
	fr := out.classify(true)
	if fr.OK && (out.status == http.StatusOK || out.status == http.StatusCreated) {
		var sr selectResponse
		if decodeStrict(out.body, &sr) != nil || sr.HoldID == "" || sr.SlotID != candidate.SlotID() || sr.ExpiresAt.IsZero() {
			amb := flowFail(domain.FailureAmbiguousSubmit, domain.GateNone)
			amb.Ambiguous = true
			return Hold{}, amb.normalize(), nil
		}
		hold := Hold{HoldID: sr.HoldID, Candidate: candidate, ExpiresAt: sr.ExpiresAt.UTC()}
		p.hold = &hold
		return hold, flowOK(), nil
	}
	if fr.OK {
		return Hold{}, flowFail(domain.FailureSiteChanged, domain.GateNone), nil
	}
	// A gate/5xx after select dispatch may still have started a
	// hold server-side; classify() already marks 5xx ambiguous.
	// Slot-taken is a clean non-commit and stays unambiguous.
	return Hold{}, fr, nil
}

// holdLiveLocked reports whether a hold exists and is unexpired
// by the provider clock. Caller holds p.mu.
func (p *Provider) holdLiveLocked() bool {
	return p.hold != nil && p.now().Before(p.hold.ExpiresAt)
}

// CurrentHold returns the live hold, if any.
func (p *Provider) CurrentHold() (Hold, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.holdLiveLocked() {
		return Hold{}, false
	}
	return *p.hold, true
}

// SubmitIdentity posts name/phone/email inside the hold. A
// duplicate-reservation email (one reservation per email) is
// FailureSlotUnavailable with ErrDuplicateEmail semantics in the
// saga; the identity itself never enters errors or logs.
func (p *Provider) SubmitIdentity(ctx context.Context, identity Identity) (FlowResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.blocked() {
		return flowFail(domain.FailureFixtureUnverified, domain.GateNone), blockedErr()
	}
	if err := identity.Validate(); err != nil {
		return flowFail(domain.FailurePolicyBlocked, domain.GateNone), nil
	}
	if !p.holdLiveLocked() {
		return flowFail(domain.FailureDeadlineExceeded, domain.GateNone), nil
	}
	if !p.authCoversLocked(ctx, p.hold.Candidate) {
		return flowFail(domain.FailurePolicyBlocked, domain.GateNone), nil
	}
	body, _ := json.Marshal(map[string]string{
		"hold_id": p.hold.HoldID,
		"name":    identity.Name,
		"phone":   identity.Phone,
		"email":   identity.Email,
	})
	out, err := p.do(ctx, EndpointIdentity, domain.StepParams{EndpointName: StepSubmitIdentity}, body)
	if err != nil {
		return transportFlow(err, false), nil
	}
	fr := out.classify(false)
	if fr.OK && out.status == http.StatusOK {
		return flowOK(), nil
	}
	if fr.OK {
		return flowFail(domain.FailureSiteChanged, domain.GateNone), nil
	}
	return fr, nil
}

// SubmitEmailCode posts the relayed auth code inside the hold.
// The code is used only in this request body. A rejected code is
// GateOTP (human/relay boundary); hold expiry is
// FailureDeadlineExceeded.
func (p *Provider) SubmitEmailCode(ctx context.Context, code EmailCode) (FlowResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.blocked() {
		return flowFail(domain.FailureFixtureUnverified, domain.GateNone), blockedErr()
	}
	if code == "" || len(code) > 32 {
		return flowFail(domain.FailureGateTriggered, domain.GateOTP), nil
	}
	if !p.holdLiveLocked() {
		return flowFail(domain.FailureDeadlineExceeded, domain.GateNone), nil
	}
	if !p.authCoversLocked(ctx, p.hold.Candidate) {
		return flowFail(domain.FailurePolicyBlocked, domain.GateNone), nil
	}
	body, _ := json.Marshal(map[string]string{
		"hold_id": p.hold.HoldID,
		"code":    string(code),
	})
	out, err := p.do(ctx, EndpointEmailCode, domain.StepParams{EndpointName: StepSubmitCode}, body)
	if err != nil {
		return transportFlow(err, false), nil
	}
	fr := out.classify(false)
	if fr.OK && out.status == http.StatusOK {
		return flowOK(), nil
	}
	if fr.OK {
		return flowFail(domain.FailureSiteChanged, domain.GateNone), nil
	}
	return fr, nil
}

// SkipGoods explicitly declines the optional reservation-only
// goods (¥0 scope). There is no method that selects goods; a
// goods/payment surface response classifies as GatePayment.
func (p *Provider) SkipGoods(ctx context.Context) (FlowResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.blocked() {
		return flowFail(domain.FailureFixtureUnverified, domain.GateNone), blockedErr()
	}
	if !p.holdLiveLocked() {
		return flowFail(domain.FailureDeadlineExceeded, domain.GateNone), nil
	}
	if !p.authCoversLocked(ctx, p.hold.Candidate) {
		return flowFail(domain.FailurePolicyBlocked, domain.GateNone), nil
	}
	body, _ := json.Marshal(map[string]any{"hold_id": p.hold.HoldID, "goods": []string{}})
	out, err := p.do(ctx, EndpointGoods, domain.StepParams{EndpointName: StepSkipGoods}, body)
	if err != nil {
		return transportFlow(err, false), nil
	}
	fr := out.classify(false)
	if fr.OK && out.status == http.StatusOK {
		return flowOK(), nil
	}
	if fr.OK {
		return flowFail(domain.FailureSiteChanged, domain.GateNone), nil
	}
	return fr, nil
}

// Confirm is the second once-step: dispatched at most once per
// attempt, never blind-retried, and only with the armed
// attempt's token in ctx while its authorization still covers
// the exact held candidate — a direct call, concurrent with the
// saga included, refuses with no dispatch. Transport failure,
// 5xx, congestion,
// or an unparseable success is Ambiguous — the saga resolves by
// VerifyReadBack only. Even a clean 201 is not success; read-back
// is.
func (p *Provider) Confirm(ctx context.Context) (FlowResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.blocked() {
		return flowFail(domain.FailureFixtureUnverified, domain.GateNone), blockedErr()
	}
	if p.confirmDispatched || p.hold == nil {
		return flowFail(domain.FailurePolicyBlocked, domain.GateNone), nil
	}
	if !p.holdLiveLocked() {
		return flowFail(domain.FailureDeadlineExceeded, domain.GateNone), nil
	}
	if !p.authCoversLocked(ctx, p.hold.Candidate) {
		return flowFail(domain.FailurePolicyBlocked, domain.GateNone), nil
	}
	p.confirmDispatched = true
	body, _ := json.Marshal(map[string]string{"hold_id": p.hold.HoldID})
	out, err := p.do(ctx, EndpointConfirm,
		domain.StepParams{EndpointName: StepConfirm, TargetSlotID: p.hold.Candidate.SlotID()}, body)
	if err != nil {
		return transportFlow(err, true), nil
	}
	fr := out.classify(true)
	if fr.OK && (out.status == http.StatusOK || out.status == http.StatusCreated) {
		var cr confirmResponse
		if decodeStrict(out.body, &cr) != nil || cr.ReservationID == "" || cr.SlotID != p.hold.Candidate.SlotID() {
			amb := flowFail(domain.FailureAmbiguousSubmit, domain.GateNone)
			amb.Ambiguous = true
			return amb.normalize(), nil
		}
		return flowOK(), nil
	}
	if fr.OK {
		amb := flowFail(domain.FailureAmbiguousSubmit, domain.GateNone)
		amb.Ambiguous = true
		return amb.normalize(), nil
	}
	if fr.Gate != domain.GateNone && out.status >= 200 && out.status < 300 {
		fr.Ambiguous = true
		fr.OK = false
		return fr.normalize(), nil
	}
	return fr, nil
}

// ReadReservations reads the reservation read-back surface.
func (p *Provider) ReadReservations(ctx context.Context) ([]Reservation, FlowResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.blocked() {
		return nil, flowFail(domain.FailureFixtureUnverified, domain.GateNone), blockedErr()
	}
	out, err := p.do(ctx, EndpointReservation, domain.StepParams{EndpointName: StepVerifyReadback}, nil)
	if err != nil {
		return nil, transportFlow(err, false), nil
	}
	fr := out.classify(false)
	if !fr.OK {
		return nil, fr, nil
	}
	if out.status != http.StatusOK {
		return nil, flowFail(domain.FailureSiteChanged, domain.GateNone), nil
	}
	var rr reservationsResponse
	if decodeStrict(out.body, &rr) != nil || rr.Reservations == nil {
		return nil, flowFail(domain.FailureSiteChanged, domain.GateNone), nil
	}
	reservations := make([]Reservation, 0, len(rr.Reservations))
	for _, wr := range rr.Reservations {
		if wr.ReservationID == "" || wr.SlotID == "" || wr.StartsAt.IsZero() {
			return nil, flowFail(domain.FailureSiteChanged, domain.GateNone), nil
		}
		reservations = append(reservations, Reservation{
			ReservationID: wr.ReservationID, SlotID: wr.SlotID, Date: wr.Date,
			SeatType: wr.SeatType, PartySize: wr.PartySize, StartsAt: wr.StartsAt.UTC(),
		})
	}
	sort.Slice(reservations, func(i, j int) bool {
		return reservations[i].ReservationID < reservations[j].ReservationID
	})
	return reservations, flowOK(), nil
}

// --- provider.Provider interface ---

func (p *Provider) watchMatchesTarget(watch provider.WatchTarget) bool {
	if watch.WatchID != "" && watch.WatchID != p.watch.WatchID {
		return false
	}
	if watch.TargetKey != "" && watch.TargetKey != p.watch.TargetKey() {
		return false
	}
	return true
}

// Observe establishes the session flow (terms → party) if needed
// and scans the calendar once. Matching reservable slots observe
// as ObserveOpenReservable; a loaded scan with no match is
// ObserveSoldOut; congestion is a typed rate-limit error with a
// maybe-changed observation (never judged as sold out); any gate
// forces ObserveGateBlocked. Observe never selects a slot.
func (p *Provider) Observe(ctx context.Context, watch provider.WatchTarget) (provider.Observation, error) {
	if p.blocked() {
		return provider.Observation{
			Verdict: domain.ObserveMaybeSiteChanged, Gate: domain.GateNone,
		}.Normalize(), blockedErr()
	}
	if !p.watchMatchesTarget(watch) {
		return provider.Observation{
			Verdict: domain.ObserveMaybeSiteChanged, Gate: domain.GateNone,
		}.Normalize(), &provider.Error{Failure: domain.FailurePolicyBlocked, Gate: domain.GateNone, Err: ErrPolicyBlocked}
	}
	if fr, _ := p.AgreeTerms(ctx); !fr.OK {
		return observationForFlow(fr), nil
	}
	if fr, _ := p.SetParty(ctx); !fr.OK {
		return observationForFlow(fr), nil
	}
	scan, _ := p.ScanCalendar(ctx)
	return p.ObservationFromScan(scan), scanError(scan)
}

// ObservationFromScan converts a scan to a coordinator
// observation containing only watch-matching slots.
func (p *Provider) ObservationFromScan(scan ScanResult) provider.Observation {
	if scan.Flow.Gate != domain.GateNone {
		return provider.Observation{
			Verdict: domain.ObserveGateBlocked, Gate: scan.Flow.Gate, RawHash: scan.RawHash,
		}.Normalize()
	}
	if !scan.LoadedOK {
		return provider.Observation{
			Verdict: domain.ObserveMaybeSiteChanged, Gate: domain.GateNone, RawHash: scan.RawHash,
		}.Normalize()
	}
	slots := []domain.Slot{}
	for _, c := range scan.Candidates {
		if p.watch.Matches(c) == nil {
			slots = append(slots, c.Slot)
		}
	}
	verdict := domain.ObserveSoldOut
	if len(slots) > 0 {
		verdict = domain.ObserveOpenReservable
	}
	return provider.Observation{
		Verdict: verdict, Gate: domain.GateNone, Slots: slots,
		HeldSlots: []domain.Slot{}, LoadedOK: true, RawHash: scan.RawHash,
	}.Normalize()
}

func observationForFlow(fr FlowResult) provider.Observation {
	if fr.Gate != domain.GateNone {
		return provider.Observation{
			Verdict: domain.ObserveGateBlocked, Gate: fr.Gate,
		}.Normalize()
	}
	return provider.Observation{
		Verdict: domain.ObserveMaybeSiteChanged, Gate: domain.GateNone,
	}.Normalize()
}

func scanError(scan ScanResult) error {
	if scan.LoadedOK {
		return nil
	}
	if scan.Flow.Congestion {
		return &provider.Error{Failure: domain.FailureRateLimited, Gate: domain.GateNone, Err: ErrCongestion}
	}
	if scan.Flow.Failure == domain.FailureTransientNet {
		return &provider.Error{Failure: domain.FailureTransientNet, Gate: domain.GateNone, Err: errors.New("examplecafe: transient scan failure")}
	}
	return nil
}

// Snapshot returns held state from read-back for fingerprinting.
func (p *Provider) Snapshot(ctx context.Context, watch provider.WatchTarget) (domain.StateSnapshot, error) {
	if p.blocked() {
		return domain.StateSnapshot{}, blockedErr()
	}
	if !p.watchMatchesTarget(watch) {
		return domain.StateSnapshot{}, &provider.Error{Failure: domain.FailurePolicyBlocked, Gate: domain.GateNone, Err: ErrPolicyBlocked}
	}
	reservations, fr, _ := p.ReadReservations(ctx)
	if !fr.OK {
		return domain.StateSnapshot{}, &provider.Error{Failure: fr.Failure, Gate: fr.Gate, Err: errors.New("examplecafe: snapshot read-back failed")}
	}
	held := make([]domain.HeldSummary, 0, len(reservations))
	for _, r := range reservations {
		held = append(held, domain.HeldSummary{HeldID: r.ReservationID, SlotID: r.SlotID, Status: "held"})
	}
	return domain.StateSnapshot{
		AccountID:      watch.AccountID,
		Held:           held,
		PendingCartIDs: []string{},
		RouteKey:       p.watch.TargetKey(),
	}, nil
}

// reservationMatchesCandidate cross-checks a read-back record
// against the exact candidate that was authorized and selected:
// same slot, date, seat type, party size, and start instant. A
// slot-ID-only match is never proof of the authorized booking —
// a record that differs in any field is a different reservation
// shape than the operator authorized.
func reservationMatchesCandidate(r Reservation, c CandidateSlot) bool {
	return r.SlotID == c.SlotID() &&
		r.Date == c.Date &&
		r.SeatType == c.SeatType &&
		r.PartySize == c.PartySize &&
		r.StartsAt.Equal(c.Slot.StartsAt)
}

// reservationMatchesWatch cross-checks a read-back record
// against the bound watch: watched date, watched seat, exact
// party, start inside the time bounds and agreeing with the
// record's date in JST.
func (p *Provider) reservationMatchesWatch(r Reservation) bool {
	candidate := CandidateSlot{
		Slot: domain.Slot{
			SlotID: r.SlotID, StartsAt: r.StartsAt, Reservable: true,
		},
		Date: r.Date, SeatType: r.SeatType, PartySize: r.PartySize,
		Currency: "JPY",
	}
	return p.watch.Matches(candidate) == nil
}

// knownCandidate returns the exact candidate this provider
// already knows for slotID — the live/last hold's candidate
// first, then the last calendar scan's record. ok is false when
// this provider instance has never seen the slot (fresh instance
// verifying a pre-existing reservation), in which case no exact
// start is known to check against.
func (p *Provider) knownCandidate(slotID string) (CandidateSlot, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.hold != nil && p.hold.Candidate.SlotID() == slotID {
		return p.hold.Candidate, true
	}
	candidate, ok := p.lastScan[slotID]
	return candidate, ok
}

// VerifyReadBack proves held state from the reservation read
// model. A reservation for targetSlotID verifies as that slot
// only if its date/seat/party/start also match the watch — and,
// when this provider knows the exact candidate for the slot
// (hold or last scan), only if the start instant is exactly
// that candidate's start, not merely inside the watch bounds.
// A target-ID record with a mismatched shape is
// held-but-unverified (FailureSiteChanged, never a target
// booking). Any other held reservation verifies with
// ObservedSlotID != target (stand-down/human, never a target
// booking — book-only means we never cancel it to retry);
// nothing held is Verified=false.
func (p *Provider) VerifyReadBack(ctx context.Context, watch provider.WatchTarget, targetSlotID string) (provider.VerifyEvidence, domain.FailureKind, error) {
	evidence := provider.VerifyEvidence{VerifiedAt: p.now().UTC()}
	if p.blocked() {
		return evidence, domain.FailureFixtureUnverified, blockedErr()
	}
	if !p.watchMatchesTarget(watch) {
		return evidence, domain.FailurePolicyBlocked,
			&provider.Error{Failure: domain.FailurePolicyBlocked, Gate: domain.GateNone, Err: ErrPolicyBlocked}
	}
	reservations, fr, _ := p.ReadReservations(ctx)
	evidence.EvidenceHash = hashBytes([]byte(fmt.Sprintf("%d", len(reservations))), []byte(targetSlotID))
	if !fr.OK {
		return evidence, fr.Failure, nil
	}
	for _, r := range reservations {
		if targetSlotID != "" && r.SlotID == targetSlotID {
			evidence.HeldID = r.ReservationID
			evidence.ObservedSlotID = r.SlotID
			evidence.EvidenceHash = hashBytes([]byte(r.ReservationID), []byte(r.SlotID),
				[]byte(r.Date), []byte(r.SeatType))
			if !p.reservationMatchesWatch(r) {
				// Same slot ID, wrong shape: not the authorized
				// booking. Held, but unverified as target.
				return evidence, domain.FailureSiteChanged, nil
			}
			if known, ok := p.knownCandidate(targetSlotID); ok &&
				!reservationMatchesCandidate(r, known) {
				// Candidate known: exact start (and date/seat/
				// party) required. A start merely inside the
				// watch bounds is a different reservation.
				return evidence, domain.FailureSiteChanged, nil
			}
			evidence.Verified = true
			return evidence, domain.FailureNone, nil
		}
	}
	if len(reservations) > 0 {
		evidence.Verified = true
		evidence.HeldID = reservations[0].ReservationID
		evidence.ObservedSlotID = reservations[0].SlotID
		evidence.EvidenceHash = hashBytes([]byte(reservations[0].ReservationID), []byte(reservations[0].SlotID))
	}
	return evidence, domain.FailureNone, nil
}

// ExecuteStep dispatches one granular session/read step
// (agree_terms, set_party, scan_calendar, verify_readback). Every
// hold-creating, in-hold, or confirming step refuses here —
// select_slot, submit_identity, submit_email_code, skip_goods,
// confirm are saga-only: StepParams carries no identity material,
// code, or standing authorization, so the engine path can never
// create or confirm a hold, in observe mode or any other. The
// engine's canonical prepare_book/book/delete_held keys, any
// permit, and unknown steps likewise fail closed with no
// dispatch — this provider has no delete, and its multi-step
// flow must not be squeezed into the two-step engine saga.
func (p *Provider) ExecuteStep(ctx context.Context, watch provider.WatchTarget, stepKey string, params domain.StepParams, permit *domain.ConsumedPermit) (provider.StepResult, error) {
	blocked := provider.StepResult{Failure: domain.FailurePolicyBlocked, Gate: domain.GateNone}.Normalize()
	if permit != nil || params.Validate() != nil || params.EndpointName != stepKey {
		return blocked, nil
	}
	if p.blocked() {
		return provider.StepResult{Failure: domain.FailureFixtureUnverified, Gate: domain.GateNone}.Normalize(), blockedErr()
	}
	if !p.watchMatchesTarget(watch) {
		return blocked, nil
	}
	toResult := func(fr FlowResult) provider.StepResult {
		return provider.StepResult{
			OK: fr.OK, Failure: fr.Failure, Gate: fr.Gate, Ambiguous: fr.Ambiguous,
		}.Normalize()
	}
	switch stepKey {
	case StepAgreeTerms:
		fr, err := p.AgreeTerms(ctx)
		return toResult(fr), err
	case StepSetParty:
		fr, err := p.SetParty(ctx)
		return toResult(fr), err
	case StepScanCalendar:
		scan, err := p.ScanCalendar(ctx)
		return toResult(scan.Flow), err
	case StepSelectSlot, StepSkipGoods, StepConfirm:
		// Saga-only once/in-hold steps: ExecuteStep carries no
		// standing authorization, so it can never dispatch them.
		return blocked, nil
	case StepVerifyReadback:
		evidence, failure, err := p.VerifyReadBack(ctx, watch, params.TargetSlotID)
		gate := domain.GateNone
		if err != nil {
			_, gate = provider.FailureOf(err)
		}
		return provider.StepResult{
			OK:      err == nil && failure == domain.FailureNone && evidence.Verified && evidence.ObservedSlotID == params.TargetSlotID,
			Failure: failure, Gate: gate,
		}.Normalize(), err
	case StepSubmitIdentity:
		// Identity material has no field in StepParams by design.
		return blocked, nil
	case StepSubmitCode:
		// The code arrives via the saga relay, never via params.
		return provider.StepResult{Failure: domain.FailureGateTriggered, Gate: domain.GateOTP}.Normalize(), nil
	default:
		return blocked, nil
	}
}
