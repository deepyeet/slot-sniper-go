package weversejp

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
	"net/url"
	"sort"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
	"slot-sniper/internal/provider"
)

const (
	maxBodyBytes    = 1 << 20
	defaultTimeout  = 10 * time.Second
	postStepTimeout = 5 * time.Second
)

// Provider is the Weverse JP benefits provider. The only
// constructible form today is NewFakeSite (loopback); see the
// package doc for the provenance rules.
type Provider struct {
	base   *url.URL
	specs  []provider.EndpointSpec
	gate   *driver.PolicyGate
	client *http.Client
	cookie *http.Cookie // fake session cookie, loopback only
	now    func() time.Time
}

var _ provider.Provider = (*Provider)(nil)

// New is the live constructor. It always fails closed with
// provider.ErrFixtureUnverified: the endpoint specs are synthetic
// (ProvenanceHypothesis), not fixture-verified, so no live host
// may be contacted until an owner capture promotes them. It makes
// no network call.
func New(baseURL string, gate *driver.PolicyGate, session *http.Cookie) (*Provider, error) {
	_ = gate
	_ = session
	if _, err := provider.ParseBaseURL(baseURL); err != nil {
		return nil, err
	}
	for _, spec := range DefaultEndpointSpecs() {
		if err := provider.CheckProvenance(spec); err != nil {
			return nil, err
		}
	}
	// Unreachable while specs stay synthetic; kept fail-closed if
	// provenance is ever promoted without a live constructor
	// review.
	return nil, provider.ErrFixtureUnverified
}

// NewFakeSite builds the provider against a loopback fakesite.
// baseURL must be loopback by construction (127.0.0.1/localhost);
// a non-loopback URL is rejected, so synthetic specs cannot be
// pointed at a real host. gate must be the deterministic
// driver.PolicyGate compiled from
// provider.ToEndpointRules(EndpointSpecs(host)) with loopback HTTP
// allowed; every request egresses through it. session is the fake
// session cookie (nil exercises the auth gate). Provenance stays
// synthetic/hypothesis — loopback use verifies nothing about the
// real site.
func NewFakeSite(baseURL string, gate *driver.PolicyGate, session *http.Cookie) (*Provider, error) {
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
	specs := EndpointSpecs(base.Host)
	for _, spec := range specs {
		if err := provider.ValidateSpecShape(spec); err != nil {
			return nil, err
		}
	}
	var cookie *http.Cookie
	if session != nil {
		c := *session
		cookie = &c
	}
	return &Provider{
		base:   base,
		specs:  specs,
		gate:   gate,
		client: driver.NewGatedHTTPClient(gate, nil, defaultTimeout),
		cookie: cookie,
		now:    time.Now,
	}, nil
}

// Name returns the stable provider identifier.
func (p *Provider) Name() string { return ProviderName }

// AlertOnly reports false: this is the booking provider (its live
// form is provenance-blocked, which is a different axis from
// alert-only).
func (p *Provider) AlertOnly() bool { return false }

// EndpointSpecs returns a copy of the spec table (synthetic
// provenance, bound to the fakesite host).
func (p *Provider) EndpointSpecs() []provider.EndpointSpec {
	return append([]provider.EndpointSpec(nil), p.specs...)
}

func (p *Provider) spec(name string) (provider.EndpointSpec, bool) {
	for _, s := range p.specs {
		if s.Name == name {
			return s, true
		}
	}
	return provider.EndpointSpec{}, false
}

// --- wire shapes (structured fixture schema) ---

type slotsResponse struct {
	Slots []domain.Slot `json:"slots"`
}

type reservation struct {
	ReservationID string    `json:"reservation_id"`
	SlotID        string    `json:"slot_id"`
	StartsAt      time.Time `json:"starts_at"`
	Zone          string    `json:"zone,omitempty"`
}

type reservationsResponse struct {
	Reservations []reservation `json:"reservations"`
}

type reserveResponse struct {
	ReservationID string `json:"reservation_id"`
	SlotID        string `json:"slot_id"`
}

type deleteResponse struct {
	Deleted       bool   `json:"deleted"`
	ReservationID string `json:"reservation_id"`
}

type errorResponse struct {
	Error string `json:"error"`
	Gate  string `json:"gate,omitempty"`
}

// --- HTTP plumbing ---

type httpOutcome struct {
	status    int
	gateHdr   string
	finalPath string
	body      []byte
	errCode   string
}

func (o httpOutcome) classify(afterOnce bool) (domain.FailureKind, domain.GateKind) {
	return provider.MapHTTPOutcomeWithErrorCode(o.status, o.gateHdr, o.finalPath, o.errCode, afterOnce)
}

// stepForEndpoint is the explicit step→endpoint mapping (review
// T5.1-B1): journaled params carry the step key, specs name the
// wire endpoint. Reads with no step (benefits/slots) name the
// endpoint directly in params.
var stepForEndpoint = map[string]string{
	EndpointReserve:      StepBook,
	EndpointDeleteHeld:   StepDeleteHeld,
	EndpointReservations: StepVerifyReadback,
}

// do performs one gated request to endpoint, built through the
// provenance-gated RequestBuilder (loopback-synthetic allowance:
// specs stay hypothesis, base is loopback by construction). A gate
// denial is returned as a provider.Error with
// FailurePolicyBlocked (nothing was dispatched); other transport
// errors are returned raw for the caller to classify by dispatch
// context (read vs once).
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
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if p.cookie != nil {
		req.AddCookie(p.cookie)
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
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return httpOutcome{}, err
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
		return errors.New("weversejp: trailing data")
	}
	return nil
}

// fetchReservations reads the VERIFY read-back endpoint.
func (p *Provider) fetchReservations(ctx context.Context) ([]reservation, httpOutcome, error) {
	out, err := p.do(ctx, EndpointReservations, domain.StepParams{EndpointName: EndpointReservations}, nil)
	if err != nil {
		return nil, out, err
	}
	// Classify before success (T5.1-B2): a gate marker on a 200
	// wins over the reservations body; callers classify out.
	if _, gate := out.classify(false); gate != domain.GateNone {
		return nil, out, nil
	}
	if out.status != http.StatusOK {
		return nil, out, nil
	}
	var rr reservationsResponse
	if err := decodeStrict(out.body, &rr); err != nil {
		return nil, out, &provider.Error{Failure: domain.FailureSiteChanged, Gate: domain.GateNone, Err: err}
	}
	for _, r := range rr.Reservations {
		if r.ReservationID == "" || r.SlotID == "" || r.StartsAt.IsZero() {
			return nil, out, &provider.Error{Failure: domain.FailureSiteChanged, Gate: domain.GateNone, Err: errors.New("weversejp: malformed reservation")}
		}
	}
	sort.Slice(rr.Reservations, func(i, j int) bool {
		return rr.Reservations[i].ReservationID < rr.Reservations[j].ReservationID
	})
	return rr.Reservations, out, nil
}

// heldSlots converts reservations to coordinator held slots:
// SlotID is the reservation_id (held_id), EventKey is the watch
// target key (single-held-benefit model: a held reservation on
// this account is the duplicate-held signal for the target).
func heldSlots(watch provider.WatchTarget, reservations []reservation) []domain.Slot {
	held := make([]domain.Slot, 0, len(reservations))
	for _, r := range reservations {
		held = append(held, domain.Slot{
			SlotID:     r.ReservationID,
			EventKey:   watch.TargetKey,
			StartsAt:   r.StartsAt.UTC(),
			Capacity:   0,
			Reservable: false,
			Zone:       r.Zone,
			RawHash:    hashBytes([]byte(r.ReservationID), []byte(r.SlotID)),
		})
	}
	return held
}

// Observe reads benefits (loaded-state + gate markers), slots, and
// held reservations, in that order. Slots are judged only after
// the benefits page proves its structured payload present
// (id="slot-data"); a malformed page is ObserveMaybeSiteChanged
// even if the slots endpoint is well-formed. Any gate forces
// ObserveGateBlocked. Classified outcomes return a nil error;
// transport/gate-denial failures return a typed error with a
// fail-closed observation and no RawHash.
func (p *Provider) Observe(ctx context.Context, watch provider.WatchTarget) (provider.Observation, error) {
	benefits, err := p.do(ctx, EndpointBenefits, domain.StepParams{EndpointName: EndpointBenefits}, nil)
	if err != nil {
		return p.observeTransportError(err)
	}
	if failure, gate := benefits.classify(false); gate != domain.GateNone {
		_ = failure
		return provider.Observation{
			Verdict: domain.ObserveGateBlocked,
			Gate:    gate,
			RawHash: hashBytes(benefits.body),
		}.Normalize(), nil
	}
	// DOM markers are structured even without the header.
	if gate := provider.MapDOMGateMarkers(provider.ExtractDOMGateMarkers(benefits.body)); gate != domain.GateNone {
		return provider.Observation{
			Verdict: domain.ObserveGateBlocked,
			Gate:    gate,
			RawHash: hashBytes(benefits.body),
		}.Normalize(), nil
	}
	if benefits.status != http.StatusOK || !bytes.Contains(benefits.body, []byte(`id="slot-data"`)) {
		return provider.Observation{
			Verdict:  domain.ObserveMaybeSiteChanged,
			Gate:     domain.GateNone,
			LoadedOK: false,
			RawHash:  hashBytes(benefits.body),
		}.Normalize(), nil
	}

	slotsOut, err := p.do(ctx, EndpointSlots, domain.StepParams{EndpointName: EndpointSlots}, nil)
	if err != nil {
		return p.observeTransportError(err)
	}
	if _, gate := slotsOut.classify(false); gate != domain.GateNone {
		return provider.Observation{
			Verdict: domain.ObserveGateBlocked,
			Gate:    gate,
			RawHash: hashBytes(benefits.body, slotsOut.body),
		}.Normalize(), nil
	}
	if slotsOut.status != http.StatusOK {
		return provider.Observation{
			Verdict:  domain.ObserveMaybeSiteChanged,
			Gate:     domain.GateNone,
			LoadedOK: false,
			RawHash:  hashBytes(benefits.body, slotsOut.body),
		}.Normalize(), nil
	}
	var sr slotsResponse
	if err := decodeStrict(slotsOut.body, &sr); err != nil {
		return provider.Observation{
			Verdict:  domain.ObserveMaybeSiteChanged,
			Gate:     domain.GateNone,
			LoadedOK: false,
			RawHash:  hashBytes(benefits.body, slotsOut.body),
		}.Normalize(), nil
	}
	slots := make([]domain.Slot, 0, len(sr.Slots))
	for _, slot := range sr.Slots {
		if slot.Validate() != nil {
			return provider.Observation{
				Verdict:  domain.ObserveMaybeSiteChanged,
				Gate:     domain.GateNone,
				LoadedOK: false,
				RawHash:  hashBytes(benefits.body, slotsOut.body),
			}.Normalize(), nil
		}
		slot.StartsAt = slot.StartsAt.UTC()
		if slot.RawHash == "" {
			slot.RawHash = hashBytes([]byte(slot.SlotID), []byte(slot.StartsAt.Format(time.RFC3339)))
		}
		slots = append(slots, slot)
	}

	reservations, resOut, err := p.fetchReservations(ctx)
	if err != nil {
		return p.observeTransportError(err)
	}
	if _, gate := resOut.classify(false); gate != domain.GateNone {
		return provider.Observation{
			Verdict: domain.ObserveGateBlocked,
			Gate:    gate,
			RawHash: hashBytes(benefits.body, slotsOut.body, resOut.body),
		}.Normalize(), nil
	}
	if resOut.status != http.StatusOK {
		return provider.Observation{
			Verdict:  domain.ObserveMaybeSiteChanged,
			Gate:     domain.GateNone,
			LoadedOK: false,
			RawHash:  hashBytes(benefits.body, slotsOut.body, resOut.body),
		}.Normalize(), nil
	}

	return provider.Observation{
		Verdict:   verdictFor(slots, watch.FloorAt),
		Gate:      domain.GateNone,
		Slots:     slots,
		HeldSlots: heldSlots(watch, reservations),
		LoadedOK:  true,
		RawHash:   hashBytes(benefits.body, slotsOut.body, resOut.body),
	}.Normalize(), nil
}

func (p *Provider) observeTransportError(err error) (provider.Observation, error) {
	failure, gate := provider.FailureOf(err)
	if gate != domain.GateNone {
		return provider.Observation{Verdict: domain.ObserveGateBlocked, Gate: gate}.Normalize(),
			&provider.Error{Failure: failure, Gate: gate, Err: err}
	}
	// Unclassified transport failure on a read: transient, and the
	// observation must not be recorded as data (no RawHash).
	return provider.Observation{Verdict: domain.ObserveMaybeSiteChanged, Gate: domain.GateNone}.Normalize(),
		&provider.Error{Failure: domain.FailureTransientNet, Gate: domain.GateNone, Err: err}
}

// verdictFor derives the verdict from structured slots only.
// Eligibility is Reservable && StartsAt strictly after floor (a
// zero floor selects nothing; capacity is never eligibility).
func verdictFor(slots []domain.Slot, floor time.Time) domain.ObserveVerdict {
	if len(slots) == 0 {
		return domain.ObserveSoldOut
	}
	allGone := true
	for _, slot := range slots {
		if slot.Reservable && !floor.IsZero() && slot.StartsAt.After(floor) {
			return domain.ObserveOpenReservable
		}
		if slot.Reservable || slot.Capacity > 0 {
			allGone = false
		}
	}
	if allGone {
		return domain.ObserveSoldOut
	}
	return domain.ObserveOpenNotReservable
}

// Snapshot returns the noise-free held state for fingerprinting.
func (p *Provider) Snapshot(ctx context.Context, watch provider.WatchTarget) (domain.StateSnapshot, error) {
	reservations, out, err := p.fetchReservations(ctx)
	if err != nil {
		failure, gate := provider.FailureOf(err)
		if failure == domain.FailureUnknown && gate == domain.GateUnknown {
			failure, gate = domain.FailureTransientNet, domain.GateNone
		}
		return domain.StateSnapshot{}, &provider.Error{Failure: failure, Gate: gate, Err: err}
	}
	if failure, gate := out.classify(false); gate != domain.GateNone || out.status != http.StatusOK {
		return domain.StateSnapshot{}, &provider.Error{Failure: failure, Gate: gate, Err: fmt.Errorf("weversejp: reservations status %d", out.status)}
	}
	held := make([]domain.HeldSummary, 0, len(reservations))
	for _, r := range reservations {
		held = append(held, domain.HeldSummary{HeldID: r.ReservationID, SlotID: r.SlotID, Status: "held"})
	}
	return domain.StateSnapshot{
		AccountID:      watch.AccountID,
		Held:           held,
		PendingCartIDs: []string{},
		RouteKey:       watch.TargetKey,
	}, nil
}

// VerifyReadBack proves held state from the reservations read
// model. A reservation for targetSlotID verifies with its
// reservation_id as HeldID; any other held reservation verifies
// as ObservedSlotID != target (stand-down/human, never a target
// booking); nothing held is Verified=false with FailureNone.
func (p *Provider) VerifyReadBack(ctx context.Context, watch provider.WatchTarget, targetSlotID string) (provider.VerifyEvidence, domain.FailureKind, error) {
	reservations, out, err := p.fetchReservations(ctx)
	evidence := provider.VerifyEvidence{VerifiedAt: p.now().UTC(), EvidenceHash: hashBytes(out.body)}
	if err != nil {
		failure, _ := provider.FailureOf(err)
		if failure == domain.FailureUnknown {
			failure = domain.FailureTransientNet
		}
		return evidence, failure, err
	}
	if failure, gate := out.classify(false); gate != domain.GateNone || out.status != http.StatusOK {
		return evidence, failure, nil
	}
	for _, r := range reservations {
		if targetSlotID != "" && r.SlotID == targetSlotID {
			evidence.Verified = true
			evidence.HeldID = r.ReservationID
			evidence.ObservedSlotID = r.SlotID
			return evidence, domain.FailureNone, nil
		}
	}
	if len(reservations) > 0 {
		evidence.Verified = true
		evidence.HeldID = reservations[0].ReservationID
		evidence.ObservedSlotID = reservations[0].SlotID
	}
	return evidence, domain.FailureNone, nil
}

// ExecuteStep dispatches one canonical step. prepare_book is a
// read-only eligibility re-check; book is the once reserve POST;
// delete_held is the destructive DELETE and requires the consumed
// permit (bound to the gate for exactly this request; if the
// execnode adapter already bound it, the existing binding is used
// and left for the adapter to clear). A permit on any other step,
// a step/params endpoint mismatch, or an unknown step fails
// closed with FailurePolicyBlocked and no dispatch.
func (p *Provider) ExecuteStep(ctx context.Context, watch provider.WatchTarget, stepKey string, params domain.StepParams, permit *domain.ConsumedPermit) (provider.StepResult, error) {
	if err := params.Validate(); err != nil || params.EndpointName != stepKey {
		return provider.StepResult{Failure: domain.FailurePolicyBlocked, Gate: domain.GateNone}.Normalize(), nil
	}
	switch stepKey {
	case StepPrepareBook:
		if permit != nil {
			return blockedResult(), nil
		}
		return p.prepareBook(ctx, watch, params)
	case StepBook:
		if permit != nil || params.TargetSlotID == "" {
			return blockedResult(), nil
		}
		return p.book(ctx, watch, params)
	case StepDeleteHeld:
		if permit == nil || params.HeldID == "" {
			return blockedResult(), nil
		}
		return p.deleteHeld(ctx, watch, params, permit)
	case StepVerifyReadback:
		if permit != nil {
			return blockedResult(), nil
		}
		evidence, failure, err := p.VerifyReadBack(ctx, watch, params.TargetSlotID)
		result := provider.StepResult{
			OK:      err == nil && failure == domain.FailureNone && evidence.Verified && evidence.ObservedSlotID == params.TargetSlotID,
			Failure: failure,
			Gate:    domain.GateNone,
		}
		if err != nil {
			_, result.Gate = provider.FailureOf(err)
		}
		return result.Normalize(), err
	default:
		return blockedResult(), nil
	}
}

func blockedResult() provider.StepResult {
	return provider.StepResult{Failure: domain.FailurePolicyBlocked, Gate: domain.GateNone}.Normalize()
}

func (p *Provider) prepareBook(ctx context.Context, watch provider.WatchTarget, params domain.StepParams) (provider.StepResult, error) {
	obs, err := p.Observe(ctx, watch)
	if err != nil {
		failure, gate := provider.FailureOf(err)
		return provider.StepResult{Failure: failure, Gate: gate}.Normalize(), err
	}
	if obs.Gate != domain.GateNone {
		failure := domain.FailureGateTriggered
		if obs.Gate == domain.GateAuth {
			failure = domain.FailureAuthExpired
		}
		return provider.StepResult{Failure: failure, Gate: obs.Gate}.Normalize(), nil
	}
	if !obs.LoadedOK {
		return provider.StepResult{Failure: domain.FailureSiteChanged, Gate: domain.GateNone}.Normalize(), nil
	}
	for _, slot := range obs.Slots {
		if slot.SlotID != params.TargetSlotID {
			continue
		}
		if slot.Reservable && !watch.FloorAt.IsZero() && slot.StartsAt.After(watch.FloorAt) {
			return provider.StepResult{OK: true, Failure: domain.FailureNone, Gate: domain.GateNone}.Normalize(), nil
		}
		return provider.StepResult{Failure: domain.FailureSlotUnavailable, Gate: domain.GateNone}.Normalize(), nil
	}
	return provider.StepResult{Failure: domain.FailureSlotUnavailable, Gate: domain.GateNone}.Normalize(), nil
}

func (p *Provider) postFingerprint(ctx context.Context, watch provider.WatchTarget) string {
	snapCtx, cancel := context.WithTimeout(ctx, postStepTimeout)
	defer cancel()
	snap, err := p.Snapshot(snapCtx, watch)
	if err != nil {
		return ""
	}
	return snap.Fingerprint()
}

func (p *Provider) book(ctx context.Context, watch provider.WatchTarget, params domain.StepParams) (provider.StepResult, error) {
	body, _ := json.Marshal(map[string]string{"slot_id": params.TargetSlotID})
	out, err := p.do(ctx, EndpointReserve, params, body)
	if err != nil {
		if failure, gate := provider.FailureOf(err); failure == domain.FailurePolicyBlocked {
			// Gate denial: nothing dispatched, not ambiguous.
			return provider.StepResult{Failure: failure, Gate: gate}.Normalize(), nil
		}
		// Transport failure after a once dispatch attempt: the
		// booking may have landed. Ambiguous; read-back decides.
		return provider.StepResult{
			Failure:         domain.FailureAmbiguousSubmit,
			Gate:            domain.GateNone,
			Ambiguous:       true,
			PostFingerprint: p.postFingerprint(ctx, watch),
		}.Normalize(), nil
	}
	result := provider.StepResult{PostFingerprint: p.postFingerprint(ctx, watch)}
	// Classify before success (T5.1-B2): gate + 201 may have
	// booked into a trap; gate-triggered and ambiguous, never OK.
	if failure, gate := out.classify(true); gate != domain.GateNone {
		result.Failure = failure
		result.Gate = gate
		result.Ambiguous = out.status >= 200 && out.status < 300
		return result.Normalize(), nil
	}
	if out.status == http.StatusCreated {
		var rr reserveResponse
		if decodeStrict(out.body, &rr) != nil || rr.ReservationID == "" || rr.SlotID != params.TargetSlotID {
			// A success status we cannot parse may still have
			// booked; ambiguous, never OK.
			result.Failure = domain.FailureAmbiguousSubmit
			result.Gate = domain.GateNone
			result.Ambiguous = true
			return result.Normalize(), nil
		}
		result.OK = true
		result.Failure = domain.FailureNone
		result.Gate = domain.GateNone
		return result.Normalize(), nil
	}
	failure, gate := out.classify(true)
	result.Failure = failure
	result.Gate = gate
	result.Ambiguous = failure == domain.FailureAmbiguousSubmit
	return result.Normalize(), nil
}

func (p *Provider) deleteHeld(ctx context.Context, watch provider.WatchTarget, params domain.StepParams, permit *domain.ConsumedPermit) (provider.StepResult, error) {
	if permit.Validate() != nil || permit.HeldID != params.HeldID {
		return blockedResult(), nil
	}
	// Bind for exactly this delete request. If the execnode
	// adapter already bound the permit (PLAN T5.3a), egress still
	// verifies capture == bound held_id and burns once; leave
	// clearing to the adapter in that case.
	boundHere := false
	if _, err := p.gate.BindSingleUsePermit(*permit); err != nil {
		if !errors.Is(err, driver.ErrPermitAlreadyBound) {
			return provider.StepResult{Failure: domain.FailurePolicyBlocked, Gate: driver.GateKindFor(err)}.Normalize(), nil
		}
	} else {
		boundHere = true
		defer p.gate.ClearPermit()
	}
	_ = boundHere

	out, err := p.do(ctx, EndpointDeleteHeld, params, nil)
	if err != nil {
		if failure, gate := provider.FailureOf(err); failure == domain.FailurePolicyBlocked {
			return provider.StepResult{Failure: failure, Gate: gate}.Normalize(), nil
		}
		return provider.StepResult{
			Failure:         domain.FailureAmbiguousSubmit,
			Gate:            domain.GateNone,
			Ambiguous:       true,
			PostFingerprint: p.postFingerprint(ctx, watch),
		}.Normalize(), nil
	}
	result := provider.StepResult{PostFingerprint: p.postFingerprint(ctx, watch)}
	if failure, gate := out.classify(true); gate != domain.GateNone {
		result.Failure = failure
		result.Gate = gate
		result.Ambiguous = out.status >= 200 && out.status < 300
		return result.Normalize(), nil
	}
	if out.status == http.StatusOK {
		var dr deleteResponse
		if decodeStrict(out.body, &dr) != nil || !dr.Deleted || dr.ReservationID != params.HeldID {
			result.Failure = domain.FailureAmbiguousSubmit
			result.Gate = domain.GateNone
			result.Ambiguous = true
			return result.Normalize(), nil
		}
		result.OK = true
		result.Failure = domain.FailureNone
		result.Gate = domain.GateNone
		return result.Normalize(), nil
	}
	failure, gate := out.classify(true)
	result.Failure = failure
	result.Gate = gate
	result.Ambiguous = failure == domain.FailureAmbiguousSubmit
	return result.Normalize(), nil
}
