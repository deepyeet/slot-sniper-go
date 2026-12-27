package weverseshop

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
	"slot-sniper/internal/provider"
)

// Typed failures. Callers branch on provider.FailureOf (or
// errors.Is against the sentinels), never on message text.
var (
	ErrFixtureUnverified = errors.New("weverseshop: fixture unverified (hypothesis-blocked)")
	ErrPolicyBlocked     = errors.New("weverseshop: alert-only provider never acts")
	ErrInvalidTarget     = errors.New("weverseshop: invalid watch target")
	ErrInvalidBaseURL    = errors.New("weverseshop: base URL is not a loopback fakesite URL")
	ErrTransientNet      = errors.New("weverseshop: transient network failure")
	ErrRateLimited       = errors.New("weverseshop: rate limited")
)

// FailureKindOf extracts the structured kind from an error
// returned by this package (provider.Error contract): nil is
// FailureNone, unclassified fails closed to FailureUnknown.
func FailureKindOf(err error) domain.FailureKind {
	failure, _ := provider.FailureOf(err)
	return failure
}

func providerErr(failure domain.FailureKind, err error) *provider.Error {
	return &provider.Error{Failure: failure, Gate: domain.GateNone, Err: err}
}

const (
	// maxStockBodyBytes bounds the stock response; the fixture is
	// a handful of rows, and an unbounded body is schema drift.
	maxStockBodyBytes = 1 << 20
	// observeTimeout bounds one stock GET when the caller's ctx
	// has no earlier deadline.
	observeTimeout = 10 * time.Second
)

// Provider is the alert-only stock watcher. The zero value is not
// usable; construct with New (hypothesis-blocked) or NewFakeSite
// (loopback synthetic only). Safe for concurrent use.
type Provider struct {
	specs     []provider.EndpointSpec
	baseURL   string // "" in hypothesis mode: no request can be built
	client    *http.Client
	synthetic bool // loopback-fakesite allowance; provenance stays hypothesis
}

var _ provider.Provider = (*Provider)(nil)

// New returns the default hypothesis-blocked provider: Observe
// and Snapshot fail closed with domain.FailureFixtureUnverified
// and make no network call, whatever the watch target.
func New() *Provider {
	return &Provider{specs: defaultSpecs()}
}

// NewFakeSite returns a provider bound to a loopback fakesite
// base URL (e.g. fakesite.Server.URL()). Any non-loopback host,
// non-http scheme, userinfo, path, query, or fragment is
// rejected. The spec stays ProvenanceHypothesis: loopback use
// verifies nothing about the real site. Requests are built via
// the provider loopback-synthetic allowance and go through a
// driver policy gate allowlisting exactly GET PathStock.
func NewFakeSite(baseURL string) (*Provider, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "http" || u.Host == "" ||
		u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.Fragment != "" || !provider.IsLoopbackHost(u.Hostname()) {
		return nil, providerErr(domain.FailurePolicyBlocked, ErrInvalidBaseURL)
	}
	specs := []provider.EndpointSpec{stockSpecFor(u.Host)}
	gate, err := driver.NewPolicyGate(provider.ToEndpointRules(specs), nil, true)
	if err != nil {
		return nil, providerErr(domain.FailureUnknown, err)
	}
	return &Provider{
		specs:     specs,
		baseURL:   strings.TrimSuffix(baseURL, "/"),
		client:    driver.NewGatedHTTPClient(gate, nil, observeTimeout),
		synthetic: true,
	}, nil
}

// Name returns the stable provider identifier.
func (p *Provider) Name() string { return ProviderName }

// AlertOnly is always true: this provider can only ever notify.
func (p *Provider) AlertOnly() bool { return true }

// Mode is always domain.PolicyModeNotify. There is no
// configuration that raises it; policy.Evaluate independently
// forces NOTIFY for alert-only watches, and this is the
// provider-side statement of the same invariant.
func (p *Provider) Mode() domain.PolicyMode { return domain.PolicyModeNotify }

// EndpointSpecs returns a copy of the endpoint specs. Provenance
// is always hypothesis, including for a fakesite provider.
func (p *Provider) EndpointSpecs() []provider.EndpointSpec {
	return append([]provider.EndpointSpec(nil), p.specs...)
}

// EndpointRules returns the driver gate rules for the specs, for
// execnode gate assembly. The set contains no destructive or
// payment signature.
func (p *Provider) EndpointRules() []driver.EndpointRule {
	return provider.ToEndpointRules(p.specs)
}

// stockSpec returns the stock spec and whether it may back a
// request: only the loopback-synthetic configuration may, and the
// request builder re-checks loopback + hypothesis at build time.
func (p *Provider) stockSpec() (provider.EndpointSpec, bool) {
	for _, s := range p.specs {
		if s.Name == EndpointStock {
			ok := p.synthetic && p.baseURL != "" && p.client != nil &&
				s.Provenance == domain.ProvenanceHypothesis
			return s, ok
		}
	}
	return provider.EndpointSpec{}, false
}

func maybeChanged() StockObservation {
	return StockObservation{Observation: provider.Observation{
		Verdict: domain.ObserveMaybeSiteChanged, Gate: domain.GateNone,
	}.Normalize()}
}

// Observe implements provider.Provider; parsed stock rows are
// available from ObserveStock.
func (p *Provider) Observe(ctx context.Context, watch provider.WatchTarget) (provider.Observation, error) {
	obs, err := p.ObserveStock(ctx, watch)
	return obs.Observation, err
}

// ObserveStock reads stock for the watched SKU.
//
// Hypothesis mode: fails closed with
// domain.FailureFixtureUnverified before any network call (and
// before target validation, so the classification is stable).
// Fakesite mode: one gated GET; the verdict is
// ObserveOpenNotReservable when the target is in stock (alert
// only — never reservable), ObserveSoldOut when it is out,
// ObserveGateBlocked on a structured gate marker, and
// ObserveMaybeSiteChanged on any schema drift (see ParseStock).
// Transport failures return a typed error and an observation with
// an empty RawHash that must not be recorded.
func (p *Provider) ObserveStock(ctx context.Context, watch provider.WatchTarget) (StockObservation, error) {
	spec, ok := p.stockSpec()
	if !ok {
		// Provenance gate first: no request is built, no client
		// is touched, even if one were somehow configured.
		return maybeChanged(), providerErr(domain.FailureFixtureUnverified, ErrFixtureUnverified)
	}
	if watch.TargetKey == "" {
		return maybeChanged(), providerErr(domain.FailureUnknown, ErrInvalidTarget)
	}
	rb, err := provider.NewLoopbackSyntheticRequestBuilder(p.baseURL, spec, "")
	if err != nil {
		return maybeChanged(), providerErr(domain.FailureFixtureUnverified, err)
	}
	req, err := rb.Build(ctx, domain.StepParams{EndpointName: EndpointStock})
	if err != nil {
		return maybeChanged(), providerErr(domain.FailureUnknown, err)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return maybeChanged(), providerErr(domain.FailureDeadlineExceeded, ctx.Err())
		}
		return maybeChanged(), providerErr(domain.FailureTransientNet, ErrTransientNet)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxStockBodyBytes+1))
	if err != nil {
		return maybeChanged(), providerErr(domain.FailureTransientNet, ErrTransientNet)
	}
	if len(body) > maxStockBodyBytes {
		obs := maybeChanged()
		obs.RawHash = hashBytes(body)
		return obs, nil
	}
	// Structured classification wins over status and body
	// (provider.MapHTTPOutcome: a present "none" gate header is
	// contradictory and fails closed; bare 403 is GateUnknown).
	finalPath := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalPath = resp.Request.URL.Path
	}
	if _, gate := provider.MapHTTPOutcome(resp.StatusCode,
		resp.Header.Get(provider.HeaderSlotGate), finalPath, false); gate != domain.GateNone {
		return StockObservation{Observation: provider.Observation{
			Verdict: domain.ObserveGateBlocked,
			Gate:    gate,
			RawHash: hashBytes(body),
		}.Normalize()}, nil
	}
	switch {
	case resp.StatusCode == http.StatusOK:
		return ParseStock(body, watch.TargetKey), nil
	case resp.StatusCode == http.StatusTooManyRequests:
		return maybeChanged(), providerErr(domain.FailureRateLimited, ErrRateLimited)
	case resp.StatusCode >= 500:
		return maybeChanged(), providerErr(domain.FailureTransientNet, ErrTransientNet)
	default:
		// Any other status is not the fixture contract: drift,
		// recorded as such, never guessed as stock state.
		obs := maybeChanged()
		obs.RawHash = hashBytes(body)
		return obs, nil
	}
}

// Snapshot returns the noise-free state fingerprint input. This
// provider never holds anything and never has a pending cart, so
// a successful snapshot is exactly that empty state for the
// watch's account/target; hypothesis mode fails closed like
// Observe, without a network call. It performs no request even in
// fakesite mode: there is no held state to read back.
func (p *Provider) Snapshot(_ context.Context, watch provider.WatchTarget) (domain.StateSnapshot, error) {
	if _, ok := p.stockSpec(); !ok {
		return domain.StateSnapshot{},
			providerErr(domain.FailureFixtureUnverified, ErrFixtureUnverified)
	}
	return domain.StateSnapshot{
		AccountID:      watch.AccountID,
		Held:           []domain.HeldSummary{},
		PendingCartIDs: []string{},
		RouteKey:       ProviderName + ":" + watch.TargetKey,
	}, nil
}

// ExecuteStep always fails closed with
// domain.FailurePolicyBlocked, for every step key, with or
// without a consumed permit, in both modes, without any network
// call. An alert-only provider has no step to execute; a caller
// reaching here has a wiring or policy bug and must stop, not
// retry into a purchase path that does not exist.
func (p *Provider) ExecuteStep(_ context.Context, _ provider.WatchTarget, _ string, _ domain.StepParams, _ *domain.ConsumedPermit) (provider.StepResult, error) {
	return provider.StepResult{
		OK:      false,
		Failure: domain.FailurePolicyBlocked,
		Gate:    domain.GateNone,
	}.Normalize(), providerErr(domain.FailurePolicyBlocked, ErrPolicyBlocked)
}

// VerifyReadBack never verifies: nothing was or can be booked
// through this provider, so there is no held state to confirm.
// It fails closed with domain.FailurePolicyBlocked rather than
// reporting a verified-clear that could unblock a saga.
func (p *Provider) VerifyReadBack(_ context.Context, _ provider.WatchTarget, _ string) (provider.VerifyEvidence, domain.FailureKind, error) {
	return provider.VerifyEvidence{Verified: false}, domain.FailurePolicyBlocked,
		providerErr(domain.FailurePolicyBlocked, ErrPolicyBlocked)
}

// stockPayload is the strict fixture schema. Unknown fields,
// a missing/null items array, or trailing data are drift.
type stockPayload struct {
	Items *[]StockItem `json:"items"`
}

// ParseStock parses one stock response body for targetKey and
// classifies it. It is pure (no I/O) so parser tests run from
// local JSON fixtures only, per PLAN T5.2.
//
// In stock (in_stock && stock > 0) is
// domain.ObserveOpenNotReservable — alert-worthy, never
// reservable. Out of stock is domain.ObserveSoldOut. Everything
// else is domain.ObserveMaybeSiteChanged: malformed or
// unknown-schema JSON, duplicate or empty SKUs, negative stock,
// in_stock/stock disagreement, or the target SKU absent (a
// delisted item and a schema change are indistinguishable, and
// guessing sold-out would silence the alert this watcher exists
// to send). Slots/HeldSlots are always empty.
func ParseStock(body []byte, targetKey string) StockObservation {
	obs := StockObservation{Observation: provider.Observation{
		Verdict:   domain.ObserveMaybeSiteChanged,
		Gate:      domain.GateNone,
		Slots:     []domain.Slot{},
		HeldSlots: []domain.Slot{},
		RawHash:   hashBytes(body),
	}.Normalize()}
	if targetKey == "" {
		return obs
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var payload stockPayload
	if err := dec.Decode(&payload); err != nil {
		return obs
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return obs
	}
	if payload.Items == nil {
		return obs
	}
	items := *payload.Items
	seen := make(map[string]bool, len(items))
	var target *StockItem
	for i := range items {
		item := &items[i]
		if item.SKU == "" || seen[item.SKU] || item.Stock < 0 ||
			item.InStock != (item.Stock > 0) {
			return obs
		}
		seen[item.SKU] = true
		if item.SKU == targetKey {
			target = item
		}
	}
	if target == nil {
		return obs
	}
	obs.Items = append([]StockItem(nil), items...)
	obs.LoadedOK = true
	if target.InStock {
		obs.Verdict = domain.ObserveOpenNotReservable
	} else {
		obs.Verdict = domain.ObserveSoldOut
	}
	obs.Observation = obs.Observation.Normalize()
	return obs
}

func hashBytes(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}
