package provider

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"slot-sniper/internal/domain"
)

// ErrFixtureUnverified is returned when an endpoint spec whose
// provenance is not ProvenanceFixtureVerified is asked to back a
// request. Synthetic fixtures and hypotheses validate mechanics
// against a loopback fakesite only; they are not evidence about a
// real site and must never be pointed at one (spike lesson #14).
var ErrFixtureUnverified = errors.New("provider: fixture provenance is not fixture_verified")

// ErrInvalidSpec is returned for a malformed endpoint spec or base
// URL. The error never echoes the offending value.
var ErrInvalidSpec = errors.New("provider: invalid endpoint spec")

// ValidateSpecShape checks the structural fields of a spec
// (name/method/host/path/provenance validity) without the
// provenance gate, so synthetic-spec providers can validate their
// spec tables while still failing closed on provenance.
func ValidateSpecShape(spec EndpointSpec) error {
	if spec.Name == "" || spec.Method == "" || spec.Host == "" {
		return ErrInvalidSpec
	}
	if !strings.HasPrefix(spec.PathPattern, "/") || strings.Contains(spec.PathPattern, "\\") {
		return ErrInvalidSpec
	}
	if spec.Provenance.Validate() != nil {
		return ErrInvalidSpec
	}
	if spec.IsDestructive && spec.IsPayment {
		// A signature cannot be both: payment is always blocked,
		// destructive is permit-gated; conflating them would let
		// one classification shadow the other.
		return ErrInvalidSpec
	}
	return nil
}

// CheckProvenance is the fixture-provenance gate: only
// ProvenanceFixtureVerified passes. Everything else — hypothesis,
// bundle sighting, invalid, empty — fails closed.
func CheckProvenance(spec EndpointSpec) error {
	if err := ValidateSpecShape(spec); err != nil {
		return err
	}
	if spec.Provenance != domain.ProvenanceFixtureVerified {
		return fmt.Errorf("%w: endpoint %q", ErrFixtureUnverified, spec.Name)
	}
	return nil
}

// ParseBaseURL parses and validates a provider base URL: https, or
// http to a loopback host only (the fakesite test path); no
// userinfo, query, fragment, or non-root path.
func ParseBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, ErrInvalidSpec
	}
	u.Scheme = strings.ToLower(u.Scheme)
	switch u.Scheme {
	case "https":
	case "http":
		if !IsLoopbackHost(u.Hostname()) {
			return nil, ErrInvalidSpec
		}
	default:
		return nil, ErrInvalidSpec
	}
	return u, nil
}

// IsLoopbackHost reports whether hostname is a loopback literal or
// "localhost". DNS names that merely resolve to loopback do not
// count: the synthetic-fixture path must be loopback by
// construction, not by resolver answer.
func IsLoopbackHost(hostname string) bool {
	if strings.EqualFold(hostname, "localhost") {
		return true
	}
	ip := net.ParseIP(hostname)
	return ip != nil && ip.IsLoopback()
}

// IsLoopbackBaseURL reports whether raw is an http(s) URL whose
// host is loopback by construction.
func IsLoopbackBaseURL(raw string) bool {
	u, err := ParseBaseURL(raw)
	return err == nil && IsLoopbackHost(u.Hostname())
}

// RequestBuilder builds requests for one endpoint spec. The live
// constructors exist only for ProvenanceFixtureVerified specs;
// synthetic (hypothesis) specs get a builder only through
// NewLoopbackSyntheticRequestBuilder, which is loopback by
// construction and never upgrades provenance.
//
// Step/endpoint naming (review T5.1-B1): journaled
// StepParams.EndpointName carries the canonical step key
// (prepare_book/book/delete_held/verify_readback), while spec.Name
// names the wire endpoint (reserve/reservations/...). The builder
// therefore takes an explicit stepKey mapping: Build accepts
// params naming either the step key bound at construction or the
// endpoint itself, and nothing else.
type RequestBuilder struct {
	base    *url.URL
	spec    EndpointSpec
	stepKey string // canonical step key mapped to spec; "" = endpoint name only
}

// NewRequestBuilder fails closed unless spec.Provenance ==
// ProvenanceFixtureVerified and baseURL's host matches spec.Host
// exactly (host case-insensitive, port exact).
func NewRequestBuilder(baseURL string, spec EndpointSpec) (*RequestBuilder, error) {
	return NewRequestBuilderForStep(baseURL, spec, "")
}

// NewRequestBuilderForStep is NewRequestBuilder with an explicit
// step→endpoint mapping: Build accepts journaled params whose
// EndpointName is stepKey (e.g. "book" for the "reserve" spec).
func NewRequestBuilderForStep(baseURL string, spec EndpointSpec, stepKey string) (*RequestBuilder, error) {
	if err := CheckProvenance(spec); err != nil {
		return nil, err
	}
	base, err := ParseBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	if !hostMatchesSpec(base, spec.Host) {
		return nil, ErrInvalidSpec
	}
	return &RequestBuilder{base: base, spec: spec, stepKey: stepKey}, nil
}

// NewLoopbackSyntheticRequestBuilder is the sole builder for a
// synthetic ProvenanceHypothesis spec: baseURL must be loopback by
// construction and host-match the spec, so hypothesized shapes can
// exercise a fakesite but can never be pointed at a real host.
// Provenance is not upgraded; the spec stays hypothesis. A
// fixture-verified spec must use NewRequestBuilderForStep instead.
func NewLoopbackSyntheticRequestBuilder(baseURL string, spec EndpointSpec, stepKey string) (*RequestBuilder, error) {
	if err := ValidateSpecShape(spec); err != nil {
		return nil, err
	}
	if spec.Provenance != domain.ProvenanceHypothesis {
		return nil, fmt.Errorf("%w: endpoint %q", ErrFixtureUnverified, spec.Name)
	}
	base, err := ParseBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	if !IsLoopbackHost(base.Hostname()) || !hostMatchesSpec(base, spec.Host) {
		return nil, ErrInvalidSpec
	}
	return &RequestBuilder{base: base, spec: spec, stepKey: stepKey}, nil
}

// Spec returns the builder's endpoint spec.
func (rb *RequestBuilder) Spec() EndpointSpec { return rb.spec }

// StepKey returns the canonical step key mapped to the spec, or ""
// if only the endpoint name is accepted.
func (rb *RequestBuilder) StepKey() string { return rb.stepKey }

func hostMatchesSpec(base *url.URL, specHost string) bool {
	// specHost is host or host:port. Compare hostname
	// case-insensitively and the port exactly ("" means the
	// scheme default, so an explicit non-default port in the
	// base URL does not match a portless spec).
	specHostname, specPort := specHost, ""
	if h, p, err := net.SplitHostPort(specHost); err == nil {
		specHostname, specPort = h, p
	}
	if !strings.EqualFold(base.Hostname(), specHostname) {
		return false
	}
	basePort := base.Port()
	if specPort == "" {
		return basePort == "" || basePort == defaultPort(base.Scheme)
	}
	return basePort == specPort
}

func defaultPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}

// Build constructs the request for params. params.EndpointName
// must name this spec or the step key bound at construction
// (endpoint binding: params journaled for one step/endpoint cannot
// be dispatched to another), path captures are
// substituted from typed params only ({held_id} from HeldID,
// {slot_id}/{target_slot_id} from TargetSlotID), and an unknown
// capture or missing value is an error before any dispatch. The
// caller sets any body; secrets are never placed by the builder.
func (rb *RequestBuilder) Build(ctx context.Context, params domain.StepParams) (*http.Request, error) {
	if ctx == nil {
		return nil, ErrInvalidSpec
	}
	if err := params.Validate(); err != nil {
		return nil, ErrInvalidSpec
	}
	if params.EndpointName != rb.spec.Name &&
		(rb.stepKey == "" || params.EndpointName != rb.stepKey) {
		return nil, ErrInvalidSpec
	}
	path, err := substituteCaptures(rb.spec.PathPattern, params)
	if err != nil {
		return nil, err
	}
	u := *rb.base
	u.Path = path
	u.RawPath = ""
	req, err := http.NewRequestWithContext(ctx, rb.spec.Method, u.String(), nil)
	if err != nil {
		return nil, ErrInvalidSpec
	}
	req.Header.Set("Accept", "application/json")
	return req, nil
}

func substituteCaptures(pattern string, params domain.StepParams) (string, error) {
	segments := strings.Split(pattern, "/")
	for i, seg := range segments {
		if !strings.HasPrefix(seg, "{") {
			continue
		}
		if !strings.HasSuffix(seg, "}") || len(seg) < 3 {
			return "", ErrInvalidSpec
		}
		var value string
		switch seg[1 : len(seg)-1] {
		case "held_id":
			value = params.HeldID
		case "slot_id", "target_slot_id":
			value = params.TargetSlotID
		default:
			return "", ErrInvalidSpec
		}
		if value == "" || strings.Contains(value, "/") {
			return "", ErrInvalidSpec
		}
		segments[i] = url.PathEscape(value)
	}
	return strings.Join(segments, "/"), nil
}
