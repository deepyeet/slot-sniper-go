// Package provider is the store-free, engine-free provider seam
// (PLAN.md Rev 7, T5.1, B13/B15/B17, spike lesson #14): endpoint
// specs with fixture provenance, structured HTTP/DOM outcome
// mapping, and the Provider interface concrete providers
// (weversejp, weverseshop) implement.
//
// Safety shape: classification is structured only — HTTP status,
// the X-Slot-Gate header, redirect path, structured JSON error
// codes, and data-gate DOM markers. No prose is ever parsed for a
// safety decision. A request builder exists only for
// ProvenanceFixtureVerified specs; synthetic or hypothesized
// endpoint shapes fail closed with FailureFixtureUnverified before
// any network call. All provider HTTP goes through
// driver.NewGatedHTTPClient so the same endpoint-signature gate
// that guards the browser guards plain HTTP.
package provider

import (
	"context"
	"errors"
	"fmt"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
)

// EndpointSpec is one allowlisted provider endpoint signature plus
// its fixture provenance. Host is an exact hostname, optionally
// with an explicit port (loopback fakesite), matching
// driver.EndpointRule host semantics. PathPattern segments are
// literals or whole-segment captures such as "{held_id}".
type EndpointSpec struct {
	Name          string
	Method        string
	Host          string
	PathPattern   string
	IsDestructive bool
	IsPayment     bool
	CaptureSafe   bool // G4b, default false
	Provenance    domain.FixtureProvenance
	SourceNote    string
}

// ToEndpointRules compiles specs to driver gate rules. Only the
// signature fields cross over; provenance is a provider-layer gate
// checked before any request is built, never a gate input a caller
// can flip.
func ToEndpointRules(specs []EndpointSpec) []driver.EndpointRule {
	rules := make([]driver.EndpointRule, 0, len(specs))
	for _, s := range specs {
		rules = append(rules, driver.EndpointRule{
			Name:          s.Name,
			Method:        s.Method,
			Host:          s.Host,
			PathPattern:   s.PathPattern,
			IsDestructive: s.IsDestructive,
			IsPayment:     s.IsPayment,
			CaptureSafe:   s.CaptureSafe,
		})
	}
	return rules
}

// StepResult is the typed outcome of one provider step. There is
// deliberately no ConfirmedBooked field: only VerifyReadBack
// evidence can prove a booking (PLAN B2). Ambiguous means a
// once-class dispatch may or may not have landed; blind retry is
// forbidden and read-back decides.
type StepResult struct {
	OK              bool
	Failure         domain.FailureKind
	Gate            domain.GateKind
	Ambiguous       bool
	PostFingerprint string
}

// Normalize fails closed on inconsistent results: an invalid
// failure/gate becomes its unknown sentinel, a gate or failure
// downgrades OK, and OK with an ambiguous dispatch is not OK.
func (r StepResult) Normalize() StepResult {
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

// VerifyEvidence is read-back proof of held state. Verified with
// ObservedSlotID != target means something else is held (a
// stand-down/human outcome), never a booking of the target.
type VerifyEvidence struct {
	Verified       bool
	HeldID         string
	ObservedSlotID string
	VerifiedAt     time.Time
	EvidenceHash   string
}

// WatchTarget identifies one watch's provider target. SecretRef is
// a reference only; providers never receive a literal secret here.
type WatchTarget struct {
	WatchID   string
	AccountID string
	TargetKey string
	FloorAt   time.Time
	SecretRef domain.SecretRef
}

// Observation is one structured provider observation. Invariant:
// Gate != GateNone implies Verdict == ObserveGateBlocked.
// LoadedOK reports the loaded-state/structured-payload check
// passed before slots were judged; slots from an unloaded or
// malformed page are never judged.
type Observation struct {
	Verdict   domain.ObserveVerdict
	Gate      domain.GateKind
	Slots     []domain.Slot
	HeldSlots []domain.Slot
	LoadedOK  bool
	RawHash   string
}

// Normalize enforces the observation invariant fail-closed: an
// invalid verdict becomes ObserveMaybeSiteChanged, an invalid
// gate becomes GateUnknown, and any gate forces
// ObserveGateBlocked.
func (o Observation) Normalize() Observation {
	if o.Verdict.Validate() != nil {
		o.Verdict = domain.ObserveMaybeSiteChanged
	}
	if o.Gate.Validate() != nil {
		o.Gate = domain.GateUnknown
	}
	if o.Gate != domain.GateNone {
		o.Verdict = domain.ObserveGateBlocked
	}
	return o
}

// Provider is the concrete-provider contract. Implementations are
// store-free and engine-free; permit is non-nil only for the
// destructive delete step, after coordinator consumption, and is
// bound to exactly one matching destructive request.
type Provider interface {
	Name() string
	AlertOnly() bool
	EndpointSpecs() []EndpointSpec
	Observe(ctx context.Context, watch WatchTarget) (Observation, error)
	Snapshot(ctx context.Context, watch WatchTarget) (domain.StateSnapshot, error)
	ExecuteStep(ctx context.Context, watch WatchTarget, stepKey string, params domain.StepParams, permit *domain.ConsumedPermit) (StepResult, error)
	VerifyReadBack(ctx context.Context, watch WatchTarget, targetSlotID string) (VerifyEvidence, domain.FailureKind, error)
}

// Error carries a structured failure/gate classification with an
// underlying error, so callers branch on typed kinds and never
// parse message text. Messages never echo secrets, cookies, or
// response bodies.
type Error struct {
	Failure domain.FailureKind
	Gate    domain.GateKind
	Err     error
}

func (e *Error) Error() string {
	if e == nil {
		return "provider: <nil>"
	}
	failure, gate := e.Failure, e.Gate
	if failure.Validate() != nil {
		failure = domain.FailureUnknown
	}
	if gate.Validate() != nil {
		gate = domain.GateUnknown
	}
	if e.Err != nil {
		return fmt.Sprintf("provider: %s (gate %s): %v", failure, gate, e.Err)
	}
	return fmt.Sprintf("provider: %s (gate %s)", failure, gate)
}

// StructuredFailure exposes the normalized failure/gate pair
// through an interface, so layers that may not import this
// package (engine) can still recover the structured gate kind
// from a snapshot/verify error instead of collapsing it to
// GateUnknown.
func (e *Error) StructuredFailure() (domain.FailureKind, domain.GateKind) {
	if e == nil {
		return domain.FailureUnknown, domain.GateUnknown
	}
	failure, gate := e.Failure, e.Gate
	if failure.Validate() != nil {
		failure = domain.FailureUnknown
	}
	if gate.Validate() != nil {
		gate = domain.GateUnknown
	}
	return failure, gate
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// FailureOf extracts the structured classification from an error
// returned by a provider. A nil error is (FailureNone, GateNone);
// an unclassified error fails closed to
// (FailureUnknown, GateUnknown).
func FailureOf(err error) (domain.FailureKind, domain.GateKind) {
	if err == nil {
		return domain.FailureNone, domain.GateNone
	}
	var perr *Error
	if errors.As(err, &perr) {
		failure, gate := perr.Failure, perr.Gate
		if failure.Validate() != nil {
			failure = domain.FailureUnknown
		}
		if gate.Validate() != nil {
			gate = domain.GateUnknown
		}
		return failure, gate
	}
	return domain.FailureUnknown, domain.GateUnknown
}
