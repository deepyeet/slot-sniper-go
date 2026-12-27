// Package weversejp is the Weverse JP benefits reservation
// provider (PLAN.md Rev 7, T5.1, B13/B15/B17, spike lesson #14),
// built against the loopback fakesite only.
//
// Fixture provenance is synthetic, NOT verified: every endpoint
// spec carries domain.ProvenanceHypothesis with a synthetic source
// note, because no live capture exists. Consequences, by
// construction:
//
//   - New (the live constructor) always fails closed with
//     provider.ErrFixtureUnverified and makes no network call,
//     whatever host it is given, until an owner capture promotes
//     the specs to ProvenanceFixtureVerified.
//   - NewFakeSite is the sole exercisable configuration and
//     accepts loopback base URLs only, so the synthetic specs
//     cannot be pointed at a real host even by misconfiguration.
//     Loopback use does not upgrade provenance: the specs stay
//     hypothesis/synthetic in EndpointSpecs and fixtures.json.
//
// Held identity: Observation.HeldSlots identifies a held
// reservation by SlotID == reservation_id (the held_id the
// coordinator, delete permit, and DELETE path capture all bind
// to; see engine ExecuteChange). Snapshot and VerifyReadBack
// additionally report the truthful slot_id the reservation holds.
// Gate detection is structured only (X-Slot-Gate header, data-gate
// markers, status, JSON error codes); no prose is parsed. There
// is deliberately no login, takeover, or payment-submit spec:
// those surfaces are human-only and never automated.
package weversejp

import (
	"slot-sniper/internal/domain"
	"slot-sniper/internal/provider"
)

// ProviderName is the stable provider identifier used in watches
// and policy.
const ProviderName = "weversejp"

// Endpoint names. Step keys (prepare_book/book/delete_held/
// verify_readback) are the engine's canonical keys; endpoint names
// name the wire signatures the gate allowlists.
const (
	EndpointBenefits     = "benefits"
	EndpointSlots        = "slots"
	EndpointReserve      = "reserve"
	EndpointReservations = "reservations"
	EndpointDeleteHeld   = "delete_held"
	EndpointOTP          = "otp"
	EndpointCheckoutPay  = "checkout_pay"
	EndpointConsent      = "consent"
)

// Canonical step keys, mirroring engine.StepPrepareBook / StepBook
// / StepDeleteHeld / StepVerifyReadback (the execnode adapter maps
// engine steps to these; params.EndpointName carries the same key).
const (
	StepPrepareBook    = "prepare_book"
	StepBook           = "book"
	StepDeleteHeld     = "delete_held"
	StepVerifyReadback = "verify_readback"
)

// Fixture paths. These are the synthetic fakesite paths; for the
// real site they are unverified, which is exactly why the specs
// are provenance-blocked for live use.
const (
	PathBenefits     = "/weversejp/benefits"
	PathSlots        = "/weversejp/api/slots"
	PathReserve      = "/weversejp/api/reserve"
	PathReservations = "/weversejp/api/reservations"
	PathDeleteHeld   = "/api/v1/reservations/{held_id}"
	PathOTP          = "/otp"
	PathCheckoutPay  = "/checkout/pay"
	PathConsent      = "/consent"
)

// syntheticNote is the provenance source note on every spec.
const syntheticNote = "synthetic fakesite fixture (PLAN Rev 7 T5.1); not a live capture; not fixture_verified"

// hypothesisHost is a deliberately unroutable placeholder for the
// default (live) spec table: even if a caller ignored the
// provenance gate, these specs resolve nowhere real.
const hypothesisHost = "weversejp.invalid"

// EndpointSpecs returns the spec table bound to host. Provenance
// is always ProvenanceHypothesis (synthetic, not verified),
// including for a loopback fakesite host. The checkout/pay
// signature is IsPayment so the driver gate blocks automated
// navigation/submission there; delete_held is IsDestructive so it
// requires a single-use permit binding at egress.
func EndpointSpecs(host string) []provider.EndpointSpec {
	spec := func(name, method, path string, destructive, payment bool) provider.EndpointSpec {
		return provider.EndpointSpec{
			Name:          name,
			Method:        method,
			Host:          host,
			PathPattern:   path,
			IsDestructive: destructive,
			IsPayment:     payment,
			Provenance:    domain.ProvenanceHypothesis,
			SourceNote:    syntheticNote,
		}
	}
	return []provider.EndpointSpec{
		spec(EndpointBenefits, "GET", PathBenefits, false, false),
		spec(EndpointSlots, "GET", PathSlots, false, false),
		spec(EndpointReserve, "POST", PathReserve, false, false),
		spec(EndpointReservations, "GET", PathReservations, false, false),
		spec(EndpointDeleteHeld, "DELETE", PathDeleteHeld, true, false),
		spec(EndpointOTP, "GET", PathOTP, false, false),
		spec(EndpointCheckoutPay, "GET", PathCheckoutPay, false, true),
		spec(EndpointConsent, "GET", PathConsent, false, false),
	}
}

// DefaultEndpointSpecs is the live spec table: hypothesis host,
// synthetic provenance, blocked for request building.
func DefaultEndpointSpecs() []provider.EndpointSpec {
	return EndpointSpecs(hypothesisHost)
}
