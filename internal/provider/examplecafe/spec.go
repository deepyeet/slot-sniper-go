// Package examplecafe is an example café cancellation-watch
// provider (docs/EXAMPLE_CAFE.md): one store, party of 6,
// Seat C only, zero-price seat, free-cancel, book-only — never
// cancel or change. It models a real reservation flow shape
// with synthetic fixtures only; see docs/EXAMPLE_CAFE.md.
//
// Fixture provenance is hypothesis, NOT fixture_verified, exactly
// like weversejp/weverseshop (spike lesson #14): the public
// mechanics (monthly batch release, Seat C = 1–6 in Example, one
// reservation per email, email auth code, 15-minute hold, optional
// paid goods) are documented from public pages, but no endpoint
// shape, DOM, or wire format has been captured from the real
// reservation site, and no test booking was made. Consequences,
// by construction:
//
//   - New / NewForWatch (the live forms) are hypothesis-blocked:
//     every operation fails closed with
//     domain.FailureFixtureUnverified and makes no network call,
//     whatever the watch. NewLive always refuses construction.
//   - NewFakeSite is the sole exercisable configuration and
//     accepts loopback base URLs only, so the synthetic specs
//     cannot be pointed at a real host even by misconfiguration.
//     Loopback use does not upgrade provenance.
//   - Book-only is structural: there is no cancel, change, or
//     delete endpoint spec at all, and no payment-submit spec.
//     The optional-goods payment surface exists only as an
//     IsPayment signature so the driver gate blocks automated
//     navigation/submission there; the saga always skips goods.
//
// The booking flow is multi-step with two once-steps (slot select
// starts the 15-minute hold; confirm) and two human-boundary seams
// (reCAPTCHA, email auth code), so it does not fit the engine's
// prepare_book/book two-step saga. Saga (saga.go) orchestrates the
// granular provider steps directly; ExecuteStep therefore refuses
// the engine's canonical prepare_book/book/delete_held keys and
// every saga-only hold step (select/identity/code/goods/confirm)
// fail-closed until an engine saga extension is design-reviewed.
// Direct SelectSlot/Confirm likewise dispatch only under the
// saga-armed attempt token bound to one run+candidate (see
// provider.go armStandingAuth); a concurrent direct call during
// an armed saga has no token and refuses with no hold.
// Registering the blocked provider in execnode's catalog makes the
// hypothesis posture observable (doctor) without enabling it.
package examplecafe

import (
	"slot-sniper/internal/domain"
	"slot-sniper/internal/provider"
)

// ProviderName is the stable provider identifier used in watches
// and policy.
const ProviderName = "example_cafe"

// Endpoint names (wire signatures the gate allowlists).
const (
	EndpointTerms        = "terms"
	EndpointTermsAgree   = "terms_agree"
	EndpointCaptcha      = "captcha_attempt"
	EndpointParty        = "party"
	EndpointCalendar     = "calendar"
	EndpointSlotSelect   = "slot_select"
	EndpointIdentity     = "identity"
	EndpointEmailCode    = "email_code"
	EndpointGoods        = "goods"
	EndpointConfirm      = "confirm"
	EndpointReservation  = "reservation"
	EndpointGoodsPayment = "goods_payment"
)

// Granular step keys the saga dispatches via ExecuteStep / the
// typed provider methods. StepSelectSlot and StepConfirm are
// once-steps: dispatched at most once per saga, never blind-retried
// (ambiguous outcomes resolve by read-back only).
const (
	StepAgreeTerms     = "agree_terms"
	StepSetParty       = "set_party"
	StepScanCalendar   = "scan_calendar"
	StepSelectSlot     = "select_slot"
	StepSubmitIdentity = "submit_identity"
	StepSubmitCode     = "submit_email_code"
	StepSkipGoods      = "skip_goods"
	StepConfirm        = "confirm"
	StepVerifyReadback = "verify_readback"
)

// Fixture paths. These are synthetic fakesite paths; for the real
// site they are unverified hypotheses, which is exactly why the
// specs are provenance-blocked for live use.
const (
	PathTerms        = "/examplecafe/terms"
	PathTermsAgree   = "/examplecafe/api/terms/agree"
	PathCaptcha      = "/examplecafe/api/captcha/attempt"
	PathParty        = "/examplecafe/api/party"
	PathCalendar     = "/examplecafe/api/calendar"
	PathSlotSelect   = "/examplecafe/api/slot/select"
	PathIdentity     = "/examplecafe/api/identity"
	PathEmailCode    = "/examplecafe/api/email-code"
	PathGoods        = "/examplecafe/api/goods"
	PathConfirm      = "/examplecafe/api/confirm"
	PathReservation  = "/examplecafe/api/reservation"
	PathGoodsPayment = "/examplecafe/goods/pay"
)

// HoldDuration is the documented slot-selection hold: selecting a
// time+seat starts a 15-minute window to finish identity, email
// code, goods-skip, and confirm. Public-guide mechanics, not a
// captured fixture value.
const HoldDurationMinutes = 15

// syntheticNote is the provenance source note on every spec.
const syntheticNote = "synthetic fakesite fixture (docs/EXAMPLE_CAFE.md); public mechanics only; not a live capture; not fixture_verified"

// hypothesisHost is a deliberately unroutable placeholder for the
// default (live) spec table: even if a caller ignored the
// provenance gate, these specs resolve nowhere real. The real
// Example reservation host is deliberately not named here until a
// fixture capture promotes the specs.
const hypothesisHost = "example-cafe.invalid"

// EndpointSpecs returns the spec table bound to host. Provenance is
// always ProvenanceHypothesis, including for a loopback fakesite
// host. No spec is destructive (book-only: no cancel/change/delete
// signature exists to allowlist or permit-bind); goods_payment is
// IsPayment so the driver gate blocks it for automation.
func EndpointSpecs(host string) []provider.EndpointSpec {
	spec := func(name, method, path string, payment bool) provider.EndpointSpec {
		return provider.EndpointSpec{
			Name:          name,
			Method:        method,
			Host:          host,
			PathPattern:   path,
			IsDestructive: false,
			IsPayment:     payment,
			Provenance:    domain.ProvenanceHypothesis,
			SourceNote:    syntheticNote,
		}
	}
	return []provider.EndpointSpec{
		spec(EndpointTerms, "GET", PathTerms, false),
		spec(EndpointTermsAgree, "POST", PathTermsAgree, false),
		spec(EndpointCaptcha, "POST", PathCaptcha, false),
		spec(EndpointParty, "POST", PathParty, false),
		spec(EndpointCalendar, "GET", PathCalendar, false),
		spec(EndpointSlotSelect, "POST", PathSlotSelect, false),
		spec(EndpointIdentity, "POST", PathIdentity, false),
		spec(EndpointEmailCode, "POST", PathEmailCode, false),
		spec(EndpointGoods, "POST", PathGoods, false),
		spec(EndpointConfirm, "POST", PathConfirm, false),
		spec(EndpointReservation, "GET", PathReservation, false),
		spec(EndpointGoodsPayment, "GET", PathGoodsPayment, true),
	}
}

// DefaultEndpointSpecs is the live spec table: hypothesis host,
// synthetic provenance, blocked for request building.
func DefaultEndpointSpecs() []provider.EndpointSpec {
	return EndpointSpecs(hypothesisHost)
}

// stepForEndpoint maps wire endpoints to the granular step key
// journaled params carry (provider.RequestBuilder binding). Reads
// with no step (terms/calendar/reservation) name the endpoint
// directly, except reservation which doubles as verify_readback.
var stepForEndpoint = map[string]string{
	EndpointTermsAgree:  StepAgreeTerms,
	EndpointParty:       StepSetParty,
	EndpointSlotSelect:  StepSelectSlot,
	EndpointIdentity:    StepSubmitIdentity,
	EndpointEmailCode:   StepSubmitCode,
	EndpointGoods:       StepSkipGoods,
	EndpointConfirm:     StepConfirm,
	EndpointReservation: StepVerifyReadback,
}
