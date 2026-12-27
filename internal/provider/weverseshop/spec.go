// Package weverseshop is the Weverse Shop stock watcher
// (PLAN.md Rev 7, T5.2, spike lesson #14): read-only, alert-only,
// and hypothesis-blocked.
//
// The real Weverse Shop endpoint shape has never been captured, so
// the endpoint spec always carries domain.ProvenanceHypothesis —
// including in NewFakeSite loopback mode, which verifies nothing
// about the real site (review T5.2-B2). The default provider's
// Observe fails closed with domain.FailureFixtureUnverified
// without any network call; NewFakeSite is the sole observable
// configuration, accepts loopback base URLs only, and builds its
// request through the provider loopback-synthetic allowance.
//
// Alert-only is structural, not a mode flag a caller can flip:
// AlertOnly reports true, Mode reports domain.PolicyModeNotify,
// there is no reserve/checkout/delete endpoint spec at all,
// ExecuteStep always fails with domain.FailurePolicyBlocked, and
// VerifyReadBack never verifies. Stock is never reservable: an
// in-stock target observes as domain.ObserveOpenNotReservable
// (the alert-worthy verdict), never
// domain.ObserveOpenReservable, and Observation.Slots is always
// empty because a stock item is not a slot — no StartsAt is
// fabricated for it. Parsed stock rows ride on StockObservation
// (outside the provider.Provider interface).
package weverseshop

import (
	"slot-sniper/internal/domain"
	"slot-sniper/internal/provider"
)

// ProviderName is the stable provider identifier used in watches
// and policy.
const ProviderName = "weverseshop"

// EndpointStock is the name of the single read-only stock endpoint.
const EndpointStock = "stock"

// PathStock is the stock JSON path. It is the fakesite fixture
// path; for the real site it is an unverified hypothesis, which is
// exactly why the spec is provenance-blocked for live use.
const PathStock = "/weverseshop/api/stock"

// hypothesisHost is a deliberately unroutable placeholder: the
// default spec must never resolve to a real host even if a caller
// ignored the provenance gate.
const hypothesisHost = "weverseshop.invalid"

// StockItem is one parsed stock row from the fixture schema.
type StockItem struct {
	SKU     string `json:"sku"`
	Name    string `json:"name"`
	InStock bool   `json:"in_stock"`
	Stock   int    `json:"stock"`
}

// StockObservation is a provider.Observation plus the parsed stock
// Items. Invariants: Gate != domain.GateNone implies Verdict ==
// domain.ObserveGateBlocked; Verdict is never
// domain.ObserveOpenReservable; Slots and HeldSlots are always
// empty. RawHash is the SHA-256 hex of the response body and is
// the observation dedupe identity; it is empty on an error return,
// so a failed observation cannot be recorded as if it were data.
type StockObservation struct {
	provider.Observation
	Items []StockItem
}

// stockSpecFor builds the single read-only GET spec bound to host.
// Provenance is always hypothesis (synthetic, not verified),
// including for a loopback fakesite host; no destructive or
// payment signature exists to allowlist.
func stockSpecFor(host string) provider.EndpointSpec {
	return provider.EndpointSpec{
		Name:          EndpointStock,
		Method:        "GET",
		Host:          host,
		PathPattern:   PathStock,
		IsDestructive: false,
		IsPayment:     false,
		Provenance:    domain.ProvenanceHypothesis,
		SourceNote:    "synthetic fakesite fixture (PLAN Rev 7 T5.2); not a live capture; not fixture_verified",
	}
}

// defaultSpecs is the hypothesis-blocked spec set.
func defaultSpecs() []provider.EndpointSpec {
	return []provider.EndpointSpec{stockSpecFor(hypothesisHost)}
}
