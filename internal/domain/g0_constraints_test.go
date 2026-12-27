package domain_test

import (
	"testing"

	"slot-sniper/internal/domain"
)

// G0 (docs/GATES_AND_FLOWS.md §5.2): additive WatchSpec constraints.
func TestWatchSpecConstraintsValidateAndUniqueCafeEmailRef(t *testing.T) {
	good := &domain.SlotConstraints{
		DatesJST:         []string{"2027-03-10", "2027-03-11"},
		PartySize:        6,
		AllowedSeatTypes: []string{"table"},
		EarliestTimeJST:  "10:00",
		LatestTimeJST:    "20:00",
		MaxTotalMinor:    30000,
		Currency:         "JPY",
		BookOnly:         true,
	}
	if err := good.Validate(); err != nil {
		t.Fatalf("good constraints rejected: %v", err)
	}
	var nilC *domain.SlotConstraints
	if err := nilC.Validate(); err != nil {
		t.Fatalf("nil constraints rejected: %v", err)
	}
	bad := []struct {
		name string
		c    domain.SlotConstraints
	}{
		{"unsorted dates", domain.SlotConstraints{DatesJST: []string{"2027-03-11", "2027-03-10"}}},
		{"duplicate dates", domain.SlotConstraints{DatesJST: []string{"2027-03-10", "2027-03-10"}}},
		{"malformed date", domain.SlotConstraints{DatesJST: []string{"2027-1-10"}}},
		{"impossible date", domain.SlotConstraints{DatesJST: []string{"2027-02-30"}}},
		{"negative party", domain.SlotConstraints{PartySize: -1}},
		{"duplicate seat", domain.SlotConstraints{AllowedSeatTypes: []string{"a", "a"}}},
		{"empty seat", domain.SlotConstraints{AllowedSeatTypes: []string{""}}},
		{"bad earliest", domain.SlotConstraints{EarliestTimeJST: "9:00"}},
		{"bad latest", domain.SlotConstraints{LatestTimeJST: "24:00"}},
		{"inverted times", domain.SlotConstraints{EarliestTimeJST: "20:00", LatestTimeJST: "10:00"}},
		{"negative max", domain.SlotConstraints{MaxTotalMinor: -1, Currency: "JPY"}},
		{"max without currency", domain.SlotConstraints{MaxTotalMinor: 100}},
		{"bad currency", domain.SlotConstraints{MaxTotalMinor: 100, Currency: "jpy"}},
		{"bookonly+goods", domain.SlotConstraints{BookOnly: true, AllowGoods: true}},
	}
	for _, tc := range bad {
		c := tc.c
		if err := c.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil, want error", tc.name)
		}
	}

	// Payment-secret refs are refused as email identity refs;
	// ordinary identity refs pass; lookalike names do not trip.
	for ref, wantPayment := range map[domain.SecretRef]bool{
		"ref:payment-card": true,
		"ref:cafe.payment": true,
		"ref:card":         true,
		"ref:cafe-email":   false,
		"ref:paymentx":     false,
		"ref:discard-pile": false,
		"not-a-ref":        false,
	} {
		if got := domain.IsPaymentSecretRef(ref); got != wantPayment {
			t.Errorf("IsPaymentSecretRef(%q) = %v, want %v", ref, got, wantPayment)
		}
	}
	p := validPolicy()
	p.Watches[0].EmailSecretRef = "ref:payment-card"
	if err := p.Validate(); err == nil {
		t.Error("policy with payment email_secret_ref validated, want error")
	}

	// One enabled example_cafe watch per email identity.
	cafe := validPolicy()
	cafe.Terms["example_cafe"] = cafe.Terms["provider-a"]
	for i := range cafe.Watches {
		cafe.Watches[i].Provider = "example_cafe"
		cafe.Watches[i].Enabled = true
		cafe.Watches[i].EmailSecretRef = "ref:cafe-email"
		cafe.Watches[i].GlobalQuotaCap = 0 // quota irrelevant here
	}
	if err := cafe.Validate(); err == nil {
		t.Error("two enabled cafe watches sharing email ref validated, want error")
	}
	cafe.Watches[1].Enabled = false
	if err := cafe.Validate(); err != nil {
		t.Errorf("disabled second cafe watch rejected: %v", err)
	}
	cafe.Watches[1].Enabled = true
	cafe.Watches[1].EmailSecretRef = "ref:other-email"
	if err := cafe.Validate(); err != nil {
		t.Errorf("distinct email refs rejected: %v", err)
	}

	// Canonical hash: constraints bind; nil vs zero constraints are
	// identical; seat order does not matter.
	base := validPolicy()
	baseHash, err := base.CanonicalHash()
	if err != nil {
		t.Fatal(err)
	}
	zero := validPolicy()
	zero.Watches[0].Constraints = &domain.SlotConstraints{}
	if h, err := zero.CanonicalHash(); err != nil || h != baseHash {
		t.Errorf("zero constraints hash = %q (%v), want base %q", h, err, baseHash)
	}
	withC := validPolicy()
	c1 := *good
	withC.Watches[0].Constraints = &c1
	h1, err := withC.CanonicalHash()
	if err != nil {
		t.Fatal(err)
	}
	if h1 == baseHash {
		t.Error("constraints did not change CanonicalHash")
	}
	withC2 := validPolicy()
	c2 := *good
	c2.AllowedSeatTypes = []string{"table"}
	withC2.Watches[0].Constraints = &c2
	if h2, err := withC2.CanonicalHash(); err != nil || h2 != h1 {
		t.Errorf("same constraints hash = %q (%v), want %q", h2, err, h1)
	}
}
