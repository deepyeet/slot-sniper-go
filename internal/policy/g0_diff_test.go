package policy_test

import (
	"testing"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/policy"
)

// G0: constraint narrowing tightens, widening loosens.
func TestClassifyDiffConstraintsTighteningVsLoosening(t *testing.T) {
	with := func(c *domain.SlotConstraints) *domain.PolicySpec {
		p := basePolicy()
		p.Watches[0].Constraints = c
		return p
	}
	full := func() *domain.SlotConstraints {
		return &domain.SlotConstraints{
			DatesJST:         []string{"2027-03-10", "2027-03-11"},
			PartySize:        6,
			AllowedSeatTypes: []string{"counter", "table"},
			EarliestTimeJST:  "10:00",
			LatestTimeJST:    "20:00",
			MaxTotalMinor:    30000,
			Currency:         "JPY",
		}
	}
	cases := []struct {
		name string
		oldC *domain.SlotConstraints
		newC *domain.SlotConstraints
		want policy.DiffResult
	}{
		{"nil to nil", nil, nil, diffNone},
		{"nil to zero", nil, &domain.SlotConstraints{}, diffNone},
		{"impose dates", nil, &domain.SlotConstraints{DatesJST: []string{"2027-03-10"}}, diffTight},
		{"clear dates", &domain.SlotConstraints{DatesJST: []string{"2027-03-10"}}, nil, diffLoose},
		{"narrow dates", full(), func() *domain.SlotConstraints { c := full(); c.DatesJST = c.DatesJST[:1]; return c }(), diffTight},
		{"widen dates", func() *domain.SlotConstraints { c := full(); c.DatesJST = c.DatesJST[:1]; return c }(), full(), diffLoose},
		{"swap dates", full(), func() *domain.SlotConstraints {
			c := full()
			c.DatesJST = []string{"2027-03-11", "2027-03-12"}
			return c
		}(), diffTightLoose},
		{"narrow seats", full(), func() *domain.SlotConstraints { c := full(); c.AllowedSeatTypes = []string{"table"}; return c }(), diffTight},
		{"later earliest", full(), func() *domain.SlotConstraints { c := full(); c.EarliestTimeJST = "12:00"; return c }(), diffTight},
		{"earlier latest", full(), func() *domain.SlotConstraints { c := full(); c.LatestTimeJST = "18:00"; return c }(), diffTight},
		{"clear latest", full(), func() *domain.SlotConstraints { c := full(); c.LatestTimeJST = ""; return c }(), diffLoose},
		{"lower max", full(), func() *domain.SlotConstraints { c := full(); c.MaxTotalMinor = 20000; return c }(), diffTight},
		{"raise max", full(), func() *domain.SlotConstraints { c := full(); c.MaxTotalMinor = 40000; return c }(), diffLoose},
		{"impose max", func() *domain.SlotConstraints { c := full(); c.MaxTotalMinor = 0; return c }(), full(), diffTight},
		{"currency change", full(), func() *domain.SlotConstraints { c := full(); c.Currency = "USD"; return c }(), diffLoose},
		{"book only on", full(), func() *domain.SlotConstraints { c := full(); c.BookOnly = true; return c }(), diffTight},
		{"allow goods on", full(), func() *domain.SlotConstraints { c := full(); c.AllowGoods = true; return c }(), diffLoose},
		{"allow goods off", func() *domain.SlotConstraints { c := full(); c.AllowGoods = true; return c }(), full(), diffTight},
		{"impose party", func() *domain.SlotConstraints { c := full(); c.PartySize = 0; return c }(), full(), diffTight},
		{"change party", full(), func() *domain.SlotConstraints { c := full(); c.PartySize = 4; return c }(), diffLoose},
	}
	for _, tc := range cases {
		if got := policy.ClassifyDiff(with(tc.oldC), with(tc.newC)); got != tc.want {
			t.Errorf("%s: ClassifyDiff = %+v, want %+v", tc.name, got, tc.want)
		}
	}
	// Email identity ref change is directionless loosening.
	oldP, newP := basePolicy(), basePolicy()
	newP.Watches[0].EmailSecretRef = "ref:cafe-email"
	if got := policy.ClassifyDiff(oldP, newP); got != diffLoose {
		t.Errorf("email ref change = %+v, want loosening", got)
	}
}
