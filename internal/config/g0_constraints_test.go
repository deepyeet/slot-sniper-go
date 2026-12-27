package config_test

import (
	"testing"

	"slot-sniper/internal/config"
)

// G0: a v2 policy.toml loads identically (no constraints), and the
// additive [watches.constraints] table + email_secret_ref decode.
func TestLoadPolicyConstraintsAdditive(t *testing.T) {
	base, baseHash, err := config.LoadPolicy(write(t, validPolicy))
	if err != nil {
		t.Fatal(err)
	}
	if base.Watches[0].Constraints != nil || base.Watches[0].EmailSecretRef != "" {
		t.Errorf("v2 policy gained constraints/ref: %+v", base.Watches[0])
	}
	body := validPolicy + `
email_secret_ref = "ref:cafe-email"

[watches.constraints]
dates_jst = ["2027-03-10", "2027-03-11"]
party_size = 6
allowed_seat_types = ["table"]
earliest_time_jst = "10:00"
latest_time_jst = "20:00"
max_total_minor = 30000
currency = "JPY"
book_only = true
`
	policy, hash, err := config.LoadPolicy(write(t, body))
	if err != nil {
		t.Fatalf("LoadPolicy with constraints: %v", err)
	}
	c := policy.Watches[0].Constraints
	if c == nil || c.PartySize != 6 || len(c.DatesJST) != 2 || !c.BookOnly ||
		policy.Watches[0].EmailSecretRef != "ref:cafe-email" {
		t.Errorf("decoded watch = %+v constraints %+v", policy.Watches[0], c)
	}
	if hash == baseHash {
		t.Error("constraints did not change policy hash")
	}
}
