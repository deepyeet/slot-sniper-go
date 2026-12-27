package domain_test

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"slot-sniper/internal/domain"
)

// enumCase adapts one closed enum type to string form so every enum
// gets identical coverage. expected is written out literally here,
// independently of the package's All* helpers, so adding a value to
// the package without updating All* (or vice versa) fails this test.
//
// tolerant is the fail-closed sentinel unknown wire strings decode
// to for outcome enums (FailureKind, GateKind, ObserveVerdict,
// AgentOutcome), or "" for closed-reject enums, where unknown
// strings are errors.
type enumCase struct {
	name          string
	expected      []string
	invalid       []string // extra invalid values, e.g. wrong case
	tolerant      string
	allFn         func() []string
	validate      func(string) error
	marshal       func(string) ([]byte, error)
	unmarshal     func([]byte) (string, error)
	stringFn      func(string) string
	marshalText   func(string) ([]byte, error)
	unmarshalText func([]byte) (string, error)
}

func stringsOf[T ~string](vals []T) []string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = string(v)
	}
	return out
}

func enumCaseFor[T ~string](
	name string,
	expected, invalid []string,
	tolerant string,
	allFn func() []T,
	validate func(T) error,
	marshal func(T) ([]byte, error),
	unmarshal func(*T, []byte) error,
	stringFn func(T) string,
	marshalText func(T) ([]byte, error),
	unmarshalText func(*T, []byte) error,
) enumCase {
	return enumCase{
		name:     name,
		expected: expected,
		invalid:  invalid,
		tolerant: tolerant,
		allFn:    func() []string { return stringsOf(allFn()) },
		validate: func(s string) error { return validate(T(s)) },
		marshal:  func(s string) ([]byte, error) { return marshal(T(s)) },
		unmarshal: func(data []byte) (string, error) {
			var v T
			err := unmarshal(&v, data)
			return string(v), err
		},
		stringFn:    func(s string) string { return stringFn(T(s)) },
		marshalText: func(s string) ([]byte, error) { return marshalText(T(s)) },
		unmarshalText: func(data []byte) (string, error) {
			var v T
			err := unmarshalText(&v, data)
			return string(v), err
		},
	}
}

func enumCases() []enumCase {
	return []enumCase{
		enumCaseFor("FailureKind",
			[]string{
				"none", "transient_net", "rate_limited", "slot_unavailable",
				"optimistic_race", "ambiguous_submit", "partial_effects",
				"auth_expired", "gate_triggered", "policy_blocked",
				"site_changed", "deadline_exceeded", "budget_exceeded",
				"fixture_unverified", "clock_unsynced", "unknown",
			},
			[]string{"NONE", "Transient_Net", "transient-net"},
			"unknown",
			domain.AllFailureKinds,
			domain.FailureKind.Validate,
			domain.FailureKind.MarshalJSON,
			(*domain.FailureKind).UnmarshalJSON,
			domain.FailureKind.String,
			domain.FailureKind.MarshalText,
			(*domain.FailureKind).UnmarshalText,
		),
		enumCaseFor("GateKind",
			[]string{"none", "captcha", "otp", "payment", "consent", "auth", "unknown"},
			[]string{"CAPTCHA", "Otp"},
			"unknown",
			domain.AllGateKinds,
			domain.GateKind.Validate,
			domain.GateKind.MarshalJSON,
			(*domain.GateKind).UnmarshalJSON,
			domain.GateKind.String,
			domain.GateKind.MarshalText,
			(*domain.GateKind).UnmarshalText,
		),
		enumCaseFor("RunKind",
			[]string{"book", "change", "verify_only"},
			[]string{"BOOK", "verify", "verify-only", "verifyonly", "mutate"},
			"",
			domain.AllRunKinds,
			domain.RunKind.Validate,
			domain.RunKind.MarshalJSON,
			(*domain.RunKind).UnmarshalJSON,
			domain.RunKind.String,
			domain.RunKind.MarshalText,
			(*domain.RunKind).UnmarshalText,
		),
		enumCaseFor("RunStatus",
			[]string{
				"pending", "running", "awaiting_approval", "needs_human",
				"verifying", "booked", "verified_clear", "failed",
				"cancelled_by_owner", "expired", "orphaned",
				"partial_effects_blocked", "change_slot_lost_needs_human",
			},
			[]string{"BOOKED", "Needs_Human", "canceled", "cancelled", "watching", "triggered"},
			"",
			domain.AllRunStatuses,
			domain.RunStatus.Validate,
			domain.RunStatus.MarshalJSON,
			(*domain.RunStatus).UnmarshalJSON,
			domain.RunStatus.String,
			domain.RunStatus.MarshalText,
			(*domain.RunStatus).UnmarshalText,
		),
		enumCaseFor("WatchLifecycle",
			[]string{"watching", "booked", "paused", "stand_down"},
			[]string{"WATCHING", "stand-down", "stopped"},
			"",
			domain.AllWatchLifecycles,
			domain.WatchLifecycle.Validate,
			domain.WatchLifecycle.MarshalJSON,
			(*domain.WatchLifecycle).UnmarshalJSON,
			domain.WatchLifecycle.String,
			domain.WatchLifecycle.MarshalText,
			(*domain.WatchLifecycle).UnmarshalText,
		),
		enumCaseFor("LeasePhase",
			[]string{"idle", "polling", "saga"},
			[]string{"IDLE", "poll", "running"},
			"",
			domain.AllLeasePhases,
			domain.LeasePhase.Validate,
			domain.LeasePhase.MarshalJSON,
			(*domain.LeasePhase).UnmarshalJSON,
			domain.LeasePhase.String,
			domain.LeasePhase.MarshalText,
			(*domain.LeasePhase).UnmarshalText,
		),
		enumCaseFor("Tier",
			[]string{"deterministic", "observe_act_cache", "agent_step", "human_pause"},
			[]string{"Deterministic", "agent-step", "human"},
			"",
			domain.AllTiers,
			domain.Tier.Validate,
			domain.Tier.MarshalJSON,
			(*domain.Tier).UnmarshalJSON,
			domain.Tier.String,
			domain.Tier.MarshalText,
			(*domain.Tier).UnmarshalText,
		),
		enumCaseFor("IdempotencyClass",
			[]string{"read", "idempotent_write", "once"},
			[]string{"READ", "write", "idempotent"},
			"",
			domain.AllIdempotencyClasses,
			domain.IdempotencyClass.Validate,
			domain.IdempotencyClass.MarshalJSON,
			(*domain.IdempotencyClass).UnmarshalJSON,
			domain.IdempotencyClass.String,
			domain.IdempotencyClass.MarshalText,
			(*domain.IdempotencyClass).UnmarshalText,
		),
		enumCaseFor("PolicyMode",
			[]string{"AUTO", "ASK", "NOTIFY"},
			[]string{"auto", "Ask", "notify"},
			"",
			domain.AllPolicyModes,
			domain.PolicyMode.Validate,
			domain.PolicyMode.MarshalJSON,
			(*domain.PolicyMode).UnmarshalJSON,
			domain.PolicyMode.String,
			domain.PolicyMode.MarshalText,
			(*domain.PolicyMode).UnmarshalText,
		),
		enumCaseFor("TermsPosture",
			[]string{"clear", "stale", "missing", "unclear"},
			[]string{"CLEAR", "ok"},
			"",
			domain.AllTermsPostures,
			domain.TermsPosture.Validate,
			domain.TermsPosture.MarshalJSON,
			(*domain.TermsPosture).UnmarshalJSON,
			domain.TermsPosture.String,
			domain.TermsPosture.MarshalText,
			(*domain.TermsPosture).UnmarshalText,
		),
		enumCaseFor("FixtureProvenance",
			[]string{"fixture_verified", "hypothesis", "bundle_sighting"},
			[]string{"verified", "Fixture_Verified"},
			"",
			domain.AllFixtureProvenances,
			domain.FixtureProvenance.Validate,
			domain.FixtureProvenance.MarshalJSON,
			(*domain.FixtureProvenance).UnmarshalJSON,
			domain.FixtureProvenance.String,
			domain.FixtureProvenance.MarshalText,
			(*domain.FixtureProvenance).UnmarshalText,
		),
		enumCaseFor("ObserveVerdict",
			[]string{
				"open_reservable", "open_not_reservable", "sold_out",
				"maybe_site_changed", "auth_required", "gate_blocked",
			},
			[]string{"open", "SOLD_OUT", "site_changed"},
			"maybe_site_changed",
			domain.AllObserveVerdicts,
			domain.ObserveVerdict.Validate,
			domain.ObserveVerdict.MarshalJSON,
			(*domain.ObserveVerdict).UnmarshalJSON,
			domain.ObserveVerdict.String,
			domain.ObserveVerdict.MarshalText,
			(*domain.ObserveVerdict).UnmarshalText,
		),
		enumCaseFor("ApprovalKind",
			[]string{"ask_book", "ask_change", "compile_down", "ask_spend", "flow_patch", "first_attempt"},
			[]string{"ASK_BOOK", "book", "compile-down"},
			"",
			domain.AllApprovalKinds,
			domain.ApprovalKind.Validate,
			domain.ApprovalKind.MarshalJSON,
			(*domain.ApprovalKind).UnmarshalJSON,
			domain.ApprovalKind.String,
			domain.ApprovalKind.MarshalText,
			(*domain.ApprovalKind).UnmarshalText,
		),
		enumCaseFor("ApprovalStatus",
			[]string{"pending", "approved", "denied", "expired"},
			[]string{"PENDING", "approve", "rejected"},
			"",
			domain.AllApprovalStatuses,
			domain.ApprovalStatus.Validate,
			domain.ApprovalStatus.MarshalJSON,
			(*domain.ApprovalStatus).UnmarshalJSON,
			domain.ApprovalStatus.String,
			domain.ApprovalStatus.MarshalText,
			(*domain.ApprovalStatus).UnmarshalText,
		),
		enumCaseFor("PauseStatus",
			[]string{"open", "resumed_by_owner", "expired", "cancelled"},
			[]string{"OPEN", "resumed", "canceled"},
			"",
			domain.AllPauseStatuses,
			domain.PauseStatus.Validate,
			domain.PauseStatus.MarshalJSON,
			(*domain.PauseStatus).UnmarshalJSON,
			domain.PauseStatus.String,
			domain.PauseStatus.MarshalText,
			(*domain.PauseStatus).UnmarshalText,
		),
		enumCaseFor("DriftLevel",
			[]string{"NOTICE", "LOUD"},
			[]string{"notice", "Loud", "quiet"},
			"",
			domain.AllDriftLevels,
			domain.DriftLevel.Validate,
			domain.DriftLevel.MarshalJSON,
			(*domain.DriftLevel).UnmarshalJSON,
			domain.DriftLevel.String,
			domain.DriftLevel.MarshalText,
			(*domain.DriftLevel).UnmarshalText,
		),
		enumCaseFor("AgentOutcome",
			[]string{
				"action_done", "need_human", "blocked",
				"budget_exceeded", "timed_out", "unknown",
			},
			[]string{"ACTION_DONE", "done", "timeout"},
			"unknown",
			domain.AllAgentOutcomes,
			domain.AgentOutcome.Validate,
			domain.AgentOutcome.MarshalJSON,
			(*domain.AgentOutcome).UnmarshalJSON,
			domain.AgentOutcome.String,
			domain.AgentOutcome.MarshalText,
			(*domain.AgentOutcome).UnmarshalText,
		),
	}
}

func TestEnumsClosedAndRoundTrip(t *testing.T) {
	invalidJSON := []string{
		`""`, `"bogus"`, `" none"`, `"none "`, `null`, ` null `, `123`,
		`true`, `{}`, `[]`, `"unterminated`, ` "bogus" `,
	}
	for _, tc := range enumCases() {
		t.Run(tc.name, func(t *testing.T) {
			all := tc.allFn()
			if len(all) != len(tc.expected) {
				t.Fatalf("All* returned %d values %v, want %d %v",
					len(all), all, len(tc.expected), tc.expected)
			}
			seen := make(map[string]bool, len(all))
			for i, want := range tc.expected {
				if all[i] != want {
					t.Errorf("All*[%d] = %q, want %q", i, all[i], want)
				}
				if seen[want] {
					t.Errorf("duplicate value %q in All*", want)
				}
				seen[want] = true

				if err := tc.validate(want); err != nil {
					t.Errorf("Validate(%q) = %v, want nil", want, err)
				}
				if got := tc.stringFn(want); got != want {
					t.Errorf("String(%q) = %q, want itself", want, got)
				}
				data, err := tc.marshal(want)
				if err != nil {
					t.Fatalf("MarshalJSON(%q) error: %v", want, err)
				}
				if string(data) != `"`+want+`"` {
					t.Errorf("MarshalJSON(%q) = %s, want %q", want, data, `"`+want+`"`)
				}
				got, err := tc.unmarshal(data)
				if err != nil {
					t.Fatalf("UnmarshalJSON(%s) error: %v", data, err)
				}
				if got != want {
					t.Errorf("round-trip = %q, want %q", got, want)
				}
				text, err := tc.marshalText(want)
				if err != nil {
					t.Fatalf("MarshalText(%q) error: %v", want, err)
				}
				if string(text) != want {
					t.Errorf("MarshalText(%q) = %q, want itself", want, text)
				}
				gotText, err := tc.unmarshalText(text)
				if err != nil {
					t.Fatalf("UnmarshalText(%q) error: %v", text, err)
				}
				if gotText != want {
					t.Errorf("text round-trip = %q, want %q", gotText, want)
				}
			}

			// All* must return a fresh copy.
			if len(all) > 0 {
				all[0] = "mutated"
				if again := tc.allFn(); again[0] == "mutated" {
					t.Error("All* returned a shared slice; mutation leaked")
				}
			}

			invalidValues := append([]string{"", "bogus"}, tc.invalid...)
			for _, bad := range invalidValues {
				if err := tc.validate(bad); err == nil {
					t.Errorf("Validate(%q) = nil, want error", bad)
				}
				if _, err := tc.marshal(bad); err == nil {
					t.Errorf("MarshalJSON(%q) = nil error, want error", bad)
				}
				if _, err := tc.marshalText(bad); err == nil {
					t.Errorf("MarshalText(%q) = nil error, want error", bad)
				}
				if got := tc.stringFn(bad); got != "<invalid>" {
					t.Errorf("String(%q) = %q, want <invalid> placeholder", bad, got)
				}
				quoted, _ := json.Marshal(bad)
				got, err := tc.unmarshal(quoted)
				if tc.tolerant != "" {
					if err != nil || got != tc.tolerant {
						t.Errorf("UnmarshalJSON(%s) = %q, %v; want sentinel %q, nil",
							quoted, got, err, tc.tolerant)
					}
				} else if err == nil {
					t.Errorf("UnmarshalJSON(%s) = nil error, want error", quoted)
				}
				gotText, err := tc.unmarshalText([]byte(bad))
				if tc.tolerant != "" {
					if err != nil || gotText != tc.tolerant {
						t.Errorf("UnmarshalText(%q) = %q, %v; want sentinel %q, nil",
							bad, gotText, err, tc.tolerant)
					}
				} else if err == nil {
					t.Errorf("UnmarshalText(%q) = nil error, want error", bad)
				}
			}
			for _, payload := range invalidJSON {
				// A JSON string payload is new vocabulary for a
				// tolerant outcome enum (sentinel, no error);
				// null and non-string payloads are malformed
				// and error for every enum.
				var s string
				isString := json.Unmarshal([]byte(payload), &s) == nil &&
					strings.TrimSpace(payload) != "null"
				got, err := tc.unmarshal([]byte(payload))
				if isString && tc.tolerant != "" {
					if err != nil || got != tc.tolerant {
						t.Errorf("UnmarshalJSON(%s) = %q, %v; want sentinel %q, nil",
							payload, got, err, tc.tolerant)
					}
				} else if err == nil {
					t.Errorf("UnmarshalJSON(%s) = nil error, want error", payload)
				}
			}
		})
	}
}

func TestEnumJSONInsideStruct(t *testing.T) {
	type payload struct {
		Kind   domain.FailureKind `json:"kind"`
		Gate   domain.GateKind    `json:"gate"`
		Status domain.RunStatus   `json:"status"`
	}
	var p payload
	if err := json.Unmarshal(
		[]byte(`{"kind":"rate_limited","gate":"otp","status":"needs_human"}`), &p,
	); err != nil {
		t.Fatalf("Unmarshal valid payload: %v", err)
	}
	if p.Kind != domain.FailureRateLimited || p.Gate != domain.GateOTP ||
		p.Status != domain.StatusNeedsHuman {
		t.Errorf("decoded %+v, want rate_limited/otp/needs_human", p)
	}
	// Unknown outcome vocabulary fails closed to the sentinel, not
	// to an unreadable payload.
	var tolerant payload
	if err := json.Unmarshal(
		[]byte(`{"kind":"brand_new_failure","gate":"","status":"pending"}`), &tolerant,
	); err != nil {
		t.Fatalf("Unmarshal unknown outcome payload: %v", err)
	}
	if tolerant.Kind != domain.FailureUnknown || tolerant.Gate != domain.GateUnknown {
		t.Errorf("decoded %+v, want unknown/unknown sentinels", tolerant)
	}
	if !tolerant.Kind.RequiresHuman() || !tolerant.Gate.RequiresHuman() {
		t.Error("sentinels must require a human")
	}
	for _, bad := range []string{
		`{"kind":"none","gate":"none","status":"bogus"}`,
		`{"kind":"none","gate":"none","status":null}`,
		`{"kind":"none","gate":"none","status":""}`,
		`{"kind":42,"gate":"none","status":"pending"}`,
		`{"kind":"none","gate":null,"status":"pending"}`,
		`{"kind":null,"gate":"none","status":"pending"}`,
	} {
		var q payload
		if err := json.Unmarshal([]byte(bad), &q); err == nil {
			t.Errorf("Unmarshal(%s) = nil error, want error", bad)
		}
	}
	// Marshaling an unset (zero-value) enum must fail, not emit "".
	if _, err := json.Marshal(payload{}); err == nil {
		t.Error("Marshal of zero-value enums = nil error, want error")
	}
}

// TestEnumMapKeys covers the TextMarshaler bundle at the JSON map
// boundary, which is asymmetric for string-kind types:
//
//   - Decoding a map key goes through UnmarshalText, so it gets the
//     same validation as struct fields (closed-reject keys error,
//     outcome-enum keys fail closed to the sentinel).
//   - Encoding a map key does not go through MarshalText:
//     encoding/json uses keys of any string type directly, so an
//     invalid key marshals verbatim and cannot be refused at the
//     type level. That is a documented stdlib limitation, pinned
//     here so a Go change that closes it fails this test and the
//     package doc gets revisited. The boundary rule it forces —
//     Validate every enum/SecretRef map key before marshaling — is
//     in the package doc; the assertions below show Validate and
//     the direct marshal methods do refuse the same values, and
//     that unmarshaling the emitted payload rejects them.
func TestEnumMapKeys(t *testing.T) {
	data, err := json.Marshal(map[domain.Tier]int{domain.TierAgentStep: 2})
	if err != nil {
		t.Fatalf("Marshal map[Tier]int: %v", err)
	}
	if string(data) != `{"agent_step":2}` {
		t.Errorf("Marshal map[Tier]int = %s, want {\"agent_step\":2}", data)
	}
	// Invalid Tier key: Validate and the direct marshal methods
	// refuse it, but json.Marshal of the map bypasses them and
	// emits the key verbatim. Never marshal such a map unvalidated.
	bogusTier := domain.Tier("bogus")
	if err := bogusTier.Validate(); err == nil {
		t.Error("Tier(bogus).Validate() = nil error, want error")
	}
	if _, err := bogusTier.MarshalText(); err == nil {
		t.Error("Tier(bogus).MarshalText() = nil error, want error")
	}
	if _, err := json.Marshal(bogusTier); err == nil {
		t.Error("Marshal invalid Tier value = nil error, want error")
	}
	data, err = json.Marshal(map[domain.Tier]int{bogusTier: 1})
	if err != nil {
		t.Fatalf("Marshal map with invalid Tier key: %v (stdlib now validates string-kind map keys? update package doc)", err)
	}
	if string(data) != `{"bogus":1}` {
		t.Errorf("Marshal map with invalid Tier key = %s, want verbatim {\"bogus\":1}", data)
	}
	var tiers map[domain.Tier]int
	if err := json.Unmarshal(data, &tiers); err == nil {
		t.Error("Unmarshal emitted invalid Tier key = nil error, want error")
	}

	var modes map[domain.PolicyMode]int
	if err := json.Unmarshal([]byte(`{"AUTO":1}`), &modes); err != nil {
		t.Fatalf("Unmarshal map[PolicyMode]int: %v", err)
	}
	if modes[domain.PolicyModeAuto] != 1 {
		t.Errorf("modes = %v, want AUTO:1", modes)
	}
	if err := json.Unmarshal([]byte(`{"bogus":1}`), &modes); err == nil {
		t.Error("Unmarshal map with bogus PolicyMode key = nil error, want error")
	}
	if err := json.Unmarshal([]byte(`{"":1}`), &modes); err == nil {
		t.Error("Unmarshal map with empty PolicyMode key = nil error, want error")
	}

	// Outcome-enum keys fail closed to the sentinel.
	var failures map[domain.FailureKind]int
	if err := json.Unmarshal([]byte(`{"brand_new":1,"none":2}`), &failures); err != nil {
		t.Fatalf("Unmarshal map[FailureKind]int: %v", err)
	}
	if failures[domain.FailureUnknown] != 1 || failures[domain.FailureNone] != 2 {
		t.Errorf("failures = %v, want unknown:1 none:2", failures)
	}

	var refs map[domain.SecretRef]int
	if err := json.Unmarshal([]byte(`{"ref:main":1}`), &refs); err != nil {
		t.Fatalf("Unmarshal map[SecretRef]int: %v", err)
	}
	if err := json.Unmarshal([]byte(`{"hunter2":1}`), &refs); err == nil {
		t.Error("Unmarshal map with literal SecretRef key = nil error, want error")
	}
	// Same stdlib bypass as Tier, with higher stakes: an unvalidated
	// literal cast to SecretRef would be emitted verbatim as a map
	// key, so Validate-before-marshal is a secrecy rule, not style.
	// Validate and the direct marshal methods do refuse it.
	literal := domain.SecretRef("hunter2")
	if err := literal.Validate(); err == nil {
		t.Error("SecretRef(hunter2).Validate() = nil error, want error")
	}
	if _, err := literal.MarshalText(); err == nil {
		t.Error("SecretRef(hunter2).MarshalText() = nil error, want error")
	}
	if _, err := json.Marshal(literal); err == nil {
		t.Error("Marshal literal SecretRef value = nil error, want error")
	}
	data, err = json.Marshal(map[domain.SecretRef]int{literal: 1})
	if err != nil {
		t.Fatalf("Marshal map with literal SecretRef key: %v (stdlib now validates string-kind map keys? update package doc)", err)
	}
	if string(data) != `{"hunter2":1}` {
		t.Errorf("Marshal map with literal SecretRef key = %s, want verbatim {\"hunter2\":1}", data)
	}
	if err := json.Unmarshal(data, &refs); err == nil {
		t.Error("Unmarshal emitted literal SecretRef key = nil error, want error")
	}
}

func TestUnmarshalFailureLeavesValueUnchanged(t *testing.T) {
	// Closed-reject enum: failed decode leaves the value alone.
	tier := domain.TierAgentStep
	if err := tier.UnmarshalJSON([]byte(`"bogus"`)); err == nil {
		t.Fatal("Tier UnmarshalJSON(bogus) = nil error, want error")
	}
	if tier != domain.TierAgentStep {
		t.Errorf("value changed on failed unmarshal: %q", tier)
	}
	if err := tier.UnmarshalText([]byte("bogus")); err == nil {
		t.Fatal("Tier UnmarshalText(bogus) = nil error, want error")
	}
	if tier != domain.TierAgentStep {
		t.Errorf("value changed on failed text unmarshal: %q", tier)
	}
	// Tolerant outcome enum: unknown string overwrites with the
	// sentinel; malformed payload errors and leaves the value alone.
	kind := domain.FailureRateLimited
	if err := kind.UnmarshalJSON([]byte(`"bogus"`)); err != nil {
		t.Fatalf("FailureKind UnmarshalJSON(bogus): %v", err)
	}
	if kind != domain.FailureUnknown {
		t.Errorf("FailureKind after unknown decode = %q, want unknown", kind)
	}
	if err := kind.UnmarshalJSON([]byte(`null`)); err == nil {
		t.Fatal("FailureKind UnmarshalJSON(null) = nil error, want error")
	}
	if kind != domain.FailureUnknown {
		t.Errorf("value changed on failed unmarshal: %q", kind)
	}
	ref, err := domain.ParseSecretRef("ref:weverse-main")
	if err != nil {
		t.Fatalf("ParseSecretRef: %v", err)
	}
	if err := ref.UnmarshalJSON([]byte(`"hunter2"`)); err == nil {
		t.Fatal("SecretRef UnmarshalJSON(literal) = nil error, want error")
	}
	if ref != "ref:weverse-main" {
		t.Errorf("SecretRef changed on failed unmarshal: %q", ref)
	}
	if err := ref.UnmarshalText([]byte("hunter2")); err == nil {
		t.Fatal("SecretRef UnmarshalText(literal) = nil error, want error")
	}
	if ref != "ref:weverse-main" {
		t.Errorf("SecretRef changed on failed text unmarshal: %q", ref)
	}
}

func TestFailureKindRequiresHumanExhaustive(t *testing.T) {
	// Every valid kind must appear here; the loop below fails if a
	// kind is added to the package without a decision recorded here.
	want := map[domain.FailureKind]bool{
		domain.FailureNone:              false,
		domain.FailureTransientNet:      false,
		domain.FailureRateLimited:       false,
		domain.FailureSlotUnavailable:   false,
		domain.FailureOptimisticRace:    false,
		domain.FailureAmbiguousSubmit:   true,
		domain.FailurePartialEffects:    true,
		domain.FailureAuthExpired:       true,
		domain.FailureGateTriggered:     true,
		domain.FailurePolicyBlocked:     false,
		domain.FailureSiteChanged:       true,
		domain.FailureDeadlineExceeded:  false,
		domain.FailureBudgetExceeded:    false,
		domain.FailureFixtureUnverified: false,
		domain.FailureClockUnsynced:     true,
		domain.FailureUnknown:           true,
	}
	all := domain.AllFailureKinds()
	if len(want) != len(all) {
		t.Fatalf("expectation map has %d entries, AllFailureKinds has %d", len(want), len(all))
	}
	for _, kind := range all {
		expected, ok := want[kind]
		if !ok {
			t.Errorf("no RequiresHuman expectation recorded for %q", kind)
			continue
		}
		if got := kind.RequiresHuman(); got != expected {
			t.Errorf("FailureKind(%q).RequiresHuman() = %v, want %v", kind, got, expected)
		}
	}
	// Invalid values fail closed.
	for _, bad := range []domain.FailureKind{"", "bogus", "NONE"} {
		if !bad.RequiresHuman() {
			t.Errorf("invalid FailureKind(%q).RequiresHuman() = false, want true", bad)
		}
	}
}

func TestGateKindRequiresHumanExhaustive(t *testing.T) {
	want := map[domain.GateKind]bool{
		domain.GateNone:    false,
		domain.GateCaptcha: true,
		domain.GateOTP:     true,
		domain.GatePayment: true,
		domain.GateConsent: true,
		domain.GateAuth:    true,
		domain.GateUnknown: true,
	}
	all := domain.AllGateKinds()
	if len(want) != len(all) {
		t.Fatalf("expectation map has %d entries, AllGateKinds has %d", len(want), len(all))
	}
	for _, gate := range all {
		expected, ok := want[gate]
		if !ok {
			t.Errorf("no RequiresHuman expectation recorded for %q", gate)
			continue
		}
		if got := gate.RequiresHuman(); got != expected {
			t.Errorf("GateKind(%q).RequiresHuman() = %v, want %v", gate, got, expected)
		}
	}
	for _, bad := range []domain.GateKind{"", "bogus", "CAPTCHA"} {
		if !bad.RequiresHuman() {
			t.Errorf("invalid GateKind(%q).RequiresHuman() = false, want true", bad)
		}
	}
}

func TestTierRankAndCanEscalate(t *testing.T) {
	wantRank := map[domain.Tier]int{
		domain.TierDeterministic:   0,
		domain.TierObserveActCache: 1,
		domain.TierAgentStep:       2,
		domain.TierHumanPause:      3,
	}
	all := domain.AllTiers()
	if len(wantRank) != len(all) {
		t.Fatalf("rank map has %d entries, AllTiers has %d", len(wantRank), len(all))
	}
	for _, tier := range all {
		rank, err := domain.TierRank(tier)
		if err != nil {
			t.Fatalf("TierRank(%q) error: %v", tier, err)
		}
		if rank != wantRank[tier] {
			t.Errorf("TierRank(%q) = %d, want %d", tier, rank, wantRank[tier])
		}
	}
	for _, bad := range []domain.Tier{"", "bogus"} {
		rank, err := domain.TierRank(bad)
		if err == nil {
			t.Errorf("TierRank(%q) = nil error, want error", bad)
		}
		if rank != -1 {
			t.Errorf("TierRank(%q) rank = %d, want -1 (never deterministic's 0)", bad, rank)
		}
	}

	// Full matrix: allowed iff rank(to) >= rank(from). Same-tier is
	// allowed (retry at the same tier is not a downgrade); every
	// downgrade, including human_pause -> deterministic, is rejected.
	for _, from := range all {
		for _, to := range all {
			want := wantRank[to] >= wantRank[from]
			if got := domain.CanEscalate(from, to); got != want {
				t.Errorf("CanEscalate(%q, %q) = %v, want %v", from, to, got, want)
			}
		}
	}
	if domain.CanEscalate(domain.TierHumanPause, domain.TierDeterministic) {
		t.Error("CanEscalate(human_pause, deterministic) = true, want false")
	}
	for _, pair := range [][2]domain.Tier{
		{"", domain.TierDeterministic},
		{domain.TierDeterministic, ""},
		{"bogus", "also-bogus"},
	} {
		if domain.CanEscalate(pair[0], pair[1]) {
			t.Errorf("CanEscalate(%q, %q) = true, want false for invalid tier", pair[0], pair[1])
		}
	}
}

func TestSelectEligibleSlot(t *testing.T) {
	floor := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	at := func(minutes int) time.Time {
		return floor.Add(time.Duration(minutes) * time.Minute)
	}
	tests := []struct {
		name  string
		slots []domain.Slot
		want  string // expected SlotID; "" means no eligible slot
	}{
		{name: "nil list", slots: nil, want: ""},
		{name: "empty list", slots: []domain.Slot{}, want: ""},
		{
			name:  "single eligible",
			slots: []domain.Slot{{SlotID: "a", StartsAt: at(30), Reservable: true}},
			want:  "a",
		},
		{
			name:  "exactly at floor rejected",
			slots: []domain.Slot{{SlotID: "a", StartsAt: floor, Reservable: true}},
			want:  "",
		},
		{
			name:  "before floor rejected",
			slots: []domain.Slot{{SlotID: "a", StartsAt: at(-1), Reservable: true}},
			want:  "",
		},
		{
			name: "one nanosecond after floor accepted",
			slots: []domain.Slot{
				{SlotID: "a", StartsAt: floor.Add(time.Nanosecond), Reservable: true},
			},
			want: "a",
		},
		{
			name: "capacity without reservable rejected",
			slots: []domain.Slot{
				{SlotID: "a", StartsAt: at(30), Capacity: 10, Reservable: false},
			},
			want: "",
		},
		{
			name: "reservable with zero capacity accepted",
			slots: []domain.Slot{
				{SlotID: "a", StartsAt: at(30), Capacity: 0, Reservable: true},
			},
			want: "a",
		},
		{
			name: "earliest eligible wins regardless of order",
			slots: []domain.Slot{
				{SlotID: "late", StartsAt: at(90), Reservable: true},
				{SlotID: "early", StartsAt: at(30), Reservable: true},
				{SlotID: "mid", StartsAt: at(60), Reservable: true},
			},
			want: "early",
		},
		{
			name: "tie broken by lexicographic SlotID",
			slots: []domain.Slot{
				{SlotID: "b", StartsAt: at(30), Reservable: true},
				{SlotID: "a", StartsAt: at(30), Reservable: true},
				{SlotID: "c", StartsAt: at(30), Reservable: true},
			},
			want: "a",
		},
		{
			name: "ineligible earlier slots skipped, floor never relaxed",
			slots: []domain.Slot{
				{SlotID: "at-floor", StartsAt: floor, Reservable: true},
				{SlotID: "not-reservable", StartsAt: at(10), Capacity: 5, Reservable: false},
				{SlotID: "eligible", StartsAt: at(45), Reservable: true},
			},
			want: "eligible",
		},
		{
			name: "all ineligible returns none",
			slots: []domain.Slot{
				{SlotID: "a", StartsAt: at(-30), Reservable: true},
				{SlotID: "b", StartsAt: at(30), Capacity: 3, Reservable: false},
			},
			want: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := domain.SelectEligibleSlot(tc.slots, floor)
			if tc.want == "" {
				if ok {
					t.Fatalf("SelectEligibleSlot = (%+v, true), want no eligible slot", got)
				}
				return
			}
			if !ok {
				t.Fatalf("SelectEligibleSlot = no eligible slot, want %q", tc.want)
			}
			if got.SlotID != tc.want {
				t.Errorf("SelectEligibleSlot SlotID = %q, want %q", got.SlotID, tc.want)
			}
		})
	}
}

func TestParseSecretRef(t *testing.T) {
	valid := []struct {
		in   string
		name string
	}{
		{"ref:a", "a"},
		{"ref:0", "0"},
		{"ref:weverse-main", "weverse-main"},
		{"ref:acct.1_password-2", "acct.1_password-2"},
		{"ref:" + strings.Repeat("a", 64), strings.Repeat("a", 64)},
		// Trailing dot/underscore/hyphen are permitted by the
		// specified pattern [a-z0-9][a-z0-9._-]{0,63}.
		{"ref:a.", "a."},
		{"ref:a-", "a-"},
	}
	for _, tc := range valid {
		ref, err := domain.ParseSecretRef(tc.in)
		if err != nil {
			t.Errorf("ParseSecretRef(%q) error: %v", tc.in, err)
			continue
		}
		if ref.String() != tc.in {
			t.Errorf("ParseSecretRef(%q).String() = %q", tc.in, ref.String())
		}
		if ref.Name() != tc.name {
			t.Errorf("ParseSecretRef(%q).Name() = %q, want %q", tc.in, ref.Name(), tc.name)
		}
		if err := ref.Validate(); err != nil {
			t.Errorf("SecretRef(%q).Validate() = %v, want nil", tc.in, err)
		}
		data, err := json.Marshal(ref)
		if err != nil {
			t.Fatalf("Marshal SecretRef(%q): %v", tc.in, err)
		}
		if string(data) != `"`+tc.in+`"` {
			t.Errorf("Marshal SecretRef = %s, want %q", data, `"`+tc.in+`"`)
		}
		var back domain.SecretRef
		if err := json.Unmarshal(data, &back); err != nil {
			t.Fatalf("Unmarshal SecretRef(%s): %v", data, err)
		}
		if back != ref {
			t.Errorf("SecretRef round-trip = %q, want %q", back, ref)
		}
	}

	invalid := []string{
		"",
		"ref:",
		"ref",
		"REF:abc",
		"ref:ABC",
		"ref:-abc",
		"ref:.abc",
		"ref:_abc",
		"ref:a b",
		"ref:a/b",
		"ref:a:b",
		"ref:a@b",
		" ref:abc",
		"ref:abc ",
		"ref:" + strings.Repeat("a", 65),
		// Literal-looking credential values must be rejected, and
		// must not be echoed in the error.
		"hunter2",
		"password=hunter2",
		"Bearer abcdef0123456789",
		"tskey-api-abcdef0123456789",
	}
	for _, in := range invalid {
		ref, err := domain.ParseSecretRef(in)
		if err == nil {
			t.Errorf("ParseSecretRef(%q) = %q, nil error; want error", in, ref)
			continue
		}
		if in != "" && strings.Contains(err.Error(), in) {
			t.Errorf("ParseSecretRef error echoes rejected input %q: %v", in, err)
		}
		if err := domain.SecretRef(in).Validate(); err == nil {
			t.Errorf("SecretRef(%q).Validate() = nil, want error", in)
		}
		if _, err := domain.SecretRef(in).MarshalJSON(); err == nil {
			t.Errorf("SecretRef(%q).MarshalJSON() = nil error, want error", in)
		}
		if name := domain.SecretRef(in).Name(); name != "" {
			t.Errorf("invalid SecretRef(%q).Name() = %q, want empty", in, name)
		}
	}

	for _, payload := range []string{`null`, `123`, `true`, `{}`, `[]`, `""`, `"hunter2"`} {
		var ref domain.SecretRef
		err := ref.UnmarshalJSON([]byte(payload))
		if err == nil {
			t.Errorf("SecretRef UnmarshalJSON(%s) = nil error, want error", payload)
			continue
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("SecretRef UnmarshalJSON error echoes input: %v", err)
		}
	}
}

func TestFakeClock(t *testing.T) {
	jst := time.FixedZone("JST", 9*60*60)
	start := time.Date(2026, 12, 20, 15, 0, 0, 0, jst)
	clock := domain.NewFakeClock(start)

	now := clock.Now()
	if now.Location() != time.UTC {
		t.Errorf("FakeClock.Now location = %v, want UTC", now.Location())
	}
	if !now.Equal(start) {
		t.Errorf("FakeClock.Now = %v, want instant %v", now, start)
	}
	// Frozen until advanced.
	if !clock.Now().Equal(now) {
		t.Error("FakeClock moved without Advance/Set")
	}

	advanced := clock.Advance(90 * time.Minute)
	if !advanced.Equal(start.Add(90 * time.Minute)) {
		t.Errorf("Advance returned %v, want %v", advanced, start.Add(90*time.Minute))
	}
	if !clock.Now().Equal(advanced) {
		t.Errorf("Now after Advance = %v, want %v", clock.Now(), advanced)
	}

	reset := time.Date(2027, 1, 1, 0, 0, 0, 0, jst)
	if got := clock.Set(reset); !got.Equal(reset) || got.Location() != time.UTC {
		t.Errorf("Set returned %v (%v), want %v in UTC", got, got.Location(), reset)
	}
	if !clock.Now().Equal(reset) {
		t.Errorf("Now after Set = %v, want %v", clock.Now(), reset)
	}
}

func TestFakeClockConcurrentAdvance(t *testing.T) {
	start := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	clock := domain.NewFakeClock(start)
	const goroutines = 8
	const steps = 100
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < steps; i++ {
				clock.Advance(time.Second)
				_ = clock.Now()
			}
		}()
	}
	wg.Wait()
	want := start.Add(goroutines * steps * time.Second)
	if got := clock.Now(); !got.Equal(want) {
		t.Errorf("Now after concurrent Advance = %v, want %v", got, want)
	}
}

func TestRealClock(t *testing.T) {
	var clock domain.Clock = domain.RealClock{}
	before := time.Now().UTC()
	now := clock.Now()
	after := time.Now().UTC()
	if now.Location() != time.UTC {
		t.Errorf("RealClock.Now location = %v, want UTC", now.Location())
	}
	if now.Before(before) || now.After(after) {
		t.Errorf("RealClock.Now = %v, want within [%v, %v]", now, before, after)
	}
}

func TestRealMonotonicClock(t *testing.T) {
	var clock domain.MonotonicClock = domain.NewRealMonotonicClock()
	first := clock.NowMono()
	if first < 0 {
		t.Errorf("NowMono = %v, want >= 0", first)
	}
	// Monotonic readings never decrease, however little real time
	// passes between them; no sleeping needed to pin that.
	for i := 0; i < 100; i++ {
		next := clock.NowMono()
		if next < first {
			t.Fatalf("NowMono decreased: %v then %v", first, next)
		}
		first = next
	}
	// The zero value is safe and reports 0 rather than a saturated
	// duration from a zero base time.
	var zero domain.RealMonotonicClock
	if got := zero.NowMono(); got != 0 {
		t.Errorf("zero RealMonotonicClock NowMono = %v, want 0", got)
	}
	// A clock constructed later starts near its own origin, not at
	// the first clock's elapsed reading: only differences within
	// one clock are meaningful.
	later := domain.NewRealMonotonicClock()
	if got := later.NowMono(); got < 0 || got > time.Minute {
		t.Errorf("fresh RealMonotonicClock NowMono = %v, want small >= 0", got)
	}
}

func TestFakeMonotonicClock(t *testing.T) {
	var clock domain.MonotonicClock = domain.NewFakeMonotonicClock(5 * time.Second)
	fake := clock.(*domain.FakeMonotonicClock)
	if got := clock.NowMono(); got != 5*time.Second {
		t.Errorf("NowMono = %v, want 5s", got)
	}
	// Frozen until advanced, and independent of any wall clock.
	if got := clock.NowMono(); got != 5*time.Second {
		t.Errorf("NowMono moved without Advance: %v", got)
	}
	if got := fake.Advance(90 * time.Second); got != 95*time.Second {
		t.Errorf("Advance returned %v, want 95s", got)
	}
	// Monotonic time cannot move backwards: a negative advance is
	// ignored, so a wall jump simulated on a FakeClock can never
	// leak into monotonic elapsed math.
	if got := fake.Advance(-time.Hour); got != 95*time.Second {
		t.Errorf("Advance(-1h) = %v, want unchanged 95s", got)
	}
	if got := domain.NewFakeMonotonicClock(-time.Second).NowMono(); got != 0 {
		t.Errorf("negative start NowMono = %v, want clamped 0", got)
	}
}

func TestFakeMonotonicClockConcurrentAdvance(t *testing.T) {
	clock := domain.NewFakeMonotonicClock(0)
	const goroutines = 8
	const steps = 100
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < steps; i++ {
				clock.Advance(time.Second)
				_ = clock.NowMono()
			}
		}()
	}
	wg.Wait()
	want := time.Duration(goroutines*steps) * time.Second
	if got := clock.NowMono(); got != want {
		t.Errorf("NowMono after concurrent Advance = %v, want %v", got, want)
	}
}
