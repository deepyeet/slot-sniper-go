package provider_test

import (
	"context"
	"errors"
	"testing"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/provider"
)

func TestMapHTTPOutcomeStructured(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		gateHeader string
		redirect   string
		errCode    string
		afterOnce  bool
		wantFail   domain.FailureKind
		wantGate   domain.GateKind
	}{
		{"ok", 200, "", "/weversejp/benefits", "", false, domain.FailureNone, domain.GateNone},
		{"gate page 200 captcha", 200, "captcha", "", "", false, domain.FailureGateTriggered, domain.GateCaptcha},
		{"gate header unknown fails closed", 200, "bogus", "", "", false, domain.FailureGateTriggered, domain.GateUnknown},
		{"gate header none contradictory", 200, "none", "", "", false, domain.FailureGateTriggered, domain.GateUnknown},
		{"auth header", 401, "auth", "", "", false, domain.FailureAuthExpired, domain.GateAuth},
		{"bare 401", 401, "", "", "", false, domain.FailureAuthExpired, domain.GateAuth},
		{"bare 403 unknown gate", 403, "", "", "", false, domain.FailureGateTriggered, domain.GateUnknown},
		{"otp redirect", 302, "", "/otp", "", false, domain.FailureGateTriggered, domain.GateOTP},
		{"payment redirect", 302, "", "/checkout/pay", "", false, domain.FailureGateTriggered, domain.GatePayment},
		{"consent redirect", 302, "", "/consent", "", false, domain.FailureGateTriggered, domain.GateConsent},
		{"login redirect", 302, "", "/weversejp/login", "", false, domain.FailureAuthExpired, domain.GateAuth},
		{"other redirect site changed", 302, "", "/elsewhere", "", false, domain.FailureSiteChanged, domain.GateNone},
		{"slot unavailable code", 409, "", "", "slot_unavailable", true, domain.FailureSlotUnavailable, domain.GateNone},
		{"already held code", 409, "", "", "already_held", true, domain.FailureSlotUnavailable, domain.GateNone},
		{"race code", 409, "", "", "optimistic_race", true, domain.FailureOptimisticRace, domain.GateNone},
		{"partial code", 500, "", "", "partial_effect_err", true, domain.FailurePartialEffects, domain.GateNone},
		{"unknown code falls to status", 409, "", "", "whatever", true, domain.FailureSlotUnavailable, domain.GateNone},
		{"rate limited", 429, "", "", "", false, domain.FailureRateLimited, domain.GateNone},
		{"5xx read transient", 500, "", "", "", false, domain.FailureTransientNet, domain.GateNone},
		{"5xx after once ambiguous", 500, "", "", "", true, domain.FailureAmbiguousSubmit, domain.GateNone},
		{"504 after once ambiguous", 504, "", "", "", true, domain.FailureAmbiguousSubmit, domain.GateNone},
		{"404 slot unavailable", 404, "", "", "", true, domain.FailureSlotUnavailable, domain.GateNone},
		{"400 site changed", 400, "", "", "", false, domain.FailureSiteChanged, domain.GateNone},
		{"zero status unknown", 0, "", "", "", false, domain.FailureUnknown, domain.GateUnknown},
		{"header beats error code", 403, "otp", "", "slot_unavailable", true, domain.FailureGateTriggered, domain.GateOTP},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fail, gate := provider.MapHTTPOutcomeWithErrorCode(tc.status, tc.gateHeader, tc.redirect, tc.errCode, tc.afterOnce)
			if fail != tc.wantFail || gate != tc.wantGate {
				t.Errorf("got (%s,%s), want (%s,%s)", fail, gate, tc.wantFail, tc.wantGate)
			}
		})
	}
}

func TestMapDOMGateMarkers(t *testing.T) {
	if got := provider.MapDOMGateMarkers(nil); got != domain.GateNone {
		t.Errorf("empty = %s, want none", got)
	}
	if got := provider.MapDOMGateMarkers([]string{"auth", "otp", "captcha"}); got != domain.GateCaptcha {
		t.Errorf("precedence = %s, want captcha", got)
	}
	if got := provider.MapDOMGateMarkers([]string{"payment", "captcha"}); got != domain.GatePayment {
		t.Errorf("precedence = %s, want payment", got)
	}
	if got := provider.MapDOMGateMarkers([]string{"bogus"}); got != domain.GateUnknown {
		t.Errorf("unknown marker = %s, want unknown", got)
	}
	markers := provider.ExtractDOMGateMarkers([]byte(`<main data-gate="otp"><div data-gate="auth"></div>prose captcha</main>`))
	if len(markers) != 2 || markers[0] != "otp" || markers[1] != "auth" {
		t.Errorf("markers = %v, want [otp auth]", markers)
	}
}

func TestRequestBuilderProvenanceGate(t *testing.T) {
	synthetic := provider.EndpointSpec{
		Name: "reserve", Method: "POST", Host: "127.0.0.1:1234",
		PathPattern: "/api/reserve", Provenance: domain.ProvenanceHypothesis,
		SourceNote: "synthetic",
	}
	if _, err := provider.NewRequestBuilder("http://127.0.0.1:1234", synthetic); !errors.Is(err, provider.ErrFixtureUnverified) {
		t.Fatalf("synthetic spec err = %v, want ErrFixtureUnverified", err)
	}
	verified := synthetic
	verified.Provenance = domain.ProvenanceFixtureVerified
	verified.PathPattern = "/api/v1/reservations/{held_id}"
	verified.Method = "DELETE"
	rb, err := provider.NewRequestBuilder("http://127.0.0.1:1234", verified)
	if err != nil {
		t.Fatalf("verified spec: %v", err)
	}
	req, err := rb.Build(context.Background(), domain.StepParams{EndpointName: "reserve", HeldID: "held-1"})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if req.URL.Path != "/api/v1/reservations/held-1" || req.Method != "DELETE" {
		t.Errorf("req = %s %s", req.Method, req.URL.Path)
	}
	if _, err := rb.Build(context.Background(), domain.StepParams{EndpointName: "other", HeldID: "held-1"}); err == nil {
		t.Error("endpoint mismatch Build succeeded, want error")
	}
	if _, err := rb.Build(context.Background(), domain.StepParams{EndpointName: "reserve"}); err == nil {
		t.Error("missing held_id Build succeeded, want error")
	}
	if _, err := provider.NewRequestBuilder("http://127.0.0.1:9999", verified); err == nil {
		t.Error("host mismatch builder succeeded, want error")
	}
	if _, err := provider.NewRequestBuilder("http://example.com", verified); err == nil {
		t.Error("non-loopback http builder succeeded, want error")
	}
	// T5.1-B1: engine-shaped params carry the step key ("book"),
	// not the endpoint name ("reserve"); the explicit mapping
	// builds, an unmapped step still fails closed.
	reserve := provider.EndpointSpec{
		Name: "reserve", Method: "POST", Host: "127.0.0.1:1234",
		PathPattern: "/api/reserve", Provenance: domain.ProvenanceFixtureVerified,
		SourceNote: "capture",
	}
	rbBook, err := provider.NewRequestBuilderForStep("http://127.0.0.1:1234", reserve, "book")
	if err != nil {
		t.Fatalf("NewRequestBuilderForStep: %v", err)
	}
	req, err = rbBook.Build(context.Background(),
		domain.StepParams{EndpointName: "book", TargetSlotID: "slot-1", Quantity: 1})
	if err != nil || req.Method != "POST" || req.URL.Path != "/api/reserve" {
		t.Errorf("book-params Build = %v, %v; want POST /api/reserve", req, err)
	}
	if _, err := rbBook.Build(context.Background(),
		domain.StepParams{EndpointName: "delete_held", HeldID: "held-1"}); err == nil {
		t.Error("unmapped step Build succeeded, want error")
	}
	// Synthetic allowance is loopback-only and keeps hypothesis.
	synth := reserve
	synth.Provenance = domain.ProvenanceHypothesis
	rbSynth, err := provider.NewLoopbackSyntheticRequestBuilder("http://127.0.0.1:1234", synth, "book")
	if err != nil {
		t.Fatalf("synthetic loopback builder: %v", err)
	}
	if rbSynth.Spec().Provenance != domain.ProvenanceHypothesis {
		t.Error("synthetic builder upgraded provenance")
	}
	if _, err := rbSynth.Build(context.Background(),
		domain.StepParams{EndpointName: "book", TargetSlotID: "slot-1"}); err != nil {
		t.Errorf("synthetic book Build: %v", err)
	}
	if _, err := provider.NewLoopbackSyntheticRequestBuilder("https://example.com", synth, "book"); err == nil {
		t.Error("synthetic builder accepted non-loopback host")
	}
	if _, err := provider.NewLoopbackSyntheticRequestBuilder("http://127.0.0.1:1234", reserve, "book"); err == nil {
		t.Error("synthetic builder accepted fixture-verified spec")
	}
}

func TestNormalizeFailClosed(t *testing.T) {
	r := provider.StepResult{OK: true, Failure: "bogus", Gate: "bogus"}.Normalize()
	if r.OK || r.Failure != domain.FailureUnknown || r.Gate != domain.GateUnknown {
		t.Errorf("StepResult.Normalize = %+v", r)
	}
	o := provider.Observation{Verdict: domain.ObserveOpenReservable, Gate: domain.GateOTP}.Normalize()
	if o.Verdict != domain.ObserveGateBlocked {
		t.Errorf("Observation.Normalize verdict = %s, want gate_blocked", o.Verdict)
	}
}
