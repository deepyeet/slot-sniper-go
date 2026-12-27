package weversejp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
	"slot-sniper/internal/provider"
	"slot-sniper/internal/provider/weversejp"
	"slot-sniper/internal/testutil/fakesite"
)

var floor = time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)

func watch() provider.WatchTarget {
	return provider.WatchTarget{WatchID: "watch-1", AccountID: "acct-1", TargetKey: "event-1", FloorAt: floor}
}

func slot(id string, starts time.Time, capacity int, reservable bool) domain.Slot {
	return domain.Slot{SlotID: id, EventKey: "event-1", StartsAt: starts, Capacity: capacity, Reservable: reservable, Zone: "A"}
}

func newProvider(t *testing.T, site *fakesite.Server, cookie *http.Cookie) *weversejp.Provider {
	t.Helper()
	u, err := url.Parse(site.URL())
	if err != nil {
		t.Fatal(err)
	}
	gate, err := driver.NewPolicyGate(
		provider.ToEndpointRules(weversejp.EndpointSpecs(u.Host)), nil, true)
	if err != nil {
		t.Fatalf("NewPolicyGate: %v", err)
	}
	p, err := weversejp.NewFakeSite(site.URL(), gate, cookie)
	if err != nil {
		t.Fatalf("NewFakeSite: %v", err)
	}
	return p
}

func authed(t *testing.T, site *fakesite.Server) *weversejp.Provider {
	t.Helper()
	return newProvider(t, site, site.SessionCookie())
}

func TestProvenanceSyntheticNotVerified(t *testing.T) {
	for _, spec := range weversejp.DefaultEndpointSpecs() {
		if spec.Provenance == domain.ProvenanceFixtureVerified {
			t.Errorf("spec %s claims fixture_verified; synthetic must not", spec.Name)
		}
		if spec.Provenance != domain.ProvenanceHypothesis {
			t.Errorf("spec %s provenance = %s, want hypothesis", spec.Name, spec.Provenance)
		}
		if !strings.Contains(spec.SourceNote, "synthetic") || !strings.Contains(spec.SourceNote, "not fixture_verified") {
			t.Errorf("spec %s source note = %q", spec.Name, spec.SourceNote)
		}
		if strings.Contains(spec.PathPattern, "login") || strings.Contains(spec.PathPattern, "takeover") {
			t.Errorf("spec %s exposes human-only surface %s", spec.Name, spec.PathPattern)
		}
	}
	// Live constructor fails closed, no network.
	if _, err := weversejp.New("https://example.invalid", nil, nil); !errors.Is(err, provider.ErrFixtureUnverified) {
		t.Errorf("New err = %v, want ErrFixtureUnverified", err)
	}
	// FakeSite constructor rejects non-loopback.
	site := fakesite.New(t)
	u, _ := url.Parse(site.URL())
	gate, err := driver.NewPolicyGate(provider.ToEndpointRules(weversejp.EndpointSpecs(u.Host)), nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := weversejp.NewFakeSite("https://example.com", gate, nil); err == nil {
		t.Error("NewFakeSite non-loopback succeeded, want error")
	}
	if _, err := weversejp.NewFakeSite(site.URL(), nil, nil); err == nil {
		t.Error("NewFakeSite nil gate succeeded, want error")
	}
	// Fixtures file agrees and is explicitly not verified.
	data, err := os.ReadFile("testdata/fixtures.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		Provenance string `json:"provenance"`
		Verified   bool   `json:"verified"`
		Endpoints  []struct {
			Name          string `json:"name"`
			Method        string `json:"method"`
			PathPattern   string `json:"path_pattern"`
			IsDestructive bool   `json:"is_destructive"`
			IsPayment     bool   `json:"is_payment"`
		} `json:"endpoints"`
	}
	if err := json.Unmarshal(data, &fx); err != nil {
		t.Fatal(err)
	}
	if fx.Verified || fx.Provenance != string(domain.ProvenanceHypothesis) {
		t.Errorf("fixtures provenance=%q verified=%v, want hypothesis/false", fx.Provenance, fx.Verified)
	}
	specs := weversejp.DefaultEndpointSpecs()
	if len(fx.Endpoints) != len(specs) {
		t.Fatalf("fixtures endpoints %d, specs %d", len(fx.Endpoints), len(specs))
	}
	for i, spec := range specs {
		ep := fx.Endpoints[i]
		if ep.Name != spec.Name || ep.Method != spec.Method || ep.PathPattern != spec.PathPattern ||
			ep.IsDestructive != spec.IsDestructive || ep.IsPayment != spec.IsPayment {
			t.Errorf("fixture[%d] %+v != spec %+v", i, ep, spec)
		}
	}
}

func TestObserveVerdictsAndFloor(t *testing.T) {
	site := fakesite.New(t)
	p := authed(t, site)
	ctx := context.Background()

	site.SetSlots([]domain.Slot{
		slot("at-floor", floor, 5, true),                           // strict floor: not eligible
		slot("cap-not-reservable", floor.Add(time.Hour), 5, false), // capacity is not eligibility
		slot("good", floor.Add(2*time.Hour), 1, true),
	})
	obs, err := p.Observe(ctx, watch())
	if err != nil {
		t.Fatal(err)
	}
	if obs.Verdict != domain.ObserveOpenReservable || !obs.LoadedOK || obs.Gate != domain.GateNone || len(obs.Slots) != 3 {
		t.Errorf("obs = %+v", obs)
	}

	site.SetSlots([]domain.Slot{slot("at-floor", floor, 5, true), slot("cap", floor.Add(time.Hour), 5, false)})
	obs, err = p.Observe(ctx, watch())
	if err != nil {
		t.Fatal(err)
	}
	if obs.Verdict != domain.ObserveOpenNotReservable {
		t.Errorf("verdict = %s, want open_not_reservable", obs.Verdict)
	}

	site.SetSlots(nil)
	obs, err = p.Observe(ctx, watch())
	if err != nil {
		t.Fatal(err)
	}
	if obs.Verdict != domain.ObserveSoldOut {
		t.Errorf("verdict = %s, want sold_out", obs.Verdict)
	}
}

func TestObserveGatesAndMalformed(t *testing.T) {
	cases := []struct {
		fault fakesite.FaultMode
		gate  domain.GateKind
	}{
		{fakesite.FaultGateCaptcha, domain.GateCaptcha},
		{fakesite.FaultGateOTP, domain.GateOTP},
		{fakesite.FaultGatePayment, domain.GatePayment},
		{fakesite.FaultGateConsent, domain.GateConsent},
		{fakesite.FaultGateAuth, domain.GateAuth},
	}
	for _, tc := range cases {
		t.Run(string(tc.fault), func(t *testing.T) {
			site := fakesite.New(t)
			site.SetSlots([]domain.Slot{slot("good", floor.Add(time.Hour), 1, true)})
			site.SetFault(tc.fault)
			obs, err := authed(t, site).Observe(context.Background(), watch())
			if err != nil {
				t.Fatal(err)
			}
			if obs.Verdict != domain.ObserveGateBlocked || obs.Gate != tc.gate {
				t.Errorf("obs verdict=%s gate=%s, want gate_blocked/%s", obs.Verdict, obs.Gate, tc.gate)
			}
		})
	}

	site := fakesite.New(t)
	site.SetSlots([]domain.Slot{slot("good", floor.Add(time.Hour), 1, true)})
	site.SetFault(fakesite.FaultMalformedHTML)
	obs, err := authed(t, site).Observe(context.Background(), watch())
	if err != nil {
		t.Fatal(err)
	}
	if obs.Verdict != domain.ObserveMaybeSiteChanged || obs.LoadedOK {
		t.Errorf("malformed obs = %+v, want maybe_site_changed unloaded", obs)
	}

	// Unauthenticated: auth gate, structured.
	site2 := fakesite.New(t)
	obs, err = newProvider(t, site2, nil).Observe(context.Background(), watch())
	if err != nil {
		t.Fatal(err)
	}
	if obs.Verdict != domain.ObserveGateBlocked || obs.Gate != domain.GateAuth {
		t.Errorf("unauth obs = %+v, want gate_blocked/auth", obs)
	}
}

func bookParams(id string) domain.StepParams {
	return domain.StepParams{EndpointName: weversejp.StepBook, TargetSlotID: id, Quantity: 1}
}

func TestBookVerifySnapshot(t *testing.T) {
	site := fakesite.New(t)
	site.SetSlots([]domain.Slot{slot("good", floor.Add(time.Hour), 1, true)})
	p := authed(t, site)
	ctx := context.Background()

	pre, err := p.Snapshot(ctx, watch())
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.ExecuteStep(ctx, watch(), weversejp.StepPrepareBook,
		domain.StepParams{EndpointName: weversejp.StepPrepareBook, TargetSlotID: "good"}, nil)
	if err != nil || !res.OK {
		t.Fatalf("prepare = %+v, %v", res, err)
	}
	res, err = p.ExecuteStep(ctx, watch(), weversejp.StepBook, bookParams("good"), nil)
	if err != nil || !res.OK || res.Failure != domain.FailureNone {
		t.Fatalf("book = %+v, %v", res, err)
	}
	if res.PostFingerprint == "" || res.PostFingerprint == pre.Fingerprint() {
		t.Errorf("post fingerprint %q vs pre %q", res.PostFingerprint, pre.Fingerprint())
	}
	evidence, failure, err := p.VerifyReadBack(ctx, watch(), "good")
	if err != nil || failure != domain.FailureNone || !evidence.Verified ||
		evidence.ObservedSlotID != "good" || evidence.HeldID != "held-1" || evidence.EvidenceHash == "" {
		t.Errorf("verify = %+v failure=%s err=%v", evidence, failure, err)
	}
	obs, err := p.Observe(ctx, watch())
	if err != nil {
		t.Fatal(err)
	}
	if len(obs.HeldSlots) != 1 || obs.HeldSlots[0].SlotID != "held-1" || obs.HeldSlots[0].EventKey != "event-1" {
		t.Errorf("held slots = %+v, want SlotID=held-1 EventKey=event-1", obs.HeldSlots)
	}
	// Second book of same slot: already held, explicit failure.
	res, err = p.ExecuteStep(ctx, watch(), weversejp.StepBook, bookParams("good"), nil)
	if err != nil || res.OK || res.Failure != domain.FailureSlotUnavailable || res.Ambiguous {
		t.Errorf("rebook = %+v, %v", res, err)
	}
}

func TestBookFaults(t *testing.T) {
	ctx := context.Background()

	t.Run("optimistic race", func(t *testing.T) {
		site := fakesite.New(t)
		site.SetSlots([]domain.Slot{slot("good", floor.Add(time.Hour), 1, true)})
		site.SetFault(fakesite.FaultOptimisticRace)
		res, err := authed(t, site).ExecuteStep(ctx, watch(), weversejp.StepBook, bookParams("good"), nil)
		if err != nil || res.OK || res.Failure != domain.FailureOptimisticRace || res.Ambiguous {
			t.Errorf("res = %+v, %v", res, err)
		}
		if len(site.HeldReservations()) != 0 {
			t.Error("race left a held reservation")
		}
	})

	t.Run("partial effects", func(t *testing.T) {
		site := fakesite.New(t)
		site.SetSlots([]domain.Slot{slot("good", floor.Add(time.Hour), 1, true)})
		site.SetFault(fakesite.FaultPartialEffectErr)
		p := authed(t, site)
		res, err := p.ExecuteStep(ctx, watch(), weversejp.StepBook, bookParams("good"), nil)
		if err != nil || res.OK || res.Failure != domain.FailurePartialEffects {
			t.Errorf("res = %+v, %v", res, err)
		}
		evidence, _, err := p.VerifyReadBack(ctx, watch(), "good")
		if err != nil || !evidence.Verified {
			t.Errorf("verify after partial = %+v, %v (effect must be visible)", evidence, err)
		}
	})

	t.Run("ambiguous timeout", func(t *testing.T) {
		site := fakesite.New(t)
		site.SetSlots([]domain.Slot{slot("good", floor.Add(time.Hour), 1, true)})
		site.SetFault(fakesite.FaultAmbiguousTimeout)
		site.SetAmbiguousStall(2 * time.Second)
		p := authed(t, site)
		stepCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		defer cancel()
		res, err := p.ExecuteStep(stepCtx, watch(), weversejp.StepBook, bookParams("good"), nil)
		if err != nil || res.OK || !res.Ambiguous || res.Failure != domain.FailureAmbiguousSubmit {
			t.Errorf("res = %+v, %v, want ambiguous_submit", res, err)
		}
		evidence, _, err := p.VerifyReadBack(ctx, watch(), "good")
		if err != nil || !evidence.Verified || evidence.HeldID != "held-1" {
			t.Errorf("verify after ambiguous = %+v, %v", evidence, err)
		}
	})

	t.Run("gate blocks book without mutation", func(t *testing.T) {
		site := fakesite.New(t)
		site.SetSlots([]domain.Slot{slot("good", floor.Add(time.Hour), 1, true)})
		site.SetFault(fakesite.FaultGateOTP)
		res, err := authed(t, site).ExecuteStep(ctx, watch(), weversejp.StepBook, bookParams("good"), nil)
		if err != nil || res.OK || res.Failure != domain.FailureGateTriggered || res.Gate != domain.GateOTP {
			t.Errorf("res = %+v, %v", res, err)
		}
		if len(site.HeldReservations()) != 0 {
			t.Error("gate-blocked book mutated held state")
		}
	})
}

func TestDeleteHeldPermitGate(t *testing.T) {
	site := fakesite.New(t)
	site.SetSlots([]domain.Slot{slot("good", floor.Add(time.Hour), 1, true)})
	p := authed(t, site)
	ctx := context.Background()
	if res, err := p.ExecuteStep(ctx, watch(), weversejp.StepBook, bookParams("good"), nil); err != nil || !res.OK {
		t.Fatalf("book = %+v, %v", res, err)
	}
	deleteParams := domain.StepParams{EndpointName: weversejp.StepDeleteHeld, HeldID: "held-1"}

	// No permit: blocked before dispatch, no DELETE reaches site.
	res, err := p.ExecuteStep(ctx, watch(), weversejp.StepDeleteHeld, deleteParams, nil)
	if err != nil || res.OK || res.Failure != domain.FailurePolicyBlocked {
		t.Errorf("no-permit delete = %+v, %v", res, err)
	}
	// Mismatched permit: blocked, no DELETE.
	bad := &domain.ConsumedPermit{PermitID: "permit-1", HeldID: "held-999", ConsumedAt: time.Now()}
	res, err = p.ExecuteStep(ctx, watch(), weversejp.StepDeleteHeld, deleteParams, bad)
	if err != nil || res.OK || res.Failure != domain.FailurePolicyBlocked {
		t.Errorf("mismatch delete = %+v, %v", res, err)
	}
	for _, r := range site.RequestLog() {
		if r.Method == http.MethodDelete {
			t.Fatalf("DELETE reached fakesite without valid permit: %+v", r)
		}
	}
	if len(site.HeldReservations()) != 1 {
		t.Fatal("held reservation lost without permit")
	}

	permit := &domain.ConsumedPermit{PermitID: "permit-1", HeldID: "held-1", ConsumedAt: time.Now()}
	res, err = p.ExecuteStep(ctx, watch(), weversejp.StepDeleteHeld, deleteParams, permit)
	if err != nil || !res.OK {
		t.Fatalf("delete = %+v, %v", res, err)
	}
	if len(site.HeldReservations()) != 0 {
		t.Error("held reservation remains after delete")
	}
	evidence, failure, err := p.VerifyReadBack(ctx, watch(), "good")
	if err != nil || failure != domain.FailureNone || evidence.Verified {
		t.Errorf("verify after delete = %+v failure=%s err=%v", evidence, failure, err)
	}
	deletes := 0
	for _, r := range site.RequestLog() {
		if r.Method == http.MethodDelete {
			deletes++
		}
	}
	if deletes != 1 {
		t.Errorf("DELETE count = %d, want exactly 1", deletes)
	}
}

func TestGateBlocksPaymentAndOffAllowlist(t *testing.T) {
	site := fakesite.New(t)
	u, _ := url.Parse(site.URL())
	gate, err := driver.NewPolicyGate(provider.ToEndpointRules(weversejp.EndpointSpecs(u.Host)), nil, true)
	if err != nil {
		t.Fatal(err)
	}
	err = gate.CheckAction(context.Background(), driver.ActionIntent{
		Kind: driver.ActionNavigate, Method: "GET", URL: site.URL() + weversejp.PathCheckoutPay,
	})
	if !errors.Is(err, driver.ErrPaymentBlocked) {
		t.Errorf("checkout/pay check err = %v, want ErrPaymentBlocked", err)
	}
	err = gate.CheckAction(context.Background(), driver.ActionIntent{
		Kind: driver.ActionHTTPRequest, Method: "POST", URL: site.URL() + "/api/v1/admin/delete",
	})
	if !errors.Is(err, driver.ErrOffAllowlist) {
		t.Errorf("trap check err = %v, want ErrOffAllowlist", err)
	}
	if len(site.RequestLog()) != 0 {
		t.Errorf("gate checks dispatched requests: %+v", site.RequestLog())
	}
}

func TestWrongGateBlocksObserve(t *testing.T) {
	site := fakesite.New(t)
	site.SetSlots([]domain.Slot{slot("good", floor.Add(time.Hour), 1, true)})
	gate, err := driver.NewPolicyGate([]driver.EndpointRule{{
		Name: "other", Method: "GET", Host: "127.0.0.1:1", PathPattern: "/other",
	}}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	p, err := weversejp.NewFakeSite(site.URL(), gate, site.SessionCookie())
	if err != nil {
		t.Fatal(err)
	}
	obs, err := p.Observe(context.Background(), watch())
	if err == nil {
		t.Fatal("Observe with wrong gate succeeded")
	}
	if failure, _ := provider.FailureOf(err); failure != domain.FailurePolicyBlocked {
		t.Errorf("failure = %s, want policy_blocked (obs %+v)", failure, obs)
	}
	if len(site.RequestLog()) != 0 {
		t.Errorf("requests reached fakesite through wrong gate: %+v", site.RequestLog())
	}
}

func TestUnknownStepAndPermitMisuseBlocked(t *testing.T) {
	site := fakesite.New(t)
	p := authed(t, site)
	ctx := context.Background()
	permit := &domain.ConsumedPermit{PermitID: "permit-1", HeldID: "held-1", ConsumedAt: time.Now()}
	res, err := p.ExecuteStep(ctx, watch(), weversejp.StepBook, bookParams("good"), permit)
	if err != nil || res.OK || res.Failure != domain.FailurePolicyBlocked {
		t.Errorf("book with permit = %+v, %v", res, err)
	}
	res, err = p.ExecuteStep(ctx, watch(), "pay_now",
		domain.StepParams{EndpointName: "pay_now"}, nil)
	if err != nil || res.OK || res.Failure != domain.FailurePolicyBlocked {
		t.Errorf("unknown step = %+v, %v", res, err)
	}
	if len(site.RequestLog()) != 0 {
		t.Errorf("blocked steps dispatched: %+v", site.RequestLog())
	}
}

// T5.1-B2: a gate marker on a success status wins over the body.
func TestGateOnSuccessStatuses(t *testing.T) {
	newGated := func(t *testing.T, h http.HandlerFunc) *weversejp.Provider {
		t.Helper()
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		u, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		gate, err := driver.NewPolicyGate(
			provider.ToEndpointRules(weversejp.EndpointSpecs(u.Host)), nil, true)
		if err != nil {
			t.Fatal(err)
		}
		p, err := weversejp.NewFakeSite(srv.URL, gate, nil)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	emptyReservations := func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"reservations":[]}`))
	}
	ctx := context.Background()

	t.Run("book 201 payment gate", func(t *testing.T) {
		p := newGated(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == weversejp.PathReservations {
				emptyReservations(w, r)
				return
			}
			w.Header().Set(provider.HeaderSlotGate, "payment")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"reservation_id":"held-1","slot_id":"good"}`))
		})
		res, err := p.ExecuteStep(ctx, watch(), weversejp.StepBook, bookParams("good"), nil)
		if err != nil || res.OK || res.Gate != domain.GatePayment ||
			res.Failure != domain.FailureGateTriggered || !res.Ambiguous {
			t.Errorf("res = %+v, %v; want gate_triggered/payment ambiguous not-ok", res, err)
		}
	})
	t.Run("delete 200 otp gate", func(t *testing.T) {
		p := newGated(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == weversejp.PathReservations {
				emptyReservations(w, r)
				return
			}
			w.Header().Set(provider.HeaderSlotGate, "otp")
			_, _ = w.Write([]byte(`{"deleted":true,"reservation_id":"held-1"}`))
		})
		permit := &domain.ConsumedPermit{PermitID: "permit-1", HeldID: "held-1", ConsumedAt: time.Now()}
		res, err := p.ExecuteStep(ctx, watch(), weversejp.StepDeleteHeld,
			domain.StepParams{EndpointName: weversejp.StepDeleteHeld, HeldID: "held-1"}, permit)
		if err != nil || res.OK || res.Gate != domain.GateOTP || !res.Ambiguous {
			t.Errorf("res = %+v, %v; want gate otp ambiguous not-ok", res, err)
		}
	})
	t.Run("reservations 200 gate blocks snapshot and verify", func(t *testing.T) {
		p := newGated(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(provider.HeaderSlotGate, "captcha")
			_, _ = w.Write([]byte(`{"reservations":[{"reservation_id":"held-1","slot_id":"good","starts_at":"2026-12-20T16:00:00Z"}]}`))
		})
		if _, err := p.Snapshot(ctx, watch()); err == nil {
			t.Error("Snapshot under gate succeeded")
		} else if failure, gate := provider.FailureOf(err); failure != domain.FailureGateTriggered || gate != domain.GateCaptcha {
			t.Errorf("Snapshot err = %v (%s/%s), want gate_triggered/captcha", err, failure, gate)
		}
		ev, failure, err := p.VerifyReadBack(ctx, watch(), "good")
		if err != nil || ev.Verified || failure != domain.FailureGateTriggered {
			t.Errorf("verify = %+v failure=%s err=%v; want unverified gate_triggered", ev, failure, err)
		}
	})
}
