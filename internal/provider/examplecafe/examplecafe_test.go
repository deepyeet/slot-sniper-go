package examplecafe_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
	"slot-sniper/internal/provider"
	"slot-sniper/internal/provider/examplecafe"
	"slot-sniper/internal/testutil/fakesite"
)

var (
	identityRef = examplecafe.ExampleIdentityRef
	emailRef    = examplecafe.ExampleEmailRef
)

func standingWatch() examplecafe.WatchDefinition {
	w := examplecafe.DefaultExampleWatch(identityRef, emailRef)
	w.Mode = examplecafe.ModeStandingBook
	return w
}

func observeWatch() examplecafe.WatchDefinition {
	return examplecafe.DefaultExampleWatch(identityRef, emailRef)
}

func slotStart(date string, hour, minute int) time.Time {
	day, _ := time.ParseInLocation("2006-01-02", date, examplecafe.JST)
	return day.Add(time.Duration(hour)*time.Hour + time.Duration(minute)*time.Minute)
}

func fakeSlots() []fakesite.ExampleSlot {
	return []fakesite.ExampleSlot{
		{SlotID: "pc-slot-a", Date: "2027-03-10", SeatType: "A", PartySize: 4,
			StartsAt: slotStart("2027-03-10", 12, 0), Capacity: 1, Reservable: true},
		{SlotID: "pc-slot-c1", Date: "2027-03-10", SeatType: "C", PartySize: 6,
			StartsAt: slotStart("2027-03-10", 12, 0), Capacity: 1, Reservable: true},
		{SlotID: "pc-slot-c2", Date: "2027-03-11", SeatType: "C", PartySize: 6,
			StartsAt: slotStart("2027-03-11", 18, 30), Capacity: 1, Reservable: true},
		{SlotID: "pc-slot-late", Date: "2027-01-13", SeatType: "C", PartySize: 6,
			StartsAt: slotStart("2027-01-13", 12, 0), Capacity: 1, Reservable: true},
	}
}

func newProvider(t *testing.T, site *fakesite.Server, watch examplecafe.WatchDefinition) *examplecafe.Provider {
	t.Helper()
	u, err := url.Parse(site.URL())
	if err != nil {
		t.Fatal(err)
	}
	gate, err := driver.NewPolicyGate(
		provider.ToEndpointRules(examplecafe.EndpointSpecs(u.Host)), nil, true)
	if err != nil {
		t.Fatalf("NewPolicyGate: %v", err)
	}
	p, err := examplecafe.NewFakeSite(site.URL(), gate, watch)
	if err != nil {
		t.Fatalf("NewFakeSite: %v", err)
	}
	return p
}

func countRequests(site *fakesite.Server, method, path string) int {
	n := 0
	for _, req := range site.RequestLog() {
		if req.Method == method && req.Path == path {
			n++
		}
	}
	return n
}

type fakeIdentity struct{ identity examplecafe.Identity }

func (f fakeIdentity) ResolveIdentity(_ context.Context, _ domain.SecretRef) (examplecafe.Identity, error) {
	return f.identity, nil
}

type fakeRelay struct {
	codes []examplecafe.EmailCode
	delay time.Duration
	calls int
}

func (f *fakeRelay) WaitEmailCode(ctx context.Context, _ examplecafe.CodeRequest) (examplecafe.EmailCode, error) {
	f.calls++
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if len(f.codes) == 0 {
		return examplecafe.EmailCode(fakesite.DefaultExampleEmailCode), nil
	}
	code := f.codes[0]
	if len(f.codes) > 1 {
		f.codes = f.codes[1:]
	}
	return code, nil
}

type fakeCaptcha struct {
	provider *examplecafe.Provider
	answer   string
	calls    int
}

func (f *fakeCaptcha) AttemptCaptcha(ctx context.Context, _ examplecafe.CaptchaChallenge) (examplecafe.CaptchaAttempt, error) {
	f.calls++
	answer := f.answer
	if answer == "" {
		answer = fakesite.CaptchaAnswer
	}
	fr, err := f.provider.AttemptCaptchaFakeSite(ctx, answer)
	return examplecafe.CaptchaAttempt{ClaimedCleared: fr.OK}, err
}

func newSaga(t *testing.T, site *fakesite.Server, watch examplecafe.WatchDefinition) (*examplecafe.Saga, *examplecafe.Provider) {
	t.Helper()
	p := newProvider(t, site, watch)
	saga := &examplecafe.Saga{
		Provider: p,
		Watch:    watch,
		Identity: fakeIdentity{identity: examplecafe.Identity{
			Name: "Fake Owner", Phone: "+81-90-0000-0000", Email: "owner@example.invalid",
		}},
		Relay:          &fakeRelay{},
		Sleep:          func(context.Context, time.Duration) error { return nil },
		CaptchaBackoff: time.Millisecond,
		VerifyDelay:    time.Millisecond,
	}
	if watch.Mode == examplecafe.ModeStandingBook {
		auth, err := examplecafe.StandingAuthForExample(watch, time.Now().Add(-time.Hour))
		if err != nil {
			t.Fatalf("StandingAuthForExample: %v", err)
		}
		saga.Auth = &auth
	}
	return saga, p
}

func TestProvenanceHypothesisBlockedAndFixtures(t *testing.T) {
	for _, spec := range examplecafe.DefaultEndpointSpecs() {
		if spec.Provenance != domain.ProvenanceHypothesis {
			t.Errorf("spec %s provenance = %s, want hypothesis", spec.Name, spec.Provenance)
		}
		if spec.IsDestructive {
			t.Errorf("spec %s is destructive; book-only provider must have none", spec.Name)
		}
		if strings.Contains(spec.PathPattern, "cancel") || strings.Contains(spec.PathPattern, "delete") {
			t.Errorf("spec %s exposes cancel/delete surface %s", spec.Name, spec.PathPattern)
		}
		if !strings.Contains(spec.SourceNote, "not fixture_verified") {
			t.Errorf("spec %s source note = %q", spec.Name, spec.SourceNote)
		}
	}
	// Live constructor refuses; blocked provider observes nothing.
	if _, err := examplecafe.NewLive("https://example.invalid", nil, standingWatch()); !errors.Is(err, provider.ErrFixtureUnverified) {
		t.Errorf("NewLive err = %v, want ErrFixtureUnverified", err)
	}
	blocked := examplecafe.New()
	obs, err := blocked.Observe(context.Background(), provider.WatchTarget{WatchID: blocked.Watch().WatchID})
	if err == nil || obs.Verdict == domain.ObserveOpenReservable {
		t.Errorf("blocked Observe = %+v, %v; want fixture-unverified failure", obs, err)
	}
	if failure, _ := provider.FailureOf(err); failure != domain.FailureFixtureUnverified {
		t.Errorf("blocked Observe failure = %s", failure)
	}
	// FakeSite constructor rejects non-loopback and nil gate.
	site := fakesite.New(t)
	u, _ := url.Parse(site.URL())
	gate, err := driver.NewPolicyGate(provider.ToEndpointRules(examplecafe.EndpointSpecs(u.Host)), nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := examplecafe.NewFakeSite("https://example.com", gate, standingWatch()); err == nil {
		t.Error("NewFakeSite non-loopback succeeded")
	}
	if _, err := examplecafe.NewFakeSite(site.URL(), nil, standingWatch()); err == nil {
		t.Error("NewFakeSite nil gate succeeded")
	}
	// Fixtures file agrees with the spec table and is not verified.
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
		t.Errorf("fixtures provenance=%q verified=%v", fx.Provenance, fx.Verified)
	}
	specs := examplecafe.DefaultEndpointSpecs()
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

func TestWatchValidationAndStandingAuthScope(t *testing.T) {
	w := standingWatch()
	if err := w.Validate(); err != nil {
		t.Fatalf("standing watch invalid: %v", err)
	}
	if w.PartySize != 6 || len(w.SeatTypes) != 1 || w.SeatTypes[0] != examplecafe.SeatC {
		t.Errorf("default watch party/seat = %d/%v", w.PartySize, w.SeatTypes)
	}
	// Mar 12 is another venue + travel day: default dates stop at
	// Mar 11, with confirmed 10:30-19:00 bounds.
	if len(w.Dates) != 2 || w.Dates[0] != "2027-03-10" || w.Dates[1] != "2027-03-11" ||
		w.EarliestTimeOfDay != "10:30" || w.LatestTimeOfDay != "19:00" {
		t.Errorf("default watch dates/bounds = %v %s-%s", w.Dates, w.EarliestTimeOfDay, w.LatestTimeOfDay)
	}
	// Party 6 cannot sit in Seat A/B in Example.
	for _, seat := range []examplecafe.SeatType{examplecafe.SeatA, examplecafe.SeatB} {
		bad := w
		bad.SeatTypes = []examplecafe.SeatType{seat}
		if err := bad.Validate(); err == nil {
			t.Errorf("party6 seat %s validated, want error", seat)
		}
	}
	// Standing-book without identity refs is invalid.
	bad := w
	bad.IdentityRef = ""
	if err := bad.Validate(); err == nil {
		t.Error("standing_book without identity_ref validated")
	}
	// Time bounds: unset = any; set bounds filter exactly.
	candidate := examplecafe.CandidateSlot{
		Slot: domain.Slot{SlotID: "s1", StartsAt: slotStart("2027-03-10", 12, 0), Reservable: true},
		Date: "2027-03-10", SeatType: examplecafe.SeatC, PartySize: 6, Currency: "JPY",
	}
	if err := w.Matches(candidate); err != nil {
		t.Errorf("any-time match failed: %v", err)
	}
	bounded := w
	bounded.EarliestTimeOfDay = "13:00"
	if err := bounded.Matches(candidate); err == nil {
		t.Error("12:00 slot matched earliest 13:00")
	}
	paid := candidate
	paid.PriceMinor = 100
	if err := w.Matches(paid); err == nil {
		t.Error("paid candidate matched ¥0 watch")
	}

	auth, err := examplecafe.StandingAuthForExample(w, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.ValidateAgainst(w, candidate, time.Now()); err != nil {
		t.Errorf("exact scope rejected: %v", err)
	}
	// Every widening fails closed.
	widened := w
	widened.Dates = append(append([]string(nil), w.Dates...), "2027-03-12")
	if err := auth.ValidateAgainst(widened, candidate, time.Now()); !errors.Is(err, examplecafe.ErrOutsideStandingAuth) {
		t.Errorf("widened dates err = %v", err)
	}
	cancelAuth := auth
	cancelAuth.AllowCancel = true
	if err := cancelAuth.ValidateAgainst(w, candidate, time.Now()); err == nil {
		t.Error("allow_cancel scope validated")
	}
	goodsAuth := auth
	goodsAuth.AllowGoods = true
	goodsAuth.MaxTotalMinor = 1000
	if err := goodsAuth.ValidateAgainst(w, candidate, time.Now()); err == nil {
		t.Error("goods/spend scope validated")
	}
	if err := auth.ValidateAgainst(w, candidate, auth.ExpiresAt.Add(time.Second)); err == nil {
		t.Error("expired auth validated")
	}
	if err := auth.ValidateAgainst(observeWatch(), candidate, time.Now()); err == nil {
		t.Error("observe watch validated against standing auth")
	}
	if _, err := examplecafe.StandingAuthForExample(w, time.Time{}); err == nil {
		t.Error("zero ack minted authorization")
	}
	// Domain conversion: observe = NOTIFY/alert-only, standing = AUTO.
	obsSpec, err := observeWatch().ToDomainWatchSpec("acct-1")
	if err != nil {
		t.Fatal(err)
	}
	if obsSpec.Mode != domain.PolicyModeNotify || !obsSpec.AlertOnly || obsSpec.AllowChangeRisk {
		t.Errorf("observe spec = %+v", obsSpec)
	}
	autoSpec, err := w.ToDomainWatchSpec("acct-1")
	if err != nil {
		t.Fatal(err)
	}
	if autoSpec.Mode != domain.PolicyModeAuto || autoSpec.AlertOnly ||
		autoSpec.PollIntervalSeconds != 120 || autoSpec.MinIntervalSeconds != 60 {
		t.Errorf("standing spec = %+v", autoSpec)
	}
}

func TestIdentityAndCodeRedaction(t *testing.T) {
	identity := examplecafe.Identity{Name: "Secret Name", Phone: "090", Email: "a@example.invalid"}
	if s := fmt.Sprintf("%v %+v", identity, identity); strings.Contains(s, "Secret") || strings.Contains(s, "example") {
		t.Errorf("identity leaked in formatting: %s", s)
	}
	if _, err := json.Marshal(identity); err == nil {
		t.Error("identity marshaled, want refusal")
	}
	code := examplecafe.EmailCode("987654")
	if s := fmt.Sprintf("%v", code); strings.Contains(s, "987654") {
		t.Errorf("code leaked in formatting: %s", s)
	}
	if _, err := json.Marshal(code); err == nil {
		t.Error("code marshaled, want refusal")
	}
}

func TestExecuteStepRefusesEngineAndSecretSteps(t *testing.T) {
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	p := newProvider(t, site, standingWatch())
	target := provider.WatchTarget{WatchID: standingWatch().WatchID, TargetKey: standingWatch().TargetKey()}
	for _, step := range []string{"prepare_book", "book", "delete_held", "cancel", "unknown_step"} {
		result, _ := p.ExecuteStep(context.Background(), target, step,
			domain.StepParams{EndpointName: step}, nil)
		if result.OK || result.Failure != domain.FailurePolicyBlocked {
			t.Errorf("step %s = %+v, want policy_blocked", step, result)
		}
	}
	permit := &domain.ConsumedPermit{PermitID: "p1", HeldID: "h1", ConsumedAt: time.Now()}
	result, _ := p.ExecuteStep(context.Background(), target, examplecafe.StepConfirm,
		domain.StepParams{EndpointName: examplecafe.StepConfirm}, permit)
	if result.OK {
		t.Error("permit-bearing confirm succeeded")
	}
	result, _ = p.ExecuteStep(context.Background(), target, examplecafe.StepSubmitCode,
		domain.StepParams{EndpointName: examplecafe.StepSubmitCode}, nil)
	if result.Gate != domain.GateOTP {
		t.Errorf("code step gate = %s, want otp", result.Gate)
	}
	if len(site.RequestLog()) != 0 {
		t.Errorf("refused steps dispatched %d requests", len(site.RequestLog()))
	}
}
