package execnode

// Engine-path E2E for the cafe saga: observe (prepare_book) ->
// hold -> email-code gate -> submit -> confirm -> engine VERIFY
// read-back, against the loopback fakesite only. Plus the
// hypothesis-blocked production posture: typed
// fixture_unverified, zero network contact.

import (
	"context"
	"net/url"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
	"slot-sniper/internal/engine"
	"slot-sniper/internal/provider"
	"slot-sniper/internal/provider/examplecafe"
	"slot-sniper/internal/state"
	"slot-sniper/internal/testutil/fakesite"
)

// cafeEngineState is the minimal state.Client the engine book
// path touches; the nil embed panics loudly on anything else.
type cafeEngineState struct {
	state.Client
	completed []domain.RunStatus
	pauses    []domain.GateKind
	intents   []string
}

func (f *cafeEngineState) Sync(context.Context) (state.ExecSyncSnapshot, error) {
	return state.ExecSyncSnapshot{
		CoordNow:            time.Now().UTC(),
		ActivePolicyVersion: 1,
		ActivePolicyHash:    "cafe-test-policy",
		ActivePolicy: domain.PolicySpec{
			Terms: map[string]domain.TermsRecord{
				examplecafe.ProviderName: {Posture: domain.TermsClear, ReviewedAt: time.Now().Add(-time.Hour), MaxAgeDays: 30},
			},
		},
	}, nil
}
func (f *cafeEngineState) RecordStepIntent(_ context.Context, req state.StepIntentReq) error {
	f.intents = append(f.intents, req.StepKey)
	return nil
}
func (f *cafeEngineState) RecordStepAttempt(context.Context, state.StepAttemptReq) error {
	return nil
}
func (f *cafeEngineState) CompleteRun(_ context.Context, _ string, _ int64, _ string, status domain.RunStatus, _ *state.VerifyResult, _ domain.FailureKind) error {
	f.completed = append(f.completed, status)
	return nil
}
func (f *cafeEngineState) OpenPause(_ context.Context, _ string, _ int64, req state.PauseOpenInput) (state.PauseRecord, error) {
	f.pauses = append(f.pauses, req.Gate)
	return state.PauseRecord{PauseID: "pause-1", RunID: req.RunID, Gate: req.Gate}, nil
}
func (f *cafeEngineState) LookupBoundCache(context.Context, string, int64, string, string, string, string, string, string) (*state.CacheEntry, bool, error) {
	return nil, false, nil
}

type cafeFakeIdentity struct{}

func (cafeFakeIdentity) ResolveIdentity(context.Context, domain.SecretRef) (examplecafe.Identity, error) {
	return examplecafe.Identity{Name: "Fake Owner", Phone: "+81-90-0000-0000", Email: "owner@example.invalid"}, nil
}

type cafeFakeRelay struct{ calls int }

func (r *cafeFakeRelay) WaitEmailCode(context.Context, examplecafe.CodeRequest) (examplecafe.EmailCode, error) {
	r.calls++
	return examplecafe.EmailCode(fakesite.DefaultExampleEmailCode), nil
}

func cafeStandingWatch() examplecafe.WatchDefinition {
	w := examplecafe.DefaultExampleWatch(examplecafe.ExampleIdentityRef, examplecafe.ExampleEmailRef)
	w.Mode = examplecafe.ModeStandingBook
	return w
}

func cafeSlotStart(date string, hour, minute int) time.Time {
	day, _ := time.ParseInLocation("2006-01-02", date, examplecafe.JST)
	return day.Add(time.Duration(hour)*time.Hour + time.Duration(minute)*time.Minute)
}

func cafeFakeProvider(t *testing.T, site *fakesite.Server, watch examplecafe.WatchDefinition) *examplecafe.Provider {
	t.Helper()
	u, err := url.Parse(site.URL())
	if err != nil {
		t.Fatal(err)
	}
	gate, err := driver.NewPolicyGate(provider.ToEndpointRules(examplecafe.EndpointSpecs(u.Host)), nil, true)
	if err != nil {
		t.Fatalf("NewPolicyGate: %v", err)
	}
	p, err := examplecafe.NewFakeSite(site.URL(), gate, watch)
	if err != nil {
		t.Fatalf("NewFakeSite: %v", err)
	}
	return p
}

func cafeEngineRun(t *testing.T, prov *examplecafe.Provider, deps *CafeSagaDeps) (engine.RunResult, *cafeEngineState) {
	t.Helper()
	watchDef := cafeStandingWatch()
	spec, err := watchDef.ToDomainWatchSpec("acct-cafe")
	if err != nil {
		t.Fatal(err)
	}
	watch := state.WatchRecord{Spec: spec, LifecycleState: domain.LifecycleWatching}
	lease := state.LeaseGrant{
		LeaseID: "lease-cafe", WatchID: spec.WatchID, Generation: 1,
		Phase: domain.LeaseSaga, ActiveRun: "run-cafe", LeaseTTL: time.Hour,
	}
	node := &Node{cafe: deps}
	exec := node.stepExecutorFor(prov, watch, lease, "run-cafe")
	st := &cafeEngineState{}
	eng := engine.New(st, nil, domain.RealClock{}, nil, nil,
		engine.WithVerifyGrace(2*time.Second),
		engine.WithSleeper(func(context.Context, time.Duration) error { return nil }))
	target := domain.Slot{
		SlotID: "pc-slot-c1", EventKey: spec.TargetKey,
		StartsAt: cafeSlotStart("2027-03-10", 12, 0).UTC(),
		Capacity: 1, Reservable: true, RawHash: "raw-c1",
	}
	result, err := eng.ExecuteBook(context.Background(), lease, watch, target, exec, nil)
	if err != nil {
		t.Fatalf("ExecuteBook: %v (result %+v)", err, result)
	}
	return result, st
}

func countSiteRequests(site *fakesite.Server, method, path string) int {
	n := 0
	for _, req := range site.RequestLog() {
		if req.Method == method && req.Path == path {
			n++
		}
	}
	return n
}

func TestCafeSagaEngineEndToEndFakesite(t *testing.T) {
	site := fakesite.New(t)
	site.SetExampleSlots([]fakesite.ExampleSlot{
		{SlotID: "pc-slot-c1", Date: "2027-03-10", SeatType: "C", PartySize: 6,
			StartsAt: cafeSlotStart("2027-03-10", 12, 0), Capacity: 1, Reservable: true},
	})
	watch := cafeStandingWatch()
	prov := cafeFakeProvider(t, site, watch)
	auth, err := examplecafe.StandingAuthForExample(watch, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	relay := &cafeFakeRelay{}
	result, st := cafeEngineRun(t, prov, &CafeSagaDeps{
		Watch: watch, Auth: &auth, Identity: cafeFakeIdentity{}, Relay: relay,
	})
	if result.Status != domain.StatusBooked {
		t.Fatalf("status = %s failure=%s gate=%s, want booked", result.Status, result.Failure, result.Gate)
	}
	if result.Verify == nil || !result.Verify.Verified || result.Verify.ObservedSlotID != "pc-slot-c1" {
		t.Fatalf("verify = %+v, want read-back proof for pc-slot-c1", result.Verify)
	}
	if relay.calls != 1 {
		t.Errorf("code relay calls = %d, want 1 (code gate crossed once)", relay.calls)
	}
	for path, want := range map[string]int{
		fakesite.PathExampleSlotSelect: 1, // hold, once
		fakesite.PathExampleIdentity:   1,
		fakesite.PathExampleEmailCode:  1,
		fakesite.PathExampleConfirm:    1, // submit, once
		fakesite.PathExampleGoodsPay:   0,
	} {
		if n := countSiteRequests(site, "POST", path); n != want {
			t.Errorf("POST %s = %d, want %d", path, n, want)
		}
	}
	if n := countSiteRequests(site, "GET", fakesite.PathExampleReservation); n == 0 {
		t.Error("no reservation read-back GET")
	}
	if len(site.ExampleReservations()) != 1 {
		t.Errorf("reservations = %+v, want exactly 1", site.ExampleReservations())
	}
	if len(st.completed) != 1 || st.completed[0] != domain.StatusBooked {
		t.Errorf("completed = %v, want [booked]", st.completed)
	}
}

func TestCafeSagaEngineHypothesisBlockedZeroLiveContact(t *testing.T) {
	// Production posture: hypothesis-blocked provider, no auth,
	// no identity, no relay. The engine path must fail typed
	// fixture_unverified at prepare, before any dispatch. The
	// blocked provider has no base URL/client by construction;
	// the fakesite log proves the adapter built no request to
	// the only reachable host either.
	site := fakesite.New(t)
	site.SetExampleSlots([]fakesite.ExampleSlot{
		{SlotID: "pc-slot-c1", Date: "2027-03-10", SeatType: "C", PartySize: 6,
			StartsAt: cafeSlotStart("2027-03-10", 12, 0), Capacity: 1, Reservable: true},
	})
	blocked := examplecafe.New()
	if !blocked.FixtureBlocked() {
		t.Fatal("production provider must be fixture-blocked")
	}
	result, st := cafeEngineRun(t, blocked, &CafeSagaDeps{Watch: blocked.Watch()})
	if result.Status != domain.StatusFailed || result.Failure != domain.FailureFixtureUnverified {
		t.Fatalf("result = %+v, want failed/fixture_unverified", result)
	}
	if n := len(site.RequestLog()); n != 0 {
		t.Errorf("fakesite requests = %d, want 0 (zero live contact)", n)
	}
	for _, step := range st.intents {
		if step == engine.StepBook {
			t.Error("book once-step intent recorded despite hypothesis block")
		}
	}
	if len(site.ExampleReservations()) != 0 {
		t.Error("blocked path booked a reservation")
	}
}

func TestCafeSagaEngineNeedsCodePausesTyped(t *testing.T) {
	// Standing auth + identity but no code relay: saga refuses
	// before select; engine surfaces a typed OTP human pause,
	// never a confirm without the code gate.
	site := fakesite.New(t)
	site.SetExampleSlots([]fakesite.ExampleSlot{
		{SlotID: "pc-slot-c1", Date: "2027-03-10", SeatType: "C", PartySize: 6,
			StartsAt: cafeSlotStart("2027-03-10", 12, 0), Capacity: 1, Reservable: true},
	})
	watch := cafeStandingWatch()
	prov := cafeFakeProvider(t, site, watch)
	auth, err := examplecafe.StandingAuthForExample(watch, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	result, _ := cafeEngineRun(t, prov, &CafeSagaDeps{
		Watch: watch, Auth: &auth, Identity: cafeFakeIdentity{},
	})
	if result.Status != domain.StatusNeedsHuman || result.Gate != domain.GateOTP {
		t.Fatalf("result = %+v, want needs_human/gate_otp", result)
	}
	if n := countSiteRequests(site, "POST", fakesite.PathExampleSlotSelect); n != 0 {
		t.Errorf("select dispatches = %d, want 0 without code relay", n)
	}
	if n := countSiteRequests(site, "POST", fakesite.PathExampleConfirm); n != 0 {
		t.Errorf("confirm dispatches = %d, want 0", n)
	}
}
