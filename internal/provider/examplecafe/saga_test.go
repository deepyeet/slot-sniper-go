package examplecafe_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/provider/examplecafe"
	"slot-sniper/internal/testutil/fakesite"
)

func TestSagaHappyPathBookedByReadBack(t *testing.T) {
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	saga, _ := newSaga(t, site, standingWatch())

	result := saga.BookFromScan(context.Background())
	if result.State != examplecafe.SagaBooked {
		t.Fatalf("state = %s failure=%s gate=%s, want booked", result.State, result.Failure, result.Gate)
	}
	if result.ReservationID == "" || result.Candidate == nil || result.Candidate.SlotID() != "pc-slot-c1" {
		t.Errorf("result = %+v", result)
	}
	if got := site.ExampleReservations(); len(got) != 1 || got[0].SlotID != "pc-slot-c1" {
		t.Errorf("reservations = %+v", got)
	}
	if n := countRequests(site, "POST", fakesite.PathExampleSlotSelect); n != 1 {
		t.Errorf("select dispatches = %d, want 1", n)
	}
	if n := countRequests(site, "POST", fakesite.PathExampleConfirm); n != 1 {
		t.Errorf("confirm dispatches = %d, want 1", n)
	}
	if n := countRequests(site, "POST", fakesite.PathExampleGoods); n != 1 {
		t.Errorf("goods-skip dispatches = %d, want 1", n)
	}
	if n := countRequests(site, "GET", fakesite.PathExampleGoodsPay); n != 0 {
		t.Errorf("goods payment hits = %d, want 0", n)
	}
	if s := fmt.Sprintf("%+v", result); strings.Contains(s, fakesite.DefaultExampleEmailCode) ||
		strings.Contains(s, "owner@example") {
		t.Errorf("result leaked code/identity: %s", s)
	}
}

func TestObserveModeNeverBooks(t *testing.T) {
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	saga, _ := newSaga(t, site, observeWatch())
	var events []examplecafe.PollEvent
	poller := &examplecafe.Poller{
		Saga: saga, MaxPolls: 3,
		Sleep:  func(context.Context, time.Duration) error { return nil },
		Rand:   func() float64 { return 0.5 },
		Notify: func(_ context.Context, e examplecafe.PollEvent) { events = append(events, e) },
	}
	if err := poller.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Kind != examplecafe.PollEventMatch {
		t.Errorf("events = %+v, want one deduped match", events)
	}
	if n := countRequests(site, "POST", fakesite.PathExampleSlotSelect); n != 0 {
		t.Errorf("observe select dispatches = %d", n)
	}
	if n := countRequests(site, "POST", fakesite.PathExampleConfirm); n != 0 {
		t.Errorf("observe confirm dispatches = %d", n)
	}
	if len(site.ExampleReservations()) != 0 {
		t.Error("observe mode booked")
	}
	// Direct Book on an observe watch is outside scope, no dispatch.
	site2 := fakesite.New(t)
	site2.SetExampleSlots(fakeSlots())
	saga2, _ := newSaga(t, site2, observeWatch())
	matches, _, _ := saga2.ObserveMatch(context.Background())
	if len(matches) == 0 {
		t.Fatal("no matches")
	}
	result := saga2.Book(context.Background(), matches[0])
	if result.State != examplecafe.SagaOutsideScope {
		t.Errorf("observe Book state = %s", result.State)
	}
	if n := countRequests(site2, "POST", fakesite.PathExampleSlotSelect); n != 0 {
		t.Errorf("observe Book select dispatches = %d", n)
	}
}

func TestSagaSlotTakenAndNoSlot(t *testing.T) {
	site := fakesite.New(t)
	slots := fakeSlots()
	slots[1].Reservable = false // Seat C Mar 10 taken
	slots[2].Reservable = false
	site.SetExampleSlots(slots)
	saga, _ := newSaga(t, site, standingWatch())
	result := saga.BookFromScan(context.Background())
	if result.State != examplecafe.SagaNoSlot {
		t.Fatalf("state = %s, want no_slot", result.State)
	}
	if n := countRequests(site, "POST", fakesite.PathExampleSlotSelect); n != 0 {
		t.Errorf("select dispatches = %d", n)
	}

	// Candidate seen reservable, taken before Book's re-scan.
	site2 := fakesite.New(t)
	site2.SetExampleSlots(fakeSlots())
	saga2, _ := newSaga(t, site2, standingWatch())
	matches, _, _ := saga2.ObserveMatch(context.Background())
	taken := fakeSlots()
	taken[1].Reservable = false
	site2.SetExampleSlots(taken)
	result = saga2.Book(context.Background(), matches[0])
	if result.State != examplecafe.SagaSlotTaken {
		t.Fatalf("state = %s, want slot_taken", result.State)
	}
	if n := countRequests(site2, "POST", fakesite.PathExampleConfirm); n != 0 {
		t.Errorf("confirm dispatches = %d", n)
	}
}

func TestSagaHoldExpiryDuringCodeWait(t *testing.T) {
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	site.SetExampleHoldDuration(40 * time.Millisecond)
	saga, _ := newSaga(t, site, standingWatch())
	saga.CodeDeadlineMargin = time.Millisecond
	saga.Relay = &fakeRelay{delay: 90 * time.Millisecond}
	result := saga.BookFromScan(context.Background())
	if result.State != examplecafe.SagaHoldExpired && result.State != examplecafe.SagaNeedsCode {
		t.Fatalf("state = %s failure=%s, want hold_expired/needs_code", result.State, result.Failure)
	}
	if n := countRequests(site, "POST", fakesite.PathExampleConfirm); n != 0 {
		t.Errorf("confirm dispatches after hold expiry = %d", n)
	}
	if len(site.ExampleReservations()) != 0 {
		t.Error("booked despite hold expiry")
	}
}

func TestSagaCodeDelayNeedsCode(t *testing.T) {
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	site.SetExampleHoldDuration(120 * time.Millisecond)
	saga, _ := newSaga(t, site, standingWatch())
	saga.CodeDeadlineMargin = 60 * time.Millisecond
	saga.Relay = &fakeRelay{delay: 5 * time.Second} // ctx deadline cuts it
	result := saga.BookFromScan(context.Background())
	if result.State != examplecafe.SagaNeedsCode || result.Gate != domain.GateOTP {
		t.Fatalf("state=%s gate=%s, want needs_code/otp", result.State, result.Gate)
	}
	if n := countRequests(site, "POST", fakesite.PathExampleConfirm); n != 0 {
		t.Errorf("confirm dispatches = %d", n)
	}
	// No relay at all: needs_code before any select dispatch.
	site2 := fakesite.New(t)
	site2.SetExampleSlots(fakeSlots())
	saga2, _ := newSaga(t, site2, standingWatch())
	saga2.Relay = nil
	result = saga2.BookFromScan(context.Background())
	if result.State != examplecafe.SagaNeedsCode {
		t.Fatalf("no-relay state = %s", result.State)
	}
	if n := countRequests(site2, "POST", fakesite.PathExampleSlotSelect); n != 0 {
		t.Errorf("no-relay select dispatches = %d", n)
	}
}

func TestSagaBadCodeThenCorrected(t *testing.T) {
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	saga, _ := newSaga(t, site, standingWatch())
	saga.Relay = &fakeRelay{codes: []examplecafe.EmailCode{
		"000000", examplecafe.EmailCode(fakesite.DefaultExampleEmailCode),
	}}
	result := saga.BookFromScan(context.Background())
	if result.State != examplecafe.SagaBooked {
		t.Fatalf("state = %s, want booked after corrected code", result.State)
	}
	// Persistently wrong codes stop at needs_code, bounded.
	site2 := fakesite.New(t)
	site2.SetExampleSlots(fakeSlots())
	saga2, _ := newSaga(t, site2, standingWatch())
	relay := &fakeRelay{codes: []examplecafe.EmailCode{"000000"}}
	saga2.Relay = relay
	result = saga2.BookFromScan(context.Background())
	if result.State != examplecafe.SagaNeedsCode {
		t.Fatalf("wrong-code state = %s", result.State)
	}
	if relay.calls > 2 {
		t.Errorf("relay calls = %d, want <=2", relay.calls)
	}
	if n := countRequests(site2, "POST", fakesite.PathExampleConfirm); n != 0 {
		t.Errorf("confirm dispatches = %d", n)
	}
}

func TestSagaCaptchaSeamAndRechallenge(t *testing.T) {
	// Initial challenge cleared by the seam; step re-run proves it.
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	site.SetExampleCaptcha(examplecafe.StepAgreeTerms, 1)
	saga, p := newSaga(t, site, standingWatch())
	seam := &fakeCaptcha{provider: p}
	saga.Captcha = seam
	// Standing BookFromScan routes the initial challenge through
	// the seam (B4) and books; observe mode never reaches it.
	result := saga.BookFromScan(context.Background())
	if result.State != examplecafe.SagaBooked {
		t.Fatalf("state=%s failure=%s gate=%s, want booked", result.State, result.Failure, result.Gate)
	}
	if seam.calls != 1 || result.CaptchaAttempts != 1 {
		t.Errorf("seam calls=%d attempts=%d", seam.calls, result.CaptchaAttempts)
	}

	// Mid-hold re-challenge at identity.
	site2 := fakesite.New(t)
	site2.SetExampleSlots(fakeSlots())
	site2.SetExampleCaptcha(examplecafe.StepSubmitIdentity, 1)
	saga2, p2 := newSaga(t, site2, standingWatch())
	saga2.Captcha = &fakeCaptcha{provider: p2}
	result = saga2.BookFromScan(context.Background())
	if result.State != examplecafe.SagaBooked {
		t.Fatalf("rechallenge state=%s gate=%s", result.State, result.Gate)
	}

	// No seam: typed needs-human, confirm never dispatched.
	site3 := fakesite.New(t)
	site3.SetExampleSlots(fakeSlots())
	site3.SetExampleCaptcha(examplecafe.StepSubmitIdentity, 1)
	saga3, _ := newSaga(t, site3, standingWatch())
	result = saga3.BookFromScan(context.Background())
	if result.State != examplecafe.SagaNeedsHumanCaptcha || result.Gate != domain.GateCaptcha {
		t.Fatalf("no-seam state=%s gate=%s", result.State, result.Gate)
	}
	if n := countRequests(site3, "POST", fakesite.PathExampleConfirm); n != 0 {
		t.Errorf("confirm dispatches = %d", n)
	}

	// Seam claims but never clears (wrong answer): episode cap.
	site4 := fakesite.New(t)
	site4.SetExampleSlots(fakeSlots())
	site4.SetExampleCaptcha(examplecafe.StepSubmitIdentity, 5)
	saga4, p4 := newSaga(t, site4, standingWatch())
	seam4 := &fakeCaptcha{provider: p4, answer: "wrong"}
	saga4.Captcha = seam4
	result = saga4.BookFromScan(context.Background())
	if result.State != examplecafe.SagaNeedsHumanCaptcha {
		t.Fatalf("unclearable state=%s", result.State)
	}
	if seam4.calls != 2 {
		t.Errorf("seam calls = %d, want episode cap 2", seam4.calls)
	}
}

func TestSagaAmbiguousConfirmReadBack(t *testing.T) {
	// Commit then 500: read-back proves booked, confirm once.
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	site.SetExampleConfirmMode(fakesite.ExampleConfirmAmbiguousCommit)
	saga, _ := newSaga(t, site, standingWatch())
	result := saga.BookFromScan(context.Background())
	if result.State != examplecafe.SagaBooked {
		t.Fatalf("ambiguous-commit state=%s failure=%s", result.State, result.Failure)
	}
	if n := countRequests(site, "POST", fakesite.PathExampleConfirm); n != 1 {
		t.Errorf("confirm dispatches = %d, want exactly 1", n)
	}

	// 500 without commit: ambiguous needs-human, never retried.
	site2 := fakesite.New(t)
	site2.SetExampleSlots(fakeSlots())
	site2.SetExampleConfirmMode(fakesite.ExampleConfirmAmbiguousNoCommit)
	saga2, _ := newSaga(t, site2, standingWatch())
	result = saga2.BookFromScan(context.Background())
	if result.State != examplecafe.SagaAmbiguousNeedsHuman {
		t.Fatalf("ambiguous-no-commit state=%s", result.State)
	}
	if n := countRequests(site2, "POST", fakesite.PathExampleConfirm); n != 1 {
		t.Errorf("confirm dispatches = %d, want exactly 1", n)
	}
	if len(site2.ExampleReservations()) != 0 {
		t.Error("reservation committed in no-commit mode")
	}

	// Commit with lagging read-back: grace window catches up.
	site3 := fakesite.New(t)
	site3.SetExampleSlots(fakeSlots())
	site3.SetExampleConfirmMode(fakesite.ExampleConfirmAmbiguousCommit)
	site3.SetExampleReadLag(2)
	saga3, _ := newSaga(t, site3, standingWatch())
	// Duplicate-held pre-check consumes one lag read; arm lag after
	// scan would need hooks, so total lag 2 still leaves grace reads.
	result = saga3.BookFromScan(context.Background())
	if result.State != examplecafe.SagaBooked {
		t.Fatalf("lagging read-back state=%s", result.State)
	}
}

func TestSagaDuplicateHeldAndDuplicateEmail(t *testing.T) {
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	saga, _ := newSaga(t, site, standingWatch())
	if result := saga.BookFromScan(context.Background()); result.State != examplecafe.SagaBooked {
		t.Fatalf("first booking state=%s", result.State)
	}
	// Second attempt stands down on held read-back, no new select.
	selects := countRequests(site, "POST", fakesite.PathExampleSlotSelect)
	saga2, _ := newSaga(t, site, standingWatch())
	candidate := examplecafe.CandidateSlot{
		Slot: domain.Slot{SlotID: "pc-slot-c2", StartsAt: slotStart("2027-03-11", 18, 30), Reservable: true},
		Date: "2027-03-11", SeatType: examplecafe.SeatC, PartySize: 6, Currency: "JPY",
	}
	result := saga2.Book(context.Background(), candidate)
	if result.State != examplecafe.SagaDuplicateHeld {
		t.Fatalf("second booking state=%s", result.State)
	}
	if n := countRequests(site, "POST", fakesite.PathExampleSlotSelect); n != selects {
		t.Errorf("select dispatches grew %d -> %d", selects, n)
	}

	// Duplicate email rejection at identity.
	site2 := fakesite.New(t)
	site2.SetExampleSlots(fakeSlots())
	site2.SetExampleDuplicateEmail("owner@example.invalid")
	saga3, _ := newSaga(t, site2, standingWatch())
	result = saga3.BookFromScan(context.Background())
	if result.State != examplecafe.SagaDuplicateHeld {
		t.Fatalf("duplicate-email state=%s failure=%s", result.State, result.Failure)
	}
	if n := countRequests(site2, "POST", fakesite.PathExampleConfirm); n != 0 {
		t.Errorf("confirm dispatches = %d", n)
	}
}

func TestPollCadenceAndCongestionBackoff(t *testing.T) {
	policy := examplecafe.DefaultPollPolicy()
	if err := policy.Validate(); err != nil {
		t.Fatal(err)
	}
	watch := observeWatch()
	normal := slotStart("2027-01-05", 12, 0)
	if d := policy.NextInterval(watch, normal, 0, 0); d != 90*time.Second {
		t.Errorf("base min interval = %s", d)
	}
	if d := policy.NextInterval(watch, normal, 0, 1); d != 180*time.Second {
		t.Errorf("base max interval = %s", d)
	}
	churn := slotStart("2027-03-09", 22, 0) // day-before 22:00 for Mar 10
	if !examplecafe.InChurnWindow(watch, churn) {
		t.Error("day-before 22:00 not in churn window")
	}
	if d := policy.NextInterval(watch, churn, 0, 0); d != 60*time.Second {
		t.Errorf("churn min interval = %s", d)
	}
	if d := policy.NextInterval(watch, churn, 0, 1); d != 90*time.Second {
		t.Errorf("churn max interval = %s", d)
	}
	if d := policy.NextInterval(watch, normal, 3, 0); d != 720*time.Second {
		t.Errorf("congestion backoff = %s, want 720s", d)
	}
	if d := policy.NextInterval(watch, normal, 20, 1); d != policy.CongestionCap {
		t.Errorf("congestion cap = %s", d)
	}
	bad := policy
	bad.BaseMin = 10 * time.Second
	if err := bad.Validate(); err == nil {
		t.Error("hammering policy validated")
	}

	// Congestion scans back off and never read as sold out.
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	site.SetExampleCongestion(2)
	saga, _ := newSaga(t, site, observeWatch())
	var sleeps []time.Duration
	var events []examplecafe.PollEvent
	poller := &examplecafe.Poller{
		Saga: saga, MaxPolls: 3,
		Sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		},
		Rand:   func() float64 { return 0 },
		Notify: func(_ context.Context, e examplecafe.PollEvent) { events = append(events, e) },
	}
	if err := poller.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sleeps) != 2 || sleeps[0] != 180*time.Second || sleeps[1] != 360*time.Second {
		t.Errorf("congestion sleeps = %v", sleeps)
	}
	congestionEvents := 0
	for _, e := range events {
		if e.Kind == examplecafe.PollEventCongestion {
			congestionEvents++
		}
	}
	if congestionEvents != 2 {
		t.Errorf("congestion events = %d", congestionEvents)
	}
}

func TestPollerStandingBookAndSingleSession(t *testing.T) {
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	saga, _ := newSaga(t, site, standingWatch())
	var events []examplecafe.PollEvent
	poller := &examplecafe.Poller{
		Saga:   saga,
		Sleep:  func(context.Context, time.Duration) error { return nil },
		Rand:   func() float64 { return 0.5 },
		Notify: func(_ context.Context, e examplecafe.PollEvent) { events = append(events, e) },
	}
	if err := poller.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Kind != examplecafe.PollEventBooked {
		t.Errorf("events = %+v", events)
	}
	if len(site.ExampleReservations()) != 1 {
		t.Error("poller did not book exactly once")
	}

	// Concurrent Run is refused (single session).
	site2 := fakesite.New(t)
	site2.SetExampleSlots(fakeSlots())
	saga2, _ := newSaga(t, site2, observeWatch())
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	poller2 := &examplecafe.Poller{
		Saga: saga2,
		Sleep: func(ctx context.Context, _ time.Duration) error {
			select {
			case started <- struct{}{}:
			default:
			}
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		Rand: func() float64 { return 0.5 },
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- poller2.Run(ctx) }()
	<-started
	if err := poller2.Run(context.Background()); err == nil {
		t.Error("concurrent Run succeeded")
	}
	cancel()
	close(release)
	<-done
}
