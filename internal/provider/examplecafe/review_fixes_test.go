package examplecafe_test

// Probe tests for the independent-review findings B1–B4 + N1–N3
// (2026-12-22, HEAD a3c6252). Each test names the finding it pins.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/provider"
	"slot-sniper/internal/provider/examplecafe"
	"slot-sniper/internal/testutil/fakesite"
)

func scanCandidate(t *testing.T, p *examplecafe.Provider, slotID string) examplecafe.CandidateSlot {
	t.Helper()
	ctx := context.Background()
	if fr, _ := p.AgreeTerms(ctx); !fr.OK {
		t.Fatalf("AgreeTerms = %+v", fr)
	}
	if fr, _ := p.SetParty(ctx); !fr.OK {
		t.Fatalf("SetParty = %+v", fr)
	}
	scan, _ := p.ScanCalendar(ctx)
	if !scan.LoadedOK {
		t.Fatalf("scan = %+v", scan.Flow)
	}
	for _, c := range scan.Candidates {
		if c.SlotID() == slotID {
			return c
		}
	}
	t.Fatalf("slot %s not in scan", slotID)
	return examplecafe.CandidateSlot{}
}

// B1: ExecuteStep and direct SelectSlot/Confirm bypassed observe
// mode + StandingAuth. None of them may create or confirm a hold
// outside Saga.Book, in observe or standing mode.
func TestB1DirectAndExecuteStepCannotCreateHold(t *testing.T) {
	for _, watch := range []examplecafe.WatchDefinition{observeWatch(), standingWatch()} {
		site := fakesite.New(t)
		site.SetExampleSlots(fakeSlots())
		p := newProvider(t, site, watch)
		candidate := scanCandidate(t, p, "pc-slot-c1")
		target := provider.WatchTarget{WatchID: watch.WatchID, TargetKey: watch.TargetKey()}

		for _, step := range []string{
			examplecafe.StepSelectSlot, examplecafe.StepSkipGoods, examplecafe.StepConfirm,
		} {
			result, _ := p.ExecuteStep(context.Background(), target, step,
				domain.StepParams{EndpointName: step, TargetSlotID: candidate.SlotID()}, nil)
			if result.OK || result.Failure != domain.FailurePolicyBlocked {
				t.Errorf("mode %s ExecuteStep %s = %+v, want policy_blocked", watch.Mode, step, result)
			}
		}
		if _, fr, _ := p.SelectSlot(context.Background(), candidate); fr.OK ||
			fr.Failure != domain.FailurePolicyBlocked {
			t.Errorf("mode %s direct SelectSlot = %+v, want policy_blocked", watch.Mode, fr)
		}
		if fr, _ := p.Confirm(context.Background()); fr.OK ||
			fr.Failure != domain.FailurePolicyBlocked {
			t.Errorf("mode %s direct Confirm = %+v, want policy_blocked", watch.Mode, fr)
		}
		if _, live := p.CurrentHold(); live {
			t.Errorf("mode %s: hold created outside saga", watch.Mode)
		}
		if n := countRequests(site, "POST", fakesite.PathExampleSlotSelect); n != 0 {
			t.Errorf("mode %s select dispatches = %d, want 0", watch.Mode, n)
		}
		if n := countRequests(site, "POST", fakesite.PathExampleConfirm); n != 0 {
			t.Errorf("mode %s confirm dispatches = %d, want 0", watch.Mode, n)
		}
		if len(site.ExampleReservations()) != 0 {
			t.Errorf("mode %s booked outside saga", watch.Mode)
		}
	}

	// After a saga booking completes the provider is disarmed: a
	// direct confirm/select afterwards still refuses.
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	saga, p := newSaga(t, site, standingWatch())
	if result := saga.BookFromScan(context.Background()); result.State != examplecafe.SagaBooked {
		t.Fatalf("saga booking state = %s", result.State)
	}
	candidate := examplecafe.CandidateSlot{
		Slot: domain.Slot{SlotID: "pc-slot-c2", StartsAt: slotStart("2027-03-11", 18, 30), Reservable: true},
		Date: "2027-03-11", SeatType: examplecafe.SeatC, PartySize: 6, Currency: "JPY",
	}
	if _, fr, _ := p.SelectSlot(context.Background(), candidate); fr.OK {
		t.Error("post-saga direct SelectSlot succeeded; provider not disarmed")
	}
	if fr, _ := p.Confirm(context.Background()); fr.OK {
		t.Error("post-saga direct Confirm succeeded; provider not disarmed")
	}
	if n := countRequests(site, "POST", fakesite.PathExampleSlotSelect); n != 1 {
		t.Errorf("select dispatches = %d, want exactly the saga's 1", n)
	}
	if n := countRequests(site, "POST", fakesite.PathExampleConfirm); n != 1 {
		t.Errorf("confirm dispatches = %d, want exactly the saga's 1", n)
	}
}

// B2: StandingAuth was unpinned. Minting refuses non-pinned scope;
// widening bounds or swapping refs fails validation even when
// watch and auth are widened together.
func TestB2StandingAuthOwnerPinned(t *testing.T) {
	w := standingWatch()
	now := time.Now()
	auth, err := examplecafe.StandingAuthForExample(w, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	candidate := examplecafe.CandidateSlot{
		Slot: domain.Slot{SlotID: "pc-slot-c1", StartsAt: slotStart("2027-03-10", 12, 0), Reservable: true},
		Date: "2027-03-10", SeatType: examplecafe.SeatC, PartySize: 6, Currency: "JPY",
	}
	if err := auth.ValidateAgainst(w, candidate, now); err != nil {
		t.Fatalf("pinned scope rejected: %v", err)
	}
	if auth.EarliestTimeOfDay != "10:30" || auth.LatestTimeOfDay != "19:00" ||
		auth.IdentityRef != identityRef || auth.EmailRef != emailRef {
		t.Errorf("minted auth bounds/refs = %s-%s %s %s",
			auth.EarliestTimeOfDay, auth.LatestTimeOfDay, auth.IdentityRef, auth.EmailRef)
	}

	// Minting refuses every non-owner shape.
	febParty2 := w
	febParty2.WatchID = "feb-party2"
	febParty2.Dates = []string{"2027-02-10", "2027-02-11"}
	febParty2.PartySize = 2
	febParty2.SeatTypes = []examplecafe.SeatType{examplecafe.SeatB}
	widenedBounds := w
	widenedBounds.EarliestTimeOfDay = "08:00"
	widenedBounds.LatestTimeOfDay = "21:00"
	unbounded := w
	unbounded.EarliestTimeOfDay = ""
	unbounded.LatestTimeOfDay = ""
	extraDate := w
	extraDate.Dates = []string{"2027-03-10", "2027-03-11", "2027-03-12"}
	for name, bad := range map[string]examplecafe.WatchDefinition{
		"feb party2":     febParty2,
		"widened bounds": widenedBounds,
		"unbounded":      unbounded,
		"extra date":     extraDate,
		"observe":        observeWatch(),
	} {
		if _, err := examplecafe.StandingAuthForExample(bad, now.Add(-time.Hour)); err == nil {
			t.Errorf("minting %s succeeded, want refusal", name)
		}
	}

	// Validation fails when watch+auth are widened together, when
	// bounds alone are widened on either side, and when refs swap.
	wideAuth := auth
	wideAuth.EarliestTimeOfDay = "08:00"
	wideAuth.LatestTimeOfDay = "21:00"
	if err := wideAuth.ValidateAgainst(widenedBounds, candidate, now); !errors.Is(err, examplecafe.ErrOutsideStandingAuth) {
		t.Errorf("widened-together bounds err = %v", err)
	}
	if err := wideAuth.ValidateAgainst(w, candidate, now); err == nil {
		t.Error("widened auth bounds validated against owner watch")
	}
	if err := auth.ValidateAgainst(widenedBounds, candidate, now); err == nil {
		t.Error("owner auth validated against widened watch")
	}
	swappedWatch := w
	swappedWatch.IdentityRef = domain.SecretRef("ref:other-identity")
	swappedWatch.EmailRef = domain.SecretRef("ref:other-email")
	if err := auth.ValidateAgainst(swappedWatch, candidate, now); err == nil {
		t.Error("auth validated after identity/email ref swap on watch")
	}
	swappedAuth := auth
	swappedAuth.IdentityRef = swappedWatch.IdentityRef
	swappedAuth.EmailRef = swappedWatch.EmailRef
	if err := swappedAuth.ValidateAgainst(w, candidate, now); err == nil {
		t.Error("ref-swapped auth validated against owner watch")
	}
	// A hand-built Feb party-2 auth+watch pair fails the pin.
	febAuth := auth
	febAuth.WatchID = febParty2.WatchID
	febAuth.Dates = febParty2.Dates
	febAuth.PartySize = 2
	febAuth.SeatTypes = febParty2.SeatTypes
	febCandidate := examplecafe.CandidateSlot{
		Slot: domain.Slot{SlotID: "feb-1", StartsAt: slotStart("2027-02-10", 12, 0), Reservable: true},
		Date: "2027-02-10", SeatType: examplecafe.SeatB, PartySize: 2, Currency: "JPY",
	}
	if err := febAuth.ValidateAgainst(febParty2, febCandidate, now); err == nil {
		t.Error("hand-built feb party2 auth validated")
	}
	// Tampered expiry fails.
	lateAuth := auth
	lateAuth.ExpiresAt = auth.ExpiresAt.Add(24 * time.Hour)
	if err := lateAuth.ValidateAgainst(w, candidate, now); err == nil {
		t.Error("extended-expiry auth validated")
	}
}

// B3: relay had no run/hold binding or single-use, and a zero
// ReceivedAt bypassed freshness. Reuse across watch/slot fails;
// zero-time and unbound requests fail before the mailbox.
func TestB3RelayBindingSingleUseAndTimestamps(t *testing.T) {
	now := time.Now()
	baseReq := examplecafe.CodeRequest{
		RunID: "run-1", HoldID: "hold-1", WatchID: "w1",
		EmailRef: emailRef, SlotID: "pc-slot-c1", Date: "2027-03-10",
		RequestedAt: now, HoldExpiresAt: now.Add(15 * time.Minute),
	}
	goodMsg := examplecafe.MailboxMessage{
		MessageID:  "msg-1",
		From:       "noreply@" + examplecafe.CafeMailDomain,
		Body:       "code 123456",
		ReceivedAt: now.Add(time.Second),
	}
	mailbox := &fakeMailbox{msg: goodMsg}
	relay := &examplecafe.AgentMailboxRelay{
		Source: mailbox, Extract: examplecafe.DigitCodeExtractor(6),
	}
	if _, err := relay.WaitEmailCode(context.Background(), baseReq); err != nil {
		t.Fatalf("first consume: %v", err)
	}
	// Same message again: same request, then reused across a
	// different watch/slot/run/hold — all refuse.
	if _, err := relay.WaitEmailCode(context.Background(), baseReq); !errors.Is(err, examplecafe.ErrCodeUnavailable) {
		t.Errorf("same-request reuse err = %v", err)
	}
	otherReq := baseReq
	otherReq.RunID = "run-2"
	otherReq.HoldID = "hold-2"
	otherReq.WatchID = "w2"
	otherReq.SlotID = "pc-slot-c2"
	if _, err := relay.WaitEmailCode(context.Background(), otherReq); !errors.Is(err, examplecafe.ErrCodeUnavailable) {
		t.Errorf("cross-watch/slot reuse err = %v", err)
	}

	// Unbound requests fail before touching the mailbox.
	for name, mutate := range map[string]func(*examplecafe.CodeRequest){
		"no run":        func(r *examplecafe.CodeRequest) { r.RunID = "" },
		"no hold":       func(r *examplecafe.CodeRequest) { r.HoldID = "" },
		"no watch":      func(r *examplecafe.CodeRequest) { r.WatchID = "" },
		"no slot":       func(r *examplecafe.CodeRequest) { r.SlotID = "" },
		"zero request":  func(r *examplecafe.CodeRequest) { r.RequestedAt = time.Time{} },
		"zero deadline": func(r *examplecafe.CodeRequest) { r.HoldExpiresAt = time.Time{} },
	} {
		req := baseReq
		mutate(&req)
		mb := &fakeMailbox{msg: goodMsg}
		r := &examplecafe.AgentMailboxRelay{Source: mb, Extract: examplecafe.DigitCodeExtractor(6)}
		if _, err := r.WaitEmailCode(context.Background(), req); !errors.Is(err, examplecafe.ErrCodeUnavailable) {
			t.Errorf("%s: err = %v", name, err)
		}
		if mb.calls != 0 {
			t.Errorf("%s: mailbox touched %d times for unbound request", name, mb.calls)
		}
	}

	// Message-side failures: zero ReceivedAt, missing MessageID,
	// subdomain/suffix/multi-@ senders, mail after the deadline.
	for name, msg := range map[string]examplecafe.MailboxMessage{
		"zero received":    {MessageID: "m-zero", From: "noreply@" + examplecafe.CafeMailDomain, Body: "code 123456"},
		"no message id":    {From: "noreply@" + examplecafe.CafeMailDomain, Body: "code 123456", ReceivedAt: now},
		"subdomain":        {MessageID: "m-sub", From: "noreply@sub." + examplecafe.CafeMailDomain, Body: "code 123456", ReceivedAt: now},
		"suffix lookalike": {MessageID: "m-suffix", From: "noreply@" + examplecafe.CafeMailDomain + ".evil.example", Body: "code 123456", ReceivedAt: now},
		"multi at":         {MessageID: "m-multi", From: "evil@example.invalid@" + examplecafe.CafeMailDomain, Body: "code 123456", ReceivedAt: now},
		"display spoof":    {MessageID: "m-spoof", From: "\"noreply@" + examplecafe.CafeMailDomain + "\" <evil@example.invalid>", Body: "code 123456", ReceivedAt: now},
		"after deadline":   {MessageID: "m-late", From: "noreply@" + examplecafe.CafeMailDomain, Body: "code 123456", ReceivedAt: now.Add(time.Hour)},
	} {
		r := &examplecafe.AgentMailboxRelay{
			Source: &fakeMailbox{msg: msg}, Extract: examplecafe.DigitCodeExtractor(6),
		}
		if _, err := r.WaitEmailCode(context.Background(), baseReq); !errors.Is(err, examplecafe.ErrCodeUnavailable) {
			t.Errorf("%s: err = %v, want ErrCodeUnavailable", name, err)
		}
	}
	// Display-name form with the exact domain still works.
	r := &examplecafe.AgentMailboxRelay{
		Source: &fakeMailbox{msg: examplecafe.MailboxMessage{
			MessageID:  "m-display",
			From:       "Example Cafe <noreply@" + examplecafe.CafeMailDomain + ">",
			Body:       "code 123456",
			ReceivedAt: now,
		}},
		Extract: examplecafe.DigitCodeExtractor(6),
	}
	if _, err := r.WaitEmailCode(context.Background(), baseReq); err != nil {
		t.Errorf("display-name exact-domain sender rejected: %v", err)
	}
}

// B4: an initial captcha killed the standing poller before the
// seam was reachable. Standing mode transitions gate→seam/Book and
// survives; observe mode still notifies and stops, seam untouched.
func TestB4StandingPollerSurvivesInitialCaptcha(t *testing.T) {
	// Standing + initial captcha + match: seam clears, books.
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	site.SetExampleCaptcha(examplecafe.StepAgreeTerms, 1)
	saga, p := newSaga(t, site, standingWatch())
	seam := &fakeCaptcha{provider: p}
	saga.Captcha = seam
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
	if seam.calls != 1 {
		t.Errorf("seam calls = %d, want 1", seam.calls)
	}
	if len(events) != 1 || events[0].Kind != examplecafe.PollEventBooked {
		t.Errorf("events = %+v, want one booked", events)
	}
	if len(site.ExampleReservations()) != 1 {
		t.Error("standing poller did not book after initial captcha")
	}

	// Standing + initial captcha + no match: poller survives and
	// keeps polling (MaxPolls reached), no gate-stop event.
	site2 := fakesite.New(t)
	slots := fakeSlots()
	slots[1].Reservable = false
	slots[2].Reservable = false
	site2.SetExampleSlots(slots)
	site2.SetExampleCaptcha(examplecafe.StepAgreeTerms, 1)
	saga2, p2 := newSaga(t, site2, standingWatch())
	seam2 := &fakeCaptcha{provider: p2}
	saga2.Captcha = seam2
	var events2 []examplecafe.PollEvent
	sleeps := 0
	poller2 := &examplecafe.Poller{
		Saga: saga2, MaxPolls: 3,
		Sleep: func(context.Context, time.Duration) error { sleeps++; return nil },
		Rand:  func() float64 { return 0.5 },
		Notify: func(_ context.Context, e examplecafe.PollEvent) {
			events2 = append(events2, e)
		},
	}
	if err := poller2.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if seam2.calls != 1 {
		t.Errorf("no-match seam calls = %d, want 1", seam2.calls)
	}
	if sleeps != 2 {
		t.Errorf("poll sleeps = %d, want 2 (3 polls survived)", sleeps)
	}
	for _, e := range events2 {
		if e.Kind == examplecafe.PollEventGate || e.Kind == examplecafe.PollEventNeedsHuman {
			t.Errorf("standing poller stopped on gate event %+v", e)
		}
	}

	// Observe + initial captcha: notify gate and stop; the seam
	// is never spent on observe even when wired.
	site3 := fakesite.New(t)
	site3.SetExampleSlots(fakeSlots())
	site3.SetExampleCaptcha(examplecafe.StepAgreeTerms, 1)
	saga3, p3 := newSaga(t, site3, observeWatch())
	seam3 := &fakeCaptcha{provider: p3}
	saga3.Captcha = seam3
	var events3 []examplecafe.PollEvent
	poller3 := &examplecafe.Poller{
		Saga: saga3, MaxPolls: 3,
		Sleep:  func(context.Context, time.Duration) error { return nil },
		Rand:   func() float64 { return 0.5 },
		Notify: func(_ context.Context, e examplecafe.PollEvent) { events3 = append(events3, e) },
	}
	if err := poller3.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if seam3.calls != 0 {
		t.Errorf("observe seam calls = %d, want 0", seam3.calls)
	}
	if len(events3) != 1 || events3[0].Kind != examplecafe.PollEventGate ||
		events3[0].Gate != domain.GateCaptcha {
		t.Errorf("observe events = %+v, want one captcha gate stop", events3)
	}
	if n := countRequests(site3, "POST", fakesite.PathExampleSlotSelect); n != 0 {
		t.Errorf("observe select dispatches = %d", n)
	}
}

// N1: %#v (GoString) must redact like %v does.
func TestN1GoStringRedaction(t *testing.T) {
	identity := examplecafe.Identity{Name: "Secret Name", Phone: "090-1111", Email: "a@example.invalid"}
	code := examplecafe.EmailCode("987654")
	msg := examplecafe.MailboxMessage{
		MessageID: "m1", From: "noreply@" + examplecafe.CafeMailDomain,
		Subject: "code 987654", Body: "your code is 987654", ReceivedAt: time.Now(),
	}
	for name, s := range map[string]string{
		"identity %#v": fmt.Sprintf("%#v", identity),
		"identity %q":  fmt.Sprintf("%q", identity),
		"code %#v":     fmt.Sprintf("%#v", code),
		"message %#v":  fmt.Sprintf("%#v", msg),
		"message %v":   fmt.Sprintf("%v", msg),
		"message %+v":  fmt.Sprintf("%+v", msg),
	} {
		if strings.Contains(s, "Secret") || strings.Contains(s, "987654") ||
			strings.Contains(s, "example.invalid") || strings.Contains(s, "090-1111") {
			t.Errorf("%s leaked: %s", name, s)
		}
	}
}

// blockingCaptcha only returns when its context ends. Counters
// are atomic: after an attempt timeout the seam goroutine may
// still be unwinding while the test reads them.
type blockingCaptcha struct {
	calls        atomic.Int32
	deadlineNano atomic.Int64
}

func (b *blockingCaptcha) AttemptCaptcha(ctx context.Context, _ examplecafe.CaptchaChallenge) (examplecafe.CaptchaAttempt, error) {
	b.calls.Add(1)
	if dl, ok := ctx.Deadline(); ok {
		b.deadlineNano.Store(dl.UnixNano())
	}
	<-ctx.Done()
	return examplecafe.CaptchaAttempt{}, ctx.Err()
}

// N2: captcha attempts are bounded by attempt timeout, episode
// wall, and a saga-lifetime cap across runs.
func TestN2CaptchaTimeoutEpisodeAndLifetimeCaps(t *testing.T) {
	// Attempt timeout: a seam that only returns on ctx.Done is
	// cut at the bound and routes to needs-human.
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	site.SetExampleCaptcha(examplecafe.StepSubmitIdentity, 5)
	saga, _ := newSaga(t, site, standingWatch())
	blocking := &blockingCaptcha{}
	saga.Captcha = blocking
	saga.CaptchaAttemptTimeout = 30 * time.Millisecond
	start := time.Now()
	result := saga.BookFromScan(context.Background())
	if result.State != examplecafe.SagaNeedsHumanCaptcha {
		t.Fatalf("timeout state = %s, want needs_human_captcha", result.State)
	}
	if blocking.calls.Load() != 1 {
		t.Errorf("blocking seam calls = %d, want 1 (timeout ends episode)", blocking.calls.Load())
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("attempt timeout took %s", elapsed)
	}

	// Attempt timeout hard cap: an oversized config clamps to 60s.
	site2 := fakesite.New(t)
	site2.SetExampleSlots(fakeSlots())
	site2.SetExampleCaptcha(examplecafe.StepSubmitIdentity, 5)
	saga2, _ := newSaga(t, site2, standingWatch())
	blocking2 := &blockingCaptcha{}
	saga2.Captcha = blocking2
	saga2.CaptchaAttemptTimeout = 10 * time.Minute
	saga2.CaptchaEpisodeTimeout = 40 * time.Millisecond // episode wall binds first
	result = saga2.BookFromScan(context.Background())
	if result.State != examplecafe.SagaNeedsHumanCaptcha {
		t.Fatalf("episode-wall state = %s", result.State)
	}
	if blocking2.calls.Load() != 1 {
		t.Errorf("episode-wall seam calls = %d, want 1", blocking2.calls.Load())
	}
	if until := time.Until(time.Unix(0, blocking2.deadlineNano.Load())); until > 61*time.Second {
		t.Errorf("attempt deadline %s out, want clamped <=60s", until)
	}

	// Lifetime cap across runs: cap 1, unclearable captcha; the
	// second Book attempt spends zero further seam attempts.
	site3 := fakesite.New(t)
	site3.SetExampleSlots(fakeSlots())
	site3.SetExampleCaptcha(examplecafe.StepSubmitIdentity, 10)
	saga3, p3 := newSaga(t, site3, standingWatch())
	seam3 := &fakeCaptcha{provider: p3, answer: "wrong"}
	saga3.Captcha = seam3
	saga3.CaptchaLifetimeCap = 1
	candidate := examplecafe.CandidateSlot{
		Slot: domain.Slot{SlotID: "pc-slot-c1", StartsAt: slotStart("2027-03-10", 12, 0), Reservable: true},
		Date: "2027-03-10", SeatType: examplecafe.SeatC, PartySize: 6, Currency: "JPY",
	}
	if result := saga3.Book(context.Background(), candidate); result.State != examplecafe.SagaNeedsHumanCaptcha {
		t.Fatalf("lifetime first state = %s", result.State)
	}
	if seam3.calls != 1 {
		t.Fatalf("lifetime seam calls after first run = %d, want 1", seam3.calls)
	}
	site3.SetExampleSlots(fakeSlots()) // reset hold/flow, keep captcha armed
	if result := saga3.Book(context.Background(), candidate); result.State != examplecafe.SagaNeedsHumanCaptcha {
		t.Fatalf("lifetime second state = %s", result.State)
	}
	if seam3.calls != 1 {
		t.Errorf("lifetime seam calls after second run = %d, want still 1", seam3.calls)
	}
}

// N3: read-back must cross-check date/seat/party/start, not just
// slot ID. A mismatched record is never booked.
func TestN3ReadBackCrossCheck(t *testing.T) {
	for name, override := range map[string]*fakesite.ExampleReservation{
		"date":  {Date: "2027-03-12"},
		"seat":  {SeatType: "B"},
		"party": {PartySize: 2},
		"start": {StartsAt: slotStart("2027-03-10", 13, 0)},
	} {
		site := fakesite.New(t)
		site.SetExampleSlots(fakeSlots())
		site.SetExampleReadBackOverride(override)
		saga, _ := newSaga(t, site, standingWatch())
		saga.VerifyAttempts = 2
		result := saga.BookFromScan(context.Background())
		if result.State == examplecafe.SagaBooked {
			t.Errorf("%s mismatch booked: %+v", name, result)
		}
		if result.State != examplecafe.SagaAmbiguousNeedsHuman {
			t.Errorf("%s mismatch state = %s, want ambiguous_needs_human", name, result.State)
		}
		if result.ReservationID != "" {
			t.Errorf("%s mismatch claimed reservation %s", name, result.ReservationID)
		}
		if n := countRequests(site, "POST", fakesite.PathExampleConfirm); n != 1 {
			t.Errorf("%s mismatch confirm dispatches = %d, want 1", name, n)
		}
	}

	// Provider VerifyReadBack: target ID with wrong shape is
	// held-but-unverified; correct shape verifies.
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	saga, p := newSaga(t, site, standingWatch())
	if result := saga.BookFromScan(context.Background()); result.State != examplecafe.SagaBooked {
		t.Fatalf("booking state = %s", result.State)
	}
	target := provider.WatchTarget{WatchID: standingWatch().WatchID, TargetKey: standingWatch().TargetKey()}
	evidence, failure, err := p.VerifyReadBack(context.Background(), target, "pc-slot-c1")
	if err != nil || failure != domain.FailureNone || !evidence.Verified {
		t.Errorf("clean verify = %+v failure=%s err=%v", evidence, failure, err)
	}
	site.SetExampleReadBackOverride(&fakesite.ExampleReservation{PartySize: 2})
	evidence, failure, err = p.VerifyReadBack(context.Background(), target, "pc-slot-c1")
	if err != nil || evidence.Verified || failure != domain.FailureSiteChanged {
		t.Errorf("mismatched verify = %+v failure=%s err=%v, want unverified site_changed",
			evidence, failure, err)
	}
}
