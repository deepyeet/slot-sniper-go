package examplecafe_test

// Probe tests for the re-review residuals on 36b268f
// (2026-12-22): B-1 owner ref/watch pinning, B-2 arm binding to
// run+candidate under concurrency, plus MailboxMessage JSON
// redaction, relay grace/sender/date, and VerifyReadBack exact
// start when the candidate is known.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/provider"
	"slot-sniper/internal/provider/examplecafe"
	"slot-sniper/internal/testutil/fakesite"
)

// B-1: identity/email ref VALUES and WatchID are owner
// constants. Both refs swapped together — on watch and auth
// alike, in either sense — fails mint and validate.
func TestReReviewB1BothSwappedRefsFailMintAndValidate(t *testing.T) {
	if examplecafe.ExampleWatchID != "example-cafe-2027-03-10-11-party6-seat-c" ||
		examplecafe.ExampleIdentityRef != domain.SecretRef("ref:example-cafe-identity") ||
		examplecafe.ExampleEmailRef != domain.SecretRef("ref:example-cafe-email") {
		t.Fatalf("owner constants = %q %q %q", examplecafe.ExampleWatchID,
			examplecafe.ExampleIdentityRef, examplecafe.ExampleEmailRef)
	}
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

	// Both refs replaced together on watch AND auth.
	bothOther := w
	bothOther.IdentityRef = domain.SecretRef("ref:other-identity")
	bothOther.EmailRef = domain.SecretRef("ref:other-email")
	bothOtherAuth := auth
	bothOtherAuth.IdentityRef = bothOther.IdentityRef
	bothOtherAuth.EmailRef = bothOther.EmailRef
	// Identity and email refs swapped with each other, both sides.
	crossed := w
	crossed.IdentityRef = examplecafe.ExampleEmailRef
	crossed.EmailRef = examplecafe.ExampleIdentityRef
	crossedAuth := auth
	crossedAuth.IdentityRef = crossed.IdentityRef
	crossedAuth.EmailRef = crossed.EmailRef
	// WatchID replaced on both sides.
	otherID := w
	otherID.WatchID = "example-cafe-other"
	otherIDAuth := auth
	otherIDAuth.WatchID = otherID.WatchID
	// A non-pinned email ref name on both sides.
	oldEmail := w
	oldEmail.EmailRef = domain.SecretRef("ref:example-cafe-email-old")
	oldEmailAuth := auth
	oldEmailAuth.EmailRef = oldEmail.EmailRef

	for name, tc := range map[string]struct {
		watch examplecafe.WatchDefinition
		auth  examplecafe.StandingAuth
	}{
		"both refs other": {bothOther, bothOtherAuth},
		"refs crossed":    {crossed, crossedAuth},
		"watch id other":  {otherID, otherIDAuth},
		"old email ref":   {oldEmail, oldEmailAuth},
	} {
		if _, err := examplecafe.StandingAuthForExample(tc.watch, now.Add(-time.Hour)); err == nil {
			t.Errorf("%s: mint succeeded, want refusal", name)
		}
		if err := tc.auth.ValidateScope(tc.watch, now); !errors.Is(err, examplecafe.ErrOutsideStandingAuth) {
			t.Errorf("%s: ValidateScope err = %v, want outside scope", name, err)
		}
		if err := tc.auth.ValidateAgainst(tc.watch, candidate, now); err == nil {
			t.Errorf("%s: ValidateAgainst succeeded, want refusal", name)
		}
	}
}

// blockingIdentity parks the saga inside ResolveIdentity — after
// the arm, before any dispatch — until released.
type blockingIdentity struct {
	identity examplecafe.Identity
	entered  chan struct{}
	release  chan struct{}
}

func (b *blockingIdentity) ResolveIdentity(ctx context.Context, _ domain.SecretRef) (examplecafe.Identity, error) {
	close(b.entered)
	select {
	case <-b.release:
		return b.identity, nil
	case <-ctx.Done():
		return examplecafe.Identity{}, ctx.Err()
	}
}

// blockingRelay parks the saga inside the code wait — hold live,
// confirm undispatched — until released.
type blockingRelay struct {
	entered chan struct{}
	release chan struct{}
}

func (b *blockingRelay) WaitEmailCode(ctx context.Context, _ examplecafe.CodeRequest) (examplecafe.EmailCode, error) {
	close(b.entered)
	select {
	case <-b.release:
		return examplecafe.EmailCode(fakesite.DefaultExampleEmailCode), nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// B-2: the arm is bound to one run+candidate via a saga-internal
// token. A concurrent direct SelectSlot/Confirm/in-hold call
// during the armed saga — same candidate included — refuses with
// no dispatch and no (extra) hold; the saga then books exactly
// once.
func TestReReviewB2ConcurrentDirectCallsDuringArmedSagaRefuse(t *testing.T) {
	candidate := examplecafe.CandidateSlot{
		Slot: domain.Slot{SlotID: "pc-slot-c1", StartsAt: slotStart("2027-03-10", 12, 0), Reservable: true},
		Date: "2027-03-10", SeatType: examplecafe.SeatC, PartySize: 6, Currency: "JPY",
	}

	// Armed, pre-select (parked in identity resolution).
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	saga, p := newSaga(t, site, standingWatch())
	blocking := &blockingIdentity{
		identity: examplecafe.Identity{Name: "Fake Owner", Phone: "+81-90-0000-0000", Email: "owner@example.invalid"},
		entered:  make(chan struct{}),
		release:  make(chan struct{}),
	}
	saga.Identity = blocking
	resultCh := make(chan examplecafe.SagaResult, 1)
	go func() { resultCh <- saga.Book(context.Background(), candidate) }()
	select {
	case <-blocking.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("saga never reached identity resolution")
	}
	// Concurrent direct calls, same and other candidate.
	if _, fr, _ := p.SelectSlot(context.Background(), candidate); fr.OK ||
		fr.Failure != domain.FailurePolicyBlocked {
		t.Errorf("concurrent direct SelectSlot (armed candidate) = %+v, want policy_blocked", fr)
	}
	other := candidate
	other.Slot.SlotID = "pc-slot-c2"
	other.Date = "2027-03-11"
	other.Slot.StartsAt = slotStart("2027-03-11", 18, 30)
	if _, fr, _ := p.SelectSlot(context.Background(), other); fr.OK ||
		fr.Failure != domain.FailurePolicyBlocked {
		t.Errorf("concurrent direct SelectSlot (other candidate) = %+v, want policy_blocked", fr)
	}
	if fr, _ := p.Confirm(context.Background()); fr.OK ||
		fr.Failure != domain.FailurePolicyBlocked {
		t.Errorf("concurrent direct Confirm = %+v, want policy_blocked", fr)
	}
	if _, live := p.CurrentHold(); live {
		t.Error("concurrent direct call created a hold")
	}
	if n := countRequests(site, "POST", fakesite.PathExampleSlotSelect); n != 0 {
		t.Errorf("select dispatches during armed saga = %d, want 0", n)
	}
	if n := countRequests(site, "POST", fakesite.PathExampleConfirm); n != 0 {
		t.Errorf("confirm dispatches during armed saga = %d, want 0", n)
	}
	close(blocking.release)
	select {
	case result := <-resultCh:
		if result.State != examplecafe.SagaBooked {
			t.Fatalf("saga state after release = %s failure=%s", result.State, result.Failure)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("saga never finished after release")
	}
	if n := countRequests(site, "POST", fakesite.PathExampleSlotSelect); n != 1 {
		t.Errorf("select dispatches = %d, want exactly the saga's 1", n)
	}
	if n := countRequests(site, "POST", fakesite.PathExampleConfirm); n != 1 {
		t.Errorf("confirm dispatches = %d, want exactly the saga's 1", n)
	}
	if len(site.ExampleReservations()) != 1 {
		t.Error("reservations != 1 after saga booking")
	}

	// Armed, hold live (parked in the code wait): direct
	// select/confirm/in-hold still refuse; no early confirm.
	site2 := fakesite.New(t)
	site2.SetExampleSlots(fakeSlots())
	saga2, p2 := newSaga(t, site2, standingWatch())
	relay := &blockingRelay{entered: make(chan struct{}), release: make(chan struct{})}
	saga2.Relay = relay
	resultCh2 := make(chan examplecafe.SagaResult, 1)
	go func() { resultCh2 <- saga2.BookFromScan(context.Background()) }()
	select {
	case <-relay.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("saga never reached code wait")
	}
	if _, fr, _ := p2.SelectSlot(context.Background(), candidate); fr.OK ||
		fr.Failure != domain.FailurePolicyBlocked {
		t.Errorf("in-hold direct SelectSlot = %+v, want policy_blocked", fr)
	}
	if fr, _ := p2.Confirm(context.Background()); fr.OK ||
		fr.Failure != domain.FailurePolicyBlocked {
		t.Errorf("in-hold direct Confirm = %+v, want policy_blocked", fr)
	}
	if fr, _ := p2.SkipGoods(context.Background()); fr.OK ||
		fr.Failure != domain.FailurePolicyBlocked {
		t.Errorf("in-hold direct SkipGoods = %+v, want policy_blocked", fr)
	}
	if n := countRequests(site2, "POST", fakesite.PathExampleSlotSelect); n != 1 {
		t.Errorf("in-hold select dispatches = %d, want only the saga's 1", n)
	}
	if n := countRequests(site2, "POST", fakesite.PathExampleConfirm); n != 0 {
		t.Errorf("in-hold confirm dispatches = %d, want 0 before saga confirm", n)
	}
	if len(site2.ExampleReservations()) != 0 {
		t.Error("concurrent direct call booked during code wait")
	}
	close(relay.release)
	select {
	case result := <-resultCh2:
		if result.State != examplecafe.SagaBooked {
			t.Fatalf("in-hold saga state after release = %s failure=%s", result.State, result.Failure)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("in-hold saga never finished after release")
	}
	if n := countRequests(site2, "POST", fakesite.PathExampleConfirm); n != 1 {
		t.Errorf("confirm dispatches = %d, want exactly the saga's 1", n)
	}
}

// MailboxMessage MarshalJSON must redact subject/body (the code
// rides there), including nested in another struct.
func TestReReviewMailboxMessageMarshalJSONRedacts(t *testing.T) {
	msg := examplecafe.MailboxMessage{
		MessageID: "m1", From: "noreply@" + examplecafe.CafeMailDomain,
		Subject: "code 987654", Body: "your code is 987654", ReceivedAt: time.Now(),
	}
	for name, v := range map[string]any{
		"direct": msg,
		"nested": struct {
			Msg examplecafe.MailboxMessage `json:"msg"`
		}{Msg: msg},
		"slice": []examplecafe.MailboxMessage{msg},
	} {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("%s marshal: %v", name, err)
		}
		if strings.Contains(string(data), "987654") || strings.Contains(string(data), "your code") {
			t.Errorf("%s marshal leaked subject/body: %s", name, data)
		}
		if !strings.Contains(string(data), "[redacted]") || !strings.Contains(string(data), "m1") {
			t.Errorf("%s marshal = %s, want redacted subject/body with message id", name, data)
		}
	}
}

// Relay residuals: no after-deadline grace (small pre-request
// grace kept), sender trailing junk rejected, CodeRequest.Date
// mandatory.
func TestReReviewRelayGraceSenderAndDate(t *testing.T) {
	now := time.Now()
	req := examplecafe.CodeRequest{
		RunID: "run-1", HoldID: "hold-1", WatchID: examplecafe.ExampleWatchID,
		EmailRef: emailRef, SlotID: "pc-slot-c1", Date: "2027-03-10",
		RequestedAt: now, HoldExpiresAt: now.Add(15 * time.Minute),
	}
	msgAt := func(id string, received time.Time) examplecafe.MailboxMessage {
		return examplecafe.MailboxMessage{
			MessageID: id, From: "noreply@" + examplecafe.CafeMailDomain,
			Body: "code 123456", ReceivedAt: received,
		}
	}
	try := func(msg examplecafe.MailboxMessage) error {
		r := &examplecafe.AgentMailboxRelay{
			Source: &fakeMailbox{msg: msg}, Extract: examplecafe.DigitCodeExtractor(6),
		}
		_, err := r.WaitEmailCode(context.Background(), req)
		return err
	}
	// After-deadline: at expiry and inside the old +1min grace
	// both refuse now.
	for name, received := range map[string]time.Time{
		"at deadline":        req.HoldExpiresAt,
		"30s after deadline": req.HoldExpiresAt.Add(30 * time.Second),
		"59s after deadline": req.HoldExpiresAt.Add(59 * time.Second),
		"61s before request": now.Add(-61 * time.Second),
	} {
		if err := try(msgAt("m-"+name, received)); !errors.Is(err, examplecafe.ErrCodeUnavailable) {
			t.Errorf("%s: err = %v, want ErrCodeUnavailable", name, err)
		}
	}
	// Pre-request grace kept: mail triggered just before the
	// request was minted still counts; just before deadline too.
	for name, received := range map[string]time.Time{
		"30s before request": now.Add(-30 * time.Second),
		"60s before request": now.Add(-60 * time.Second),
		"1s before deadline": req.HoldExpiresAt.Add(-time.Second),
	} {
		if err := try(msgAt("m-ok-"+name, received)); err != nil {
			t.Errorf("%s: err = %v, want code", name, err)
		}
	}

	// Sender trailing junk and bracket abuse refuse; the two
	// legitimate shapes still pass.
	for _, from := range []string{
		"Example Cafe <noreply@" + examplecafe.CafeMailDomain + "> junk",
		"Example Cafe <noreply@" + examplecafe.CafeMailDomain + "> <evil@example.invalid>",
		"<noreply@" + examplecafe.CafeMailDomain + ">>",
		"<noreply@" + examplecafe.CafeMailDomain + "> ,",
		"noreply@" + examplecafe.CafeMailDomain + " junk",
		"noreply@" + examplecafe.CafeMailDomain + ">",
		"evil@example.invalid <noreply@" + examplecafe.CafeMailDomain + ">",
	} {
		msg := msgAt("m-sender", now)
		msg.From = from
		if err := try(msg); !errors.Is(err, examplecafe.ErrCodeUnavailable) {
			t.Errorf("sender %q: err = %v, want ErrCodeUnavailable", from, err)
		}
	}
	for _, from := range []string{
		"noreply@" + examplecafe.CafeMailDomain,
		"Example Cafe <noreply@" + examplecafe.CafeMailDomain + ">",
	} {
		msg := msgAt("m-sender-ok", now)
		msg.From = from
		if err := try(msg); err != nil {
			t.Errorf("sender %q: err = %v, want code", from, err)
		}
	}

	// Date is mandatory and must be a real day; the mailbox is
	// never touched for a dateless request.
	for _, date := range []string{"", "2027-13-01", "10-01-2027", "2027-03-10T12:00:00Z"} {
		bad := req
		bad.Date = date
		if err := bad.Validate(); err == nil {
			t.Errorf("date %q validated, want error", date)
		}
		mb := &fakeMailbox{msg: msgAt("m-date", now)}
		r := &examplecafe.AgentMailboxRelay{Source: mb, Extract: examplecafe.DigitCodeExtractor(6)}
		if _, err := r.WaitEmailCode(context.Background(), bad); !errors.Is(err, examplecafe.ErrCodeUnavailable) {
			t.Errorf("date %q: err = %v, want ErrCodeUnavailable", date, err)
		}
		if mb.calls != 0 {
			t.Errorf("date %q: mailbox touched %d times", date, mb.calls)
		}
	}
}

// VerifyReadBack: when the exact candidate is known (hold or
// last scan), a read-back start merely inside the watch bounds
// does not verify — the exact start is required.
func TestReReviewVerifyReadBackExactStartWhenCandidateKnown(t *testing.T) {
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	saga, p := newSaga(t, site, standingWatch())
	if result := saga.BookFromScan(context.Background()); result.State != examplecafe.SagaBooked {
		t.Fatalf("booking state = %s", result.State)
	}
	target := provider.WatchTarget{WatchID: standingWatch().WatchID, TargetKey: standingWatch().TargetKey()}
	evidence, failure, err := p.VerifyReadBack(context.Background(), target, "pc-slot-c1")
	if err != nil || failure != domain.FailureNone || !evidence.Verified {
		t.Fatalf("clean verify = %+v failure=%s err=%v", evidence, failure, err)
	}
	// Same slot/date/seat/party, start 13:00 instead of the
	// candidate's 12:00 — inside bounds, still not the booking.
	site.SetExampleReadBackOverride(&fakesite.ExampleReservation{
		StartsAt: slotStart("2027-03-10", 13, 0),
	})
	evidence, failure, err = p.VerifyReadBack(context.Background(), target, "pc-slot-c1")
	if err != nil || evidence.Verified || failure != domain.FailureSiteChanged {
		t.Errorf("wrong-start verify (hold known) = %+v failure=%s err=%v, want unverified site_changed",
			evidence, failure, err)
	}

	// Candidate known from a scan alone (no hold on this
	// provider) is equally exact.
	p2 := newProvider(t, site, standingWatch())
	scanCandidate(t, p2, "pc-slot-c1")
	evidence, failure, err = p2.VerifyReadBack(context.Background(), target, "pc-slot-c1")
	if err != nil || evidence.Verified || failure != domain.FailureSiteChanged {
		t.Errorf("wrong-start verify (scan known) = %+v failure=%s err=%v, want unverified site_changed",
			evidence, failure, err)
	}
	site.SetExampleReadBackOverride(nil)
	evidence, failure, err = p2.VerifyReadBack(context.Background(), target, "pc-slot-c1")
	if err != nil || failure != domain.FailureNone || !evidence.Verified {
		t.Errorf("exact-start verify (scan known) = %+v failure=%s err=%v", evidence, failure, err)
	}
}
