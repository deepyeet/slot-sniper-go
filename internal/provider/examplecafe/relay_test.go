package examplecafe_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"slot-sniper/internal/provider/examplecafe"
	"slot-sniper/internal/testutil/fakesite"
)

// fakeMailbox is the fakesite-tier MailboxSource fake: it returns
// one canned message and records the query. No real mailbox, no
// credentials, fake PII only.
type fakeMailbox struct {
	msg   examplecafe.MailboxMessage
	err   error
	query examplecafe.MailboxQuery
	calls int
}

func (f *fakeMailbox) WaitMessage(_ context.Context, q examplecafe.MailboxQuery) (examplecafe.MailboxMessage, error) {
	f.calls++
	f.query = q
	return f.msg, f.err
}

func TestAgentMailboxRelay(t *testing.T) {
	now := time.Now()
	req := examplecafe.CodeRequest{
		RunID: "run-1", HoldID: "hold-1",
		WatchID: "w1", EmailRef: emailRef, SlotID: "pc-slot-c1",
		Date: "2027-03-10", RequestedAt: now,
		HoldExpiresAt: now.Add(15 * time.Minute),
	}
	mailbox := &fakeMailbox{msg: examplecafe.MailboxMessage{
		MessageID:  "msg-1",
		From:       "noreply@" + examplecafe.CafeMailDomain,
		Subject:    "auth code",
		Body:       "Your code is " + fakesite.DefaultExampleEmailCode + ".",
		ReceivedAt: now.Add(time.Second),
	}}
	relay := &examplecafe.AgentMailboxRelay{
		Source: mailbox, Extract: examplecafe.DigitCodeExtractor(6),
	}
	code, err := relay.WaitEmailCode(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if string(code) != fakesite.DefaultExampleEmailCode {
		t.Errorf("code mismatch (value redacted)")
	}
	if mailbox.query.SenderDomain != examplecafe.CafeMailDomain ||
		mailbox.query.RunID != req.RunID || mailbox.query.HoldID != req.HoldID ||
		mailbox.query.WatchID != req.WatchID || mailbox.query.SlotID != req.SlotID ||
		!mailbox.query.Deadline.Equal(req.HoldExpiresAt) {
		t.Errorf("query = %+v", mailbox.query)
	}

	// Wrong sender, stale mail, and missing source all fail closed.
	for name, msg := range map[string]examplecafe.MailboxMessage{
		"wrong sender": {MessageID: "msg-wrong", From: "noreply@example.invalid", Body: "code 123456", ReceivedAt: now},
		"stale":        {MessageID: "msg-stale", From: "noreply@" + examplecafe.CafeMailDomain, Body: "code 123456", ReceivedAt: now.Add(-time.Hour)},
		"no code":      {MessageID: "msg-nocode", From: "noreply@" + examplecafe.CafeMailDomain, Body: "hello", ReceivedAt: now},
	} {
		r := &examplecafe.AgentMailboxRelay{
			Source: &fakeMailbox{msg: msg}, Extract: examplecafe.DigitCodeExtractor(6),
		}
		if _, err := r.WaitEmailCode(context.Background(), req); !errors.Is(err, examplecafe.ErrCodeUnavailable) {
			t.Errorf("%s: err = %v, want ErrCodeUnavailable", name, err)
		}
	}
	var nilRelay *examplecafe.AgentMailboxRelay
	if _, err := nilRelay.WaitEmailCode(context.Background(), req); err == nil {
		t.Error("nil relay succeeded")
	}
}

// The mailbox relay drives the full saga against the fakesite:
// code arrives via the fake mailbox, booking completes, and the
// confirmation-side oracle holds exactly one reservation.
func TestSagaWithMailboxRelay(t *testing.T) {
	site := fakesite.New(t)
	site.SetExampleSlots(fakeSlots())
	saga, _ := newSaga(t, site, standingWatch())
	mailbox := &fakeMailbox{msg: examplecafe.MailboxMessage{
		MessageID:  "msg-saga-1",
		From:       "noreply@" + examplecafe.CafeMailDomain,
		Body:       "code: " + fakesite.DefaultExampleEmailCode,
		ReceivedAt: time.Now().Add(time.Second), // inside the hold window
	}}
	saga.Relay = &examplecafe.AgentMailboxRelay{
		Source: mailbox, Extract: examplecafe.DigitCodeExtractor(6),
	}
	result := saga.BookFromScan(context.Background())
	if result.State != examplecafe.SagaBooked {
		t.Fatalf("state=%s failure=%s gate=%s", result.State, result.Failure, result.Gate)
	}
	if mailbox.calls != 1 {
		t.Errorf("mailbox calls = %d, want 1", mailbox.calls)
	}
}
