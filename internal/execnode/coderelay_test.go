package execnode

// Route #43 adapters (2026-12-22): coordinator-side broker
// invocation is single-use across polling retries, unbound and
// out-of-owner-scope requests never touch the mailbox, the
// config gate wires only the fail-closed source, and the
// executor-side RPC adapter polls needs_code inside its
// deadline but fails closed immediately on a binding refusal.
// Fake mailbox/code only; no real mailbox is read.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"slot-sniper/internal/provider/examplecafe"
	"slot-sniper/internal/rpc"
)

type fakeCodeMailbox struct {
	msg   examplecafe.MailboxMessage
	calls atomic.Int32
}

func (f *fakeCodeMailbox) WaitMessage(context.Context, examplecafe.MailboxQuery) (examplecafe.MailboxMessage, error) {
	f.calls.Add(1)
	return f.msg, nil
}

func exampleScopeWireRequest(now time.Time) rpc.CodeRelayRequest {
	return rpc.CodeRelayRequest{
		RunID:         "run-1",
		HoldID:        "hold-1",
		WatchID:       examplecafe.ExampleWatchID,
		EmailRef:      examplecafe.ExampleEmailRef,
		SlotID:        "slot-1",
		Date:          "2027-03-10",
		RequestedAt:   now,
		HoldExpiresAt: now.Add(15 * time.Minute),
	}
}

func TestAgentMailboxCodeRelaySingleUseAcrossPolls(t *testing.T) {
	now := time.Now()
	mailbox := &fakeCodeMailbox{msg: examplecafe.MailboxMessage{
		MessageID:  "msg-1",
		From:       "noreply@" + examplecafe.CafeMailDomain,
		Subject:    "auth code",
		Body:       "Your code is 731905.",
		ReceivedAt: now.Add(time.Second),
	}}
	relay := NewAgentMailboxCodeRelay(mailbox, examplecafe.DigitCodeExtractor(6))
	req := exampleScopeWireRequest(now)

	code, err := relay(context.Background(), req)
	if err != nil || code != "731905" {
		t.Fatalf("first relay = code-match %v, err %v", code == "731905", err)
	}
	// Same message again — same hold (poll retry) and a
	// different run/hold — must never supply a second code.
	if _, err := relay(context.Background(), req); !errors.Is(err, rpc.ErrCodeRelayUnavailable) {
		t.Fatalf("second relay err = %v, want ErrCodeRelayUnavailable (single-use)", err)
	}
	other := req
	other.RunID, other.HoldID = "run-2", "hold-2"
	if _, err := relay(context.Background(), other); !errors.Is(err, rpc.ErrCodeRelayUnavailable) {
		t.Fatalf("cross-hold relay err = %v, want ErrCodeRelayUnavailable (single-use)", err)
	}
}

func TestAgentMailboxCodeRelayRefusesUnboundAndOutOfScope(t *testing.T) {
	now := time.Now()
	mailbox := &fakeCodeMailbox{msg: examplecafe.MailboxMessage{
		MessageID:  "msg-1",
		From:       "noreply@" + examplecafe.CafeMailDomain,
		Body:       "Your code is 731905.",
		ReceivedAt: now.Add(time.Second),
	}}
	relay := NewAgentMailboxCodeRelay(mailbox, examplecafe.DigitCodeExtractor(6))
	for name, mutate := range map[string]func(*rpc.CodeRelayRequest){
		"unbound hold":  func(r *rpc.CodeRelayRequest) { r.HoldID = "" },
		"other watch":   func(r *rpc.CodeRelayRequest) { r.WatchID = "other-watch" },
		"other email":   func(r *rpc.CodeRelayRequest) { r.EmailRef = "ref:other-email" },
		"other date":    func(r *rpc.CodeRelayRequest) { r.Date = "2027-03-12" },
		"zero deadline": func(r *rpc.CodeRelayRequest) { r.HoldExpiresAt = time.Time{} },
	} {
		req := exampleScopeWireRequest(now)
		mutate(&req)
		if _, err := relay(context.Background(), req); !errors.Is(err, rpc.ErrCodeRelayUnavailable) {
			t.Errorf("%s: err = %v, want ErrCodeRelayUnavailable", name, err)
		}
	}
	if mailbox.calls.Load() != 0 {
		t.Fatalf("mailbox touched %d times for refused requests, want 0", mailbox.calls.Load())
	}
}

func TestCodeRelayForSourceKindGate(t *testing.T) {
	now := time.Now()
	for _, kind := range []string{"", "none"} {
		relay, err := CodeRelayForSourceKind(kind)
		if err != nil {
			t.Fatalf("kind %q: %v", kind, err)
		}
		if _, err := relay(context.Background(), exampleScopeWireRequest(now)); !errors.Is(err, rpc.ErrCodeRelayUnavailable) {
			t.Fatalf("kind %q relay err = %v, want fail-closed needs_code", kind, err)
		}
	}
	if _, err := CodeRelayForSourceKind("agent-mail"); err == nil {
		t.Fatal("unknown source kind accepted; no real source exists to wire")
	}
}

func TestRPCCodeRelayPollsNeedsCodeThenCode(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/code-relay/request" {
			t.Errorf("path = %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":"needs_code","message":"email code unavailable","request_id":"r1"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"code","code":"731905"}`))
	}))
	defer server.Close()
	client, err := rpc.NewClient(server.URL, server.Client(), nil)
	if err != nil {
		t.Fatal(err)
	}
	adapter := &RPCCodeRelay{Client: client, LeaseID: "lease-1", LeaseGen: 3, CoordRunID: "coord-run-1", PollInterval: time.Millisecond}
	now := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	code, err := adapter.WaitEmailCode(ctx, examplecafe.CodeRequest{
		RunID: "run-1", HoldID: "hold-1", WatchID: examplecafe.ExampleWatchID,
		EmailRef: examplecafe.ExampleEmailRef, SlotID: "slot-1", Date: "2027-03-11",
		RequestedAt: now, HoldExpiresAt: now.Add(15 * time.Minute),
	})
	if err != nil || string(code) != "731905" {
		t.Fatalf("WaitEmailCode = match %v, err %v", string(code) == "731905", err)
	}
	if calls.Load() != 3 {
		t.Fatalf("calls = %d, want 3 (2x needs_code poll + code)", calls.Load())
	}
	// The code must not render through formatting.
	if strings.Contains(fmt.Sprintf("%v %#v", code, rpc.CodeRelayResponse{Status: rpc.CodeRelayStatusCode, Code: "731905"}), "731905") {
		t.Fatal("code leaked through formatting")
	}
}

func TestRPCCodeRelayForbiddenFailsClosedImmediately(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":"forbidden","message":"forbidden","request_id":"r1"}}`))
	}))
	defer server.Close()
	client, err := rpc.NewClient(server.URL, server.Client(), nil)
	if err != nil {
		t.Fatal(err)
	}
	adapter := &RPCCodeRelay{Client: client, LeaseID: "lease-1", LeaseGen: 3, CoordRunID: "coord-run-1", PollInterval: time.Millisecond}
	now := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = adapter.WaitEmailCode(ctx, examplecafe.CodeRequest{
		RunID: "run-1", HoldID: "hold-1", WatchID: examplecafe.ExampleWatchID,
		EmailRef: examplecafe.ExampleEmailRef, SlotID: "slot-1", Date: "2027-03-11",
		RequestedAt: now, HoldExpiresAt: now.Add(15 * time.Minute),
	})
	if !errors.Is(err, examplecafe.ErrCodeUnavailable) {
		t.Fatalf("err = %v, want ErrCodeUnavailable", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1 (no retry on binding refusal)", calls.Load())
	}
}

func TestRPCCodeRelayUnboundAdapterFailsClosedNoRPC(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"code","code":"731905"}`))
	}))
	defer server.Close()
	client, err := rpc.NewClient(server.URL, server.Client(), nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	req := examplecafe.CodeRequest{
		RunID: "run-1", HoldID: "hold-1", WatchID: examplecafe.ExampleWatchID,
		EmailRef: examplecafe.ExampleEmailRef, SlotID: "slot-1", Date: "2027-03-11",
		RequestedAt: now, HoldExpiresAt: now.Add(15 * time.Minute),
	}
	// Unwired/unbound adapter (no saga lease/run bound, N3):
	// fail closed needs_code, zero RPCs.
	for name, adapter := range map[string]*RPCCodeRelay{
		"no lease":     {Client: client, CoordRunID: "coord-run-1"},
		"zero gen":     {Client: client, LeaseID: "lease-1", CoordRunID: "coord-run-1"},
		"no coord run": {Client: client, LeaseID: "lease-1", LeaseGen: 1},
	} {
		if _, err := adapter.WaitEmailCode(context.Background(), req); !errors.Is(err, examplecafe.ErrCodeUnavailable) {
			t.Errorf("%s: err = %v, want ErrCodeUnavailable", name, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("unbound adapter made %d RPCs, want 0", calls.Load())
	}
}
