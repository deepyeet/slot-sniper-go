package coord

import (
	"errors"
	"testing"
	"time"

	"slot-sniper/internal/rpc"
)

func manualReq(now time.Time) rpc.CodeRelayRequest {
	return rpc.CodeRelayRequest{
		RunID: "run-1", HoldID: "hold-1", WatchID: "watch-1",
		SlotID: "slot-1", Date: "2027-03-10",
		RequestedAt: now, HoldExpiresAt: now.Add(15 * time.Minute),
	}
}

func manualSubmit(code string) rpc.ManualCodeSubmitRequest {
	return rpc.ManualCodeSubmitRequest{
		RunID: "run-1", HoldID: "hold-1", WatchID: "watch-1",
		SlotID: "slot-1", Date: "2027-03-10", Code: code,
	}
}

func TestManualCodeRegistryOnceOnlyBindingExpiry(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	var r manualCodeRegistry
	req := manualReq(now)

	// Submit before any executor request: no pending binding.
	if err := r.submit(manualSubmit("123456"), now); !errors.Is(err, ErrManualCodeNoPending) {
		t.Fatalf("submit before request = %v, want NoPending", err)
	}
	notify, attempt := r.noteRequest(req, now)
	if !notify || attempt != 1 {
		t.Fatalf("first note = (%v,%d), want (true,1)", notify, attempt)
	}
	if notify, _ := r.noteRequest(req, now.Add(time.Second)); notify {
		t.Fatal("poll re-registration notified again, want dedupe")
	}
	if got := r.pendingCount(now); got != 1 {
		t.Fatalf("pendingCount = %d, want 1", got)
	}
	// Wrong binding and bad shape refused without consuming.
	bad := manualSubmit("123456")
	bad.SlotID = "slot-other"
	if err := r.submit(bad, now); !errors.Is(err, ErrManualCodeNoPending) {
		t.Fatalf("wrong slot submit = %v, want NoPending", err)
	}
	if err := r.submit(manualSubmit("12 34"), now); !errors.Is(err, ErrManualCodeInvalid) {
		t.Fatalf("bad shape submit = %v, want Invalid", err)
	}
	if err := r.submit(manualSubmit("123456"), now); err != nil {
		t.Fatalf("submit: %v", err)
	}
	// First wins: second submission conflicts, never replaces.
	if err := r.submit(manualSubmit("654321"), now); !errors.Is(err, ErrManualCodeConflict) {
		t.Fatalf("second submit = %v, want Conflict", err)
	}
	if got := r.pendingCount(now); got != 0 {
		t.Fatalf("pendingCount after submit = %d, want 0", got)
	}
	code, ok := r.take(req, now)
	if !ok || code != "123456" {
		t.Fatalf("take = (%q,%v), want submitted code once", code, ok)
	}
	if _, ok := r.take(req, now); ok {
		t.Fatal("code delivered twice, want once-only")
	}
	// Saga retry after consumption opens attempt 2.
	notify, attempt = r.noteRequest(req, now.Add(time.Minute))
	if !notify || attempt != 2 {
		t.Fatalf("retry note = (%v,%d), want (true,2)", notify, attempt)
	}
	// Expiry: submit at/after hold expiry refused, entry gone.
	expired := now.Add(15 * time.Minute)
	if err := r.submit(manualSubmit("123456"), expired); !errors.Is(err, ErrManualCodeNoPending) &&
		!errors.Is(err, ErrManualCodeExpired) {
		t.Fatalf("expired submit = %v, want NoPending/Expired", err)
	}
	if got := r.pendingCount(expired); got != 0 {
		t.Fatalf("pendingCount after expiry = %d, want 0", got)
	}
}
