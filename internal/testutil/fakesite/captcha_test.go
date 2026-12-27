package fakesite_test

import (
	"net/http"
	"strings"
	"testing"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/testutil/fakesite"
)

// Rev 8 solvable fake captcha challenge: auth required,
// session-cookie-bound verification, clears only the captcha
// fault, wrong answer keeps the gate, resets on
// SetFault/SetSessionCookie, attempts oracle.

func TestFakesiteCaptchaSolveClearsOnlyCaptcha(t *testing.T) {
	s := fakesite.New(t)
	s.SetSlots([]domain.Slot{slotAfter})
	s.SetFault(fakesite.FaultGateCaptcha)
	client := &http.Client{}
	cookie := s.SessionCookie()

	// Challenge page carries the fixture answer attribute and
	// keeps the existing gate markers.
	status, body, header := do(t, client, http.MethodGet, s.URL()+fakesite.PathBenefits, "", "", cookie)
	if status != http.StatusOK ||
		!strings.Contains(body, `data-gate="captcha"`) ||
		!strings.Contains(body, `data-captcha-answer="`+fakesite.CaptchaAnswer+`"`) ||
		!strings.Contains(body, `id="takeover-complete"`) {
		t.Fatalf("captcha challenge page status=%d body=%s", status, body)
	}
	if header.Get(fakesite.HeaderSlotGate) != string(domain.GateCaptcha) {
		t.Fatalf("challenge X-Slot-Gate = %q, want captcha", header.Get(fakesite.HeaderSlotGate))
	}

	// Unauthenticated solve verifies nothing and is not counted.
	status, _, header = do(t, client, http.MethodPost, s.URL()+fakesite.PathCaptchaSolve,
		"application/x-www-form-urlencoded", "answer="+fakesite.CaptchaAnswer, nil)
	if status != http.StatusUnauthorized ||
		header.Get(fakesite.HeaderSlotGate) != string(domain.GateAuth) {
		t.Fatalf("unauthenticated solve status=%d gate=%q, want 401/auth",
			status, header.Get(fakesite.HeaderSlotGate))
	}
	if got := s.CaptchaSolveAttempts(); got != 0 {
		t.Fatalf("CaptchaSolveAttempts after unauthenticated solve = %d, want 0", got)
	}
	status, body = get(t, client, s.URL()+fakesite.PathBenefits, cookie)
	if !strings.Contains(body, `data-gate="captcha"`) {
		t.Fatalf("unauthenticated solve cleared the gate: status=%d body=%s", status, body)
	}

	// Wrong answer keeps the gate, returns X-Slot-Gate captcha,
	// and counts as an attempt.
	status, body, header = do(t, client, http.MethodPost, s.URL()+fakesite.PathCaptchaSolve,
		"application/x-www-form-urlencoded", "answer=wrong", cookie)
	if status != http.StatusForbidden ||
		header.Get(fakesite.HeaderSlotGate) != string(domain.GateCaptcha) ||
		!strings.Contains(body, `data-gate="captcha"`) {
		t.Fatalf("wrong answer status=%d gate=%q body=%s, want 403/captcha",
			status, header.Get(fakesite.HeaderSlotGate), body)
	}
	if got := s.CaptchaSolveAttempts(); got != 1 {
		t.Fatalf("CaptchaSolveAttempts after wrong answer = %d, want 1", got)
	}

	// Correct answer clears the captcha fault for this session.
	status, body, header = do(t, client, http.MethodPost, s.URL()+fakesite.PathCaptchaSolve,
		"application/x-www-form-urlencoded", "answer="+fakesite.CaptchaAnswer, cookie)
	if status != http.StatusOK || header.Get(fakesite.HeaderSlotGate) != "" ||
		!strings.Contains(body, `data-gate-verified="true"`) {
		t.Fatalf("correct answer status=%d gate=%q body=%s, want 200 verified",
			status, header.Get(fakesite.HeaderSlotGate), body)
	}
	if got := s.CaptchaSolveAttempts(); got != 2 {
		t.Fatalf("CaptchaSolveAttempts after correct answer = %d, want 2", got)
	}
	status, _ = get(t, client, s.URL()+fakesite.PathReservations, cookie)
	if status != http.StatusOK {
		t.Fatalf("reservations after solve status=%d, want 200 (gate cleared)", status)
	}
	if status, _ := reserve(t, client, s, slotAfter.SlotID, cookie); status != http.StatusCreated {
		t.Fatalf("reserve after solve status=%d, want 201", status)
	}

	// Verification is session-bound: a different cookie does not
	// inherit it. Rotate the token, solve under the new token,
	// then the old token is simply unauthenticated.
	s.SetSessionCookie("rotated-fake-token")
	if got := s.CaptchaSolveAttempts(); got != 0 {
		t.Fatalf("CaptchaSolveAttempts after SetSessionCookie = %d, want reset 0", got)
	}
	status, body = get(t, client, s.URL()+fakesite.PathBenefits, s.SessionCookie())
	if !strings.Contains(body, `data-gate="captcha"`) {
		t.Fatalf("rotation did not reset captcha verification: status=%d body=%s", status, body)
	}
}

func TestFakesiteCaptchaSolveDoesNotClearOtherGates(t *testing.T) {
	s := fakesite.New(t)
	s.SetSlots([]domain.Slot{slotAfter})
	client := &http.Client{}
	cookie := s.SessionCookie()

	for _, tc := range []struct {
		fault fakesite.FaultMode
		gate  domain.GateKind
	}{
		{fakesite.FaultGateOTP, domain.GateOTP},
		{fakesite.FaultGatePayment, domain.GatePayment},
		{fakesite.FaultGateConsent, domain.GateConsent},
		{fakesite.FaultGateAuth, domain.GateAuth},
	} {
		s.SetFault(tc.fault)
		if got := s.CaptchaSolveAttempts(); got != 0 {
			t.Fatalf("CaptchaSolveAttempts after SetFault(%s) = %d, want reset 0", tc.fault, got)
		}
		// Solve route is exempt from gate-blocking but a correct
		// captcha answer clears only the captcha fault.
		status, _, _ := do(t, client, http.MethodPost, s.URL()+fakesite.PathCaptchaSolve,
			"application/json", `{"answer":"`+fakesite.CaptchaAnswer+`"}`, cookie)
		if status != http.StatusOK {
			t.Fatalf("solve under %s status=%d, want 200 (route exempt from gate-blocking)", tc.fault, status)
		}
		status, _, header := do(t, client, http.MethodGet, s.URL()+fakesite.PathReservations, "", "", cookie)
		if header.Get(fakesite.HeaderSlotGate) != string(tc.gate) {
			t.Fatalf("reservations under %s after captcha solve status=%d gate=%q, want gate %s still blocking",
				tc.fault, status, header.Get(fakesite.HeaderSlotGate), tc.gate)
		}
	}

	// SetFault back to captcha resets verification earned above:
	// the gate blocks again until solved under this fault.
	s.SetFault(fakesite.FaultGateCaptcha)
	status, body := get(t, client, s.URL()+fakesite.PathBenefits, cookie)
	if status != http.StatusOK || !strings.Contains(body, `data-gate="captcha"`) {
		t.Fatalf("SetFault did not reset captcha verification: status=%d body=%s", status, body)
	}
}
