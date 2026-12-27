package domain

import (
	"encoding/json"
	"testing"
)

// TestCaptchaStateTransitionTableAllPairs pins the full Rev 8 §2
// transition table: every (from, to) pair over AllCaptchaStates,
// plus invalid values on both sides.
func TestCaptchaStateTransitionTableAllPairs(t *testing.T) {
	legal := map[CaptchaState]map[CaptchaState]bool{
		CaptchaDetected: {
			CaptchaAIAttempting: true,
			CaptchaHumanPause:   true,
		},
		CaptchaAIAttempting: {
			CaptchaAIAttempting:      true,
			CaptchaAIClearedVerified: true,
			CaptchaAIExhausted:       true,
			CaptchaHumanPause:        true,
		},
		CaptchaAIExhausted: {CaptchaHumanPause: true},
		CaptchaUnknown:     {CaptchaHumanPause: true},
		// Terminal states have no outgoing transitions.
		CaptchaAIClearedVerified: {},
		CaptchaHumanPause:        {},
	}
	for _, from := range AllCaptchaStates() {
		for _, to := range AllCaptchaStates() {
			want := legal[from][to]
			if got := from.CanTransition(to); got != want {
				t.Errorf("%s.CanTransition(%s) = %v, want %v", from, to, got, want)
			}
		}
	}
	invalid := CaptchaState("bogus")
	for _, state := range AllCaptchaStates() {
		if invalid.CanTransition(state) {
			t.Errorf("invalid.CanTransition(%s) = true, want false", state)
		}
		if state.CanTransition(invalid) {
			t.Errorf("%s.CanTransition(invalid) = true, want false", state)
		}
	}
	if invalid.CanTransition(invalid) {
		t.Errorf("invalid.CanTransition(invalid) = true, want false")
	}
	if CaptchaState("").CanTransition(CaptchaHumanPause) {
		t.Errorf("empty.CanTransition(human_pause) = true, want false")
	}
}

func TestCaptchaStateClosedRejectCodec(t *testing.T) {
	for _, state := range AllCaptchaStates() {
		if err := state.Validate(); err != nil {
			t.Errorf("%q Validate: %v", state, err)
		}
		if state.String() != string(state) {
			t.Errorf("String() = %q, want %q", state.String(), state)
		}
		data, err := json.Marshal(state)
		if err != nil {
			t.Fatalf("MarshalJSON %q: %v", state, err)
		}
		var decoded CaptchaState
		if err := json.Unmarshal(data, &decoded); err != nil || decoded != state {
			t.Errorf("JSON round trip %q -> %q, err %v", state, decoded, err)
		}
		text, err := state.MarshalText()
		if err != nil {
			t.Fatalf("MarshalText %q: %v", state, err)
		}
		var textDecoded CaptchaState
		if err := textDecoded.UnmarshalText(text); err != nil || textDecoded != state {
			t.Errorf("text round trip %q -> %q, err %v", state, textDecoded, err)
		}
	}
	// Closed-reject: unknown vocabulary is an error, never a
	// tolerant decode to CaptchaUnknown, and the destination is
	// left unchanged.
	for _, payload := range []string{`"bogus"`, `""`, `null`, `3`, `true`} {
		decoded := CaptchaDetected
		if err := json.Unmarshal([]byte(payload), &decoded); err == nil {
			t.Errorf("UnmarshalJSON %s succeeded with %q, want closed-reject error", payload, decoded)
		}
		if decoded != CaptchaDetected {
			t.Errorf("UnmarshalJSON %s mutated destination to %q", payload, decoded)
		}
	}
	for _, text := range []string{"bogus", ""} {
		decoded := CaptchaDetected
		if err := decoded.UnmarshalText([]byte(text)); err == nil {
			t.Errorf("UnmarshalText %q succeeded, want closed-reject error", text)
		}
		if decoded != CaptchaDetected {
			t.Errorf("UnmarshalText %q mutated destination to %q", text, decoded)
		}
	}
	invalid := CaptchaState("bogus")
	if invalid.Validate() == nil {
		t.Errorf("invalid Validate succeeded")
	}
	if invalid.String() != "<invalid>" {
		t.Errorf("invalid String() = %q, want <invalid>", invalid.String())
	}
	if _, err := json.Marshal(invalid); err == nil {
		t.Errorf("MarshalJSON invalid succeeded")
	}
	if _, err := invalid.MarshalText(); err == nil {
		t.Errorf("MarshalText invalid succeeded")
	}
}

func TestCaptchaStateTerminalAndAllCopy(t *testing.T) {
	for _, state := range AllCaptchaStates() {
		want := state == CaptchaAIClearedVerified || state == CaptchaHumanPause
		if got := state.IsTerminal(); got != want {
			t.Errorf("%s.IsTerminal() = %v, want %v", state, got, want)
		}
	}
	if CaptchaState("bogus").IsTerminal() {
		t.Errorf("invalid IsTerminal = true, want false")
	}
	all := AllCaptchaStates()
	if len(all) != 6 {
		t.Fatalf("AllCaptchaStates len = %d, want 6", len(all))
	}
	all[0] = CaptchaUnknown
	if AllCaptchaStates()[0] != CaptchaDetected {
		t.Errorf("AllCaptchaStates does not return a fresh copy")
	}
}
