package domain_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"slot-sniper/internal/domain"
)

func TestTolerantParsers(t *testing.T) {
	for _, kind := range domain.AllFailureKinds() {
		if got := domain.ParseFailureTolerant(string(kind)); got != kind {
			t.Errorf("ParseFailureTolerant(%q) = %q, want itself", kind, got)
		}
	}
	for _, bad := range []string{"", "bogus", "NONE", " none", "clock-unsynced"} {
		if got := domain.ParseFailureTolerant(bad); got != domain.FailureUnknown {
			t.Errorf("ParseFailureTolerant(%q) = %q, want unknown", bad, got)
		}
	}
	for _, gate := range domain.AllGateKinds() {
		if got := domain.ParseGateTolerant(string(gate)); got != gate {
			t.Errorf("ParseGateTolerant(%q) = %q, want itself", gate, got)
		}
	}
	for _, bad := range []string{"", "bogus", "CAPTCHA", "face_id"} {
		if got := domain.ParseGateTolerant(bad); got != domain.GateUnknown {
			t.Errorf("ParseGateTolerant(%q) = %q, want unknown", bad, got)
		}
	}
	for _, outcome := range domain.AllAgentOutcomes() {
		if got := domain.ParseAgentOutcomeTolerant(string(outcome)); got != outcome {
			t.Errorf("ParseAgentOutcomeTolerant(%q) = %q, want itself", outcome, got)
		}
	}
	for _, bad := range []string{"", "bogus", "done", "ACTION_DONE"} {
		if got := domain.ParseAgentOutcomeTolerant(bad); got != domain.AgentOutcomeUnknown {
			t.Errorf("ParseAgentOutcomeTolerant(%q) = %q, want unknown", bad, got)
		}
	}
	// AgentOutcome is an outcome enum: JSON/text decoding itself
	// maps unknown vocabulary to the sentinel, so the human-pause
	// path is reachable from any decode site, not only through the
	// explicit tolerant parser.
	for _, payload := range []string{`"bogus"`, `""`, `"done"`, `"ACTION_DONE"`} {
		var outcome domain.AgentOutcome
		if err := outcome.UnmarshalJSON([]byte(payload)); err != nil {
			t.Errorf("AgentOutcome UnmarshalJSON(%s) error: %v", payload, err)
		}
		if outcome != domain.AgentOutcomeUnknown {
			t.Errorf("AgentOutcome UnmarshalJSON(%s) = %q, want unknown", payload, outcome)
		}
		if !outcome.RequiresHuman() {
			t.Errorf("AgentOutcome UnmarshalJSON(%s) = %q, must require a human", payload, outcome)
		}
	}
	for _, text := range []string{"bogus", "", "done"} {
		var outcome domain.AgentOutcome
		if err := outcome.UnmarshalText([]byte(text)); err != nil {
			t.Errorf("AgentOutcome UnmarshalText(%q) error: %v", text, err)
		}
		if outcome != domain.AgentOutcomeUnknown {
			t.Errorf("AgentOutcome UnmarshalText(%q) = %q, want unknown", text, outcome)
		}
	}
	// Known values still decode as themselves.
	var known domain.AgentOutcome
	if err := known.UnmarshalJSON([]byte(`"action_done"`)); err != nil || known != domain.AgentOutcomeActionDone {
		t.Errorf("AgentOutcome UnmarshalJSON(action_done) = %q, %v", known, err)
	}
	// Null and non-string JSON are malformed, not new vocabulary:
	// they error and leave the receiver unchanged.
	for _, payload := range []string{`null`, ` null `, `123`, `true`, `{}`, `[]`} {
		outcome := domain.AgentOutcomeActionDone
		if err := outcome.UnmarshalJSON([]byte(payload)); err == nil {
			t.Errorf("AgentOutcome UnmarshalJSON(%s) = nil error, want error", payload)
		}
		if outcome != domain.AgentOutcomeActionDone {
			t.Errorf("AgentOutcome changed on failed UnmarshalJSON(%s): %q", payload, outcome)
		}
	}
	// Map keys decode through UnmarshalText, so an unknown agent
	// outcome key fails closed to the sentinel too.
	var outcomes map[domain.AgentOutcome]int
	if err := json.Unmarshal([]byte(`{"brand_new_outcome":1,"action_done":2}`), &outcomes); err != nil {
		t.Fatalf("Unmarshal map[AgentOutcome]int: %v", err)
	}
	if outcomes[domain.AgentOutcomeUnknown] != 1 || outcomes[domain.AgentOutcomeActionDone] != 2 {
		t.Errorf("outcomes = %v, want unknown:1 action_done:2", outcomes)
	}
	// Marshaling an invalid outcome is still refused.
	if _, err := domain.AgentOutcome("bogus").MarshalJSON(); err == nil {
		t.Error("MarshalJSON of invalid AgentOutcome = nil error, want error")
	}
	if _, err := domain.AgentOutcome("").MarshalText(); err == nil {
		t.Error("MarshalText of empty AgentOutcome = nil error, want error")
	}
}

func TestRunKindClosed(t *testing.T) {
	// RunKind is config/control: unknown kinds are rejected in both
	// forms, never decoded to a default (mutating) kind.
	for _, payload := range []string{`"bogus"`, `""`, `"BOOK"`, `"verify"`, `null`, `123`} {
		kind := domain.RunKindVerifyOnly
		if err := kind.UnmarshalJSON([]byte(payload)); err == nil {
			t.Errorf("RunKind UnmarshalJSON(%s) = nil error, want error", payload)
		}
		if kind != domain.RunKindVerifyOnly {
			t.Errorf("RunKind changed on failed UnmarshalJSON(%s): %q", payload, kind)
		}
	}
	for _, text := range []string{"bogus", "", "verify-only"} {
		kind := domain.RunKindVerifyOnly
		if err := kind.UnmarshalText([]byte(text)); err == nil {
			t.Errorf("RunKind UnmarshalText(%q) = nil error, want error", text)
		}
		if kind != domain.RunKindVerifyOnly {
			t.Errorf("RunKind changed on failed UnmarshalText(%q): %q", text, kind)
		}
	}
	var kinds map[domain.RunKind]int
	if err := json.Unmarshal([]byte(`{"verify_only":1}`), &kinds); err != nil {
		t.Fatalf("Unmarshal map[RunKind]int: %v", err)
	}
	if kinds[domain.RunKindVerifyOnly] != 1 {
		t.Errorf("kinds = %v, want verify_only:1", kinds)
	}
	if err := json.Unmarshal([]byte(`{"bogus":1}`), &kinds); err == nil {
		t.Error("Unmarshal map with bogus RunKind key = nil error, want error")
	}
	if got := domain.RunKind("hunter2-literal-secret").String(); got != "<invalid>" {
		t.Errorf("invalid RunKind String() = %q, want <invalid>", got)
	}
}

func TestGatePrecedenceAndHighest(t *testing.T) {
	want := map[domain.GateKind]int{
		domain.GatePayment: 6,
		domain.GateCaptcha: 5,
		domain.GateOTP:     4,
		domain.GateConsent: 3,
		domain.GateAuth:    2,
		domain.GateUnknown: 1,
		domain.GateNone:    0,
	}
	if len(want) != len(domain.AllGateKinds()) {
		t.Fatalf("precedence map has %d entries, AllGateKinds has %d",
			len(want), len(domain.AllGateKinds()))
	}
	for _, gate := range domain.AllGateKinds() {
		if got := gate.Precedence(); got != want[gate] {
			t.Errorf("GateKind(%q).Precedence() = %d, want %d", gate, got, want[gate])
		}
	}
	// Invalid gates rank as unknown, never as none.
	for _, bad := range []domain.GateKind{"", "bogus"} {
		if got := bad.Precedence(); got != domain.GateUnknown.Precedence() {
			t.Errorf("invalid GateKind(%q).Precedence() = %d, want unknown's %d",
				bad, got, domain.GateUnknown.Precedence())
		}
	}

	if got := domain.HighestGate(); got != domain.GateNone {
		t.Errorf("HighestGate() = %q, want none", got)
	}
	if got := domain.HighestGate(domain.GateNone, domain.GateAuth, domain.GateOTP); got != domain.GateOTP {
		t.Errorf("HighestGate(none, auth, otp) = %q, want otp", got)
	}
	if got := domain.HighestGate(domain.GateCaptcha, domain.GatePayment); got != domain.GatePayment {
		t.Errorf("HighestGate(captcha, payment) = %q, want payment", got)
	}
	// Invalid values normalize to unknown and are never dropped:
	// they outrank none, and lose only to a real gate.
	if got := domain.HighestGate(domain.GateNone, domain.GateKind("bogus")); got != domain.GateUnknown {
		t.Errorf("HighestGate(none, bogus) = %q, want unknown", got)
	}
	if got := domain.HighestGate(domain.GateKind(""), domain.GateAuth); got != domain.GateAuth {
		t.Errorf("HighestGate(empty, auth) = %q, want auth", got)
	}
	if got := domain.HighestGate(domain.GateKind("bogus")); !got.RequiresHuman() {
		t.Errorf("HighestGate(bogus) = %q, must require a human", got)
	}
}

func TestRunStatusRetention(t *testing.T) {
	want := map[domain.RunStatus]bool{
		domain.StatusPending:                  false,
		domain.StatusRunning:                  false,
		domain.StatusAwaitingApproval:         false,
		domain.StatusNeedsHuman:               false,
		domain.StatusVerifying:                false,
		domain.StatusBooked:                   true,
		domain.StatusVerifiedClear:            true,
		domain.StatusFailed:                   true,
		domain.StatusCancelledByOwner:         true,
		domain.StatusExpired:                  true,
		domain.StatusOrphaned:                 false,
		domain.StatusPartialEffectsBlocked:    false,
		domain.StatusChangeSlotLostNeedsHuman: false,
	}
	if len(want) != len(domain.AllRunStatuses()) {
		t.Fatalf("retention map has %d entries, AllRunStatuses has %d",
			len(want), len(domain.AllRunStatuses()))
	}
	for _, status := range domain.AllRunStatuses() {
		expected, ok := want[status]
		if !ok {
			t.Errorf("no retention expectation recorded for %q", status)
			continue
		}
		if got := status.IsTerminalForRetention(); got != expected {
			t.Errorf("RunStatus(%q).IsTerminalForRetention() = %v, want %v",
				status, got, expected)
		}
	}
	for _, bad := range []domain.RunStatus{"", "bogus", "cancelled"} {
		if bad.IsTerminalForRetention() {
			t.Errorf("invalid RunStatus(%q) is retention-terminal, want false", bad)
		}
	}
	// Rev 4 delta aliases are the same values, not extra statuses.
	if domain.RunStatusExpired != domain.StatusExpired ||
		domain.RunStatusOrphaned != domain.StatusOrphaned ||
		domain.RunStatusVerifiedClear != domain.StatusVerifiedClear {
		t.Error("RunStatus* aliases differ from Status* constants")
	}
	if domain.RunStatusExpired.String() != "expired" ||
		domain.RunStatusOrphaned.String() != "orphaned" ||
		domain.RunStatusVerifiedClear.String() != "verified_clear" {
		t.Errorf("aliases = %q/%q/%q, want expired/orphaned/verified_clear",
			domain.RunStatusExpired, domain.RunStatusOrphaned,
			domain.RunStatusVerifiedClear)
	}
	// verified_clear is retention-terminal but is not booked: a
	// verify_only run that found nothing held must never be read
	// as a successful booking.
	if domain.StatusVerifiedClear == domain.StatusBooked {
		t.Error("StatusVerifiedClear == StatusBooked")
	}
	if !domain.StatusVerifiedClear.IsTerminalForRetention() {
		t.Error("verified_clear is not retention-terminal, want true")
	}
}

func TestAgentOutcomeRequiresHuman(t *testing.T) {
	for _, outcome := range domain.AllAgentOutcomes() {
		want := outcome != domain.AgentOutcomeActionDone
		if got := outcome.RequiresHuman(); got != want {
			t.Errorf("AgentOutcome(%q).RequiresHuman() = %v, want %v", outcome, got, want)
		}
	}
	for _, bad := range []domain.AgentOutcome{"", "bogus"} {
		if !bad.RequiresHuman() {
			t.Errorf("invalid AgentOutcome(%q).RequiresHuman() = false, want true", bad)
		}
	}
}

func TestStringPlaceholderNoEcho(t *testing.T) {
	const secret = "hunter2-literal-secret"
	if got := domain.FailureKind(secret).String(); got != "<invalid>" {
		t.Errorf("FailureKind(secret).String() = %q, want <invalid>", got)
	}
	if got := domain.SecretRef(secret).String(); got != "<invalid>" {
		t.Errorf("SecretRef(secret).String() = %q, want <invalid>", got)
	}
	formatted := fmt.Sprintf("%v %s %q",
		domain.SecretRef(secret), domain.SecretRef(secret), domain.SecretRef(secret))
	if strings.Contains(formatted, secret) {
		t.Errorf("formatted invalid SecretRef echoes input: %s", formatted)
	}
	formatted = fmt.Sprintf("%v %s %q",
		domain.Tier(secret), domain.Tier(secret), domain.Tier(secret))
	if strings.Contains(formatted, secret) {
		t.Errorf("formatted invalid Tier echoes input: %s", formatted)
	}
	// A valid SecretRef still formats as the reference itself.
	if got := domain.SecretRef("ref:main").String(); got != "ref:main" {
		t.Errorf("valid SecretRef String() = %q, want ref:main", got)
	}
}

func TestSecretRefTextBundle(t *testing.T) {
	ref := domain.SecretRef("ref:weverse-main")
	text, err := ref.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText valid: %v", err)
	}
	if string(text) != "ref:weverse-main" {
		t.Errorf("MarshalText = %q, want ref:weverse-main", text)
	}
	var back domain.SecretRef
	if err := back.UnmarshalText(text); err != nil {
		t.Fatalf("UnmarshalText valid: %v", err)
	}
	if back != ref {
		t.Errorf("text round-trip = %q, want %q", back, ref)
	}
	for _, bad := range []string{"", "hunter2", "ref:", "ref:ABC", "REF:main"} {
		if _, err := domain.SecretRef(bad).MarshalText(); err == nil {
			t.Errorf("SecretRef(%q).MarshalText() = nil error, want error", bad)
		}
		var decoded domain.SecretRef = "ref:keep"
		err := decoded.UnmarshalText([]byte(bad))
		if err == nil {
			t.Errorf("SecretRef UnmarshalText(%q) = nil error, want error", bad)
		} else if bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("SecretRef UnmarshalText error echoes input %q: %v", bad, err)
		}
		if decoded != "ref:keep" {
			t.Errorf("SecretRef changed on failed text unmarshal: %q", decoded)
		}
	}
	// Whitespace-padded JSON null is still null.
	var decoded domain.SecretRef
	if err := decoded.UnmarshalJSON([]byte(` null `)); err == nil {
		t.Error("SecretRef UnmarshalJSON(padded null) = nil error, want error")
	}
}

func TestUnixMilliUTC(t *testing.T) {
	epoch := time.Unix(0, 0).UTC()
	if got := domain.UnixMilliUTC(epoch); got != 0 {
		t.Errorf("UnixMilliUTC(epoch) = %d, want 0", got)
	}
	if got := domain.FromUnixMilliUTC(0); !got.Equal(epoch) || got.Location() != time.UTC {
		t.Errorf("FromUnixMilliUTC(0) = %v (%v), want epoch UTC", got, got.Location())
	}
	if got := domain.UnixMilliUTC(epoch.Add(time.Millisecond)); got != 1 {
		t.Errorf("UnixMilliUTC(epoch+1ms) = %d, want 1", got)
	}
	if got := domain.FromUnixMilliUTC(-1); !got.Equal(epoch.Add(-time.Millisecond)) {
		t.Errorf("FromUnixMilliUTC(-1) = %v, want epoch-1ms", got)
	}
	// Sub-millisecond precision truncates (floors pre-epoch).
	withNanos := time.Date(2026, 12, 20, 6, 0, 0, 123456789, time.UTC)
	roundTrip := domain.FromUnixMilliUTC(domain.UnixMilliUTC(withNanos))
	if want := withNanos.Truncate(time.Millisecond); !roundTrip.Equal(want) {
		t.Errorf("milli round-trip = %v, want %v", roundTrip, want)
	}
	if got := domain.UnixMilliUTC(epoch.Add(-500 * time.Microsecond)); got != -1 {
		t.Errorf("UnixMilliUTC(epoch-0.5ms) = %d, want -1 (floor)", got)
	}
	// The instant is what matters, not the zone it was expressed in.
	jst := time.FixedZone("JST", 9*60*60)
	inJST := time.Date(2026, 12, 20, 15, 0, 0, 0, jst)
	inUTC := time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)
	if domain.UnixMilliUTC(inJST) != domain.UnixMilliUTC(inUTC) {
		t.Error("UnixMilliUTC differs for the same instant in JST vs UTC")
	}
}

func TestFormatParseTS(t *testing.T) {
	jst := time.FixedZone("JST", 9*60*60)
	instant := time.Date(2026, 12, 20, 15, 0, 0, 123456789, jst)
	formatted := domain.FormatTS(instant)
	if formatted != "2026-12-20T06:00:00.123456789Z" {
		t.Errorf("FormatTS = %q, want 2026-12-20T06:00:00.123456789Z", formatted)
	}
	if len(formatted) != len(domain.TSFormat) {
		t.Errorf("FormatTS length = %d, want fixed width %d", len(formatted), len(domain.TSFormat))
	}
	// Zero nanoseconds still emit the full 9-digit fraction.
	if got := domain.FormatTS(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)); got != "2026-01-02T03:04:05.000000000Z" {
		t.Errorf("FormatTS zero-nanos = %q", got)
	}
	parsed, err := domain.ParseTS(formatted)
	if err != nil {
		t.Fatalf("ParseTS(%q): %v", formatted, err)
	}
	if !parsed.Equal(instant) || parsed.Location() != time.UTC {
		t.Errorf("ParseTS = %v (%v), want instant %v in UTC", parsed, parsed.Location(), instant)
	}
	if domain.FormatTS(parsed) != formatted {
		t.Error("FormatTS(ParseTS(s)) != s")
	}
	for _, bad := range []string{
		"",
		"2026-12-20T06:00:00Z",                // no fraction
		"2026-12-20T06:00:00.000Z",            // short fraction
		"2026-12-20T06:00:00.000000000+00:00", // offset, not Z
		"2026-12-20T15:00:00.000000000+09:00", // JST offset
		"2026-12-20T06:00:00.000000000z",      // lowercase z
		"2026-12-20 06:00:00.000000000Z",      // space separator
		"2026-13-20T06:00:00.000000000Z",      // month 13
		"2026-02-30T06:00:00.000000000Z",      // Feb 30
		"2026-1-20T06:00:00.000000000Z",       // variable width
		" 2026-12-20T06:00:00.000000000Z",     // leading space
		"2026-12-20T06:00:00.000000000Z ",     // trailing space
	} {
		if _, err := domain.ParseTS(bad); err == nil {
			t.Errorf("ParseTS(%q) = nil error, want error", bad)
		}
	}
}

func TestSlotValidate(t *testing.T) {
	floor := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	valid := domain.Slot{SlotID: "a", StartsAt: floor, Capacity: 0}
	if err := valid.Validate(); err != nil {
		t.Errorf("valid slot Validate() = %v, want nil", err)
	}
	// Not reservable, no EventKey/RawHash: still a valid observation.
	soldOut := domain.Slot{SlotID: "a", StartsAt: floor, Reservable: false}
	if err := soldOut.Validate(); err != nil {
		t.Errorf("sold-out slot Validate() = %v, want nil", err)
	}
	for name, slot := range map[string]domain.Slot{
		"empty SlotID":      {StartsAt: floor},
		"zero StartsAt":     {SlotID: "a"},
		"negative Capacity": {SlotID: "a", StartsAt: floor, Capacity: -1},
		"zero value":        {},
	} {
		if err := slot.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil, want error", name)
		}
	}
}

func TestSelectEligibleSlotFailClosed(t *testing.T) {
	floor := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	at := func(minutes int) time.Time {
		return floor.Add(time.Duration(minutes) * time.Minute)
	}

	// Empty SlotID and zero StartsAt slots are skipped even when
	// they would otherwise win.
	got, ok := domain.SelectEligibleSlot([]domain.Slot{
		{SlotID: "", StartsAt: at(10), Reservable: true},
		{SlotID: "zero-time", Reservable: true},
		{SlotID: "negative-capacity", StartsAt: at(10), Capacity: -1, Reservable: true},
		{SlotID: "eligible", StartsAt: at(30), Reservable: true},
	}, floor)
	if !ok || got.SlotID != "eligible" {
		t.Errorf("SelectEligibleSlot = %+v, %v; want eligible", got, ok)
	}
	if _, ok := domain.SelectEligibleSlot([]domain.Slot{
		{SlotID: "", StartsAt: at(10), Reservable: true},
	}, floor); ok {
		t.Error("empty-SlotID-only list selected a slot, want none")
	}

	// A zero floor selects nothing, however eligible the slots look.
	if _, ok := domain.SelectEligibleSlot([]domain.Slot{
		{SlotID: "a", StartsAt: at(30), Reservable: true},
	}, time.Time{}); ok {
		t.Error("zero floor selected a slot, want none")
	}

	// Same start: highest ZonePriority wins over lexicographic ID;
	// earliest start still beats higher priority.
	got, ok = domain.SelectEligibleSlot([]domain.Slot{
		{SlotID: "a-low-priority", StartsAt: at(30), Reservable: true, ZonePriority: 1},
		{SlotID: "z-high-priority", StartsAt: at(30), Reservable: true, ZonePriority: 5},
	}, floor)
	if !ok || got.SlotID != "z-high-priority" {
		t.Errorf("zone-priority tie = %+v, %v; want z-high-priority", got, ok)
	}
	got, ok = domain.SelectEligibleSlot([]domain.Slot{
		{SlotID: "later-high", StartsAt: at(60), Reservable: true, ZonePriority: 99},
		{SlotID: "earlier-low", StartsAt: at(30), Reservable: true, ZonePriority: 0},
	}, floor)
	if !ok || got.SlotID != "earlier-low" {
		t.Errorf("earliest vs priority = %+v, %v; want earlier-low", got, ok)
	}

	// Returned StartsAt is normalized to UTC, instant preserved.
	jst := time.FixedZone("JST", 9*60*60)
	startJST := time.Date(2026, 12, 21, 0, 30, 0, 0, jst) // 15:30 UTC
	got, ok = domain.SelectEligibleSlot([]domain.Slot{
		{SlotID: "jst", StartsAt: startJST, Reservable: true},
	}, floor)
	if !ok {
		t.Fatal("JST slot not selected")
	}
	if got.StartsAt.Location() != time.UTC || !got.StartsAt.Equal(startJST) {
		t.Errorf("returned StartsAt = %v (%v), want %v in UTC",
			got.StartsAt, got.StartsAt.Location(), startJST)
	}
}

func TestSelectEligibleSlotTotalOrder(t *testing.T) {
	floor := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	start := floor.Add(30 * time.Minute)
	// All tied on StartsAt, ZonePriority, and SlotID; the winner is
	// decided by EventKey, then Zone, then Capacity (desc), then
	// RawHash — never by input order.
	base := domain.Slot{
		SlotID: "same", StartsAt: start, Reservable: true, ZonePriority: 3,
	}
	winner := base
	winner.EventKey, winner.Zone, winner.Capacity, winner.RawHash = "a", "a", 9, "a"
	losers := []domain.Slot{}
	for _, mutate := range []func(*domain.Slot){
		func(s *domain.Slot) { s.EventKey = "b" },
		func(s *domain.Slot) { s.Zone = "b" },
		func(s *domain.Slot) { s.Capacity = 1 },
		func(s *domain.Slot) { s.RawHash = "b" },
	} {
		loser := winner
		mutate(&loser)
		losers = append(losers, loser)
	}
	slots := append([]domain.Slot{winner}, losers...)
	for rotation := 0; rotation < len(slots); rotation++ {
		rotated := append(slices.Clone(slots[rotation:]), slots[:rotation]...)
		for _, input := range [][]domain.Slot{rotated, reversedSlots(rotated)} {
			got, ok := domain.SelectEligibleSlot(input, floor)
			if !ok || got != winner {
				t.Errorf("rotation %d: SelectEligibleSlot = %+v, %v; want %+v",
					rotation, got, ok, winner)
			}
		}
	}
}

func reversedSlots(slots []domain.Slot) []domain.Slot {
	out := slices.Clone(slots)
	slices.Reverse(out)
	return out
}

func TestIsStrictlyBetter(t *testing.T) {
	floor := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	at := func(minutes int) time.Time {
		return floor.Add(time.Duration(minutes) * time.Minute)
	}
	held := domain.Slot{
		SlotID: "held", EventKey: "event", StartsAt: at(120),
		Reservable: false, ZonePriority: 2,
	}
	candidate := domain.Slot{
		SlotID: "candidate", EventKey: "event", StartsAt: at(60),
		Reservable: true, ZonePriority: 2,
	}
	tests := []struct {
		name      string
		candidate domain.Slot
		held      domain.Slot
		floor     time.Time
		want      bool
	}{
		{name: "earlier at equal priority", candidate: candidate, held: held, floor: floor, want: true},
		{
			// Selection ordering is earliest first: a later
			// higher-priority candidate ranks behind the held
			// slot, so it never justifies delete-then-book.
			name:      "higher priority later start",
			candidate: func() domain.Slot { s := candidate; s.StartsAt = at(180); s.ZonePriority = 99; return s }(),
			held:      held, floor: floor, want: false,
		},
		{
			// PLAN edge: equal (ZonePriority, StartsAt) is not
			// better, even though candidate's SlotID sorts
			// before held's — SlotID is a determinism
			// tie-break among equals, not an improvement.
			name:      "equal priority and start, smaller SlotID",
			candidate: func() domain.Slot { s := candidate; s.StartsAt = held.StartsAt; return s }(),
			held:      held, floor: floor, want: false,
		},
		{
			name:      "later at equal priority",
			candidate: func() domain.Slot { s := candidate; s.StartsAt = at(180); return s }(),
			held:      held, floor: floor, want: false,
		},
		{
			// Earliest beats priority, as in SelectEligibleSlot.
			name:      "lower priority earlier start",
			candidate: func() domain.Slot { s := candidate; s.ZonePriority = 1; return s }(),
			held:      held, floor: floor, want: true,
		},
		{
			name: "higher priority same start",
			candidate: func() domain.Slot {
				s := candidate
				s.StartsAt = held.StartsAt
				s.ZonePriority = held.ZonePriority + 1
				return s
			}(),
			held: held, floor: floor, want: true,
		},
		{
			name: "lower priority same start",
			candidate: func() domain.Slot {
				s := candidate
				s.StartsAt = held.StartsAt
				s.ZonePriority = held.ZonePriority - 1
				return s
			}(),
			held: held, floor: floor, want: false,
		},
		{
			name:      "different EventKey",
			candidate: func() domain.Slot { s := candidate; s.EventKey = "other"; return s }(),
			held:      held, floor: floor, want: false,
		},
		{
			name:      "empty EventKey both",
			candidate: func() domain.Slot { s := candidate; s.EventKey = ""; return s }(),
			held:      func() domain.Slot { s := held; s.EventKey = ""; return s }(),
			floor:     floor, want: false,
		},
		{
			name:      "same SlotID",
			candidate: func() domain.Slot { s := candidate; s.SlotID = held.SlotID; s.ZonePriority = 9; return s }(),
			held:      held, floor: floor, want: false,
		},
		{
			name:      "candidate not reservable",
			candidate: func() domain.Slot { s := candidate; s.Reservable = false; return s }(),
			held:      held, floor: floor, want: false,
		},
		{
			name:      "candidate at floor",
			candidate: func() domain.Slot { s := candidate; s.StartsAt = floor; s.ZonePriority = 9; return s }(),
			held:      held, floor: floor, want: false,
		},
		{
			name:      "candidate before floor",
			candidate: func() domain.Slot { s := candidate; s.StartsAt = at(-30); s.ZonePriority = 9; return s }(),
			held:      held, floor: floor, want: false,
		},
		{name: "zero floor", candidate: candidate, held: held, floor: time.Time{}, want: false},
		{
			name:      "candidate empty SlotID",
			candidate: func() domain.Slot { s := candidate; s.SlotID = ""; return s }(),
			held:      held, floor: floor, want: false,
		},
		{
			name:      "held zero StartsAt",
			candidate: candidate,
			held:      func() domain.Slot { s := held; s.StartsAt = time.Time{}; return s }(),
			floor:     floor, want: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := domain.IsStrictlyBetter(tc.candidate, tc.held, tc.floor); got != tc.want {
				t.Errorf("IsStrictlyBetter = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestIsStrictlyBetterAlignsWithSelectEligibleSlot pins the
// adjudicated ordering: whenever IsStrictlyBetter(candidate, held)
// is true, SelectEligibleSlot over the same pair (held made
// reservable so it is selectable) must choose the candidate; and
// whenever selection ranks the held slot strictly ahead on
// (StartsAt, ZonePriority), IsStrictlyBetter must be false. The
// only divergence allowed is equal (StartsAt, ZonePriority), where
// selection breaks the tie by SlotID but IsStrictlyBetter refuses:
// an arbitrary ID ordering is not an improvement worth a delete.
func TestIsStrictlyBetterAlignsWithSelectEligibleSlot(t *testing.T) {
	floor := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	at := func(minutes int) time.Time {
		return floor.Add(time.Duration(minutes) * time.Minute)
	}
	pairs := []struct {
		name      string
		candidate domain.Slot
		held      domain.Slot
	}{
		{
			name:      "earlier lower priority vs later higher",
			candidate: domain.Slot{SlotID: "cand", EventKey: "event", StartsAt: at(60), Reservable: true, ZonePriority: 0},
			held:      domain.Slot{SlotID: "held", EventKey: "event", StartsAt: at(120), Reservable: true, ZonePriority: 99},
		},
		{
			name:      "later higher priority vs earlier lower",
			candidate: domain.Slot{SlotID: "cand", EventKey: "event", StartsAt: at(120), Reservable: true, ZonePriority: 99},
			held:      domain.Slot{SlotID: "held", EventKey: "event", StartsAt: at(60), Reservable: true, ZonePriority: 0},
		},
		{
			name:      "same start higher priority",
			candidate: domain.Slot{SlotID: "z-cand", EventKey: "event", StartsAt: at(60), Reservable: true, ZonePriority: 5},
			held:      domain.Slot{SlotID: "a-held", EventKey: "event", StartsAt: at(60), Reservable: true, ZonePriority: 1},
		},
		{
			name:      "same start lower priority",
			candidate: domain.Slot{SlotID: "a-cand", EventKey: "event", StartsAt: at(60), Reservable: true, ZonePriority: 1},
			held:      domain.Slot{SlotID: "z-held", EventKey: "event", StartsAt: at(60), Reservable: true, ZonePriority: 5},
		},
		{
			name:      "equal start and priority, smaller candidate SlotID",
			candidate: domain.Slot{SlotID: "a-cand", EventKey: "event", StartsAt: at(60), Reservable: true, ZonePriority: 3},
			held:      domain.Slot{SlotID: "z-held", EventKey: "event", StartsAt: at(60), Reservable: true, ZonePriority: 3},
		},
	}
	for _, tc := range pairs {
		t.Run(tc.name, func(t *testing.T) {
			better := domain.IsStrictlyBetter(tc.candidate, tc.held, floor)
			selected, ok := domain.SelectEligibleSlot(
				[]domain.Slot{tc.held, tc.candidate}, floor)
			if !ok {
				t.Fatal("SelectEligibleSlot found no eligible slot")
			}
			equalKey := tc.candidate.StartsAt.Equal(tc.held.StartsAt) &&
				tc.candidate.ZonePriority == tc.held.ZonePriority
			switch {
			case better && selected.SlotID != tc.candidate.SlotID:
				t.Errorf("IsStrictlyBetter=true but selection chose %q, want candidate %q",
					selected.SlotID, tc.candidate.SlotID)
			case !better && !equalKey && selected.SlotID != tc.held.SlotID:
				t.Errorf("IsStrictlyBetter=false but selection chose %q, want held %q",
					selected.SlotID, tc.held.SlotID)
			case equalKey && better:
				t.Error("equal (StartsAt, ZonePriority) must not be strictly better")
			}
		})
	}
}

func TestConsumedPermit(t *testing.T) {
	consumedAt := time.Date(2026, 12, 20, 15, 30, 0, 0, time.UTC)
	valid := domain.ConsumedPermit{
		PermitID:   "permit-1",
		HeldID:     "held-1",
		ConsumedAt: consumedAt,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid ConsumedPermit Validate() = %v", err)
	}
	for name, permit := range map[string]domain.ConsumedPermit{
		"zero value":       {},
		"empty permit_id":  {HeldID: "held-1", ConsumedAt: consumedAt},
		"empty held_id":    {PermitID: "permit-1", ConsumedAt: consumedAt},
		"zero consumed_at": {PermitID: "permit-1", HeldID: "held-1"},
		"only consumed_at": {ConsumedAt: consumedAt},
	} {
		if err := permit.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil, want error", name)
		}
	}

	// JSON round-trip preserves every field, with the plan's wire
	// names.
	data, err := json.Marshal(valid)
	if err != nil {
		t.Fatalf("Marshal ConsumedPermit: %v", err)
	}
	if want := `{"permit_id":"permit-1","held_id":"held-1","consumed_at":"2026-12-20T15:30:00Z"}`; string(data) != want {
		t.Errorf("Marshal ConsumedPermit = %s, want %s", data, want)
	}
	var decoded domain.ConsumedPermit
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Unmarshal ConsumedPermit: %v", err)
	}
	if decoded != valid {
		t.Errorf("round-trip = %+v, want %+v", decoded, valid)
	}

	// Strict decode: unknown fields, trailing data, null, and any
	// permit failing Validate are errors, and the receiver is left
	// unchanged — an absent/empty permit can never decode into a
	// bindable token.
	for _, payload := range []string{
		`{"permit_id":"permit-1","held_id":"held-1","consumed_at":"2026-12-20T15:30:00Z","extra":1}`,
		`{"permit_id":"permit-1","held_id":"held-1","consumed_at":"2026-12-20T15:30:00Z"} {}`,
		`null`,
		`{}`,
		`{"held_id":"held-1","consumed_at":"2026-12-20T15:30:00Z"}`,
		`{"permit_id":"permit-1","consumed_at":"2026-12-20T15:30:00Z"}`,
		`{"permit_id":"permit-1","held_id":"held-1"}`,
		`{"permit_id":"","held_id":"held-1","consumed_at":"2026-12-20T15:30:00Z"}`,
		`{"permit_id":"permit-1","held_id":"","consumed_at":"2026-12-20T15:30:00Z"}`,
		`{"permit_id":"permit-1","held_id":"held-1","consumed_at":"0001-01-01T00:00:00Z"}`,
		`{"permit_id":123,"held_id":"held-1","consumed_at":"2026-12-20T15:30:00Z"}`,
	} {
		permit := valid
		if err := json.Unmarshal([]byte(payload), &permit); err == nil {
			t.Errorf("Unmarshal(%s) = nil error, want error", payload)
		}
		if permit != valid {
			t.Errorf("receiver changed on failed Unmarshal(%s): %+v", payload, permit)
		}
	}
}

func TestStepParamsValidateAndHash(t *testing.T) {
	base := domain.StepParams{
		EndpointName: "reserve",
		TargetSlotID: "slot-1",
		ZoneCode:     "zone-a",
		HeldID:       "held-1",
		Quantity:     2,
		SecretRef:    "ref:main",
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid StepParams Validate() = %v", err)
	}
	if err := (domain.StepParams{EndpointName: "observe"}).Validate(); err != nil {
		t.Errorf("minimal StepParams Validate() = %v, want nil", err)
	}
	for name, params := range map[string]domain.StepParams{
		"empty endpoint": {Quantity: 1},
		"negative qty":   {EndpointName: "reserve", Quantity: -1},
		"literal secret": {EndpointName: "reserve", SecretRef: "hunter2"},
		"malformed ref":  {EndpointName: "reserve", SecretRef: "ref:ABC"},
		"zero value":     {},
	} {
		if err := params.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil, want error", name)
		}
	}

	hash := base.CanonicalHash()
	if len(hash) != 64 {
		t.Fatalf("CanonicalHash length = %d, want 64 hex chars: %q", len(hash), hash)
	}
	if again := base.CanonicalHash(); again != hash {
		t.Errorf("CanonicalHash not stable: %q vs %q", hash, again)
	}
	// Every field is bound into the hash.
	mutations := map[string]func(*domain.StepParams){
		"endpoint":  func(p *domain.StepParams) { p.EndpointName = "change" },
		"slot":      func(p *domain.StepParams) { p.TargetSlotID = "slot-2" },
		"zone":      func(p *domain.StepParams) { p.ZoneCode = "zone-b" },
		"held":      func(p *domain.StepParams) { p.HeldID = "held-2" },
		"quantity":  func(p *domain.StepParams) { p.Quantity = 3 },
		"secret":    func(p *domain.StepParams) { p.SecretRef = "ref:other" },
		"no secret": func(p *domain.StepParams) { p.SecretRef = "" },
	}
	for name, mutate := range mutations {
		changed := base
		mutate(&changed)
		if changed.CanonicalHash() == hash {
			t.Errorf("CanonicalHash unchanged after %s mutation", name)
		}
	}
	// An invalid SecretRef hashes as the placeholder, never as
	// itself: two distinct literals share a hash, and neither hash
	// is the hash of the literal as a valid field value would be.
	literalA := base
	literalA.SecretRef = "hunter2-literal-a"
	literalB := base
	literalB.SecretRef = "hunter2-literal-b"
	if literalA.CanonicalHash() != literalB.CanonicalHash() {
		t.Error("invalid SecretRefs hashed distinctly; placeholder not applied")
	}
	if literalA.CanonicalHash() == hash {
		t.Error("invalid SecretRef hash collides with valid ref hash")
	}
}

func TestStepParamsJSONStrict(t *testing.T) {
	var params domain.StepParams
	payload := `{"endpoint_name":"reserve","target_slot_id":"slot-1","quantity":2,"secret_ref":"ref:main"}`
	if err := json.Unmarshal([]byte(payload), &params); err != nil {
		t.Fatalf("Unmarshal valid StepParams: %v", err)
	}
	if params.EndpointName != "reserve" || params.Quantity != 2 || params.SecretRef != "ref:main" {
		t.Errorf("decoded %+v", params)
	}
	data, err := json.Marshal(domain.StepParams{EndpointName: "observe"})
	if err != nil {
		t.Fatalf("Marshal minimal StepParams: %v", err)
	}
	if strings.Contains(string(data), "secret_ref") {
		t.Errorf("Marshal minimal StepParams includes secret_ref: %s", data)
	}
	if _, err := json.Marshal(domain.StepParams{
		EndpointName: "reserve", SecretRef: "hunter2",
	}); err == nil {
		t.Error("Marshal StepParams with literal secret = nil error, want error")
	}

	for _, bad := range []string{
		`{"endpoint_name":"reserve","password":"hunter2"}`, // smuggled field
		`{"endpoint_name":"reserve","extra":1}`,
		`{"endpoint_name":"reserve"} {"endpoint_name":"x"}`, // trailing data
		`null`,
		`{}`,
		`{"quantity":1}`, // no endpoint
		`{"endpoint_name":"reserve","quantity":-1}`,
		`{"endpoint_name":"reserve","quantity":1.5}`,
		`{"endpoint_name":"reserve","secret_ref":"hunter2"}`,
		`{"endpoint_name":"reserve","secret_ref":42}`,
		`{"endpoint_name":42}`,
		`[]`,
		`"reserve"`,
	} {
		decoded := domain.StepParams{EndpointName: "keep"}
		err := json.Unmarshal([]byte(bad), &decoded)
		if err == nil {
			t.Errorf("Unmarshal(%s) = nil error, want error", bad)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("Unmarshal(%s) error echoes input: %v", bad, err)
		}
		if decoded.EndpointName != "keep" {
			t.Errorf("Unmarshal(%s) mutated receiver on error: %+v", bad, decoded)
		}
	}
}

func TestApprovalPreimageValidateAndHash(t *testing.T) {
	base := domain.ApprovalPreimage{
		Kind:              domain.ApprovalAskBook,
		WatchID:           "watch-1",
		Provider:          "weversejp",
		AccountID:         "acct-1",
		RunID:             "run-1",
		TargetSlotID:      "slot-1",
		TargetStartsAtUTC: "2026-12-20T06:00:00.000000000Z",
		PolicyVersion:     7,
		PolicyHash:        "policy-hash",
		RecipeHash:        "recipe-hash",
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid ApprovalPreimage Validate() = %v", err)
	}
	invalid := map[string]func(*domain.ApprovalPreimage){
		"invalid kind":      func(a *domain.ApprovalPreimage) { a.Kind = "bogus" },
		"empty kind":        func(a *domain.ApprovalPreimage) { a.Kind = "" },
		"empty watch":       func(a *domain.ApprovalPreimage) { a.WatchID = "" },
		"empty provider":    func(a *domain.ApprovalPreimage) { a.Provider = "" },
		"empty account":     func(a *domain.ApprovalPreimage) { a.AccountID = "" },
		"empty run":         func(a *domain.ApprovalPreimage) { a.RunID = "" },
		"empty policy hash": func(a *domain.ApprovalPreimage) { a.PolicyHash = "" },
		"negative version":  func(a *domain.ApprovalPreimage) { a.PolicyVersion = -1 },
		"offset start":      func(a *domain.ApprovalPreimage) { a.TargetStartsAtUTC = "2026-12-20T15:00:00.000000000+09:00" },
		"loose start":       func(a *domain.ApprovalPreimage) { a.TargetStartsAtUTC = "2026-12-20T06:00:00Z" },
	}
	for name, mutate := range invalid {
		changed := base
		mutate(&changed)
		if err := changed.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil, want error", name)
		}
	}

	hash := base.Hash()
	if len(hash) != 64 {
		t.Fatalf("Hash length = %d, want 64 hex chars: %q", len(hash), hash)
	}
	if again := base.Hash(); again != hash {
		t.Errorf("Hash not stable: %q vs %q", hash, again)
	}
	mutations := map[string]func(*domain.ApprovalPreimage){
		"kind":     func(a *domain.ApprovalPreimage) { a.Kind = domain.ApprovalAskChange },
		"watch":    func(a *domain.ApprovalPreimage) { a.WatchID = "watch-2" },
		"provider": func(a *domain.ApprovalPreimage) { a.Provider = "other" },
		"account":  func(a *domain.ApprovalPreimage) { a.AccountID = "acct-2" },
		"run":      func(a *domain.ApprovalPreimage) { a.RunID = "run-2" },
		"slot":     func(a *domain.ApprovalPreimage) { a.TargetSlotID = "slot-2" },
		"start":    func(a *domain.ApprovalPreimage) { a.TargetStartsAtUTC = "2026-12-20T07:00:00.000000000Z" },
		"held":     func(a *domain.ApprovalPreimage) { a.HeldIDToDelete = "held-1" },
		"version":  func(a *domain.ApprovalPreimage) { a.PolicyVersion = 8 },
		"policy":   func(a *domain.ApprovalPreimage) { a.PolicyHash = "other-hash" },
		"recipe":   func(a *domain.ApprovalPreimage) { a.RecipeHash = "other-recipe" },
	}
	for name, mutate := range mutations {
		changed := base
		mutate(&changed)
		if changed.Hash() == hash {
			t.Errorf("Hash unchanged after %s mutation", name)
		}
	}
	// An unparseable start stays distinct from the valid preimage.
	loose := base
	loose.TargetStartsAtUTC = "2026-12-20T06:00:00Z"
	if loose.Hash() == hash {
		t.Error("unparseable TargetStartsAtUTC hashed as the valid instant")
	}
}

func TestApprovalPreimageJSONStrict(t *testing.T) {
	var preimage domain.ApprovalPreimage
	payload := `{"kind":"ask_book","watch_id":"w","provider":"p","account_id":"a","run_id":"r","policy_version":1,"policy_hash":"h"}`
	if err := json.Unmarshal([]byte(payload), &preimage); err != nil {
		t.Fatalf("Unmarshal valid ApprovalPreimage: %v", err)
	}
	if preimage.Kind != domain.ApprovalAskBook || preimage.PolicyVersion != 1 {
		t.Errorf("decoded %+v", preimage)
	}
	for _, bad := range []string{
		`{"kind":"ask_book","watch_id":"w","provider":"p","account_id":"a","run_id":"r","policy_version":1,"policy_hash":"h","extra":true}`,
		`{"kind":"bogus","watch_id":"w","provider":"p","account_id":"a","run_id":"r","policy_version":1,"policy_hash":"h"}`,
		`{"kind":"ask_book","watch_id":"w","provider":"p","account_id":"a","run_id":"r","policy_version":1}`,
		`null`,
		`{}`,
		`{"kind":"ask_book"} trailing`,
	} {
		decoded := domain.ApprovalPreimage{WatchID: "keep"}
		if err := json.Unmarshal([]byte(bad), &decoded); err == nil {
			t.Errorf("Unmarshal(%s) = nil error, want error", bad)
		}
		if decoded.WatchID != "keep" {
			t.Errorf("Unmarshal(%s) mutated receiver on error: %+v", bad, decoded)
		}
	}
}

func TestStateSnapshotFingerprint(t *testing.T) {
	base := domain.StateSnapshot{
		AccountID: "acct-1",
		Held: []domain.HeldSummary{
			{HeldID: "held-2", SlotID: "slot-2", Status: "confirmed"},
			{HeldID: "held-1", SlotID: "slot-1", Status: "confirmed"},
		},
		PendingCartIDs: []string{"cart-2", "cart-1"},
		RouteKey:       "route-a",
	}
	fingerprint := base.Fingerprint()
	if len(fingerprint) != 64 {
		t.Fatalf("Fingerprint length = %d, want 64 hex chars: %q", len(fingerprint), fingerprint)
	}

	// Permutation-invariant, duplicate-insensitive, receiver intact.
	permuted := domain.StateSnapshot{
		AccountID: "acct-1",
		Held: []domain.HeldSummary{
			{HeldID: "held-1", SlotID: "slot-1", Status: "confirmed"},
			{HeldID: "held-2", SlotID: "slot-2", Status: "confirmed"},
			{HeldID: "held-1", SlotID: "slot-1", Status: "confirmed"},
		},
		PendingCartIDs: []string{"cart-1", "cart-2", "cart-1"},
		RouteKey:       "route-a",
	}
	if permuted.Fingerprint() != fingerprint {
		t.Error("Fingerprint differs under permutation/duplicates")
	}
	if base.Held[0].HeldID != "held-2" || base.PendingCartIDs[0] != "cart-2" {
		t.Error("Fingerprint mutated the receiver's slice order")
	}

	// Nil and empty slices fingerprint alike.
	nilSlices := domain.StateSnapshot{AccountID: "acct-1", RouteKey: "route-a"}
	emptySlices := domain.StateSnapshot{
		AccountID:      "acct-1",
		Held:           []domain.HeldSummary{},
		PendingCartIDs: []string{},
		RouteKey:       "route-a",
	}
	if nilSlices.Fingerprint() != emptySlices.Fingerprint() {
		t.Error("nil vs empty slices fingerprint differently")
	}
	if nilSlices.Fingerprint() == fingerprint {
		t.Error("empty snapshot fingerprints as the populated one")
	}

	mutations := map[string]func(*domain.StateSnapshot){
		"account": func(s *domain.StateSnapshot) { s.AccountID = "acct-2" },
		"route":   func(s *domain.StateSnapshot) { s.RouteKey = "route-b" },
		"held status": func(s *domain.StateSnapshot) {
			s.Held = slices.Clone(s.Held)
			s.Held[0].Status = "cancelled"
		},
		"held slot": func(s *domain.StateSnapshot) {
			s.Held = slices.Clone(s.Held)
			s.Held[0].SlotID = "slot-9"
		},
		"extra held": func(s *domain.StateSnapshot) {
			s.Held = append(slices.Clone(s.Held),
				domain.HeldSummary{HeldID: "held-3", SlotID: "slot-3", Status: "confirmed"})
		},
		"extra cart": func(s *domain.StateSnapshot) {
			s.PendingCartIDs = append(slices.Clone(s.PendingCartIDs), "cart-3")
		},
		"no carts": func(s *domain.StateSnapshot) { s.PendingCartIDs = nil },
	}
	for name, mutate := range mutations {
		changed := base
		mutate(&changed)
		if changed.Fingerprint() == fingerprint {
			t.Errorf("Fingerprint unchanged after %s mutation", name)
		}
	}
}

// FuzzEnumUnmarshal fuzzes arbitrary bytes into every enum's JSON,
// text, and String paths. Invariants: no panics; a JSON string
// payload decodes to itself when known, to the sentinel for tolerant
// outcome enums, and errors otherwise; null/non-string payloads
// always error; text behaves the same minus the JSON layer; String
// never echoes an invalid value.
func FuzzEnumUnmarshal(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte(`"none"`),
		[]byte(`"bogus"`),
		[]byte(`"AUTO"`),
		[]byte(`""`),
		[]byte(`null`),
		[]byte(` null `),
		[]byte(`123`),
		[]byte(`true`),
		[]byte(`{}`),
		[]byte(`[]`),
		[]byte(`"unterminated`),
		[]byte(`none`),
		[]byte(`AUTO`),
		[]byte{},
	} {
		f.Add(seed)
	}
	cases := enumCases()
	f.Fuzz(func(t *testing.T, data []byte) {
		var decoded string
		isString := json.Unmarshal(data, &decoded) == nil &&
			strings.TrimSpace(string(data)) != "null"
		for _, tc := range cases {
			got, err := tc.unmarshal(data)
			switch {
			case isString && slices.Contains(tc.expected, decoded):
				if err != nil || got != decoded {
					t.Errorf("%s UnmarshalJSON(%q) = %q, %v; want %q, nil",
						tc.name, data, got, err, decoded)
				}
			case isString && tc.tolerant != "":
				if err != nil || got != tc.tolerant {
					t.Errorf("%s UnmarshalJSON(%q) = %q, %v; want sentinel %q, nil",
						tc.name, data, got, err, tc.tolerant)
				}
			default:
				if err == nil {
					t.Errorf("%s UnmarshalJSON(%q) = %q, nil; want error",
						tc.name, data, got)
				}
			}
			if err == nil && tc.validate(got) != nil {
				t.Errorf("%s UnmarshalJSON(%q) produced invalid %q", tc.name, data, got)
			}

			text := string(data)
			gotText, errText := tc.unmarshalText(data)
			switch {
			case slices.Contains(tc.expected, text):
				if errText != nil || gotText != text {
					t.Errorf("%s UnmarshalText(%q) = %q, %v; want itself, nil",
						tc.name, data, gotText, errText)
				}
			case tc.tolerant != "":
				if errText != nil || gotText != tc.tolerant {
					t.Errorf("%s UnmarshalText(%q) = %q, %v; want sentinel %q, nil",
						tc.name, data, gotText, errText, tc.tolerant)
				}
			default:
				if errText == nil {
					t.Errorf("%s UnmarshalText(%q) = %q, nil; want error",
						tc.name, data, gotText)
				}
			}

			if slices.Contains(tc.expected, text) {
				if got := tc.stringFn(text); got != text {
					t.Errorf("%s String(%q) = %q, want itself", tc.name, text, got)
				}
			} else if got := tc.stringFn(text); got != "<invalid>" {
				t.Errorf("%s String(%q) = %q, want <invalid>", tc.name, text, got)
			}
		}
	})
}

// FuzzSecretRef fuzzes arbitrary strings through SecretRef parsing
// and both decode paths. Invariants: no panics; accepted refs
// round-trip through text and JSON and format as themselves;
// rejected input is never echoed by String or errors, and cannot be
// marshaled.
func FuzzSecretRef(f *testing.F) {
	for _, seed := range []string{
		"ref:main",
		"ref:a",
		"ref:acct.1_password-2",
		"hunter2",
		"",
		"ref:",
		"ref:ABC",
		"ref:-abc",
		"REF:main",
		"ref:" + strings.Repeat("a", 65),
		`"ref:main"`,
		"null",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ref, err := domain.ParseSecretRef(s)
		if err == nil {
			if validateErr := ref.Validate(); validateErr != nil {
				t.Errorf("ParseSecretRef(%q) accepted but Validate = %v", s, validateErr)
			}
			if ref.String() != s {
				t.Errorf("accepted SecretRef String() = %q, want %q", ref.String(), s)
			}
			text, marshalErr := ref.MarshalText()
			if marshalErr != nil || string(text) != s {
				t.Errorf("MarshalText = %q, %v; want %q, nil", text, marshalErr, s)
			}
			var viaText domain.SecretRef
			if unmarshalErr := viaText.UnmarshalText(text); unmarshalErr != nil || viaText != ref {
				t.Errorf("UnmarshalText round-trip = %q, %v; want %q, nil",
					viaText, unmarshalErr, ref)
			}
			data, marshalErr := json.Marshal(ref)
			if marshalErr != nil {
				t.Fatalf("Marshal accepted SecretRef: %v", marshalErr)
			}
			var viaJSON domain.SecretRef
			if unmarshalErr := json.Unmarshal(data, &viaJSON); unmarshalErr != nil || viaJSON != ref {
				t.Errorf("JSON round-trip = %q, %v; want %q, nil", viaJSON, unmarshalErr, ref)
			}
		} else {
			if err.Error() != "domain: invalid SecretRef format" {
				t.Errorf("ParseSecretRef error = %q, want generic message", err)
			}
			if got := domain.SecretRef(s).String(); got != "<invalid>" {
				t.Errorf("invalid SecretRef String() = %q, want <invalid>", got)
			}
			if _, marshalErr := domain.SecretRef(s).MarshalText(); marshalErr == nil {
				t.Error("MarshalText of invalid SecretRef = nil error, want error")
			}
			if _, marshalErr := domain.SecretRef(s).MarshalJSON(); marshalErr == nil {
				t.Error("MarshalJSON of invalid SecretRef = nil error, want error")
			}
		}

		var viaText domain.SecretRef
		if textErr := viaText.UnmarshalText([]byte(s)); (textErr == nil) != (err == nil) {
			t.Errorf("UnmarshalText(%q) error = %v, ParseSecretRef error = %v; want agreement",
				s, textErr, err)
		}
		var viaJSON domain.SecretRef
		if jsonErr := viaJSON.UnmarshalJSON([]byte(s)); jsonErr == nil {
			if validateErr := viaJSON.Validate(); validateErr != nil {
				t.Errorf("UnmarshalJSON(%q) produced invalid ref %q", s, viaJSON)
			}
		}
	})
}
