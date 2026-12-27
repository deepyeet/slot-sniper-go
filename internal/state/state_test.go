package state

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"

	"slot-sniper/internal/domain"
)

// TestClientMethodSet pins the Client interface to the exact
// PLAN.md Rev 7 T0.4 method set, so accidental drift (a renamed,
// dropped, or added operation) fails here instead of in a later
// milestone's implementation.
func TestClientMethodSet(t *testing.T) {
	want := []string{
		"AckPolicy", "ClaimPollLease", "ClaimResumeLease",
		"CompleteRun", "ConsumeDeletePermit", "LookupBoundCache",
		"OpenPause", "PollApproval", "PollPause",
		"PrepareChangerAndPermit", "PromoteToSaga",
		"ProposeCompileDown", "ReconcileBudget",
		"ReconcileHistoricalRun", "RecordStepAttempt",
		"RecordStepIntent", "ReleaseChangerOwn", "ReleasePollLease",
		"RenewLease", "ReportObservation", "RequestApproval",
		"ReserveBudget", "Sync",
		// G1 executor gate ops.
		"CancelGate", "GateCapabilities", "OpenGate",
		"GateReport", "RecordOnceIntent", "ReportFlowHealth", "WaitGate",
	}
	typ := reflect.TypeOf((*Client)(nil)).Elem()
	var got []string
	for i := 0; i < typ.NumMethod(); i++ {
		got = append(got, typ.Method(i).Name)
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Client methods = %v, want PLAN.md T0.4 set %v", got, want)
	}
}

// TestCompileRecipeJSONRoundTrip checks the one DTO whose JSON
// tags PLAN.md pins in this package.
func TestCompileRecipeJSONRoundTrip(t *testing.T) {
	in := CompileRecipe{
		ActionKey: "book",
		Steps: []RecipeAction{
			{Kind: "navigate", EndpointName: "slots"},
			{Kind: "click", EndpointName: "confirm", Selector: "#go"},
		},
		RecipeHash: "abc",
	}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out CompileRecipe
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal %s: %v", data, err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("round trip = %+v, want %+v (json %s)", out, in, data)
	}
}

// TestOutboxSeverityValues pins the wire values PLAN.md specifies
// for the severity carried by OutboxRecord (INFO/NOTICE/LOUD,
// matching the SQL CHECK in T1.1).
func TestOutboxSeverityValues(t *testing.T) {
	rec := OutboxRecord{Severity: domain.OutboxLoud}
	if string(rec.Severity) != "LOUD" {
		t.Errorf("OutboxLoud = %q, want LOUD", rec.Severity)
	}
	for _, sev := range domain.AllOutboxSeverities() {
		if err := sev.Validate(); err != nil {
			t.Errorf("AllOutboxSeverities contains invalid %q: %v", sev, err)
		}
	}
	var bad domain.OutboxSeverity
	if err := json.Unmarshal([]byte(`"verbose"`), &bad); err == nil {
		t.Errorf("unknown OutboxSeverity decoded without error to %q; config/control enums must reject", bad)
	}
}
