package domain_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"slot-sniper/internal/domain"
)

// validPolicy returns a complete, valid PolicySpec exercising every
// nested type. Tests mutate copies of it; each call builds fresh
// maps and slices so mutations never leak between cases.
func validPolicy() *domain.PolicySpec {
	floor := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	return &domain.PolicySpec{
		RevisionNote:          "initial",
		DefaultMode:           domain.PolicyModeAsk,
		GlobalAllowChangeRisk: false,
		PartitionTTLSeconds:   120,
		VerifyGraceSeconds:    60,
		MaxTotalPauseSeconds:  900,
		Terms: map[string]domain.TermsRecord{
			"provider-a": {
				Posture:    domain.TermsClear,
				ReviewedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
				MaxAgeDays: 30,
				SourceURL:  "https://example.invalid/terms",
			},
			"provider-b": {
				Posture:    domain.TermsClear,
				ReviewedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
				MaxAgeDays: 30,
				SourceURL:  "https://example.invalid/terms-b",
			},
		},
		Budgets: map[string]domain.BudgetPolicy{
			"default": {
				WindowKind:             domain.WindowKindUTCDay,
				CapMicros:              1_000_000,
				DefaultReserveMicros:   50_000,
				MinCostFloorMicros:     1_000,
				InputTokenMicrosPer1K:  300,
				OutputTokenMicrosPer1K: 1_500,
			},
		},
		Executors: map[string]domain.ExecutorPolicy{
			"node-1": {
				PrincipalID:       "exec-1",
				NodeID:            "node-1",
				Accounts:          []string{"acct-1"},
				Providers:         []string{"provider-a"},
				EnableTakeover:    true,
				PartitionQuotaCap: 2,
			},
			"node-2": {
				PrincipalID:       "exec-2",
				NodeID:            "node-2",
				Accounts:          []string{"*"},
				Providers:         []string{"provider-a", "provider-b"},
				EnableTakeover:    false,
				PartitionQuotaCap: 3,
			},
		},
		Watches: []domain.WatchSpec{
			{
				WatchID:             "watch-1",
				Provider:            "provider-a",
				AccountID:           "acct-1",
				TargetKey:           "event-1",
				Enabled:             true,
				Mode:                domain.PolicyModeAuto,
				FloorAt:             floor,
				RequiresTakeover:    true,
				PollIntervalSeconds: 30,
				MinIntervalSeconds:  10,
				PreheatSeconds:      300,
				PreheatIntervalSecs: 15,
				Window: &domain.ScheduleWindow{
					StartUTC: floor.Add(-time.Hour),
					EndUTC:   floor.Add(time.Hour),
				},
				AllowedDomains:  []string{"example.invalid", "api.example.invalid"},
				SecretRef:       "ref:provider-a-login",
				GlobalQuotaCap:  5, // exactly 2 + 3 from the eligible executors
				QuotaWindowKind: domain.WindowKindUTCHour,
			},
			{
				WatchID:             "watch-2",
				Provider:            "provider-b",
				AccountID:           "acct-2",
				TargetKey:           "event-2",
				Enabled:             false,
				Mode:                domain.PolicyModeNotify,
				FloorAt:             floor.Add(24 * time.Hour),
				PollIntervalSeconds: 60,
				GlobalQuotaCap:      3, // only node-2 (wildcard, provider-b) is eligible
				QuotaWindowKind:     domain.WindowKindUTCDay,
			},
		},
	}
}

// TestPolicyTypeTags pins the exact toml/json tags from PLAN.md
// Rev 6 T0.1c (R5-1): the config loader (T0.3) and RPC payloads depend on
// these spellings, so a rename must be a deliberate plan change.
func TestPolicyTypeTags(t *testing.T) {
	cases := []struct {
		name  string
		value any
		tags  map[string][2]string // field -> {toml, json}
	}{
		{"RetentionConfig", domain.RetentionConfig{}, map[string][2]string{
			"ObservationsDays":  {"observations_days", "observations_days"},
			"OutboxPayloadDays": {"outbox_payload_days", "outbox_payload_days"},
			"OutboxDedupeDays":  {"outbox_dedupe_days", "outbox_dedupe_days"},
			"RunsDays":          {"runs_days", "runs_days"},
			"ApprovalsDays":     {"approvals_days", "approvals_days"},
			"TokensDays":        {"tokens_days", "tokens_days"},
			"IdempotencyHours":  {"idempotency_hours", "idempotency_hours"},
			"AuditMinFloorDays": {"audit_min_floor_days", "audit_min_floor_days"},
		}},
		{"TermsRecord", domain.TermsRecord{}, map[string][2]string{
			"Posture":    {"posture", "posture"},
			"ReviewedAt": {"reviewed_at", "reviewed_at"},
			"MaxAgeDays": {"max_age_days", "max_age_days"},
			"SourceURL":  {"source_url", "source_url"},
		}},
		{"BudgetPolicy", domain.BudgetPolicy{}, map[string][2]string{
			"WindowKind":             {"window_kind", "window_kind"},
			"CapMicros":              {"cap_micros", "cap_micros"},
			"DefaultReserveMicros":   {"default_reserve_micros", "default_reserve_micros"},
			"MinCostFloorMicros":     {"min_cost_floor_micros", "min_cost_floor_micros"},
			"InputTokenMicrosPer1K":  {"input_token_micros_per_1k", "input_token_micros_per_1k"},
			"OutputTokenMicrosPer1K": {"output_token_micros_per_1k", "output_token_micros_per_1k"},
		}},
		{"ExecutorPolicy", domain.ExecutorPolicy{}, map[string][2]string{
			"PrincipalID":       {"principal_id", "principal_id"},
			"NodeID":            {"node_id", "node_id"},
			"Accounts":          {"accounts", "accounts"},
			"Providers":         {"providers", "providers"},
			"EnableTakeover":    {"enable_takeover", "enable_takeover"},
			"PartitionQuotaCap": {"partition_quota_cap", "partition_quota_cap"},
		}},
		{"ScheduleWindow", domain.ScheduleWindow{}, map[string][2]string{
			"StartUTC": {"start_utc,omitempty", "start_utc,omitempty"},
			"EndUTC":   {"end_utc,omitempty", "end_utc,omitempty"},
		}},
		{"WatchSpec", domain.WatchSpec{}, map[string][2]string{
			"WatchID":             {"watch_id", "watch_id"},
			"Provider":            {"provider", "provider"},
			"AccountID":           {"account_id", "account_id"},
			"TargetKey":           {"target_key", "target_key"},
			"Enabled":             {"enabled", "enabled"},
			"Mode":                {"mode", "mode"},
			"FloorAt":             {"floor_at", "floor_at"},
			"AllowChangeRisk":     {"allow_change_risk", "allow_change_risk"},
			"AlertOnly":           {"alert_only", "alert_only"},
			"RequiresTakeover":    {"requires_takeover", "requires_takeover"},
			"PollIntervalSeconds": {"poll_interval_seconds", "poll_interval_seconds"},
			"MinIntervalSeconds":  {"min_interval_seconds", "min_interval_seconds"},
			"PreheatSeconds":      {"preheat_seconds", "preheat_seconds"},
			"PreheatIntervalSecs": {"preheat_interval_secs", "preheat_interval_secs"},
			"Window":              {"window,omitempty", "window,omitempty"},
			"AllowedDomains":      {"allowed_domains", "allowed_domains"},
			"SecretRef":           {"secret_ref,omitempty", "secret_ref,omitempty"},
			"GlobalQuotaCap":      {"global_quota_cap", "global_quota_cap"},
			"QuotaWindowKind":     {"quota_window_kind", "quota_window_kind"},
			"EmailSecretRef":      {"email_secret_ref,omitempty", "email_secret_ref,omitempty"},
			"Constraints":         {"constraints,omitempty", "constraints,omitempty"},
		}},
		{"SlotConstraints", domain.SlotConstraints{}, map[string][2]string{
			"DatesJST":         {"dates_jst,omitempty", "dates_jst,omitempty"},
			"PartySize":        {"party_size,omitempty", "party_size,omitempty"},
			"AllowedSeatTypes": {"allowed_seat_types,omitempty", "allowed_seat_types,omitempty"},
			"EarliestTimeJST":  {"earliest_time_jst,omitempty", "earliest_time_jst,omitempty"},
			"LatestTimeJST":    {"latest_time_jst,omitempty", "latest_time_jst,omitempty"},
			"MaxTotalMinor":    {"max_total_minor", "max_total_minor"},
			"Currency":         {"currency,omitempty", "currency,omitempty"},
			"BookOnly":         {"book_only,omitempty", "book_only,omitempty"},
			"AllowGoods":       {"allow_goods,omitempty", "allow_goods,omitempty"},
		}},
		{"PolicySpec", domain.PolicySpec{}, map[string][2]string{
			"RevisionNote":          {"revision_note,omitempty", "revision_note,omitempty"},
			"DefaultMode":           {"default_mode", "default_mode"},
			"GlobalAllowChangeRisk": {"global_allow_change_risk", "global_allow_change_risk"},
			"PartitionTTLSeconds":   {"partition_ttl_seconds", "partition_ttl_seconds"},
			"VerifyGraceSeconds":    {"verify_grace_seconds", "verify_grace_seconds"},
			"MaxTotalPauseSeconds":  {"max_total_pause_seconds", "max_total_pause_seconds"},
			"Terms":                 {"terms", "terms"},
			"Budgets":               {"budgets", "budgets"},
			"Executors":             {"executors", "executors"},
			"Watches":               {"watches", "watches"},
		}},
	}
	// R5-1: Window is a pointer so omitempty omits unset windows.
	if f, ok := reflect.TypeOf(domain.WatchSpec{}).FieldByName("Window"); !ok ||
		f.Type != reflect.TypeOf((*domain.ScheduleWindow)(nil)) {
		t.Errorf("WatchSpec.Window type = %v, want *domain.ScheduleWindow", f.Type)
	}
	for _, tc := range cases {
		typ := reflect.TypeOf(tc.value)
		if typ.NumField() != len(tc.tags) {
			t.Errorf("%s has %d fields, want %d", tc.name, typ.NumField(), len(tc.tags))
		}
		for field, want := range tc.tags {
			f, ok := typ.FieldByName(field)
			if !ok {
				t.Errorf("%s.%s missing", tc.name, field)
				continue
			}
			if got := f.Tag.Get("toml"); got != want[0] {
				t.Errorf("%s.%s toml tag = %q, want %q", tc.name, field, got, want[0])
			}
			if got := f.Tag.Get("json"); got != want[1] {
				t.Errorf("%s.%s json tag = %q, want %q", tc.name, field, got, want[1])
			}
		}
	}
}

func TestRetentionConfigValidate(t *testing.T) {
	if err := domain.DefaultRetentionConfig().Validate(); err != nil {
		t.Fatalf("DefaultRetentionConfig().Validate() = %v, want nil", err)
	}
	want := domain.RetentionConfig{
		ObservationsDays: 14, OutboxPayloadDays: 14, OutboxDedupeDays: 30,
		RunsDays: 30, ApprovalsDays: 30, TokensDays: 7,
		IdempotencyHours: 24, AuditMinFloorDays: 30,
	}
	if got := domain.DefaultRetentionConfig(); got != want {
		t.Errorf("DefaultRetentionConfig() = %+v, want %+v", got, want)
	}
	if err := (domain.RetentionConfig{}).Validate(); err == nil {
		t.Error("zero RetentionConfig.Validate() = nil, want error (defaults are not implicit)")
	}
	cases := []struct {
		name   string
		mutate func(*domain.RetentionConfig)
	}{
		{"negative observations", func(c *domain.RetentionConfig) { c.ObservationsDays = -1 }},
		{"zero tokens", func(c *domain.RetentionConfig) { c.TokensDays = 0 }},
		{"dedupe below payload", func(c *domain.RetentionConfig) { c.OutboxDedupeDays = c.OutboxPayloadDays - 1 }},
		{"audit floor below 30", func(c *domain.RetentionConfig) { c.AuditMinFloorDays = 29 }},
	}
	for _, tc := range cases {
		cfg := domain.DefaultRetentionConfig()
		tc.mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil, want error", tc.name)
		}
	}
}

func TestTermsRecordValidate(t *testing.T) {
	reviewed := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	valid := []domain.TermsRecord{
		{Posture: domain.TermsClear, ReviewedAt: reviewed, MaxAgeDays: 30},
		{Posture: domain.TermsMissing, MaxAgeDays: 30},
		{Posture: domain.TermsUnclear, MaxAgeDays: 1},
	}
	for i, rec := range valid {
		if err := rec.Validate(); err != nil {
			t.Errorf("valid[%d].Validate() = %v, want nil", i, err)
		}
	}
	invalid := []domain.TermsRecord{
		{Posture: "bogus", ReviewedAt: reviewed, MaxAgeDays: 30},
		{Posture: "", ReviewedAt: reviewed, MaxAgeDays: 30},
		{Posture: domain.TermsClear, MaxAgeDays: 30}, // clear without review instant
		{Posture: domain.TermsStale, ReviewedAt: reviewed, MaxAgeDays: 0},
		{Posture: domain.TermsStale, ReviewedAt: reviewed, MaxAgeDays: -1},
	}
	for i, rec := range invalid {
		if err := rec.Validate(); err == nil {
			t.Errorf("invalid[%d].Validate() = nil, want error", i)
		}
	}
}

func TestBudgetPolicyValidate(t *testing.T) {
	base := domain.BudgetPolicy{
		WindowKind: domain.WindowKindUTCDay, CapMicros: 100,
		DefaultReserveMicros: 10, MinCostFloorMicros: 5,
		InputTokenMicrosPer1K: 1, OutputTokenMicrosPer1K: 2,
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("base.Validate() = %v, want nil", err)
	}
	cases := []struct {
		name   string
		mutate func(*domain.BudgetPolicy)
	}{
		{"empty window kind", func(b *domain.BudgetPolicy) { b.WindowKind = "" }},
		{"unknown window kind", func(b *domain.BudgetPolicy) { b.WindowKind = "utc_week" }},
		{"zero cap", func(b *domain.BudgetPolicy) { b.CapMicros = 0 }},
		{"negative cap", func(b *domain.BudgetPolicy) { b.CapMicros = -1 }},
		{"negative reserve", func(b *domain.BudgetPolicy) { b.DefaultReserveMicros = -1 }},
		{"reserve above cap", func(b *domain.BudgetPolicy) { b.DefaultReserveMicros = 101 }},
		{"floor above cap", func(b *domain.BudgetPolicy) { b.MinCostFloorMicros = 101 }},
		{"negative token price", func(b *domain.BudgetPolicy) { b.OutputTokenMicrosPer1K = -1 }},
	}
	for _, tc := range cases {
		budget := base
		tc.mutate(&budget)
		if err := budget.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil, want error", tc.name)
		}
	}
}

func TestExecutorPolicyValidate(t *testing.T) {
	base := domain.ExecutorPolicy{
		PrincipalID: "exec-1", NodeID: "node-1",
		Accounts: []string{"acct-1"}, Providers: []string{"provider-a"},
		PartitionQuotaCap: 1,
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("base.Validate() = %v, want nil", err)
	}
	wildcard := base
	wildcard.Accounts = []string{"*"}
	if err := wildcard.Validate(); err != nil {
		t.Errorf("sole wildcard Validate() = %v, want nil", err)
	}
	none := base
	none.Accounts = nil
	none.Providers = nil
	if err := none.Validate(); err != nil {
		t.Errorf("empty accounts/providers Validate() = %v, want nil", err)
	}
	cases := []struct {
		name   string
		mutate func(*domain.ExecutorPolicy)
	}{
		{"empty principal", func(e *domain.ExecutorPolicy) { e.PrincipalID = "" }},
		{"empty node", func(e *domain.ExecutorPolicy) { e.NodeID = "" }},
		{"mixed wildcard", func(e *domain.ExecutorPolicy) { e.Accounts = []string{"*", "acct-1"} }},
		{"mixed wildcard reversed", func(e *domain.ExecutorPolicy) { e.Accounts = []string{"acct-1", "*"} }},
		{"empty account", func(e *domain.ExecutorPolicy) { e.Accounts = []string{""} }},
		{"duplicate account", func(e *domain.ExecutorPolicy) { e.Accounts = []string{"acct-1", "acct-1"} }},
		{"provider wildcard", func(e *domain.ExecutorPolicy) { e.Providers = []string{"*"} }},
		{"duplicate provider", func(e *domain.ExecutorPolicy) { e.Providers = []string{"p", "p"} }},
		{"negative quota cap", func(e *domain.ExecutorPolicy) { e.PartitionQuotaCap = -1 }},
	}
	for _, tc := range cases {
		executor := base
		tc.mutate(&executor)
		if err := executor.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil, want error", tc.name)
		}
	}
}

func TestScheduleWindowValidate(t *testing.T) {
	start := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	valid := []domain.ScheduleWindow{
		{},
		{StartUTC: start},
		{EndUTC: start},
		{StartUTC: start, EndUTC: start.Add(time.Hour)},
	}
	for i, w := range valid {
		if err := w.Validate(); err != nil {
			t.Errorf("valid[%d].Validate() = %v, want nil", i, err)
		}
	}
	invalid := []domain.ScheduleWindow{
		{StartUTC: start, EndUTC: start},
		{StartUTC: start, EndUTC: start.Add(-time.Hour)},
	}
	for i, w := range invalid {
		if err := w.Validate(); err == nil {
			t.Errorf("invalid[%d].Validate() = nil, want error", i)
		}
	}
}

func TestWatchSpecValidate(t *testing.T) {
	base := validPolicy().Watches[0]
	if err := base.Validate(); err != nil {
		t.Fatalf("base.Validate() = %v, want nil", err)
	}
	cases := []struct {
		name   string
		mutate func(*domain.WatchSpec)
	}{
		{"empty watch id", func(w *domain.WatchSpec) { w.WatchID = "" }},
		{"empty provider", func(w *domain.WatchSpec) { w.Provider = "" }},
		{"empty account", func(w *domain.WatchSpec) { w.AccountID = "" }},
		{"empty target", func(w *domain.WatchSpec) { w.TargetKey = "" }},
		{"invalid mode", func(w *domain.WatchSpec) { w.Mode = "auto" }},
		{"zero floor", func(w *domain.WatchSpec) { w.FloorAt = time.Time{} }},
		{"zero poll interval", func(w *domain.WatchSpec) { w.PollIntervalSeconds = 0 }},
		{"poll below min interval", func(w *domain.WatchSpec) { w.PollIntervalSeconds = 5 }},
		{"negative min interval", func(w *domain.WatchSpec) { w.MinIntervalSeconds = -1 }},
		{"preheat without interval", func(w *domain.WatchSpec) { w.PreheatIntervalSecs = 0 }},
		{"preheat interval below min", func(w *domain.WatchSpec) { w.PreheatIntervalSecs = 5 }},
		{"negative preheat", func(w *domain.WatchSpec) { w.PreheatSeconds = -1 }},
		{"inverted window", func(w *domain.WatchSpec) { w.Window.EndUTC = w.Window.StartUTC }},
		{"domain with scheme", func(w *domain.WatchSpec) { w.AllowedDomains = []string{"https://example.invalid"} }},
		{"domain with path", func(w *domain.WatchSpec) { w.AllowedDomains = []string{"example.invalid/path"} }},
		{"duplicate domain", func(w *domain.WatchSpec) { w.AllowedDomains = []string{"a.invalid", "a.invalid"} }},
		{"literal secret", func(w *domain.WatchSpec) { w.SecretRef = "hunter2" }},
		{"negative global quota", func(w *domain.WatchSpec) { w.GlobalQuotaCap = -1 }},
		{"empty quota window kind", func(w *domain.WatchSpec) { w.QuotaWindowKind = "" }},
		{"unknown quota window kind", func(w *domain.WatchSpec) { w.QuotaWindowKind = "utc_week" }},
	}
	for _, tc := range cases {
		watch := base
		if base.Window != nil {
			window := *base.Window
			watch.Window = &window
		}
		tc.mutate(&watch)
		if err := watch.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil, want error", tc.name)
		}
	}
	// A nil window is valid (unbounded) and so is a zero window.
	for _, window := range []*domain.ScheduleWindow{nil, {}} {
		watch := base
		watch.Window = window
		if err := watch.Validate(); err != nil {
			t.Errorf("window %v: Validate() = %v, want nil", window, err)
		}
	}
	// The error must not echo a rejected SecretRef value: it may be
	// a literal secret pasted into the wrong field.
	watch := base
	watch.SecretRef = "literal-secret-value"
	err := watch.Validate()
	if err == nil || strings.Contains(err.Error(), "literal-secret-value") {
		t.Errorf("invalid SecretRef error = %v, want error not echoing the value", err)
	}
}

func TestPolicySpecValidate(t *testing.T) {
	if err := validPolicy().Validate(); err != nil {
		t.Fatalf("validPolicy().Validate() = %v, want nil", err)
	}
	var nilPolicy *domain.PolicySpec
	if err := nilPolicy.Validate(); err == nil {
		t.Error("nil PolicySpec.Validate() = nil, want error")
	}
	// An empty but well-formed body (no terms/budgets/executors/
	// watches) is valid: the R5-1 terms/budget requirement is per
	// watch, and there are no watches to require entries for.
	empty := &domain.PolicySpec{DefaultMode: domain.PolicyModeNotify}
	if err := empty.Validate(); err != nil {
		t.Errorf("empty policy Validate() = %v, want nil", err)
	}

	cases := []struct {
		name   string
		mutate func(*domain.PolicySpec)
	}{
		{"invalid default mode", func(p *domain.PolicySpec) { p.DefaultMode = "" }},
		{"negative partition TTL", func(p *domain.PolicySpec) { p.PartitionTTLSeconds = -1 }},
		{"negative verify grace", func(p *domain.PolicySpec) { p.VerifyGraceSeconds = -1 }},
		{"negative max pause", func(p *domain.PolicySpec) { p.MaxTotalPauseSeconds = -1 }},
		{"empty terms key", func(p *domain.PolicySpec) {
			p.Terms[""] = p.Terms["provider-a"]
		}},
		{"invalid terms record", func(p *domain.PolicySpec) {
			rec := p.Terms["provider-a"]
			rec.Posture = "bogus"
			p.Terms["provider-a"] = rec
		}},
		{"invalid budget window kind", func(p *domain.PolicySpec) {
			budget := p.Budgets["default"]
			budget.WindowKind = "utc_week"
			p.Budgets["default"] = budget
		}},
		{"executor key mismatch", func(p *domain.PolicySpec) {
			executor := p.Executors["node-1"]
			executor.NodeID = "node-other"
			p.Executors["node-1"] = executor
		}},
		{"mixed wildcard accounts", func(p *domain.PolicySpec) {
			executor := p.Executors["node-1"]
			executor.Accounts = []string{"*", "acct-1"}
			p.Executors["node-1"] = executor
		}},
		{"duplicate principal id", func(p *domain.PolicySpec) {
			executor := p.Executors["node-2"]
			executor.PrincipalID = "exec-1"
			p.Executors["node-2"] = executor
		}},
		{"duplicate watch id", func(p *domain.PolicySpec) {
			p.Watches[1].WatchID = p.Watches[0].WatchID
		}},
		{"duplicate watch target", func(p *domain.PolicySpec) {
			p.Watches[1].Provider = p.Watches[0].Provider
			p.Watches[1].AccountID = p.Watches[0].AccountID
			p.Watches[1].TargetKey = p.Watches[0].TargetKey
		}},
		{"partition quota sum over global cap", func(p *domain.PolicySpec) {
			p.Watches[0].GlobalQuotaCap = 4 // eligible sum is 2 + 3
		}},
		{"missing terms for watch provider", func(p *domain.PolicySpec) {
			delete(p.Terms, "provider-b")
		}},
		{"missing terms and budgets entirely", func(p *domain.PolicySpec) {
			p.Terms = nil
			p.Budgets = nil
		}},
		{"missing budget for watch provider and no default", func(p *domain.PolicySpec) {
			delete(p.Budgets, "default")
			p.Budgets["provider-other"] = domain.BudgetPolicy{
				WindowKind: domain.WindowKindUTCDay, CapMicros: 100,
			}
		}},
		{"partition quota overflow", func(p *domain.PolicySpec) {
			executor := p.Executors["node-1"]
			executor.PartitionQuotaCap = 1 << 62
			p.Executors["node-1"] = executor
			executor = p.Executors["node-2"]
			executor.PartitionQuotaCap = 1 << 62
			p.Executors["node-2"] = executor
			p.Watches[0].GlobalQuotaCap = 1<<63 - 1
		}},
	}
	for _, tc := range cases {
		policy := validPolicy()
		tc.mutate(policy)
		if err := policy.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil, want error", tc.name)
		}
	}

	// An executor ineligible for a watch (wrong account and
	// provider) does not count toward that watch's quota sum, no
	// matter how large its partition cap.
	policy := validPolicy()
	policy.Executors["node-3"] = domain.ExecutorPolicy{
		PrincipalID: "exec-3", NodeID: "node-3",
		Accounts: []string{"acct-other"}, Providers: []string{"provider-other"},
		PartitionQuotaCap: 1_000_000,
	}
	if err := policy.Validate(); err != nil {
		t.Errorf("ineligible executor quota Validate() = %v, want nil", err)
	}

	// GlobalQuotaCap zero is unlimited (R5-1): the partition-quota
	// sum check is skipped no matter how large the eligible caps.
	policy = validPolicy()
	policy.Watches[0].GlobalQuotaCap = 0
	policy.Watches[1].GlobalQuotaCap = 0
	for nodeID, executor := range policy.Executors {
		executor.PartitionQuotaCap = 1 << 62
		policy.Executors[nodeID] = executor
	}
	if err := policy.Validate(); err != nil {
		t.Errorf("zero global cap (unlimited) Validate() = %v, want nil", err)
	}

	// A provider-specific budget satisfies that provider's watches
	// without a "default" entry; the fixture's default budget
	// satisfying both providers is covered by validPolicy itself.
	policy = validPolicy()
	budget := policy.Budgets["default"]
	delete(policy.Budgets, "default")
	policy.Budgets["provider-a"] = budget
	policy.Budgets["provider-b"] = budget
	if err := policy.Validate(); err != nil {
		t.Errorf("provider-specific budgets Validate() = %v, want nil", err)
	}
}

func TestPolicySpecCanonicalHash(t *testing.T) {
	base := validPolicy()
	baseHash, err := base.CanonicalHash()
	if err != nil {
		t.Fatalf("CanonicalHash() = %v, want nil error", err)
	}
	if len(baseHash) != 64 {
		t.Errorf("CanonicalHash() length = %d, want 64 hex chars", len(baseHash))
	}
	again, err := validPolicy().CanonicalHash()
	if err != nil || again != baseHash {
		t.Errorf("CanonicalHash() not deterministic: %q vs %q (err %v)", again, baseHash, err)
	}

	// Semantically identical bodies hash identically.
	same := []struct {
		name   string
		mutate func(*domain.PolicySpec)
	}{
		{"revision note differs", func(p *domain.PolicySpec) { p.RevisionNote = "something else" }},
		{"revision note empty", func(p *domain.PolicySpec) { p.RevisionNote = "" }},
		{"watch order permuted", func(p *domain.PolicySpec) {
			p.Watches[0], p.Watches[1] = p.Watches[1], p.Watches[0]
		}},
		{"string lists permuted", func(p *domain.PolicySpec) {
			executor := p.Executors["node-2"]
			executor.Providers = []string{"provider-b", "provider-a"}
			p.Executors["node-2"] = executor
			p.Watches[0].AllowedDomains = []string{"api.example.invalid", "example.invalid"}
		}},
		{"nil window vs zero window", func(p *domain.PolicySpec) {
			p.Watches[1].Window = &domain.ScheduleWindow{}
		}},
		{"sub-millisecond time parts", func(p *domain.PolicySpec) {
			p.Watches[0].FloorAt = p.Watches[0].FloorAt.Add(500 * time.Microsecond)
			p.Watches[0].Window.StartUTC = p.Watches[0].Window.StartUTC.Add(999 * time.Microsecond)
			rec := p.Terms["provider-a"]
			rec.ReviewedAt = rec.ReviewedAt.Add(123 * time.Microsecond)
			p.Terms["provider-a"] = rec
		}},
		{"floor in another zone", func(p *domain.PolicySpec) {
			zone := time.FixedZone("UTC+9", 9*60*60)
			p.Watches[0].FloorAt = p.Watches[0].FloorAt.In(zone)
			p.Watches[0].Window.StartUTC = p.Watches[0].Window.StartUTC.In(zone)
			p.Watches[0].Window.EndUTC = p.Watches[0].Window.EndUTC.In(zone)
		}},
	}
	for _, tc := range same {
		policy := validPolicy()
		tc.mutate(policy)
		hash, err := policy.CanonicalHash()
		if err != nil {
			t.Errorf("%s: CanonicalHash() error = %v, want nil", tc.name, err)
		} else if hash != baseHash {
			t.Errorf("%s: CanonicalHash() = %q, want %q", tc.name, hash, baseHash)
		}
	}

	// Nil and empty collections canonicalize identically.
	emptyCollections := &domain.PolicySpec{
		DefaultMode: domain.PolicyModeAsk,
		Terms:       map[string]domain.TermsRecord{},
		Budgets:     map[string]domain.BudgetPolicy{},
		Executors:   map[string]domain.ExecutorPolicy{},
		Watches:     []domain.WatchSpec{},
	}
	nilCollections := &domain.PolicySpec{DefaultMode: domain.PolicyModeAsk}
	emptyHash, err := emptyCollections.CanonicalHash()
	if err != nil {
		t.Fatalf("empty collections CanonicalHash() error = %v", err)
	}
	nilHash, err := nilCollections.CanonicalHash()
	if err != nil {
		t.Fatalf("nil collections CanonicalHash() error = %v", err)
	}
	if emptyHash != nilHash {
		t.Errorf("nil vs empty collections hash differ: %q vs %q", nilHash, emptyHash)
	}

	// Any substantive field change changes the hash.
	different := []struct {
		name   string
		mutate func(*domain.PolicySpec)
	}{
		{"default mode", func(p *domain.PolicySpec) { p.DefaultMode = domain.PolicyModeAuto }},
		{"global change risk", func(p *domain.PolicySpec) { p.GlobalAllowChangeRisk = true }},
		{"partition TTL", func(p *domain.PolicySpec) { p.PartitionTTLSeconds++ }},
		{"terms posture", func(p *domain.PolicySpec) {
			rec := p.Terms["provider-a"]
			rec.Posture = domain.TermsStale
			p.Terms["provider-a"] = rec
		}},
		{"budget cap", func(p *domain.PolicySpec) {
			budget := p.Budgets["default"]
			budget.CapMicros++
			p.Budgets["default"] = budget
		}},
		{"executor takeover", func(p *domain.PolicySpec) {
			executor := p.Executors["node-1"]
			executor.EnableTakeover = false
			p.Executors["node-1"] = executor
		}},
		{"watch floor", func(p *domain.PolicySpec) {
			p.Watches[0].FloorAt = p.Watches[0].FloorAt.Add(time.Second)
		}},
		{"watch mode", func(p *domain.PolicySpec) { p.Watches[0].Mode = domain.PolicyModeAsk }},
		{"watch secret ref", func(p *domain.PolicySpec) { p.Watches[0].SecretRef = "ref:other-login" }},
		{"watch removed", func(p *domain.PolicySpec) { p.Watches = p.Watches[:1] }},
		{"window set where nil", func(p *domain.PolicySpec) {
			p.Watches[1].Window = &domain.ScheduleWindow{StartUTC: p.Watches[1].FloorAt}
		}},
		{"floor one millisecond later", func(p *domain.PolicySpec) {
			p.Watches[0].FloorAt = p.Watches[0].FloorAt.Add(time.Millisecond)
		}},
	}
	for _, tc := range different {
		policy := validPolicy()
		tc.mutate(policy)
		hash, err := policy.CanonicalHash()
		if err != nil {
			t.Errorf("%s: CanonicalHash() error = %v, want nil", tc.name, err)
		} else if hash == baseHash {
			t.Errorf("%s: CanonicalHash() unchanged, want different hash", tc.name)
		}
	}

	// CanonicalHash does not mutate the receiver's slice order.
	policy := validPolicy()
	policy.Watches[0], policy.Watches[1] = policy.Watches[1], policy.Watches[0]
	if _, err := policy.CanonicalHash(); err != nil {
		t.Fatalf("CanonicalHash() error = %v", err)
	}
	if policy.Watches[0].WatchID != "watch-2" {
		t.Errorf("CanonicalHash mutated watch order: first is %q, want watch-2", policy.Watches[0].WatchID)
	}

	// An invalid body has no hash.
	invalid := validPolicy()
	invalid.Watches[0].Mode = "bogus"
	if hash, err := invalid.CanonicalHash(); err == nil || hash != "" {
		t.Errorf("invalid policy CanonicalHash() = (%q, %v), want (\"\", error)", hash, err)
	}
	var nilPolicy *domain.PolicySpec
	if hash, err := nilPolicy.CanonicalHash(); err == nil || hash != "" {
		t.Errorf("nil policy CanonicalHash() = (%q, %v), want (\"\", error)", hash, err)
	}
}

// TestPolicySpecJSONRoundTripHash checks that a body surviving a
// JSON marshal/unmarshal cycle (the RPC/store path) keeps its
// canonical hash, so ack/approval binding survives transport.
func TestPolicySpecJSONRoundTripHash(t *testing.T) {
	policy := validPolicy()
	want, err := policy.CanonicalHash()
	if err != nil {
		t.Fatalf("CanonicalHash() error = %v", err)
	}
	data, err := json.Marshal(policy)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	var decoded domain.PolicySpec
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("decoded.Validate() = %v, want nil", err)
	}
	got, err := decoded.CanonicalHash()
	if err != nil {
		t.Fatalf("decoded.CanonicalHash() error = %v", err)
	}
	if got != want {
		t.Errorf("hash after JSON round trip = %q, want %q", got, want)
	}
}

func TestApplyRetentionDefaults(t *testing.T) {
	var cfg domain.RetentionConfig
	domain.ApplyRetentionDefaults(&cfg)
	if cfg != domain.DefaultRetentionConfig() {
		t.Errorf("ApplyRetentionDefaults(zero) = %+v, want %+v", cfg, domain.DefaultRetentionConfig())
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("defaulted retention Validate() = %v, want nil", err)
	}
	// Idempotent, and explicit values are preserved — including
	// invalid ones, which Validate must still reject.
	domain.ApplyRetentionDefaults(&cfg)
	if cfg != domain.DefaultRetentionConfig() {
		t.Errorf("ApplyRetentionDefaults not idempotent: %+v", cfg)
	}
	partial := domain.RetentionConfig{ObservationsDays: 3, AuditMinFloorDays: 10}
	domain.ApplyRetentionDefaults(&partial)
	if partial.ObservationsDays != 3 || partial.AuditMinFloorDays != 10 {
		t.Errorf("explicit values overwritten: %+v", partial)
	}
	if partial.RunsDays != 30 || partial.IdempotencyHours != 24 {
		t.Errorf("zero fields not filled: %+v", partial)
	}
	if err := partial.Validate(); err == nil {
		t.Error("audit floor 10 after defaults Validate() = nil, want error")
	}
	domain.ApplyRetentionDefaults(nil) // must not panic
}

func TestApplyPolicyDefaults(t *testing.T) {
	floor := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	minimal := func() *domain.PolicySpec {
		return &domain.PolicySpec{
			DefaultMode: domain.PolicyModeAsk,
			Terms: map[string]domain.TermsRecord{
				"provider-a": {Posture: domain.TermsMissing},
			},
			Budgets: map[string]domain.BudgetPolicy{
				"default": {WindowKind: domain.WindowKindUTCDay, CapMicros: 100},
			},
			Watches: []domain.WatchSpec{{
				WatchID: "watch-1", Provider: "provider-a",
				AccountID: "acct-1", TargetKey: "event-1",
				Mode: domain.PolicyModeAsk, FloorAt: floor,
			}},
		}
	}
	policy := minimal()
	if err := policy.Validate(); err == nil {
		t.Fatal("minimal policy without defaults Validate() = nil, want error (defaults are not implicit)")
	}
	domain.ApplyPolicyDefaults(policy)
	if policy.PartitionTTLSeconds != 180 || policy.VerifyGraceSeconds != 15 ||
		policy.MaxTotalPauseSeconds != 600 {
		t.Errorf("policy TTL defaults = %d/%d/%d, want 180/15/600",
			policy.PartitionTTLSeconds, policy.VerifyGraceSeconds, policy.MaxTotalPauseSeconds)
	}
	if got := policy.Terms["provider-a"].MaxAgeDays; got != 30 {
		t.Errorf("terms max_age_days default = %d, want 30", got)
	}
	watch := policy.Watches[0]
	if watch.PollIntervalSeconds != 10 || watch.MinIntervalSeconds != 5 ||
		watch.QuotaWindowKind != domain.WindowKindUTCDay {
		t.Errorf("watch defaults = poll %d min %d quota kind %q, want 10/5/%q",
			watch.PollIntervalSeconds, watch.MinIntervalSeconds,
			watch.QuotaWindowKind, domain.WindowKindUTCDay)
	}
	if err := policy.Validate(); err != nil {
		t.Errorf("defaulted minimal policy Validate() = %v, want nil", err)
	}
	// The defaulted body hashes identically to the same body with
	// every default written out explicitly.
	explicit := minimal()
	explicit.PartitionTTLSeconds = 180
	explicit.VerifyGraceSeconds = 15
	explicit.MaxTotalPauseSeconds = 600
	terms := explicit.Terms["provider-a"]
	terms.MaxAgeDays = 30
	explicit.Terms["provider-a"] = terms
	explicit.Watches[0].PollIntervalSeconds = 10
	explicit.Watches[0].MinIntervalSeconds = 5
	explicit.Watches[0].QuotaWindowKind = domain.WindowKindUTCDay
	defaultedHash, err := policy.CanonicalHash()
	if err != nil {
		t.Fatalf("defaulted CanonicalHash() error = %v", err)
	}
	explicitHash, err := explicit.CanonicalHash()
	if err != nil {
		t.Fatalf("explicit CanonicalHash() error = %v", err)
	}
	if defaultedHash != explicitHash {
		t.Errorf("defaulted hash %q != explicit hash %q", defaultedHash, explicitHash)
	}
	// Idempotent.
	once, err := json.Marshal(policy)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	domain.ApplyPolicyDefaults(policy)
	twice, err := json.Marshal(policy)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if string(once) != string(twice) {
		t.Error("ApplyPolicyDefaults not idempotent")
	}
	// Explicit values are preserved, including invalid negatives
	// that Validate must still reject.
	policy = validPolicy()
	domain.ApplyPolicyDefaults(policy)
	if policy.PartitionTTLSeconds != 120 || policy.Watches[0].PollIntervalSeconds != 30 ||
		policy.Watches[0].QuotaWindowKind != domain.WindowKindUTCHour {
		t.Errorf("explicit values overwritten: TTL %d poll %d quota kind %q",
			policy.PartitionTTLSeconds, policy.Watches[0].PollIntervalSeconds,
			policy.Watches[0].QuotaWindowKind)
	}
	policy = minimal()
	policy.PartitionTTLSeconds = -1
	policy.Watches[0].PollIntervalSeconds = -5
	domain.ApplyPolicyDefaults(policy)
	if policy.PartitionTTLSeconds != -1 || policy.Watches[0].PollIntervalSeconds != -5 {
		t.Error("negative explicit values overwritten by defaults")
	}
	if err := policy.Validate(); err == nil {
		t.Error("negative values after defaults Validate() = nil, want error")
	}
	// An explicit poll interval below the defaulted min-interval
	// is rejected, not silently raised (kept strictness).
	policy = minimal()
	policy.Watches[0].PollIntervalSeconds = 3
	domain.ApplyPolicyDefaults(policy)
	if err := policy.Validate(); err == nil {
		t.Error("poll 3 with defaulted min 5 Validate() = nil, want error")
	}
	domain.ApplyPolicyDefaults(nil) // must not panic
}

// TestPolicyValidateRejectsMalformedFields is the Rev 6 R5-1
// required test: every rule on the PolicySpec.Validate checklist
// rejects, starting from an otherwise-valid body.
func TestPolicyValidateRejectsMalformedFields(t *testing.T) {
	var nilPolicy *domain.PolicySpec
	if err := nilPolicy.Validate(); err == nil {
		t.Error("nil policy Validate() = nil, want error")
	}
	cases := []struct {
		name   string
		mutate func(*domain.PolicySpec)
	}{
		{"invalid default mode", func(p *domain.PolicySpec) { p.DefaultMode = "bogus" }},
		{"negative partition TTL", func(p *domain.PolicySpec) { p.PartitionTTLSeconds = -1 }},
		{"negative verify grace", func(p *domain.PolicySpec) { p.VerifyGraceSeconds = -1 }},
		{"negative max pause", func(p *domain.PolicySpec) { p.MaxTotalPauseSeconds = -1 }},
		{"duplicate watch id", func(p *domain.PolicySpec) { p.Watches[1].WatchID = p.Watches[0].WatchID }},
		{"duplicate watch target", func(p *domain.PolicySpec) {
			p.Watches[1].Provider = p.Watches[0].Provider
			p.Watches[1].AccountID = p.Watches[0].AccountID
			p.Watches[1].TargetKey = p.Watches[0].TargetKey
		}},
		{"empty watch id", func(p *domain.PolicySpec) { p.Watches[0].WatchID = "" }},
		{"empty watch provider", func(p *domain.PolicySpec) { p.Watches[0].Provider = "" }},
		{"empty watch account", func(p *domain.PolicySpec) { p.Watches[0].AccountID = "" }},
		{"empty watch target", func(p *domain.PolicySpec) { p.Watches[0].TargetKey = "" }},
		{"zero floor", func(p *domain.PolicySpec) { p.Watches[0].FloorAt = time.Time{} }},
		{"invalid watch mode", func(p *domain.PolicySpec) { p.Watches[0].Mode = "bogus" }},
		{"invalid quota window kind", func(p *domain.PolicySpec) { p.Watches[0].QuotaWindowKind = "utc_week" }},
		{"invalid secret ref", func(p *domain.PolicySpec) { p.Watches[0].SecretRef = "literal-secret" }},
		{"negative poll interval", func(p *domain.PolicySpec) { p.Watches[0].PollIntervalSeconds = -1 }},
		{"negative min interval", func(p *domain.PolicySpec) { p.Watches[0].MinIntervalSeconds = -1 }},
		{"negative preheat", func(p *domain.PolicySpec) { p.Watches[0].PreheatSeconds = -1 }},
		{"negative preheat interval", func(p *domain.PolicySpec) { p.Watches[0].PreheatIntervalSecs = -1 }},
		{"negative global quota cap", func(p *domain.PolicySpec) { p.Watches[0].GlobalQuotaCap = -1 }},
		{"inverted window", func(p *domain.PolicySpec) {
			p.Watches[0].Window.EndUTC = p.Watches[0].Window.StartUTC
		}},
		{"missing terms for watch provider", func(p *domain.PolicySpec) { delete(p.Terms, "provider-a") }},
		{"invalid terms posture", func(p *domain.PolicySpec) {
			rec := p.Terms["provider-a"]
			rec.Posture = "bogus"
			p.Terms["provider-a"] = rec
		}},
		{"terms max age zero", func(p *domain.PolicySpec) {
			rec := p.Terms["provider-a"]
			rec.MaxAgeDays = 0
			p.Terms["provider-a"] = rec
		}},
		{"missing budget and default", func(p *domain.PolicySpec) { delete(p.Budgets, "default") }},
		{"invalid budget window kind", func(p *domain.PolicySpec) {
			budget := p.Budgets["default"]
			budget.WindowKind = "utc_week"
			p.Budgets["default"] = budget
		}},
		{"negative budget cap", func(p *domain.PolicySpec) {
			budget := p.Budgets["default"]
			budget.CapMicros = -1
			p.Budgets["default"] = budget
		}},
		{"negative budget token price", func(p *domain.PolicySpec) {
			budget := p.Budgets["default"]
			budget.InputTokenMicrosPer1K = -1
			p.Budgets["default"] = budget
		}},
		{"duplicate principal id", func(p *domain.PolicySpec) {
			executor := p.Executors["node-2"]
			executor.PrincipalID = "exec-1"
			p.Executors["node-2"] = executor
		}},
		{"executor key mismatch", func(p *domain.PolicySpec) {
			executor := p.Executors["node-1"]
			executor.NodeID = "node-other"
			p.Executors["node-1"] = executor
		}},
		{"empty executor node id", func(p *domain.PolicySpec) {
			executor := p.Executors["node-1"]
			executor.NodeID = ""
			p.Executors["node-1"] = executor
		}},
		{"empty executor principal id", func(p *domain.PolicySpec) {
			executor := p.Executors["node-1"]
			executor.PrincipalID = ""
			p.Executors["node-1"] = executor
		}},
		{"mixed wildcard accounts", func(p *domain.PolicySpec) {
			executor := p.Executors["node-1"]
			executor.Accounts = []string{"*", "acct-1"}
			p.Executors["node-1"] = executor
		}},
		{"mixed wildcard providers", func(p *domain.PolicySpec) {
			executor := p.Executors["node-1"]
			executor.Providers = []string{"*", "provider-a"}
			p.Executors["node-1"] = executor
		}},
		{"negative partition quota cap", func(p *domain.PolicySpec) {
			executor := p.Executors["node-1"]
			executor.PartitionQuotaCap = -1
			p.Executors["node-1"] = executor
		}},
		{"partition quota sum over positive global cap", func(p *domain.PolicySpec) {
			p.Watches[0].GlobalQuotaCap = 4 // eligible sum is 2 + 3
		}},
	}
	for _, tc := range cases {
		policy := validPolicy()
		tc.mutate(policy)
		if err := policy.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil, want error", tc.name)
		}
	}
}

// TestPolicyCanonicalHashStableAcrossOrderAndTOML is the Rev 6
// R5-1 required test. Domain is TOML-free (zero external deps), so
// the TOML decode leg lives with the T0.3 config loader test,
// which decodes into these same structs (tags pinned by
// TestPolicyTypeTags); this test covers everything domain owns:
// reordered watches/slices, different timezones, monotonic
// readings, sub-millisecond parts, RevisionNote, and the JSON
// round-trip producing the identical hash.
func TestPolicyCanonicalHashStableAcrossOrderAndTOML(t *testing.T) {
	now := time.Now() // carries a monotonic reading and local zone
	base := validPolicy()
	base.Watches[0].FloorAt = now
	want, err := base.CanonicalHash()
	if err != nil {
		t.Fatalf("CanonicalHash() error = %v", err)
	}

	variant := validPolicy()
	variant.RevisionNote = "reordered"
	variant.Watches[0], variant.Watches[1] = variant.Watches[1], variant.Watches[0]
	// variant.Watches[1] is now watch-1.
	zone := time.FixedZone("UTC+9", 9*60*60)
	variant.Watches[1].FloorAt = now.UTC().Truncate(time.Millisecond).
		Add(500 * time.Microsecond).In(zone)
	variant.Watches[1].Window.StartUTC = variant.Watches[1].Window.StartUTC.In(zone)
	variant.Watches[1].Window.EndUTC = variant.Watches[1].Window.EndUTC.In(zone)
	variant.Watches[1].AllowedDomains = []string{"api.example.invalid", "example.invalid"}
	executor := variant.Executors["node-2"]
	executor.Providers = []string{"provider-b", "provider-a"}
	variant.Executors["node-2"] = executor

	got, err := variant.CanonicalHash()
	if err != nil {
		t.Fatalf("variant CanonicalHash() error = %v", err)
	}
	if got != want {
		t.Errorf("reordered/zoned/sub-ms hash = %q, want %q", got, want)
	}

	data, err := json.Marshal(variant)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	// The nil window of watch-2 is omitted, not "window":{} (R5-1).
	if strings.Count(string(data), `"window"`) != 1 {
		t.Errorf("marshaled policy has %d window keys, want exactly 1 (nil window omitted): %s",
			strings.Count(string(data), `"window"`), data)
	}
	var decoded domain.PolicySpec
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	roundTripped, err := decoded.CanonicalHash()
	if err != nil {
		t.Fatalf("decoded CanonicalHash() error = %v", err)
	}
	if roundTripped != want {
		t.Errorf("hash after JSON round trip = %q, want %q", roundTripped, want)
	}
}
