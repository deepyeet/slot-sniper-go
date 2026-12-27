package domain

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// This file holds the pure policy and retention value types of
// PLAN.md Rev 6 task T0.1c (R5-1). They live in domain (stdlib
// only, no TOML/config imports) so state, policy, and store can
// consume them without importing config; the config loader (T0.3)
// decodes TOML into these structs via the toml tags and must not
// redefine them.
//
// Defaults ownership (R5-1): ApplyPolicyDefaults and
// ApplyRetentionDefaults in this file are the single defaults
// owner. Both config.LoadPolicy (T0.3) and the store
// (BootstrapPolicyIfEmpty/ApplyPolicy) call them before Validate;
// Validate itself never mutates its receiver and never applies
// defaults, so a caller that forgets the defaults step fails
// closed on the zero fields instead of silently activating them.
//
// Validation strictness beyond the Rev 6 checklist, kept by
// explicit decision (design notes): poll interval must be
// positive and >= min-interval, and a set preheat requires a
// positive preheat interval >= min-interval (so an explicit poll
// interval below the defaulted min-interval of 5s is rejected, not
// silently raised); budget cap must be positive with reserve/floor
// <= cap; a clear Terms posture requires ReviewedAt; AllowedDomains
// must be duplicate-free bare hostnames; duplicate entries are
// rejected in accounts/providers/domains; and "*" is rejected
// anywhere in Providers, including as the sole entry — the plan
// defines wildcard semantics only for Accounts, so a sole "*"
// provider list is a misconfiguration, not "all providers". All of
// these fail closed; relaxing any of them is a plan change first.
//
// CanonicalHash's domain separator must be bumped if the canonical
// encoding changes (done for the R5-1 millisecond truncation:
// v1 -> v2; no hash had been persisted under v1).
// Quota window kinds shared by BudgetPolicy.WindowKind and
// WatchSpec.QuotaWindowKind. The window_key derivation from these
// values (UTC day / UTC hour) belongs to the store budget ledger,
// not to this package.
const (
	WindowKindUTCDay  = "utc_day"
	WindowKindUTCHour = "utc_hour"
)

func validWindowKind(kind string) bool {
	return kind == WindowKindUTCDay || kind == WindowKindUTCHour
}

// invalidPolicyf builds a validation error naming the field path
// but never echoing a field value, matching the rest of domain:
// values here include SecretRefs and account identifiers, and an
// error string must be safe to log or return over RPC.
func invalidPolicyf(format string, args ...any) error {
	return fmt.Errorf("domain: invalid policy: "+format, args...)
}

// RetentionConfig bounds how long each class of coordinator record
// is kept. It lives in domain so store.Open can take it without
// importing config. The day counts in the field comments are the
// plan's defaults; see ApplyRetentionDefaults.
type RetentionConfig struct {
	ObservationsDays  int `toml:"observations_days" json:"observations_days"`       // default 14
	OutboxPayloadDays int `toml:"outbox_payload_days" json:"outbox_payload_days"`   // default 14
	OutboxDedupeDays  int `toml:"outbox_dedupe_days" json:"outbox_dedupe_days"`     // default 30 (>= payload)
	RunsDays          int `toml:"runs_days" json:"runs_days"`                       // default 30
	ApprovalsDays     int `toml:"approvals_days" json:"approvals_days"`             // default 30
	TokensDays        int `toml:"tokens_days" json:"tokens_days"`                   // default 7
	IdempotencyHours  int `toml:"idempotency_hours" json:"idempotency_hours"`       // default 24
	AuditMinFloorDays int `toml:"audit_min_floor_days" json:"audit_min_floor_days"` // MUST be >= 30
}

// ApplyRetentionDefaults fills every zero field of r with the
// plan default {14, 14, 30, 30, 30, 7, 24, 30} (R5-1). It is the
// single retention-defaults owner: callers run it before Validate.
// Only zero fields are filled — an explicit non-zero value,
// including an invalid one such as AuditMinFloorDays=10 or a
// negative window, is preserved so Validate rejects it rather than
// the default silently masking a misconfiguration. A nil r is a
// no-op (the signature has no error return; Validate on the zero
// config is where a missing config fails closed). Idempotent.
func ApplyRetentionDefaults(r *RetentionConfig) {
	if r == nil {
		return
	}
	if r.ObservationsDays == 0 {
		r.ObservationsDays = 14
	}
	if r.OutboxPayloadDays == 0 {
		r.OutboxPayloadDays = 14
	}
	if r.OutboxDedupeDays == 0 {
		r.OutboxDedupeDays = 30
	}
	if r.RunsDays == 0 {
		r.RunsDays = 30
	}
	if r.ApprovalsDays == 0 {
		r.ApprovalsDays = 30
	}
	if r.TokensDays == 0 {
		r.TokensDays = 7
	}
	if r.IdempotencyHours == 0 {
		r.IdempotencyHours = 24
	}
	if r.AuditMinFloorDays == 0 {
		r.AuditMinFloorDays = 30
	}
}

// DefaultRetentionConfig returns a RetentionConfig with every
// default applied. Kept deliberately alongside
// ApplyRetentionDefaults (review-delta3 P1) for callers that want
// a fresh defaulted value rather than filling one in place; it is
// defined through ApplyRetentionDefaults so the values have one
// owner. Validate never applies these implicitly: a zero
// RetentionConfig is invalid, so a loader that forgets to default
// fails closed instead of retaining nothing.
func DefaultRetentionConfig() RetentionConfig {
	var cfg RetentionConfig
	ApplyRetentionDefaults(&cfg)
	return cfg
}

// Validate reports whether every retention window is positive,
// the outbox dedupe window covers the payload window (a dedupe
// record must outlive the payload it dedupes), and the audit floor
// is at least 30 days.
func (c RetentionConfig) Validate() error {
	fields := []struct {
		name  string
		value int
	}{
		{"observations_days", c.ObservationsDays},
		{"outbox_payload_days", c.OutboxPayloadDays},
		{"outbox_dedupe_days", c.OutboxDedupeDays},
		{"runs_days", c.RunsDays},
		{"approvals_days", c.ApprovalsDays},
		{"tokens_days", c.TokensDays},
		{"idempotency_hours", c.IdempotencyHours},
		{"audit_min_floor_days", c.AuditMinFloorDays},
	}
	for _, f := range fields {
		if f.value <= 0 {
			return invalidPolicyf("retention.%s must be positive", f.name)
		}
	}
	if c.OutboxDedupeDays < c.OutboxPayloadDays {
		return invalidPolicyf("retention.outbox_dedupe_days must be >= outbox_payload_days")
	}
	if c.AuditMinFloorDays < 30 {
		return invalidPolicyf("retention.audit_min_floor_days must be >= 30")
	}
	return nil
}

// TermsRecord is the owner's terms-of-service review state for one
// provider, keyed by provider name in PolicySpec.Terms.
type TermsRecord struct {
	Posture    TermsPosture `toml:"posture" json:"posture"`
	ReviewedAt time.Time    `toml:"reviewed_at" json:"reviewed_at"`
	MaxAgeDays int          `toml:"max_age_days" json:"max_age_days"` // default 30
	SourceURL  string       `toml:"source_url" json:"source_url"`
}

// Validate reports whether the posture is a known TermsPosture and
// MaxAgeDays is positive. Assumption: a clear posture requires a
// non-zero ReviewedAt (clearance without a review instant is
// incoherent and would never go stale); other postures may carry a
// zero ReviewedAt, since "missing" means no review happened.
// SourceURL is provenance only and may be empty. Freshness against
// a clock is the policy layer's job, not Validate's.
func (r TermsRecord) Validate() error {
	if err := r.Posture.Validate(); err != nil {
		return invalidPolicyf("terms.posture is not a valid TermsPosture")
	}
	if r.MaxAgeDays <= 0 {
		return invalidPolicyf("terms.max_age_days must be positive")
	}
	if r.Posture == TermsClear && r.ReviewedAt.IsZero() {
		return invalidPolicyf("terms.reviewed_at must be set when posture is clear")
	}
	return nil
}

// BudgetPolicy caps agent spend for one provider (or the "default"
// fallback) per quota window. All amounts are micro-units of the
// billing currency; token prices are micros per 1000 tokens.
type BudgetPolicy struct {
	WindowKind             string `toml:"window_kind" json:"window_kind"` // "utc_day" | "utc_hour"
	CapMicros              int64  `toml:"cap_micros" json:"cap_micros"`
	DefaultReserveMicros   int64  `toml:"default_reserve_micros" json:"default_reserve_micros"`
	MinCostFloorMicros     int64  `toml:"min_cost_floor_micros" json:"min_cost_floor_micros"`
	InputTokenMicrosPer1K  int64  `toml:"input_token_micros_per_1k" json:"input_token_micros_per_1k"`
	OutputTokenMicrosPer1K int64  `toml:"output_token_micros_per_1k" json:"output_token_micros_per_1k"`
}

// Validate reports whether WindowKind is a known quota window and
// every amount is non-negative with a positive cap. Assumption: a
// zero cap is a misconfiguration, not a "spend nothing" policy —
// omitting the budget entry is how a provider gets no budget — and
// a default reserve or cost floor above the cap can never be
// satisfied, so both are rejected rather than silently blocking
// every reservation at runtime.
func (b BudgetPolicy) Validate() error {
	if !validWindowKind(b.WindowKind) {
		return invalidPolicyf("budgets.window_kind must be %q or %q", WindowKindUTCDay, WindowKindUTCHour)
	}
	if b.CapMicros <= 0 {
		return invalidPolicyf("budgets.cap_micros must be positive")
	}
	if b.DefaultReserveMicros < 0 || b.MinCostFloorMicros < 0 ||
		b.InputTokenMicrosPer1K < 0 || b.OutputTokenMicrosPer1K < 0 {
		return invalidPolicyf("budgets amounts must be non-negative")
	}
	if b.DefaultReserveMicros > b.CapMicros {
		return invalidPolicyf("budgets.default_reserve_micros must be <= cap_micros")
	}
	if b.MinCostFloorMicros > b.CapMicros {
		return invalidPolicyf("budgets.min_cost_floor_micros must be <= cap_micros")
	}
	return nil
}

// ExecutorPolicy authorizes one executor node. In PolicySpec it is
// keyed by the node's Tailscale StableID, and NodeID must repeat
// that key so a policy body is self-describing when detached from
// its map.
type ExecutorPolicy struct {
	PrincipalID       string   `toml:"principal_id" json:"principal_id"`               // audit label
	NodeID            string   `toml:"node_id" json:"node_id"`                         // Tailscale StableID (MUST match map key in PolicySpec.Executors!)
	Accounts          []string `toml:"accounts" json:"accounts"`                       // [] == none; ["*"] == sole wildcard
	Providers         []string `toml:"providers" json:"providers"`                     // allowed provider names
	EnableTakeover    bool     `toml:"enable_takeover" json:"enable_takeover"`         // false on headless cloud VM (N11/R12)
	PartitionQuotaCap int64    `toml:"partition_quota_cap" json:"partition_quota_cap"` // per quota window cap when partitioned
}

// Validate reports whether the executor has an audit label and node
// identity, its account list is empty, a sole "*", or a duplicate-
// free list of named accounts (a mixed ["*", "x"] is rejected: the
// wildcard must never silently widen a named list), its provider
// list is duplicate-free with no empty entries, and its partition
// quota cap is non-negative. Assumption: "*" is not a provider
// wildcard — the plan defines wildcard semantics only for Accounts
// — so it is rejected in Providers instead of being left for a
// downstream layer to interpret. An empty Providers list is valid
// and authorizes nothing.
func (e ExecutorPolicy) Validate() error {
	if e.PrincipalID == "" {
		return invalidPolicyf("executors.principal_id must be non-empty")
	}
	if e.NodeID == "" {
		return invalidPolicyf("executors.node_id must be non-empty")
	}
	if err := validateStringList("executors.accounts", e.Accounts, true); err != nil {
		return err
	}
	if err := validateStringList("executors.providers", e.Providers, false); err != nil {
		return err
	}
	if e.PartitionQuotaCap < 0 {
		return invalidPolicyf("executors.partition_quota_cap must be non-negative")
	}
	return nil
}

// validateStringList checks a config string list for empty and
// duplicate entries. When soleWildcard is true, "*" is permitted
// only as the single entry; otherwise "*" is rejected outright.
func validateStringList(path string, list []string, soleWildcard bool) error {
	seen := make(map[string]bool, len(list))
	for _, entry := range list {
		if entry == "" {
			return invalidPolicyf("%s must not contain empty entries", path)
		}
		if entry == "*" && !(soleWildcard && len(list) == 1) {
			if soleWildcard {
				return invalidPolicyf("%s wildcard \"*\" must be the sole entry", path)
			}
			return invalidPolicyf("%s must not contain \"*\"", path)
		}
		if seen[entry] {
			return invalidPolicyf("%s must not contain duplicates", path)
		}
		seen[entry] = true
	}
	return nil
}

// ScheduleWindow optionally bounds when a watch is active. A zero
// bound is open-ended. WatchSpec holds it as a *ScheduleWindow
// (R5-1) so omitempty actually omits an unset window in TOML/JSON;
// a nil window and a pointer to the zero window both mean
// unbounded and canonicalize identically.
type ScheduleWindow struct {
	StartUTC time.Time `toml:"start_utc,omitempty" json:"start_utc,omitempty"`
	EndUTC   time.Time `toml:"end_utc,omitempty" json:"end_utc,omitempty"`
}

// Validate reports whether the window is coherent: when both
// bounds are set, the end must be strictly after the start. A
// single bound is an open-ended window and is valid.
func (w ScheduleWindow) Validate() error {
	if !w.StartUTC.IsZero() && !w.EndUTC.IsZero() && !w.EndUTC.After(w.StartUTC) {
		return invalidPolicyf("window.end_utc must be after window.start_utc")
	}
	return nil
}

// SlotConstraints are additive, optional per-watch booking
// constraints (gates/flows G0, docs/GATES_AND_FLOWS.md §4.4/§5.2):
// the owner watch config's dates/party/seats/time/money bounds.
// Zero values mean unconstrained, so a v2 policy.toml without a
// constraints table loads identically. DatesJST must be sorted
// unique YYYY-MM-DD; times are HH:MM JST wall clock; MaxTotalMinor
// is integer minor units of Currency (0 = no money bound stated).
// BookOnly forbids goods/change extras; AllowGoods permits them —
// both false is the provider default, BookOnly=true with
// AllowGoods=true is contradictory and rejected.
type SlotConstraints struct {
	DatesJST         []string `toml:"dates_jst,omitempty" json:"dates_jst,omitempty"`
	PartySize        int      `toml:"party_size,omitempty" json:"party_size,omitempty"`
	AllowedSeatTypes []string `toml:"allowed_seat_types,omitempty" json:"allowed_seat_types,omitempty"`
	EarliestTimeJST  string   `toml:"earliest_time_jst,omitempty" json:"earliest_time_jst,omitempty"`
	LatestTimeJST    string   `toml:"latest_time_jst,omitempty" json:"latest_time_jst,omitempty"`
	MaxTotalMinor    int64    `toml:"max_total_minor" json:"max_total_minor"`
	Currency         string   `toml:"currency,omitempty" json:"currency,omitempty"`
	BookOnly         bool     `toml:"book_only,omitempty" json:"book_only,omitempty"`
	AllowGoods       bool     `toml:"allow_goods,omitempty" json:"allow_goods,omitempty"`
}

// Validate reports whether the constraints are coherent. It never
// echoes a field value (see invalidPolicyf).
func (c *SlotConstraints) Validate() error {
	if c == nil {
		return nil
	}
	for i, d := range c.DatesJST {
		if _, err := time.Parse("2006-01-02", d); err != nil || len(d) != 10 {
			return invalidPolicyf("watches.constraints.dates_jst entries must be YYYY-MM-DD")
		}
		if i > 0 && c.DatesJST[i-1] >= d {
			return invalidPolicyf("watches.constraints.dates_jst must be sorted unique")
		}
	}
	if c.PartySize < 0 {
		return invalidPolicyf("watches.constraints.party_size must be non-negative")
	}
	if err := validateStringList("watches.constraints.allowed_seat_types", c.AllowedSeatTypes, false); err != nil {
		return err
	}
	earliest, err := parseHHMM(c.EarliestTimeJST)
	if err != nil {
		return invalidPolicyf("watches.constraints.earliest_time_jst must be HH:MM")
	}
	latest, err := parseHHMM(c.LatestTimeJST)
	if err != nil {
		return invalidPolicyf("watches.constraints.latest_time_jst must be HH:MM")
	}
	if c.EarliestTimeJST != "" && c.LatestTimeJST != "" && earliest > latest {
		return invalidPolicyf("watches.constraints.earliest_time_jst must be <= latest_time_jst")
	}
	if c.MaxTotalMinor < 0 {
		return invalidPolicyf("watches.constraints.max_total_minor must be non-negative")
	}
	if c.Currency != "" {
		if len(c.Currency) != 3 {
			return invalidPolicyf("watches.constraints.currency must be a 3-letter code")
		}
		for i := 0; i < len(c.Currency); i++ {
			if c.Currency[i] < 'A' || c.Currency[i] > 'Z' {
				return invalidPolicyf("watches.constraints.currency must be a 3-letter code")
			}
		}
	}
	if c.MaxTotalMinor > 0 && c.Currency == "" {
		return invalidPolicyf("watches.constraints.currency is required with max_total_minor")
	}
	if c.BookOnly && c.AllowGoods {
		return invalidPolicyf("watches.constraints book_only and allow_goods are contradictory")
	}
	return nil
}

// parseHHMM parses "" (unset, -1) or a strict HH:MM wall time into
// minutes since midnight.
func parseHHMM(s string) (int, error) {
	if s == "" {
		return -1, nil
	}
	if len(s) != 5 || s[2] != ':' {
		return 0, errors.New("not HH:MM")
	}
	h, m := 0, 0
	for i, c := range []byte{s[0], s[1], s[3], s[4]} {
		if c < '0' || c > '9' {
			return 0, errors.New("not HH:MM")
		}
		if i < 2 {
			h = h*10 + int(c-'0')
		} else {
			m = m*10 + int(c-'0')
		}
	}
	if h > 23 || m > 59 {
		return 0, errors.New("not HH:MM")
	}
	return h*60 + m, nil
}

// WatchSpec is one watched target: a provider account's target
// (event/zone) polled for a slot strictly after FloorAt.
type WatchSpec struct {
	WatchID             string          `toml:"watch_id" json:"watch_id"`
	Provider            string          `toml:"provider" json:"provider"`
	AccountID           string          `toml:"account_id" json:"account_id"`
	TargetKey           string          `toml:"target_key" json:"target_key"`
	Enabled             bool            `toml:"enabled" json:"enabled"`
	Mode                PolicyMode      `toml:"mode" json:"mode"`
	FloorAt             time.Time       `toml:"floor_at" json:"floor_at"`
	AllowChangeRisk     bool            `toml:"allow_change_risk" json:"allow_change_risk"`
	AlertOnly           bool            `toml:"alert_only" json:"alert_only"`
	RequiresTakeover    bool            `toml:"requires_takeover" json:"requires_takeover"` // true for interactive booking providers; false for read-only watchers (R4-5/R12)
	PollIntervalSeconds int             `toml:"poll_interval_seconds" json:"poll_interval_seconds"`
	MinIntervalSeconds  int             `toml:"min_interval_seconds" json:"min_interval_seconds"` // per-provider rate-limit floor (B16)
	PreheatSeconds      int             `toml:"preheat_seconds" json:"preheat_seconds"`
	PreheatIntervalSecs int             `toml:"preheat_interval_secs" json:"preheat_interval_secs"`
	Window              *ScheduleWindow `toml:"window,omitempty" json:"window,omitempty"` // pointer so omitempty omits unset windows cleanly in TOML/JSON (R5-1)
	AllowedDomains      []string        `toml:"allowed_domains" json:"allowed_domains"`
	SecretRef           SecretRef       `toml:"secret_ref,omitempty" json:"secret_ref,omitempty"`
	GlobalQuotaCap      int64           `toml:"global_quota_cap" json:"global_quota_cap"`
	QuotaWindowKind     string          `toml:"quota_window_kind" json:"quota_window_kind"` // "utc_day" | "utc_hour"
	// EmailSecretRef is a booking-identity reference only (G0): it
	// names whose reservation this is. It is NOT a mailbox
	// credential; the coordinator holds none (GATES_AND_FLOWS §3.1),
	// and a payment-secret ref here is rejected at load.
	EmailSecretRef SecretRef        `toml:"email_secret_ref,omitempty" json:"email_secret_ref,omitempty"`
	Constraints    *SlotConstraints `toml:"constraints,omitempty" json:"constraints,omitempty"`
}

// Validate reports whether the watch is fully identified and its
// cadence and quota fields are coherent: non-empty WatchID,
// Provider, AccountID, and TargetKey; a valid Mode; a non-zero
// FloorAt; a positive poll interval at or above the rate-limit
// floor; non-negative preheat values with a positive preheat
// interval (also at or above the floor) whenever preheat is
// enabled; a coherent Window; duplicate-free AllowedDomains with
// no scheme, path, or whitespace (assumption: entries are bare
// hostnames — the plan does not define their shape, and a value
// carrying a scheme or path would never match a host allowlist);
// a well-formed SecretRef when present; and a non-negative
// GlobalQuotaCap with a known QuotaWindowKind. GlobalQuotaCap zero
// means unlimited (R5-1, matching the runs-count enforcement and
// ClassifyDiff's 0 -> >0 tightening): the partition-quota sum
// check in PolicySpec.Validate applies only when the cap is > 0.
func (w WatchSpec) Validate() error {
	if w.WatchID == "" || w.Provider == "" || w.AccountID == "" || w.TargetKey == "" {
		return invalidPolicyf("watches watch_id, provider, account_id, and target_key must be non-empty")
	}
	if err := w.Mode.Validate(); err != nil {
		return invalidPolicyf("watches.mode is not a valid PolicyMode")
	}
	if w.FloorAt.IsZero() {
		return invalidPolicyf("watches.floor_at must be set")
	}
	if w.PollIntervalSeconds <= 0 {
		return invalidPolicyf("watches.poll_interval_seconds must be positive")
	}
	if w.MinIntervalSeconds < 0 {
		return invalidPolicyf("watches.min_interval_seconds must be non-negative")
	}
	if w.PollIntervalSeconds < w.MinIntervalSeconds {
		return invalidPolicyf("watches.poll_interval_seconds must be >= min_interval_seconds")
	}
	if w.PreheatSeconds < 0 || w.PreheatIntervalSecs < 0 {
		return invalidPolicyf("watches preheat values must be non-negative")
	}
	if w.PreheatSeconds > 0 {
		if w.PreheatIntervalSecs <= 0 {
			return invalidPolicyf("watches.preheat_interval_secs must be positive when preheat_seconds is set")
		}
		if w.PreheatIntervalSecs < w.MinIntervalSeconds {
			return invalidPolicyf("watches.preheat_interval_secs must be >= min_interval_seconds")
		}
	}
	if w.Window != nil {
		if err := w.Window.Validate(); err != nil {
			return err
		}
	}
	if err := validateStringList("watches.allowed_domains", w.AllowedDomains, false); err != nil {
		return err
	}
	for _, domain := range w.AllowedDomains {
		if strings.Contains(domain, "://") || strings.ContainsAny(domain, "/ \t") {
			return invalidPolicyf("watches.allowed_domains entries must be bare hostnames")
		}
	}
	if w.SecretRef != "" {
		if err := w.SecretRef.Validate(); err != nil {
			return invalidPolicyf("watches.secret_ref is not a valid SecretRef")
		}
	}
	if w.GlobalQuotaCap < 0 {
		return invalidPolicyf("watches.global_quota_cap must be non-negative")
	}
	if !validWindowKind(w.QuotaWindowKind) {
		return invalidPolicyf("watches.quota_window_kind must be %q or %q", WindowKindUTCDay, WindowKindUTCHour)
	}
	if w.EmailSecretRef != "" {
		if err := w.EmailSecretRef.Validate(); err != nil {
			return invalidPolicyf("watches.email_secret_ref is not a valid SecretRef")
		}
		if IsPaymentSecretRef(w.EmailSecretRef) {
			return invalidPolicyf("watches.email_secret_ref must not reference a payment secret")
		}
	}
	if err := w.Constraints.Validate(); err != nil {
		return err
	}
	return nil
}

// ApplyPolicyDefaults fills the zero-valued defaulted fields of p
// with the plan defaults (R5-1): PartitionTTLSeconds=180,
// VerifyGraceSeconds=15, MaxTotalPauseSeconds=600, every
// Terms[].MaxAgeDays=30, and every watch's PollIntervalSeconds=10,
// MinIntervalSeconds=5, QuotaWindowKind="utc_day". It is the
// single policy-defaults owner: both config.LoadPolicy and the
// store call it before Validate (and therefore before
// CanonicalHash, so the hash binds the defaulted body that will
// actually activate).
//
// Only zero/empty fields are filled. An explicit non-zero value —
// including an invalid negative TTL or poll interval — is
// preserved so Validate rejects it instead of a default masking a
// misconfiguration; conversely an explicit zero is
// indistinguishable from unset and takes the default, which is
// the contract (there is no "explicitly zero TTL" policy). A nil p
// is a no-op; Validate rejects nil. Idempotent.
func ApplyPolicyDefaults(p *PolicySpec) {
	if p == nil {
		return
	}
	if p.PartitionTTLSeconds == 0 {
		p.PartitionTTLSeconds = 180
	}
	if p.VerifyGraceSeconds == 0 {
		p.VerifyGraceSeconds = 15
	}
	if p.MaxTotalPauseSeconds == 0 {
		p.MaxTotalPauseSeconds = 600
	}
	for provider, terms := range p.Terms {
		if terms.MaxAgeDays == 0 {
			terms.MaxAgeDays = 30
			p.Terms[provider] = terms
		}
	}
	for i := range p.Watches {
		watch := &p.Watches[i]
		if watch.PollIntervalSeconds == 0 {
			watch.PollIntervalSeconds = 10
		}
		if watch.MinIntervalSeconds == 0 {
			watch.MinIntervalSeconds = 5
		}
		if watch.QuotaWindowKind == "" {
			watch.QuotaWindowKind = WindowKindUTCDay
		}
	}
}

// PolicySpec is the complete owner policy body: the unit that is
// versioned, hashed, acked by executors, and synced to store
// tables on activation. RevisionNote is informational only and is
// excluded from CanonicalHash; the version number is assigned by
// the coordinator and is not part of the body.
type PolicySpec struct {
	RevisionNote          string                    `toml:"revision_note,omitempty" json:"revision_note,omitempty"` // excluded from CanonicalHash!
	DefaultMode           PolicyMode                `toml:"default_mode" json:"default_mode"`
	GlobalAllowChangeRisk bool                      `toml:"global_allow_change_risk" json:"global_allow_change_risk"` // hard kill-switch (R3-6)
	PartitionTTLSeconds   int                       `toml:"partition_ttl_seconds" json:"partition_ttl_seconds"`
	VerifyGraceSeconds    int                       `toml:"verify_grace_seconds" json:"verify_grace_seconds"`
	MaxTotalPauseSeconds  int                       `toml:"max_total_pause_seconds" json:"max_total_pause_seconds"`
	Terms                 map[string]TermsRecord    `toml:"terms" json:"terms"`         // keyed by provider name
	Budgets               map[string]BudgetPolicy   `toml:"budgets" json:"budgets"`     // keyed by provider name or "default"
	Executors             map[string]ExecutorPolicy `toml:"executors" json:"executors"` // keyed by Tailscale StableID (NodeID)
	Watches               []WatchSpec               `toml:"watches" json:"watches"`
}

// Validate reports whether the policy body is internally coherent
// and safe to activate. Beyond each nested value's own Validate:
//
//   - DefaultMode is a valid PolicyMode and the three TTL/grace/
//     pause durations are non-negative (zero is meaningful for
//     each: no partition allowance, no verify grace, no pause).
//   - Terms and Budgets keys are non-empty provider names (or
//     "default" for Budgets), and every watch's provider has a
//     Terms entry and a budget (Budgets[provider] or the
//     Budgets["default"] fallback) (R5-1 checklist). A body with
//     no watches needs neither: the requirement is per watch, so
//     an empty body validates.
//   - Every Executors key equals its ExecutorPolicy.NodeID, and
//     PrincipalIDs are unique across executors (assumption: the
//     audit label identifies one node; duplicates would make audit
//     attribution ambiguous).
//   - WatchIDs are unique, and no two watches share a
//     (provider, account_id, target_key) target.
//   - Partition quota: for each watch, the sum of
//     PartitionQuotaCap over executors eligible to serve it
//     (account matches or is the sole wildcard, and the watch's
//     provider is in Providers) must not exceed the watch's
//     GlobalQuotaCap, when the cap is > 0. This is the plan's
//     "quota sum > GlobalQuotaCap" / "sum <= min GlobalQuotaCap
//     for shared accounts/watches" rule applied per watch, which
//     is stricter than a single global minimum when watches carry
//     different caps. GlobalQuotaCap zero is unlimited and skips
//     the sum check entirely (R5-1).
//
// Map iteration is in sorted key order so the first reported error
// is deterministic. Validate does not mutate p and does not apply
// defaults.
func (p *PolicySpec) Validate() error {
	if p == nil {
		return errors.New("domain: invalid policy: nil PolicySpec")
	}
	if err := p.DefaultMode.Validate(); err != nil {
		return invalidPolicyf("default_mode is not a valid PolicyMode")
	}
	if p.PartitionTTLSeconds < 0 || p.VerifyGraceSeconds < 0 || p.MaxTotalPauseSeconds < 0 {
		return invalidPolicyf("partition_ttl_seconds, verify_grace_seconds, and max_total_pause_seconds must be non-negative")
	}
	for i, provider := range sortedKeys(p.Terms) {
		if provider == "" {
			return invalidPolicyf("terms[%d] provider key must be non-empty", i)
		}
		if err := p.Terms[provider].Validate(); err != nil {
			return invalidPolicyf("terms[%d]: %s", i, stripPolicyPrefix(err))
		}
	}
	for i, provider := range sortedKeys(p.Budgets) {
		if provider == "" {
			return invalidPolicyf("budgets[%d] provider key must be non-empty", i)
		}
		if err := p.Budgets[provider].Validate(); err != nil {
			return invalidPolicyf("budgets[%d]: %s", i, stripPolicyPrefix(err))
		}
	}
	principalIDs := make(map[string]bool, len(p.Executors))
	for i, nodeID := range sortedKeys(p.Executors) {
		executor := p.Executors[nodeID]
		if nodeID == "" || executor.NodeID != nodeID {
			return invalidPolicyf("executors[%d] map key must match node_id", i)
		}
		if err := executor.Validate(); err != nil {
			return invalidPolicyf("executors[%d]: %s", i, stripPolicyPrefix(err))
		}
		if principalIDs[executor.PrincipalID] {
			return invalidPolicyf("executors[%d] principal_id duplicates another executor", i)
		}
		principalIDs[executor.PrincipalID] = true
	}
	watchIDs := make(map[string]bool, len(p.Watches))
	targets := make(map[[3]string]bool, len(p.Watches))
	// G0: at most one enabled example_cafe watch per booking
	// identity (one reservation per email). Identity is the
	// EmailSecretRef when stated; watches without one are not
	// grouped (their identity is not declared here).
	cafeIdentities := make(map[SecretRef]bool)
	for i := range p.Watches {
		watch := &p.Watches[i]
		if err := watch.Validate(); err != nil {
			return invalidPolicyf("watches[%d]: %s", i, stripPolicyPrefix(err))
		}
		if watchIDs[watch.WatchID] {
			return invalidPolicyf("watches[%d] watch_id duplicates another watch", i)
		}
		watchIDs[watch.WatchID] = true
		target := [3]string{watch.Provider, watch.AccountID, watch.TargetKey}
		if targets[target] {
			return invalidPolicyf("watches[%d] duplicates another watch's provider/account_id/target_key", i)
		}
		targets[target] = true
		if watch.Enabled && watch.Provider == "example_cafe" && watch.EmailSecretRef != "" {
			if cafeIdentities[watch.EmailSecretRef] {
				return invalidPolicyf("watches[%d] duplicates another enabled example_cafe watch's email_secret_ref (one reservation per email)", i)
			}
			cafeIdentities[watch.EmailSecretRef] = true
		}
		if _, ok := p.Terms[watch.Provider]; !ok {
			return invalidPolicyf("watches[%d] has no terms entry for its provider", i)
		}
		if _, ok := p.Budgets[watch.Provider]; !ok {
			if _, ok := p.Budgets["default"]; !ok {
				return invalidPolicyf("watches[%d] has no budget entry for its provider and no default budget", i)
			}
		}
	}
	for i := range p.Watches {
		if err := p.validatePartitionQuota(&p.Watches[i]); err != nil {
			return invalidPolicyf("watches[%d]: %s", i, stripPolicyPrefix(err))
		}
	}
	return nil
}

// validatePartitionQuota sums the partition quota caps of the
// executors eligible to serve watch and rejects a sum over the
// watch's GlobalQuotaCap. A zero GlobalQuotaCap is unlimited
// (R5-1) and skips the check. The sum is accumulated with an
// overflow guard: caps are owner-supplied int64s and a wrapped sum
// must fail closed, never pass as a small number.
func (p *PolicySpec) validatePartitionQuota(watch *WatchSpec) error {
	if watch.GlobalQuotaCap == 0 {
		return nil
	}
	var sum int64
	for _, nodeID := range sortedKeys(p.Executors) {
		executor := p.Executors[nodeID]
		if !executorServes(executor, watch) {
			continue
		}
		if executor.PartitionQuotaCap > watch.GlobalQuotaCap-sum {
			return invalidPolicyf("sum of eligible executors' partition_quota_cap exceeds global_quota_cap")
		}
		sum += executor.PartitionQuotaCap
	}
	return nil
}

// executorServes reports whether executor is authorized for
// watch's account (named or sole wildcard) and provider.
func executorServes(executor ExecutorPolicy, watch *WatchSpec) bool {
	accountOK := false
	for _, account := range executor.Accounts {
		if account == "*" || account == watch.AccountID {
			accountOK = true
			break
		}
	}
	if !accountOK {
		return false
	}
	return slices.Contains(executor.Providers, watch.Provider)
}

// sortedKeys returns the keys of m in sorted order, so validation
// errors and canonicalization never depend on map iteration order.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// stripPolicyPrefix removes the shared error prefix from a nested
// Validate error so PolicySpec.Validate can re-wrap it with a field
// path without repeating the prefix.
func stripPolicyPrefix(err error) string {
	return strings.TrimPrefix(err.Error(), "domain: invalid policy: ")
}

// Canonical forms: plain-value mirrors of the policy types whose
// JSON encoding is fully deterministic. Slices are sorted, maps
// become key-sorted entry slices, nil and empty collections both
// encode as [], times encode as fixed-width UTC TSFormat strings
// truncated to milliseconds
// (empty when zero), and enum/SecretRef values encode as their
// validated string form. RevisionNote is absent by construction.

type canonicalTermsRecord struct {
	Provider   string `json:"provider"`
	Posture    string `json:"posture"`
	ReviewedAt string `json:"reviewed_at,omitempty"`
	MaxAgeDays int    `json:"max_age_days"`
	SourceURL  string `json:"source_url"`
}

type canonicalBudgetPolicy struct {
	Provider               string `json:"provider"`
	WindowKind             string `json:"window_kind"`
	CapMicros              int64  `json:"cap_micros"`
	DefaultReserveMicros   int64  `json:"default_reserve_micros"`
	MinCostFloorMicros     int64  `json:"min_cost_floor_micros"`
	InputTokenMicrosPer1K  int64  `json:"input_token_micros_per_1k"`
	OutputTokenMicrosPer1K int64  `json:"output_token_micros_per_1k"`
}

type canonicalExecutorPolicy struct {
	PrincipalID       string   `json:"principal_id"`
	NodeID            string   `json:"node_id"`
	Accounts          []string `json:"accounts"`
	Providers         []string `json:"providers"`
	EnableTakeover    bool     `json:"enable_takeover"`
	PartitionQuotaCap int64    `json:"partition_quota_cap"`
}

type canonicalScheduleWindow struct {
	StartUTC string `json:"start_utc,omitempty"`
	EndUTC   string `json:"end_utc,omitempty"`
}

type canonicalWatchSpec struct {
	WatchID             string                   `json:"watch_id"`
	Provider            string                   `json:"provider"`
	AccountID           string                   `json:"account_id"`
	TargetKey           string                   `json:"target_key"`
	Enabled             bool                     `json:"enabled"`
	Mode                string                   `json:"mode"`
	FloorAt             string                   `json:"floor_at"`
	AllowChangeRisk     bool                     `json:"allow_change_risk"`
	AlertOnly           bool                     `json:"alert_only"`
	RequiresTakeover    bool                     `json:"requires_takeover"`
	PollIntervalSeconds int                      `json:"poll_interval_seconds"`
	MinIntervalSeconds  int                      `json:"min_interval_seconds"`
	PreheatSeconds      int                      `json:"preheat_seconds"`
	PreheatIntervalSecs int                      `json:"preheat_interval_secs"`
	Window              canonicalScheduleWindow  `json:"window"`
	AllowedDomains      []string                 `json:"allowed_domains"`
	SecretRef           string                   `json:"secret_ref,omitempty"`
	GlobalQuotaCap      int64                    `json:"global_quota_cap"`
	QuotaWindowKind     string                   `json:"quota_window_kind"`
	EmailSecretRef      string                   `json:"email_secret_ref,omitempty"`
	Constraints         canonicalSlotConstraints `json:"constraints"`
}

// canonicalSlotConstraints mirrors SlotConstraints; nil and zero
// constraints both encode as the zero form (empty slices, not null).
type canonicalSlotConstraints struct {
	DatesJST         []string `json:"dates_jst"`
	PartySize        int      `json:"party_size"`
	AllowedSeatTypes []string `json:"allowed_seat_types"`
	EarliestTimeJST  string   `json:"earliest_time_jst,omitempty"`
	LatestTimeJST    string   `json:"latest_time_jst,omitempty"`
	MaxTotalMinor    int64    `json:"max_total_minor"`
	Currency         string   `json:"currency,omitempty"`
	BookOnly         bool     `json:"book_only"`
	AllowGoods       bool     `json:"allow_goods"`
}

func canonicalConstraints(c *SlotConstraints) canonicalSlotConstraints {
	if c == nil {
		return canonicalSlotConstraints{DatesJST: []string{}, AllowedSeatTypes: []string{}}
	}
	return canonicalSlotConstraints{
		DatesJST:         sortedStringList(c.DatesJST),
		PartySize:        c.PartySize,
		AllowedSeatTypes: sortedStringList(c.AllowedSeatTypes),
		EarliestTimeJST:  c.EarliestTimeJST,
		LatestTimeJST:    c.LatestTimeJST,
		MaxTotalMinor:    c.MaxTotalMinor,
		Currency:         c.Currency,
		BookOnly:         c.BookOnly,
		AllowGoods:       c.AllowGoods,
	}
}

type canonicalPolicySpec struct {
	DefaultMode           string                    `json:"default_mode"`
	GlobalAllowChangeRisk bool                      `json:"global_allow_change_risk"`
	PartitionTTLSeconds   int                       `json:"partition_ttl_seconds"`
	VerifyGraceSeconds    int                       `json:"verify_grace_seconds"`
	MaxTotalPauseSeconds  int                       `json:"max_total_pause_seconds"`
	Terms                 []canonicalTermsRecord    `json:"terms"`
	Budgets               []canonicalBudgetPolicy   `json:"budgets"`
	Executors             []canonicalExecutorPolicy `json:"executors"`
	Watches               []canonicalWatchSpec      `json:"watches"`
}

// canonicalTime encodes t as a fixed-width UTC timestamp, or ""
// for the zero time, truncated to milliseconds (R5-1: matching the
// store's *_ms columns, so a time that round-trips through a
// millisecond column or a TOML datetime hashes identically to the
// original). The same instant therefore hashes identically
// regardless of zone, monotonic reading, or sub-millisecond part.
func canonicalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return FormatTS(t.UTC().Truncate(time.Millisecond))
}

// canonicalWindow encodes a possibly-nil window; nil and the zero
// window both encode as the empty canonical window.
func canonicalWindow(w *ScheduleWindow) canonicalScheduleWindow {
	if w == nil {
		return canonicalScheduleWindow{}
	}
	return canonicalScheduleWindow{
		StartUTC: canonicalTime(w.StartUTC),
		EndUTC:   canonicalTime(w.EndUTC),
	}
}

// sortedStringList returns a sorted copy of list, never nil, so
// nil and empty lists canonicalize identically and the caller's
// slice is never mutated.
func sortedStringList(list []string) []string {
	out := make([]string, len(list))
	copy(out, list)
	slices.Sort(out)
	return out
}

// CanonicalHash returns the deterministic SHA-256 hex hash of the
// policy body, excluding RevisionNote. Two bodies that differ only
// in RevisionNote, map insertion order, watch slice order, string
// list order, nil-vs-empty collections (including a nil vs zero
// Window), or the zone/monotonic/sub-millisecond representation of
// the same instant hash identically; any other
// field difference changes the hash. Watches are ordered by
// (watch_id, provider, account_id, target_key) — a total order on
// valid bodies, since WatchIDs are unique.
//
// The body must Validate first: hashing an invalid policy is an
// error, so an ack or approval can never bind to a body that
// activation would reject. The config layer's CanonicalPolicyHash
// (T0.3) must delegate here rather than re-deriving a hash, and
// the store must verify a caller-supplied hash against this value
// instead of trusting it.
func (p *PolicySpec) CanonicalHash() (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	canonical := canonicalPolicySpec{
		DefaultMode:           string(p.DefaultMode),
		GlobalAllowChangeRisk: p.GlobalAllowChangeRisk,
		PartitionTTLSeconds:   p.PartitionTTLSeconds,
		VerifyGraceSeconds:    p.VerifyGraceSeconds,
		MaxTotalPauseSeconds:  p.MaxTotalPauseSeconds,
		Terms:                 make([]canonicalTermsRecord, 0, len(p.Terms)),
		Budgets:               make([]canonicalBudgetPolicy, 0, len(p.Budgets)),
		Executors:             make([]canonicalExecutorPolicy, 0, len(p.Executors)),
		Watches:               make([]canonicalWatchSpec, 0, len(p.Watches)),
	}
	for _, provider := range sortedKeys(p.Terms) {
		terms := p.Terms[provider]
		canonical.Terms = append(canonical.Terms, canonicalTermsRecord{
			Provider:   provider,
			Posture:    string(terms.Posture),
			ReviewedAt: canonicalTime(terms.ReviewedAt),
			MaxAgeDays: terms.MaxAgeDays,
			SourceURL:  terms.SourceURL,
		})
	}
	for _, provider := range sortedKeys(p.Budgets) {
		budget := p.Budgets[provider]
		canonical.Budgets = append(canonical.Budgets, canonicalBudgetPolicy{
			Provider:               provider,
			WindowKind:             budget.WindowKind,
			CapMicros:              budget.CapMicros,
			DefaultReserveMicros:   budget.DefaultReserveMicros,
			MinCostFloorMicros:     budget.MinCostFloorMicros,
			InputTokenMicrosPer1K:  budget.InputTokenMicrosPer1K,
			OutputTokenMicrosPer1K: budget.OutputTokenMicrosPer1K,
		})
	}
	for _, nodeID := range sortedKeys(p.Executors) {
		executor := p.Executors[nodeID]
		canonical.Executors = append(canonical.Executors, canonicalExecutorPolicy{
			PrincipalID:       executor.PrincipalID,
			NodeID:            executor.NodeID,
			Accounts:          sortedStringList(executor.Accounts),
			Providers:         sortedStringList(executor.Providers),
			EnableTakeover:    executor.EnableTakeover,
			PartitionQuotaCap: executor.PartitionQuotaCap,
		})
	}
	watches := make([]WatchSpec, len(p.Watches))
	copy(watches, p.Watches)
	slices.SortFunc(watches, func(a, b WatchSpec) int {
		if c := cmp.Compare(a.WatchID, b.WatchID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Provider, b.Provider); c != 0 {
			return c
		}
		if c := cmp.Compare(a.AccountID, b.AccountID); c != 0 {
			return c
		}
		return cmp.Compare(a.TargetKey, b.TargetKey)
	})
	for _, watch := range watches {
		secretRef := string(watch.SecretRef)
		if secretRef != "" && watch.SecretRef.Validate() != nil {
			// Unreachable after Validate; kept so a future
			// relaxation can never hash a literal secret.
			secretRef = invalidString
		}
		canonical.Watches = append(canonical.Watches, canonicalWatchSpec{
			WatchID:             watch.WatchID,
			Provider:            watch.Provider,
			AccountID:           watch.AccountID,
			TargetKey:           watch.TargetKey,
			Enabled:             watch.Enabled,
			Mode:                string(watch.Mode),
			FloorAt:             canonicalTime(watch.FloorAt),
			AllowChangeRisk:     watch.AllowChangeRisk,
			AlertOnly:           watch.AlertOnly,
			RequiresTakeover:    watch.RequiresTakeover,
			PollIntervalSeconds: watch.PollIntervalSeconds,
			MinIntervalSeconds:  watch.MinIntervalSeconds,
			PreheatSeconds:      watch.PreheatSeconds,
			PreheatIntervalSecs: watch.PreheatIntervalSecs,
			Window:              canonicalWindow(watch.Window),
			AllowedDomains:      sortedStringList(watch.AllowedDomains),
			SecretRef:           secretRef,
			GlobalQuotaCap:      watch.GlobalQuotaCap,
			QuotaWindowKind:     watch.QuotaWindowKind,
			EmailSecretRef:      string(watch.EmailSecretRef),
			Constraints:         canonicalConstraints(watch.Constraints),
		})
	}
	hash := canonicalHash("slot-sniper/policy-spec/v3", canonical)
	if hash == "" {
		return "", errors.New("domain: policy canonical hash failed")
	}
	return hash, nil
}
