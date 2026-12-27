package policy_test

import (
	"math"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/policy"
)

var testNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func freshTerms() domain.TermsRecord {
	return domain.TermsRecord{
		Posture:    domain.TermsClear,
		ReviewedAt: testNow.Add(-24 * time.Hour),
		MaxAgeDays: 30,
		SourceURL:  "https://example.invalid/terms",
	}
}

// TestPolicyEvaluateDecisionTableExhaustive crosses every
// decision-relevant input dimension and checks the full Decision
// against an oracle written directly from the PLAN.md Rev 7 T1.4
// 6-row priority table.
func TestPolicyEvaluateDecisionTableExhaustive(t *testing.T) {
	gates := []domain.GateKind{domain.GateNone, domain.GateCaptcha, domain.GateUnknown, "", "bogus"}
	modes := []domain.PolicyMode{domain.PolicyModeAuto, domain.PolicyModeAsk, domain.PolicyModeNotify, "", "bogus"}
	termsVariants := []struct {
		name  string
		terms domain.TermsRecord
		stale bool
	}{
		{"fresh", freshTerms(), false},
		{"posture-stale", domain.TermsRecord{Posture: domain.TermsStale, ReviewedAt: testNow, MaxAgeDays: 30}, true},
		{"expired", domain.TermsRecord{Posture: domain.TermsClear, ReviewedAt: testNow.Add(-31 * 24 * time.Hour), MaxAgeDays: 30}, true},
	}

	oracle := func(gate domain.GateKind, alertOnly bool, mode domain.PolicyMode, stale, destruct, bundleOK bool) policy.Decision {
		// Rows 2-3: effective mode.
		effective := domain.PolicyModeNotify
		if !alertOnly {
			switch mode {
			case domain.PolicyModeAuto:
				effective = domain.PolicyModeAuto
				if stale {
					effective = domain.PolicyModeAsk
				}
			case domain.PolicyModeAsk:
				effective = domain.PolicyModeAsk
			}
		}
		// Row 1.
		if gate != domain.GateNone {
			return policy.Decision{EffectiveMode: effective, RequiresHuman: true, Reason: domain.FailureGateTriggered}
		}
		// Row 2.
		if effective == domain.PolicyModeNotify {
			return policy.Decision{EffectiveMode: effective, Reason: domain.FailurePolicyBlocked}
		}
		// Row 4.
		if destruct && !bundleOK {
			return policy.Decision{EffectiveMode: effective, Reason: domain.FailurePolicyBlocked}
		}
		// Rows 5-6.
		if effective == domain.PolicyModeAsk {
			return policy.Decision{EffectiveMode: effective, RequiresAsk: true, Reason: domain.FailureNone}
		}
		return policy.Decision{EffectiveMode: effective, Allowed: true, Reason: domain.FailureNone}
	}

	count := 0
	for _, gate := range gates {
		for _, alertOnly := range []bool{false, true} {
			for _, mode := range modes {
				for _, tv := range termsVariants {
					for _, destruct := range []bool{false, true} {
						for _, bundleOK := range []bool{false, true} {
							count++
							in := policy.EvalInput{
								Now:              testNow,
								WatchMode:        mode,
								AlertOnly:        alertOnly,
								Terms:            tv.terms,
								ActionIsDestruct: destruct,
								Gate:             gate,
							}
							if bundleOK {
								in.GlobalAllowChangeRisk = true
								in.WatchAllowChangeRisk = true
								in.HasChangerLease = true
								in.HasDeletePermit = true
								in.TargetBetter = true
								in.FreshReadAge = 0
							} else {
								in.FreshReadAge = -time.Second
							}
							want := oracle(gate, alertOnly, mode, tv.stale, destruct, bundleOK)
							if got := policy.Evaluate(in); got != want {
								t.Errorf("gate=%q alert=%v mode=%q terms=%s destruct=%v bundleOK=%v:\n got %+v\nwant %+v",
									gate, alertOnly, mode, tv.name, destruct, bundleOK, got, want)
							}
						}
					}
				}
			}
		}
	}
	if count != 5*2*5*3*2*2 {
		t.Fatalf("cross product ran %d cases, want %d", count, 5*2*5*3*2*2)
	}
}

// TestPolicyEvaluateDestructivePredicateEachCondition fails each of
// row 4's six conditions individually and probes the fresh-read
// age boundaries.
func TestPolicyEvaluateDestructivePredicateEachCondition(t *testing.T) {
	base := policy.EvalInput{
		Now:                   testNow,
		WatchMode:             domain.PolicyModeAuto,
		Terms:                 freshTerms(),
		ActionIsDestruct:      true,
		GlobalAllowChangeRisk: true,
		WatchAllowChangeRisk:  true,
		HasChangerLease:       true,
		HasDeletePermit:       true,
		TargetBetter:          true,
		FreshReadAge:          5 * time.Second,
		Gate:                  domain.GateNone,
	}
	allowed := policy.Decision{EffectiveMode: domain.PolicyModeAuto, Allowed: true, Reason: domain.FailureNone}
	blocked := policy.Decision{EffectiveMode: domain.PolicyModeAuto, Reason: domain.FailurePolicyBlocked}

	if got := policy.Evaluate(base); got != allowed {
		t.Fatalf("all predicates satisfied: got %+v want %+v", got, allowed)
	}
	failures := []struct {
		name   string
		mutate func(*policy.EvalInput)
	}{
		{"global change risk off", func(in *policy.EvalInput) { in.GlobalAllowChangeRisk = false }},
		{"watch change risk off", func(in *policy.EvalInput) { in.WatchAllowChangeRisk = false }},
		{"no changer lease", func(in *policy.EvalInput) { in.HasChangerLease = false }},
		{"no delete permit", func(in *policy.EvalInput) { in.HasDeletePermit = false }},
		{"target not better", func(in *policy.EvalInput) { in.TargetBetter = false }},
		{"fresh read age negative", func(in *policy.EvalInput) { in.FreshReadAge = -time.Nanosecond }},
		{"fresh read age over 15s", func(in *policy.EvalInput) { in.FreshReadAge = 15*time.Second + time.Nanosecond }},
	}
	for _, tc := range failures {
		in := base
		tc.mutate(&in)
		if got := policy.Evaluate(in); got != blocked {
			t.Errorf("%s: got %+v want %+v", tc.name, got, blocked)
		}
	}
	for _, age := range []time.Duration{0, 15 * time.Second} {
		in := base
		in.FreshReadAge = age
		if got := policy.Evaluate(in); got != allowed {
			t.Errorf("fresh read age %v (inclusive bound): got %+v want %+v", age, got, allowed)
		}
	}

	// Non-destructive actions ignore the whole predicate bundle.
	in := base
	in.ActionIsDestruct = false
	in.GlobalAllowChangeRisk = false
	in.HasChangerLease = false
	in.HasDeletePermit = false
	in.TargetBetter = false
	in.FreshReadAge = -time.Hour
	if got := policy.Evaluate(in); got != allowed {
		t.Errorf("non-destructive with failing bundle: got %+v want %+v", got, allowed)
	}

	// ASK + destructive: satisfied bundle asks, failed bundle
	// blocks without asking (row 4 precedes row 5).
	in = base
	in.WatchMode = domain.PolicyModeAsk
	wantAsk := policy.Decision{EffectiveMode: domain.PolicyModeAsk, RequiresAsk: true, Reason: domain.FailureNone}
	if got := policy.Evaluate(in); got != wantAsk {
		t.Errorf("ask destructive satisfied: got %+v want %+v", got, wantAsk)
	}
	in.HasDeletePermit = false
	wantBlockedAsk := policy.Decision{EffectiveMode: domain.PolicyModeAsk, Reason: domain.FailurePolicyBlocked}
	if got := policy.Evaluate(in); got != wantBlockedAsk {
		t.Errorf("ask destructive unsatisfied: got %+v want %+v", got, wantBlockedAsk)
	}
}

// TestPolicyEvaluateTermsFreshnessBoundaries probes every stale
// reason in row 3 and the exact MaxAgeDays boundary.
func TestPolicyEvaluateTermsFreshnessBoundaries(t *testing.T) {
	reviewed := testNow.Add(-30 * 24 * time.Hour)
	cases := []struct {
		name  string
		terms domain.TermsRecord
		fresh bool
	}{
		{"age exactly max", domain.TermsRecord{Posture: domain.TermsClear, ReviewedAt: reviewed, MaxAgeDays: 30}, true},
		{"age max minus 1ns", domain.TermsRecord{Posture: domain.TermsClear, ReviewedAt: reviewed.Add(time.Nanosecond), MaxAgeDays: 30}, true},
		{"age max plus 1ns", domain.TermsRecord{Posture: domain.TermsClear, ReviewedAt: reviewed.Add(-time.Nanosecond), MaxAgeDays: 30}, false},
		{"reviewed now", domain.TermsRecord{Posture: domain.TermsClear, ReviewedAt: testNow, MaxAgeDays: 30}, true},
		{"reviewed in future", domain.TermsRecord{Posture: domain.TermsClear, ReviewedAt: testNow.Add(time.Nanosecond), MaxAgeDays: 30}, false},
		{"reviewed zero", domain.TermsRecord{Posture: domain.TermsClear, MaxAgeDays: 30}, false},
		{"max age zero", domain.TermsRecord{Posture: domain.TermsClear, ReviewedAt: testNow, MaxAgeDays: 0}, false},
		{"max age negative", domain.TermsRecord{Posture: domain.TermsClear, ReviewedAt: testNow, MaxAgeDays: -1}, false},
		{"posture stale", domain.TermsRecord{Posture: domain.TermsStale, ReviewedAt: testNow, MaxAgeDays: 30}, false},
		{"posture missing", domain.TermsRecord{Posture: domain.TermsMissing, ReviewedAt: testNow, MaxAgeDays: 30}, false},
		{"posture unclear", domain.TermsRecord{Posture: domain.TermsUnclear, ReviewedAt: testNow, MaxAgeDays: 30}, false},
		{"posture unknown", domain.TermsRecord{Posture: "bogus", ReviewedAt: testNow, MaxAgeDays: 30}, false},
		{"posture empty (missing entry)", domain.TermsRecord{}, false},
		{"huge max age, recent review", domain.TermsRecord{Posture: domain.TermsClear, ReviewedAt: testNow, MaxAgeDays: math.MaxInt32}, true},
		{"huge max age, ancient review within cap", domain.TermsRecord{Posture: domain.TermsClear, ReviewedAt: time.Date(1600, 1, 1, 0, 0, 0, 0, time.UTC), MaxAgeDays: math.MaxInt32}, true},
		{"centuries-old review beyond cap", domain.TermsRecord{Posture: domain.TermsClear, ReviewedAt: time.Date(1600, 1, 1, 0, 0, 0, 0, time.UTC), MaxAgeDays: 300 * 365}, false},
	}
	for _, tc := range cases {
		in := policy.EvalInput{
			Now:       testNow,
			WatchMode: domain.PolicyModeAuto,
			Terms:     tc.terms,
			Gate:      domain.GateNone,
		}
		want := policy.Decision{EffectiveMode: domain.PolicyModeAsk, RequiresAsk: true, Reason: domain.FailureNone}
		if tc.fresh {
			want = policy.Decision{EffectiveMode: domain.PolicyModeAuto, Allowed: true, Reason: domain.FailureNone}
		}
		if got := policy.Evaluate(in); got != want {
			t.Errorf("%s: got %+v want %+v", tc.name, got, want)
		}
		// Stale terms never widen ASK or NOTIFY.
		in.WatchMode = domain.PolicyModeAsk
		wantAsk := policy.Decision{EffectiveMode: domain.PolicyModeAsk, RequiresAsk: true, Reason: domain.FailureNone}
		if got := policy.Evaluate(in); got != wantAsk {
			t.Errorf("%s with ASK: got %+v want %+v", tc.name, got, wantAsk)
		}
	}
}

// partitionPolicy returns a last-acked active policy whose watch-1
// is AUTO with fresh terms at testNow, mutated per variant.
func partitionPolicy(variant string) *domain.PolicySpec {
	p := basePolicy()
	watch := &p.Watches[0]
	switch variant {
	case "auto-fresh":
	case "ask":
		watch.Mode = domain.PolicyModeAsk
	case "notify":
		watch.Mode = domain.PolicyModeNotify
	case "alert-only":
		watch.AlertOnly = true
	case "stale-terms":
		terms := p.Terms[watch.Provider]
		terms.Posture = domain.TermsStale
		p.Terms[watch.Provider] = terms
	case "disabled":
		watch.Enabled = false
	case "missing-terms":
		delete(p.Terms, watch.Provider)
	case "invalid-mode":
		watch.Mode = "bogus"
	}
	return p
}

// TestPolicyEvaluatePartitionDecisionTable crosses every row of
// the PLAN.md Rev 7 T1.4 partition priority table, including row
// interactions (earlier rows win), against a table oracle.
func TestPolicyEvaluatePartitionDecisionTable(t *testing.T) {
	const ttl = 180 * time.Second
	variants := []struct {
		name    string
		row6    policy.Decision // expected when rows 1-5 pass
		watchID string
	}{
		{"auto-fresh", policy.Decision{EffectiveMode: domain.PolicyModeAuto, Allowed: true, Reason: domain.FailureNone}, "watch-1"},
		{"ask", policy.Decision{EffectiveMode: domain.PolicyModeAsk, Reason: domain.FailurePolicyBlocked}, "watch-1"},
		{"notify", policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailurePolicyBlocked}, "watch-1"},
		{"alert-only", policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailurePolicyBlocked}, "watch-1"},
		{"stale-terms", policy.Decision{EffectiveMode: domain.PolicyModeAsk, Reason: domain.FailurePolicyBlocked}, "watch-1"},
		{"missing-terms", policy.Decision{EffectiveMode: domain.PolicyModeAsk, Reason: domain.FailurePolicyBlocked}, "watch-1"},
		{"disabled", policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailurePolicyBlocked}, "watch-1"},
		{"invalid-mode", policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailurePolicyBlocked}, "watch-1"},
		{"auto-fresh", policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailurePolicyBlocked}, "no-such-watch"},
	}
	monos := []time.Duration{-time.Second, 0, ttl, ttl + time.Second}
	quotas := []struct{ used, cap int64 }{{0, 2}, {1, 2}, {2, 2}, {3, 2}}

	count := 0
	for _, destruct := range []bool{false, true} {
		for _, lease := range []bool{false, true} {
			for _, fence := range []bool{false, true} {
				for _, nilPolicy := range []bool{false, true} {
					for _, mono := range monos {
						for _, quota := range quotas {
							for _, heldFresh := range []bool{false, true} {
								for _, variant := range variants {
									count++
									in := policy.PartitionInput{
										ActionIsDestruct:     destruct,
										HasActiveSagaLease:   lease,
										BeforeLocalHardFence: fence,
										MonoElapsedSinceAck:  mono,
										EstCoordNow:          testNow,
										PartitionTTL:         ttl,
										WatchID:              variant.watchID,
										HeldReReadFresh:      heldFresh,
										LocalQuotaUsed:       quota.used,
										PartitionQuotaCap:    quota.cap,
									}
									if !nilPolicy {
										in.LastAckedPolicy = partitionPolicy(variant.name)
									}
									// Oracle: rows in priority order.
									var want policy.Decision
									switch {
									case destruct:
										want = policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailurePolicyBlocked}
									case !lease || !fence:
										want = policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailureDeadlineExceeded}
									case nilPolicy || mono < 0 || mono > ttl:
										want = policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailurePolicyBlocked}
									case quota.used >= quota.cap:
										want = policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailureBudgetExceeded}
									case !heldFresh:
										want = policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailurePolicyBlocked}
									default:
										want = variant.row6
									}
									if got := policy.EvaluatePartition(in); got != want {
										t.Errorf("destruct=%v lease=%v fence=%v nilPolicy=%v mono=%v quota=%d/%d held=%v variant=%s watch=%s:\n got %+v\nwant %+v",
											destruct, lease, fence, nilPolicy, mono, quota.used, quota.cap, heldFresh, variant.name, variant.watchID, got, want)
									}
								}
							}
						}
					}
				}
			}
		}
	}
	if want := 2 * 2 * 2 * 2 * len(monos) * len(quotas) * 2 * len(variants); count != want {
		t.Fatalf("cross product ran %d cases, want %d", count, want)
	}
}

// TestPolicyEvaluatePartitionEdges covers inputs outside the main
// table: corrupt counters, zero/negative TTL, duplicate watches,
// and terms age measured at EstCoordNow.
func TestPolicyEvaluatePartitionEdges(t *testing.T) {
	base := policy.PartitionInput{
		HasActiveSagaLease:   true,
		BeforeLocalHardFence: true,
		MonoElapsedSinceAck:  time.Minute,
		EstCoordNow:          testNow,
		PartitionTTL:         180 * time.Second,
		LastAckedPolicy:      partitionPolicy("auto-fresh"),
		WatchID:              "watch-1",
		HeldReReadFresh:      true,
		LocalQuotaUsed:       0,
		PartitionQuotaCap:    2,
	}
	allowed := policy.Decision{EffectiveMode: domain.PolicyModeAuto, Allowed: true, Reason: domain.FailureNone}
	if got := policy.EvaluatePartition(base); got != allowed {
		t.Fatalf("base: got %+v want %+v", got, allowed)
	}

	cases := []struct {
		name   string
		mutate func(*policy.PartitionInput)
		want   policy.Decision
	}{
		{"negative quota used", func(in *policy.PartitionInput) { in.LocalQuotaUsed = -1 },
			policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailureBudgetExceeded}},
		{"zero quota cap", func(in *policy.PartitionInput) { in.PartitionQuotaCap = 0 },
			policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailureBudgetExceeded}},
		{"negative quota cap", func(in *policy.PartitionInput) { in.PartitionQuotaCap = -1 },
			policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailureBudgetExceeded}},
		{"zero TTL, zero elapsed", func(in *policy.PartitionInput) {
			in.PartitionTTL = 0
			in.MonoElapsedSinceAck = 0
		}, allowed},
		{"zero TTL, 1ns elapsed", func(in *policy.PartitionInput) {
			in.PartitionTTL = 0
			in.MonoElapsedSinceAck = time.Nanosecond
		}, policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailurePolicyBlocked}},
		{"negative TTL", func(in *policy.PartitionInput) {
			in.PartitionTTL = -time.Second
			in.MonoElapsedSinceAck = 0
		}, policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailurePolicyBlocked}},
		{"duplicate watch id", func(in *policy.PartitionInput) {
			p := partitionPolicy("auto-fresh")
			p.Watches = append(p.Watches, p.Watches[0])
			in.LastAckedPolicy = p
		}, policy.Decision{EffectiveMode: domain.PolicyModeNotify, Reason: domain.FailurePolicyBlocked}},
		{"zero estimated coord now", func(in *policy.PartitionInput) { in.EstCoordNow = time.Time{} },
			policy.Decision{EffectiveMode: domain.PolicyModeAsk, Reason: domain.FailurePolicyBlocked}},
		{"terms exactly max age at est coord now", func(in *policy.PartitionInput) {
			// basePolicy terms reviewed 2026-12-01, max 30 days.
			in.EstCoordNow = time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
		}, allowed},
		{"terms 1ns past max age at est coord now", func(in *policy.PartitionInput) {
			in.EstCoordNow = time.Date(2026, 12, 31, 0, 0, 0, 1, time.UTC)
		}, policy.Decision{EffectiveMode: domain.PolicyModeAsk, Reason: domain.FailurePolicyBlocked}},
	}
	for _, tc := range cases {
		in := base
		tc.mutate(&in)
		if got := policy.EvaluatePartition(in); got != tc.want {
			t.Errorf("%s: got %+v want %+v", tc.name, got, tc.want)
		}
	}
}

// basePolicy is a complete valid policy exercising every field of
// every nested type. Each call builds fresh maps and slices.
func basePolicy() *domain.PolicySpec {
	floor := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	reviewed := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	return &domain.PolicySpec{
		RevisionNote:          "initial",
		DefaultMode:           domain.PolicyModeAsk,
		GlobalAllowChangeRisk: true,
		PartitionTTLSeconds:   120,
		VerifyGraceSeconds:    60,
		MaxTotalPauseSeconds:  900,
		Terms: map[string]domain.TermsRecord{
			"provider-a": {Posture: domain.TermsClear, ReviewedAt: reviewed, MaxAgeDays: 30, SourceURL: "https://example.invalid/terms-a"},
			"provider-b": {Posture: domain.TermsClear, ReviewedAt: reviewed, MaxAgeDays: 30, SourceURL: "https://example.invalid/terms-b"},
		},
		Budgets: map[string]domain.BudgetPolicy{
			"default": {
				WindowKind: domain.WindowKindUTCDay, CapMicros: 1_000_000,
				DefaultReserveMicros: 50_000, MinCostFloorMicros: 1_000,
				InputTokenMicrosPer1K: 300, OutputTokenMicrosPer1K: 1_500,
			},
			"provider-a": {
				WindowKind: domain.WindowKindUTCHour, CapMicros: 500_000,
				DefaultReserveMicros: 25_000, MinCostFloorMicros: 500,
				InputTokenMicrosPer1K: 200, OutputTokenMicrosPer1K: 900,
			},
		},
		Executors: map[string]domain.ExecutorPolicy{
			"node-1": {
				PrincipalID: "exec-1", NodeID: "node-1",
				Accounts: []string{"acct-1"}, Providers: []string{"provider-a"},
				EnableTakeover: true, PartitionQuotaCap: 2,
			},
			"node-2": {
				PrincipalID: "exec-2", NodeID: "node-2",
				Accounts: []string{"*"}, Providers: []string{"provider-a", "provider-b"},
				EnableTakeover: false, PartitionQuotaCap: 3,
			},
		},
		Watches: []domain.WatchSpec{
			{
				WatchID: "watch-1", Provider: "provider-a", AccountID: "acct-1", TargetKey: "event-1",
				Enabled: true, Mode: domain.PolicyModeAuto, FloorAt: floor,
				AllowChangeRisk: true, AlertOnly: false, RequiresTakeover: true,
				PollIntervalSeconds: 30, MinIntervalSeconds: 10,
				PreheatSeconds: 300, PreheatIntervalSecs: 15,
				Window:         &domain.ScheduleWindow{StartUTC: floor.Add(-time.Hour), EndUTC: floor.Add(time.Hour)},
				AllowedDomains: []string{"example.invalid", "api.example.invalid"},
				SecretRef:      "ref:provider-a-login",
				GlobalQuotaCap: 5, QuotaWindowKind: domain.WindowKindUTCHour,
			},
			{
				WatchID: "watch-2", Provider: "provider-b", AccountID: "acct-2", TargetKey: "event-2",
				Enabled: false, Mode: domain.PolicyModeNotify, FloorAt: floor.Add(24 * time.Hour),
				AllowChangeRisk: false, AlertOnly: false, RequiresTakeover: false,
				PollIntervalSeconds: 60, MinIntervalSeconds: 10,
				AllowedDomains:  []string{"example.invalid"},
				GlobalQuotaCap:  3,
				QuotaWindowKind: domain.WindowKindUTCDay,
			},
		},
	}
}

func clonePolicy(p *domain.PolicySpec) *domain.PolicySpec {
	out := *p
	out.Terms = make(map[string]domain.TermsRecord, len(p.Terms))
	for k, v := range p.Terms {
		out.Terms[k] = v
	}
	out.Budgets = make(map[string]domain.BudgetPolicy, len(p.Budgets))
	for k, v := range p.Budgets {
		out.Budgets[k] = v
	}
	out.Executors = make(map[string]domain.ExecutorPolicy, len(p.Executors))
	for k, v := range p.Executors {
		v.Accounts = append([]string(nil), v.Accounts...)
		v.Providers = append([]string(nil), v.Providers...)
		out.Executors[k] = v
	}
	out.Watches = make([]domain.WatchSpec, len(p.Watches))
	for i, w := range p.Watches {
		w.AllowedDomains = append([]string(nil), w.AllowedDomains...)
		if w.Window != nil {
			window := *w.Window
			w.Window = &window
		}
		out.Watches[i] = w
	}
	return &out
}

var (
	diffNone       = policy.DiffResult{}
	diffTight      = policy.DiffResult{IsTightening: true}
	diffLoose      = policy.DiffResult{IsLoosening: true}
	diffFloor      = policy.DiffResult{FloorLowered: true}
	diffTightLoose = policy.DiffResult{IsTightening: true, IsLoosening: true}
	diffLooseFloor = policy.DiffResult{IsLoosening: true, FloorLowered: true}
	diffTightFloor = policy.DiffResult{IsTightening: true, FloorLowered: true}
	diffAll        = policy.DiffResult{IsTightening: true, IsLoosening: true, FloorLowered: true}
)

// TestClassifyDiffCompleteFieldTaxonomy mutates one field at a time
// (in each direction where the taxonomy has one) from a valid base
// policy and checks the exact DiffResult.
func TestClassifyDiffCompleteFieldTaxonomy(t *testing.T) {
	if err := basePolicy().Validate(); err != nil {
		t.Fatalf("basePolicy must validate: %v", err)
	}
	floor := basePolicy().Watches[0].FloorAt
	jst := time.FixedZone("JST", 9*60*60)

	cases := []struct {
		name   string
		mutate func(oldPol, newPol *domain.PolicySpec)
		want   policy.DiffResult
	}{
		// No-ops.
		{"identical", func(o, n *domain.PolicySpec) {}, diffNone},
		{"revision note", func(o, n *domain.PolicySpec) { n.RevisionNote = "changed" }, diffNone},
		{"principal id label", func(o, n *domain.PolicySpec) {
			e := n.Executors["node-1"]
			e.PrincipalID = "renamed-exec"
			n.Executors["node-1"] = e
		}, diffNone},
		{"watch reorder", func(o, n *domain.PolicySpec) {
			n.Watches[0], n.Watches[1] = n.Watches[1], n.Watches[0]
		}, diffNone},
		{"allowed domains reorder", func(o, n *domain.PolicySpec) {
			n.Watches[0].AllowedDomains = []string{"api.example.invalid", "example.invalid"}
		}, diffNone},
		{"executor providers reorder", func(o, n *domain.PolicySpec) {
			e := n.Executors["node-2"]
			e.Providers = []string{"provider-b", "provider-a"}
			n.Executors["node-2"] = e
		}, diffNone},
		{"floor same instant other zone", func(o, n *domain.PolicySpec) {
			n.Watches[0].FloorAt = floor.In(jst)
		}, diffNone},
		{"window nil vs zero window", func(o, n *domain.PolicySpec) {
			o.Watches[0].Window = nil
			n.Watches[0].Window = &domain.ScheduleWindow{}
		}, diffNone},
		{"window same instants other zone", func(o, n *domain.PolicySpec) {
			n.Watches[0].Window = &domain.ScheduleWindow{
				StartUTC: floor.Add(-time.Hour).In(jst),
				EndUTC:   floor.Add(time.Hour).In(jst),
			}
		}, diffNone},
		{"global quota cap zero to zero", func(o, n *domain.PolicySpec) {
			o.Watches[0].GlobalQuotaCap = 0
			n.Watches[0].GlobalQuotaCap = 0
		}, diffNone},

		// Scalar policy fields.
		{"default mode ask to auto", func(o, n *domain.PolicySpec) { n.DefaultMode = domain.PolicyModeAuto }, diffLoose},
		{"default mode ask to notify", func(o, n *domain.PolicySpec) { n.DefaultMode = domain.PolicyModeNotify }, diffTight},
		{"default mode to invalid", func(o, n *domain.PolicySpec) { n.DefaultMode = "bogus" }, diffTight},
		{"default mode invalid to ask", func(o, n *domain.PolicySpec) { o.DefaultMode = "bogus" }, diffTight},
		{"global change risk true to false", func(o, n *domain.PolicySpec) { n.GlobalAllowChangeRisk = false }, diffTight},
		{"global change risk false to true", func(o, n *domain.PolicySpec) { o.GlobalAllowChangeRisk = false }, diffLoose},
		{"partition ttl lowered", func(o, n *domain.PolicySpec) { n.PartitionTTLSeconds = 60 }, diffTight},
		{"partition ttl raised", func(o, n *domain.PolicySpec) { n.PartitionTTLSeconds = 180 }, diffLoose},
		{"verify grace lowered", func(o, n *domain.PolicySpec) { n.VerifyGraceSeconds = 30 }, diffTight},
		{"verify grace raised", func(o, n *domain.PolicySpec) { n.VerifyGraceSeconds = 90 }, diffLoose},
		{"max pause lowered", func(o, n *domain.PolicySpec) { n.MaxTotalPauseSeconds = 600 }, diffTight},
		{"max pause raised", func(o, n *domain.PolicySpec) { n.MaxTotalPauseSeconds = 1200 }, diffLoose},

		// Terms.
		{"terms provider removed", func(o, n *domain.PolicySpec) { delete(n.Terms, "provider-b") }, diffTight},
		{"terms provider added", func(o, n *domain.PolicySpec) {
			n.Terms["provider-c"] = domain.TermsRecord{Posture: domain.TermsClear, ReviewedAt: testNow, MaxAgeDays: 30}
		}, diffLoose},
		{"terms posture clear to stale", func(o, n *domain.PolicySpec) {
			r := n.Terms["provider-a"]
			r.Posture = domain.TermsStale
			n.Terms["provider-a"] = r
		}, diffTight},
		{"terms posture clear to missing", func(o, n *domain.PolicySpec) {
			r := n.Terms["provider-a"]
			r.Posture = domain.TermsMissing
			n.Terms["provider-a"] = r
		}, diffTight},
		{"terms posture clear to unclear", func(o, n *domain.PolicySpec) {
			r := n.Terms["provider-a"]
			r.Posture = domain.TermsUnclear
			n.Terms["provider-a"] = r
		}, diffTight},
		{"terms posture stale to clear", func(o, n *domain.PolicySpec) {
			r := o.Terms["provider-a"]
			r.Posture = domain.TermsStale
			o.Terms["provider-a"] = r
		}, diffLoose},
		{"terms posture stale to missing", func(o, n *domain.PolicySpec) {
			r := o.Terms["provider-a"]
			r.Posture = domain.TermsStale
			o.Terms["provider-a"] = r
			r = n.Terms["provider-a"]
			r.Posture = domain.TermsMissing
			n.Terms["provider-a"] = r
		}, diffLoose},
		{"terms max age lowered", func(o, n *domain.PolicySpec) {
			r := n.Terms["provider-a"]
			r.MaxAgeDays = 29
			n.Terms["provider-a"] = r
		}, diffTight},
		{"terms max age raised", func(o, n *domain.PolicySpec) {
			r := n.Terms["provider-a"]
			r.MaxAgeDays = 31
			n.Terms["provider-a"] = r
		}, diffLoose},
		{"terms reviewed earlier", func(o, n *domain.PolicySpec) {
			r := n.Terms["provider-a"]
			r.ReviewedAt = r.ReviewedAt.Add(-time.Hour)
			n.Terms["provider-a"] = r
		}, diffTight},
		{"terms reviewed later", func(o, n *domain.PolicySpec) {
			r := n.Terms["provider-a"]
			r.ReviewedAt = r.ReviewedAt.Add(time.Hour)
			n.Terms["provider-a"] = r
		}, diffLoose},
		{"terms reviewed cleared to zero", func(o, n *domain.PolicySpec) {
			r := n.Terms["provider-a"]
			r.ReviewedAt = time.Time{}
			n.Terms["provider-a"] = r
		}, diffTight},
		{"terms reviewed set from zero", func(o, n *domain.PolicySpec) {
			r := o.Terms["provider-a"]
			r.ReviewedAt = time.Time{}
			o.Terms["provider-a"] = r
		}, diffLoose},
		{"terms source url changed", func(o, n *domain.PolicySpec) {
			r := n.Terms["provider-a"]
			r.SourceURL = "https://example.invalid/terms-a-v2"
			n.Terms["provider-a"] = r
		}, diffLoose},

		// Budgets.
		{"budget provider removed", func(o, n *domain.PolicySpec) { delete(n.Budgets, "provider-a") }, diffTight},
		{"budget provider added", func(o, n *domain.PolicySpec) {
			n.Budgets["provider-b"] = n.Budgets["default"]
		}, diffLoose},
		{"budget window kind changed", func(o, n *domain.PolicySpec) {
			b := n.Budgets["default"]
			b.WindowKind = domain.WindowKindUTCHour
			n.Budgets["default"] = b
		}, diffTight},
		{"budget cap lowered", func(o, n *domain.PolicySpec) {
			b := n.Budgets["default"]
			b.CapMicros--
			n.Budgets["default"] = b
		}, diffTight},
		{"budget cap raised", func(o, n *domain.PolicySpec) {
			b := n.Budgets["default"]
			b.CapMicros++
			n.Budgets["default"] = b
		}, diffLoose},
		{"budget reserve raised", func(o, n *domain.PolicySpec) {
			b := n.Budgets["default"]
			b.DefaultReserveMicros++
			n.Budgets["default"] = b
		}, diffTight},
		{"budget reserve lowered", func(o, n *domain.PolicySpec) {
			b := n.Budgets["default"]
			b.DefaultReserveMicros--
			n.Budgets["default"] = b
		}, diffLoose},
		{"budget cost floor raised", func(o, n *domain.PolicySpec) {
			b := n.Budgets["default"]
			b.MinCostFloorMicros++
			n.Budgets["default"] = b
		}, diffTight},
		{"budget cost floor lowered", func(o, n *domain.PolicySpec) {
			b := n.Budgets["default"]
			b.MinCostFloorMicros--
			n.Budgets["default"] = b
		}, diffLoose},
		{"budget input price raised", func(o, n *domain.PolicySpec) {
			b := n.Budgets["default"]
			b.InputTokenMicrosPer1K++
			n.Budgets["default"] = b
		}, diffTight},
		{"budget input price lowered", func(o, n *domain.PolicySpec) {
			b := n.Budgets["default"]
			b.InputTokenMicrosPer1K--
			n.Budgets["default"] = b
		}, diffLoose},
		{"budget output price raised", func(o, n *domain.PolicySpec) {
			b := n.Budgets["default"]
			b.OutputTokenMicrosPer1K++
			n.Budgets["default"] = b
		}, diffTight},
		{"budget output price lowered", func(o, n *domain.PolicySpec) {
			b := n.Budgets["default"]
			b.OutputTokenMicrosPer1K--
			n.Budgets["default"] = b
		}, diffLoose},

		// Executors.
		{"executor removed", func(o, n *domain.PolicySpec) { delete(n.Executors, "node-2") }, diffTight},
		{"executor added", func(o, n *domain.PolicySpec) {
			n.Executors["node-3"] = domain.ExecutorPolicy{
				PrincipalID: "exec-3", NodeID: "node-3",
				Accounts: []string{"acct-1"}, Providers: []string{"provider-a"},
			}
		}, diffLoose},
		{"executor node id rebound", func(o, n *domain.PolicySpec) {
			e := n.Executors["node-1"]
			e.NodeID = "node-9"
			n.Executors["node-1"] = e
		}, diffTight},
		{"executor accounts widened", func(o, n *domain.PolicySpec) {
			e := n.Executors["node-1"]
			e.Accounts = []string{"acct-1", "acct-2"}
			n.Executors["node-1"] = e
		}, diffLoose},
		{"executor accounts narrowed to none", func(o, n *domain.PolicySpec) {
			e := n.Executors["node-1"]
			e.Accounts = nil
			n.Executors["node-1"] = e
		}, diffTight},
		{"executor accounts swapped", func(o, n *domain.PolicySpec) {
			e := n.Executors["node-1"]
			e.Accounts = []string{"acct-2"}
			n.Executors["node-1"] = e
		}, diffTightLoose},
		{"executor accounts wildcard to named", func(o, n *domain.PolicySpec) {
			e := n.Executors["node-2"]
			e.Accounts = []string{"acct-1", "acct-2"}
			n.Executors["node-2"] = e
		}, diffTight},
		{"executor accounts wildcard to none", func(o, n *domain.PolicySpec) {
			e := n.Executors["node-2"]
			e.Accounts = nil
			n.Executors["node-2"] = e
		}, diffTight},
		{"executor accounts named to wildcard", func(o, n *domain.PolicySpec) {
			e := n.Executors["node-1"]
			e.Accounts = []string{"*"}
			n.Executors["node-1"] = e
		}, diffLoose},
		{"executor accounts none to named", func(o, n *domain.PolicySpec) {
			e := o.Executors["node-1"]
			e.Accounts = nil
			o.Executors["node-1"] = e
		}, diffLoose},
		{"executor providers widened", func(o, n *domain.PolicySpec) {
			e := n.Executors["node-1"]
			e.Providers = []string{"provider-a", "provider-b"}
			n.Executors["node-1"] = e
		}, diffLoose},
		{"executor providers narrowed", func(o, n *domain.PolicySpec) {
			e := n.Executors["node-2"]
			e.Providers = []string{"provider-a"}
			n.Executors["node-2"] = e
		}, diffTight},
		{"executor providers swapped", func(o, n *domain.PolicySpec) {
			e := n.Executors["node-1"]
			e.Providers = []string{"provider-b"}
			n.Executors["node-1"] = e
		}, diffTightLoose},
		{"executor takeover disabled", func(o, n *domain.PolicySpec) {
			e := n.Executors["node-1"]
			e.EnableTakeover = false
			n.Executors["node-1"] = e
		}, diffTight},
		{"executor takeover enabled", func(o, n *domain.PolicySpec) {
			e := n.Executors["node-2"]
			e.EnableTakeover = true
			n.Executors["node-2"] = e
		}, diffLoose},
		{"executor partition cap lowered", func(o, n *domain.PolicySpec) {
			e := n.Executors["node-1"]
			e.PartitionQuotaCap--
			n.Executors["node-1"] = e
		}, diffTight},
		{"executor partition cap raised", func(o, n *domain.PolicySpec) {
			e := n.Executors["node-1"]
			e.PartitionQuotaCap++
			n.Executors["node-1"] = e
		}, diffLoose},

		// Watches: identity, add/remove.
		{"watch removed", func(o, n *domain.PolicySpec) { n.Watches = n.Watches[:1] }, diffTight},
		{"watch added", func(o, n *domain.PolicySpec) {
			w := n.Watches[0]
			w.WatchID = "watch-3"
			w.TargetKey = "event-3"
			n.Watches = append(n.Watches, w)
		}, diffLoose},
		{"watch re-added after removal in prior apply", func(o, n *domain.PolicySpec) {
			// Old policy has no watch-1; the new watch-1 floor is
			// earlier than the original, but with nothing to match
			// against this is an addition, not a floor lowering.
			o.Watches = o.Watches[1:]
			n.Watches[0].FloorAt = floor.Add(-24 * time.Hour)
		}, diffLoose},
		{"watch renamed only", func(o, n *domain.PolicySpec) { n.Watches[0].WatchID = "watch-1-renamed" }, diffLoose},
		{"watch retargeted only", func(o, n *domain.PolicySpec) { n.Watches[0].TargetKey = "event-9" }, diffLoose},
		{"watch provider changed only", func(o, n *domain.PolicySpec) { n.Watches[0].Provider = "provider-b" }, diffLoose},
		{"watch account changed only", func(o, n *domain.PolicySpec) { n.Watches[0].AccountID = "acct-9" }, diffLoose},

		// Watches: matched fields.
		{"watch disabled", func(o, n *domain.PolicySpec) { n.Watches[0].Enabled = false }, diffTight},
		{"watch enabled", func(o, n *domain.PolicySpec) { n.Watches[1].Enabled = true }, diffLoose},
		{"watch mode auto to ask", func(o, n *domain.PolicySpec) { n.Watches[0].Mode = domain.PolicyModeAsk }, diffTight},
		{"watch mode auto to notify", func(o, n *domain.PolicySpec) { n.Watches[0].Mode = domain.PolicyModeNotify }, diffTight},
		{"watch mode notify to ask", func(o, n *domain.PolicySpec) { n.Watches[1].Mode = domain.PolicyModeAsk }, diffLoose},
		{"watch mode notify to auto", func(o, n *domain.PolicySpec) { n.Watches[1].Mode = domain.PolicyModeAuto }, diffLoose},
		{"watch mode to invalid", func(o, n *domain.PolicySpec) { n.Watches[0].Mode = "bogus" }, diffTight},
		{"watch floor raised", func(o, n *domain.PolicySpec) {
			n.Watches[0].FloorAt = floor.Add(time.Hour)
		}, diffTight},
		{"watch floor lowered", func(o, n *domain.PolicySpec) {
			n.Watches[0].FloorAt = floor.Add(-time.Hour)
		}, diffFloor},
		{"watch change risk off", func(o, n *domain.PolicySpec) { n.Watches[0].AllowChangeRisk = false }, diffTight},
		{"watch change risk on", func(o, n *domain.PolicySpec) { n.Watches[1].AllowChangeRisk = true }, diffLoose},
		{"watch alert only on", func(o, n *domain.PolicySpec) { n.Watches[0].AlertOnly = true }, diffTight},
		{"watch alert only off", func(o, n *domain.PolicySpec) { o.Watches[0].AlertOnly = true }, diffLoose},
		{"watch requires takeover on", func(o, n *domain.PolicySpec) { n.Watches[1].RequiresTakeover = true }, diffTight},
		{"watch requires takeover off", func(o, n *domain.PolicySpec) { n.Watches[0].RequiresTakeover = false }, diffLoose},
		{"watch poll interval raised", func(o, n *domain.PolicySpec) { n.Watches[0].PollIntervalSeconds = 60 }, diffLoose},
		{"watch poll interval lowered", func(o, n *domain.PolicySpec) { n.Watches[0].PollIntervalSeconds = 15 }, diffLoose},
		{"watch min interval changed", func(o, n *domain.PolicySpec) { n.Watches[0].MinIntervalSeconds = 5 }, diffLoose},
		{"watch preheat changed", func(o, n *domain.PolicySpec) { n.Watches[0].PreheatSeconds = 600 }, diffLoose},
		{"watch preheat interval changed", func(o, n *domain.PolicySpec) { n.Watches[0].PreheatIntervalSecs = 30 }, diffLoose},
		{"watch window changed", func(o, n *domain.PolicySpec) {
			n.Watches[0].Window = &domain.ScheduleWindow{StartUTC: floor, EndUTC: floor.Add(2 * time.Hour)}
		}, diffLoose},
		{"watch window added", func(o, n *domain.PolicySpec) { o.Watches[0].Window = nil }, diffLoose},
		{"watch window removed", func(o, n *domain.PolicySpec) { n.Watches[0].Window = nil }, diffLoose},
		{"watch secret ref changed", func(o, n *domain.PolicySpec) {
			n.Watches[0].SecretRef = "ref:provider-a-login-v2"
		}, diffLoose},
		{"watch secret ref cleared", func(o, n *domain.PolicySpec) { n.Watches[0].SecretRef = "" }, diffLoose},
		{"watch domains shrunk", func(o, n *domain.PolicySpec) {
			n.Watches[0].AllowedDomains = []string{"example.invalid"}
		}, diffTight},
		{"watch domains grown", func(o, n *domain.PolicySpec) {
			n.Watches[0].AllowedDomains = []string{"example.invalid", "api.example.invalid", "cdn.example.invalid"}
		}, diffLoose},
		{"watch domains swapped", func(o, n *domain.PolicySpec) {
			n.Watches[0].AllowedDomains = []string{"example.invalid", "cdn.example.invalid"}
		}, diffTightLoose},
		{"watch global quota cap lowered", func(o, n *domain.PolicySpec) { n.Watches[0].GlobalQuotaCap = 4 }, diffTight},
		{"watch global quota cap raised", func(o, n *domain.PolicySpec) { n.Watches[0].GlobalQuotaCap = 6 }, diffLoose},
		{"watch global quota cap imposed from unlimited", func(o, n *domain.PolicySpec) {
			o.Watches[0].GlobalQuotaCap = 0
		}, diffTight},
		{"watch global quota cap removed to unlimited", func(o, n *domain.PolicySpec) {
			n.Watches[0].GlobalQuotaCap = 0
		}, diffLoose},
		{"watch global quota cap negative", func(o, n *domain.PolicySpec) { n.Watches[0].GlobalQuotaCap = -1 }, diffTight},
		{"watch quota window kind changed", func(o, n *domain.PolicySpec) {
			n.Watches[0].QuotaWindowKind = domain.WindowKindUTCDay
		}, diffTight},

		// Mixed classifications.
		{"tightening plus loosening", func(o, n *domain.PolicySpec) {
			n.PartitionTTLSeconds = 60
			n.Watches[0].PollIntervalSeconds = 60
		}, diffTightLoose},
		{"tightening plus floor lowered", func(o, n *domain.PolicySpec) {
			n.PartitionTTLSeconds = 60
			n.Watches[0].FloorAt = floor.Add(-time.Hour)
		}, diffTightFloor},
		{"loosening plus floor lowered", func(o, n *domain.PolicySpec) {
			n.Watches[0].PollIntervalSeconds = 60
			n.Watches[0].FloorAt = floor.Add(-time.Hour)
		}, diffLooseFloor},
	}

	for _, tc := range cases {
		oldPol := basePolicy()
		newPol := clonePolicy(oldPol)
		tc.mutate(oldPol, newPol)
		if got := policy.ClassifyDiff(oldPol, newPol); got != tc.want {
			t.Errorf("%s: got %+v want %+v", tc.name, got, tc.want)
		}
	}
	t.Logf("taxonomy cases: %d", len(cases))
}

// TestRenameWatchIDWithLowerFloorStillTriggersPendingAckAll is the
// R5-2b rename-bypass case: renaming watch_id on the same
// (provider, account_id, target_key) with an earlier floor must
// set FloorLowered (pending_ack_all), and must not set
// IsTightening, which would make ApplyPolicy reject the change as
// mixed instead of pending it.
func TestRenameWatchIDWithLowerFloorStillTriggersPendingAckAll(t *testing.T) {
	oldPol := basePolicy()
	floor := oldPol.Watches[0].FloorAt

	newPol := clonePolicy(oldPol)
	newPol.Watches[0].WatchID = "watch-1-renamed"
	newPol.Watches[0].FloorAt = floor.Add(-time.Hour)
	got := policy.ClassifyDiff(oldPol, newPol)
	if !got.FloorLowered {
		t.Errorf("rename + lower floor: FloorLowered=false, got %+v", got)
	}
	if got.IsTightening {
		t.Errorf("rename + lower floor: IsTightening=true would trigger mixed rejection, got %+v", got)
	}

	// Rename with the same floor is a plain loosening; rename with
	// a raised floor tightens and does not pend.
	newPol = clonePolicy(oldPol)
	newPol.Watches[0].WatchID = "watch-1-renamed"
	if got := policy.ClassifyDiff(oldPol, newPol); got != diffLoose {
		t.Errorf("rename same floor: got %+v want %+v", got, diffLoose)
	}
	newPol.Watches[0].FloorAt = floor.Add(time.Hour)
	if got := policy.ClassifyDiff(oldPol, newPol); got != diffTightLoose {
		t.Errorf("rename raised floor: got %+v want %+v", got, diffTightLoose)
	}
}

// TestClassifyDiffAmbiguousDoubleMatchStrictest covers a new watch
// whose WatchID matches one old watch and whose triple matches
// another: it is classified against both, and neither old watch
// counts as removed.
func TestClassifyDiffAmbiguousDoubleMatchStrictest(t *testing.T) {
	oldPol := basePolicy()
	// Make watch-2 identical to watch-1 except identity, so a new
	// watch carrying watch-1's ID and watch-2's triple differs
	// from each old watch only in identity.
	oldPol.Watches[1] = oldPol.Watches[0]
	oldPol.Watches[1].WatchID = "watch-2"
	oldPol.Watches[1].TargetKey = "event-2"

	newPol := clonePolicy(oldPol)
	newPol.Watches = newPol.Watches[:1]
	newPol.Watches[0].TargetKey = "event-2" // ID matches watch-1, triple matches watch-2
	if got := policy.ClassifyDiff(oldPol, newPol); got != diffLoose {
		t.Errorf("double match identity only: got %+v want %+v (no removal tightening)", got, diffLoose)
	}

	// Lower the floor below watch-2's but keep it above watch-1's:
	// matched against both, the lowering against watch-2 must
	// still pend, and the raise against watch-1 must tighten.
	oldPol.Watches[1].FloorAt = oldPol.Watches[0].FloorAt.Add(24 * time.Hour)
	newPol = clonePolicy(oldPol)
	newPol.Watches = newPol.Watches[:1]
	newPol.Watches[0].TargetKey = "event-2"
	newPol.Watches[0].FloorAt = oldPol.Watches[0].FloorAt.Add(12 * time.Hour)
	if got := policy.ClassifyDiff(oldPol, newPol); got != diffAll {
		t.Errorf("double match floor between: got %+v want %+v", got, diffAll)
	}
}

func TestClassifyDiffNilPolicies(t *testing.T) {
	if got := policy.ClassifyDiff(nil, nil); got != diffNone {
		t.Errorf("nil/nil: got %+v want %+v", got, diffNone)
	}
	if got := policy.ClassifyDiff(nil, basePolicy()); got != diffLoose {
		t.Errorf("nil/new: got %+v want %+v", got, diffLoose)
	}
	if got := policy.ClassifyDiff(basePolicy(), nil); got != diffTight {
		t.Errorf("old/nil: got %+v want %+v", got, diffTight)
	}
	empty := &domain.PolicySpec{DefaultMode: domain.PolicyModeNotify}
	if got := policy.ClassifyDiff(empty, clonePolicy(empty)); got != diffNone {
		t.Errorf("empty/empty: got %+v want %+v", got, diffNone)
	}
}

func TestValidatePartitionQuotas(t *testing.T) {
	if err := policy.ValidatePartitionQuotas(basePolicy()); err != nil {
		t.Fatalf("base policy quotas: %v", err)
	}
	if err := policy.ValidatePartitionQuotas(&domain.PolicySpec{}); err != nil {
		t.Fatalf("empty policy quotas: %v", err)
	}
	if err := policy.ValidatePartitionQuotas(nil); err == nil {
		t.Error("nil policy: want error")
	}

	cases := []struct {
		name    string
		mutate  func(*domain.PolicySpec)
		wantErr bool
	}{
		{"eligible sum exceeds global cap", func(p *domain.PolicySpec) {
			e := p.Executors["node-1"]
			e.PartitionQuotaCap = 3 // 3 + 3 (wildcard node-2) > 5
			p.Executors["node-1"] = e
		}, true},
		{"eligible sum exactly global cap", func(p *domain.PolicySpec) {}, false},
		{"ineligible executor cap not counted", func(p *domain.PolicySpec) {
			e := p.Executors["node-1"]
			e.Accounts = []string{"acct-9"}
			e.PartitionQuotaCap = 100
			p.Executors["node-1"] = e
		}, false},
		{"provider mismatch not counted", func(p *domain.PolicySpec) {
			e := p.Executors["node-1"]
			e.Providers = []string{"provider-b"} // account acct-1 matches no provider-b watch
			e.PartitionQuotaCap = 100
			p.Executors["node-1"] = e
		}, false},
		{"zero global cap is unlimited", func(p *domain.PolicySpec) {
			p.Watches[0].GlobalQuotaCap = 0
			p.Watches[1].GlobalQuotaCap = 0
			e := p.Executors["node-1"]
			e.PartitionQuotaCap = math.MaxInt64
			p.Executors["node-1"] = e
		}, false},
		{"negative global cap", func(p *domain.PolicySpec) {
			p.Watches[0].GlobalQuotaCap = -1
		}, true},
		{"negative partition cap", func(p *domain.PolicySpec) {
			e := p.Executors["node-1"]
			e.PartitionQuotaCap = -1
			p.Executors["node-1"] = e
		}, true},
		{"negative partition cap on ineligible executor", func(p *domain.PolicySpec) {
			p.Executors["node-9"] = domain.ExecutorPolicy{
				PrincipalID: "exec-9", NodeID: "node-9",
				Accounts: []string{"acct-9"}, Providers: []string{"provider-z"},
				PartitionQuotaCap: -1,
			}
		}, true},
		{"sum overflow fails closed", func(p *domain.PolicySpec) {
			p.Watches[0].GlobalQuotaCap = math.MaxInt64
			e := p.Executors["node-1"]
			e.PartitionQuotaCap = math.MaxInt64
			p.Executors["node-1"] = e
			e = p.Executors["node-2"]
			e.PartitionQuotaCap = 1
			p.Executors["node-2"] = e
		}, true},
		{"single max cap exactly at global cap", func(p *domain.PolicySpec) {
			p.Watches[0].GlobalQuotaCap = math.MaxInt64
			p.Watches[1].GlobalQuotaCap = 0
			e := p.Executors["node-1"]
			e.PartitionQuotaCap = math.MaxInt64
			p.Executors["node-1"] = e
			e = p.Executors["node-2"]
			e.PartitionQuotaCap = 0
			p.Executors["node-2"] = e
		}, false},
	}
	for _, tc := range cases {
		p := basePolicy()
		tc.mutate(p)
		err := policy.ValidatePartitionQuotas(p)
		if tc.wantErr && err == nil {
			t.Errorf("%s: want error, got nil", tc.name)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("%s: want nil, got %v", tc.name, err)
		}
	}
}
