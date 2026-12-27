package obs

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"slot-sniper/internal/domain"
)

// All secret-looking strings in this file are obviously fake canaries.
const (
	canary1 = "FAKE-CANARY-SECRET-0001"
	canary2 = "FAKE-CANARY-SECRET-0002"
	canary3 = "FAKE-CANARY-SECRET-0003"
	canary4 = "FAKE-CANARY-SECRET-0004"
)

func assertNotContains(t *testing.T, s string, substrings ...string) {
	t.Helper()
	for _, sub := range substrings {
		if strings.Contains(s, sub) {
			t.Errorf("output contains forbidden substring %q:\n%s", sub, s)
		}
	}
}

func assertContains(t *testing.T, s string, substrings ...string) {
	t.Helper()
	for _, sub := range substrings {
		if !strings.Contains(s, sub) {
			t.Errorf("output missing expected substring %q:\n%s", sub, s)
		}
	}
}

func TestRedactorScrubRegisteredSecret(t *testing.T) {
	r := NewRedactor(canary1)
	got := r.ScrubString("prefix " + canary1 + " middle " + canary1 + " suffix")
	want := "prefix [REDACTED] middle [REDACTED] suffix"
	if got != want {
		t.Errorf("ScrubString = %q, want %q", got, want)
	}
	if got := r.ScrubString("nothing sensitive here"); got != "nothing sensitive here" {
		t.Errorf("ScrubString altered benign string: %q", got)
	}
}

func TestRedactorOverlappingSecretsScrubLongestFirst(t *testing.T) {
	r := NewRedactor()
	r.RegisterSecret("FAKE-CANARY")
	r.RegisterSecret("FAKE-CANARY-LONG-VALUE")
	got := r.ScrubString("value=FAKE-CANARY-LONG-VALUE end")
	if got != "value=[REDACTED] end" {
		t.Errorf("ScrubString = %q, want longest secret fully scrubbed", got)
	}
}

func TestRedactorEmptySecretIsNoOp(t *testing.T) {
	r := NewRedactor("")
	r.RegisterSecret("")
	if got := r.ScrubString("hello world"); got != "hello world" {
		t.Errorf("empty secret registration altered string: %q", got)
	}

	var buf bytes.Buffer
	logger := NewLogger(&buf, slog.LevelInfo, r)
	logger.Info("hello", slog.String("greeting", "hello world"), slog.String("empty", ""))
	out := buf.String()
	assertContains(t, out, `"greeting":"hello world"`, `"empty":""`)
	assertNotContains(t, out, "[REDACTED]")
}

func TestRedactorPatternScrubbing(t *testing.T) {
	r := NewRedactor()
	cases := []struct {
		in      string
		forbid  string
		wantSub string
	}{
		{"Authorization: Bearer " + canary1, canary1, "Authorization: [REDACTED]"},
		{"sent Bearer " + canary2 + " upstream", canary2, "Bearer [REDACTED] upstream"},
		{"key tskey-" + canary3 + " loaded", canary3, "[REDACTED] loaded"},
		{"Cookie: session=" + canary4, canary4, "Cookie: [REDACTED]"},
		{"Set-Cookie: session=" + canary4 + "; Path=/", canary4, "Set-Cookie: [REDACTED]"},
		{"open https://login.tailscale.com/a/" + canary1 + " to claim", canary1, "open [REDACTED] to claim"},
		{"login_url=https://login.tailscale.com/a/" + canary2, canary2, "[REDACTED]"},
		{"login_url: " + canary3, canary3, "login_url: [REDACTED]"},
		{`"login_url": "` + canary4 + `"`, canary4, `"login_url": "[REDACTED]"`},
	}
	for _, tc := range cases {
		got := r.ScrubString(tc.in)
		assertNotContains(t, got, tc.forbid)
		assertContains(t, got, tc.wantSub)
	}
}

func TestLoggerSensitiveKeys(t *testing.T) {
	keys := []string{
		"password",
		"user_password",
		"access_token",
		"accessToken",
		"refresh-token",
		"clientSecret",
		"secret",
		"cookie",
		"Set-Cookie",
		"Authorization",
		"auth_key",
		"authKey",
		"api_key",
		"session",
		"session_id",
		"credential",
		"credentials",
		"login_url",
		"loginUrl",
		"loginURL",
		"login-url",
		"tailscale_login_url",
	}
	for _, key := range keys {
		var buf bytes.Buffer
		logger := NewLogger(&buf, slog.LevelInfo, NewRedactor())
		logger.Info("attempt", slog.String(key, canary1), slog.String("benign", "visible-value"))
		out := buf.String()
		assertNotContains(t, out, canary1)
		assertContains(t, out, "[REDACTED]", "visible-value")
	}
}

func TestLoggerBenignKeysNotRedacted(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, slog.LevelInfo, NewRedactor())
	logger.Info("attempt",
		slog.String("author", "visible-author"),
		slog.String("tokenizer", "visible-tokenizer"),
		slog.String("secretary", "visible-secretary"),
		slog.Int("attempt_count", 3),
	)
	out := buf.String()
	assertContains(t, out, "visible-author", "visible-tokenizer", "visible-secretary", `"attempt_count":3`)
	assertNotContains(t, out, "[REDACTED]")
}

func TestLoggerNestedGroupRedaction(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, slog.LevelInfo, NewRedactor())
	logger.Info("nested",
		slog.Group("outer",
			slog.Group("inner",
				slog.String("password", canary1),
				slog.String("note", "keep-me"),
			),
			slog.String("token", canary2),
		),
		// A sensitive group name redacts every descendant, even under
		// benign leaf keys.
		slog.Group("session",
			slog.String("value", canary3),
			slog.Group("deeper", slog.String("value", canary4)),
		),
	)
	out := buf.String()
	assertNotContains(t, out, canary1, canary2, canary3, canary4)
	assertContains(t, out, "keep-me", "[REDACTED]")

	var decoded map[string]any
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("log line is not valid JSON: %v\n%s", err, out)
	}
	outer, ok := decoded["outer"].(map[string]any)
	if !ok {
		t.Fatalf("outer group missing or wrong type: %v", decoded["outer"])
	}
	inner, ok := outer["inner"].(map[string]any)
	if !ok {
		t.Fatalf("inner group missing or wrong type: %v", outer["inner"])
	}
	if inner["password"] != "[REDACTED]" || inner["note"] != "keep-me" {
		t.Errorf("inner group = %v, want password redacted and note preserved", inner)
	}
}

func TestLoggerWithAttrsAndWithGroupRedaction(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, slog.LevelInfo, NewRedactor())
	logger.With(slog.String("password", canary1)).Info("with-attrs")
	logger.With(slog.Group("credentials", slog.String("value", canary2))).Info("with-group-attr")
	logger.WithGroup("auth").Info("with-group", slog.String("value", canary3))
	logger.WithGroup("request").Info("benign-group", slog.String("path", "/visible-path"))
	out := buf.String()
	assertNotContains(t, out, canary1, canary2, canary3)
	assertContains(t, out, "[REDACTED]", "/visible-path")
}

func TestLoggerRegisteredSecretInMessageAndBenignField(t *testing.T) {
	redactor := NewRedactor()
	var buf bytes.Buffer
	logger := NewLogger(&buf, slog.LevelInfo, redactor)
	// Registration after logger creation must affect later log lines:
	// the logger and caller share the same Redactor.
	redactor.RegisterSecret(canary1)
	logger.Info("resolved credential "+canary1+" for provider",
		slog.String("note", "saw "+canary1+" in response"),
		slog.String("provider", "visible-provider"),
	)
	out := buf.String()
	assertNotContains(t, out, canary1)
	assertContains(t, out, "[REDACTED]", "visible-provider")
}

func TestLoggerPatternValuesRedactedWholesale(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, slog.LevelInfo, NewRedactor())
	logger.Info("headers",
		slog.String("note_a", "Bearer "+canary1),
		slog.String("note_b", "tskey-"+canary2),
		slog.String("note_c", "Cookie: session="+canary3),
		slog.String("note_d", "Authorization: Basic "+canary4),
	)
	out := buf.String()
	assertNotContains(t, out, canary1, canary2, canary3, canary4)
}

func TestLoggerAnyValuesScrubbed(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, slog.LevelInfo, NewRedactor(canary1))
	logger.Info("any-values",
		slog.Any("params", map[string]any{"note": "value " + canary1}),
		slog.Any("creds", map[string]any{"password": canary2}),
		slog.Any("error", errors.New("dial failed using "+canary1)),
		slog.Any("raw", []byte("bytes "+canary1)),
		slog.Any("benign", map[string]any{"region": "visible-region"}),
	)
	out := buf.String()
	assertNotContains(t, out, canary1, canary2)
	assertContains(t, out, "visible-region", "[REDACTED]")
}

func TestNewLoggerNilArguments(t *testing.T) {
	logger := NewLogger(nil, slog.LevelInfo, nil)
	logger.Info("discarded", slog.String("password", canary1))
}

func TestRedactorConcurrentRegisterAndScrub(t *testing.T) {
	r := NewRedactor()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			secret := fmt.Sprintf("FAKE-CANARY-CONCURRENT-%d", i)
			for j := 0; j < 200; j++ {
				r.RegisterSecret(secret)
				if got := r.ScrubString("value " + secret); strings.Contains(got, secret) {
					t.Errorf("registered secret survived scrub: %q", got)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}

// Snapshot JSON mirror types for assertions.
type pollJSON struct {
	Provider string `json:"provider"`
	Verdict  string `json:"verdict"`
	Count    int64  `json:"count"`
}

type tierJSON struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Count int64  `json:"count"`
}

type leaseJSON struct {
	Op    string `json:"op"`
	OK    bool   `json:"ok"`
	Count int64  `json:"count"`
}

type bucketJSON struct {
	LE    string `json:"le"`
	Count int64  `json:"count"`
}

type humanWaitJSON struct {
	Provider   string       `json:"provider"`
	Count      int64        `json:"count"`
	SumSeconds float64      `json:"sum_seconds"`
	Buckets    []bucketJSON `json:"buckets"`
}

type sqliteWriteJSON struct {
	Op         string       `json:"op"`
	Count      int64        `json:"count"`
	SumSeconds float64      `json:"sum_seconds"`
	Buckets    []bucketJSON `json:"buckets"`
}

type agentCostJSON struct {
	Provider string `json:"provider"`
	Micros   int64  `json:"micros"`
}

type snapshotJSON struct {
	PollTotal            []pollJSON        `json:"poll_total"`
	TierEscalationsTotal []tierJSON        `json:"tier_escalations_total"`
	LeaseOpsTotal        []leaseJSON       `json:"lease_ops_total"`
	HumanWaitSeconds     []humanWaitJSON   `json:"human_wait_seconds"`
	SQLiteWriteSeconds   []sqliteWriteJSON `json:"sqlite_write_seconds"`
	AgentCostMicrosTotal []agentCostJSON   `json:"agent_cost_micros_total"`
	OutboxPending        int64             `json:"outbox_pending"`
	ExecutorBatchesTotal int64             `json:"executor_batches_total"`
}

func decodeSnapshot(t *testing.T, m *Metrics) snapshotJSON {
	t.Helper()
	raw, err := m.SnapshotJSON()
	if err != nil {
		t.Fatalf("SnapshotJSON error: %v", err)
	}
	var snap snapshotJSON
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("SnapshotJSON is not valid JSON: %v\n%s", err, raw)
	}
	return snap
}

func prometheusText(t *testing.T, m *Metrics) string {
	t.Helper()
	var buf bytes.Buffer
	if err := m.WritePrometheus(&buf); err != nil {
		t.Fatalf("WritePrometheus error: %v", err)
	}
	return buf.String()
}

func TestMetricsBasicSnapshot(t *testing.T) {
	m := NewMetrics([]string{"weversejp", "concurrent-provider"})
	m.IncPoll("weversejp", domain.ObserveOpenReservable)
	m.IncPoll("weversejp", domain.ObserveOpenReservable)
	m.IncPoll("weversejp", domain.ObserveSoldOut)
	m.IncTierEscalation(domain.TierDeterministic, domain.TierAgentStep)
	m.IncLeaseOp("claim", true)
	m.IncLeaseOp("claim", false)
	m.IncLeaseOp("claim", false)
	m.AddAgentCostMicros("weversejp", 1500)
	m.AddAgentCostMicros("weversejp", 500)
	m.SetOutboxPending(7)

	snap := decodeSnapshot(t, m)
	if len(snap.PollTotal) != 2 {
		t.Fatalf("poll series = %v, want 2", snap.PollTotal)
	}
	// Sorted by provider then verdict: open_reservable before sold_out.
	if snap.PollTotal[0].Verdict != "open_reservable" || snap.PollTotal[0].Count != 2 {
		t.Errorf("poll[0] = %+v, want open_reservable x2", snap.PollTotal[0])
	}
	if snap.PollTotal[1].Verdict != "sold_out" || snap.PollTotal[1].Count != 1 {
		t.Errorf("poll[1] = %+v, want sold_out x1", snap.PollTotal[1])
	}
	if len(snap.TierEscalationsTotal) != 1 ||
		snap.TierEscalationsTotal[0].From != "deterministic" ||
		snap.TierEscalationsTotal[0].To != "agent_step" ||
		snap.TierEscalationsTotal[0].Count != 1 {
		t.Errorf("tier escalations = %v", snap.TierEscalationsTotal)
	}
	if len(snap.LeaseOpsTotal) != 2 {
		t.Fatalf("lease series = %v, want 2", snap.LeaseOpsTotal)
	}
	if len(snap.AgentCostMicrosTotal) != 1 || snap.AgentCostMicrosTotal[0].Micros != 2000 {
		t.Errorf("agent cost = %v, want 2000 micros", snap.AgentCostMicrosTotal)
	}
	if snap.OutboxPending != 7 {
		t.Errorf("outbox pending = %d, want 7", snap.OutboxPending)
	}
	// Empty families are arrays, not null.
	raw, err := m.SnapshotJSON()
	if err != nil {
		t.Fatalf("SnapshotJSON error: %v", err)
	}
	assertContains(t, string(raw), `"human_wait_seconds":[]`, `"sqlite_write_seconds":[]`)
	assertNotContains(t, string(raw), "null")
}

func TestMetricsHumanWaitNegativeClamp(t *testing.T) {
	m := NewMetrics([]string{"weversejp", "concurrent-provider"})
	m.ObserveHumanWait("weversejp", -time.Minute) // clamped to 0
	m.ObserveHumanWait("weversejp", 30*time.Second)
	m.ObserveHumanWait("weversejp", 48*time.Hour) // clamped to 24h

	snap := decodeSnapshot(t, m)
	if len(snap.HumanWaitSeconds) != 1 {
		t.Fatalf("human wait series = %v, want 1", snap.HumanWaitSeconds)
	}
	series := snap.HumanWaitSeconds[0]
	if series.Count != 3 {
		t.Errorf("count = %d, want 3 (clamped observations still count)", series.Count)
	}
	wantSum := float64(24*time.Hour+30*time.Second) / float64(time.Second)
	if series.SumSeconds != wantSum {
		t.Errorf("sum_seconds = %v, want %v", series.SumSeconds, wantSum)
	}
	buckets := make(map[string]int64, len(series.Buckets))
	var prev int64
	for _, bucket := range series.Buckets {
		if bucket.Count < prev {
			t.Errorf("bucket counts not cumulative-monotonic: %v", series.Buckets)
		}
		prev = bucket.Count
		buckets[bucket.LE] = bucket.Count
	}
	if buckets["5"] != 1 {
		t.Errorf("le=5 bucket = %d, want 1 (the clamped-to-zero wait)", buckets["5"])
	}
	if buckets["30"] != 2 {
		t.Errorf("le=30 bucket = %d, want 2", buckets["30"])
	}
	if buckets["+Inf"] != 3 {
		t.Errorf("+Inf bucket = %d, want 3", buckets["+Inf"])
	}
}

func TestMetricsSQLiteWriteAndClamps(t *testing.T) {
	m := NewMetrics([]string{"weversejp", "concurrent-provider"})
	m.ObserveSQLiteWrite("claim", -time.Second) // clamped to 0
	m.ObserveSQLiteWrite("claim", 3*time.Millisecond)
	m.AddAgentCostMicros("weversejp", -100) // clamped to 0
	m.SetOutboxPending(-5)                  // clamped to 0

	snap := decodeSnapshot(t, m)
	if len(snap.SQLiteWriteSeconds) != 1 || snap.SQLiteWriteSeconds[0].Count != 2 {
		t.Fatalf("sqlite write series = %v, want one series count 2", snap.SQLiteWriteSeconds)
	}
	if got := snap.SQLiteWriteSeconds[0].SumSeconds; got != 0.003 {
		t.Errorf("sqlite sum_seconds = %v, want 0.003", got)
	}
	if len(snap.AgentCostMicrosTotal) != 1 || snap.AgentCostMicrosTotal[0].Micros != 0 {
		t.Errorf("agent cost = %v, want clamped to 0", snap.AgentCostMicrosTotal)
	}
	if snap.OutboxPending != 0 {
		t.Errorf("outbox pending = %d, want clamped to 0", snap.OutboxPending)
	}
}

func TestMetricsInvalidEnumLabelsBecomeUnknown(t *testing.T) {
	m := NewMetrics([]string{"weversejp", "concurrent-provider"})
	m.IncPoll("weversejp", domain.ObserveVerdict("bogus-verdict"))
	m.IncPoll("weversejp", domain.ObserveVerdict(""))
	m.IncTierEscalation(domain.Tier("bogus-from"), domain.Tier("bogus-to"))
	// Valid enum values keep their own labels alongside "unknown".
	m.IncPoll("weversejp", domain.ObserveSoldOut)
	m.IncTierEscalation(domain.TierDeterministic, domain.Tier("bogus-to"))

	snap := decodeSnapshot(t, m)
	verdicts := make(map[string]int64, len(snap.PollTotal))
	for _, series := range snap.PollTotal {
		verdicts[series.Verdict] = series.Count
	}
	if verdicts[unknownLabel] != 2 || verdicts["sold_out"] != 1 || len(verdicts) != 2 {
		t.Errorf("poll verdicts = %v, want unknown x2 + sold_out x1 (PLAN: invalid enum -> unknown)", verdicts)
	}
	if len(snap.TierEscalationsTotal) != 2 {
		t.Fatalf("tier series = %v, want 2", snap.TierEscalationsTotal)
	}
	for _, series := range snap.TierEscalationsTotal {
		if series.To != unknownLabel {
			t.Errorf("tier series = %+v, want to=unknown", series)
		}
		if series.From != unknownLabel && series.From != "deterministic" {
			t.Errorf("tier series = %+v, want from=unknown or deterministic", series)
		}
	}
	out := prometheusText(t, m)
	assertContains(t, out, `verdict="unknown"`, `to="unknown"`)
	assertNotContains(t, out, "bogus")
}

func TestMetricsProviderAllowlistNoFirstCome(t *testing.T) {
	// Only "weversejp" is registered. The very first observation of an
	// unregistered provider must already land in "other": no first-come
	// admission, however few distinct providers have been seen.
	m := NewMetrics([]string{"weversejp"})
	m.IncPoll("unregistered-first", domain.ObserveSoldOut)
	m.IncPoll("weversejp", domain.ObserveSoldOut)
	m.ObserveHumanWait("unregistered-first", time.Second)
	m.AddAgentCostMicros("unregistered-first", 10)

	snap := decodeSnapshot(t, m)
	if len(snap.PollTotal) != 2 {
		t.Fatalf("poll series = %v, want weversejp + other", snap.PollTotal)
	}
	for _, series := range snap.PollTotal {
		if series.Provider != "weversejp" && series.Provider != otherLabel {
			t.Errorf("unregistered provider admitted as label %q", series.Provider)
		}
	}
	if len(snap.HumanWaitSeconds) != 1 || snap.HumanWaitSeconds[0].Provider != otherLabel {
		t.Errorf("human wait series = %v, want provider=other", snap.HumanWaitSeconds)
	}
	if len(snap.AgentCostMicrosTotal) != 1 || snap.AgentCostMicrosTotal[0].Provider != otherLabel {
		t.Errorf("agent cost series = %v, want provider=other", snap.AgentCostMicrosTotal)
	}
	assertNotContains(t, prometheusText(t, m), "unregistered-first")

	// Many distinct unregistered providers still collapse to one series,
	// and invalid label values never appear verbatim.
	const distinct = 100
	for i := 0; i < distinct; i++ {
		m.IncPoll(fmt.Sprintf("provider-%02d", i), domain.ObserveSoldOut)
	}
	m.IncPoll(`bad"provider`, domain.ObserveSoldOut)
	m.IncPoll("bad provider", domain.ObserveSoldOut)
	m.IncPoll("bad\nprovider", domain.ObserveSoldOut)
	m.IncPoll(strings.Repeat("x", maxLabelValueLen+1), domain.ObserveSoldOut)
	m.IncPoll("", domain.ObserveSoldOut)

	snap = decodeSnapshot(t, m)
	if len(snap.PollTotal) != 2 {
		t.Errorf("poll series = %v, want exactly weversejp + other", snap.PollTotal)
	}
	var total, otherCount int64
	for _, series := range snap.PollTotal {
		total += series.Count
		if series.Provider == otherLabel {
			otherCount = series.Count
		}
		if !validLabelValue(series.Provider) {
			t.Errorf("admitted invalid provider label %q", series.Provider)
		}
	}
	if total != distinct+7 {
		t.Errorf("total poll count = %d, want %d (nothing dropped, only relabeled)", total, distinct+7)
	}
	if otherCount != distinct+6 {
		t.Errorf("other count = %d, want %d", otherCount, distinct+6)
	}
	out := prometheusText(t, m)
	assertNotContains(t, out, "provider-00", "provider-50", "provider-99", `bad"provider`, "bad provider")
	assertContains(t, out, `provider="other"`, `provider="weversejp"`)

	// No allowlist at all: every provider is "other", including ones
	// that would be valid label values. Invalid/duplicate/reserved
	// allowlist entries are dropped at construction.
	for _, known := range [][]string{nil, {}, {"other", "bad provider", "", "dup", "dup"}} {
		empty := NewMetrics(known)
		empty.IncPoll("weversejp", domain.ObserveSoldOut)
		emptySnap := decodeSnapshot(t, empty)
		want := otherLabel
		if len(known) > 0 {
			// "dup" was registered (once); weversejp was not.
			empty.IncPoll("dup", domain.ObserveSoldOut)
			emptySnap = decodeSnapshot(t, empty)
			if len(emptySnap.PollTotal) != 2 {
				t.Errorf("known=%v poll series = %v, want dup + other", known, emptySnap.PollTotal)
				continue
			}
		}
		found := false
		for _, series := range emptySnap.PollTotal {
			if series.Provider == want {
				found = true
			}
		}
		if !found {
			t.Errorf("known=%v poll series = %v, want a provider=%s series", known, emptySnap.PollTotal, want)
		}
	}
}

func TestMetricsOpLabelCardinalityBound(t *testing.T) {
	// Op labels have no configured allowlist; admission caps bound them.
	ops := NewMetrics([]string{"weversejp", "concurrent-provider"})
	for i := 0; i < 50; i++ {
		ops.IncLeaseOp(fmt.Sprintf("lease-op-%02d", i), true)
		ops.ObserveSQLiteWrite(fmt.Sprintf("sqlite-op-%02d", i), time.Millisecond)
	}
	opSnap := decodeSnapshot(t, ops)
	if len(opSnap.LeaseOpsTotal) > maxLeaseOpLabels+1 {
		t.Errorf("lease series = %d, want <= %d", len(opSnap.LeaseOpsTotal), maxLeaseOpLabels+1)
	}
	if len(opSnap.SQLiteWriteSeconds) > maxSQLiteOpLabels+1 {
		t.Errorf("sqlite series = %d, want <= %d", len(opSnap.SQLiteWriteSeconds), maxSQLiteOpLabels+1)
	}
}

var (
	promHelpLine   = regexp.MustCompile(`^# HELP [a-z_:][a-z0-9_:]* .+$`)
	promTypeLine   = regexp.MustCompile(`^# TYPE [a-z_:][a-z0-9_:]* (counter|gauge|histogram)$`)
	promSampleLine = regexp.MustCompile(`^[a-z_:][a-z0-9_:]*(\{[a-z_]+="[^"]*"(,[a-z_]+="[^"]*")*\})? [0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)
)

func TestMetricsPrometheusSyntax(t *testing.T) {
	m := NewMetrics([]string{"weversejp", "concurrent-provider"})
	m.IncPoll("weversejp", domain.ObserveOpenReservable)
	m.IncTierEscalation(domain.TierDeterministic, domain.TierHumanPause)
	m.IncLeaseOp("claim", true)
	m.IncLeaseOp("claim", false)
	m.ObserveHumanWait("weversejp", 90*time.Second)
	m.ObserveHumanWait("weversejp", 10*time.Second)
	m.ObserveSQLiteWrite("claim", 2*time.Millisecond)
	m.AddAgentCostMicros("weversejp", 2500)
	m.SetOutboxPending(3)

	out := prometheusText(t, m)
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if promHelpLine.MatchString(line) || promTypeLine.MatchString(line) || promSampleLine.MatchString(line) {
			continue
		}
		t.Errorf("invalid Prometheus exposition line: %q", line)
	}
	assertContains(t, out,
		"# TYPE slot_sniper_poll_total counter",
		`slot_sniper_poll_total{provider="weversejp",verdict="open_reservable"} 1`,
		`slot_sniper_tier_escalations_total{from="deterministic",to="human_pause"} 1`,
		`slot_sniper_lease_ops_total{op="claim",result="ok"} 1`,
		`slot_sniper_lease_ops_total{op="claim",result="error"} 1`,
		"# TYPE slot_sniper_human_wait_seconds histogram",
		`slot_sniper_human_wait_seconds_bucket{provider="weversejp",le="60"} 1`,
		`slot_sniper_human_wait_seconds_bucket{provider="weversejp",le="120"} 2`,
		`slot_sniper_human_wait_seconds_bucket{provider="weversejp",le="+Inf"} 2`,
		`slot_sniper_human_wait_seconds_sum{provider="weversejp"} 100`,
		`slot_sniper_human_wait_seconds_count{provider="weversejp"} 2`,
		"# TYPE slot_sniper_sqlite_write_seconds histogram",
		`slot_sniper_sqlite_write_seconds_count{op="claim"} 1`,
		`slot_sniper_agent_cost_micros_total{provider="weversejp"} 2500`,
		"# TYPE slot_sniper_outbox_pending gauge",
		"slot_sniper_outbox_pending 3",
	)
	if !strings.HasSuffix(out, "\n") {
		t.Error("Prometheus output does not end with newline")
	}
}

func TestMetricsPrometheusEmptyRegistry(t *testing.T) {
	out := prometheusText(t, NewMetrics([]string{"weversejp", "concurrent-provider"}))
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if promHelpLine.MatchString(line) || promTypeLine.MatchString(line) || promSampleLine.MatchString(line) {
			continue
		}
		t.Errorf("invalid Prometheus exposition line for empty registry: %q", line)
	}
	assertContains(t, out, "slot_sniper_outbox_pending 0")
}

func TestMetricsConcurrencySmoke(t *testing.T) {
	m := NewMetrics([]string{"weversejp", "concurrent-provider"})
	const goroutines = 8
	const iterations = 500
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				m.IncPoll("concurrent-provider", domain.ObserveSoldOut)
				m.ObserveHumanWait("concurrent-provider", time.Second)
				m.IncLeaseOp("claim", true)
				m.AddAgentCostMicros("concurrent-provider", 2)
				if i%100 == 0 {
					if _, err := m.SnapshotJSON(); err != nil {
						t.Errorf("concurrent SnapshotJSON error: %v", err)
						return
					}
					var buf bytes.Buffer
					if err := m.WritePrometheus(&buf); err != nil {
						t.Errorf("concurrent WritePrometheus error: %v", err)
						return
					}
				}
			}
		}()
	}
	wg.Wait()

	want := int64(goroutines * iterations)
	snap := decodeSnapshot(t, m)
	if len(snap.PollTotal) != 1 || snap.PollTotal[0].Count != want {
		t.Errorf("poll series = %v, want one series count %d", snap.PollTotal, want)
	}
	if len(snap.HumanWaitSeconds) != 1 || snap.HumanWaitSeconds[0].Count != want {
		t.Errorf("human wait series = %v, want count %d", snap.HumanWaitSeconds, want)
	}
	if len(snap.HumanWaitSeconds) == 1 && snap.HumanWaitSeconds[0].SumSeconds != float64(want) {
		t.Errorf("human wait sum = %v, want %v", snap.HumanWaitSeconds[0].SumSeconds, float64(want))
	}
	if len(snap.LeaseOpsTotal) != 1 || snap.LeaseOpsTotal[0].Count != want {
		t.Errorf("lease series = %v, want count %d", snap.LeaseOpsTotal, want)
	}
	if len(snap.AgentCostMicrosTotal) != 1 || snap.AgentCostMicrosTotal[0].Micros != 2*want {
		t.Errorf("agent cost = %v, want %d micros", snap.AgentCostMicrosTotal, 2*want)
	}
}

func TestMetricsNilAndZeroValue(t *testing.T) {
	var nilMetrics *Metrics
	nilMetrics.IncPoll("weversejp", domain.ObserveSoldOut)
	nilMetrics.IncTierEscalation(domain.TierDeterministic, domain.TierAgentStep)
	nilMetrics.IncLeaseOp("claim", true)
	nilMetrics.ObserveHumanWait("weversejp", time.Second)
	nilMetrics.ObserveSQLiteWrite("claim", time.Second)
	nilMetrics.AddAgentCostMicros("weversejp", 1)
	nilMetrics.SetOutboxPending(1)
	nilMetrics.MergeExecutorBatch("node-1", ExecutorMetricsBatch{
		Polls: []ExecutorPollDelta{{Provider: "weversejp", Verdict: domain.ObserveSoldOut, Count: 3}},
	})
	snap := decodeSnapshot(t, nilMetrics)
	if len(snap.PollTotal) != 0 || snap.OutboxPending != 0 || snap.ExecutorBatchesTotal != 0 {
		t.Errorf("nil metrics snapshot = %+v, want empty", snap)
	}
	assertContains(t, prometheusText(t, nilMetrics), "slot_sniper_outbox_pending 0")
	if err := nilMetrics.WritePrometheus(nil); err == nil {
		t.Error("WritePrometheus(nil) returned nil error, want error")
	}

	// Zero value: usable, but its provider allowlist is empty, so every
	// provider records under "other" (no first-come admission).
	var zero Metrics
	zero.IncPoll("weversejp", domain.ObserveSoldOut)
	zeroSnap := decodeSnapshot(t, &zero)
	if len(zeroSnap.PollTotal) != 1 || zeroSnap.PollTotal[0].Count != 1 ||
		zeroSnap.PollTotal[0].Provider != otherLabel {
		t.Errorf("zero-value metrics poll series = %v, want one provider=other series count 1", zeroSnap.PollTotal)
	}
}

func TestRedactorShortSecretsIgnored(t *testing.T) {
	// PLAN T0.2: RegisterSecret ignores len(val) < 4, via both
	// NewRedactor and later registration, so short values cannot
	// corrupt ordinary log text.
	r := NewRedactor("ab", "abc")
	r.RegisterSecret("x")
	r.RegisterSecret("yz")
	if got := r.ScrubString("abc ab x yz plain"); got != "abc ab x yz plain" {
		t.Errorf("short secrets were scrubbed: %q", got)
	}
	// Exactly 4 bytes is registered and scrubbed.
	r.RegisterSecret("abcd")
	if got := r.ScrubString("value abcd end"); got != "value [REDACTED] end" {
		t.Errorf("4-byte secret not scrubbed: %q", got)
	}
	if got := NewRedactor("wxyz").ScrubString("wxyz"); got != "[REDACTED]" {
		t.Errorf("NewRedactor 4-byte secret not scrubbed: %q", got)
	}

	var buf bytes.Buffer
	logger := NewLogger(&buf, slog.LevelInfo, NewRedactor("abc"))
	logger.Info("hello abc", slog.String("note", "abc"))
	out := buf.String()
	assertContains(t, out, "hello abc", `"note":"abc"`)
	assertNotContains(t, out, "[REDACTED]")
}

func TestTailscaleLoginURLScrubbedEverywhere(t *testing.T) {
	loginURL := "https://login.tailscale.com/a/" + canary1
	r := NewRedactor()
	// Message/free-form string, including scheme/host case variants and
	// a bare host token.
	for _, in := range []string{
		"claim at " + loginURL + " now",
		"claim at HTTPS://LOGIN.TAILSCALE.COM/a/" + canary1 + " now",
		"claim at login.tailscale.com/a/" + canary1 + " now",
	} {
		got := r.ScrubString(in)
		assertNotContains(t, got, canary1, "tailscale.com")
		assertContains(t, got, "[REDACTED]")
	}

	var buf bytes.Buffer
	logger := NewLogger(&buf, slog.LevelInfo, r)
	logger.Info("claim at "+loginURL,
		slog.String(loginURL, "visible-value"), // secret-bearing key
		slog.String("note", "see "+loginURL),   // benign key
		slog.String("login_url", loginURL),     // sensitive key
		slog.String("hint", "login_url="+canary2),
		slog.Any("any_str", loginURL),
		slog.Any("any_map", map[string]any{"link": loginURL}),
		slog.Any("any_bytes", []byte(loginURL)),
		slog.Any("benign_bytes", []byte("visible-bytes")),
	)
	out := buf.String()
	assertNotContains(t, out, canary1, canary2, "login.tailscale.com")
	assertContains(t, out, "visible-value", "[REDACTED]",
		base64.StdEncoding.EncodeToString([]byte("visible-bytes")))
}

func TestLoggerWithBeforeRegisterRescrubbedAtHandle(t *testing.T) {
	redactor := NewRedactor()
	var buf bytes.Buffer
	base := NewLogger(&buf, slog.LevelInfo, redactor)

	// Bind attributes and a group name carrying the secret BEFORE it is
	// registered; registration before the log call must still scrub
	// them (raw pre-attrs, re-scrubbed at Handle).
	derived := base.With(
		slog.String("note", "saw "+canary1),
		slog.Group("nested", slog.String("value", canary2)),
	).WithGroup("grp-" + canary3)
	redactor.RegisterSecret(canary1)
	redactor.RegisterSecret(canary2)
	redactor.RegisterSecret(canary3)
	derived.Info("derived", slog.String("leaf", "visible-leaf"))
	// The base logger must not gain the derived logger's attributes.
	base.Info("base", slog.String("leaf", "visible-base"))

	out := buf.String()
	assertNotContains(t, out, canary1, canary2, canary3)
	assertContains(t, out, "[REDACTED]", "grp-[REDACTED]", "visible-leaf", "visible-base")

	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("log lines = %d, want 2:\n%s", len(lines), out)
	}
	if strings.Contains(lines[1], "note") || strings.Contains(lines[1], "nested") {
		t.Errorf("base log line inherited derived attributes: %s", lines[1])
	}
}

func TestLoggerWithGroupNestingSemanticsPreserved(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, slog.LevelInfo, NewRedactor())
	// With before WithGroup: attr at top level, record attrs grouped.
	logger.With(slog.String("top", "v1")).WithGroup("grp").
		Info("one", slog.String("leaf", "v2"))
	// WithGroup before With: both grouped.
	logger.WithGroup("grp").With(slog.String("bound", "v3")).
		Info("two", slog.String("leaf", "v4"))

	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("log lines = %d, want 2:\n%s", len(lines), buf.String())
	}
	var first, second map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("first line not JSON: %v", err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatalf("second line not JSON: %v", err)
	}
	if first["top"] != "v1" {
		t.Errorf("first line top = %v, want v1 at top level: %s", first["top"], lines[0])
	}
	grp, ok := first["grp"].(map[string]any)
	if !ok || grp["leaf"] != "v2" {
		t.Errorf("first line grp = %v, want leaf=v2: %s", first["grp"], lines[0])
	}
	grp, ok = second["grp"].(map[string]any)
	if !ok || grp["bound"] != "v3" || grp["leaf"] != "v4" {
		t.Errorf("second line grp = %v, want bound=v3 leaf=v4: %s", second["grp"], lines[1])
	}
}

type anyCreds struct {
	UserPassword string `json:"user_password"`
	Region       string `json:"region"`
}

type anyBenign struct {
	Author     string `json:"author"`
	Tokenizer  string `json:"tokenizer"`
	LoginCount int    `json:"login_count"`
}

func TestLoggerAnySensitiveKeysUseIsSensitiveKey(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, slog.LevelInfo, NewRedactor())
	logger.Info("any-keys",
		// None of these keys is an exact sensitive name; all must match
		// via isSensitiveKey word parts, at any depth.
		slog.Any("a", map[string]any{"userPassword": canary1}),
		slog.Any("b", map[string]any{"outer": []any{map[string]any{"refreshToken": canary2}}}),
		slog.Any("c", map[string]any{"login_url": canary3}),
		slog.Any("d", map[string]any{"client_secret_value": canary4}),
		slog.Any("e", anyCreds{UserPassword: canary1, Region: "visible-region"}),
		slog.Any("benign_map", map[string]any{"author": "visible-author", "tokenizer": "visible-tokenizer", "login_count": 3}),
		slog.Any("benign_struct", anyBenign{Author: "visible-author2", Tokenizer: "visible-tokenizer2", LoginCount: 4}),
	)
	out := buf.String()
	assertNotContains(t, out, canary1, canary2, canary3, canary4)
	assertContains(t, out, "[REDACTED]",
		"visible-author", "visible-tokenizer", "visible-author2", "visible-tokenizer2")
}

func TestMergeExecutorBatch(t *testing.T) {
	m := NewMetrics([]string{"weversejp"})
	m.IncPoll("weversejp", domain.ObserveSoldOut)
	m.MergeExecutorBatch("node-alpha", ExecutorMetricsBatch{
		Polls: []ExecutorPollDelta{
			{Provider: "weversejp", Verdict: domain.ObserveSoldOut, Count: 5},
			{Provider: "weversejp", Verdict: domain.ObserveVerdict("bogus"), Count: 2},
			{Provider: "unregistered", Verdict: domain.ObserveSoldOut, Count: 3},
			{Provider: "weversejp", Verdict: domain.ObserveOpenReservable, Count: -4}, // ignored
			{Provider: "weversejp", Verdict: domain.ObserveOpenReservable, Count: 0},  // ignored
		},
		TierEscalations: []ExecutorTierDelta{
			{From: domain.TierDeterministic, To: domain.TierAgentStep, Count: 4},
			{From: domain.Tier("bogus"), To: domain.TierHumanPause, Count: 1},
		},
		AgentCosts: []ExecutorCostDelta{
			{Provider: "weversejp", Micros: 700},
			{Provider: "unregistered", Micros: 50},
			{Provider: "weversejp", Micros: -1}, // ignored
		},
	})
	// A second node merges into the same series: nodeID is not a label.
	m.MergeExecutorBatch("node-beta", ExecutorMetricsBatch{
		Polls: []ExecutorPollDelta{{Provider: "weversejp", Verdict: domain.ObserveSoldOut, Count: 1}},
	})
	m.MergeExecutorBatch("node-alpha", ExecutorMetricsBatch{}) // empty batch still counts as a merge

	snap := decodeSnapshot(t, m)
	polls := make(map[string]int64, len(snap.PollTotal))
	for _, series := range snap.PollTotal {
		polls[series.Provider+"/"+series.Verdict] = series.Count
	}
	wantPolls := map[string]int64{
		"weversejp/sold_out": 7, // 1 local + 5 + 1
		"weversejp/unknown":  2,
		"other/sold_out":     3,
	}
	if len(polls) != len(wantPolls) {
		t.Fatalf("poll series = %v, want %v", polls, wantPolls)
	}
	for key, want := range wantPolls {
		if polls[key] != want {
			t.Errorf("poll %s = %d, want %d", key, polls[key], want)
		}
	}
	if len(snap.TierEscalationsTotal) != 2 {
		t.Fatalf("tier series = %v, want 2", snap.TierEscalationsTotal)
	}
	costs := make(map[string]int64, len(snap.AgentCostMicrosTotal))
	for _, series := range snap.AgentCostMicrosTotal {
		costs[series.Provider] = series.Micros
	}
	if costs["weversejp"] != 700 || costs[otherLabel] != 50 || len(costs) != 2 {
		t.Errorf("agent costs = %v, want weversejp=700 other=50", costs)
	}
	if snap.ExecutorBatchesTotal != 3 {
		t.Errorf("executor batches = %d, want 3", snap.ExecutorBatchesTotal)
	}
	out := prometheusText(t, m)
	assertContains(t, out, "slot_sniper_executor_batches_total 3")
	assertNotContains(t, out, "node-alpha", "node-beta", "unregistered", "bogus")
}

func TestMergeExecutorBatchSaturates(t *testing.T) {
	m := NewMetrics([]string{"weversejp"})
	m.MergeExecutorBatch("node-1", ExecutorMetricsBatch{
		Polls:      []ExecutorPollDelta{{Provider: "weversejp", Verdict: domain.ObserveSoldOut, Count: maxInt64Value}},
		AgentCosts: []ExecutorCostDelta{{Provider: "weversejp", Micros: maxInt64Value}},
	})
	m.MergeExecutorBatch("node-1", ExecutorMetricsBatch{
		Polls:      []ExecutorPollDelta{{Provider: "weversejp", Verdict: domain.ObserveSoldOut, Count: 5}},
		AgentCosts: []ExecutorCostDelta{{Provider: "weversejp", Micros: 5}},
	})
	snap := decodeSnapshot(t, m)
	if len(snap.PollTotal) != 1 || snap.PollTotal[0].Count != maxInt64Value {
		t.Errorf("poll series = %v, want saturated at maxInt64Value", snap.PollTotal)
	}
	if len(snap.AgentCostMicrosTotal) != 1 || snap.AgentCostMicrosTotal[0].Micros != maxInt64Value {
		t.Errorf("agent cost = %v, want saturated at maxInt64Value", snap.AgentCostMicrosTotal)
	}
}

// assertPromHistogramInvariant parses one exposition and checks the
// human-wait histogram: cumulative buckets monotonic, every bucket
// <= count, +Inf == count.
func assertPromHistogramInvariant(t *testing.T, out string) {
	t.Helper()
	var buckets []int64
	var infCount, totalCount int64
	seenCount := false
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		value, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch {
		case strings.HasPrefix(fields[0], "slot_sniper_human_wait_seconds_bucket{"):
			buckets = append(buckets, value)
			if strings.Contains(fields[0], `le="+Inf"`) {
				infCount = value
			}
		case strings.HasPrefix(fields[0], "slot_sniper_human_wait_seconds_count{"):
			totalCount = value
			seenCount = true
		}
	}
	if !seenCount {
		return // series not created yet
	}
	var prev int64
	for _, bucket := range buckets {
		if bucket < prev {
			t.Errorf("prometheus buckets not monotonic: %v\n%s", buckets, out)
			return
		}
		if bucket > totalCount {
			t.Errorf("prometheus bucket %d > count %d\n%s", bucket, totalCount, out)
			return
		}
		prev = bucket
	}
	if infCount != totalCount {
		t.Errorf("prometheus +Inf bucket %d != count %d\n%s", infCount, totalCount, out)
	}
}

func TestMergeExecutorBatchConcurrentWithPrometheus(t *testing.T) {
	m := NewMetrics([]string{"weversejp"})
	const writers = 8
	const iterations = 200
	batch := ExecutorMetricsBatch{
		Polls:           []ExecutorPollDelta{{Provider: "weversejp", Verdict: domain.ObserveSoldOut, Count: 1}},
		TierEscalations: []ExecutorTierDelta{{From: domain.TierDeterministic, To: domain.TierAgentStep, Count: 1}},
		AgentCosts:      []ExecutorCostDelta{{Provider: "weversejp", Micros: 2}},
	}

	stop := make(chan struct{})
	var readers sync.WaitGroup
	for i := 0; i < 2; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				runtime.Gosched()
				var buf bytes.Buffer
				if err := m.WritePrometheus(&buf); err != nil {
					t.Errorf("concurrent WritePrometheus error: %v", err)
					return
				}
				assertPromHistogramInvariant(t, buf.String())
				if _, err := m.SnapshotJSON(); err != nil {
					t.Errorf("concurrent SnapshotJSON error: %v", err)
					return
				}
			}
		}()
	}

	var wg sync.WaitGroup
	for g := 0; g < writers; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			nodeID := fmt.Sprintf("node-%d", g)
			for i := 0; i < iterations; i++ {
				m.MergeExecutorBatch(nodeID, batch)
				m.ObserveHumanWait("weversejp", time.Second)
			}
		}(g)
	}
	wg.Wait()
	close(stop)
	readers.Wait()

	want := int64(writers * iterations)
	snap := decodeSnapshot(t, m)
	if len(snap.PollTotal) != 1 || snap.PollTotal[0].Count != want {
		t.Errorf("poll series = %v, want one series count %d", snap.PollTotal, want)
	}
	if len(snap.TierEscalationsTotal) != 1 || snap.TierEscalationsTotal[0].Count != want {
		t.Errorf("tier series = %v, want one series count %d", snap.TierEscalationsTotal, want)
	}
	if len(snap.AgentCostMicrosTotal) != 1 || snap.AgentCostMicrosTotal[0].Micros != 2*want {
		t.Errorf("agent cost = %v, want %d micros", snap.AgentCostMicrosTotal, 2*want)
	}
	if snap.ExecutorBatchesTotal != want {
		t.Errorf("executor batches = %d, want %d", snap.ExecutorBatchesTotal, want)
	}
	if len(snap.HumanWaitSeconds) != 1 || snap.HumanWaitSeconds[0].Count != want {
		t.Errorf("human wait series = %v, want count %d", snap.HumanWaitSeconds, want)
	}
	assertPromHistogramInvariant(t, prometheusText(t, m))
}

func TestHistogramSnapshotBucketCountInvariantConcurrent(t *testing.T) {
	m := NewMetrics([]string{"weversejp"})
	const writers = 8
	const iterations = 500

	stop := make(chan struct{})
	var readers sync.WaitGroup
	for i := 0; i < 2; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				runtime.Gosched()
				// Not decodeSnapshot: t.Fatalf must not run off the
				// test goroutine.
				raw, err := m.SnapshotJSON()
				if err != nil {
					t.Errorf("concurrent SnapshotJSON error: %v", err)
					return
				}
				var snap snapshotJSON
				if err := json.Unmarshal(raw, &snap); err != nil {
					t.Errorf("concurrent SnapshotJSON invalid: %v", err)
					return
				}
				for _, series := range snap.HumanWaitSeconds {
					var prev int64
					for _, bucket := range series.Buckets {
						if bucket.Count < prev {
							t.Errorf("buckets not monotonic: %v", series.Buckets)
							return
						}
						if bucket.Count > series.Count {
							t.Errorf("bucket le=%s count %d > total count %d", bucket.LE, bucket.Count, series.Count)
							return
						}
						prev = bucket.Count
					}
					if n := len(series.Buckets); n == 0 || series.Buckets[n-1].LE != "+Inf" ||
						series.Buckets[n-1].Count != series.Count {
						t.Errorf("+Inf bucket != count: buckets=%v count=%d", series.Buckets, series.Count)
						return
					}
				}
			}
		}()
	}

	var wg sync.WaitGroup
	for g := 0; g < writers; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				// Mix in-bucket and above-last-bound observations.
				m.ObserveHumanWait("weversejp", time.Second)
				m.ObserveHumanWait("weversejp", 3*time.Hour)
			}
		}()
	}
	wg.Wait()
	close(stop)
	readers.Wait()

	snap := decodeSnapshot(t, m)
	want := int64(2 * writers * iterations)
	if len(snap.HumanWaitSeconds) != 1 || snap.HumanWaitSeconds[0].Count != want {
		t.Fatalf("human wait series = %v, want count %d", snap.HumanWaitSeconds, want)
	}
	buckets := snap.HumanWaitSeconds[0].Buckets
	if buckets[len(buckets)-1].Count != want {
		t.Errorf("+Inf bucket = %d, want %d", buckets[len(buckets)-1].Count, want)
	}
}
