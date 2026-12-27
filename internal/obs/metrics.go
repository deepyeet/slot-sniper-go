package obs

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"slot-sniper/internal/domain"
)

// Label cardinality bounds.
//
// Provider and op label values come from callers as free-form strings, so
// they are the one place where series cardinality could grow without
// bound (a buggy or hostile caller minting a new provider/op string per
// call would grow the registry and every exposition forever). The bound
// is enforced by construction:
//
//   - Provider labels are validated against the allowlist fixed at
//     NewMetrics(knownProviders) construction (PLAN T0.2). There is no
//     first-come admission: a provider not on the allowlist is recorded
//     under "other" from its very first observation, and rejected values
//     are not remembered. A registry built with no known providers (or
//     the zero value) records every provider under "other".
//   - Op labels (lease/SQLite) have no configured allowlist in the PLAN,
//     so they are bounded by admission caps instead: at most
//     maxLeaseOpLabels / maxSQLiteOpLabels distinct values are admitted,
//     further distinct values record under "other", and rejected values
//     are not remembered.
//   - Any label value must match [A-Za-z0-9][A-Za-z0-9._-]{0,63};
//     anything else (empty, overlong, containing spaces/quotes/newlines
//     or other exposition-breaking characters) is recorded under
//     "other". Allowlist entries that fail this shape are dropped at
//     construction. The literal value "other" is the overflow bucket.
//   - Enum labels (verdict, tier) are validated against the closed
//     domain enums; invalid values are recorded under "unknown"
//     (PLAN T0.2), never echoed verbatim.
//
// The op caps are sized well above the real op sets (a dozen lease ops,
// a few dozen SQLite ops). Hitting a cap or growing "other" means a
// caller is minting labels it should not be; no data is silently dropped
// beyond losing the label distinction.
const (
	otherLabel         = "other"
	unknownLabel       = "unknown"
	maxLabelValueLen   = 64
	maxLeaseOpLabels   = 16
	maxSQLiteOpLabels  = 32
	maxObserveDuration = 24 * time.Hour
)

// maxInt64Value bounds saturating counter adds (batch merges, agent
// cost) so a corrupt huge delta cannot wrap a counter negative.
const maxInt64Value = int64(^uint64(0) >> 1)

// Histogram bucket bounds (seconds, as durations). Fixed at compile time:
// bucket cardinality cannot grow at runtime.
var (
	humanWaitBuckets = []time.Duration{
		5 * time.Second,
		15 * time.Second,
		30 * time.Second,
		1 * time.Minute,
		2 * time.Minute,
		5 * time.Minute,
		10 * time.Minute,
		15 * time.Minute,
		30 * time.Minute,
		1 * time.Hour,
		2 * time.Hour,
	}
	sqliteWriteBuckets = []time.Duration{
		500 * time.Microsecond,
		1 * time.Millisecond,
		2500 * time.Microsecond,
		5 * time.Millisecond,
		10 * time.Millisecond,
		25 * time.Millisecond,
		50 * time.Millisecond,
		100 * time.Millisecond,
		250 * time.Millisecond,
		500 * time.Millisecond,
		1 * time.Second,
		2500 * time.Millisecond,
		5 * time.Second,
	}
)

// Metrics is a goroutine-safe registry of atomic counters, gauges, and
// fixed-bucket histograms. The zero value is usable (with an empty
// provider allowlist, so every provider records as "other"), as is a nil
// *Metrics (recording methods are no-ops; snapshots report an empty
// registry), so callers may treat metrics as optional. A Metrics must not
// be copied after first use.
//
// Metrics is a per-process registry with no deduplication: if two
// processes (or two call sites) record the same event, it is counted
// twice. Each event type needs a single designated recording owner — for
// example, human-wait duration must be recorded by exactly one of the
// coordinator or the executor, not both (design review B16). Likewise,
// exposition is the caller's responsibility: SnapshotJSON and
// WritePrometheus reveal provider/op names and activity levels, so they
// belong behind the same authorization as any other owner-only endpoint,
// never on an unauthenticated listener.
type Metrics struct {
	// mu guards label admission and series creation only. Counter and
	// histogram updates themselves are atomic and happen outside mu.
	mu sync.Mutex
	// knownProviders is the provider allowlist fixed at construction;
	// nil (zero value) admits nothing, so every provider is "other".
	knownProviders map[string]struct{}
	leaseOps       map[string]struct{}
	sqliteOps      map[string]struct{}
	poll           map[pollKey]*atomic.Int64
	tierEsc        map[tierKey]*atomic.Int64
	lease          map[leaseKey]*atomic.Int64
	humanWait      map[string]*histogram
	sqliteWrite    map[string]*histogram
	agentCost      map[string]*atomic.Int64
	captcha        map[captchaKey]*atomic.Int64

	outboxPending   atomic.Int64
	executorBatches atomic.Int64
}

type pollKey struct {
	provider string
	verdict  string
}

type tierKey struct {
	from string
	to   string
}

type leaseKey struct {
	op string
	ok bool
}

// captchaKey labels one Rev 8 captcha-episode counter series.
// Result is a closed set (attempt/cleared/exhausted) enforced by
// IncCaptcha; anything else records under "unknown".
type captchaKey struct {
	provider string
	result   string
}

// Captcha episode metric results (Rev 8 §6): attempts counts
// journaled solve attempts, cleared/exhausted count episodes.
// They are distinguishable from Rev 7 captcha human pauses, which
// have no episode counter.
const (
	CaptchaMetricAttempt   = "attempt"
	CaptchaMetricCleared   = "cleared"
	CaptchaMetricExhausted = "exhausted"
)

// NewMetrics returns an empty Metrics registry whose provider labels are
// validated against knownProviders: only those exact values ever appear
// as provider labels; anything else records under "other" (PLAN T0.2).
// The allowlist is fixed for the life of the registry — there is no
// first-come admission and no way to register a provider later, so
// callers pass the configured provider set at startup. Entries that are
// not valid label values, duplicates, and the reserved "other" are
// dropped.
func NewMetrics(knownProviders []string) *Metrics {
	m := &Metrics{knownProviders: make(map[string]struct{}, len(knownProviders))}
	for _, provider := range knownProviders {
		if provider == otherLabel || !validLabelValue(provider) {
			continue
		}
		m.knownProviders[provider] = struct{}{}
	}
	return m
}

// ensureInitLocked lazily initializes the series maps so the zero value
// works. knownProviders is deliberately not touched: it is set only by
// NewMetrics, and a nil allowlist admits nothing. Caller must hold m.mu.
func (m *Metrics) ensureInitLocked() {
	if m.poll == nil {
		m.leaseOps = make(map[string]struct{})
		m.sqliteOps = make(map[string]struct{})
		m.poll = make(map[pollKey]*atomic.Int64)
		m.tierEsc = make(map[tierKey]*atomic.Int64)
		m.lease = make(map[leaseKey]*atomic.Int64)
		m.humanWait = make(map[string]*histogram)
		m.sqliteWrite = make(map[string]*histogram)
		m.agentCost = make(map[string]*atomic.Int64)
		m.captcha = make(map[captchaKey]*atomic.Int64)
	}
}

// validLabelValue reports whether v is an admissible label value:
// 1-64 chars, starting alphanumeric, then alphanumerics, dot, underscore,
// or hyphen. The restricted charset also keeps Prometheus exposition
// safe by construction (values are still escaped on output).
func validLabelValue(v string) bool {
	if len(v) == 0 || len(v) > maxLabelValueLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case i > 0 && (c == '.' || c == '_' || c == '-'):
		default:
			return false
		}
	}
	return true
}

// canonicalLabelLocked admits value into the accepted set if it is valid
// and the set is below cap, returning the label to record under. Invalid
// or over-cap values return otherLabel and are not remembered. Caller
// must hold m.mu.
func canonicalLabelLocked(value string, accepted map[string]struct{}, cap int) string {
	if value == otherLabel {
		return otherLabel
	}
	if !validLabelValue(value) {
		return otherLabel
	}
	if _, ok := accepted[value]; ok {
		return value
	}
	if len(accepted) >= cap {
		return otherLabel
	}
	accepted[value] = struct{}{}
	return value
}

// providerLabelLocked returns provider if it is on the construction-time
// allowlist, else otherLabel. It never admits new values: an
// unregistered provider is "other" from its first observation. Safe to
// call with or without m.mu held (the allowlist is immutable after
// construction); the Locked name is kept for call-site uniformity with
// the op-label admission path.
func (m *Metrics) providerLabelLocked(provider string) string {
	if _, ok := m.knownProviders[provider]; ok {
		return provider
	}
	return otherLabel
}

func verdictLabel(verdict domain.ObserveVerdict) string {
	if verdict.Validate() != nil {
		return unknownLabel
	}
	return string(verdict)
}

func tierLabel(tier domain.Tier) string {
	if tier.Validate() != nil {
		return unknownLabel
	}
	return string(tier)
}

// Counter get-or-create helpers. Caller must hold m.mu and have called
// ensureInitLocked. Shared by the single-event recorders and
// MergeExecutorBatch so both paths apply identical label rules.
func (m *Metrics) pollCounterLocked(provider string, verdict domain.ObserveVerdict) *atomic.Int64 {
	key := pollKey{provider: m.providerLabelLocked(provider), verdict: verdictLabel(verdict)}
	counter, ok := m.poll[key]
	if !ok {
		counter = &atomic.Int64{}
		m.poll[key] = counter
	}
	return counter
}

func (m *Metrics) tierCounterLocked(from, to domain.Tier) *atomic.Int64 {
	key := tierKey{from: tierLabel(from), to: tierLabel(to)}
	counter, ok := m.tierEsc[key]
	if !ok {
		counter = &atomic.Int64{}
		m.tierEsc[key] = counter
	}
	return counter
}

func (m *Metrics) agentCostCounterLocked(provider string) *atomic.Int64 {
	label := m.providerLabelLocked(provider)
	counter, ok := m.agentCost[label]
	if !ok {
		counter = &atomic.Int64{}
		m.agentCost[label] = counter
	}
	return counter
}

// addSaturating adds a non-negative delta to counter, clamping at
// maxInt64Value instead of wrapping. Used where a caller-supplied delta
// (batch merge, agent cost) could be corrupt-huge.
func addSaturating(counter *atomic.Int64, delta int64) {
	if delta <= 0 {
		return
	}
	for {
		old := counter.Load()
		next := old + delta
		if next < old || next > maxInt64Value {
			next = maxInt64Value
		}
		if old == maxInt64Value {
			return
		}
		if counter.CompareAndSwap(old, next) {
			return
		}
	}
}

// IncPoll records one provider poll with its structured verdict. An
// unregistered provider records under provider="other"; an invalid
// verdict under verdict="unknown". Neither is interpreted here (metrics
// observe, they do not gate).
func (m *Metrics) IncPoll(provider string, verdict domain.ObserveVerdict) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.ensureInitLocked()
	counter := m.pollCounterLocked(provider, verdict)
	m.mu.Unlock()
	counter.Add(1)
}

// IncTierEscalation records one tier transition as reported by the
// caller. Whether the transition was a legal escalation is the engine's
// decision (domain.CanEscalate); metrics record what happened, including
// same-tier retries if the caller reports them. Invalid tiers are
// recorded under "unknown".
func (m *Metrics) IncTierEscalation(from, to domain.Tier) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.ensureInitLocked()
	counter := m.tierCounterLocked(from, to)
	m.mu.Unlock()
	counter.Add(1)
}

// IncLeaseOp records one lease operation outcome.
func (m *Metrics) IncLeaseOp(op string, ok bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.ensureInitLocked()
	key := leaseKey{op: canonicalLabelLocked(op, m.leaseOps, maxLeaseOpLabels), ok: ok}
	counter, exists := m.lease[key]
	if !exists {
		counter = &atomic.Int64{}
		m.lease[key] = counter
	}
	m.mu.Unlock()
	counter.Add(1)
}

// ObserveHumanWait records how long a run waited for a human. Negative
// durations (clock skew between pause start/end stamps) are clamped to
// zero; durations over 24h are clamped to 24h so a corrupt stamp cannot
// poison the sum. The observation is still counted.
func (m *Metrics) ObserveHumanWait(provider string, d time.Duration) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.ensureInitLocked()
	label := m.providerLabelLocked(provider)
	h, ok := m.humanWait[label]
	if !ok {
		h = newHistogram(humanWaitBuckets)
		m.humanWait[label] = h
	}
	m.mu.Unlock()
	h.observe(d)
}

// ObserveSQLiteWrite records one SQLite write transaction duration, with
// the same clamping as ObserveHumanWait.
func (m *Metrics) ObserveSQLiteWrite(op string, d time.Duration) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.ensureInitLocked()
	label := canonicalLabelLocked(op, m.sqliteOps, maxSQLiteOpLabels)
	h, ok := m.sqliteWrite[label]
	if !ok {
		h = newHistogram(sqliteWriteBuckets)
		m.sqliteWrite[label] = h
	}
	m.mu.Unlock()
	h.observe(d)
}

// AddAgentCostMicros adds agent spend, in micro-units of the billing
// currency, to the provider's cumulative counter. Negative amounts are
// clamped to zero: this counter is monotonic spend, and refunds or
// corrections belong in the budget ledger, not in a counter that must
// never decrease.
func (m *Metrics) AddAgentCostMicros(provider string, micros int64) {
	if m == nil {
		return
	}
	if micros < 0 {
		micros = 0
	}
	m.mu.Lock()
	m.ensureInitLocked()
	counter := m.agentCostCounterLocked(provider)
	m.mu.Unlock()
	addSaturating(counter, micros)
}

// IncCaptcha records one Rev 8 captcha-episode event: an attempt
// (CaptchaMetricAttempt, once per journaled solve attempt), an
// episode cleared-and-verified, or an episode exhausted into a
// human pause. Result values outside the closed set record under
// "unknown"; provider labels follow the construction allowlist.
func (m *Metrics) IncCaptcha(provider, result string) {
	if m == nil {
		return
	}
	switch result {
	case CaptchaMetricAttempt, CaptchaMetricCleared, CaptchaMetricExhausted:
	default:
		result = unknownLabel
	}
	m.mu.Lock()
	m.ensureInitLocked()
	key := captchaKey{provider: m.providerLabelLocked(provider), result: result}
	counter, ok := m.captcha[key]
	if !ok {
		counter = &atomic.Int64{}
		m.captcha[key] = counter
	}
	m.mu.Unlock()
	counter.Add(1)
}

// SetOutboxPending sets the pending-outbox gauge. Negative values are
// clamped to zero.
func (m *Metrics) SetOutboxPending(n int64) {
	if m == nil {
		return
	}
	if n < 0 {
		n = 0
	}
	m.outboxPending.Store(n)
}

// ExecutorMetricsBatch is one executor node's delta report: counts and
// spend accumulated since its previous batch, merged into the
// coordinator's registry by MergeExecutorBatch. The PLAN (T0.2) names
// the type and merge method but does not specify fields; the field set
// is deliberately the executor-recordable subset of this registry:
//
//   - Polls, tier escalations, and agent cost are executor-observed
//     events, so they travel in batches.
//   - Human-wait duration is excluded: PLAN T0.2 reserves
//     ObserveHumanWait to the coordinator, and a batch field for it
//     would invite double-recording (design review B16).
//   - Lease ops, SQLite writes, and the outbox gauge are
//     coordinator-owned state, not executor observations.
//
// Deltas are additive and not deduplicated: merging the same batch twice
// counts it twice. Exactly-once delivery (batch IDs, watermarks) is the
// transport's problem, not this registry's; see the Metrics comment.
type ExecutorMetricsBatch struct {
	Polls           []ExecutorPollDelta `json:"polls,omitempty"`
	TierEscalations []ExecutorTierDelta `json:"tier_escalations,omitempty"`
	AgentCosts      []ExecutorCostDelta `json:"agent_costs,omitempty"`
}

// ExecutorPollDelta adds Count polls for one provider/verdict pair.
type ExecutorPollDelta struct {
	Provider string                `json:"provider"`
	Verdict  domain.ObserveVerdict `json:"verdict"`
	Count    int64                 `json:"count"`
}

// ExecutorTierDelta adds Count tier transitions for one from/to pair.
type ExecutorTierDelta struct {
	From  domain.Tier `json:"from"`
	To    domain.Tier `json:"to"`
	Count int64       `json:"count"`
}

// ExecutorCostDelta adds Micros of agent spend for one provider.
type ExecutorCostDelta struct {
	Provider string `json:"provider"`
	Micros   int64  `json:"micros"`
}

// MergeExecutorBatch merges one executor delta batch into the registry.
// It is safe for concurrent use with every other Metrics method,
// including WritePrometheus/SnapshotJSON (PLAN T0.2 edge case).
//
// Cardinality stays bounded exactly as for single-event recording:
// providers are validated against the construction allowlist
// (unregistered -> "other"), invalid verdicts/tiers record under
// "unknown", and nodeID is intentionally NOT used as a label — executor
// identity must not mint series. nodeID is accepted for API symmetry
// with the executor protocol (and future audit logging by the caller);
// the only trace a merge leaves beyond the deltas is the unlabeled
// executor-batches counter.
//
// Negative deltas are ignored (counters are monotonic; corrections
// belong in the owning ledger), and adds saturate at maxInt64Value
// rather than wrapping. A merge is not atomic across its deltas: a
// concurrent snapshot may observe part of a batch. Each individual
// counter update is atomic.
func (m *Metrics) MergeExecutorBatch(nodeID string, batch ExecutorMetricsBatch) {
	if m == nil {
		return
	}
	_ = nodeID // not a label; see doc comment

	type pendingAdd struct {
		counter *atomic.Int64
		delta   int64
	}
	var adds []pendingAdd

	m.mu.Lock()
	m.ensureInitLocked()
	for _, delta := range batch.Polls {
		if delta.Count <= 0 {
			continue
		}
		adds = append(adds, pendingAdd{m.pollCounterLocked(delta.Provider, delta.Verdict), delta.Count})
	}
	for _, delta := range batch.TierEscalations {
		if delta.Count <= 0 {
			continue
		}
		adds = append(adds, pendingAdd{m.tierCounterLocked(delta.From, delta.To), delta.Count})
	}
	for _, delta := range batch.AgentCosts {
		if delta.Micros <= 0 {
			continue
		}
		adds = append(adds, pendingAdd{m.agentCostCounterLocked(delta.Provider), delta.Micros})
	}
	m.mu.Unlock()

	for _, add := range adds {
		addSaturating(add.counter, add.delta)
	}
	m.executorBatches.Add(1)
}

// histogram is a fixed-bucket histogram with atomic counts. Bucket i
// counts observations in (bounds[i-1], bounds[i]]; observations above the
// last bound are counted only in count (the +Inf bucket at exposition).
type histogram struct {
	bounds  []time.Duration
	buckets []atomic.Int64
	count   atomic.Int64
	sumBits atomic.Uint64 // math.Float64bits of sum of seconds
}

func newHistogram(bounds []time.Duration) *histogram {
	return &histogram{
		bounds:  bounds,
		buckets: make([]atomic.Int64, len(bounds)),
	}
}

func (h *histogram) observe(d time.Duration) {
	if d < 0 {
		d = 0
	}
	if d > maxObserveDuration {
		d = maxObserveDuration
	}
	idx := sort.Search(len(h.bounds), func(i int) bool { return d <= h.bounds[i] })
	// Count before bucket: a snapshot that reads buckets first and count
	// last can then never see a bucket increment whose count increment
	// is still in flight, which is what keeps every cumulative bucket
	// <= count (the +Inf bucket) under concurrent observation. The
	// reverse order allowed bucket > +Inf in exposition.
	h.count.Add(1)
	if idx < len(h.bounds) {
		h.buckets[idx].Add(1)
	}
	addFloat64(&h.sumBits, d.Seconds())
}

func (h *histogram) sumSeconds() float64 {
	return math.Float64frombits(h.sumBits.Load())
}

// addFloat64 atomically adds delta to the float64 whose bits are stored
// in addr, via compare-and-swap.
func addFloat64(addr *atomic.Uint64, delta float64) {
	for {
		old := addr.Load()
		next := math.Float64bits(math.Float64frombits(old) + delta)
		if addr.CompareAndSwap(old, next) {
			return
		}
	}
}

// Snapshot series types. Field order and names are the JSON exposition
// contract; bucket "le" values are strings mirroring Prometheus ("5",
// "+Inf") so the +Inf bucket needs no special JSON encoding.
type pollSeries struct {
	Provider string `json:"provider"`
	Verdict  string `json:"verdict"`
	Count    int64  `json:"count"`
}

type tierSeries struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Count int64  `json:"count"`
}

type leaseSeries struct {
	Op    string `json:"op"`
	OK    bool   `json:"ok"`
	Count int64  `json:"count"`
}

type bucketSeries struct {
	LE    string `json:"le"`
	Count int64  `json:"count"`
}

type humanWaitSeries struct {
	Provider   string         `json:"provider"`
	Count      int64          `json:"count"`
	SumSeconds float64        `json:"sum_seconds"`
	Buckets    []bucketSeries `json:"buckets"`
}

type sqliteWriteSeries struct {
	Op         string         `json:"op"`
	Count      int64          `json:"count"`
	SumSeconds float64        `json:"sum_seconds"`
	Buckets    []bucketSeries `json:"buckets"`
}

type agentCostSeries struct {
	Provider string `json:"provider"`
	Micros   int64  `json:"micros"`
}

type captchaSeries struct {
	Provider string `json:"provider"`
	Result   string `json:"result"`
	Count    int64  `json:"count"`
}

type snapshot struct {
	PollTotal            []pollSeries        `json:"poll_total"`
	TierEscalationsTotal []tierSeries        `json:"tier_escalations_total"`
	LeaseOpsTotal        []leaseSeries       `json:"lease_ops_total"`
	HumanWaitSeconds     []humanWaitSeries   `json:"human_wait_seconds"`
	SQLiteWriteSeconds   []sqliteWriteSeries `json:"sqlite_write_seconds"`
	AgentCostMicrosTotal []agentCostSeries   `json:"agent_cost_micros_total"`
	CaptchaEpisodesTotal []captchaSeries     `json:"captcha_episodes_total"`
	OutboxPending        int64               `json:"outbox_pending"`
	ExecutorBatchesTotal int64               `json:"executor_batches_total"`
}

// collect reads the current registry state into a snapshot. Series are
// sorted by label for deterministic output. The snapshot is not atomic
// across series: under concurrent recording, different series may reflect
// slightly different instants, and a series created concurrently may or
// may not appear. Each individual counter/histogram value is read
// atomically.
func (m *Metrics) collect() snapshot {
	snap := snapshot{
		PollTotal:            []pollSeries{},
		TierEscalationsTotal: []tierSeries{},
		LeaseOpsTotal:        []leaseSeries{},
		HumanWaitSeconds:     []humanWaitSeries{},
		SQLiteWriteSeconds:   []sqliteWriteSeries{},
		AgentCostMicrosTotal: []agentCostSeries{},
		CaptchaEpisodesTotal: []captchaSeries{},
	}
	if m == nil {
		return snap
	}

	// Copy series pointers under mu, then read atomics after unlocking
	// so exposition never blocks recording on anything but map access.
	type pollEntry struct {
		key     pollKey
		counter *atomic.Int64
	}
	type tierEntry struct {
		key     tierKey
		counter *atomic.Int64
	}
	type leaseEntry struct {
		key     leaseKey
		counter *atomic.Int64
	}
	type histEntry struct {
		label string
		hist  *histogram
	}
	type costEntry struct {
		label   string
		counter *atomic.Int64
	}
	var polls []pollEntry
	var tiers []tierEntry
	var leases []leaseEntry
	var waits []histEntry
	var writes []histEntry
	var costs []costEntry
	type captchaEntry struct {
		key     captchaKey
		counter *atomic.Int64
	}
	var captchas []captchaEntry

	m.mu.Lock()
	m.ensureInitLocked()
	for key, counter := range m.poll {
		polls = append(polls, pollEntry{key, counter})
	}
	for key, counter := range m.tierEsc {
		tiers = append(tiers, tierEntry{key, counter})
	}
	for key, counter := range m.lease {
		leases = append(leases, leaseEntry{key, counter})
	}
	for label, hist := range m.humanWait {
		waits = append(waits, histEntry{label, hist})
	}
	for label, hist := range m.sqliteWrite {
		writes = append(writes, histEntry{label, hist})
	}
	for label, counter := range m.agentCost {
		costs = append(costs, costEntry{label, counter})
	}
	for key, counter := range m.captcha {
		captchas = append(captchas, captchaEntry{key, counter})
	}
	m.mu.Unlock()

	for _, e := range polls {
		snap.PollTotal = append(snap.PollTotal, pollSeries{
			Provider: e.key.provider,
			Verdict:  e.key.verdict,
			Count:    e.counter.Load(),
		})
	}
	sort.Slice(snap.PollTotal, func(i, j int) bool {
		if snap.PollTotal[i].Provider != snap.PollTotal[j].Provider {
			return snap.PollTotal[i].Provider < snap.PollTotal[j].Provider
		}
		return snap.PollTotal[i].Verdict < snap.PollTotal[j].Verdict
	})

	for _, e := range tiers {
		snap.TierEscalationsTotal = append(snap.TierEscalationsTotal, tierSeries{
			From:  e.key.from,
			To:    e.key.to,
			Count: e.counter.Load(),
		})
	}
	sort.Slice(snap.TierEscalationsTotal, func(i, j int) bool {
		if snap.TierEscalationsTotal[i].From != snap.TierEscalationsTotal[j].From {
			return snap.TierEscalationsTotal[i].From < snap.TierEscalationsTotal[j].From
		}
		return snap.TierEscalationsTotal[i].To < snap.TierEscalationsTotal[j].To
	})

	for _, e := range leases {
		snap.LeaseOpsTotal = append(snap.LeaseOpsTotal, leaseSeries{
			Op:    e.key.op,
			OK:    e.key.ok,
			Count: e.counter.Load(),
		})
	}
	sort.Slice(snap.LeaseOpsTotal, func(i, j int) bool {
		if snap.LeaseOpsTotal[i].Op != snap.LeaseOpsTotal[j].Op {
			return snap.LeaseOpsTotal[i].Op < snap.LeaseOpsTotal[j].Op
		}
		return !snap.LeaseOpsTotal[i].OK && snap.LeaseOpsTotal[j].OK
	})

	for _, e := range waits {
		count, sum, buckets := histogramSnapshot(e.hist)
		snap.HumanWaitSeconds = append(snap.HumanWaitSeconds, humanWaitSeries{
			Provider:   e.label,
			Count:      count,
			SumSeconds: sum,
			Buckets:    buckets,
		})
	}
	sort.Slice(snap.HumanWaitSeconds, func(i, j int) bool {
		return snap.HumanWaitSeconds[i].Provider < snap.HumanWaitSeconds[j].Provider
	})

	for _, e := range writes {
		count, sum, buckets := histogramSnapshot(e.hist)
		snap.SQLiteWriteSeconds = append(snap.SQLiteWriteSeconds, sqliteWriteSeries{
			Op:         e.label,
			Count:      count,
			SumSeconds: sum,
			Buckets:    buckets,
		})
	}
	sort.Slice(snap.SQLiteWriteSeconds, func(i, j int) bool {
		return snap.SQLiteWriteSeconds[i].Op < snap.SQLiteWriteSeconds[j].Op
	})

	for _, e := range costs {
		snap.AgentCostMicrosTotal = append(snap.AgentCostMicrosTotal, agentCostSeries{
			Provider: e.label,
			Micros:   e.counter.Load(),
		})
	}
	sort.Slice(snap.AgentCostMicrosTotal, func(i, j int) bool {
		return snap.AgentCostMicrosTotal[i].Provider < snap.AgentCostMicrosTotal[j].Provider
	})

	for _, e := range captchas {
		snap.CaptchaEpisodesTotal = append(snap.CaptchaEpisodesTotal, captchaSeries{
			Provider: e.key.provider,
			Result:   e.key.result,
			Count:    e.counter.Load(),
		})
	}
	sort.Slice(snap.CaptchaEpisodesTotal, func(i, j int) bool {
		if snap.CaptchaEpisodesTotal[i].Provider != snap.CaptchaEpisodesTotal[j].Provider {
			return snap.CaptchaEpisodesTotal[i].Provider < snap.CaptchaEpisodesTotal[j].Provider
		}
		return snap.CaptchaEpisodesTotal[i].Result < snap.CaptchaEpisodesTotal[j].Result
	})

	snap.OutboxPending = m.outboxPending.Load()
	snap.ExecutorBatchesTotal = m.executorBatches.Load()
	return snap
}

// histogramSnapshot returns count, sum of seconds, and cumulative bucket
// counts including the +Inf bucket (whose count equals the total count).
//
// Invariant, including under concurrent observation: bucket counts are
// cumulative-monotonic and every bucket <= count, with +Inf == count.
// observe increments count before its bucket and this snapshot reads
// buckets before count, so a visible bucket increment always implies
// its count increment already happened. The clamp below is belt-and-
// braces for that invariant: if a future change to either side breaks
// the ordering argument, exposition still never emits bucket > +Inf
// (the total is raised to the observed bucket cumulative, which is a
// lower bound on the true total). Sum may lag count slightly under
// concurrency; it is not part of the invariant.
func histogramSnapshot(h *histogram) (int64, float64, []bucketSeries) {
	buckets := make([]bucketSeries, 0, len(h.bounds)+1)
	var cumulative int64
	for i, bound := range h.bounds {
		cumulative += h.buckets[i].Load()
		buckets = append(buckets, bucketSeries{
			LE:    formatFloat(bound.Seconds()),
			Count: cumulative,
		})
	}
	count := h.count.Load()
	if count < cumulative {
		count = cumulative
	}
	buckets = append(buckets, bucketSeries{LE: "+Inf", Count: count})
	return count, h.sumSeconds(), buckets
}

// SnapshotJSON returns the registry state as JSON. See collect for the
// consistency model. Empty families are emitted as empty arrays, never
// null.
func (m *Metrics) SnapshotJSON() ([]byte, error) {
	return json.Marshal(m.collect())
}

// WritePrometheus writes the registry in Prometheus text exposition
// format. Every family is emitted with HELP/TYPE lines even when it has
// no series yet. Output size is bounded by the label cardinality caps.
func (m *Metrics) WritePrometheus(w io.Writer) error {
	if w == nil {
		return fmt.Errorf("obs: WritePrometheus: nil writer")
	}
	snap := m.collect()
	var b strings.Builder

	b.WriteString("# HELP slot_sniper_poll_total Provider polls by verdict.\n")
	b.WriteString("# TYPE slot_sniper_poll_total counter\n")
	for _, s := range snap.PollTotal {
		fmt.Fprintf(&b, "slot_sniper_poll_total{provider=%s,verdict=%s} %d\n",
			promLabelValue(s.Provider), promLabelValue(s.Verdict), s.Count)
	}

	b.WriteString("# HELP slot_sniper_tier_escalations_total Tier transitions as reported by the engine.\n")
	b.WriteString("# TYPE slot_sniper_tier_escalations_total counter\n")
	for _, s := range snap.TierEscalationsTotal {
		fmt.Fprintf(&b, "slot_sniper_tier_escalations_total{from=%s,to=%s} %d\n",
			promLabelValue(s.From), promLabelValue(s.To), s.Count)
	}

	b.WriteString("# HELP slot_sniper_lease_ops_total Lease operations by outcome.\n")
	b.WriteString("# TYPE slot_sniper_lease_ops_total counter\n")
	for _, s := range snap.LeaseOpsTotal {
		result := "error"
		if s.OK {
			result = "ok"
		}
		fmt.Fprintf(&b, "slot_sniper_lease_ops_total{op=%s,result=%s} %d\n",
			promLabelValue(s.Op), promLabelValue(result), s.Count)
	}

	b.WriteString("# HELP slot_sniper_human_wait_seconds Time runs spent waiting for a human.\n")
	b.WriteString("# TYPE slot_sniper_human_wait_seconds histogram\n")
	for _, s := range snap.HumanWaitSeconds {
		for _, bucket := range s.Buckets {
			fmt.Fprintf(&b, "slot_sniper_human_wait_seconds_bucket{provider=%s,le=%s} %d\n",
				promLabelValue(s.Provider), promLabelValue(bucket.LE), bucket.Count)
		}
		fmt.Fprintf(&b, "slot_sniper_human_wait_seconds_sum{provider=%s} %s\n",
			promLabelValue(s.Provider), formatFloat(s.SumSeconds))
		fmt.Fprintf(&b, "slot_sniper_human_wait_seconds_count{provider=%s} %d\n",
			promLabelValue(s.Provider), s.Count)
	}

	b.WriteString("# HELP slot_sniper_sqlite_write_seconds SQLite write transaction duration.\n")
	b.WriteString("# TYPE slot_sniper_sqlite_write_seconds histogram\n")
	for _, s := range snap.SQLiteWriteSeconds {
		for _, bucket := range s.Buckets {
			fmt.Fprintf(&b, "slot_sniper_sqlite_write_seconds_bucket{op=%s,le=%s} %d\n",
				promLabelValue(s.Op), promLabelValue(bucket.LE), bucket.Count)
		}
		fmt.Fprintf(&b, "slot_sniper_sqlite_write_seconds_sum{op=%s} %s\n",
			promLabelValue(s.Op), formatFloat(s.SumSeconds))
		fmt.Fprintf(&b, "slot_sniper_sqlite_write_seconds_count{op=%s} %d\n",
			promLabelValue(s.Op), s.Count)
	}

	b.WriteString("# HELP slot_sniper_agent_cost_micros_total Cumulative agent spend in micro-units.\n")
	b.WriteString("# TYPE slot_sniper_agent_cost_micros_total counter\n")
	for _, s := range snap.AgentCostMicrosTotal {
		fmt.Fprintf(&b, "slot_sniper_agent_cost_micros_total{provider=%s} %d\n",
			promLabelValue(s.Provider), s.Micros)
	}

	b.WriteString("# HELP slot_sniper_captcha_episodes_total Rev 8 captcha episode attempts, clears, and exhaustions.\n")
	b.WriteString("# TYPE slot_sniper_captcha_episodes_total counter\n")
	for _, s := range snap.CaptchaEpisodesTotal {
		fmt.Fprintf(&b, "slot_sniper_captcha_episodes_total{provider=%s,result=%s} %d\n",
			promLabelValue(s.Provider), promLabelValue(s.Result), s.Count)
	}

	b.WriteString("# HELP slot_sniper_outbox_pending Notifications pending in the outbox.\n")
	b.WriteString("# TYPE slot_sniper_outbox_pending gauge\n")
	fmt.Fprintf(&b, "slot_sniper_outbox_pending %d\n", snap.OutboxPending)

	b.WriteString("# HELP slot_sniper_executor_batches_total Executor metric batches merged.\n")
	b.WriteString("# TYPE slot_sniper_executor_batches_total counter\n")
	fmt.Fprintf(&b, "slot_sniper_executor_batches_total %d\n", snap.ExecutorBatchesTotal)

	_, err := io.WriteString(w, b.String())
	return err
}

// promLabelValue quotes and escapes a label value per the Prometheus text
// exposition format. Label admission already restricts the charset, but
// escaping here keeps exposition valid even if admission rules change.
func promLabelValue(v string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		`"`, `\"`,
		"\n", `\n`,
	)
	return `"` + replacer.Replace(v) + `"`
}

// formatFloat formats a float for exposition/bucket labels, using the
// Prometheus spellings for infinities.
func formatFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	default:
		return strconv.FormatFloat(v, 'g', -1, 64)
	}
}
