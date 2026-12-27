// Package execjournal is the executor's durable local state
// (PLAN.md Rev 7, T3.2; B1, B10, R3-2, R5-7): an fsync-per-line
// append-only journal of run dispatch facts plus an atomic 0600
// exec_state.json.
//
// Authority rule (O2): journal.jsonl records local dispatch facts
// ONLY — intent, attempt, completion, budget_usage for runs this
// executor dispatched. It is never an authority for leases,
// permits, or approvals, and non-run facts (observations, pauses,
// approvals, compile candidates) are never journaled (R5-7).
// Buffered facts are uploaded to the coordinator through
// POST /v1/runs/reconcile (historical lease) and compacted per run
// only after the coordinator acks them; a permanent-4xx batch is
// quarantined and its watch halted locally instead of being
// dropped or retried forever.
package execjournal

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

// Record kinds stored in journal.jsonl. These four are the only
// kinds that exist: anything else on disk is corruption.
const (
	KindIntent      = "intent"
	KindAttempt     = "attempt"
	KindCompletion  = "completion"
	KindBudgetUsage = "budget_usage"
)

// MaxReconcileItems is the R5-7 chunk bound: at most 50
// intents+attempts+budget usages per reconcile call, well under
// the 1 MiB RPC body cap. The coordinator store enforces the same
// bound, so chunking larger would only earn a permanent 400.
const MaxReconcileItems = 50

// RunRef is the executor's persisted memory of a run it owns:
// which watch/account it belongs to and under which lease. The
// journal append APIs carry only run/lease IDs, so without this
// mapping a restarted executor could not name the watch to halt
// when a reconcile batch for the run is quarantined, nor tell a
// book saga from a destructive change saga while partitioned.
type RunRef struct {
	WatchID      string         `json:"watch_id"`
	AccountID    string         `json:"account_id"`
	LeaseID      string         `json:"lease_id"`
	LeaseGen     int64          `json:"lease_gen"`
	RunKind      domain.RunKind `json:"run_kind"`
	QuotaCounted bool           `json:"quota_counted,omitempty"`
	QuotaWindow  string         `json:"quota_window,omitempty"`
}

// ExecState is exec_state.json: everything an executor must not
// forget across a crash/restart (PLAN.md §1.3). Persisted
// atomically (temp file + fsync + rename + dir fsync) at 0600 on
// every transition, so a restart never resets partition quotas,
// max_seen_gen, poll sequence, pending operation tokens, or
// locally halted watches.
//
// LastAckedPolicy* is the last acked ACTIVE policy: the only body
// the partition envelope may consult. A pending_ack_all body is
// never stored here (its floor lowering must not authorize
// partitioned booking before ack-all promotion); a pending ack is
// recorded separately in LastAckedPending* until a later sync
// shows it active and it is acked as active.
type ExecState struct {
	SelfNodeID                 string             `json:"self_node_id"`
	LastAckedPolicyVersion     int64              `json:"last_acked_policy_version"`
	LastAckedPolicyHash        string             `json:"last_acked_policy_hash"`
	LastAckedPolicyBody        *domain.PolicySpec `json:"last_acked_policy_body,omitempty"`
	LastAckedCoordMS           int64              `json:"last_acked_coord_ms"`
	LastAckedPendingVersion    int64              `json:"last_acked_pending_version,omitempty"`
	LastAckedPendingHash       string             `json:"last_acked_pending_hash,omitempty"`
	MaxSeenGenByWatch          map[string]int64   `json:"max_seen_gen_by_watch"`
	PartitionQuotaUsedByWindow map[string]int64   `json:"partition_quota_used_by_window"`
	LocalPollSeqByWatch        map[string]int64   `json:"local_poll_seq_by_watch"`
	PendingOpTokens            map[string]string  `json:"pending_op_tokens"`
	// LocallyHaltedWatches maps watch_id -> account_id for watches
	// this executor must never claim/book again until the owner
	// resolves the cause (quarantined reconcile batch, partitioned
	// completion not yet reconciled).
	LocallyHaltedWatches map[string]string `json:"locally_halted_watches"`
	KnownRuns            map[string]RunRef `json:"known_runs"`
	// NextJournalSeq survives compaction of every journal record,
	// so sequence numbers (and therefore reconcile idempotency
	// keys derived from min/max seq) are never reused for a
	// different batch.
	NextJournalSeq int64 `json:"next_journal_seq"`
}

func (s *ExecState) ensureMaps() {
	if s.MaxSeenGenByWatch == nil {
		s.MaxSeenGenByWatch = map[string]int64{}
	}
	if s.PartitionQuotaUsedByWindow == nil {
		s.PartitionQuotaUsedByWindow = map[string]int64{}
	}
	if s.LocalPollSeqByWatch == nil {
		s.LocalPollSeqByWatch = map[string]int64{}
	}
	if s.PendingOpTokens == nil {
		s.PendingOpTokens = map[string]string{}
	}
	if s.LocallyHaltedWatches == nil {
		s.LocallyHaltedWatches = map[string]string{}
	}
	if s.KnownRuns == nil {
		s.KnownRuns = map[string]RunRef{}
	}
}

func cloneState(s ExecState) ExecState {
	out := s
	out.MaxSeenGenByWatch = cloneMap(s.MaxSeenGenByWatch)
	out.PartitionQuotaUsedByWindow = cloneMap(s.PartitionQuotaUsedByWindow)
	out.LocalPollSeqByWatch = cloneMap(s.LocalPollSeqByWatch)
	out.PendingOpTokens = cloneMap(s.PendingOpTokens)
	out.LocallyHaltedWatches = cloneMap(s.LocallyHaltedWatches)
	out.KnownRuns = cloneMap(s.KnownRuns)
	if s.LastAckedPolicyBody != nil {
		body := *s.LastAckedPolicyBody
		out.LastAckedPolicyBody = &body
	}
	out.ensureMaps()
	return out
}

func cloneMap[K comparable, V any](m map[K]V) map[K]V {
	if m == nil {
		return nil
	}
	out := make(map[K]V, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// ReconcileBatchItem is one chunked historical-reconcile upload:
// a single (run, lease, generation) group, at most
// MaxReconcileItems intents+attempts+budget usages. Seqs is the
// exact set of journal records the chunk covers (counted records,
// plus the completion and any superseded completions on the final
// chunk); MinSeq/MaxSeq bound it. The caller CompactBatch(item)s
// after a 2xx (or quarantine+compact after a permanent 4xx),
// deleting exactly Seqs — never a seq range, which could remove a
// not-yet-uploaded completion or another group's interleaved
// records below MaxSeq.
type ReconcileBatchItem struct {
	RunID     string
	WatchID   string
	AccountID string
	MinSeq    int64
	MaxSeq    int64
	Seqs      []int64
	Req       state.ReconcileBatchReq
}

// record is one journal.jsonl line (PLAN.md §1.3 field set).
// Payload is the typed run fact for Kind, encoded with the
// payload structs below; CRC32 covers the canonical encoding of
// every other field, so a torn or corrupted line is detectable.
type record struct {
	Seq              int64           `json:"seq"`
	TSMonoNS         int64           `json:"ts_mono_ns"`
	CoordMSEst       int64           `json:"coord_ms_est"`
	Kind             string          `json:"kind"`
	RunID            string          `json:"run_id"`
	LeaseID          string          `json:"lease_id"`
	LeaseGen         int64           `json:"lease_gen"`
	StepSeq          int             `json:"step_seq,omitempty"`
	AttemptNo        int             `json:"attempt_no,omitempty"`
	IdempotencyClass string          `json:"idempotency_class,omitempty"`
	Payload          json.RawMessage `json:"payload_json"`
	CRC32            uint32          `json:"crc32"`
}

func (r record) checksum() uint32 {
	// CRC over the record with the CRC field zeroed. json.Marshal
	// of a struct is field-order deterministic, and Payload is raw
	// bytes preserved verbatim, so writer and reader agree.
	r.CRC32 = 0
	data, err := json.Marshal(r)
	if err != nil {
		return 0
	}
	return crc32.ChecksumIEEE(data)
}

// Typed payloads. state DTOs carry no JSON tags (wire encoding is
// owned by internal/rpc), so the journal defines its own stable
// on-disk shapes rather than persisting Go field names.
type intentPayload struct {
	StepKey          string                  `json:"step_key"`
	IdempotencyClass domain.IdempotencyClass `json:"idempotency_class"`
	Tier             domain.Tier             `json:"tier"`
	PreFingerprint   string                  `json:"pre_fingerprint"`
	Params           domain.StepParams       `json:"params"`
}

type attemptPayload struct {
	PostFingerprint string             `json:"post_fingerprint"`
	Failure         domain.FailureKind `json:"failure"`
	Gate            domain.GateKind    `json:"gate"`
	Ambiguous       bool               `json:"ambiguous"`
	OutcomeHash     string             `json:"outcome_hash"`
}

type completionPayload struct {
	Status  domain.RunStatus   `json:"status"`
	Verify  *verifyPayload     `json:"verify,omitempty"`
	Failure domain.FailureKind `json:"failure"`
}

type verifyPayload struct {
	Verified       bool      `json:"verified"`
	HeldID         string    `json:"held_id"`
	ObservedSlotID string    `json:"observed_slot_id"`
	VerifiedAt     time.Time `json:"verified_at"`
	EvidenceHash   string    `json:"evidence_hash"`
}

type budgetPayload struct {
	EntryID string                `json:"entry_id"`
	Usage   state.AgentUsageInput `json:"usage"`
}

// Journal is the opened executor local state in one work
// directory: journal.jsonl, exec_state.json, quarantine/.
// Safe for concurrent use.
type Journal struct {
	mu        sync.Mutex
	dir       string
	clk       domain.Clock
	logger    *slog.Logger
	file      *os.File // journal.jsonl, append mode
	records   []record // in-memory mirror, seq order
	nextSeq   int64
	execState ExecState
	closed    bool
}

// Open creates or loads the executor state in workDir (0700;
// files 0600). A corrupt exec_state.json or a corrupt non-final
// journal line is a hard error: silently resetting quotas, halted
// watches, or dispatch facts would break the partition safety
// argument, so Open fails closed and the owner inspects the
// directory. A torn final journal line (crash mid-append, before
// the fsync that precedes dispatch) is truncated: that step was
// never dispatched, because Append* returns only after fsync.
func Open(workDir string, clk domain.Clock, logger *slog.Logger) (*Journal, error) {
	if workDir == "" {
		return nil, errors.New("execjournal: workDir required")
	}
	if clk == nil {
		clk = domain.RealClock{}
	}
	if logger == nil {
		logger = slog.Default()
	}
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return nil, fmt.Errorf("execjournal: create work dir: %w", err)
	}
	// The directory holds dispatch facts and pending tokens;
	// tighten a pre-existing broader mode rather than trusting it.
	if err := os.Chmod(workDir, 0o700); err != nil {
		return nil, fmt.Errorf("execjournal: chmod work dir: %w", err)
	}
	j := &Journal{dir: workDir, clk: clk, logger: logger}

	st, err := j.loadStateFile()
	if err != nil {
		return nil, err
	}
	j.execState = st

	records, torn, err := j.loadJournalFile()
	if err != nil {
		return nil, err
	}
	j.records = records
	j.nextSeq = st.NextJournalSeq
	for _, rec := range records {
		if rec.Seq >= j.nextSeq {
			j.nextSeq = rec.Seq + 1
		}
	}
	if j.nextSeq < 1 {
		j.nextSeq = 1
	}
	if torn {
		logger.Warn("execjournal: truncated torn final journal line",
			"records", len(records))
		if err := j.rewriteJournalLocked(j.records); err != nil {
			return nil, err
		}
	} else {
		f, err := os.OpenFile(j.journalPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, fmt.Errorf("execjournal: open journal: %w", err)
		}
		j.file = f
	}
	if err := os.Chmod(j.journalPath(), 0o600); err != nil {
		return nil, fmt.Errorf("execjournal: chmod journal: %w", err)
	}
	return j, nil
}

// Close releases the journal file handle. State is already durable
// (every mutation fsyncs), so Close never loses facts.
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return nil
	}
	j.closed = true
	if j.file != nil {
		return j.file.Close()
	}
	return nil
}

func (j *Journal) journalPath() string   { return filepath.Join(j.dir, "journal.jsonl") }
func (j *Journal) statePath() string     { return filepath.Join(j.dir, "exec_state.json") }
func (j *Journal) quarantineDir() string { return filepath.Join(j.dir, "quarantine") }

func (j *Journal) loadStateFile() (ExecState, error) {
	data, err := os.ReadFile(j.statePath())
	if errors.Is(err, os.ErrNotExist) {
		st := ExecState{NextJournalSeq: 1}
		st.ensureMaps()
		if err := j.saveStateFile(st); err != nil {
			return ExecState{}, err
		}
		return st, nil
	}
	if err != nil {
		return ExecState{}, fmt.Errorf("execjournal: read exec_state.json: %w", err)
	}
	var st ExecState
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return ExecState{}, fmt.Errorf("execjournal: corrupt exec_state.json (refusing to reset executor state): %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return ExecState{}, errors.New("execjournal: corrupt exec_state.json: trailing data")
	}
	st.ensureMaps()
	return st, nil
}

// saveStateFile atomically replaces exec_state.json: write temp
// 0600 in the same directory, fsync, rename, fsync directory.
func (j *Journal) saveStateFile(st ExecState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("execjournal: marshal exec state: %w", err)
	}
	return writeFileAtomic(j.statePath(), append(data, '\n'))
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("execjournal: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after successful rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("execjournal: chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("execjournal: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("execjournal: fsync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("execjournal: close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("execjournal: rename temp file: %w", err)
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		// Directory fsync is not available the same way on
		// Windows; the file fsync + rename is the durability
		// boundary there.
		return nil
	}
	f, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("execjournal: open dir for fsync: %w", err)
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("execjournal: fsync dir: %w", err)
	}
	return nil
}

// loadJournalFile parses journal.jsonl. torn reports that the
// final line was incomplete/corrupt and must be truncated away.
func (j *Journal) loadJournalFile() (records []record, torn bool, err error) {
	f, err := os.Open(j.journalPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("execjournal: open journal: %w", err)
	}
	defer f.Close()
	var lines [][]byte
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		lines = append(lines, slices.Clone(line))
	}
	if err := scanner.Err(); err != nil {
		return nil, false, fmt.Errorf("execjournal: read journal: %w", err)
	}
	var prevSeq int64
	for i, line := range lines {
		var rec record
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		decodeErr := dec.Decode(&rec)
		if decodeErr == nil && rec.CRC32 != rec.checksum() {
			decodeErr = errors.New("crc32 mismatch")
		}
		if decodeErr == nil && !validKind(rec.Kind) {
			decodeErr = fmt.Errorf("unknown kind %q", rec.Kind)
		}
		if decodeErr == nil && rec.Seq <= prevSeq {
			decodeErr = fmt.Errorf("seq %d not after %d", rec.Seq, prevSeq)
		}
		if decodeErr != nil {
			if i == len(lines)-1 {
				// Torn tail: crash between write and fsync.
				// Append* had not returned, so the step was
				// never dispatched; dropping is safe.
				return records, true, nil
			}
			return nil, false, fmt.Errorf("execjournal: corrupt journal line %d: %w", i+1, decodeErr)
		}
		prevSeq = rec.Seq
		records = append(records, rec)
	}
	return records, false, nil
}

func validKind(kind string) bool {
	return kind == KindIntent || kind == KindAttempt ||
		kind == KindCompletion || kind == KindBudgetUsage
}

// rewriteJournalLocked replaces journal.jsonl with exactly
// records (compaction / torn-tail truncation) and reopens the
// append handle. Caller holds j.mu (or is in Open). On failure it
// reopens the journal as it stands on disk so appends keep
// erroring-or-working against a real handle, never a nil one;
// the caller swaps its in-memory mirror only after success.
func (j *Journal) rewriteJournalLocked(records []record) error {
	var buf bytes.Buffer
	for _, rec := range records {
		data, err := json.Marshal(rec)
		if err != nil {
			return fmt.Errorf("execjournal: marshal record: %w", err)
		}
		buf.Write(data)
		buf.WriteByte('\n')
	}
	if j.file != nil {
		j.file.Close()
		j.file = nil
	}
	rewriteErr := writeFileAtomic(j.journalPath(), buf.Bytes())
	f, err := os.OpenFile(j.journalPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		if rewriteErr != nil {
			return rewriteErr
		}
		return fmt.Errorf("execjournal: reopen journal: %w", err)
	}
	j.file = f
	return rewriteErr
}

func (j *Journal) appendLocked(rec record) error {
	if j.closed {
		return errors.New("execjournal: journal closed")
	}
	if j.file == nil {
		return errors.New("execjournal: journal handle unavailable after rewrite failure")
	}
	rec.Seq = j.nextSeq
	j.nextSeq++ // burn the seq even if write/fsync fails: a partially
	// written line must never share a seq with a later record
	rec.CoordMSEst = j.clk.Now().UTC().UnixMilli()
	rec.CRC32 = rec.checksum()
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("execjournal: marshal record: %w", err)
	}
	if _, err := j.file.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("execjournal: append journal: %w", err)
	}
	// fsync BEFORE returning: the caller dispatches the step only
	// after this returns, so the dispatch fact is durable first.
	if err := j.file.Sync(); err != nil {
		return fmt.Errorf("execjournal: fsync journal: %w", err)
	}
	j.records = append(j.records, rec)
	return nil
}

func marshalPayload(payload any) (json.RawMessage, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("execjournal: marshal payload: %w", err)
	}
	return data, nil
}

// AppendIntent fsyncs a step-intent dispatch fact before return.
// The engine must not dispatch the step until this succeeds.
func (j *Journal) AppendIntent(req state.StepIntentReq, monoNS int64) error {
	if req.RunID == "" || req.LeaseID == "" || req.Seq < 0 || req.AttemptNo < 1 {
		return errors.New("execjournal: intent requires run_id, lease_id, seq >= 0, attempt_no >= 1")
	}
	if err := req.IdempotencyClass.Validate(); err != nil {
		return fmt.Errorf("execjournal: intent idempotency class: %w", err)
	}
	if err := req.Tier.Validate(); err != nil {
		return fmt.Errorf("execjournal: intent tier: %w", err)
	}
	if err := req.Params.Validate(); err != nil {
		return fmt.Errorf("execjournal: intent params: %w", err)
	}
	payload, err := marshalPayload(intentPayload{
		StepKey: req.StepKey, IdempotencyClass: req.IdempotencyClass,
		Tier: req.Tier, PreFingerprint: req.PreFingerprint, Params: req.Params,
	})
	if err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.appendLocked(record{
		TSMonoNS: monoNS, Kind: KindIntent, RunID: req.RunID,
		LeaseID: req.LeaseID, LeaseGen: req.LeaseGen,
		StepSeq: req.Seq, AttemptNo: req.AttemptNo,
		IdempotencyClass: string(req.IdempotencyClass), Payload: payload,
	})
}

// AppendAttempt fsyncs a step-attempt outcome fact before return.
func (j *Journal) AppendAttempt(req state.StepAttemptReq, monoNS int64) error {
	if req.RunID == "" || req.LeaseID == "" || req.Seq < 0 || req.AttemptNo < 1 {
		return errors.New("execjournal: attempt requires run_id, lease_id, seq >= 0, attempt_no >= 1")
	}
	if req.Failure == "" {
		req.Failure = domain.FailureNone
	}
	if req.Gate == "" {
		req.Gate = domain.GateNone
	}
	payload, err := marshalPayload(attemptPayload{
		PostFingerprint: req.PostFingerprint, Failure: req.Failure,
		Gate: req.Gate, Ambiguous: req.Ambiguous, OutcomeHash: req.OutcomeHash,
	})
	if err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.appendLocked(record{
		TSMonoNS: monoNS, Kind: KindAttempt, RunID: req.RunID,
		LeaseID: req.LeaseID, LeaseGen: req.LeaseGen,
		StepSeq: req.Seq, AttemptNo: req.AttemptNo, Payload: payload,
	})
}

// AppendCompletion fsyncs a run-completion fact. Partitioned
// completions (including the needs_human completion written when
// a pause/approval cannot reach the coordinator) reconcile on
// reconnect; the caller also halts the watch locally.
func (j *Journal) AppendCompletion(runID, leaseID string, gen int64, st domain.RunStatus, verify *state.VerifyResult, fail domain.FailureKind) error {
	if runID == "" || leaseID == "" {
		return errors.New("execjournal: completion requires run_id and lease_id")
	}
	if err := st.Validate(); err != nil {
		return fmt.Errorf("execjournal: completion status: %w", err)
	}
	if fail == "" {
		fail = domain.FailureNone
	}
	payload := completionPayload{Status: st, Failure: fail}
	if verify != nil {
		payload.Verify = &verifyPayload{
			Verified: verify.Verified, HeldID: verify.HeldID,
			ObservedSlotID: verify.ObservedSlotID,
			VerifiedAt:     verify.VerifiedAt, EvidenceHash: verify.EvidenceHash,
		}
	}
	data, err := marshalPayload(payload)
	if err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.appendLocked(record{
		Kind: KindCompletion, RunID: runID, LeaseID: leaseID,
		LeaseGen: gen, Payload: data,
	})
}

// AppendBudgetUsage fsyncs an agent budget-usage fact for later
// reconcile. Lease identity is filled from the persisted run
// reference (the append API carries none); a run the journal has
// never been told about reconciles under an empty lease and will
// quarantine rather than silently vanish.
func (j *Journal) AppendBudgetUsage(runID, entryID string, usage state.AgentUsageInput) error {
	if runID == "" || entryID == "" {
		return errors.New("execjournal: budget usage requires run_id and entry_id")
	}
	if usage.InputTokens < 0 || usage.OutputTokens < 0 || usage.CostMicros < 0 {
		return errors.New("execjournal: budget usage must be non-negative")
	}
	data, err := marshalPayload(budgetPayload{EntryID: entryID, Usage: usage})
	if err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	ref := j.execState.KnownRuns[runID]
	return j.appendLocked(record{
		Kind: KindBudgetUsage, RunID: runID, LeaseID: ref.LeaseID,
		LeaseGen: ref.LeaseGen, Payload: data,
	})
}

// ScanUnconfirmedOnce returns once-class intents with no recorded
// attempt outcome and no booked/verified_clear completion: the
// crash-recovery set that must enter VERIFY read-back and never
// blind-retry. Duplicate intents for the same (run, seq, attempt)
// collapse to the first dispatch fact.
func (j *Journal) ScanUnconfirmedOnce() ([]state.UnconfirmedOnce, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	type stepKey struct {
		runID string
		seq   int
		att   int
	}
	attempted := map[stepKey]bool{}
	confirmedRuns := map[string]bool{}
	for _, rec := range j.records {
		switch rec.Kind {
		case KindAttempt:
			attempted[stepKey{rec.RunID, rec.StepSeq, rec.AttemptNo}] = true
		case KindCompletion:
			var p completionPayload
			if err := json.Unmarshal(rec.Payload, &p); err != nil {
				return nil, fmt.Errorf("execjournal: decode completion seq %d: %w", rec.Seq, err)
			}
			if p.Status == domain.StatusBooked || p.Status == domain.StatusVerifiedClear {
				confirmedRuns[rec.RunID] = true
			}
		}
	}
	seen := map[stepKey]bool{}
	var out []state.UnconfirmedOnce
	for _, rec := range j.records {
		if rec.Kind != KindIntent || rec.IdempotencyClass != string(domain.IdempotencyOnce) {
			continue
		}
		key := stepKey{rec.RunID, rec.StepSeq, rec.AttemptNo}
		if attempted[key] || seen[key] || confirmedRuns[rec.RunID] {
			continue
		}
		seen[key] = true
		var p intentPayload
		if err := json.Unmarshal(rec.Payload, &p); err != nil {
			return nil, fmt.Errorf("execjournal: decode intent seq %d: %w", rec.Seq, err)
		}
		out = append(out, state.UnconfirmedOnce{
			RunID: rec.RunID, LeaseID: rec.LeaseID, LeaseGen: rec.LeaseGen,
			WatchID: j.execState.KnownRuns[rec.RunID].WatchID,
			StepSeq: rec.StepSeq, AttemptNo: rec.AttemptNo,
			StepKey: p.StepKey, Params: p.Params,
			DispatchedMonoNS: rec.TSMonoNS,
		})
	}
	return out, nil
}

// PendingReconcileBatches groups buffered facts by
// (run, lease, generation) — the coordinator rejects a batch
// whose items do not all match its historical lease identity —
// and chunks each group to at most maxItemsPerBatch counted items
// (intents+attempts+budget usages; the completion rides the final
// chunk of its group and is not counted, matching the store's
// batch bound). Groups and chunks are in journal seq order, so a
// drain uploads older facts first. Only the latest completion per
// group is sent; superseded completion seqs ride the final chunk's
// Seqs so exact compaction still removes them — and only them.
func (j *Journal) PendingReconcileBatches(maxItemsPerBatch int) ([]ReconcileBatchItem, error) {
	if maxItemsPerBatch <= 0 || maxItemsPerBatch > MaxReconcileItems {
		maxItemsPerBatch = MaxReconcileItems
	}
	j.mu.Lock()
	defer j.mu.Unlock()

	type groupKey struct {
		runID, leaseID string
		gen            int64
	}
	var order []groupKey
	groups := map[groupKey][]record{}
	for _, rec := range j.records {
		key := groupKey{rec.RunID, rec.LeaseID, rec.LeaseGen}
		if _, ok := groups[key]; !ok {
			order = append(order, key)
		}
		groups[key] = append(groups[key], rec)
	}

	var items []ReconcileBatchItem
	for _, key := range order {
		recs := groups[key]
		var counted []record
		var completion *record
		var supersededSeqs []int64
		for i := range recs {
			if recs[i].Kind == KindCompletion {
				if completion != nil {
					supersededSeqs = append(supersededSeqs, completion.Seq)
				}
				rec := recs[i]
				completion = &rec
				continue
			}
			counted = append(counted, recs[i])
		}
		var chunks [][]record
		for start := 0; start < len(counted); start += maxItemsPerBatch {
			end := min(start+maxItemsPerBatch, len(counted))
			chunks = append(chunks, counted[start:end])
		}
		if len(chunks) == 0 {
			chunks = [][]record{{}}
		}
		ref := j.execState.KnownRuns[key.runID]
		for ci, chunk := range chunks {
			item := ReconcileBatchItem{
				RunID: key.runID, WatchID: ref.WatchID, AccountID: ref.AccountID,
				Req: state.ReconcileBatchReq{
					RunID: key.runID, LeaseID: key.leaseID,
					LeaseGeneration: key.gen,
					// FailureNone, not "": the wire DTO has no
					// omitempty on failure and the closed enum
					// refuses to marshal the empty string.
					Failure:      domain.FailureNone,
					BudgetUsages: map[string]state.AgentUsageInput{},
				},
			}
			for _, rec := range chunk {
				item.Seqs = append(item.Seqs, rec.Seq)
				if err := applyRecord(&item.Req, rec); err != nil {
					return nil, err
				}
			}
			if ci == len(chunks)-1 && completion != nil {
				var p completionPayload
				if err := json.Unmarshal(completion.Payload, &p); err != nil {
					return nil, fmt.Errorf("execjournal: decode completion seq %d: %w", completion.Seq, err)
				}
				item.Req.FinalStatus = p.Status
				item.Req.Failure = p.Failure
				if p.Verify != nil {
					item.Req.Verify = &state.VerifyResult{
						Verified: p.Verify.Verified, HeldID: p.Verify.HeldID,
						ObservedSlotID: p.Verify.ObservedSlotID,
						VerifiedAt:     p.Verify.VerifiedAt,
						EvidenceHash:   p.Verify.EvidenceHash,
					}
				}
				item.Seqs = append(item.Seqs, completion.Seq)
				item.Seqs = append(item.Seqs, supersededSeqs...)
			}
			for _, seq := range item.Seqs {
				if item.MinSeq == 0 || seq < item.MinSeq {
					item.MinSeq = seq
				}
				item.MaxSeq = max(item.MaxSeq, seq)
			}
			if len(item.Req.BudgetUsages) == 0 {
				item.Req.BudgetUsages = nil
			}
			items = append(items, item)
		}
	}
	return items, nil
}

func applyRecord(req *state.ReconcileBatchReq, rec record) error {
	switch rec.Kind {
	case KindIntent:
		var p intentPayload
		if err := json.Unmarshal(rec.Payload, &p); err != nil {
			return fmt.Errorf("execjournal: decode intent seq %d: %w", rec.Seq, err)
		}
		req.Intents = append(req.Intents, state.StepIntentReq{
			LeaseID: rec.LeaseID, LeaseGen: rec.LeaseGen, RunID: rec.RunID,
			Seq: rec.StepSeq, AttemptNo: rec.AttemptNo, StepKey: p.StepKey,
			IdempotencyClass: p.IdempotencyClass, Tier: p.Tier,
			PreFingerprint: p.PreFingerprint, Params: p.Params,
		})
	case KindAttempt:
		var p attemptPayload
		if err := json.Unmarshal(rec.Payload, &p); err != nil {
			return fmt.Errorf("execjournal: decode attempt seq %d: %w", rec.Seq, err)
		}
		req.Attempts = append(req.Attempts, state.StepAttemptReq{
			LeaseID: rec.LeaseID, LeaseGen: rec.LeaseGen, RunID: rec.RunID,
			Seq: rec.StepSeq, AttemptNo: rec.AttemptNo,
			PostFingerprint: p.PostFingerprint, Failure: p.Failure,
			Gate: p.Gate, Ambiguous: p.Ambiguous, OutcomeHash: p.OutcomeHash,
		})
	case KindBudgetUsage:
		var p budgetPayload
		if err := json.Unmarshal(rec.Payload, &p); err != nil {
			return fmt.Errorf("execjournal: decode budget usage seq %d: %w", rec.Seq, err)
		}
		req.BudgetUsages[p.EntryID] = p.Usage
	default:
		return fmt.Errorf("execjournal: unexpected record kind %q in batch", rec.Kind)
	}
	return nil
}

// QuarantineBatch preserves a permanent-4xx reconcile batch under
// quarantine/ (0600) for owner inspection and atomically halts
// its (watch, account) in exec_state.json, so this executor never
// claims or books that watch again until the owner resolves it.
// It does not compact: the drain caller compacts after quarantine
// so the poison batch is not re-uploaded.
func (j *Journal) QuarantineBatch(item ReconcileBatchItem, reason string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := os.MkdirAll(j.quarantineDir(), 0o700); err != nil {
		return fmt.Errorf("execjournal: create quarantine dir: %w", err)
	}
	if err := os.Chmod(j.quarantineDir(), 0o700); err != nil {
		return fmt.Errorf("execjournal: chmod quarantine dir: %w", err)
	}
	doc := struct {
		QuarantinedAt string        `json:"quarantined_at"`
		Reason        string        `json:"reason"`
		RunID         string        `json:"run_id"`
		WatchID       string        `json:"watch_id"`
		AccountID     string        `json:"account_id"`
		MinSeq        int64         `json:"min_seq"`
		MaxSeq        int64         `json:"max_seq"`
		Req           quarantineReq `json:"req"`
	}{
		QuarantinedAt: domain.FormatTS(j.clk.Now()),
		Reason:        reason,
		RunID:         item.RunID, WatchID: item.WatchID,
		AccountID: item.AccountID,
		MinSeq:    item.MinSeq, MaxSeq: item.MaxSeq,
		Req: quarantineReq{
			RunID: item.Req.RunID, LeaseID: item.Req.LeaseID,
			LeaseGeneration: item.Req.LeaseGeneration,
			Intents:         item.Req.Intents, Attempts: item.Req.Attempts,
			FinalStatus: string(item.Req.FinalStatus),
			Failure:     string(item.Req.Failure),
			Verify:      item.Req.Verify, BudgetUsages: item.Req.BudgetUsages,
		},
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("execjournal: marshal quarantine doc: %w", err)
	}
	name := fmt.Sprintf("%s-%d-%d.json", sanitizeFileComponent(item.RunID), item.MinSeq, item.MaxSeq)
	if err := writeFileAtomic(filepath.Join(j.quarantineDir(), name), append(data, '\n')); err != nil {
		return err
	}
	if item.WatchID != "" {
		st := cloneState(j.execState)
		st.LocallyHaltedWatches[item.WatchID] = item.AccountID
		if err := j.saveStateFile(st); err != nil {
			return err
		}
		j.execState = st
	}
	j.logger.Error("execjournal: quarantined reconcile batch; watch halted locally",
		"run_id", item.RunID, "watch_id", item.WatchID, "reason", reason)
	return nil
}

// quarantineReq is the on-disk shape of a quarantined batch.
// state.ReconcileBatchReq itself cannot be marshaled when
// FinalStatus is empty (closed-enum MarshalJSON rejects "" and
// the DTO carries no omitempty), so status/failure ride as plain
// strings here.
type quarantineReq struct {
	RunID           string                           `json:"run_id"`
	LeaseID         string                           `json:"lease_id"`
	LeaseGeneration int64                            `json:"lease_generation"`
	Intents         []state.StepIntentReq            `json:"intents,omitempty"`
	Attempts        []state.StepAttemptReq           `json:"attempts,omitempty"`
	FinalStatus     string                           `json:"final_status,omitempty"`
	Failure         string                           `json:"failure,omitempty"`
	Verify          *state.VerifyResult              `json:"verify,omitempty"`
	BudgetUsages    map[string]state.AgentUsageInput `json:"budget_usages,omitempty"`
}

func sanitizeFileComponent(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "run"
	}
	return b.String()
}

// CompactBatch removes exactly the records item.Seqs covers —
// no seq range, so a not-yet-uploaded completion, a later chunk,
// or another (lease, generation) group of the same run interleaved
// below MaxSeq survives. Called after the coordinator acks (or
// quarantines) a chunk. NextJournalSeq is persisted first so seq
// numbers are never reused even when compaction empties the
// journal, and the in-memory mirror swaps only after the rewrite
// is durable: on failure memory and disk both still hold the
// records, so a later drain retries instead of reporting success
// over unreconciled facts.
func (j *Journal) CompactBatch(item ReconcileBatchItem) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	covered := make(map[int64]bool, len(item.Seqs))
	for _, seq := range item.Seqs {
		covered[seq] = true
	}
	var kept []record
	removed := 0
	for _, rec := range j.records {
		if covered[rec.Seq] {
			removed++
			continue
		}
		kept = append(kept, rec)
	}
	if removed == 0 {
		return nil
	}
	st := cloneState(j.execState)
	if j.nextSeq > st.NextJournalSeq {
		st.NextJournalSeq = j.nextSeq
		if err := j.saveStateFile(st); err != nil {
			return err
		}
		j.execState = st
	}
	if err := j.rewriteJournalLocked(kept); err != nil {
		return err
	}
	j.records = kept
	return nil
}

// LoadState returns a copy of the persisted executor state.
func (j *Journal) LoadState() (ExecState, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return cloneState(j.execState), nil
}

// SaveStateAtomic persists st as the executor state. Prefer
// UpdateState for read-modify-write so concurrent journal-internal
// updates (quarantine halts, run references) are not overwritten
// by a stale copy.
func (j *Journal) SaveStateAtomic(st ExecState) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	st = cloneState(st)
	if j.nextSeq > st.NextJournalSeq {
		st.NextJournalSeq = j.nextSeq
	}
	if err := j.saveStateFile(st); err != nil {
		return err
	}
	j.execState = st
	return nil
}

// UpdateState applies fn to a copy of the state and persists it
// atomically, all under the journal lock. If fn or the persist
// fails, the previous state remains in force.
func (j *Journal) UpdateState(fn func(*ExecState) error) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	st := cloneState(j.execState)
	if err := fn(&st); err != nil {
		return err
	}
	st.ensureMaps()
	if j.nextSeq > st.NextJournalSeq {
		st.NextJournalSeq = j.nextSeq
	}
	if err := j.saveStateFile(st); err != nil {
		return err
	}
	j.execState = st
	return nil
}

// NoteRun persists the run->watch/account/lease reference. Called
// when a saga is promoted or a resumable/orphan run is synced, so
// quarantine halts and partitioned-saga checks survive restart.
func (j *Journal) NoteRun(runID string, ref RunRef) error {
	if runID == "" {
		return errors.New("execjournal: NoteRun requires run_id")
	}
	return j.UpdateState(func(st *ExecState) error {
		existing := st.KnownRuns[runID]
		// Preserve quota accounting across lease renewals/resume.
		ref.QuotaCounted = existing.QuotaCounted
		ref.QuotaWindow = existing.QuotaWindow
		st.KnownRuns[runID] = ref
		return nil
	})
}

// ClearLocalHalt removes a watch from locally_halted_watches.
// This is the owner-resolution path for a quarantined batch or a
// reconciled partitioned completion: nothing clears a halt
// automatically, because the halt is the only thing preventing
// this executor from re-booking a watch whose coordinator state
// it could not confirm.
func (j *Journal) ClearLocalHalt(watchID string) error {
	return j.UpdateState(func(st *ExecState) error {
		delete(st.LocallyHaltedWatches, watchID)
		return nil
	})
}

// SortedHaltedWatches is a small diagnostic helper for logs/tests.
func SortedHaltedWatches(st ExecState) []string {
	out := make([]string, 0, len(st.LocallyHaltedWatches))
	for watchID := range st.LocallyHaltedWatches {
		out = append(out, watchID)
	}
	sort.Strings(out)
	return out
}
