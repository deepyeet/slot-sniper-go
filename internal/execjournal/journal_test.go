package execjournal

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

func openTestJournal(t *testing.T) (*Journal, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "exec-state")
	j, err := Open(dir, domain.NewFakeClock(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)), nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { j.Close() })
	return j, dir
}

func intent(runID string, seq, attempt int, class domain.IdempotencyClass) state.StepIntentReq {
	return state.StepIntentReq{
		LeaseID: "lease-" + runID, LeaseGen: 3, RunID: runID,
		Seq: seq, AttemptNo: attempt, StepKey: "book",
		IdempotencyClass: class, Tier: domain.TierDeterministic,
		PreFingerprint: "pre",
		Params:         domain.StepParams{EndpointName: "book", TargetSlotID: "slot-1", Quantity: 1},
	}
}

func attempt(runID string, seq, attemptNo int) state.StepAttemptReq {
	return state.StepAttemptReq{
		LeaseID: "lease-" + runID, LeaseGen: 3, RunID: runID,
		Seq: seq, AttemptNo: attemptNo, PostFingerprint: "post",
		Failure: domain.FailureNone, Gate: domain.GateNone,
	}
}

// Required test (PLAN.md T3.2): compaction removes only the acked
// run's records; an interleaved run's facts survive intact.
func TestJournalCompactRunPreservesInterleavedRun(t *testing.T) {
	j, dir := openTestJournal(t)
	if err := j.NoteRun("run-a", RunRef{WatchID: "watch-a", AccountID: "acct-a", LeaseID: "lease-run-a", LeaseGen: 3, RunKind: domain.RunKindBook}); err != nil {
		t.Fatal(err)
	}
	if err := j.NoteRun("run-b", RunRef{WatchID: "watch-b", AccountID: "acct-b", LeaseID: "lease-run-b", LeaseGen: 3, RunKind: domain.RunKindBook}); err != nil {
		t.Fatal(err)
	}
	// Interleave A and B facts.
	for _, step := range []struct {
		run string
		seq int
	}{
		{"run-a", 0}, {"run-b", 0}, {"run-a", 1}, {"run-b", 1},
	} {
		if err := j.AppendIntent(intent(step.run, step.seq, 1, domain.IdempotencyOnce), 100); err != nil {
			t.Fatal(err)
		}
		if err := j.AppendAttempt(attempt(step.run, step.seq, 1), 200); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.AppendCompletion("run-a", "lease-run-a", 3, domain.StatusBooked,
		&state.VerifyResult{Verified: true, HeldID: "held-1", ObservedSlotID: "slot-1"}, domain.FailureNone); err != nil {
		t.Fatal(err)
	}

	items, err := j.PendingReconcileBatches(50)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("batches = %d, want 2 (one per run)", len(items))
	}
	var itemA ReconcileBatchItem
	for _, item := range items {
		if item.RunID == "run-a" {
			itemA = item
		}
	}
	if itemA.Req.FinalStatus != domain.StatusBooked || itemA.Req.Verify == nil || !itemA.Req.Verify.Verified {
		t.Fatalf("run-a batch missing completion: %+v", itemA.Req)
	}
	if err := j.CompactBatch(itemA); err != nil {
		t.Fatal(err)
	}

	items, err = j.PendingReconcileBatches(50)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].RunID != "run-b" {
		t.Fatalf("after compact batches = %+v, want only run-b", items)
	}
	if len(items[0].Req.Intents) != 2 || len(items[0].Req.Attempts) != 2 {
		t.Fatalf("run-b facts lost: intents=%d attempts=%d", len(items[0].Req.Intents), len(items[0].Req.Attempts))
	}
	if items[0].WatchID != "watch-b" || items[0].AccountID != "acct-b" {
		t.Fatalf("run-b identity = %s/%s", items[0].WatchID, items[0].AccountID)
	}

	// Reopen: compaction is durable, seq numbers not reused.
	j.Close()
	j2, err := Open(dir, domain.RealClock{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j2.Close()
	if err := j2.AppendIntent(intent("run-b", 2, 1, domain.IdempotencyOnce), 300); err != nil {
		t.Fatal(err)
	}
	items, err = j2.PendingReconcileBatches(50)
	if err != nil {
		t.Fatal(err)
	}
	if items[0].MaxSeq <= itemA.MaxSeq {
		t.Fatalf("seq reused after compaction+reopen: max=%d, compacted up to %d", items[0].MaxSeq, itemA.MaxSeq)
	}
}

// B2 regression: completion journaled BEFORE >50 counted facts
// rides the final chunk; compacting chunk 1 (then a transient stop
// before chunk 2) must not delete it, nor another (lease, gen)
// group of the same run interleaved below chunk 1's MaxSeq.
func TestCompactBatchPreservesEarlyCompletionAndOtherGroup(t *testing.T) {
	j, _ := openTestJournal(t)
	if err := j.NoteRun("run-a", RunRef{WatchID: "watch-a", AccountID: "acct-a", LeaseID: "lease-run-a", LeaseGen: 3, RunKind: domain.RunKindBook}); err != nil {
		t.Fatal(err)
	}
	if err := j.AppendCompletion("run-a", "lease-run-a", 3, domain.StatusNeedsHuman, nil, domain.FailureUnknown); err != nil {
		t.Fatal(err)
	}
	other := intent("run-a", 99, 1, domain.IdempotencyRead)
	other.LeaseID, other.LeaseGen = "lease-other", 4
	if err := j.AppendIntent(other, 100); err != nil {
		t.Fatal(err)
	}
	for seq := 0; seq < 51; seq++ {
		if err := j.AppendIntent(intent("run-a", seq, 1, domain.IdempotencyRead), int64(seq)); err != nil {
			t.Fatal(err)
		}
	}
	items, err := j.PendingReconcileBatches(50)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 {
		t.Fatalf("batches = %d, want 3 (2 chunks + other group)", len(items))
	}
	if items[0].Req.FinalStatus != "" || items[1].Req.FinalStatus != domain.StatusNeedsHuman {
		t.Fatalf("completion placement: chunk1=%q chunk2=%q", items[0].Req.FinalStatus, items[1].Req.FinalStatus)
	}
	// Chunk 1 acked, then drain stops transiently before chunk 2.
	if err := j.CompactBatch(items[0]); err != nil {
		t.Fatal(err)
	}
	items, err = j.PendingReconcileBatches(50)
	if err != nil {
		t.Fatal(err)
	}
	var final, otherGroup *ReconcileBatchItem
	for i := range items {
		if items[i].Req.FinalStatus == domain.StatusNeedsHuman {
			final = &items[i]
		}
		if items[i].Req.LeaseID == "lease-other" {
			otherGroup = &items[i]
		}
	}
	if final == nil || len(final.Req.Intents) != 1 {
		t.Fatalf("early completion lost after chunk-1 compaction: %+v", items)
	}
	if otherGroup == nil || len(otherGroup.Req.Intents) != 1 {
		t.Fatalf("other group lost after chunk-1 compaction: %+v", items)
	}
}

// Required test (PLAN.md T3.2): reconcile chunks never exceed 50
// counted items, completion rides the final chunk.
func TestReconcileChunkingUnder50Items(t *testing.T) {
	j, _ := openTestJournal(t)
	if err := j.NoteRun("run-a", RunRef{WatchID: "watch-a", AccountID: "acct-a", LeaseID: "lease-run-a", LeaseGen: 3, RunKind: domain.RunKindBook}); err != nil {
		t.Fatal(err)
	}
	// 60 intent+attempt pairs = 120 counted items -> 3 chunks.
	for seq := 0; seq < 60; seq++ {
		if err := j.AppendIntent(intent("run-a", seq, 1, domain.IdempotencyIdempotentWrite), int64(seq)); err != nil {
			t.Fatal(err)
		}
		if err := j.AppendAttempt(attempt("run-a", seq, 1), int64(seq)); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.AppendBudgetUsage("run-a", "entry-1", state.AgentUsageInput{InputTokens: 10, CostMicros: 5}); err != nil {
		t.Fatal(err)
	}
	if err := j.AppendCompletion("run-a", "lease-run-a", 3, domain.StatusBooked, nil, domain.FailureNone); err != nil {
		t.Fatal(err)
	}

	items, err := j.PendingReconcileBatches(50)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 {
		t.Fatalf("chunks = %d, want 3", len(items))
	}
	total := 0
	for i, item := range items {
		counted := len(item.Req.Intents) + len(item.Req.Attempts) + len(item.Req.BudgetUsages)
		if counted > 50 {
			t.Fatalf("chunk %d counted items = %d > 50", i, counted)
		}
		total += counted
		if i < len(items)-1 && item.Req.FinalStatus != "" {
			t.Fatalf("chunk %d carries final status early", i)
		}
		if i > 0 && item.MinSeq <= items[i-1].MaxSeq {
			t.Fatalf("chunk seq ranges overlap: %+v then %+v", items[i-1], item)
		}
	}
	if total != 121 {
		t.Fatalf("total counted = %d, want 121", total)
	}
	last := items[len(items)-1]
	if last.Req.FinalStatus != domain.StatusBooked {
		t.Fatalf("final chunk status = %q", last.Req.FinalStatus)
	}
	if last.Req.BudgetUsages["entry-1"].CostMicros != 5 {
		t.Fatalf("budget usage missing from final chunk: %+v", last.Req.BudgetUsages)
	}

	// Oversized caller request is clamped to the store bound.
	items, err = j.PendingReconcileBatches(500)
	if err != nil {
		t.Fatal(err)
	}
	for i, item := range items {
		if counted := len(item.Req.Intents) + len(item.Req.Attempts) + len(item.Req.BudgetUsages); counted > 50 {
			t.Fatalf("clamped chunk %d counted = %d > 50", i, counted)
		}
	}
}

// Required test (PLAN.md T3.2): quarantine preserves the batch and
// halts (watch, account) persistently.
func TestQuarantineHaltsWatchLocally(t *testing.T) {
	j, dir := openTestJournal(t)
	if err := j.NoteRun("run-a", RunRef{WatchID: "watch-a", AccountID: "acct-a", LeaseID: "lease-run-a", LeaseGen: 3, RunKind: domain.RunKindBook}); err != nil {
		t.Fatal(err)
	}
	if err := j.AppendIntent(intent("run-a", 0, 1, domain.IdempotencyOnce), 100); err != nil {
		t.Fatal(err)
	}
	items, err := j.PendingReconcileBatches(50)
	if err != nil || len(items) != 1 {
		t.Fatalf("batches=%v err=%v", items, err)
	}
	if err := j.QuarantineBatch(items[0], "rpc: 409 conflict"); err != nil {
		t.Fatal(err)
	}
	st, err := j.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if st.LocallyHaltedWatches["watch-a"] != "acct-a" {
		t.Fatalf("halted = %v, want watch-a->acct-a", st.LocallyHaltedWatches)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "quarantine"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("quarantine entries=%v err=%v", entries, err)
	}
	info, err := entries[0].Info()
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("quarantine file perm = %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(filepath.Join(dir, "quarantine", entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "409 conflict") {
		t.Fatalf("quarantine doc missing reason: %s", data)
	}

	// Halt survives reopen.
	j.Close()
	j2, err := Open(dir, domain.RealClock{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j2.Close()
	st, err = j2.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if st.LocallyHaltedWatches["watch-a"] != "acct-a" {
		t.Fatalf("halt lost across reopen: %v", st.LocallyHaltedWatches)
	}
	// Owner resolution clears the halt explicitly.
	if err := j2.ClearLocalHalt("watch-a"); err != nil {
		t.Fatal(err)
	}
	st, err = j2.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.LocallyHaltedWatches["watch-a"]; ok {
		t.Fatalf("halt not cleared: %v", st.LocallyHaltedWatches)
	}
}

func TestScanUnconfirmedOnce(t *testing.T) {
	j, _ := openTestJournal(t)
	if err := j.NoteRun("run-a", RunRef{WatchID: "watch-a", AccountID: "acct-a", LeaseID: "lease-run-a", LeaseGen: 3, RunKind: domain.RunKindBook}); err != nil {
		t.Fatal(err)
	}
	// seq 0 once, no attempt -> unconfirmed.
	if err := j.AppendIntent(intent("run-a", 0, 1, domain.IdempotencyOnce), 111); err != nil {
		t.Fatal(err)
	}
	// seq 1 once with attempt -> confirmed outcome.
	if err := j.AppendIntent(intent("run-a", 1, 1, domain.IdempotencyOnce), 222); err != nil {
		t.Fatal(err)
	}
	if err := j.AppendAttempt(attempt("run-a", 1, 1), 333); err != nil {
		t.Fatal(err)
	}
	// seq 2 read, no attempt -> not a once step.
	if err := j.AppendIntent(intent("run-a", 2, 1, domain.IdempotencyRead), 444); err != nil {
		t.Fatal(err)
	}
	unconfirmed, err := j.ScanUnconfirmedOnce()
	if err != nil {
		t.Fatal(err)
	}
	if len(unconfirmed) != 1 {
		t.Fatalf("unconfirmed = %+v, want 1", unconfirmed)
	}
	got := unconfirmed[0]
	if got.RunID != "run-a" || got.WatchID != "watch-a" || got.StepSeq != 0 || got.DispatchedMonoNS != 111 {
		t.Fatalf("unconfirmed = %+v", got)
	}
	if got.Params.TargetSlotID != "slot-1" {
		t.Fatalf("params lost: %+v", got.Params)
	}
}

func TestTornTailTruncatedAndCorruptMiddleFails(t *testing.T) {
	j, dir := openTestJournal(t)
	if err := j.AppendIntent(intent("run-a", 0, 1, domain.IdempotencyOnce), 100); err != nil {
		t.Fatal(err)
	}
	j.Close()
	// Simulate crash mid-append: partial final line.
	f, err := os.OpenFile(filepath.Join(dir, "journal.jsonl"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"seq":2,"kind":"inte`); err != nil {
		t.Fatal(err)
	}
	f.Close()

	j2, err := Open(dir, domain.RealClock{}, nil)
	if err != nil {
		t.Fatalf("Open with torn tail: %v", err)
	}
	items, err := j2.PendingReconcileBatches(50)
	if err != nil || len(items) != 1 || len(items[0].Req.Intents) != 1 {
		t.Fatalf("after torn truncation batches=%+v err=%v", items, err)
	}
	j2.Close()

	// Corrupt a non-final line: hard failure, no silent reset.
	if err := j2AppendTwo(dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "journal.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 2 {
		t.Fatalf("journal lines = %d", len(lines))
	}
	lines[0] = strings.Replace(lines[0], "run-a", "run-x", 1) // breaks CRC
	if err := os.WriteFile(filepath.Join(dir, "journal.jsonl"),
		[]byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, domain.RealClock{}, nil); err == nil {
		t.Fatal("Open with corrupt middle line succeeded, want error")
	}
}

func j2AppendTwo(dir string) error {
	j, err := Open(dir, domain.RealClock{}, nil)
	if err != nil {
		return err
	}
	defer j.Close()
	return j.AppendAttempt(attempt("run-a", 0, 1), 200)
}

func TestStateAtomicPermsAndCorruptStateFails(t *testing.T) {
	j, dir := openTestJournal(t)
	if err := j.UpdateState(func(st *ExecState) error {
		st.SelfNodeID = "node-1"
		st.PartitionQuotaUsedByWindow["2026-12-20"] = 2
		st.PendingOpTokens["claim_poll:watch-a"] = "token-1"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"exec_state.json", "journal.jsonl"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s perm = %o, want 600", name, info.Mode().Perm())
		}
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("work dir perm = %o, want 700", info.Mode().Perm())
	}
	j.Close()

	j2, err := Open(dir, domain.RealClock{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := j2.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if st.SelfNodeID != "node-1" || st.PartitionQuotaUsedByWindow["2026-12-20"] != 2 ||
		st.PendingOpTokens["claim_poll:watch-a"] != "token-1" {
		t.Fatalf("state lost across reopen: %+v", st)
	}
	j2.Close()

	if err := os.WriteFile(filepath.Join(dir, "exec_state.json"), []byte("{nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, domain.RealClock{}, nil); err == nil {
		t.Fatal("Open with corrupt exec_state.json succeeded, want error")
	}
}
