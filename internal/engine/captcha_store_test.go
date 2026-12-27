package engine

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"slot-sniper/internal/agent"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
	"slot-sniper/internal/state/storeclient"
	"slot-sniper/internal/store"
)

// Rev 8 §9 test 13: store-backed journaling. Solve attempts run
// through the real store (storeclient), so intent/attempt
// derivation, read-class partial exemption, and resume seq
// monotonicity are proven against the coordinator's own guards,
// not only the fakeState mirror.

type captchaStoreSync struct{}

func (captchaStoreSync) IsSynchronized() (bool, error) { return true, nil }

type captchaStoreFixture struct {
	client state.Client
	store  *store.Store
	dbPath string
	lease  state.LeaseGrant
	watch  state.WatchRecord
	run    state.RunRecord
	clk    *domain.FakeClock
}

func setupCaptchaStore(t *testing.T) captchaStoreFixture {
	t.Helper()
	ctx := context.Background()
	clk := domain.NewFakeClock(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	dbPath := filepath.Join(t.TempDir(), "data", "store.db")
	st, err := store.Open(ctx, dbPath, clk, domain.NewFakeMonotonicClock(0),
		captchaStoreSync{}, domain.RetentionConfig{}, store.TTLConfig{}, nil)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	spec := domain.PolicySpec{
		DefaultMode: domain.PolicyModeAuto, GlobalAllowChangeRisk: true,
		VerifyGraceSeconds: 15,
		Terms: map[string]domain.TermsRecord{
			"weversejp": {Posture: domain.TermsClear, ReviewedAt: clk.Now(), MaxAgeDays: 30},
		},
		Budgets: map[string]domain.BudgetPolicy{
			"default": {WindowKind: domain.WindowKindUTCDay, CapMicros: 1000000, DefaultReserveMicros: 1000},
		},
		Executors: map[string]domain.ExecutorPolicy{
			"node-1": {
				PrincipalID: "exec-1", NodeID: "node-1",
				Accounts: []string{"acct-1"}, Providers: []string{"weversejp"},
				EnableTakeover: true, PartitionQuotaCap: 1,
			},
		},
		Watches: []domain.WatchSpec{{
			WatchID: "watch-1", Provider: "weversejp", AccountID: "acct-1",
			TargetKey: "event-1", Enabled: true, Mode: domain.PolicyModeAuto,
			FloorAt: testFloor, RequiresTakeover: true,
			PollIntervalSeconds: 60, AllowedDomains: []string{"example.invalid"},
			SecretRef: "ref:provider-login",
		}},
	}
	if err := st.BootstrapPolicyIfEmpty(ctx, &spec); err != nil {
		t.Fatalf("BootstrapPolicyIfEmpty: %v", err)
	}
	client := storeclient.New(st, "node-1", 30*time.Second, 60*time.Second)
	snap, err := client.Sync(ctx)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if len(snap.Watches) != 1 {
		t.Fatalf("sync watches = %+v, want 1", snap.Watches)
	}
	if err := client.AckPolicy(ctx, snap.ActivePolicyVersion, snap.ActivePolicyHash); err != nil {
		t.Fatalf("AckPolicy: %v", err)
	}
	grant, err := client.ClaimPollLease(ctx, "watch-1")
	if err != nil {
		t.Fatalf("ClaimPollLease: %v", err)
	}
	ack, err := client.ReportObservation(ctx, grant.LeaseID, grant.Generation, state.ObservationInput{
		WatchID: "watch-1", Verdict: domain.ObserveOpenReservable, Gate: domain.GateNone,
		Slots:   []domain.Slot{testTarget},
		RawHash: "raw-obs",
	})
	if err != nil {
		t.Fatalf("ReportObservation: %v", err)
	}
	saga, run, err := client.PromoteToSaga(ctx, state.PromoteToSagaReq{
		WatchID: "watch-1", LeaseID: grant.LeaseID, LeaseGen: grant.Generation,
		RunKind: domain.RunKindBook, ObsID: ack.ObsID, TargetSlotID: testTarget.SlotID,
	})
	if err != nil {
		t.Fatalf("PromoteToSaga: %v", err)
	}
	return captchaStoreFixture{
		client: client, store: st, dbPath: dbPath,
		lease: saga, watch: snap.Watches[0], run: run, clk: clk,
	}
}

type captchaStepRow struct {
	seq     int
	key     string
	class   string
	tier    string
	status  string
	preFP   string
	params  string
	failure string
	gate    string
	postFP  string
}

func queryCaptchaSteps(t *testing.T, dbPath, runID string) []captchaStepRow {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+dbPath+"?mode=ro")
	if err != nil {
		t.Fatalf("open store db read-only: %v", err)
	}
	defer func() { _ = db.Close() }()
	rows, err := db.Query(`
		SELECT s.seq, s.step_key, s.idempotency_class, s.current_tier, s.status,
		       s.pre_fingerprint, s.params_json,
		       COALESCE(a.failure_kind, ''), COALESCE(a.gate_kind, ''),
		       COALESCE(a.post_fingerprint, '')
		FROM run_steps s
		LEFT JOIN step_attempts a ON a.step_id = s.step_id
		WHERE s.run_id = ?
		ORDER BY s.seq, a.attempt_no`, runID)
	if err != nil {
		t.Fatalf("query run_steps: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var out []captchaStepRow
	for rows.Next() {
		var r captchaStepRow
		if err := rows.Scan(&r.seq, &r.key, &r.class, &r.tier, &r.status,
			&r.preFP, &r.params, &r.failure, &r.gate, &r.postFP); err != nil {
			t.Fatalf("scan step row: %v", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("step rows: %v", err)
	}
	return out
}

func newCaptchaStoreEngine(f captchaStoreFixture, h *captchaHarness) *Engine {
	mgr := agent.NewManager(f.client, h, nil, nil)
	return New(f.client, mgr, f.clk, nil, nil,
		WithSleeper(func(context.Context, time.Duration) error { return nil }))
}

func TestCaptchaStoreBackedJournalingCleared(t *testing.T) {
	f := setupCaptchaStore(t)
	x := newCaptchaExec()
	x.gated = true
	x.verify = []verifyReply{bookedVerify(testTarget.SlotID)}
	harness := &captchaHarness{onCall: func(int, agent.AgentStepRequest) { x.gated = false }}
	eng := newCaptchaStoreEngine(f, harness)

	res, err := eng.ExecuteBook(context.Background(), f.lease, f.watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusBooked {
		t.Fatalf("res = %+v, want booked", res)
	}
	steps := queryCaptchaSteps(t, f.dbPath, f.run.RunID)
	byKey := map[string]captchaStepRow{}
	for _, s := range steps {
		byKey[s.key] = s
	}
	solve, ok := byKey[StepSolveCaptcha]
	if !ok {
		t.Fatalf("no solve_captcha step in store: %+v", steps)
	}
	if solve.seq != 3 || solve.class != string(domain.IdempotencyRead) ||
		solve.tier != string(domain.TierAgentStep) || solve.status != "succeeded" ||
		solve.failure != string(domain.FailureNone) || solve.gate != string(domain.GateNone) {
		t.Errorf("solve step = %+v, want seq3/read/agent_step/succeeded/none/none", solve)
	}
	if solve.preFP != captchaGateStateFingerprint() {
		t.Errorf("solve pre-fingerprint = %q, want gate-state hash", solve.preFP)
	}
	if strings.Contains(solve.params, "secret_ref") || strings.Contains(solve.params, "held_id") {
		t.Errorf("solve params carry secret ref or held ID: %s", solve.params)
	}
	if byKey[StepPrepareBook].seq != 0 || byKey[StepPrepareBook].status != "succeeded" ||
		byKey[StepBook].seq != 1 || byKey[StepBook].status != "succeeded" {
		t.Errorf("prepare/book steps = %+v, want seq0/seq1 succeeded", steps)
	}
	run, err := f.store.GetRun(context.Background(), f.run.RunID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if run.Status != domain.StatusBooked {
		t.Errorf("store run status = %s, want booked", run.Status)
	}
}

func TestCaptchaStoreBackedJournalingFailedAndResumeSeq(t *testing.T) {
	ctx := context.Background()
	f := setupCaptchaStore(t)
	x := newCaptchaExec()
	x.gated = true
	harness := &captchaHarness{replies: []captchaHarnessReply{
		captchaNeedHuman(domain.GateCaptcha, domain.FailureGateTriggered),
		captchaNeedHuman(domain.GateCaptcha, domain.FailureGateTriggered),
	}}
	eng := newCaptchaStoreEngine(f, harness)

	res, err := eng.ExecuteBook(ctx, f.lease, f.watch, testTarget, x, fakeTools{})
	if err != nil {
		t.Fatalf("ExecuteBook: %v", err)
	}
	if res.Status != domain.StatusNeedsHuman || res.Gate != domain.GateCaptcha ||
		res.PauseID == "" {
		t.Fatalf("res = %+v, want needs_human/captcha with pause", res)
	}
	if res.NextSeq != 5 || res.CaptchaAttemptsUsed != 2 {
		t.Fatalf("res NextSeq/used = %d/%d, want 5/2", res.NextSeq, res.CaptchaAttemptsUsed)
	}
	steps := queryCaptchaSteps(t, f.dbPath, f.run.RunID)
	if len(steps) != 2 {
		t.Fatalf("steps = %+v, want exactly two solve attempts", steps)
	}
	for i, s := range steps {
		if s.key != StepSolveCaptcha || s.seq != 3+i ||
			s.class != string(domain.IdempotencyRead) || s.status != "failed" ||
			s.failure != string(domain.FailureGateTriggered) ||
			s.gate != string(domain.GateCaptcha) {
			t.Errorf("solve step %d = %+v, want seq%d/read/failed/gate_triggered/captcha", i, s, 3+i)
		}
	}
	// Read-class partial exemption: the run paused for a human,
	// it did not derive partial_effects_blocked.
	run, err := f.store.GetRun(ctx, f.run.RunID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if run.Status != domain.StatusNeedsHuman {
		t.Fatalf("store run status = %s, want needs_human (not partial-blocked)", run.Status)
	}

	// Owner resolves the pause (gate cleared out-of-band), resume
	// carries NextSeq + attempts used: prepare/book allocate
	// above every solve seq, monotonic, no collision.
	raw, _, err := f.store.IssueAssistanceToken(ctx, "owner-1", res.PauseID)
	if err != nil {
		t.Fatalf("IssueAssistanceToken: %v", err)
	}
	if _, err := f.store.ConsumeAssistanceTokenAndResumePause(ctx, "owner-1", res.PauseID, raw); err != nil {
		t.Fatalf("ConsumeAssistanceTokenAndResumePause: %v", err)
	}
	resumedLease, err := f.client.ClaimResumeLease(ctx, "watch-1", f.run.RunID)
	if err != nil {
		t.Fatalf("ClaimResumeLease: %v", err)
	}
	x.gated = false
	// Resume verify grace polls 5 times (0/1/2/4/8s) before
	// re-running the book phase; the booked reply is for the
	// post-book VERIFY.
	x.verify = []verifyReply{{}, {}, {}, {}, {}, bookedVerify(testTarget.SlotID)}
	res2, err := eng.ResumeAfterPause(ctx, resumedLease, run, res.PauseID,
		ResumeInput{
			Phase: ResumePhaseBeforeBook, Target: testTarget,
			NextSeq: res.NextSeq, CaptchaAttemptsUsed: res.CaptchaAttemptsUsed,
		}, x, fakeTools{})
	if err != nil {
		t.Fatalf("ResumeAfterPause: %v", err)
	}
	if res2.Status != domain.StatusBooked {
		t.Fatalf("resume res = %+v, want booked", res2)
	}
	if harness.calls != 2 {
		t.Errorf("harness calls = %d, want 2 (no new attempts after owner clear)", harness.calls)
	}
	steps = queryCaptchaSteps(t, f.dbPath, f.run.RunID)
	seen := map[int]string{}
	for _, s := range steps {
		if prev, dup := seen[s.seq]; dup {
			t.Errorf("seq %d reused by %s and %s", s.seq, prev, s.key)
		}
		seen[s.seq] = s.key
	}
	if seen[5] != StepPrepareBook || seen[6] != StepBook {
		t.Errorf("resume seqs = %v, want prepare=5 book=6 above solve seqs 3,4", seen)
	}
	if res2.NextSeq != 7 {
		t.Errorf("resume NextSeq = %d, want 7", res2.NextSeq)
	}
}
