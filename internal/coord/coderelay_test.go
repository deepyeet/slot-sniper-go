package coord_test

// Route #43 email-code relay (2026-12-22, docs/EXAMPLE_CAFE.md;
// review B1): executor-only (agent ceiling unchanged -> 403),
// unbound/fabricated-window requests refused before the relay
// is invoked, saga lease holder/watch/phase/expiry and watch
// enabled/mode/secret_ref re-validated in-store (fabricated
// lease/run, polling-phase lease, disabled/observe watch all
// generic 403, relay untouched), nil relay fails closed typed
// needs_code, and the code never appears in logs or error
// text. The fake code below is a test fixture value.

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/rpc"
	"slot-sniper/internal/state"
)

const fakeRelayCode = "731905"

// syncBuffer is a mutex-guarded log sink: background coord
// loops write logs concurrently with test reads (race-found
// on dev-vm x86, 2026-12-27).
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// standingBookPolicy puts watch-1 in the posture the relay
// requires: AUTO, not alert-only, identity secret_ref present
// (testPolicy already sets AUTO; secret_ref is the addition).
func standingBookPolicy(p *domain.PolicySpec) {
	p.Watches[0].SecretRef = domain.SecretRef("ref:test-identity")
}

// sagaLease drives claim -> observation -> promote so the
// executor holds a real coordinator saga lease + book run.
func sagaLease(t *testing.T, f *fixture) (leaseID string, gen int64, runID string) {
	t.Helper()
	ctx := context.Background()
	snapshot, err := f.exec.ExecSync(ctx)
	if err != nil {
		t.Fatalf("ExecSync: %v", err)
	}
	if err := f.exec.AckPolicy(ctx, snapshot.ActivePolicyVersion, snapshot.ActivePolicyHash,
		rpc.IdempotencyKeyFor(snapshot.SelfNodeID, "POST /v1/policy/ack", "1", snapshot.ActivePolicyHash)); err != nil {
		t.Fatalf("AckPolicy: %v", err)
	}
	claim, err := f.exec.ClaimPoll(ctx, "watch-1", "claim-token-relay")
	if err != nil {
		t.Fatalf("ClaimPoll: %v", err)
	}
	ack, err := f.exec.ReportObservation(ctx, claim.Grant.LeaseID, claim.Grant.Generation,
		state.ObservationInput{
			WatchID: "watch-1", Verdict: domain.ObserveOpenReservable, Gate: domain.GateNone,
			Slots: []domain.Slot{{
				SlotID: "slot-1", EventKey: "event-1", StartsAt: slotStart,
				Capacity: 1, Reservable: true, RawHash: "raw-1",
			}},
			RawHash: "raw-1",
		}, rpc.IdempotencyKeyFor("exec-node", "POST /v1/observations", "watch-1", "relay"))
	if err != nil {
		t.Fatalf("ReportObservation: %v", err)
	}
	promoted, err := f.exec.PromoteSaga(ctx, state.PromoteToSagaReq{
		WatchID: "watch-1", LeaseID: claim.Grant.LeaseID, LeaseGen: claim.Grant.Generation,
		RunKind: domain.RunKindBook, ObsID: ack.ObsID, TargetSlotID: "slot-1",
	}, "promote-token-relay")
	if err != nil {
		t.Fatalf("PromoteSaga: %v", err)
	}
	return promoted.Grant.LeaseID, promoted.Grant.Generation, promoted.Run.RunID
}

func boundCodeRelayRequest(leaseID string, gen int64, runID string) rpc.CodeRelayRequest {
	return rpc.CodeRelayRequest{
		LeaseID:       leaseID,
		LeaseGen:      gen,
		RunID:         runID,
		HoldID:        "hold-1",
		WatchID:       "watch-1",
		EmailRef:      domain.SecretRef("ref:test-email"),
		SlotID:        "slot-1",
		Date:          "2027-03-10",
		RequestedAt:   coordNow,
		HoldExpiresAt: coordNow.Add(15 * time.Minute),
	}
}

func TestCodeRelayExecutorAllowedAgentAndOwnerForbidden(t *testing.T) {
	var calls atomic.Int32
	var wantRun string
	relay := func(_ context.Context, req rpc.CodeRelayRequest) (string, error) {
		calls.Add(1)
		if req.RunID != wantRun || req.HoldID != "hold-1" || req.LeaseID == "" {
			t.Errorf("relay req binding run/hold/lease mismatch")
		}
		return fakeRelayCode, nil
	}
	var logBuf syncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	f := newFixtureCodeRelay(t, relay, logger, standingBookPolicy)
	ctx := context.Background()
	leaseID, gen, runID := sagaLease(t, f)
	wantRun = runID
	req := boundCodeRelayRequest(leaseID, gen, runID)

	resp, err := f.exec.RequestEmailCode(ctx, req)
	if err != nil {
		t.Fatalf("executor RequestEmailCode: %v", err)
	}
	if resp.Status != rpc.CodeRelayStatusCode || resp.Code != fakeRelayCode {
		t.Fatalf("resp status = %q, code match = %v", resp.Status, resp.Code == fakeRelayCode)
	}
	if calls.Load() != 1 {
		t.Fatalf("relay calls = %d, want 1", calls.Load())
	}
	if _, err := f.agent.RequestEmailCode(ctx, req); err == nil {
		t.Fatal("agent RequestEmailCode succeeded, want 403")
	} else {
		wantRPCError(t, err, 403)
	}
	if _, err := f.owner.RequestEmailCode(ctx, req); err == nil {
		t.Fatal("owner RequestEmailCode succeeded, want 403")
	} else {
		wantRPCError(t, err, 403)
	}
	if calls.Load() != 1 {
		t.Fatalf("relay calls after forbidden = %d, want 1", calls.Load())
	}
	if strings.Contains(logBuf.String(), fakeRelayCode) {
		t.Fatal("code appeared in coordinator logs")
	}
}

func TestCodeRelayFabricatedLeaseAndRunRefused(t *testing.T) {
	var calls atomic.Int32
	relay := func(context.Context, rpc.CodeRelayRequest) (string, error) {
		calls.Add(1)
		return fakeRelayCode, nil
	}
	f := newFixtureCodeRelay(t, relay, nil, standingBookPolicy)
	ctx := context.Background()
	leaseID, gen, runID := sagaLease(t, f)
	for name, mutate := range map[string]func(*rpc.CodeRelayRequest){
		"fabricated lease": func(r *rpc.CodeRelayRequest) { r.LeaseID = "lease-fabricated" },
		"wrong gen":        func(r *rpc.CodeRelayRequest) { r.LeaseGen = gen + 1 },
		"fabricated run":   func(r *rpc.CodeRelayRequest) { r.RunID = "run-fabricated" },
		"wrong watch":      func(r *rpc.CodeRelayRequest) { r.WatchID = "watch-nope" },
	} {
		req := boundCodeRelayRequest(leaseID, gen, runID)
		mutate(&req)
		if _, err := f.exec.RequestEmailCode(ctx, req); err == nil {
			t.Errorf("%s: succeeded, want 403", name)
		} else {
			wantRPCError(t, err, 403)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("relay invoked %d times for fabricated binding, want 0", calls.Load())
	}
}

func TestCodeRelayPollingPhaseLeaseRefused(t *testing.T) {
	var calls atomic.Int32
	relay := func(context.Context, rpc.CodeRelayRequest) (string, error) {
		calls.Add(1)
		return fakeRelayCode, nil
	}
	f := newFixtureCodeRelay(t, relay, nil, standingBookPolicy)
	ctx := context.Background()
	snapshot, err := f.exec.ExecSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.exec.AckPolicy(ctx, snapshot.ActivePolicyVersion, snapshot.ActivePolicyHash,
		rpc.IdempotencyKeyFor(snapshot.SelfNodeID, "POST /v1/policy/ack", "1", snapshot.ActivePolicyHash)); err != nil {
		t.Fatal(err)
	}
	claim, err := f.exec.ClaimPoll(ctx, "watch-1", "claim-token-polling")
	if err != nil {
		t.Fatal(err)
	}
	req := boundCodeRelayRequest(claim.Grant.LeaseID, claim.Grant.Generation, "run-invented")
	if _, err := f.exec.RequestEmailCode(ctx, req); err == nil {
		t.Fatal("polling-phase lease relay succeeded, want 403")
	} else {
		wantRPCError(t, err, 403)
	}
	if calls.Load() != 0 {
		t.Fatalf("relay invoked for polling lease, calls = %d", calls.Load())
	}
}

func TestCodeRelayDisabledAndObserveWatchRefused(t *testing.T) {
	// Real saga lease under standing-book posture, then the
	// owner tightens the watch mid-saga: relay must refuse
	// against the CURRENT watch/policy, not the posture at
	// promote time.
	for name, tighten := range map[string]func(*domain.PolicySpec){
		"disabled watch": func(p *domain.PolicySpec) { p.Watches[0].Enabled = false },
		"observe mode": func(p *domain.PolicySpec) {
			p.Watches[0].Mode = domain.PolicyModeNotify
			p.Watches[0].AlertOnly = true
		},
		"no secret_ref": func(p *domain.PolicySpec) { p.Watches[0].SecretRef = "" },
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			relay := func(context.Context, rpc.CodeRelayRequest) (string, error) {
				calls.Add(1)
				return fakeRelayCode, nil
			}
			f := newFixtureCodeRelay(t, relay, nil, standingBookPolicy)
			leaseID, gen, runID := sagaLease(t, f)
			policy := testPolicy()
			standingBookPolicy(&policy)
			tighten(&policy)
			domain.ApplyPolicyDefaults(&policy)
			if _, err := f.owner.ApplyPolicy(context.Background(), policy,
				rpc.IdempotencyKeyFor("owner-1", "POST /v1/policy/apply", name)); err != nil {
				t.Fatalf("ApplyPolicy tighten: %v", err)
			}
			if _, err := f.exec.RequestEmailCode(context.Background(),
				boundCodeRelayRequest(leaseID, gen, runID)); err == nil {
				t.Fatal("relay succeeded, want 403")
			} else {
				wantRPCError(t, err, 403)
			}
			if calls.Load() != 0 {
				t.Fatalf("relay invoked, calls = %d", calls.Load())
			}
		})
	}
}

func TestCodeRelayFabricatedWindowRefused(t *testing.T) {
	var calls atomic.Int32
	relay := func(context.Context, rpc.CodeRelayRequest) (string, error) {
		calls.Add(1)
		return fakeRelayCode, nil
	}
	f := newFixtureCodeRelay(t, relay, nil, standingBookPolicy)
	ctx := context.Background()
	leaseID, gen, runID := sagaLease(t, f)
	for name, mutate := range map[string]func(*rpc.CodeRelayRequest){
		"stale requested": func(r *rpc.CodeRelayRequest) {
			r.RequestedAt = coordNow.Add(-time.Hour)
			r.HoldExpiresAt = coordNow.Add(14 * time.Minute)
		},
		"future requested": func(r *rpc.CodeRelayRequest) {
			r.RequestedAt = coordNow.Add(time.Hour)
			r.HoldExpiresAt = coordNow.Add(time.Hour + 15*time.Minute)
		},
		"overlong window": func(r *rpc.CodeRelayRequest) {
			r.HoldExpiresAt = coordNow.Add(2 * time.Hour)
		},
		"expired hold": func(r *rpc.CodeRelayRequest) {
			r.RequestedAt = coordNow.Add(-15 * time.Minute)
			r.HoldExpiresAt = coordNow.Add(-time.Minute)
		},
		"past example expiry": func(r *rpc.CodeRelayRequest) {
			r.RequestedAt = rpc.CodeRelayExampleExpiry.Add(-time.Minute)
			r.HoldExpiresAt = rpc.CodeRelayExampleExpiry.Add(14 * time.Minute)
		},
	} {
		req := boundCodeRelayRequest(leaseID, gen, runID)
		mutate(&req)
		if _, err := f.exec.RequestEmailCode(ctx, req); err == nil {
			t.Errorf("%s: succeeded, want 400", name)
		} else {
			wantRPCError(t, err, 400)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("relay invoked %d times for fabricated windows, want 0", calls.Load())
	}
}

func TestCodeRelayUnboundRefusedBeforeRelay(t *testing.T) {
	var calls atomic.Int32
	relay := func(context.Context, rpc.CodeRelayRequest) (string, error) {
		calls.Add(1)
		return fakeRelayCode, nil
	}
	f := newFixtureCodeRelay(t, relay, nil, standingBookPolicy)
	ctx := context.Background()
	leaseID, gen, runID := sagaLease(t, f)
	for name, mutate := range map[string]func(*rpc.CodeRelayRequest){
		"no lease":   func(r *rpc.CodeRelayRequest) { r.LeaseID = "" },
		"zero gen":   func(r *rpc.CodeRelayRequest) { r.LeaseGen = 0 },
		"no run":     func(r *rpc.CodeRelayRequest) { r.RunID = "" },
		"no hold":    func(r *rpc.CodeRelayRequest) { r.HoldID = "" },
		"no watch":   func(r *rpc.CodeRelayRequest) { r.WatchID = "" },
		"no slot":    func(r *rpc.CodeRelayRequest) { r.SlotID = "" },
		"bad date":   func(r *rpc.CodeRelayRequest) { r.Date = "10/01/2027" },
		"zero times": func(r *rpc.CodeRelayRequest) { r.RequestedAt = time.Time{} },
		"incoherent": func(r *rpc.CodeRelayRequest) { r.HoldExpiresAt = r.RequestedAt },
	} {
		req := boundCodeRelayRequest(leaseID, gen, runID)
		mutate(&req)
		if _, err := f.exec.RequestEmailCode(ctx, req); err == nil {
			t.Errorf("%s: succeeded, want 400", name)
		} else {
			wantRPCError(t, err, 400)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("relay invoked %d times for unbound requests, want 0 (mailbox untouched)", calls.Load())
	}
	req := boundCodeRelayRequest(leaseID, gen, runID)
	req.EmailRef = "literal@example.invalid"
	if _, err := f.exec.RequestEmailCode(ctx, req); err == nil {
		t.Fatal("literal email ref succeeded, want marshal refusal")
	}
	if calls.Load() != 0 {
		t.Fatalf("relay invoked for literal ref, calls = %d", calls.Load())
	}
}

func TestCodeRelayNilRelayFailsClosedNeedsCode(t *testing.T) {
	f := newFixtureCodeRelay(t, nil, nil, standingBookPolicy)
	leaseID, gen, runID := sagaLease(t, f)
	_, err := f.exec.RequestEmailCode(context.Background(), boundCodeRelayRequest(leaseID, gen, runID))
	wantRPCError(t, err, 503)
	var rpcErr *rpc.Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != rpc.CodeNeedsCode {
		t.Fatalf("err = %v, want 503/%s", err, rpc.CodeNeedsCode)
	}
}

func TestCodeRelayRelayFailureIsGenericNeedsCode(t *testing.T) {
	relay := func(context.Context, rpc.CodeRelayRequest) (string, error) {
		return "", errors.New("mailbox detail that must not echo " + fakeRelayCode)
	}
	var logBuf syncBuffer
	f := newFixtureCodeRelay(t, relay, slog.New(slog.NewTextHandler(&logBuf, nil)), standingBookPolicy)
	leaseID, gen, runID := sagaLease(t, f)
	_, err := f.exec.RequestEmailCode(context.Background(), boundCodeRelayRequest(leaseID, gen, runID))
	wantRPCError(t, err, 503)
	if strings.Contains(err.Error(), fakeRelayCode) || strings.Contains(logBuf.String(), fakeRelayCode) {
		t.Fatal("relay error detail/code leaked into error text or logs")
	}
}

// Manual relay end-to-end (route #58): executor poll with no
// automatic source registers a typed needs_code pending state
// (status count + one LOUD help outbox), owner submits the code
// for the exact binding, executor next poll takes it exactly
// once. Agent/executor submit is 403; wrong binding is a
// generic 404; duplicate submit conflicts.
func TestManualCodeSubmitEndToEnd(t *testing.T) {
	var logBuf syncBuffer
	f := newFixtureCodeRelay(t, nil, slog.New(slog.NewTextHandler(&logBuf, nil)), standingBookPolicy)
	ctx := context.Background()
	leaseID, gen, runID := sagaLease(t, f)
	req := boundCodeRelayRequest(leaseID, gen, runID)
	submit := rpc.ManualCodeSubmitRequest{
		RunID: runID, HoldID: "hold-1", WatchID: "watch-1",
		SlotID: "slot-1", Date: "2027-03-10", Code: fakeRelayCode,
	}

	// Submit before the executor registers: generic 404.
	if _, err := f.owner.SubmitEmailCode(ctx, submit); err == nil {
		t.Fatal("submit before request succeeded, want 404")
	} else {
		wantRPCError(t, err, 404)
	}
	// Executor poll: no automatic source -> typed needs_code,
	// pending state visible in status.
	if _, err := f.exec.RequestEmailCode(ctx, req); err == nil {
		t.Fatal("executor request without source succeeded, want needs_code")
	} else {
		wantRPCError(t, err, 503)
	}
	status, err := f.owner.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.NeedsCodeRequests != 1 {
		t.Fatalf("status needs_code_requests = %d, want 1", status.NeedsCodeRequests)
	}
	// Only the owner may submit.
	for name, client := range map[string]*rpc.Client{"agent": f.agent, "exec": f.exec} {
		if _, err := client.SubmitEmailCode(ctx, submit); err == nil {
			t.Fatalf("%s submit succeeded, want 403", name)
		} else {
			wantRPCError(t, err, 403)
		}
	}
	// Wrong binding: generic 404, pending untouched.
	wrong := submit
	wrong.SlotID = "slot-other"
	if _, err := f.owner.SubmitEmailCode(ctx, wrong); err == nil {
		t.Fatal("wrong-binding submit succeeded, want 404")
	} else {
		wantRPCError(t, err, 404)
	}
	// Owner submit for the exact binding.
	if _, err := f.owner.SubmitEmailCode(ctx, submit); err != nil {
		t.Fatalf("owner submit: %v", err)
	}
	// Duplicate submit conflicts; first code wins.
	dup := submit
	dup.Code = "000000"
	if _, err := f.owner.SubmitEmailCode(ctx, dup); err == nil {
		t.Fatal("duplicate submit succeeded, want 409")
	} else {
		wantRPCError(t, err, 409)
	}
	// Executor next poll takes the code exactly once.
	resp, err := f.exec.RequestEmailCode(ctx, req)
	if err != nil {
		t.Fatalf("executor take: %v", err)
	}
	if resp.Status != rpc.CodeRelayStatusCode || resp.Code != fakeRelayCode {
		t.Fatalf("take resp status = %q, code match = %v", resp.Status, resp.Code == fakeRelayCode)
	}
	// Once-only: next poll is a fresh needs_code attempt, the
	// consumed code is never redelivered.
	if _, err := f.exec.RequestEmailCode(ctx, req); err == nil {
		t.Fatal("code redelivered after consumption, want needs_code")
	} else {
		wantRPCError(t, err, 503)
	}
	if strings.Contains(logBuf.String(), fakeRelayCode) {
		t.Fatal("manual code appeared in coordinator logs")
	}
}
