package rpc

// Typed client for all 43 routes (PLAN.md Rev 7, T2.4b; route
// #43 code relay added 2026-12-22). The
// client is transport-agnostic: callers pass the *http.Client from
// a transport.ClientTransport (faketsnet/loopback in tests, tsnet
// in production, where DialContext verifies the coordinator — O7).
//
// Idempotency: routes that require a key take it explicitly, so
// the caller owns persistence (exec_state.json pending_op_tokens
// for random nonces, §2.4). Helpers below derive the deterministic
// UUIDv5 keys §2.4 specifies and mint UUIDv4 nonces. Lease-grant
// calls capture mono_send from the injected monotonic clock
// immediately before sending and return it with the grant, so the
// executor fences at mono_send + LeaseTTL - margins (O4/R3-4).

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/state"
)

// maxResponseBytes bounds a response body read. ExecSync snapshots
// (policy + watches + cache) can exceed the 1 MiB request cap.
const maxResponseBytes = 16 << 20

// Client is a typed RPC client bound to one coordinator base URL.
type Client struct {
	baseURL string
	http    *http.Client
	mono    domain.MonotonicClock
	// bearer is the G1 pull-responder token (responder clients
	// only; empty for executor/owner/agent clients, whose routes
	// refuse an Authorization header). Never logged.
	bearer string
}

// SetGateBearer sets the pull-responder bearer token. Only a
// gate_responder client may set it; middleware refuses the
// header for every other class.
func (c *Client) SetGateBearer(token string) { c.bearer = token }

// NewClient validates baseURL (http/https, host required, no
// query/fragment) and defaults httpClient to http.DefaultClient
// and mono to a real monotonic clock when nil.
func NewClient(baseURL string, httpClient *http.Client, mono domain.MonotonicClock) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("rpc: invalid coordinator base URL")
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	if mono == nil {
		mono = domain.NewRealMonotonicClock()
	}
	return &Client{baseURL: strings.TrimRight(baseURL, "/"), http: httpClient, mono: mono}, nil
}

// LeaseResult is a lease grant plus the monotonic send instant.
type LeaseResult struct {
	Grant    state.LeaseGrant
	MonoSend time.Duration
}

// PromoteResult is a promoted saga lease + derived run + mono_send.
type PromoteResult struct {
	Grant    state.LeaseGrant
	Run      state.RunRecord
	MonoSend time.Duration
}

// idemNamespace is the fixed UUIDv5 namespace for deterministic
// idempotency keys (arbitrary but permanent: changing it would
// change every derived key).
var idemNamespace = [16]byte{0x73, 0x6c, 0x6f, 0x74, 0x2d, 0x73, 0x6e, 0x69, 0x70, 0x65, 0x72, 0x2d, 0x69, 0x64, 0x65, 0x6d}

// IdempotencyKeyFor derives the deterministic UUIDv5 key §2.4
// specifies, e.g. IdempotencyKeyFor(selfNodeID, endpoint, runID,
// seq). Parts are length-prefixed so part boundaries cannot
// collide.
func IdempotencyKeyFor(parts ...string) string {
	h := sha1.New()
	_, _ = h.Write(idemNamespace[:])
	for _, part := range parts {
		fmt.Fprintf(h, "%d:", len(part))
		_, _ = io.WriteString(h, part)
		_, _ = h.Write([]byte{0})
	}
	sum := h.Sum(nil)
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x50 // version 5
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return formatUUID(b)
}

// NewIdempotencyKey mints a random UUIDv4 nonce key.
func NewIdempotencyKey() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("rpc: mint idempotency key: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return formatUUID(b), nil
}

func formatUUID(b [16]byte) string {
	hexed := hex.EncodeToString(b[:])
	return hexed[0:8] + "-" + hexed[8:12] + "-" + hexed[12:16] + "-" + hexed[16:20] + "-" + hexed[20:32]
}

// do performs one RPC. req==nil sends a bodyless GET; otherwise
// req is JSON-marshaled. idemKey=="" sends no Idempotency-Key
// header (routes that require one reject that server-side).
// Non-2xx responses decode into *Error; transport failures wrap.
func (c *Client) do(ctx context.Context, method, path string, req any, idemKey string, resp any) error {
	var body io.Reader
	if req != nil {
		payload, err := json.Marshal(req)
		if err != nil {
			return fmt.Errorf("rpc: marshal request: %w", err)
		}
		body = bytes.NewReader(payload)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return fmt.Errorf("rpc: build request: %w", err)
	}
	if req != nil {
		httpReq.Header.Set("Content-Type", "application/json")
	}
	if idemKey != "" {
		httpReq.Header.Set("Idempotency-Key", idemKey)
	}
	if c.bearer != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	httpResp, err := c.http.Do(httpReq)
	if err != nil {
		return fmt.Errorf("rpc: %s %s: %w", method, path, err)
	}
	defer httpResp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(httpResp.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("rpc: read response: %w", err)
	}
	if len(payload) > maxResponseBytes {
		return fmt.Errorf("rpc: response exceeds %d bytes", maxResponseBytes)
	}
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		var apiErr APIError
		if err := json.Unmarshal(payload, &apiErr); err == nil && apiErr.Error.Code != "" {
			return &Error{Status: httpResp.StatusCode, Code: apiErr.Error.Code, Message: apiErr.Error.Message}
		}
		return &Error{Status: httpResp.StatusCode, Code: CodeInternal, Message: "unclassified coordinator error"}
	}
	if resp != nil {
		if err := StrictDecodeJSON(payload, resp); err != nil {
			return fmt.Errorf("rpc: decode response: %w", err)
		}
	}
	return nil
}

func get[Resp any](c *Client, ctx context.Context, path string) (Resp, error) {
	var resp Resp
	err := c.do(ctx, http.MethodGet, path, nil, "", &resp)
	return resp, err
}

func post[Req, Resp any](c *Client, ctx context.Context, path string, req Req, idemKey string) (Resp, error) {
	var resp Resp
	err := c.do(ctx, http.MethodPost, path, req, idemKey, &resp)
	return resp, err
}

// --- reads (#1-#5) ---

func (c *Client) Health(ctx context.Context) (HealthResponse, error) {
	return get[HealthResponse](c, ctx, "/v1/health")
}

func (c *Client) Status(ctx context.Context) (StatusResponse, error) {
	return get[StatusResponse](c, ctx, "/v1/status")
}

func (c *Client) Metrics(ctx context.Context) (MetricsResponse, error) {
	return get[MetricsResponse](c, ctx, "/v1/metrics")
}

func (c *Client) Watches(ctx context.Context) ([]state.WatchRecord, error) {
	resp, err := get[WatchesResponse](c, ctx, "/v1/watches")
	if err != nil {
		return nil, err
	}
	out := make([]state.WatchRecord, 0, len(resp.Watches))
	for _, w := range resp.Watches {
		out = append(out, w.Record())
	}
	return out, nil
}

func (c *Client) Run(ctx context.Context, runID string) (state.RunRecord, error) {
	resp, err := get[RunResponse](c, ctx, "/v1/runs/"+url.PathEscape(runID))
	if err != nil {
		return state.RunRecord{}, err
	}
	return resp.Run.Record(), nil
}

// --- owner mutations (#6-#18) ---

func (c *Client) UpsertWatch(ctx context.Context, watch domain.WatchSpec, idemKey string) (PolicyMutationResponse, error) {
	return post[UpsertWatchRequest, PolicyMutationResponse](c, ctx, "/v1/watches/upsert", UpsertWatchRequest{Watch: watch}, idemKey)
}

func (c *Client) PauseWatch(ctx context.Context, watchID, idemKey string) (PolicyMutationResponse, error) {
	return post[WatchIDRequest, PolicyMutationResponse](c, ctx, "/v1/watches/pause", WatchIDRequest{WatchID: watchID}, idemKey)
}

func (c *Client) ResumeWatch(ctx context.Context, watchID, idemKey string) (PolicyMutationResponse, error) {
	return post[WatchIDRequest, PolicyMutationResponse](c, ctx, "/v1/watches/resume", WatchIDRequest{WatchID: watchID}, idemKey)
}

func (c *Client) ApplyPolicy(ctx context.Context, policy domain.PolicySpec, idemKey string) (PolicyMutationResponse, error) {
	return post[ApplyPolicyRequest, PolicyMutationResponse](c, ctx, "/v1/policy/apply", ApplyPolicyRequest{Policy: policy}, idemKey)
}

func (c *Client) RegisterExecutor(ctx context.Context, executor domain.ExecutorPolicy, idemKey string) (PolicyMutationResponse, error) {
	return post[RegisterExecutorRequest, PolicyMutationResponse](c, ctx, "/v1/executors/register", RegisterExecutorRequest{Executor: executor}, idemKey)
}

func (c *Client) RevokeExecutor(ctx context.Context, nodeID, idemKey string) (PolicyMutationResponse, error) {
	return post[RevokeExecutorRequest, PolicyMutationResponse](c, ctx, "/v1/executors/revoke", RevokeExecutorRequest{NodeID: nodeID}, idemKey)
}

func (c *Client) ForceReleaseLease(ctx context.Context, watchID, idemKey string) error {
	_, err := post[WatchIDRequest, AckResponse](c, ctx, "/v1/leases/force-release", WatchIDRequest{WatchID: watchID}, idemKey)
	return err
}

func (c *Client) ForceReleaseChanger(ctx context.Context, provider, accountID, idemKey string) error {
	_, err := post[ForceReleaseChangerRequest, AckResponse](c, ctx, "/v1/changer/force-release",
		ForceReleaseChangerRequest{Provider: provider, AccountID: accountID}, idemKey)
	return err
}

func (c *Client) OwnerClearRun(ctx context.Context, runID, reasonCode string, resumeWatch bool, idemKey string) error {
	_, err := post[OwnerClearRunRequest, AckResponse](c, ctx, "/v1/runs/owner-clear",
		OwnerClearRunRequest{RunID: runID, ReasonCode: reasonCode, ResumeWatch: resumeWatch}, idemKey)
	return err
}

func (c *Client) DecideApproval(ctx context.Context, approvalID string, approve bool, reason, idemKey string) (state.ApprovalRecord, error) {
	resp, err := post[DecideApprovalRequest, ApprovalResponse](c, ctx, "/v1/approvals/decide",
		DecideApprovalRequest{ApprovalID: approvalID, Approve: approve, Reason: reason}, idemKey)
	if err != nil {
		return state.ApprovalRecord{}, err
	}
	return resp.Approval.Record(), nil
}

func (c *Client) ApproveCompile(ctx context.Context, approvalID string, approve bool, reason, idemKey string) (state.ApprovalRecord, error) {
	resp, err := post[DecideApprovalRequest, ApprovalResponse](c, ctx, "/v1/cache/approve-compile",
		DecideApprovalRequest{ApprovalID: approvalID, Approve: approve, Reason: reason}, idemKey)
	if err != nil {
		return state.ApprovalRecord{}, err
	}
	return resp.Approval.Record(), nil
}

func (c *Client) IssuePauseToken(ctx context.Context, pauseID string) (IssuePauseTokenResponse, error) {
	return post[IssuePauseTokenRequest, IssuePauseTokenResponse](c, ctx, "/v1/pauses/issue-token", IssuePauseTokenRequest{PauseID: pauseID}, "")
}

func (c *Client) ResumePause(ctx context.Context, pauseID, token string) (state.PauseRecord, error) {
	resp, err := post[ResumePauseRequest, PauseResponse](c, ctx, "/v1/pauses/resume",
		ResumePauseRequest{PauseID: pauseID, Token: token}, "")
	if err != nil {
		return state.PauseRecord{}, err
	}
	return resp.Pause.Record(), nil
}

// --- executor surface (#19-#42) ---

func (c *Client) ExecSync(ctx context.Context) (state.ExecSyncSnapshot, error) {
	resp, err := get[ExecSyncResponse](c, ctx, "/v1/exec/sync")
	if err != nil {
		return state.ExecSyncSnapshot{}, err
	}
	return resp.Snapshot(), nil
}

func (c *Client) AckPolicy(ctx context.Context, version int64, hash, idemKey string) error {
	_, err := post[AckPolicyRequest, AckResponse](c, ctx, "/v1/policy/ack", AckPolicyRequest{Version: version, Hash: hash}, idemKey)
	return err
}

func (c *Client) ExecMetrics(ctx context.Context, batch obs.ExecutorMetricsBatch) error {
	_, err := post[ExecMetricsRequest, AckResponse](c, ctx, "/v1/exec/metrics", ExecMetricsRequest{Batch: batch}, "")
	return err
}

func (c *Client) ClaimPoll(ctx context.Context, watchID, idemKey string) (LeaseResult, error) {
	monoSend := c.mono.NowMono()
	resp, err := post[ClaimPollRequest, LeaseGrantResponse](c, ctx, "/v1/leases/claim-poll", ClaimPollRequest{WatchID: watchID}, idemKey)
	if err != nil {
		return LeaseResult{MonoSend: monoSend}, err
	}
	return LeaseResult{Grant: resp.Grant.Record(), MonoSend: monoSend}, nil
}

func (c *Client) ClaimResume(ctx context.Context, watchID, runID, idemKey string) (LeaseResult, error) {
	monoSend := c.mono.NowMono()
	resp, err := post[ClaimResumeRequest, LeaseGrantResponse](c, ctx, "/v1/leases/claim-resume",
		ClaimResumeRequest{WatchID: watchID, RunID: runID}, idemKey)
	if err != nil {
		return LeaseResult{MonoSend: monoSend}, err
	}
	return LeaseResult{Grant: resp.Grant.Record(), MonoSend: monoSend}, nil
}

func (c *Client) RenewLease(ctx context.Context, leaseID string, gen int64) (LeaseResult, error) {
	monoSend := c.mono.NowMono()
	resp, err := post[LeaseRefRequest, LeaseGrantResponse](c, ctx, "/v1/leases/renew", LeaseRefRequest{LeaseID: leaseID, Gen: gen}, "")
	if err != nil {
		return LeaseResult{MonoSend: monoSend}, err
	}
	return LeaseResult{Grant: resp.Grant.Record(), MonoSend: monoSend}, nil
}

func (c *Client) PromoteSaga(ctx context.Context, req state.PromoteToSagaReq, idemKey string) (PromoteResult, error) {
	monoSend := c.mono.NowMono()
	resp, err := post[PromoteSagaRequest, PromoteSagaResponse](c, ctx, "/v1/leases/promote-saga", PromoteSagaRequest{
		WatchID: req.WatchID, LeaseID: req.LeaseID, LeaseGen: req.LeaseGen, RunKind: req.RunKind,
		ObsID: req.ObsID, TargetSlotID: req.TargetSlotID, HeldIDBefore: req.HeldIDBefore, OrphanRunID: req.OrphanRunID,
	}, idemKey)
	if err != nil {
		return PromoteResult{MonoSend: monoSend}, err
	}
	return PromoteResult{Grant: resp.Grant.Record(), Run: resp.Run.Record(), MonoSend: monoSend}, nil
}

func (c *Client) ReleaseLease(ctx context.Context, leaseID string, gen int64, idemKey string) error {
	_, err := post[LeaseRefRequest, AckResponse](c, ctx, "/v1/leases/release", LeaseRefRequest{LeaseID: leaseID, Gen: gen}, idemKey)
	return err
}

func (c *Client) ReportObservation(ctx context.Context, leaseID string, gen int64, observation state.ObservationInput, idemKey string) (state.ObservationAck, error) {
	slots := observation.Slots
	if slots == nil {
		slots = []domain.Slot{}
	}
	held := observation.HeldSlots
	if held == nil {
		held = []domain.Slot{}
	}
	resp, err := post[ObservationRequest, ObservationResponse](c, ctx, "/v1/observations", ObservationRequest{
		LeaseID: leaseID, Gen: gen, WatchID: observation.WatchID, Verdict: observation.Verdict,
		Gate: observation.Gate, Slots: slots, HeldSlots: held, RawHash: observation.RawHash,
	}, idemKey)
	if err != nil {
		return state.ObservationAck{}, err
	}
	return resp.Record(), nil
}

func (c *Client) StepIntent(ctx context.Context, req state.StepIntentReq, idemKey string) error {
	_, err := post[StepIntentDTO, AckResponse](c, ctx, "/v1/runs/step-intent", StepIntentToDTO(req), idemKey)
	return err
}

func (c *Client) StepAttempt(ctx context.Context, req state.StepAttemptReq, idemKey string) error {
	_, err := post[StepAttemptDTO, AckResponse](c, ctx, "/v1/runs/step-attempt", StepAttemptToDTO(req), idemKey)
	return err
}

func (c *Client) CompleteRun(ctx context.Context, leaseID string, gen int64, runID string, status domain.RunStatus, verify *state.VerifyResult, failure domain.FailureKind, idemKey string) error {
	req := CompleteRunRequest{LeaseID: leaseID, Gen: gen, RunID: runID, Status: status, Failure: failure}
	if verify != nil {
		v := VerifyToDTO(*verify)
		req.Verify = &v
	}
	_, err := post[CompleteRunRequest, AckResponse](c, ctx, "/v1/runs/complete", req, idemKey)
	return err
}

func (c *Client) ReconcileRun(ctx context.Context, req state.ReconcileBatchReq, idemKey string) (state.ReconcileBatchResp, error) {
	resp, err := post[ReconcileRunRequest, ReconcileRunResponse](c, ctx, "/v1/runs/reconcile", ReconcileToDTO(req), idemKey)
	if err != nil {
		return state.ReconcileBatchResp{}, err
	}
	return state.ReconcileBatchResp{AcceptedCount: resp.AcceptedCount, DuplicateBooked: resp.DuplicateBooked}, nil
}

func (c *Client) RequestApproval(ctx context.Context, leaseID string, gen int64, req state.ApprovalRequestInput, idemKey string) (state.ApprovalRecord, error) {
	resp, err := post[RequestApprovalRequest, ApprovalResponse](c, ctx, "/v1/approvals/request",
		RequestApprovalRequest{LeaseID: leaseID, Gen: gen, RunID: req.RunID, Kind: req.Kind}, idemKey)
	if err != nil {
		return state.ApprovalRecord{}, err
	}
	return resp.Approval.Record(), nil
}

func (c *Client) PollApproval(ctx context.Context, approvalID string) (state.ApprovalRecord, error) {
	resp, err := get[ApprovalResponse](c, ctx, "/v1/approvals/"+url.PathEscape(approvalID))
	if err != nil {
		return state.ApprovalRecord{}, err
	}
	return resp.Approval.Record(), nil
}

func (c *Client) OpenPause(ctx context.Context, leaseID string, gen int64, req state.PauseOpenInput, idemKey string) (state.PauseRecord, error) {
	resp, err := post[OpenPauseRequest, PauseResponse](c, ctx, "/v1/pauses/open",
		OpenPauseRequest{LeaseID: leaseID, Gen: gen, RunID: req.RunID, Gate: req.Gate}, idemKey)
	if err != nil {
		return state.PauseRecord{}, err
	}
	return resp.Pause.Record(), nil
}

func (c *Client) PollPause(ctx context.Context, pauseID string) (state.PauseRecord, error) {
	resp, err := get[PauseResponse](c, ctx, "/v1/pauses/"+url.PathEscape(pauseID))
	if err != nil {
		return state.PauseRecord{}, err
	}
	return resp.Pause.Record(), nil
}

func (c *Client) ReserveBudget(ctx context.Context, leaseID string, gen int64, runID, idemKey string) (state.BudgetReservation, error) {
	resp, err := post[ReserveBudgetRequest, ReserveBudgetResponse](c, ctx, "/v1/budgets/reserve",
		ReserveBudgetRequest{LeaseID: leaseID, Gen: gen, RunID: runID}, idemKey)
	if err != nil {
		return state.BudgetReservation{}, err
	}
	return resp.Reservation.Record(), nil
}

func (c *Client) ReconcileBudget(ctx context.Context, leaseID string, gen int64, entryID string, usage state.AgentUsageInput, idemKey string) error {
	_, err := post[ReconcileBudgetRequest, AckResponse](c, ctx, "/v1/budgets/reconcile", ReconcileBudgetRequest{
		LeaseID: leaseID, Gen: gen, EntryID: entryID,
		Usage: AgentUsageDTO{InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens, CostMicros: usage.CostMicros},
	}, idemKey)
	return err
}

func (c *Client) PrepareChanger(ctx context.Context, leaseID string, gen int64, runID, obsID, targetSlotID, heldID, idemKey string) (state.ChangerPrepResult, error) {
	resp, err := post[PrepareChangerRequest, PrepareChangerResponse](c, ctx, "/v1/changer/prepare", PrepareChangerRequest{
		LeaseID: leaseID, Gen: gen, RunID: runID, ObsID: obsID, TargetSlotID: targetSlotID, HeldID: heldID,
	}, idemKey)
	if err != nil {
		return state.ChangerPrepResult{}, err
	}
	return state.ChangerPrepResult{ChangerLeaseID: resp.ChangerLeaseID, PermitID: resp.PermitID}, nil
}

func (c *Client) ReleaseChanger(ctx context.Context, leaseID string, gen int64, runID, changerLeaseID, idemKey string) error {
	_, err := post[ReleaseChangerRequest, AckResponse](c, ctx, "/v1/changer/release", ReleaseChangerRequest{
		LeaseID: leaseID, Gen: gen, RunID: runID, ChangerLeaseID: changerLeaseID,
	}, idemKey)
	return err
}

func (c *Client) ConsumePermit(ctx context.Context, leaseID string, gen int64, runID, permitID, heldID, idemKey string) (domain.ConsumedPermit, error) {
	resp, err := post[ConsumePermitRequest, ConsumePermitResponse](c, ctx, "/v1/permits/consume", ConsumePermitRequest{
		LeaseID: leaseID, Gen: gen, RunID: runID, PermitID: permitID, HeldID: heldID,
	}, idemKey)
	if err != nil {
		return domain.ConsumedPermit{}, err
	}
	return resp.Permit, nil
}

func (c *Client) LookupCache(ctx context.Context, leaseID string, gen int64, watchID, provider, accountID, actionKey, paramsHash, targetHash string) (*state.CacheEntry, bool, error) {
	resp, err := post[LookupCacheRequest, LookupCacheResponse](c, ctx, "/v1/cache/lookup", LookupCacheRequest{
		LeaseID: leaseID, Gen: gen, WatchID: watchID, Provider: provider, AccountID: accountID,
		ActionKey: actionKey, ParamsHash: paramsHash, TargetHash: targetHash,
	}, "")
	if err != nil {
		return nil, false, err
	}
	if !resp.Found || resp.Entry == nil {
		return nil, false, nil
	}
	entry := resp.Entry.Record()
	return &entry, true, nil
}

func (c *Client) ProposeCompile(ctx context.Context, runID string, stepSeq int, actionKey string, recipe state.CompileRecipe, idemKey string) (string, error) {
	resp, err := post[ProposeCompileRequest, ProposeCompileResponse](c, ctx, "/v1/cache/propose-compile", ProposeCompileRequest{
		RunID: runID, StepSeq: stepSeq, ActionKey: actionKey, Recipe: recipe,
	}, idemKey)
	if err != nil {
		return "", err
	}
	return resp.ApprovalID, nil
}

// RequestEmailCode is route #43: ask the coordinator-tier
// mailbox relay for the single-use email auth code bound to
// req's run/hold. No Idempotency-Key: the response carries a
// code that must never be replayed, and a retry is a fresh
// wait. A 503/CodeNeedsCode *Error is the typed fail-closed
// outcome (no source configured, wait timed out, consumed or
// stale message); the caller polls within its hold deadline.
// The code in a successful response must never be logged.
func (c *Client) RequestEmailCode(ctx context.Context, req CodeRelayRequest) (CodeRelayResponse, error) {
	return post[CodeRelayRequest, CodeRelayResponse](c, ctx, "/v1/code-relay/request", req, "")
}

// SubmitEmailCode is route #58: owner submits one manual email
// code for an exact pending binding. No Idempotency-Key and
// never cached: the code is single-use and must never replay.
func (c *Client) SubmitEmailCode(ctx context.Context, req ManualCodeSubmitRequest) (AckResponse, error) {
	return post[ManualCodeSubmitRequest, AckResponse](c, ctx, "/v1/code-relay/submit", req, "")
}

// --- G1 gate ops (#44-#54); no Idempotency-Key, never cached ---

func (c *Client) OpenGate(ctx context.Context, req OpenGateRequest) (GateEpisodeResponse, error) {
	return post[OpenGateRequest, GateEpisodeResponse](c, ctx, "/v1/gates/exec/open", req, "")
}

func (c *Client) WaitGate(ctx context.Context, episodeID string, waitMS int64) (GateWaitResponse, error) {
	return post[GateWaitRequest, GateWaitResponse](c, ctx, "/v1/gates/exec/"+url.PathEscape(episodeID)+"/wait", GateWaitRequest{WaitMS: waitMS}, "")
}

func (c *Client) CancelGate(ctx context.Context, episodeID, reason string) (GateEpisodeResponse, error) {
	return post[GateCancelRequest, GateEpisodeResponse](c, ctx, "/v1/gates/exec/"+url.PathEscape(episodeID)+"/cancel", GateCancelRequest{Reason: reason}, "")
}

func (c *Client) GateCapabilities(ctx context.Context, req GateCapabilitiesRequest) (GateCapabilitiesResponse, error) {
	return post[GateCapabilitiesRequest, GateCapabilitiesResponse](c, ctx, "/v1/gates/exec/capabilities", req, "")
}

func (c *Client) ReportFlowHealth(ctx context.Context, req FlowHealthRequest) (FlowHealthResponse, error) {
	return post[FlowHealthRequest, FlowHealthResponse](c, ctx, "/v1/gates/exec/flow-health", req, "")
}

func (c *Client) RecordOnceIntent(ctx context.Context, req OnceIntentRequest) (OnceIntentResponse, error) {
	return post[OnceIntentRequest, OnceIntentResponse](c, ctx, "/v1/gates/exec/once-intent", req, "")
}

func (c *Client) PullPending(ctx context.Context, req PullPendingRequest) (PullPendingResponse, error) {
	return post[PullPendingRequest, PullPendingResponse](c, ctx, "/v1/gates/pull/pending", req, "")
}

func (c *Client) PullClaim(ctx context.Context, episodeID string, req PullClaimRequest) (GateEpisodeResponse, error) {
	return post[PullClaimRequest, GateEpisodeResponse](c, ctx, "/v1/gates/pull/"+url.PathEscape(episodeID)+"/claim", req, "")
}

func (c *Client) PullHeartbeat(ctx context.Context, episodeID string, req PullHeartbeatRequest) (GateEpisodeResponse, error) {
	return post[PullHeartbeatRequest, GateEpisodeResponse](c, ctx, "/v1/gates/pull/"+url.PathEscape(episodeID)+"/heartbeat", req, "")
}

func (c *Client) PullAnswer(ctx context.Context, episodeID string, req PullAnswerRequest) (GateEpisodeResponse, error) {
	return post[PullAnswerRequest, GateEpisodeResponse](c, ctx, "/v1/gates/pull/"+url.PathEscape(episodeID)+"/complete", req, "")
}

func (c *Client) PullAbandon(ctx context.Context, episodeID string, req PullAbandonRequest) (GateEpisodeResponse, error) {
	return post[PullAbandonRequest, GateEpisodeResponse](c, ctx, "/v1/gates/pull/"+url.PathEscape(episodeID)+"/abandon", req, "")
}

func (c *Client) GateReport(ctx context.Context, episodeID string, req GateReportRequest) (GateEpisodeResponse, error) {
	return post[GateReportRequest, GateEpisodeResponse](c, ctx, "/v1/gates/exec/"+url.PathEscape(episodeID)+"/report", req, "")
}

func (c *Client) PullObservation(ctx context.Context, episodeID string, req PullObservationRequest) (PullObservationResponse, error) {
	return post[PullObservationRequest, PullObservationResponse](c, ctx, "/v1/gates/pull/"+url.PathEscape(episodeID)+"/observation", req, "")
}

func (c *Client) PullActions(ctx context.Context, episodeID string, req PullActionsRequest) (GateEpisodeResponse, error) {
	return post[PullActionsRequest, GateEpisodeResponse](c, ctx, "/v1/gates/pull/"+url.PathEscape(episodeID)+"/actions", req, "")
}
