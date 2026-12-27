// Package storeclient implements state.Client in-process over
// *store.Store (PLAN.md Rev 7, T1.3b; R4-10): the coordinator-side
// and fast-unit-test adapter. Production executors use
// state/rpcclient, which adds the partition table and execjournal;
// this client is always "connected" by construction, so every call
// goes straight to the store with idem == nil (in-process callers
// do not retry across a network, and lease-grant dedupe tokens are
// minted fresh per call).
package storeclient

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
	"slot-sniper/internal/store"
)

// Client is a state.Client bound to one executor node identity.
// The zero value is unusable; construct with New. Safe for
// concurrent use.
type Client struct {
	st      *store.Store
	nodeID  string
	pollTTL time.Duration
	sagaTTL time.Duration

	// phases remembers the phase of leases this client was granted,
	// so RenewLease (whose state.Client signature carries no phase)
	// renews polling leases at pollTTL and saga leases at sagaTTL.
	// Unknown leases renew at pollTTL, the shorter/fail-closed TTL.
	mu     sync.Mutex
	phases map[string]domain.LeasePhase
}

var _ state.Client = (*Client)(nil)

// New binds a Client to st as executor nodeID. pollTTL/sagaTTL are
// the lease TTLs granted on claim/promote/resume/renew; non-positive
// values take the config defaults (30s poll, 60s saga).
func New(st *store.Store, nodeID string, pollTTL, sagaTTL time.Duration) *Client {
	if pollTTL <= 0 {
		pollTTL = 30 * time.Second
	}
	if sagaTTL <= 0 {
		sagaTTL = 60 * time.Second
	}
	return &Client{
		st: st, nodeID: nodeID, pollTTL: pollTTL, sagaTTL: sagaTTL,
		phases: make(map[string]domain.LeasePhase),
	}
}

func (c *Client) ready() error {
	if c == nil || c.st == nil || c.nodeID == "" {
		return errors.New("storeclient: client not constructed with store and nodeID")
	}
	return nil
}

// mintClaimToken returns a fresh UUIDv4-shaped client claim token.
// The store treats it as an opaque dedupe nonce; uniqueness is what
// matters, and 16 random bytes provide it.
func mintClaimToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return hex.EncodeToString(b[:]), nil
}

func (c *Client) untrack(leaseID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.phases, leaseID)
}

func (c *Client) track(grant state.LeaseGrant) state.LeaseGrant {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.phases[grant.LeaseID] = grant.Phase
	return grant
}

func (c *Client) Sync(ctx context.Context) (state.ExecSyncSnapshot, error) {
	if err := c.ready(); err != nil {
		return state.ExecSyncSnapshot{}, err
	}
	return c.st.GetExecSync(ctx, c.nodeID)
}

func (c *Client) AckPolicy(ctx context.Context, version int64, hash string) error {
	if err := c.ready(); err != nil {
		return err
	}
	_, err := c.st.RecordPolicyAck(ctx, c.nodeID, version, hash, nil)
	return err
}

func (c *Client) ClaimPollLease(ctx context.Context, watchID string) (state.LeaseGrant, error) {
	if err := c.ready(); err != nil {
		return state.LeaseGrant{}, err
	}
	token, err := mintClaimToken()
	if err != nil {
		return state.LeaseGrant{}, err
	}
	grant, err := c.st.ClaimPollLease(ctx, c.nodeID, watchID, token, c.pollTTL)
	if err != nil {
		return state.LeaseGrant{}, err
	}
	return c.track(grant), nil
}

func (c *Client) ClaimResumeLease(ctx context.Context, watchID, runID string) (state.LeaseGrant, error) {
	if err := c.ready(); err != nil {
		return state.LeaseGrant{}, err
	}
	token, err := mintClaimToken()
	if err != nil {
		return state.LeaseGrant{}, err
	}
	grant, err := c.st.ClaimResumeLease(ctx, c.nodeID, watchID, runID, token, c.sagaTTL)
	if err != nil {
		return state.LeaseGrant{}, err
	}
	return c.track(grant), nil
}

func (c *Client) RenewLease(ctx context.Context, leaseID string, gen int64) (state.LeaseGrant, error) {
	if err := c.ready(); err != nil {
		return state.LeaseGrant{}, err
	}
	c.mu.Lock()
	phase := c.phases[leaseID]
	c.mu.Unlock()
	ttl := c.pollTTL
	if phase == domain.LeaseSaga {
		ttl = c.sagaTTL
	}
	grant, err := c.st.RenewLease(ctx, c.nodeID, leaseID, gen, ttl)
	if err != nil {
		return state.LeaseGrant{}, err
	}
	return c.track(grant), nil
}

func (c *Client) PromoteToSaga(ctx context.Context, req state.PromoteToSagaReq) (state.LeaseGrant, state.RunRecord, error) {
	if err := c.ready(); err != nil {
		return state.LeaseGrant{}, state.RunRecord{}, err
	}
	token, err := mintClaimToken()
	if err != nil {
		return state.LeaseGrant{}, state.RunRecord{}, err
	}
	grant, run, err := c.st.PromoteToSaga(ctx, c.nodeID, token, req, c.sagaTTL)
	if err != nil {
		return state.LeaseGrant{}, state.RunRecord{}, err
	}
	return c.track(grant), run, nil
}

func (c *Client) ReleasePollLease(ctx context.Context, leaseID string, gen int64) error {
	if err := c.ready(); err != nil {
		return err
	}
	_, err := c.st.ReleasePollLease(ctx, c.nodeID, leaseID, gen, nil)
	if err == nil {
		c.untrack(leaseID)
	}
	return err
}

func (c *Client) ReportObservation(ctx context.Context, leaseID string, gen int64, obs state.ObservationInput) (state.ObservationAck, error) {
	if err := c.ready(); err != nil {
		return state.ObservationAck{}, err
	}
	ack, _, err := c.st.RecordObservationAndOutbox(ctx, c.nodeID, leaseID, gen, obs, nil)
	return ack, err
}

func (c *Client) RecordStepIntent(ctx context.Context, req state.StepIntentReq) error {
	if err := c.ready(); err != nil {
		return err
	}
	_, err := c.st.RecordStepIntent(ctx, c.nodeID, req, nil)
	return err
}

func (c *Client) RecordStepAttempt(ctx context.Context, req state.StepAttemptReq) error {
	if err := c.ready(); err != nil {
		return err
	}
	_, err := c.st.RecordStepAttempt(ctx, c.nodeID, req, nil)
	return err
}

func (c *Client) CompleteRun(ctx context.Context, leaseID string, gen int64, runID string, status domain.RunStatus, verify *state.VerifyResult, failure domain.FailureKind) error {
	if err := c.ready(); err != nil {
		return err
	}
	_, err := c.st.CompleteRun(ctx, c.nodeID, leaseID, gen, runID, status, verify, failure, nil)
	if err == nil {
		c.untrack(leaseID)
	}
	return err
}

func (c *Client) ReconcileHistoricalRun(ctx context.Context, req state.ReconcileBatchReq) (state.ReconcileBatchResp, error) {
	if err := c.ready(); err != nil {
		return state.ReconcileBatchResp{}, err
	}
	resp, _, err := c.st.ReconcileHistoricalRun(ctx, c.nodeID, req, nil)
	return resp, err
}

func (c *Client) RequestApproval(ctx context.Context, leaseID string, gen int64, req state.ApprovalRequestInput) (state.ApprovalRecord, error) {
	if err := c.ready(); err != nil {
		return state.ApprovalRecord{}, err
	}
	rec, _, err := c.st.RequestApproval(ctx, c.nodeID, leaseID, gen, req, nil)
	if err == nil {
		c.untrack(leaseID)
	}
	return rec, err
}

func (c *Client) PollApproval(ctx context.Context, approvalID string) (state.ApprovalRecord, error) {
	if err := c.ready(); err != nil {
		return state.ApprovalRecord{}, err
	}
	return c.st.PollApproval(ctx, c.nodeID, approvalID)
}

func (c *Client) OpenPause(ctx context.Context, leaseID string, gen int64, req state.PauseOpenInput) (state.PauseRecord, error) {
	if err := c.ready(); err != nil {
		return state.PauseRecord{}, err
	}
	rec, _, err := c.st.OpenPause(ctx, c.nodeID, leaseID, gen, req, nil)
	if err == nil {
		c.untrack(leaseID)
	}
	return rec, err
}

func (c *Client) PollPause(ctx context.Context, pauseID string) (state.PauseRecord, error) {
	if err := c.ready(); err != nil {
		return state.PauseRecord{}, err
	}
	return c.st.PollPause(ctx, c.nodeID, pauseID)
}

func (c *Client) ReserveBudget(ctx context.Context, leaseID string, gen int64, runID string) (state.BudgetReservation, error) {
	if err := c.ready(); err != nil {
		return state.BudgetReservation{}, err
	}
	rec, _, err := c.st.ReserveBudget(ctx, c.nodeID, leaseID, gen, runID, nil)
	return rec, err
}

func (c *Client) ReconcileBudget(ctx context.Context, leaseID string, gen int64, entryID string, usage state.AgentUsageInput) error {
	if err := c.ready(); err != nil {
		return err
	}
	_, err := c.st.ReconcileBudget(ctx, c.nodeID, leaseID, gen, entryID, usage, nil)
	return err
}

func (c *Client) PrepareChangerAndPermit(ctx context.Context, leaseID string, gen int64, runID, obsID, targetSlotID, heldID string) (state.ChangerPrepResult, error) {
	if err := c.ready(); err != nil {
		return state.ChangerPrepResult{}, err
	}
	rec, _, err := c.st.PrepareChangerAndPermit(ctx, c.nodeID, leaseID, gen, runID, obsID, targetSlotID, heldID, nil)
	return rec, err
}

func (c *Client) ConsumeDeletePermit(ctx context.Context, leaseID string, gen int64, runID, permitID, heldID string) (domain.ConsumedPermit, error) {
	if err := c.ready(); err != nil {
		return domain.ConsumedPermit{}, err
	}
	rec, _, err := c.st.ConsumeDeletePermit(ctx, c.nodeID, leaseID, gen, runID, permitID, heldID, nil)
	return rec, err
}

func (c *Client) ReleaseChangerOwn(ctx context.Context, leaseID string, gen int64, runID, changerLeaseID string) error {
	if err := c.ready(); err != nil {
		return err
	}
	_, err := c.st.ReleaseChangerOwn(ctx, c.nodeID, leaseID, gen, runID, changerLeaseID, nil)
	return err
}

func (c *Client) LookupBoundCache(ctx context.Context, leaseID string, gen int64, watchID, provider, accountID, actionKey, paramsHash, targetHash string) (*state.CacheEntry, bool, error) {
	if err := c.ready(); err != nil {
		return nil, false, err
	}
	return c.st.LookupBoundCache(ctx, c.nodeID, leaseID, gen, watchID, provider, accountID, actionKey, paramsHash, targetHash)
}

func (c *Client) ProposeCompileDown(ctx context.Context, runID string, stepSeq int, actionKey string, recipe state.CompileRecipe) (string, error) {
	if err := c.ready(); err != nil {
		return "", err
	}
	approvalID, _, err := c.st.ProposeCompileDown(ctx, c.nodeID, runID, stepSeq, actionKey, recipe, nil)
	return approvalID, err
}

// --- G1 executor gate ops (always connected in-process) ---

func (c *Client) OpenGate(ctx context.Context, req state.OpenGateReq) (state.GateEpisodeRecord, error) {
	if err := c.ready(); err != nil {
		return state.GateEpisodeRecord{}, err
	}
	req.RouteOverride = nil // coordinator-internal only
	return c.st.OpenGateEpisode(ctx, c.nodeID, req)
}

func (c *Client) WaitGate(ctx context.Context, episodeID string, waitMS int64) (state.GateWaitResult, error) {
	if err := c.ready(); err != nil {
		return state.GateWaitResult{}, err
	}
	return c.st.WaitGateEpisode(ctx, c.nodeID, episodeID, waitMS)
}

func (c *Client) CancelGate(ctx context.Context, episodeID, reason string) (state.GateEpisodeRecord, error) {
	if err := c.ready(); err != nil {
		return state.GateEpisodeRecord{}, err
	}
	return c.st.CancelGateEpisode(ctx, c.nodeID, episodeID, reason)
}

func (c *Client) GateCapabilities(ctx context.Context, gateType domain.GateType, provider, watchID string) (state.GateCapabilities, error) {
	if err := c.ready(); err != nil {
		return state.GateCapabilities{}, err
	}
	return c.st.GateCapabilitiesFor(ctx, gateType, provider, watchID)
}

func (c *Client) ReportFlowHealth(ctx context.Context, report state.FlowHealthReport) (bool, error) {
	if err := c.ready(); err != nil {
		return false, err
	}
	return c.st.RecordFlowStateDrift(ctx, report.Provider, report.StateID, report.Reason, report.IsCritical, report.Matched)
}

func (c *Client) RecordOnceIntent(ctx context.Context, leaseID string, gen int64, runID, stepKey string) (int64, error) {
	if err := c.ready(); err != nil {
		return 0, err
	}
	return c.st.RecordOnceIntent(ctx, c.nodeID, leaseID, gen, runID, stepKey)
}

func (c *Client) GateReport(ctx context.Context, episodeID string, in state.GateReportInput) (state.GateEpisodeRecord, error) {
	if err := c.ready(); err != nil {
		return state.GateEpisodeRecord{}, err
	}
	return c.st.GateReport(ctx, c.nodeID, episodeID, in)
}
