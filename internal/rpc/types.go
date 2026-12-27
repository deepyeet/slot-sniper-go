package rpc

// Wire DTOs for all 43 routes (PLAN.md Rev 7, T2.4a/T2.4b; §2.4
// plus route #43 code relay, 2026-12-22).
// Field names are snake_case and exact: StrictDecodeJSON rejects
// unknown and case-variant keys. Identity is never a DTO field the
// server trusts — NodeID/owner ID come from the WhoIs principal
// (middleware), so no request below carries a node_id for the
// caller (RegisterExecutor/RevokeExecutor name the *target*
// executor, which is owner-admin data, not caller identity).
//
// State records (internal/state) deliberately carry no JSON tags;
// the conversions here are the single wire encoding. Idempotent
// replay therefore returns the identical DTO: the store caches its
// typed return value and coord converts it the same way on first
// execution and on replay.

import (
	"encoding/json"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/state"
)

// AckResponse is the body for mutating routes with no richer result.
type AckResponse struct {
	OK bool `json:"ok"`
}

// HealthResponse is GET /v1/health.
type HealthResponse struct {
	Status              string    `json:"status"`
	CoordNow            time.Time `json:"coord_now"`
	ActivePolicyVersion int64     `json:"active_policy_version"`
}

// StatusResponse is GET /v1/status, account-filtered by principal.
type StatusResponse struct {
	CoordNow            time.Time        `json:"coord_now"`
	ActivePolicyVersion int64            `json:"active_policy_version"`
	ActivePolicyHash    string           `json:"active_policy_hash"`
	TighteningRev       int64            `json:"tightening_rev"`
	WatchesByLifecycle  map[string]int64 `json:"watches_by_lifecycle"`
	RunsByStatus        map[string]int64 `json:"runs_by_status"`
	PendingApprovals    int64            `json:"pending_approvals"`
	OpenPauses          int64            `json:"open_pauses"`
	OpenGateEpisodes    int64            `json:"open_gate_episodes"`
	NeedsCodeRequests   int64            `json:"needs_code_requests"`
	PendingOutbox       int64            `json:"pending_outbox"`
	ActiveExecutors     int64            `json:"active_executors"`
	RevokedExecutors    int64            `json:"revoked_executors"`
}

// MetricsResponse is GET /v1/metrics (owner-only): the obs registry
// snapshot, embedded verbatim.
type MetricsResponse struct {
	Metrics json.RawMessage `json:"metrics"`
}

// WatchDTO is one watch with coordinator lifecycle state.
type WatchDTO struct {
	Spec           domain.WatchSpec      `json:"spec"`
	LifecycleState domain.WatchLifecycle `json:"lifecycle_state"`
	BookedHeldID   string                `json:"booked_held_id,omitempty"`
	UpdatedAt      time.Time             `json:"updated_at"`
}

func WatchToDTO(w state.WatchRecord) WatchDTO {
	return WatchDTO{Spec: w.Spec, LifecycleState: w.LifecycleState, BookedHeldID: w.BookedHeldID, UpdatedAt: w.UpdatedAt}
}

func (d WatchDTO) Record() state.WatchRecord {
	return state.WatchRecord{Spec: d.Spec, LifecycleState: d.LifecycleState, BookedHeldID: d.BookedHeldID, UpdatedAt: d.UpdatedAt}
}

// WatchesResponse is GET /v1/watches.
type WatchesResponse struct {
	Watches []WatchDTO `json:"watches"`
}

// RunDTO is one saga run. Server-derived fields are read-only data
// for clients; no request DTO accepts them back.
type RunDTO struct {
	RunID                 string           `json:"run_id"`
	WatchID               string           `json:"watch_id"`
	RunKind               domain.RunKind   `json:"run_kind"`
	ExecutorNodeID        string           `json:"executor_node_id"`
	Provider              string           `json:"provider"`
	AccountID             string           `json:"account_id"`
	LeaseID               string           `json:"lease_id"`
	LeaseGeneration       int64            `json:"lease_generation"`
	PolicyVersion         int64            `json:"policy_version"`
	PolicyHash            string           `json:"policy_hash"`
	FloorAt               time.Time        `json:"floor_at"`
	TargetSlotID          string           `json:"target_slot_id,omitempty"`
	TargetStartsAt        time.Time        `json:"target_starts_at"`
	HeldIDBefore          string           `json:"held_id_before,omitempty"`
	VerifiedHeldID        string           `json:"verified_held_id,omitempty"`
	VerifiedAt            *time.Time       `json:"verified_at,omitempty"`
	VerifiedEvidenceHash  string           `json:"verified_evidence_hash,omitempty"`
	Status                domain.RunStatus `json:"status"`
	MaxTierReached        domain.Tier      `json:"max_tier_reached"`
	TotalPausedMS         int64            `json:"total_paused_ms"`
	MaxTotalPauseMS       int64            `json:"max_total_pause_ms"`
	ReplayForbidden       bool             `json:"replay_forbidden"`
	OrphanResolvedByRunID string           `json:"orphan_resolved_by_run_id,omitempty"`
	OrphanClearedByOwner  string           `json:"orphan_cleared_by_owner,omitempty"`
	CreatedAt             time.Time        `json:"created_at"`
	UpdatedAt             time.Time        `json:"updated_at"`
}

func RunToDTO(r state.RunRecord) RunDTO {
	return RunDTO{
		RunID: r.RunID, WatchID: r.WatchID, RunKind: r.RunKind,
		ExecutorNodeID: r.ExecutorNodeID, Provider: r.Provider, AccountID: r.AccountID,
		LeaseID: r.LeaseID, LeaseGeneration: r.LeaseGeneration,
		PolicyVersion: r.PolicyVersion, PolicyHash: r.PolicyHash, FloorAt: r.FloorAt,
		TargetSlotID: r.TargetSlotID, TargetStartsAt: r.TargetStartsAt,
		HeldIDBefore: r.HeldIDBefore, VerifiedHeldID: r.VerifiedHeldID,
		VerifiedAt: r.VerifiedAt, VerifiedEvidenceHash: r.VerifiedEvidenceHash,
		Status: r.Status, MaxTierReached: r.MaxTierReached,
		TotalPausedMS: r.TotalPausedMS, MaxTotalPauseMS: r.MaxTotalPauseMS,
		ReplayForbidden: r.ReplayForbidden, OrphanResolvedByRunID: r.OrphanResolvedByRunID,
		OrphanClearedByOwner: r.OrphanClearedByOwner, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
}

func (d RunDTO) Record() state.RunRecord {
	return state.RunRecord{
		RunID: d.RunID, WatchID: d.WatchID, RunKind: d.RunKind,
		ExecutorNodeID: d.ExecutorNodeID, Provider: d.Provider, AccountID: d.AccountID,
		LeaseID: d.LeaseID, LeaseGeneration: d.LeaseGeneration,
		PolicyVersion: d.PolicyVersion, PolicyHash: d.PolicyHash, FloorAt: d.FloorAt,
		TargetSlotID: d.TargetSlotID, TargetStartsAt: d.TargetStartsAt,
		HeldIDBefore: d.HeldIDBefore, VerifiedHeldID: d.VerifiedHeldID,
		VerifiedAt: d.VerifiedAt, VerifiedEvidenceHash: d.VerifiedEvidenceHash,
		Status: d.Status, MaxTierReached: d.MaxTierReached,
		TotalPausedMS: d.TotalPausedMS, MaxTotalPauseMS: d.MaxTotalPauseMS,
		ReplayForbidden: d.ReplayForbidden, OrphanResolvedByRunID: d.OrphanResolvedByRunID,
		OrphanClearedByOwner: d.OrphanClearedByOwner, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt,
	}
}

// RunResponse is GET /v1/runs/{run_id}.
type RunResponse struct {
	Run RunDTO `json:"run"`
}

// PolicyMutationResponse is the result of every owner mutation that
// mints a policy version (watch upsert/pause/resume, policy apply,
// executor register/revoke). Status is "active" or
// "pending_ack_all".
type PolicyMutationResponse struct {
	Version int64  `json:"version"`
	Status  string `json:"status"`
}

// UpsertWatchRequest is POST /v1/watches/upsert.
type UpsertWatchRequest struct {
	Watch domain.WatchSpec `json:"watch"`
}

// WatchIDRequest is POST /v1/watches/pause|resume and
// POST /v1/leases/force-release.
type WatchIDRequest struct {
	WatchID string `json:"watch_id"`
}

// ApplyPolicyRequest is POST /v1/policy/apply.
type ApplyPolicyRequest struct {
	Policy domain.PolicySpec `json:"policy"`
}

// RegisterExecutorRequest is POST /v1/executors/register.
type RegisterExecutorRequest struct {
	Executor domain.ExecutorPolicy `json:"executor"`
}

// RevokeExecutorRequest is POST /v1/executors/revoke.
type RevokeExecutorRequest struct {
	NodeID string `json:"node_id"`
}

// ForceReleaseChangerRequest is POST /v1/changer/force-release.
type ForceReleaseChangerRequest struct {
	Provider  string `json:"provider"`
	AccountID string `json:"account_id"`
}

// OwnerClearRunRequest is POST /v1/runs/owner-clear.
type OwnerClearRunRequest struct {
	RunID       string `json:"run_id"`
	ReasonCode  string `json:"reason_code"`
	ResumeWatch bool   `json:"resume_watch"`
}

// DecideApprovalRequest is POST /v1/approvals/decide and
// POST /v1/cache/approve-compile.
type DecideApprovalRequest struct {
	ApprovalID string `json:"approval_id"`
	Approve    bool   `json:"approve"`
	Reason     string `json:"reason,omitempty"`
}

// IssuePauseTokenRequest is POST /v1/pauses/issue-token.
type IssuePauseTokenRequest struct {
	PauseID string `json:"pause_id"`
}

// IssuePauseTokenResponse carries the raw single-use token exactly
// once; it is never idempotency-cached (CacheableResponse=false).
type IssuePauseTokenResponse struct {
	PauseID   string    `json:"pause_id"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ResumePauseRequest is POST /v1/pauses/resume.
type ResumePauseRequest struct {
	PauseID string `json:"pause_id"`
	Token   string `json:"token"`
}

// PauseDTO is one human pause.
type PauseDTO struct {
	PauseID      string             `json:"pause_id"`
	RunID        string             `json:"run_id"`
	WatchID      string             `json:"watch_id"`
	Provider     string             `json:"provider"`
	AccountID    string             `json:"account_id"`
	Gate         domain.GateKind    `json:"gate"`
	Status       domain.PauseStatus `json:"status"`
	CreatedAt    time.Time          `json:"created_at"`
	HardDeadline time.Time          `json:"hard_deadline"`
	ResumedAt    *time.Time         `json:"resumed_at,omitempty"`
}

func PauseToDTO(p state.PauseRecord) PauseDTO {
	return PauseDTO{
		PauseID: p.PauseID, RunID: p.RunID, WatchID: p.WatchID, Provider: p.Provider,
		AccountID: p.AccountID, Gate: p.Gate, Status: p.Status, CreatedAt: p.CreatedAt,
		HardDeadline: p.HardDeadline, ResumedAt: p.ResumedAt,
	}
}

func (d PauseDTO) Record() state.PauseRecord {
	return state.PauseRecord{
		PauseID: d.PauseID, RunID: d.RunID, WatchID: d.WatchID, Provider: d.Provider,
		AccountID: d.AccountID, Gate: d.Gate, Status: d.Status, CreatedAt: d.CreatedAt,
		HardDeadline: d.HardDeadline, ResumedAt: d.ResumedAt,
	}
}

// PauseResponse wraps a PauseDTO (open/poll/resume).
type PauseResponse struct {
	Pause PauseDTO `json:"pause"`
}

// CacheEntryDTO is one per-account bound compile-down cache entry.
type CacheEntryDTO struct {
	CacheID      string              `json:"cache_id"`
	Provider     string              `json:"provider"`
	AccountID    string              `json:"account_id"`
	ActionKey    string              `json:"action_key"`
	ParamsHash   string              `json:"params_hash"`
	TargetHash   string              `json:"target_hash"`
	Recipe       state.CompileRecipe `json:"recipe"`
	CarriedGates []domain.GateKind   `json:"carried_gates"`
	ApprovalID   string              `json:"approval_id"`
	ApprovalHash string              `json:"approval_hash"`
}

func CacheEntryToDTO(e state.CacheEntry) CacheEntryDTO {
	gates := e.CarriedGates
	if gates == nil {
		gates = []domain.GateKind{}
	}
	return CacheEntryDTO{
		CacheID: e.CacheID, Provider: e.Provider, AccountID: e.AccountID,
		ActionKey: e.ActionKey, ParamsHash: e.ParamsHash, TargetHash: e.TargetHash,
		Recipe: e.Recipe, CarriedGates: gates, ApprovalID: e.ApprovalID, ApprovalHash: e.ApprovalHash,
	}
}

func (d CacheEntryDTO) Record() state.CacheEntry {
	return state.CacheEntry{
		CacheID: d.CacheID, Provider: d.Provider, AccountID: d.AccountID,
		ActionKey: d.ActionKey, ParamsHash: d.ParamsHash, TargetHash: d.TargetHash,
		Recipe: d.Recipe, CarriedGates: d.CarriedGates, ApprovalID: d.ApprovalID, ApprovalHash: d.ApprovalHash,
	}
}

// ExecSyncResponse is GET /v1/exec/sync.
type ExecSyncResponse struct {
	CoordNow              time.Time          `json:"coord_now"`
	SelfNodeID            string             `json:"self_node_id"`
	ActivePolicyVersion   int64              `json:"active_policy_version"`
	ActivePolicy          domain.PolicySpec  `json:"active_policy"`
	ActivePolicyHash      string             `json:"active_policy_hash"`
	TighteningRev         int64              `json:"tightening_rev"`
	PendingPolicyVersion  int64              `json:"pending_policy_version"`
	PendingPolicy         *domain.PolicySpec `json:"pending_policy,omitempty"`
	PendingPolicyHash     string             `json:"pending_policy_hash,omitempty"`
	SelfPartitionQuotaCap int64              `json:"self_partition_quota_cap"`
	SelfEnableTakeover    bool               `json:"self_enable_takeover"`
	SelfAccounts          []string           `json:"self_accounts"`
	SelfProviders         []string           `json:"self_providers"`
	Watches               []WatchDTO         `json:"watches"`
	ResumableRuns         []RunDTO           `json:"resumable_runs"`
	UnresolvedOrphans     []RunDTO           `json:"unresolved_orphans"`
	CacheEntries          []CacheEntryDTO    `json:"cache_entries"`
	DemotedFlowStates     []string           `json:"demoted_flow_states"`
}

func ExecSyncToDTO(s state.ExecSyncSnapshot) ExecSyncResponse {
	out := ExecSyncResponse{
		CoordNow: s.CoordNow, SelfNodeID: s.SelfNodeID,
		ActivePolicyVersion: s.ActivePolicyVersion, ActivePolicy: s.ActivePolicy,
		ActivePolicyHash: s.ActivePolicyHash, TighteningRev: s.TighteningRev,
		PendingPolicyVersion: s.PendingPolicyVersion, PendingPolicy: s.PendingPolicy,
		PendingPolicyHash: s.PendingPolicyHash, SelfPartitionQuotaCap: s.SelfPartitionQuotaCap,
		SelfEnableTakeover: s.SelfEnableTakeover,
		SelfAccounts:       nonNilStrings(s.SelfAccounts), SelfProviders: nonNilStrings(s.SelfProviders),
		Watches: []WatchDTO{}, ResumableRuns: []RunDTO{}, UnresolvedOrphans: []RunDTO{}, CacheEntries: []CacheEntryDTO{},
		DemotedFlowStates: nonNilStrings(s.DemotedFlowStates),
	}
	for _, w := range s.Watches {
		out.Watches = append(out.Watches, WatchToDTO(w))
	}
	for _, r := range s.ResumableRuns {
		out.ResumableRuns = append(out.ResumableRuns, RunToDTO(r))
	}
	for _, r := range s.UnresolvedOrphans {
		out.UnresolvedOrphans = append(out.UnresolvedOrphans, RunToDTO(r))
	}
	for _, e := range s.CacheEntries {
		out.CacheEntries = append(out.CacheEntries, CacheEntryToDTO(e))
	}
	return out
}

func (d ExecSyncResponse) Snapshot() state.ExecSyncSnapshot {
	out := state.ExecSyncSnapshot{
		CoordNow: d.CoordNow, SelfNodeID: d.SelfNodeID,
		ActivePolicyVersion: d.ActivePolicyVersion, ActivePolicy: d.ActivePolicy,
		ActivePolicyHash: d.ActivePolicyHash, TighteningRev: d.TighteningRev,
		PendingPolicyVersion: d.PendingPolicyVersion, PendingPolicy: d.PendingPolicy,
		PendingPolicyHash: d.PendingPolicyHash, SelfPartitionQuotaCap: d.SelfPartitionQuotaCap,
		SelfEnableTakeover: d.SelfEnableTakeover, SelfAccounts: d.SelfAccounts, SelfProviders: d.SelfProviders,
		DemotedFlowStates: d.DemotedFlowStates,
	}
	for _, w := range d.Watches {
		out.Watches = append(out.Watches, w.Record())
	}
	for _, r := range d.ResumableRuns {
		out.ResumableRuns = append(out.ResumableRuns, r.Record())
	}
	for _, r := range d.UnresolvedOrphans {
		out.UnresolvedOrphans = append(out.UnresolvedOrphans, r.Record())
	}
	for _, e := range d.CacheEntries {
		out.CacheEntries = append(out.CacheEntries, e.Record())
	}
	return out
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// AckPolicyRequest is POST /v1/policy/ack.
type AckPolicyRequest struct {
	Version int64  `json:"version"`
	Hash    string `json:"hash"`
}

// ExecMetricsRequest is POST /v1/exec/metrics.
type ExecMetricsRequest struct {
	Batch obs.ExecutorMetricsBatch `json:"batch"`
}

// LeaseGrantDTO is a lease claim/renew/promote result. LeaseTTLMS
// is the *remaining* TTL at grant time (recomputed on dedupe
// retry, never replayed from cache — R3-4); executors fence at
// mono_send + LeaseTTLMS - margins.
type LeaseGrantDTO struct {
	LeaseID       string            `json:"lease_id"`
	WatchID       string            `json:"watch_id"`
	NodeID        string            `json:"node_id"`
	Generation    int64             `json:"generation"`
	Phase         domain.LeasePhase `json:"phase"`
	ActiveRun     string            `json:"active_run,omitempty"`
	CoordNow      time.Time         `json:"coord_now"`
	LeaseTTLMS    int64             `json:"lease_ttl_ms"`
	ExpiresAt     time.Time         `json:"expires_at"`
	TighteningRev int64             `json:"tightening_rev"`
	ForceStopRun  bool              `json:"force_stop_run"`
}

func LeaseGrantToDTO(g state.LeaseGrant) LeaseGrantDTO {
	return LeaseGrantDTO{
		LeaseID: g.LeaseID, WatchID: g.WatchID, NodeID: g.NodeID, Generation: g.Generation,
		Phase: g.Phase, ActiveRun: g.ActiveRun, CoordNow: g.CoordNow,
		LeaseTTLMS: g.LeaseTTL.Milliseconds(), ExpiresAt: g.ExpiresAt,
		TighteningRev: g.TighteningRev, ForceStopRun: g.ForceStopRun,
	}
}

func (d LeaseGrantDTO) Record() state.LeaseGrant {
	return state.LeaseGrant{
		LeaseID: d.LeaseID, WatchID: d.WatchID, NodeID: d.NodeID, Generation: d.Generation,
		Phase: d.Phase, ActiveRun: d.ActiveRun, CoordNow: d.CoordNow,
		LeaseTTL: time.Duration(d.LeaseTTLMS) * time.Millisecond, ExpiresAt: d.ExpiresAt,
		TighteningRev: d.TighteningRev, ForceStopRun: d.ForceStopRun,
	}
}

// LeaseGrantResponse wraps a LeaseGrantDTO.
type LeaseGrantResponse struct {
	Grant LeaseGrantDTO `json:"grant"`
}

// ClaimPollRequest is POST /v1/leases/claim-poll. The
// Idempotency-Key doubles as the store client_claim_token.
type ClaimPollRequest struct {
	WatchID string `json:"watch_id"`
}

// ClaimResumeRequest is POST /v1/leases/claim-resume.
type ClaimResumeRequest struct {
	WatchID string `json:"watch_id"`
	RunID   string `json:"run_id"`
}

// LeaseRefRequest identifies a held lease (renew/release).
type LeaseRefRequest struct {
	LeaseID string `json:"lease_id"`
	Gen     int64  `json:"gen"`
}

// PromoteSagaRequest is POST /v1/leases/promote-saga (IDs only;
// coordinator derives the run — R4-3/R6-3).
type PromoteSagaRequest struct {
	WatchID      string         `json:"watch_id"`
	LeaseID      string         `json:"lease_id"`
	LeaseGen     int64          `json:"lease_gen"`
	RunKind      domain.RunKind `json:"run_kind"`
	ObsID        string         `json:"obs_id,omitempty"`
	TargetSlotID string         `json:"target_slot_id,omitempty"`
	HeldIDBefore string         `json:"held_id_before,omitempty"`
	OrphanRunID  string         `json:"orphan_run_id,omitempty"`
}

func (r PromoteSagaRequest) Record() state.PromoteToSagaReq {
	return state.PromoteToSagaReq{
		WatchID: r.WatchID, LeaseID: r.LeaseID, LeaseGen: r.LeaseGen, RunKind: r.RunKind,
		ObsID: r.ObsID, TargetSlotID: r.TargetSlotID, HeldIDBefore: r.HeldIDBefore, OrphanRunID: r.OrphanRunID,
	}
}

// PromoteSagaResponse is the promoted lease plus derived run.
type PromoteSagaResponse struct {
	Grant LeaseGrantDTO `json:"grant"`
	Run   RunDTO        `json:"run"`
}

// ObservationRequest is POST /v1/observations.
type ObservationRequest struct {
	LeaseID   string                `json:"lease_id"`
	Gen       int64                 `json:"gen"`
	WatchID   string                `json:"watch_id"`
	Verdict   domain.ObserveVerdict `json:"verdict"`
	Gate      domain.GateKind       `json:"gate"`
	Slots     []domain.Slot         `json:"slots"`
	HeldSlots []domain.Slot         `json:"held_slots"`
	RawHash   string                `json:"raw_hash"`
}

func (r ObservationRequest) Record() state.ObservationInput {
	return state.ObservationInput{
		WatchID: r.WatchID, Verdict: r.Verdict, Gate: r.Gate,
		Slots: r.Slots, HeldSlots: r.HeldSlots, RawHash: r.RawHash,
	}
}

// ObservationResponse is the observation ack.
type ObservationResponse struct {
	ObsID          string                `json:"obs_id"`
	DedupedOutbox  bool                  `json:"deduped_outbox"`
	WatchLifecycle domain.WatchLifecycle `json:"watch_lifecycle"`
}

func ObservationAckToDTO(a state.ObservationAck) ObservationResponse {
	return ObservationResponse{ObsID: a.ObsID, DedupedOutbox: a.DedupedOutbox, WatchLifecycle: a.WatchLifecycle}
}

func (d ObservationResponse) Record() state.ObservationAck {
	return state.ObservationAck{ObsID: d.ObsID, DedupedOutbox: d.DedupedOutbox, WatchLifecycle: d.WatchLifecycle}
}

// StepIntentDTO is one step-intent record (also used in reconcile).
type StepIntentDTO struct {
	LeaseID          string                  `json:"lease_id"`
	LeaseGen         int64                   `json:"lease_gen"`
	RunID            string                  `json:"run_id"`
	Seq              int                     `json:"seq"`
	AttemptNo        int                     `json:"attempt_no"`
	StepKey          string                  `json:"step_key"`
	IdempotencyClass domain.IdempotencyClass `json:"idempotency_class"`
	Tier             domain.Tier             `json:"tier"`
	PreFingerprint   string                  `json:"pre_fingerprint"`
	Params           domain.StepParams       `json:"params"`
}

func StepIntentToDTO(r state.StepIntentReq) StepIntentDTO {
	return StepIntentDTO{
		LeaseID: r.LeaseID, LeaseGen: r.LeaseGen, RunID: r.RunID, Seq: r.Seq,
		AttemptNo: r.AttemptNo, StepKey: r.StepKey, IdempotencyClass: r.IdempotencyClass,
		Tier: r.Tier, PreFingerprint: r.PreFingerprint, Params: r.Params,
	}
}

func (d StepIntentDTO) Record() state.StepIntentReq {
	return state.StepIntentReq{
		LeaseID: d.LeaseID, LeaseGen: d.LeaseGen, RunID: d.RunID, Seq: d.Seq,
		AttemptNo: d.AttemptNo, StepKey: d.StepKey, IdempotencyClass: d.IdempotencyClass,
		Tier: d.Tier, PreFingerprint: d.PreFingerprint, Params: d.Params,
	}
}

// StepAttemptDTO is one step-attempt outcome record.
type StepAttemptDTO struct {
	LeaseID         string             `json:"lease_id"`
	LeaseGen        int64              `json:"lease_gen"`
	RunID           string             `json:"run_id"`
	Seq             int                `json:"seq"`
	AttemptNo       int                `json:"attempt_no"`
	PostFingerprint string             `json:"post_fingerprint"`
	Failure         domain.FailureKind `json:"failure"`
	Gate            domain.GateKind    `json:"gate"`
	Ambiguous       bool               `json:"ambiguous"`
	OutcomeHash     string             `json:"outcome_hash"`
}

func StepAttemptToDTO(r state.StepAttemptReq) StepAttemptDTO {
	return StepAttemptDTO{
		LeaseID: r.LeaseID, LeaseGen: r.LeaseGen, RunID: r.RunID, Seq: r.Seq,
		AttemptNo: r.AttemptNo, PostFingerprint: r.PostFingerprint, Failure: r.Failure,
		Gate: r.Gate, Ambiguous: r.Ambiguous, OutcomeHash: r.OutcomeHash,
	}
}

func (d StepAttemptDTO) Record() state.StepAttemptReq {
	return state.StepAttemptReq{
		LeaseID: d.LeaseID, LeaseGen: d.LeaseGen, RunID: d.RunID, Seq: d.Seq,
		AttemptNo: d.AttemptNo, PostFingerprint: d.PostFingerprint, Failure: d.Failure,
		Gate: d.Gate, Ambiguous: d.Ambiguous, OutcomeHash: d.OutcomeHash,
	}
}

// VerifyDTO is read-back verification evidence.
type VerifyDTO struct {
	Verified       bool      `json:"verified"`
	HeldID         string    `json:"held_id"`
	ObservedSlotID string    `json:"observed_slot_id"`
	VerifiedAt     time.Time `json:"verified_at"`
	EvidenceHash   string    `json:"evidence_hash"`
}

func VerifyToDTO(v state.VerifyResult) VerifyDTO {
	return VerifyDTO{Verified: v.Verified, HeldID: v.HeldID, ObservedSlotID: v.ObservedSlotID, VerifiedAt: v.VerifiedAt, EvidenceHash: v.EvidenceHash}
}

func (d VerifyDTO) Record() state.VerifyResult {
	return state.VerifyResult{Verified: d.Verified, HeldID: d.HeldID, ObservedSlotID: d.ObservedSlotID, VerifiedAt: d.VerifiedAt, EvidenceHash: d.EvidenceHash}
}

// CompleteRunRequest is POST /v1/runs/complete.
type CompleteRunRequest struct {
	LeaseID string             `json:"lease_id"`
	Gen     int64              `json:"gen"`
	RunID   string             `json:"run_id"`
	Status  domain.RunStatus   `json:"status"`
	Verify  *VerifyDTO         `json:"verify,omitempty"`
	Failure domain.FailureKind `json:"failure"`
}

// AgentUsageDTO is actual agent-step usage.
type AgentUsageDTO struct {
	InputTokens  int64 `json:"input_tokens"`
	OutputTokens int64 `json:"output_tokens"`
	CostMicros   int64 `json:"cost_micros"`
}

func (d AgentUsageDTO) Record() state.AgentUsageInput {
	return state.AgentUsageInput{InputTokens: d.InputTokens, OutputTokens: d.OutputTokens, CostMicros: d.CostMicros}
}

// ReconcileRunRequest is POST /v1/runs/reconcile (historical lease).
type ReconcileRunRequest struct {
	RunID           string                   `json:"run_id"`
	LeaseID         string                   `json:"lease_id"`
	LeaseGeneration int64                    `json:"lease_generation"`
	Intents         []StepIntentDTO          `json:"intents"`
	Attempts        []StepAttemptDTO         `json:"attempts"`
	FinalStatus     domain.RunStatus         `json:"final_status,omitempty"`
	Verify          *VerifyDTO               `json:"verify,omitempty"`
	Failure         domain.FailureKind       `json:"failure"`
	BudgetUsages    map[string]AgentUsageDTO `json:"budget_usages"`
}

func (r ReconcileRunRequest) Record() state.ReconcileBatchReq {
	out := state.ReconcileBatchReq{
		RunID: r.RunID, LeaseID: r.LeaseID, LeaseGeneration: r.LeaseGeneration,
		FinalStatus: r.FinalStatus, Failure: r.Failure,
		BudgetUsages: map[string]state.AgentUsageInput{},
	}
	for _, in := range r.Intents {
		out.Intents = append(out.Intents, in.Record())
	}
	for _, at := range r.Attempts {
		out.Attempts = append(out.Attempts, at.Record())
	}
	if r.Verify != nil {
		v := r.Verify.Record()
		out.Verify = &v
	}
	for entryID, usage := range r.BudgetUsages {
		out.BudgetUsages[entryID] = usage.Record()
	}
	return out
}

func ReconcileToDTO(r state.ReconcileBatchReq) ReconcileRunRequest {
	out := ReconcileRunRequest{
		RunID: r.RunID, LeaseID: r.LeaseID, LeaseGeneration: r.LeaseGeneration,
		Intents: []StepIntentDTO{}, Attempts: []StepAttemptDTO{},
		FinalStatus: r.FinalStatus, Failure: r.Failure,
		BudgetUsages: map[string]AgentUsageDTO{},
	}
	for _, in := range r.Intents {
		out.Intents = append(out.Intents, StepIntentToDTO(in))
	}
	for _, at := range r.Attempts {
		out.Attempts = append(out.Attempts, StepAttemptToDTO(at))
	}
	if r.Verify != nil {
		v := VerifyToDTO(*r.Verify)
		out.Verify = &v
	}
	for entryID, usage := range r.BudgetUsages {
		out.BudgetUsages[entryID] = AgentUsageDTO{InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens, CostMicros: usage.CostMicros}
	}
	return out
}

// ReconcileRunResponse acknowledges a reconcile batch.
type ReconcileRunResponse struct {
	AcceptedCount   int  `json:"accepted_count"`
	DuplicateBooked bool `json:"duplicate_booked"`
}

// RequestApprovalRequest is POST /v1/approvals/request (IDs only).
type RequestApprovalRequest struct {
	LeaseID string              `json:"lease_id"`
	Gen     int64               `json:"gen"`
	RunID   string              `json:"run_id"`
	Kind    domain.ApprovalKind `json:"kind"`
}

// ApprovalDTO is one approval. PreimageJSON/Recipe are owner-view
// fields; coord strips them for executor callers.
type ApprovalDTO struct {
	ApprovalID   string                `json:"approval_id"`
	RunID        string                `json:"run_id,omitempty"`
	WatchID      string                `json:"watch_id"`
	Kind         domain.ApprovalKind   `json:"kind"`
	AccountID    string                `json:"account_id"`
	TargetHash   string                `json:"target_hash"`
	PreimageJSON string                `json:"preimage_json,omitempty"`
	Recipe       *state.CompileRecipe  `json:"recipe,omitempty"`
	CarriedGates []domain.GateKind     `json:"carried_gates,omitempty"`
	Status       domain.ApprovalStatus `json:"status"`
	RequestedAt  time.Time             `json:"requested_at"`
	DecidedAt    *time.Time            `json:"decided_at,omitempty"`
	DecidedBy    string                `json:"decided_by,omitempty"`
	ExpiresAt    time.Time             `json:"expires_at"`
}

func ApprovalToDTO(a state.ApprovalRecord) ApprovalDTO {
	return ApprovalDTO{
		ApprovalID: a.ApprovalID, RunID: a.RunID, WatchID: a.WatchID, Kind: a.Kind,
		AccountID: a.AccountID, TargetHash: a.TargetHash, PreimageJSON: a.PreimageJSON,
		Recipe: a.Recipe, CarriedGates: a.CarriedGates, Status: a.Status,
		RequestedAt: a.RequestedAt, DecidedAt: a.DecidedAt, DecidedBy: a.DecidedBy, ExpiresAt: a.ExpiresAt,
	}
}

func (d ApprovalDTO) Record() state.ApprovalRecord {
	return state.ApprovalRecord{
		ApprovalID: d.ApprovalID, RunID: d.RunID, WatchID: d.WatchID, Kind: d.Kind,
		AccountID: d.AccountID, TargetHash: d.TargetHash, PreimageJSON: d.PreimageJSON,
		Recipe: d.Recipe, CarriedGates: d.CarriedGates, Status: d.Status,
		RequestedAt: d.RequestedAt, DecidedAt: d.DecidedAt, DecidedBy: d.DecidedBy, ExpiresAt: d.ExpiresAt,
	}
}

// ApprovalResponse wraps an ApprovalDTO.
type ApprovalResponse struct {
	Approval ApprovalDTO `json:"approval"`
}

// OpenPauseRequest is POST /v1/pauses/open.
type OpenPauseRequest struct {
	LeaseID string          `json:"lease_id"`
	Gen     int64           `json:"gen"`
	RunID   string          `json:"run_id"`
	Gate    domain.GateKind `json:"gate"`
}

// ReserveBudgetRequest is POST /v1/budgets/reserve.
type ReserveBudgetRequest struct {
	LeaseID string `json:"lease_id"`
	Gen     int64  `json:"gen"`
	RunID   string `json:"run_id"`
}

// BudgetReservationDTO is a reserved budget slice.
type BudgetReservationDTO struct {
	EntryID        string    `json:"entry_id"`
	Scope          string    `json:"scope"`
	WindowKey      string    `json:"window_key"`
	ReservedMicros int64     `json:"reserved_micros"`
	CapMicros      int64     `json:"cap_micros"`
	ExpiresAt      time.Time `json:"expires_at"`
}

func BudgetReservationToDTO(b state.BudgetReservation) BudgetReservationDTO {
	return BudgetReservationDTO{
		EntryID: b.EntryID, Scope: b.Scope, WindowKey: b.WindowKey,
		ReservedMicros: b.ReservedMicros, CapMicros: b.CapMicros, ExpiresAt: b.ExpiresAt,
	}
}

func (d BudgetReservationDTO) Record() state.BudgetReservation {
	return state.BudgetReservation{
		EntryID: d.EntryID, Scope: d.Scope, WindowKey: d.WindowKey,
		ReservedMicros: d.ReservedMicros, CapMicros: d.CapMicros, ExpiresAt: d.ExpiresAt,
	}
}

// ReserveBudgetResponse wraps a BudgetReservationDTO.
type ReserveBudgetResponse struct {
	Reservation BudgetReservationDTO `json:"reservation"`
}

// ReconcileBudgetRequest is POST /v1/budgets/reconcile.
type ReconcileBudgetRequest struct {
	LeaseID string        `json:"lease_id"`
	Gen     int64         `json:"gen"`
	EntryID string        `json:"entry_id"`
	Usage   AgentUsageDTO `json:"usage"`
}

// PrepareChangerRequest is POST /v1/changer/prepare (IDs only).
type PrepareChangerRequest struct {
	LeaseID      string `json:"lease_id"`
	Gen          int64  `json:"gen"`
	RunID        string `json:"run_id"`
	ObsID        string `json:"obs_id"`
	TargetSlotID string `json:"target_slot_id"`
	HeldID       string `json:"held_id"`
}

// PrepareChangerResponse is the changer lease + delete permit IDs.
type PrepareChangerResponse struct {
	ChangerLeaseID string `json:"changer_lease_id"`
	PermitID       string `json:"permit_id"`
}

// ReleaseChangerRequest is POST /v1/changer/release.
type ReleaseChangerRequest struct {
	LeaseID        string `json:"lease_id"`
	Gen            int64  `json:"gen"`
	RunID          string `json:"run_id"`
	ChangerLeaseID string `json:"changer_lease_id"`
}

// ConsumePermitRequest is POST /v1/permits/consume.
type ConsumePermitRequest struct {
	LeaseID  string `json:"lease_id"`
	Gen      int64  `json:"gen"`
	RunID    string `json:"run_id"`
	PermitID string `json:"permit_id"`
	HeldID   string `json:"held_id"`
}

// ConsumePermitResponse wraps the consumed permit receipt.
type ConsumePermitResponse struct {
	Permit domain.ConsumedPermit `json:"permit"`
}

// LookupCacheRequest is POST /v1/cache/lookup.
type LookupCacheRequest struct {
	LeaseID    string `json:"lease_id"`
	Gen        int64  `json:"gen"`
	WatchID    string `json:"watch_id"`
	Provider   string `json:"provider"`
	AccountID  string `json:"account_id"`
	ActionKey  string `json:"action_key"`
	ParamsHash string `json:"params_hash"`
	TargetHash string `json:"target_hash"`
}

// LookupCacheResponse is a bound-cache lookup result.
type LookupCacheResponse struct {
	Found bool           `json:"found"`
	Entry *CacheEntryDTO `json:"entry,omitempty"`
}

// ProposeCompileRequest is POST /v1/cache/propose-compile.
type ProposeCompileRequest struct {
	RunID     string              `json:"run_id"`
	StepSeq   int                 `json:"step_seq"`
	ActionKey string              `json:"action_key"`
	Recipe    state.CompileRecipe `json:"recipe"`
}

// ProposeCompileResponse carries the compile_down approval ID.
type ProposeCompileResponse struct {
	ApprovalID string `json:"approval_id"`
}

// CodeRelayStatus is the typed outcome of route #43. Only
// CodeRelayStatusCode carries a code; needs_code is the
// fail-closed outcome the saga maps to its needs_code state.
type CodeRelayStatus string

const (
	CodeRelayStatusCode      CodeRelayStatus = "code"
	CodeRelayStatusNeedsCode CodeRelayStatus = "needs_code"
)

// CodeRelayRequest is POST /v1/code-relay/request (route #43):
// the executor's typed ask for one email auth code, bound to
// exactly one coordinator saga lease (lease_id/gen) and run,
// hold, watch, email identity ref, slot, and date, with the
// hold deadline as its TTL. RunID is the COORDINATOR run ID
// (the lease's active run), not a provider-local saga ID: the
// coordinator re-validates holder/watch/phase/expiry against
// the store in-transaction, so a fabricated run/hold/lease
// shape alone authorizes nothing (review B1, 2026-12-22). It
// carries no code, no mailbox credential, and no identity
// material — the executor never holds mailbox credentials;
// mailbox reading is coordinator-tier only
// (docs/EXAMPLE_CAFE.md).
type CodeRelayRequest struct {
	LeaseID       string           `json:"lease_id"`
	LeaseGen      int64            `json:"lease_gen"`
	RunID         string           `json:"run_id"`
	HoldID        string           `json:"hold_id"`
	WatchID       string           `json:"watch_id"`
	EmailRef      domain.SecretRef `json:"email_ref"`
	SlotID        string           `json:"slot_id"`
	Date          string           `json:"date"` // YYYY-MM-DD
	RequestedAt   time.Time        `json:"requested_at"`
	HoldExpiresAt time.Time        `json:"hold_expires_at"`
}

// Code-relay window bounds (review B1): caller-supplied times
// must not defeat freshness. The café hold is 15 minutes; the
// whole requested->expiry window, its recency against the
// coordinator clock, and the expiry's distance from now are
// all bounded by that plus a small clock-skew allowance, and
// expiry may never pass the owner standing-book expiry
// (2027-03-11 08:00 JST, the last date's booking close).
const (
	CodeRelayMaxHoldWindow = 15 * time.Minute
	CodeRelayClockSkew     = 2 * time.Minute
)

// CodeRelayExampleExpiry is 2027-03-11 08:00 JST in UTC.
var CodeRelayExampleExpiry = time.Date(2027, 3, 10, 23, 0, 0, 0, time.UTC)

// Validate reports whether the request is fully bound: run,
// hold, watch, and slot IDs, a real YYYY-MM-DD date, a
// well-formed email ref, and a coherent
// requested-at/hold-deadline window. An unbound request is
// refused before any mailbox is touched, so a code can never
// be consumed for a different run/hold than the one that asked.
func (r CodeRelayRequest) Validate() error {
	if r.LeaseID == "" || r.LeaseGen <= 0 ||
		r.RunID == "" || r.HoldID == "" || r.WatchID == "" || r.SlotID == "" {
		return ErrCodeRelayUnavailable
	}
	if _, err := time.Parse("2006-01-02", r.Date); err != nil {
		return ErrCodeRelayUnavailable
	}
	if r.EmailRef.Validate() != nil {
		return ErrCodeRelayUnavailable
	}
	if r.RequestedAt.IsZero() || r.HoldExpiresAt.IsZero() ||
		!r.RequestedAt.Before(r.HoldExpiresAt) {
		return ErrCodeRelayUnavailable
	}
	return nil
}

// ValidateWindow bounds the caller-supplied times against the
// coordinator clock (review B1): requested-at must be recent
// (polling retries inside one hold reuse the same
// requested-at, so recency allows the full hold window plus
// skew, but no older), not from the future beyond skew; the
// requested->expiry window is at most the 15-minute hold plus
// skew; expiry must be live, within one hold window of now,
// and never past the owner standing-book expiry. A fabricated
// window — stale request, far-future expiry, over-long hold —
// is refused before the lease check and any mailbox touch.
func (r CodeRelayRequest) ValidateWindow(now time.Time) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if r.RequestedAt.After(now.Add(CodeRelayClockSkew)) {
		return ErrCodeRelayUnavailable
	}
	if r.RequestedAt.Before(now.Add(-(CodeRelayMaxHoldWindow + CodeRelayClockSkew))) {
		return ErrCodeRelayUnavailable
	}
	if r.HoldExpiresAt.Sub(r.RequestedAt) > CodeRelayMaxHoldWindow+CodeRelayClockSkew {
		return ErrCodeRelayUnavailable
	}
	if !now.Before(r.HoldExpiresAt) {
		return ErrCodeRelayUnavailable
	}
	if r.HoldExpiresAt.After(now.Add(CodeRelayMaxHoldWindow + CodeRelayClockSkew)) {
		return ErrCodeRelayUnavailable
	}
	if r.HoldExpiresAt.After(CodeRelayExampleExpiry) {
		return ErrCodeRelayUnavailable
	}
	return nil
}

// CodeRelayResponse is the route #43 result. Code is present
// only on CodeRelayStatusCode and is single-use: it crosses
// the wire exactly once, is consumed by the saga immediately,
// and must never be logged, journaled, or cached. String and
// GoString redact it so formatting cannot leak it; the JSON
// form is the wire itself and is the one place it may appear.
type CodeRelayResponse struct {
	Status CodeRelayStatus `json:"status"`
	Code   string          `json:"code,omitempty"`
}

func (r CodeRelayResponse) String() string {
	return "CodeRelayResponse{Status:" + string(r.Status) + " Code:[redacted]}"
}

// GoString redacts %#v formatting, which would otherwise render
// the code field directly.
func (r CodeRelayResponse) GoString() string { return r.String() }

// ManualCodeSubmitRequest is POST /v1/code-relay/submit (route
// #58): the owner submits one email auth code read from their
// own mailbox, bound to the exact pending run/hold/watch/slot/
// date the executor registered. Code is single-use, RAM-only on
// the coordinator, never logged or idempotency-cached; String
// and GoString redact it. The ctl reads it from stdin only.
type ManualCodeSubmitRequest struct {
	RunID   string `json:"run_id"`
	HoldID  string `json:"hold_id"`
	WatchID string `json:"watch_id"`
	SlotID  string `json:"slot_id"`
	Date    string `json:"date"` // YYYY-MM-DD
	Code    string `json:"code"`
}

func (r ManualCodeSubmitRequest) String() string {
	return "ManualCodeSubmitRequest{RunID:" + r.RunID + " HoldID:" + r.HoldID + " Code:[redacted]}"
}

func (r ManualCodeSubmitRequest) GoString() string { return r.String() }

// Validate reports whether the submit is fully bound. Code
// shape is validated coordinator-side; here only presence.
func (r ManualCodeSubmitRequest) Validate() error {
	if r.RunID == "" || r.HoldID == "" || r.WatchID == "" || r.SlotID == "" || r.Code == "" {
		return ErrCodeRelayUnavailable
	}
	if _, err := time.Parse("2006-01-02", r.Date); err != nil {
		return ErrCodeRelayUnavailable
	}
	return nil
}
