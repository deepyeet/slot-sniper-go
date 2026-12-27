package rpc

import (
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

// Gate wire DTOs (G1, docs/GATES_AND_FLOWS.md §2.4). All gate
// routes are POST, non-cacheable, no Idempotency-Key: dedupe is
// by client_open/claim/answer tokens inside the store tx, and a
// mailbox answer value must never be replayed from any cache.
// Identity/scope come only from the WhoIs principal; no DTO
// carries responder identity, and OpenGateRequest deliberately
// has no route_override field (strict decode rejects it).

type GateEpisodeDTO struct {
	EpisodeID           string                   `json:"episode_id"`
	GateType            domain.GateType          `json:"gate_type"`
	ApprovalKind        domain.ApprovalKind      `json:"approval_kind,omitempty"`
	RunID               string                   `json:"run_id,omitempty"`
	WatchID             string                   `json:"watch_id,omitempty"`
	Provider            string                   `json:"provider"`
	AccountID           string                   `json:"account_id"`
	ExecutorNodeID      string                   `json:"executor_node_id,omitempty"`
	LeaseID             string                   `json:"lease_id,omitempty"`
	LeaseGeneration     int64                    `json:"lease_generation,omitempty"`
	HoldID              string                   `json:"hold_id,omitempty"`
	StepKey             string                   `json:"step_key,omitempty"`
	RouteID             string                   `json:"route_id"`
	StageIdx            int                      `json:"stage_idx"`
	ResponderClass      domain.ResponderClass    `json:"responder_class"`
	ClaimPrincipal      string                   `json:"claim_principal,omitempty"`
	ClaimGen            int64                    `json:"claim_gen"`
	ActionsEnqueued     int64                    `json:"actions_enqueued"`
	BudgetMS            int64                    `json:"budget_ms"`
	Blocking            bool                     `json:"blocking"`
	ParentEpisodeID     string                   `json:"parent_episode_id,omitempty"`
	ScopeHash           string                   `json:"scope_hash,omitempty"`
	TargetHash          string                   `json:"target_hash,omitempty"`
	Status              domain.GateEpisodeStatus `json:"status"`
	CloseReason         string                   `json:"close_reason,omitempty"`
	Outcome             domain.GateOutcome       `json:"outcome,omitempty"`
	Failure             domain.FailureKind       `json:"failure,omitempty"`
	GateKind            domain.GateKind          `json:"gate_kind,omitempty"`
	OpenedAt            time.Time                `json:"opened_at"`
	Deadline            time.Time                `json:"deadline"`
	RemainingTTLMS      int64                    `json:"remaining_ttl_ms"`
	StageRemainingTTLMS int64                    `json:"stage_remaining_ttl_ms"`
}

func GateEpisodeToDTO(r state.GateEpisodeRecord) GateEpisodeDTO {
	return GateEpisodeDTO{
		EpisodeID: r.EpisodeID, GateType: r.GateType, ApprovalKind: r.ApprovalKind,
		RunID: r.RunID, WatchID: r.WatchID, Provider: r.Provider, AccountID: r.AccountID,
		ExecutorNodeID: r.ExecutorNodeID, LeaseID: r.LeaseID, LeaseGeneration: r.LeaseGeneration,
		HoldID: r.HoldID, StepKey: r.StepKey, RouteID: r.RouteID, StageIdx: r.StageIdx,
		ResponderClass: r.ResponderClass, ClaimPrincipal: r.ClaimPrincipal, ClaimGen: r.ClaimGen,
		ActionsEnqueued: r.ActionsEnqueued, BudgetMS: r.BudgetMS, Blocking: r.Blocking,
		ParentEpisodeID: r.ParentEpisodeID, ScopeHash: r.ScopeHash, TargetHash: r.TargetHash,
		Status: r.Status, CloseReason: r.CloseReason, Outcome: r.Outcome, Failure: r.Failure,
		GateKind: r.GateKind, OpenedAt: r.OpenedAt, Deadline: r.Deadline,
		RemainingTTLMS: r.RemainingTTL.Milliseconds(), StageRemainingTTLMS: r.StageRemainingTTL.Milliseconds(),
	}
}

func (d GateEpisodeDTO) ToRecord() state.GateEpisodeRecord {
	return state.GateEpisodeRecord{
		EpisodeID: d.EpisodeID, GateType: d.GateType, ApprovalKind: d.ApprovalKind,
		RunID: d.RunID, WatchID: d.WatchID, Provider: d.Provider, AccountID: d.AccountID,
		ExecutorNodeID: d.ExecutorNodeID, LeaseID: d.LeaseID, LeaseGeneration: d.LeaseGeneration,
		HoldID: d.HoldID, StepKey: d.StepKey, RouteID: d.RouteID, StageIdx: d.StageIdx,
		ResponderClass: d.ResponderClass, ClaimPrincipal: d.ClaimPrincipal, ClaimGen: d.ClaimGen,
		ActionsEnqueued: d.ActionsEnqueued, BudgetMS: d.BudgetMS, Blocking: d.Blocking,
		ParentEpisodeID: d.ParentEpisodeID, ScopeHash: d.ScopeHash, TargetHash: d.TargetHash,
		Status: d.Status, CloseReason: d.CloseReason, Outcome: d.Outcome, Failure: d.Failure,
		GateKind: d.GateKind, OpenedAt: d.OpenedAt, Deadline: d.Deadline,
		RemainingTTL:      time.Duration(d.RemainingTTLMS) * time.Millisecond,
		StageRemainingTTL: time.Duration(d.StageRemainingTTLMS) * time.Millisecond,
	}
}

type OpenGateRequest struct {
	GateType        domain.GateType         `json:"gate_type"`
	ApprovalKind    domain.ApprovalKind     `json:"approval_kind,omitempty"`
	RunID           string                  `json:"run_id,omitempty"`
	WatchID         string                  `json:"watch_id,omitempty"`
	Provider        string                  `json:"provider,omitempty"`
	AccountID       string                  `json:"account_id,omitempty"`
	LeaseID         string                  `json:"lease_id,omitempty"`
	LeaseGen        int64                   `json:"lease_gen,omitempty"`
	HoldID          string                  `json:"hold_id,omitempty"`
	StepKey         string                  `json:"step_key,omitempty"`
	BudgetMS        int64                   `json:"budget_ms,omitempty"`
	DeadlineMS      int64                   `json:"deadline_ms,omitempty"`
	Blocking        bool                    `json:"blocking,omitempty"`
	ParentEpisodeID string                  `json:"parent_episode_id,omitempty"`
	ScopeHash       string                  `json:"scope_hash,omitempty"`
	TargetHash      string                  `json:"target_hash,omitempty"`
	ClientOpenToken string                  `json:"client_open_token,omitempty"`
	GateKind        domain.GateKind         `json:"gate_kind,omitempty"`
	MailboxCriteria *domain.MailboxCriteria `json:"mailbox_criteria,omitempty"`
	Observation     []byte                  `json:"observation,omitempty"`
}

func OpenGateRequestFromState(r state.OpenGateReq) OpenGateRequest {
	return OpenGateRequest{
		GateType: r.GateType, ApprovalKind: r.ApprovalKind, RunID: r.RunID, WatchID: r.WatchID,
		Provider: r.Provider, AccountID: r.AccountID, LeaseID: r.LeaseID, LeaseGen: r.LeaseGen,
		HoldID: r.HoldID, StepKey: r.StepKey, BudgetMS: r.BudgetMS, DeadlineMS: r.DeadlineMS,
		Blocking: r.Blocking, ParentEpisodeID: r.ParentEpisodeID, ScopeHash: r.ScopeHash,
		TargetHash: r.TargetHash, ClientOpenToken: r.ClientOpenTok, GateKind: r.GateKind,
		MailboxCriteria: r.MailboxCriteria, Observation: r.Observation,
	}
}

func (r OpenGateRequest) ToState() state.OpenGateReq {
	return state.OpenGateReq{
		GateType: r.GateType, ApprovalKind: r.ApprovalKind, RunID: r.RunID, WatchID: r.WatchID,
		Provider: r.Provider, AccountID: r.AccountID, LeaseID: r.LeaseID, LeaseGen: r.LeaseGen,
		HoldID: r.HoldID, StepKey: r.StepKey, BudgetMS: r.BudgetMS, DeadlineMS: r.DeadlineMS,
		Blocking: r.Blocking, ParentEpisodeID: r.ParentEpisodeID, ScopeHash: r.ScopeHash,
		TargetHash: r.TargetHash, ClientOpenTok: r.ClientOpenToken, GateKind: r.GateKind,
		MailboxCriteria: r.MailboxCriteria, Observation: r.Observation,
	}
}

type GateEpisodeResponse struct {
	Episode GateEpisodeDTO `json:"episode"`
}

type GateWaitRequest struct {
	WaitMS int64 `json:"wait_ms"`
}

type GateWaitResponse struct {
	Episode        GateEpisodeDTO `json:"episode"`
	HasAnswerValue bool           `json:"has_answer_value"`
	// AnswerValue is the single-use mailbox value delivered only
	// to the owning executor; never cached or logged.
	AnswerValue   string                        `json:"answer_value,omitempty"`
	EventSeq      int64                         `json:"event_seq,omitempty"`
	EventKind     string                        `json:"event_kind,omitempty"`
	PendingAction *state.PendingChallengeAction `json:"pending_action,omitempty"`
}

type GateCancelRequest struct {
	Reason string `json:"reason,omitempty"`
}

type GateCapabilitiesRequest struct {
	GateType domain.GateType `json:"gate_type"`
	Provider string          `json:"provider,omitempty"`
	WatchID  string          `json:"watch_id,omitempty"`
}

type GateStageCapabilityDTO struct {
	ResponderClass domain.ResponderClass `json:"responder_class"`
	Available      bool                  `json:"available"`
	StageBudgetMS  int64                 `json:"stage_budget_ms"`
}

type GateCapabilitiesResponse struct {
	GateType domain.GateType          `json:"gate_type"`
	RouteID  string                   `json:"route_id"`
	Stages   []GateStageCapabilityDTO `json:"stages"`
	Feasible bool                     `json:"feasible"`
	Exhaust  string                   `json:"exhaust"`
}

func GateCapabilitiesToDTO(c state.GateCapabilities) GateCapabilitiesResponse {
	out := GateCapabilitiesResponse{GateType: c.GateType, RouteID: c.RouteID, Feasible: c.Feasible, Exhaust: c.Exhaust, Stages: []GateStageCapabilityDTO{}}
	for _, s := range c.Stages {
		out.Stages = append(out.Stages, GateStageCapabilityDTO(s))
	}
	return out
}

func (r GateCapabilitiesResponse) ToState() state.GateCapabilities {
	out := state.GateCapabilities{GateType: r.GateType, RouteID: r.RouteID, Feasible: r.Feasible, Exhaust: r.Exhaust}
	for _, s := range r.Stages {
		out.Stages = append(out.Stages, state.GateStageCapability(s))
	}
	return out
}

type FlowHealthRequest struct {
	Provider   string `json:"provider"`
	StateID    string `json:"state_id"`
	Reason     string `json:"reason,omitempty"`
	IsCritical bool   `json:"is_critical,omitempty"`
	Matched    bool   `json:"matched,omitempty"`
}

type FlowHealthResponse struct {
	Demoted bool `json:"demoted"`
}

type OnceIntentRequest struct {
	LeaseID  string `json:"lease_id"`
	LeaseGen int64  `json:"lease_gen"`
	RunID    string `json:"run_id"`
	StepKey  string `json:"step_key"`
}

type OnceIntentResponse struct {
	RecordedAtMS int64 `json:"recorded_at_ms"`
}

type PullPendingRequest struct {
	WaitMS         int64 `json:"wait_ms,omitempty"`
	AvailableSlots int   `json:"available_slots"`
	LastProbeOKMS  int64 `json:"last_probe_ok_ms,omitempty"`
}

type PullPendingResponse struct {
	Episodes []GateEpisodeDTO `json:"episodes"`
}

type PullClaimRequest struct {
	ClientClaimToken string `json:"client_claim_token,omitempty"`
}

type PullHeartbeatRequest struct {
	ClaimGen    int64 `json:"claim_gen"`
	ProgressSeq int64 `json:"progress_seq"`
}

type PullAnswerRequest struct {
	ClaimGen          int64              `json:"claim_gen"`
	ClientAnswerToken string             `json:"client_answer_token,omitempty"`
	Outcome           domain.GateOutcome `json:"outcome"`
	ScopeHash         string             `json:"scope_hash,omitempty"`
	// Value is mailbox-check only, single-use, never logged/cached.
	Value         string `json:"value,omitempty"`
	MessageIDHash string `json:"message_id_hash,omitempty"`
	MailboxRef    string `json:"mailbox_ref,omitempty"`
	ReceivedAtMS  int64  `json:"received_at_ms,omitempty"`
	SenderDomain  string `json:"sender_domain,omitempty"`
	Claimed       bool   `json:"claimed,omitempty"`
	Approved      bool   `json:"approved,omitempty"`
}

type PullAbandonRequest struct {
	ClaimGen int64  `json:"claim_gen"`
	Reason   string `json:"reason,omitempty"`
}

// GateReportRequest is the executor gate-report (G2/G3).
type GateReportRequest struct {
	Kind          state.GateReportKind `json:"kind"`
	ReportID      string               `json:"report_id"`
	ActionID      string               `json:"action_id,omitempty"`
	ActionOutcome string               `json:"action_outcome,omitempty"`
	Observation   []byte               `json:"observation,omitempty"`
}

func (r GateReportRequest) ToState() state.GateReportInput {
	return state.GateReportInput{Kind: r.Kind, ReportID: r.ReportID,
		ActionID: r.ActionID, ActionOutcome: r.ActionOutcome, Observation: r.Observation}
}

func GateReportRequestFromState(in state.GateReportInput) GateReportRequest {
	return GateReportRequest{Kind: in.Kind, ReportID: in.ReportID,
		ActionID: in.ActionID, ActionOutcome: in.ActionOutcome, Observation: in.Observation}
}

type PullObservationRequest struct {
	ClaimGen int64 `json:"claim_gen"`
}

type PullObservationResponse struct {
	Episode        GateEpisodeDTO `json:"episode"`
	Observation    []byte         `json:"observation,omitempty"`
	PageFP         string         `json:"page_fp,omitempty"`
	HasObservation bool           `json:"has_observation"`
}

type PullActionsRequest struct {
	ClaimGen        int64                    `json:"claim_gen"`
	ClientActionTok string                   `json:"client_action_token"`
	ExpectedPageFP  string                   `json:"expected_page_fp"`
	Actions         []domain.ChallengeAction `json:"actions"`
}
