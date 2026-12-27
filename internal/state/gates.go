package state

import (
	"time"

	"slot-sniper/internal/domain"
)

// Unified gate DTOs (docs/GATES_AND_FLOWS.md v3 §2.4/§2.4.1,
// Appendix B; unit G1). Secret-bearing answer values travel only
// in GateAnswerInput.Value (redacted type, RAM-only) and are never
// persisted coordinator-side.

// OpenGateReq opens one gate episode. Run-bound episodes carry the
// full lease tuple; run-less approvals (flow_patch, pre-run
// first_attempt) carry TargetHash and no run tuple. DeadlineMS is
// an executor-proposed upper bound the coordinator can only
// tighten (hold gates: min(hold, once-intent+15m) - margin).
type OpenGateReq struct {
	GateType        domain.GateType
	ApprovalKind    domain.ApprovalKind // "" unless gate_human_approval
	RunID           string
	WatchID         string
	Provider        string // required for run-less; derived otherwise
	AccountID       string // required for run-less; derived otherwise
	LeaseID         string
	LeaseGen        int64
	HoldID          string
	StepKey         string
	BudgetMS        int64
	DeadlineMS      int64 // 0 = coordinator budget default
	Blocking        bool
	ParentEpisodeID string
	ScopeHash       string
	TargetHash      string
	ClientOpenTok   string
	GateKind        domain.GateKind
	// MailboxCriteria is required for gate_mailbox_check (G2):
	// coordinator RAM-only, never persisted; restart cancels the
	// synchronous episode so RAM loss fails closed.
	MailboxCriteria *domain.MailboxCriteria
	// Observation is the challenge bundle+crop upload (G3),
	// RAM-only coordinator ring, capped 584KiB decoded.
	Observation []byte
	// Route is resolved by the coordinator from config; callers
	// never declare responders. RouteOverride is coordinator-
	// internal only (tests/doctor) and ignored over RPC.
	RouteOverride *domain.GateRoute
}

// GateEpisodeRecord is one gate_episodes row as exposed to
// executors/responders. RemainingTTL is a duration for monotonic
// self-fencing, never a cross-node wall deadline.
type GateEpisodeRecord struct {
	EpisodeID         string
	GateType          domain.GateType
	ApprovalKind      domain.ApprovalKind
	RunID             string
	WatchID           string
	Provider          string
	AccountID         string
	ExecutorNodeID    string
	LeaseID           string
	LeaseGeneration   int64
	HoldID            string
	StepKey           string
	RouteID           string
	StageIdx          int
	ResponderClass    domain.ResponderClass
	ClaimPrincipal    string
	ClaimGen          int64
	ActionsEnqueued   int64
	BudgetMS          int64
	Blocking          bool
	ParentEpisodeID   string
	ScopeHash         string
	TargetHash        string
	Status            domain.GateEpisodeStatus
	CloseReason       string
	Outcome           domain.GateOutcome
	Failure           domain.FailureKind
	GateKind          domain.GateKind
	OpenedAt          time.Time
	Deadline          time.Time
	RemainingTTL      time.Duration
	StageRemainingTTL time.Duration
}

// GateWaitResult is the executor long-poll wait outcome.
type GateWaitResult struct {
	Episode GateEpisodeRecord
	// AnswerValue is set only for an answered mailbox-check
	// episode delivered to its owning executor, RAM-only.
	AnswerValue    domain.GateSecretValue
	HasAnswerValue bool
	// EventSeq/EventKind wake executor on non-terminal
	// transitions (verify_readback, action_pending) without
	// busy-spin (reviewer F-C). PendingAction is the typed challenge
	// batch to execute through PreActionGate (G3).
	EventSeq      int64
	EventKind     string
	PendingAction *PendingChallengeAction
}

// GateStageCapability is one route stage's availability (§2.3).
type GateStageCapability struct {
	ResponderClass domain.ResponderClass
	Available      bool
	StageBudgetMS  int64
}

// GateCapabilities answers OpGateCapabilities: route/stage
// availability for pre-hold feasibility (F8).
type GateCapabilities struct {
	GateType domain.GateType
	RouteID  string
	Stages   []GateStageCapability
	Feasible bool // at least one available stage fits MinFeasibleWindow
	Exhaust  string
}

// FlowHealthReport is OpFlowHealthReport: live anchor drift for
// one (provider, state_id).
type FlowHealthReport struct {
	Provider   string
	StateID    string
	Reason     string // typed reason code, never prose-parsed
	IsCritical bool
	Matched    bool // a clean match resets consecutive misses
}

// ResponderScope is a scoped pull principal's authority (§2.5):
// responder class + gate-type allowlist + accounts. Enrollment is
// an owner action (OD-1); no scope is minted by code.
type ResponderScope struct {
	PrincipalID string
	Class       domain.ResponderClass
	GateTypes   []domain.GateType
	Accounts    []string // empty = none; sole "*" = wildcard
}

// Allows reports whether the scope may claim this episode shape.
func (s ResponderScope) Allows(t domain.GateType, accountID string) bool {
	typeOK := false
	for _, gt := range s.GateTypes {
		if gt == t {
			typeOK = true
			break
		}
	}
	if !typeOK || accountID == "" {
		return false
	}
	if len(s.Accounts) == 1 && s.Accounts[0] == "*" {
		return true
	}
	for _, a := range s.Accounts {
		if a == accountID {
			return true
		}
	}
	return false
}

// PullPendingReq is the responder long-poll. WaitMS <= 10000.
type PullPendingReq struct {
	WaitMS         int64
	AvailableSlots int
	LastProbeOKMS  int64 // mailbox_poller profile (§2.3)
}

// PullClaimReq claims one episode. ClientClaimTok dedupes a
// duplicate claim by the same principal (recomputed TTLs).
type PullClaimReq struct {
	ClientClaimTok string
}

// PullHeartbeatReq carries increasing progress (F18); heartbeats
// never extend the episode deadline.
type PullHeartbeatReq struct {
	ClaimGen    int64
	ProgressSeq int64
}

// GateAnswerInput is the uniform answer op payload. Outcome is
// answered/declined/failed; Value/MessageIDHash/ReceivedAtMS are
// mailbox-check only; Claimed is the site-challenge advisory claim
// (clearance still needs executor read-back).
type GateAnswerInput struct {
	ClaimGen        int64
	ClientAnswerTok string
	Outcome         domain.GateOutcome
	ScopeHash       string
	Value           domain.GateSecretValue
	MessageIDHash   string
	MailboxRef      string
	ReceivedAtMS    int64
	SenderDomain    string // mailbox-check exact sender domain
	Claimed         bool
	Approved        bool // gate_human_approval decided via pull: never; owner path only
}

// PullAbandonReq abandons a claim; with actions enqueued the
// episode is abandoned and the chain advances (F18).
type PullAbandonReq struct {
	ClaimGen int64
	Reason   string // typed reason code
}

// GateReportKind is the executor gate-report enum (G2/G3, reviewer
// F-B: one extra exec route, 57/54 deviation from Appendix B).
type GateReportKind string

const (
	GateReportAnswerRejected        GateReportKind = "answer_rejected"
	GateReportReadBackClear         GateReportKind = "readback_clear"
	GateReportReadBackStillChalleng GateReportKind = "readback_still_challenged"
)

func (k GateReportKind) Validate() error {
	switch k {
	case GateReportAnswerRejected, GateReportReadBackClear, GateReportReadBackStillChalleng:
		return nil
	default:
		return errInvalidGateReportKind
	}
}

var errInvalidGateReportKind = gateReportError("state: invalid gate report kind")

type gateReportError string

func (e gateReportError) Error() string { return string(e) }

// GateReportInput is one executor report. ReportID is the
// idempotency key: retries never double-burn attempts.
type GateReportInput struct {
	Kind          GateReportKind
	ReportID      string
	ActionID      string // challenge action batch id, if any
	ActionOutcome string // applied_still_challenged|fp_mismatch|exec_error
	Observation   []byte // refreshed challenge bundle (G3)
}

// Challenge observation/actions (G3', Appendix B).
type PullObservationResult struct {
	Episode        GateEpisodeRecord
	Observation    []byte
	PageFP         string
	HasObservation bool
}

type PullActionsInput struct {
	ClaimGen        int64
	ClientActionTok string
	ExpectedPageFP  string
	Actions         []domain.ChallengeAction
}

type PendingChallengeAction struct {
	ActionID       string
	ClaimGen       int64
	ExpectedPageFP string
	Actions        []domain.ChallengeAction
}
