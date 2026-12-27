// Package state is the transport-free executor<->coordinator state
// contract (PLAN.md Rev 7, T0.4): the Client interface and every
// shared state DTO. It imports only internal/domain and the stdlib
// — zero config/store/http — so engine, agent, and execnode never
// touch SQLite directly (B1).
//
// Implementations live in subpackages: state/storeclient
// (coordinator/test, in-process over *store.Store) and
// state/rpcclient (production executor, over rpc.Client paired with
// execjournal). Partition behavior per operation is specified in
// PLAN.md §1.3; this package defines the shapes only.
//
// DTO fields are verbatim from PLAN.md T0.4. Wire encoding (JSON
// tags, strict codec) is owned by internal/rpc (T2.4a), not here,
// except CompileRecipe/RecipeAction whose tags PLAN.md pins in this
// package because recipes are persisted and hashed as JSON.
package state

import (
	"time"

	"slot-sniper/internal/domain"
)

// LeaseGrant is a lease claim/renewal/promotion result. LeaseTTL is
// the remaining TTL as a duration (never a wall-clock deadline the
// executor must compare across nodes): the executor fences itself
// at mono_send + LeaseTTL - margins, where mono_send is its own
// monotonic timestamp captured before sending the claim (O4, R3-4).
type LeaseGrant struct {
	LeaseID       string
	WatchID       string
	NodeID        string
	Generation    int64
	Phase         domain.LeasePhase
	ActiveRun     string
	CoordNow      time.Time
	LeaseTTL      time.Duration // remaining TTL duration for monotonic(mono_send) fencing (O4, R3-4)
	ExpiresAt     time.Time
	TighteningRev int64
	ForceStopRun  bool
}

// WatchRecord is a watch as synced to executors: its spec plus
// coordinator-owned lifecycle state.
type WatchRecord struct {
	Spec           domain.WatchSpec
	LifecycleState domain.WatchLifecycle
	BookedHeldID   string
	UpdatedAt      time.Time
}

// RunRecord is one saga run (book, change, or verify_only). Fields
// such as Provider, AccountID, PolicyVersion, PolicyHash, FloorAt,
// TargetStartsAt, and MaxTotalPauseMS are derived server-side at
// PromoteToSaga from the DB watch, active policy, and fresh
// observation — never trusted from the executor (R4-3, R6-3).
type RunRecord struct {
	RunID                 string
	WatchID               string
	RunKind               domain.RunKind // book | change | verify_only (R3-1)
	ExecutorNodeID        string
	Provider              string
	AccountID             string
	LeaseID               string
	LeaseGeneration       int64
	PolicyVersion         int64
	PolicyHash            string
	FloorAt               time.Time
	TargetSlotID          string
	TargetStartsAt        time.Time
	HeldIDBefore          string
	VerifiedHeldID        string
	VerifiedAt            *time.Time
	VerifiedEvidenceHash  string
	Status                domain.RunStatus
	MaxTierReached        domain.Tier
	TotalPausedMS         int64
	MaxTotalPauseMS       int64
	ReplayForbidden       bool
	OrphanResolvedByRunID string
	OrphanClearedByOwner  string
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

// StepIntentReq records intent to dispatch one step attempt, before
// dispatch. Once-class steps recorded here and never confirmed via
// StepAttemptReq become UnconfirmedOnce on recovery and must be
// verified by read-back, never blind-retried.
type StepIntentReq struct {
	LeaseID          string
	LeaseGen         int64
	RunID            string
	Seq              int
	AttemptNo        int
	StepKey          string
	IdempotencyClass domain.IdempotencyClass
	Tier             domain.Tier
	PreFingerprint   string
	Params           domain.StepParams
}

// StepAttemptReq records the outcome of one dispatched step attempt.
type StepAttemptReq struct {
	LeaseID         string
	LeaseGen        int64
	RunID           string
	Seq             int
	AttemptNo       int
	PostFingerprint string
	Failure         domain.FailureKind
	Gate            domain.GateKind
	Ambiguous       bool
	OutcomeHash     string
}

// ObservationInput is one provider observation reported under a
// poll lease.
type ObservationInput struct {
	WatchID   string
	Verdict   domain.ObserveVerdict
	Gate      domain.GateKind
	Slots     []domain.Slot
	HeldSlots []domain.Slot
	RawHash   string
}

// ObservationAck acknowledges an observation. WatchLifecycle may
// transition to stand_down on duplicate-held detection.
type ObservationAck struct {
	ObsID          string
	DedupedOutbox  bool
	WatchLifecycle domain.WatchLifecycle // may transition to stand_down on duplicate-held!
}

// VerifyResult is read-back verification evidence for a run.
type VerifyResult struct {
	Verified       bool
	HeldID         string
	ObservedSlotID string
	VerifiedAt     time.Time
	EvidenceHash   string
}

// PauseOpenInput opens a human pause for a run at a gate.
type PauseOpenInput struct {
	RunID string
	Gate  domain.GateKind
}

// PauseRecord is a human pause with a hard deadline; expiry never
// auto-resumes a destructive step.
type PauseRecord struct {
	PauseID      string
	RunID        string
	WatchID      string
	Provider     string
	AccountID    string
	Gate         domain.GateKind
	Status       domain.PauseStatus
	CreatedAt    time.Time
	HardDeadline time.Time
	ResumedAt    *time.Time
}

// PromoteToSagaReq carries IDs ONLY; the coordinator derives
// provider/account/policy/floor/max_total_pause_ms from the DB
// watch + active policy + fresh observation (R4-3). For book and
// change, TargetSlotID must be present in the observation ObsID,
// reservable, and strictly after the watch floor (R6-3).
type PromoteToSagaReq struct {
	WatchID      string
	LeaseID      string
	LeaseGen     int64
	RunKind      domain.RunKind // book | change | verify_only
	ObsID        string         // required for book/change; empty for verify_only
	TargetSlotID string         // required for book/change; empty for verify_only (derived from orphan!)
	HeldIDBefore string         // required for change
	OrphanRunID  string         // REQUIRED for verify_only (must be unresolved orphan on watch_id or same (provider,account_id), R5-3!)
}

// ApprovalRequestInput carries IDs ONLY; the coordinator reads
// target/held/policy from the DB run (R4-9).
type ApprovalRequestInput struct {
	RunID string              // IDs ONLY! coordinator reads target/held/policy from DB runs (R4-9)
	Kind  domain.ApprovalKind // ask_book | ask_change
}

// ApprovalRecord is an owner approval request and its decision.
// For compile_down, Recipe and CarriedGates are populated so the
// owner never approves blind (R4-9).
type ApprovalRecord struct {
	ApprovalID   string
	RunID        string
	WatchID      string
	Kind         domain.ApprovalKind
	AccountID    string
	TargetHash   string
	PreimageJSON string            // human-readable preimage for `ctl approval show` (R3-9)
	Recipe       *CompileRecipe    // populated for compile_down so owner NEVER approves blind! (R4-9)
	CarriedGates []domain.GateKind // populated for compile_down (R4-9)
	Status       domain.ApprovalStatus
	RequestedAt  time.Time
	DecidedAt    *time.Time
	DecidedBy    string
	ExpiresAt    time.Time
}

// BudgetReservation is a reserved slice of a budget window cap.
type BudgetReservation struct {
	EntryID        string
	Scope          string
	WindowKey      string
	ReservedMicros int64
	CapMicros      int64
	ExpiresAt      time.Time
}

// AgentUsageInput is actual agent-step usage reconciled against a
// BudgetReservation.
type AgentUsageInput struct {
	InputTokens  int64
	OutputTokens int64
	CostMicros   int64
}

// RecipeAction is one step of a CompileRecipe, defined in domain
// so agent and store share domain.ComputeRecipeHash.
type RecipeAction = domain.RecipeAction

// CompileRecipe is a compiled-down deterministic recipe proposed
// from a successful agent step, bound by RecipeHash.
type CompileRecipe struct {
	ActionKey  string         `json:"action_key"`
	Steps      []RecipeAction `json:"steps"`
	RecipeHash string         `json:"recipe_hash"`
}

// CacheEntry is a per-account bound compile-down cache entry
// (R4-9): lookup is bound by (provider, account_id, action_key,
// params_hash, target_hash) so one account's recipe can never be
// replayed for another.
type CacheEntry struct {
	CacheID      string
	Provider     string
	AccountID    string // per-account isolation (R4-9)
	ActionKey    string
	ParamsHash   string
	TargetHash   string
	Recipe       CompileRecipe
	CarriedGates []domain.GateKind
	ApprovalID   string
	ApprovalHash string
}

// OutboxRecord is one coordinator notification outbox entry.
type OutboxRecord struct {
	OutboxID     string
	DedupeKey    string
	WatchID      string
	Kind         string
	Severity     domain.OutboxSeverity // INFO | NOTICE | LOUD (R4-8)
	PayloadJSON  string
	Status       string
	AttemptCount int
	NextRetryAt  time.Time
	CreatedAt    time.Time
}

// ChangerPrepResult is the changer lease + single-use delete
// permit prepared atomically for a change run.
type ChangerPrepResult struct{ ChangerLeaseID, PermitID string }

// UnconfirmedOnce is a once-class step whose dispatch was journaled
// but whose outcome was never confirmed. It is defined in state so
// engine never imports execjournal (R3-11). Recovery must verify by
// read-back, never blind-retry.
type UnconfirmedOnce struct {
	RunID            string
	LeaseID          string
	LeaseGen         int64
	WatchID          string
	StepSeq          int
	AttemptNo        int
	StepKey          string
	Params           domain.StepParams
	DispatchedMonoNS int64
}

// ReconcileBatchReq is a historical-lease upload after partition
// (R3-2): journaled run facts for a (run_id, lease_id, gen) the
// executor owned, drained on reconnect before claiming new work.
// Callers chunk to at most 50 items per call (R5-7).
type ReconcileBatchReq struct {
	RunID           string
	LeaseID         string
	LeaseGeneration int64
	Intents         []StepIntentReq
	Attempts        []StepAttemptReq
	FinalStatus     domain.RunStatus // optional terminal status if completed partitioned
	Verify          *VerifyResult
	Failure         domain.FailureKind
	BudgetUsages    map[string]AgentUsageInput // entryID -> usage
}

// ReconcileBatchResp acknowledges a reconcile batch.
type ReconcileBatchResp struct {
	AcceptedCount   int
	DuplicateBooked bool
}

// ExecSyncSnapshot is the executor's sync view: active (and pending)
// policy, its own authoritative limits, watches, resumable runs,
// unresolved orphans needing verify-only runs, and bound cache
// entries.
type ExecSyncSnapshot struct {
	CoordNow              time.Time
	SelfNodeID            string // Tailscale StableID from WhoIs (used in exec_state & idem keys, R4-6)
	ActivePolicyVersion   int64
	ActivePolicy          domain.PolicySpec
	ActivePolicyHash      string
	TighteningRev         int64
	PendingPolicyVersion  int64
	PendingPolicy         *domain.PolicySpec // full body so executor can inspect before ack! (R3-6)
	PendingPolicyHash     string
	SelfPartitionQuotaCap int64 // executor's own authoritative limits (R3-5)
	SelfEnableTakeover    bool
	SelfAccounts          []string
	SelfProviders         []string
	Watches               []WatchRecord
	ResumableRuns         []RunRecord
	UnresolvedOrphans     []RunRecord // watches needing VERIFY-only run! (R3-1)
	CacheEntries          []CacheEntry
	// DemotedFlowStates are "provider/state_id" anchors demoted
	// for selector rot (G1 flow_state_health); executors must not
	// trust them for once steps.
	DemotedFlowStates []string
}
