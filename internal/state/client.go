package state

import (
	"context"

	"slot-sniper/internal/domain"
)

// Client is the executor<->coordinator state contract (PLAN.md
// Rev 7, T0.4; partition semantics §1.3). Every persistent state
// operation from engine/agent/execnode goes through this interface.
//
// Implementations: state/storeclient (coordinator/test, in-process
// over *store.Store) and state/rpcclient (production executor, over
// rpc.Client + execjournal, enforcing the §1.3 partition table:
// destructive and budget operations fail closed while partitioned,
// run facts are journaled locally and reconciled on reconnect).
//
// Lease-bearing calls carry (leaseID, gen) so the coordinator can
// fence stale generations; a fenced executor must self-fence at its
// monotonic hard deadline regardless of RPC outcomes (O4).
type Client interface {
	Sync(ctx context.Context) (ExecSyncSnapshot, error)
	AckPolicy(ctx context.Context, version int64, hash string) error
	ClaimPollLease(ctx context.Context, watchID string) (LeaseGrant, error)
	ClaimResumeLease(ctx context.Context, watchID, runID string) (LeaseGrant, error)
	RenewLease(ctx context.Context, leaseID string, gen int64) (LeaseGrant, error)
	PromoteToSaga(ctx context.Context, req PromoteToSagaReq) (LeaseGrant, RunRecord, error) // IDs-only; coordinator derives RunRecord! (R4-3)
	ReleasePollLease(ctx context.Context, leaseID string, gen int64) error
	ReportObservation(ctx context.Context, leaseID string, gen int64, obs ObservationInput) (ObservationAck, error)
	RecordStepIntent(ctx context.Context, req StepIntentReq) error
	RecordStepAttempt(ctx context.Context, req StepAttemptReq) error
	CompleteRun(ctx context.Context, leaseID string, gen int64, runID string, status domain.RunStatus, verify *VerifyResult, failure domain.FailureKind) error
	ReconcileHistoricalRun(ctx context.Context, req ReconcileBatchReq) (ReconcileBatchResp, error)
	RequestApproval(ctx context.Context, leaseID string, gen int64, req ApprovalRequestInput) (ApprovalRecord, error)
	PollApproval(ctx context.Context, approvalID string) (ApprovalRecord, error)
	OpenPause(ctx context.Context, leaseID string, gen int64, req PauseOpenInput) (PauseRecord, error)
	PollPause(ctx context.Context, pauseID string) (PauseRecord, error)
	ReserveBudget(ctx context.Context, leaseID string, gen int64, runID string) (BudgetReservation, error)
	ReconcileBudget(ctx context.Context, leaseID string, gen int64, entryID string, usage AgentUsageInput) error
	PrepareChangerAndPermit(ctx context.Context, leaseID string, gen int64, runID, obsID, targetSlotID, heldID string) (ChangerPrepResult, error)
	ConsumeDeletePermit(ctx context.Context, leaseID string, gen int64, runID, permitID, heldID string) (domain.ConsumedPermit, error)
	ReleaseChangerOwn(ctx context.Context, leaseID string, gen int64, runID, changerLeaseID string) error
	LookupBoundCache(ctx context.Context, leaseID string, gen int64, watchID, provider, accountID, actionKey, paramsHash, targetHash string) (*CacheEntry, bool, error)
	ProposeCompileDown(ctx context.Context, runID string, stepSeq int, actionKey string, recipe CompileRecipe) (string, error)
	// G1 executor gate ops. Partition: all fail closed (no
	// journaling); a gate answer is never guessed offline.
	OpenGate(ctx context.Context, req OpenGateReq) (GateEpisodeRecord, error)
	WaitGate(ctx context.Context, episodeID string, waitMS int64) (GateWaitResult, error)
	CancelGate(ctx context.Context, episodeID, reason string) (GateEpisodeRecord, error)
	GateCapabilities(ctx context.Context, gateType domain.GateType, provider, watchID string) (GateCapabilities, error)
	ReportFlowHealth(ctx context.Context, report FlowHealthReport) (bool, error)
	RecordOnceIntent(ctx context.Context, leaseID string, gen int64, runID, stepKey string) (int64, error)
	GateReport(ctx context.Context, episodeID string, in GateReportInput) (GateEpisodeRecord, error)
}
