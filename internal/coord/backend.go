package coord

// rpc.Backend implementation over *store.Store (PLAN.md Rev 7,
// T2.4c). Identity comes only from call.Principal (WhoIs): executor
// methods pass principal.NodeID, owner methods principal.ID.
// Idempotency metadata passes through to the store so replay,
// in-tx principal/account re-verification, and the effect commit
// atomically (R4-6); lease grants pass the Idempotency-Key as the
// client claim token and are never response-cached (R3-4).
//
// Owner account binding (§2.4 "Lease/Account Binding" column) is
// checked here against the resolved resource account before the
// store call. Executor binding is re-verified inside the store
// transaction against the fresh executors row, which is the
// load-bearing check (revocation/narrowing races); owner bindings
// are static config, so the pre-check cannot go stale the same
// way.

import (
	"context"
	"errors"
	"strconv"
	"time"

	"slot-sniper/internal/authz"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/rpc"
	"slot-sniper/internal/state"
	"slot-sniper/internal/store"
)

type backend struct {
	st      *store.Store
	metrics *obs.Metrics
	clock   domain.Clock
	pollTTL time.Duration
	sagaTTL time.Duration
	// codeRelay is the injected coordinator-tier mailbox
	// broker for route #43 (nil = fail closed needs_code).
	codeRelay rpc.CodeRelayFunc
	// manualCodes is the operator manual-submit registry
	// (route #58): pending needs_code bindings and RAM-only
	// single-use submitted codes.
	manualCodes manualCodeRegistry
	// enqueueHelp overrides the store help-outbox enqueue;
	// nil in production (store), set by tests to simulate
	// enqueue failure.
	enqueueHelp func(ctx context.Context, watchID, dedupeKey, kind string, payload any) error
}

var _ rpc.Backend = (*backend)(nil)

func (b *backend) idem(call rpc.Call) *store.IdemMeta {
	if !call.Idem.Present() {
		return nil
	}
	return &store.IdemMeta{
		PrincipalID: call.Idem.PrincipalID,
		Endpoint:    call.Idem.Endpoint,
		Key:         call.Idem.Key,
		RequestHash: call.Idem.RequestHash,
		Cacheable:   call.Idem.Cacheable,
	}
}

func ack() rpc.AckResponse { return rpc.AckResponse{OK: true} }

func (b *backend) requireAccount(call rpc.Call, accountID string) error {
	if !call.Principal.AllowsAccount(accountID) {
		return rpc.Forbidden("principal is not bound to the target account")
	}
	return nil
}

// watchAccount resolves a watch's account for owner binding checks.
func (b *backend) watchAccount(ctx context.Context, watchID string) (string, error) {
	watches, err := b.st.ListWatches(ctx, []string{"*"})
	if err != nil {
		return "", mapStoreError(err)
	}
	for _, w := range watches {
		if w.Spec.WatchID == watchID {
			return w.Spec.AccountID, nil
		}
	}
	return "", rpc.NotFound("watch not found")
}

func (b *backend) activePolicy(ctx context.Context) (version int64, hash string, tighteningRev int64, err error) {
	version, _, hash, tighteningRev, err = b.st.GetActivePolicy(ctx)
	if errors.Is(err, store.ErrNoActivePolicy) {
		return 0, "", 0, nil
	}
	if err != nil {
		return 0, "", 0, mapStoreError(err)
	}
	return version, hash, tighteningRev, nil
}

// --- reads (#1-#5) ---

func (b *backend) Health(ctx context.Context, call rpc.Call) (rpc.HealthResponse, error) {
	version, _, _, err := b.activePolicy(ctx)
	if err != nil {
		return rpc.HealthResponse{}, err
	}
	return rpc.HealthResponse{Status: "ok", CoordNow: b.clock.Now().UTC(), ActivePolicyVersion: version}, nil
}

func (b *backend) Status(ctx context.Context, call rpc.Call) (rpc.StatusResponse, error) {
	version, hash, tighteningRev, err := b.activePolicy(ctx)
	if err != nil {
		return rpc.StatusResponse{}, err
	}
	counts, err := b.st.StatusCounts(ctx, call.Principal.Accounts)
	if err != nil {
		return rpc.StatusResponse{}, mapStoreError(err)
	}
	return rpc.StatusResponse{
		CoordNow: b.clock.Now().UTC(), ActivePolicyVersion: version,
		ActivePolicyHash: hash, TighteningRev: tighteningRev,
		WatchesByLifecycle: counts.WatchesByLifecycle, RunsByStatus: counts.RunsByStatus,
		PendingApprovals: counts.PendingApprovals, OpenPauses: counts.OpenPauses,
		OpenGateEpisodes:  counts.OpenGateEpisodes,
		NeedsCodeRequests: b.manualCodes.pendingCount(b.clock.Now()),
		PendingOutbox:     counts.PendingOutbox, ActiveExecutors: counts.ActiveExecutors,
		RevokedExecutors: counts.RevokedExecutors,
	}, nil
}

func (b *backend) Metrics(ctx context.Context, call rpc.Call) (rpc.MetricsResponse, error) {
	// Refresh the outbox gauge from the store so exposition is not
	// stale between dispatcher runs (T3.1 owns the loop).
	if pending, err := b.st.CountPendingOutbox(ctx); err == nil {
		b.metrics.SetOutboxPending(pending)
	}
	snapshot, err := b.metrics.SnapshotJSON()
	if err != nil {
		return rpc.MetricsResponse{}, rpc.Internal("metrics snapshot failed")
	}
	return rpc.MetricsResponse{Metrics: snapshot}, nil
}

func (b *backend) Watches(ctx context.Context, call rpc.Call) (rpc.WatchesResponse, error) {
	watches, err := b.st.ListWatches(ctx, call.Principal.Accounts)
	if err != nil {
		return rpc.WatchesResponse{}, mapStoreError(err)
	}
	out := rpc.WatchesResponse{Watches: []rpc.WatchDTO{}}
	for _, w := range watches {
		out.Watches = append(out.Watches, rpc.WatchToDTO(w))
	}
	return out, nil
}

func (b *backend) Run(ctx context.Context, call rpc.Call, runID string) (rpc.RunResponse, error) {
	run, err := b.st.GetRun(ctx, runID)
	if err != nil {
		return rpc.RunResponse{}, mapStoreError(err)
	}
	if err := b.requireAccount(call, run.AccountID); err != nil {
		return rpc.RunResponse{}, err
	}
	return rpc.RunResponse{Run: rpc.RunToDTO(run)}, nil
}

// --- owner mutations (#6-#18) ---

func (b *backend) UpsertWatch(ctx context.Context, call rpc.Call, req rpc.UpsertWatchRequest) (rpc.PolicyMutationResponse, error) {
	if err := b.requireAccount(call, req.Watch.AccountID); err != nil {
		return rpc.PolicyMutationResponse{}, err
	}
	version, status, _, err := b.st.UpsertWatch(ctx, call.Principal.ID, req.Watch, b.idem(call))
	if err != nil {
		return rpc.PolicyMutationResponse{}, mapStoreError(err)
	}
	return rpc.PolicyMutationResponse{Version: version, Status: status}, nil
}

func (b *backend) setWatchEnabled(ctx context.Context, call rpc.Call, watchID string, enabled bool) (rpc.PolicyMutationResponse, error) {
	accountID, err := b.watchAccount(ctx, watchID)
	if err != nil {
		return rpc.PolicyMutationResponse{}, err
	}
	if err := b.requireAccount(call, accountID); err != nil {
		return rpc.PolicyMutationResponse{}, err
	}
	version, status, _, err := b.st.SetWatchEnabled(ctx, call.Principal.ID, watchID, enabled, b.idem(call))
	if err != nil {
		return rpc.PolicyMutationResponse{}, mapStoreError(err)
	}
	return rpc.PolicyMutationResponse{Version: version, Status: status}, nil
}

func (b *backend) PauseWatch(ctx context.Context, call rpc.Call, req rpc.WatchIDRequest) (rpc.PolicyMutationResponse, error) {
	return b.setWatchEnabled(ctx, call, req.WatchID, false)
}

func (b *backend) ResumeWatch(ctx context.Context, call rpc.Call, req rpc.WatchIDRequest) (rpc.PolicyMutationResponse, error) {
	return b.setWatchEnabled(ctx, call, req.WatchID, true)
}

func (b *backend) ApplyPolicy(ctx context.Context, call rpc.Call, req rpc.ApplyPolicyRequest) (rpc.PolicyMutationResponse, error) {
	policy := req.Policy
	version, status, _, err := b.st.ApplyPolicy(ctx, call.Principal.ID, &policy, b.idem(call))
	if err != nil {
		return rpc.PolicyMutationResponse{}, mapStoreError(err)
	}
	return rpc.PolicyMutationResponse{Version: version, Status: status}, nil
}

func (b *backend) RegisterExecutor(ctx context.Context, call rpc.Call, req rpc.RegisterExecutorRequest) (rpc.PolicyMutationResponse, error) {
	version, status, _, err := b.st.RegisterExecutor(ctx, call.Principal.ID, req.Executor, b.idem(call))
	if err != nil {
		return rpc.PolicyMutationResponse{}, mapStoreError(err)
	}
	return rpc.PolicyMutationResponse{Version: version, Status: status}, nil
}

func (b *backend) RevokeExecutor(ctx context.Context, call rpc.Call, req rpc.RevokeExecutorRequest) (rpc.PolicyMutationResponse, error) {
	version, status, _, err := b.st.RevokeExecutor(ctx, call.Principal.ID, req.NodeID, b.idem(call))
	if err != nil {
		return rpc.PolicyMutationResponse{}, mapStoreError(err)
	}
	return rpc.PolicyMutationResponse{Version: version, Status: status}, nil
}

func (b *backend) ForceReleaseLease(ctx context.Context, call rpc.Call, req rpc.WatchIDRequest) (rpc.AckResponse, error) {
	accountID, err := b.watchAccount(ctx, req.WatchID)
	if err != nil {
		return rpc.AckResponse{}, err
	}
	if err := b.requireAccount(call, accountID); err != nil {
		return rpc.AckResponse{}, err
	}
	if _, err := b.st.ForceReleaseLease(ctx, call.Principal.ID, req.WatchID, b.idem(call)); err != nil {
		return rpc.AckResponse{}, mapStoreError(err)
	}
	return ack(), nil
}

func (b *backend) ForceReleaseChanger(ctx context.Context, call rpc.Call, req rpc.ForceReleaseChangerRequest) (rpc.AckResponse, error) {
	if err := b.requireAccount(call, req.AccountID); err != nil {
		return rpc.AckResponse{}, err
	}
	if _, err := b.st.ForceReleaseChanger(ctx, call.Principal.ID, req.Provider, req.AccountID, b.idem(call)); err != nil {
		return rpc.AckResponse{}, mapStoreError(err)
	}
	return ack(), nil
}

func (b *backend) OwnerClearRun(ctx context.Context, call rpc.Call, req rpc.OwnerClearRunRequest) (rpc.AckResponse, error) {
	run, err := b.st.GetRun(ctx, req.RunID)
	if err != nil {
		return rpc.AckResponse{}, mapStoreError(err)
	}
	if err := b.requireAccount(call, run.AccountID); err != nil {
		return rpc.AckResponse{}, err
	}
	if _, err := b.st.OwnerClearRun(ctx, call.Principal.ID, req.RunID, req.ReasonCode, req.ResumeWatch, b.idem(call)); err != nil {
		return rpc.AckResponse{}, mapStoreError(err)
	}
	return ack(), nil
}

func (b *backend) decideApproval(ctx context.Context, call rpc.Call, req rpc.DecideApprovalRequest, compile bool) (rpc.ApprovalResponse, error) {
	approval, err := b.st.GetApproval(ctx, req.ApprovalID)
	if err != nil {
		return rpc.ApprovalResponse{}, mapStoreError(err)
	}
	if err := b.requireAccount(call, approval.AccountID); err != nil {
		return rpc.ApprovalResponse{}, err
	}
	var rec state.ApprovalRecord
	if compile {
		rec, _, err = b.st.ApproveAndCommitCompile(ctx, call.Principal.ID, req.ApprovalID, req.Approve, req.Reason, b.idem(call))
	} else {
		// Store rejects compile_down here (ErrUseCompileApproveEndpoint,
		// R3-9): the decide route can never approve a recipe blind.
		rec, _, err = b.st.DecideApproval(ctx, call.Principal.ID, req.ApprovalID, req.Approve, req.Reason, b.idem(call))
	}
	if err != nil {
		return rpc.ApprovalResponse{}, mapStoreError(err)
	}
	return rpc.ApprovalResponse{Approval: rpc.ApprovalToDTO(rec)}, nil
}

func (b *backend) DecideApproval(ctx context.Context, call rpc.Call, req rpc.DecideApprovalRequest) (rpc.ApprovalResponse, error) {
	return b.decideApproval(ctx, call, req, false)
}

func (b *backend) ApproveCompile(ctx context.Context, call rpc.Call, req rpc.DecideApprovalRequest) (rpc.ApprovalResponse, error) {
	return b.decideApproval(ctx, call, req, true)
}

func (b *backend) IssuePauseToken(ctx context.Context, call rpc.Call, req rpc.IssuePauseTokenRequest) (rpc.IssuePauseTokenResponse, error) {
	pause, err := b.st.GetPause(ctx, req.PauseID)
	if err != nil {
		return rpc.IssuePauseTokenResponse{}, mapStoreError(err)
	}
	if err := b.requireAccount(call, pause.AccountID); err != nil {
		return rpc.IssuePauseTokenResponse{}, err
	}
	token, expiresAt, err := b.st.IssueAssistanceToken(ctx, call.Principal.ID, req.PauseID)
	if err != nil {
		return rpc.IssuePauseTokenResponse{}, mapStoreError(err)
	}
	return rpc.IssuePauseTokenResponse{PauseID: req.PauseID, Token: token, ExpiresAt: expiresAt}, nil
}

func (b *backend) ResumePause(ctx context.Context, call rpc.Call, req rpc.ResumePauseRequest) (rpc.PauseResponse, error) {
	pause, err := b.st.GetPause(ctx, req.PauseID)
	if err != nil {
		return rpc.PauseResponse{}, mapStoreError(err)
	}
	if err := b.requireAccount(call, pause.AccountID); err != nil {
		return rpc.PauseResponse{}, err
	}
	rec, err := b.st.ConsumeAssistanceTokenAndResumePause(ctx, call.Principal.ID, req.PauseID, req.Token)
	if err != nil {
		return rpc.PauseResponse{}, mapStoreError(err)
	}
	return rpc.PauseResponse{Pause: rpc.PauseToDTO(rec)}, nil
}

// --- executor surface (#19-#42) ---

func (b *backend) ExecSync(ctx context.Context, call rpc.Call) (rpc.ExecSyncResponse, error) {
	snapshot, err := b.st.GetExecSync(ctx, call.Principal.NodeID)
	if err != nil {
		return rpc.ExecSyncResponse{}, mapStoreError(err)
	}
	return rpc.ExecSyncToDTO(snapshot), nil
}

func (b *backend) AckPolicy(ctx context.Context, call rpc.Call, req rpc.AckPolicyRequest) (rpc.AckResponse, error) {
	if _, err := b.st.RecordPolicyAck(ctx, call.Principal.NodeID, req.Version, req.Hash, b.idem(call)); err != nil {
		return rpc.AckResponse{}, mapStoreError(err)
	}
	return ack(), nil
}

// maxExecMetricsEntries bounds one batch's delta lists; the obs
// registry bounds label cardinality, this bounds merge work.
const maxExecMetricsEntries = 256

func (b *backend) ExecMetrics(ctx context.Context, call rpc.Call, req rpc.ExecMetricsRequest) (rpc.AckResponse, error) {
	if len(req.Batch.Polls) > maxExecMetricsEntries ||
		len(req.Batch.TierEscalations) > maxExecMetricsEntries ||
		len(req.Batch.AgentCosts) > maxExecMetricsEntries {
		return rpc.AckResponse{}, rpc.BadRequest("metrics batch too large")
	}
	b.metrics.MergeExecutorBatch(call.Principal.NodeID, req.Batch)
	return ack(), nil
}

func (b *backend) ClaimPoll(ctx context.Context, call rpc.Call, req rpc.ClaimPollRequest) (rpc.LeaseGrantResponse, error) {
	grant, err := b.st.ClaimPollLease(ctx, call.Principal.NodeID, req.WatchID, call.Idem.Key, b.pollTTL)
	if err != nil {
		return rpc.LeaseGrantResponse{}, mapStoreError(err)
	}
	return rpc.LeaseGrantResponse{Grant: rpc.LeaseGrantToDTO(grant)}, nil
}

func (b *backend) ClaimResume(ctx context.Context, call rpc.Call, req rpc.ClaimResumeRequest) (rpc.LeaseGrantResponse, error) {
	grant, err := b.st.ClaimResumeLease(ctx, call.Principal.NodeID, req.WatchID, req.RunID, call.Idem.Key, b.sagaTTL)
	if err != nil {
		return rpc.LeaseGrantResponse{}, mapStoreError(err)
	}
	return rpc.LeaseGrantResponse{Grant: rpc.LeaseGrantToDTO(grant)}, nil
}

func (b *backend) RenewLease(ctx context.Context, call rpc.Call, req rpc.LeaseRefRequest) (rpc.LeaseGrantResponse, error) {
	// The request carries no phase (untrusted); resolve it from
	// the lease row so polling leases renew at poll TTL and saga
	// leases at saga TTL. RenewLease re-validates in-tx.
	phase, found, err := b.st.LookupLeasePhase(ctx, req.LeaseID)
	if err != nil {
		return rpc.LeaseGrantResponse{}, mapStoreError(err)
	}
	if !found {
		return rpc.LeaseGrantResponse{}, mapStoreError(store.ErrLeaseNotFound)
	}
	ttl := b.pollTTL
	if phase == domain.LeaseSaga {
		ttl = b.sagaTTL
	}
	grant, err := b.st.RenewLease(ctx, call.Principal.NodeID, req.LeaseID, req.Gen, ttl)
	if err != nil {
		return rpc.LeaseGrantResponse{}, mapStoreError(err)
	}
	return rpc.LeaseGrantResponse{Grant: rpc.LeaseGrantToDTO(grant)}, nil
}

func (b *backend) PromoteSaga(ctx context.Context, call rpc.Call, req rpc.PromoteSagaRequest) (rpc.PromoteSagaResponse, error) {
	grant, run, err := b.st.PromoteToSaga(ctx, call.Principal.NodeID, call.Idem.Key, req.Record(), b.sagaTTL)
	if err != nil {
		return rpc.PromoteSagaResponse{}, mapStoreError(err)
	}
	return rpc.PromoteSagaResponse{Grant: rpc.LeaseGrantToDTO(grant), Run: rpc.RunToDTO(run)}, nil
}

func (b *backend) ReleaseLease(ctx context.Context, call rpc.Call, req rpc.LeaseRefRequest) (rpc.AckResponse, error) {
	if _, err := b.st.ReleasePollLease(ctx, call.Principal.NodeID, req.LeaseID, req.Gen, b.idem(call)); err != nil {
		return rpc.AckResponse{}, mapStoreError(err)
	}
	return ack(), nil
}

func (b *backend) ReportObservation(ctx context.Context, call rpc.Call, req rpc.ObservationRequest) (rpc.ObservationResponse, error) {
	observation := req.Record()
	if observation.Slots == nil {
		observation.Slots = []domain.Slot{}
	}
	if observation.HeldSlots == nil {
		observation.HeldSlots = []domain.Slot{}
	}
	ackRec, _, err := b.st.RecordObservationAndOutbox(ctx, call.Principal.NodeID, req.LeaseID, req.Gen, observation, b.idem(call))
	if err != nil {
		return rpc.ObservationResponse{}, mapStoreError(err)
	}
	return rpc.ObservationAckToDTO(ackRec), nil
}

func (b *backend) StepIntent(ctx context.Context, call rpc.Call, req rpc.StepIntentDTO) (rpc.AckResponse, error) {
	if _, err := b.st.RecordStepIntent(ctx, call.Principal.NodeID, req.Record(), b.idem(call)); err != nil {
		return rpc.AckResponse{}, mapStoreError(err)
	}
	return ack(), nil
}

func (b *backend) StepAttempt(ctx context.Context, call rpc.Call, req rpc.StepAttemptDTO) (rpc.AckResponse, error) {
	if _, err := b.st.RecordStepAttempt(ctx, call.Principal.NodeID, req.Record(), b.idem(call)); err != nil {
		return rpc.AckResponse{}, mapStoreError(err)
	}
	return ack(), nil
}

func (b *backend) CompleteRun(ctx context.Context, call rpc.Call, req rpc.CompleteRunRequest) (rpc.AckResponse, error) {
	var verify *state.VerifyResult
	if req.Verify != nil {
		v := req.Verify.Record()
		verify = &v
	}
	failure := req.Failure
	if failure == "" {
		failure = domain.FailureNone
	}
	if _, err := b.st.CompleteRun(ctx, call.Principal.NodeID, req.LeaseID, req.Gen, req.RunID, req.Status, verify, failure, b.idem(call)); err != nil {
		return rpc.AckResponse{}, mapStoreError(err)
	}
	return ack(), nil
}

func (b *backend) ReconcileRun(ctx context.Context, call rpc.Call, req rpc.ReconcileRunRequest) (rpc.ReconcileRunResponse, error) {
	record := req.Record()
	if record.Failure == "" {
		record.Failure = domain.FailureNone
	}
	resp, _, err := b.st.ReconcileHistoricalRun(ctx, call.Principal.NodeID, record, b.idem(call))
	if err != nil {
		return rpc.ReconcileRunResponse{}, mapStoreError(err)
	}
	return rpc.ReconcileRunResponse{AcceptedCount: resp.AcceptedCount, DuplicateBooked: resp.DuplicateBooked}, nil
}

// executorApproval strips owner-view fields from an approval DTO.
func executorApproval(rec state.ApprovalRecord) rpc.ApprovalDTO {
	dto := rpc.ApprovalToDTO(rec)
	dto.PreimageJSON = ""
	dto.Recipe = nil
	dto.CarriedGates = nil
	return dto
}

func (b *backend) RequestApproval(ctx context.Context, call rpc.Call, req rpc.RequestApprovalRequest) (rpc.ApprovalResponse, error) {
	rec, _, err := b.st.RequestApproval(ctx, call.Principal.NodeID, req.LeaseID, req.Gen,
		state.ApprovalRequestInput{RunID: req.RunID, Kind: req.Kind}, b.idem(call))
	if err != nil {
		return rpc.ApprovalResponse{}, mapStoreError(err)
	}
	return rpc.ApprovalResponse{Approval: executorApproval(rec)}, nil
}

func (b *backend) PollApproval(ctx context.Context, call rpc.Call, approvalID string) (rpc.ApprovalResponse, error) {
	if call.Principal.Class == authz.PrincipalClassOwner {
		rec, err := b.st.GetApproval(ctx, approvalID)
		if err != nil {
			return rpc.ApprovalResponse{}, mapStoreError(err)
		}
		if err := b.requireAccount(call, rec.AccountID); err != nil {
			return rpc.ApprovalResponse{}, err
		}
		return rpc.ApprovalResponse{Approval: rpc.ApprovalToDTO(rec)}, nil
	}
	rec, err := b.st.PollApproval(ctx, call.Principal.NodeID, approvalID)
	if err != nil {
		return rpc.ApprovalResponse{}, mapStoreError(err)
	}
	return rpc.ApprovalResponse{Approval: executorApproval(rec)}, nil
}

func (b *backend) OpenPause(ctx context.Context, call rpc.Call, req rpc.OpenPauseRequest) (rpc.PauseResponse, error) {
	rec, _, err := b.st.OpenPause(ctx, call.Principal.NodeID, req.LeaseID, req.Gen,
		state.PauseOpenInput{RunID: req.RunID, Gate: req.Gate}, b.idem(call))
	if err != nil {
		return rpc.PauseResponse{}, mapStoreError(err)
	}
	return rpc.PauseResponse{Pause: rpc.PauseToDTO(rec)}, nil
}

func (b *backend) PollPause(ctx context.Context, call rpc.Call, pauseID string) (rpc.PauseResponse, error) {
	if call.Principal.Class == authz.PrincipalClassOwner {
		rec, err := b.st.GetPause(ctx, pauseID)
		if err != nil {
			return rpc.PauseResponse{}, mapStoreError(err)
		}
		if err := b.requireAccount(call, rec.AccountID); err != nil {
			return rpc.PauseResponse{}, err
		}
		return rpc.PauseResponse{Pause: rpc.PauseToDTO(rec)}, nil
	}
	rec, err := b.st.PollPause(ctx, call.Principal.NodeID, pauseID)
	if err != nil {
		return rpc.PauseResponse{}, mapStoreError(err)
	}
	return rpc.PauseResponse{Pause: rpc.PauseToDTO(rec)}, nil
}

func (b *backend) ReserveBudget(ctx context.Context, call rpc.Call, req rpc.ReserveBudgetRequest) (rpc.ReserveBudgetResponse, error) {
	rec, _, err := b.st.ReserveBudget(ctx, call.Principal.NodeID, req.LeaseID, req.Gen, req.RunID, b.idem(call))
	if err != nil {
		return rpc.ReserveBudgetResponse{}, mapStoreError(err)
	}
	return rpc.ReserveBudgetResponse{Reservation: rpc.BudgetReservationToDTO(rec)}, nil
}

func (b *backend) ReconcileBudget(ctx context.Context, call rpc.Call, req rpc.ReconcileBudgetRequest) (rpc.AckResponse, error) {
	if _, err := b.st.ReconcileBudget(ctx, call.Principal.NodeID, req.LeaseID, req.Gen, req.EntryID, req.Usage.Record(), b.idem(call)); err != nil {
		return rpc.AckResponse{}, mapStoreError(err)
	}
	return ack(), nil
}

func (b *backend) PrepareChanger(ctx context.Context, call rpc.Call, req rpc.PrepareChangerRequest) (rpc.PrepareChangerResponse, error) {
	rec, _, err := b.st.PrepareChangerAndPermit(ctx, call.Principal.NodeID, req.LeaseID, req.Gen,
		req.RunID, req.ObsID, req.TargetSlotID, req.HeldID, b.idem(call))
	if err != nil {
		return rpc.PrepareChangerResponse{}, mapStoreError(err)
	}
	return rpc.PrepareChangerResponse{ChangerLeaseID: rec.ChangerLeaseID, PermitID: rec.PermitID}, nil
}

func (b *backend) ReleaseChanger(ctx context.Context, call rpc.Call, req rpc.ReleaseChangerRequest) (rpc.AckResponse, error) {
	if _, err := b.st.ReleaseChangerOwn(ctx, call.Principal.NodeID, req.LeaseID, req.Gen, req.RunID, req.ChangerLeaseID, b.idem(call)); err != nil {
		return rpc.AckResponse{}, mapStoreError(err)
	}
	return ack(), nil
}

func (b *backend) ConsumePermit(ctx context.Context, call rpc.Call, req rpc.ConsumePermitRequest) (rpc.ConsumePermitResponse, error) {
	permit, _, err := b.st.ConsumeDeletePermit(ctx, call.Principal.NodeID, req.LeaseID, req.Gen,
		req.RunID, req.PermitID, req.HeldID, b.idem(call))
	if err != nil {
		return rpc.ConsumePermitResponse{}, mapStoreError(err)
	}
	return rpc.ConsumePermitResponse{Permit: permit}, nil
}

func (b *backend) LookupCache(ctx context.Context, call rpc.Call, req rpc.LookupCacheRequest) (rpc.LookupCacheResponse, error) {
	entry, found, err := b.st.LookupBoundCache(ctx, call.Principal.NodeID, req.LeaseID, req.Gen,
		req.WatchID, req.Provider, req.AccountID, req.ActionKey, req.ParamsHash, req.TargetHash)
	if err != nil {
		return rpc.LookupCacheResponse{}, mapStoreError(err)
	}
	if !found || entry == nil {
		return rpc.LookupCacheResponse{Found: false}, nil
	}
	dto := rpc.CacheEntryToDTO(*entry)
	return rpc.LookupCacheResponse{Found: true, Entry: &dto}, nil
}

func (b *backend) ProposeCompile(ctx context.Context, call rpc.Call, req rpc.ProposeCompileRequest) (rpc.ProposeCompileResponse, error) {
	approvalID, _, err := b.st.ProposeCompileDown(ctx, call.Principal.NodeID, req.RunID, req.StepSeq, req.ActionKey, req.Recipe, b.idem(call))
	if err != nil {
		return rpc.ProposeCompileResponse{}, mapStoreError(err)
	}
	return rpc.ProposeCompileResponse{ApprovalID: approvalID}, nil
}

// codeRelayMaxWait bounds one route #43 mailbox wait. The RPC
// server's WriteTimeout is 30s, so a single request cannot wait
// out a 15-minute hold: the handler waits at most this long
// (and never past the hold deadline) and the executor-side
// adapter polls with the same bound request until its saga
// deadline. The broker's consumed registry lives in the
// injected relay closure, so polling cannot resurrect a
// consumed message.
const codeRelayMaxWait = 25 * time.Second

// RequestEmailCode is route #43 (2026-12-22,
// docs/EXAMPLE_CAFE.md): the executor-only email-code relay.
// Coarse authz (executor class only, agent ceiling) already ran
// in middleware before the body was decoded. Here, in order
// (review B1 — shape alone authorizes nothing):
//
//  1. fully bound request (lease_id/gen, coordinator run,
//     hold, watch, slot, date, email ref, coherent times),
//     refused 400 before anything else;
//  2. bounded window against the coordinator clock
//     (requested recency, <=15min+skew hold window, expiry
//     live and <=2027-03-11 08:00 JST example expiry), so
//     caller-supplied times cannot defeat freshness — 400;
//  3. store in-transaction re-validation of the saga lease
//     (holder/watch/phase/active-run/expiry), executor
//     binding, and watch enabled/mode/secret_ref posture —
//     fabricated lease/run/hold or disabled/observe watch is
//     a generic 403, relay untouched;
//  4. only then the injected coordinator-tier relay, bounded
//     wait. Nil relay (no mailbox source — production today)
//     and every relay failure fail closed generic
//     503/CodeNeedsCode: no code guessed, no detail echoed,
//     code never logged.
func (b *backend) RequestEmailCode(ctx context.Context, call rpc.Call, req rpc.CodeRelayRequest) (rpc.CodeRelayResponse, error) {
	needsCode := func() (rpc.CodeRelayResponse, error) {
		return rpc.CodeRelayResponse{Status: rpc.CodeRelayStatusNeedsCode},
			&rpc.Error{Status: 503, Code: rpc.CodeNeedsCode, Message: "email code unavailable"}
	}
	if err := req.Validate(); err != nil {
		return rpc.CodeRelayResponse{}, rpc.BadRequest("code relay request is not fully bound")
	}
	now := b.clock.Now()
	if err := req.ValidateWindow(now); err != nil {
		return rpc.CodeRelayResponse{}, rpc.BadRequest("code relay request window is not live")
	}
	if err := b.st.ValidateCodeRelayLease(ctx, call.Principal.NodeID,
		req.LeaseID, req.LeaseGen, req.RunID, req.WatchID); err != nil {
		if errors.Is(err, store.ErrClockUnsynced) {
			return rpc.CodeRelayResponse{}, mapStoreError(err)
		}
		// Generic forbidden: fabricated lease, wrong holder/
		// generation/phase, expired lease, disabled or
		// observe-mode watch, narrowed executor — the caller
		// learns none of which predicate failed.
		return rpc.CodeRelayResponse{}, rpc.Forbidden("forbidden")
	}
	// Manual relay: register the pending needs_code and make
	// sure its LOUD help notification is enqueued, then take
	// an operator-submitted code if one is waiting. This runs
	// only after lease re-validation, so a fabricated binding
	// can neither register nor consume.
	b.notifyNeedsCode(ctx, req, now)
	if code, ok := b.manualCodes.take(req, now); ok {
		return rpc.CodeRelayResponse{Status: rpc.CodeRelayStatusCode, Code: code}, nil
	}
	if b.codeRelay == nil {
		return needsCode()
	}
	wait := codeRelayMaxWait
	if remaining := req.HoldExpiresAt.Sub(now); remaining < wait {
		wait = remaining
	}
	if wait <= 0 {
		return needsCode()
	}
	relayCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	code, err := b.codeRelay(relayCtx, req)
	if err != nil || code == "" {
		return needsCode()
	}
	return rpc.CodeRelayResponse{Status: rpc.CodeRelayStatusCode, Code: code}, nil
}

// notifyNeedsCode registers one executor poll in the manual
// registry and enqueues the LOUD needs_code help notification
// if no enqueue has succeeded yet for this attempt. The
// attempt is marked notified only on enqueue success: on
// failure it stays un-notified, so the next executor poll
// retries with the same dedupe key (the outbox insert is
// INSERT OR IGNORE on that key, so a retry after an
// ambiguous failure cannot double-notify). A transient store
// failure therefore cannot lose the wake-up; the poll itself
// still answers needs_code and the store error is not echoed
// to the executor.
func (b *backend) notifyNeedsCode(ctx context.Context, req rpc.CodeRelayRequest, now time.Time) {
	notify, attempt := b.manualCodes.noteRequest(req, now)
	if !notify {
		return
	}
	enqueue := b.enqueueHelp
	if enqueue == nil {
		enqueue = b.st.EnqueueHelpOutbox
	}
	if err := enqueue(ctx, req.WatchID,
		"needs_code:"+req.RunID+":"+req.HoldID+":"+strconv.Itoa(attempt), "needs_code",
		map[string]any{
			"help_state": "needs_code", "run_id": req.RunID,
			"hold_id": req.HoldID, "watch_id": req.WatchID,
			"slot_id": req.SlotID, "date": req.Date,
			"hold_expires_at": req.HoldExpiresAt.UTC().Format(time.RFC3339),
		}); err != nil {
		return // un-notified: next poll retries, same dedupe key
	}
	b.manualCodes.markNotified(req, attempt)
}

// SubmitEmailCode is route #58: owner-only manual code submit.
// The code must match a live pending binding the executor
// registered (exact run/hold/watch/slot/date), arrive before
// hold expiry, and be the first submission for that attempt.
// Errors are typed and generic; the code is never echoed or
// logged.
func (b *backend) SubmitEmailCode(ctx context.Context, call rpc.Call, req rpc.ManualCodeSubmitRequest) (rpc.AckResponse, error) {
	if err := req.Validate(); err != nil {
		return rpc.AckResponse{}, rpc.BadRequest("code submit is not fully bound")
	}
	switch err := b.manualCodes.submit(req, b.clock.Now()); {
	case err == nil:
		return ack(), nil
	case errors.Is(err, ErrManualCodeInvalid):
		return rpc.AckResponse{}, rpc.BadRequest("code shape invalid")
	case errors.Is(err, ErrManualCodeConflict):
		return rpc.AckResponse{}, rpc.Conflict("code already submitted for this hold")
	case errors.Is(err, ErrManualCodeExpired):
		return rpc.AckResponse{}, rpc.Conflict("code request expired")
	default:
		return rpc.AckResponse{}, rpc.NotFound("no pending code request for this binding")
	}
}

// mapStoreError classifies store/authz sentinels into HTTP
// outcomes. Messages are generic: store error text (which can
// carry IDs) is never echoed to the caller.
func mapStoreError(err error) error {
	if err == nil {
		return nil
	}
	var rpcErr *rpc.Error
	if errors.As(err, &rpcErr) {
		return rpcErr
	}
	switch {
	case errors.Is(err, authz.ErrUnknownPrincipal),
		errors.Is(err, authz.ErrPrincipalRevoked),
		errors.Is(err, authz.ErrOpForbidden),
		errors.Is(err, authz.ErrAccountForbidden),
		errors.Is(err, store.ErrExecutorNotAuthorized):
		return rpc.Forbidden("forbidden")
	case errors.Is(err, store.ErrGateEpisodeNotFound):
		return rpc.NotFound("gate episode not found")
	case errors.Is(err, store.ErrRunNotFound),
		errors.Is(err, store.ErrWatchNotFound),
		errors.Is(err, store.ErrApprovalNotFound),
		errors.Is(err, store.ErrPauseNotFound),
		errors.Is(err, store.ErrExecutorNotFound),
		errors.Is(err, store.ErrLeaseNotFound),
		errors.Is(err, store.ErrBudgetEntryNotFound),
		errors.Is(err, store.ErrOutboxNotFound):
		return rpc.NotFound("not found")
	case errors.Is(err, store.ErrInvalidApprovalRequest),
		errors.Is(err, store.ErrInvalidBudgetRequest),
		errors.Is(err, store.ErrInvalidCacheRequest),
		errors.Is(err, store.ErrInvalidLeaseRequest),
		errors.Is(err, store.ErrInvalidPolicyRequest),
		errors.Is(err, store.ErrInvalidReconcileRequest),
		errors.Is(err, store.ErrInvalidRunRequest),
		errors.Is(err, store.ErrInvalidTokenRequest),
		errors.Is(err, store.ErrUnsafeCompileRecipe),
		errors.Is(err, store.ErrObservationInvalid),
		errors.Is(err, store.ErrUseCompileApproveEndpoint),
		errors.Is(err, store.ErrNotCompileApproval),
		errors.Is(err, store.ErrInvalidGateRequest):
		return rpc.BadRequest("request is invalid for the target resource")
	case errors.Is(err, store.ErrGateScopeMismatch):
		return rpc.Forbidden("gate scope mismatch")
	case errors.Is(err, store.ErrGateUnavailable):
		return rpc.Unavailable("gate unavailable")
	case errors.Is(err, store.ErrClockUnsynced):
		return &rpc.Error{Status: 503, Code: rpc.CodeClockUnsynced, Message: "coordinator clock is not synchronized"}
	case errors.Is(err, store.ErrNoActivePolicy):
		return rpc.Unavailable("no active policy")
	case errors.Is(err, store.ErrLeaseFenced), errors.Is(err, store.ErrLeaseExpired):
		return &rpc.Error{Status: 409, Code: rpc.CodeLeaseFenced, Message: "lease is fenced or expired"}
	case errors.Is(err, store.ErrBudgetExceeded), errors.Is(err, store.ErrQuotaExceeded):
		return &rpc.Error{Status: 409, Code: rpc.CodeBudgetExceeded, Message: "budget cap exceeded"}
	case errors.Is(err, store.ErrIdempotencyConflict):
		return &rpc.Error{Status: 409, Code: rpc.CodeConflict, Message: "idempotency key reused with a different request"}
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return rpc.Unavailable("request cancelled")
	}
	// Remaining store sentinels are state conflicts (held lease,
	// blocking run, already-decided approval, ...). Detect them by
	// the store package's sentinel set via errors.Is against the
	// known conflict list; anything else is internal.
	for _, sentinel := range conflictSentinels {
		if errors.Is(err, sentinel) {
			return rpc.Conflict("request conflicts with current state")
		}
	}
	return rpc.Internal("internal error")
}

var conflictSentinels = []error{
	store.ErrApprovalAlreadyPending,
	store.ErrApprovalNotDecidable,
	store.ErrApprovalNotResumable,
	store.ErrAttemptWithoutIntent,
	store.ErrBlockingRun,
	store.ErrBudgetAlreadyReconciled,
	store.ErrBudgetEntryMismatch,
	store.ErrBudgetPolicyMissing,
	store.ErrChangerLeaseHeld,
	store.ErrChangerNotHeld,
	store.ErrCompileNotEligible,
	store.ErrDeletePermitAlreadyIssued,
	store.ErrDuplicateHeldStandDown,
	store.ErrExecutorPrincipalConflict,
	store.ErrHeldNotInObservation,
	store.ErrInvalidRunTransition,
	store.ErrLeaseHeld,
	store.ErrOnceStepNoRetry,
	store.ErrOrphanVerifyRequired,
	store.ErrOutboxNotPending,
	store.ErrPauseAlreadyOpen,
	store.ErrPauseBudgetExhausted,
	store.ErrPauseNotResumable,
	store.ErrPermitNotConsumable,
	store.ErrPolicyAckMismatch,
	store.ErrPolicyAckRegression,
	store.ErrPolicyBlocked,
	store.ErrPolicyMixedTightenAndFloorLower,
	store.ErrReconcileConflict,
	store.ErrRunNotOwnerClearable,
	store.ErrRunNotResumable,
	store.ErrStepAttemptConflict,
	store.ErrStepIntentConflict,
	store.ErrTargetAtOrBeforeFloor,
	store.ErrTargetNotBetter,
	store.ErrTargetNotReservable,
	store.ErrTargetSlotNotInObservation,
	store.ErrTierRegression,
	store.ErrTokenNotUsable,
	store.ErrUnknownPolicyVersionHash,
	store.ErrUnresolvedOnceMustVerifyOrHuman,
	store.ErrVerifyMismatch,
	store.ErrWatchAlreadyBooked,
	store.ErrWatchIdentityLockedByActiveRun,
	store.ErrWatchNotWatching,
	store.ErrGateEpisodeClosed,
	store.ErrGateAlreadyClaimed,
	store.ErrGateAnswerRejected,
	store.ErrCodeMessageAlreadyUsed,
}
