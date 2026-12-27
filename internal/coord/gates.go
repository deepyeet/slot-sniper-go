package coord

import (
	"context"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/rpc"
	"slot-sniper/internal/state"
)

// G1 gate backend methods (#44-#54). Identity/scope only from
// call.Principal; store re-validates binding in-tx.

func responderScope(call rpc.Call) state.ResponderScope {
	types := make([]domain.GateType, 0, len(call.Principal.GateTypes))
	for _, t := range call.Principal.GateTypes {
		types = append(types, domain.GateType(t))
	}
	return state.ResponderScope{
		PrincipalID: call.Principal.ID,
		Class:       domain.ResponderClass(call.Principal.ResponderClass),
		GateTypes:   types,
		Accounts:    append([]string(nil), call.Principal.Accounts...),
	}
}

func (b *backend) OpenGate(ctx context.Context, call rpc.Call, req rpc.OpenGateRequest) (rpc.GateEpisodeResponse, error) {
	rec, err := b.st.OpenGateEpisode(ctx, call.Principal.NodeID, req.ToState())
	if err != nil {
		return rpc.GateEpisodeResponse{}, mapStoreError(err)
	}
	return rpc.GateEpisodeResponse{Episode: rpc.GateEpisodeToDTO(rec)}, nil
}

func (b *backend) WaitGate(ctx context.Context, call rpc.Call, episodeID string, req rpc.GateWaitRequest) (rpc.GateWaitResponse, error) {
	res, err := b.st.WaitGateEpisode(ctx, call.Principal.NodeID, episodeID, req.WaitMS)
	if err != nil {
		return rpc.GateWaitResponse{}, mapStoreError(err)
	}
	out := rpc.GateWaitResponse{Episode: rpc.GateEpisodeToDTO(res.Episode), HasAnswerValue: res.HasAnswerValue,
		EventSeq: res.EventSeq, EventKind: res.EventKind, PendingAction: res.PendingAction}
	if res.HasAnswerValue {
		out.AnswerValue = res.AnswerValue.Reveal()
	}
	return out, nil
}

func (b *backend) CancelGate(ctx context.Context, call rpc.Call, episodeID string, req rpc.GateCancelRequest) (rpc.GateEpisodeResponse, error) {
	reason := req.Reason
	if reason == "" {
		reason = "executor_cancel"
	}
	rec, err := b.st.CancelGateEpisode(ctx, call.Principal.NodeID, episodeID, reason)
	if err != nil {
		return rpc.GateEpisodeResponse{}, mapStoreError(err)
	}
	return rpc.GateEpisodeResponse{Episode: rpc.GateEpisodeToDTO(rec)}, nil
}

func (b *backend) GateCapabilities(ctx context.Context, call rpc.Call, req rpc.GateCapabilitiesRequest) (rpc.GateCapabilitiesResponse, error) {
	caps, err := b.st.GateCapabilitiesFor(ctx, req.GateType, req.Provider, req.WatchID)
	if err != nil {
		return rpc.GateCapabilitiesResponse{}, mapStoreError(err)
	}
	return rpc.GateCapabilitiesToDTO(caps), nil
}

func (b *backend) ReportFlowHealth(ctx context.Context, call rpc.Call, req rpc.FlowHealthRequest) (rpc.FlowHealthResponse, error) {
	demoted, err := b.st.RecordFlowStateDrift(ctx, req.Provider, req.StateID, req.Reason, req.IsCritical, req.Matched)
	if err != nil {
		return rpc.FlowHealthResponse{}, mapStoreError(err)
	}
	return rpc.FlowHealthResponse{Demoted: demoted}, nil
}

func (b *backend) RecordOnceIntent(ctx context.Context, call rpc.Call, req rpc.OnceIntentRequest) (rpc.OnceIntentResponse, error) {
	at, err := b.st.RecordOnceIntent(ctx, call.Principal.NodeID, req.LeaseID, req.LeaseGen, req.RunID, req.StepKey)
	if err != nil {
		return rpc.OnceIntentResponse{}, mapStoreError(err)
	}
	return rpc.OnceIntentResponse{RecordedAtMS: at}, nil
}

// PullPending long-polls up to wait_ms (cap 10s), re-checking the
// store; wake-one is approximated by slots cap + ordered scan
// (store returns at most available_slots, cap 2).
func (b *backend) PullPending(ctx context.Context, call rpc.Call, req rpc.PullPendingRequest) (rpc.PullPendingResponse, error) {
	wait := req.WaitMS
	if wait < 0 {
		return rpc.PullPendingResponse{}, rpc.BadRequest("wait_ms must be non-negative")
	}
	if wait > 10000 {
		wait = 10000
	}
	deadline := time.Now().Add(time.Duration(wait) * time.Millisecond)
	scope := responderScope(call)
	for {
		recs, err := b.st.PullPending(ctx, scope, state.PullPendingReq{
			WaitMS: req.WaitMS, AvailableSlots: req.AvailableSlots, LastProbeOKMS: req.LastProbeOKMS,
		})
		if err != nil {
			return rpc.PullPendingResponse{}, mapStoreError(err)
		}
		if len(recs) > 0 || wait == 0 || !time.Now().Before(deadline) {
			out := rpc.PullPendingResponse{Episodes: []rpc.GateEpisodeDTO{}}
			for _, r := range recs {
				out.Episodes = append(out.Episodes, rpc.GateEpisodeToDTO(r))
			}
			return out, nil
		}
		select {
		case <-ctx.Done():
			return rpc.PullPendingResponse{}, mapStoreError(ctx.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (b *backend) PullClaim(ctx context.Context, call rpc.Call, episodeID string, req rpc.PullClaimRequest) (rpc.GateEpisodeResponse, error) {
	rec, err := b.st.PullClaim(ctx, responderScope(call), episodeID, state.PullClaimReq{ClientClaimTok: req.ClientClaimToken})
	if err != nil {
		return rpc.GateEpisodeResponse{}, mapStoreError(err)
	}
	return rpc.GateEpisodeResponse{Episode: rpc.GateEpisodeToDTO(rec)}, nil
}

func (b *backend) PullHeartbeat(ctx context.Context, call rpc.Call, episodeID string, req rpc.PullHeartbeatRequest) (rpc.GateEpisodeResponse, error) {
	rec, err := b.st.PullHeartbeat(ctx, responderScope(call), episodeID, state.PullHeartbeatReq{ClaimGen: req.ClaimGen, ProgressSeq: req.ProgressSeq})
	if err != nil {
		return rpc.GateEpisodeResponse{}, mapStoreError(err)
	}
	return rpc.GateEpisodeResponse{Episode: rpc.GateEpisodeToDTO(rec)}, nil
}

func (b *backend) PullAnswer(ctx context.Context, call rpc.Call, episodeID string, req rpc.PullAnswerRequest) (rpc.GateEpisodeResponse, error) {
	rec, err := b.st.PullAnswer(ctx, responderScope(call), episodeID, state.GateAnswerInput{
		ClaimGen: req.ClaimGen, ClientAnswerTok: req.ClientAnswerToken, Outcome: req.Outcome,
		ScopeHash: req.ScopeHash, Value: domain.GateSecretValue(req.Value),
		MessageIDHash: req.MessageIDHash, MailboxRef: req.MailboxRef, ReceivedAtMS: req.ReceivedAtMS,
		SenderDomain: req.SenderDomain, Claimed: req.Claimed, Approved: req.Approved,
	})
	if err != nil {
		return rpc.GateEpisodeResponse{}, mapStoreError(err)
	}
	return rpc.GateEpisodeResponse{Episode: rpc.GateEpisodeToDTO(rec)}, nil
}

func (b *backend) PullAbandon(ctx context.Context, call rpc.Call, episodeID string, req rpc.PullAbandonRequest) (rpc.GateEpisodeResponse, error) {
	rec, err := b.st.PullAbandon(ctx, responderScope(call), episodeID, state.PullAbandonReq{ClaimGen: req.ClaimGen, Reason: req.Reason})
	if err != nil {
		return rpc.GateEpisodeResponse{}, mapStoreError(err)
	}
	return rpc.GateEpisodeResponse{Episode: rpc.GateEpisodeToDTO(rec)}, nil
}

func (b *backend) GateReport(ctx context.Context, call rpc.Call, episodeID string, req rpc.GateReportRequest) (rpc.GateEpisodeResponse, error) {
	rec, err := b.st.GateReport(ctx, call.Principal.NodeID, episodeID, req.ToState())
	if err != nil {
		return rpc.GateEpisodeResponse{}, mapStoreError(err)
	}
	return rpc.GateEpisodeResponse{Episode: rpc.GateEpisodeToDTO(rec)}, nil
}

func (b *backend) PullObservation(ctx context.Context, call rpc.Call, episodeID string, req rpc.PullObservationRequest) (rpc.PullObservationResponse, error) {
	res, err := b.st.PullObservation(ctx, responderScope(call), episodeID, req.ClaimGen)
	if err != nil {
		return rpc.PullObservationResponse{}, mapStoreError(err)
	}
	return rpc.PullObservationResponse{Episode: rpc.GateEpisodeToDTO(res.Episode),
		Observation: res.Observation, PageFP: res.PageFP, HasObservation: res.HasObservation}, nil
}

func (b *backend) PullActions(ctx context.Context, call rpc.Call, episodeID string, req rpc.PullActionsRequest) (rpc.GateEpisodeResponse, error) {
	rec, err := b.st.PullActions(ctx, responderScope(call), episodeID, state.PullActionsInput{
		ClaimGen: req.ClaimGen, ClientActionTok: req.ClientActionTok,
		ExpectedPageFP: req.ExpectedPageFP, Actions: req.Actions})
	if err != nil {
		return rpc.GateEpisodeResponse{}, mapStoreError(err)
	}
	return rpc.GateEpisodeResponse{Episode: rpc.GateEpisodeToDTO(rec)}, nil
}
