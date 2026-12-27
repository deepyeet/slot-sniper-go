package rpc

// Backend is the seam between the HTTP handlers and the
// coordinator implementation (PLAN.md Rev 7, T2.4a/T2.4c; R3-11):
// internal/rpc never imports internal/store. internal/coord
// implements Backend over *store.Store; tests use a fake.
//
// Every method receives the middleware-resolved Call: the WhoIs
// principal (sole identity source) and the idempotency metadata
// for the handler transaction (§2.4 step 6). Implementations must
// derive NodeID/owner ID from Call.Principal only, re-verify
// principal/account binding inside the store transaction where
// the store method supports it, and pass Call.Idem through so
// replay is atomic with the effect (R4-6). Lease-grant methods
// receive the Idempotency-Key as the client claim token and must
// return recomputed remaining TTL on dedupe retry (R3-4).
//
// Errors: return *Error for a classified HTTP outcome; any other
// error is mapped to 500/CodeInternal by the server without
// echoing its text.

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"slot-sniper/internal/authz"
)

// Additional stable APIError codes beyond codec.go's set.
const (
	// CodeNeedsCode is the typed fail-closed outcome of the
	// email-code relay (route #43): no code is available for
	// this run/hold (no mailbox source configured, mailbox
	// wait timed out, stale/consumed message, ...). The saga
	// maps it to its needs_code state; it is never a guess.
	CodeNeedsCode      = "needs_code"
	CodeConflict       = "conflict"
	CodeLeaseFenced    = "lease_fenced"
	CodeBudgetExceeded = "budget_exceeded"
	CodeClockUnsynced  = "clock_unsynced"
)

// Error is a classified RPC failure: HTTP status plus stable code.
// Message is generic human text and must never echo caller input,
// peer identity, or secrets.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("rpc: %d %s: %s", e.Status, e.Code, e.Message)
}

func BadRequest(message string) *Error {
	return &Error{Status: http.StatusBadRequest, Code: CodeBadRequest, Message: message}
}

func Forbidden(message string) *Error {
	return &Error{Status: http.StatusForbidden, Code: CodeForbidden, Message: message}
}

func NotFound(message string) *Error {
	return &Error{Status: http.StatusNotFound, Code: CodeNotFound, Message: message}
}

func Conflict(message string) *Error {
	return &Error{Status: http.StatusConflict, Code: CodeConflict, Message: message}
}

func Unavailable(message string) *Error {
	return &Error{Status: http.StatusServiceUnavailable, Code: CodeUnavailable, Message: message}
}

func Internal(message string) *Error {
	return &Error{Status: http.StatusInternalServerError, Code: CodeInternal, Message: message}
}

// Call carries middleware-established request facts into Backend.
type Call struct {
	Principal authz.Principal
	Idem      Idempotency
	RequestID string
}

// Backend implements all 43 routes. Method order follows §2.4,
// with route #43 (code relay) last.
type Backend interface {
	Health(ctx context.Context, call Call) (HealthResponse, error)
	Status(ctx context.Context, call Call) (StatusResponse, error)
	Metrics(ctx context.Context, call Call) (MetricsResponse, error)
	Watches(ctx context.Context, call Call) (WatchesResponse, error)
	Run(ctx context.Context, call Call, runID string) (RunResponse, error)

	UpsertWatch(ctx context.Context, call Call, req UpsertWatchRequest) (PolicyMutationResponse, error)
	PauseWatch(ctx context.Context, call Call, req WatchIDRequest) (PolicyMutationResponse, error)
	ResumeWatch(ctx context.Context, call Call, req WatchIDRequest) (PolicyMutationResponse, error)
	ApplyPolicy(ctx context.Context, call Call, req ApplyPolicyRequest) (PolicyMutationResponse, error)
	RegisterExecutor(ctx context.Context, call Call, req RegisterExecutorRequest) (PolicyMutationResponse, error)
	RevokeExecutor(ctx context.Context, call Call, req RevokeExecutorRequest) (PolicyMutationResponse, error)
	ForceReleaseLease(ctx context.Context, call Call, req WatchIDRequest) (AckResponse, error)
	ForceReleaseChanger(ctx context.Context, call Call, req ForceReleaseChangerRequest) (AckResponse, error)
	OwnerClearRun(ctx context.Context, call Call, req OwnerClearRunRequest) (AckResponse, error)
	DecideApproval(ctx context.Context, call Call, req DecideApprovalRequest) (ApprovalResponse, error)
	ApproveCompile(ctx context.Context, call Call, req DecideApprovalRequest) (ApprovalResponse, error)
	IssuePauseToken(ctx context.Context, call Call, req IssuePauseTokenRequest) (IssuePauseTokenResponse, error)
	ResumePause(ctx context.Context, call Call, req ResumePauseRequest) (PauseResponse, error)

	ExecSync(ctx context.Context, call Call) (ExecSyncResponse, error)
	AckPolicy(ctx context.Context, call Call, req AckPolicyRequest) (AckResponse, error)
	ExecMetrics(ctx context.Context, call Call, req ExecMetricsRequest) (AckResponse, error)
	ClaimPoll(ctx context.Context, call Call, req ClaimPollRequest) (LeaseGrantResponse, error)
	ClaimResume(ctx context.Context, call Call, req ClaimResumeRequest) (LeaseGrantResponse, error)
	RenewLease(ctx context.Context, call Call, req LeaseRefRequest) (LeaseGrantResponse, error)
	PromoteSaga(ctx context.Context, call Call, req PromoteSagaRequest) (PromoteSagaResponse, error)
	ReleaseLease(ctx context.Context, call Call, req LeaseRefRequest) (AckResponse, error)
	ReportObservation(ctx context.Context, call Call, req ObservationRequest) (ObservationResponse, error)
	StepIntent(ctx context.Context, call Call, req StepIntentDTO) (AckResponse, error)
	StepAttempt(ctx context.Context, call Call, req StepAttemptDTO) (AckResponse, error)
	CompleteRun(ctx context.Context, call Call, req CompleteRunRequest) (AckResponse, error)
	ReconcileRun(ctx context.Context, call Call, req ReconcileRunRequest) (ReconcileRunResponse, error)
	RequestApproval(ctx context.Context, call Call, req RequestApprovalRequest) (ApprovalResponse, error)
	PollApproval(ctx context.Context, call Call, approvalID string) (ApprovalResponse, error)
	OpenPause(ctx context.Context, call Call, req OpenPauseRequest) (PauseResponse, error)
	PollPause(ctx context.Context, call Call, pauseID string) (PauseResponse, error)
	ReserveBudget(ctx context.Context, call Call, req ReserveBudgetRequest) (ReserveBudgetResponse, error)
	ReconcileBudget(ctx context.Context, call Call, req ReconcileBudgetRequest) (AckResponse, error)
	PrepareChanger(ctx context.Context, call Call, req PrepareChangerRequest) (PrepareChangerResponse, error)
	ReleaseChanger(ctx context.Context, call Call, req ReleaseChangerRequest) (AckResponse, error)
	ConsumePermit(ctx context.Context, call Call, req ConsumePermitRequest) (ConsumePermitResponse, error)
	LookupCache(ctx context.Context, call Call, req LookupCacheRequest) (LookupCacheResponse, error)
	ProposeCompile(ctx context.Context, call Call, req ProposeCompileRequest) (ProposeCompileResponse, error)

	// RequestEmailCode is route #43: executor-only email-code
	// relay. Implementations must refuse an unbound request
	// before touching any mailbox, re-verify the principal's
	// account/provider binding against the named watch, and
	// fail closed with a 503/CodeNeedsCode *Error when no code
	// is available. The returned code is single-use and must
	// never be logged or idempotency-cached.
	RequestEmailCode(ctx context.Context, call Call, req CodeRelayRequest) (CodeRelayResponse, error)

	// SubmitEmailCode is route #58: owner-only manual code
	// submit for an exact pending binding. Implementations must
	// refuse unbound/expired/duplicate submits and never log or
	// cache the code.
	SubmitEmailCode(ctx context.Context, call Call, req ManualCodeSubmitRequest) (AckResponse, error)

	// G1 gate ops (#44-#54).
	OpenGate(ctx context.Context, call Call, req OpenGateRequest) (GateEpisodeResponse, error)
	WaitGate(ctx context.Context, call Call, episodeID string, req GateWaitRequest) (GateWaitResponse, error)
	CancelGate(ctx context.Context, call Call, episodeID string, req GateCancelRequest) (GateEpisodeResponse, error)
	GateCapabilities(ctx context.Context, call Call, req GateCapabilitiesRequest) (GateCapabilitiesResponse, error)
	ReportFlowHealth(ctx context.Context, call Call, req FlowHealthRequest) (FlowHealthResponse, error)
	RecordOnceIntent(ctx context.Context, call Call, req OnceIntentRequest) (OnceIntentResponse, error)
	PullPending(ctx context.Context, call Call, req PullPendingRequest) (PullPendingResponse, error)
	PullClaim(ctx context.Context, call Call, episodeID string, req PullClaimRequest) (GateEpisodeResponse, error)
	PullHeartbeat(ctx context.Context, call Call, episodeID string, req PullHeartbeatRequest) (GateEpisodeResponse, error)
	PullAnswer(ctx context.Context, call Call, episodeID string, req PullAnswerRequest) (GateEpisodeResponse, error)
	PullAbandon(ctx context.Context, call Call, episodeID string, req PullAbandonRequest) (GateEpisodeResponse, error)
	GateReport(ctx context.Context, call Call, episodeID string, req GateReportRequest) (GateEpisodeResponse, error)
	PullObservation(ctx context.Context, call Call, episodeID string, req PullObservationRequest) (PullObservationResponse, error)
	PullActions(ctx context.Context, call Call, episodeID string, req PullActionsRequest) (GateEpisodeResponse, error)
}

// ErrCodeRelayUnavailable is what an injected CodeRelayFunc
// returns when no code can be supplied for the bound run/hold.
// The coordinator handler maps it (and any other relay error)
// to a generic 503/CodeNeedsCode without echoing detail.
var ErrCodeRelayUnavailable = errors.New("rpc: email code relay unavailable")

// CodeRelayFunc is the coordinator-tier mailbox relay seam:
// given a fully bound CodeRelayRequest, wait (bounded by ctx
// and the hold deadline) for the auth code and return it
// single-use. It is injected into the coordinator at assembly
// (coord.Config.CodeRelay) because the import DAG forbids
// coord/rpc from importing the provider package that owns the
// broker; the adapter lives in execnode, the one package that
// imports both rpc and the provider. A nil func fails closed
// needs_code. Implementations must never log the code.
type CodeRelayFunc func(ctx context.Context, req CodeRelayRequest) (string, error)
