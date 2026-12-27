package rpc

// HTTP server handlers for all 43 routes (PLAN.md Rev 7, T2.4b;
// route #43 code relay added 2026-12-22).
// Handlers are thin by design: strict-decode the DTO from the
// middleware raw body, hand the WhoIs principal + idempotency
// metadata to Backend, and encode the typed response. Fine-grained
// account/lease authorization, idempotency replay, and state
// preconditions happen inside the backend's store transaction in
// §2.4 step-6 order — never here, where they could not be atomic
// with the effect.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"slot-sniper/internal/authz"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/transport"
)

// whoIsTimeout bounds peer resolution so a wedged resolver cannot
// hang a handler goroutine past the server timeouts (review T2.4a).
const whoIsTimeout = 5 * time.Second

type timeoutWhoIs struct{ inner transport.WhoIsResolver }

func (t timeoutWhoIs) WhoIs(ctx context.Context, remoteAddr string) (transport.PeerIdentity, error) {
	ctx, cancel := context.WithTimeout(ctx, whoIsTimeout)
	defer cancel()
	return t.inner.WhoIs(ctx, remoteAddr)
}

type server struct {
	backend Backend
	metrics *obs.Metrics
	logger  *slog.Logger
}

// NewServer builds the 43-handler dispatcher over backend. deps
// supplies WhoIs + Authorizer (see NewMux); metrics may be nil
// (lease-op recording is then a no-op). A nil backend is a
// construction error, not a runtime 501.
func NewServer(deps Dependencies, backend Backend, metrics *obs.Metrics) (http.Handler, error) {
	if backend == nil {
		return nil, fmt.Errorf("rpc: backend is required")
	}
	if deps.WhoIs != nil {
		deps.WhoIs = timeoutWhoIs{inner: deps.WhoIs}
	}
	s := &server{backend: backend, metrics: metrics, logger: deps.Logger}
	if s.logger == nil {
		s.logger = slog.New(slog.DiscardHandler)
	}
	return NewMux(deps, s.handlers())
}

// NewHTTPServer wraps handler with the PLAN T2.4b timeouts. The
// caller sets Addr/Handler listener via Serve; Addr is left empty
// because the transport listener owns binding.
func NewHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func (s *server) handlers() map[string]http.Handler {
	b := s.backend
	return map[string]http.Handler{
		"GET /v1/health":                               getHandler(s, b.Health),
		"GET /v1/status":                               getHandler(s, b.Status),
		"GET /v1/metrics":                              getHandler(s, b.Metrics),
		"GET /v1/watches":                              getHandler(s, b.Watches),
		"GET /v1/runs/{run_id}":                        pathHandler(s, "run_id", b.Run),
		"POST /v1/watches/upsert":                      postHandler(s, b.UpsertWatch),
		"POST /v1/watches/pause":                       postHandler(s, b.PauseWatch),
		"POST /v1/watches/resume":                      postHandler(s, b.ResumeWatch),
		"POST /v1/policy/apply":                        postHandler(s, b.ApplyPolicy),
		"POST /v1/executors/register":                  postHandler(s, b.RegisterExecutor),
		"POST /v1/executors/revoke":                    postHandler(s, b.RevokeExecutor),
		"POST /v1/leases/force-release":                postHandler(s, b.ForceReleaseLease),
		"POST /v1/changer/force-release":               postHandler(s, b.ForceReleaseChanger),
		"POST /v1/runs/owner-clear":                    postHandler(s, b.OwnerClearRun),
		"POST /v1/approvals/decide":                    postHandler(s, b.DecideApproval),
		"POST /v1/cache/approve-compile":               postHandler(s, b.ApproveCompile),
		"POST /v1/pauses/issue-token":                  postHandler(s, b.IssuePauseToken),
		"POST /v1/pauses/resume":                       postHandler(s, b.ResumePause),
		"GET /v1/exec/sync":                            getHandler(s, b.ExecSync),
		"POST /v1/policy/ack":                          postHandler(s, b.AckPolicy),
		"POST /v1/exec/metrics":                        postHandler(s, b.ExecMetrics),
		"POST /v1/leases/claim-poll":                   postHandler(s, b.ClaimPoll),
		"POST /v1/leases/claim-resume":                 postHandler(s, b.ClaimResume),
		"POST /v1/leases/renew":                        postHandler(s, b.RenewLease),
		"POST /v1/leases/promote-saga":                 postHandler(s, b.PromoteSaga),
		"POST /v1/leases/release":                      postHandler(s, b.ReleaseLease),
		"POST /v1/observations":                        postHandler(s, b.ReportObservation),
		"POST /v1/runs/step-intent":                    postHandler(s, b.StepIntent),
		"POST /v1/runs/step-attempt":                   postHandler(s, b.StepAttempt),
		"POST /v1/runs/complete":                       postHandler(s, b.CompleteRun),
		"POST /v1/runs/reconcile":                      postHandler(s, b.ReconcileRun),
		"POST /v1/approvals/request":                   postHandler(s, b.RequestApproval),
		"GET /v1/approvals/{approval_id}":              pathHandler(s, "approval_id", b.PollApproval),
		"POST /v1/pauses/open":                         postHandler(s, b.OpenPause),
		"GET /v1/pauses/{pause_id}":                    pathHandler(s, "pause_id", b.PollPause),
		"POST /v1/budgets/reserve":                     postHandler(s, b.ReserveBudget),
		"POST /v1/budgets/reconcile":                   postHandler(s, b.ReconcileBudget),
		"POST /v1/changer/prepare":                     postHandler(s, b.PrepareChanger),
		"POST /v1/changer/release":                     postHandler(s, b.ReleaseChanger),
		"POST /v1/permits/consume":                     postHandler(s, b.ConsumePermit),
		"POST /v1/cache/lookup":                        postHandler(s, b.LookupCache),
		"POST /v1/cache/propose-compile":               postHandler(s, b.ProposeCompile),
		"POST /v1/code-relay/request":                  postHandler(s, b.RequestEmailCode),
		"POST /v1/code-relay/submit":                   postHandler(s, b.SubmitEmailCode),
		"POST /v1/gates/exec/open":                     postHandler(s, b.OpenGate),
		"POST /v1/gates/exec/{episode_id}/wait":        pathPostHandler(s, "episode_id", b.WaitGate),
		"POST /v1/gates/exec/{episode_id}/cancel":      pathPostHandler(s, "episode_id", b.CancelGate),
		"POST /v1/gates/exec/capabilities":             postHandler(s, b.GateCapabilities),
		"POST /v1/gates/exec/flow-health":              postHandler(s, b.ReportFlowHealth),
		"POST /v1/gates/exec/once-intent":              postHandler(s, b.RecordOnceIntent),
		"POST /v1/gates/pull/pending":                  postHandler(s, b.PullPending),
		"POST /v1/gates/pull/{episode_id}/claim":       pathPostHandler(s, "episode_id", b.PullClaim),
		"POST /v1/gates/pull/{episode_id}/heartbeat":   pathPostHandler(s, "episode_id", b.PullHeartbeat),
		"POST /v1/gates/pull/{episode_id}/complete":    pathPostHandler(s, "episode_id", b.PullAnswer),
		"POST /v1/gates/pull/{episode_id}/abandon":     pathPostHandler(s, "episode_id", b.PullAbandon),
		"POST /v1/gates/exec/{episode_id}/report":      pathPostHandler(s, "episode_id", b.GateReport),
		"POST /v1/gates/pull/{episode_id}/observation": pathPostHandler(s, "episode_id", b.PullObservation),
		"POST /v1/gates/pull/{episode_id}/actions":     pathPostHandler(s, "episode_id", b.PullActions),
	}
}

// leaseOps are the routes whose outcome the server records in
// obs.Metrics (single recording owner for lease ops; the store
// records SQLite write durations, executors report polls/cost).
var leaseOps = map[authz.Op]bool{
	authz.OpLeaseClaimPoll:    true,
	authz.OpLeaseClaimResume:  true,
	authz.OpLeaseRenew:        true,
	authz.OpLeasePromoteSaga:  true,
	authz.OpLeaseReleaseOwn:   true,
	authz.OpLeaseForceRelease: true,
}

// callFromContext assembles the Backend Call, failing closed if
// middleware state is absent (handler reached without NewMux).
func (s *server) callFromContext(w http.ResponseWriter, r *http.Request) (Call, bool) {
	principal, ok := PrincipalFromContext(r.Context())
	if !ok {
		writeAPIError(w, http.StatusInternalServerError, CodeInternal, "internal error", "")
		return Call{}, false
	}
	idem, _ := IdempotencyFromContext(r.Context())
	requestID, _ := RequestIDFromContext(r.Context())
	if r.URL.RawQuery != "" {
		// No route defines query parameters; silently ignoring
		// them would let a caller believe a filter applied.
		writeAPIError(w, http.StatusBadRequest, CodeBadRequest, "query parameters are not accepted", requestID)
		return Call{}, false
	}
	return Call{Principal: principal, Idem: idem, RequestID: requestID}, true
}

func getHandler[Resp any](s *server, fn func(context.Context, Call) (Resp, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call, ok := s.callFromContext(w, r)
		if !ok {
			return
		}
		resp, err := fn(r.Context(), call)
		s.respond(w, r, call, resp, err)
	})
}

func pathHandler[Resp any](s *server, param string, fn func(context.Context, Call, string) (Resp, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call, ok := s.callFromContext(w, r)
		if !ok {
			return
		}
		value, ok := PathParam(r.Context(), param)
		if !ok || value == "" {
			writeAPIError(w, http.StatusNotFound, CodeNotFound, "not found", call.RequestID)
			return
		}
		resp, err := fn(r.Context(), call, value)
		s.respond(w, r, call, resp, err)
	})
}

func postHandler[Req, Resp any](s *server, fn func(context.Context, Call, Req) (Resp, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call, ok := s.callFromContext(w, r)
		if !ok {
			return
		}
		raw, ok := RawBodyFromContext(r.Context())
		if !ok {
			writeAPIError(w, http.StatusInternalServerError, CodeInternal, "internal error", call.RequestID)
			return
		}
		var req Req
		if err := StrictDecodeJSON(raw, &req); err != nil {
			if errors.Is(err, ErrUnknownField) {
				writeAPIError(w, http.StatusBadRequest, CodeUnknownField, "unknown field in request body", call.RequestID)
			} else {
				writeAPIError(w, http.StatusBadRequest, CodeInvalidJSON, "request body is not a valid request object", call.RequestID)
			}
			return
		}
		resp, err := fn(r.Context(), call, req)
		s.respond(w, r, call, resp, err)
	})
}

// pathPostHandler is postHandler with one path parameter (G1
// gate episode routes).
func pathPostHandler[Req, Resp any](s *server, param string, fn func(context.Context, Call, string, Req) (Resp, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call, ok := s.callFromContext(w, r)
		if !ok {
			return
		}
		value, ok := PathParam(r.Context(), param)
		if !ok || value == "" {
			writeAPIError(w, http.StatusNotFound, CodeNotFound, "not found", call.RequestID)
			return
		}
		raw, ok := RawBodyFromContext(r.Context())
		if !ok {
			writeAPIError(w, http.StatusInternalServerError, CodeInternal, "internal error", call.RequestID)
			return
		}
		var req Req
		if err := StrictDecodeJSON(raw, &req); err != nil {
			if errors.Is(err, ErrUnknownField) {
				writeAPIError(w, http.StatusBadRequest, CodeUnknownField, "unknown field in request body", call.RequestID)
			} else {
				writeAPIError(w, http.StatusBadRequest, CodeInvalidJSON, "request body is not a valid request object", call.RequestID)
			}
			return
		}
		resp, err := fn(r.Context(), call, value, req)
		s.respond(w, r, call, resp, err)
	})
}

// respond encodes a backend result. Success is always 200 with
// Cache-Control: no-store (lease grants, raw tokens, approval
// preimages must never be cached by any intermediary). A *Error
// keeps its classification; any other error is a generic 500 whose
// text is logged by category only, never echoed.
func (s *server) respond(w http.ResponseWriter, r *http.Request, call Call, resp any, err error) {
	if route, ok := RouteFromContext(r.Context()); ok && leaseOps[route.Op] {
		s.metrics.IncLeaseOp(string(route.Op), err == nil)
	}
	if err != nil {
		var rpcErr *Error
		if errors.As(err, &rpcErr) && rpcErr.Status >= 400 && rpcErr.Status < 600 && rpcErr.Code != "" {
			writeAPIError(w, rpcErr.Status, rpcErr.Code, rpcErr.Message, call.RequestID)
			return
		}
		s.logger.Error("rpc: backend error",
			slog.String("request_id", call.RequestID),
			slog.String("method", r.Method))
		writeAPIError(w, http.StatusInternalServerError, CodeInternal, "internal error", call.RequestID)
		return
	}
	payload, err := json.Marshal(resp)
	if err != nil {
		s.logger.Error("rpc: response marshal failed", slog.String("request_id", call.RequestID))
		writeAPIError(w, http.StatusInternalServerError, CodeInternal, "internal error", call.RequestID)
		return
	}
	header := w.Header()
	header.Set("Content-Type", "application/json")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}
