// Package rpc is the coordinator's HTTP+JSON RPC layer (PLAN.md
// Rev 7, T2.4a; B3, B4, B13, R3-4, R3-11): the 43-route / 40-op
// (Rev 7 §2.4's 42/39 plus route #43 code relay, 2026-12-22)
// route table (§2.4), the strict JSON codec, and the middleware
// pipeline that authenticates and coarse-authorizes every request
// before any body byte is decoded.
//
// Scope of this task (T2.4a): route table + codec + middleware only.
// Handlers and the typed client are T2.4b; the rpc.Backend
// implementation over the store is T2.4c. Nothing here imports
// internal/store (R3-11) and nothing here performs fine-grained
// lease/account authorization or idempotency replay: those happen
// inside the handler's single BEGIN IMMEDIATE transaction (§2.4
// step 6, R4-6), in the order principal-active re-verification,
// account binding, idempotency replay, state preconditions,
// execute. This package's job is to make that order possible and
// the coarse order unavoidable:
//
//  1. Recover + RequestID + MaxBytesReader(1 MiB) wrap.
//  2. WhoIs(RemoteAddr) -> PeerIdentity (401 on any error).
//  3. ResolvePrincipal(peer) (403 unknown/revoked).
//  4. Route match (404 unlisted: default-deny) +
//     AuthorizeOpClass + route AllowedClasses + hard agent ceiling
//     (403) — all BEFORE the body is read or decoded, so a
//     disallowed class learns nothing from body-shape errors and a
//     malformed/oversized body can never pre-empt the 403.
//  5. Bounded body read (413 over 1 MiB) + strict single-JSON-object
//     validation (400) + Idempotency-Key presence/format (400).
//  6. Handler dispatch with Principal, Route, path params, raw
//     body, and idempotency metadata (endpoint, scoped principal
//     ID, request hash, cacheable flag) in the request context.
//     The handler strict-decodes its DTO from the raw body via
//     StrictDecodeJSON, then runs step 6 of §2.4 in its store tx.
//
// Identity is never taken from the body: NodeID comes only from
// WhoIs via the resolved Principal.
package rpc

import (
	"strings"

	"slot-sniper/internal/authz"
)

// Route is one row of the §2.4 matrix. AllowedClasses is
// transcribed explicitly (not derived from authz) so the
// route-table test can cross-check the two transcriptions against
// each other; middleware requires BOTH this list and
// authz.Authorizer.AuthorizeClass to allow the call, plus the hard
// agent ceiling, so no single edit can widen access.
//
// Idempotency: RequireIdempotencyKey routes must carry an
// Idempotency-Key header. CacheableResponse routes may have their
// response stored in idempotency_keys and replayed inside the
// handler tx; non-cacheable routes must never be cached — lease
// grants (claim-poll/claim-resume/promote-saga) recompute remaining
// TTL on retry instead (R3-4), renew is naturally re-entrant, and
// pause issue-token/resume carry a raw single-use token that must
// never be replayed from a cache (B4). Cacheable implies required.
type Route struct {
	Method                string
	Path                  string // template, e.g. /v1/runs/{run_id}
	Op                    authz.Op
	AllowedClasses        []authz.PrincipalClass
	RequireIdempotencyKey bool
	CacheableResponse     bool
}

// Pattern is the exact route template identity, e.g.
// "POST /v1/runs/complete". It is the idempotency endpoint scope
// and the request-hash prefix (§2.4 step 6), so it must never
// contain a concrete path-parameter value.
func (r Route) Pattern() string { return r.Method + " " + r.Path }

// AllowsClass reports whether class is in the route's explicit
// allowed-classes list.
func (r Route) AllowsClass(class authz.PrincipalClass) bool {
	for _, allowed := range r.AllowedClasses {
		if allowed == class {
			return true
		}
	}
	return false
}

var (
	ownerOnly     = []authz.PrincipalClass{authz.PrincipalClassOwner}
	executorOnly  = []authz.PrincipalClass{authz.PrincipalClassExecutor}
	responderOnly = []authz.PrincipalClass{authz.PrincipalClassGateResponder}
)

// routeTable is §2.4 verbatim in plan order (#1..#42) plus
// #43 (2026-12-22): 43 routes, 40 distinct ops
// (OpWatchWrite x3, OpExecutorAdmin x2).
// agent_ctl appears only on #1, #2, #4, #5 — the four read-only
// GETs of the agent ceiling.
var routeTable = []Route{
	// #1-#5: reads (agent ceiling lives here, and only here).
	{Method: "GET", Path: "/v1/health", Op: authz.OpHealth, AllowedClasses: []authz.PrincipalClass{authz.PrincipalClassOwner, authz.PrincipalClassExecutor, authz.PrincipalClassAgent}},
	{Method: "GET", Path: "/v1/status", Op: authz.OpStatusRead, AllowedClasses: []authz.PrincipalClass{authz.PrincipalClassOwner, authz.PrincipalClassAgent}},
	{Method: "GET", Path: "/v1/metrics", Op: authz.OpMetricsRead, AllowedClasses: ownerOnly},
	{Method: "GET", Path: "/v1/watches", Op: authz.OpWatchRead, AllowedClasses: []authz.PrincipalClass{authz.PrincipalClassOwner, authz.PrincipalClassAgent}},
	{Method: "GET", Path: "/v1/runs/{run_id}", Op: authz.OpRunRead, AllowedClasses: []authz.PrincipalClass{authz.PrincipalClassOwner, authz.PrincipalClassAgent}},

	// #6-#18: owner mutations. All cacheable except the pause
	// token pair (#17/#18), which must never replay a raw token.
	{Method: "POST", Path: "/v1/watches/upsert", Op: authz.OpWatchWrite, AllowedClasses: ownerOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/watches/pause", Op: authz.OpWatchWrite, AllowedClasses: ownerOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/watches/resume", Op: authz.OpWatchWrite, AllowedClasses: ownerOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/policy/apply", Op: authz.OpPolicyApply, AllowedClasses: ownerOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/executors/register", Op: authz.OpExecutorAdmin, AllowedClasses: ownerOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/executors/revoke", Op: authz.OpExecutorAdmin, AllowedClasses: ownerOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/leases/force-release", Op: authz.OpLeaseForceRelease, AllowedClasses: ownerOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/changer/force-release", Op: authz.OpChangerForceRelease, AllowedClasses: ownerOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/runs/owner-clear", Op: authz.OpRunOwnerClear, AllowedClasses: ownerOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/approvals/decide", Op: authz.OpApprovalDecide, AllowedClasses: ownerOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/cache/approve-compile", Op: authz.OpCompileApprove, AllowedClasses: ownerOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/pauses/issue-token", Op: authz.OpPauseIssueToken, AllowedClasses: ownerOnly},
	{Method: "POST", Path: "/v1/pauses/resume", Op: authz.OpPauseResume, AllowedClasses: ownerOnly},

	// #19-#42: executor surface. Lease grants (#22/#23/#25) require
	// a key for in-tx client_claim_token dedupe but are never
	// response-cached (remaining-TTL recomputation, R3-4); renew
	// (#24) takes no key and is never cached.
	{Method: "GET", Path: "/v1/exec/sync", Op: authz.OpExecSync, AllowedClasses: executorOnly},
	{Method: "POST", Path: "/v1/policy/ack", Op: authz.OpPolicyAck, AllowedClasses: executorOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/exec/metrics", Op: authz.OpExecMetrics, AllowedClasses: executorOnly},
	{Method: "POST", Path: "/v1/leases/claim-poll", Op: authz.OpLeaseClaimPoll, AllowedClasses: executorOnly, RequireIdempotencyKey: true},
	{Method: "POST", Path: "/v1/leases/claim-resume", Op: authz.OpLeaseClaimResume, AllowedClasses: executorOnly, RequireIdempotencyKey: true},
	{Method: "POST", Path: "/v1/leases/renew", Op: authz.OpLeaseRenew, AllowedClasses: executorOnly},
	{Method: "POST", Path: "/v1/leases/promote-saga", Op: authz.OpLeasePromoteSaga, AllowedClasses: executorOnly, RequireIdempotencyKey: true},
	{Method: "POST", Path: "/v1/leases/release", Op: authz.OpLeaseReleaseOwn, AllowedClasses: executorOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/observations", Op: authz.OpObserveReport, AllowedClasses: executorOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/runs/step-intent", Op: authz.OpRunStepIntent, AllowedClasses: executorOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/runs/step-attempt", Op: authz.OpRunStepAttempt, AllowedClasses: executorOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/runs/complete", Op: authz.OpRunComplete, AllowedClasses: executorOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/runs/reconcile", Op: authz.OpRunReconcile, AllowedClasses: executorOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/approvals/request", Op: authz.OpApprovalRequest, AllowedClasses: executorOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "GET", Path: "/v1/approvals/{approval_id}", Op: authz.OpApprovalPoll, AllowedClasses: []authz.PrincipalClass{authz.PrincipalClassExecutor, authz.PrincipalClassOwner}},
	{Method: "POST", Path: "/v1/pauses/open", Op: authz.OpPauseOpen, AllowedClasses: executorOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "GET", Path: "/v1/pauses/{pause_id}", Op: authz.OpPausePoll, AllowedClasses: []authz.PrincipalClass{authz.PrincipalClassExecutor, authz.PrincipalClassOwner}},
	{Method: "POST", Path: "/v1/budgets/reserve", Op: authz.OpBudgetReserve, AllowedClasses: executorOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/budgets/reconcile", Op: authz.OpBudgetReconcile, AllowedClasses: executorOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/changer/prepare", Op: authz.OpChangerPrepare, AllowedClasses: executorOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/changer/release", Op: authz.OpChangerReleaseOwn, AllowedClasses: executorOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/permits/consume", Op: authz.OpPermitConsume, AllowedClasses: executorOnly, RequireIdempotencyKey: true, CacheableResponse: true},
	{Method: "POST", Path: "/v1/cache/lookup", Op: authz.OpCacheLookup, AllowedClasses: executorOnly},
	{Method: "POST", Path: "/v1/cache/propose-compile", Op: authz.OpCompilePropose, AllowedClasses: executorOnly, RequireIdempotencyKey: true, CacheableResponse: true},

	// #43 (2026-12-22, docs/EXAMPLE_CAFE.md): email-code relay.
	// Executor-only; agent ceiling unchanged (403). No
	// Idempotency-Key and never cacheable: the response carries
	// a single-use code that must never be replayed from any
	// cache, and a retry is a fresh wait (the coordinator
	// broker's consumed registry refuses code reuse).
	{Method: "POST", Path: "/v1/code-relay/request", Op: authz.OpCodeRelayRequest, AllowedClasses: executorOnly},

	// #44-#54 (G1 gates/flows): six executor gate ops + five
	// pull-responder ops. All POST, non-cacheable, no
	// Idempotency-Key (client tokens dedupe in-tx; mailbox
	// values must never replay). Pull is responder-only:
	// executor/owner/agent all 403; agent ceiling stays 4 ops.
	{Method: "POST", Path: "/v1/gates/exec/open", Op: authz.OpGateOpen, AllowedClasses: executorOnly},
	{Method: "POST", Path: "/v1/gates/exec/{episode_id}/wait", Op: authz.OpGateWait, AllowedClasses: executorOnly},
	{Method: "POST", Path: "/v1/gates/exec/{episode_id}/cancel", Op: authz.OpGateCancel, AllowedClasses: executorOnly},
	{Method: "POST", Path: "/v1/gates/exec/capabilities", Op: authz.OpGateCapabilities, AllowedClasses: executorOnly},
	{Method: "POST", Path: "/v1/gates/exec/flow-health", Op: authz.OpFlowHealthReport, AllowedClasses: executorOnly},
	{Method: "POST", Path: "/v1/gates/exec/once-intent", Op: authz.OpRecordOnceIntent, AllowedClasses: executorOnly},
	{Method: "POST", Path: "/v1/gates/pull/pending", Op: authz.OpGatePullPending, AllowedClasses: responderOnly},
	{Method: "POST", Path: "/v1/gates/pull/{episode_id}/claim", Op: authz.OpGatePullClaim, AllowedClasses: responderOnly},
	{Method: "POST", Path: "/v1/gates/pull/{episode_id}/heartbeat", Op: authz.OpGatePullHeartbeat, AllowedClasses: responderOnly},
	{Method: "POST", Path: "/v1/gates/pull/{episode_id}/complete", Op: authz.OpGatePullAnswer, AllowedClasses: responderOnly},
	{Method: "POST", Path: "/v1/gates/pull/{episode_id}/abandon", Op: authz.OpGatePullAbandon, AllowedClasses: responderOnly},
	// #55 (G2, reviewer F-B): executor gate-report.
	{Method: "POST", Path: "/v1/gates/exec/{episode_id}/report", Op: authz.OpGateReport, AllowedClasses: executorOnly},
	// #56-#57 (G3): challenge observation/actions.
	{Method: "POST", Path: "/v1/gates/pull/{episode_id}/observation", Op: authz.OpGatePullObservation, AllowedClasses: responderOnly},
	{Method: "POST", Path: "/v1/gates/pull/{episode_id}/actions", Op: authz.OpGatePullActions, AllowedClasses: responderOnly},
	// #58: manual email-code submit. Owner-only, no
	// Idempotency-Key, never cacheable: the body carries a
	// single-use code that must never replay.
	{Method: "POST", Path: "/v1/code-relay/submit", Op: authz.OpCodeRelaySubmit, AllowedClasses: ownerOnly},
}

// RouteTable returns the 43 routes in table order as a deep copy:
// mutating the result (or its AllowedClasses slices) cannot widen
// the table middleware enforces.
func RouteTable() []Route {
	out := make([]Route, len(routeTable))
	for i, route := range routeTable {
		out[i] = route
		out[i].AllowedClasses = append([]authz.PrincipalClass(nil), route.AllowedClasses...)
	}
	return out
}

// agentCeilingOps is the hard bounded-agent ceiling, enforced in
// middleware independently of the Authorizer implementation and
// of the route table: agent_ctl may perform only these four
// read-only ops (routes #1, #2, #4, #5), whatever any other layer
// says. authz.AuthorizeClass enforces the same ceiling; this is
// the second, independent lock.
var agentCeilingOps = map[authz.Op]bool{
	authz.OpHealth:     true,
	authz.OpStatusRead: true,
	authz.OpWatchRead:  true,
	authz.OpRunRead:    true,
}

// AgentCeilingAllows reports whether op is inside the hard agent
// ceiling. Exported so the client (T2.4b) and tests share the one
// definition instead of re-transcribing it.
func AgentCeilingAllows(op authz.Op) bool { return agentCeilingOps[op] }

// matchRoute finds the route for (method, path) and extracts path
// parameters. Matching is exact and fail-closed: no trailing-slash
// normalization, no case folding, a {param} segment matches exactly
// one non-empty segment, and a method mismatch is no match at all
// (default-deny, §2.4). path is r.URL.Path, already percent-decoded
// by net/http, so an encoded slash (%2F) inside an ID decodes to a
// real slash, changes the segment count, and fails to match rather
// than smuggling a multi-segment ID past the table.
func matchRoute(method, path string) (Route, map[string]string, bool) {
	for _, route := range routeTable {
		if route.Method != method {
			continue
		}
		params, ok := matchPath(route.Path, path)
		if ok {
			route.AllowedClasses = append([]authz.PrincipalClass(nil), route.AllowedClasses...)
			return route, params, true
		}
	}
	return Route{}, nil, false
}

func matchPath(template, path string) (map[string]string, bool) {
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "//") {
		return nil, false
	}
	templateSegs := strings.Split(template, "/")
	pathSegs := strings.Split(path, "/")
	if len(templateSegs) != len(pathSegs) {
		return nil, false
	}
	var params map[string]string
	for i, seg := range templateSegs {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			value := pathSegs[i]
			if value == "" || value == "." || value == ".." {
				return nil, false
			}
			if params == nil {
				params = make(map[string]string)
			}
			params[seg[1:len(seg)-1]] = value
			continue
		}
		if seg != pathSegs[i] {
			return nil, false
		}
	}
	return params, true
}
