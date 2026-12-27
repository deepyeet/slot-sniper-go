// Package authz is the coordinator's unified authorization layer
// (PLAN.md Rev 7, T2.2; B3, B6, O9, R3-5, R4-10). It resolves a
// WhoIs-derived transport.PeerIdentity to a Principal and answers
// the coarse class question for every RPC operation before any
// request body is decoded (§2.4 middleware step 4). Fine-grained
// lease/run/account binding is re-verified inside the store
// transaction by the handler layer; this package owns identity
// shape, the 43-route / 40-op class matrix (Rev 7 §2.4's 42/39
// plus route #43, the executor-only email-code relay added
// 2026-12-22 for docs/EXAMPLE_CAFE.md), and the hard bounded
// agent ceiling.
//
// Identity model (§1.5/§1.6):
//
//   - Owner: an untagged user device. UserLogin must match a static
//     config.PrincipalBinding AND the peer StableID (NodeID) must
//     be in that binding's non-empty AllowedNodeIDs allowlist, with
//     len(Tags) == 0. Login alone is never sufficient, and a tagged
//     node can never be owner: Resolve normalizes the peer first
//     (transport.NormalizePeerIdentity blanks UserLogin for tagged
//     nodes, O9) and the constructor rejects a "tagged-devices"
//     owner login via config validation.
//   - Executor: a tagged node carrying tag:p-ss-exec whose StableID
//     resolves through ExecutorLookup against the single SQLite
//     executors authority (R3-5). There is deliberately no static
//     executor binding: class "executor" in staticBindings is
//     rejected so the two authorities cannot diverge. An
//     unregistered or revoked executor is denied with
//     ErrPrincipalRevoked (R4-10).
//   - Bounded agent: a tagged node carrying tag:p-ss-agent-ctl whose
//     StableID exactly matches a static agent_ctl binding. The
//     agent ceiling is hard: agent_ctl may perform only OpHealth,
//     OpStatusRead, OpWatchRead, and OpRunRead — every owner op and
//     every executor op is denied, regardless of account binding.
//
// Everything fails closed: unknown peers, unknown ops, unknown
// classes, ambiguous tag combinations, and malformed lookup results
// are all denied. Error values name the failure category only; peer
// field values (login, StableID) are never echoed into them.
package authz

import (
	"errors"
	"fmt"

	"slot-sniper/internal/config"
	"slot-sniper/internal/transport"
)

// PrincipalClass is the closed set of caller classes (§2.4).
type PrincipalClass string

const (
	PrincipalClassOwner    PrincipalClass = "owner"
	PrincipalClassExecutor PrincipalClass = "executor"
	// PrincipalClassAgent is the bounded, read-only agent control
	// class. Its ceiling is enforced in AuthorizeClass independently
	// of the op matrix, so a future matrix edit cannot widen it by
	// accident.
	PrincipalClassAgent PrincipalClass = "agent_ctl"
	// PrincipalClassGateResponder is the scoped pull responder
	// (G1): only the five pull ops, only its bound gate types /
	// accounts, bearer-checked in middleware. Never owner-class.
	PrincipalClassGateResponder PrincipalClass = "gate_responder"
)

// Valid reports whether c is one of the three known classes.
func (c PrincipalClass) Valid() bool {
	switch c {
	case PrincipalClassOwner, PrincipalClassExecutor, PrincipalClassAgent, PrincipalClassGateResponder:
		return true
	}
	return false
}

// Op is one authorizable RPC operation. There are exactly 40 ops
// covering 43 routes: Rev 7 §2.4's 42 routes / 39 ops
// (OpWatchWrite covers the three watch mutation routes and
// OpExecutorAdmin covers executor register/revoke; every other
// §2.4 op maps to exactly one route) plus route #43
// OpCodeRelayRequest (2026-12-22, docs/EXAMPLE_CAFE.md), an
// executor-only op outside the agent ceiling. The route-table
// test in this package transcribes the table verbatim and fails
// if the counts, the op set, or any class assignment drift.
type Op string

const (
	OpHealth              Op = "health"
	OpStatusRead          Op = "status_read"
	OpMetricsRead         Op = "metrics_read"
	OpWatchRead           Op = "watch_read"
	OpRunRead             Op = "run_read"
	OpWatchWrite          Op = "watch_write"
	OpPolicyApply         Op = "policy_apply"
	OpExecutorAdmin       Op = "executor_admin"
	OpLeaseForceRelease   Op = "lease_force_release"
	OpChangerForceRelease Op = "changer_force_release"
	OpRunOwnerClear       Op = "run_owner_clear"
	OpApprovalDecide      Op = "approval_decide"
	OpCompileApprove      Op = "compile_approve"
	OpPauseIssueToken     Op = "pause_issue_token"
	OpPauseResume         Op = "pause_resume"
	OpExecSync            Op = "exec_sync"
	OpPolicyAck           Op = "policy_ack"
	OpExecMetrics         Op = "exec_metrics"
	OpLeaseClaimPoll      Op = "lease_claim_poll"
	OpLeaseClaimResume    Op = "lease_claim_resume"
	OpLeaseRenew          Op = "lease_renew"
	OpLeasePromoteSaga    Op = "lease_promote_saga"
	OpLeaseReleaseOwn     Op = "lease_release_own"
	OpObserveReport       Op = "observe_report"
	OpRunStepIntent       Op = "run_step_intent"
	OpRunStepAttempt      Op = "run_step_attempt"
	OpRunComplete         Op = "run_complete"
	OpRunReconcile        Op = "run_reconcile"
	OpApprovalRequest     Op = "approval_request"
	OpApprovalPoll        Op = "approval_poll"
	OpPauseOpen           Op = "pause_open"
	OpPausePoll           Op = "pause_poll"
	OpBudgetReserve       Op = "budget_reserve"
	OpBudgetReconcile     Op = "budget_reconcile"
	OpChangerPrepare      Op = "changer_prepare"
	OpChangerReleaseOwn   Op = "changer_release_own"
	OpPermitConsume       Op = "permit_consume"
	OpCacheLookup         Op = "cache_lookup"
	OpCompilePropose      Op = "compile_propose"
	// OpCodeRelayRequest is route #43: executor asks the
	// coordinator-tier mailbox relay for one single-use email
	// auth code bound to a run/hold. Executor-only; the agent
	// ceiling does not include it (agent gets 403).
	OpCodeRelayRequest Op = "code_relay_request"
	// OpCodeRelaySubmit is route #58: owner submits one manual
	// email code for an exact pending run/hold binding. Owner-
	// only; executor/agent/responder all 403.
	OpCodeRelaySubmit Op = "code_relay_submit"
	// G1 gate ops (54 routes / 51 ops): six executor, five pull.
	OpGateOpen          Op = "gate_open"
	OpGateWait          Op = "gate_wait"
	OpGateCancel        Op = "gate_cancel"
	OpGateCapabilities  Op = "gate_capabilities"
	OpFlowHealthReport  Op = "flow_health_report"
	OpRecordOnceIntent  Op = "record_once_intent"
	OpGatePullPending   Op = "gate_pull_pending"
	OpGatePullClaim     Op = "gate_pull_claim"
	OpGatePullHeartbeat Op = "gate_pull_heartbeat"
	OpGatePullAnswer    Op = "gate_pull_answer"
	OpGatePullAbandon   Op = "gate_pull_abandon"
	// G2 gate-report (reviewer F-B deviation: 55 routes / 52 ops at
	// G2; G3 observation/actions bring Phase-1 to 57/54).
	OpGateReport Op = "gate_report"
	// G3 challenge observation/actions (57 routes / 54 ops).
	OpGatePullObservation Op = "gate_pull_observation"
	OpGatePullActions     Op = "gate_pull_actions"
)

// allOps is every Op in §2.4 route order (first appearance).
var allOps = []Op{
	OpHealth, OpStatusRead, OpMetricsRead, OpWatchRead, OpRunRead,
	OpWatchWrite, OpPolicyApply, OpExecutorAdmin, OpLeaseForceRelease,
	OpChangerForceRelease, OpRunOwnerClear, OpApprovalDecide,
	OpCompileApprove, OpPauseIssueToken, OpPauseResume,
	OpExecSync, OpPolicyAck, OpExecMetrics, OpLeaseClaimPoll,
	OpLeaseClaimResume, OpLeaseRenew, OpLeasePromoteSaga,
	OpLeaseReleaseOwn, OpObserveReport, OpRunStepIntent,
	OpRunStepAttempt, OpRunComplete, OpRunReconcile,
	OpApprovalRequest, OpApprovalPoll, OpPauseOpen, OpPausePoll,
	OpBudgetReserve, OpBudgetReconcile, OpChangerPrepare,
	OpChangerReleaseOwn, OpPermitConsume, OpCacheLookup,
	OpCompilePropose, OpCodeRelayRequest, OpCodeRelaySubmit,
	OpGateOpen, OpGateWait, OpGateCancel, OpGateCapabilities,
	OpFlowHealthReport, OpRecordOnceIntent, OpGatePullPending,
	OpGatePullClaim, OpGatePullHeartbeat, OpGatePullAnswer,
	OpGatePullAbandon, OpGateReport, OpGatePullObservation, OpGatePullActions,
}

// AllOps returns every valid Op in §2.4 route order, as a fresh copy.
func AllOps() []Op { return append([]Op(nil), allOps...) }

// Valid reports whether o is one of the 40 known ops. Unknown ops
// are denied by AuthorizeClass (default-deny, §2.4).
func (o Op) Valid() bool {
	_, ok := opClasses[o]
	return ok
}

// opClasses is the §2.4 allowed-classes column, transcribed once.
// It is the single source AuthorizeClass consults; the route-table
// test holds an independent transcription of the same table so an
// edit here without a matching plan change fails the test.
var opClasses = map[Op]map[PrincipalClass]bool{
	OpHealth:              {PrincipalClassOwner: true, PrincipalClassExecutor: true, PrincipalClassAgent: true},
	OpStatusRead:          {PrincipalClassOwner: true, PrincipalClassAgent: true},
	OpMetricsRead:         {PrincipalClassOwner: true},
	OpWatchRead:           {PrincipalClassOwner: true, PrincipalClassAgent: true},
	OpRunRead:             {PrincipalClassOwner: true, PrincipalClassAgent: true},
	OpWatchWrite:          {PrincipalClassOwner: true},
	OpPolicyApply:         {PrincipalClassOwner: true},
	OpExecutorAdmin:       {PrincipalClassOwner: true},
	OpLeaseForceRelease:   {PrincipalClassOwner: true},
	OpChangerForceRelease: {PrincipalClassOwner: true},
	OpRunOwnerClear:       {PrincipalClassOwner: true},
	OpApprovalDecide:      {PrincipalClassOwner: true},
	OpCompileApprove:      {PrincipalClassOwner: true},
	OpPauseIssueToken:     {PrincipalClassOwner: true},
	OpPauseResume:         {PrincipalClassOwner: true},
	OpExecSync:            {PrincipalClassExecutor: true},
	OpPolicyAck:           {PrincipalClassExecutor: true},
	OpExecMetrics:         {PrincipalClassExecutor: true},
	OpLeaseClaimPoll:      {PrincipalClassExecutor: true},
	OpLeaseClaimResume:    {PrincipalClassExecutor: true},
	OpLeaseRenew:          {PrincipalClassExecutor: true},
	OpLeasePromoteSaga:    {PrincipalClassExecutor: true},
	OpLeaseReleaseOwn:     {PrincipalClassExecutor: true},
	OpObserveReport:       {PrincipalClassExecutor: true},
	OpRunStepIntent:       {PrincipalClassExecutor: true},
	OpRunStepAttempt:      {PrincipalClassExecutor: true},
	OpRunComplete:         {PrincipalClassExecutor: true},
	OpRunReconcile:        {PrincipalClassExecutor: true},
	OpApprovalRequest:     {PrincipalClassExecutor: true},
	OpApprovalPoll:        {PrincipalClassExecutor: true, PrincipalClassOwner: true},
	OpPauseOpen:           {PrincipalClassExecutor: true},
	OpPausePoll:           {PrincipalClassExecutor: true, PrincipalClassOwner: true},
	OpBudgetReserve:       {PrincipalClassExecutor: true},
	OpBudgetReconcile:     {PrincipalClassExecutor: true},
	OpChangerPrepare:      {PrincipalClassExecutor: true},
	OpChangerReleaseOwn:   {PrincipalClassExecutor: true},
	OpPermitConsume:       {PrincipalClassExecutor: true},
	OpCacheLookup:         {PrincipalClassExecutor: true},
	OpCompilePropose:      {PrincipalClassExecutor: true},
	OpCodeRelayRequest:    {PrincipalClassExecutor: true},
	OpCodeRelaySubmit:     {PrincipalClassOwner: true},
	OpGateOpen:            {PrincipalClassExecutor: true},
	OpGateWait:            {PrincipalClassExecutor: true},
	OpGateCancel:          {PrincipalClassExecutor: true},
	OpGateCapabilities:    {PrincipalClassExecutor: true},
	OpFlowHealthReport:    {PrincipalClassExecutor: true},
	OpRecordOnceIntent:    {PrincipalClassExecutor: true},
	OpGatePullPending:     {PrincipalClassGateResponder: true},
	OpGatePullClaim:       {PrincipalClassGateResponder: true},
	OpGatePullHeartbeat:   {PrincipalClassGateResponder: true},
	OpGatePullAnswer:      {PrincipalClassGateResponder: true},
	OpGatePullAbandon:     {PrincipalClassGateResponder: true},
	OpGateReport:          {PrincipalClassExecutor: true},
	OpGatePullObservation: {PrincipalClassGateResponder: true},
	OpGatePullActions:     {PrincipalClassGateResponder: true},
}

// agentCeiling is the hard bounded-agent ceiling: the only ops an
// agent_ctl principal may ever perform (the four read-only GET
// routes #1, #2, #4, #5 in §2.4). AuthorizeClass checks it before
// the matrix so the ceiling holds even if opClasses is edited.
var agentCeiling = map[Op]bool{
	OpHealth:     true,
	OpStatusRead: true,
	OpWatchRead:  true,
	OpRunRead:    true,
}

// AllowedClasses returns the classes allowed to perform op, in
// owner/executor/agent order, or nil for an unknown op. It exists
// so the RPC route table (T2.4) and its enumerating test can check
// themselves against this matrix instead of transcribing it a
// second time.
func AllowedClasses(op Op) []PrincipalClass {
	allowed, ok := opClasses[op]
	if !ok {
		return nil
	}
	out := make([]PrincipalClass, 0, len(allowed))
	for _, class := range []PrincipalClass{PrincipalClassOwner, PrincipalClassExecutor, PrincipalClassAgent, PrincipalClassGateResponder} {
		if allowed[class] {
			out = append(out, class)
		}
	}
	return out
}

// Authorization failures. The RPC middleware maps all of these to
// 403 (§2.4 steps 3–4); they are distinct sentinels so handlers and
// tests can tell an unrecognized caller from a recognized caller
// attempting a forbidden op or account.
var (
	// ErrUnknownPrincipal: the peer matches no owner/agent static
	// binding and is not a resolvable executor, or its identity
	// shape is ambiguous (e.g. carrying both executor and agent
	// tags, or only the coordinator tag).
	ErrUnknownPrincipal = errors.New("authz: unknown principal")
	// ErrPrincipalRevoked: the executor StableID is unregistered in
	// or revoked from the executors authority (R4-10), or a
	// principal presented to Authorize* is marked Revoked.
	ErrPrincipalRevoked = errors.New("authz: principal revoked")
	// ErrOpForbidden: the principal's class may not perform the op,
	// the op is unknown, or the class is unknown (default-deny).
	ErrOpForbidden = errors.New("authz: operation forbidden for principal class")
	// ErrAccountForbidden: the principal is not bound to the
	// resolved account (or the account is empty).
	ErrAccountForbidden = errors.New("authz: account forbidden for principal")
)

// Principal is a resolved caller. NodeID is the peer StableID the
// identity was bound to — for executors it is the sole lease-holder
// and idempotency identity (§2.4), always taken from WhoIs, never
// from a request body. Accounts semantics: empty allows no
// accounts; ["*"] is the sole wildcard; otherwise exact names only.
// Providers has no wildcard semantics. EnableTakeover is meaningful
// only for executors.
type Principal struct {
	ID             string
	Class          PrincipalClass
	NodeID         string
	Accounts       []string
	Providers      []string
	EnableTakeover bool
	Revoked        bool
	// Gate responder scope (G1; empty for other classes).
	ResponderClass      string
	GateTypes           []string
	BearerSHA256        string
	BearerPrevSHA256    string
	BearerPrevExpiresMS int64
}

// AllowsAccount reports whether p is bound to accountID. An empty
// accountID is never allowed, an empty Accounts list allows
// nothing, and only a sole ["*"] acts as a wildcard — a mixed
// ["*", "x"] list (rejected at construction/lookup validation, but
// never trusted here either) does not widen access.
func (p Principal) AllowsAccount(accountID string) bool {
	if accountID == "" || p.Revoked {
		return false
	}
	if len(p.Accounts) == 1 && p.Accounts[0] == "*" {
		return true
	}
	for _, account := range p.Accounts {
		if account == accountID {
			return true
		}
	}
	return false
}

// AllowsProvider reports whether p is bound to provider by exact
// name. There is no provider wildcard: "*" never matches.
func (p Principal) AllowsProvider(provider string) bool {
	if provider == "" || provider == "*" || p.Revoked {
		return false
	}
	for _, allowed := range p.Providers {
		if allowed == provider {
			return true
		}
	}
	return false
}

// clone deep-copies the slice fields so a caller mutating a
// returned Principal cannot widen the binding it came from.
func (p Principal) clone() Principal {
	out := p
	out.Accounts = append([]string(nil), p.Accounts...)
	out.Providers = append([]string(nil), p.Providers...)
	out.GateTypes = append([]string(nil), p.GateTypes...)
	return out
}

// ExecutorLookup resolves a tag:p-ss-exec node's StableID against the
// single SQLite executors authority (R3-5, R4-10). It returns
// (principal, found, err): found=false means unregistered, and a
// found principal with Revoked=true means revoked; Resolve denies
// both with ErrPrincipalRevoked. A non-nil err is an infrastructure
// failure and is propagated wrapped, never converted into a grant
// or a sentinel. The returned principal must carry
// Class=PrincipalClassExecutor and NodeID equal to the queried
// nodeID; Resolve rejects anything else rather than trusting a
// lookup that answered for a different node.
type ExecutorLookup func(nodeID string) (Principal, bool, error)

// Authorizer resolves peers and authorizes ops. It is immutable
// after construction and safe for concurrent use; execLookup must
// likewise be safe for concurrent use.
type Authorizer struct {
	owners     []config.PrincipalBinding
	agents     []config.PrincipalBinding
	responders []config.PrincipalBinding
	execLookup ExecutorLookup
}

// NewAuthorizer validates the static owner/agent bindings and
// returns an Authorizer. Every binding must pass
// config.PrincipalBinding.Validate, which rejects (among others) an
// owner "tagged-devices" login, an owner with an empty
// AllowedNodeIDs allowlist, an agent binding without the exact
// tag:p-ss-agent-ctl tag and StableID, a mixed ["*", "x"] account
// list, and class "executor" (single executor authority, R3-5).
// Cross-binding, IDs must be unique, at least one owner must exist
// (an ownerless coordinator is unadministrable), each owner
// StableID may appear in only one binding, agent StableIDs must be
// unique, and no StableID may be both an owner device and the
// agent node. execLookup must be non-nil: wiring must be explicit,
// so an intentionally executor-less coordinator passes a lookup
// that returns found=false rather than leaving the seam unwired.
func NewAuthorizer(staticBindings []config.PrincipalBinding, execLookup ExecutorLookup) (*Authorizer, error) {
	if execLookup == nil {
		return nil, fmt.Errorf("authz: executor lookup is required")
	}
	a := &Authorizer{execLookup: execLookup}
	ids := make(map[string]bool, len(staticBindings))
	ownerNodes := make(map[string]bool)
	agentNodes := make(map[string]bool)
	for _, binding := range staticBindings {
		if err := binding.Validate(); err != nil {
			return nil, fmt.Errorf("authz: static binding: %w", err)
		}
		if ids[binding.ID] {
			return nil, fmt.Errorf("authz: duplicate principal binding id")
		}
		ids[binding.ID] = true
		// Copy slices so later caller mutation cannot widen a binding.
		binding.AllowedNodeIDs = append([]string(nil), binding.AllowedNodeIDs...)
		binding.Accounts = append([]string(nil), binding.Accounts...)
		binding.GateTypes = append([]string(nil), binding.GateTypes...)
		switch binding.Class {
		case config.ClassOwner:
			for _, nodeID := range binding.AllowedNodeIDs {
				if ownerNodes[nodeID] || agentNodes[nodeID] {
					return nil, fmt.Errorf("authz: owner StableID bound more than once")
				}
				ownerNodes[nodeID] = true
			}
			a.owners = append(a.owners, binding)
		case config.ClassAgentCtl:
			if agentNodes[binding.NodeID] || ownerNodes[binding.NodeID] {
				return nil, fmt.Errorf("authz: agent StableID bound more than once")
			}
			agentNodes[binding.NodeID] = true
			a.agents = append(a.agents, binding)
		case config.ClassGateResponder:
			if agentNodes[binding.NodeID] || ownerNodes[binding.NodeID] {
				return nil, fmt.Errorf("authz: gate responder StableID bound more than once")
			}
			agentNodes[binding.NodeID] = true
			a.responders = append(a.responders, binding)
		default:
			// Unreachable while config.Validate rejects other
			// classes; kept so a config change cannot silently
			// admit a new static class here.
			return nil, fmt.Errorf("authz: unsupported static binding class")
		}
	}
	if len(a.owners) == 0 {
		return nil, fmt.Errorf("authz: at least one owner binding is required")
	}
	return a, nil
}

// Resolve maps a WhoIs peer identity to a Principal, or denies it.
// The peer is normalized first (O9: tagged nodes have no user
// login), then exactly one identity shape may match:
//
//   - tag:p-ss-exec (and not tag:p-ss-agent-ctl): executor via lookup.
//   - tag:p-ss-agent-ctl (and not tag:p-ss-exec): static agent binding
//     with exact StableID.
//   - no tags: owner binding with exact UserLogin and StableID in
//     its allowlist. Login comparison is exact and case-sensitive;
//     a differently-cased login fails closed rather than widening.
//
// Any other shape — no StableID, only tag:r-ss-coord, an unknown tag,
// or both executor and agent tags — is ErrUnknownPrincipal. The
// coordinator tag confers no caller rights.
func (a *Authorizer) Resolve(peer transport.PeerIdentity) (Principal, error) {
	peer = transport.NormalizePeerIdentity(peer)
	if peer.NodeID == "" {
		return Principal{}, fmt.Errorf("%w: empty StableID", ErrUnknownPrincipal)
	}
	isExec := peer.HasTag(transport.TagExec)
	isAgent := peer.HasTag(transport.TagAgentCtl)
	isResponder := peer.HasTag(transport.TagGateResponder)
	switch {
	case (isExec && isAgent) || (isExec && isResponder) || (isAgent && isResponder):
		return Principal{}, fmt.Errorf("%w: ambiguous principal tags", ErrUnknownPrincipal)
	case isResponder:
		for _, binding := range a.responders {
			if binding.NodeID == peer.NodeID {
				return Principal{
					ID: binding.ID, Class: PrincipalClassGateResponder,
					NodeID:              peer.NodeID,
					Accounts:            append([]string(nil), binding.Accounts...),
					ResponderClass:      binding.ResponderClass,
					GateTypes:           append([]string(nil), binding.GateTypes...),
					BearerSHA256:        binding.BearerSHA256,
					BearerPrevSHA256:    binding.BearerPrevSHA256,
					BearerPrevExpiresMS: binding.BearerPrevExpiresMS,
				}, nil
			}
		}
		return Principal{}, fmt.Errorf("%w: unregistered gate responder node", ErrUnknownPrincipal)
	case isExec:
		return a.resolveExecutor(peer.NodeID)
	case isAgent:
		for _, binding := range a.agents {
			if binding.NodeID == peer.NodeID {
				return Principal{
					ID:       binding.ID,
					Class:    PrincipalClassAgent,
					NodeID:   peer.NodeID,
					Accounts: append([]string(nil), binding.Accounts...),
				}, nil
			}
		}
		return Principal{}, fmt.Errorf("%w: unregistered agent node", ErrUnknownPrincipal)
	case len(peer.Tags) == 0:
		if peer.UserLogin == "" {
			return Principal{}, fmt.Errorf("%w: untagged peer without user login", ErrUnknownPrincipal)
		}
		for _, binding := range a.owners {
			if binding.UserLogin != peer.UserLogin {
				continue
			}
			for _, nodeID := range binding.AllowedNodeIDs {
				if nodeID == peer.NodeID {
					return Principal{
						ID:       binding.ID,
						Class:    PrincipalClassOwner,
						NodeID:   peer.NodeID,
						Accounts: append([]string(nil), binding.Accounts...),
					}, nil
				}
			}
		}
		return Principal{}, fmt.Errorf("%w: owner login/StableID not bound", ErrUnknownPrincipal)
	default:
		return Principal{}, fmt.Errorf("%w: unrecognized tag shape", ErrUnknownPrincipal)
	}
}

// resolveExecutor binds a tag:p-ss-exec StableID through the lookup
// authority. Unregistered and revoked both deny with
// ErrPrincipalRevoked (R4-10); a lookup that answers for a
// different node, a different class, or with a malformed
// account/provider list is rejected as unknown rather than trusted.
func (a *Authorizer) resolveExecutor(nodeID string) (Principal, error) {
	principal, found, err := a.execLookup(nodeID)
	if err != nil {
		return Principal{}, fmt.Errorf("authz: executor lookup: %w", err)
	}
	if !found {
		return Principal{}, fmt.Errorf("%w: unregistered executor", ErrPrincipalRevoked)
	}
	if principal.Revoked {
		return Principal{}, fmt.Errorf("%w: executor revoked", ErrPrincipalRevoked)
	}
	if principal.Class != PrincipalClassExecutor || principal.NodeID != nodeID || principal.ID == "" {
		return Principal{}, fmt.Errorf("%w: executor lookup binding mismatch", ErrUnknownPrincipal)
	}
	if !validAccounts(principal.Accounts) || !validProviders(principal.Providers) {
		return Principal{}, fmt.Errorf("%w: executor lookup malformed binding", ErrUnknownPrincipal)
	}
	return principal.clone(), nil
}

// validAccounts mirrors the domain/config account-list rule: empty
// (none), a sole "*", or duplicate-free non-empty names.
func validAccounts(accounts []string) bool {
	if len(accounts) == 1 && accounts[0] == "*" {
		return true
	}
	seen := make(map[string]bool, len(accounts))
	for _, account := range accounts {
		if account == "" || account == "*" || seen[account] {
			return false
		}
		seen[account] = true
	}
	return true
}

// validProviders mirrors the domain provider-list rule:
// duplicate-free non-empty names, no wildcard.
func validProviders(providers []string) bool {
	seen := make(map[string]bool, len(providers))
	for _, provider := range providers {
		if provider == "" || provider == "*" || seen[provider] {
			return false
		}
		seen[provider] = true
	}
	return true
}

// AuthorizeClass is the coarse pre-body-decode check (§2.4 step 4):
// may this principal's class perform op at all? It denies revoked
// principals, unknown classes, and unknown ops, enforces the hard
// agent ceiling before consulting the matrix, and otherwise
// consults the §2.4 opClasses table. It does not check account or
// lease binding; see AuthorizeAccount and the in-transaction
// re-verification in the handler layer.
func (a *Authorizer) AuthorizeClass(p Principal, op Op) error {
	if p.Revoked {
		return fmt.Errorf("%w: revoked principal", ErrPrincipalRevoked)
	}
	if !p.Class.Valid() {
		return fmt.Errorf("%w: unknown principal class", ErrOpForbidden)
	}
	if p.Class == PrincipalClassAgent && !agentCeiling[op] {
		return fmt.Errorf("%w: agent ceiling", ErrOpForbidden)
	}
	if !opClasses[op][p.Class] {
		return fmt.Errorf("%w: class not allowed for op", ErrOpForbidden)
	}
	return nil
}

// AuthorizeAccount is AuthorizeClass plus the fine-grained account
// binding for routes whose account is resolved from the request or
// the target resource (§2.4 step 6). accountID must be the resolved
// account; an empty accountID is denied, so account-less routes
// must use AuthorizeClass instead of passing "". Note the handler
// layer re-verifies account binding inside the store transaction
// against the fresh executor row; this check is the pre-transaction
// gate, not a substitute for it.
func (a *Authorizer) AuthorizeAccount(p Principal, op Op, accountID string) error {
	if err := a.AuthorizeClass(p, op); err != nil {
		return err
	}
	if !p.AllowsAccount(accountID) {
		return fmt.Errorf("%w: principal not bound to account", ErrAccountForbidden)
	}
	return nil
}
