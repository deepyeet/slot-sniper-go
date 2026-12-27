package execnode

// Email-code relay wiring (route #43, 2026-12-22;
// docs/EXAMPLE_CAFE.md). This file exists in execnode because
// the archtest import DAG makes execnode the only package that
// imports both internal/rpc and
// internal/provider/examplecafe: coord and rpc must not import
// the provider, and the provider must not import rpc. The
// coordinator and executor are the same binary; which side of
// this file runs is decided by assembly, not by the package:
//
//   - Coordinator side: cli coord assembly calls
//     CodeRelayForSourceKind(cfg.CodeRelaySource) and injects
//     the result into coord.Config.CodeRelay. Today the only
//     accepted source kind is "none" (config validation
//     rejects anything else), which wires the broker over
//     examplecafe.UnavailableMailboxSource: every request
//     fails closed typed needs_code. There is NO real mailbox
//     source — the agent_mail CLI exists only on the agent VM
//     (/opt/agent/bin/agent-mail), the coordinator runs in Pi
//     Docker with no such access, and the agent_mail connector
//     redacts verification codes to a [credential:<id>]
//     placeholder that must never be recovered. Nothing here
//     fakes live wiring.
//   - Executor side: RPCCodeRelay adapts the saga's
//     examplecafe.CodeRelay seam to the typed RPC. The
//     executor holds no mailbox credentials; it sends the
//     bound CodeRequest and consumes the returned single-use
//     code immediately.
//
// UNWIRED, explicitly (review N3): RPCCodeRelay is NOT
// constructed anywhere in production assembly today.
// execnode.Assemble wires the hypothesis-blocked provider
// only; the café saga is not assembled, no saga lease/run is
// bound into an adapter, and the provider cannot dispatch
// live. Saga assembly (a future deploy unit, after fixture
// verification) must construct one RPCCodeRelay per saga
// attempt carrying that attempt's coordinator lease_id/gen
// and coordinator run ID; an adapter without them fails
// closed needs_code. The coordinator-side relay IS wired in
// cli coord assembly, config-gated to the fail-closed
// unavailable source.
//
// The broker instance created by NewAgentMailboxCodeRelay is
// long-lived in the injected closure, so its consumed-message
// registry persists across the executor's polling retries
// inside one hold (single-use across watch/slot/run/hold). A
// coordinator restart inside a live hold loses the registry
// and must fail that hold closed into needs_code — with no
// real source today that is already the only outcome; a future
// source design must persist the registry or keep that
// restart semantics (docs/EXAMPLE_CAFE.md).

import (
	"context"
	"errors"
	"fmt"
	"time"

	"slot-sniper/internal/config"
	"slot-sniper/internal/provider/examplecafe"
	"slot-sniper/internal/rpc"
)

// NewAgentMailboxCodeRelay builds the coordinator-tier relay
// func over one examplecafe.AgentMailboxRelay broker bound to
// source. The returned func validates binding shape and the
// exact pinned scope before the mailbox is touched, then
// invokes the broker; every failure is
// rpc.ErrCodeRelayUnavailable (the handler maps it to a
// generic 503/needs_code). The code is returned to the handler
// only — never logged here.
func NewAgentMailboxCodeRelay(source examplecafe.MailboxSource, extract examplecafe.CodeExtractor) rpc.CodeRelayFunc {
	broker := &examplecafe.AgentMailboxRelay{Source: source, Extract: extract}
	return func(ctx context.Context, req rpc.CodeRelayRequest) (string, error) {
		codeReq := examplecafe.CodeRequest{
			RunID:         req.RunID,
			HoldID:        req.HoldID,
			WatchID:       req.WatchID,
			EmailRef:      req.EmailRef,
			SlotID:        req.SlotID,
			Date:          req.Date,
			RequestedAt:   req.RequestedAt,
			HoldExpiresAt: req.HoldExpiresAt,
		}
		if err := codeReq.Validate(); err != nil {
			return "", rpc.ErrCodeRelayUnavailable
		}
		if err := codeReq.ValidateOwnerScope(); err != nil {
			return "", rpc.ErrCodeRelayUnavailable
		}
		code, err := broker.WaitEmailCode(ctx, codeReq)
		if err != nil || code == "" {
			return "", rpc.ErrCodeRelayUnavailable
		}
		return string(code), nil
	}
}

// CodeRelayForSourceKind is the config gate for the
// coordinator-tier mailbox source. "" and "none" wire the
// fail-closed unavailable source; any other kind is an error
// (config validation already rejects it at load — this is the
// second lock) because no real source implementation exists
// to wire. The extractor is nil on purpose: the café code
// format is unverified until fixture capture, and with no
// source the broker fails closed before extraction anyway.
func CodeRelayForSourceKind(kind string) (rpc.CodeRelayFunc, error) {
	switch kind {
	case "", config.CodeRelaySourceNone:
		return NewAgentMailboxCodeRelay(examplecafe.UnavailableMailboxSource{}, nil), nil
	default:
		return nil, fmt.Errorf("execnode: code relay source kind %q has no implementation (no mailbox source exists; see docs/EXAMPLE_CAFE.md)", kind)
	}
}

// RPCCodeRelay is the executor-side examplecafe.CodeRelay
// adapter over the typed coordinator RPC (route #43). It
// polls: one RPC waits at most ~25s coordinator-side (the RPC
// server WriteTimeout is 30s), so the adapter re-asks with the
// SAME bound request — same run/hold/requested-at, so stale
// mail stays stale — until the saga's ctx deadline
// (hold expiry minus the confirm margin) or a code arrives.
// A typed needs_code and transport failures are retryable
// inside the deadline; a 4xx other than needs_code (403
// binding, 400 unbound) fails closed immediately rather than
// hammering. Every failure is
// examplecafe.ErrCodeUnavailable: the saga's typed needs_code.
type RPCCodeRelay struct {
	Client *rpc.Client
	// LeaseID/LeaseGen/CoordRunID bind this adapter to one
	// coordinator saga lease + run (review B1). All three are
	// required: the coordinator re-validates holder/watch/
	// phase/expiry in-store, and an unbound adapter fails
	// closed needs_code without any RPC. CoordRunID is the
	// coordinator run ID (lease active run), which replaces
	// the saga-local run ID on the wire.
	LeaseID    string
	LeaseGen   int64
	CoordRunID string
	// PollInterval spaces retries after a needs_code/transport
	// failure (default 2s). The coordinator wait itself is the
	// long pole; this only bounds request cadence.
	PollInterval time.Duration
	// CallTimeout bounds one RPC (default 30s, above the
	// coordinator's 25s wait bound).
	CallTimeout time.Duration
}

var _ examplecafe.CodeRelay = (*RPCCodeRelay)(nil)

// WaitEmailCode implements examplecafe.CodeRelay.
func (r *RPCCodeRelay) WaitEmailCode(ctx context.Context, req examplecafe.CodeRequest) (examplecafe.EmailCode, error) {
	if r == nil || r.Client == nil {
		return "", examplecafe.ErrCodeUnavailable
	}
	if err := req.Validate(); err != nil {
		return "", examplecafe.ErrCodeUnavailable
	}
	if r.LeaseID == "" || r.LeaseGen <= 0 || r.CoordRunID == "" {
		// Unbound adapter (unwired assembly): fail closed
		// before any RPC; shape alone authorizes nothing.
		return "", examplecafe.ErrCodeUnavailable
	}
	poll := r.PollInterval
	if poll <= 0 {
		poll = 2 * time.Second
	}
	callTimeout := r.CallTimeout
	if callTimeout <= 0 {
		callTimeout = 30 * time.Second
	}
	wire := rpc.CodeRelayRequest{
		LeaseID:       r.LeaseID,
		LeaseGen:      r.LeaseGen,
		RunID:         r.CoordRunID,
		HoldID:        req.HoldID,
		WatchID:       req.WatchID,
		EmailRef:      req.EmailRef,
		SlotID:        req.SlotID,
		Date:          req.Date,
		RequestedAt:   req.RequestedAt,
		HoldExpiresAt: req.HoldExpiresAt,
	}
	for {
		if ctx.Err() != nil {
			return "", examplecafe.ErrCodeUnavailable
		}
		callCtx, cancel := context.WithTimeout(ctx, callTimeout)
		resp, err := r.Client.RequestEmailCode(callCtx, wire)
		cancel()
		if err == nil {
			if resp.Status == rpc.CodeRelayStatusCode && resp.Code != "" {
				return examplecafe.EmailCode(resp.Code), nil
			}
			// A 200 without a code is not a code: treat as
			// needs_code and keep polling inside the deadline.
		} else {
			var rpcErr *rpc.Error
			if errors.As(err, &rpcErr) && rpcErr.Code != rpc.CodeNeedsCode &&
				rpcErr.Status >= 400 && rpcErr.Status < 500 {
				// Binding/authz/shape refusal: retrying the
				// same bound request cannot succeed.
				return "", examplecafe.ErrCodeUnavailable
			}
		}
		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", examplecafe.ErrCodeUnavailable
		case <-timer.C:
		}
	}
}
