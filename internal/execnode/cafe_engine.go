package execnode

// Example-café booking saga wired into the generic engine path.
//
// The engine owns two canonical book steps (prepare_book ladder,
// book once). This adapter maps them onto the café saga without
// squeezing its multi-step flow into provider.ExecuteStep (which
// deliberately refuses hold/identity/code/confirm steps because
// StepParams carries no identity, code, or standing auth):
//
//   - prepare_book: observe/scan only. Terms, party, calendar;
//     the exact target slot must still match the bound watch.
//     No hold is created, so ladder retries are safe.
//   - book (once): Saga.Book for that exact candidate — fresh
//     re-scan, slot select (15-minute hold), identity, email-code
//     gate, skip goods, confirm, read-back. Dispatched once by
//     the engine; the saga's own once guards and read-back rule
//     apply inside. Success here is still only an outcome: the
//     engine VERIFY read-back decides booked.
//
// Fail-closed posture is unchanged: a hypothesis-blocked provider
// (every production assembly today) returns
// FailureFixtureUnverified from prepare_book before any network
// call, and a nil StandingAuth/identity/relay makes Saga.Book
// refuse before select. Wiring the path enables nothing live by
// itself; fixture verification plus operator-supplied auth,
// identity, and code relay are separate deploy decisions.

import (
	"context"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/engine"
	"slot-sniper/internal/provider"
	"slot-sniper/internal/provider/examplecafe"
	"slot-sniper/internal/state"
)

// CafeSagaDeps are the operator-supplied café saga seams. The
// zero value is the production posture today: observe-mode watch,
// no standing auth, no identity resolver, no code relay — every
// booking attempt fails closed before select. A deploy unit that
// has fixture verification supplies Auth (minted from an explicit
// operator ack, never minted here), Identity, and either Relay
// directly or an RPC client on the Node so each saga gets an
// RPCCodeRelay bound to its coordinator lease/run.
type CafeSagaDeps struct {
	Watch    examplecafe.WatchDefinition
	Auth     *examplecafe.StandingAuth
	Identity examplecafe.IdentityResolver
	Relay    examplecafe.CodeRelay
	Captcha  examplecafe.CaptchaSeam
}

// cafeBooker is the per-saga adapter state: one provider, one
// deps set, and the candidate prepare_book proved. A fresh
// adapter is built per promote/resume, so candidate state never
// leaks across runs; on resume the candidate is recovered from
// the provider's last scan/hold or a fresh observe.
type cafeBooker struct {
	prov      *examplecafe.Provider
	deps      CafeSagaDeps
	candidate *examplecafe.CandidateSlot
}

func (b *cafeBooker) saga() *examplecafe.Saga {
	return &examplecafe.Saga{
		Provider:       b.prov,
		Watch:          b.deps.Watch,
		Auth:           b.deps.Auth,
		Identity:       b.deps.Identity,
		Relay:          b.deps.Relay,
		Captcha:        b.deps.Captcha,
		VerifyDelay:    time.Second,
		CaptchaBackoff: 10 * time.Second,
	}
}

func cafeOutcome(failure domain.FailureKind, gate domain.GateKind) engine.StepOutcome {
	return engine.StepOutcome{OK: false, Failure: failure, Gate: gate}
}

// prepare is engine prepare_book: observe/scan, exact target
// match, no hold. Hypothesis-blocked providers fail here with
// zero network contact.
func (b *cafeBooker) prepare(ctx context.Context, targetSlotID string) engine.StepOutcome {
	if b.prov.FixtureBlocked() {
		return cafeOutcome(domain.FailureFixtureUnverified, domain.GateNone)
	}
	if targetSlotID == "" {
		return cafeOutcome(domain.FailurePolicyBlocked, domain.GateNone)
	}
	matches, scan, _ := b.saga().ObserveMatch(ctx)
	if !scan.LoadedOK {
		return cafeOutcome(scan.Flow.Failure, scan.Flow.Gate)
	}
	for _, c := range matches {
		if c.SlotID() == targetSlotID {
			cand := c
			b.candidate = &cand
			return engine.StepOutcome{OK: true, Failure: domain.FailureNone, Gate: domain.GateNone}
		}
	}
	return cafeOutcome(domain.FailureSlotUnavailable, domain.GateNone)
}

// book is engine book (once): the full café saga for the exact
// prepared candidate. The saga re-scans and re-validates scope
// before select and again before confirm, so a stale prepared
// candidate cannot ride an earlier check.
func (b *cafeBooker) book(ctx context.Context, targetSlotID string) engine.StepOutcome {
	if b.prov.FixtureBlocked() {
		return cafeOutcome(domain.FailureFixtureUnverified, domain.GateNone)
	}
	candidate := b.candidate
	if candidate == nil || candidate.SlotID() != targetSlotID {
		if known, ok := b.prov.CandidateForSlot(targetSlotID); ok {
			candidate = &known
		}
	}
	if candidate == nil || candidate.SlotID() != targetSlotID {
		// Resume with no prepared candidate: observe once to
		// recover the exact candidate, never guess a slot.
		if out := b.prepare(ctx, targetSlotID); !out.OK {
			return out
		}
		candidate = b.candidate
	}
	result := b.saga().Book(ctx, *candidate)
	switch result.State {
	case examplecafe.SagaBooked:
		return engine.StepOutcome{OK: true, Failure: domain.FailureNone, Gate: domain.GateNone}
	case examplecafe.SagaAmbiguousNeedsHuman:
		return engine.StepOutcome{
			OK: false, Failure: domain.FailureAmbiguousSubmit,
			Gate: result.Gate, Ambiguous: true,
		}
	case examplecafe.SagaNeedsCode:
		return cafeOutcome(domain.FailureGateTriggered, domain.GateOTP)
	case examplecafe.SagaNeedsHumanCaptcha:
		return cafeOutcome(domain.FailureGateTriggered, domain.GateCaptcha)
	case examplecafe.SagaSlotTaken, examplecafe.SagaNoSlot, examplecafe.SagaDuplicateHeld:
		return cafeOutcome(domain.FailureSlotUnavailable, domain.GateNone)
	case examplecafe.SagaHoldExpired:
		return cafeOutcome(domain.FailureDeadlineExceeded, domain.GateNone)
	case examplecafe.SagaOutsideScope:
		if result.Failure == domain.FailureFixtureUnverified {
			return cafeOutcome(domain.FailureFixtureUnverified, domain.GateNone)
		}
		return cafeOutcome(domain.FailurePolicyBlocked, domain.GateNone)
	default:
		failure, gate := result.Failure, result.Gate
		if failure.Validate() != nil || failure == domain.FailureNone {
			failure = domain.FailureUnknown
		}
		if gate.Validate() != nil {
			gate = domain.GateUnknown
		}
		return cafeOutcome(failure, gate)
	}
}

// BookStepTimeout bounds the engine book once-step: the café
// book step contains the 15-minute hold plus identity/code/
// confirm/read-back, so the generic 30s once timeout would cut
// the code wait. The hold itself is the real bound; this is
// hold + margin, and force-stop still cancels the run context.
func (b *cafeBooker) BookStepTimeout() time.Duration {
	return 16 * time.Minute
}

// stepExecutorFor builds the engine StepExecutor for one saga,
// wiring the cafe booker when the provider is the cafe provider.
// lease/run bind the RPC code relay for this attempt only; a
// deps-supplied Relay (tests, future deploy) takes precedence.
func (n *Node) stepExecutorFor(prov provider.Provider, watch state.WatchRecord, lease state.LeaseGrant, runID string) engine.StepExecutor {
	exec := NewStepExecutor(prov, n.detGate, watch)
	cafeProv, ok := prov.(*examplecafe.Provider)
	if !ok {
		return exec
	}
	deps := CafeSagaDeps{Watch: cafeProv.Watch()}
	if n.cafe != nil {
		deps = *n.cafe
		if deps.Watch.WatchID == "" {
			deps.Watch = cafeProv.Watch()
		}
	}
	if deps.Relay == nil && n.cafeRPC != nil && lease.LeaseID != "" && runID != "" {
		deps.Relay = &RPCCodeRelay{
			Client: n.cafeRPC, LeaseID: lease.LeaseID,
			LeaseGen: lease.Generation, CoordRunID: runID,
		}
	}
	if adapter, ok := exec.(*stepAdapter); ok {
		adapter.cafe = &cafeBooker{prov: cafeProv, deps: deps}
	}
	return exec
}
