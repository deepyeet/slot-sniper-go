package examplecafe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"slot-sniper/internal/domain"
)

// Human-boundary seams. None of these is implemented in this
// package: identity resolution, email-code relay, and captcha
// attempts are owner/wiring decisions (docs/EXAMPLE_CAFE.md
// "Email-code relay options"). A nil seam fails closed into a
// typed needs-human/needs-code state; it never falls back to a
// solver farm, a mailbox scrape, or a guessed code.

// IdentityResolver resolves the watch's IdentityRef to booking
// identity just-in-time. Implementations must not log the result.
type IdentityResolver interface {
	ResolveIdentity(ctx context.Context, ref domain.SecretRef) (Identity, error)
}

// CodeRequest binds a code wait to exactly one saga run, hold,
// watch, email identity ref, slot, and hold deadline. RunID is
// minted per Book attempt and HoldID is the live hold's ID; the
// relay refuses a request missing either, so a code can never be
// consumed for a different run/hold than the one that asked. It
// carries no email address literal and no code.
type CodeRequest struct {
	RunID         string
	HoldID        string
	WatchID       string
	EmailRef      domain.SecretRef
	SlotID        string
	Date          string
	RequestedAt   time.Time
	HoldExpiresAt time.Time
}

// Validate reports whether the request is fully bound: run, hold,
// watch, slot, date (mandatory, a real YYYY-MM-DD day), a
// well-formed email ref, and a coherent
// requested-at/hold-deadline window. The relay fails closed on
// any gap before touching the mailbox.
func (r CodeRequest) Validate() error {
	if r.RunID == "" || r.HoldID == "" || r.WatchID == "" || r.SlotID == "" {
		return ErrCodeUnavailable
	}
	if _, err := time.ParseInLocation("2006-01-02", r.Date, JST); err != nil {
		return ErrCodeUnavailable
	}
	if r.EmailRef.Validate() != nil {
		return ErrCodeUnavailable
	}
	if r.RequestedAt.IsZero() || r.HoldExpiresAt.IsZero() ||
		!r.RequestedAt.Before(r.HoldExpiresAt) {
		return ErrCodeUnavailable
	}
	return nil
}

// newRunID mints an opaque per-attempt run identifier.
func newRunID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "pc-run-" + hex.EncodeToString(b[:]), nil
}

// CodeRelay waits for the email auth code for one hold. The
// returned code is consumed by the saga immediately and never
// logged, journaled, or stored in any result struct.
type CodeRelay interface {
	WaitEmailCode(ctx context.Context, req CodeRequest) (EmailCode, error)
}

// CaptchaChallenge describes one reCAPTCHA gate encounter for the
// Rev 8 AI-first seam: which step gated, which attempt this is,
// and the hold deadline if a hold is already live.
type CaptchaChallenge struct {
	RunID         string
	WatchID       string
	Step          string
	Attempt       int
	HoldExpiresAt time.Time // zero when no hold is live
}

// CaptchaAttempt is the seam's claim. ClaimedCleared is never
// trusted: the saga re-runs the gated step and only a gate-free
// result proves the challenge cleared (Rev 8 read-back rule).
type CaptchaAttempt struct {
	ClaimedCleared bool
}

// CaptchaSeam is the Rev 8 AI-first captcha seam: our own bounded
// agent harness in the executor's own session, or nothing. There
// is deliberately no solver-farm implementation and no interface
// shape that could carry session cookies to a third party.
type CaptchaSeam interface {
	AttemptCaptcha(ctx context.Context, challenge CaptchaChallenge) (CaptchaAttempt, error)
}

var (
	ErrCodeUnavailable     = errors.New("examplecafe: email code unavailable")
	ErrCaptchaUnavailable  = errors.New("examplecafe: captcha seam unavailable")
	ErrIdentityUnavailable = errors.New("examplecafe: identity unavailable")
)

// SagaState is the typed terminal/suspended state of one booking
// attempt. Booked is reachable only via read-back evidence.
type SagaState string

const (
	SagaBooked              SagaState = "booked"
	SagaNoSlot              SagaState = "no_slot"
	SagaSlotTaken           SagaState = "slot_taken"
	SagaHoldExpired         SagaState = "hold_expired"
	SagaNeedsHumanCaptcha   SagaState = "needs_human_captcha"
	SagaNeedsCode           SagaState = "needs_code"
	SagaNeedsHuman          SagaState = "needs_human"
	SagaAmbiguousNeedsHuman SagaState = "ambiguous_needs_human"
	SagaDuplicateHeld       SagaState = "duplicate_held"
	SagaOutsideScope        SagaState = "outside_standing_auth_scope"
	SagaFailed              SagaState = "failed"
)

// SagaResult is the outcome of one attempt. It never contains
// identity material or an email code.
type SagaResult struct {
	RunID             string
	State             SagaState
	Failure           domain.FailureKind
	Gate              domain.GateKind
	Candidate         *CandidateSlot
	ReservationID     string // set only on SagaBooked (read-back)
	HoldExpiresAt     time.Time
	CaptchaAttempts   int
	SelectDispatched  bool
	ConfirmDispatched bool
}

// Saga orchestrates one booking attempt against the bound
// provider/watch:
//
//	terms → (captcha seam) → party → duplicate-held read-back →
//	calendar re-scan → slot select (once, 15-min hold) → identity →
//	email code (relay, typed needs_code) → skip goods →
//	standing-auth re-check → confirm (once, never blind-retry) →
//	read-back (success only here)
//
// Observe-mode watches never enter Book: Book refuses unless the
// watch is standing_book and the StandingAuth exactly covers the
// candidate, checked both before select and again immediately
// before confirm.
type Saga struct {
	Provider *Provider
	Watch    WatchDefinition
	Auth     *StandingAuth
	Identity IdentityResolver
	Relay    CodeRelay
	Captcha  CaptchaSeam

	Now   func() time.Time
	Sleep func(ctx context.Context, d time.Duration) error
	// Captcha caps mirror the engine's Rev 8 defaults (episode 2,
	// run 3; hard caps 3/5). Either negative disables AI attempts:
	// captcha routes straight to needs-human.
	CaptchaEpisodeCap int
	CaptchaRunCap     int
	CaptchaBackoff    time.Duration
	// CaptchaAttemptTimeout bounds one seam attempt (default and
	// hard cap 60s, mirroring the engine). The seam gets a
	// deadline context and the saga stops waiting at the bound
	// even if the seam ignores it; a live hold's remaining time
	// and the episode wall bound it further.
	CaptchaAttemptTimeout time.Duration
	// CaptchaEpisodeTimeout is the wall bound for one gated-step
	// episode (default and hard cap 180s, mirroring the engine):
	// no attempt starts after it, however many attempts remain.
	CaptchaEpisodeTimeout time.Duration
	// CaptchaLifetimeCap bounds total seam attempts across this
	// Saga's whole lifetime — every poll, scan, and Book attempt —
	// so a long-lived standing poller cannot burn unbounded
	// challenges across runs (default 5, hard cap 10; negative
	// disables AI attempts). Exhaustion routes to needs-human; a
	// fresh Saga (owner re-arm) is the only reset.
	CaptchaLifetimeCap int

	captchaMu           sync.Mutex
	captchaLifetimeUsed int
	// MaxCodeAttempts bounds code submissions per hold (default 2).
	MaxCodeAttempts int
	// CodeDeadlineMargin reserves time before hold expiry for
	// goods-skip + confirm + read-back (default 20s).
	CodeDeadlineMargin time.Duration
	// VerifyAttempts/VerifyDelay bound post-confirm read-back
	// (default 5 attempts, 1s doubling).
	VerifyAttempts int
	VerifyDelay    time.Duration
}

func (s *Saga) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Saga) sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	if s.Sleep != nil {
		return s.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (s *Saga) captchaCaps() (episode, run int, enabled bool) {
	episode, run = s.CaptchaEpisodeCap, s.CaptchaRunCap
	if episode == 0 && run == 0 {
		episode, run = 2, 3 // Rev 8 defaults; explicit disable is negative
	}
	if episode <= 0 || run <= 0 {
		return 0, 0, false
	}
	if episode > 3 {
		episode = 3
	}
	if run > 5 {
		run = 5
	}
	if episode > run {
		episode = run
	}
	return episode, run, true
}

// captchaLifetimeCap resolves the lifetime bound (default 5, hard
// cap 10; negative disables AI attempts entirely).
func (s *Saga) captchaLifetimeCap() (int, bool) {
	if s.CaptchaLifetimeCap < 0 {
		return 0, false
	}
	if s.CaptchaLifetimeCap == 0 {
		return 5, true
	}
	if s.CaptchaLifetimeCap > 10 {
		return 10, true
	}
	return s.CaptchaLifetimeCap, true
}

// reserveCaptchaAttempt atomically spends one lifetime attempt.
// It is the only path that increments the lifetime counter, so
// concurrent runs cannot overspend the cap.
func (s *Saga) reserveCaptchaAttempt() bool {
	cap, enabled := s.captchaLifetimeCap()
	if !enabled {
		return false
	}
	s.captchaMu.Lock()
	defer s.captchaMu.Unlock()
	if s.captchaLifetimeUsed >= cap {
		return false
	}
	s.captchaLifetimeUsed++
	return true
}

func (s *Saga) captchaAttemptTimeout() time.Duration {
	if s.CaptchaAttemptTimeout <= 0 || s.CaptchaAttemptTimeout > 60*time.Second {
		return 60 * time.Second
	}
	return s.CaptchaAttemptTimeout
}

func (s *Saga) captchaEpisodeTimeout() time.Duration {
	if s.CaptchaEpisodeTimeout <= 0 || s.CaptchaEpisodeTimeout > 180*time.Second {
		return 180 * time.Second
	}
	return s.CaptchaEpisodeTimeout
}

type sagaRun struct {
	saga           *Saga
	runID          string
	result         SagaResult
	captchaRunUsed int
	holdExpiresAt  time.Time
	// providerCtx carries the armed attempt's token and is used
	// ONLY for provider step calls. Seams (identity, relay,
	// captcha) always receive the caller's external context, so
	// no seam can replay the token into a once/in-hold dispatch.
	providerCtx context.Context
}

// stepCtx is the context a provider step runs under: the armed
// provider context when this run has armed, else the external
// context (observe/scan steps, which cannot dispatch once-steps).
func (r *sagaRun) stepCtx(ctx context.Context) context.Context {
	if r.providerCtx != nil {
		return r.providerCtx
	}
	return ctx
}

// runStep executes one idempotent flow step, routing GateCaptcha
// through the Rev 8 seam: episode/run/lifetime attempt caps, an
// episode wall bound, a per-attempt timeout, backoff between, and
// success only when the step itself re-runs gate-free. Once-steps
// (select/confirm) never pass through here.
func (r *sagaRun) runStep(ctx context.Context, step string, fn func(context.Context) (FlowResult, error)) FlowResult {
	episodeCap, runCap, enabled := r.saga.captchaCaps()
	episodeUsed := 0
	var episodeDeadline time.Time
	for {
		fr, _ := fn(r.stepCtx(ctx))
		if fr.Gate != domain.GateCaptcha {
			return fr
		}
		if episodeDeadline.IsZero() {
			episodeDeadline = r.saga.now().Add(r.saga.captchaEpisodeTimeout())
		}
		if !enabled || r.saga.Captcha == nil ||
			episodeUsed >= episodeCap || r.captchaRunUsed >= runCap ||
			!r.saga.now().Before(episodeDeadline) {
			return fr // human last resort: typed needs-human upstream
		}
		if !r.saga.reserveCaptchaAttempt() {
			return fr // lifetime cap exhausted: needs-human upstream
		}
		episodeUsed++
		r.captchaRunUsed++
		r.result.CaptchaAttempts++
		backoff := r.saga.CaptchaBackoff
		if backoff == 0 {
			backoff = 10 * time.Second
		}
		// Backoff before the attempt after the first, mirroring
		// the engine's attempt spacing; never burst a challenge.
		if episodeUsed > 1 {
			if err := r.saga.sleep(ctx, backoff); err != nil {
				return flowFail(domain.FailureDeadlineExceeded, domain.GateCaptcha)
			}
		}
		// Attempt bound: the smallest of the attempt timeout, the
		// episode wall remaining, and the live hold remaining.
		timeout := r.saga.captchaAttemptTimeout()
		if remaining := episodeDeadline.Sub(r.saga.now()); remaining < timeout {
			timeout = remaining
		}
		if !r.holdExpiresAt.IsZero() {
			if remaining := r.holdExpiresAt.Sub(r.saga.now()); remaining < timeout {
				timeout = remaining
			}
		}
		if timeout <= 0 {
			return fr
		}
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		type attemptOutcome struct {
			attempt CaptchaAttempt
			err     error
		}
		done := make(chan attemptOutcome, 1)
		go func() {
			attempt, err := r.saga.Captcha.AttemptCaptcha(attemptCtx, CaptchaChallenge{
				RunID:         r.runID,
				WatchID:       r.saga.Watch.WatchID,
				Step:          step,
				Attempt:       r.captchaRunUsed,
				HoldExpiresAt: r.holdExpiresAt,
			})
			done <- attemptOutcome{attempt, err}
		}()
		var outcome attemptOutcome
		select {
		case outcome = <-done:
		case <-attemptCtx.Done():
			// The seam ignored its deadline (or the parent
			// cancelled): stop waiting. The attempt is spent
			// against every cap; the buffered channel lets the
			// goroutine exit whenever the seam returns.
			cancel()
			return fr
		}
		cancel()
		_ = outcome.attempt // claim is never trusted; the step re-run decides
		if outcome.err != nil {
			return fr
		}
		// A captcha re-challenge inside a live hold must leave
		// time to finish; if the hold died during the attempt,
		// surface expiry rather than looping.
		if !r.holdExpiresAt.IsZero() && !r.saga.now().Before(r.holdExpiresAt) {
			return flowFail(domain.FailureDeadlineExceeded, domain.GateNone)
		}
	}
}

func (r *sagaRun) finish(state SagaState, fr FlowResult) SagaResult {
	r.result.State = state
	r.result.Failure = fr.Failure
	r.result.Gate = fr.Gate
	r.result.HoldExpiresAt = r.holdExpiresAt
	return r.result
}

// stateForFlow maps a terminal flow failure to a saga state.
func stateForFlow(fr FlowResult) SagaState {
	if fr.Gate == domain.GateCaptcha {
		return SagaNeedsHumanCaptcha
	}
	if fr.Gate == domain.GateOTP {
		return SagaNeedsCode
	}
	if fr.Gate != domain.GateNone {
		return SagaNeedsHuman
	}
	if fr.Failure == domain.FailureSlotUnavailable {
		return SagaSlotTaken
	}
	if fr.Failure == domain.FailureDeadlineExceeded {
		return SagaHoldExpired
	}
	if fr.Failure == domain.FailurePolicyBlocked || fr.Failure == domain.FailureFixtureUnverified {
		return SagaOutsideScope
	}
	if fr.Ambiguous || fr.Failure == domain.FailureAmbiguousSubmit {
		return SagaAmbiguousNeedsHuman
	}
	return SagaFailed
}

// ObserveMatch scans once for watch-matching candidates without
// booking and without captcha attempts. This is the observe-mode
// path: a captcha gate here routes to a human notification and
// polling stops (Rev 8 book-kind allowlist) — the seam is never
// spent on observe. Standing-book scans go through scanForBook /
// BookFromScan, where the seam is reachable. Terms/party session
// establishment is included.
func (s *Saga) ObserveMatch(ctx context.Context) ([]CandidateSlot, ScanResult, error) {
	if s.Provider == nil {
		return nil, ScanResult{Flow: flowFail(domain.FailurePolicyBlocked, domain.GateNone)}, ErrPolicyBlocked
	}
	if fr, err := s.Provider.AgreeTerms(ctx); !fr.OK {
		return nil, ScanResult{Flow: fr}, err
	}
	if fr, err := s.Provider.SetParty(ctx); !fr.OK {
		return nil, ScanResult{Flow: fr}, err
	}
	scan, err := s.Provider.ScanCalendar(ctx)
	if !scan.LoadedOK {
		return nil, scan, err
	}
	var matches []CandidateSlot
	for _, c := range scan.Candidates {
		if s.Watch.Matches(c) == nil {
			matches = append(matches, c)
		}
	}
	return matches, scan, nil
}

// scanForBook is the standing-book session scan: terms, party,
// and calendar each route GateCaptcha through the Rev 8 seam, so
// an initial challenge does not kill a standing poller before the
// seam is reachable. It runs only after ValidateScope passes —
// seam attempts are never spent outside the pinned scope. The run
// is returned so captcha accounting carries into Book's result.
func (s *Saga) scanForBook(ctx context.Context) ([]CandidateSlot, ScanResult, *sagaRun) {
	r := &sagaRun{saga: s}
	if runID, err := newRunID(); err == nil {
		r.runID = runID
		r.result.RunID = runID
	}
	if fr := r.runStep(ctx, StepAgreeTerms, s.Provider.AgreeTerms); !fr.OK {
		return nil, ScanResult{Flow: fr}, r
	}
	if fr := r.runStep(ctx, StepSetParty, s.Provider.SetParty); !fr.OK {
		return nil, ScanResult{Flow: fr}, r
	}
	var scan ScanResult
	fr := r.runStep(ctx, StepScanCalendar, func(ctx context.Context) (FlowResult, error) {
		sc, err := s.Provider.ScanCalendar(ctx)
		scan = sc
		return sc.Flow, err
	})
	if !fr.OK {
		scan.Flow = fr
		return nil, scan, r
	}
	var matches []CandidateSlot
	for _, c := range scan.Candidates {
		if s.Watch.Matches(c) == nil {
			matches = append(matches, c)
		}
	}
	return matches, scan, r
}

// BookFromScan scans, picks the earliest matching candidate, and
// books it. No match is SagaNoSlot with zero once-step dispatches.
// In standing-book mode with an in-scope authorization the scan
// itself routes captcha through the seam (scanForBook); observe
// mode and out-of-scope standing watches scan seam-free and book
// nothing.
func (s *Saga) BookFromScan(ctx context.Context) SagaResult {
	if s.Provider != nil && s.Auth != nil && s.Watch.Mode == ModeStandingBook &&
		s.Auth.ValidateScope(s.Watch, s.now()) == nil {
		matches, scan, scanRun := s.scanForBook(ctx)
		if len(matches) == 0 {
			state := SagaNoSlot
			if !scan.LoadedOK {
				state = stateForFlow(scan.Flow)
				if scan.Flow.Congestion {
					state = SagaFailed
				}
			}
			return SagaResult{
				RunID: scanRun.runID, State: state,
				Failure: scan.Flow.Failure, Gate: scan.Flow.Gate,
				CaptchaAttempts: scanRun.result.CaptchaAttempts,
			}
		}
		result := s.bookWithRunID(ctx, matches[0], scanRun.runID)
		result.CaptchaAttempts += scanRun.result.CaptchaAttempts
		return result
	}
	matches, scan, _ := s.ObserveMatch(ctx)
	if len(matches) == 0 {
		state := SagaNoSlot
		if !scan.LoadedOK {
			state = stateForFlow(scan.Flow)
			if scan.Flow.Congestion {
				state = SagaFailed
			}
		}
		return SagaResult{State: state, Failure: scan.Flow.Failure, Gate: scan.Flow.Gate}
	}
	return s.Book(ctx, matches[0])
}

// Book runs one booking attempt for candidate. See the Saga doc
// for the step order and the once-step/read-back rules.
func (s *Saga) Book(ctx context.Context, candidate CandidateSlot) SagaResult {
	return s.bookWithRunID(ctx, candidate, "")
}

// bookWithRunID is Book with a caller-minted run ID (BookFromScan
// threads its seam-scan run through, so captcha challenges and
// the email-code request bind to one run identity).
func (s *Saga) bookWithRunID(ctx context.Context, candidate CandidateSlot, runID string) SagaResult {
	r := &sagaRun{saga: s}
	if runID == "" {
		runID, _ = newRunID()
	}
	r.runID = runID
	r.result.RunID = runID
	cand := candidate
	r.result.Candidate = &cand
	if s.Provider == nil || s.Auth == nil {
		return r.finish(SagaOutsideScope, flowFail(domain.FailurePolicyBlocked, domain.GateNone))
	}
	// Scope first, before any dispatch: observe mode, a widened
	// watch, or an out-of-scope candidate books nothing.
	if err := s.Auth.ValidateAgainst(s.Watch, candidate, s.now()); err != nil {
		return r.finish(SagaOutsideScope, flowFail(domain.FailurePolicyBlocked, domain.GateNone))
	}
	// Identity and code path must exist before the hold starts;
	// discovering a missing relay inside 15 minutes burns the slot.
	if s.Identity == nil || s.Watch.IdentityRef == "" {
		return r.finish(SagaNeedsHuman, flowFail(domain.FailurePolicyBlocked, domain.GateNone))
	}
	if s.Relay == nil || s.Watch.EmailRef == "" {
		return r.finish(SagaNeedsCode, flowFail(domain.FailureGateTriggered, domain.GateOTP))
	}
	if r.runID == "" {
		// No run identity: the code relay could not bind to this
		// attempt, so do not start a hold.
		return r.finish(SagaNeedsHuman, flowFail(domain.FailurePolicyBlocked, domain.GateNone))
	}
	// Arm the provider-side gate for exactly this run+candidate
	// before any seam or dispatch: select, in-hold steps, and
	// confirm dispatch only under this attempt's token while the
	// auth covers the exact armed candidate. Arming is the
	// single-attempt lease — a concurrent saga or direct call
	// cannot arm, reset, select, or confirm over this attempt.
	// Disarmed (token-checked) on every exit, so a direct
	// provider call after Book refuses again. The armed context
	// stays saga-internal: seams below get the external ctx.
	providerCtx, token, armed := s.Provider.armStandingAuth(ctx, *s.Auth, r.runID, candidate)
	if !armed {
		return r.finish(SagaNeedsHuman, flowFail(domain.FailurePolicyBlocked, domain.GateNone))
	}
	r.providerCtx = providerCtx
	defer s.Provider.disarmStandingAuth(token)

	identity, err := s.Identity.ResolveIdentity(ctx, s.Watch.IdentityRef)
	if err != nil || identity.Validate() != nil {
		return r.finish(SagaNeedsHuman, flowFail(domain.FailurePolicyBlocked, domain.GateNone))
	}

	if fr := r.runStep(ctx, StepAgreeTerms, s.Provider.AgreeTerms); !fr.OK {
		return r.finish(stateForFlow(fr), fr)
	}
	if fr := r.runStep(ctx, StepSetParty, s.Provider.SetParty); !fr.OK {
		return r.finish(stateForFlow(fr), fr)
	}
	// Duplicate-held stand-down: one reservation per email, and
	// book-only means an existing held reservation is never
	// cancelled to make room.
	reservations, fr, _ := s.Provider.ReadReservations(providerCtx)
	if !fr.OK {
		return r.finish(stateForFlow(fr), fr)
	}
	if len(reservations) > 0 {
		return r.finish(SagaDuplicateHeld, flowFail(domain.FailureSlotUnavailable, domain.GateNone))
	}
	// Fresh re-scan: the candidate must still be reservable and
	// matching at select time, not only when the poller saw it.
	scan, _ := s.Provider.ScanCalendar(providerCtx)
	if !scan.LoadedOK {
		if scan.Flow.Gate == domain.GateCaptcha {
			// Calendar re-challenge: one seam episode, then rescan.
			fr := r.runStep(ctx, StepScanCalendar, func(ctx context.Context) (FlowResult, error) {
				sc, err := s.Provider.ScanCalendar(ctx)
				scan = sc
				return sc.Flow, err
			})
			if !fr.OK {
				return r.finish(stateForFlow(fr), fr)
			}
		} else {
			return r.finish(stateForFlow(scan.Flow), scan.Flow)
		}
	}
	fresh, found := CandidateSlot{}, false
	for _, c := range scan.Candidates {
		if c.SlotID() == candidate.SlotID() {
			fresh, found = c, true
		}
	}
	if !found || s.Watch.Matches(fresh) != nil {
		return r.finish(SagaSlotTaken, flowFail(domain.FailureSlotUnavailable, domain.GateNone))
	}
	candidate = fresh
	r.result.Candidate = &candidate
	if err := s.Auth.ValidateAgainst(s.Watch, candidate, s.now()); err != nil {
		return r.finish(SagaOutsideScope, flowFail(domain.FailurePolicyBlocked, domain.GateNone))
	}
	// Bind the arm to the exact fresh record select will dispatch
	// for; a same-slot record that drifted in start/seat/party is
	// revalidated above, and only this run's token can rebind.
	if !s.Provider.rebindArmedCandidate(providerCtx, candidate) {
		return r.finish(SagaOutsideScope, flowFail(domain.FailurePolicyBlocked, domain.GateNone))
	}

	// Once-step 1: select (starts the hold). Never re-dispatched.
	r.result.SelectDispatched = true
	hold, fr, _ := s.Provider.SelectSlot(providerCtx, candidate)
	if !fr.OK {
		return r.finish(stateForFlow(fr), fr)
	}
	r.holdExpiresAt = hold.ExpiresAt
	r.result.HoldExpiresAt = hold.ExpiresAt

	if fr := r.runStep(ctx, StepSubmitIdentity, func(ctx context.Context) (FlowResult, error) {
		return s.Provider.SubmitIdentity(ctx, identity)
	}); !fr.OK {
		if fr.Failure == domain.FailureSlotUnavailable {
			// Duplicate-reservation email rejection.
			return r.finish(SagaDuplicateHeld, fr)
		}
		return r.finish(stateForFlow(fr), fr)
	}

	// Email code: relay wait bounded by the hold deadline minus
	// the confirm margin. Delay past that is typed needs_code
	// with the hold left to expire — never a guessed code, never
	// a confirm without verification.
	margin := s.CodeDeadlineMargin
	if margin == 0 {
		margin = 20 * time.Second
	}
	maxCode := s.MaxCodeAttempts
	if maxCode <= 0 {
		maxCode = 2
	}
	codeOK := false
	for attempt := 0; attempt < maxCode && !codeOK; attempt++ {
		deadline := hold.ExpiresAt.Add(-margin)
		if !s.now().Before(deadline) {
			return r.finish(SagaNeedsCode, flowFail(domain.FailureGateTriggered, domain.GateOTP))
		}
		codeCtx, cancel := context.WithDeadline(ctx, deadline)
		code, err := s.Relay.WaitEmailCode(codeCtx, CodeRequest{
			RunID:         r.runID,
			HoldID:        hold.HoldID,
			WatchID:       s.Watch.WatchID,
			EmailRef:      s.Watch.EmailRef,
			SlotID:        candidate.SlotID(),
			Date:          candidate.Date,
			RequestedAt:   s.now(),
			HoldExpiresAt: hold.ExpiresAt,
		})
		cancel()
		if err != nil || code == "" {
			return r.finish(SagaNeedsCode, flowFail(domain.FailureGateTriggered, domain.GateOTP))
		}
		fr := r.runStep(ctx, StepSubmitCode, func(ctx context.Context) (FlowResult, error) {
			return s.Provider.SubmitEmailCode(ctx, code)
		})
		code = "" // drop the reference immediately after dispatch
		if fr.OK {
			codeOK = true
			break
		}
		if fr.Gate == domain.GateOTP && attempt+1 < maxCode {
			continue // relay may supply a corrected code, bounded
		}
		return r.finish(stateForFlow(fr), fr)
	}
	if !codeOK {
		return r.finish(SagaNeedsCode, flowFail(domain.FailureGateTriggered, domain.GateOTP))
	}

	if fr := r.runStep(ctx, StepSkipGoods, s.Provider.SkipGoods); !fr.OK {
		return r.finish(stateForFlow(fr), fr)
	}

	// Scope re-check immediately before the confirm once-step: an
	// authorization that expired mid-hold, or a candidate that no
	// longer matches, stops here with confirm undispatched.
	if err := s.Auth.ValidateAgainst(s.Watch, candidate, s.now()); err != nil {
		return r.finish(SagaOutsideScope, flowFail(domain.FailurePolicyBlocked, domain.GateNone))
	}
	if !s.now().Before(hold.ExpiresAt) {
		return r.finish(SagaHoldExpired, flowFail(domain.FailureDeadlineExceeded, domain.GateNone))
	}

	// Once-step 2: confirm. Exactly one dispatch; every outcome
	// resolves by read-back below.
	r.result.ConfirmDispatched = true
	confirmFlow, _ := s.Provider.Confirm(providerCtx)

	verifyAttempts := s.VerifyAttempts
	if verifyAttempts <= 0 {
		verifyAttempts = 5
	}
	delay := s.VerifyDelay
	if delay == 0 {
		delay = time.Second
	}
	shapeMismatch := false
	for attempt := 0; attempt < verifyAttempts; attempt++ {
		if attempt > 0 {
			if err := s.sleep(ctx, delay); err != nil {
				break
			}
			delay *= 2
		}
		reservations, fr, _ := s.Provider.ReadReservations(providerCtx)
		if !fr.OK {
			continue
		}
		for _, res := range reservations {
			if res.SlotID == candidate.SlotID() {
				if reservationMatchesCandidate(res, candidate) {
					r.result.ReservationID = res.ReservationID
					return r.finish(SagaBooked, flowOK())
				}
				// Same slot ID, wrong date/seat/party/start:
				// not the authorized booking. Keep reading
				// through the grace window (a lagging read
				// model may correct itself); a persistent
				// mismatch ends ambiguous-needs-human below,
				// never booked, never cancelled.
				shapeMismatch = true
			}
		}
		if len(reservations) > 0 && !shapeMismatch {
			// Something else is held: stand down, human decides.
			// Book-only: never cancel it to retry.
			return r.finish(SagaDuplicateHeld, flowFail(domain.FailureSlotUnavailable, domain.GateNone))
		}
		// Read-back clear so far: a clean non-commit failure
		// (slot taken / hold expiry at confirm) can settle now;
		// success-shaped or ambiguous outcomes must exhaust the
		// grace window before anyone concludes.
		if !confirmFlow.OK && !confirmFlow.Ambiguous &&
			confirmFlow.Gate == domain.GateNone &&
			(confirmFlow.Failure == domain.FailureSlotUnavailable ||
				confirmFlow.Failure == domain.FailureDeadlineExceeded) {
			return r.finish(stateForFlow(confirmFlow), confirmFlow)
		}
	}
	// Grace exhausted without read-back proof. Even a clean 201
	// is not success here.
	if shapeMismatch {
		amb := flowFail(domain.FailureSiteChanged, domain.GateNone)
		amb.Ambiguous = true
		return r.finish(SagaAmbiguousNeedsHuman, amb.normalize())
	}
	if confirmFlow.OK || confirmFlow.Ambiguous ||
		confirmFlow.Failure == domain.FailureAmbiguousSubmit {
		amb := flowFail(domain.FailureAmbiguousSubmit, confirmFlow.Gate)
		amb.Ambiguous = true
		return r.finish(SagaAmbiguousNeedsHuman, amb.normalize())
	}
	return r.finish(stateForFlow(confirmFlow), confirmFlow)
}
