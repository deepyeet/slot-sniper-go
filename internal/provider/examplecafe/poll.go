package examplecafe

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"time"

	"slot-sniper/internal/domain"
)

// PollPolicy bounds cancellation-watch cadence. The defaults are
// the human-cadence contract from docs/EXAMPLE_CAFE.md: jittered
// 90–180s normally, tightening to jittered 60–90s around the
// day-before 22:00 free-cancel churn (and the 08:00 same-day
// booking close), never below 60s, with exponential backoff on
// congestion capped at 15 minutes. Validate enforces those bounds
// so a config typo cannot turn the watch into hammering (the
// terms' congestion/interference clauses are the risk being
// managed, not just politeness).
type PollPolicy struct {
	BaseMin       time.Duration // default 90s
	BaseMax       time.Duration // default 180s
	ChurnMin      time.Duration // default 60s
	ChurnMax      time.Duration // default 90s
	CongestionCap time.Duration // default 15m
}

// DefaultPollPolicy returns the documented cadence bounds.
func DefaultPollPolicy() PollPolicy {
	return PollPolicy{
		BaseMin:       90 * time.Second,
		BaseMax:       180 * time.Second,
		ChurnMin:      60 * time.Second,
		ChurnMax:      90 * time.Second,
		CongestionCap: 15 * time.Minute,
	}
}

var ErrInvalidPollPolicy = errors.New("examplecafe: invalid poll policy")
var ErrPollerRunning = errors.New("examplecafe: poller already running (single session)")

// Validate enforces the cadence bounds: no interval below 60s, no
// base interval above 180s, churn no wider than base, congestion
// cap bounded.
func (p PollPolicy) Validate() error {
	if p.BaseMin < 60*time.Second || p.BaseMax > 180*time.Second || p.BaseMin > p.BaseMax {
		return ErrInvalidPollPolicy
	}
	if p.ChurnMin < 60*time.Second || p.ChurnMax > p.BaseMax || p.ChurnMin > p.ChurnMax {
		return ErrInvalidPollPolicy
	}
	if p.ChurnMax > p.BaseMax || p.ChurnMin > p.BaseMin {
		return ErrInvalidPollPolicy
	}
	if p.CongestionCap < p.BaseMax || p.CongestionCap > 30*time.Minute {
		return ErrInvalidPollPolicy
	}
	return nil
}

// InChurnWindow reports whether now (JST) is in a bounded
// tightened-cadence window for any watched date: 21:30–22:30 on
// the day before (free-cancel deadline 22:00 churn) or
// 07:00–08:00 on the day itself (booking close 08:00).
func InChurnWindow(w WatchDefinition, now time.Time) bool {
	nowJST := now.In(JST)
	for _, d := range w.Dates {
		day, err := time.ParseInLocation("2006-01-02", d, JST)
		if err != nil {
			continue
		}
		churnStart := day.Add(-24*time.Hour + 21*time.Hour + 30*time.Minute)
		churnEnd := day.Add(-24*time.Hour + 22*time.Hour + 30*time.Minute)
		if !nowJST.Before(churnStart) && nowJST.Before(churnEnd) {
			return true
		}
		closeStart := day.Add(7 * time.Hour)
		closeEnd := day.Add(8 * time.Hour)
		if !nowJST.Before(closeStart) && nowJST.Before(closeEnd) {
			return true
		}
	}
	return false
}

// NextInterval computes the next poll delay: jittered within the
// base or churn bounds by rand01 in [0,1], multiplied by
// 2^congestionStreak on congestion and capped. Pure and
// deterministic for a given rand01, so cadence is unit-testable
// without sleeping.
func (p PollPolicy) NextInterval(w WatchDefinition, now time.Time, congestionStreak int, rand01 float64) time.Duration {
	if rand01 < 0 {
		rand01 = 0
	}
	if rand01 > 1 {
		rand01 = 1
	}
	lo, hi := p.BaseMin, p.BaseMax
	if InChurnWindow(w, now) {
		lo, hi = p.ChurnMin, p.ChurnMax
	}
	interval := lo + time.Duration(rand01*float64(hi-lo))
	for i := 0; i < congestionStreak && interval < p.CongestionCap; i++ {
		interval *= 2
	}
	if interval > p.CongestionCap {
		interval = p.CongestionCap
	}
	if interval < 60*time.Second {
		interval = 60 * time.Second
	}
	return interval
}

// PollEventKind classifies poller notifications.
type PollEventKind string

const (
	PollEventMatch      PollEventKind = "match"
	PollEventBooked     PollEventKind = "booked"
	PollEventNeedsHuman PollEventKind = "needs_human"
	PollEventCongestion PollEventKind = "congestion"
	PollEventGate       PollEventKind = "gate"
	PollEventExpired    PollEventKind = "watch_expired"
)

// PollEvent is one notification. It carries no identity/code
// material; Candidate/Result are the saga's redacted shapes.
type PollEvent struct {
	Kind      PollEventKind
	At        time.Time
	Candidate *CandidateSlot
	Result    *SagaResult
	Failure   domain.FailureKind
	Gate      domain.GateKind
}

// Poller runs the cancellation watch: single goroutine, single
// provider session, jittered human cadence, congestion backoff.
// In observe mode a match notifies once per slot and polling
// continues, and a captcha gate notifies and stops (the seam is
// never spent on observe). In standing-book mode a match enters
// the saga, and an initial captcha gate transitions into the
// saga's seam scan (BookFromScan) instead of killing the poller:
// seam-cleared with no slot keeps polling, booked stops with a
// notification. Booked / needs-human / needs-code / ambiguous
// outcomes stop the poller (a human or a read-back decides next,
// never another automatic attempt against the same uncertainty).
// Slot-taken, no-slot, and hold-expiry continue polling —
// cancellations reappear.
type Poller struct {
	Saga   *Saga
	Policy PollPolicy
	Notify func(ctx context.Context, event PollEvent)
	Now    func() time.Time
	Sleep  func(ctx context.Context, d time.Duration) error
	Rand   func() float64
	// MaxPolls bounds the loop for tests/one-shot checks; 0 means
	// run until context cancel, booking, human need, or expiry.
	MaxPolls int

	mu      sync.Mutex
	running bool
}

func (p *Poller) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Poller) sleep(ctx context.Context, d time.Duration) error {
	if p.Sleep != nil {
		return p.Sleep(ctx, d)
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

func (p *Poller) rand01() float64 {
	if p.Rand != nil {
		return p.Rand()
	}
	return rand.Float64()
}

func (p *Poller) notify(ctx context.Context, event PollEvent) {
	if p.Notify != nil {
		p.Notify(ctx, event)
	}
}

// watchExpired reports whether every watched date's booking close
// (08:00 JST that morning) has passed.
func watchExpired(w WatchDefinition, now time.Time) bool {
	if len(w.Dates) == 0 {
		return true
	}
	last, err := time.ParseInLocation("2006-01-02", w.Dates[len(w.Dates)-1], JST)
	if err != nil {
		return true
	}
	return !now.Before(last.Add(8 * time.Hour))
}

// Run polls until context cancellation, MaxPolls, watch expiry, a
// booking, or a needs-human outcome. A second concurrent Run is
// refused: one watch, one session, ever.
func (p *Poller) Run(ctx context.Context) error {
	if p.Saga == nil || p.Saga.Provider == nil {
		return ErrPolicyBlocked
	}
	policy := p.Policy
	if policy == (PollPolicy{}) {
		policy = DefaultPollPolicy()
	}
	if err := policy.Validate(); err != nil {
		return err
	}
	if err := p.Saga.Watch.Validate(); err != nil {
		return err
	}
	p.mu.Lock()
	if p.running {
		p.mu.Unlock()
		return ErrPollerRunning
	}
	p.running = true
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.running = false
		p.mu.Unlock()
	}()

	notified := map[string]bool{}
	congestionStreak := 0
	for polls := 0; ; polls++ {
		if p.MaxPolls > 0 && polls >= p.MaxPolls {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		now := p.now()
		if watchExpired(p.Saga.Watch, now) {
			p.notify(ctx, PollEvent{Kind: PollEventExpired, At: now})
			return nil
		}
		// handleBookResult routes one saga outcome: true means
		// the poller stops (booked or a human must decide).
		handleBookResult := func(result SagaResult) bool {
			switch result.State {
			case SagaBooked:
				p.notify(ctx, PollEvent{
					Kind: PollEventBooked, At: p.now(),
					Candidate: result.Candidate, Result: &result,
				})
				return true
			case SagaSlotTaken, SagaNoSlot, SagaHoldExpired:
				// The slot vanished, none matched, or the hold
				// lapsed; cancellations reappear, keep watching.
				return false
			default:
				p.notify(ctx, PollEvent{
					Kind: PollEventNeedsHuman, At: p.now(),
					Candidate: result.Candidate, Result: &result,
					Failure: result.Failure, Gate: result.Gate,
				})
				return true
			}
		}

		matches, scan, _ := p.Saga.ObserveMatch(ctx)
		switch {
		case scan.Flow.Congestion:
			congestionStreak++
			p.notify(ctx, PollEvent{
				Kind: PollEventCongestion, At: now,
				Failure: scan.Flow.Failure, Gate: scan.Flow.Gate,
			})
		case !scan.LoadedOK && scan.Flow.Gate == domain.GateCaptcha &&
			p.Saga.Watch.Mode == ModeStandingBook:
			// Initial captcha in standing mode: transition into
			// the saga, whose scan routes the gate through the
			// Rev 8 seam. The poller survives a cleared
			// challenge (booked, or keep polling on no-slot);
			// an uncleared one ends needs-human via the result.
			congestionStreak = 0
			if handleBookResult(p.Saga.BookFromScan(ctx)) {
				return nil
			}
		case !scan.LoadedOK:
			if scan.Flow.Gate != domain.GateNone {
				p.notify(ctx, PollEvent{
					Kind: PollEventGate, At: now,
					Failure: scan.Flow.Failure, Gate: scan.Flow.Gate,
				})
				// A gate on observe (or a non-captcha gate in
				// standing mode) needs a human; polling into it
				// repeatedly only deepens the challenge.
				return nil
			}
			// Transient/site-changed: back off like congestion,
			// bounded by the same cap.
			congestionStreak++
		default:
			congestionStreak = 0
		}

		if len(matches) > 0 {
			candidate := matches[0]
			if p.Saga.Watch.Mode == ModeObserveNotify {
				if !notified[candidate.SlotID()] {
					notified[candidate.SlotID()] = true
					c := candidate
					p.notify(ctx, PollEvent{Kind: PollEventMatch, At: now, Candidate: &c})
				}
			} else if handleBookResult(p.Saga.Book(ctx, candidate)) {
				return nil
			}
		}

		if p.MaxPolls > 0 && polls+1 >= p.MaxPolls {
			return nil
		}
		interval := policy.NextInterval(p.Saga.Watch, p.now(), congestionStreak, p.rand01())
		if err := p.sleep(ctx, interval); err != nil {
			return err
		}
	}
}
