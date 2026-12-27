package execnode

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/engine"
	"slot-sniper/internal/state"
)

// ErrLeaseFenced is the cancellation cause when a lease's local
// monotonic hard deadline passes (or a renewal proves the lease
// is no longer ours): the executor self-fences strictly before
// the coordinator can expire the lease and grant generation+1
// elsewhere (PLAN O4). Distinct from engine.ErrPolicyForceStopped
// so the engine can tell a policy tightening (complete failed /
// verify) from a plain fence (orphan/verify-only resolution).
var ErrLeaseFenced = errors.New("execnode: lease local hard deadline reached")

// RenewFunc renews one lease; production wiring is
// state.Client.RenewLease.
type RenewFunc func(ctx context.Context, leaseID string, gen int64) (state.LeaseGrant, error)

type leaseEntry struct {
	grant        state.LeaseGrant
	deadlineMono time.Duration
	ctx          context.Context
	cancel       context.CancelCauseFunc
	stop         chan struct{}
	stopped      bool
}

// LeaseTracker owns per-watch lease fencing (PLAN T5.3b): one
// entry per watchID, each with its own monotonic local hard
// deadline (monoSend + LeaseTTL - safety - drift) and a
// background renewer at TTL/3. Deadlines are independent: one
// watch fencing never cancels another watch's work.
//
// ForceStopRun (R5-2e): when a renewal returns
// grant.ForceStopRun, the entry's context is cancelled
// immediately with cause engine.ErrPolicyForceStopped.
type LeaseTracker struct {
	mu     sync.Mutex
	mono   domain.MonotonicClock
	safety time.Duration
	drift  time.Duration
	renew  RenewFunc
	logger *slog.Logger
	// renewInterval overrides TTL/3 in tests; zero = TTL/3.
	renewInterval time.Duration

	entries map[string]*leaseEntry
}

// NewLeaseTracker builds a tracker. Non-positive margins take
// the PLAN defaults (safety 10s, drift 5s); a nil mono clock
// uses a real monotonic clock; a nil renew disables renewal
// (deadline fencing still applies).
func NewLeaseTracker(mono domain.MonotonicClock, safety, drift time.Duration, renew RenewFunc, logger *slog.Logger) *LeaseTracker {
	if mono == nil {
		real := domain.NewRealMonotonicClock()
		mono = real
	}
	if safety <= 0 {
		safety = 10 * time.Second
	}
	if drift <= 0 {
		drift = 5 * time.Second
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &LeaseTracker{
		mono: mono, safety: safety, drift: drift, renew: renew,
		logger: logger, entries: map[string]*leaseEntry{},
	}
}

// deadlineFor computes the monotonic hard deadline for a grant
// whose claim/renew was sent at monoSend. The TTL is a remaining
// duration, so anchoring at send time absorbs the full RTT.
func (t *LeaseTracker) deadlineFor(grant state.LeaseGrant, monoSend time.Duration) time.Duration {
	return monoSend + grant.LeaseTTL - t.safety - t.drift
}

// Track registers grant (sent at monoSend) and returns the
// fenced context for work under it. Tracking a watch that is
// already tracked (poll -> promote) updates the grant/deadline
// in place and returns the existing context, so a saga context
// survives promotion. A grant whose deadline has already passed
// fails closed: no context is handed out.
func (t *LeaseTracker) Track(ctx context.Context, grant state.LeaseGrant, monoSend time.Duration) (context.Context, error) {
	if grant.WatchID == "" || grant.LeaseID == "" || grant.Generation <= 0 {
		return nil, fmt.Errorf("execnode: invalid lease grant for tracking")
	}
	deadline := t.deadlineFor(grant, monoSend)
	if deadline <= t.mono.NowMono() {
		return nil, fmt.Errorf("%w: watch %s ttl %s within margins", ErrLeaseFenced, grant.WatchID, grant.LeaseTTL)
	}
	t.mu.Lock()
	if entry, ok := t.entries[grant.WatchID]; ok && !entry.stopped {
		if grant.Generation < entry.grant.Generation {
			t.mu.Unlock()
			return nil, fmt.Errorf("%w: watch %s generation regressed", ErrLeaseFenced, grant.WatchID)
		}
		entry.grant = grant
		entry.deadlineMono = deadline
		child := entry.ctx
		t.mu.Unlock()
		return child, nil
	}
	child, cancel := context.WithCancelCause(ctx)
	entry := &leaseEntry{
		grant: grant, deadlineMono: deadline, ctx: child, cancel: cancel,
		stop: make(chan struct{}),
	}
	t.entries[grant.WatchID] = entry
	t.mu.Unlock()
	go t.renewLoop(grant.WatchID, entry)
	return child, nil
}

// Update replaces the grant for a tracked watch (e.g. after
// PromoteToSaga when Track's context is already in use). It is
// Track without handing out a context; unknown watches error.
func (t *LeaseTracker) Update(grant state.LeaseGrant, monoSend time.Duration) error {
	t.mu.Lock()
	entry, ok := t.entries[grant.WatchID]
	t.mu.Unlock()
	if !ok {
		return fmt.Errorf("execnode: update for untracked watch %s", grant.WatchID)
	}
	_, err := t.Track(entry.ctx, grant, monoSend)
	return err
}

// Release stops tracking a watch: renewer stops and the fenced
// context is cancelled (work under it is finished by definition
// of the caller releasing).
func (t *LeaseTracker) Release(watchID string) {
	t.mu.Lock()
	entry, ok := t.entries[watchID]
	if ok {
		delete(t.entries, watchID)
		if !entry.stopped {
			entry.stopped = true
			close(entry.stop)
		}
	}
	t.mu.Unlock()
	if ok {
		entry.cancel(context.Canceled)
	}
}

// Snapshot returns the current grant and monotonic deadline.
func (t *LeaseTracker) Snapshot(watchID string) (state.LeaseGrant, time.Duration, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	entry, ok := t.entries[watchID]
	if !ok {
		return state.LeaseGrant{}, 0, false
	}
	return entry.grant, entry.deadlineMono, true
}

// Active reports how many leases are tracked.
func (t *LeaseTracker) Active() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}

// CheckDeadlines fences every entry whose monotonic deadline has
// passed. The renewer calls it each tick; tests with a fake
// monotonic clock call it directly after advancing time.
func (t *LeaseTracker) CheckDeadlines() {
	now := t.mono.NowMono()
	t.mu.Lock()
	var expired []*leaseEntry
	for _, entry := range t.entries {
		if !entry.stopped && now >= entry.deadlineMono {
			expired = append(expired, entry)
		}
	}
	t.mu.Unlock()
	for _, entry := range expired {
		t.fence(entry, ErrLeaseFenced)
	}
}

// fence cancels entry's context with cause and stops its
// renewer. Idempotent.
func (t *LeaseTracker) fence(entry *leaseEntry, cause error) {
	t.mu.Lock()
	if entry.stopped {
		t.mu.Unlock()
		return
	}
	entry.stopped = true
	close(entry.stop)
	// Keep the entry so Snapshot still reports the fenced lease;
	// Release removes it.
	t.mu.Unlock()
	t.logger.Warn("execnode: lease fenced", "watch_id", entry.grant.WatchID,
		"lease_id", entry.grant.LeaseID, "gen", entry.grant.Generation, "cause", cause)
	entry.cancel(cause)
}

func (t *LeaseTracker) intervalFor(entry *leaseEntry) time.Duration {
	if t.renewInterval > 0 {
		return t.renewInterval
	}
	t.mu.Lock()
	ttl := entry.grant.LeaseTTL
	t.mu.Unlock()
	interval := ttl / 3
	if interval < 5*time.Millisecond {
		interval = 5 * time.Millisecond
	}
	return interval
}

// renewLoop renews at TTL/3 and enforces the monotonic hard
// deadline independently of renewal outcome (review-t53 T5.3b
// B2, PLAN O4): each sleep is min(renew interval, time to
// deadline), so a partitioned executor whose renewals keep
// failing still fences AT its deadline, not at the next TTL/3
// tick after it. Renewal uses a context detached from the
// fenced context (a force-stop must not cancel its own renewal
// call) bounded by the time left to the deadline.
func (t *LeaseTracker) renewLoop(watchID string, entry *leaseEntry) {
	for {
		interval := t.intervalFor(entry)
		t.mu.Lock()
		deadline := entry.deadlineMono
		stopped := entry.stopped
		t.mu.Unlock()
		if stopped {
			return
		}
		remaining := deadline - t.mono.NowMono()
		if remaining <= 0 {
			t.fence(entry, ErrLeaseFenced)
			return
		}
		wake := interval
		deadlineWake := false
		if remaining < wake {
			wake = remaining
			deadlineWake = true
		}
		if wake < time.Millisecond {
			wake = time.Millisecond
		}
		timer := time.NewTimer(wake)
		select {
		case <-entry.stop:
			timer.Stop()
			return
		case <-timer.C:
		}
		if deadlineWake {
			// Woke for the deadline, not a renewal tick. With a
			// real monotonic clock the deadline has arrived;
			// CheckDeadlines confirms against mono time (a fake
			// clock that has not advanced simply re-arms).
			t.CheckDeadlines()
			t.mu.Lock()
			stopped = entry.stopped
			t.mu.Unlock()
			if stopped {
				return
			}
			if t.mono.NowMono() >= deadline {
				t.fence(entry, ErrLeaseFenced)
				return
			}
			continue
		}
		t.CheckDeadlines()
		t.mu.Lock()
		stopped = entry.stopped
		grant := entry.grant
		deadline = entry.deadlineMono
		t.mu.Unlock()
		if stopped {
			return
		}
		if t.renew == nil {
			continue
		}
		remaining = deadline - t.mono.NowMono()
		if remaining <= 0 {
			t.fence(entry, ErrLeaseFenced)
			return
		}
		timeout := interval
		if remaining < timeout {
			timeout = remaining
		}
		monoSend := t.mono.NowMono()
		ctx, cancel := context.WithTimeout(context.WithoutCancel(entry.ctx), timeout)
		renewed, err := t.renew(ctx, grant.LeaseID, grant.Generation)
		cancel()
		if err != nil {
			// Transient or fenced coordinator-side: keep the
			// local deadline as the fence; the next wake is
			// min(interval, time-to-deadline), so failure
			// cannot push fencing past the deadline.
			t.logger.Warn("execnode: lease renew failed", "watch_id", watchID, "err", err)
			continue
		}
		// Stale-result guard (review-t53 M5): if Track replaced
		// the grant while this renewal was in flight (poll ->
		// promote), the renewal was issued for a superseded
		// lease; dropping it must not overwrite the newer
		// grant/deadline, and must not fence the newer lease.
		t.mu.Lock()
		stale := entry.grant.LeaseID != grant.LeaseID ||
			entry.grant.Generation != grant.Generation
		stopped = entry.stopped
		t.mu.Unlock()
		if stopped {
			return
		}
		if stale {
			continue
		}
		if renewed.WatchID != "" && renewed.WatchID != watchID {
			t.fence(entry, ErrLeaseFenced)
			return
		}
		if renewed.LeaseID != "" && renewed.LeaseID != grant.LeaseID {
			t.fence(entry, ErrLeaseFenced)
			return
		}
		if renewed.ForceStopRun {
			t.fence(entry, engine.ErrPolicyForceStopped)
			return
		}
		newDeadline := t.deadlineFor(renewed, monoSend)
		t.mu.Lock()
		if entry.stopped {
			t.mu.Unlock()
			return
		}
		if entry.grant.LeaseID != grant.LeaseID ||
			entry.grant.Generation != grant.Generation {
			// Superseded between the stale check and here.
			t.mu.Unlock()
			continue
		}
		if renewed.Generation < entry.grant.Generation {
			t.mu.Unlock()
			t.fence(entry, ErrLeaseFenced)
			return
		}
		entry.grant = renewed
		entry.deadlineMono = newDeadline
		t.mu.Unlock()
		if newDeadline <= t.mono.NowMono() {
			t.fence(entry, ErrLeaseFenced)
			return
		}
	}
}
