// Package planner is the executor's pure poll scheduler (PLAN.md
// Rev 7, T5.3a): given the synced watch set it decides which watch
// is due next. It imports only domain/state and the stdlib — no
// I/O, no leases, no provider calls — so scheduling decisions are
// deterministic functions of (watches, last-poll facts, now) and
// unit-testable with a fake clock.
//
// Rules (fail closed — anything unrecognized is not due):
//   - Only Enabled watches in LifecycleWatching are due. Booked,
//     paused, stand_down, and invalid lifecycles are skipped, so a
//     booked watch is never re-polled into a re-book.
//   - Locally halted watches (quarantined reconcile, partitioned
//     completion) are never due until the halt clears.
//   - In-flight watches are not due again until cleared, so the
//     bounded worker pool can never double-claim one watch.
//   - Cadence: first poll is immediate; later polls wait the
//     effective interval = max(poll, min-interval), tightened to
//     max(preheat-interval, min-interval) inside the preheat window
//     [FloorAt-PreheatSeconds, FloorAt+PreheatSeconds]. Missed
//     ticks coalesce: one poll per interval, never a catch-up burst.
//   - Per-provider rate floor: a provider's next poll (any watch)
//     waits MinIntervalSeconds after that provider's last poll.
//   - ScheduleWindow, when set, bounds due-ness to [Start, End).
//   - Unresolved orphans outrank ordinary polls: their watch is
//     due immediately (verify-only promotion) ahead of cadence
//     and the provider floor, still subject to halted/in-flight/
//     lifecycle gates. After an orphan attempt is recorded
//     (MarkPolled) a retry floor applies — max(min-interval,
//     OrphanRetryFloor) from that attempt — so a failing orphan
//     promote cannot hot-loop at sync cadence (review-t53 M3).
//   - Ordering is deterministic: orphans first, then earliest due
//     time, then WatchID.
package planner

import (
	"sort"
	"sync"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

// Planner holds the synced watch set plus local scheduling facts.
// Safe for concurrent use.
type Planner struct {
	clk domain.Clock

	mu           sync.Mutex
	watches      map[string]state.WatchRecord
	orphans      map[string]state.RunRecord // watchID -> orphan run
	halted       map[string]bool
	inFlight     map[string]bool
	lastPoll     map[string]time.Time // watchID
	lastProvider map[string]time.Time // provider name
}

// New builds a Planner. A nil clock uses domain.RealClock; the
// clock is only a default for NextDueAt — callers pass explicit
// now values so coordinator-anchored time can govern.
func New(clk domain.Clock) *Planner {
	if clk == nil {
		clk = domain.RealClock{}
	}
	return &Planner{
		clk:          clk,
		watches:      map[string]state.WatchRecord{},
		orphans:      map[string]state.RunRecord{},
		halted:       map[string]bool{},
		inFlight:     map[string]bool{},
		lastPoll:     map[string]time.Time{},
		lastProvider: map[string]time.Time{},
	}
}

// UpdateWatches replaces the synced watch set. Scheduling facts
// (last poll, in-flight) for surviving watches are preserved;
// facts for vanished watches are dropped so a re-added watch
// polls immediately rather than inheriting a stale cadence.
func (p *Planner) UpdateWatches(watches []state.WatchRecord) {
	p.mu.Lock()
	defer p.mu.Unlock()
	next := make(map[string]state.WatchRecord, len(watches))
	for _, w := range watches {
		if w.Spec.WatchID == "" {
			continue
		}
		next[w.Spec.WatchID] = w
	}
	for id := range p.lastPoll {
		if _, ok := next[id]; !ok {
			delete(p.lastPoll, id)
		}
	}
	for id := range p.inFlight {
		if _, ok := next[id]; !ok {
			delete(p.inFlight, id)
		}
	}
	p.watches = next
}

// UpdateOrphans replaces the unresolved-orphan set (keyed by the
// orphan's WatchID; first orphan per watch wins, deterministically
// by RunID so sync order cannot flip the verify target).
func (p *Planner) UpdateOrphans(orphans []state.RunRecord) {
	p.mu.Lock()
	defer p.mu.Unlock()
	sorted := append([]state.RunRecord(nil), orphans...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].RunID < sorted[j].RunID })
	next := map[string]state.RunRecord{}
	for _, o := range sorted {
		if o.WatchID == "" || o.RunID == "" {
			continue
		}
		if _, ok := next[o.WatchID]; !ok {
			next[o.WatchID] = o
		}
	}
	p.orphans = next
}

// UpdateSnapshot applies one ExecSyncSnapshot: watches, orphans,
// and the locally-halted set read from exec_state.
func (p *Planner) UpdateSnapshot(snap state.ExecSyncSnapshot, halted map[string]string) {
	p.UpdateWatches(snap.Watches)
	p.UpdateOrphans(snap.UnresolvedOrphans)
	p.SetHalted(halted)
}

// SetHalted replaces the locally-halted watch set.
func (p *Planner) SetHalted(halted map[string]string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.halted = make(map[string]bool, len(halted))
	for id := range halted {
		p.halted[id] = true
	}
}

// OrphanFor returns the unresolved orphan blocking watchID, if any.
func (p *Planner) OrphanFor(watchID string) (state.RunRecord, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	o, ok := p.orphans[watchID]
	return o, ok
}

// MarkInFlight reserves a watch for a worker; false if it was
// already in flight (the caller must not double-claim).
func (p *Planner) MarkInFlight(watchID string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.inFlight[watchID] {
		return false
	}
	p.inFlight[watchID] = true
	return true
}

// ClearInFlight releases a worker reservation.
func (p *Planner) ClearInFlight(watchID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.inFlight, watchID)
}

// MarkPolled records a poll attempt (claim/observe, success or
// failure) at now, starting both the watch cadence and the
// per-provider rate floor. Recording failures too is deliberate:
// a failing watch backs off to its cadence instead of hot-looping.
func (p *Planner) MarkPolled(watchID string, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastPoll[watchID] = now
	if w, ok := p.watches[watchID]; ok && w.Spec.Provider != "" {
		if prev, seen := p.lastProvider[w.Spec.Provider]; !seen || now.After(prev) {
			p.lastProvider[w.Spec.Provider] = now
		}
	}
}

// EffectiveInterval is the cadence for spec at now (see package
// doc). Non-positive poll intervals fail closed to a conservative
// minute rather than zero (which would hot-loop).
func EffectiveInterval(spec domain.WatchSpec, now time.Time) time.Duration {
	poll := time.Duration(spec.PollIntervalSeconds) * time.Second
	if poll <= 0 {
		poll = time.Minute
	}
	floor := time.Duration(spec.MinIntervalSeconds) * time.Second
	if floor < 0 {
		floor = 0
	}
	interval := poll
	if spec.PreheatSeconds > 0 && spec.PreheatIntervalSecs > 0 && !spec.FloorAt.IsZero() {
		preheat := time.Duration(spec.PreheatSeconds) * time.Second
		if !now.Before(spec.FloorAt.Add(-preheat)) && !now.After(spec.FloorAt.Add(preheat)) {
			interval = time.Duration(spec.PreheatIntervalSecs) * time.Second
		}
	}
	if interval < floor {
		interval = floor
	}
	if interval <= 0 {
		interval = time.Second
	}
	return interval
}

// eligible reports whether w may be scheduled at all (ignoring
// cadence): enabled, watching, not halted, not in flight, inside
// its schedule window, and carrying a valid mode. NOTIFY/AlertOnly
// watches ARE eligible — they poll and report; the no-promote rule
// is the execnode's decide step, not the scheduler's.
func (p *Planner) eligible(w state.WatchRecord, now time.Time) bool {
	spec := w.Spec
	if !spec.Enabled || spec.WatchID == "" || spec.Provider == "" {
		return false
	}
	if w.LifecycleState != domain.LifecycleWatching {
		return false
	}
	if spec.Mode.Validate() != nil {
		return false
	}
	if p.halted[spec.WatchID] || p.inFlight[spec.WatchID] {
		return false
	}
	if spec.Window != nil {
		if !spec.Window.StartUTC.IsZero() && now.Before(spec.Window.StartUTC) {
			return false
		}
		if !spec.Window.EndUTC.IsZero() && !now.Before(spec.Window.EndUTC) {
			return false
		}
	}
	return true
}

// OrphanRetryFloor is the minimum spacing between orphan
// verify-only attempts on one watch, regardless of cadence.
const OrphanRetryFloor = 5 * time.Second

// dueAt returns when w next becomes due; zero means due now
// (never polled, or orphan-blocked). Caller holds mu.
func (p *Planner) dueAt(w state.WatchRecord, now time.Time) time.Time {
	if _, orphan := p.orphans[w.Spec.WatchID]; orphan {
		if last, polled := p.lastPoll[w.Spec.WatchID]; polled {
			floor := time.Duration(w.Spec.MinIntervalSeconds) * time.Second
			if floor < OrphanRetryFloor {
				floor = OrphanRetryFloor
			}
			if retry := last.Add(floor); now.Before(retry) {
				return retry
			}
		}
		return time.Time{}
	}
	last, polled := p.lastPoll[w.Spec.WatchID]
	if !polled {
		// First poll immediate, still subject to provider floor.
		if lp, seen := p.lastProvider[w.Spec.Provider]; seen {
			floor := time.Duration(w.Spec.MinIntervalSeconds) * time.Second
			if floor > 0 {
				return lp.Add(floor)
			}
		}
		return time.Time{}
	}
	due := last.Add(EffectiveInterval(w.Spec, now))
	if lp, seen := p.lastProvider[w.Spec.Provider]; seen {
		floor := time.Duration(w.Spec.MinIntervalSeconds) * time.Second
		if floor > 0 {
			if providerDue := lp.Add(floor); providerDue.After(due) {
				due = providerDue
			}
		}
	}
	return due
}

// NextDue returns the single highest-priority due watch at now.
func (p *Planner) NextDue(now time.Time) (state.WatchRecord, bool) {
	due := p.Due(now, 1)
	if len(due) == 0 {
		return state.WatchRecord{}, false
	}
	return due[0], true
}

// NextDueAt is NextDue at the planner clock's now.
func (p *Planner) NextDueAt() (state.WatchRecord, bool) {
	return p.NextDue(p.clk.Now())
}

// Due returns up to limit due watches at now in deterministic
// priority order. It does not reserve them; workers MarkInFlight.
// A non-positive limit means no limit. Per-provider floor: within
// one Due call at most one watch per provider is returned when
// that provider has a positive min-interval, because polling two
// same-provider watches in the same tick would break the floor
// the moment both workers fire.
func (p *Planner) Due(now time.Time, limit int) []state.WatchRecord {
	p.mu.Lock()
	defer p.mu.Unlock()
	type candidate struct {
		watch  state.WatchRecord
		orphan bool
		due    time.Time
	}
	var cands []candidate
	for _, w := range p.watches {
		if !p.eligible(w, now) {
			continue
		}
		due := p.dueAt(w, now)
		if !due.IsZero() && now.Before(due) {
			continue
		}
		_, orphan := p.orphans[w.Spec.WatchID]
		cands = append(cands, candidate{watch: w, orphan: orphan, due: due})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].orphan != cands[j].orphan {
			return cands[i].orphan
		}
		if !cands[i].due.Equal(cands[j].due) {
			return cands[i].due.Before(cands[j].due)
		}
		return cands[i].watch.Spec.WatchID < cands[j].watch.Spec.WatchID
	})
	var out []state.WatchRecord
	providerTaken := map[string]bool{}
	for _, c := range cands {
		if limit > 0 && len(out) >= limit {
			break
		}
		prov := c.watch.Spec.Provider
		if c.watch.Spec.MinIntervalSeconds > 0 && providerTaken[prov] {
			continue
		}
		providerTaken[prov] = true
		out = append(out, c.watch)
	}
	return out
}

// NextWake returns how long until the next watch becomes due
// (0 = something is due now; negative = nothing schedulable).
// The daemon sleeps min(NextWake, sync interval).
func (p *Planner) NextWake(now time.Time) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	best := time.Duration(-1)
	for _, w := range p.watches {
		if !p.eligible(w, now) {
			continue
		}
		due := p.dueAt(w, now)
		if due.IsZero() || !now.Before(due) {
			return 0
		}
		if wait := due.Sub(now); best < 0 || wait < best {
			best = wait
		}
	}
	return best
}

// Watch returns the synced record for watchID, if present.
func (p *Planner) Watch(watchID string) (state.WatchRecord, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	w, ok := p.watches[watchID]
	return w, ok
}
