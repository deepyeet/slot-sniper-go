package planner_test

import (
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/planner"
	"slot-sniper/internal/state"
)

var t0 = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func watch(id, provider string, mutate func(*domain.WatchSpec)) state.WatchRecord {
	spec := domain.WatchSpec{
		WatchID: id, Provider: provider, AccountID: "acct-1", TargetKey: "event-1",
		Enabled: true, Mode: domain.PolicyModeAuto,
		FloorAt: t0.Add(24 * time.Hour), PollIntervalSeconds: 60,
	}
	if mutate != nil {
		mutate(&spec)
	}
	return state.WatchRecord{Spec: spec, LifecycleState: domain.LifecycleWatching}
}

func TestPlannerNextDueSkipsTerminalAndHalted(t *testing.T) {
	p := planner.New(domain.NewFakeClock(t0))
	booked := watch("w-booked", "weversejp", nil)
	booked.LifecycleState = domain.LifecycleBooked
	paused := watch("w-paused", "weversejp", nil)
	paused.LifecycleState = domain.LifecyclePaused
	stand := watch("w-stand", "weversejp", nil)
	stand.LifecycleState = domain.LifecycleStandDown
	disabled := watch("w-off", "weversejp", func(s *domain.WatchSpec) { s.Enabled = false })
	halted := watch("w-halted", "weversejp", nil)
	notify := watch("w-notify", "weversejp", func(s *domain.WatchSpec) { s.Mode = domain.PolicyModeNotify })
	p.UpdateWatches([]state.WatchRecord{booked, paused, stand, disabled, halted, notify})
	p.SetHalted(map[string]string{"w-halted": "acct-1"})
	got, ok := p.NextDue(t0)
	if !ok || got.Spec.WatchID != "w-notify" {
		t.Fatalf("NextDue = %v,%v want w-notify (NOTIFY polls, never promotes)", got.Spec.WatchID, ok)
	}
	// In-flight reservation excludes it; clearing restores.
	if !p.MarkInFlight("w-notify") || p.MarkInFlight("w-notify") {
		t.Fatal("MarkInFlight double-reserve")
	}
	if _, ok := p.NextDue(t0); ok {
		t.Fatal("in-flight watch still due")
	}
	p.ClearInFlight("w-notify")
	if _, ok := p.NextDue(t0); !ok {
		t.Fatal("cleared watch not due")
	}
}

func TestPlannerCadenceCoalescesAndPreheat(t *testing.T) {
	p := planner.New(nil)
	w := watch("w1", "weversejp", func(s *domain.WatchSpec) {
		s.PollIntervalSeconds = 60
		s.MinIntervalSeconds = 10
		s.PreheatSeconds = 300
		s.PreheatIntervalSecs = 5 // below min floor -> effective 10s in window
		s.FloorAt = t0.Add(120 * time.Second)
	})
	p.UpdateWatches([]state.WatchRecord{w})
	if _, ok := p.NextDue(t0); !ok {
		t.Fatal("first poll must be immediate")
	}
	p.MarkPolled("w1", t0)
	if _, ok := p.NextDue(t0.Add(9 * time.Second)); ok {
		t.Fatal("due inside preheat effective interval (10s floor)")
	}
	if _, ok := p.NextDue(t0.Add(10 * time.Second)); !ok {
		t.Fatal("not due at preheat effective interval")
	}
	// Far outside preheat: normal 60s cadence, missed ticks coalesce
	// to a single due (Due returns it once).
	p.MarkPolled("w1", t0.Add(time.Hour))
	if _, ok := p.NextDue(t0.Add(time.Hour + 59*time.Second)); ok {
		t.Fatal("due inside normal cadence")
	}
	if due := p.Due(t0.Add(2*time.Hour), 4); len(due) != 1 {
		t.Fatalf("coalesced Due len = %d want 1", len(due))
	}
	if wake := p.NextWake(t0.Add(time.Hour + 30*time.Second)); wake != 30*time.Second {
		t.Fatalf("NextWake = %v want 30s", wake)
	}
}

func TestPlannerProviderFloorAndOrphanPriority(t *testing.T) {
	p := planner.New(nil)
	a := watch("w-a", "weversejp", func(s *domain.WatchSpec) { s.MinIntervalSeconds = 30 })
	b := watch("w-b", "weversejp", func(s *domain.WatchSpec) { s.MinIntervalSeconds = 30 })
	c := watch("w-c", "other", nil)
	p.UpdateWatches([]state.WatchRecord{a, b, c})
	// One same-provider watch per tick under a positive floor.
	due := p.Due(t0, 4)
	if len(due) != 2 {
		t.Fatalf("Due = %d watches want 2 (one weversejp + other)", len(due))
	}
	p.MarkPolled("w-a", t0)
	if _, ok := p.NextDue(t0.Add(10 * time.Second)); !ok {
		t.Fatal("other provider should still be due")
	}
	p.MarkPolled("w-c", t0.Add(10*time.Second))
	if got, ok := p.NextDue(t0.Add(29 * time.Second)); ok {
		t.Fatalf("w-b due inside provider floor: %v", got.Spec.WatchID)
	}
	// Orphan outranks cadence/floor but not halted.
	p.UpdateOrphans([]state.RunRecord{{RunID: "run-orphan", WatchID: "w-b"}})
	got, ok := p.NextDue(t0.Add(11 * time.Second))
	if !ok || got.Spec.WatchID != "w-b" {
		t.Fatalf("orphan NextDue = %v,%v want w-b", got.Spec.WatchID, ok)
	}
	if orphan, ok := p.OrphanFor("w-b"); !ok || orphan.RunID != "run-orphan" {
		t.Fatalf("OrphanFor = %+v,%v", orphan, ok)
	}
	p.SetHalted(map[string]string{"w-b": "acct-1"})
	if got, ok := p.NextDue(t0.Add(11 * time.Second)); ok && got.Spec.WatchID == "w-b" {
		t.Fatal("halted orphan watch due")
	}
}

func TestPlannerWindowAndInvalidMode(t *testing.T) {
	p := planner.New(nil)
	w := watch("w1", "weversejp", func(s *domain.WatchSpec) {
		s.Window = &domain.ScheduleWindow{StartUTC: t0.Add(time.Hour), EndUTC: t0.Add(2 * time.Hour)}
	})
	bad := watch("w-bad", "weversejp", func(s *domain.WatchSpec) { s.Mode = domain.PolicyMode("BOGUS") })
	p.UpdateWatches([]state.WatchRecord{w, bad})
	if _, ok := p.NextDue(t0); ok {
		t.Fatal("due before window / invalid mode due")
	}
	if _, ok := p.NextDue(t0.Add(90 * time.Minute)); !ok {
		t.Fatal("not due inside window")
	}
	if _, ok := p.NextDue(t0.Add(2 * time.Hour)); ok {
		t.Fatal("due at window end (exclusive)")
	}
}

func TestPlannerOrphanRetryFloor(t *testing.T) {
	p := planner.New(nil)
	w := watch("w-orphan", "weversejp", func(s *domain.WatchSpec) { s.MinIntervalSeconds = 30 })
	p.UpdateWatches([]state.WatchRecord{w})
	p.UpdateOrphans([]state.RunRecord{{RunID: "run-orphan", WatchID: "w-orphan"}})
	// First orphan attempt is immediate despite cadence/floor.
	if _, ok := p.NextDue(t0); !ok {
		t.Fatal("first orphan attempt not due")
	}
	p.MarkPolled("w-orphan", t0)
	// A failing orphan promote does not hot-loop: retry waits
	// max(min-interval, OrphanRetryFloor).
	if _, ok := p.NextDue(t0.Add(29 * time.Second)); ok {
		t.Fatal("orphan retry due inside retry floor")
	}
	if wake := p.NextWake(t0.Add(10 * time.Second)); wake != 20*time.Second {
		t.Fatalf("orphan NextWake = %v want 20s", wake)
	}
	if _, ok := p.NextDue(t0.Add(30 * time.Second)); !ok {
		t.Fatal("orphan retry not due at retry floor")
	}
}
