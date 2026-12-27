// Package watchdog is the coordinator's periodic sweep loop
// (PLAN.md Rev 7, T3.1; B16, #7, #9, #11). It composes store
// sweeps that each own their invariants; the watchdog owns only
// cadence, ordering, and error isolation:
//
//   - SweepExpiredLeases: dual-clock (wall + monotonic) expiry with
//     the NTP sync gate (O3); eligible saga runs orphan, never
//     silently terminalize.
//   - ExpireOverduePauses: the run pause cap. A pause's
//     hard_deadline is immutable once opened (now + remaining
//     max_total_pause_ms - total_paused_ms) and heartbeats never
//     extend it (#7); expiry accumulates exactly the capped wait
//     into total_paused_ms and records the single coordinator
//     ObserveHumanWait. G0: a needs_human run with zero unresolved
//     once steps then expires (NOTICE, unblocking the account);
//     with an unresolved once step it stays needs_human (LOUD).
//     Total paused time can therefore never exceed the run's cap,
//     and expiry never auto-resumes.
//   - ExpireApprovals / ExpireBudgetReservations: TTL sweeps
//     (budgets settle expired_assumed_full, so unreconciled spend
//     keeps counting).
//   - AlertStaleChangerLeases: daily-deduped LOUD for a changer
//     lease held too long; never reclaims (owner intervention).
//   - RunRetention on a persisted watchdog_cursors cadence (#9,
//     #11), marked only after success so a failed tick retries on
//     the next tick instead of waiting out the interval.
//
// One sweep failing never blocks the others: TickOnce runs all of
// them and joins the errors. In particular an unsynced clock fails
// the clock-gated sweeps closed (store-enforced) while retention
// still runs on retain_until stamps.
package watchdog

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/store"
)

// RetentionCursorKey is the watchdog_cursors key holding the last
// successful retention run.
const RetentionCursorKey = "retention_last_run"

// Defaults for zero/negative Config fields. TickInterval 15s keeps
// orphan/pause-expiry latency well under the 30s/60s lease TTLs
// without fsync churn (each sweep is a FULL-sync write tx).
const (
	DefaultTickInterval       = 15 * time.Second
	DefaultRetentionInterval  = time.Hour
	DefaultChangerAlertAfter  = 30 * time.Minute
	DefaultRetentionBatchSize = 200
)

// Config is the watchdog cadence (PLAN T3.1). Zero or negative
// fields take the Default* values; there is deliberately no
// "disable" value — a coordinator without sweeps wedges leases,
// pauses, and retention, so disabling is a wiring decision
// (coord.Config.DisableBackgroundLoops), not a cadence value.
type Config struct {
	TickInterval       time.Duration
	RetentionInterval  time.Duration
	ChangerAlertAfter  time.Duration
	RetentionBatchSize int
}

func (c Config) withDefaults() Config {
	if c.TickInterval <= 0 {
		c.TickInterval = DefaultTickInterval
	}
	if c.RetentionInterval <= 0 {
		c.RetentionInterval = DefaultRetentionInterval
	}
	if c.ChangerAlertAfter <= 0 {
		c.ChangerAlertAfter = DefaultChangerAlertAfter
	}
	if c.RetentionBatchSize <= 0 {
		c.RetentionBatchSize = DefaultRetentionBatchSize
	}
	return c
}

// TickReport is one TickOnce outcome, for logging and tests. ID
// slices are nil when nothing was swept.
type TickReport struct {
	StartedAt          time.Time
	OrphanedRunIDs     []string
	ExpiredPauseIDs    []string
	ApprovalsExpired   int
	BudgetsExpired     int
	ChangerAlerts      int
	RetentionRan       bool
	Retention          store.RetentionReport
	OutboxPending      int64
	OutboxPendingKnown bool
}

// Watchdog runs the sweeps against one store. TickOnce calls are
// serialized internally, so Run plus a manual TickOnce (doctor,
// tests) cannot overlap sweeps.
type Watchdog struct {
	cfg     Config
	st      *store.Store
	clock   domain.Clock
	metrics *obs.Metrics // may be nil; obs methods are nil-safe
	logger  *slog.Logger

	mu sync.Mutex
}

// New wires a Watchdog. A nil clock defaults to domain.RealClock
// and a nil logger to discard; the clock is only for report/log
// timestamps — all sweep math uses the store's clock, the single
// authoritative coordinator clock (#9). A nil store is not
// defaultable: TickOnce and Run return an error.
func New(cfg Config, st *store.Store, clk domain.Clock, metrics *obs.Metrics, logger *slog.Logger) *Watchdog {
	if clk == nil {
		clk = domain.RealClock{}
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Watchdog{
		cfg: cfg.withDefaults(), st: st, clock: clk,
		metrics: metrics, logger: logger,
	}
}

// Config returns the effective (defaulted) configuration.
func (w *Watchdog) Config() Config { return w.cfg }

// TickOnce runs every sweep once, in dependency order (leases
// before pauses before approvals/budgets, alerts, retention last
// so rows settled by this tick are retention-visible next tick),
// and returns the joined sweep errors. A failing sweep never
// skips the rest.
func (w *Watchdog) TickOnce(ctx context.Context) (TickReport, error) {
	if w.st == nil {
		return TickReport{}, errors.New("watchdog: no store")
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	report := TickReport{StartedAt: w.clock.Now().UTC()}
	var errs []error
	step := func(name string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("watchdog: %s: %w", name, err))
		}
	}

	orphaned, err := w.st.SweepExpiredLeases(ctx)
	report.OrphanedRunIDs = orphaned
	step("sweep expired leases", err)

	expiredPauses, err := w.st.ExpireOverduePauses(ctx)
	report.ExpiredPauseIDs = expiredPauses
	step("expire overdue pauses", err)

	// G1: gate episode/stage/claim expiry sweep.
	step("sweep gate episodes", w.st.SweepGateEpisodes(ctx))

	report.ApprovalsExpired, err = w.st.ExpireApprovals(ctx)
	step("expire approvals", err)

	report.BudgetsExpired, err = w.st.ExpireBudgetReservations(ctx)
	step("expire budget reservations", err)

	report.ChangerAlerts, err = w.st.AlertStaleChangerLeases(ctx, w.cfg.ChangerAlertAfter)
	step("alert stale changer leases", err)

	step("retention", w.runRetentionIfDue(ctx, &report))

	if pending, err := w.st.CountPendingOutbox(ctx); err == nil {
		report.OutboxPending = pending
		report.OutboxPendingKnown = true
		w.metrics.SetOutboxPending(pending)
	} else {
		step("count pending outbox", err)
	}

	if len(report.OrphanedRunIDs) > 0 || len(report.ExpiredPauseIDs) > 0 ||
		report.ApprovalsExpired > 0 || report.BudgetsExpired > 0 ||
		report.ChangerAlerts > 0 || report.RetentionRan {
		w.logger.Info("watchdog: tick swept",
			"orphaned_runs", len(report.OrphanedRunIDs),
			"expired_pauses", len(report.ExpiredPauseIDs),
			"approvals_expired", report.ApprovalsExpired,
			"budgets_expired", report.BudgetsExpired,
			"changer_alerts", report.ChangerAlerts,
			"retention_ran", report.RetentionRan,
			"outbox_pending", report.OutboxPending)
	}
	return report, errors.Join(errs...)
}

// maxRetentionBatches bounds one tick's retention work.
// RunRetention caps each step at RetentionBatchSize, so a tick
// deletes at most maxRetentionBatches*RetentionBatchSize rows per
// table class; a larger backlog leaves the cursor unmarked and
// drains on the next tick (15s) instead of holding one long tick.
const maxRetentionBatches = 50

// runRetentionIfDue drains retention when the persisted cursor
// says the interval has elapsed, marking the cursor only after a
// batch reports all zeros (backlog empty). A failed batch leaves
// the cursor unmarked, so the next tick retries.
func (w *Watchdog) runRetentionIfDue(ctx context.Context, report *TickReport) error {
	due, err := w.st.WatchdogCursorDue(ctx, RetentionCursorKey, w.cfg.RetentionInterval)
	if err != nil {
		return err
	}
	if !due {
		return nil
	}
	report.RetentionRan = true
	for batch := 0; batch < maxRetentionBatches; batch++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		retention, err := w.st.RunRetention(ctx, w.cfg.RetentionBatchSize)
		if err != nil {
			return err
		}
		report.Retention.IdemDeleted += retention.IdemDeleted
		report.Retention.ObsDeleted += retention.ObsDeleted
		report.Retention.BudgetsDeleted += retention.BudgetsDeleted
		report.Retention.RunsDeleted += retention.RunsDeleted
		report.Retention.OutboxScrubbed += retention.OutboxScrubbed
		report.Retention.OutboxDeleted += retention.OutboxDeleted
		report.Retention.AuditDeleted += retention.AuditDeleted
		if retention == (store.RetentionReport{}) {
			return w.st.MarkWatchdogCursor(ctx, RetentionCursorKey)
		}
	}
	w.logger.Info("watchdog: retention backlog remains, cursor left due",
		"batches", maxRetentionBatches, "batch_size", w.cfg.RetentionBatchSize)
	return nil
}

// Run ticks immediately, then every TickInterval, until ctx is
// cancelled, returning nil on graceful shutdown. Tick errors are
// logged and the loop continues: a transient store failure must
// not kill the only sweep path. A nil store is fatal wiring.
func (w *Watchdog) Run(ctx context.Context) error {
	if w.st == nil {
		return errors.New("watchdog: no store")
	}
	ticker := time.NewTicker(w.cfg.TickInterval)
	defer ticker.Stop()
	for {
		if _, err := w.TickOnce(ctx); err != nil && ctx.Err() == nil {
			w.logger.Warn("watchdog: tick failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
