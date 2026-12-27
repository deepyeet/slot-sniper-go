// Package notify is the coordinator outbox dispatcher (PLAN.md
// Rev 7, T3.1; B14, R3-11). The store enqueues outbox rows inside
// the same transaction as the state change they announce (R3-12);
// this package only claims, delivers, and marks — it imports
// domain/state/obs and never store, so the OutboxStore interface
// below is the whole seam (archtest-enforced).
//
// Delivery semantics are at-least-once with three dedupe layers:
//
//  1. Store: outbox.dedupe_key is UNIQUE and enqueue is INSERT OR
//     IGNORE, so one logical notification is one row (R5-5d).
//  2. Dispatcher: a bounded in-process set of delivered dedupe keys.
//     If delivery succeeds but MarkOutboxSent fails (or the process
//     is shutting down), the reclaimed row is marked sent without
//     re-delivering. Duplicate keys inside one claimed batch are
//     likewise delivered once and all marked sent. The set is
//     process-local: a crash loses it, which layer 3 covers.
//  3. Sink: WebhookSink sends Idempotency-Key: <dedupe_key>, so a
//     receiver can dedupe a redelivery after a dispatcher crash
//     between deliver and mark-sent.
//
// A failed delivery burns one attempt and reschedules with
// exponential backoff; the store dead-letters at MaxAttempts. A
// delivery interrupted by context cancellation burns NO attempt:
// shutdown must not march a row toward dead-letter.
package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/state"
)

// OutboxStore is the dispatcher's view of the coordinator store
// (PLAN T3.1 signatures, implemented by internal/store).
type OutboxStore interface {
	ClaimPendingOutbox(ctx context.Context, limit int, claimDur time.Duration) ([]state.OutboxRecord, error)
	MarkOutboxSent(ctx context.Context, outboxID string) error
	MarkOutboxRetryOrDeadLetter(ctx context.Context, outboxID string, nextRetry time.Time, maxAttempts int) error
	CountPendingOutbox(ctx context.Context) (int64, error)
}

// Sink delivers one outbox record. A nil error means the receiver
// accepted it; any error schedules a retry. Implementations must
// respect ctx cancellation and must be safe to call again with the
// same record after a crash (see package dedupe notes).
type Sink interface {
	Deliver(ctx context.Context, msg state.OutboxRecord) error
}

const (
	// MaxAttempts is the delivery attempt budget before the store
	// dead-letters a row (PLAN T3.1: dead-letter after 10).
	MaxAttempts = 10
	// DefaultBatchLimit is FlushPending's limit when limit <= 0.
	DefaultBatchLimit = 50
	// DefaultInterval is Run's tick when interval <= 0 (PLAN: 2s).
	DefaultInterval = 2 * time.Second

	// claimChunk bounds one ClaimPendingOutbox call. Delivery is
	// sequential with a per-message timeout, so the claim duration
	// must cover the whole chunk: claimChunk*deliverTimeout (100s)
	// stays under claimDuration (2m), and a crashed dispatcher's
	// rows become claimable again within claimDuration.
	claimChunk     = 10
	claimDuration  = 2 * time.Minute
	deliverTimeout = 10 * time.Second
	// markTimeout bounds the post-delivery mark calls, which run on
	// a cancellation-detached context so shutdown does not lose a
	// successful delivery's sent marking.
	markTimeout = 5 * time.Second

	backoffBase = 5 * time.Second
	backoffCap  = 30 * time.Minute

	// deliveredSetCap bounds the in-process dedupe set (FIFO
	// eviction). 4096 keys is far beyond any mark-sent failure
	// window; eviction only risks one redelivery, which the sink
	// idempotency key covers.
	deliveredSetCap = 4096
)

// Backoff returns the retry delay after a failed delivery whose
// record already carries attemptCount prior attempts: 5s doubling
// per attempt, capped at 30m. Deterministic (no jitter): there is
// exactly one dispatcher, so there is no thundering herd to break
// up, and deterministic delays keep retry timing auditable.
func Backoff(attemptCount int) time.Duration {
	if attemptCount < 0 {
		attemptCount = 0
	}
	delay := backoffBase
	for i := 0; i < attemptCount && delay < backoffCap; i++ {
		delay *= 2
	}
	if delay > backoffCap {
		delay = backoffCap
	}
	return delay
}

// Dispatcher claims pending outbox rows and delivers them to a
// Sink. Safe for concurrent FlushPending calls (claims are atomic
// in the store; the dedupe set is mutex-guarded), though coord runs
// exactly one Run loop.
type Dispatcher struct {
	store   OutboxStore
	sink    Sink
	clock   domain.Clock
	metrics *obs.Metrics // may be nil; obs methods are nil-safe
	logger  *slog.Logger

	mu        sync.Mutex
	delivered map[string]struct{}
	order     []string // FIFO eviction order for delivered
}

// NewDispatcher wires a Dispatcher. A nil sink defaults to
// NewLogSink(logger), a nil clock to domain.RealClock, a nil logger
// to discard. A nil store is not defaultable: FlushPending and Run
// return an error instead of silently dropping notifications.
func NewDispatcher(os OutboxStore, sink Sink, clk domain.Clock, metrics *obs.Metrics, logger *slog.Logger) *Dispatcher {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if sink == nil {
		sink = NewLogSink(logger)
	}
	if clk == nil {
		clk = domain.RealClock{}
	}
	return &Dispatcher{
		store: os, sink: sink, clock: clk, metrics: metrics, logger: logger,
		delivered: make(map[string]struct{}),
	}
}

// dedupeKeyOf is the dispatcher's dedupe identity for a record: the
// store dedupe key, falling back to the outbox ID for rows that
// somehow carry no key (each such row is then unique, never
// suppressed against another row).
func dedupeKeyOf(msg state.OutboxRecord) string {
	if msg.DedupeKey != "" {
		return msg.DedupeKey
	}
	return "outbox-id:" + msg.OutboxID
}

func (d *Dispatcher) alreadyDelivered(key string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.delivered[key]
	return ok
}

func (d *Dispatcher) rememberDelivered(key string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.delivered[key]; ok {
		return
	}
	d.delivered[key] = struct{}{}
	d.order = append(d.order, key)
	for len(d.order) > deliveredSetCap {
		delete(d.delivered, d.order[0])
		d.order = d.order[1:]
	}
}

// FlushPending delivers up to limit due pending rows (limit <= 0
// takes DefaultBatchLimit) and returns how many were marked sent,
// including dedupe-suppressed duplicates. Delivery failures are
// not FlushPending errors: they are logged, rescheduled with
// backoff (or dead-lettered by the store at MaxAttempts), and the
// flush continues with the next row. The returned error joins
// store failures only (claim/mark/count) and context cancellation.
func (d *Dispatcher) FlushPending(ctx context.Context, limit int) (int, error) {
	if d.store == nil {
		return 0, errors.New("notify: dispatcher has no outbox store")
	}
	if limit <= 0 {
		limit = DefaultBatchLimit
	}
	sent := 0
	var errs []error
	remaining := limit
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		chunk := claimChunk
		if remaining < chunk {
			chunk = remaining
		}
		claimed, err := d.store.ClaimPendingOutbox(ctx, chunk, claimDuration)
		if err != nil {
			errs = append(errs, fmt.Errorf("notify: claim pending outbox: %w", err))
			break
		}
		if len(claimed) == 0 {
			break
		}
		remaining -= len(claimed)
		for _, msg := range claimed {
			if err := ctx.Err(); err != nil {
				// Claimed but untouched: the claim expires and a
				// later flush redelivers. No attempt is burned.
				errs = append(errs, err)
				d.refreshPendingGauge(ctx)
				return sent, errors.Join(errs...)
			}
			ok, err := d.deliverOne(ctx, msg)
			if ok {
				sent++
			}
			if err != nil {
				errs = append(errs, err)
			}
		}
		if len(claimed) < chunk {
			break // store had fewer due rows than asked; drained
		}
	}
	d.refreshPendingGauge(ctx)
	return sent, errors.Join(errs...)
}

// deliverOne handles one claimed row. It reports whether the row
// was marked sent; a non-nil error is a store/mark failure (or ctx
// cancellation), never a plain delivery failure.
func (d *Dispatcher) deliverOne(ctx context.Context, msg state.OutboxRecord) (bool, error) {
	key := dedupeKeyOf(msg)
	if d.alreadyDelivered(key) {
		// Delivered earlier in this process but never marked sent
		// (mark failure, duplicate row, shutdown race). Suppress
		// the redelivery; just settle the row.
		d.logger.Debug("notify: suppressing duplicate outbox delivery",
			"outbox_id", msg.OutboxID, "dedupe_key", msg.DedupeKey, "kind", msg.Kind)
		if err := d.markSent(ctx, msg.OutboxID); err != nil {
			return false, err
		}
		return true, nil
	}

	deliverCtx, cancel := context.WithTimeout(ctx, deliverTimeout)
	err := d.sink.Deliver(deliverCtx, msg)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			// Shutdown interrupted delivery; the row stays claimed
			// until claim expiry and no attempt is burned.
			return false, ctx.Err()
		}
		nextRetry := d.clock.Now().Add(Backoff(msg.AttemptCount))
		d.logger.Warn("notify: outbox delivery failed, scheduling retry",
			"outbox_id", msg.OutboxID, "dedupe_key", msg.DedupeKey,
			"kind", msg.Kind, "severity", string(msg.Severity),
			"attempt", msg.AttemptCount+1, "max_attempts", MaxAttempts,
			"next_retry", nextRetry.Format(time.RFC3339), "error", err)
		markCtx, markCancel := detachedMarkContext(ctx)
		defer markCancel()
		if merr := d.store.MarkOutboxRetryOrDeadLetter(markCtx, msg.OutboxID, nextRetry, MaxAttempts); merr != nil {
			return false, fmt.Errorf("notify: mark outbox %s retry: %w", msg.OutboxID, merr)
		}
		return false, nil
	}

	// Remember BEFORE marking: if the mark fails, the reclaim is
	// dedupe-suppressed instead of redelivered.
	d.rememberDelivered(key)
	d.logger.Info("notify: outbox delivered",
		"outbox_id", msg.OutboxID, "dedupe_key", msg.DedupeKey,
		"watch_id", msg.WatchID, "kind", msg.Kind,
		"severity", string(msg.Severity), "attempt", msg.AttemptCount+1)
	if err := d.markSent(ctx, msg.OutboxID); err != nil {
		return false, err
	}
	return true, nil
}

func (d *Dispatcher) markSent(ctx context.Context, outboxID string) error {
	markCtx, cancel := detachedMarkContext(ctx)
	defer cancel()
	if err := d.store.MarkOutboxSent(markCtx, outboxID); err != nil {
		return fmt.Errorf("notify: mark outbox %s sent: %w", outboxID, err)
	}
	return nil
}

// detachedMarkContext keeps values from ctx but drops its
// cancellation, bounded by markTimeout: a delivery that already
// succeeded must be marked even while the process shuts down.
func detachedMarkContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), markTimeout)
}

func (d *Dispatcher) refreshPendingGauge(ctx context.Context) {
	countCtx, cancel := detachedMarkContext(ctx)
	defer cancel()
	if pending, err := d.store.CountPendingOutbox(countCtx); err == nil {
		d.metrics.SetOutboxPending(pending)
	} else {
		d.logger.Debug("notify: count pending outbox failed", "error", err)
	}
}

// Run flushes immediately, then every interval (<= 0 takes
// DefaultInterval), until ctx is cancelled, returning nil on
// graceful shutdown. Flush errors are logged and the loop
// continues: a store or sink outage must not kill the only
// notification path. A nil store is the one fatal wiring error.
func (d *Dispatcher) Run(ctx context.Context, interval time.Duration) error {
	if d.store == nil {
		return errors.New("notify: dispatcher has no outbox store")
	}
	if interval <= 0 {
		interval = DefaultInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if _, err := d.FlushPending(ctx, DefaultBatchLimit); err != nil && ctx.Err() == nil {
			d.logger.Warn("notify: outbox flush failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
