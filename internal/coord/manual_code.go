package coord

// Manual email-code relay: the operator is the mailbox reader.
//
// There is no automatic code source (docs/SIMPLE_RUNBOOK.md):
// the agent-mail connector redacts verification codes and the
// coordinator holds no mailbox credentials. So the executor's
// bound code request registers a pending needs_code here, the
// operator reads the code in their own mailbox and submits it
// once via `ctl code submit --code-stdin` (owner-only route),
// and the executor's next poll takes it exactly once.
//
// Binding is exact: run + hold + watch + slot + date must match
// the pending request the executor registered after coordinator
// lease re-validation. A code submitted for any other binding,
// after hold expiry, or twice is refused. Codes live in RAM
// only, never logged, never persisted; a coordinator restart
// inside a hold loses pending/submitted codes and the hold
// fails closed needs_code (same semantics as the mailbox
// broker's consumed registry).

import (
	"errors"
	"sync"
	"time"

	"slot-sniper/internal/rpc"
)

var (
	ErrManualCodeNoPending = errors.New("coord: no pending code request for binding")
	ErrManualCodeExpired   = errors.New("coord: code request expired")
	ErrManualCodeConflict  = errors.New("coord: code already submitted for binding")
	ErrManualCodeInvalid   = errors.New("coord: invalid code shape")
)

type manualCodeEntry struct {
	req       rpc.CodeRelayRequest
	code      string // RAM only; cleared on take/expiry
	submitted bool
	consumed  bool
	// attempt increments per reopen so help-notification
	// dedupe keys stay distinct across code retries.
	attempt int
	// notified is set only after the needs_code help outbox
	// enqueue succeeds (markNotified). Until then every poll
	// re-reports notify, so a transient enqueue failure
	// retries on the next poll instead of losing the wake-up.
	notified bool
}

type manualCodeRegistry struct {
	mu      sync.Mutex
	entries map[string]*manualCodeEntry // run\x00hold
}

func manualKey(runID, holdID string) string { return runID + "\x00" + holdID }

func (r *manualCodeRegistry) pruneLocked(now time.Time) {
	for k, e := range r.entries {
		if !now.Before(e.req.HoldExpiresAt) {
			e.code = ""
			delete(r.entries, k)
		}
	}
}

// noteRequest registers (or refreshes) the pending request for
// one executor poll. It reports whether the needs_code help
// notification still needs enqueueing for this attempt: true
// on first registration and on every later poll until the
// caller confirms a successful enqueue via markNotified. The
// caller retries with the same dedupe key, so a transient
// enqueue failure cannot lose the wake-up and a retry after
// an ambiguous failure cannot double-notify (the outbox
// insert is INSERT OR IGNORE on the dedupe key). A re-request
// after a code was consumed (saga retry after a rejected
// code) opens a fresh attempt for the same binding.
func (r *manualCodeRegistry) noteRequest(req rpc.CodeRelayRequest, now time.Time) (notify bool, attempt int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.entries == nil {
		r.entries = map[string]*manualCodeEntry{}
	}
	r.pruneLocked(now)
	k := manualKey(req.RunID, req.HoldID)
	e, ok := r.entries[k]
	attempt = 1
	if ok && e.consumed {
		// Previous code taken; saga is asking again (rejected
		// code retry). Fresh attempt, fresh notification.
		attempt = e.attempt + 1
		delete(r.entries, k)
		ok = false
	}
	if !ok {
		r.entries[k] = &manualCodeEntry{req: req, attempt: attempt}
		return true, attempt
	}
	// Same attempt polling again: keep any submitted code.
	// Notify again only if no enqueue has succeeded yet.
	e.req = req
	return !e.notified, e.attempt
}

// markNotified records that the needs_code help notification
// for this attempt was enqueued successfully, so later polls
// stop retrying. A stale attempt number (the binding already
// reopened as a fresh attempt) marks nothing.
func (r *manualCodeRegistry) markNotified(req rpc.CodeRelayRequest, attempt int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, ok := r.entries[manualKey(req.RunID, req.HoldID)]; ok && e.attempt == attempt {
		e.notified = true
	}
}

// submit stores the operator's code for an exact pending
// binding. First submission wins; a second before consumption
// conflicts rather than silently replacing a code the executor
// may already be about to take.
func (r *manualCodeRegistry) submit(req rpc.ManualCodeSubmitRequest, now time.Time) error {
	if !validManualCode(req.Code) {
		return ErrManualCodeInvalid
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)
	e, ok := r.entries[manualKey(req.RunID, req.HoldID)]
	if !ok {
		return ErrManualCodeNoPending
	}
	if e.req.WatchID != req.WatchID || e.req.SlotID != req.SlotID || e.req.Date != req.Date {
		return ErrManualCodeNoPending
	}
	if !now.Before(e.req.HoldExpiresAt) {
		e.code = ""
		delete(r.entries, manualKey(req.RunID, req.HoldID))
		return ErrManualCodeExpired
	}
	if e.submitted || e.consumed {
		return ErrManualCodeConflict
	}
	e.code = req.Code
	e.submitted = true
	return nil
}

// take returns and consumes the submitted code for the exact
// binding, once. The entry remains as a consumed tombstone
// until expiry so a replayed submit conflicts; a fresh executor
// request reopens the attempt (see noteRequest).
func (r *manualCodeRegistry) take(req rpc.CodeRelayRequest, now time.Time) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)
	e, ok := r.entries[manualKey(req.RunID, req.HoldID)]
	if !ok || !e.submitted || e.consumed {
		return "", false
	}
	if e.req.WatchID != req.WatchID || e.req.SlotID != req.SlotID || e.req.Date != req.Date {
		return "", false
	}
	code := e.code
	e.code = ""
	e.consumed = true
	return code, true
}

// pendingCount counts live attempts still waiting for a code
// (registered, not yet submitted/consumed, unexpired) for
// status/watch-gates.
func (r *manualCodeRegistry) pendingCount(now time.Time) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)
	var n int64
	for _, e := range r.entries {
		if !e.submitted && !e.consumed {
			n++
		}
	}
	return n
}

// validManualCode bounds the operator-submitted shape without
// assuming the unverified fixture format: 4-10 ASCII digits.
// Anything else (spaces, letters, a pasted sentence) is refused
// before it can reach the provider.
func validManualCode(code string) bool {
	if len(code) < 4 || len(code) > 10 {
		return false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}
