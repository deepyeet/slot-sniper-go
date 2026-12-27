package store

// Email-code relay lease binding (route #43, review B1
// 2026-12-22): a code-relay request's run/hold/watch shape
// alone authorizes nothing. ValidateCodeRelayLease re-validates
// the full fencing token against coordinator records inside
// one BEGIN IMMEDIATE transaction — lease holder, generation,
// saga phase, active run, wall expiry, executor
// active/account/provider binding, watch enabled+watching,
// and the active-policy watch spec (enabled, AUTO mode,
// not alert-only, no change risk, identity secret_ref
// present) — so a fabricated lease/run/hold, a polling-phase
// or expired lease, a disabled/observe watch, or a narrowed
// executor all fail closed before any mailbox is touched.
// It writes nothing; the write transaction is for the same
// serialized, in-tx re-verification every saga route gets
// (R4-6), not for an effect.

import (
	"context"
	"database/sql"
	"fmt"

	"slot-sniper/internal/domain"
)

// ValidateCodeRelayLease reports whether nodeID currently
// holds the saga lease (leaseID, gen) for runID on watchID
// and the watch is in a standing-book posture that may relay
// an email code. Errors are the existing store sentinels
// (ErrLeaseNotFound/ErrLeaseFenced/ErrLeaseExpired,
// ErrWatchNotWatching, ErrPolicyBlocked,
// ErrExecutorNotAuthorized, ErrClockUnsynced); the RPC layer
// maps binding failures to a generic 403 so a caller cannot
// oracle which predicate failed.
func (s *Store) ValidateCodeRelayLease(ctx context.Context, nodeID, leaseID string, gen int64, runID, watchID string) error {
	if nodeID == "" || leaseID == "" || gen <= 0 || runID == "" || watchID == "" {
		return fmt.Errorf("%w: nodeID, leaseID, gen, runID and watchID required", ErrInvalidLeaseRequest)
	}
	if err := s.checkClockSync(); err != nil {
		return err
	}
	nowMS := s.nowMS()
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		lease, watch, run, err := requireSagaLease(ctx, tx, nodeID, leaseID, gen, runID, nowMS)
		if err != nil {
			return err
		}
		if lease.WatchID != watchID || run.WatchID != watchID {
			return ErrLeaseFenced
		}
		if run.RunKind != domain.RunKindBook || run.Status != domain.StatusRunning {
			return fmt.Errorf("%w: code relay requires a running book run", ErrLeaseFenced)
		}
		if err := requireWatchWatching(watch); err != nil {
			return err
		}
		active, err := loadActivePolicy(ctx, tx)
		if err != nil {
			return err
		}
		spec, err := activeWatchSpec(active, watch)
		if err != nil {
			return err
		}
		// Standing-book posture only: an observe/notify or
		// ask-first watch, an alert-only watch, a change-risk
		// watch, or a watch with no identity secret_ref may
		// never relay a booking code. (The email ref itself
		// is owner-scope-checked provider-side; the generic
		// watch spec carries the identity ref.)
		if spec.Mode != domain.PolicyModeAuto || spec.AlertOnly || spec.AllowChangeRisk {
			return fmt.Errorf("%w: watch is not in standing-book posture", ErrPolicyBlocked)
		}
		if spec.SecretRef == "" || spec.SecretRef.Validate() != nil {
			return fmt.Errorf("%w: watch has no identity secret_ref", ErrPolicyBlocked)
		}
		return nil
	})
}
