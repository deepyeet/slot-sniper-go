// Package policy is the pure policy evaluator of PLAN.md Rev 7 task
// T1.4 (B10, B11, O4, O5, R4-2). It imports only internal/domain and
// the standard library: no config/TOML, no store, no clock reads, no
// I/O. Every input is a value constructed by the caller (on the
// coordinator from store records for Evaluate, from the executor's
// last-acked active policy for EvaluatePartition), so each decision
// is a deterministic function of its input and the decision tables
// below can be tested exhaustively.
//
// Fail-closed rule: any input outside the enumerated valid set
// (unknown PolicyMode, unknown gate, corrupt counters) resolves to
// the most restrictive outcome the table allows, never to Allowed.
package policy

import (
	"time"

	"slot-sniper/internal/domain"
)

// EvalInput is constructed EXCLUSIVELY on the coordinator from store
// records (O5); executors never supply these fields for a
// coordinator decision. The one exception is EvaluatePartition,
// which constructs an EvalInput locally from the last-acked active
// policy (see partition.go).
type EvalInput struct {
	Now                   time.Time
	WatchMode             domain.PolicyMode
	AlertOnly             bool
	Terms                 domain.TermsRecord
	ActionIsDestruct      bool
	GlobalAllowChangeRisk bool // hard kill-switch (R3-6)
	WatchAllowChangeRisk  bool // effective = GlobalAllowChangeRisk && WatchAllowChangeRisk
	HasChangerLease       bool // from coordinator changer_leases table
	HasDeletePermit       bool // from coordinator delete_permits table
	TargetBetter          bool // computed via domain.IsStrictlyBetter from coordinator observations
	FreshReadAge          time.Duration
	Gate                  domain.GateKind
}

// Decision is the outcome of Evaluate or EvaluatePartition.
//
// EffectiveMode is the mode that governs after the alert-only
// override and the terms-freshness cap, reported on every row
// (including gate and destructive blocks) so callers can bind it
// into approval preimages and audit records. It never by itself
// authorizes anything: Allowed is the only authorization bit, and
// RequiresAsk is set only on the ASK row of Evaluate (a partitioned
// executor cannot ask, so EvaluatePartition never sets it).
type Decision struct {
	EffectiveMode domain.PolicyMode
	Allowed       bool
	RequiresHuman bool
	RequiresAsk   bool
	Reason        domain.FailureKind
}

// maxFreshReadAge bounds the held-state re-read age for a
// destructive change (PLAN.md Rev 7 T1.4 row 4).
const maxFreshReadAge = 15 * time.Second

// Evaluate applies the exhaustive 6-row priority table of PLAN.md
// Rev 7 T1.4 (R5-3), top to bottom:
//
//  1. Gate != GateNone: blocked, RequiresHuman, FailureGateTriggered.
//     An unknown gate value is != GateNone and lands here.
//  2. AlertOnly or WatchMode == NOTIFY: EffectiveMode NOTIFY,
//     blocked, FailurePolicyBlocked. An unknown WatchMode is treated
//     as NOTIFY here (fail closed; validated policies never carry
//     one, but a corrupt input must not fall through to AUTO).
//  3. Terms freshness cap: stale/missing/unclear/future/over-age
//     terms cap AUTO to ASK; ASK stays ASK.
//  4. Destructive change predicate: all six conditions required
//     (global and watch change-risk, changer lease, delete permit,
//     strictly-better target, fresh re-read age in [0, 15s]);
//     any failure blocks with FailurePolicyBlocked, before the ASK
//     row, so a blocked destructive action never becomes an ask.
//  5. EffectiveMode ASK: not allowed, RequiresAsk, FailureNone.
//  6. EffectiveMode AUTO: allowed, FailureNone.
func Evaluate(in EvalInput) Decision {
	effective := effectiveMode(in)

	// Row 1: any gate (including an unrecognized one) needs a human.
	if in.Gate != domain.GateNone {
		return Decision{
			EffectiveMode: effective,
			RequiresHuman: true,
			Reason:        domain.FailureGateTriggered,
		}
	}

	// Row 2: alert-only / NOTIFY (and unknown modes, via
	// effectiveMode) never act.
	if effective == domain.PolicyModeNotify {
		return Decision{
			EffectiveMode: domain.PolicyModeNotify,
			Reason:        domain.FailurePolicyBlocked,
		}
	}

	// Row 4 (row 3 is the cap inside effectiveMode): destructive
	// actions need every predicate; checked before the ASK row.
	if in.ActionIsDestruct && !destructiveAllowed(in) {
		return Decision{
			EffectiveMode: effective,
			Reason:        domain.FailurePolicyBlocked,
		}
	}

	// Rows 5 and 6.
	if effective == domain.PolicyModeAsk {
		return Decision{
			EffectiveMode: domain.PolicyModeAsk,
			RequiresAsk:   true,
			Reason:        domain.FailureNone,
		}
	}
	return Decision{
		EffectiveMode: domain.PolicyModeAuto,
		Allowed:       true,
		Reason:        domain.FailureNone,
	}
}

// effectiveMode computes rows 2 and 3: the alert-only/NOTIFY
// override, then the terms-freshness cap of AUTO to ASK. Unknown
// modes normalize to NOTIFY.
func effectiveMode(in EvalInput) domain.PolicyMode {
	if in.AlertOnly {
		return domain.PolicyModeNotify
	}
	switch in.WatchMode {
	case domain.PolicyModeAuto:
		if !termsFresh(in.Terms, in.Now) {
			return domain.PolicyModeAsk
		}
		return domain.PolicyModeAuto
	case domain.PolicyModeAsk:
		return domain.PolicyModeAsk
	default: // NOTIFY and any unknown mode.
		return domain.PolicyModeNotify
	}
}

// termsFresh reports whether the terms record is clear and reviewed
// within MaxAgeDays of now. A zero or future ReviewedAt, a
// non-positive MaxAgeDays, or a non-clear posture (including an
// unknown one) is never fresh. Age exactly MaxAgeDays is fresh;
// any amount beyond is stale. The comparison is overflow-safe for
// arbitrarily large MaxAgeDays, which domain.Validate does not
// bound: time.Duration(MaxAgeDays)*24h would wrap for
// MaxAgeDays > ~106751 and could flip a fresh record stale or,
// worse, a stale record fresh.
func termsFresh(terms domain.TermsRecord, now time.Time) bool {
	if terms.Posture != domain.TermsClear {
		return false
	}
	if terms.ReviewedAt.IsZero() || terms.ReviewedAt.After(now) {
		return false
	}
	if terms.MaxAgeDays <= 0 {
		return false
	}
	// Compare in Unix seconds so neither the cap nor the age can
	// overflow a time.Duration (~292 years): a cap beyond any
	// representable age is fresh, and the nanosecond remainder
	// decides the exact-boundary case.
	if int64(terms.MaxAgeDays) > (1<<62)/(24*60*60) {
		return true
	}
	capSeconds := int64(terms.MaxAgeDays) * 24 * 60 * 60
	ageSeconds := now.Unix() - terms.ReviewedAt.Unix() // >= 0 here.
	if ageSeconds != capSeconds {
		return ageSeconds < capSeconds
	}
	return now.Nanosecond() <= terms.ReviewedAt.Nanosecond()
}

// destructiveAllowed is row 4's six-condition predicate. The fresh
// re-read age must lie in [0, 15s] inclusive; a negative age (clock
// skew or corrupt input) fails.
func destructiveAllowed(in EvalInput) bool {
	return in.GlobalAllowChangeRisk &&
		in.WatchAllowChangeRisk &&
		in.HasChangerLease &&
		in.HasDeletePermit &&
		in.TargetBetter &&
		in.FreshReadAge >= 0 &&
		in.FreshReadAge <= maxFreshReadAge
}
