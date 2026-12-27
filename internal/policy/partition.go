package policy

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"slot-sniper/internal/domain"
)

// PartitionInput carries everything a partitioned executor may use
// to decide whether it can book without the coordinator (O4/B10).
// All elapsed-time fields are monotonic: wall-clock time on the
// executor is never trusted for lease or policy-age math.
type PartitionInput struct {
	ActionIsDestruct     bool
	HasActiveSagaLease   bool
	BeforeLocalHardFence bool          // monotonic time.Now() < mono_send + lease_ttl - drift - safety (O4!)
	MonoElapsedSinceAck  time.Duration // monotonic elapsed since coordinator-anchored ack (O4/B10!)
	EstCoordNow          time.Time     // last_coord_now + mono_elapsed
	PartitionTTL         time.Duration
	LastAckedPolicy      *domain.PolicySpec
	WatchID              string
	HeldReReadFresh      bool
	LocalQuotaUsed       int64
	PartitionQuotaCap    int64
}

// EvaluatePartition applies the exhaustive 6-row priority table of
// PLAN.md Rev 7 T1.4 (R5-3), top to bottom:
//
//  1. Destructive actions NEVER run partitioned:
//     FailurePolicyBlocked.
//  2. No active saga lease, or past the local hard fence:
//     FailureDeadlineExceeded. Partition booking can never outlive
//     the lease that authorized it; cold-starting partitioned has
//     no lease and never books.
//  3. No last-acked policy, negative monotonic elapsed, or elapsed
//     beyond PartitionTTL (equality still passes):
//     FailurePolicyBlocked. LastAckedPolicy must be the last acked
//     ACTIVE policy body, never a pending_ack_all body, or a
//     not-yet-ack-all floor lowering could authorize partitioned
//     booking early; persisting only the active body is the
//     executor's obligation (execnode), this function cannot tell
//     the two apart.
//  4. Local quota exhausted (used >= cap; a negative used count is
//     corrupt state and also fails here): FailureBudgetExceeded.
//  5. Held state not freshly re-read: FailurePolicyBlocked.
//  6. Look up the watch and its provider terms in LastAckedPolicy
//     and run Evaluate at EstCoordNow; allow ONLY if the result is
//     AUTO and Allowed. Every other outcome — ASK, NOTIFY,
//     alert-only, stale terms, missing terms entry, unknown or
//     disabled or duplicated watch — blocks with
//     FailurePolicyBlocked and RequiresAsk=false: a partitioned
//     executor cannot ask, so an ASK outcome is a block, not a
//     prompt.
//
// Rows 1-5 report EffectiveMode NOTIFY (nothing may act); row 6
// reports the evaluated mode.
func EvaluatePartition(in PartitionInput) Decision {
	blocked := func(reason domain.FailureKind) Decision {
		return Decision{EffectiveMode: domain.PolicyModeNotify, Reason: reason}
	}

	// Row 1.
	if in.ActionIsDestruct {
		return blocked(domain.FailurePolicyBlocked)
	}
	// Row 2.
	if !in.HasActiveSagaLease || !in.BeforeLocalHardFence {
		return blocked(domain.FailureDeadlineExceeded)
	}
	// Row 3.
	if in.LastAckedPolicy == nil || in.MonoElapsedSinceAck < 0 ||
		in.MonoElapsedSinceAck > in.PartitionTTL {
		return blocked(domain.FailurePolicyBlocked)
	}
	// Row 4.
	if in.LocalQuotaUsed < 0 || in.LocalQuotaUsed >= in.PartitionQuotaCap {
		return blocked(domain.FailureBudgetExceeded)
	}
	// Row 5.
	if !in.HeldReReadFresh {
		return blocked(domain.FailurePolicyBlocked)
	}

	// Row 6. Exactly one enabled watch may match; zero matches
	// (unknown or disabled watch) and duplicate matches (corrupt
	// policy body) both fail closed. A missing terms entry yields
	// the zero TermsRecord, whose posture is not clear, so
	// Evaluate caps AUTO to ASK and the allow test below fails.
	var watch *domain.WatchSpec
	for i := range in.LastAckedPolicy.Watches {
		candidate := &in.LastAckedPolicy.Watches[i]
		if candidate.WatchID != in.WatchID {
			continue
		}
		if watch != nil {
			return blocked(domain.FailurePolicyBlocked)
		}
		watch = candidate
	}
	if watch == nil || !watch.Enabled {
		return blocked(domain.FailurePolicyBlocked)
	}
	d := Evaluate(EvalInput{
		Now:                   in.EstCoordNow,
		WatchMode:             watch.Mode,
		AlertOnly:             watch.AlertOnly,
		Terms:                 in.LastAckedPolicy.Terms[watch.Provider],
		ActionIsDestruct:      false, // row 1 already excluded destructive actions
		GlobalAllowChangeRisk: in.LastAckedPolicy.GlobalAllowChangeRisk,
		WatchAllowChangeRisk:  watch.AllowChangeRisk,
		Gate:                  domain.GateNone,
	})
	if d.EffectiveMode == domain.PolicyModeAuto && d.Allowed {
		return Decision{
			EffectiveMode: domain.PolicyModeAuto,
			Allowed:       true,
			Reason:        domain.FailureNone,
		}
	}
	return Decision{
		EffectiveMode: d.EffectiveMode,
		Reason:        domain.FailurePolicyBlocked,
	}
}

// ValidatePartitionQuotas reports whether the partition quota caps
// in p are coherent: for every watch with a positive
// GlobalQuotaCap, the sum of PartitionQuotaCap over the executors
// eligible to serve that watch (account named or sole wildcard,
// and the watch's provider allowed) must not exceed the watch's
// GlobalQuotaCap. A zero GlobalQuotaCap is unlimited and skips the
// sum check, matching domain.PolicySpec.Validate, whose per-watch
// rule this mirrors exactly so the two never disagree; this
// function exists so callers that only need the quota invariant
// (config load, executor registration) do not have to run full
// policy validation. It does not replace Validate: structural
// problems outside the quota fields are Validate's job.
//
// A nil policy, a negative GlobalQuotaCap, or a negative
// PartitionQuotaCap on any executor is an error, and the
// sum is overflow-guarded: owner-supplied int64 caps must fail
// closed, never wrap to a small passing sum. Errors name field
// paths and indexes only, never account, provider, or node values,
// matching domain's convention.
func ValidatePartitionQuotas(p *domain.PolicySpec) error {
	if p == nil {
		return errors.New("policy: invalid partition quotas: nil PolicySpec")
	}
	for _, executor := range p.Executors {
		if executor.PartitionQuotaCap < 0 {
			return errors.New("policy: invalid partition quotas: executors partition_quota_cap must be non-negative")
		}
	}
	for i := range p.Watches {
		watch := &p.Watches[i]
		if watch.GlobalQuotaCap < 0 {
			return fmt.Errorf("policy: invalid partition quotas: watches[%d].global_quota_cap must be non-negative", i)
		}
		if watch.GlobalQuotaCap == 0 {
			continue // unlimited
		}
		var sum int64
		for _, executor := range p.Executors {
			if !executorServes(executor, watch) {
				continue
			}
			if executor.PartitionQuotaCap > watch.GlobalQuotaCap-sum {
				return fmt.Errorf("policy: invalid partition quotas: watches[%d] sum of eligible executors' partition_quota_cap exceeds global_quota_cap", i)
			}
			sum += executor.PartitionQuotaCap
		}
	}
	return nil
}

// executorServes mirrors domain's eligibility rule: the executor's
// account list names the watch's account or is the sole wildcard,
// and its provider list contains the watch's provider. (A mixed
// ["*", account] list is rejected by domain.Validate; here any "*"
// entry counts as wildcard, as in domain, so an unvalidated body
// is judged by the same eligibility either way.)
func executorServes(executor domain.ExecutorPolicy, watch *domain.WatchSpec) bool {
	accountOK := false
	for _, account := range executor.Accounts {
		if account == "*" || account == watch.AccountID {
			accountOK = true
			break
		}
	}
	if !accountOK {
		return false
	}
	return slices.Contains(executor.Providers, watch.Provider)
}
