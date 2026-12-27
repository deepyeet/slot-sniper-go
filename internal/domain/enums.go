// Package domain holds the closed, stdlib-only vocabulary shared by every
// other package: failure/gate kinds, run statuses, tiers, and the other
// typed enums safety gates switch on.
//
// Design rule (spike lesson #1): safety gates switch exhaustively on these
// typed values and never parse prose.
//
// Decode policy is split by where a value comes from:
//
//   - Outcome enums (FailureKind, GateKind, ObserveVerdict,
//     AgentOutcome) describe what an executor/driver/agent observed.
//     An unrecognized string on the wire — including the empty
//     string — decodes to the fail-closed sentinel (unknown, or
//     maybe_site_changed for ObserveVerdict) instead of an error, so
//     a newer executor's vocabulary can never make the outcome
//     unreadable and bypass the human-pause path. Non-string JSON
//     and JSON null are still errors: they are malformed payloads,
//     not new vocabulary.
//   - Every other enum (RunKind, RunStatus, Tier, and the rest) is
//     configuration/internal state and stays closed-reject: unknown,
//     empty, null, and non-string values are errors in JSON and text
//     form alike.
//
// Every enum implements MarshalJSON/UnmarshalJSON and
// MarshalText/UnmarshalText as a bundle, so struct fields, TOML (or
// any encoding.TextMarshaler consumer that actually invokes it), and
// JSON map-key decoding get exactly the same validation: decoding a
// map key goes through UnmarshalText, so closed-reject keys are
// rejected and outcome-enum keys fail closed to their sentinel.
//
// One side channel cannot be closed at the type level: marshaling a
// JSON map key. encoding/json uses keys of any string type directly
// and never calls MarshalText (or MarshalJSON) for them, so
// json.Marshal(map[Tier]int{Tier("bogus"): 1}) succeeds and emits
// the invalid key verbatim — and for SecretRef that verbatim key
// could be a literal secret pasted by mistake. Boundary rule: never
// marshal a map with unvalidated enum or SecretRef keys; Validate
// every key first (or keep such maps out of serialized payloads
// entirely). The receiving side is still protected, because
// unmarshaling that payload rejects the invalid key.
//
// String never echoes an invalid value: a cast of arbitrary text (for
// example a misplaced secret) formats as "<invalid>", not as itself.
// MarshalJSON/MarshalText likewise refuse invalid values when they
// are invoked. Direct string(v) conversion cannot be intercepted;
// code that logs or gates must use String, Validate, or a switch,
// never a bare conversion.
package domain

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// invalidString is the placeholder String returns for any enum or
// SecretRef value outside its closed set. It is deliberately not a
// member of any enum, so it can never be mistaken for a real value.
const invalidString = "<invalid>"

// validateClosed reports whether v is one of all. The invalid value is
// not echoed into the error: enum fields are closed vocabulary, and a
// misplaced secret or oversized attacker string must not ride into
// logs via an error.
func validateClosed[T ~string](kind string, v T, all []T) error {
	for _, allowed := range all {
		if v == allowed {
			return nil
		}
	}
	return fmt.Errorf("domain: invalid %s", kind)
}

func isClosed[T ~string](v T, all []T) bool {
	for _, allowed := range all {
		if v == allowed {
			return true
		}
	}
	return false
}

// stringClosed returns v itself when valid, else the placeholder.
func stringClosed[T ~string](v T, all []T) string {
	if isClosed(v, all) {
		return string(v)
	}
	return invalidString
}

func marshalClosed[T ~string](kind string, v T, all []T) ([]byte, error) {
	if err := validateClosed(kind, v, all); err != nil {
		return nil, err
	}
	return json.Marshal(string(v))
}

func marshalTextClosed[T ~string](kind string, v T, all []T) ([]byte, error) {
	if err := validateClosed(kind, v, all); err != nil {
		return nil, err
	}
	return []byte(string(v)), nil
}

// decodeJSONString extracts the string from a JSON payload, rejecting
// null (including whitespace-padded null, which encoding/json would
// otherwise silently decode into an untouched string) and every
// non-string JSON value. The payload is never echoed in the error.
func decodeJSONString(kind string, data []byte) (string, error) {
	if string(bytes.TrimSpace(data)) == "null" {
		return "", fmt.Errorf("domain: invalid %s: null", kind)
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return "", fmt.Errorf("domain: invalid %s: not a JSON string", kind)
	}
	return s, nil
}

// unmarshalClosed decodes data as a JSON string holding one of all.
// On error *dst is left unchanged.
func unmarshalClosed[T ~string](kind string, data []byte, dst *T, all []T) error {
	s, err := decodeJSONString(kind, data)
	if err != nil {
		return err
	}
	v := T(s)
	if err := validateClosed(kind, v, all); err != nil {
		return err
	}
	*dst = v
	return nil
}

// unmarshalTolerant decodes an outcome-enum JSON string: a known value
// decodes as itself, any other string (including "") decodes to the
// fail-closed sentinel, and null/non-string payloads are errors. On
// error *dst is left unchanged.
func unmarshalTolerant[T ~string](kind string, data []byte, dst *T, all []T, sentinel T) error {
	s, err := decodeJSONString(kind, data)
	if err != nil {
		return err
	}
	*dst = parseTolerant(s, all, sentinel)
	return nil
}

// unmarshalTextClosed decodes text holding one of all. On error *dst
// is left unchanged.
func unmarshalTextClosed[T ~string](kind string, text []byte, dst *T, all []T) error {
	v := T(string(text))
	if err := validateClosed(kind, v, all); err != nil {
		return err
	}
	*dst = v
	return nil
}

// unmarshalTextTolerant is unmarshalTolerant for text form (JSON map
// keys, TOML): any text that is not a known value, including empty
// text, decodes to the sentinel. Text has no null/non-string forms,
// so it never errors.
func unmarshalTextTolerant[T ~string](text []byte, dst *T, all []T, sentinel T) error {
	*dst = parseTolerant(string(text), all, sentinel)
	return nil
}

// parseTolerant maps s to itself when it is a known value, else to
// the fail-closed sentinel.
func parseTolerant[T ~string](s string, all []T, sentinel T) T {
	v := T(s)
	if isClosed(v, all) {
		return v
	}
	return sentinel
}

// FailureKind classifies why a step, observation, or run did not
// succeed. It is returned by drivers/providers/tiers as structured
// data; free-text detail, if any, is advisory display only and never
// gates safety.
//
// FailureKind is an outcome enum: unrecognized wire strings decode to
// FailureUnknown (see package doc).
type FailureKind string

const (
	FailureNone              FailureKind = "none"
	FailureTransientNet      FailureKind = "transient_net"
	FailureRateLimited       FailureKind = "rate_limited"
	FailureSlotUnavailable   FailureKind = "slot_unavailable"
	FailureOptimisticRace    FailureKind = "optimistic_race"
	FailureAmbiguousSubmit   FailureKind = "ambiguous_submit"
	FailurePartialEffects    FailureKind = "partial_effects"
	FailureAuthExpired       FailureKind = "auth_expired"
	FailureGateTriggered     FailureKind = "gate_triggered"
	FailurePolicyBlocked     FailureKind = "policy_blocked"
	FailureSiteChanged       FailureKind = "site_changed"
	FailureDeadlineExceeded  FailureKind = "deadline_exceeded"
	FailureBudgetExceeded    FailureKind = "budget_exceeded"
	FailureFixtureUnverified FailureKind = "fixture_unverified"
	// FailureClockUnsynced means the coordinator refused to act
	// because its wall clock is not NTP-synchronised (no-RTC host);
	// lease/deadline math on an unsynced clock is unsafe.
	FailureClockUnsynced FailureKind = "clock_unsynced"
	// FailureUnknown is the fail-closed bucket for any outcome that
	// could not be classified into a known kind. It always requires
	// a human.
	FailureUnknown FailureKind = "unknown"
)

// AllFailureKinds returns every valid FailureKind in declaration
// order. The returned slice is a fresh copy; mutating it does not
// affect the package. Callers switching over failures should iterate
// this list in tests so a newly added kind cannot slip past an
// exhaustive mapping.
func AllFailureKinds() []FailureKind {
	return []FailureKind{
		FailureNone,
		FailureTransientNet,
		FailureRateLimited,
		FailureSlotUnavailable,
		FailureOptimisticRace,
		FailureAmbiguousSubmit,
		FailurePartialEffects,
		FailureAuthExpired,
		FailureGateTriggered,
		FailurePolicyBlocked,
		FailureSiteChanged,
		FailureDeadlineExceeded,
		FailureBudgetExceeded,
		FailureFixtureUnverified,
		FailureClockUnsynced,
		FailureUnknown,
	}
}

func (k FailureKind) Validate() error {
	return validateClosed("FailureKind", k, AllFailureKinds())
}

func (k FailureKind) String() string { return stringClosed(k, AllFailureKinds()) }

func (k FailureKind) MarshalJSON() ([]byte, error) {
	return marshalClosed("FailureKind", k, AllFailureKinds())
}

func (k *FailureKind) UnmarshalJSON(data []byte) error {
	return unmarshalTolerant("FailureKind", data, k, AllFailureKinds(), FailureUnknown)
}

func (k FailureKind) MarshalText() ([]byte, error) {
	return marshalTextClosed("FailureKind", k, AllFailureKinds())
}

func (k *FailureKind) UnmarshalText(text []byte) error {
	return unmarshalTextTolerant(text, k, AllFailureKinds(), FailureUnknown)
}

// ParseFailureTolerant maps an inbound executor-outcome string to a
// FailureKind, failing closed to FailureUnknown for anything
// unrecognized (including "").
func ParseFailureTolerant(s string) FailureKind {
	return parseTolerant(s, AllFailureKinds(), FailureUnknown)
}

// RequiresHuman reports whether automation must not proceed past this
// failure without a human (or human-approved) resolution. It is not a
// retry permission: kinds returning false are still bounded by their
// own rules (budgets, deadlines, re-observation, terminal statuses).
//
// True for:
//   - FailureUnknown and any invalid/empty value: fail closed. An
//     outcome we cannot classify is never assumed safe to retry or
//     ignore.
//   - FailureGateTriggered: a captcha/OTP/payment/consent/auth gate
//     was hit; gates force a human pause even in AUTO mode.
//   - FailureAuthExpired: re-authentication is a human action.
//   - FailurePartialEffects: a mutating step failed after state
//     changed; replay is forbidden until a human/agent inspects.
//   - FailureAmbiguousSubmit: a once-class submit may or may not
//     have landed; blind retry is forbidden. Automated read-only
//     VERIFY read-back runs first and may reclassify the outcome,
//     but if VERIFY is inconclusive a human must resolve it before
//     anything proceeds.
//   - FailureSiteChanged: the provider no longer matches the
//     verified fixture shape, so automated action risks acting on
//     the wrong target; inspection is required before proceeding.
//   - FailureClockUnsynced: lease and deadline math cannot be
//     trusted until the clock is synchronised; resuming is an
//     operator action, not an in-run retry.
//
// False for FailureNone; for retryable/re-observable kinds
// (transient_net, rate_limited, slot_unavailable, optimistic_race),
// which automation may retry or re-observe within budget; and for
// policy_blocked, deadline_exceeded, budget_exceeded, and
// fixture_unverified, which are terminal/blocked outcomes owned by
// the policy, budget, and fixture-provenance layers (awaiting
// approval, failed, or blocked-by-construction), not an in-run human
// pause that could resume the same run.
func (k FailureKind) RequiresHuman() bool {
	switch k {
	case FailureNone,
		FailureTransientNet,
		FailureRateLimited,
		FailureSlotUnavailable,
		FailureOptimisticRace,
		FailurePolicyBlocked,
		FailureDeadlineExceeded,
		FailureBudgetExceeded,
		FailureFixtureUnverified:
		return false
	default:
		// FailureAmbiguousSubmit, FailurePartialEffects,
		// FailureAuthExpired, FailureGateTriggered,
		// FailureSiteChanged, FailureClockUnsynced,
		// FailureUnknown, and every invalid or empty value fail
		// closed.
		return true
	}
}

// GateKind identifies a human-boundary gate encountered during a run.
// Any gate other than GateNone forces a human pause, even in AUTO
// mode; gates are detected and handed to the human in the same
// session, never solved automatically.
//
// GateKind is an outcome enum: unrecognized wire strings decode to
// GateUnknown (see package doc).
type GateKind string

const (
	GateNone    GateKind = "none"
	GateCaptcha GateKind = "captcha"
	GateOTP     GateKind = "otp"
	GatePayment GateKind = "payment"
	GateConsent GateKind = "consent"
	GateAuth    GateKind = "auth"
	// GateUnknown is the fail-closed bucket for a gate-like
	// interruption that could not be classified. It always requires
	// a human.
	GateUnknown GateKind = "unknown"
)

// AllGateKinds returns every valid GateKind in declaration order, as
// a fresh copy.
func AllGateKinds() []GateKind {
	return []GateKind{
		GateNone,
		GateCaptcha,
		GateOTP,
		GatePayment,
		GateConsent,
		GateAuth,
		GateUnknown,
	}
}

func (k GateKind) Validate() error {
	return validateClosed("GateKind", k, AllGateKinds())
}

func (k GateKind) String() string { return stringClosed(k, AllGateKinds()) }

func (k GateKind) MarshalJSON() ([]byte, error) {
	return marshalClosed("GateKind", k, AllGateKinds())
}

func (k *GateKind) UnmarshalJSON(data []byte) error {
	return unmarshalTolerant("GateKind", data, k, AllGateKinds(), GateUnknown)
}

func (k GateKind) MarshalText() ([]byte, error) {
	return marshalTextClosed("GateKind", k, AllGateKinds())
}

func (k *GateKind) UnmarshalText(text []byte) error {
	return unmarshalTextTolerant(text, k, AllGateKinds(), GateUnknown)
}

// ParseGateTolerant maps an inbound executor-outcome string to a
// GateKind, failing closed to GateUnknown for anything unrecognized
// (including "").
func ParseGateTolerant(s string) GateKind {
	return parseTolerant(s, AllGateKinds(), GateUnknown)
}

// RequiresHuman reports whether this gate forces a human pause. Every
// gate other than GateNone does, including GateUnknown and any
// invalid or empty value (fail closed).
func (k GateKind) RequiresHuman() bool {
	return k != GateNone
}

// Precedence ranks gates when several are detected at once; the
// highest-precedence gate is the one surfaced to the human:
// payment(6) > captcha(5) > otp(4) > consent(3) > auth(2) >
// unknown(1) > none(0). An invalid value ranks as unknown(1), never
// as none: it must not be outranked into invisibility by a real
// gate's absence.
func (k GateKind) Precedence() int {
	switch k {
	case GatePayment:
		return 6
	case GateCaptcha:
		return 5
	case GateOTP:
		return 4
	case GateConsent:
		return 3
	case GateAuth:
		return 2
	case GateNone:
		return 0
	default:
		// GateUnknown and every invalid value.
		return 1
	}
}

// HighestGate returns the highest-precedence gate among gates, or
// GateNone when called with no gates. Invalid values are normalized
// to GateUnknown before ranking, so the result is always a valid
// GateKind and an unrecognized gate can never be silently dropped.
func HighestGate(gates ...GateKind) GateKind {
	best := GateNone
	for _, gate := range gates {
		if gate.Validate() != nil {
			gate = GateUnknown
		}
		if gate.Precedence() > best.Precedence() {
			best = gate
		}
	}
	return best
}

// RunKind is the intent of a single run (saga): book a new slot,
// change (delete-then-book) a held slot, or verify only. Verify-only
// runs are read-only and are the only runs permitted while an
// unresolved orphaned run blocks new mutating (book/change) sagas.
// The value set matches the runs.run_kind CHECK constraint in the
// plan exactly.
//
// RunKind is a config/control enum: unrecognized wire strings are
// rejected, never decoded to a default kind (see package doc). In
// particular an unknown kind must never silently become book or
// change.
type RunKind string

const (
	RunKindBook       RunKind = "book"
	RunKindChange     RunKind = "change"
	RunKindVerifyOnly RunKind = "verify_only"
)

// AllRunKinds returns every valid RunKind in declaration order, as a
// fresh copy.
func AllRunKinds() []RunKind {
	return []RunKind{
		RunKindBook,
		RunKindChange,
		RunKindVerifyOnly,
	}
}

func (k RunKind) Validate() error {
	return validateClosed("RunKind", k, AllRunKinds())
}

func (k RunKind) String() string { return stringClosed(k, AllRunKinds()) }

func (k RunKind) MarshalJSON() ([]byte, error) {
	return marshalClosed("RunKind", k, AllRunKinds())
}

func (k *RunKind) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("RunKind", data, k, AllRunKinds())
}

func (k RunKind) MarshalText() ([]byte, error) {
	return marshalTextClosed("RunKind", k, AllRunKinds())
}

func (k *RunKind) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("RunKind", text, k, AllRunKinds())
}

// RunStatus is the lifecycle state of a single run (saga). The value
// set matches the runs.status CHECK constraint in the plan exactly.
type RunStatus string

const (
	StatusPending          RunStatus = "pending"
	StatusRunning          RunStatus = "running"
	StatusAwaitingApproval RunStatus = "awaiting_approval"
	StatusNeedsHuman       RunStatus = "needs_human"
	StatusVerifying        RunStatus = "verifying"
	StatusBooked           RunStatus = "booked"
	// StatusVerifiedClear is the terminal status of a verify_only
	// run that read back provider state and found no held
	// reservation to resolve: the orphan is verified clear, not
	// booked. It must never be treated as StatusBooked (it does not
	// mark a watch booked).
	StatusVerifiedClear            RunStatus = "verified_clear"
	StatusFailed                   RunStatus = "failed"
	StatusCancelledByOwner         RunStatus = "cancelled_by_owner"
	StatusExpired                  RunStatus = "expired"
	StatusOrphaned                 RunStatus = "orphaned"
	StatusPartialEffectsBlocked    RunStatus = "partial_effects_blocked"
	StatusChangeSlotLostNeedsHuman RunStatus = "change_slot_lost_needs_human"
)

// Aliases under the RunStatus-prefixed names the Rev 4 delta
// (T0.1b) uses. They are the same values as the Status* constants,
// not additional statuses.
const (
	RunStatusExpired       = StatusExpired
	RunStatusOrphaned      = StatusOrphaned
	RunStatusVerifiedClear = StatusVerifiedClear
)

// AllRunStatuses returns every valid RunStatus in declaration order,
// as a fresh copy.
func AllRunStatuses() []RunStatus {
	return []RunStatus{
		StatusPending,
		StatusRunning,
		StatusAwaitingApproval,
		StatusNeedsHuman,
		StatusVerifying,
		StatusBooked,
		StatusVerifiedClear,
		StatusFailed,
		StatusCancelledByOwner,
		StatusExpired,
		StatusOrphaned,
		StatusPartialEffectsBlocked,
		StatusChangeSlotLostNeedsHuman,
	}
}

func (s RunStatus) Validate() error {
	return validateClosed("RunStatus", s, AllRunStatuses())
}

func (s RunStatus) String() string { return stringClosed(s, AllRunStatuses()) }

func (s RunStatus) MarshalJSON() ([]byte, error) {
	return marshalClosed("RunStatus", s, AllRunStatuses())
}

func (s *RunStatus) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("RunStatus", data, s, AllRunStatuses())
}

func (s RunStatus) MarshalText() ([]byte, error) {
	return marshalTextClosed("RunStatus", s, AllRunStatuses())
}

func (s *RunStatus) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("RunStatus", text, s, AllRunStatuses())
}

// IsTerminalForRetention reports whether retention may delete a run
// in this status. It is an explicit allowlist — booked,
// verified_clear, failed, cancelled_by_owner, and expired only. In
// particular orphaned, partial_effects_blocked, and
// change_slot_lost_needs_human are never retention-terminal: they
// hold state a human still has to resolve. Invalid values return
// false.
func (s RunStatus) IsTerminalForRetention() bool {
	switch s {
	case StatusBooked, StatusVerifiedClear, StatusFailed,
		StatusCancelledByOwner, StatusExpired:
		return true
	default:
		return false
	}
}

// WatchLifecycle is the lifecycle state of a watch (as opposed to a
// single run of it).
type WatchLifecycle string

const (
	LifecycleWatching  WatchLifecycle = "watching"
	LifecycleBooked    WatchLifecycle = "booked"
	LifecyclePaused    WatchLifecycle = "paused"
	LifecycleStandDown WatchLifecycle = "stand_down"
)

// AllWatchLifecycles returns every valid WatchLifecycle in
// declaration order, as a fresh copy.
func AllWatchLifecycles() []WatchLifecycle {
	return []WatchLifecycle{
		LifecycleWatching,
		LifecycleBooked,
		LifecyclePaused,
		LifecycleStandDown,
	}
}

func (l WatchLifecycle) Validate() error {
	return validateClosed("WatchLifecycle", l, AllWatchLifecycles())
}

func (l WatchLifecycle) String() string {
	return stringClosed(l, AllWatchLifecycles())
}

func (l WatchLifecycle) MarshalJSON() ([]byte, error) {
	return marshalClosed("WatchLifecycle", l, AllWatchLifecycles())
}

func (l *WatchLifecycle) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("WatchLifecycle", data, l, AllWatchLifecycles())
}

func (l WatchLifecycle) MarshalText() ([]byte, error) {
	return marshalTextClosed("WatchLifecycle", l, AllWatchLifecycles())
}

func (l *WatchLifecycle) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("WatchLifecycle", text, l, AllWatchLifecycles())
}

// LeasePhase is the phase a held lease is in: idle between polls,
// polling for slots, or running a mutating saga.
type LeasePhase string

const (
	LeaseIdle    LeasePhase = "idle"
	LeasePolling LeasePhase = "polling"
	LeaseSaga    LeasePhase = "saga"
)

// AllLeasePhases returns every valid LeasePhase in declaration
// order, as a fresh copy.
func AllLeasePhases() []LeasePhase {
	return []LeasePhase{
		LeaseIdle,
		LeasePolling,
		LeaseSaga,
	}
}

func (p LeasePhase) Validate() error {
	return validateClosed("LeasePhase", p, AllLeasePhases())
}

func (p LeasePhase) String() string { return stringClosed(p, AllLeasePhases()) }

func (p LeasePhase) MarshalJSON() ([]byte, error) {
	return marshalClosed("LeasePhase", p, AllLeasePhases())
}

func (p *LeasePhase) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("LeasePhase", data, p, AllLeasePhases())
}

func (p LeasePhase) MarshalText() ([]byte, error) {
	return marshalTextClosed("LeasePhase", p, AllLeasePhases())
}

func (p *LeasePhase) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("LeasePhase", text, p, AllLeasePhases())
}

// Tier is one rung of the monotonic escalation ladder. A run may stay
// on its current tier or escalate to a higher one; it never
// downgrades within a run (see CanEscalate).
type Tier string

const (
	TierDeterministic   Tier = "deterministic"
	TierObserveActCache Tier = "observe_act_cache"
	TierAgentStep       Tier = "agent_step"
	TierHumanPause      Tier = "human_pause"
)

// AllTiers returns every valid Tier in escalation order, as a fresh
// copy.
func AllTiers() []Tier {
	return []Tier{
		TierDeterministic,
		TierObserveActCache,
		TierAgentStep,
		TierHumanPause,
	}
}

func (t Tier) Validate() error {
	return validateClosed("Tier", t, AllTiers())
}

func (t Tier) String() string { return stringClosed(t, AllTiers()) }

func (t Tier) MarshalJSON() ([]byte, error) {
	return marshalClosed("Tier", t, AllTiers())
}

func (t *Tier) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("Tier", data, t, AllTiers())
}

func (t Tier) MarshalText() ([]byte, error) {
	return marshalTextClosed("Tier", t, AllTiers())
}

func (t *Tier) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("Tier", text, t, AllTiers())
}

// TierRank returns the position of t on the escalation ladder
// (deterministic=0, observe_act_cache=1, agent_step=2,
// human_pause=3). Only the relative order is meaningful; ranks are
// not persisted (the Tier string is).
//
// An invalid tier returns (-1, error). The rank is -1, never 0: 0 is
// deterministic's real rank, so returning it on error would let a
// caller that ignores the error treat garbage as the lowest,
// most-automated tier.
func TierRank(t Tier) (int, error) {
	for i, tier := range AllTiers() {
		if t == tier {
			return i, nil
		}
	}
	return -1, fmt.Errorf("domain: invalid Tier")
}

// CanEscalate reports whether a run may move from tier from to tier
// to. Escalation is monotonic: moving to a higher tier is allowed,
// moving to a lower tier (downgrade) is never allowed, and staying
// on the same tier is allowed because retrying at the same tier (for
// example a deterministic retry after a transient network failure)
// is not a downgrade. If either tier is invalid, CanEscalate
// returns false.
func CanEscalate(from, to Tier) bool {
	fromRank, err := TierRank(from)
	if err != nil {
		return false
	}
	toRank, err := TierRank(to)
	if err != nil {
		return false
	}
	return toRank >= fromRank
}

// IdempotencyClass declares how a step may be retried. Once-class
// steps are never blind-retried: an ambiguous outcome goes to VERIFY
// read-back of held state first.
type IdempotencyClass string

const (
	IdempotencyRead            IdempotencyClass = "read"
	IdempotencyIdempotentWrite IdempotencyClass = "idempotent_write"
	IdempotencyOnce            IdempotencyClass = "once"
)

// AllIdempotencyClasses returns every valid IdempotencyClass in
// declaration order, as a fresh copy.
func AllIdempotencyClasses() []IdempotencyClass {
	return []IdempotencyClass{
		IdempotencyRead,
		IdempotencyIdempotentWrite,
		IdempotencyOnce,
	}
}

func (c IdempotencyClass) Validate() error {
	return validateClosed("IdempotencyClass", c, AllIdempotencyClasses())
}

func (c IdempotencyClass) String() string {
	return stringClosed(c, AllIdempotencyClasses())
}

func (c IdempotencyClass) MarshalJSON() ([]byte, error) {
	return marshalClosed("IdempotencyClass", c, AllIdempotencyClasses())
}

func (c *IdempotencyClass) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("IdempotencyClass", data, c, AllIdempotencyClasses())
}

func (c IdempotencyClass) MarshalText() ([]byte, error) {
	return marshalTextClosed("IdempotencyClass", c, AllIdempotencyClasses())
}

func (c *IdempotencyClass) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("IdempotencyClass", text, c, AllIdempotencyClasses())
}

// PolicyMode is the owner's standing instruction for a watch: act
// automatically, ask first, or only notify. Human gates force a
// pause regardless of mode.
type PolicyMode string

const (
	PolicyModeAuto   PolicyMode = "AUTO"
	PolicyModeAsk    PolicyMode = "ASK"
	PolicyModeNotify PolicyMode = "NOTIFY"
)

// AllPolicyModes returns every valid PolicyMode in declaration
// order, as a fresh copy.
func AllPolicyModes() []PolicyMode {
	return []PolicyMode{
		PolicyModeAuto,
		PolicyModeAsk,
		PolicyModeNotify,
	}
}

func (m PolicyMode) Validate() error {
	return validateClosed("PolicyMode", m, AllPolicyModes())
}

func (m PolicyMode) String() string { return stringClosed(m, AllPolicyModes()) }

func (m PolicyMode) MarshalJSON() ([]byte, error) {
	return marshalClosed("PolicyMode", m, AllPolicyModes())
}

func (m *PolicyMode) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("PolicyMode", data, m, AllPolicyModes())
}

func (m PolicyMode) MarshalText() ([]byte, error) {
	return marshalTextClosed("PolicyMode", m, AllPolicyModes())
}

func (m *PolicyMode) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("PolicyMode", text, m, AllPolicyModes())
}

// TermsPosture records how current the owner's terms-of-service
// review is for a provider. Anything other than TermsClear caps what
// policy may allow (enforced by the policy layer, not here).
type TermsPosture string

const (
	TermsClear   TermsPosture = "clear"
	TermsStale   TermsPosture = "stale"
	TermsMissing TermsPosture = "missing"
	TermsUnclear TermsPosture = "unclear"
)

// AllTermsPostures returns every valid TermsPosture in declaration
// order, as a fresh copy.
func AllTermsPostures() []TermsPosture {
	return []TermsPosture{
		TermsClear,
		TermsStale,
		TermsMissing,
		TermsUnclear,
	}
}

func (p TermsPosture) Validate() error {
	return validateClosed("TermsPosture", p, AllTermsPostures())
}

func (p TermsPosture) String() string {
	return stringClosed(p, AllTermsPostures())
}

func (p TermsPosture) MarshalJSON() ([]byte, error) {
	return marshalClosed("TermsPosture", p, AllTermsPostures())
}

func (p *TermsPosture) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("TermsPosture", data, p, AllTermsPostures())
}

func (p TermsPosture) MarshalText() ([]byte, error) {
	return marshalTextClosed("TermsPosture", p, AllTermsPostures())
}

func (p *TermsPosture) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("TermsPosture", text, p, AllTermsPostures())
}

// FixtureProvenance records how an endpoint shape was established.
// Only ProvenanceFixtureVerified may back a request builder (enforced
// by the provider layer); hypotheses and bundle sightings are leads,
// not verified endpoints.
type FixtureProvenance string

const (
	ProvenanceFixtureVerified FixtureProvenance = "fixture_verified"
	ProvenanceHypothesis      FixtureProvenance = "hypothesis"
	ProvenanceBundleSighting  FixtureProvenance = "bundle_sighting"
)

// AllFixtureProvenances returns every valid FixtureProvenance in
// declaration order, as a fresh copy.
func AllFixtureProvenances() []FixtureProvenance {
	return []FixtureProvenance{
		ProvenanceFixtureVerified,
		ProvenanceHypothesis,
		ProvenanceBundleSighting,
	}
}

func (p FixtureProvenance) Validate() error {
	return validateClosed("FixtureProvenance", p, AllFixtureProvenances())
}

func (p FixtureProvenance) String() string {
	return stringClosed(p, AllFixtureProvenances())
}

func (p FixtureProvenance) MarshalJSON() ([]byte, error) {
	return marshalClosed("FixtureProvenance", p, AllFixtureProvenances())
}

func (p *FixtureProvenance) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("FixtureProvenance", data, p, AllFixtureProvenances())
}

func (p FixtureProvenance) MarshalText() ([]byte, error) {
	return marshalTextClosed("FixtureProvenance", p, AllFixtureProvenances())
}

func (p *FixtureProvenance) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("FixtureProvenance", text, p, AllFixtureProvenances())
}

// ObserveVerdict is the structured result of observing a provider.
// An unparseable or unrecognized observation is
// ObserveMaybeSiteChanged, never assumed open or sold out.
//
// ObserveVerdict is an outcome enum: unrecognized wire strings
// decode to ObserveMaybeSiteChanged (see package doc).
type ObserveVerdict string

const (
	ObserveOpenReservable    ObserveVerdict = "open_reservable"
	ObserveOpenNotReservable ObserveVerdict = "open_not_reservable"
	ObserveSoldOut           ObserveVerdict = "sold_out"
	ObserveMaybeSiteChanged  ObserveVerdict = "maybe_site_changed"
	ObserveAuthRequired      ObserveVerdict = "auth_required"
	ObserveGateBlocked       ObserveVerdict = "gate_blocked"
)

// AllObserveVerdicts returns every valid ObserveVerdict in
// declaration order, as a fresh copy.
func AllObserveVerdicts() []ObserveVerdict {
	return []ObserveVerdict{
		ObserveOpenReservable,
		ObserveOpenNotReservable,
		ObserveSoldOut,
		ObserveMaybeSiteChanged,
		ObserveAuthRequired,
		ObserveGateBlocked,
	}
}

func (v ObserveVerdict) Validate() error {
	return validateClosed("ObserveVerdict", v, AllObserveVerdicts())
}

func (v ObserveVerdict) String() string {
	return stringClosed(v, AllObserveVerdicts())
}

func (v ObserveVerdict) MarshalJSON() ([]byte, error) {
	return marshalClosed("ObserveVerdict", v, AllObserveVerdicts())
}

func (v *ObserveVerdict) UnmarshalJSON(data []byte) error {
	return unmarshalTolerant("ObserveVerdict", data, v, AllObserveVerdicts(), ObserveMaybeSiteChanged)
}

func (v ObserveVerdict) MarshalText() ([]byte, error) {
	return marshalTextClosed("ObserveVerdict", v, AllObserveVerdicts())
}

func (v *ObserveVerdict) UnmarshalText(text []byte) error {
	return unmarshalTextTolerant(text, v, AllObserveVerdicts(), ObserveMaybeSiteChanged)
}

// ApprovalKind is what an approval request asks the owner to
// authorize. It is the sub-kind of gate_human_approval
// (docs/GATES_AND_FLOWS.md §2.2.2): ask_book/ask_change/
// compile_down are the original approvals-table kinds;
// ask_spend, flow_patch (run-less/watch-less), and first_attempt
// (watch-bound, may open pre-run) exist only as gate episodes and
// must never be inserted into the approvals table.
type ApprovalKind string

const (
	ApprovalAskBook      ApprovalKind = "ask_book"
	ApprovalAskChange    ApprovalKind = "ask_change"
	ApprovalCompileDown  ApprovalKind = "compile_down"
	ApprovalAskSpend     ApprovalKind = "ask_spend"
	ApprovalFlowPatch    ApprovalKind = "flow_patch"
	ApprovalFirstAttempt ApprovalKind = "first_attempt"
)

// AllApprovalKinds returns every valid ApprovalKind in declaration
// order, as a fresh copy.
func AllApprovalKinds() []ApprovalKind {
	return []ApprovalKind{
		ApprovalAskBook,
		ApprovalAskChange,
		ApprovalCompileDown,
		ApprovalAskSpend,
		ApprovalFlowPatch,
		ApprovalFirstAttempt,
	}
}

// IsApprovalsTableKind reports whether the kind may live in the
// legacy approvals table (its CHECK constraint). Gate-only kinds
// return false.
func (k ApprovalKind) IsApprovalsTableKind() bool {
	switch k {
	case ApprovalAskBook, ApprovalAskChange, ApprovalCompileDown:
		return true
	default:
		return false
	}
}

func (k ApprovalKind) Validate() error {
	return validateClosed("ApprovalKind", k, AllApprovalKinds())
}

func (k ApprovalKind) String() string {
	return stringClosed(k, AllApprovalKinds())
}

func (k ApprovalKind) MarshalJSON() ([]byte, error) {
	return marshalClosed("ApprovalKind", k, AllApprovalKinds())
}

func (k *ApprovalKind) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("ApprovalKind", data, k, AllApprovalKinds())
}

func (k ApprovalKind) MarshalText() ([]byte, error) {
	return marshalTextClosed("ApprovalKind", k, AllApprovalKinds())
}

func (k *ApprovalKind) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("ApprovalKind", text, k, AllApprovalKinds())
}

// ApprovalStatus is the decision state of an approval request.
type ApprovalStatus string

const (
	ApprovalPending  ApprovalStatus = "pending"
	ApprovalApproved ApprovalStatus = "approved"
	ApprovalDenied   ApprovalStatus = "denied"
	ApprovalExpired  ApprovalStatus = "expired"
)

// AllApprovalStatuses returns every valid ApprovalStatus in
// declaration order, as a fresh copy.
func AllApprovalStatuses() []ApprovalStatus {
	return []ApprovalStatus{
		ApprovalPending,
		ApprovalApproved,
		ApprovalDenied,
		ApprovalExpired,
	}
}

func (s ApprovalStatus) Validate() error {
	return validateClosed("ApprovalStatus", s, AllApprovalStatuses())
}

func (s ApprovalStatus) String() string {
	return stringClosed(s, AllApprovalStatuses())
}

func (s ApprovalStatus) MarshalJSON() ([]byte, error) {
	return marshalClosed("ApprovalStatus", s, AllApprovalStatuses())
}

func (s *ApprovalStatus) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("ApprovalStatus", data, s, AllApprovalStatuses())
}

func (s ApprovalStatus) MarshalText() ([]byte, error) {
	return marshalTextClosed("ApprovalStatus", s, AllApprovalStatuses())
}

func (s *ApprovalStatus) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("ApprovalStatus", text, s, AllApprovalStatuses())
}

// PauseStatus is the state of a human pause.
type PauseStatus string

const (
	PauseOpen           PauseStatus = "open"
	PauseResumedByOwner PauseStatus = "resumed_by_owner"
	PauseExpired        PauseStatus = "expired"
	PauseCancelled      PauseStatus = "cancelled"
)

// AllPauseStatuses returns every valid PauseStatus in declaration
// order, as a fresh copy.
func AllPauseStatuses() []PauseStatus {
	return []PauseStatus{
		PauseOpen,
		PauseResumedByOwner,
		PauseExpired,
		PauseCancelled,
	}
}

func (s PauseStatus) Validate() error {
	return validateClosed("PauseStatus", s, AllPauseStatuses())
}

func (s PauseStatus) String() string {
	return stringClosed(s, AllPauseStatuses())
}

func (s PauseStatus) MarshalJSON() ([]byte, error) {
	return marshalClosed("PauseStatus", s, AllPauseStatuses())
}

func (s *PauseStatus) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("PauseStatus", data, s, AllPauseStatuses())
}

func (s PauseStatus) MarshalText() ([]byte, error) {
	return marshalTextClosed("PauseStatus", s, AllPauseStatuses())
}

func (s *PauseStatus) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("PauseStatus", text, s, AllPauseStatuses())
}

// DriftLevel is the severity of a site-drift alert.
type DriftLevel string

const (
	DriftNotice DriftLevel = "NOTICE"
	DriftLoud   DriftLevel = "LOUD"
)

// AllDriftLevels returns every valid DriftLevel in declaration
// order, as a fresh copy.
func AllDriftLevels() []DriftLevel {
	return []DriftLevel{
		DriftNotice,
		DriftLoud,
	}
}

func (l DriftLevel) Validate() error {
	return validateClosed("DriftLevel", l, AllDriftLevels())
}

func (l DriftLevel) String() string { return stringClosed(l, AllDriftLevels()) }

func (l DriftLevel) MarshalJSON() ([]byte, error) {
	return marshalClosed("DriftLevel", l, AllDriftLevels())
}

func (l *DriftLevel) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("DriftLevel", data, l, AllDriftLevels())
}

func (l DriftLevel) MarshalText() ([]byte, error) {
	return marshalTextClosed("DriftLevel", l, AllDriftLevels())
}

func (l *DriftLevel) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("DriftLevel", text, l, AllDriftLevels())
}

// OutboxSeverity is the severity of a coordinator outbox record,
// matching the SQL outbox.severity CHECK ('INFO', 'NOTICE', 'LOUD')
// (R4-8). It is a config/control enum: unknown values are rejected.
//
// Added under T0.4 (PLAN.md Rev 7) as a dependency unblock: T0.1
// specifies this type and T0.4's state.OutboxRecord requires it, but
// the in-flight T0.1b had not landed it yet. Constant names follow
// the DriftLevel pattern; PLAN.md pins only the wire values.
type OutboxSeverity string

const (
	OutboxInfo   OutboxSeverity = "INFO"
	OutboxNotice OutboxSeverity = "NOTICE"
	OutboxLoud   OutboxSeverity = "LOUD"
)

// AllOutboxSeverities returns every valid OutboxSeverity in
// declaration order, as a fresh copy.
func AllOutboxSeverities() []OutboxSeverity {
	return []OutboxSeverity{
		OutboxInfo,
		OutboxNotice,
		OutboxLoud,
	}
}

func (s OutboxSeverity) Validate() error {
	return validateClosed("OutboxSeverity", s, AllOutboxSeverities())
}

func (s OutboxSeverity) String() string {
	return stringClosed(s, AllOutboxSeverities())
}

func (s OutboxSeverity) MarshalJSON() ([]byte, error) {
	return marshalClosed("OutboxSeverity", s, AllOutboxSeverities())
}

func (s *OutboxSeverity) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("OutboxSeverity", data, s, AllOutboxSeverities())
}

func (s OutboxSeverity) MarshalText() ([]byte, error) {
	return marshalTextClosed("OutboxSeverity", s, AllOutboxSeverities())
}

func (s *OutboxSeverity) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("OutboxSeverity", text, s, AllOutboxSeverities())
}

// AgentOutcome is the structured result of an agent-step tier
// execution.
//
// AgentOutcome is an outcome enum: unrecognized wire strings
// (including "") decode to AgentOutcomeUnknown in JSON and text
// form alike, so a newer agent's vocabulary routes to the
// human-pause tier instead of making the outcome unreadable (see
// package doc). Null and non-string JSON are still errors, and
// marshaling an invalid value is still refused.
type AgentOutcome string

const (
	AgentOutcomeActionDone     AgentOutcome = "action_done"
	AgentOutcomeNeedHuman      AgentOutcome = "need_human"
	AgentOutcomeBlocked        AgentOutcome = "blocked"
	AgentOutcomeBudgetExceeded AgentOutcome = "budget_exceeded"
	AgentOutcomeTimedOut       AgentOutcome = "timed_out"
	// AgentOutcomeUnknown is the fail-closed bucket for an agent
	// result that could not be classified. It always requires a
	// human.
	AgentOutcomeUnknown AgentOutcome = "unknown"
)

// AllAgentOutcomes returns every valid AgentOutcome in declaration
// order, as a fresh copy.
func AllAgentOutcomes() []AgentOutcome {
	return []AgentOutcome{
		AgentOutcomeActionDone,
		AgentOutcomeNeedHuman,
		AgentOutcomeBlocked,
		AgentOutcomeBudgetExceeded,
		AgentOutcomeTimedOut,
		AgentOutcomeUnknown,
	}
}

func (o AgentOutcome) Validate() error {
	return validateClosed("AgentOutcome", o, AllAgentOutcomes())
}

func (o AgentOutcome) String() string {
	return stringClosed(o, AllAgentOutcomes())
}

func (o AgentOutcome) MarshalJSON() ([]byte, error) {
	return marshalClosed("AgentOutcome", o, AllAgentOutcomes())
}

func (o *AgentOutcome) UnmarshalJSON(data []byte) error {
	return unmarshalTolerant("AgentOutcome", data, o, AllAgentOutcomes(), AgentOutcomeUnknown)
}

func (o AgentOutcome) MarshalText() ([]byte, error) {
	return marshalTextClosed("AgentOutcome", o, AllAgentOutcomes())
}

func (o *AgentOutcome) UnmarshalText(text []byte) error {
	return unmarshalTextTolerant(text, o, AllAgentOutcomes(), AgentOutcomeUnknown)
}

// ParseAgentOutcomeTolerant maps an agent-boundary string to an
// AgentOutcome, failing closed to AgentOutcomeUnknown for anything
// unrecognized (including "").
func ParseAgentOutcomeTolerant(s string) AgentOutcome {
	return parseTolerant(s, AllAgentOutcomes(), AgentOutcomeUnknown)
}

// RequiresHuman reports whether this outcome escalates to a human
// pause. Only AgentOutcomeActionDone does not; every other outcome,
// including AgentOutcomeUnknown and any invalid or empty value,
// requires a human.
func (o AgentOutcome) RequiresHuman() bool {
	return o != AgentOutcomeActionDone
}
