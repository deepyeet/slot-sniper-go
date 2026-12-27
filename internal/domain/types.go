package domain

import (
	"cmp"
	"errors"
	"time"
)

// ConsumedPermit is the value token returned when a single-use
// delete permit is consumed (ConsumeDeletePermit) and passed
// explicitly to the deterministic step executor, which binds it to
// exactly one matching destructive request. It is a receipt that
// consumption already happened in the coordinator store, not a
// capability by itself: the executor's policy gate must still check
// PermitID/HeldID against the outbound request, and a permit is
// never reissued or reused after consumption, including when the
// delete it authorized fails or is ambiguous.
type ConsumedPermit struct {
	PermitID   string    `json:"permit_id"`
	HeldID     string    `json:"held_id"`
	ConsumedAt time.Time `json:"consumed_at"`
}

var errInvalidConsumedPermit = errors.New("domain: invalid ConsumedPermit")

// Validate reports whether the permit carries the minimum identity
// a destructive request may be bound to: a non-empty PermitID, a
// non-empty HeldID, and a non-zero ConsumedAt. A zero-value permit
// (for example an absent field decoded into a containing DTO that
// forgot to check) therefore fails closed instead of binding a
// delete to nothing. The error does not echo field values.
func (p ConsumedPermit) Validate() error {
	if p.PermitID == "" || p.HeldID == "" || p.ConsumedAt.IsZero() {
		return errInvalidConsumedPermit
	}
	return nil
}

// UnmarshalJSON decodes a ConsumedPermit strictly: unknown fields,
// trailing data, null, and a permit that fails Validate are all
// errors. On error *p is left unchanged.
func (p *ConsumedPermit) UnmarshalJSON(data []byte) error {
	type consumedPermitAlias ConsumedPermit
	var decoded consumedPermitAlias
	if err := unmarshalStrictJSON(data, &decoded, errInvalidConsumedPermit); err != nil {
		return err
	}
	permit := ConsumedPermit(decoded)
	if err := permit.Validate(); err != nil {
		return err
	}
	*p = permit
	return nil
}

// Slot is one structured observation of a reservable (or not) time
// slot from a provider. Selection decisions use these structured
// fields only; no prose is parsed.
//
// Capacity and Reservable are deliberately separate: capacity > 0
// does not imply reservable, and selection gates on Reservable
// alone.
type Slot struct {
	SlotID       string    `json:"slot_id"`
	EventKey     string    `json:"event_key"`
	StartsAt     time.Time `json:"starts_at"`
	Capacity     int       `json:"capacity"`
	Reservable   bool      `json:"reservable"`
	Zone         string    `json:"zone,omitempty"`
	ZonePriority int       `json:"zone_priority,omitempty"` // higher = better
	RawHash      string    `json:"raw_hash"`
}

// Validate reports whether the slot carries the minimum identity a
// selection decision may act on: a non-empty SlotID, a non-zero
// StartsAt, and a non-negative Capacity. It does not require
// Reservable (a sold-out slot is a valid observation), EventKey, or
// RawHash; IsStrictlyBetter additionally requires a non-empty,
// matching EventKey because a change decision is meaningless
// without one. The error does not echo field values.
func (s Slot) Validate() error {
	if s.SlotID == "" {
		return errors.New("domain: invalid Slot: empty slot_id")
	}
	if s.StartsAt.IsZero() {
		return errors.New("domain: invalid Slot: zero starts_at")
	}
	if s.Capacity < 0 {
		return errors.New("domain: invalid Slot: negative capacity")
	}
	return nil
}

// compareSlot is the total order SelectEligibleSlot ranks by:
// earliest StartsAt, then highest ZonePriority, then lexicographic
// SlotID, then EventKey, Zone, highest Capacity, and RawHash. The
// tail keys exist so that two distinct slots never compare equal:
// selection is a function of the set of slots, never of input order.
func compareSlot(a, b Slot) int {
	if c := a.StartsAt.Compare(b.StartsAt); c != 0 {
		return c
	}
	if c := cmp.Compare(b.ZonePriority, a.ZonePriority); c != 0 {
		return c
	}
	if c := cmp.Compare(a.SlotID, b.SlotID); c != 0 {
		return c
	}
	if c := cmp.Compare(a.EventKey, b.EventKey); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Zone, b.Zone); c != 0 {
		return c
	}
	if c := cmp.Compare(b.Capacity, a.Capacity); c != 0 {
		return c
	}
	return cmp.Compare(a.RawHash, b.RawHash)
}

// SelectEligibleSlot returns the best slot eligible under a strict
// floor, and whether one exists.
//
// A slot is eligible only if it is valid (see Slot.Validate:
// non-empty SlotID, non-zero StartsAt, non-negative Capacity),
// Reservable is true, and StartsAt is strictly after floor
// (StartsAt == floor is rejected). A zero floor selects nothing:
// every real slot is after the zero time, so treating an unset
// floor as "no floor" would fail open. Capacity is not consulted
// beyond validity: a slot with Capacity > 0 and Reservable == false
// is ineligible, and a reservable slot is eligible regardless of its
// reported Capacity, because Reservable is the provider's structured
// verdict and Capacity is not. The floor is never relaxed as a
// fallback: if nothing is eligible, the result is (Slot{}, false),
// including for a nil or empty slot list.
//
// Among eligible slots the ranking is compareSlot's total order:
// earliest StartsAt, then highest ZonePriority, then lexicographic
// SlotID and further deterministic tie-breaks. The returned slot's
// StartsAt is normalized to UTC.
func SelectEligibleSlot(slots []Slot, floor time.Time) (Slot, bool) {
	if floor.IsZero() {
		return Slot{}, false
	}
	var best Slot
	found := false
	for _, slot := range slots {
		if slot.Validate() != nil || !slot.Reservable {
			continue
		}
		if !slot.StartsAt.After(floor) {
			continue
		}
		if !found || compareSlot(slot, best) < 0 {
			best = slot
			found = true
		}
	}
	if !found {
		return Slot{}, false
	}
	best.StartsAt = best.StartsAt.UTC()
	return best, true
}

// IsStrictlyBetter reports whether candidate is a strictly better
// slot than the currently held one, justifying a delete-then-book
// change: same non-empty EventKey, a different SlotID, candidate
// Reservable and strictly after floor, and candidate ranking ahead
// of held in SelectEligibleSlot's ordering — earliest StartsAt
// first, then highest ZonePriority.
//
// The ordering is deliberately the selection ordering, not the
// reverse: an earlier lower-priority candidate is better than a
// later higher-priority held slot (selection would have chosen the
// earlier slot), and a later higher-priority candidate is not
// better than an earlier held slot (selection would never have
// chosen it over the held one), so the destructive predicate can
// never authorize deleting a held slot for a target selection
// ranks behind it.
//
// Equal (ZonePriority, StartsAt) is not better, per the plan: the
// remaining compareSlot tie-breaks (SlotID and beyond) are
// arbitrary determinism for choosing among equals, not an
// improvement worth a delete-then-book, so a lexicographically
// smaller SlotID at the same start and priority does not qualify.
// A higher priority also does not excuse a start at or before the
// floor. A zero floor, an invalid candidate or held slot (see
// Slot.Validate), an empty or differing EventKey, or candidate ==
// held SlotID all return false. The held slot need not be
// Reservable: a held reservation commonly stops showing as
// reservable once booked.
func IsStrictlyBetter(candidate, held Slot, floor time.Time) bool {
	if floor.IsZero() {
		return false
	}
	if candidate.Validate() != nil || held.Validate() != nil {
		return false
	}
	if candidate.EventKey == "" || candidate.EventKey != held.EventKey {
		return false
	}
	if candidate.SlotID == held.SlotID {
		return false
	}
	if !candidate.Reservable || !candidate.StartsAt.After(floor) {
		return false
	}
	if !candidate.StartsAt.Equal(held.StartsAt) {
		return candidate.StartsAt.Before(held.StartsAt)
	}
	return candidate.ZonePriority > held.ZonePriority
}
