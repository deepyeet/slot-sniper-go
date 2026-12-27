package domain

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
)

// canonicalHash hashes a canonical representation under a domain
// separator, so hashes of different types can never collide by
// construction. The representation must be a struct of plain values
// (strings, numbers, slices thereof) whose encoding/json form is
// deterministic: struct field order is fixed, and callers sort and
// normalize slices before hashing. Marshal of such a value cannot
// fail; the empty string is returned if it somehow does, and an
// empty hash must be treated as an error by callers, never as a
// match.
func canonicalHash(separator string, canonical any) string {
	data, err := json.Marshal(canonical)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(append([]byte(separator+"\n"), data...))
	return hex.EncodeToString(sum[:])
}

// unmarshalStrictJSON decodes data into dst (a pointer to a struct
// alias), rejecting unknown fields and trailing data. Errors are
// collapsed to err so decoder messages — which can contain
// attacker-chosen field names — never echo input into logs.
func unmarshalStrictJSON(data []byte, dst any, err error) error {
	if string(bytes.TrimSpace(data)) == "null" {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if decodeErr := dec.Decode(dst); decodeErr != nil {
		return err
	}
	var extra any
	if decodeErr := dec.Decode(&extra); decodeErr != io.EOF {
		return err
	}
	return nil
}

// StepParams is the typed, closed parameter set for one step. There
// is deliberately no free-form map: a secret can only be carried as
// a SecretRef, so a literal credential has no field to hide in, and
// UnmarshalJSON rejects unknown fields so one cannot be smuggled
// alongside the known ones either.
type StepParams struct {
	EndpointName string    `json:"endpoint_name"`
	TargetSlotID string    `json:"target_slot_id,omitempty"`
	ZoneCode     string    `json:"zone_code,omitempty"`
	HeldID       string    `json:"held_id,omitempty"`
	Quantity     int       `json:"quantity,omitempty"`
	SecretRef    SecretRef `json:"secret_ref,omitempty"`
}

var errInvalidStepParams = errors.New("domain: invalid StepParams")

// Validate reports whether the params may be dispatched: an
// endpoint is named, Quantity is non-negative, and SecretRef, when
// present, is a well-formed reference. The error does not echo
// field values.
func (p StepParams) Validate() error {
	if p.EndpointName == "" {
		return errInvalidStepParams
	}
	if p.Quantity < 0 {
		return errInvalidStepParams
	}
	if p.SecretRef != "" {
		if err := p.SecretRef.Validate(); err != nil {
			return errInvalidStepParams
		}
	}
	return nil
}

// canonicalStepParams is StepParams with SecretRef as a plain
// string, so the canonical form can carry the "<invalid>"
// placeholder for a malformed reference (which SecretRef's own
// MarshalJSON would refuse to encode).
type canonicalStepParams struct {
	EndpointName string `json:"endpoint_name"`
	TargetSlotID string `json:"target_slot_id,omitempty"`
	ZoneCode     string `json:"zone_code,omitempty"`
	HeldID       string `json:"held_id,omitempty"`
	Quantity     int    `json:"quantity,omitempty"`
	SecretRef    string `json:"secret_ref,omitempty"`
}

// CanonicalHash returns the SHA-256 hex of the canonical encoding
// of p, for step-intent/outcome binding. Equal params hash equal
// regardless of how they were constructed. An invalid SecretRef is
// hashed as the "<invalid>" placeholder, never as itself: the
// rejected text may be a literal secret, and a hash of it would be
// brute-forceable. Distinct invalid references therefore share a
// hash; that is safe only because Validate rejects them before
// dispatch, and callers must not dispatch params that fail Validate.
func (p StepParams) CanonicalHash() string {
	secretRef := string(p.SecretRef)
	if p.SecretRef != "" && p.SecretRef.Validate() != nil {
		secretRef = invalidString
	}
	return canonicalHash("slot-sniper/step-params/v1", canonicalStepParams{
		EndpointName: p.EndpointName,
		TargetSlotID: p.TargetSlotID,
		ZoneCode:     p.ZoneCode,
		HeldID:       p.HeldID,
		Quantity:     p.Quantity,
		SecretRef:    secretRef,
	})
}

// UnmarshalJSON decodes StepParams strictly: unknown fields,
// trailing data, null, a malformed SecretRef, and params that fail
// Validate are all errors. On error *p is left unchanged.
func (p *StepParams) UnmarshalJSON(data []byte) error {
	type stepParamsAlias StepParams
	var decoded stepParamsAlias
	if err := unmarshalStrictJSON(data, &decoded, errInvalidStepParams); err != nil {
		return err
	}
	params := StepParams(decoded)
	if err := params.Validate(); err != nil {
		return err
	}
	*p = params
	return nil
}

// ApprovalPreimage is the canonical target an approval authorizes.
// Its Hash binds the owner's decision to exactly this watch,
// provider, account, run, target, and policy/recipe version; any
// change to any field is a different approval.
type ApprovalPreimage struct {
	Kind              ApprovalKind `json:"kind"`
	WatchID           string       `json:"watch_id"`
	Provider          string       `json:"provider"`
	AccountID         string       `json:"account_id"`
	RunID             string       `json:"run_id"`
	TargetSlotID      string       `json:"target_slot_id,omitempty"`
	TargetStartsAtUTC string       `json:"target_starts_at_utc,omitempty"`
	HeldIDToDelete    string       `json:"held_id_to_delete,omitempty"`
	PolicyVersion     int64        `json:"policy_version"`
	PolicyHash        string       `json:"policy_hash"`
	RecipeHash        string       `json:"recipe_hash,omitempty"`
}

var errInvalidApprovalPreimage = errors.New("domain: invalid ApprovalPreimage")

// Validate reports whether the preimage is complete enough to bind
// an approval: a valid Kind, non-empty WatchID/Provider/AccountID/
// RunID/PolicyHash, a non-negative PolicyVersion, and a
// TargetStartsAtUTC that, when present, is strict TSFormat. The
// error does not echo field values.
func (a ApprovalPreimage) Validate() error {
	if err := a.Kind.Validate(); err != nil {
		return errInvalidApprovalPreimage
	}
	if a.WatchID == "" || a.Provider == "" || a.AccountID == "" ||
		a.RunID == "" || a.PolicyHash == "" {
		return errInvalidApprovalPreimage
	}
	if a.PolicyVersion < 0 {
		return errInvalidApprovalPreimage
	}
	if a.TargetStartsAtUTC != "" {
		if _, err := ParseTS(a.TargetStartsAtUTC); err != nil {
			return errInvalidApprovalPreimage
		}
	}
	return nil
}

type canonicalApprovalPreimage struct {
	Kind              string `json:"kind"`
	WatchID           string `json:"watch_id"`
	Provider          string `json:"provider"`
	AccountID         string `json:"account_id"`
	RunID             string `json:"run_id"`
	TargetSlotID      string `json:"target_slot_id,omitempty"`
	TargetStartsAtUTC string `json:"target_starts_at_utc,omitempty"`
	HeldIDToDelete    string `json:"held_id_to_delete,omitempty"`
	PolicyVersion     int64  `json:"policy_version"`
	PolicyHash        string `json:"policy_hash"`
	RecipeHash        string `json:"recipe_hash,omitempty"`
}

// Hash returns the SHA-256 hex of the canonical encoding of a.
// TargetStartsAtUTC is normalized through ParseTS/FormatTS when it
// parses, so equivalent representations of the same instant hash
// equal; an unparseable value is hashed verbatim, which keeps it
// distinct from every valid preimage (and Validate rejects it
// before an approval is issued). An invalid Kind is likewise hashed
// verbatim: the hash output reveals nothing about it, and distinct
// invalid kinds stay distinct.
func (a ApprovalPreimage) Hash() string {
	startsAt := a.TargetStartsAtUTC
	if parsed, err := ParseTS(startsAt); err == nil {
		startsAt = FormatTS(parsed)
	}
	return canonicalHash("slot-sniper/approval-preimage/v1", canonicalApprovalPreimage{
		Kind:              string(a.Kind),
		WatchID:           a.WatchID,
		Provider:          a.Provider,
		AccountID:         a.AccountID,
		RunID:             a.RunID,
		TargetSlotID:      a.TargetSlotID,
		TargetStartsAtUTC: startsAt,
		HeldIDToDelete:    a.HeldIDToDelete,
		PolicyVersion:     a.PolicyVersion,
		PolicyHash:        a.PolicyHash,
		RecipeHash:        a.RecipeHash,
	})
}

// UnmarshalJSON decodes an ApprovalPreimage strictly: unknown
// fields, trailing data, null, an invalid Kind, and a preimage that
// fails Validate are all errors. On error *a is left unchanged.
func (a *ApprovalPreimage) UnmarshalJSON(data []byte) error {
	type approvalPreimageAlias ApprovalPreimage
	var decoded approvalPreimageAlias
	if err := unmarshalStrictJSON(data, &decoded, errInvalidApprovalPreimage); err != nil {
		return err
	}
	preimage := ApprovalPreimage(decoded)
	if err := preimage.Validate(); err != nil {
		return err
	}
	*a = preimage
	return nil
}

// HeldSummary is one held reservation as seen in a state snapshot.
type HeldSummary struct {
	HeldID string `json:"held_id"`
	SlotID string `json:"slot_id"`
	Status string `json:"status"`
}

// StateSnapshot is the noise-free view of provider state used for
// pre/post-step fingerprint comparison: which reservations are held
// and which carts are pending, for one account and route. Display
// noise (ordering, duplicates, timestamps, prose) is excluded by
// construction.
type StateSnapshot struct {
	AccountID      string        `json:"account_id"`
	Held           []HeldSummary `json:"held"`
	PendingCartIDs []string      `json:"pending_cart_ids"`
	RouteKey       string        `json:"route_key"`
}

type canonicalStateSnapshot struct {
	AccountID      string        `json:"account_id"`
	Held           []HeldSummary `json:"held"`
	PendingCartIDs []string      `json:"pending_cart_ids"`
	RouteKey       string        `json:"route_key"`
}

// Fingerprint returns the SHA-256 hex of the canonical encoding of
// s. It is permutation-invariant on Held and PendingCartIDs,
// duplicate-insensitive on both, and treats nil and empty slices
// alike, so the same provider state fingerprints equal however the
// driver happened to list it. Any difference in account, held set,
// pending carts, or route changes the fingerprint. The receiver is
// not mutated.
func (s StateSnapshot) Fingerprint() string {
	held := slices.Clone(s.Held)
	slices.SortFunc(held, func(a, b HeldSummary) int {
		if c := cmp.Compare(a.HeldID, b.HeldID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.SlotID, b.SlotID); c != 0 {
			return c
		}
		return cmp.Compare(a.Status, b.Status)
	})
	held = slices.Compact(held)
	if held == nil {
		held = []HeldSummary{}
	}

	carts := slices.Clone(s.PendingCartIDs)
	slices.Sort(carts)
	carts = slices.Compact(carts)
	if carts == nil {
		carts = []string{}
	}

	return canonicalHash("slot-sniper/state-snapshot/v1", canonicalStateSnapshot{
		AccountID:      s.AccountID,
		Held:           held,
		PendingCartIDs: carts,
		RouteKey:       s.RouteKey,
	})
}
