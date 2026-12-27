package examplecafe

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"slot-sniper/internal/domain"
)

// Store identifies the café store. Only Example Main exists in
// this provider; Other City is a separate reservation site and would be
// a separate provider (example_cafe_other), never a flag flip here
// — seat capacities differ per store.
type Store string

const StoreExampleMain Store = "example_main"

// SeatType is the Example seat pool. Documented Example capacities:
// A = 2–4, B = 1–2, C = 1–6, so a party of 6 fits Seat C only.
type SeatType string

const (
	SeatA SeatType = "A"
	SeatB SeatType = "B"
	SeatC SeatType = "C"
)

// seatCapacity returns the documented Example party-size range for a
// seat type; ok is false for an unknown seat type.
func seatCapacity(seat SeatType) (min, max int, ok bool) {
	switch seat {
	case SeatA:
		return 2, 4, true
	case SeatB:
		return 1, 2, true
	case SeatC:
		return 1, 6, true
	}
	return 0, 0, false
}

// WatchMode is the watch's action posture. Observe/notify is the
// default and the only mode that needs no standing authorization:
// poll, and notify on a match; never book. Standing-book mode may
// book unattended, but only inside an exact StandingAuth scope
// (see StandingAuth.ValidateAgainst) — outside scope fails closed.
type WatchMode string

const (
	ModeObserveNotify WatchMode = "observe_notify"
	ModeStandingBook  WatchMode = "standing_book"
)

// JST is the café's timezone. Japan has no DST, so a fixed +09:00
// zone is exact and avoids a tzdata dependency on the executor.
var JST = time.FixedZone("JST", 9*60*60)

// Typed watch/scope failures. Callers branch on errors.Is, never on
// message text; messages never echo identity material.
var (
	ErrInvalidWatch        = errors.New("examplecafe: invalid watch definition")
	ErrOutsideStandingAuth = errors.New("examplecafe: outside standing authorization scope")
	ErrSlotMismatch        = errors.New("examplecafe: slot does not match watch")
)

// WatchDefinition is the typed cancellation-watch definition for
// this provider: exactly one store, an explicit date set, one
// party size, an explicit seat-type set, optional time-of-day
// bounds (empty = any time), and identity references only — never
// literal name/phone/email. Goods are structurally none: there is
// no field that could request paid goods.
type WatchDefinition struct {
	WatchID   string     `json:"watch_id" toml:"watch_id"`
	Store     Store      `json:"store" toml:"store"`
	Dates     []string   `json:"dates" toml:"dates"` // YYYY-MM-DD, JST, sorted unique
	PartySize int        `json:"party_size" toml:"party_size"`
	SeatTypes []SeatType `json:"seat_types" toml:"seat_types"`
	// EarliestTimeOfDay / LatestTimeOfDay bound slot start times
	// (JST, "HH:MM", inclusive). Empty means unbounded on that
	// side; both empty (the example default) means any slot time.
	EarliestTimeOfDay string           `json:"earliest_time_of_day,omitempty" toml:"earliest_time_of_day,omitempty"`
	LatestTimeOfDay   string           `json:"latest_time_of_day,omitempty" toml:"latest_time_of_day,omitempty"`
	Mode              WatchMode        `json:"mode" toml:"mode"`
	IdentityRef       domain.SecretRef `json:"identity_ref,omitempty" toml:"identity_ref,omitempty"`
	// EmailRef references the booking email identity. One active
	// reservation per email is a provider rule; the saga binds the
	// email-code relay to this ref so a code for another mailbox
	// can never be consumed here.
	EmailRef domain.SecretRef `json:"email_ref,omitempty" toml:"email_ref,omitempty"`
}

// Example pinned identity for the standing-book scope. Deploy
// wiring MUST use exactly the configured values: the watch ID and
// the identity/email SecretRef names are part of the authorized
// scope, not free config. A watch or authorization carrying any
// other watch ID or ref pair — including both refs swapped
// together on watch and authorization — is outside scope and
// mints / validates nothing (see isExampleScope / ValidateScope).
// The refs are names only; the identity material and mailbox
// credential behind them live in config tier, never here. The
// values below are example values; a real deployment pins its own.
const (
	ExampleWatchID     = "example-cafe-2027-03-10-11-party6-seat-c"
	ExampleIdentityRef = domain.SecretRef("ref:example-cafe-identity")
	ExampleEmailRef    = domain.SecretRef("ref:example-cafe-email")
)

// DefaultExampleWatch is an example watch shape: the example
// store, 2027-03-10..11, party of 6, Seat C only, 10:30-19:00
// JST time bounds. It illustrates the exact-scope standing-book
// envelope; it is not a live target. The code default mode
// remains observe/notify until fixture verification plus a
// capture/deploy unit flip it — standing-book is still
// fixture-blocked and nothing polls or books live before then.
// Identity/email refs are supplied at wiring time; empty refs
// validate for observe mode but block any booking attempt.
// Standing-book additionally requires exactly
// ExampleIdentityRef/ExampleEmailRef (deploy must use those
// names verbatim, or re-pin the example constants).
func DefaultExampleWatch(identityRef, emailRef domain.SecretRef) WatchDefinition {
	return WatchDefinition{
		WatchID:           ExampleWatchID,
		Store:             StoreExampleMain,
		Dates:             []string{"2027-03-10", "2027-03-11"},
		PartySize:         6,
		SeatTypes:         []SeatType{SeatC},
		EarliestTimeOfDay: "10:30",
		LatestTimeOfDay:   "19:00",
		Mode:              ModeObserveNotify,
		IdentityRef:       identityRef,
		EmailRef:          emailRef,
	}
}

// TargetKey is the canonical coordinator target key for the watch:
// store, date span, party, and seat set. Two watches that differ
// in any of those are different targets; mode/refs are posture,
// not identity.
func (w WatchDefinition) TargetKey() string {
	seats := make([]string, 0, len(w.SeatTypes))
	for _, s := range w.SeatTypes {
		seats = append(seats, string(s))
	}
	sort.Strings(seats)
	return fmt.Sprintf("%s:%s:party%d:seat%s",
		w.Store, strings.Join(w.Dates, ","), w.PartySize, strings.Join(seats, ""))
}

// Validate reports whether the watch is coherent and bookable in
// principle: known store, non-empty sorted-unique real dates,
// party 1–6 (the provider maximum; children 0+ count), every seat
// type known and able to hold the party (party 6 ⇒ Seat C only in
// Example), coherent time bounds, a known mode, and well-formed
// secret refs when present. Standing-book mode additionally
// requires both identity refs — an unattended booking must know
// whose name/phone/email it books under before a slot appears,
// not discover the gap inside the 15-minute hold.
func (w WatchDefinition) Validate() error {
	if w.WatchID == "" {
		return fmt.Errorf("%w: empty watch_id", ErrInvalidWatch)
	}
	if w.Store != StoreExampleMain {
		return fmt.Errorf("%w: unknown store", ErrInvalidWatch)
	}
	if len(w.Dates) == 0 {
		return fmt.Errorf("%w: no dates", ErrInvalidWatch)
	}
	for i, d := range w.Dates {
		if _, err := time.ParseInLocation("2006-01-02", d, JST); err != nil {
			return fmt.Errorf("%w: bad date", ErrInvalidWatch)
		}
		if i > 0 && w.Dates[i-1] >= d {
			return fmt.Errorf("%w: dates not sorted unique", ErrInvalidWatch)
		}
	}
	if w.PartySize < 1 || w.PartySize > 6 {
		return fmt.Errorf("%w: party_size out of range 1..6", ErrInvalidWatch)
	}
	if len(w.SeatTypes) == 0 {
		return fmt.Errorf("%w: no seat types", ErrInvalidWatch)
	}
	seenSeat := map[SeatType]bool{}
	for _, seat := range w.SeatTypes {
		min, max, ok := seatCapacity(seat)
		if !ok {
			return fmt.Errorf("%w: unknown seat type", ErrInvalidWatch)
		}
		if seenSeat[seat] {
			return fmt.Errorf("%w: duplicate seat type", ErrInvalidWatch)
		}
		seenSeat[seat] = true
		if w.PartySize < min || w.PartySize > max {
			return fmt.Errorf("%w: seat type cannot hold party", ErrInvalidWatch)
		}
	}
	earliest, err := parseTimeOfDay(w.EarliestTimeOfDay)
	if err != nil {
		return fmt.Errorf("%w: bad earliest_time_of_day", ErrInvalidWatch)
	}
	latest, err := parseTimeOfDay(w.LatestTimeOfDay)
	if err != nil {
		return fmt.Errorf("%w: bad latest_time_of_day", ErrInvalidWatch)
	}
	if w.EarliestTimeOfDay != "" && w.LatestTimeOfDay != "" && latest < earliest {
		return fmt.Errorf("%w: latest before earliest", ErrInvalidWatch)
	}
	if w.Mode != ModeObserveNotify && w.Mode != ModeStandingBook {
		return fmt.Errorf("%w: unknown mode", ErrInvalidWatch)
	}
	if w.IdentityRef != "" && w.IdentityRef.Validate() != nil {
		return fmt.Errorf("%w: bad identity_ref", ErrInvalidWatch)
	}
	if w.EmailRef != "" && w.EmailRef.Validate() != nil {
		return fmt.Errorf("%w: bad email_ref", ErrInvalidWatch)
	}
	if w.Mode == ModeStandingBook && (w.IdentityRef == "" || w.EmailRef == "") {
		return fmt.Errorf("%w: standing_book requires identity_ref and email_ref", ErrInvalidWatch)
	}
	return nil
}

// parseTimeOfDay parses "HH:MM" to minutes since midnight; empty
// is (0, nil) and means unbounded (callers check emptiness).
func parseTimeOfDay(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, err
	}
	return t.Hour()*60 + t.Minute(), nil
}

// CandidateSlot is one structured calendar slot as judged against
// the watch. PriceMinor is the seat price in minor units (¥0 for
// this provider; goods are never part of a candidate). A non-zero
// price is outside every standing authorization this package
// mints and fails closed.
type CandidateSlot struct {
	Slot       domain.Slot `json:"slot"`
	Date       string      `json:"date"` // YYYY-MM-DD JST
	SeatType   SeatType    `json:"seat_type"`
	PartySize  int         `json:"party_size"`
	PriceMinor int64       `json:"price_minor"`
	Currency   string      `json:"currency"`
}

// SlotID is the candidate's provider slot identity.
func (c CandidateSlot) SlotID() string { return c.Slot.SlotID }

// Matches reports whether the candidate is exactly what the watch
// asks for: reservable, a watched date, a watched seat type that
// holds the party, the exact party size, inside the time-of-day
// bounds (JST), and ¥0. Any deviation is ErrSlotMismatch with a
// non-sensitive reason; the saga never relaxes a mismatch into a
// booking.
func (w WatchDefinition) Matches(c CandidateSlot) error {
	if err := w.Validate(); err != nil {
		return err
	}
	if c.Slot.Validate() != nil || !c.Slot.Reservable {
		return fmt.Errorf("%w: not reservable", ErrSlotMismatch)
	}
	dateOK := false
	for _, d := range w.Dates {
		if c.Date == d {
			dateOK = true
		}
	}
	// The structured date must agree with the slot start in JST;
	// a disagreement is schema drift, not a match.
	if c.Slot.StartsAt.In(JST).Format("2006-01-02") != c.Date {
		return fmt.Errorf("%w: date/start disagreement", ErrSlotMismatch)
	}
	if !dateOK {
		return fmt.Errorf("%w: date not watched", ErrSlotMismatch)
	}
	seatOK := false
	for _, s := range w.SeatTypes {
		if c.SeatType == s {
			seatOK = true
		}
	}
	if !seatOK {
		return fmt.Errorf("%w: seat type not watched", ErrSlotMismatch)
	}
	if c.PartySize != w.PartySize {
		return fmt.Errorf("%w: party size differs", ErrSlotMismatch)
	}
	if c.PriceMinor != 0 || (c.Currency != "" && c.Currency != "JPY") {
		return fmt.Errorf("%w: non-zero price", ErrSlotMismatch)
	}
	startJST := c.Slot.StartsAt.In(JST)
	minutes := startJST.Hour()*60 + startJST.Minute()
	if w.EarliestTimeOfDay != "" {
		earliest, _ := parseTimeOfDay(w.EarliestTimeOfDay)
		if minutes < earliest {
			return fmt.Errorf("%w: before earliest bound", ErrSlotMismatch)
		}
	}
	if w.LatestTimeOfDay != "" {
		latest, _ := parseTimeOfDay(w.LatestTimeOfDay)
		if minutes > latest {
			return fmt.Errorf("%w: after latest bound", ErrSlotMismatch)
		}
	}
	return nil
}

// Example standing-book scope: the ONLY scope a StandingAuth may
// ever cover in this package. Minting refuses any other watch
// shape, and validation re-pins every field against these
// constants, so a hand-built or config-loaded authorization for
// different dates, party, seats, or time bounds is outside scope
// even if watch and authorization agree with each other. Widening
// the scope is a code change with a fresh operator ack, never a
// config edit. Dates/party/seats below are example values.
var (
	exampleScopeDates     = []string{"2027-03-10", "2027-03-11"}
	exampleScopePartySize = 6
	exampleScopeSeatTypes = []SeatType{SeatC}
	exampleScopeEarliest  = "10:30"
	exampleScopeLatest    = "19:00"
	exampleScopeExpiry    = time.Date(2027, 3, 11, 8, 0, 0, 0, JST).UTC()
)

// isExampleScope reports whether w is exactly the example
// standing-book scope: ExampleWatchID, the example store,
// 2027-03-10..11, party 6, Seat C only, 10:30-19:00 JST bounds,
// standing-book mode, and exactly ExampleIdentityRef /
// ExampleEmailRef. Ref values are pinned, not merely
// well-formed: any other pair — however plausible, and even if a
// matching authorization carries the same swapped pair — is not
// the pinned scope.
func isExampleScope(w WatchDefinition) bool {
	return w.WatchID == ExampleWatchID &&
		w.Store == StoreExampleMain &&
		equalStrings(w.Dates, exampleScopeDates) &&
		w.PartySize == exampleScopePartySize &&
		equalSeats(w.SeatTypes, exampleScopeSeatTypes) &&
		w.EarliestTimeOfDay == exampleScopeEarliest &&
		w.LatestTimeOfDay == exampleScopeLatest &&
		w.Mode == ModeStandingBook &&
		w.IdentityRef == ExampleIdentityRef &&
		w.EmailRef == ExampleEmailRef
}

// StandingAuth is the pre-approved envelope for unattended booking
// of exactly one watch (TAP_APPROVE Track B concept, ¥0 form):
// standing policy is pre-approval inside the scope, and anything
// outside the scope fails closed — there is no overage band, no
// tap fallback, and no partial match. The scope is deliberately
// exact and pinned (see isExampleScope): same watch, store,
// dates, party, seat set, time-of-day bounds, and identity/email
// refs; ¥0 total; book-only (cancel/change/goods all false and
// required false); terms risk explicitly acked by the owner; and
// a hard expiry at the last date's 08:00 JST booking close.
type StandingAuth struct {
	WatchID           string           `json:"watch_id" toml:"watch_id"`
	Provider          string           `json:"provider" toml:"provider"`
	Store             Store            `json:"store" toml:"store"`
	Dates             []string         `json:"dates" toml:"dates"`
	PartySize         int              `json:"party_size" toml:"party_size"`
	SeatTypes         []SeatType       `json:"seat_types" toml:"seat_types"`
	EarliestTimeOfDay string           `json:"earliest_time_of_day" toml:"earliest_time_of_day"`
	LatestTimeOfDay   string           `json:"latest_time_of_day" toml:"latest_time_of_day"`
	IdentityRef       domain.SecretRef `json:"identity_ref" toml:"identity_ref"`
	EmailRef          domain.SecretRef `json:"email_ref" toml:"email_ref"`
	MaxTotalMinor     int64            `json:"max_total_minor" toml:"max_total_minor"` // must be 0
	Currency          string           `json:"currency" toml:"currency"`               // must be JPY
	BookOnly          bool             `json:"book_only" toml:"book_only"`             // must be true
	AllowCancel       bool             `json:"allow_cancel" toml:"allow_cancel"`       // must be false
	AllowChange       bool             `json:"allow_change" toml:"allow_change"`       // must be false
	AllowGoods        bool             `json:"allow_goods" toml:"allow_goods"`         // must be false
	TermsRiskAcked    bool             `json:"terms_risk_acked" toml:"terms_risk_acked"`
	AckedAt           time.Time        `json:"acked_at" toml:"acked_at"`
	ExpiresAt         time.Time        `json:"expires_at" toml:"expires_at"`
}

// StandingAuthForExample mints the exact-scope authorization for
// watch from an explicit operator ack instant. It refuses a zero ack
// (an ack must be an event, not a default), an ack at/after the
// scope expiry, and any watch that is not exactly the owner
// standing-book scope (isExampleScope) — a February party-2 watch,
// widened time bounds, or a missing ref mints nothing. Expiry is
// 08:00 JST on 2027-03-11 — bookings for a day close at 08:00
// that morning, so authorizing past that instant would authorize
// nothing bookable.
func StandingAuthForExample(w WatchDefinition, ackedAt time.Time) (StandingAuth, error) {
	if ackedAt.IsZero() {
		return StandingAuth{}, fmt.Errorf("%w: zero ack time", ErrOutsideStandingAuth)
	}
	if err := w.Validate(); err != nil {
		return StandingAuth{}, err
	}
	if !isExampleScope(w) {
		return StandingAuth{}, fmt.Errorf("%w: watch is not the owner standing-book scope", ErrOutsideStandingAuth)
	}
	if !ackedAt.Before(exampleScopeExpiry) {
		return StandingAuth{}, fmt.Errorf("%w: ack at or after scope expiry", ErrOutsideStandingAuth)
	}
	return StandingAuth{
		WatchID:           w.WatchID,
		Provider:          ProviderName,
		Store:             w.Store,
		Dates:             append([]string(nil), w.Dates...),
		PartySize:         w.PartySize,
		SeatTypes:         append([]SeatType(nil), w.SeatTypes...),
		EarliestTimeOfDay: w.EarliestTimeOfDay,
		LatestTimeOfDay:   w.LatestTimeOfDay,
		IdentityRef:       w.IdentityRef,
		EmailRef:          w.EmailRef,
		MaxTotalMinor:     0,
		Currency:          "JPY",
		BookOnly:          true,
		AllowCancel:       false,
		AllowChange:       false,
		AllowGoods:        false,
		TermsRiskAcked:    true,
		AckedAt:           ackedAt.UTC(),
		ExpiresAt:         exampleScopeExpiry,
	}, nil
}

// ValidateScope fails closed unless the authorization exactly
// covers watch at now, independent of any candidate: the watch
// must be the owner standing-book scope, and every authorization
// field must equal both the watch and the pinned constants
// (dates, party, seats, time bounds, identity/email refs, ¥0,
// book-only, acked terms, pinned expiry). A widened bound, a
// swapped identity/email ref, or a February party-2 shape fails
// here even if watch and authorization were widened together.
func (a StandingAuth) ValidateScope(w WatchDefinition, now time.Time) error {
	outside := func(reason string) error {
		return fmt.Errorf("%w: %s", ErrOutsideStandingAuth, reason)
	}
	if err := w.Validate(); err != nil {
		return outside("invalid watch")
	}
	if !isExampleScope(w) {
		return outside("watch is not the owner standing-book scope")
	}
	if a.WatchID != w.WatchID || a.WatchID != ExampleWatchID ||
		a.Provider != ProviderName || a.Store != w.Store {
		return outside("watch identity differs")
	}
	if !equalStrings(a.Dates, w.Dates) || !equalStrings(a.Dates, exampleScopeDates) {
		return outside("dates differ")
	}
	if a.PartySize != w.PartySize || a.PartySize != exampleScopePartySize {
		return outside("party size differs")
	}
	if !equalSeats(a.SeatTypes, w.SeatTypes) || !equalSeats(a.SeatTypes, exampleScopeSeatTypes) {
		return outside("seat types differ")
	}
	if a.EarliestTimeOfDay != w.EarliestTimeOfDay || a.EarliestTimeOfDay != exampleScopeEarliest ||
		a.LatestTimeOfDay != w.LatestTimeOfDay || a.LatestTimeOfDay != exampleScopeLatest {
		return outside("time bounds differ")
	}
	if a.IdentityRef != w.IdentityRef || a.EmailRef != w.EmailRef ||
		a.IdentityRef != ExampleIdentityRef || a.EmailRef != ExampleEmailRef {
		return outside("identity/email refs differ")
	}
	if a.MaxTotalMinor != 0 || a.Currency != "JPY" {
		return outside("non-zero spend scope")
	}
	if !a.BookOnly || a.AllowCancel || a.AllowChange || a.AllowGoods {
		return outside("not book-only/no-goods scope")
	}
	if !a.TermsRiskAcked || a.AckedAt.IsZero() {
		return outside("terms risk not acked")
	}
	if !a.ExpiresAt.Equal(exampleScopeExpiry) || !a.AckedAt.Before(a.ExpiresAt) ||
		!now.Before(a.ExpiresAt) || now.Before(a.AckedAt) {
		return outside("authorization not in force")
	}
	return nil
}

// ValidateAgainst fails closed unless the authorization exactly
// covers booking candidate under watch at now: ValidateScope plus
// the candidate matching the watch (which enforces the pinned
// time bounds on the slot start) at ¥0. This is the gate the saga
// and the provider run immediately before the select and confirm
// once-steps, not only at watch setup, so a scope change mid-hold
// cannot ride an earlier check.
func (a StandingAuth) ValidateAgainst(w WatchDefinition, c CandidateSlot, now time.Time) error {
	if err := a.ValidateScope(w, now); err != nil {
		return err
	}
	if err := w.Matches(c); err != nil {
		return fmt.Errorf("%w: candidate does not match watch", ErrOutsideStandingAuth)
	}
	if c.PriceMinor > a.MaxTotalMinor {
		return fmt.Errorf("%w: price above authorized total", ErrOutsideStandingAuth)
	}
	return nil
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalSeats(a, b []SeatType) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ToDomainWatchSpec converts the watch to the coordinator's
// generic WatchSpec for planner/policy integration. Observe mode
// maps to NOTIFY + AlertOnly (poll and report, never promote);
// standing-book maps to AUTO with AlertOnly false — but AUTO here
// is still bounded by StandingAuth inside the saga, and the
// provider stays hypothesis-blocked until fixture verification,
// so this conversion alone enables nothing live. Cadence defaults
// encode the human-cadence polling floor (poll 120s, min 60s; see
// poll.go). FloorAt is midnight JST on the first watched date, so
// only slots on/after that date are strictly after the floor.
func (w WatchDefinition) ToDomainWatchSpec(accountID string) (domain.WatchSpec, error) {
	if err := w.Validate(); err != nil {
		return domain.WatchSpec{}, err
	}
	if accountID == "" {
		return domain.WatchSpec{}, fmt.Errorf("%w: empty account_id", ErrInvalidWatch)
	}
	first, err := time.ParseInLocation("2006-01-02", w.Dates[0], JST)
	if err != nil {
		return domain.WatchSpec{}, fmt.Errorf("%w: bad first date", ErrInvalidWatch)
	}
	spec := domain.WatchSpec{
		WatchID:             w.WatchID,
		Provider:            ProviderName,
		AccountID:           accountID,
		TargetKey:           w.TargetKey(),
		Enabled:             true,
		FloorAt:             first.UTC(),
		AllowChangeRisk:     false, // book-only, structurally
		RequiresTakeover:    true,  // captcha + email code are human-boundary seams
		PollIntervalSeconds: 120,
		MinIntervalSeconds:  60,
		SecretRef:           w.IdentityRef,
		GlobalQuotaCap:      1, // one reservation per email; one booking total
		QuotaWindowKind:     domain.WindowKindUTCDay,
	}
	if w.Mode == ModeObserveNotify {
		spec.Mode = domain.PolicyModeNotify
		spec.AlertOnly = true
	} else {
		spec.Mode = domain.PolicyModeAuto
		spec.AlertOnly = false
	}
	if err := spec.Validate(); err != nil {
		return domain.WatchSpec{}, err
	}
	return spec, nil
}
