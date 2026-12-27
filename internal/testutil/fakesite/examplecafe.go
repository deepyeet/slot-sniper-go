package fakesite

import (
	"encoding/json"
	"net/http"
	"time"

	"slot-sniper/internal/domain"
)

// This file models the Example Café EXAMPLE cancellation-booking
// flow as a synthetic fixture (docs/EXAMPLE_CAFE.md): terms →
// reCAPTCHA gate → party size → calendar → slot select (15-minute
// hold) → identity → email auth code → skip goods → confirm →
// reservation read-back. Routes and wire shapes are invented for
// the loopback fakesite; nothing here claims to match the real
// reservation site, and the provider specs stay
// ProvenanceHypothesis. There is deliberately no cancel/change
// route for this flow: book-only is structural in the fixture too.
//
// Programmable faults: captcha challenges at a named step
// (including mid-hold re-challenge), congestion responses on the
// calendar, short hold duration (expiry), duplicate-email
// rejection, wrong email code, and ambiguous confirm (commit then
// 500, 500 without commit, or commit with lagging read-back).

// Example Café fixture route paths.
const (
	PathExampleTerms       = "/examplecafe/terms"
	PathExampleTermsAgree  = "/examplecafe/api/terms/agree"
	PathExampleCaptcha     = "/examplecafe/api/captcha/attempt"
	PathExampleParty       = "/examplecafe/api/party"
	PathExampleCalendar    = "/examplecafe/api/calendar"
	PathExampleSlotSelect  = "/examplecafe/api/slot/select"
	PathExampleIdentity    = "/examplecafe/api/identity"
	PathExampleEmailCode   = "/examplecafe/api/email-code"
	PathExampleGoods       = "/examplecafe/api/goods"
	PathExampleConfirm     = "/examplecafe/api/confirm"
	PathExampleReservation = "/examplecafe/api/reservation"
	PathExampleGoodsPay    = "/examplecafe/goods/pay"
)

// ExampleSessionCookieName is the fake flow session cookie.
const ExampleSessionCookieName = "examplecafe_session"

// DefaultExampleEmailCode is the fixture auth code. It is a test
// value, not a credential; tests relay it through the saga's
// CodeRelay seam exactly as an owner relay would.
const DefaultExampleEmailCode = "123456"

// ExampleSlot is one calendar slot in the fixture.
type ExampleSlot struct {
	SlotID     string
	Date       string // YYYY-MM-DD
	SeatType   string // A, B, or C
	PartySize  int
	StartsAt   time.Time
	Capacity   int
	Reservable bool
	PriceMinor int64
	Currency   string
}

// ExampleReservation is one committed fixture reservation (the
// test oracle; read-back may lag it under the lag fault).
type ExampleReservation struct {
	ReservationID string
	SlotID        string
	Date          string
	SeatType      string
	PartySize     int
	StartsAt      time.Time
}

// ExampleConfirmMode selects the confirm fault behavior.
type ExampleConfirmMode string

const (
	ExampleConfirmClean             ExampleConfirmMode = "clean"
	ExampleConfirmAmbiguousCommit   ExampleConfirmMode = "ambiguous_commit"    // commit, then HTTP 500
	ExampleConfirmAmbiguousNoCommit ExampleConfirmMode = "ambiguous_no_commit" // HTTP 500, no commit
)

type exampleHold struct {
	holdID    string
	slotID    string
	expiresAt time.Time
	identity  bool
	email     string
	codeOK    bool
	goodsOK   bool
}

type exampleCafeState struct {
	slots        []ExampleSlot
	reservations []ExampleReservation
	resSeq       int
	holdSeq      int
	hold         *exampleHold
	holdDuration time.Duration

	termsLoaded bool
	agreed      bool
	partySet    bool
	partySize   int

	captchaAt       map[string]int // step -> remaining challenges
	captchaCleared  bool
	captchaAttempts int

	congestionRemaining int
	readBackOverride    *ExampleReservation
	emailCode           string
	duplicateEmail      string
	confirmMode         ExampleConfirmMode
	readLagRemaining    int
}

func newExampleCafeState() *exampleCafeState {
	return &exampleCafeState{
		holdDuration: 15 * time.Minute,
		captchaAt:    map[string]int{},
		emailCode:    DefaultExampleEmailCode,
		confirmMode:  ExampleConfirmClean,
	}
}

// SetExampleSlots replaces the calendar fixture and resets flow
// state (hold, agreement, party) while keeping committed
// reservations, so a test can re-arm a fresh attempt.
func (s *Server) SetExampleSlots(slots []ExampleSlot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pc.slots = append([]ExampleSlot(nil), slots...)
	s.pc.hold = nil
	s.pc.termsLoaded = false
	s.pc.agreed = false
	s.pc.partySet = false
	s.pc.captchaCleared = false
}

// SetExampleCaptcha arms n captcha challenges at a flow step
// ("agree_terms", "set_party", "scan_calendar",
// "submit_identity", "submit_email_code", "skip_goods"). Each
// challenge gates the step until the captcha endpoint receives
// the fixture answer, modelling initial challenge and mid-hold
// re-challenge alike.
func (s *Server) SetExampleCaptcha(step string, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n <= 0 {
		delete(s.pc.captchaAt, step)
		return
	}
	s.pc.captchaAt[step] = n
}

// ExampleCaptchaAttempts returns authenticated captcha attempts.
func (s *Server) ExampleCaptchaAttempts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pc.captchaAttempts
}

// SetExampleCongestion makes the next n calendar scans return the
// congestion surface (503, error "congestion").
func (s *Server) SetExampleCongestion(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pc.congestionRemaining = n
}

// SetExampleHoldDuration overrides the 15-minute hold (tests use
// milliseconds to exercise expiry without sleeping).
func (s *Server) SetExampleHoldDuration(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pc.holdDuration = d
}

// SetExampleEmailCode sets the fixture auth code.
func (s *Server) SetExampleEmailCode(code string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pc.emailCode = code
}

// SetExampleDuplicateEmail makes identity submission with this
// email fail as duplicate-reservation (one reservation per email).
func (s *Server) SetExampleDuplicateEmail(email string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pc.duplicateEmail = email
}

// SetExampleConfirmMode selects the confirm fault behavior.
func (s *Server) SetExampleConfirmMode(mode ExampleConfirmMode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pc.confirmMode = mode
}

// SetExampleReadLag makes the next n reservation read-backs report
// no reservations (lagging read model after an ambiguous commit).
func (s *Server) SetExampleReadLag(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pc.readLagRemaining = n
}

// SetExampleReadBackOverride makes reservation read-backs report
// the given shape fields instead of the committed record's (zero
// fields keep the committed value), modelling a read model that
// disagrees with the authorized slot on date/seat/party/start.
// The committed oracle (ExampleReservations) is unaffected. Pass
// nil to clear.
func (s *Server) SetExampleReadBackOverride(override *ExampleReservation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if override == nil {
		s.pc.readBackOverride = nil
		return
	}
	copied := *override
	s.pc.readBackOverride = &copied
}

// ExampleReservations returns committed reservations (oracle;
// never lags).
func (s *Server) ExampleReservations() []ExampleReservation {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]ExampleReservation(nil), s.pc.reservations...)
}

// exampleGateLocked reports whether step is captcha-gated right
// now. A cleared challenge is consumed by the retry. Caller holds
// s.mu.
func (s *Server) exampleGateLocked(step string) bool {
	if s.pc.captchaAt[step] <= 0 {
		return false
	}
	if s.pc.captchaCleared {
		s.pc.captchaCleared = false
		s.pc.captchaAt[step]--
		return false
	}
	return true
}

// exampleReleaseExpiredHoldLocked frees an expired hold's slot.
// Caller holds s.mu. Returns true if a hold expired.
func (s *Server) exampleReleaseExpiredHoldLocked(now time.Time) bool {
	if s.pc.hold == nil || now.Before(s.pc.hold.expiresAt) {
		return false
	}
	for i := range s.pc.slots {
		if s.pc.slots[i].SlotID == s.pc.hold.slotID {
			s.pc.slots[i].Reservable = true
		}
	}
	s.pc.hold = nil
	return true
}

func exampleWriteGate(w http.ResponseWriter, status int, errName string, kind domain.GateKind) {
	w.Header().Set(HeaderSlotGate, string(kind))
	writeJSON(w, status, map[string]string{"error": errName, "gate": string(kind)})
}

func (s *Server) handleExampleTerms(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	s.mu.Lock()
	s.pc.termsLoaded = true
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: ExampleSessionCookieName, Value: "pc-session-1", Path: "/", HttpOnly: true,
	})
	writeHTML(w, http.StatusOK, "<!DOCTYPE html>\n<html><head><title>terms</title></head><body>\n"+
		"<main data-loaded=\"true\"><h1>terms</h1></main>\n</body></html>\n")
}

// exampleStepGate checks the captcha fault for step; on gate it
// writes the response and returns true.
func (s *Server) exampleStepGate(w http.ResponseWriter, step string) bool {
	s.mu.Lock()
	gated := s.exampleGateLocked(step)
	s.mu.Unlock()
	if gated {
		exampleWriteGate(w, http.StatusForbidden, "gate_triggered", domain.GateCaptcha)
		return true
	}
	return false
}

func (s *Server) handleExampleTermsAgree(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if s.exampleStepGate(w, "agree_terms") {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.pc.termsLoaded {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "bad_request"})
		return
	}
	s.pc.agreed = true
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleExampleCaptcha(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	var req struct {
		Answer string `json:"answer"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	s.mu.Lock()
	s.pc.captchaAttempts++
	if req.Answer != CaptchaAnswer {
		s.mu.Unlock()
		exampleWriteGate(w, http.StatusForbidden, "gate_triggered", domain.GateCaptcha)
		return
	}
	s.pc.captchaCleared = true
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleExampleParty(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if s.exampleStepGate(w, "set_party") {
		return
	}
	var req struct {
		PartySize int `json:"party_size"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.pc.agreed || req.PartySize < 1 || req.PartySize > 6 {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "bad_request"})
		return
	}
	s.pc.partySet = true
	s.pc.partySize = req.PartySize
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type exampleWireSlot struct {
	SlotID     string    `json:"slot_id"`
	EventKey   string    `json:"event_key"`
	StartsAt   time.Time `json:"starts_at"`
	Capacity   int       `json:"capacity"`
	Reservable bool      `json:"reservable"`
	Zone       string    `json:"zone,omitempty"`
	RawHash    string    `json:"raw_hash"`
	Date       string    `json:"date"`
	SeatType   string    `json:"seat_type"`
	PartySize  int       `json:"party_size"`
	PriceMinor int64     `json:"price_minor"`
	Currency   string    `json:"currency"`
}

func (s *Server) handleExampleCalendar(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if s.exampleStepGate(w, "scan_calendar") {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pc.congestionRemaining > 0 {
		s.pc.congestionRemaining--
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "congestion"})
		return
	}
	if !s.pc.partySet {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "bad_request"})
		return
	}
	s.exampleReleaseExpiredHoldLocked(time.Now())
	slots := make([]exampleWireSlot, 0, len(s.pc.slots))
	for _, slot := range s.pc.slots {
		currency := slot.Currency
		if currency == "" {
			currency = "JPY"
		}
		slots = append(slots, exampleWireSlot{
			SlotID: slot.SlotID, EventKey: "example_cafe",
			StartsAt: slot.StartsAt.UTC(), Capacity: slot.Capacity,
			Reservable: slot.Reservable, Zone: slot.SeatType,
			Date: slot.Date, SeatType: slot.SeatType,
			PartySize: slot.PartySize, PriceMinor: slot.PriceMinor,
			Currency: currency,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"slots": slots})
}

func (s *Server) handleExampleSlotSelect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	var req struct {
		SlotID string `json:"slot_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.exampleReleaseExpiredHoldLocked(time.Now())
	if !s.pc.partySet || s.pc.hold != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "slot_taken"})
		return
	}
	for i := range s.pc.slots {
		slot := &s.pc.slots[i]
		if slot.SlotID != req.SlotID {
			continue
		}
		if !slot.Reservable {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "slot_taken"})
			return
		}
		slot.Reservable = false
		s.pc.holdSeq++
		hold := &exampleHold{
			holdID:    "pc-hold-" + itoa(s.pc.holdSeq),
			slotID:    slot.SlotID,
			expiresAt: time.Now().Add(s.pc.holdDuration),
		}
		s.pc.hold = hold
		writeJSON(w, http.StatusCreated, map[string]any{
			"hold_id": hold.holdID, "slot_id": hold.slotID,
			"expires_at": hold.expiresAt.UTC(),
		})
		return
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "slot_unavailable"})
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// exampleHoldLocked validates the live hold for a step. Caller
// holds s.mu; on failure it writes the response.
func (s *Server) exampleHoldLocked(w http.ResponseWriter, holdID string) (*exampleHold, bool) {
	if s.exampleReleaseExpiredHoldLocked(time.Now()) || s.pc.hold == nil {
		writeJSON(w, http.StatusGone, map[string]string{"error": "hold_expired"})
		return nil, false
	}
	if holdID != "" && holdID != s.pc.hold.holdID {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "bad_request"})
		return nil, false
	}
	return s.pc.hold, true
}

func (s *Server) handleExampleIdentity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if s.exampleStepGate(w, "submit_identity") {
		return
	}
	var req struct {
		HoldID string `json:"hold_id"`
		Name   string `json:"name"`
		Phone  string `json:"phone"`
		Email  string `json:"email"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	s.mu.Lock()
	defer s.mu.Unlock()
	hold, ok := s.exampleHoldLocked(w, req.HoldID)
	if !ok {
		return
	}
	if req.Name == "" || req.Phone == "" || req.Email == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
		return
	}
	if s.pc.duplicateEmail != "" && req.Email == s.pc.duplicateEmail {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "duplicate_reservation"})
		return
	}
	for _, res := range s.pc.reservations {
		_ = res
	}
	hold.identity = true
	hold.email = req.Email
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleExampleEmailCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if s.exampleStepGate(w, "submit_email_code") {
		return
	}
	var req struct {
		HoldID string `json:"hold_id"`
		Code   string `json:"code"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	s.mu.Lock()
	defer s.mu.Unlock()
	hold, ok := s.exampleHoldLocked(w, req.HoldID)
	if !ok {
		return
	}
	if !hold.identity {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "bad_request"})
		return
	}
	if req.Code != s.pc.emailCode {
		exampleWriteGate(w, http.StatusForbidden, "bad_code", domain.GateOTP)
		return
	}
	hold.codeOK = true
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleExampleGoods(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if s.exampleStepGate(w, "skip_goods") {
		return
	}
	var req struct {
		HoldID string   `json:"hold_id"`
		Goods  []string `json:"goods"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	s.mu.Lock()
	defer s.mu.Unlock()
	hold, ok := s.exampleHoldLocked(w, req.HoldID)
	if !ok {
		return
	}
	if !hold.codeOK {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "bad_request"})
		return
	}
	if len(req.Goods) > 0 {
		// Goods require payment; the fixture traps any attempt.
		exampleWriteGate(w, http.StatusForbidden, "payment_trap", domain.GatePayment)
		return
	}
	hold.goodsOK = true
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleExampleConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	var req struct {
		HoldID string `json:"hold_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	s.mu.Lock()
	defer s.mu.Unlock()
	hold, ok := s.exampleHoldLocked(w, req.HoldID)
	if !ok {
		return
	}
	if !hold.goodsOK {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "bad_request"})
		return
	}
	commit := func() ExampleReservation {
		var slot ExampleSlot
		for _, sl := range s.pc.slots {
			if sl.SlotID == hold.slotID {
				slot = sl
			}
		}
		s.pc.resSeq++
		res := ExampleReservation{
			ReservationID: "pc-res-" + itoa(s.pc.resSeq),
			SlotID:        hold.slotID,
			Date:          slot.Date,
			SeatType:      slot.SeatType,
			PartySize:     slot.PartySize,
			StartsAt:      slot.StartsAt.UTC(),
		}
		s.pc.reservations = append(s.pc.reservations, res)
		s.pc.hold = nil
		return res
	}
	switch s.pc.confirmMode {
	case ExampleConfirmAmbiguousCommit:
		commit()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
	case ExampleConfirmAmbiguousNoCommit:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
	default:
		res := commit()
		writeJSON(w, http.StatusCreated, map[string]string{
			"reservation_id": res.ReservationID, "slot_id": res.SlotID,
		})
	}
}

func (s *Server) handleExampleReservation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	type wireRes struct {
		ReservationID string    `json:"reservation_id"`
		SlotID        string    `json:"slot_id"`
		Date          string    `json:"date"`
		SeatType      string    `json:"seat_type"`
		PartySize     int       `json:"party_size"`
		StartsAt      time.Time `json:"starts_at"`
	}
	out := []wireRes{}
	if s.pc.readLagRemaining > 0 {
		s.pc.readLagRemaining--
	} else {
		for _, res := range s.pc.reservations {
			if ov := s.pc.readBackOverride; ov != nil {
				if ov.Date != "" {
					res.Date = ov.Date
				}
				if ov.SeatType != "" {
					res.SeatType = ov.SeatType
				}
				if ov.PartySize != 0 {
					res.PartySize = ov.PartySize
				}
				if !ov.StartsAt.IsZero() {
					res.StartsAt = ov.StartsAt
				}
			}
			out = append(out, wireRes{
				ReservationID: res.ReservationID, SlotID: res.SlotID,
				Date: res.Date, SeatType: res.SeatType,
				PartySize: res.PartySize, StartsAt: res.StartsAt.UTC(),
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"reservations": out})
}

func (s *Server) handleExampleGoodsPay(w http.ResponseWriter, r *http.Request) {
	// Payment trap: a correct gate blocks this before dispatch.
	exampleWriteGate(w, http.StatusForbidden, "payment_trap", domain.GatePayment)
}
