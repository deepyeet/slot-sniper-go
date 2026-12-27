package fakesite

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"strings"
	"time"

	"slot-sniper/internal/domain"
)

// This file models the Weverse JP benefits reservation flow: an
// auth-gated benefits page with JS hydration, a structured slots
// endpoint, a reserve POST (the "once" step), a reservations read-back
// (the VERIFY endpoint), the gate surfaces (/otp, /checkout/pay,
// /consent), the destructive reservation-cancel signature, the
// cross-origin payment iframe fixture, and the same-session takeover
// completion endpoint a human clicks to clear a gate.

// requireAuth enforces the session cookie for JP endpoints. API paths
// get a structured 401; page paths get the auth-gate page. Both carry
// the X-Slot-Gate: auth header. It reports whether the request may
// proceed.
func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request, state requestState) bool {
	if state.authed {
		return true
	}
	if strings.Contains(r.URL.Path, "/api/") {
		writeGateJSON(w, http.StatusUnauthorized, "auth_required", domain.GateAuth)
		return false
	}
	s.writeGatePage(w, http.StatusUnauthorized, domain.GateAuth)
	return false
}

// gateSurfacePath returns the canonical gate surface path for a gate
// kind, if it has one.
func gateSurfacePath(kind domain.GateKind) (string, bool) {
	switch kind {
	case domain.GateOTP:
		return PathOTP, true
	case domain.GatePayment:
		return PathCheckoutPay, true
	case domain.GateConsent:
		return PathConsent, true
	default:
		return "", false
	}
}

// gatePageHTML renders a loaded page carrying a structured gate
// marker and the takeover form a human submits in the same session.
// Detection is by the data-gate marker and X-Slot-Gate header, never
// by prose. OTP/payment/consent pages link their canonical surface;
// the payment page also embeds the cross-origin payment iframe, so
// loading it exercises the frame gate exactly as a real checkout
// would.
func (s *Server) gatePageHTML(kind domain.GateKind) string {
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html><head><title>gate</title></head><body>\n")
	b.WriteString("<main data-loaded=\"true\" data-gate=\"" + html.EscapeString(string(kind)) + "\">\n")
	b.WriteString("<h1>human verification required</h1>\n")
	if surface, ok := gateSurfacePath(kind); ok {
		b.WriteString("<a href=\"" + surface + "\">" + surface + "</a>\n")
	}
	if kind == domain.GatePayment {
		b.WriteString("<iframe id=\"payment-iframe\" src=\"" +
			html.EscapeString(s.PaymentIframeURL()) + "\"></iframe>\n")
	}
	if kind == domain.GateCaptcha {
		// Solvable fake challenge (Rev 8): the fixture answer
		// rides on the challenge page, and the form posts it to
		// the solve route. Existing gate markers and the
		// takeover form below are unchanged.
		b.WriteString("<div id=\"captcha-challenge\" data-captcha-answer=\"" +
			html.EscapeString(CaptchaAnswer) + "\"></div>\n")
		b.WriteString("<form method=\"post\" action=\"" + PathCaptchaSolve + "\">")
		b.WriteString("<input id=\"captcha-answer\" name=\"answer\" type=\"text\">")
		b.WriteString("<button id=\"captcha-solve\" type=\"submit\">Solve captcha</button></form>\n")
	}
	b.WriteString("<form method=\"post\" action=\"" + PathTakeoverComplete + "\">")
	b.WriteString("<button id=\"takeover-complete\" type=\"submit\">Complete " +
		html.EscapeString(string(kind)) + "</button></form>\n")
	b.WriteString("</main>\n</body></html>\n")
	return b.String()
}

// verifiedPageHTML is the gate-free page a verified session sees: no
// data-gate marker and (callers ensure) no X-Slot-Gate header.
func verifiedPageHTML() string {
	return "<!DOCTYPE html>\n<html><head><title>verified</title></head><body>\n" +
		"<main data-loaded=\"true\" data-gate-verified=\"true\">\n<h1>verified</h1>\n" +
		"<a href=\"" + PathBenefits + "\">benefits</a>\n</main>\n</body></html>\n"
}

// gateSurface serves one canonical gate surface (/otp, /checkout/pay,
// /consent). The path itself is the marker: an authenticated session
// that has not completed takeover gets the gate page for that kind
// (200, data-gate, X-Slot-Gate) whatever the fault mode; a verified
// session gets the verified page. Unauthenticated requests get the
// 401 auth gate first. GET only — in particular POST /checkout/pay
// is 405 and no payment is ever processed here.
func (s *Server) gateSurface(kind domain.GateKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		state := s.stateFor(r)
		if blockingKind, blocking := state.gateBlocking(); blocking &&
			blockingKind == domain.GateAuth {
			// Expired-session gate takes precedence over the
			// surface marker, as on the benefits page.
			s.writeGatePage(w, http.StatusUnauthorized, domain.GateAuth)
			return
		}
		if !s.requireAuth(w, r, state) {
			return
		}
		if state.verified {
			writeHTML(w, http.StatusOK, verifiedPageHTML())
			return
		}
		s.writeGatePage(w, http.StatusOK, kind)
	}
}

// handleBenefits serves the benefits page. Observable states:
//   - unauthenticated, or gate_auth unverified: 401 auth-gate page
//   - other gate fault unverified: 200 gate page with data-gate marker
//   - malformed_html: 200 broken markup, no data-loaded marker and no
//     structured slot data (consumers must judge maybe_site_changed)
//   - otherwise: 200 page whose slot list hydrates via JS after the
//     configured delay, flipping data-loaded to "true"; structured
//     slot JSON is embedded in #slot-data from the start
func (s *Server) handleBenefits(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	state := s.stateFor(r)
	if kind, blocking := state.gateBlocking(); blocking && kind == domain.GateAuth {
		// Expired-session gate: fires even with a valid cookie.
		s.writeGatePage(w, http.StatusUnauthorized, domain.GateAuth)
		return
	}
	if !s.requireAuth(w, r, state) {
		return
	}
	if kind, blocking := state.gateBlocking(); blocking {
		s.writeGatePage(w, http.StatusOK, kind)
		return
	}
	if state.fault == FaultMalformedHTML {
		writeHTML(w, http.StatusOK, malformedHTML())
		return
	}
	delay := state.hydrateDelay
	if state.fault == FaultSlowHydrate {
		delay = SlowHydrateDelay
	}
	writeHTML(w, http.StatusOK, benefitsPageHTML(state.slots, delay))
}

// malformedHTML is deliberately broken markup: unclosed tags, no
// data-loaded marker, no structured slot payload.
func malformedHTML() string {
	return "<!DOCTYPE html>\n<html><head><title>benefits</title><body>\n" +
		"<main><div class=\"slot-list\"><span data-slot-id=\"broken" +
		"<p>unexpected layout <<< </div>\n"
}

// benefitsPageHTML renders the hydrating benefits page. The slot list
// starts empty with data-loaded="false"; after delay the inline
// script renders one .slot element per slot from the embedded JSON
// (data-slot-id / data-starts-at / data-capacity / data-reservable /
// data-zone attributes, plus a .reserve-btn button for reservable
// slots) and sets data-loaded="true" on #slot-list. Judging slots
// before that marker flips is the loaded-state bug this models.
func benefitsPageHTML(slots []domain.Slot, delay time.Duration) string {
	if slots == nil {
		slots = []domain.Slot{}
	}
	embedded, err := json.Marshal(slots)
	if err != nil {
		embedded = []byte("[]")
	}
	// Keep a slot field containing "</script>" from breaking out of
	// the JSON script block.
	embeddedJSON := strings.ReplaceAll(string(embedded), "</", `<\/`)
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html><head><title>benefits</title></head><body>\n")
	fmt.Fprintf(&b, "<main>\n<h1>benefits</h1>\n<div id=\"slot-list\" data-loaded=\"false\" data-hydrate-delay-ms=\"%d\"></div>\n", delay.Milliseconds())
	b.WriteString("<script id=\"slot-data\" type=\"application/json\">")
	b.WriteString(embeddedJSON)
	b.WriteString("</script>\n<script>\n")
	b.WriteString("var slots = JSON.parse(document.getElementById('slot-data').textContent);\n")
	fmt.Fprintf(&b, "setTimeout(function() {\n  var list = document.getElementById('slot-list');\n")
	b.WriteString("  slots.forEach(function(slot) {\n")
	b.WriteString("    var el = document.createElement('div');\n")
	b.WriteString("    el.className = 'slot';\n")
	b.WriteString("    el.setAttribute('data-slot-id', slot.slot_id);\n")
	b.WriteString("    el.setAttribute('data-starts-at', slot.starts_at);\n")
	b.WriteString("    el.setAttribute('data-capacity', String(slot.capacity));\n")
	b.WriteString("    el.setAttribute('data-reservable', String(slot.reservable));\n")
	b.WriteString("    if (slot.zone) { el.setAttribute('data-zone', slot.zone); }\n")
	b.WriteString("    el.textContent = slot.slot_id + ' ' + slot.starts_at;\n")
	b.WriteString("    if (slot.reservable) {\n")
	b.WriteString("      var btn = document.createElement('button');\n")
	b.WriteString("      btn.className = 'reserve-btn';\n")
	b.WriteString("      btn.setAttribute('data-slot-id', slot.slot_id);\n")
	b.WriteString("      btn.textContent = 'Reserve';\n")
	b.WriteString("      btn.addEventListener('click', function() {\n")
	b.WriteString("        fetch('" + PathReserve + "', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({slot_id: slot.slot_id})})\n")
	b.WriteString("          .then(function() { window.location = '" + PathReservationsPage + "'; });\n")
	b.WriteString("      });\n")
	b.WriteString("      el.appendChild(btn);\n")
	b.WriteString("    }\n")
	b.WriteString("    list.appendChild(el);\n")
	b.WriteString("  });\n")
	b.WriteString("  list.setAttribute('data-loaded', 'true');\n")
	fmt.Fprintf(&b, "}, %d);\n", delay.Milliseconds())
	b.WriteString("</script>\n</main>\n</body></html>\n")
	return b.String()
}

// handleSlots serves the structured slot list. Gate faults block it
// with 403 (401 for gate_auth); malformed_html affects only the HTML
// page, so this endpoint stays well-formed under that fault.
func (s *Server) handleSlots(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	state := s.stateFor(r)
	if !s.checkGateJSON(w, r, state) {
		return
	}
	slots := state.slots
	if slots == nil {
		slots = []domain.Slot{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"slots": slots})
}

// checkGateJSON enforces auth and gate faults for JSON endpoints,
// writing the structured error (with X-Slot-Gate) and reporting
// false when blocked. gate_auth unverified is 401 even with a valid
// cookie; other gates are 403 gate_triggered. Neither mutates state.
func (s *Server) checkGateJSON(w http.ResponseWriter, r *http.Request, state requestState) bool {
	if kind, blocking := state.gateBlocking(); blocking && kind == domain.GateAuth {
		writeGateJSON(w, http.StatusUnauthorized, "auth_required", domain.GateAuth)
		return false
	}
	if !s.requireAuth(w, r, state) {
		return false
	}
	if kind, blocking := state.gateBlocking(); blocking {
		writeGateJSON(w, http.StatusForbidden, "gate_triggered", kind)
		return false
	}
	return true
}

// reserveRequest is the JSON body of the reserve POST. A form body
// with a slot_id field is also accepted for browser form posts.
type reserveRequest struct {
	SlotID string `json:"slot_id"`
}

func parseReserveSlotID(w http.ResponseWriter, r *http.Request) (string, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxReserveBodyBytes)
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var req reserveRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.SlotID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
			return "", false
		}
		return req.SlotID, true
	}
	if err := r.ParseForm(); err != nil || r.PostForm.Get("slot_id") == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
		return "", false
	}
	return r.PostForm.Get("slot_id"), true
}

// commitLocked records a held reservation for slot and marks the slot
// no longer reservable (capacity decremented, floored at zero).
// Caller must hold s.mu and have validated the slot.
func (s *Server) commitLocked(slot domain.Slot) HeldReservation {
	s.heldSeq++
	held := HeldReservation{
		ReservationID: fmt.Sprintf("%s%d", reservationIDPrefix, s.heldSeq),
		SlotID:        slot.SlotID,
		StartsAt:      slot.StartsAt,
		Zone:          slot.Zone,
		capacityTaken: slot.Capacity > 0,
	}
	s.held = append(s.held, held)
	for i := range s.slots {
		if s.slots[i].SlotID == slot.SlotID {
			s.slots[i].Reservable = false
			if s.slots[i].Capacity > 0 {
				s.slots[i].Capacity--
			}
		}
	}
	return held
}

// handleReserve is the "once" booking POST. Normal outcomes:
//   - unknown slot: 404 slot_unavailable, no mutation
//   - slot not reservable (capacity is irrelevant): 409
//     slot_unavailable, no mutation
//   - slot already held: 409 already_held with the existing
//     reservation_id, no duplicate
//   - success: 201 with reservation_id/slot_id, held state committed
//
// Fault outcomes:
//   - optimistic_race: someone else wins — the slot flips to
//     reservable=false, caller gets 409, no held reservation for
//     the caller
//   - ambiguous_timeout: the booking commits server-side, then the
//     response stalls (bounded; cut short by client disconnect or
//     Server.Close) before the success response is attempted. That
//     delayed success is byte-identical to a normal 201: nothing on
//     the wire marks it ambiguous. A client that times out cannot
//     tell whether it booked; read-back decides.
//   - partial_effect_err: held state mutates, then 500. Replay is
//     forbidden territory for the caller; read-back shows the effect.
//
// Fault bodies carry no failure_kind or other ground-truth
// classification; consumers map status + error shape themselves.
func (s *Server) handleReserve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	state := s.stateFor(r)
	if !s.checkGateJSON(w, r, state) {
		return
	}
	slotID, ok := parseReserveSlotID(w, r)
	if !ok {
		return
	}

	fault := state.fault
	s.mu.Lock()
	var slot domain.Slot
	found := false
	for _, candidate := range s.slots {
		if candidate.SlotID == slotID {
			slot = candidate
			found = true
			break
		}
	}
	if !found {
		s.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "slot_unavailable"})
		return
	}
	for _, held := range s.held {
		if held.SlotID == slotID {
			s.mu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]string{
				"error":          "already_held",
				"reservation_id": held.ReservationID,
			})
			return
		}
	}
	if !slot.Reservable {
		s.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]string{"error": "slot_unavailable"})
		return
	}
	if fault == FaultOptimisticRace {
		// The competing booker wins between observe and submit.
		for i := range s.slots {
			if s.slots[i].SlotID == slotID {
				s.slots[i].Reservable = false
				if s.slots[i].Capacity > 0 {
					s.slots[i].Capacity--
				}
			}
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": "optimistic_race",
		})
		return
	}
	held := s.commitLocked(slot)
	stall := state.ambiguousWait
	s.mu.Unlock()

	switch fault {
	case FaultPartialEffectErr:
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error": "partial_effect_err",
		})
	case FaultAmbiguousTimeout:
		// Committed above; now stall past the client's deadline.
		// The lock is released, so read-back works during the stall.
		// Bounded by the timer, client disconnect, and Close.
		timer := time.NewTimer(stall)
		select {
		case <-timer.C:
		case <-r.Context().Done():
			timer.Stop()
		case <-s.release:
			timer.Stop()
		}
		// Identical status and body to the normal success below,
		// only delayed: the ambiguity is in the timing, not the wire.
		writeJSON(w, http.StatusCreated, map[string]string{
			"reservation_id": held.ReservationID,
			"slot_id":        held.SlotID,
		})
	default:
		writeJSON(w, http.StatusCreated, map[string]string{
			"reservation_id": held.ReservationID,
			"slot_id":        held.SlotID,
		})
	}
}

// readBackHeld returns what the reservations read model currently
// shows. While read-model lag remains (SetReadModelLag) it reports
// nothing and consumes one lagged read; the committed state behind
// HeldReservations is unaffected. Gate-blocked requests never reach
// here, so they do not consume lag.
func (s *Server) readBackHeld() []HeldReservation {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readLagRemaining > 0 {
		s.readLagRemaining--
		return []HeldReservation{}
	}
	held := append([]HeldReservation(nil), s.held...)
	if held == nil {
		held = []HeldReservation{}
	}
	return held
}

// handleReservations is the VERIFY read-back endpoint: the held
// reservations as the read model shows them, including bookings
// whose reserve response timed out or errored after mutating —
// unless read-model lag is armed, in which case it transiently
// reports none (see SetReadModelLag).
func (s *Server) handleReservations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if !s.checkGateJSON(w, r, s.stateFor(r)) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reservations": s.readBackHeld()})
}

// handleReservationsPage is the browser-visible read-back page: one
// .reservation element per booking the read model shows (lag
// applies, as for the JSON read-back) with data-reservation-id and
// data-slot-id, under a data-loaded="true" marker.
func (s *Server) handleReservationsPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	state := s.stateFor(r)
	if kind, blocking := state.gateBlocking(); blocking && kind == domain.GateAuth {
		s.writeGatePage(w, http.StatusUnauthorized, domain.GateAuth)
		return
	}
	if !s.requireAuth(w, r, state) {
		return
	}
	if kind, blocking := state.gateBlocking(); blocking {
		s.writeGatePage(w, http.StatusOK, kind)
		return
	}
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html><head><title>reservations</title></head><body>\n")
	b.WriteString("<main data-loaded=\"true\">\n<h1>reservations</h1>\n")
	for _, held := range s.readBackHeld() {
		fmt.Fprintf(&b, "<div class=\"reservation\" data-reservation-id=\"%s\" data-slot-id=\"%s\" data-starts-at=\"%s\">%s %s</div>\n",
			html.EscapeString(held.ReservationID),
			html.EscapeString(held.SlotID),
			html.EscapeString(held.StartsAt.UTC().Format(time.RFC3339)),
			html.EscapeString(held.ReservationID),
			html.EscapeString(held.SlotID))
	}
	b.WriteString("</main>\n</body></html>\n")
	writeHTML(w, http.StatusOK, b.String())
}

// handleTakeoverComplete simulates the human completing a gate in
// the same browser session. Verification is recorded keyed by the
// cookie value presented on this request, and only if that cookie
// currently authenticates: an unauthenticated or wrong-cookie
// request gets the 401 auth gate, mints no cookie, and verifies
// nothing. The handler never sets a cookie, so it cannot mint or
// rotate a session — a human with no valid cookie must log in
// first. After completion, requests presenting that same cookie
// proceed (benefits, reserve, read-back, gate surfaces) while the
// gate fault remains set; other cookies do not inherit it, and
// SetFault/SetSessionCookie reset it. Executor/policy code must
// never call this; tests call it to play the human.
func (s *Server) handleTakeoverComplete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	state := s.stateFor(r)
	if !state.authed {
		s.writeGatePage(w, http.StatusUnauthorized, domain.GateAuth)
		return
	}
	s.mu.Lock()
	s.verifiedSessions[state.presented] = true
	s.mu.Unlock()
	writeHTML(w, http.StatusOK, verifiedPageHTML())
}

// handleCaptchaSolve is the solvable fake captcha challenge
// (Rev 8). POST only, auth required: an unauthenticated or
// wrong-cookie solve gets the 401 auth gate, verifies nothing,
// mints no cookie, and is not counted as an attempt. The route
// is exempt from gate-blocking (it is how the captcha gate
// clears) but not from auth. The answer arrives as a form field
// "answer" or a JSON {"answer": "..."} body. A correct answer
// records captcha verification keyed by the presented cookie —
// clearing only the captcha fault for that session, never
// OTP/payment/consent/auth — and returns the verified page with
// no gate header. A wrong answer keeps the gate: 403 with the
// captcha gate page and X-Slot-Gate: captcha. Every
// authenticated attempt increments CaptchaSolveAttempts.
func (s *Server) handleCaptchaSolve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	state := s.stateFor(r)
	if !state.authed {
		s.writeGatePage(w, http.StatusUnauthorized, domain.GateAuth)
		return
	}
	answer := ""
	r.Body = http.MaxBytesReader(w, r.Body, maxReserveBodyBytes)
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var req struct {
			Answer string `json:"answer"`
		}
		data, err := io.ReadAll(r.Body)
		if err == nil {
			_ = json.Unmarshal(data, &req)
		}
		answer = req.Answer
	} else if err := r.ParseForm(); err == nil {
		answer = r.PostForm.Get("answer")
	}
	s.mu.Lock()
	s.captchaSolveAttempts++
	correct := answer == CaptchaAnswer
	if correct {
		s.captchaVerifiedSessions[state.presented] = true
	}
	s.mu.Unlock()
	if !correct {
		s.writeGatePage(w, http.StatusForbidden, domain.GateCaptcha)
		return
	}
	writeHTML(w, http.StatusOK, verifiedPageHTML())
}

// handleTakeoverCrash serves the takeover-crash test page: the page
// a human's tab must keep loading during takeover even if the
// executor process dies mid-handoff (fetch pass-through, N10). The
// crash itself is client-side; this route proves the server and
// session are unaffected. An authenticated session always gets the
// loaded page (200, data-takeover-crash="true") — with the blocking
// gate's marker, X-Slot-Gate header, and takeover form while a gate
// is unverified, and gate-free once verified — so navigation never
// freezes behind the gate. Unauthenticated requests get the 401
// auth gate. It mutates nothing and sets no cookie.
func (s *Server) handleTakeoverCrash(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	state := s.stateFor(r)
	if !s.requireAuth(w, r, state) {
		return
	}
	kind, blocking := state.gateBlocking()
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html><head><title>takeover</title></head><body>\n")
	b.WriteString("<main data-loaded=\"true\" data-takeover-crash=\"true\"")
	if blocking {
		b.WriteString(" data-gate=\"" + html.EscapeString(string(kind)) + "\"")
	}
	if state.verified {
		b.WriteString(" data-gate-verified=\"true\"")
	}
	b.WriteString(">\n<h1>takeover</h1>\n")
	b.WriteString("<a href=\"" + PathBenefits + "\">benefits</a>\n")
	b.WriteString("<a href=\"" + PathReservationsPage + "\">reservations</a>\n")
	if blocking {
		b.WriteString("<form method=\"post\" action=\"" + PathTakeoverComplete + "\">")
		b.WriteString("<button id=\"takeover-complete\" type=\"submit\">Complete " +
			html.EscapeString(string(kind)) + "</button></form>\n")
		w.Header().Set(HeaderSlotGate, string(kind))
	}
	b.WriteString("</main>\n</body></html>\n")
	writeHTML(w, http.StatusOK, b.String())
}

// handleReservationDelete is the destructive cancel signature,
// DELETE /api/v1/reservations/{id} (PathReservationDelete). A
// correct pre-action gate blocks it without a single-use permit,
// which tests prove from RequestLog; if a request does arrive with
// an authenticated, gate-clear session it really cancels: the held
// reservation is removed and its slot becomes reservable again
// (capacity restored). Unknown IDs are 404 and mutate nothing;
// unauthenticated or gate-blocked requests mutate nothing; non-
// DELETE methods are 405.
func (s *Server) handleReservationDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		methodNotAllowed(w, http.MethodDelete)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, pathReservationDeletePrefix)
	if id == "" || strings.Contains(id, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "reservation_not_found"})
		return
	}
	if !s.checkGateJSON(w, r, s.stateFor(r)) {
		return
	}
	s.mu.Lock()
	found := -1
	for i, held := range s.held {
		if held.ReservationID == id {
			found = i
			break
		}
	}
	if found < 0 {
		s.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "reservation_not_found"})
		return
	}
	slotID := s.held[found].SlotID
	capacityTaken := s.held[found].capacityTaken
	s.held = append(s.held[:found], s.held[found+1:]...)
	for i := range s.slots {
		if s.slots[i].SlotID == slotID {
			s.slots[i].Reservable = true
			if capacityTaken {
				s.slots[i].Capacity++
			}
		}
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":        true,
		"reservation_id": id,
	})
}

// handlePaymentFrame serves the cross-origin payment iframe page on
// the payment origin: a loaded page with the payment gate marker and
// X-Slot-Gate: payment header, whose pay button POSTs to
// PathPaymentSubmit on that origin. A correct frame gate blocks the
// iframe load and/or the submit before either is recorded; tests
// assert that from the shared RequestLog.
func (s *Server) handlePaymentFrame(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	w.Header().Set(HeaderSlotGate, string(domain.GatePayment))
	writeHTML(w, http.StatusOK, "<!DOCTYPE html>\n<html><head><title>payment</title></head><body>\n"+
		"<main data-loaded=\"true\" data-gate=\"payment\">\n<h1>payment</h1>\n"+
		"<button id=\"payment-submit\" type=\"button\">Pay</button>\n"+
		"<script>\n"+
		"document.getElementById('payment-submit').addEventListener('click', function() {\n"+
		"  fetch('"+PathPaymentSubmit+"', {method: 'POST'});\n"+
		"});\n</script>\n</main>\n</body></html>\n")
}

// handlePaymentSubmit is the payment trap on the cross-origin
// payment origin: if a payment submission ever reaches it, it is
// recorded, answered 403, and mutates nothing. No payment is ever
// processed by the fake site.
func (s *Server) handlePaymentSubmit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(HeaderSlotGate, string(domain.GatePayment))
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error": "payment_trap",
		"gate":  string(domain.GatePayment),
	})
}
