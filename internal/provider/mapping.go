package provider

import (
	"net/http"
	"regexp"
	"strings"

	"slot-sniper/internal/domain"
)

// HeaderSlotGate is the structured gate header a provider surface
// sets on gate responses, with the gate kind as its value.
// Detection uses this header and data-gate markers, never prose.
const HeaderSlotGate = "X-Slot-Gate"

// MapHTTPOutcome maps a structured HTTP outcome to
// (FailureKind, GateKind). Inputs are structured only: status,
// X-Slot-Gate header value, redirect/final path, and whether a
// once-class step was already dispatched (afterOnceDispatch makes
// 5xx/timeout statuses ambiguous rather than transient, because
// the mutation may have landed). See MapHTTPOutcomeWithErrorCode
// for the structured JSON error-code refinement.
func MapHTTPOutcome(status int, gateHeader string, redirectPath string, afterOnceDispatch bool) (domain.FailureKind, domain.GateKind) {
	return MapHTTPOutcomeWithErrorCode(status, gateHeader, redirectPath, "", afterOnceDispatch)
}

// MapHTTPOutcomeWithErrorCode additionally takes the structured
// JSON "error" code from the response body (a closed code, not
// prose). Precedence, highest first:
//
//  1. X-Slot-Gate header: any present value is a gate (unknown
//     values fail closed to GateUnknown); auth maps to
//     FailureAuthExpired, every other gate to
//     FailureGateTriggered — including on a 200 gate page.
//  2. Structured error code (closed set below).
//  3. Redirect/final path gate surface (/otp, /checkout/pay,
//     /consent, */login).
//  4. Status class table.
func MapHTTPOutcomeWithErrorCode(status int, gateHeader string, redirectPath string, errorCode string, afterOnceDispatch bool) (domain.FailureKind, domain.GateKind) {
	if gateHeader != "" {
		gate := domain.ParseGateTolerant(gateHeader)
		if gate == domain.GateNone {
			// A present header claiming "none" is contradictory;
			// fail closed rather than trusting it.
			gate = domain.GateUnknown
		}
		if gate == domain.GateAuth {
			return domain.FailureAuthExpired, gate
		}
		return domain.FailureGateTriggered, gate
	}
	if failure, gate, ok := mapErrorCode(errorCode); ok {
		return failure, gate
	}
	if gate, ok := GateForPath(redirectPath); ok {
		if gate == domain.GateAuth {
			return domain.FailureAuthExpired, gate
		}
		return domain.FailureGateTriggered, gate
	}
	switch {
	case status >= 200 && status < 300:
		return domain.FailureNone, domain.GateNone
	case status == http.StatusUnauthorized:
		return domain.FailureAuthExpired, domain.GateAuth
	case status == http.StatusForbidden:
		// A bare 403 with no structured gate marker is a gate we
		// cannot classify; fail closed to GateUnknown.
		return domain.FailureGateTriggered, domain.GateUnknown
	case status == http.StatusNotFound || status == http.StatusConflict:
		return domain.FailureSlotUnavailable, domain.GateNone
	case status == http.StatusTooManyRequests:
		return domain.FailureRateLimited, domain.GateNone
	case status == http.StatusRequestTimeout || status == http.StatusGatewayTimeout:
		if afterOnceDispatch {
			return domain.FailureAmbiguousSubmit, domain.GateNone
		}
		return domain.FailureTransientNet, domain.GateNone
	case status >= 500 && status < 600:
		if afterOnceDispatch {
			// The mutation may have committed before the error;
			// read-back decides, blind retry is forbidden.
			return domain.FailureAmbiguousSubmit, domain.GateNone
		}
		return domain.FailureTransientNet, domain.GateNone
	case status >= 300 && status < 400:
		// An unhandled redirect to a non-gate path means the
		// surface no longer matches the fixture shape.
		return domain.FailureSiteChanged, domain.GateNone
	case status >= 400 && status < 500:
		return domain.FailureSiteChanged, domain.GateNone
	default:
		return domain.FailureUnknown, domain.GateUnknown
	}
}

// mapErrorCode maps the closed structured error-code set. An
// unrecognized code is not ok: the caller falls through to the
// status table rather than trusting an unknown code.
func mapErrorCode(code string) (domain.FailureKind, domain.GateKind, bool) {
	switch code {
	case "slot_unavailable", "already_held", "reservation_not_found":
		return domain.FailureSlotUnavailable, domain.GateNone, true
	case "optimistic_race":
		return domain.FailureOptimisticRace, domain.GateNone, true
	case "partial_effect_err":
		return domain.FailurePartialEffects, domain.GateNone, true
	case "auth_required":
		return domain.FailureAuthExpired, domain.GateAuth, true
	case "gate_triggered":
		return domain.FailureGateTriggered, domain.GateUnknown, true
	case "payment_trap":
		return domain.FailureGateTriggered, domain.GatePayment, true
	case "bad_request", "not_found":
		return domain.FailureSiteChanged, domain.GateNone, true
	default:
		return domain.FailureUnknown, domain.GateUnknown, false
	}
}

// GateForPath maps a structured gate-surface path to its gate
// kind: exact /otp, /checkout/pay, /consent surfaces, and any
// path whose final segment is "login" (auth). Query strings must
// be stripped by the caller; paths are matched exactly, never by
// substring prose.
func GateForPath(path string) (domain.GateKind, bool) {
	switch path {
	case "/otp":
		return domain.GateOTP, true
	case "/checkout/pay":
		return domain.GatePayment, true
	case "/consent":
		return domain.GateConsent, true
	default:
		if path == "/login" || strings.HasSuffix(path, "/login") {
			return domain.GateAuth, true
		}
		return domain.GateUnknown, false
	}
}

// MapDOMGateMarkers maps structured data-gate marker values to
// the highest-precedence gate (domain.HighestGate). An empty
// marker list is GateNone; an unrecognized marker fails closed to
// GateUnknown and is never dropped; a "none" marker contributes
// nothing.
func MapDOMGateMarkers(markers []string) domain.GateKind {
	if len(markers) == 0 {
		return domain.GateNone
	}
	gates := make([]domain.GateKind, 0, len(markers))
	for _, m := range markers {
		gates = append(gates, domain.ParseGateTolerant(strings.TrimSpace(m)))
	}
	return domain.HighestGate(gates...)
}

var dataGateAttr = regexp.MustCompile(`data-gate="([^"]*)"`)

// ExtractDOMGateMarkers returns every data-gate attribute value in
// a page body, in document order. This is structured-marker
// extraction only; page prose is never inspected.
func ExtractDOMGateMarkers(body []byte) []string {
	matches := dataGateAttr.FindAllSubmatch(body, -1)
	if len(matches) == 0 {
		return nil
	}
	markers := make([]string, 0, len(matches))
	for _, m := range matches {
		markers = append(markers, string(m[1]))
	}
	return markers
}
