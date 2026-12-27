package driver

// Capture policy gate (G4b, §4.5; reviewer F-G).
// Capture is read-only by construction: a request is allowed
// only if ALL hold: rule.CaptureSafe, method GET/HEAD (or an
// explicitly allowed pre-hold navigation POST), name/path free
// of forbidden tokens (once|select|identity|code|goods|confirm|
// delete|payment), not destructive, not payment. CaptureSafe
// defaults false, so an unmarked endpoint is never capturable.

import "strings"

var captureForbiddenTokens = []string{
	"once", "select", "identity", "code", "goods", "confirm", "delete", "payment",
}

func captureNameForbidden(s string) bool {
	s = strings.ToLower(s)
	for _, tok := range captureForbiddenTokens {
		if strings.Contains(s, tok) {
			return true
		}
	}
	return false
}

// CaptureRuleAllowed is the pure AND predicate, exported for
// provider/CLI manifest checks.
func CaptureRuleAllowed(r EndpointRule, allowPreHoldNavPOSTs bool) bool {
	if !r.CaptureSafe || r.IsDestructive || r.IsPayment {
		return false
	}
	if captureNameForbidden(r.Name) || captureNameForbidden(r.PathPattern) {
		return false
	}
	switch strings.ToUpper(r.Method) {
	case "GET", "HEAD":
		return true
	case "POST":
		return allowPreHoldNavPOSTs
	default:
		return false
	}
}

// NewCapturePolicyGate builds a PolicyGate containing only
// capture-allowed rules; everything else is off-allowlist denied.
func NewCapturePolicyGate(rules []EndpointRule, allowPreHoldNavPOSTs bool, allowLoopbackHTTP bool) (*PolicyGate, error) {
	var kept []EndpointRule
	for _, r := range rules {
		if CaptureRuleAllowed(r, allowPreHoldNavPOSTs) {
			kept = append(kept, r)
		}
	}
	return NewPolicyGate(kept, nil, allowLoopbackHTTP)
}
