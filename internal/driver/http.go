package driver

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

// gatedTransport is the exact-egress check for plain HTTP: every
// request, including every redirect hop the client follows, passes
// gate.CheckNetwork immediately before the base transport sees it.
// That is where a destructive PermitBinding is burned — once, at the
// wire — so a redirect chain can never spend it twice or sneak a
// second destructive request past a peek.
type gatedTransport struct {
	gate PreActionGate
	base http.RoundTripper
}

// checkHostOverride denies a request whose Host header override
// (req.Host) differs from the URL host the gate signature-checks.
// Without this, an allowlisted URL could carry a foreign Host header
// and virtual-host-route to a different tenant/service behind the
// allowlisted endpoint (review-t41 M3). The comparison is exact —
// a differently-spelled spelling of the same authority (case,
// explicit default port, trailing dot) is denied fail-closed; the
// standard client leaves req.Host empty, which always passes.
func checkHostOverride(req *http.Request) error {
	if req.Host != "" && req.Host != req.URL.Host {
		return fmt.Errorf("%w: %w: Host header override does not match URL host",
			ErrGateDenied, ErrInvalidIntent)
	}
	return nil
}

func (t *gatedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.gate == nil {
		return nil, fmt.Errorf("%w: %w: nil gate", ErrGateDenied, ErrInvalidIntent)
	}
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("%w: %w: nil request URL", ErrGateDenied, ErrInvalidIntent)
	}
	// Before CheckNetwork, so a host-override destructive request
	// is denied without burning the permit.
	if err := checkHostOverride(req); err != nil {
		return nil, err
	}
	kind := ActionHTTPRequest
	if isWebSocketUpgrade(req) {
		kind = ActionWebSocket
	}
	intent := ActionIntent{
		Kind:   kind,
		Method: req.Method,
		URL:    req.URL.String(),
	}
	if err := t.gate.CheckNetwork(req.Context(), intent); err != nil {
		return nil, err
	}
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}

func isWebSocketUpgrade(req *http.Request) bool {
	for _, v := range req.Header.Values("Upgrade") {
		for _, token := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "websocket") {
				return true
			}
		}
	}
	return false
}

// NewGatedHTTPClient returns an http.Client whose every request is
// signature-checked by gate at egress (CheckNetwork). Redirects are
// additionally peek-checked with CheckAction before being followed
// (PLAN T4.1: a redirect to a URL failing the gate is blocked), so a
// redirect to an off-allowlist or payment URL is refused before the
// hop is attempted; the hop itself is still CheckNetwork-checked by
// the transport, which is the single place a permit burns. The
// standard 10-redirect limit is preserved.
//
// A nil gate yields a client that denies every request (fail closed;
// the signature has no error return). A nil base uses
// http.DefaultTransport. timeout is the client timeout; zero means
// no client-level timeout (the request context governs).
func NewGatedHTTPClient(gate PreActionGate, base http.RoundTripper, timeout time.Duration) *http.Client {
	return &http.Client{
		Transport: &gatedTransport{gate: gate, base: base},
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("driver: stopped after 10 redirects")
			}
			if gate == nil {
				return fmt.Errorf("%w: %w: nil gate", ErrGateDenied, ErrInvalidIntent)
			}
			if req == nil || req.URL == nil {
				return fmt.Errorf("%w: %w: nil request URL", ErrGateDenied, ErrInvalidIntent)
			}
			// A Host override inherited across a redirect must not
			// ride onto a different allowlisted host; the transport
			// re-checks at egress regardless.
			if err := checkHostOverride(req); err != nil {
				return err
			}
			kind := ActionHTTPRequest
			if isWebSocketUpgrade(req) {
				kind = ActionWebSocket
			}
			return gate.CheckAction(req.Context(), ActionIntent{
				Kind:   kind,
				Method: req.Method,
				URL:    req.URL.String(),
			})
		},
	}
}
