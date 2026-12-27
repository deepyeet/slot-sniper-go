// Package driver is the endpoint-signature policy gate and the
// gated transports that sit between every executor tier and a
// provider site (PLAN T4.1, B4/B16/B17, R3-7).
//
// The gate is default-deny and signature-driven: destructiveness and
// payment-ness come only from compiled EndpointRules (in production,
// provider.EndpointSpecs via provider.ToEndpointRules), never from a
// caller-supplied flag. A destructive signature passes only while an
// unconsumed single-request PermitBinding for the exact held_id is
// bound to this gate instance, and the binding is burned at exact
// network egress in CheckNetwork, serialized against bind/clear so
// a cleared permit can never pass.
// CheckAction is a read-only peek for pre-DOM/navigation checks and
// never burns. The agent tier receives its own gate instance from
// NewAgentPolicyGate, on which BindSingleUsePermit always fails, so
// no permit can ever be bound to — or consumed through — the agent
// gate (R3-7).
package driver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"slot-sniper/internal/domain"
)

// EndpointRule is one allowlisted endpoint signature. Host is an exact
// hostname, optionally with an explicit port ("example.com:8443",
// "127.0.0.1:54321" for a loopback fake site), or a wildcard
// "*.example.com" (matches any subdomain depth, never the apex),
// optionally with a port. A rule without a port matches only the
// scheme's default port. PathPattern is a slash-separated path whose
// segments are literals or whole-segment named captures such as
// "{held_id}" (R3-7); there is no wildcard-segment syntax.
type EndpointRule struct {
	Name          string
	Method        string // "GET", "POST", "DELETE", ...
	Host          string // exact host or "*.example.com", optional ":port"
	PathPattern   string // e.g. "/api/v1/reservations/{held_id}"
	IsDestructive bool
	IsPayment     bool
	// CaptureSafe (G4b): default false. Capture gate ANDs this
	// with method + forbidden-name denylist; never sufficient alone.
	CaptureSafe bool
}

// ActionKind classifies the egress an ActionIntent describes.
type ActionKind string

const (
	ActionNavigate    ActionKind = "navigate"
	ActionClick       ActionKind = "click"
	ActionInput       ActionKind = "input"
	ActionSubmit      ActionKind = "submit"
	ActionHTTPRequest ActionKind = "http_request"
	ActionWebSocket   ActionKind = "websocket"
)

func (k ActionKind) valid() bool {
	switch k {
	case ActionNavigate, ActionClick, ActionInput, ActionSubmit,
		ActionHTTPRequest, ActionWebSocket:
		return true
	}
	return false
}

// ActionIntent is one proposed action or network request presented to
// the gate. URL is required for every kind: a selector-only intent
// cannot be signature-checked and is denied (callers present the
// current page URL for click/input intents). Method may be empty for
// navigate/click/input/websocket (defaults to GET) and submit
// (defaults to POST); http_request requires an explicit method.
// HeldID, when set, is the caller's explicit held-reservation ID; if
// the matched rule's PathPattern also captures {held_id}, the two
// must agree. SecretRef, when set, marks a secret-injection intent:
// the URL host must be in that reference's configured secret domains.
type ActionIntent struct {
	Kind         ActionKind
	Method       string
	URL          string
	Selector     string
	EndpointName string
	HeldID       string
	SecretRef    domain.SecretRef
}

// PreActionGate is the gate surface transports depend on. CheckAction
// is a read-only peek (pre-DOM/navigation); CheckNetwork is the exact
// egress check and is the only place a PermitBinding is burned.
type PreActionGate interface {
	CheckAction(ctx context.Context, intent ActionIntent) error
	CheckNetwork(ctx context.Context, intent ActionIntent) error
}

// PermitBinding is a domain.ConsumedPermit bound to one PolicyGate
// for exactly one matching destructive network request. It is
// consumed exactly once, in CheckNetwork under the gate's binding
// mutex (see PolicyGate).
type PermitBinding struct {
	PermitID string
	HeldID   string

	consumed atomic.Bool
}

// Consumed reports whether the binding has already been burned.
func (b *PermitBinding) Consumed() bool {
	return b != nil && b.consumed.Load()
}

// Gate denial reasons. Every denial wraps ErrGateDenied plus one
// specific sentinel, so callers branch with errors.Is and never parse
// message text.
var (
	ErrGateDenied           = errors.New("driver: gate denied")
	ErrInvalidRule          = errors.New("driver: invalid endpoint rule")
	ErrInvalidIntent        = errors.New("driver: invalid action intent")
	ErrOffAllowlist         = errors.New("driver: off allowlist")
	ErrPaymentBlocked       = errors.New("driver: payment endpoint blocked in automated mode")
	ErrDestructiveNoPermit  = errors.New("driver: destructive endpoint requires a bound permit")
	ErrPermitMismatch       = errors.New("driver: permit does not match held_id")
	ErrPermitConsumed       = errors.New("driver: permit already consumed")
	ErrPermitAlreadyBound   = errors.New("driver: an unconsumed permit is already bound")
	ErrPermitBindingRefused = errors.New("driver: this gate never binds permits")
	ErrSecretDomain         = errors.New("driver: secret reference not allowed on this host")
)

// GateKindFor maps a gate error to the domain gate kind a caller
// should surface: payment blocks are GatePayment, every other denial
// is GateUnknown (fail closed, human-boundary), and a nil error is
// GateNone.
func GateKindFor(err error) domain.GateKind {
	switch {
	case err == nil:
		return domain.GateNone
	case errors.Is(err, ErrPaymentBlocked):
		return domain.GatePayment
	default:
		return domain.GateUnknown
	}
}

type compiledRule struct {
	rule     EndpointRule
	method   string
	host     string // lowercase, no port; wildcard kept as "*.example.com"
	port     string // "" = scheme default only
	segments []pathSegment
}

type pathSegment struct {
	literal string // set when capture == ""
	capture string // capture name, e.g. "held_id"
}

// PolicyGate is a compiled EndpointRule set plus at most one bound
// PermitBinding. It is safe for concurrent use. Bind, clear, peek,
// and burn all serialize on mu, so a destructive burn linearizes
// against ClearPermit: either the burn happens first (the request
// was authorized while the permit was still bound) or the clear
// happens first and the check denies — a cleared permit can never
// pass egress (review-t41 B2). Concurrent duplicate destructive
// requests admit exactly one winner.
//
// Two instances are expected in production (R3-7): a deterministic
// gate from NewPolicyGate, which may bind permits, and an agent gate
// from NewAgentPolicyGate, which never binds. Binding state is
// per-instance; nothing transfers between gates.
type PolicyGate struct {
	rules             []compiledRule
	secretDomains     map[domain.SecretRef][]secretDomain
	allowLoopbackHTTP bool
	permitBindingOK   bool

	mu      sync.Mutex
	binding *PermitBinding // guarded by mu
}

// secretDomain is one compiled secret-injection host pattern: an
// exact host or "*.suffix" wildcard, with an optional explicit port.
// A pattern without a port covers only the scheme's default port,
// mirroring EndpointRule host semantics (review-t41 M2).
type secretDomain struct {
	host string // lowercase, no port; wildcard kept as "*.example.com"
	port string // "" = scheme default only
}

var _ PreActionGate = (*PolicyGate)(nil)

// NewPolicyGate compiles rules into a gate that may bind single-use
// permits (the deterministic tier's gate). secretDomains maps each
// secret reference to the host patterns (exact or "*.example.com",
// each optionally carrying an explicit port) on which that secret
// may be injected; a pattern without a port covers only the scheme's
// default port, and a wildcard covers any subdomain depth — a tenant
// subdomain inherits the secret. A SecretRef intent whose host/port
// is not listed — or whose reference is not configured at all — is
// denied. allowLoopbackHTTP permits plain http/ws to loopback hosts
// only (the fakesite test path); https/wss are always the scheme
// requirement elsewhere.
func NewPolicyGate(rules []EndpointRule, secretDomains map[domain.SecretRef][]string, allowLoopbackHTTP bool) (*PolicyGate, error) {
	return newPolicyGate(rules, secretDomains, allowLoopbackHTTP, true)
}

// NewAgentPolicyGate compiles rules into the agent tier's gate.
// BindSingleUsePermit on the returned gate always fails with
// ErrPermitBindingRefused, so a delete permit cannot be bound to or
// consumed through the agent tier even by wiring mistake (R3-7).
// PLAN T5.3a additionally requires execnode to hand the agent tier
// only this instance; the refusal here makes that structural rather
// than conventional.
func NewAgentPolicyGate(rules []EndpointRule, secretDomains map[domain.SecretRef][]string, allowLoopbackHTTP bool) (*PolicyGate, error) {
	return newPolicyGate(rules, secretDomains, allowLoopbackHTTP, false)
}

func newPolicyGate(rules []EndpointRule, secretDomains map[domain.SecretRef][]string, allowLoopbackHTTP, permitBindingOK bool) (*PolicyGate, error) {
	if len(rules) == 0 {
		return nil, fmt.Errorf("%w: no rules", ErrInvalidRule)
	}
	g := &PolicyGate{
		allowLoopbackHTTP: allowLoopbackHTTP,
		permitBindingOK:   permitBindingOK,
	}
	seen := make(map[string]struct{}, len(rules))
	for i, r := range rules {
		cr, err := compileRule(r)
		if err != nil {
			return nil, fmt.Errorf("rule %d (%q): %w", i, r.Name, err)
		}
		key := cr.method + "\x00" + cr.host + "\x00" + cr.port + "\x00" + r.PathPattern
		if _, dup := seen[key]; dup {
			// Two rules with one signature but possibly different
			// destructive/payment flags are a configuration bug;
			// refuse to guess which classification wins.
			return nil, fmt.Errorf("%w: duplicate signature %s %s%s", ErrInvalidRule, cr.method, cr.host, r.PathPattern)
		}
		seen[key] = struct{}{}
		g.rules = append(g.rules, cr)
	}
	if len(secretDomains) > 0 {
		g.secretDomains = make(map[domain.SecretRef][]secretDomain, len(secretDomains))
		for ref, hosts := range secretDomains {
			if err := ref.Validate(); err != nil {
				return nil, fmt.Errorf("%w: invalid secret reference in secret domains", ErrInvalidRule)
			}
			if len(hosts) == 0 {
				return nil, fmt.Errorf("%w: secret reference %s has no domains", ErrInvalidRule, ref)
			}
			normalized := make([]secretDomain, 0, len(hosts))
			for _, h := range hosts {
				host, port, err := parseRuleHost(h)
				if err != nil {
					return nil, fmt.Errorf("%w: invalid secret domain %q", ErrInvalidRule, h)
				}
				normalized = append(normalized, secretDomain{host: host, port: port})
			}
			g.secretDomains[ref] = normalized
		}
	}
	return g, nil
}

func compileRule(r EndpointRule) (compiledRule, error) {
	if strings.TrimSpace(r.Name) == "" {
		return compiledRule{}, fmt.Errorf("%w: empty name", ErrInvalidRule)
	}
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if !validMethodToken(method) {
		return compiledRule{}, fmt.Errorf("%w: invalid method %q", ErrInvalidRule, r.Method)
	}
	host, port, err := parseRuleHost(r.Host)
	if err != nil {
		return compiledRule{}, err
	}
	segments, err := compilePathPattern(r.PathPattern)
	if err != nil {
		return compiledRule{}, err
	}
	return compiledRule{rule: r, method: method, host: host, port: port, segments: segments}, nil
}

// parseRuleHost validates an exact or "*.suffix" host with an
// optional explicit port, returning the lowercase host and port.
func parseRuleHost(raw string) (host, port string, err error) {
	h := strings.TrimSpace(raw)
	if h == "" || strings.ContainsAny(h, "/?#@\\ \t\r\n") {
		return "", "", fmt.Errorf("%w: invalid host %q", ErrInvalidRule, raw)
	}
	// Split an explicit port, tolerating bracketed IPv6 literals.
	if strings.HasPrefix(h, "[") {
		end := strings.Index(h, "]")
		if end < 0 {
			return "", "", fmt.Errorf("%w: invalid host %q", ErrInvalidRule, raw)
		}
		host = h[:end+1]
		rest := h[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", "", fmt.Errorf("%w: invalid host %q", ErrInvalidRule, raw)
			}
			port = rest[1:]
		}
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip == nil {
			return "", "", fmt.Errorf("%w: invalid IP host %q", ErrInvalidRule, raw)
		}
	} else if i := strings.LastIndex(h, ":"); i >= 0 {
		host, port = h[:i], h[i+1:]
		if strings.Contains(host, ":") {
			return "", "", fmt.Errorf("%w: invalid host %q (bracket IPv6 literals)", ErrInvalidRule, raw)
		}
	} else {
		host = h
	}
	if port != "" {
		n, convErr := strconv.Atoi(port)
		if convErr != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return "", "", fmt.Errorf("%w: invalid port in host %q", ErrInvalidRule, raw)
		}
	}
	host = strings.ToLower(host)
	name := strings.TrimPrefix(host, "*.")
	if strings.HasPrefix(host, "*") && !strings.HasPrefix(host, "*.") {
		return "", "", fmt.Errorf("%w: invalid wildcard host %q", ErrInvalidRule, raw)
	}
	if ip := net.ParseIP(strings.Trim(name, "[]")); ip != nil {
		if strings.HasPrefix(host, "*.") {
			return "", "", fmt.Errorf("%w: wildcard IP host %q", ErrInvalidRule, raw)
		}
		return host, port, nil
	}
	if !validHostname(name) {
		return "", "", fmt.Errorf("%w: invalid host %q", ErrInvalidRule, raw)
	}
	return host, port, nil
}

func validHostname(h string) bool {
	if h == "" || len(h) > 253 || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 ||
			strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func validMethodToken(m string) bool {
	if m == "" {
		return false
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c))) {
			return false
		}
	}
	return true
}

func compilePathPattern(pattern string) ([]pathSegment, error) {
	if pattern == "" || !strings.HasPrefix(pattern, "/") ||
		strings.ContainsAny(pattern, "?#\\") {
		return nil, fmt.Errorf("%w: invalid path pattern %q", ErrInvalidRule, pattern)
	}
	if pattern == "/" {
		return nil, nil
	}
	parts := strings.Split(pattern[1:], "/")
	segments := make([]pathSegment, 0, len(parts))
	captures := make(map[string]struct{})
	for _, part := range parts {
		switch {
		case part == "" || part == "." || part == "..":
			return nil, fmt.Errorf("%w: invalid segment in path pattern %q", ErrInvalidRule, pattern)
		case strings.HasPrefix(part, "{") || strings.HasSuffix(part, "}"):
			if len(part) < 3 || !strings.HasPrefix(part, "{") || !strings.HasSuffix(part, "}") {
				return nil, fmt.Errorf("%w: capture must be a whole segment in %q", ErrInvalidRule, pattern)
			}
			name := part[1 : len(part)-1]
			if !validCaptureName(name) {
				return nil, fmt.Errorf("%w: invalid capture name %q", ErrInvalidRule, name)
			}
			if _, dup := captures[name]; dup {
				return nil, fmt.Errorf("%w: duplicate capture %q in %q", ErrInvalidRule, name, pattern)
			}
			captures[name] = struct{}{}
			segments = append(segments, pathSegment{capture: name})
		case strings.ContainsAny(part, "{}*"):
			return nil, fmt.Errorf("%w: unsupported segment %q in path pattern %q", ErrInvalidRule, part, pattern)
		default:
			segments = append(segments, pathSegment{literal: part})
		}
	}
	return segments, nil
}

func validCaptureName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 0 {
			if !(c >= 'a' && c <= 'z') {
				return false
			}
			continue
		}
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// BindSingleUsePermit binds a consumed delete permit to this gate for
// exactly one matching destructive network request. It fails on an
// agent gate (ErrPermitBindingRefused), on a permit that fails
// domain.ConsumedPermit.Validate (empty permit/held ID or zero
// ConsumedAt — the absent-field DTO case fails closed), and while
// another unconsumed binding is active (the caller must ClearPermit
// first; a binding is never silently replaced). A previously burned
// binding may be replaced.
func (g *PolicyGate) BindSingleUsePermit(p domain.ConsumedPermit) (*PermitBinding, error) {
	if g == nil || !g.permitBindingOK {
		return nil, ErrPermitBindingRefused
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidIntent, err)
	}
	binding := &PermitBinding{PermitID: p.PermitID, HeldID: p.HeldID}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.binding != nil && !g.binding.consumed.Load() {
		return nil, ErrPermitAlreadyBound
	}
	g.binding = binding
	return binding, nil
}

// ClearPermit drops any bound permit, burned or not. Deterministic
// step adapters defer this around a delete step (PLAN T5.3a) so a
// permit never outlives its step. It serializes with the egress burn
// on mu: once ClearPermit returns, no CheckNetwork that had not
// already burned can pass on the cleared binding.
func (g *PolicyGate) ClearPermit() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.binding = nil
	g.mu.Unlock()
}

// CheckAction is the read-only pre-action peek: it applies the full
// signature, payment, secret-domain, and permit-match checks without
// burning the binding. A destructive intent that passes CheckAction
// still needs CheckNetwork at egress, which is where the single-use
// burn happens.
func (g *PolicyGate) CheckAction(ctx context.Context, intent ActionIntent) error {
	return g.check(ctx, intent, false)
}

// CheckNetwork is the exact egress gate (CDP Fetch, GatedHTTPClient).
// For a destructive signature it burns the bound PermitBinding under
// the binding mutex: exactly one concurrent caller wins, the burn
// linearizes against ClearPermit, and every later destructive
// request is denied until a new permit is bound.
func (g *PolicyGate) CheckNetwork(ctx context.Context, intent ActionIntent) error {
	return g.check(ctx, intent, true)
}

type ruleMatch struct {
	cr       compiledRule
	captures map[string]string
}

func (g *PolicyGate) check(ctx context.Context, intent ActionIntent, burn bool) error {
	if g == nil {
		return fmt.Errorf("%w: %w: nil gate", ErrGateDenied, ErrInvalidIntent)
	}
	if ctx == nil {
		return fmt.Errorf("%w: %w: nil context", ErrGateDenied, ErrInvalidIntent)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrGateDenied, err)
	}
	if !intent.Kind.valid() {
		return fmt.Errorf("%w: %w: unknown action kind %q", ErrGateDenied, ErrInvalidIntent, intent.Kind)
	}
	method, err := intentMethod(intent)
	if err != nil {
		return err
	}
	u, err := parseIntentURL(intent)
	if err != nil {
		return err
	}
	if err := g.checkScheme(intent.Kind, u); err != nil {
		return err
	}
	if intent.SecretRef != "" {
		if err := g.checkSecretDomain(intent.SecretRef, u); err != nil {
			return err
		}
	}

	matches := g.matchRules(method, u)
	if len(matches) == 0 {
		return fmt.Errorf("%w: %w: %s %s", ErrGateDenied, ErrOffAllowlist, method, u.Host)
	}
	if intent.EndpointName != "" {
		// The name must identify one of the matching rules, but it
		// never narrows classification: naming a benign endpoint
		// cannot filter out an overlapping destructive/payment rule
		// that also matches this exact request.
		found := false
		for _, m := range matches {
			if m.cr.rule.Name == intent.EndpointName {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%w: %w: endpoint %q does not match %s %s",
				ErrGateDenied, ErrOffAllowlist, intent.EndpointName, method, u.Host)
		}
	}

	// Overlapping signatures resolve to the most restrictive
	// classification: a request matching both a benign and a
	// destructive (or payment) rule is treated as destructive (or
	// payment), never as the benign reading.
	for _, m := range matches {
		if m.cr.rule.IsPayment {
			return fmt.Errorf("%w: %w: endpoint %q", ErrGateDenied, ErrPaymentBlocked, m.cr.rule.Name)
		}
	}
	var destructive []ruleMatch
	for _, m := range matches {
		if m.cr.rule.IsDestructive {
			destructive = append(destructive, m)
		}
	}
	if len(destructive) == 0 {
		return nil
	}
	return g.checkDestructive(ctx, intent, destructive, burn)
}

func (g *PolicyGate) checkDestructive(ctx context.Context, intent ActionIntent, matches []ruleMatch, burn bool) error {
	// The effective held_id comes from the {held_id} path capture
	// and/or the explicit intent; disagreement between any two
	// sources denies, as does a destructive request that identifies
	// no held reservation at all (a permit is for one held_id, so an
	// unidentified delete can never match it).
	heldID := intent.HeldID
	for _, m := range matches {
		captured := m.captures["held_id"]
		if captured == "" {
			continue
		}
		if heldID != "" && heldID != captured {
			return fmt.Errorf("%w: %w: intent held_id disagrees with path capture",
				ErrGateDenied, ErrPermitMismatch)
		}
		heldID = captured
	}
	if heldID == "" {
		return fmt.Errorf("%w: %w: destructive endpoint %q identifies no held_id",
			ErrGateDenied, ErrDestructiveNoPermit, matches[0].cr.rule.Name)
	}
	// Load, match, and (at egress) burn under mu so the whole
	// decision linearizes against BindSingleUsePermit/ClearPermit:
	// if ClearPermit already returned, the binding observed here is
	// nil or a later step's, never the cleared one (review-t41 B2).
	g.mu.Lock()
	defer g.mu.Unlock()
	binding := g.binding
	if binding == nil {
		return fmt.Errorf("%w: %w: endpoint %q", ErrGateDenied, ErrDestructiveNoPermit, matches[0].cr.rule.Name)
	}
	if binding.HeldID != heldID {
		return fmt.Errorf("%w: %w: endpoint %q", ErrGateDenied, ErrPermitMismatch, matches[0].cr.rule.Name)
	}
	if !burn {
		// Peek only: report a burned binding, never burn here.
		if binding.consumed.Load() {
			return fmt.Errorf("%w: %w: endpoint %q", ErrGateDenied, ErrPermitConsumed, matches[0].cr.rule.Name)
		}
		return nil
	}
	// Re-check cancellation immediately before the burn so a dead
	// context does not spend the single-use permit.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrGateDenied, err)
	}
	if !binding.consumed.CompareAndSwap(false, true) {
		return fmt.Errorf("%w: %w: endpoint %q", ErrGateDenied, ErrPermitConsumed, matches[0].cr.rule.Name)
	}
	return nil
}

func intentMethod(intent ActionIntent) (string, error) {
	method := strings.ToUpper(strings.TrimSpace(intent.Method))
	if method == "" {
		switch intent.Kind {
		case ActionNavigate, ActionClick, ActionInput, ActionWebSocket:
			return "GET", nil
		case ActionSubmit:
			return "POST", nil
		default:
			return "", fmt.Errorf("%w: %w: %s intent requires an explicit method",
				ErrGateDenied, ErrInvalidIntent, intent.Kind)
		}
	}
	if !validMethodToken(method) {
		return "", fmt.Errorf("%w: %w: invalid method", ErrGateDenied, ErrInvalidIntent)
	}
	return method, nil
}

func parseIntentURL(intent ActionIntent) (*url.URL, error) {
	raw := strings.TrimSpace(intent.URL)
	if raw == "" {
		return nil, fmt.Errorf("%w: %w: %s intent requires a URL",
			ErrGateDenied, ErrInvalidIntent, intent.Kind)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		// Never echo the raw URL: it may carry credentials or tokens.
		return nil, fmt.Errorf("%w: %w: unparseable or relative URL", ErrGateDenied, ErrInvalidIntent)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: %w: URL userinfo is not allowed", ErrGateDenied, ErrInvalidIntent)
	}
	if strings.Contains(u.Path, "\\") {
		return nil, fmt.Errorf("%w: %w: backslash in URL path", ErrGateDenied, ErrInvalidIntent)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	return u, nil
}

func (g *PolicyGate) checkScheme(kind ActionKind, u *url.URL) error {
	secure := u.Scheme == "https" || u.Scheme == "wss"
	plain := u.Scheme == "http" || u.Scheme == "ws"
	switch {
	case kind == ActionWebSocket:
		// ws/wss, plus http/https carrying an Upgrade header.
		if !secure && !plain {
			return fmt.Errorf("%w: %w: scheme %q", ErrGateDenied, ErrOffAllowlist, u.Scheme)
		}
	default:
		if u.Scheme != "https" && u.Scheme != "http" {
			return fmt.Errorf("%w: %w: scheme %q", ErrGateDenied, ErrOffAllowlist, u.Scheme)
		}
	}
	if plain && !(g.allowLoopbackHTTP && isLoopbackHost(u.Hostname())) {
		return fmt.Errorf("%w: %w: plain %s to %s", ErrGateDenied, ErrOffAllowlist, u.Scheme, u.Host)
	}
	return nil
}

func isLoopbackHost(hostname string) bool {
	h := strings.ToLower(strings.Trim(hostname, "[]"))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// checkSecretDomain requires the intent URL's host and effective
// port to match a configured pattern for ref: a pattern with an
// explicit port matches only that port, a pattern without one only
// the scheme's default port. A secret configured for example.com
// therefore cannot be injected into a different service on
// example.com:8443 (review-t41 M2).
func (g *PolicyGate) checkSecretDomain(ref domain.SecretRef, u *url.URL) error {
	if err := ref.Validate(); err != nil {
		return fmt.Errorf("%w: %w: invalid secret reference", ErrGateDenied, ErrSecretDomain)
	}
	domains, ok := g.secretDomains[ref]
	if !ok {
		return fmt.Errorf("%w: %w: %s has no configured domains", ErrGateDenied, ErrSecretDomain, ref)
	}
	hostname := strings.ToLower(u.Hostname())
	effectivePort := u.Port()
	if effectivePort == "" {
		effectivePort = defaultPort(u.Scheme)
	}
	for _, pattern := range domains {
		if !hostPatternMatches(pattern.host, hostname) {
			continue
		}
		if pattern.port != "" {
			if pattern.port == effectivePort {
				return nil
			}
			continue
		}
		if effectivePort == defaultPort(u.Scheme) {
			return nil
		}
	}
	return fmt.Errorf("%w: %w: %s on %s:%s", ErrGateDenied, ErrSecretDomain, ref, hostname, effectivePort)
}

// hostPatternMatches matches an exact host or a "*.suffix" wildcard
// (any subdomain depth, never the apex) against a lowercase hostname.
func hostPatternMatches(pattern, hostname string) bool {
	if suffix, ok := strings.CutPrefix(pattern, "*."); ok {
		return strings.HasSuffix(hostname, "."+suffix)
	}
	return pattern == hostname
}

func (g *PolicyGate) matchRules(method string, u *url.URL) []ruleMatch {
	hostname := strings.ToLower(u.Hostname())
	port := u.Port()
	segments, ok := urlPathSegments(u)
	if !ok {
		return nil
	}
	var matches []ruleMatch
	for _, cr := range g.rules {
		if cr.method != method {
			continue
		}
		if !hostPatternMatches(cr.host, hostname) {
			continue
		}
		if cr.port != "" {
			effective := port
			if effective == "" {
				effective = defaultPort(u.Scheme)
			}
			if effective != cr.port {
				continue
			}
		} else if port != "" && port != defaultPort(u.Scheme) {
			// A portless rule covers only the scheme default port;
			// example.com:8443 is a different service.
			continue
		}
		captures, ok := matchSegments(cr.segments, segments)
		if !ok {
			continue
		}
		matches = append(matches, ruleMatch{cr: cr, captures: captures})
	}
	return matches
}

func defaultPort(scheme string) string {
	switch scheme {
	case "https", "wss":
		return "443"
	default:
		return "80"
	}
}

// urlPathSegments splits the escaped path and unescapes each segment.
// Empty, "." and ".." segments, and captures that would smuggle a
// separator or control character through percent-encoding, make the
// path unmatchable (default-deny) rather than normalized.
func urlPathSegments(u *url.URL) ([]string, bool) {
	escaped := u.EscapedPath()
	if escaped == "" || escaped == "/" {
		return nil, true
	}
	if !strings.HasPrefix(escaped, "/") {
		return nil, false
	}
	parts := strings.Split(escaped[1:], "/")
	segments := make([]string, 0, len(parts))
	for _, part := range parts {
		seg, err := url.PathUnescape(part)
		if err != nil || seg == "" || seg == "." || seg == ".." ||
			strings.ContainsAny(seg, "/\\") || hasControl(seg) {
			return nil, false
		}
		segments = append(segments, seg)
	}
	return segments, true
}

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func matchSegments(pattern []pathSegment, segments []string) (map[string]string, bool) {
	if len(pattern) != len(segments) {
		return nil, false
	}
	var captures map[string]string
	for i, seg := range pattern {
		if seg.capture != "" {
			if captures == nil {
				captures = make(map[string]string)
			}
			captures[seg.capture] = segments[i]
			continue
		}
		if seg.literal != segments[i] {
			return nil, false
		}
	}
	return captures, true
}
