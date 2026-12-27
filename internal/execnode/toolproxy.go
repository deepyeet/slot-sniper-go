package execnode

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"slot-sniper/internal/agent"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
	"slot-sniper/internal/driver/cdp"
	"slot-sniper/internal/provider"
)

// Browser is the slice of *cdp.Browser the agent tool proxy may
// use. EvalStructured is deliberately absent (PLAN O6): the
// agent tier gets navigate/click/secret-input only, every one
// gated at egress by the browser's own gate — which production
// wiring must construct as the dedicated agent gate.
type Browser interface {
	Navigate(ctx context.Context, rawURL string) error
	Click(ctx context.Context, selector string) error
	InputSecret(ctx context.Context, selector string, ref domain.SecretRef, resolver driver.SecretResolver) error
}

var _ Browser = (*cdp.Browser)(nil)

// EndpointTarget resolves a fetch EndpointName to a concrete
// request. Only non-destructive, non-payment GET endpoints are
// ever registered (see EndpointTargets): fetch is a read surface,
// so a mutating POST (e.g. weversejp reserve, which is neither
// destructive- nor payment-flagged) can never be named by the
// agent tier (review-t53 T5.3a B1, PLAN B16/O6). A fetch naming
// anything else fails closed before any network call.
type EndpointTarget struct {
	Method string
	URL    string
}

// toolProxyAdapter is agent.ToolProxy over the dedicated
// agentGate (PLAN T5.3a, B16/O6/R3-7). The agent gate is a
// separate driver.PolicyGate instance from
// driver.NewAgentPolicyGate: BindSingleUsePermit on it always
// fails, so no delete permit can ever be bound to or consumed
// through this tier, even by wiring mistake. This adapter never
// calls BindSingleUsePermit at all.
type toolProxyAdapter struct {
	agentGate   *driver.PolicyGate
	browser     Browser
	httpClient  *http.Client
	resolver    driver.SecretResolver
	allowedRefs map[domain.SecretRef]bool
	endpoints   map[string]EndpointTarget
}

var _ agent.ToolProxy = (*toolProxyAdapter)(nil)

// NewToolProxy builds the agent tool proxy per PLAN T5.3a.
// httpClient should already be gated by agentGate
// (driver.NewGatedHTTPClient); when nil, one is built from
// agentGate so fetch can never egress ungated. Fetch actions
// fail closed until endpoints are registered via
// NewToolProxyWithEndpoints.
func NewToolProxy(agentGate *driver.PolicyGate, browser *cdp.Browser, httpClient *http.Client, resolver driver.SecretResolver, allowedRefs []domain.SecretRef) agent.ToolProxy {
	var b Browser
	if browser != nil {
		b = browser
	}
	return newToolProxy(agentGate, b, httpClient, resolver, allowedRefs, nil)
}

// NewToolProxyWithEndpoints is NewToolProxy plus the fetch
// endpoint registry (see EndpointTargets).
func NewToolProxyWithEndpoints(agentGate *driver.PolicyGate, browser Browser, httpClient *http.Client, resolver driver.SecretResolver, allowedRefs []domain.SecretRef, endpoints map[string]EndpointTarget) agent.ToolProxy {
	return newToolProxy(agentGate, browser, httpClient, resolver, allowedRefs, endpoints)
}

func newToolProxy(agentGate *driver.PolicyGate, browser Browser, httpClient *http.Client, resolver driver.SecretResolver, allowedRefs []domain.SecretRef, endpoints map[string]EndpointTarget) *toolProxyAdapter {
	if httpClient == nil && agentGate != nil {
		httpClient = driver.NewGatedHTTPClient(agentGate, nil, 15*time.Second)
	}
	refs := make(map[domain.SecretRef]bool, len(allowedRefs))
	for _, ref := range allowedRefs {
		refs[ref] = true
	}
	eps := make(map[string]EndpointTarget, len(endpoints))
	for name, target := range endpoints {
		eps[name] = target
	}
	return &toolProxyAdapter{
		agentGate: agentGate, browser: browser, httpClient: httpClient,
		resolver: resolver, allowedRefs: refs, endpoints: eps,
	}
}

// EndpointTargets builds the fetch registry from provider
// endpoint specs: only GET, non-destructive, non-payment specs
// with a capture-free, non-gate-surface path are registered.
// POST is excluded unconditionally — EndpointSpec has no
// mutating/read-only flag, and reserve-class POSTs are neither
// destructive nor payment, so method is the only structural
// read/mutation boundary available here. Scheme is
// https, except loopback hosts (fakesite) which use http — the
// agent gate still enforces its own scheme/loopback rules at
// egress, so a wrong scheme fails closed there.
func EndpointTargets(specs []provider.EndpointSpec) map[string]EndpointTarget {
	out := map[string]EndpointTarget{}
	for _, spec := range specs {
		if spec.IsDestructive || spec.IsPayment {
			continue
		}
		method := strings.ToUpper(spec.Method)
		if method != http.MethodGet {
			continue
		}
		if strings.Contains(spec.PathPattern, "{") || spec.Name == "" || spec.Host == "" {
			continue
		}
		if _, gateSurface := provider.GateForPath(spec.PathPattern); gateSurface {
			// /otp, /consent, /checkout/pay, */login are human
			// surfaces, not agent reads.
			continue
		}
		scheme := "https"
		host := spec.Host
		hostname := host
		if i := strings.LastIndex(host, ":"); i >= 0 {
			hostname = host[:i]
		}
		if hostname == "127.0.0.1" || hostname == "localhost" || hostname == "::1" || hostname == "[::1]" {
			scheme = "http"
		}
		out[spec.Name] = EndpointTarget{Method: method, URL: scheme + "://" + host + spec.PathPattern}
	}
	return out
}

func toolBlocked(failure domain.FailureKind, gate domain.GateKind) agent.ToolResult {
	return agent.ToolResult{OK: false, Failure: failure, Gate: gate}.Normalize()
}

// Execute runs one bounded tool action. Every path is gated:
// navigate/click/input go through the browser (whose gate is
// the agent gate) after an agentGate CheckAction peek when a
// URL is known; fetch goes through the gated HTTP client and
// the agent gate's CheckNetwork at egress. Secret input requires
// the ref to be in allowedRefs — the proxy never resolves a
// secret itself; the browser resolves at injection time after
// its secret-domain check.
func (p *toolProxyAdapter) Execute(ctx context.Context, action agent.ToolAction) (agent.ToolResult, error) {
	if err := action.Validate(); err != nil {
		return toolBlocked(domain.FailurePolicyBlocked, domain.GateNone), err
	}
	if action.SecretRef != "" && !p.allowedRefs[action.SecretRef] {
		return toolBlocked(domain.FailurePolicyBlocked, domain.GateNone),
			fmt.Errorf("%w: secret ref not allowed", agent.ErrToolNotAllowed)
	}
	switch action.Kind {
	case agent.ToolNavigate:
		if p.browser == nil {
			return toolBlocked(domain.FailurePolicyBlocked, domain.GateNone),
				errors.New("execnode: tool proxy has no browser")
		}
		if err := p.peek(ctx, driver.ActionNavigate, http.MethodGet, action); err != nil {
			return gateResult(err), nil
		}
		if err := p.browser.Navigate(ctx, action.URL); err != nil {
			return gateResult(err), nil
		}
		return agent.ToolResult{OK: true, Failure: domain.FailureNone, Gate: domain.GateNone}.Normalize(), nil
	case agent.ToolClick:
		if p.browser == nil {
			return toolBlocked(domain.FailurePolicyBlocked, domain.GateNone),
				errors.New("execnode: tool proxy has no browser")
		}
		if action.URL != "" {
			if err := p.peek(ctx, driver.ActionClick, http.MethodGet, action); err != nil {
				return gateResult(err), nil
			}
		}
		if err := p.browser.Click(ctx, action.Selector); err != nil {
			return gateResult(err), nil
		}
		return agent.ToolResult{OK: true, Failure: domain.FailureNone, Gate: domain.GateNone}.Normalize(), nil
	case agent.ToolInput:
		if p.browser == nil || p.resolver == nil {
			return toolBlocked(domain.FailurePolicyBlocked, domain.GateNone),
				errors.New("execnode: tool proxy input needs browser and secret resolver")
		}
		if action.SecretRef == "" {
			// Free-form text input has no typed vocabulary here;
			// only secret injection is nameable.
			return toolBlocked(domain.FailurePolicyBlocked, domain.GateNone),
				fmt.Errorf("%w: input requires a secret ref", agent.ErrToolNotAllowed)
		}
		if err := p.browser.InputSecret(ctx, action.Selector, action.SecretRef, p.resolver); err != nil {
			return gateResult(err), nil
		}
		return agent.ToolResult{OK: true, Failure: domain.FailureNone, Gate: domain.GateNone}.Normalize(), nil
	case agent.ToolFetch:
		return p.fetch(ctx, action)
	default:
		return toolBlocked(domain.FailurePolicyBlocked, domain.GateUnknown),
			fmt.Errorf("%w: unknown tool kind", agent.ErrToolNotAllowed)
	}
}

func (p *toolProxyAdapter) peek(ctx context.Context, kind driver.ActionKind, method string, action agent.ToolAction) error {
	if p.agentGate == nil {
		return driver.ErrGateDenied
	}
	return p.agentGate.CheckAction(ctx, driver.ActionIntent{
		Kind: kind, Method: method, URL: action.URL,
		Selector: action.Selector, EndpointName: action.EndpointName,
		SecretRef: action.SecretRef,
	})
}

func (p *toolProxyAdapter) fetch(ctx context.Context, action agent.ToolAction) (agent.ToolResult, error) {
	target, ok := p.endpoints[action.EndpointName]
	if !ok {
		return toolBlocked(domain.FailurePolicyBlocked, domain.GateNone),
			fmt.Errorf("%w: unknown fetch endpoint %q", agent.ErrToolNotAllowed, action.EndpointName)
	}
	method := strings.ToUpper(action.Method)
	if method == "" {
		method = target.Method
	}
	// GET-only even if a caller hand-registered a POST target:
	// the registry builder is not the only line of defence.
	if method != target.Method || method != http.MethodGet {
		return toolBlocked(domain.FailurePolicyBlocked, domain.GateNone),
			fmt.Errorf("%w: fetch method mismatch", agent.ErrToolNotAllowed)
	}
	if p.httpClient == nil || p.agentGate == nil {
		return toolBlocked(domain.FailurePolicyBlocked, domain.GateNone),
			errors.New("execnode: tool proxy fetch needs agent gate and http client")
	}
	url := target.URL
	if action.URL != "" && action.URL != target.URL {
		// The endpoint registry is authoritative; a caller-supplied
		// URL may only restate it, never redirect the fetch.
		return toolBlocked(domain.FailurePolicyBlocked, domain.GateNone),
			fmt.Errorf("%w: fetch URL does not match endpoint", agent.ErrToolNotAllowed)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return toolBlocked(domain.FailureUnknown, domain.GateUnknown), err
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return gateResult(err), nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	sum := sha256.Sum256(body)
	// Classify before success (review-t53 T5.3a B1): a 2xx gate
	// page (X-Slot-Gate header, gate-surface final path, or
	// data-gate DOM marker) is a gate outcome, never plain OK.
	finalPath := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalPath = resp.Request.URL.Path
	}
	failure, gate := provider.MapHTTPOutcome(resp.StatusCode,
		resp.Header.Get(provider.HeaderSlotGate), finalPath, false)
	if gate == domain.GateNone {
		if domGate := provider.MapDOMGateMarkers(
			provider.ExtractDOMGateMarkers(body)); domGate != domain.GateNone {
			gate = domGate
			if gate == domain.GateAuth {
				failure = domain.FailureAuthExpired
			} else {
				failure = domain.FailureGateTriggered
			}
		}
	}
	result := agent.ToolResult{
		HTTPStatus: resp.StatusCode, SnippetHash: hex.EncodeToString(sum[:]),
		Failure: failure, Gate: gate,
	}
	if failure == domain.FailureNone && gate == domain.GateNone {
		result.OK = true
	}
	return result.Normalize(), nil
}

// gateResult maps a gate/browser error to a typed ToolResult:
// gate denials are policy-blocked (nothing dispatched), anything
// else fails closed unknown. Message text is never parsed.
func gateResult(err error) agent.ToolResult {
	if errors.Is(err, driver.ErrGateDenied) {
		return toolBlocked(domain.FailurePolicyBlocked, driver.GateKindFor(err))
	}
	return toolBlocked(domain.FailureUnknown, domain.GateUnknown)
}
