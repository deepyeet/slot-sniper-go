package driver_test

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
	"slot-sniper/internal/obs"
)

// All secret-looking strings in this file are obviously fake canaries.
const fakeSecret = "FAKE-CANARY-SECRET-DRIVER-0001"

func testRules() []driver.EndpointRule {
	return []driver.EndpointRule{
		{Name: "slots", Method: "GET", Host: "example.com", PathPattern: "/api/v1/slots"},
		{Name: "reserve", Method: "POST", Host: "example.com", PathPattern: "/api/v1/reservations"},
		{Name: "delete-reservation", Method: "DELETE", Host: "example.com",
			PathPattern: "/api/v1/reservations/{held_id}", IsDestructive: true},
		{Name: "pay", Method: "POST", Host: "example.com", PathPattern: "/checkout/pay", IsPayment: true},
		{Name: "login", Method: "GET", Host: "*.example.com", PathPattern: "/login"},
	}
}

func mustGate(t *testing.T) *driver.PolicyGate {
	t.Helper()
	g, err := driver.NewPolicyGate(testRules(), map[domain.SecretRef][]string{
		"ref:weverse-main": {"example.com", "*.example.com"},
	}, false)
	if err != nil {
		t.Fatalf("NewPolicyGate: %v", err)
	}
	return g
}

func deleteIntent(held string) driver.ActionIntent {
	return driver.ActionIntent{
		Kind:   driver.ActionHTTPRequest,
		Method: "DELETE",
		URL:    "https://example.com/api/v1/reservations/" + held,
	}
}

func bindPermit(t *testing.T, g *driver.PolicyGate, held string) *driver.PermitBinding {
	t.Helper()
	b, err := g.BindSingleUsePermit(domain.ConsumedPermit{
		PermitID:   "permit-1",
		HeldID:     held,
		ConsumedAt: time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("BindSingleUsePermit: %v", err)
	}
	return b
}

func TestDestructiveBlockedWithoutPermit(t *testing.T) {
	g := mustGate(t)
	ctx := context.Background()
	for _, check := range []func(context.Context, driver.ActionIntent) error{g.CheckAction, g.CheckNetwork} {
		err := check(ctx, deleteIntent("held-1"))
		if !errors.Is(err, driver.ErrGateDenied) || !errors.Is(err, driver.ErrDestructiveNoPermit) {
			t.Fatalf("destructive without permit: err = %v, want ErrDestructiveNoPermit", err)
		}
	}
	// Non-destructive allowlisted traffic is unaffected.
	if err := g.CheckNetwork(ctx, driver.ActionIntent{
		Kind: driver.ActionHTTPRequest, Method: "POST",
		URL: "https://example.com/api/v1/reservations",
	}); err != nil {
		t.Fatalf("reserve POST denied: %v", err)
	}
}

func TestCheckActionPeekDoesNotBurn(t *testing.T) {
	g := mustGate(t)
	binding := bindPermit(t, g, "held-1")
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if err := g.CheckAction(ctx, deleteIntent("held-1")); err != nil {
			t.Fatalf("CheckAction peek %d: %v", i, err)
		}
		if binding.Consumed() {
			t.Fatalf("CheckAction peek %d burned the permit", i)
		}
	}
	if err := g.CheckNetwork(ctx, deleteIntent("held-1")); err != nil {
		t.Fatalf("CheckNetwork after peeks: %v", err)
	}
	if !binding.Consumed() {
		t.Fatal("CheckNetwork did not burn the permit")
	}
}

func TestPermitSingleBurnAtNetwork(t *testing.T) {
	g := mustGate(t)
	bindPermit(t, g, "held-1")
	ctx := context.Background()
	if err := g.CheckNetwork(ctx, deleteIntent("held-1")); err != nil {
		t.Fatalf("first CheckNetwork: %v", err)
	}
	err := g.CheckNetwork(ctx, deleteIntent("held-1"))
	if !errors.Is(err, driver.ErrPermitConsumed) {
		t.Fatalf("second CheckNetwork: err = %v, want ErrPermitConsumed", err)
	}
	// The peek also reports the burned binding afterwards.
	if err := g.CheckAction(ctx, deleteIntent("held-1")); !errors.Is(err, driver.ErrPermitConsumed) {
		t.Fatalf("CheckAction after burn: err = %v, want ErrPermitConsumed", err)
	}
	// A fresh permit may be bound after the burn and used once.
	bindPermit(t, g, "held-1")
	if err := g.CheckNetwork(ctx, deleteIntent("held-1")); err != nil {
		t.Fatalf("CheckNetwork with fresh permit: %v", err)
	}
}

func TestPermitConcurrentBurnExactlyOneWinner(t *testing.T) {
	g := mustGate(t)
	bindPermit(t, g, "held-1")
	const n = 16
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := g.CheckNetwork(context.Background(), deleteIntent("held-1")); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := wins.Load(); got != 1 {
		t.Fatalf("concurrent destructive CheckNetwork winners = %d, want exactly 1", got)
	}
}

func TestAgentGateCannotBindOrConsume(t *testing.T) {
	ctx := context.Background()
	agentGate, err := driver.NewAgentPolicyGate(testRules(), nil, false)
	if err != nil {
		t.Fatalf("NewAgentPolicyGate: %v", err)
	}
	// Binding a permit to the agent gate is refused outright.
	if _, err := agentGate.BindSingleUsePermit(domain.ConsumedPermit{
		PermitID: "permit-1", HeldID: "held-1", ConsumedAt: time.Now(),
	}); !errors.Is(err, driver.ErrPermitBindingRefused) {
		t.Fatalf("agent BindSingleUsePermit: err = %v, want ErrPermitBindingRefused", err)
	}
	// Destructive traffic through the agent gate is denied...
	detGate := mustGate(t)
	binding := bindPermit(t, detGate, "held-1")
	if err := agentGate.CheckNetwork(ctx, deleteIntent("held-1")); !errors.Is(err, driver.ErrDestructiveNoPermit) {
		t.Fatalf("agent destructive CheckNetwork: err = %v, want ErrDestructiveNoPermit", err)
	}
	if err := agentGate.CheckAction(ctx, deleteIntent("held-1")); !errors.Is(err, driver.ErrDestructiveNoPermit) {
		t.Fatalf("agent destructive CheckAction: err = %v, want ErrDestructiveNoPermit", err)
	}
	// ...and the deterministic gate's binding is untouched by the
	// agent gate's attempts: separate instances share no state.
	if binding.Consumed() {
		t.Fatal("agent gate attempt burned the deterministic gate's permit")
	}
	if err := detGate.CheckNetwork(ctx, deleteIntent("held-1")); err != nil {
		t.Fatalf("deterministic CheckNetwork after agent attempts: %v", err)
	}
	// Non-destructive allowlisted traffic still works for the agent.
	if err := agentGate.CheckNetwork(ctx, driver.ActionIntent{
		Kind: driver.ActionHTTPRequest, Method: "GET",
		URL: "https://example.com/api/v1/slots",
	}); err != nil {
		t.Fatalf("agent GET slots denied: %v", err)
	}
}

func TestOffAllowlistBlocked(t *testing.T) {
	g := mustGate(t)
	ctx := context.Background()
	cases := map[string]driver.ActionIntent{
		"unknown host": {Kind: driver.ActionHTTPRequest, Method: "GET",
			URL: "https://evil.example.net/api/v1/slots"},
		"apex does not match wildcard-only path": {Kind: driver.ActionNavigate,
			URL: "https://example.com/login"},
		"unknown path": {Kind: driver.ActionHTTPRequest, Method: "GET",
			URL: "https://example.com/api/v1/admin/delete"},
		"wrong method": {Kind: driver.ActionHTTPRequest, Method: "DELETE",
			URL: "https://example.com/api/v1/slots"},
		"plain http": {Kind: driver.ActionHTTPRequest, Method: "GET",
			URL: "http://example.com/api/v1/slots"},
		"non-default port": {Kind: driver.ActionHTTPRequest, Method: "GET",
			URL: "https://example.com:8443/api/v1/slots"},
		"userinfo": {Kind: driver.ActionHTTPRequest, Method: "GET",
			URL: "https://user:pass@example.com/api/v1/slots"},
		"relative URL": {Kind: driver.ActionNavigate, URL: "/api/v1/slots"},
		"empty URL":    {Kind: driver.ActionClick, Selector: "#delete"},
		"websocket off-allowlist": {Kind: driver.ActionWebSocket,
			URL: "wss://evil.example.net/api/v1/slots"},
		"encoded slash in capture": {Kind: driver.ActionHTTPRequest, Method: "DELETE",
			URL: "https://example.com/api/v1/reservations/held%2F1"},
		"traversal segment": {Kind: driver.ActionHTTPRequest, Method: "GET",
			URL: "https://example.com/api/v1/../slots"},
		"endpoint name mismatch": {Kind: driver.ActionHTTPRequest, Method: "GET",
			URL: "https://example.com/api/v1/slots", EndpointName: "reserve"},
	}
	for name, intent := range cases {
		if err := g.CheckNetwork(ctx, intent); !errors.Is(err, driver.ErrGateDenied) {
			t.Errorf("%s: CheckNetwork err = %v, want gate denial", name, err)
		}
		if err := g.CheckAction(ctx, intent); !errors.Is(err, driver.ErrGateDenied) {
			t.Errorf("%s: CheckAction err = %v, want gate denial", name, err)
		}
	}
	// Wildcard subdomain and default-port spellings do match.
	for _, raw := range []string{
		"https://www.example.com/login",
		"https://deep.sub.example.com/login",
		"https://example.com:443/api/v1/slots",
	} {
		kind := driver.ActionNavigate
		if strings.Contains(raw, "slots") {
			kind = driver.ActionHTTPRequest
		}
		if err := g.CheckNetwork(ctx, driver.ActionIntent{Kind: kind, Method: "GET", URL: raw}); err != nil {
			t.Errorf("allowlisted %s denied: %v", raw, err)
		}
	}
}

func TestPaymentAlwaysBlockedAndDoesNotBurnPermit(t *testing.T) {
	g := mustGate(t)
	binding := bindPermit(t, g, "held-1")
	ctx := context.Background()
	err := g.CheckNetwork(ctx, driver.ActionIntent{
		Kind: driver.ActionSubmit, Method: "POST", URL: "https://example.com/checkout/pay",
	})
	if !errors.Is(err, driver.ErrPaymentBlocked) {
		t.Fatalf("payment CheckNetwork: err = %v, want ErrPaymentBlocked", err)
	}
	if got := driver.GateKindFor(err); got != domain.GatePayment {
		t.Fatalf("GateKindFor(payment) = %v, want GatePayment", got)
	}
	if binding.Consumed() {
		t.Fatal("payment attempt burned the delete permit")
	}
	if err := g.CheckNetwork(ctx, deleteIntent("held-1")); err != nil {
		t.Fatalf("delete after payment attempt: %v", err)
	}
}

func TestPermitHeldMismatchAndExplicitHeldID(t *testing.T) {
	ctx := context.Background()
	g := mustGate(t)
	bindPermit(t, g, "held-1")
	// Permit is for held-1; deleting held-2 is a mismatch and must
	// not burn the binding.
	if err := g.CheckNetwork(ctx, deleteIntent("held-2")); !errors.Is(err, driver.ErrPermitMismatch) {
		t.Fatalf("wrong held: err = %v, want ErrPermitMismatch", err)
	}
	// Explicit intent HeldID disagreeing with the path capture denies.
	intent := deleteIntent("held-1")
	intent.HeldID = "held-2"
	if err := g.CheckNetwork(ctx, intent); !errors.Is(err, driver.ErrPermitMismatch) {
		t.Fatalf("intent/capture disagreement: err = %v, want ErrPermitMismatch", err)
	}
	if err := g.CheckNetwork(ctx, deleteIntent("held-1")); err != nil {
		t.Fatalf("matching delete after mismatches: %v", err)
	}

	// A destructive signature without a {held_id} capture (held_id in
	// the request body) requires the explicit intent HeldID.
	rules := []driver.EndpointRule{
		{Name: "cancel", Method: "POST", Host: "example.com", PathPattern: "/api/v1/cancel", IsDestructive: true},
	}
	g2, err := driver.NewPolicyGate(rules, nil, false)
	if err != nil {
		t.Fatalf("NewPolicyGate: %v", err)
	}
	bindPermit(t, g2, "held-9")
	noHeld := driver.ActionIntent{Kind: driver.ActionHTTPRequest, Method: "POST",
		URL: "https://example.com/api/v1/cancel"}
	if err := g2.CheckNetwork(ctx, noHeld); !errors.Is(err, driver.ErrDestructiveNoPermit) {
		t.Fatalf("unidentified destructive: err = %v, want ErrDestructiveNoPermit", err)
	}
	withHeld := noHeld
	withHeld.HeldID = "held-9"
	if err := g2.CheckNetwork(ctx, withHeld); err != nil {
		t.Fatalf("explicit-held destructive: %v", err)
	}
}

func TestOverlappingRulesResolveMostRestrictive(t *testing.T) {
	// A benign rule and a destructive rule both match
	// DELETE /api/v1/reservations/special; the destructive reading
	// wins, so a permit for held_id="special" is required.
	rules := []driver.EndpointRule{
		{Name: "special", Method: "DELETE", Host: "example.com", PathPattern: "/api/v1/reservations/special"},
		{Name: "delete", Method: "DELETE", Host: "example.com",
			PathPattern: "/api/v1/reservations/{held_id}", IsDestructive: true},
	}
	g, err := driver.NewPolicyGate(rules, nil, false)
	if err != nil {
		t.Fatalf("NewPolicyGate: %v", err)
	}
	intent := driver.ActionIntent{Kind: driver.ActionHTTPRequest, Method: "DELETE",
		URL: "https://example.com/api/v1/reservations/special"}
	if err := g.CheckNetwork(context.Background(), intent); !errors.Is(err, driver.ErrDestructiveNoPermit) {
		t.Fatalf("overlapping destructive: err = %v, want ErrDestructiveNoPermit", err)
	}
	bindPermit(t, g, "special")
	if err := g.CheckNetwork(context.Background(), intent); err != nil {
		t.Fatalf("overlapping destructive with permit: %v", err)
	}
	// Naming the benign overlapping endpoint does not bypass the
	// destructive classification (permit is now burned).
	named := intent
	named.EndpointName = "special"
	if err := g.CheckNetwork(context.Background(), named); !errors.Is(err, driver.ErrPermitConsumed) {
		t.Fatalf("named benign overlap: err = %v, want ErrPermitConsumed", err)
	}
}

func TestSecretDomainGate(t *testing.T) {
	g := mustGate(t)
	ctx := context.Background()
	ok := driver.ActionIntent{Kind: driver.ActionInput, Method: "GET",
		URL: "https://www.example.com/login", SecretRef: "ref:weverse-main"}
	if err := g.CheckAction(ctx, ok); err != nil {
		t.Fatalf("secret on allowed domain denied: %v", err)
	}
	unconfigured := ok
	unconfigured.SecretRef = "ref:other"
	if err := g.CheckAction(ctx, unconfigured); !errors.Is(err, driver.ErrSecretDomain) {
		t.Fatalf("unconfigured secret ref: err = %v, want ErrSecretDomain", err)
	}
	// Allowlisted path, but the secret is not configured for a host
	// outside its domains: use a second gate whose rules allow the
	// host while secret domains do not.
	rules := []driver.EndpointRule{
		{Name: "login", Method: "GET", Host: "other.example.net", PathPattern: "/login"},
	}
	g2, err := driver.NewPolicyGate(rules, map[domain.SecretRef][]string{
		"ref:weverse-main": {"example.com"},
	}, false)
	if err != nil {
		t.Fatalf("NewPolicyGate: %v", err)
	}
	wrongHost := driver.ActionIntent{Kind: driver.ActionInput, Method: "GET",
		URL: "https://other.example.net/login", SecretRef: "ref:weverse-main"}
	if err := g2.CheckAction(ctx, wrongHost); !errors.Is(err, driver.ErrSecretDomain) {
		t.Fatalf("secret on wrong host: err = %v, want ErrSecretDomain", err)
	}

	// M2: the port is part of the secret domain. A pattern without
	// a port covers only the scheme-default port, even when an
	// allowlisted rule covers the non-default port on the same host.
	portRules := []driver.EndpointRule{
		{Name: "login", Method: "GET", Host: "example.com", PathPattern: "/login"},
		{Name: "login-alt", Method: "GET", Host: "example.com:8443", PathPattern: "/login"},
	}
	secretIntent := func(raw string) driver.ActionIntent {
		return driver.ActionIntent{Kind: driver.ActionInput, Method: "GET",
			URL: raw, SecretRef: "ref:weverse-main"}
	}
	gDefault, err := driver.NewPolicyGate(portRules, map[domain.SecretRef][]string{
		"ref:weverse-main": {"example.com"},
	}, false)
	if err != nil {
		t.Fatalf("NewPolicyGate: %v", err)
	}
	for _, raw := range []string{"https://example.com/login", "https://example.com:443/login"} {
		if err := gDefault.CheckAction(ctx, secretIntent(raw)); err != nil {
			t.Errorf("secret on default port %s denied: %v", raw, err)
		}
	}
	if err := gDefault.CheckAction(ctx, secretIntent("https://example.com:8443/login")); !errors.Is(err, driver.ErrSecretDomain) {
		t.Fatalf("secret on non-default port: err = %v, want ErrSecretDomain", err)
	}
	// An explicit-port pattern covers exactly that port.
	gAlt, err := driver.NewPolicyGate(portRules, map[domain.SecretRef][]string{
		"ref:weverse-main": {"example.com:8443"},
	}, false)
	if err != nil {
		t.Fatalf("NewPolicyGate: %v", err)
	}
	if err := gAlt.CheckAction(ctx, secretIntent("https://example.com:8443/login")); err != nil {
		t.Fatalf("secret on configured explicit port denied: %v", err)
	}
	if err := gAlt.CheckAction(ctx, secretIntent("https://example.com/login")); !errors.Is(err, driver.ErrSecretDomain) {
		t.Fatalf("secret on default port with explicit-port pattern: err = %v, want ErrSecretDomain", err)
	}
	// A malformed port in a secret domain is a compile-time error.
	if _, err := driver.NewPolicyGate(portRules, map[domain.SecretRef][]string{
		"ref:weverse-main": {"example.com:99999"},
	}, false); !errors.Is(err, driver.ErrInvalidRule) {
		t.Fatalf("secret domain with bad port: err = %v, want ErrInvalidRule", err)
	}
}

func TestCancelledContextDoesNotBurn(t *testing.T) {
	g := mustGate(t)
	binding := bindPermit(t, g, "held-1")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := g.CheckNetwork(ctx, deleteIntent("held-1")); err == nil {
		t.Fatal("cancelled context CheckNetwork succeeded")
	}
	if binding.Consumed() {
		t.Fatal("cancelled context burned the permit")
	}
	if err := g.CheckNetwork(context.Background(), deleteIntent("held-1")); err != nil {
		t.Fatalf("delete after cancelled attempt: %v", err)
	}
}

func TestBindAndClearPermitRules(t *testing.T) {
	g := mustGate(t)
	bindPermit(t, g, "held-1")
	if _, err := g.BindSingleUsePermit(domain.ConsumedPermit{
		PermitID: "permit-2", HeldID: "held-2", ConsumedAt: time.Now(),
	}); !errors.Is(err, driver.ErrPermitAlreadyBound) {
		t.Fatalf("second bind while unconsumed: err = %v, want ErrPermitAlreadyBound", err)
	}
	g.ClearPermit()
	// After ClearPermit returns the cleared permit passes neither
	// the peek nor egress.
	if err := g.CheckAction(context.Background(), deleteIntent("held-1")); !errors.Is(err, driver.ErrDestructiveNoPermit) {
		t.Fatalf("CheckAction after clear: err = %v, want ErrDestructiveNoPermit", err)
	}
	if err := g.CheckNetwork(context.Background(), deleteIntent("held-1")); !errors.Is(err, driver.ErrDestructiveNoPermit) {
		t.Fatalf("CheckNetwork after clear: err = %v, want ErrDestructiveNoPermit", err)
	}
	bindPermit(t, g, "held-2")
	if err := g.CheckNetwork(context.Background(), deleteIntent("held-2")); err != nil {
		t.Fatalf("delete after clear+rebind: %v", err)
	}
	if _, err := g.BindSingleUsePermit(domain.ConsumedPermit{}); err == nil {
		t.Fatal("empty permit bound without error")
	}
}

// B1: BindSingleUsePermit takes domain.ConsumedPermit and runs its
// Validate, so the absent-field DTO cases — above all a zero
// ConsumedAt with IDs present — fail closed instead of binding.
func TestBindSingleUsePermitValidatesDomainPermit(t *testing.T) {
	g := mustGate(t)
	consumedAt := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	invalid := map[string]domain.ConsumedPermit{
		"zero value":       {},
		"empty permit_id":  {HeldID: "held-1", ConsumedAt: consumedAt},
		"empty held_id":    {PermitID: "permit-1", ConsumedAt: consumedAt},
		"zero consumed_at": {PermitID: "permit-1", HeldID: "held-1"},
	}
	for name, permit := range invalid {
		if _, err := g.BindSingleUsePermit(permit); !errors.Is(err, driver.ErrInvalidIntent) {
			t.Errorf("%s: BindSingleUsePermit err = %v, want ErrInvalidIntent", name, err)
		}
	}
	// No failed bind leaked a binding: a valid permit still binds
	// and burns exactly once.
	bindPermit(t, g, "held-1")
	if err := g.CheckNetwork(context.Background(), deleteIntent("held-1")); err != nil {
		t.Fatalf("delete with valid permit after invalid binds: %v", err)
	}
}

// B2: the egress burn linearizes against ClearPermit. Racing a
// clear against concurrent destructive checks admits at most one
// winner (a winner burned before the clear linearized; a check that
// observes the cleared binding denies), and once ClearPermit has
// returned and the in-flight checks have joined, no further check
// passes on the cleared permit. Run under -race.
func TestClearPermitLinearizesAgainstBurn(t *testing.T) {
	for iter := 0; iter < 50; iter++ {
		g := mustGate(t)
		bindPermit(t, g, "held-1")
		const checkers = 8
		var wins atomic.Int32
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < checkers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if err := g.CheckNetwork(context.Background(), deleteIntent("held-1")); err == nil {
					wins.Add(1)
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			g.ClearPermit()
		}()
		close(start)
		wg.Wait()
		if got := wins.Load(); got > 1 {
			t.Fatalf("iter %d: %d destructive winners racing ClearPermit, want at most 1", iter, got)
		}
		// ClearPermit has returned; the cleared permit must never
		// pass again, peek or egress.
		if err := g.CheckNetwork(context.Background(), deleteIntent("held-1")); err == nil {
			t.Fatalf("iter %d: CheckNetwork passed after ClearPermit returned", iter)
		}
		if err := g.CheckAction(context.Background(), deleteIntent("held-1")); err == nil {
			t.Fatalf("iter %d: CheckAction passed after ClearPermit returned", iter)
		}
		// The gate is reusable for the next step's permit.
		bindPermit(t, g, "held-1")
		if err := g.CheckNetwork(context.Background(), deleteIntent("held-1")); err != nil {
			t.Fatalf("iter %d: delete with fresh permit after clear race: %v", iter, err)
		}
	}
}

func TestNewPolicyGateValidation(t *testing.T) {
	if _, err := driver.NewPolicyGate(nil, nil, false); err == nil {
		t.Fatal("empty rules accepted")
	}
	dup := []driver.EndpointRule{
		{Name: "a", Method: "GET", Host: "example.com", PathPattern: "/x"},
		{Name: "b", Method: "GET", Host: "example.com", PathPattern: "/x", IsDestructive: true},
	}
	if _, err := driver.NewPolicyGate(dup, nil, false); !errors.Is(err, driver.ErrInvalidRule) {
		t.Fatalf("duplicate signature: err = %v, want ErrInvalidRule", err)
	}
	bad := [][]driver.EndpointRule{
		{{Name: "", Method: "GET", Host: "example.com", PathPattern: "/x"}},
		{{Name: "a", Method: "", Host: "example.com", PathPattern: "/x"}},
		{{Name: "a", Method: "GET", Host: "https://example.com", PathPattern: "/x"}},
		{{Name: "a", Method: "GET", Host: "*example.com", PathPattern: "/x"}},
		{{Name: "a", Method: "GET", Host: "example.com:99999", PathPattern: "/x"}},
		{{Name: "a", Method: "GET", Host: "example.com", PathPattern: "x"}},
		{{Name: "a", Method: "GET", Host: "example.com", PathPattern: "/x/{held-id}"}},
		{{Name: "a", Method: "GET", Host: "example.com", PathPattern: "/x/pre{held_id}"}},
		{{Name: "a", Method: "GET", Host: "example.com", PathPattern: "/x/*"}},
		{{Name: "a", Method: "GET", Host: "example.com", PathPattern: "/x//y"}},
	}
	for i, rules := range bad {
		if _, err := driver.NewPolicyGate(rules, nil, false); err == nil {
			t.Errorf("bad rules %d accepted: %+v", i, rules)
		}
	}
}

func TestGatedHTTPClient(t *testing.T) {
	var hits atomic.Int32
	var deleteHits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/slots", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "slots")
	})
	mux.HandleFunc("/api/v1/reservations/", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method == http.MethodDelete {
			deleteHits.Add(1)
		}
		io.WriteString(w, "deleted")
	})
	mux.HandleFunc("/redirect-ok", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "/api/v1/slots", http.StatusFound)
	})
	mux.HandleFunc("/redirect-evil", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "https://evil.example.net/api/v1/slots", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host := u.Host // 127.0.0.1:<port>
	rules := []driver.EndpointRule{
		{Name: "slots", Method: "GET", Host: host, PathPattern: "/api/v1/slots"},
		{Name: "delete", Method: "DELETE", Host: host,
			PathPattern: "/api/v1/reservations/{held_id}", IsDestructive: true},
		{Name: "redirect-ok", Method: "GET", Host: host, PathPattern: "/redirect-ok"},
		{Name: "redirect-evil", Method: "GET", Host: host, PathPattern: "/redirect-evil"},
	}
	gate, err := driver.NewPolicyGate(rules, nil, true) // loopback http for httptest
	if err != nil {
		t.Fatalf("NewPolicyGate: %v", err)
	}
	client := driver.NewGatedHTTPClient(gate, nil, 5*time.Second)

	resp, err := client.Get(srv.URL + "/api/v1/slots")
	if err != nil {
		t.Fatalf("allowlisted GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("allowlisted GET status = %d", resp.StatusCode)
	}

	// Off-allowlist path: denied before the wire, server never hit.
	before := hits.Load()
	if _, err := client.Get(srv.URL + "/api/v1/admin/delete"); err == nil {
		t.Fatal("off-allowlist GET succeeded")
	}
	if hits.Load() != before {
		t.Fatal("off-allowlist GET reached the server")
	}

	// Redirect within the allowlist is followed; redirect off it is
	// blocked.
	resp, err = client.Get(srv.URL + "/redirect-ok")
	if err != nil {
		t.Fatalf("allowlisted redirect: %v", err)
	}
	resp.Body.Close()
	if _, err := client.Get(srv.URL + "/redirect-evil"); err == nil {
		t.Fatal("off-allowlist redirect succeeded")
	}

	// Destructive DELETE without a permit never reaches the server.
	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/reservations/held-1", nil)
	if _, err := client.Do(req); err == nil {
		t.Fatal("DELETE without permit succeeded")
	}
	if deleteHits.Load() != 0 {
		t.Fatal("DELETE without permit reached the server")
	}
	// With a permit: exactly one DELETE goes through; the identical
	// second request is denied at egress (single burn).
	bindPermit(t, gate, "held-1")
	req, _ = http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/reservations/held-1", nil)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("DELETE with permit: %v", err)
	}
	resp.Body.Close()
	req, _ = http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/reservations/held-1", nil)
	if _, err := client.Do(req); err == nil {
		t.Fatal("second DELETE with burned permit succeeded")
	}
	if got := deleteHits.Load(); got != 1 {
		t.Fatalf("server DELETE hits = %d, want exactly 1", got)
	}

	// A nil gate denies everything (fail closed).
	dead := driver.NewGatedHTTPClient(nil, nil, time.Second)
	if _, err := dead.Get(srv.URL + "/api/v1/slots"); err == nil {
		t.Fatal("nil-gate client request succeeded")
	}
}

func TestEnvSecretResolver(t *testing.T) {
	// Naming is injective over the SecretRef charset.
	names := map[domain.SecretRef]string{
		"ref:main":         "SLOT_SNIPER_SECRET_MAIN",
		"ref:weverse-main": "SLOT_SNIPER_SECRET_WEVERSE_MMAIN",
		"ref:a_b":          "SLOT_SNIPER_SECRET_A__B",
		"ref:a.b":          "SLOT_SNIPER_SECRET_A_PB",
		"ref:a-b":          "SLOT_SNIPER_SECRET_A_MB",
	}
	for ref, want := range names {
		got, err := driver.EnvVarName(ref)
		if err != nil || got != want {
			t.Errorf("EnvVarName(%s) = %q, %v; want %q", ref, got, err, want)
		}
	}
	if _, err := driver.EnvVarName("not-a-ref"); err == nil {
		t.Fatal("EnvVarName accepted an invalid reference")
	}

	redactor := obs.NewRedactor()
	resolver := driver.NewEnvSecretResolver(redactor)
	t.Setenv("SLOT_SNIPER_SECRET_WEVERSE_MMAIN", fakeSecret)
	value, err := resolver.Resolve("ref:weverse-main")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if value != fakeSecret {
		t.Fatalf("Resolve returned wrong value")
	}
	// Resolved values are registered with the redactor.
	if scrubbed := redactor.ScrubString("leak: " + fakeSecret); strings.Contains(scrubbed, fakeSecret) {
		t.Fatalf("redactor did not scrub resolved secret: %q", scrubbed)
	}
	if _, err := resolver.Resolve("ref:missing"); !errors.Is(err, driver.ErrSecretNotSet) {
		t.Fatalf("missing secret: err = %v, want ErrSecretNotSet", err)
	}
	t.Setenv("SLOT_SNIPER_SECRET_EMPTY", "")
	if _, err := resolver.Resolve("ref:empty"); !errors.Is(err, driver.ErrSecretNotSet) {
		t.Fatalf("empty secret: err = %v, want ErrSecretNotSet", err)
	}
}

func TestSessionStoreRoundTrip(t *testing.T) {
	base := filepath.Join(t.TempDir(), "sessions")
	redactor := obs.NewRedactor()
	ss, err := driver.NewSessionStore(base, redactor)
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	if _, err := ss.Load("weversejp", "acct-1", "task-1"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Load missing: err = %v, want fs.ErrNotExist", err)
	}
	snap := driver.SessionSnapshot{
		Cookies: []driver.SessionCookie{
			{Name: "session", Value: fakeSecret, Domain: "example.com", Path: "/",
				HTTPOnly: true, Secure: true},
		},
		OriginLS: map[string]map[string]string{
			"https://example.com": {"token": fakeSecret + "-ls"},
		},
	}
	if err := ss.SaveAtomic("weversejp", "acct-1", "task-1", snap); err != nil {
		t.Fatalf("SaveAtomic: %v", err)
	}
	loaded, err := ss.Load("weversejp", "acct-1", "task-1")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(loaded.Cookies) != 1 || loaded.Cookies[0].Value != fakeSecret ||
		loaded.OriginLS["https://example.com"]["token"] != fakeSecret+"-ls" ||
		loaded.UpdatedAt.IsZero() {
		t.Fatalf("round trip mismatch: %+v", loaded)
	}
	if scrubbed := redactor.ScrubString(fakeSecret); strings.Contains(scrubbed, fakeSecret) {
		t.Fatal("session secret not registered with redactor")
	}
	if runtime.GOOS != "windows" {
		taskDir := filepath.Join(base, "weversejp", "acct-1", "task-1")
		for path, want := range map[string]os.FileMode{
			base:                                   0o700,
			taskDir:                                0o700,
			filepath.Join(taskDir, "session.json"): 0o600,
		} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("stat %s: %v", path, err)
			}
			if got := info.Mode().Perm(); got != want {
				t.Errorf("%s mode = %o, want %o", path, got, want)
			}
		}
	}
	// Overwrite atomically with a second snapshot.
	snap.Cookies[0].Value = fakeSecret + "-2"
	if err := ss.SaveAtomic("weversejp", "acct-1", "task-1", snap); err != nil {
		t.Fatalf("SaveAtomic overwrite: %v", err)
	}
	loaded, err = ss.Load("weversejp", "acct-1", "task-1")
	if err != nil || loaded.Cookies[0].Value != fakeSecret+"-2" {
		t.Fatalf("overwrite round trip: %+v, %v", loaded, err)
	}
	profile, err := ss.NewProfileDir("weversejp", "acct-1", "task-1")
	if err != nil {
		t.Fatalf("NewProfileDir: %v", err)
	}
	if info, err := os.Stat(profile); err != nil || !info.IsDir() {
		t.Fatalf("profile dir: %v %v", info, err)
	}
	if err := ss.CleanupTask("weversejp", "acct-1", "task-1"); err != nil {
		t.Fatalf("CleanupTask: %v", err)
	}
	if _, err := os.Stat(profile); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("profile dir survived cleanup: %v", err)
	}
	// Cleanup is idempotent.
	if err := ss.CleanupTask("weversejp", "acct-1", "task-1"); err != nil {
		t.Fatalf("CleanupTask idempotent: %v", err)
	}
	// Path-escaping IDs are refused everywhere.
	for _, bad := range []string{"../escape", "a/b", "", "..", ".hidden", "a b"} {
		if err := ss.SaveAtomic(bad, "acct-1", "task-1", snap); !errors.Is(err, driver.ErrInvalidSessionID) {
			t.Errorf("SaveAtomic provider %q: err = %v, want ErrInvalidSessionID", bad, err)
		}
		if _, err := ss.Load("weversejp", bad, "task-1"); !errors.Is(err, driver.ErrInvalidSessionID) {
			t.Errorf("Load account %q: err = %v, want ErrInvalidSessionID", bad, err)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// M3: a Host header override that differs from the URL host is
// denied at egress (and in the redirect peek) before the base
// transport sees the request, without burning a permit.
func TestGatedTransportHostOverride(t *testing.T) {
	gate := mustGate(t)
	var hits atomic.Int32
	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		hits.Add(1)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("ok")),
			Request:    req,
		}, nil
	})
	client := driver.NewGatedHTTPClient(gate, base, 5*time.Second)

	do := func(method, rawURL, host string) error {
		req, err := http.NewRequest(method, rawURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}

	if err := do(http.MethodGet, "https://example.com/api/v1/slots", "evil.example.net"); !errors.Is(err, driver.ErrGateDenied) {
		t.Fatalf("Host override GET: err = %v, want ErrGateDenied", err)
	}
	if hits.Load() != 0 {
		t.Fatal("Host override request reached the base transport")
	}
	// Empty (the standard client) and exactly-matching overrides pass.
	if err := do(http.MethodGet, "https://example.com/api/v1/slots", ""); err != nil {
		t.Fatalf("plain GET denied: %v", err)
	}
	if err := do(http.MethodGet, "https://example.com/api/v1/slots", "example.com"); err != nil {
		t.Fatalf("matching Host override GET denied: %v", err)
	}
	// A host-override destructive request is denied without burning
	// the permit; the same DELETE without the override then passes.
	binding := bindPermit(t, gate, "held-1")
	if err := do(http.MethodDelete, "https://example.com/api/v1/reservations/held-1", "evil.example.net"); !errors.Is(err, driver.ErrGateDenied) {
		t.Fatalf("Host override DELETE: err = %v, want ErrGateDenied", err)
	}
	if binding.Consumed() {
		t.Fatal("Host override DELETE burned the permit")
	}
	if err := do(http.MethodDelete, "https://example.com/api/v1/reservations/held-1", ""); err != nil {
		t.Fatalf("DELETE after host-override denial: %v", err)
	}
	// The redirect peek denies an inherited override on the new hop.
	redirectReq, err := http.NewRequest(http.MethodGet, "https://example.com/api/v1/slots", nil)
	if err != nil {
		t.Fatal(err)
	}
	redirectReq.Host = "evil.example.net"
	if err := client.CheckRedirect(redirectReq, []*http.Request{redirectReq}); !errors.Is(err, driver.ErrGateDenied) {
		t.Fatalf("CheckRedirect with Host override: err = %v, want ErrGateDenied", err)
	}
}

// M1: Load verifies owner-only permissions on the whole chain and
// the snapshot file before reading, failing closed on a loosened or
// pre-planted tree. Unix mode semantics; the Windows DACL read-back
// is covered by cross-compilation plus PLAN R5 runtime proof.
func TestSessionLoadRejectsLoosenedPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix mode semantics; Windows DACL read-back is R5")
	}
	base := filepath.Join(t.TempDir(), "sessions")
	ss, err := driver.NewSessionStore(base, obs.NewRedactor())
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	snap := driver.SessionSnapshot{Cookies: []driver.SessionCookie{
		{Name: "session", Value: fakeSecret, Domain: "example.com", Path: "/"},
	}}
	if err := ss.SaveAtomic("weversejp", "acct-1", "task-1", snap); err != nil {
		t.Fatalf("SaveAtomic: %v", err)
	}
	taskDir := filepath.Join(base, "weversejp", "acct-1", "task-1")
	sessionFile := filepath.Join(taskDir, "session.json")
	loosened := []struct {
		path string
		mode os.FileMode
	}{
		{sessionFile, 0o644},
		{taskDir, 0o755},
		{filepath.Join(base, "weversejp", "acct-1"), 0o755},
		{filepath.Join(base, "weversejp"), 0o755},
		{base, 0o755},
	}
	for _, tc := range loosened {
		info, err := os.Stat(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(tc.path, tc.mode); err != nil {
			t.Fatal(err)
		}
		if _, err := ss.Load("weversejp", "acct-1", "task-1"); err == nil {
			t.Errorf("Load with %s loosened to %o succeeded, want fail-closed", tc.path, tc.mode)
		}
		if err := os.Chmod(tc.path, info.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
		if _, err := ss.Load("weversejp", "acct-1", "task-1"); err != nil {
			t.Errorf("Load after restoring %s mode: %v", tc.path, err)
		}
	}

	// A pre-planted tree created outside the store (loose dirs,
	// world-readable snapshot) is refused even though
	// NewSessionStore restricts the base it is handed.
	plantedBase := filepath.Join(t.TempDir(), "sessions")
	plantedTask := filepath.Join(plantedBase, "weversejp", "acct-1", "task-1")
	if err := os.MkdirAll(plantedTask, 0o755); err != nil {
		t.Fatal(err)
	}
	// MkdirAll modes are umask-filtered; force the loose modes.
	for _, dir := range []string{
		plantedBase,
		filepath.Join(plantedBase, "weversejp"),
		filepath.Join(plantedBase, "weversejp", "acct-1"),
		plantedTask,
	} {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	planted := `{"updated_at":"2026-12-20T00:00:00Z","cookies":[]}`
	if err := os.WriteFile(filepath.Join(plantedTask, "session.json"), []byte(planted), 0o644); err != nil {
		t.Fatal(err)
	}
	plantedStore, err := driver.NewSessionStore(plantedBase, obs.NewRedactor())
	if err != nil {
		t.Fatalf("NewSessionStore planted: %v", err)
	}
	if _, err := plantedStore.Load("weversejp", "acct-1", "task-1"); err == nil {
		t.Fatal("Load of pre-planted loose tree succeeded, want fail-closed")
	}
}
