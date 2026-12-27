package weverseshop

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/provider"
	"slot-sniper/internal/testutil/fakesite"
)

// PLAN.md Rev 7 T5.2: alert-only, hypothesis-blocked by default,
// fakesite-only observation, NOTIFY only, never reservable.

func watch() provider.WatchTarget {
	return provider.WatchTarget{
		WatchID:   "watch-1",
		AccountID: "acct-1",
		TargetKey: "fake-item-1",
		FloorAt:   time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC),
	}
}

func assertNeverReservable(t *testing.T, obs provider.Observation) {
	t.Helper()
	if obs.Verdict == domain.ObserveOpenReservable {
		t.Fatalf("verdict = open_reservable; stock must never be reservable")
	}
	if err := obs.Verdict.Validate(); err != nil {
		t.Fatalf("verdict %q invalid: %v", obs.Verdict, err)
	}
	if err := obs.Gate.Validate(); err != nil {
		t.Fatalf("gate %q invalid: %v", obs.Gate, err)
	}
	if obs.Gate != domain.GateNone && obs.Verdict != domain.ObserveGateBlocked {
		t.Fatalf("gate %q with verdict %q, want gate_blocked", obs.Gate, obs.Verdict)
	}
	for _, slot := range obs.Slots {
		if slot.Reservable {
			t.Fatalf("slot %+v reservable; stock must never produce a reservable slot", slot)
		}
	}
	if len(obs.Slots) != 0 || len(obs.HeldSlots) != 0 {
		t.Fatalf("slots=%v held=%v, want both empty (stock items are not slots)", obs.Slots, obs.HeldSlots)
	}
}

func TestAlertOnlyNotifyOnlySpecs(t *testing.T) {
	for name, p := range map[string]*Provider{"default": New()} {
		if p.Name() != ProviderName {
			t.Errorf("%s Name() = %q, want %q", name, p.Name(), ProviderName)
		}
		if !p.AlertOnly() {
			t.Errorf("%s AlertOnly() = false, want true", name)
		}
		if p.Mode() != domain.PolicyModeNotify {
			t.Errorf("%s Mode() = %q, want NOTIFY", name, p.Mode())
		}
		specs := p.EndpointSpecs()
		if len(specs) != 1 {
			t.Fatalf("%s specs = %v, want exactly the stock spec", name, specs)
		}
		s := specs[0]
		if s.Method != http.MethodGet || s.IsDestructive || s.IsPayment {
			t.Errorf("%s spec = %+v, want read-only GET, non-destructive, non-payment", name, s)
		}
		if s.Provenance != domain.ProvenanceHypothesis {
			t.Errorf("%s provenance = %q, want hypothesis (blocked)", name, s.Provenance)
		}
		for _, banned := range []string{"reserve", "checkout", "pay", "delete", "cart", "order"} {
			if strings.Contains(s.PathPattern, banned) || strings.Contains(s.Name, banned) {
				t.Errorf("%s spec %+v contains banned action %q", name, s, banned)
			}
		}
		// Specs are copies: mutating one must not unblock the provider.
		specs[0].Provenance = domain.ProvenanceFixtureVerified
		if p.EndpointSpecs()[0].Provenance != domain.ProvenanceHypothesis {
			t.Errorf("%s EndpointSpecs leaks internal slice", name)
		}
		for _, rule := range p.EndpointRules() {
			if rule.IsDestructive || rule.IsPayment || rule.Method != http.MethodGet {
				t.Errorf("%s rule = %+v, want GET non-destructive non-payment", name, rule)
			}
		}
	}
}

type countingTransport struct{ calls atomic.Int64 }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return nil, errors.New("counting transport must never be called")
}

func TestHypothesisObserveFailsClosedNoNetwork(t *testing.T) {
	p := New()
	// Even with a client somehow configured, the provenance gate
	// fires before any request is built.
	ct := &countingTransport{}
	p.client = &http.Client{Transport: ct}
	p.baseURL = "http://127.0.0.1:1"

	obs, err := p.Observe(context.Background(), watch())
	assertNeverReservable(t, obs)
	if !errors.Is(err, ErrFixtureUnverified) {
		t.Fatalf("Observe err = %v, want ErrFixtureUnverified", err)
	}
	if got := FailureKindOf(err); got != domain.FailureFixtureUnverified {
		t.Fatalf("FailureKindOf = %q, want fixture_unverified", got)
	}
	if obs.RawHash != "" {
		t.Errorf("RawHash = %q, want empty so the failure cannot be recorded as data", obs.RawHash)
	}
	if _, err := p.Snapshot(context.Background(), watch()); !errors.Is(err, ErrFixtureUnverified) {
		t.Fatalf("Snapshot err = %v, want ErrFixtureUnverified", err)
	}
	if ct.calls.Load() != 0 {
		t.Fatalf("transport calls = %d, want 0 (no network in hypothesis mode)", ct.calls.Load())
	}
}

func TestExecuteStepAndVerifyAlwaysBlocked(t *testing.T) {
	site := fakesite.New(t)
	fake, err := NewFakeSite(site.URL())
	if err != nil {
		t.Fatalf("NewFakeSite: %v", err)
	}
	permit := &domain.ConsumedPermit{
		PermitID:   "permit-1",
		HeldID:     "held-1",
		ConsumedAt: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC),
	}
	for _, p := range []*Provider{New(), fake} {
		for _, step := range []string{"", "observe", "reserve", "book", "checkout", "pay", "delete", "change"} {
			for _, perm := range []*domain.ConsumedPermit{nil, permit} {
				res, err := p.ExecuteStep(context.Background(), watch(), step,
					domain.StepParams{EndpointName: step}, perm)
				if res.OK || res.Failure != domain.FailurePolicyBlocked || res.Ambiguous {
					t.Errorf("ExecuteStep(%q, permit=%v) = %+v, want policy_blocked not-ok", step, perm != nil, res)
				}
				if !errors.Is(err, ErrPolicyBlocked) ||
					FailureKindOf(err) != domain.FailurePolicyBlocked {
					t.Errorf("ExecuteStep(%q) err = %v, want policy blocked", step, err)
				}
			}
		}
		ev, kind, err := p.VerifyReadBack(context.Background(), watch(), "fake-item-1")
		if ev.Verified || ev.HeldID != "" || kind != domain.FailurePolicyBlocked ||
			!errors.Is(err, ErrPolicyBlocked) {
			t.Errorf("VerifyReadBack = %+v, %q, %v; want unverified policy_blocked", ev, kind, err)
		}
	}
	if log := site.RequestLog(); len(log) != 0 {
		t.Fatalf("fakesite requests = %v, want none from ExecuteStep/Verify", log)
	}
}

func TestParseStockFixtures(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		target  string
		verdict domain.ObserveVerdict
		loaded  bool
	}{
		{"in stock alerts, never reservable",
			`{"items":[{"sku":"fake-item-1","name":"One","in_stock":true,"stock":3},{"sku":"fake-item-2","name":"Two","in_stock":false,"stock":0}]}`,
			"fake-item-1", domain.ObserveOpenNotReservable, true},
		{"sold out",
			`{"items":[{"sku":"fake-item-1","name":"One","in_stock":false,"stock":0}]}`,
			"fake-item-1", domain.ObserveSoldOut, true},
		{"target absent is drift, not sold out",
			`{"items":[{"sku":"other","name":"Other","in_stock":true,"stock":1}]}`,
			"fake-item-1", domain.ObserveMaybeSiteChanged, false},
		{"empty items target absent",
			`{"items":[]}`, "fake-item-1", domain.ObserveMaybeSiteChanged, false},
		{"missing items", `{}`, "fake-item-1", domain.ObserveMaybeSiteChanged, false},
		{"null items", `{"items":null}`, "fake-item-1", domain.ObserveMaybeSiteChanged, false},
		{"unknown top field",
			`{"items":[],"extra":1}`, "fake-item-1", domain.ObserveMaybeSiteChanged, false},
		{"unknown item field",
			`{"items":[{"sku":"fake-item-1","name":"One","in_stock":true,"stock":1,"price":9}]}`,
			"fake-item-1", domain.ObserveMaybeSiteChanged, false},
		{"malformed", `{"items":[`, "fake-item-1", domain.ObserveMaybeSiteChanged, false},
		{"trailing data",
			`{"items":[]} {"items":[]}`, "fake-item-1", domain.ObserveMaybeSiteChanged, false},
		{"duplicate sku",
			`{"items":[{"sku":"fake-item-1","name":"One","in_stock":true,"stock":1},{"sku":"fake-item-1","name":"Dup","in_stock":false,"stock":0}]}`,
			"fake-item-1", domain.ObserveMaybeSiteChanged, false},
		{"empty sku",
			`{"items":[{"sku":"","name":"One","in_stock":true,"stock":1}]}`,
			"fake-item-1", domain.ObserveMaybeSiteChanged, false},
		{"negative stock",
			`{"items":[{"sku":"fake-item-1","name":"One","in_stock":false,"stock":-1}]}`,
			"fake-item-1", domain.ObserveMaybeSiteChanged, false},
		{"in_stock true zero stock",
			`{"items":[{"sku":"fake-item-1","name":"One","in_stock":true,"stock":0}]}`,
			"fake-item-1", domain.ObserveMaybeSiteChanged, false},
		{"in_stock false positive stock",
			`{"items":[{"sku":"fake-item-1","name":"One","in_stock":false,"stock":2}]}`,
			"fake-item-1", domain.ObserveMaybeSiteChanged, false},
		{"wrong types",
			`{"items":[{"sku":"fake-item-1","name":"One","in_stock":"yes","stock":1}]}`,
			"fake-item-1", domain.ObserveMaybeSiteChanged, false},
		{"empty target",
			`{"items":[{"sku":"fake-item-1","name":"One","in_stock":true,"stock":1}]}`,
			"", domain.ObserveMaybeSiteChanged, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obs := ParseStock([]byte(tc.body), tc.target)
			assertNeverReservable(t, obs.Observation)
			if obs.Verdict != tc.verdict {
				t.Errorf("verdict = %q, want %q", obs.Verdict, tc.verdict)
			}
			if obs.LoadedOK != tc.loaded {
				t.Errorf("LoadedOK = %v, want %v", obs.LoadedOK, tc.loaded)
			}
			if obs.RawHash == "" {
				t.Error("RawHash empty, want dedupe identity")
			}
			if tc.loaded && len(obs.Items) == 0 {
				t.Error("Items empty on loaded parse")
			}
		})
	}
	// RawHash is stable for identical bodies and differs otherwise.
	a := ParseStock([]byte(`{"items":[]}`), "x")
	b := ParseStock([]byte(`{"items":[]}`), "x")
	c := ParseStock([]byte(`{"items":[{"sku":"x","name":"X","in_stock":true,"stock":1}]}`), "x")
	if a.RawHash != b.RawHash || a.RawHash == c.RawHash {
		t.Errorf("RawHash stability: %q %q %q", a.RawHash, b.RawHash, c.RawHash)
	}
}

func TestFakeSiteObserveInStockAndSoldOut(t *testing.T) {
	site := fakesite.New(t)
	p, err := NewFakeSite(site.URL())
	if err != nil {
		t.Fatalf("NewFakeSite(%q): %v", site.URL(), err)
	}
	if !p.AlertOnly() || p.Mode() != domain.PolicyModeNotify {
		t.Fatal("fakesite provider must stay alert-only NOTIFY")
	}
	if got := p.EndpointSpecs()[0].Provenance; got != domain.ProvenanceHypothesis {
		t.Fatalf("fakesite provenance = %q, want hypothesis (loopback verifies nothing)", got)
	}
	var _ provider.Provider = p

	site.SetShopStock([]fakesite.ShopItem{
		{SKU: "fake-item-1", Name: "Fake Item One", InStock: true, Stock: 3},
	})
	obs, err := p.Observe(context.Background(), watch())
	if err != nil {
		t.Fatalf("Observe in stock: %v", err)
	}
	assertNeverReservable(t, obs)
	if obs.Verdict != domain.ObserveOpenNotReservable || !obs.LoadedOK {
		t.Fatalf("obs = %+v, want open_not_reservable loaded", obs)
	}

	site.SetShopStock([]fakesite.ShopItem{
		{SKU: "fake-item-1", Name: "Fake Item One", InStock: false, Stock: 0},
	})
	obs, err = p.Observe(context.Background(), watch())
	if err != nil {
		t.Fatalf("Observe sold out: %v", err)
	}
	assertNeverReservable(t, obs)
	if obs.Verdict != domain.ObserveSoldOut {
		t.Fatalf("verdict = %q, want sold_out", obs.Verdict)
	}

	// Exactly two read-only GETs reached the site; nothing else.
	log := site.RequestLog()
	if len(log) != 2 {
		t.Fatalf("requests = %v, want 2 stock GETs", log)
	}
	for _, r := range log {
		if r.Method != http.MethodGet || r.Path != PathStock {
			t.Errorf("request = %+v, want GET %s only", r, PathStock)
		}
	}

	snap, err := p.Snapshot(context.Background(), watch())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if len(snap.Held) != 0 || len(snap.PendingCartIDs) != 0 {
		t.Errorf("snapshot = %+v, want nothing held, no carts", snap)
	}
	if len(site.RequestLog()) != 2 {
		t.Error("Snapshot made a network call, want none")
	}
}

func TestNewFakeSiteRejectsNonLoopback(t *testing.T) {
	for _, base := range []string{
		"", "not a url", "https://127.0.0.1:8443",
		"http://example.com", "http://shop.example.invalid",
		"http://192.168.1.10:8080", "http://10.0.0.5",
		"http://0.0.0.0:8080", "http://[::]:8080",
		"http://user:pass@127.0.0.1:8080",
		"http://127.0.0.1:8080/weverseshop",
		"http://127.0.0.1:8080/?x=1",
		"http://127.0.0.1:8080/#frag",
		"ftp://127.0.0.1:21",
	} {
		if _, err := NewFakeSite(base); !errors.Is(err, ErrInvalidBaseURL) {
			t.Errorf("NewFakeSite(%q) err = %v, want ErrInvalidBaseURL", base, err)
		}
	}
	for _, base := range []string{
		"http://127.0.0.1:54321", "http://127.0.0.1:54321/",
		"http://[::1]:54321", "http://localhost:54321",
	} {
		if _, err := NewFakeSite(base); err != nil {
			t.Errorf("NewFakeSite(%q) err = %v, want nil", base, err)
		}
	}
}

func TestFakeSiteGateAndStatusMapping(t *testing.T) {
	cases := []struct {
		name    string
		handler http.HandlerFunc
		verdict domain.ObserveVerdict
		gate    domain.GateKind
		kind    domain.FailureKind // FailureNone = nil error
	}{
		{"gate header captcha", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Slot-Gate", "captcha")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"items":[]}`))
		}, domain.ObserveGateBlocked, domain.GateCaptcha, domain.FailureNone},
		{"unknown gate header fails closed", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Slot-Gate", "brand-new-gate")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"items":[]}`))
		}, domain.ObserveGateBlocked, domain.GateUnknown, domain.FailureNone},
		{"gate header none contradictory", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Slot-Gate", "none")
			_, _ = w.Write([]byte(`{"items":[]}`))
		}, domain.ObserveGateBlocked, domain.GateUnknown, domain.FailureNone},
		{"bare 403 unknown gate", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		}, domain.ObserveGateBlocked, domain.GateUnknown, domain.FailureNone},
		{"401 auth gate", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}, domain.ObserveGateBlocked, domain.GateAuth, domain.FailureNone},
		{"429 rate limited", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
		}, domain.ObserveMaybeSiteChanged, domain.GateNone, domain.FailureRateLimited},
		{"500 transient", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}, domain.ObserveMaybeSiteChanged, domain.GateNone, domain.FailureTransientNet},
		{"404 drift", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}, domain.ObserveMaybeSiteChanged, domain.GateNone, domain.FailureNone},
		{"unknown schema drift", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"products":[]}`))
		}, domain.ObserveMaybeSiteChanged, domain.GateNone, domain.FailureNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			p, err := NewFakeSite(srv.URL)
			if err != nil {
				t.Fatalf("NewFakeSite: %v", err)
			}
			obs, err := p.Observe(context.Background(), watch())
			assertNeverReservable(t, obs)
			if obs.Verdict != tc.verdict || obs.Gate != tc.gate {
				t.Errorf("obs verdict/gate = %q/%q, want %q/%q",
					obs.Verdict, obs.Gate, tc.verdict, tc.gate)
			}
			if tc.kind == domain.FailureNone {
				if err != nil {
					t.Errorf("err = %v, want nil", err)
				}
				if obs.RawHash == "" {
					t.Error("RawHash empty on recordable observation")
				}
			} else if FailureKindOf(err) != tc.kind {
				t.Errorf("err = %v (kind %q), want kind %q", err, FailureKindOf(err), tc.kind)
			}
		})
	}
}

func TestObserveInvalidTarget(t *testing.T) {
	site := fakesite.New(t)
	p, err := NewFakeSite(site.URL())
	if err != nil {
		t.Fatalf("NewFakeSite: %v", err)
	}
	w := watch()
	w.TargetKey = ""
	obs, err := p.Observe(context.Background(), w)
	assertNeverReservable(t, obs)
	if !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("err = %v, want ErrInvalidTarget", err)
	}
	if len(site.RequestLog()) != 0 {
		t.Error("invalid target made a network call")
	}
}
