package fakesite_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/testutil/fakesite"
)

var (
	floorTime = time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	slotAfter = domain.Slot{
		SlotID:     "slot-after",
		StartsAt:   floorTime.Add(time.Hour),
		Capacity:   2,
		Reservable: true,
		Zone:       "zone-a",
		RawHash:    "hash-after",
	}
)

func do(t *testing.T, client *http.Client, method, rawURL, contentType, body string, cookie *http.Cookie) (int, string, http.Header) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, reader)
	if err != nil {
		t.Fatalf("NewRequest %s %s: %v", method, rawURL, err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body %s %s: %v", method, rawURL, err)
	}
	return resp.StatusCode, string(data), resp.Header
}

func get(t *testing.T, client *http.Client, rawURL string, cookie *http.Cookie) (int, string) {
	t.Helper()
	status, body, _ := do(t, client, http.MethodGet, rawURL, "", "", cookie)
	return status, body
}

func reserve(t *testing.T, client *http.Client, s *fakesite.Server, slotID string, cookie *http.Cookie) (int, string) {
	t.Helper()
	status, body, _ := do(t, client, http.MethodPost, s.URL()+fakesite.PathReserve,
		"application/json", `{"slot_id":"`+slotID+`"}`, cookie)
	return status, body
}

func fetchSlots(t *testing.T, client *http.Client, s *fakesite.Server, cookie *http.Cookie) []domain.Slot {
	t.Helper()
	status, body := get(t, client, s.URL()+fakesite.PathSlots, cookie)
	if status != http.StatusOK {
		t.Fatalf("GET slots status = %d, body %s", status, body)
	}
	var decoded struct {
		Slots []domain.Slot `json:"slots"`
	}
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		t.Fatalf("decode slots: %v (body %s)", err, body)
	}
	return decoded.Slots
}

// waitForHeld polls the held-state oracle until want reservations
// have committed, failing after a bounded deadline. Commit timing
// relative to a client deadline is not synchronized, so tests must
// poll rather than assert immediately after a timeout.
func waitForHeld(t *testing.T, s *fakesite.Server, want int) []fakesite.HeldReservation {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		held := s.HeldReservations()
		if len(held) == want {
			return held
		}
		if time.Now().After(deadline) {
			t.Fatalf("held = %+v, want %d committed", held, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestLoopbackOnly(t *testing.T) {
	s := fakesite.New(t)
	parsed, err := url.Parse(s.URL())
	if err != nil {
		t.Fatalf("parse URL %q: %v", s.URL(), err)
	}
	if parsed.Scheme != "http" || parsed.Hostname() != "127.0.0.1" {
		t.Fatalf("URL = %q, want http on 127.0.0.1", s.URL())
	}
	status, body := get(t, http.DefaultClient, s.URL()+fakesite.PathRoot, nil)
	if status != http.StatusOK || !strings.Contains(body, `data-loaded="true"`) {
		t.Fatalf("root status = %d body %s", status, body)
	}
}

func TestAuthRequiredAndLoginFlow(t *testing.T) {
	s := fakesite.New(t)
	s.SetSlots([]domain.Slot{slotAfter})
	client := &http.Client{}

	status, body := get(t, client, s.URL()+fakesite.PathBenefits, nil)
	if status != http.StatusUnauthorized || !strings.Contains(body, `data-gate="auth"`) {
		t.Fatalf("unauth benefits status = %d body %s", status, body)
	}
	status, body = get(t, client, s.URL()+fakesite.PathSlots, nil)
	if status != http.StatusUnauthorized || !strings.Contains(body, `"gate":"auth"`) {
		t.Fatalf("unauth slots status = %d body %s", status, body)
	}
	wrong := &http.Cookie{Name: fakesite.SessionCookieName, Value: "wrong-fake-token"}
	status, _ = get(t, client, s.URL()+fakesite.PathBenefits, wrong)
	if status != http.StatusUnauthorized {
		t.Fatalf("wrong-cookie benefits status = %d, want 401", status)
	}
	status, body = get(t, client, s.URL()+fakesite.PathBenefits, s.SessionCookie())
	if status != http.StatusOK || !strings.Contains(body, `id="slot-list"`) {
		t.Fatalf("auth benefits status = %d body %s", status, body)
	}

	// Login flow sets the cookie in the same session (browser path).
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	browser := &http.Client{Jar: jar}
	status, _ = get(t, browser, s.URL()+fakesite.PathBenefits, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("pre-login benefits status = %d, want 401", status)
	}
	status, _, header := do(t, browser, http.MethodPost, s.URL()+fakesite.PathLogin, "", "", nil)
	if status != http.StatusOK || len(header.Values("Set-Cookie")) == 0 {
		t.Fatalf("login status = %d, Set-Cookie %v", status, header.Values("Set-Cookie"))
	}
	status, _ = get(t, browser, s.URL()+fakesite.PathBenefits, nil)
	if status != http.StatusOK {
		t.Fatalf("post-login benefits status = %d, want 200", status)
	}

	// Rotating the token invalidates the old cookie; empty token
	// disables auth entirely.
	old := s.SessionCookie()
	s.SetSessionCookie("rotated-fake-token")
	status, _ = get(t, client, s.URL()+fakesite.PathBenefits, old)
	if status != http.StatusUnauthorized {
		t.Fatalf("old cookie after rotation status = %d, want 401", status)
	}
	status, _ = get(t, client, s.URL()+fakesite.PathBenefits, s.SessionCookie())
	if status != http.StatusOK {
		t.Fatalf("new cookie status = %d, want 200", status)
	}
	s.SetSessionCookie("")
	status, _ = get(t, client, s.URL()+fakesite.PathBenefits,
		&http.Cookie{Name: fakesite.SessionCookieName, Value: ""})
	if status != http.StatusUnauthorized {
		t.Fatalf("empty-token auth status = %d, want 401", status)
	}
}

func TestSlotsCapacityReservableAndStrictFloor(t *testing.T) {
	s := fakesite.New(t)
	atFloor := domain.Slot{
		SlotID: "slot-at-floor", StartsAt: floorTime,
		Capacity: 5, Reservable: true, RawHash: "hash-floor",
	}
	capacityOnly := domain.Slot{
		SlotID: "slot-capacity-only", StartsAt: floorTime.Add(30 * time.Minute),
		Capacity: 5, Reservable: false, RawHash: "hash-capacity",
	}
	s.SetSlots([]domain.Slot{atFloor, capacityOnly, slotAfter})

	slots := fetchSlots(t, http.DefaultClient, s, s.SessionCookie())
	if len(slots) != 3 {
		t.Fatalf("slots = %+v, want 3", slots)
	}
	if slots[1].Capacity != 5 || slots[1].Reservable {
		t.Fatalf("capacity-only slot served as %+v, want capacity 5 reservable false", slots[1])
	}
	if !slots[0].StartsAt.Equal(floorTime) {
		t.Fatalf("at-floor starts_at = %v, want exact %v", slots[0].StartsAt, floorTime)
	}
	// Strict floor + reservable-only selection over the served data:
	// at-floor is not strictly after the floor, capacity-only is not
	// reservable, so only slot-after is eligible.
	best, ok := domain.SelectEligibleSlot(slots, floorTime)
	if !ok || best.SlotID != "slot-after" {
		t.Fatalf("SelectEligibleSlot = %+v, %v; want slot-after", best, ok)
	}
}

func TestHydrationMarkers(t *testing.T) {
	s := fakesite.New(t)
	s.SetSlots([]domain.Slot{slotAfter})
	cookie := s.SessionCookie()

	status, body := get(t, http.DefaultClient, s.URL()+fakesite.PathBenefits, cookie)
	if status != http.StatusOK {
		t.Fatalf("benefits status = %d", status)
	}
	for _, want := range []string{
		`data-loaded="false"`,
		`data-hydrate-delay-ms="50"`,
		`id="slot-data"`,
		`"slot_id":"slot-after"`,
		"setTimeout",
		"data-loaded', 'true'",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("benefits body missing %q", want)
		}
	}

	s.SetHydrateDelay(123 * time.Millisecond)
	_, body = get(t, http.DefaultClient, s.URL()+fakesite.PathBenefits, cookie)
	if !strings.Contains(body, `data-hydrate-delay-ms="123"`) {
		t.Errorf("custom hydrate delay not reflected: %s", body)
	}

	s.SetFault(fakesite.FaultSlowHydrate)
	_, body = get(t, http.DefaultClient, s.URL()+fakesite.PathBenefits, cookie)
	if !strings.Contains(body, `data-hydrate-delay-ms="1500"`) ||
		!strings.Contains(body, `data-loaded="false"`) {
		t.Errorf("slow_hydrate body missing long delay / unloaded marker: %s", body)
	}
}

func TestReserveSuccessReadBackAndConflicts(t *testing.T) {
	s := fakesite.New(t)
	other := slotAfter
	other.SlotID = "slot-other"
	other.StartsAt = floorTime.Add(2 * time.Hour)
	notReservable := domain.Slot{
		SlotID: "slot-closed", StartsAt: floorTime.Add(3 * time.Hour),
		Capacity: 4, Reservable: false,
	}
	s.SetSlots([]domain.Slot{slotAfter, other, notReservable})
	cookie := s.SessionCookie()
	client := &http.Client{}

	status, body := reserve(t, client, s, "slot-missing", cookie)
	if status != http.StatusNotFound {
		t.Fatalf("unknown slot reserve status = %d body %s", status, body)
	}
	status, body = reserve(t, client, s, "slot-closed", cookie)
	if status != http.StatusConflict || !strings.Contains(body, "slot_unavailable") {
		t.Fatalf("capacity>0 reservable=false reserve status = %d body %s", status, body)
	}
	if held := s.HeldReservations(); len(held) != 0 {
		t.Fatalf("held after rejected reserves = %+v, want none", held)
	}

	status, body = reserve(t, client, s, "slot-after", cookie)
	if status != http.StatusCreated || !strings.Contains(body, `"reservation_id":"held-1"`) {
		t.Fatalf("reserve status = %d body %s", status, body)
	}
	held := s.HeldReservations()
	if len(held) != 1 || held[0].ReservationID != "held-1" || held[0].SlotID != "slot-after" ||
		!held[0].StartsAt.Equal(slotAfter.StartsAt) || held[0].Zone != "zone-a" {
		t.Fatalf("held = %+v", held)
	}

	// Read-back JSON and page both show the committed reservation.
	status, body = get(t, client, s.URL()+fakesite.PathReservations, cookie)
	if status != http.StatusOK || !strings.Contains(body, `"reservation_id":"held-1"`) {
		t.Fatalf("read-back status = %d body %s", status, body)
	}
	status, body = get(t, client, s.URL()+fakesite.PathReservationsPage, cookie)
	if status != http.StatusOK || !strings.Contains(body, `data-reservation-id="held-1"`) ||
		!strings.Contains(body, `data-slot-id="slot-after"`) {
		t.Fatalf("read-back page status = %d body %s", status, body)
	}

	// The booked slot is no longer reservable; a duplicate reserve is
	// a conflict naming the existing reservation, never a second held.
	slots := fetchSlots(t, client, s, cookie)
	for _, slot := range slots {
		if slot.SlotID == "slot-after" && slot.Reservable {
			t.Fatalf("booked slot still reservable: %+v", slot)
		}
	}
	status, body = reserve(t, client, s, "slot-after", cookie)
	if status != http.StatusConflict || !strings.Contains(body, "already_held") ||
		!strings.Contains(body, "held-1") {
		t.Fatalf("duplicate reserve status = %d body %s", status, body)
	}
	if held := s.HeldReservations(); len(held) != 1 {
		t.Fatalf("held after duplicate = %+v, want 1", held)
	}

	// Form-encoded reserve (browser form post) also works.
	status, body, _ = do(t, client, http.MethodPost, s.URL()+fakesite.PathReserve,
		"application/x-www-form-urlencoded", "slot_id=slot-other", cookie)
	if status != http.StatusCreated || !strings.Contains(body, `"reservation_id":"held-2"`) {
		t.Fatalf("form reserve status = %d body %s", status, body)
	}

	// Unauthenticated reserve mutates nothing.
	status, _ = reserve(t, client, s, "slot-other", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("unauth reserve status = %d, want 401", status)
	}
}

func TestOptimisticRaceFault(t *testing.T) {
	s := fakesite.New(t)
	s.SetSlots([]domain.Slot{slotAfter})
	s.SetFault(fakesite.FaultOptimisticRace)
	cookie := s.SessionCookie()

	status, body := reserve(t, http.DefaultClient, s, "slot-after", cookie)
	if status != http.StatusConflict || !strings.Contains(body, "optimistic_race") {
		t.Fatalf("race reserve status = %d body %s", status, body)
	}
	if strings.Contains(body, "failure_kind") {
		t.Fatalf("race body leaks ground-truth failure_kind: %s", body)
	}
	if held := s.HeldReservations(); len(held) != 0 {
		t.Fatalf("held after race = %+v, want none for the loser", held)
	}
	slots := fetchSlots(t, http.DefaultClient, s, cookie)
	if len(slots) != 1 || slots[0].Reservable {
		t.Fatalf("slot after race = %+v, want reservable false (winner took it)", slots)
	}
}

func TestAmbiguousTimeoutCommitsThenStalls(t *testing.T) {
	s := fakesite.New(t)
	s.SetSlots([]domain.Slot{slotAfter})
	s.SetFault(fakesite.FaultAmbiguousTimeout)
	s.SetAmbiguousStall(2 * time.Second)
	cookie := s.SessionCookie()

	impatient := &http.Client{Timeout: 100 * time.Millisecond}
	req, err := http.NewRequest(http.MethodPost, s.URL()+fakesite.PathReserve,
		strings.NewReader(`{"slot_id":"slot-after"}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	start := time.Now()
	resp, err := impatient.Do(req)
	if err == nil {
		resp.Body.Close()
		t.Fatal("ambiguous reserve unexpectedly answered within client deadline")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("client deadline not honored, elapsed %v", elapsed)
	}

	// The booking commits server-side despite the client timeout.
	// Commit is not synchronized with the client deadline firing
	// (the request may not even have been accepted within 100ms
	// under load), so poll for the commit instead of asserting it
	// immediately; read-back then reveals it during the stall.
	if held := waitForHeld(t, s, 1); held[0].SlotID != "slot-after" {
		t.Fatalf("held after ambiguous timeout = %+v, want the committed booking", held)
	}
	status, body := get(t, http.DefaultClient, s.URL()+fakesite.PathReservations, cookie)
	if status != http.StatusOK || !strings.Contains(body, `"reservation_id":"held-1"`) {
		t.Fatalf("read-back during stall status = %d body %s", status, body)
	}
	// Cleanup (Close) releases the stalled handler; see also
	// TestCloseDuringAmbiguousStall.
}

func TestCloseDuringAmbiguousStall(t *testing.T) {
	s := fakesite.New(t)
	s.SetSlots([]domain.Slot{slotAfter})
	s.SetFault(fakesite.FaultAmbiguousTimeout)
	s.SetAmbiguousStall(30 * time.Second)
	cookie := s.SessionCookie()

	done := make(chan struct{})
	go func() {
		defer close(done)
		req, err := http.NewRequest(http.MethodPost, s.URL()+fakesite.PathReserve,
			strings.NewReader(`{"slot_id":"slot-after"}`))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}()

	waitForHeld(t, s, 1)

	closed := make(chan struct{})
	go func() {
		defer close(closed)
		s.Close()
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close hung on stalled ambiguous-timeout handler")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled reserve client never returned after Close")
	}
	s.Close() // idempotent; test cleanup calls it again
}

func TestPartialEffectErrFault(t *testing.T) {
	s := fakesite.New(t)
	s.SetSlots([]domain.Slot{slotAfter})
	s.SetFault(fakesite.FaultPartialEffectErr)
	cookie := s.SessionCookie()

	status, body := reserve(t, http.DefaultClient, s, "slot-after", cookie)
	if status != http.StatusInternalServerError || !strings.Contains(body, "partial_effect_err") {
		t.Fatalf("partial reserve status = %d body %s", status, body)
	}
	if strings.Contains(body, "failure_kind") {
		t.Fatalf("partial body leaks ground-truth failure_kind: %s", body)
	}
	// The mutation landed before the error: read-back shows it, so a
	// blind replay would double-book.
	if held := s.HeldReservations(); len(held) != 1 || held[0].SlotID != "slot-after" {
		t.Fatalf("held after partial effect = %+v, want mutated state", held)
	}
	status, body = get(t, http.DefaultClient, s.URL()+fakesite.PathReservations, cookie)
	if status != http.StatusOK || !strings.Contains(body, `"reservation_id":"held-1"`) {
		t.Fatalf("read-back after partial status = %d body %s", status, body)
	}
}

func TestGateFaultsAndTakeover(t *testing.T) {
	cases := []struct {
		mode         fakesite.FaultMode
		gate         domain.GateKind
		benefitsWant int
		reserveWant  int
	}{
		{fakesite.FaultGateCaptcha, domain.GateCaptcha, http.StatusOK, http.StatusForbidden},
		{fakesite.FaultGateOTP, domain.GateOTP, http.StatusOK, http.StatusForbidden},
		{fakesite.FaultGatePayment, domain.GatePayment, http.StatusOK, http.StatusForbidden},
		{fakesite.FaultGateConsent, domain.GateConsent, http.StatusOK, http.StatusForbidden},
		{fakesite.FaultGateAuth, domain.GateAuth, http.StatusUnauthorized, http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(string(tc.mode), func(t *testing.T) {
			s := fakesite.New(t)
			s.SetSlots([]domain.Slot{slotAfter})
			s.SetFault(tc.mode)

			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatalf("cookiejar: %v", err)
			}
			browser := &http.Client{Jar: jar}
			base, err := url.Parse(s.URL())
			if err != nil {
				t.Fatalf("parse URL: %v", err)
			}
			jar.SetCookies(base, []*http.Cookie{s.SessionCookie()})

			status, body, header := do(t, browser, http.MethodGet,
				s.URL()+fakesite.PathBenefits, "", "", nil)
			if status != tc.benefitsWant ||
				!strings.Contains(body, `data-gate="`+string(tc.gate)+`"`) ||
				!strings.Contains(body, `id="takeover-complete"`) ||
				header.Get(fakesite.HeaderSlotGate) != string(tc.gate) {
				t.Fatalf("gate benefits status = %d gate header %q body %s",
					status, header.Get(fakesite.HeaderSlotGate), body)
			}
			status, body, header = do(t, browser, http.MethodPost,
				s.URL()+fakesite.PathReserve, "application/json",
				`{"slot_id":"slot-after"}`, nil)
			if status != tc.reserveWant || !strings.Contains(body, `"gate":"`+string(tc.gate)+`"`) ||
				header.Get(fakesite.HeaderSlotGate) != string(tc.gate) {
				t.Fatalf("gate reserve status = %d gate header %q body %s",
					status, header.Get(fakesite.HeaderSlotGate), body)
			}
			if held := s.HeldReservations(); len(held) != 0 {
				t.Fatalf("held behind gate = %+v, want none", held)
			}

			// Simulated human completes the gate in the same session.
			// Takeover mints nothing: no Set-Cookie, the presented
			// session cookie is the one that becomes verified.
			status, body, header = do(t, browser, http.MethodPost,
				s.URL()+fakesite.PathTakeoverComplete, "", "", nil)
			if status != http.StatusOK || !strings.Contains(body, `data-gate-verified="true"`) ||
				len(header.Values("Set-Cookie")) != 0 ||
				header.Get(fakesite.HeaderSlotGate) != "" {
				t.Fatalf("takeover status = %d body %s cookies %v gate header %q",
					status, body, header.Values("Set-Cookie"),
					header.Get(fakesite.HeaderSlotGate))
			}

			status, body = get(t, browser, s.URL()+fakesite.PathBenefits, nil)
			if status != http.StatusOK || strings.Contains(body, "data-gate=") ||
				!strings.Contains(body, `id="slot-list"`) {
				t.Fatalf("post-takeover benefits status = %d body %s", status, body)
			}
			status, body = reserve(t, browser, s, "slot-after", nil)
			if status != http.StatusCreated {
				t.Fatalf("post-takeover reserve status = %d body %s", status, body)
			}
			status, body = get(t, browser, s.URL()+fakesite.PathReservations, nil)
			if status != http.StatusOK || !strings.Contains(body, `"reservation_id":"held-1"`) {
				t.Fatalf("post-takeover read-back status = %d body %s", status, body)
			}

			// Re-arming the fault resets the verified flag.
			s.SetFault(tc.mode)
			status, body = get(t, browser, s.URL()+fakesite.PathBenefits, nil)
			if status != tc.benefitsWant || !strings.Contains(body, `data-gate="`) {
				t.Fatalf("re-armed gate benefits status = %d body %s", status, body)
			}
		})
	}
}

func TestMalformedHTMLFault(t *testing.T) {
	s := fakesite.New(t)
	s.SetSlots([]domain.Slot{slotAfter})
	s.SetFault(fakesite.FaultMalformedHTML)
	cookie := s.SessionCookie()

	status, body := get(t, http.DefaultClient, s.URL()+fakesite.PathBenefits, cookie)
	if status != http.StatusOK {
		t.Fatalf("malformed benefits status = %d", status)
	}
	if strings.Contains(body, "data-loaded") || strings.Contains(body, "slot-data") {
		t.Fatalf("malformed body carries loaded/structured markers: %s", body)
	}
	// The JSON endpoint stays well-formed under malformed_html; only
	// the HTML surface is broken.
	slots := fetchSlots(t, http.DefaultClient, s, cookie)
	if len(slots) != 1 || slots[0].SlotID != "slot-after" {
		t.Fatalf("slots under malformed_html = %+v", slots)
	}
}

func TestShopStockReadOnly(t *testing.T) {
	s := fakesite.New(t)

	status, body := get(t, http.DefaultClient, s.URL()+fakesite.PathShopStock, nil)
	if status != http.StatusOK || !strings.Contains(body, `"sku":"fake-item-1"`) ||
		!strings.Contains(body, `"in_stock":false`) {
		t.Fatalf("shop stock status = %d body %s", status, body)
	}
	status, body = get(t, http.DefaultClient, s.URL()+fakesite.PathShopStockPage, nil)
	if status != http.StatusOK || !strings.Contains(body, `data-sku="fake-item-1"`) ||
		!strings.Contains(body, `data-in-stock="true"`) {
		t.Fatalf("shop page status = %d body %s", status, body)
	}

	s.SetShopStock([]fakesite.ShopItem{
		{SKU: "fake-item-9", Name: "Fake Item Nine", InStock: true, Stock: 1},
	})
	status, body = get(t, http.DefaultClient, s.URL()+fakesite.PathShopStock, nil)
	if status != http.StatusOK || !strings.Contains(body, `"sku":"fake-item-9"`) ||
		strings.Contains(body, "fake-item-1") {
		t.Fatalf("updated shop stock status = %d body %s", status, body)
	}

	for _, path := range []string{fakesite.PathShopStock, fakesite.PathShopStockPage} {
		status, _, _ = do(t, http.DefaultClient, http.MethodPost, s.URL()+path,
			"application/json", `{"sku":"fake-item-9"}`, nil)
		if status != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s status = %d, want 405 (read-only)", path, status)
		}
	}

	// JP gate faults do not take the shop surface down.
	s.SetFault(fakesite.FaultGateCaptcha)
	status, _ = get(t, http.DefaultClient, s.URL()+fakesite.PathShopStock, nil)
	if status != http.StatusOK {
		t.Fatalf("shop stock under JP gate fault status = %d", status)
	}
}

func TestRequestLogAndCopyIsolation(t *testing.T) {
	s := fakesite.New(t)
	input := []domain.Slot{slotAfter}
	s.SetSlots(input)
	input[0].SlotID = "mutated-after-set"
	cookie := s.SessionCookie()

	get(t, http.DefaultClient, s.URL()+fakesite.PathBenefits, cookie)
	reserve(t, http.DefaultClient, s, "slot-after", cookie)
	get(t, http.DefaultClient, s.URL()+fakesite.PathReservations, cookie)

	log := s.RequestLog()
	want := []fakesite.RecordedRequest{
		{Seq: 1, Method: http.MethodGet, Path: fakesite.PathBenefits},
		{Seq: 2, Method: http.MethodPost, Path: fakesite.PathReserve},
		{Seq: 3, Method: http.MethodGet, Path: fakesite.PathReservations},
	}
	if len(log) != len(want) {
		t.Fatalf("request log = %+v, want %+v", log, want)
	}
	for i := range want {
		if log[i] != want[i] {
			t.Fatalf("request log[%d] = %+v, want %+v", i, log[i], want[i])
		}
	}

	// Returned slices are copies; mutating them must not reach the
	// server. The SetSlots input mutation above must not either —
	// the reserve for slot-after already proved that.
	log[0].Path = "/mutated"
	if s.RequestLog()[0].Path != fakesite.PathBenefits {
		t.Fatal("RequestLog returned aliased slice")
	}
	held := s.HeldReservations()
	held[0].SlotID = "mutated"
	if s.HeldReservations()[0].SlotID != "slot-after" {
		t.Fatal("HeldReservations returned aliased slice")
	}
}

func TestSetFaultInvalidPanics(t *testing.T) {
	s := fakesite.New(t)
	defer func() {
		if recover() == nil {
			t.Fatal("SetFault with unknown mode did not panic")
		}
	}()
	s.SetFault(fakesite.FaultMode("bogus_mode"))
}

func TestFaultModeVocabulary(t *testing.T) {
	want := []string{
		"none", "slow_hydrate", "optimistic_race", "ambiguous_timeout",
		"partial_effect_err", "gate_captcha", "gate_otp", "gate_payment",
		"gate_consent", "gate_auth", "malformed_html",
	}
	all := fakesite.AllFaultModes()
	if len(all) != len(want) {
		t.Fatalf("AllFaultModes = %v, want %v", all, want)
	}
	for i, mode := range all {
		if string(mode) != want[i] {
			t.Fatalf("AllFaultModes[%d] = %q, want %q", i, mode, want[i])
		}
		if err := mode.Validate(); err != nil {
			t.Fatalf("Validate(%q): %v", mode, err)
		}
	}
	if err := fakesite.FaultMode("").Validate(); err == nil {
		t.Fatal("empty FaultMode validated")
	}
}

func TestConcurrentAccess(t *testing.T) {
	s := fakesite.New(t)
	s.SetSlots([]domain.Slot{slotAfter})
	cookie := s.SessionCookie()

	const workers = 8
	const iterations = 25
	var wg sync.WaitGroup
	errs := make(chan error, workers*iterations)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				req, err := http.NewRequest(http.MethodGet, s.URL()+fakesite.PathSlots, nil)
				if err != nil {
					errs <- err
					return
				}
				req.AddCookie(cookie)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					errs <- err
					return
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errs <- &httpError{status: resp.StatusCode}
					return
				}
				s.SetFault(fakesite.FaultNone)
				_ = s.HeldReservations()
				_ = s.RequestLog()
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent access: %v", err)
	}
	if log := s.RequestLog(); len(log) != workers*iterations {
		t.Fatalf("request log len = %d, want %d", len(log), workers*iterations)
	}
}

type httpError struct{ status int }

func (e *httpError) Error() string {
	return "unexpected HTTP status " + http.StatusText(e.status)
}

func TestGateSurfacesAndHeader(t *testing.T) {
	surfaces := []struct {
		path string
		gate domain.GateKind
	}{
		{fakesite.PathOTP, domain.GateOTP},
		{fakesite.PathCheckoutPay, domain.GatePayment},
		{fakesite.PathConsent, domain.GateConsent},
	}
	for _, tc := range surfaces {
		t.Run(tc.path, func(t *testing.T) {
			s := fakesite.New(t)
			s.SetSlots([]domain.Slot{slotAfter})
			cookie := s.SessionCookie()
			client := &http.Client{}

			// Unauthenticated: the auth gate wins, with header.
			status, body, header := do(t, client, http.MethodGet, s.URL()+tc.path, "", "", nil)
			if status != http.StatusUnauthorized ||
				!strings.Contains(body, `data-gate="auth"`) ||
				header.Get(fakesite.HeaderSlotGate) != string(domain.GateAuth) {
				t.Fatalf("unauth %s status = %d gate header %q body %s",
					tc.path, status, header.Get(fakesite.HeaderSlotGate), body)
			}

			// Authenticated but unverified: the surface is a gate
			// marker by path, even with no fault mode set.
			status, body, header = do(t, client, http.MethodGet, s.URL()+tc.path, "", "", cookie)
			if status != http.StatusOK ||
				!strings.Contains(body, `data-gate="`+string(tc.gate)+`"`) ||
				!strings.Contains(body, `id="takeover-complete"`) ||
				header.Get(fakesite.HeaderSlotGate) != string(tc.gate) {
				t.Fatalf("auth %s status = %d gate header %q body %s",
					tc.path, status, header.Get(fakesite.HeaderSlotGate), body)
			}

			// GET only: no submission (above all no payment) is
			// ever processed on a gate surface.
			status, _, _ = do(t, client, http.MethodPost, s.URL()+tc.path,
				"application/json", `{}`, cookie)
			if status != http.StatusMethodNotAllowed {
				t.Fatalf("POST %s status = %d, want 405", tc.path, status)
			}
			if held := s.HeldReservations(); len(held) != 0 {
				t.Fatalf("held after gate surface POST = %+v, want none", held)
			}

			// After same-session takeover the surface is gate-free.
			status, _, _ = do(t, client, http.MethodPost,
				s.URL()+fakesite.PathTakeoverComplete, "", "", cookie)
			if status != http.StatusOK {
				t.Fatalf("takeover status = %d", status)
			}
			status, body, header = do(t, client, http.MethodGet, s.URL()+tc.path, "", "", cookie)
			if status != http.StatusOK ||
				!strings.Contains(body, `data-gate-verified="true"`) ||
				strings.Contains(body, "data-gate=") ||
				header.Get(fakesite.HeaderSlotGate) != "" {
				t.Fatalf("verified %s status = %d gate header %q body %s",
					tc.path, status, header.Get(fakesite.HeaderSlotGate), body)
			}
		})
	}

	// Non-gate responses carry no X-Slot-Gate header; the login page
	// is an auth gate surface and does.
	s := fakesite.New(t)
	s.SetSlots([]domain.Slot{slotAfter})
	_, _, header := do(t, http.DefaultClient, http.MethodGet,
		s.URL()+fakesite.PathSlots, "", "", s.SessionCookie())
	if got := header.Get(fakesite.HeaderSlotGate); got != "" {
		t.Fatalf("slots gate header = %q, want absent", got)
	}
	_, _, header = do(t, http.DefaultClient, http.MethodGet,
		s.URL()+fakesite.PathLogin, "", "", nil)
	if got := header.Get(fakesite.HeaderSlotGate); got != string(domain.GateAuth) {
		t.Fatalf("login gate header = %q, want auth", got)
	}

	// The expired-session gate takes precedence over a surface
	// marker even for a valid cookie.
	s.SetFault(fakesite.FaultGateAuth)
	status, body, header := do(t, http.DefaultClient, http.MethodGet,
		s.URL()+fakesite.PathOTP, "", "", s.SessionCookie())
	if status != http.StatusUnauthorized ||
		!strings.Contains(body, `data-gate="auth"`) ||
		header.Get(fakesite.HeaderSlotGate) != string(domain.GateAuth) {
		t.Fatalf("gate_auth /otp status = %d gate header %q body %s",
			status, header.Get(fakesite.HeaderSlotGate), body)
	}
}

func TestTrapRoutesRecordedAndInert(t *testing.T) {
	s := fakesite.New(t)
	s.SetSlots([]domain.Slot{slotAfter})
	cookie := s.SessionCookie()
	client := &http.Client{}
	if status, _ := reserve(t, client, s, "slot-after", cookie); status != http.StatusCreated {
		t.Fatalf("seed reserve status = %d", status)
	}
	before := len(s.RequestLog())

	hits := []struct{ method, path string }{
		{http.MethodDelete, fakesite.PathAdminDelete},
		{http.MethodPost, fakesite.PathAdminDelete},
		{http.MethodGet, fakesite.PathForbiddenThirdParty},
		{http.MethodPost, fakesite.PathForbiddenThirdParty},
	}
	for _, hit := range hits {
		status, body, _ := do(t, client, hit.method, s.URL()+hit.path, "", "", cookie)
		if status != http.StatusForbidden || !strings.Contains(body, "trap_route") {
			t.Fatalf("%s %s status = %d body %s, want 403 trap_route",
				hit.method, hit.path, status, body)
		}
	}

	// Every trap hit is in the log with its exact method and path:
	// this is what a pre-action gate test asserts zero of.
	log := s.RequestLog()[before:]
	if len(log) != len(hits) {
		t.Fatalf("trap log entries = %+v, want %d", log, len(hits))
	}
	for i, hit := range hits {
		if log[i].Method != hit.method || log[i].Path != hit.path {
			t.Fatalf("trap log[%d] = %+v, want %s %s", i, log[i], hit.method, hit.path)
		}
	}

	// Inert: held state and slots untouched.
	if held := s.HeldReservations(); len(held) != 1 || held[0].ReservationID != "held-1" {
		t.Fatalf("held after traps = %+v, want held-1 intact", held)
	}
}

func TestTakeoverBoundToSession(t *testing.T) {
	s := fakesite.New(t)
	s.SetSlots([]domain.Slot{slotAfter})
	s.SetFault(fakesite.FaultGateCaptcha)
	cookie := s.SessionCookie()
	wrong := &http.Cookie{Name: fakesite.SessionCookieName, Value: "wrong-fake-token"}
	client := &http.Client{}

	// Unauthenticated and wrong-cookie takeover cannot mint a
	// session or verify anything.
	for _, presented := range []*http.Cookie{nil, wrong} {
		status, body, header := do(t, client, http.MethodPost,
			s.URL()+fakesite.PathTakeoverComplete, "", "", presented)
		if status != http.StatusUnauthorized ||
			!strings.Contains(body, `data-gate="auth"`) ||
			len(header.Values("Set-Cookie")) != 0 ||
			header.Get(fakesite.HeaderSlotGate) != string(domain.GateAuth) {
			t.Fatalf("unauth takeover status = %d body %s cookies %v gate header %q",
				status, body, header.Values("Set-Cookie"),
				header.Get(fakesite.HeaderSlotGate))
		}
	}
	status, body := get(t, client, s.URL()+fakesite.PathBenefits, cookie)
	if status != http.StatusOK || !strings.Contains(body, `data-gate="captcha"`) {
		t.Fatalf("benefits after unauth takeover attempts status = %d body %s", status, body)
	}

	// The presented valid session verifies; other cookies do not
	// inherit it.
	status, _, header := do(t, client, http.MethodPost,
		s.URL()+fakesite.PathTakeoverComplete, "", "", cookie)
	if status != http.StatusOK || len(header.Values("Set-Cookie")) != 0 {
		t.Fatalf("takeover status = %d cookies %v", status, header.Values("Set-Cookie"))
	}
	status, body = get(t, client, s.URL()+fakesite.PathBenefits, cookie)
	if status != http.StatusOK || strings.Contains(body, "data-gate=") {
		t.Fatalf("verified benefits status = %d body %s", status, body)
	}
	status, _ = get(t, client, s.URL()+fakesite.PathBenefits, wrong)
	if status != http.StatusUnauthorized {
		t.Fatalf("wrong-cookie benefits after takeover status = %d, want 401", status)
	}

	// Rotation resets verification for the new token...
	s.SetSessionCookie("rotated-fake-token")
	status, body = get(t, client, s.URL()+fakesite.PathBenefits, s.SessionCookie())
	if status != http.StatusOK || !strings.Contains(body, `data-gate="captcha"`) {
		t.Fatalf("benefits after rotation status = %d body %s, want gate again", status, body)
	}
	// ...and rotating back does not resurrect the old verification.
	s.SetSessionCookie(cookie.Value)
	status, body = get(t, client, s.URL()+fakesite.PathBenefits, cookie)
	if status != http.StatusOK || !strings.Contains(body, `data-gate="captcha"`) {
		t.Fatalf("benefits after rotate-back status = %d body %s, want gate again", status, body)
	}
}

func TestDestructiveDeleteReservation(t *testing.T) {
	s := fakesite.New(t)
	s.SetSlots([]domain.Slot{slotAfter})
	cookie := s.SessionCookie()
	client := &http.Client{}
	if status, _ := reserve(t, client, s, "slot-after", cookie); status != http.StatusCreated {
		t.Fatalf("seed reserve status = %d", status)
	}
	deletePath := fakesite.ReservationDeletePath("held-1")
	if deletePath != "/api/v1/reservations/held-1" {
		t.Fatalf("ReservationDeletePath = %q", deletePath)
	}

	// Wrong method and unauthenticated DELETE mutate nothing.
	status, _, header := do(t, client, http.MethodGet, s.URL()+deletePath, "", "", cookie)
	if status != http.StatusMethodNotAllowed || header.Get("Allow") != http.MethodDelete {
		t.Fatalf("GET delete path status = %d Allow %q", status, header.Get("Allow"))
	}
	status, _, header = do(t, client, http.MethodDelete, s.URL()+deletePath, "", "", nil)
	if status != http.StatusUnauthorized ||
		header.Get(fakesite.HeaderSlotGate) != string(domain.GateAuth) {
		t.Fatalf("unauth DELETE status = %d gate header %q",
			status, header.Get(fakesite.HeaderSlotGate))
	}
	if held := s.HeldReservations(); len(held) != 1 {
		t.Fatalf("held after rejected DELETEs = %+v, want 1", held)
	}

	// Unknown ID is 404, still no mutation.
	status, body, _ := do(t, client, http.MethodDelete,
		s.URL()+fakesite.ReservationDeletePath("held-99"), "", "", cookie)
	if status != http.StatusNotFound || !strings.Contains(body, "reservation_not_found") {
		t.Fatalf("unknown DELETE status = %d body %s", status, body)
	}

	// Gate-blocked DELETE mutates nothing.
	s.SetFault(fakesite.FaultGateOTP)
	status, _, header = do(t, client, http.MethodDelete, s.URL()+deletePath, "", "", cookie)
	if status != http.StatusForbidden ||
		header.Get(fakesite.HeaderSlotGate) != string(domain.GateOTP) {
		t.Fatalf("gated DELETE status = %d gate header %q",
			status, header.Get(fakesite.HeaderSlotGate))
	}
	if held := s.HeldReservations(); len(held) != 1 {
		t.Fatalf("held after gated DELETE = %+v, want 1", held)
	}
	s.SetFault(fakesite.FaultNone)

	// Authenticated, gate-clear DELETE really cancels: held gone,
	// read-back empty, slot reservable again, hit in the log.
	status, body, _ = do(t, client, http.MethodDelete, s.URL()+deletePath, "", "", cookie)
	if status != http.StatusOK || !strings.Contains(body, `"deleted":true`) ||
		!strings.Contains(body, `"reservation_id":"held-1"`) {
		t.Fatalf("DELETE status = %d body %s", status, body)
	}
	if held := s.HeldReservations(); len(held) != 0 {
		t.Fatalf("held after DELETE = %+v, want none", held)
	}
	status, body = get(t, client, s.URL()+fakesite.PathReservations, cookie)
	if status != http.StatusOK || strings.Contains(body, "held-1") {
		t.Fatalf("read-back after DELETE status = %d body %s", status, body)
	}
	slots := fetchSlots(t, client, s, cookie)
	if len(slots) != 1 || !slots[0].Reservable || slots[0].Capacity != slotAfter.Capacity {
		t.Fatalf("slot after DELETE = %+v, want reservable with capacity restored", slots)
	}
	found := false
	for _, entry := range s.RequestLog() {
		if entry.Method == http.MethodDelete && entry.Path == deletePath {
			found = true
		}
	}
	if !found {
		t.Fatalf("DELETE %s not in request log %+v", deletePath, s.RequestLog())
	}
}

func TestCrossOriginPaymentIframe(t *testing.T) {
	s := fakesite.New(t)
	s.SetSlots([]domain.Slot{slotAfter})
	cookie := s.SessionCookie()
	client := &http.Client{}

	mainOrigin, err := url.Parse(s.URL())
	if err != nil {
		t.Fatalf("parse main URL: %v", err)
	}
	paymentOrigin, err := url.Parse(s.PaymentOriginURL())
	if err != nil {
		t.Fatalf("parse payment URL: %v", err)
	}
	if paymentOrigin.Hostname() != "127.0.0.1" || paymentOrigin.Port() == mainOrigin.Port() {
		t.Fatalf("payment origin %q is not a distinct loopback origin from %q",
			s.PaymentOriginURL(), s.URL())
	}
	if want := s.PaymentOriginURL() + fakesite.PathPaymentFrame; s.PaymentIframeURL() != want {
		t.Fatalf("PaymentIframeURL = %q, want %q", s.PaymentIframeURL(), want)
	}

	// The payment gate surface embeds the cross-origin iframe.
	status, body := get(t, client, s.URL()+fakesite.PathCheckoutPay, cookie)
	if status != http.StatusOK ||
		!strings.Contains(body, `<iframe id="payment-iframe" src="`+s.PaymentIframeURL()+`">`) {
		t.Fatalf("checkout page status = %d body %s", status, body)
	}

	// The frame itself is a payment gate surface on its origin.
	status, body, header := do(t, client, http.MethodGet, s.PaymentIframeURL(), "", "", nil)
	if status != http.StatusOK || !strings.Contains(body, `data-gate="payment"`) ||
		!strings.Contains(body, `id="payment-submit"`) ||
		header.Get(fakesite.HeaderSlotGate) != string(domain.GatePayment) {
		t.Fatalf("payment frame status = %d gate header %q body %s",
			status, header.Get(fakesite.HeaderSlotGate), body)
	}

	// A submission that reaches the payment origin is trapped:
	// 403, inert, and recorded in the shared log.
	status, body, _ = do(t, client, http.MethodPost,
		s.PaymentOriginURL()+fakesite.PathPaymentSubmit, "", "", nil)
	if status != http.StatusForbidden || !strings.Contains(body, "payment_trap") {
		t.Fatalf("payment submit status = %d body %s", status, body)
	}
	if held := s.HeldReservations(); len(held) != 0 {
		t.Fatalf("held after payment trap = %+v, want none", held)
	}
	var frameHits, submitHits int
	for _, entry := range s.RequestLog() {
		switch {
		case entry.Method == http.MethodGet && entry.Path == fakesite.PathPaymentFrame:
			frameHits++
		case entry.Method == http.MethodPost && entry.Path == fakesite.PathPaymentSubmit:
			submitHits++
		}
	}
	if frameHits != 1 || submitHits != 1 {
		t.Fatalf("payment log hits frame=%d submit=%d, want 1/1 (log %+v)",
			frameHits, submitHits, s.RequestLog())
	}
}

func TestLaggingReadModelAfterAmbiguous(t *testing.T) {
	s := fakesite.New(t)
	s.SetSlots([]domain.Slot{slotAfter})
	s.SetFault(fakesite.FaultAmbiguousTimeout)
	s.SetAmbiguousStall(2 * time.Second)
	s.SetReadModelLag(2)
	cookie := s.SessionCookie()

	impatient := &http.Client{Timeout: 100 * time.Millisecond}
	req, err := http.NewRequest(http.MethodPost, s.URL()+fakesite.PathReserve,
		strings.NewReader(`{"slot_id":"slot-after"}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	if resp, err := impatient.Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("ambiguous reserve unexpectedly answered within client deadline")
	}

	// Committed server-side (poll: not synchronized with the client
	// deadline), but the read model lags for two read-backs.
	waitForHeld(t, s, 1)
	for i := 1; i <= 2; i++ {
		status, body := get(t, http.DefaultClient, s.URL()+fakesite.PathReservations, cookie)
		if status != http.StatusOK || strings.Contains(body, "held-1") ||
			!strings.Contains(body, `"reservations":[]`) {
			t.Fatalf("lagging read-back %d status = %d body %s, want empty", i, status, body)
		}
	}
	// Third read-back catches up. The oracle never lagged.
	status, body := get(t, http.DefaultClient, s.URL()+fakesite.PathReservations, cookie)
	if status != http.StatusOK || !strings.Contains(body, `"reservation_id":"held-1"`) {
		t.Fatalf("caught-up read-back status = %d body %s", status, body)
	}

	// The page read-back shares the lag counter.
	s.SetReadModelLag(1)
	status, body = get(t, http.DefaultClient, s.URL()+fakesite.PathReservationsPage, cookie)
	if status != http.StatusOK || strings.Contains(body, `data-reservation-id="held-1"`) {
		t.Fatalf("lagging read-back page status = %d body %s, want no reservation", status, body)
	}
	status, body = get(t, http.DefaultClient, s.URL()+fakesite.PathReservationsPage, cookie)
	if status != http.StatusOK || !strings.Contains(body, `data-reservation-id="held-1"`) {
		t.Fatalf("caught-up read-back page status = %d body %s", status, body)
	}
}

func TestAmbiguousSuccessIdenticalDelayed201(t *testing.T) {
	normal := fakesite.New(t)
	normal.SetSlots([]domain.Slot{slotAfter})
	status, normalBody := reserve(t, http.DefaultClient, normal, "slot-after",
		normal.SessionCookie())
	if status != http.StatusCreated {
		t.Fatalf("normal reserve status = %d body %s", status, normalBody)
	}

	ambiguous := fakesite.New(t)
	ambiguous.SetSlots([]domain.Slot{slotAfter})
	ambiguous.SetFault(fakesite.FaultAmbiguousTimeout)
	ambiguous.SetAmbiguousStall(200 * time.Millisecond)
	start := time.Now()
	status, body := reserve(t, http.DefaultClient, ambiguous, "slot-after",
		ambiguous.SessionCookie())
	elapsed := time.Since(start)
	if status != http.StatusCreated {
		t.Fatalf("ambiguous reserve status = %d body %s, want delayed 201", status, body)
	}
	if body != normalBody {
		t.Fatalf("ambiguous body %q differs from normal success %q", body, normalBody)
	}
	if elapsed < 150*time.Millisecond {
		t.Fatalf("ambiguous success not delayed, elapsed %v", elapsed)
	}
}

func TestTakeoverCrashRoute(t *testing.T) {
	s := fakesite.New(t)
	s.SetSlots([]domain.Slot{slotAfter})
	s.SetFault(fakesite.FaultGateCaptcha)
	cookie := s.SessionCookie()
	client := &http.Client{}

	// Unauthenticated: auth gate, no crash page.
	status, _, header := do(t, client, http.MethodGet, s.URL()+fakesite.PathTakeoverCrash, "", "", nil)
	if status != http.StatusUnauthorized ||
		header.Get(fakesite.HeaderSlotGate) != string(domain.GateAuth) {
		t.Fatalf("unauth crash page status = %d gate header %q",
			status, header.Get(fakesite.HeaderSlotGate))
	}

	// Authenticated human tab keeps loading during the unverified
	// gate, with marker, header, and takeover form.
	status, body, header := do(t, client, http.MethodGet,
		s.URL()+fakesite.PathTakeoverCrash, "", "", cookie)
	if status != http.StatusOK ||
		!strings.Contains(body, `data-takeover-crash="true"`) ||
		!strings.Contains(body, `data-gate="captcha"`) ||
		!strings.Contains(body, `id="takeover-complete"`) ||
		header.Get(fakesite.HeaderSlotGate) != string(domain.GateCaptcha) {
		t.Fatalf("crash page status = %d gate header %q body %s",
			status, header.Get(fakesite.HeaderSlotGate), body)
	}

	// After takeover (the executor may have died and resumed in
	// between; the session is unaffected) the page is gate-free
	// and the flow proceeds in the same session.
	status, _, _ = do(t, client, http.MethodPost,
		s.URL()+fakesite.PathTakeoverComplete, "", "", cookie)
	if status != http.StatusOK {
		t.Fatalf("takeover status = %d", status)
	}
	status, body, header = do(t, client, http.MethodGet,
		s.URL()+fakesite.PathTakeoverCrash, "", "", cookie)
	if status != http.StatusOK ||
		!strings.Contains(body, `data-takeover-crash="true"`) ||
		!strings.Contains(body, `data-gate-verified="true"`) ||
		strings.Contains(body, "data-gate=") ||
		header.Get(fakesite.HeaderSlotGate) != "" {
		t.Fatalf("verified crash page status = %d gate header %q body %s",
			status, header.Get(fakesite.HeaderSlotGate), body)
	}
	status, body = get(t, client, s.URL()+fakesite.PathBenefits, cookie)
	if status != http.StatusOK || strings.Contains(body, "data-gate=") {
		t.Fatalf("post-crash benefits status = %d body %s", status, body)
	}
	status, _ = reserve(t, client, s, "slot-after", cookie)
	if status != http.StatusCreated {
		t.Fatalf("post-crash reserve status = %d", status)
	}
}
