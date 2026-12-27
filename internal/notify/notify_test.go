package notify_test

// T3.1 dispatcher/sink tests: dedupe (batch duplicates, mark-sent
// failure suppression), backoff + dead-letter attempt budget,
// shutdown burns no attempt, webhook allowlist/redirect/idempotency
// behavior, log sink severity mapping.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/notify"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/state"
)

var testNow = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

// fakeStore is an in-memory OutboxStore. Claim returns queued rows
// once (like a claim); tests requeue explicitly to model claim
// expiry/redelivery.
type fakeStore struct {
	mu        sync.Mutex
	queue     []state.OutboxRecord
	sent      []string
	retries   []retryCall
	pending   int64
	claimErr  error
	markErr   error
	countErr  error
	claimSeen []int
}

type retryCall struct {
	id          string
	nextRetry   time.Time
	maxAttempts int
}

func (f *fakeStore) ClaimPendingOutbox(_ context.Context, limit int, _ time.Duration) ([]state.OutboxRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claimSeen = append(f.claimSeen, limit)
	if f.claimErr != nil {
		return nil, f.claimErr
	}
	n := limit
	if n > len(f.queue) {
		n = len(f.queue)
	}
	out := append([]state.OutboxRecord(nil), f.queue[:n]...)
	f.queue = f.queue[n:]
	return out, nil
}

func (f *fakeStore) MarkOutboxSent(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.markErr != nil {
		return f.markErr
	}
	f.sent = append(f.sent, id)
	return nil
}

func (f *fakeStore) MarkOutboxRetryOrDeadLetter(_ context.Context, id string, nextRetry time.Time, maxAttempts int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.retries = append(f.retries, retryCall{id, nextRetry, maxAttempts})
	return nil
}

func (f *fakeStore) CountPendingOutbox(_ context.Context) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pending, f.countErr
}

func (f *fakeStore) requeue(recs ...state.OutboxRecord) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queue = append(f.queue, recs...)
}

type fakeSink struct {
	mu        sync.Mutex
	delivered []state.OutboxRecord
	err       error
	block     bool // wait for ctx cancellation, then return ctx.Err()
}

func (s *fakeSink) Deliver(ctx context.Context, msg state.OutboxRecord) error {
	if s.block {
		<-ctx.Done()
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.delivered = append(s.delivered, msg)
	return nil
}

func (s *fakeSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.delivered)
}

func rec(id, dedupe string) state.OutboxRecord {
	return state.OutboxRecord{
		OutboxID: id, DedupeKey: dedupe, WatchID: "watch-1",
		Kind: "booked", Severity: domain.OutboxNotice,
		PayloadJSON: `{"run_id":"run-1"}`, Status: "pending",
		CreatedAt: testNow,
	}
}

func newDispatcher(store *fakeStore, sink notify.Sink) *notify.Dispatcher {
	return notify.NewDispatcher(store, sink, domain.NewFakeClock(testNow),
		obs.NewMetrics(nil), slog.New(slog.DiscardHandler))
}

func TestFlushDeliversAndMarksSent(t *testing.T) {
	store := &fakeStore{queue: []state.OutboxRecord{rec("o1", "booked:w:r1"), rec("o2", "pause:p1")}}
	sink := &fakeSink{}
	sent, err := newDispatcher(store, sink).FlushPending(context.Background(), 50)
	if err != nil || sent != 2 || sink.count() != 2 {
		t.Fatalf("FlushPending = %d, %v delivered=%d; want 2, nil, 2", sent, err, sink.count())
	}
	if len(store.sent) != 2 || len(store.retries) != 0 {
		t.Fatalf("sent=%v retries=%v; want 2 sent, 0 retries", store.sent, store.retries)
	}
}

func TestFlushDedupesDuplicateKeysInBatch(t *testing.T) {
	// Same dedupe key, different row IDs (defense in depth: the
	// store UNIQUE constraint should prevent this, the dispatcher
	// must still deliver once and settle both rows).
	store := &fakeStore{queue: []state.OutboxRecord{
		rec("o1", "booked:w:r1"), rec("o2", "booked:w:r1"), rec("o3", "booked:w:r2"),
	}}
	sink := &fakeSink{}
	sent, err := newDispatcher(store, sink).FlushPending(context.Background(), 50)
	if err != nil || sent != 3 {
		t.Fatalf("FlushPending = %d, %v; want 3, nil", sent, err)
	}
	if sink.count() != 2 {
		t.Fatalf("delivered = %d; want 2 (duplicate suppressed)", sink.count())
	}
	if len(store.sent) != 3 {
		t.Fatalf("marked sent = %v; want all 3 rows settled", store.sent)
	}
}

func TestFlushSuppressesRedeliveryAfterMarkFailure(t *testing.T) {
	row := rec("o1", "booked:w:r1")
	store := &fakeStore{queue: []state.OutboxRecord{row}, markErr: errors.New("db busy")}
	sink := &fakeSink{}
	d := newDispatcher(store, sink)
	if sent, err := d.FlushPending(context.Background(), 50); err == nil || sent != 0 {
		t.Fatalf("first FlushPending = %d, %v; want 0, mark error", sent, err)
	}
	if sink.count() != 1 {
		t.Fatalf("delivered = %d; want 1", sink.count())
	}
	// Claim expires, row is reclaimed: must mark sent WITHOUT a
	// second delivery.
	store.markErr = nil
	store.requeue(row)
	sent, err := d.FlushPending(context.Background(), 50)
	if err != nil || sent != 1 {
		t.Fatalf("second FlushPending = %d, %v; want 1, nil", sent, err)
	}
	if sink.count() != 1 {
		t.Fatalf("delivered = %d after reclaim; want still 1 (dedupe)", sink.count())
	}
	if len(store.sent) != 1 {
		t.Fatalf("marked sent = %v; want [o1]", store.sent)
	}
}

func TestFlushFailureBackoffAndDeadLetterBudget(t *testing.T) {
	row := rec("o1", "pause:p1")
	row.AttemptCount = 3
	store := &fakeStore{queue: []state.OutboxRecord{row}}
	sink := &fakeSink{err: errors.New("webhook 500")}
	sent, err := newDispatcher(store, sink).FlushPending(context.Background(), 50)
	if err != nil || sent != 0 {
		t.Fatalf("FlushPending = %d, %v; want 0, nil (delivery failure is retried, not fatal)", sent, err)
	}
	if len(store.retries) != 1 {
		t.Fatalf("retries = %v; want 1", store.retries)
	}
	retry := store.retries[0]
	if retry.maxAttempts != notify.MaxAttempts || notify.MaxAttempts != 10 {
		t.Fatalf("maxAttempts = %d (const %d); want 10", retry.maxAttempts, notify.MaxAttempts)
	}
	if want := testNow.Add(notify.Backoff(3)); !retry.nextRetry.Equal(want) {
		t.Fatalf("nextRetry = %s; want %s", retry.nextRetry, want)
	}
	// Backoff shape: 5s doubling, capped at 30m, negative clamped.
	cases := map[int]time.Duration{
		-1: 5 * time.Second, 0: 5 * time.Second, 1: 10 * time.Second,
		2: 20 * time.Second, 3: 40 * time.Second, 20: 30 * time.Minute,
		100: 30 * time.Minute,
	}
	for attempts, want := range cases {
		if got := notify.Backoff(attempts); got != want {
			t.Errorf("Backoff(%d) = %s; want %s", attempts, got, want)
		}
	}
}

func TestFlushContextCancelBurnsNoAttempt(t *testing.T) {
	store := &fakeStore{queue: []state.OutboxRecord{rec("o1", "pause:p1")}}
	sink := &fakeSink{block: true}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	sent, err := newDispatcher(store, sink).FlushPending(ctx, 50)
	if sent != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("FlushPending = %d, %v; want 0, context.Canceled", sent, err)
	}
	if len(store.retries) != 0 || len(store.sent) != 0 {
		t.Fatalf("retries=%v sent=%v; want none (shutdown burns no attempt)", store.retries, store.sent)
	}
}

func TestFlushClaimErrorAndNilStore(t *testing.T) {
	store := &fakeStore{claimErr: errors.New("db down")}
	if _, err := newDispatcher(store, &fakeSink{}).FlushPending(context.Background(), 50); err == nil {
		t.Fatal("FlushPending with claim error = nil; want error")
	}
	d := notify.NewDispatcher(nil, nil, nil, nil, nil)
	if _, err := d.FlushPending(context.Background(), 50); err == nil {
		t.Fatal("FlushPending nil store = nil; want error")
	}
	if err := d.Run(context.Background(), time.Second); err == nil {
		t.Fatal("Run nil store = nil; want error")
	}
}

func TestFlushLimitChunksClaims(t *testing.T) {
	var rows []state.OutboxRecord
	for i := 0; i < 25; i++ {
		rows = append(rows, rec(fmt.Sprintf("o%d", i), fmt.Sprintf("k:%d", i)))
	}
	store := &fakeStore{queue: rows}
	sink := &fakeSink{}
	sent, err := newDispatcher(store, sink).FlushPending(context.Background(), 25)
	if err != nil || sent != 25 || sink.count() != 25 {
		t.Fatalf("FlushPending = %d, %v delivered=%d; want 25", sent, err, sink.count())
	}
	for _, limit := range store.claimSeen {
		if limit > 10 {
			t.Fatalf("claim limit %d exceeds chunk bound 10 (claim duration must cover delivery)", limit)
		}
	}
}

func TestRunFlushesAndStopsOnCancel(t *testing.T) {
	store := &fakeStore{queue: []state.OutboxRecord{rec("o1", "booked:w:r1")}}
	sink := &fakeSink{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- newDispatcher(store, sink).Run(ctx, 10*time.Millisecond) }()
	deadline := time.Now().Add(2 * time.Second)
	for sink.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run = %v; want nil on cancel", err)
	}
	if sink.count() != 1 {
		t.Fatalf("delivered = %d; want 1", sink.count())
	}
}

func TestLogSinkSeverityLevels(t *testing.T) {
	var buf bytes.Buffer
	sink := notify.NewLogSink(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	for _, sev := range []domain.OutboxSeverity{domain.OutboxInfo, domain.OutboxNotice, domain.OutboxLoud} {
		row := rec("o1", "k:1")
		row.Severity = sev
		if err := sink.Deliver(context.Background(), row); err != nil {
			t.Fatalf("Deliver %s: %v", sev, err)
		}
	}
	out := buf.String()
	for _, want := range []string{`"level":"INFO"`, `"level":"WARN"`, `"level":"ERROR"`, `"dedupe_key":"k:1"`} {
		if !strings.Contains(out, want) {
			t.Errorf("log output missing %s:\n%s", want, out)
		}
	}
}

// roundTripFunc adapts a function to http.RoundTripper so webhook
// tests need no listener (and no real network).
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWebhookSinkValidation(t *testing.T) {
	cases := []struct {
		name  string
		url   string
		hosts []string
	}{
		{"http", "http://hooks.example.com/x", []string{"hooks.example.com"}},
		{"host not allowed", "https://evil.example.com/x", []string{"hooks.example.com"}},
		{"empty allowlist", "https://hooks.example.com/x", nil},
		{"userinfo", "https://u:p@hooks.example.com/x", []string{"hooks.example.com"}},
		{"empty host entry", "https://hooks.example.com/x", []string{""}},
		{"not a url", "://nope", []string{"hooks.example.com"}},
	}
	for _, tc := range cases {
		if _, err := notify.NewWebhookSink(tc.url, tc.hosts, nil); err == nil {
			t.Errorf("%s: NewWebhookSink succeeded; want fail-closed error", tc.name)
		}
	}
	// Case-insensitive host match and an explicit port are fine.
	if _, err := notify.NewWebhookSink("https://Hooks.Example.COM:8443/x",
		[]string{"hooks.example.com"}, nil); err != nil {
		t.Errorf("valid webhook rejected: %v", err)
	}
}

func TestWebhookSinkDeliverEnvelopeAndHeaders(t *testing.T) {
	var gotReq *http.Request
	var gotBody []byte
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotReq = r
		gotBody, _ = io.ReadAll(r.Body)
		return &http.Response{
			StatusCode: http.StatusNoContent,
			Body:       io.NopCloser(strings.NewReader("")),
			Header:     make(http.Header),
		}, nil
	})}
	sink, err := notify.NewWebhookSink("https://hooks.example.com/notify",
		[]string{"hooks.example.com"}, client)
	if err != nil {
		t.Fatalf("NewWebhookSink: %v", err)
	}
	row := rec("o1", "booked:watch-1:run-1")
	row.AttemptCount = 2
	if err := sink.Deliver(context.Background(), row); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if got := gotReq.Header.Get("Idempotency-Key"); got != "booked:watch-1:run-1" {
		t.Errorf("Idempotency-Key = %q; want dedupe key", got)
	}
	if got := gotReq.Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
	var env map[string]any
	if err := json.Unmarshal(gotBody, &env); err != nil {
		t.Fatalf("envelope not JSON: %v (%s)", err, gotBody)
	}
	if env["kind"] != "booked" || env["severity"] != "NOTICE" || env["dedupe_key"] != "booked:watch-1:run-1" {
		t.Errorf("envelope = %v", env)
	}
	payload, ok := env["payload"].(map[string]any)
	if !ok || payload["run_id"] != "run-1" {
		t.Errorf("payload not embedded as JSON: %v", env["payload"])
	}
	// Caller's client must not be mutated.
	if client.CheckRedirect != nil || client.Timeout != 0 {
		t.Error("NewWebhookSink mutated the supplied client")
	}
}

func TestWebhookSinkNon2xxAndRedirectFail(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusInternalServerError, http.StatusTooManyRequests} {
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: status,
				Body:       io.NopCloser(strings.NewReader("secret-body-must-not-echo")),
				Header:     http.Header{"Location": []string{"https://evil.example.com/"}},
			}, nil
		})}
		sink, err := notify.NewWebhookSink("https://hooks.example.com/notify",
			[]string{"hooks.example.com"}, client)
		if err != nil {
			t.Fatalf("NewWebhookSink: %v", err)
		}
		err = sink.Deliver(context.Background(), rec("o1", "k:1"))
		if err == nil {
			t.Errorf("status %d: Deliver = nil; want failure (retry)", status)
		} else if strings.Contains(err.Error(), "secret-body") {
			t.Errorf("status %d: error echoes response body: %v", status, err)
		}
	}
}
