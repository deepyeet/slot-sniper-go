// Sinks (PLAN.md Rev 7, T3.1): LogSink is the always-available
// floor (a coordinator with no webhook still surfaces every
// notification in its log); WebhookSink is the operator-configured
// HTTPS push. Coord picks webhook when configured, else log; the
// dispatcher logs every delivery either way.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

// --- LogSink ---------------------------------------------------------

type logSink struct{ logger *slog.Logger }

// NewLogSink returns a Sink that writes each record to logger at a
// severity-mapped level (INFO->Info, NOTICE->Warn, LOUD->Error;
// unknown severities log at Warn, never silently dropped). A nil
// logger discards. Delivery never fails: the log write is the
// delivery.
func NewLogSink(logger *slog.Logger) Sink {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return logSink{logger: logger}
}

func (s logSink) Deliver(_ context.Context, msg state.OutboxRecord) error {
	level := slog.LevelWarn
	switch msg.Severity {
	case domain.OutboxInfo:
		level = slog.LevelInfo
	case domain.OutboxNotice:
		level = slog.LevelWarn
	case domain.OutboxLoud:
		level = slog.LevelError
	}
	s.logger.LogAttrs(context.Background(), level, "notify: outbox notification",
		slog.String("outbox_id", msg.OutboxID),
		slog.String("dedupe_key", msg.DedupeKey),
		slog.String("watch_id", msg.WatchID),
		slog.String("kind", msg.Kind),
		slog.String("severity", string(msg.Severity)),
		slog.Int("attempt", msg.AttemptCount+1),
		slog.String("payload_json", msg.PayloadJSON),
	)
	return nil
}

// --- WebhookSink -----------------------------------------------------

const (
	webhookTimeout     = 10 * time.Second
	webhookDrainLimit  = 4 << 10
	webhookContentType = "application/json"
)

type webhookSink struct {
	url    string
	client *http.Client
	secret []byte
}

// NewSignedWebhookSink is NewWebhookSink plus HMAC-SHA256 body
// signing (G3 OD-3). Secret comes from a 0600/0640 file, is
// held RAM-only, and never appears in logs/errors. Empty file
// path = error: human-push webhook must be signed.
func NewSignedWebhookSink(rawURL string, allowHosts []string, client *http.Client, secretFile string) (Sink, error) {
	if secretFile == "" {
		return nil, fmt.Errorf("notify: webhook HMAC secret file required (OD-3)")
	}
	info, err := os.Stat(secretFile)
	if err != nil {
		return nil, fmt.Errorf("notify: webhook HMAC secret file: %w", err)
	}
	if info.Mode().Perm()&0o137 != 0 {
		return nil, fmt.Errorf("notify: webhook HMAC secret file must be 0600 or 0640")
	}
	secret, err := os.ReadFile(secretFile)
	if err != nil {
		return nil, fmt.Errorf("notify: webhook HMAC secret file: %w", err)
	}
	secret = bytes.TrimSpace(secret)
	if len(secret) < 16 {
		return nil, fmt.Errorf("notify: webhook HMAC secret too short")
	}
	base, err := NewWebhookSink(rawURL, allowHosts, client)
	if err != nil {
		return nil, err
	}
	s := base.(webhookSink)
	s.secret = secret
	return s, nil
}

// VerifyWebhookSignature checks X-Slot-Sniper-Signature.
func VerifyWebhookSignature(secret, body []byte, header string) bool {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(want), []byte(header))
}

// NewWebhookSink validates the target exactly as config validation
// does (config.validateWebhook) and fails closed on any doubt:
// HTTPS only, no userinfo, non-empty allowHosts, and the URL host
// must be on the allowlist (exact hostname, case-insensitive; a
// port in the URL is fine, the allowlist names hosts). The
// allowlist is the SSRF boundary: the operator names the one host
// notifications may leave to, and redirects are never followed, so
// an allowlisted host cannot bounce the payload elsewhere. DNS
// resolution of an allowlisted host is the operator's choice (a LAN
// webhook is a legitimate target), so no private-IP filtering is
// layered on top.
//
// A nil client takes a default with a 10s timeout. A supplied
// client is cloned (never mutated): redirects are disabled on the
// clone and a zero Timeout becomes 10s.
func NewWebhookSink(rawURL string, allowHosts []string, client *http.Client) (Sink, error) {
	if len(allowHosts) == 0 {
		return nil, fmt.Errorf("notify: webhook requires non-empty allowHosts")
	}
	allowed := make(map[string]bool, len(allowHosts))
	for _, h := range allowHosts {
		h = strings.TrimSpace(h)
		if h == "" {
			return nil, fmt.Errorf("notify: webhook allowHosts contains an empty entry")
		}
		allowed[strings.ToLower(h)] = true
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("notify: webhook URL must be an https URL without userinfo")
	}
	if !allowed[strings.ToLower(u.Hostname())] {
		return nil, fmt.Errorf("notify: webhook URL host is not in allowHosts")
	}
	if client == nil {
		client = &http.Client{}
	} else {
		clone := *client
		client = &clone
	}
	if client.Timeout <= 0 {
		client.Timeout = webhookTimeout
	}
	// Never follow redirects: a 3xx is a delivery failure the
	// dispatcher retries, not a new destination.
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return webhookSink{url: rawURL, client: client}, nil
}

// webhookEnvelope is the wire body. Payload carries the store's
// payload_json verbatim as embedded JSON when it parses (it always
// does from the store, which marshals it); a non-JSON payload is
// carried as a string under payload_raw instead of failing the
// delivery forever.
type webhookEnvelope struct {
	OutboxID     string          `json:"outbox_id"`
	DedupeKey    string          `json:"dedupe_key"`
	WatchID      string          `json:"watch_id"`
	Kind         string          `json:"kind"`
	Severity     string          `json:"severity"`
	AttemptCount int             `json:"attempt_count"`
	CreatedAt    string          `json:"created_at"`
	Payload      json.RawMessage `json:"payload,omitempty"`
	PayloadRaw   string          `json:"payload_raw,omitempty"`
}

func (s webhookSink) Deliver(ctx context.Context, msg state.OutboxRecord) error {
	env := webhookEnvelope{
		OutboxID: msg.OutboxID, DedupeKey: msg.DedupeKey,
		WatchID: msg.WatchID, Kind: msg.Kind,
		Severity: string(msg.Severity), AttemptCount: msg.AttemptCount,
		CreatedAt: msg.CreatedAt.UTC().Format(time.RFC3339),
	}
	if json.Valid([]byte(msg.PayloadJSON)) {
		env.Payload = json.RawMessage(msg.PayloadJSON)
	} else {
		env.PayloadRaw = msg.PayloadJSON
	}
	body, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("notify: marshal webhook envelope: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("notify: build webhook request: %w", err)
	}
	req.Header.Set("Content-Type", webhookContentType)
	// Receiver-side dedupe for the crash-between-deliver-and-mark
	// window (package notes, layer 3).
	idempotencyKey := msg.DedupeKey
	if idempotencyKey == "" {
		idempotencyKey = msg.OutboxID
	}
	req.Header.Set("Idempotency-Key", idempotencyKey)
	req.Header.Set("X-Slot-Sniper-Outbox-ID", msg.OutboxID)
	req.Header.Set("X-Slot-Sniper-Kind", msg.Kind)
	req.Header.Set("X-Slot-Sniper-Severity", string(msg.Severity))
	if len(s.secret) > 0 {
		mac := hmac.New(sha256.New, s.secret)
		mac.Write(body)
		req.Header.Set("X-Slot-Sniper-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := s.client.Do(req)
	if err != nil {
		// The error may embed the URL (path included); the URL is
		// operator config, not a secret, and the dispatcher only
		// logs it. No response body is ever echoed.
		return fmt.Errorf("notify: webhook POST: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	// Drain a bounded prefix for connection reuse; the body itself
	// is untrusted and never logged or returned.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, webhookDrainLimit))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("notify: webhook POST returned status %d", resp.StatusCode)
	}
	return nil
}
