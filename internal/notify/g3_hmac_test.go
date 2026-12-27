package notify

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

func TestWebhookSinkHMACSignatureVerifiedAndSecretNotLogged(t *testing.T) {
	secret := "test-secret-0123456789abcdef"
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "webhook.secret")
	if err := os.WriteFile(secretFile, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	var gotSig string
	var gotBody []byte
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		gotSig = req.Header.Get("X-Slot-Sniper-Signature")
		gotBody, _ = io.ReadAll(req.Body)
		if strings.Contains(string(gotBody), secret) {
			t.Error("secret leaked into webhook body")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok")),
			Header: make(http.Header)}, nil
	})}
	sink, err := NewSignedWebhookSink("https://hooks.example.invalid/x",
		[]string{"hooks.example.invalid"}, client, secretFile)
	if err != nil {
		t.Fatalf("signed sink: %v", err)
	}
	msg := state.OutboxRecord{OutboxID: "ob-1", DedupeKey: "dk-1", WatchID: "w-1",
		Kind: "challenge_stand_down", Severity: domain.OutboxLoud, PayloadJSON: `{"a":1}`}
	if err := sink.Deliver(context.Background(), msg); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if !VerifyWebhookSignature([]byte(secret), gotBody, gotSig) {
		t.Fatalf("signature does not verify: %q", gotSig)
	}
	if VerifyWebhookSignature([]byte("wrong-secret-0123456789"), gotBody, gotSig) {
		t.Fatal("wrong secret verified")
	}
	// No secret file = fail closed.
	if _, err := NewSignedWebhookSink("https://hooks.example.invalid/x",
		[]string{"hooks.example.invalid"}, client, ""); err == nil {
		t.Fatal("unsigned signed-sink accepted")
	}
	// World-readable secret refused.
	bad := filepath.Join(dir, "bad.secret")
	if err := os.WriteFile(bad, []byte(secret), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bad, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSignedWebhookSink("https://hooks.example.invalid/x",
		[]string{"hooks.example.invalid"}, client, bad); err == nil {
		t.Fatal("0644 secret file accepted")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
