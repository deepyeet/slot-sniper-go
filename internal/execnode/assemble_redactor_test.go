package execnode

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"slot-sniper/internal/config"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
)

// T10.0 regression: Assemble must wire the caller's shared redactor
// into the secret resolver (and session store), so a resolved secret
// is registered and scrubbed from logs. Previously both got nil and
// the logger's private redactor never learned resolved values.
func TestAssembleWiresSharedRedactor(t *testing.T) {
	const canary = "canary-secret-value-0123456789"
	t.Setenv("SLOT_SNIPER_SECRET_CANARY", canary)

	var buf bytes.Buffer
	redactor := obs.NewRedactor()
	logger := obs.NewLogger(&buf, slog.LevelInfo, redactor)
	cfg := config.ExecConfig{
		WorkDir:              t.TempDir(),
		MaxConcurrentWatches: 1,
		MaxConcurrentSagas:   1,
		SyncIntervalSeconds:  5,
		LeaseSafetyMarginSec: 10,
		ClockDriftMarginSec:  5,
	}
	node, closeNode, err := Assemble(cfg, "http://127.0.0.1:1", http.DefaultClient, logger, redactor, obs.NewMetrics(nil))
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	defer func() { _ = closeNode() }()

	got, err := node.resolver.Resolve(domain.SecretRef("ref:canary"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got != canary {
		t.Fatalf("Resolve returned wrong value")
	}
	logger.Info("resolved", "value", canary)
	if strings.Contains(buf.String(), canary) {
		t.Fatalf("log leaked resolved secret: %s", buf.String())
	}
	if node.sessionStore == nil {
		t.Fatal("session store not wired")
	}
}
