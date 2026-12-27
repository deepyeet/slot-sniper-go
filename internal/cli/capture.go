package cli

// Capture prep CLI (dry-run only). Validates the provider
// against the assembled catalog and writes a structural,
// redacted manifest: endpoint shapes with fixture provenance
// and the flow-state skeleton, no identity/code/cookie
// material, no PII. It refuses live booking unconditionally:
// --live is typed-unavailable with zero network until an
// owner-present supervised capture walk is approved and
// built. The capture gate (driver.CaptureRuleAllowed)
// additionally allows nothing today because every endpoint
// spec is CaptureSafe=false. Owner steps: docs/SIMPLE_RUNBOOK.md.

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"slot-sniper/internal/execnode"
)

var ErrLiveCaptureUnavailable = errors.New("cli: live_capture_unavailable")

type captureEndpoint struct {
	Name          string `json:"name"`
	Method        string `json:"method"`
	PathPattern   string `json:"path_pattern"`
	Provenance    string `json:"provenance"`
	CaptureSafe   bool   `json:"capture_safe"`
	IsPayment     bool   `json:"is_payment"`
	IsDestructive bool   `json:"is_destructive"`
}

type captureState struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Level     string `json:"level"`
	ActionID  string `json:"action_id,omitempty"`
	GateType  string `json:"gate_type,omitempty"`
	BudgetSec int64  `json:"budget_sec,omitempty"`
}

type captureManifest struct {
	Provider          string            `json:"provider"`
	CreatedAt         string            `json:"created_at"`
	Mode              string            `json:"mode"` // dry_run_prep_only
	Booking           string            `json:"booking"`
	AllowPreHoldPOSTs bool              `json:"allow_prehold_nav_posts"`
	Redaction         []string          `json:"redaction"`
	Endpoints         []captureEndpoint `json:"endpoints"`
	States            []captureState    `json:"states"`
	LiveCapture       string            `json:"live_capture"` // unavailable_owner_present_required
}

func runCapture(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("capture", flag.ContinueOnError)
	fs.SetOutput(stderr)
	provider := fs.String("provider", "", "provider name (required, must be in catalog)")
	out := fs.String("out", "", "manifest output path (required, must not exist)")
	ownerGo := fs.Bool("i-have-owner-capture-go", false, "owner capture approval present")
	allowPOSTs := fs.Bool("allow-prehold-nav-posts", false, "allow pre-hold navigation POSTs in capture gate")
	dryRun := fs.Bool("dry-run", false, "structural manifest only, zero network (required; the only available mode)")
	live := fs.Bool("live", false, "attempt live capture (unavailable; refuses, zero network)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "slot-sniper capture: unexpected arguments %q (usage: capture --provider <name> --out <manifest.json> --i-have-owner-capture-go --dry-run)\n", fs.Args())
		return 2
	}
	if *provider == "" || *out == "" {
		fmt.Fprintln(stderr, "slot-sniper capture: --provider and --out are required")
		return 2
	}
	if *dryRun && *live {
		fmt.Fprintln(stderr, "slot-sniper capture: --dry-run and --live are mutually exclusive")
		return 2
	}
	if !*dryRun && !*live {
		// No implicit mode: the operator must say --dry-run
		// explicitly (or --live, which refuses unavailable).
		fmt.Fprintln(stderr, "slot-sniper capture: --dry-run is required (the only available mode; --live refuses as unavailable)")
		return 2
	}
	if !*ownerGo {
		fmt.Fprintln(stderr, "slot-sniper capture: --i-have-owner-capture-go required")
		return 2
	}
	var info *execnode.ProviderInfo
	var known []string
	for _, entry := range execnode.ProviderCatalog() {
		known = append(known, entry.Name)
		if entry.Name == *provider {
			found := entry
			info = &found
		}
	}
	if info == nil {
		sort.Strings(known)
		fmt.Fprintf(stderr, "slot-sniper capture: unknown provider %q (known: %v)\n", *provider, known)
		return 2
	}
	if *live {
		// Zero network: refuse before any dial/browser launch.
		// Live capture and any booking step stay unavailable
		// until the owner-present supervised walk is approved.
		fmt.Fprintln(stderr, "slot-sniper capture:", ErrLiveCaptureUnavailable,
			"(owner-present supervised capture required; booking refused)")
		return 1
	}
	manifest := captureManifest{
		Provider: *provider, CreatedAt: time.Now().UTC().Format(time.RFC3339),
		Mode: "dry_run_prep_only", Booking: "refused",
		AllowPreHoldPOSTs: *allowPOSTs,
		Redaction:         []string{"identity", "code", "cookies", "authorization", "payment", "email", "phone"},
		Endpoints:         []captureEndpoint{},
		States:            []captureState{},
		LiveCapture:       "unavailable_owner_present_required",
	}
	for _, spec := range info.Specs {
		manifest.Endpoints = append(manifest.Endpoints, captureEndpoint{
			Name: spec.Name, Method: spec.Method, PathPattern: spec.PathPattern,
			Provenance: string(spec.Provenance), CaptureSafe: spec.CaptureSafe,
			IsPayment: spec.IsPayment, IsDestructive: spec.IsDestructive,
		})
	}
	for _, st := range info.FlowStates {
		manifest.States = append(manifest.States, captureState{
			ID: st.ID, Kind: st.Kind, Level: st.Level,
			ActionID: st.ActionID, GateType: st.GateType, BudgetSec: st.BudgetSec,
		})
	}
	body, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, "slot-sniper capture:", err)
		return 1
	}
	if dir := filepath.Dir(*out); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			fmt.Fprintln(stderr, "slot-sniper capture:", err)
			return 1
		}
	}
	// O_EXCL: never clobber a prior capture manifest.
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fmt.Fprintln(stderr, "slot-sniper capture:", err)
		return 1
	}
	if _, err := f.Write(append(body, '\n')); err != nil {
		_ = f.Close()
		fmt.Fprintln(stderr, "slot-sniper capture:", err)
		return 1
	}
	if err := f.Close(); err != nil {
		fmt.Fprintln(stderr, "slot-sniper capture:", err)
		return 1
	}
	fmt.Fprintf(stdout, "capture manifest (dry-run prep only, no network, booking refused): %s\n", *out)
	return 0
}
