package cli

// Capture prep CLI (G4b/G5 prep only, OD-5; reviewer F-G).
// Validates flags and writes a redacted manifest skeleton.
// Live capture is typed-unavailable with zero network until
// owner-present supervised capture (G5) is approved.

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

var ErrLiveCaptureUnavailable = errors.New("cli: live_capture_unavailable")

type captureManifest struct {
	Provider          string   `json:"provider"`
	CreatedAt         string   `json:"created_at"`
	Mode              string   `json:"mode"` // prep_only
	AllowPreHoldPOSTs bool     `json:"allow_prehold_nav_posts"`
	Redaction         []string `json:"redaction"`
	States            []string `json:"states"`
	LiveCapture       string   `json:"live_capture"` // unavailable_owner_present_required
}

func runCapture(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("capture", flag.ContinueOnError)
	fs.SetOutput(stderr)
	provider := fs.String("provider", "", "provider name (required)")
	out := fs.String("out", "", "manifest output path (required)")
	ownerGo := fs.Bool("i-have-owner-capture-go", false, "owner capture approval present")
	allowPOSTs := fs.Bool("allow-prehold-nav-posts", false, "allow pre-hold navigation POSTs in capture gate")
	live := fs.Bool("live", false, "attempt live capture (unavailable in prep)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *provider == "" || *out == "" {
		fmt.Fprintln(stderr, "slot-sniper capture: --provider and --out are required")
		return 2
	}
	if !*ownerGo {
		fmt.Fprintln(stderr, "slot-sniper capture: --i-have-owner-capture-go required (OD-5)")
		return 2
	}
	if *live {
		// Zero network: refuse before any dial/browser launch.
		fmt.Fprintln(stderr, "slot-sniper capture:", ErrLiveCaptureUnavailable,
			"(owner-present supervised capture required, G5)")
		return 1
	}
	manifest := captureManifest{
		Provider: *provider, CreatedAt: time.Now().UTC().Format(time.RFC3339),
		Mode: "prep_only", AllowPreHoldPOSTs: *allowPOSTs,
		Redaction:   []string{"identity", "code", "cookies", "authorization", "payment", "email", "phone"},
		States:      []string{},
		LiveCapture: "unavailable_owner_present_required",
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
	if err := os.WriteFile(*out, append(body, '\n'), 0o600); err != nil {
		fmt.Fprintln(stderr, "slot-sniper capture:", err)
		return 1
	}
	fmt.Fprintf(stdout, "capture manifest (prep only, no network): %s\n", *out)
	return 0
}
