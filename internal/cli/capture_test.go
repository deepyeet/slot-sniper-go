package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaptureDryRunManifestStructural(t *testing.T) {
	out := filepath.Join(t.TempDir(), "sub", "manifest.json")
	var stdout, stderr bytes.Buffer
	code := runCapture([]string{
		"--provider", "example_cafe", "--out", out,
		"--i-have-owner-capture-go", "--dry-run",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("dry-run exit = %d, stderr = %s", code, stderr.String())
	}
	st, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("manifest perms = %o, want 600", st.Mode().Perm())
	}
	body, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var manifest captureManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Mode != "dry_run_prep_only" || manifest.Booking != "refused" ||
		manifest.LiveCapture != "unavailable_owner_present_required" {
		t.Fatalf("manifest posture = %+v", manifest)
	}
	if len(manifest.Endpoints) == 0 {
		t.Fatal("manifest has no structural endpoints")
	}
	for _, ep := range manifest.Endpoints {
		if ep.Provenance != "hypothesis" {
			t.Fatalf("endpoint %s provenance = %q, want hypothesis", ep.Name, ep.Provenance)
		}
		if ep.CaptureSafe {
			t.Fatalf("endpoint %s capture_safe = true, want false until verified", ep.Name)
		}
	}
	if len(manifest.States) != 14 {
		t.Fatalf("manifest states = %d, want 14 (S0-S11 + G1/G2)", len(manifest.States))
	}
	gates := 0
	for _, st := range manifest.States {
		if st.Level != "hypothesis" {
			t.Fatalf("state %s level = %q, want hypothesis", st.ID, st.Level)
		}
		if st.Kind == "gate" {
			gates++
			if st.GateType == "" || st.BudgetSec <= 0 {
				t.Fatalf("gate state %s missing type/budget: %+v", st.ID, st)
			}
		}
	}
	if gates != 2 {
		t.Fatalf("gate states = %d, want 2", gates)
	}
	// No PII/secret fields in the structural fixture.
	for _, banned := range []string{"@", "cookie", "authorization", "password"} {
		if strings.Contains(strings.ToLower(string(body)), banned) &&
			!strings.Contains(string(body), `"redaction"`) {
			t.Fatalf("manifest contains banned token %q", banned)
		}
	}
	if strings.Contains(string(body), "@") {
		t.Fatal("manifest contains an email-like value")
	}
	// Refuses to clobber a prior manifest.
	code = runCapture([]string{
		"--provider", "example_cafe", "--out", out,
		"--i-have-owner-capture-go", "--dry-run",
	}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("second capture clobbered existing manifest")
	}
}

func TestCaptureRefusals(t *testing.T) {
	dir := t.TempDir()
	cases := map[string][]string{
		"unknown provider": {"--provider", "nope", "--out", filepath.Join(dir, "a.json"),
			"--i-have-owner-capture-go", "--dry-run"},
		"missing owner go": {"--provider", "example_cafe", "--out", filepath.Join(dir, "b.json"),
			"--dry-run"},
		"dry-run plus live": {"--provider", "example_cafe", "--out", filepath.Join(dir, "c.json"),
			"--i-have-owner-capture-go", "--dry-run", "--live"},
		"positional arg": {"--provider", "example_cafe", "--out", filepath.Join(dir, "d.json"),
			"--i-have-owner-capture-go", "--dry-run", "extra"},
	}
	for name, args := range cases {
		var stdout, stderr bytes.Buffer
		if code := runCapture(args, &stdout, &stderr); code == 0 {
			t.Errorf("%s: exit 0, want refusal (stderr %s)", name, stderr.String())
		}
	}
	// No mode flag: --dry-run is required, no implicit dry-run.
	noModeOut := filepath.Join(dir, "nomode.json")
	var noModeStdout, noModeStderr bytes.Buffer
	code := runCapture([]string{
		"--provider", "example_cafe", "--out", noModeOut,
		"--i-have-owner-capture-go",
	}, &noModeStdout, &noModeStderr)
	if code != 2 || !strings.Contains(noModeStderr.String(), "--dry-run is required") {
		t.Fatalf("missing --dry-run exit = %d stderr = %s, want 2 --dry-run required", code, noModeStderr.String())
	}
	if _, err := os.Stat(noModeOut); !os.IsNotExist(err) {
		t.Fatalf("missing --dry-run wrote a manifest: %v", err)
	}
	// --live refuses typed-unavailable and writes no manifest.
	liveOut := filepath.Join(dir, "live.json")
	var stdout, stderr bytes.Buffer
	code = runCapture([]string{
		"--provider", "example_cafe", "--out", liveOut,
		"--i-have-owner-capture-go", "--live",
	}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "live_capture_unavailable") {
		t.Fatalf("live exit = %d stderr = %s, want 1 live_capture_unavailable", code, stderr.String())
	}
	if _, err := os.Stat(liveOut); !os.IsNotExist(err) {
		t.Fatalf("live capture wrote a manifest: %v", err)
	}
}
