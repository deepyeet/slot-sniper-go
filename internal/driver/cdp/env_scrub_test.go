package cdp

import (
	"os/exec"
	"strings"
	"testing"
)

// T10.0: Chromium children get an allowlisted environment only;
// stripped names appear as empty overrides so chromedp's prepended
// parent env cannot resurrect them (os/exec last-wins dedup).
func TestCDPModifyCmdScrubsSecretAndSSLKeylogEnvVars(t *testing.T) {
	cmd := &exec.Cmd{Env: []string{
		"PATH=/usr/bin",
		"HOME=/home/x",
		"TMPDIR=/tmp",
		"SLOT_SNIPER_SECRET_MAIN=canary",
		"TS_AUTHKEY=canary",
		"SSLKEYLOGFILE=/tmp/keys.log",
		"HTTPS_PROXY=http://user:pass@proxy:3128",
	}}
	modifyCmd(cmd, newProcHandle(false))
	joined := strings.Join(cmd.Env, "\n")
	if strings.Contains(joined, "canary") || strings.Contains(joined, "user:pass") {
		t.Fatalf("secret env survived scrub: %q", cmd.Env)
	}
	for _, want := range []string{"PATH=/usr/bin", "HOME=/home/x", "TMPDIR=/tmp",
		"SLOT_SNIPER_SECRET_MAIN=", "TS_AUTHKEY=", "SSLKEYLOGFILE=", "HTTPS_PROXY="} {
		found := false
		for _, kv := range cmd.Env {
			if kv == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing %q in %q", want, cmd.Env)
		}
	}
	// Overrides come after kept vars so they win dedup against
	// chromedp's prepended parent environment.
	last := cmd.Env[len(cmd.Env)-1]
	if !strings.HasSuffix(last, "=") {
		t.Fatalf("last entry %q is not an empty override", last)
	}

	// Nil Env (inherit) is materialized and scrubbed.
	t.Setenv("SLOT_SNIPER_SECRET_CANARY", "canary2")
	cmd2 := &exec.Cmd{}
	scrubChildEnv(cmd2)
	if strings.Contains(strings.Join(cmd2.Env, "\n"), "canary2") {
		t.Fatal("inherited secret env survived scrub")
	}
}
