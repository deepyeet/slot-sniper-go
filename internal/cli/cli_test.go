package cli

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/rpc"
	"slot-sniper/internal/store"
)

// fixture is a complete loopback-capable deployment in a temp dir:
// coord config (owner+agent principals), policy (one weversejp
// watch, one executor), exec + ctl configs pointing at 127.0.0.1.
type fixture struct {
	dir        string
	dataDir    string
	dbPath     string
	tsnetDir   string
	coordCfg   string
	policyPath string
	execCfg    string
	ctlCfg     string
	port       int
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}

func writeFile(t *testing.T, path, body string, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), perm); err != nil {
		t.Fatal(err)
	}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	// t.TempDir is 0700-ish on Linux but its children inherit the
	// test umask; store.Open requires the DB parent at exactly
	// 0700, so build data/ explicitly.
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	f := &fixture{
		dir:        dir,
		dataDir:    dataDir,
		dbPath:     filepath.Join(dataDir, "state.db"),
		tsnetDir:   filepath.Join(dir, "tsnet-coord"), // must NOT exist for loopback
		coordCfg:   filepath.Join(dir, "coord.toml"),
		policyPath: filepath.Join(dir, "policy.toml"),
		execCfg:    filepath.Join(dir, "exec.toml"),
		ctlCfg:     filepath.Join(dir, "ctl.toml"),
		port:       freePort(t),
	}
	reviewed := time.Now().UTC().AddDate(0, 0, -1).Format("2006-01-02T15:04:05Z")
	writeFile(t, f.policyPath, fmt.Sprintf(`
default_mode = "ASK"

[terms.weversejp]
posture = "clear"
reviewed_at = %s
source_url = "https://example.com/terms"

[budgets.default]
window_kind = "utc_day"
cap_micros = 1000000
default_reserve_micros = 1000
min_cost_floor_micros = 100

[executors."node-exec-1"]
principal_id = "exec-1"
node_id = "node-exec-1"
accounts = ["acc1"]
providers = ["weversejp"]
partition_quota_cap = 3

[[watches]]
watch_id = "watch-1"
provider = "weversejp"
account_id = "acc1"
target_key = "event-1"
enabled = true
mode = "ASK"
floor_at = 2027-01-01T00:00:00Z
allowed_domains = ["example.com"]
secret_ref = "ref:weversejp-main"
global_quota_cap = 5
`, reviewed), 0o600)
	writeFile(t, f.coordCfg, fmt.Sprintf(`
data_dir = %q
db_path = %q
tsnet_hostname = "ss-coord"
tsnet_state_dir = %q
listen_addr = "127.0.0.1:%d"
policy_path = %q

[[principals]]
id = "owner-1"
class = "owner"
user_login = "owner@example.com"
allowed_node_ids = ["node-owner-1"]
accounts = ["*"]

[[principals]]
id = "agent-1"
class = "agent_ctl"
required_tag = "tag:p-ss-agent-ctl"
node_id = "node-agent-1"
accounts = ["acc1"]
`, f.dataDir, f.dbPath, f.tsnetDir, f.port, f.policyPath), 0o600)
	writeFile(t, f.execCfg, fmt.Sprintf(`
coord_addr = "127.0.0.1:%d"
tsnet_hostname = "ss-exec-1"
tsnet_state_dir = %q
work_dir = %q
sync_interval_seconds = 1
`, f.port, filepath.Join(dir, "tsnet-exec"), filepath.Join(dir, "exec-work")), 0o600)
	writeFile(t, f.ctlCfg, fmt.Sprintf(`
coord_addr = "127.0.0.1:%d"
tsnet_hostname = "ss-ctl-1"
tsnet_state_dir = %q
`, f.port, filepath.Join(dir, "tsnet-ctl")), 0o600)
	return f
}

func runCLI(ctx context.Context, stdin string, args ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := Run(ctx, args, strings.NewReader(stdin), &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func TestVersionHelpUnknown(t *testing.T) {
	code, out, _ := runCLI(context.Background(), "", "version")
	if code != 0 || !strings.Contains(out, "slot-sniper") {
		t.Errorf("version = %d %q", code, out)
	}
	code, out, _ = runCLI(context.Background(), "", "help")
	if code != 0 || !strings.Contains(out, "coord backup") {
		t.Errorf("help = %d %q", code, out)
	}
	code, _, _ = runCLI(context.Background(), "", "bogus")
	if code != 2 {
		t.Errorf("unknown = %d, want 2", code)
	}
	code, _, _ = runCLI(context.Background(), "")
	if code != 2 {
		t.Errorf("empty = %d, want 2", code)
	}
}

func TestCredentialArgvRefused(t *testing.T) {
	for _, args := range [][]string{
		{"ctl", "--config", "x", "pause", "resume", "p1", "--token", "sekrit"},
		{"ctl", "--config", "x", "pause", "resume", "p1", "--token=sekrit"},
		{"coord", "--config", "x", "--authkey", "tskey-abc"},
		{"exec", "--config", "x", "--password=hunter2"},
	} {
		code, _, errOut := runCLI(context.Background(), "", args...)
		if code != 2 || !strings.Contains(errOut, "never appear in argv") {
			t.Errorf("%v = %d %q, want 2 credential refusal", args, code, errOut)
		}
		if strings.Contains(errOut, "sekrit") || strings.Contains(errOut, "hunter2") {
			t.Errorf("%v echoed the credential: %q", args, errOut)
		}
	}
	// --token-stdin is the sanctioned shape (fails later on config).
	code, _, errOut := runCLI(context.Background(), "tok\n",
		"ctl", "--config", "/nonexistent/ctl.toml", "pause", "resume", "p1", "--token-stdin")
	if code == 2 && strings.Contains(errOut, "never appear in argv") {
		t.Errorf("--token-stdin wrongly refused as credential argv: %q", errOut)
	}
}

func TestDoctorGoodFixtureWarnsUIDAndProvenance(t *testing.T) {
	f := newFixture(t)
	code, out, _ := runCLI(context.Background(), "",
		"doctor", "--coord-config", f.coordCfg, "--policy", f.policyPath)
	if code != 0 {
		t.Fatalf("doctor = %d\n%s", code, out)
	}
	for _, want := range []string{
		"PASS coord config strict",
		"PASS policy strict",
		"tagged-devices rejected",
		"partition quota sum 3 <= global cap 5",
		"terms[weversejp] clear",
		"WARN provider weversejp provenance",
		"hypothesis/bundle (live requests blocked",
		"WARN tsnet_state_dir",
		"does not exist (not enrolled",
		"doctor: 0 fail",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor output missing %q\n%s", want, out)
		}
	}
	// Data dir is owned by the invoking user in the fixture: the
	// O1 collision warning must fire (unix only).
	if _, haveUID := effectiveUID(); haveUID && !strings.Contains(out, "UID collision") {
		t.Errorf("doctor missing O1 UID collision warning\n%s", out)
	}
	// Doctor must not create the DB.
	if _, err := os.Stat(f.dbPath); !os.IsNotExist(err) {
		t.Errorf("doctor created db_path (stat err = %v)", err)
	}
}

func TestDoctorTSNetDirPermsFail(t *testing.T) {
	f := newFixture(t)
	if err := os.MkdirAll(f.tsnetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.tsnetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(f.tsnetDir, "tailscaled.state"), "not-a-real-key", 0o644)
	code, out, _ := runCLI(context.Background(), "",
		"doctor", "--coord-config", f.coordCfg, "--policy", f.policyPath)
	if permEnforced() {
		if code != 1 || !strings.Contains(out, "FAIL tsnet_state_dir") {
			t.Errorf("doctor loose tsnet dir = %d\n%s, want 1 + FAIL", code, out)
		}
		if strings.Contains(out, "not-a-real-key") {
			t.Errorf("doctor read tsnet state contents:\n%s", out)
		}
	}
}

func TestDoctorTaggedDevicesAndStaleTerms(t *testing.T) {
	f := newFixture(t)
	body, err := os.ReadFile(f.coordCfg)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, f.coordCfg,
		strings.Replace(string(body), "owner@example.com", "tagged-devices", 1), 0o600)
	code, out, _ := runCLI(context.Background(), "",
		"doctor", "--coord-config", f.coordCfg, "--policy", f.policyPath)
	if code != 1 || !strings.Contains(out, "FAIL coord config") {
		t.Errorf("doctor tagged-devices = %d\n%s, want 1 + FAIL", code, out)
	}

	f2 := newFixture(t)
	pol, err := os.ReadFile(f2.policyPath)
	if err != nil {
		t.Fatal(err)
	}
	stale := strings.Replace(string(pol),
		time.Now().UTC().AddDate(0, 0, -1).Format("2006-01-02"),
		"2020-01-01", 1)
	writeFile(t, f2.policyPath, stale, 0o600)
	code, out, _ = runCLI(context.Background(), "",
		"doctor", "--coord-config", f2.coordCfg, "--policy", f2.policyPath)
	if code != 0 || !strings.Contains(out, "terms[weversejp] stale") {
		t.Errorf("doctor stale terms = %d\n%s, want 0 + stale WARN", code, out)
	}
}

func TestDoctorDBSchemaAndBackup(t *testing.T) {
	f := newFixture(t)
	// Backup before DB exists: refuse, and do not create the DB.
	out := filepath.Join(f.dir, "backups", "state-backup.db")
	code, _, errOut := runCLI(context.Background(), "",
		"coord", "backup", "--config", f.coordCfg, "--out", out)
	if code != 1 || !strings.Contains(errOut, "does not exist") {
		t.Errorf("backup missing db = %d %q, want 1 refusal", code, errOut)
	}
	if _, err := os.Stat(f.dbPath); !os.IsNotExist(err) {
		t.Errorf("backup created the live db (stat err = %v)", err)
	}

	// Create a real DB with the policy bootstrapped.
	st, err := store.Open(context.Background(), f.dbPath,
		domain.RealClock{}, domain.NewRealMonotonicClock(), nil,
		domain.DefaultRetentionConfig(), store.TTLConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Doctor schema check passes over the existing DB.
	code, dout, _ := runCLI(context.Background(), "",
		"doctor", "--coord-config", f.coordCfg, "--policy", f.policyPath)
	if code != 0 || !strings.Contains(dout, "db schema check") {
		t.Errorf("doctor with db = %d\n%s", code, dout)
	}

	// Backup inside tsnet_state_dir refused (N13 exclusion).
	if err := os.MkdirAll(f.tsnetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI(context.Background(), "",
		"coord", "backup", "--config", f.coordCfg,
		"--out", filepath.Join(f.tsnetDir, "backup.db"))
	if code != 1 || !strings.Contains(errOut, "tsnet_state_dir") {
		t.Errorf("backup into tsnet dir = %d %q, want 1 refusal", code, errOut)
	}

	// Real backup: 0600, readable store, tsnet contents absent.
	writeFile(t, filepath.Join(f.tsnetDir, "tailscaled.state"), "node-private-key-material", 0o600)
	code, bout, errOut := runCLI(context.Background(), "",
		"coord", "backup", "--config", f.coordCfg, "--out", out)
	if code != 0 {
		t.Fatalf("backup = %d %q %q", code, bout, errOut)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if permEnforced() && info.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %04o, want 0600", info.Mode().Perm())
	}
	entries, err := os.ReadDir(filepath.Dir(out))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "state-backup.db" {
		t.Errorf("backup dir entries = %v, want only the db file (tsnet excluded)", entries)
	}
	backupBytes, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(backupBytes, []byte("node-private-key-material")) {
		t.Error("backup contains tsnet state material")
	}
	// Reopen the backup as a store (parent was created 0700).
	bst, err := store.Open(context.Background(), out,
		domain.RealClock{}, domain.NewRealMonotonicClock(), nil,
		domain.DefaultRetentionConfig(), store.TTLConfig{}, nil)
	if err != nil {
		t.Fatalf("open backup: %v", err)
	}
	_ = bst.Close()

	// Second backup over the same path refuses.
	code, _, _ = runCLI(context.Background(), "",
		"coord", "backup", "--config", f.coordCfg, "--out", out)
	if code != 1 {
		t.Errorf("backup over existing = %d, want 1", code)
	}
}

func TestLoopbackGuardRefusesWithAuthKeyOrStateDir(t *testing.T) {
	f := newFixture(t)
	t.Setenv("TS_AUTHKEY", "tskey-should-not-echo")
	for _, args := range [][]string{
		{"coord", "--config", f.coordCfg, "--unsafe-loopback-test"},
		{"exec", "--config", f.execCfg, "--unsafe-loopback-test", "--loopback-peer", "exec-1"},
		{"ctl", "--config", f.ctlCfg, "--unsafe-loopback-test", "--loopback-peer", "owner-1", "status"},
	} {
		code, _, errOut := runCLI(context.Background(), "", args...)
		if code != 1 || !strings.Contains(errOut, "guard refused") {
			t.Errorf("%v = %d %q, want 1 guard refusal", args[0], code, errOut)
		}
		if strings.Contains(errOut, "tskey-should-not-echo") {
			t.Errorf("%v echoed TS_AUTHKEY", args[0])
		}
	}
}

func TestPrepTSNetRefusedWithoutLoopback(t *testing.T) {
	f := newFixture(t)
	code, _, errOut := runCLI(context.Background(), "",
		"coord", "--config", f.coordCfg)
	// Prep build: ErrLiveEnrollmentDisabled. Live build without
	// state: ErrNotEnrolled. Either way refusal before DB creation.
	if code != 1 {
		t.Errorf("coord tsnet prep = %d %q, want 1 refusal", code, errOut)
	}
	if _, err := os.Stat(f.dbPath); !os.IsNotExist(err) {
		t.Errorf("coord created db before transport refusal (stat err = %v)", err)
	}
}

func TestFormatApprovalCompileDown(t *testing.T) {
	a := rpc.ApprovalDTO{
		ApprovalID: "appr-1", Kind: "compile_down", Status: "pending",
		WatchID: "watch-1", AccountID: "acc1", RunID: "run-1",
		TargetHash:   "abc123",
		PreimageJSON: `{"watch_id":"watch-1","target_slot_id":"slot-9"}`,
		CarriedGates: []domain.GateKind{domain.GateCaptcha},
		RequestedAt:  time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	}
	// Recipe via DTO's state type without importing state here:
	// build through JSON round-trip into the DTO shape.
	out := formatApproval(a)
	for _, want := range []string{"target_hash: abc123", "preimage_json:", "slot-9", "carried_gates:"} {
		if !strings.Contains(out, want) {
			t.Errorf("formatApproval missing %q\n%s", want, out)
		}
	}
}

func TestLoopbackEndToEnd(t *testing.T) {
	if os.Getenv("TS_AUTHKEY") != "" {
		t.Skip("TS_AUTHKEY set in environment; loopback guard would refuse")
	}
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	coordDone := make(chan int, 1)
	go func() {
		code, _, _ := runCLI(ctx, "", "coord", "--config", f.coordCfg, "--unsafe-loopback-test")
		coordDone <- code
	}()

	ctlArgs := func(rest ...string) []string {
		return append([]string{"ctl", "--config", f.ctlCfg,
			"--unsafe-loopback-test", "--loopback-peer", "owner-1"}, rest...)
	}
	// Wait for coord to serve.
	deadline := time.Now().Add(15 * time.Second)
	var statusOut string
	for {
		code, out, _ := runCLI(context.Background(), "", ctlArgs("status")...)
		if code == 0 {
			statusOut = out
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("coord never served; last status out=%q", out)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !strings.Contains(statusOut, "active_policy_version") {
		t.Errorf("status output = %q", statusOut)
	}

	code, out, errOut := runCLI(context.Background(), "", ctlArgs("watch", "list")...)
	if code != 0 || !strings.Contains(out, "watch-1") {
		t.Errorf("watch list = %d %q %q", code, out, errOut)
	}
	code, out, errOut = runCLI(context.Background(), "", ctlArgs("metrics")...)
	if code != 0 || out == "" {
		t.Errorf("metrics = %d %q %q", code, out, errOut)
	}
	// Agent peer is read-only: status ok, watch pause denied.
	agentArgs := []string{"ctl", "--config", f.ctlCfg,
		"--unsafe-loopback-test", "--loopback-peer", "agent-1"}
	code, _, _ = runCLI(context.Background(), "", append(agentArgs, "status")...)
	if code != 0 {
		t.Errorf("agent status = %d, want 0", code)
	}
	code, _, _ = runCLI(context.Background(), "", append(agentArgs, "watch", "pause", "watch-1")...)
	if code == 0 {
		t.Error("agent watch pause succeeded; agent ceiling breached")
	}
	// Approval show of a missing approval errors (not blind ok).
	code, _, _ = runCLI(context.Background(), "", ctlArgs("approval", "show", "nope")...)
	if code == 0 {
		t.Error("approval show missing = 0, want error")
	}
	// Pause resume reads token from stdin only; bogus pause errors
	// and the token never appears in output.
	code, out, errOut = runCLI(context.Background(), "tok-secret-123\n",
		ctlArgs("pause", "resume", "nope", "--token-stdin")...)
	if code == 0 {
		t.Error("pause resume bogus = 0, want error")
	}
	if strings.Contains(out+errOut, "tok-secret-123") {
		t.Error("pause token echoed in output")
	}
	// Run clear reaches owner-clear route (bogus run errors).
	code, _, _ = runCLI(context.Background(), "",
		ctlArgs("run", "clear", "nope", "--reason-code", "owner_cleanup")...)
	if code == 0 {
		t.Error("run clear bogus = 0, want error")
	}

	// Exec assembles and runs against loopback coord, then stops
	// cleanly on cancel (sync/drain path; provider blocked).
	execCtx, execCancel := context.WithCancel(context.Background())
	execDone := make(chan int, 1)
	go func() {
		code, _, _ := runCLI(execCtx, "", "exec", "--config", f.execCfg,
			"--unsafe-loopback-test", "--loopback-peer", "exec-1")
		execDone <- code
	}()
	time.Sleep(1500 * time.Millisecond)
	execCancel()
	select {
	case code := <-execDone:
		if code != 0 {
			t.Errorf("exec exit = %d, want 0 on cancel", code)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("exec did not stop on cancel")
	}
	// Journal state was created in work_dir.
	if _, err := os.Stat(filepath.Join(f.dir, "exec-work", "journal.jsonl")); err != nil {
		t.Errorf("exec journal missing: %v", err)
	}

	cancel()
	select {
	case code := <-coordDone:
		if code != 0 {
			t.Errorf("coord exit = %d, want 0 on cancel", code)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("coord did not stop on cancel")
	}
}

// Regression (review-t61 B1): a cancelled one-shot must not exit
// 0. Daemons normalize graceful cancel to nil before exitFor
// (covered by TestLoopbackEndToEnd's coord/exec cancel exits);
// anything cancelled reaching exitFor is an interrupted ctl /
// backup / doctor with unknown outcome.
func TestExitForCancelledIsFailure(t *testing.T) {
	var errBuf bytes.Buffer
	if code := exitFor(fmt.Errorf("ctl: rpc: %w", context.Canceled), &errBuf); code != 1 {
		t.Errorf("exitFor(wrapped context.Canceled) = %d, want 1", code)
	}
	if code := exitFor(nil, &errBuf); code != 0 {
		t.Errorf("exitFor(nil) = %d, want 0", code)
	}
}

// Regression (review-t61 B1), reviewer's probe shape: ctl status
// over loopback against a hanging listener, cancelled mid-RPC,
// must exit non-zero (was 0).
func TestCtlCancelledMidRPCExitsNonZero(t *testing.T) {
	if os.Getenv("TS_AUTHKEY") != "" {
		t.Skip("TS_AUTHKEY set in environment; loopback guard would refuse")
	}
	f := newFixture(t)
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", f.port))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// Hold the connection open without responding.
			go func(c net.Conn) {
				buf := make([]byte, 1)
				_, _ = c.Read(buf)
				_ = c.Close()
			}(conn)
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		code, _, _ := runCLI(ctx, "", "ctl", "--config", f.ctlCfg,
			"--unsafe-loopback-test", "--loopback-peer", "owner-1", "status")
		done <- code
	}()
	time.Sleep(500 * time.Millisecond) // let the RPC reach the hanging listener
	cancel()
	select {
	case code := <-done:
		if code != 1 {
			t.Errorf("ctl cancelled mid-RPC = %d, want 1 (not false success)", code)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("ctl did not return after cancel")
	}
}

// Regression (review-t61 B1+B2): a cancelled coord backup exits
// non-zero and leaves no output file; a successful backup's
// message claims 0600 only where mode bits are enforced.
func TestCoordBackupCancelledExitsNonZero(t *testing.T) {
	f := newFixture(t)
	st, err := store.Open(context.Background(), f.dbPath,
		domain.RealClock{}, domain.NewRealMonotonicClock(), nil,
		domain.DefaultRetentionConfig(), store.TTLConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(f.dir, "backups", "state-backup.db")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // pre-cancelled
	code, _, errOut := runCLI(ctx, "",
		"coord", "backup", "--config", f.coordCfg, "--out", out)
	if code != 1 {
		t.Errorf("cancelled backup = %d %q, want 1 (not false success)", code, errOut)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("cancelled backup left output file (stat err = %v)", err)
	}
	// Same destination then succeeds, with an honest mode claim.
	code, bout, errOut := runCLI(context.Background(), "",
		"coord", "backup", "--config", f.coordCfg, "--out", out)
	if code != 0 {
		t.Fatalf("backup after cancelled attempt = %d %q %q", code, bout, errOut)
	}
	if !strings.Contains(bout, backupModeNote(permEnforced())) {
		t.Errorf("backup message %q missing mode note %q", bout, backupModeNote(permEnforced()))
	}
	if !permEnforced() && strings.Contains(bout, "mode 0600") {
		t.Errorf("backup message claims mode 0600 where not enforced: %q", bout)
	}
}

// Regression (review-t61 B2): Windows reports 0666/0444, never
// 0600, so the mode check and its message must be skipped where
// POSIX mode bits are not enforced — otherwise every Windows
// backup writes a valid file and then exits 1.
func TestBackupModeNotEnforcedOnWindows(t *testing.T) {
	for _, perm := range []os.FileMode{0o666, 0o444} {
		if err := backupModeError(perm, false); err != nil {
			t.Errorf("backupModeError(%04o, enforced=false) = %v, want nil (Windows)", perm, err)
		}
	}
	if err := backupModeError(0o666, true); err == nil {
		t.Error("backupModeError(0666, enforced=true) = nil, want error (POSIX)")
	}
	if err := backupModeError(0o600, true); err != nil {
		t.Errorf("backupModeError(0600, enforced=true) = %v, want nil", err)
	}
	if note := backupModeNote(false); strings.Contains(note, "0600") {
		t.Errorf("backupModeNote(false) = %q, must not claim 0600", note)
	}
	if note := backupModeNote(true); note != "mode 0600" {
		t.Errorf("backupModeNote(true) = %q, want %q", note, "mode 0600")
	}
}
