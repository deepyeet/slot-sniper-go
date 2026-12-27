package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"slot-sniper/internal/config"
	"slot-sniper/internal/domain"
)

const validCoord = `
data_dir = "/var/lib/slot-sniper"
db_path = "/var/lib/slot-sniper/state.db"
tsnet_hostname = "ss-coord"
tsnet_state_dir = "/var/lib/slot-sniper/tsnet"
policy_path = "/etc/slot-sniper/policy.toml"

[[principals]]
id = "owner-1"
class = "owner"
user_login = "owner@example.com"
allowed_node_ids = ["node-owner-1", "node-owner-2"]
accounts = ["*"]

[[principals]]
id = "agent-1"
class = "agent_ctl"
required_tag = "tag:p-ss-agent-ctl"
node_id = "node-agent-1"
accounts = ["acc1"]
`

const validExec = `
coord_addr = "ss-coord:443"
tsnet_hostname = "ss-exec-1"
tsnet_state_dir = "/var/lib/slot-sniper-exec/tsnet"
work_dir = "/var/lib/slot-sniper-exec/work"
`

const validCtl = `
coord_addr = "ss-coord:443"
tsnet_hostname = "ss-ctl-1"
tsnet_state_dir = "/home/owner/.local/state/slot-sniper/tsnet"
`

const validPolicy = `
default_mode = "ASK"

[terms.weversejp]
posture = "clear"
reviewed_at = 2026-12-01T00:00:00Z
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
`

func write(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// mutate applies one exact replacement to a valid fixture and
// fails the test if the anchor is absent, so a fixture edit can
// never silently turn a rejection case into a valid config.
func mutate(t *testing.T, fixture, old, new string) string {
	t.Helper()
	if !strings.Contains(fixture, old) {
		t.Fatalf("fixture anchor %q not found", old)
	}
	return strings.Replace(fixture, old, new, 1)
}

func TestLoadCoordValidDefaults(t *testing.T) {
	cfg, err := config.LoadCoord(write(t, validCoord))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != ":443" || cfg.UseTLS {
		t.Errorf("listen defaults = %q use_tls=%v", cfg.ListenAddr, cfg.UseTLS)
	}
	if cfg.PollLeaseTTLSeconds != 30 || cfg.SagaLeaseTTLSeconds != 60 ||
		cfg.ApprovalTTLSeconds != 300 || cfg.TokenTTLSeconds != 300 ||
		cfg.BudgetReserveTTLSecs != 300 {
		t.Errorf("TTL defaults = %+v", cfg)
	}
	if cfg.Retention != domain.DefaultRetentionConfig() {
		t.Errorf("retention defaults = %+v", cfg.Retention)
	}
	if len(cfg.Principals) != 2 || cfg.Principals[0].AllowedNodeIDs[1] != "node-owner-2" {
		t.Errorf("principals = %+v", cfg.Principals)
	}
}

func TestLoadCoordExplicitValuesPreserved(t *testing.T) {
	body := mutate(t, validCoord, `policy_path = "/etc/slot-sniper/policy.toml"`,
		"policy_path = \"/etc/slot-sniper/policy.toml\"\nlisten_addr = \"100.64.0.1:8443\"\nuse_tls = true\npoll_lease_ttl_seconds = 45\nwebhook_url = \"https://hooks.example.com/x\"\nwebhook_allow_hosts = [\"hooks.example.com\"]\ncode_relay_source = \"none\"")
	body += "\n[retention]\nobservations_days = 7\naudit_min_floor_days = 45\n"
	cfg, err := config.LoadCoord(write(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CodeRelaySource != config.CodeRelaySourceNone {
		t.Errorf("code_relay_source = %q, want none", cfg.CodeRelaySource)
	}
	if cfg.ListenAddr != "100.64.0.1:8443" || !cfg.UseTLS || cfg.PollLeaseTTLSeconds != 45 {
		t.Errorf("explicit values = %+v", cfg)
	}
	if cfg.Retention.ObservationsDays != 7 || cfg.Retention.AuditMinFloorDays != 45 ||
		cfg.Retention.OutboxDedupeDays != 30 {
		t.Errorf("retention = %+v", cfg.Retention)
	}
}

func TestLoadCoordRejects(t *testing.T) {
	cases := []struct{ name, body string }{
		{"unknown top key", validCoord + "\nbogus_key = 1\n"},
		{"unknown principal key", mutate(t, validCoord, `accounts = ["acc1"]`, "accounts = [\"acc1\"]\nbogus = 1")},
		{"unknown retention key", validCoord + "\n[retention]\nbogus_days = 3\n"},
		{"missing data_dir", mutate(t, validCoord, `data_dir = "/var/lib/slot-sniper"`, `data_dir = ""`)},
		{"missing policy_path", mutate(t, validCoord, `policy_path = "/etc/slot-sniper/policy.toml"`, ``)},
		{"bad hostname", mutate(t, validCoord, `tsnet_hostname = "ss-coord"`, `tsnet_hostname = "-bad_host!"`)},
		{"ip hostname", mutate(t, validCoord, `tsnet_hostname = "ss-coord"`, `tsnet_hostname = "100.64.0.1"`)},
		{"bad listen port", mutate(t, validCoord, `policy_path =`, "listen_addr = \":99999\"\npolicy_path =")},
		{"named listen port", mutate(t, validCoord, `policy_path =`, "listen_addr = \":https\"\npolicy_path =")},
		{"negative ttl not defaulted", mutate(t, validCoord, `policy_path =`, "poll_lease_ttl_seconds = -5\npolicy_path =")},
		{"audit floor below 30", validCoord + "\n[retention]\naudit_min_floor_days = 29\n"},
		{"dedupe below payload", validCoord + "\n[retention]\noutbox_payload_days = 20\noutbox_dedupe_days = 19\n"},
		{"negative retention", validCoord + "\n[retention]\nruns_days = -1\n"},
		{"code relay source unimplemented", mutate(t, validCoord, `policy_path =`, "code_relay_source = \"agent-mail\"\npolicy_path =")},
		{"webhook without allowlist", mutate(t, validCoord, `policy_path =`, "webhook_url = \"https://hooks.example.com/x\"\npolicy_path =")},
		{"allowlist without webhook", mutate(t, validCoord, `policy_path =`, "webhook_allow_hosts = [\"hooks.example.com\"]\npolicy_path =")},
		{"webhook host not allowed", mutate(t, validCoord, `policy_path =`, "webhook_url = \"https://evil.example.com/x\"\nwebhook_allow_hosts = [\"hooks.example.com\"]\npolicy_path =")},
		{"webhook http", mutate(t, validCoord, `policy_path =`, "webhook_url = \"http://hooks.example.com/x\"\nwebhook_allow_hosts = [\"hooks.example.com\"]\npolicy_path =")},
		{"webhook userinfo", mutate(t, validCoord, `policy_path =`, "webhook_url = \"https://u:p@hooks.example.com/x\"\nwebhook_allow_hosts = [\"hooks.example.com\"]\npolicy_path =")},
		{"no principals", validCoord[:strings.Index(validCoord, "[[principals]]")]},
		{"owner tagged-devices", mutate(t, validCoord, `user_login = "owner@example.com"`, `user_login = "tagged-devices"`)},
		{"owner Tagged-Devices case", mutate(t, validCoord, `user_login = "owner@example.com"`, `user_login = "Tagged-Devices"`)},
		{"owner empty login", mutate(t, validCoord, `user_login = "owner@example.com"`, `user_login = ""`)},
		{"owner missing allowlist", mutate(t, validCoord, `allowed_node_ids = ["node-owner-1", "node-owner-2"]`, ``)},
		{"owner empty allowlist", mutate(t, validCoord, `allowed_node_ids = ["node-owner-1", "node-owner-2"]`, `allowed_node_ids = []`)},
		{"owner duplicate allowlist", mutate(t, validCoord, `"node-owner-2"`, `"node-owner-1"`)},
		{"owner with required_tag", mutate(t, validCoord, `user_login =`, "required_tag = \"tag:p-ss-agent-ctl\"\nuser_login =")},
		{"owner with node_id", mutate(t, validCoord, `user_login =`, "node_id = \"node-x\"\nuser_login =")},
		{"executor class", mutate(t, validCoord, `class = "agent_ctl"`, `class = "executor"`)},
		{"unknown class", mutate(t, validCoord, `class = "agent_ctl"`, `class = "admin"`)},
		{"agent wrong tag", mutate(t, validCoord, `required_tag = "tag:p-ss-agent-ctl"`, `required_tag = "tag:p-ss-exec"`)},
		{"agent missing node_id", mutate(t, validCoord, `node_id = "node-agent-1"`, ``)},
		{"agent with user_login", mutate(t, validCoord, `required_tag =`, "user_login = \"a@example.com\"\nrequired_tag =")},
		{"agent with allowlist", mutate(t, validCoord, `node_id = "node-agent-1"`, "node_id = \"node-agent-1\"\nallowed_node_ids = [\"node-y\"]")},
		{"mixed wildcard accounts", mutate(t, validCoord, `accounts = ["*"]`, `accounts = ["*", "acc1"]`)},
		{"duplicate accounts", mutate(t, validCoord, `accounts = ["acc1"]`, `accounts = ["acc1", "acc1"]`)},
		{"empty account", mutate(t, validCoord, `accounts = ["acc1"]`, `accounts = [""]`)},
		{"duplicate principal id", mutate(t, validCoord, `id = "agent-1"`, `id = "owner-1"`)},
		{"empty principal id", mutate(t, validCoord, `id = "agent-1"`, `id = ""`)},
		{"type error", mutate(t, validCoord, `data_dir = "/var/lib/slot-sniper"`, `data_dir = 42`)},
		{"syntax error", validCoord + "\n[broken\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if cfg, err := config.LoadCoord(write(t, tc.body)); err == nil {
				t.Fatalf("LoadCoord succeeded: %+v", cfg)
			}
		})
	}
}

func TestLoadCoordNoOwner(t *testing.T) {
	body := mutate(t, validCoord, `class = "owner"`, `class = "agent_ctl"`)
	body = mutate(t, body, `user_login = "owner@example.com"`, `required_tag = "tag:p-ss-agent-ctl"`)
	body = mutate(t, body, `allowed_node_ids = ["node-owner-1", "node-owner-2"]`, `node_id = "node-owner-1"`)
	if _, err := config.LoadCoord(write(t, body)); err == nil {
		t.Fatal("LoadCoord with no owner succeeded")
	}
}

func TestLoadExecValidDefaultsAndRejects(t *testing.T) {
	cfg, err := config.LoadExec(write(t, validExec))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ExpectedCoordTag != "tag:r-ss-coord" || cfg.MaxConcurrentWatches != 4 ||
		cfg.MaxConcurrentSagas != 1 || cfg.SyncIntervalSeconds != 5 ||
		cfg.LeaseSafetyMarginSec != 10 || cfg.ClockDriftMarginSec != 5 || cfg.CoordUseTLS {
		t.Errorf("exec defaults = %+v", cfg)
	}
	cases := []struct{ name, body string }{
		{"unknown key", validExec + "\nbogus = true\n"},
		{"missing coord_addr", mutate(t, validExec, `coord_addr = "ss-coord:443"`, ``)},
		{"coord_addr no port", mutate(t, validExec, `"ss-coord:443"`, `"ss-coord"`)},
		{"coord_addr bad port", mutate(t, validExec, `"ss-coord:443"`, `"ss-coord:0"`)},
		{"wrong coord tag", validExec + "\nexpected_coord_tag = \"tag:p-ss-exec\"\n"},
		{"negative watches", validExec + "\nmax_concurrent_watches = -1\n"},
		{"negative margin", validExec + "\nlease_safety_margin_sec = -10\n"},
		{"missing work_dir", mutate(t, validExec, `work_dir = "/var/lib/slot-sniper-exec/work"`, ``)},
		{"whitespace node pin", validExec + "\nexpected_coord_node_id = \" node-1 \"\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if cfg, err := config.LoadExec(write(t, tc.body)); err == nil {
				t.Fatalf("LoadExec succeeded: %+v", cfg)
			}
		})
	}
}

func TestLoadCtlValidDefaultsAndRejects(t *testing.T) {
	cfg, err := config.LoadCtl(write(t, validCtl))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ExpectedCoordTag != "tag:r-ss-coord" {
		t.Errorf("ctl defaults = %+v", cfg)
	}
	for name, body := range map[string]string{
		"unknown key":     validCtl + "\nprincipals = []\n",
		"wrong coord tag": validCtl + "\nexpected_coord_tag = \"tag:other\"\n",
		"missing state":   mutate(t, validCtl, `tsnet_state_dir = "/home/owner/.local/state/slot-sniper/tsnet"`, ``),
	} {
		t.Run(name, func(t *testing.T) {
			if cfg, err := config.LoadCtl(write(t, body)); err == nil {
				t.Fatalf("LoadCtl succeeded: %+v", cfg)
			}
		})
	}
}

func TestLoadPolicyValidDefaultsHash(t *testing.T) {
	policy, hash, err := config.LoadPolicy(write(t, validPolicy))
	if err != nil {
		t.Fatal(err)
	}
	if hash == "" {
		t.Fatal("empty hash")
	}
	if policy.PartitionTTLSeconds != 180 || policy.VerifyGraceSeconds != 15 ||
		policy.MaxTotalPauseSeconds != 600 || policy.Terms["weversejp"].MaxAgeDays != 30 ||
		policy.Watches[0].PollIntervalSeconds != 10 || policy.Watches[0].MinIntervalSeconds != 5 ||
		policy.Watches[0].QuotaWindowKind != domain.WindowKindUTCDay {
		t.Errorf("policy defaults = %+v watch=%+v", policy, policy.Watches[0])
	}
	again, err := config.CanonicalPolicyHash(policy)
	if err != nil || again != hash {
		t.Errorf("CanonicalPolicyHash = %q, %v; want %q", again, err, hash)
	}
	// Hash is over the defaulted body: an explicitly-defaulted
	// file hashes identically.
	explicit := mutate(t, validPolicy, `default_mode = "ASK"`,
		"default_mode = \"ASK\"\npartition_ttl_seconds = 180\nverify_grace_seconds = 15\nmax_total_pause_seconds = 600")
	_, hash2, err := config.LoadPolicy(write(t, explicit))
	if err != nil || hash2 != hash {
		t.Errorf("explicit-default hash = %q, %v; want %q", hash2, err, hash)
	}
}

func TestLoadPolicyRejects(t *testing.T) {
	cases := []struct{ name, body string }{
		{"unknown top key", validPolicy + "\nbogus = 1\n"},
		{"unknown watch key", mutate(t, validPolicy, `global_quota_cap = 5`, "global_quota_cap = 5\nbogus = 1")},
		{"unknown terms key", mutate(t, validPolicy, `source_url = "https://example.com/terms"`, "source_url = \"https://example.com/terms\"\nbogus = 1")},
		{"unknown executor key", mutate(t, validPolicy, `partition_quota_cap = 3`, "partition_quota_cap = 3\nbogus = 1")},
		{"bad default_mode", mutate(t, validPolicy, `default_mode = "ASK"`, `default_mode = "YOLO"`)},
		{"missing default_mode", mutate(t, validPolicy, `default_mode = "ASK"`, ``)},
		{"literal secret_ref", mutate(t, validPolicy, `secret_ref = "ref:weversejp-main"`, `secret_ref = "hunter2-literal"`)},
		{"mixed wildcard executor accounts", mutate(t, validPolicy, `accounts = ["acc1"]`, `accounts = ["*", "acc1"]`)},
		{"partition quota over global", mutate(t, validPolicy, `partition_quota_cap = 3`, `partition_quota_cap = 6`)},
		{"executor key mismatch", mutate(t, validPolicy, `node_id = "node-exec-1"`, `node_id = "node-other"`)},
		{"watch without terms", mutate(t, validPolicy, `[terms.weversejp]`, `[terms.other]`)},
		{"negative partition ttl", mutate(t, validPolicy, `default_mode = "ASK"`, "default_mode = \"ASK\"\npartition_ttl_seconds = -1")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if policy, hash, err := config.LoadPolicy(write(t, tc.body)); err == nil {
				t.Fatalf("LoadPolicy succeeded: hash=%q policy=%+v", hash, policy)
			}
		})
	}
}

// A literal secret pasted where a SecretRef belongs must not be
// echoed back in the error (decoder errors embed source lines).
func TestLoadPolicyErrorDoesNotEchoSecret(t *testing.T) {
	body := mutate(t, validPolicy, `secret_ref = "ref:weversejp-main"`, `secret_ref = "hunter2-literal-secret"`)
	_, _, err := config.LoadPolicy(write(t, body))
	if err == nil {
		t.Fatal("LoadPolicy succeeded")
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error echoes literal secret: %v", err)
	}
	// Same for a syntax error on a line carrying a secret.
	body = mutate(t, validPolicy, `secret_ref = "ref:weversejp-main"`, `secret_ref = hunter2-literal-secret`)
	_, _, err = config.LoadPolicy(write(t, body))
	if err == nil {
		t.Fatal("LoadPolicy succeeded")
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("syntax error echoes literal secret: %v", err)
	}
}

func TestLoadMissingFileAndEmptyPath(t *testing.T) {
	if _, err := config.LoadCoord(filepath.Join(t.TempDir(), "nope.toml")); err == nil {
		t.Fatal("LoadCoord missing file succeeded")
	}
	if _, err := config.LoadExec(""); err == nil {
		t.Fatal("LoadExec empty path succeeded")
	}
	if _, _, err := config.LoadPolicy("  "); err == nil {
		t.Fatal("LoadPolicy blank path succeeded")
	}
}

func TestValidateZeroValuesFailClosed(t *testing.T) {
	if err := (&config.CoordConfig{}).Validate(); err == nil {
		t.Fatal("zero CoordConfig validated")
	}
	if err := (&config.ExecConfig{}).Validate(); err == nil {
		t.Fatal("zero ExecConfig validated")
	}
	if err := (&config.CtlConfig{}).Validate(); err == nil {
		t.Fatal("zero CtlConfig validated")
	}
	var nilCoord *config.CoordConfig
	if err := nilCoord.Validate(); err == nil {
		t.Fatal("nil CoordConfig validated")
	}
	if _, err := config.CanonicalPolicyHash(nil); err == nil {
		t.Fatal("CanonicalPolicyHash(nil) succeeded")
	}
	if _, err := config.CanonicalPolicyHash(&domain.PolicySpec{}); err == nil {
		t.Fatal("CanonicalPolicyHash(zero policy) succeeded")
	}
}
