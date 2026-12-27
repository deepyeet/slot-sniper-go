package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"slot-sniper/internal/config"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/execnode"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/store"
)

// doctor is the offline audit (PLAN.md Rev 7 T6.1): strict TOML,
// owner binding shape (UserLogin + StableID allowlist,
// "tagged-devices" rejection), O1 UID-collision warning (coord
// data owned by the invoking/agent user => agent ceiling is
// advisory), N13 tsnet_state_dir credential audit (0700, owner,
// no group/other-readable files, contents never read), terms
// freshness, partition quota sum <= global cap, fixture
// provenance report, and DB schema check. It never enrolls,
// never dials, and never creates a database: a missing DB is a
// warning, not something doctor silently initializes. Opening an
// existing DB runs store.Open, which applies pending migrations
// and verifies migration checksums — that is the schema check.
//
// Exit 0 with warnings allowed (prep state is expected to warn:
// hypothesis provenance, UID collision on the Pi); exit 1 on any
// FAIL.
type doctorReport struct {
	out   io.Writer
	fails int
	warns int
}

func (d *doctorReport) pass(format string, args ...any) {
	fmt.Fprintf(d.out, "PASS "+format+"\n", args...)
}
func (d *doctorReport) warn(format string, args ...any) {
	d.warns++
	fmt.Fprintf(d.out, "WARN "+format+"\n", args...)
}
func (d *doctorReport) fail(format string, args ...any) {
	d.fails++
	fmt.Fprintf(d.out, "FAIL "+format+"\n", args...)
}

func runDoctor(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flagSet("doctor", stderr)
	coordConfig := fs.String("coord-config", "", "coordinator config TOML (required)")
	policyPath := fs.String("policy", "", "policy TOML (required)")
	if err := fs.Parse(args); err != nil {
		return exitFor(err, stderr)
	}
	if fs.NArg() != 0 || *coordConfig == "" || *policyPath == "" {
		fmt.Fprintln(stderr, "slot-sniper: doctor --coord-config <toml> --policy <toml>")
		return 2
	}
	d := &doctorReport{out: stdout}
	doctorAudit(ctx, d, *coordConfig, *policyPath, time.Now())
	fmt.Fprintf(stdout, "doctor: %d fail, %d warn\n", d.fails, d.warns)
	if d.fails > 0 {
		return 1
	}
	return 0
}

func doctorAudit(ctx context.Context, d *doctorReport, coordConfigPath, policyPath string, now time.Time) {
	cfg, err := config.LoadCoord(coordConfigPath)
	if err != nil {
		d.fail("coord config strict load: %v", err)
		return
	}
	d.pass("coord config strict TOML + validation (%s)", coordConfigPath)

	policy, policyHash, err := config.LoadPolicy(policyPath)
	if err != nil {
		d.fail("policy strict load: %v", err)
		// Continue with coord-only checks that need no policy.
		doctorPrincipals(d, cfg)
		doctorPathsAndUID(d, cfg)
		doctorTSNetDir(d, cfg)
		return
	}
	d.pass("policy strict TOML + validation (%s, hash %s)", policyPath, shortHash(policyHash))
	if cfg.PolicyPath != "" {
		if absCfg, err1 := filepath.Abs(cfg.PolicyPath); err1 == nil {
			if absPol, err2 := filepath.Abs(policyPath); err2 == nil && absCfg != absPol {
				d.warn("policy path %s differs from coord config policy_path %s; auditing the file given", policyPath, cfg.PolicyPath)
			}
		}
	}

	doctorPrincipals(d, cfg)
	doctorGates(d, cfg)
	doctorPathsAndUID(d, cfg)
	doctorTSNetDir(d, cfg)
	doctorTerms(d, policy, now)
	doctorQuota(d, policy)
	doctorProvenance(d, policy)
	doctorDB(ctx, d, cfg, policyHash)
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12] + "…"
	}
	return h
}

func doctorPrincipals(d *doctorReport, cfg *config.CoordConfig) {
	owners, agents := 0, 0
	for _, p := range cfg.Principals {
		switch p.Class {
		case config.ClassOwner:
			owners++
			// LoadCoord already enforced these; restate as audit
			// evidence so the report stands alone.
			if strings.EqualFold(p.UserLogin, "tagged-devices") {
				d.fail("owner %s: user_login is the tagged-devices synthetic login", p.ID)
			} else if p.UserLogin == "" || len(p.AllowedNodeIDs) == 0 {
				d.fail("owner %s: UserLogin + non-empty StableID allowlist required", p.ID)
			} else {
				d.pass("owner %s: UserLogin set, %d StableID(s) allowlisted, tagged-devices rejected", p.ID, len(p.AllowedNodeIDs))
			}
		case config.ClassAgentCtl:
			agents++
			d.pass("agent_ctl %s: tag %s, exact StableID bound", p.ID, p.RequiredTag)
		}
	}
	if owners == 0 {
		d.fail("no owner principal binding")
	}
	if agents == 0 {
		d.warn("no agent_ctl principal binding (bounded agent ctl disabled)")
	}
}

// doctorPathsAndUID is the O1 check: if coordinator data is owned
// by the invoking (agent) user, the agent ceiling is advisory —
// the agent process can read SQLite/tsnet state directly. Warn,
// never fail: on the Pi this is the known prep posture until the
// owner provisions a dedicated coord user/host.
func doctorPathsAndUID(d *doctorReport, cfg *config.CoordConfig) {
	if v := os.Getenv("TS_AUTHKEY"); v != "" {
		d.warn("TS_AUTHKEY is set in the environment (value not shown); enrollment credentials must not ride in a standing environment")
	}
	euid, haveUID := effectiveUID()
	if !haveUID {
		d.warn("UID collision check not applicable on this platform (no Unix UID); verify coord runs as a dedicated user/host manually (O1)")
		return
	}
	if euid == 0 {
		d.warn("doctor running as root (uid 0); UID collision check is meaningless — re-run as the agent/owner user (O1)")
	}
	for _, item := range []struct{ name, path string }{
		{"data_dir", cfg.DataDir},
		{"db_path", cfg.DBPath},
		{"tsnet_state_dir", cfg.TSNetStateDir},
	} {
		owner, ok := fileOwnerUID(item.path)
		if !ok {
			d.warn("%s %s: does not exist yet (not provisioned); UID collision undetermined", item.name, item.path)
			continue
		}
		if owner == euid {
			d.warn("%s %s owned by invoking uid %d: coordinator/agent UID collision — agent ceiling is advisory until coord runs as a dedicated user or separate host (O1)", item.name, item.path, euid)
		} else {
			d.pass("%s %s owned by uid %d, distinct from invoking uid %d (O1 isolation)", item.name, item.path, owner, euid)
		}
	}
	// Permission shape of data dir / DB file when present.
	if permEnforced() {
		if info, err := os.Stat(cfg.DataDir); err == nil && info.IsDir() {
			if perm := info.Mode().Perm(); perm&0o077 != 0 {
				d.fail("data_dir %s mode %04o, want 0700 (coordinator store, B18)", cfg.DataDir, perm)
			} else {
				d.pass("data_dir mode %04o", info.Mode().Perm())
			}
		}
		if info, err := os.Stat(cfg.DBPath); err == nil && info.Mode().IsRegular() {
			if perm := info.Mode().Perm(); perm != 0o600 {
				d.fail("db_path %s mode %04o, want 0600", cfg.DBPath, perm)
			} else {
				d.pass("db_path mode 0600")
			}
		}
	}
}

// doctorTSNetDir audits tsnet_state_dir as a credential (N13):
// directory (not symlink), 0700, and no group/other-accessible
// entries inside. Contents are never read; names+modes only.
func doctorTSNetDir(d *doctorReport, cfg *config.CoordConfig) {
	dir := cfg.TSNetStateDir
	info, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			d.warn("tsnet_state_dir %s does not exist (not enrolled; prep posture)", dir)
		} else {
			d.fail("tsnet_state_dir %s: cannot stat: %v", dir, err)
		}
		return
	}
	if info.Mode()&os.ModeSymlink != 0 {
		d.fail("tsnet_state_dir %s is a symlink; credential dir must be a real directory (N13)", dir)
		return
	}
	if !info.IsDir() {
		d.fail("tsnet_state_dir %s is not a directory (N13)", dir)
		return
	}
	if permEnforced() {
		if perm := info.Mode().Perm(); perm != 0o700 {
			d.fail("tsnet_state_dir %s mode %04o, want 0700 (node private key, N13)", dir, perm)
		} else {
			d.pass("tsnet_state_dir mode 0700 (credential dir, N13)")
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			d.warn("tsnet_state_dir %s: cannot list entries (owned by another user?): %v", dir, err)
			return
		}
		bad := 0
		for _, e := range entries {
			fi, err := e.Info()
			if err != nil {
				continue
			}
			if fi.Mode().Perm()&0o077 != 0 {
				bad++
				d.fail("tsnet_state_dir entry %s mode %04o, want owner-only (N13)", e.Name(), fi.Mode().Perm())
			}
		}
		if bad == 0 {
			d.pass("tsnet_state_dir entries owner-only (%d entries, contents not read)", len(entries))
		}
	} else {
		d.warn("tsnet_state_dir permission audit not applicable on this platform; verify user-only DACL manually (N13)")
	}
}

func doctorTerms(d *doctorReport, policy *domain.PolicySpec, now time.Time) {
	providers := make([]string, 0, len(policy.Terms))
	for p := range policy.Terms {
		providers = append(providers, p)
	}
	sort.Strings(providers)
	if len(providers) == 0 {
		d.warn("policy has no terms records")
		return
	}
	for _, p := range providers {
		t := policy.Terms[p]
		switch {
		case t.Posture != domain.TermsClear:
			d.warn("terms[%s] posture %s (not clear); provider capped until owner review", p, t.Posture)
		case t.ReviewedAt.After(now):
			d.warn("terms[%s] reviewed_at %s is in the future", p, t.ReviewedAt.Format("2006-01-02"))
		case now.After(t.ReviewedAt.AddDate(0, 0, t.MaxAgeDays)):
			d.warn("terms[%s] stale: reviewed %s, max age %dd; re-read terms before live use",
				p, t.ReviewedAt.Format("2006-01-02"), t.MaxAgeDays)
		default:
			d.pass("terms[%s] clear, reviewed %s (max age %dd)", p, t.ReviewedAt.Format("2006-01-02"), t.MaxAgeDays)
		}
	}
}

// doctorQuota restates the partition-quota invariant explicitly:
// per watch, sum of PartitionQuotaCap over eligible executors
// (account match/wildcard + provider) must be <= GlobalQuotaCap
// when the cap is set. Policy Validate enforces it; doctor shows
// the arithmetic.
func doctorQuota(d *doctorReport, policy *domain.PolicySpec) {
	for _, w := range policy.Watches {
		if w.GlobalQuotaCap <= 0 {
			d.warn("watch %s global_quota_cap unset (unlimited); partition quota sum unchecked", w.WatchID)
			continue
		}
		var sum int64
		for _, exec := range policy.Executors {
			if !contains(exec.Providers, w.Provider) {
				continue
			}
			if !(len(exec.Accounts) == 1 && exec.Accounts[0] == "*") && !contains(exec.Accounts, w.AccountID) {
				continue
			}
			sum += exec.PartitionQuotaCap
		}
		if sum > w.GlobalQuotaCap {
			d.fail("watch %s partition quota sum %d > global cap %d", w.WatchID, sum, w.GlobalQuotaCap)
		} else {
			d.pass("watch %s partition quota sum %d <= global cap %d", w.WatchID, sum, w.GlobalQuotaCap)
		}
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// doctorProvenance reports fixture provenance per provider in the
// policy (via execnode's catalog; cli cannot import providers).
// Hypothesis/bundle specs are WARN (blocked, prep posture), an
// unknown provider is FAIL (no executor could ever serve it).
func doctorProvenance(d *doctorReport, policy *domain.PolicySpec) {
	catalog := map[string]execnode.ProviderInfo{}
	for _, info := range execnode.ProviderCatalog() {
		catalog[info.Name] = info
	}
	seen := map[string]bool{}
	var names []string
	for _, w := range policy.Watches {
		if !seen[w.Provider] {
			seen[w.Provider] = true
			names = append(names, w.Provider)
		}
	}
	for p := range policy.Terms {
		if !seen[p] {
			seen[p] = true
			names = append(names, p)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		info, ok := catalog[name]
		if !ok {
			d.fail("provider %s in policy has no assembled provider (unknown provider)", name)
			continue
		}
		verified, blocked := 0, 0
		for _, spec := range info.Specs {
			if spec.Provenance == domain.ProvenanceFixtureVerified {
				verified++
			} else {
				blocked++
			}
		}
		if blocked > 0 {
			d.warn("provider %s provenance: %d/%d endpoint specs fixture-verified, %d hypothesis/bundle (live requests blocked, alert_only=%v)",
				name, verified, len(info.Specs), blocked, info.AlertOnly)
		} else {
			d.pass("provider %s provenance: all %d endpoint specs fixture-verified", name, len(info.Specs))
		}
	}
}

// doctorDB is the schema check: only when the DB already exists.
// store.Open verifies migration checksums (fails closed on a
// schema this binary does not embed) and applies pending
// migrations. Doctor never creates the DB.
func doctorDB(ctx context.Context, d *doctorReport, cfg *config.CoordConfig, policyHash string) {
	info, err := os.Stat(cfg.DBPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			d.warn("db_path %s does not exist (schema check skipped; doctor does not initialize a database)", cfg.DBPath)
		} else {
			d.fail("db_path %s: stat: %v", cfg.DBPath, err)
		}
		return
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		d.fail("db_path %s is not a non-empty regular file (schema check impossible)", cfg.DBPath)
		return
	}
	st, err := store.Open(ctx, cfg.DBPath, domain.RealClock{}, domain.NewRealMonotonicClock(),
		store.NewSystemClockSyncChecker(), cfg.Retention, store.TTLConfig{}, obs.NewMetrics(nil))
	if err != nil {
		d.fail("db schema check (store.Open/migration checksum): %v", err)
		return
	}
	defer func() { _ = st.Close() }()
	d.pass("db schema check: store.Open + migration checksums ok")
	version, _, activeHash, _, err := st.GetActivePolicy(ctx)
	if errors.Is(err, store.ErrNoActivePolicy) {
		d.warn("db has no active policy yet (coord will bootstrap from policy_path on first start)")
		return
	}
	if err != nil {
		d.warn("db active policy unreadable: %v", err)
		return
	}
	if version == 0 {
		d.warn("db has no active policy yet (coord will bootstrap from policy_path on first start)")
	} else if activeHash != policyHash {
		d.warn("db active policy v%d hash %s differs from audited policy file hash %s (file not yet applied, or DB moved on)",
			version, shortHash(activeHash), shortHash(policyHash))
	} else {
		d.pass("db active policy v%d matches audited policy file", version)
	}
}
