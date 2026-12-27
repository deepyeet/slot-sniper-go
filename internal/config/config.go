// Package config is the strict TOML loader for the coordinator,
// executor, and control-client configuration files and the owner
// policy file (PLAN.md Rev 7 task T0.3; B6, B11, B19, R4-1).
//
// Every loader fails closed in three stages, in order:
//
//  1. Strict decode: any key not consumed by the target struct
//     (len(md.Undecoded()) > 0) is an error, so a typo'd key can
//     never silently fall back to a default. Closed domain enums
//     and SecretRef reject unknown/literal values during decode
//     via UnmarshalText.
//  2. Defaults: only zero-valued fields with a plan default are
//     filled. An explicit non-zero value — including an invalid
//     negative TTL — is preserved so stage 3 rejects it instead of
//     a default masking the misconfiguration. (An explicit zero is
//     indistinguishable from unset in TOML-into-struct decoding and
//     takes the default; that is the contract, matching
//     domain.ApplyPolicyDefaults.)
//  3. Validate: the fully-defaulted value must pass Validate()
//     before the loader returns it. There is no path that returns
//     an unvalidated config.
//
// Error strings name field paths and key names but never echo
// field values: a policy file can contain a literal secret pasted
// where a SecretRef belongs, and that text must not ride into
// logs via an error. For the same reason decoder errors are
// reduced to message + line/column — BurntSushi's ParseError
// formatting includes the offending source line.
//
// The loaders are pure file reads: they do not check that paths
// exist, create directories, or audit permissions. That is the
// doctor/assembly layer's job (O1, N13).
package config

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"slot-sniper/internal/domain"
)

// PrincipalBinding is a static identity binding for the "owner"
// and "agent_ctl" classes ONLY (R3-5). Executor bindings have a
// single authority — domain.PolicySpec.Executors / the SQLite
// executors table — so class "executor" here is rejected.
//
// Owner: an untagged user device. UserLogin is required and must
// not be "tagged-devices" (the synthetic login Tailscale reports
// for tagged nodes, O9); RequiredTag and NodeID must be empty;
// AllowedNodeIDs is a required non-empty StableID allowlist, so
// possession of the owner's login alone is never sufficient.
//
// AgentCtl: a tagged node. RequiredTag must be exactly
// "tag:p-ss-agent-ctl", NodeID is the required exact StableID, and
// UserLogin and AllowedNodeIDs must be empty.
type PrincipalBinding struct {
	ID             string   `toml:"id" json:"id"`
	Class          string   `toml:"class" json:"class"` // "owner" | "agent_ctl"
	UserLogin      string   `toml:"user_login,omitempty" json:"user_login,omitempty"`
	RequiredTag    string   `toml:"required_tag,omitempty" json:"required_tag,omitempty"`
	NodeID         string   `toml:"node_id,omitempty" json:"node_id,omitempty"`
	AllowedNodeIDs []string `toml:"allowed_node_ids,omitempty" json:"allowed_node_ids,omitempty"`
	Accounts       []string `toml:"accounts" json:"accounts"` // [] == none; ["*"] == sole wildcard
}

// Principal classes accepted in CoordConfig.Principals.
const (
	ClassOwner    = "owner"
	ClassAgentCtl = "agent_ctl"
)

// RequiredAgentCtlTag is the only tag an agent_ctl binding may
// require; anything else would widen the bounded-agent ceiling.
const RequiredAgentCtlTag = "tag:p-ss-agent-ctl"

// CodeRelaySourceNone is the only code_relay_source value with
// an implementation today: no mailbox source, relay fails
// closed needs_code. See CoordConfig.CodeRelaySource.
const CodeRelaySourceNone = "none"

// ExpectedCoordTagValue is the only coordinator tag a client may
// expect (O7). A different value would let an impostor node pass
// the mutual-WhoIs check, so it is not configurable in effect:
// the field exists for explicitness and defaults to this.
const ExpectedCoordTagValue = "tag:r-ss-coord"

// CoordConfig is the coordinator's static configuration.
type CoordConfig struct {
	DataDir              string `toml:"data_dir"`
	DBPath               string `toml:"db_path"`
	TSNetHostname        string `toml:"tsnet_hostname"`
	TSNetStateDir        string `toml:"tsnet_state_dir"`
	ListenAddr           string `toml:"listen_addr"` // default ":443" (plain WireGuard unless UseTLS=true)
	UseTLS               bool   `toml:"use_tls"`     // default false (O8/R3-8)
	PolicyPath           string `toml:"policy_path"`
	PollLeaseTTLSeconds  int    `toml:"poll_lease_ttl_seconds"`  // default 30
	SagaLeaseTTLSeconds  int    `toml:"saga_lease_ttl_seconds"`  // default 60
	ApprovalTTLSeconds   int    `toml:"approval_ttl_seconds"`    // default 300
	TokenTTLSeconds      int    `toml:"token_ttl_seconds"`       // default 300
	BudgetReserveTTLSecs int    `toml:"budget_reserve_ttl_secs"` // default 300
	// CodeRelaySource gates the coordinator-tier email-code
	// relay mailbox source (route #43, docs/EXAMPLE_CAFE.md).
	// The only accepted values today are "" and "none": no
	// real mailbox source exists yet (the agent mailbox is
	// readable only from the agent VM and its connector
	// redacts verification codes), so any other value is a
	// config error rather than fake wiring. With "none" the
	// relay fails closed typed needs_code.
	CodeRelaySource   string                 `toml:"code_relay_source,omitempty"`
	WebhookURL        string                 `toml:"webhook_url,omitempty"`
	WebhookAllowHosts []string               `toml:"webhook_allow_hosts,omitempty"`
	Principals        []PrincipalBinding     `toml:"principals"`
	Retention         domain.RetentionConfig `toml:"retention"`
}

// ExecConfig is an executor node's static configuration.
type ExecConfig struct {
	CoordAddr            string `toml:"coord_addr"`                       // tailnet host:port e.g. "ss-coord:443" (plain WireGuard AEAD, O8/R3-8)
	CoordUseTLS          bool   `toml:"coord_use_tls"`                    // default false (O8)
	ExpectedCoordTag     string `toml:"expected_coord_tag"`               // default "tag:r-ss-coord" (O7)
	ExpectedCoordNodeID  string `toml:"expected_coord_node_id,omitempty"` // optional pinned coordinator StableID (O7)
	TSNetHostname        string `toml:"tsnet_hostname"`
	TSNetStateDir        string `toml:"tsnet_state_dir"` // credential dir (N13)
	WorkDir              string `toml:"work_dir"`
	BrowserBin           string `toml:"browser_bin,omitempty"`
	Headless             bool   `toml:"headless"`
	MaxConcurrentWatches int    `toml:"max_concurrent_watches"`  // default 4 (R3-3)
	MaxConcurrentSagas   int    `toml:"max_concurrent_sagas"`    // default 1 (R3-3)
	SyncIntervalSeconds  int    `toml:"sync_interval_seconds"`   // default 5
	LeaseSafetyMarginSec int    `toml:"lease_safety_margin_sec"` // default 10
	ClockDriftMarginSec  int    `toml:"clock_drift_margin_sec"`  // default 5
	EnableTakeoverUI     bool   `toml:"enable_takeover_ui"`      // local host display capability (N11)
}

// CtlConfig is a control client's static configuration. The
// client's own identity (owner untagged device vs agent_ctl
// tagged node) is established by its tailnet node, not by this
// file; the coordinator resolves it against PrincipalBindings.
type CtlConfig struct {
	CoordAddr           string `toml:"coord_addr"`
	CoordUseTLS         bool   `toml:"coord_use_tls"`
	ExpectedCoordTag    string `toml:"expected_coord_tag"` // default "tag:r-ss-coord" (O7)
	ExpectedCoordNodeID string `toml:"expected_coord_node_id,omitempty"`
	TSNetHostname       string `toml:"tsnet_hostname"`
	TSNetStateDir       string `toml:"tsnet_state_dir"`
}

// LoadCoord reads, strictly decodes, defaults, and validates a
// coordinator config file.
func LoadCoord(path string) (*CoordConfig, error) {
	var cfg CoordConfig
	if err := decodeStrict(path, &cfg); err != nil {
		return nil, err
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// LoadExec reads, strictly decodes, defaults, and validates an
// executor config file.
func LoadExec(path string) (*ExecConfig, error) {
	var cfg ExecConfig
	if err := decodeStrict(path, &cfg); err != nil {
		return nil, err
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// LoadCtl reads, strictly decodes, defaults, and validates a
// control-client config file.
func LoadCtl(path string) (*CtlConfig, error) {
	var cfg CtlConfig
	if err := decodeStrict(path, &cfg); err != nil {
		return nil, err
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *CoordConfig) applyDefaults() {
	if c.ListenAddr == "" {
		c.ListenAddr = ":443"
	}
	if c.PollLeaseTTLSeconds == 0 {
		c.PollLeaseTTLSeconds = 30
	}
	if c.SagaLeaseTTLSeconds == 0 {
		c.SagaLeaseTTLSeconds = 60
	}
	if c.ApprovalTTLSeconds == 0 {
		c.ApprovalTTLSeconds = 300
	}
	if c.TokenTTLSeconds == 0 {
		c.TokenTTLSeconds = 300
	}
	if c.BudgetReserveTTLSecs == 0 {
		c.BudgetReserveTTLSecs = 300
	}
	domain.ApplyRetentionDefaults(&c.Retention)
}

func (c *ExecConfig) applyDefaults() {
	if c.ExpectedCoordTag == "" {
		c.ExpectedCoordTag = ExpectedCoordTagValue
	}
	if c.MaxConcurrentWatches == 0 {
		c.MaxConcurrentWatches = 4
	}
	if c.MaxConcurrentSagas == 0 {
		c.MaxConcurrentSagas = 1
	}
	if c.SyncIntervalSeconds == 0 {
		c.SyncIntervalSeconds = 5
	}
	if c.LeaseSafetyMarginSec == 0 {
		c.LeaseSafetyMarginSec = 10
	}
	if c.ClockDriftMarginSec == 0 {
		c.ClockDriftMarginSec = 5
	}
}

func (c *CtlConfig) applyDefaults() {
	if c.ExpectedCoordTag == "" {
		c.ExpectedCoordTag = ExpectedCoordTagValue
	}
}

// decodeStrict reads path and TOML-decodes it into v, rejecting
// any key the target struct did not consume. v must be a pointer
// to a struct (or to domain.PolicySpec).
func decodeStrict(path string, v any) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("config: path must be non-empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("config: read %s: %w", path, err)
	}
	md, err := toml.Decode(string(data), v)
	if err != nil {
		return decodeError(path, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, 0, len(undecoded))
		for _, k := range undecoded {
			keys = append(keys, k.String())
		}
		sort.Strings(keys)
		return fmt.Errorf("config: %s: unknown key(s): %s", path, strings.Join(keys, ", "))
	}
	return nil
}

// decodeError reduces a decoder error to a form safe to log: for
// a toml.ParseError only the short message and position are kept
// (the full formatting embeds the offending source line, which
// may be a literal secret pasted in place of a SecretRef). Other
// errors (e.g. from a domain UnmarshalText) are already
// value-free by domain's contract and are wrapped as-is.
func decodeError(path string, err error) error {
	var perr toml.ParseError
	if errors.As(err, &perr) {
		msg := perr.Message
		if msg == "" {
			msg = "invalid TOML"
		}
		if perr.Position.Line > 0 {
			return fmt.Errorf("config: %s:%d:%d: %s", path, perr.Position.Line, perr.Position.Col, msg)
		}
		return fmt.Errorf("config: %s: %s", path, msg)
	}
	return fmt.Errorf("config: %s: %w", path, err)
}
