package config

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"slot-sniper/internal/domain"
)

// Validate reports whether c is a coherent coordinator config.
// It does not apply defaults and does not mutate c: LoadCoord
// defaults first, so a hand-built zero CoordConfig fails closed
// here instead of silently acquiring defaults. Error strings
// name field paths only, never values.
func (c *CoordConfig) Validate() error {
	if c == nil {
		return invalidf("coord config is nil")
	}
	for _, f := range []struct{ name, value string }{
		{"data_dir", c.DataDir},
		{"db_path", c.DBPath},
		{"tsnet_state_dir", c.TSNetStateDir},
		{"policy_path", c.PolicyPath},
	} {
		if err := requirePath(f.name, f.value); err != nil {
			return err
		}
	}
	if err := requireHostname("tsnet_hostname", c.TSNetHostname); err != nil {
		return err
	}
	if err := requireListenAddr("listen_addr", c.ListenAddr); err != nil {
		return err
	}
	for _, f := range []struct {
		name  string
		value int
	}{
		{"poll_lease_ttl_seconds", c.PollLeaseTTLSeconds},
		{"saga_lease_ttl_seconds", c.SagaLeaseTTLSeconds},
		{"approval_ttl_seconds", c.ApprovalTTLSeconds},
		{"token_ttl_seconds", c.TokenTTLSeconds},
		{"budget_reserve_ttl_secs", c.BudgetReserveTTLSecs},
	} {
		if f.value <= 0 {
			return invalidf("%s must be positive", f.name)
		}
	}
	if c.CodeRelaySource != "" && c.CodeRelaySource != CodeRelaySourceNone {
		// No real mailbox source is implemented; accepting a
		// named source here would fake live wiring. The relay
		// stays fail-closed needs_code until a source design
		// lands (docs/EXAMPLE_CAFE.md).
		return invalidf("code_relay_source must be %q (no mailbox source implemented)", CodeRelaySourceNone)
	}
	if err := validateWebhook(c.WebhookURL, c.WebhookAllowHosts); err != nil {
		return err
	}
	if c.WebhookHMACSecretFile != "" {
		if c.WebhookURL == "" {
			return invalidf("webhook_hmac_secret_file set without webhook_url")
		}
		if err := requirePath("webhook_hmac_secret_file", c.WebhookHMACSecretFile); err != nil {
			return err
		}
	}
	if c.AIHarnessCostCapMinor < 0 {
		return invalidf("ai_harness_cost_cap_minor must be non-negative")
	}
	if c.AIHarnessEndpoint != "" {
		u, err := url.Parse(c.AIHarnessEndpoint)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return invalidf("ai_harness_endpoint must be an https URL without userinfo")
		}
		if c.AIHarnessCostCapMinor <= 0 {
			return invalidf("ai_harness_endpoint requires positive ai_harness_cost_cap_minor (OD-2)")
		}
	}
	if err := c.Retention.Validate(); err != nil {
		return err
	}
	if len(c.GateRoutes) > 0 {
		if err := domain.ValidateGateRoutes(c.GateRoutes); err != nil {
			return invalidf("gate_routes: %v", err)
		}
	}
	return validatePrincipals(c.Principals)
}

// Validate reports whether c is a coherent executor config. It
// does not apply defaults and does not mutate c.
func (c *ExecConfig) Validate() error {
	if c == nil {
		return invalidf("exec config is nil")
	}
	if err := requireHostPort("coord_addr", c.CoordAddr); err != nil {
		return err
	}
	if err := requireCoordTag(c.ExpectedCoordTag); err != nil {
		return err
	}
	if err := optionalID("expected_coord_node_id", c.ExpectedCoordNodeID); err != nil {
		return err
	}
	if err := requireHostname("tsnet_hostname", c.TSNetHostname); err != nil {
		return err
	}
	if err := requirePath("tsnet_state_dir", c.TSNetStateDir); err != nil {
		return err
	}
	if err := requirePath("work_dir", c.WorkDir); err != nil {
		return err
	}
	if c.BrowserBin != "" {
		if err := requirePath("browser_bin", c.BrowserBin); err != nil {
			return err
		}
	}
	for _, f := range []struct {
		name  string
		value int
	}{
		{"max_concurrent_watches", c.MaxConcurrentWatches},
		{"max_concurrent_sagas", c.MaxConcurrentSagas},
		{"sync_interval_seconds", c.SyncIntervalSeconds},
		{"lease_safety_margin_sec", c.LeaseSafetyMarginSec},
		{"clock_drift_margin_sec", c.ClockDriftMarginSec},
	} {
		if f.value <= 0 {
			return invalidf("%s must be positive", f.name)
		}
	}
	return nil
}

// Validate reports whether c is a coherent control-client
// config. It does not apply defaults and does not mutate c.
func (c *CtlConfig) Validate() error {
	if c == nil {
		return invalidf("ctl config is nil")
	}
	if err := requireHostPort("coord_addr", c.CoordAddr); err != nil {
		return err
	}
	if err := requireCoordTag(c.ExpectedCoordTag); err != nil {
		return err
	}
	if err := optionalID("expected_coord_node_id", c.ExpectedCoordNodeID); err != nil {
		return err
	}
	if err := requireHostname("tsnet_hostname", c.TSNetHostname); err != nil {
		return err
	}
	return requirePath("tsnet_state_dir", c.TSNetStateDir)
}

// Validate reports whether b is a coherent static principal
// binding. Cross-binding rules (unique IDs, at least one owner)
// live in validatePrincipals.
func (b PrincipalBinding) Validate() error {
	if err := requireID("principals.id", b.ID); err != nil {
		return err
	}
	if err := validateAccounts("principals.accounts", b.Accounts); err != nil {
		return err
	}
	switch b.Class {
	case ClassOwner:
		if b.ResponderClass != "" || len(b.GateTypes) != 0 || b.BearerSHA256 != "" || b.BearerPrevSHA256 != "" {
			return invalidf("principals gate responder fields must be empty for owner")
		}
		if b.RequiredTag != "" {
			return invalidf("principals.required_tag must be empty for owner")
		}
		if b.NodeID != "" {
			return invalidf("principals.node_id must be empty for owner (use allowed_node_ids)")
		}
		if strings.TrimSpace(b.UserLogin) == "" {
			return invalidf("principals.user_login is required for owner")
		}
		if b.UserLogin != strings.TrimSpace(b.UserLogin) || strings.ContainsAny(b.UserLogin, " \t\r\n\x00") {
			return invalidf("principals.user_login must not contain whitespace")
		}
		// O9: "tagged-devices" is the synthetic login reported
		// for tagged nodes; accepting it would let any tagged
		// node match the owner binding.
		if strings.EqualFold(b.UserLogin, "tagged-devices") {
			return invalidf("principals.user_login must not be the tagged-devices synthetic login")
		}
		if len(b.AllowedNodeIDs) == 0 {
			return invalidf("principals.allowed_node_ids is required non-empty for owner")
		}
		return validateIDList("principals.allowed_node_ids", b.AllowedNodeIDs)
	case ClassAgentCtl:
		if b.ResponderClass != "" || len(b.GateTypes) != 0 || b.BearerSHA256 != "" || b.BearerPrevSHA256 != "" {
			return invalidf("principals gate responder fields must be empty for agent_ctl")
		}
		if b.UserLogin != "" {
			return invalidf("principals.user_login must be empty for agent_ctl")
		}
		if len(b.AllowedNodeIDs) != 0 {
			return invalidf("principals.allowed_node_ids must be empty for agent_ctl (use node_id)")
		}
		if b.RequiredTag != RequiredAgentCtlTag {
			return invalidf("principals.required_tag must be %q for agent_ctl", RequiredAgentCtlTag)
		}
		return requireID("principals.node_id", b.NodeID)
	case ClassGateResponder:
		if b.UserLogin != "" {
			return invalidf("principals.user_login must be empty for gate_responder")
		}
		if len(b.AllowedNodeIDs) != 0 {
			return invalidf("principals.allowed_node_ids must be empty for gate_responder (use node_id)")
		}
		if b.RequiredTag != RequiredGateResponderTag {
			return invalidf("principals.required_tag must be %q for gate_responder", RequiredGateResponderTag)
		}
		if err := requireID("principals.node_id", b.NodeID); err != nil {
			return err
		}
		rc := domain.ResponderClass(b.ResponderClass)
		if !rc.IsPull() {
			return invalidf("principals.responder_class must be a pull class for gate_responder")
		}
		if len(b.GateTypes) == 0 {
			return invalidf("principals.gate_types is required non-empty for gate_responder")
		}
		seen := map[string]bool{}
		for _, gt := range b.GateTypes {
			t := domain.GateType(gt)
			if err := t.Validate(); err != nil {
				return invalidf("principals.gate_types: %v", err)
			}
			if seen[gt] {
				return invalidf("principals.gate_types contains a duplicate entry")
			}
			seen[gt] = true
			if domain.FloorFor(t) != domain.FloorScopedPrincipal {
				return invalidf("principals.gate_types %q is not scoped-principal floor; pull responders cannot be scoped to it", gt)
			}
			if !domain.ResponderCanFloor(rc, domain.FloorScopedPrincipal) {
				return invalidf("principals.responder_class cannot answer scoped-principal floor")
			}
		}
		if !validSHA256Hex(b.BearerSHA256) {
			return invalidf("principals.bearer_sha256 must be 64 lowercase hex chars")
		}
		if (b.BearerPrevSHA256 == "") != (b.BearerPrevExpiresMS == 0) {
			return invalidf("principals.bearer_prev_sha256 and bearer_prev_expires_ms must be set together")
		}
		if b.BearerPrevSHA256 != "" && !validSHA256Hex(b.BearerPrevSHA256) {
			return invalidf("principals.bearer_prev_sha256 must be 64 lowercase hex chars")
		}
		if b.BearerPrevExpiresMS < 0 {
			return invalidf("principals.bearer_prev_expires_ms must be non-negative")
		}
		return nil
	default:
		// Includes class "executor": executor identity has a
		// single authority in PolicySpec.Executors (R3-5), and a
		// second static binding here could diverge from it.
		return invalidf("principals.class must be %q, %q or %q", ClassOwner, ClassAgentCtl, ClassGateResponder)
	}
}

func validatePrincipals(principals []PrincipalBinding) error {
	ids := make(map[string]bool, len(principals))
	agentNodeIDs := make(map[string]bool)
	owners := 0
	for i := range principals {
		b := &principals[i]
		if err := b.Validate(); err != nil {
			return err
		}
		if ids[b.ID] {
			return invalidf("principals[%d].id duplicates another principal", i)
		}
		ids[b.ID] = true
		switch b.Class {
		case ClassOwner:
			owners++
		case ClassAgentCtl:
			if agentNodeIDs[b.NodeID] {
				return invalidf("principals[%d].node_id duplicates another agent_ctl binding", i)
			}
			agentNodeIDs[b.NodeID] = true
		case ClassGateResponder:
			if agentNodeIDs[b.NodeID] {
				return invalidf("principals[%d].node_id duplicates another tagged binding", i)
			}
			agentNodeIDs[b.NodeID] = true
		}
	}
	// A coordinator with no owner binding is unadministrable and
	// almost certainly a truncated config; fail closed at load
	// rather than at first ctl attempt.
	if owners == 0 {
		return invalidf("principals must contain at least one owner binding")
	}
	return nil
}

// validateWebhook enforces the pair as a unit: a webhook URL
// without an allowlist is an SSRF-shaped hole, an allowlist
// without a URL is dead config that misleads the operator, and
// the URL's host must be on the list. HTTPS only, no userinfo:
// the payload can carry run/account identifiers.
func validateWebhook(rawURL string, allowHosts []string) error {
	if rawURL == "" && len(allowHosts) == 0 {
		return nil
	}
	if rawURL == "" {
		return invalidf("webhook_allow_hosts set without webhook_url")
	}
	if len(allowHosts) == 0 {
		return invalidf("webhook_url requires non-empty webhook_allow_hosts")
	}
	seen := make(map[string]bool, len(allowHosts))
	for _, h := range allowHosts {
		if err := requireHostname("webhook_allow_hosts", h); err != nil {
			return err
		}
		lower := strings.ToLower(h)
		if seen[lower] {
			return invalidf("webhook_allow_hosts contains a duplicate entry")
		}
		seen[lower] = true
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return invalidf("webhook_url must be an https URL without userinfo")
	}
	if !seen[strings.ToLower(u.Hostname())] {
		return invalidf("webhook_url host is not in webhook_allow_hosts")
	}
	return nil
}

func invalidf(format string, args ...any) error {
	return fmt.Errorf("config: invalid: "+format, args...)
}

// requirePath checks a filesystem path is present and free of
// NUL/edge whitespace. Existence and permissions are not checked
// here (doctor/assembly own that).
func requirePath(name, value string) error {
	if strings.TrimSpace(value) == "" {
		return invalidf("%s is required", name)
	}
	if value != strings.TrimSpace(value) || strings.ContainsRune(value, '\x00') {
		return invalidf("%s must not contain NUL or edge whitespace", name)
	}
	return nil
}

// requireID checks an opaque identifier (StableID, principal ID)
// is present and whitespace-free. The exact StableID alphabet is
// Tailscale's to define; this only rejects shapes that can never
// match a WhoIs result.
func requireID(name, value string) error {
	if value == "" {
		return invalidf("%s is required", name)
	}
	if strings.ContainsAny(value, " \t\r\n\x00") {
		return invalidf("%s must not contain whitespace", name)
	}
	return nil
}

func optionalID(name, value string) error {
	if value == "" {
		return nil
	}
	return requireID(name, value)
}

func validateIDList(name string, list []string) error {
	seen := make(map[string]bool, len(list))
	for _, id := range list {
		if err := requireID(name, id); err != nil {
			return err
		}
		if seen[id] {
			return invalidf("%s contains a duplicate entry", name)
		}
		seen[id] = true
	}
	return nil
}

// validateAccounts mirrors domain's account-list contract: empty
// entries and duplicates are rejected, and "*" is valid only as
// the sole entry (a mixed ["*", "acc1"] list is ambiguous about
// whether the wildcard was intentional).
func validateAccounts(name string, accounts []string) error {
	seen := make(map[string]bool, len(accounts))
	for _, a := range accounts {
		if a == "" || strings.ContainsAny(a, " \t\r\n\x00") {
			return invalidf("%s entries must be non-empty and whitespace-free", name)
		}
		if seen[a] {
			return invalidf("%s contains a duplicate entry", name)
		}
		seen[a] = true
	}
	if seen["*"] && len(accounts) != 1 {
		return invalidf("%s wildcard must be the sole entry", name)
	}
	return nil
}

func requireCoordTag(tag string) error {
	if tag != ExpectedCoordTagValue {
		return invalidf("expected_coord_tag must be %q", ExpectedCoordTagValue)
	}
	return nil
}

// requireHostname checks a bare DNS hostname (one or more
// labels). IP literals are rejected: tsnet hostnames and webhook
// allowlist entries are names, and an IP here would bypass the
// name-based checks downstream.
func requireHostname(name, value string) error {
	if value == "" || len(value) > 253 {
		return invalidf("%s must be a valid hostname", name)
	}
	if net.ParseIP(value) != nil {
		return invalidf("%s must be a hostname, not an IP literal", name)
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return invalidf("%s must be a valid hostname", name)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return invalidf("%s must be a valid hostname", name)
			}
		}
	}
	return nil
}

// requireHostPort checks a host:port dial address with a numeric
// port in range. The host may be a tailnet name or an IP.
func requireHostPort(name, value string) error {
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" {
		return invalidf("%s must be host:port", name)
	}
	if err := requirePort(name, port); err != nil {
		return err
	}
	if net.ParseIP(host) == nil {
		return requireHostname(name, host)
	}
	return nil
}

// requireListenAddr is requireHostPort with an optionally empty
// host (":443" listens on all tailnet interfaces).
func requireListenAddr(name, value string) error {
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		return invalidf("%s must be [host]:port", name)
	}
	if err := requirePort(name, port); err != nil {
		return err
	}
	if host == "" || net.ParseIP(host) != nil {
		return nil
	}
	return requireHostname(name, host)
}

func requirePort(name, port string) error {
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return invalidf("%s port must be numeric in 1..65535", name)
	}
	return nil
}

func validSHA256Hex(s string) bool {
	if len(s) != 64 || s != strings.ToLower(s) {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32
}
