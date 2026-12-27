// Package tsnettransport is the build-tag-guarded tsnet adapter
// (PLAN.md Rev 7, T2.3; B7, O7, O8, O9, N12, N13). It implements
// transport.ServerTransport (coordinator) and
// transport.ClientTransport (executor/ctl) over plain tsnet.Listen /
// tsnet Dial on the WireGuard data plane, with mutual WhoIs identity:
// the coordinator resolves every caller via WhoIs, and clients verify
// the coordinator's tag:r-ss-coord (plus optional pinned StableID)
// inside DialContext before any request bytes are sent (O7).
//
// Enrollment safety is the point of the build-tag split:
//
//   - Default prep builds (!live_tsnet) contain no tailscale.com
//     import at all. NewServerTransport / NewClientTransport fail
//     closed with ErrLiveEnrollmentDisabled before touching the
//     filesystem, the environment, or any network. Prep code cannot
//     enroll a node, generate an auth key, or modify ACLs, by
//     construction rather than by convention.
//   - Live builds (-tags=live_tsnet, guard_live.go) still refuse to
//     start when the state dir has no existing node state
//     (tailscaled.state) unless Config.AllowEnroll is explicitly
//     true (the CLI --enroll flag), and reject enrollment-credential
//     environment (TS_AUTHKEY and its TS_AUTH_KEY alias, plus the
//     OAuth/WIF names newer tsnet reads) unless AllowEnroll is set.
//     TSNET_FORCE_LOGIN and TS_CONTROL_URL are refused
//     unconditionally: they force re-login / repoint the control
//     plane and have no Config counterpart. The guard re-runs at
//     bring-up (ensureUp), because tsnet reads the environment at
//     first Up, not at construction. There is deliberately no
//     AuthKey field in Config: a key never travels through config
//     files or argv.
//   - Up is always called with a deadline context derived from the
//     caller's ctx (Config.UpTimeout, default 30s) before Listen /
//     Dial, never context.Background() (O8). ListenTLS is only used
//     when Config.UseTLS is set, and only after that bounded Up, so
//     its internal uncancellable Up is never the first bring-up.
//   - AdvertiseTags defaults per role (tag:r-ss-coord / tag:p-ss-exec /
//     nil for owner ctl) and Ephemeral must be false: StableID
//     binding is meaningless for ephemeral nodes. Logf/UserLogf are
//     always wrapped with AuthURL/auth-key scrubbing before reaching
//     the obs logger or a caller-supplied override (B7).
//   - StateDir holds the node private key and is a credential
//     (N13): 0700 on Unix, owner-only DACL on Windows, symlink
//     refused. It is never logged and must be excluded from backups.
//
// The tsBackend seam keeps every invariant above testable offline
// against a fake backend (tsnet_test.go): no test enrolls, dials a
// tailnet, or needs an auth key, in either build flavor. The seam's
// WhoIs returns an already-converted transport.PeerIdentity so this
// file needs no apitype import; the live backend converts
// apitype.WhoIsResponse through convertWhoIs (O9: UserLogin blanked
// whenever the node carries any tag).
//
// This package is imported only by internal/cli (archtest-enforced).
package tsnettransport

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"slot-sniper/internal/obs"
	"slot-sniper/internal/transport"
)

// Role is the node's principal class (PLAN §1.6). It drives the
// AdvertiseTags default and which constructor is valid: the server
// transport is coordinator-only, the client transport is exec/ctl.
type Role string

const (
	RoleCoord Role = "coord"
	RoleExec  Role = "exec"
	RoleCtl   Role = "ctl"
)

// DefaultUpTimeout bounds tsnet bring-up when Config.UpTimeout is
// zero (O8).
const DefaultUpTimeout = 30 * time.Second

// stateFileName is the tsnet node state file inside StateDir. Its
// presence (regular, non-empty) is the evidence that this node was
// already enrolled by an explicit owner action; without it, startup
// would silently begin a fresh enrollment, which prep and ordinary
// live starts must refuse.
const stateFileName = "tailscaled.state"

// authKeyEnv is the primary environment variable tsnet itself
// consults for an auth key. Its value is never read into logs or
// errors; only the variable name appears in refusals.
const authKeyEnv = "TS_AUTHKEY"

// enrollmentCredentialEnv names every environment variable that can
// supply an enrollment credential to tsnet. A non-empty value
// without AllowEnroll refuses startup: a credential must never
// enroll (or re-enroll) a node as a side effect of an ordinary
// start. Derived from the pinned tailscale.com v1.86.5 tsnet
// package: getAuthKey reads TS_AUTHKEY and falls back to the
// TS_AUTH_KEY alias other Tailscale tooling uses. The OAuth/WIF
// names are not read by v1.86.5 (verified by grepping the pinned
// module) but newer tsnet resolves enrollment from them; refusing
// them without AllowEnroll keeps a dependency upgrade from
// silently reopening implicit enrollment. With AllowEnroll they
// are the owner's explicit enrollment mechanism and pass.
var enrollmentCredentialEnv = []string{
	authKeyEnv,
	"TS_AUTH_KEY",
	"TS_CLIENT_SECRET",
	"TS_CLIENT_ID",
	"TS_ID_TOKEN",
	"TS_AUDIENCE",
}

// alwaysRefusedEnv names enrollment-affecting environment refused
// even with AllowEnroll, because neither has a Config counterpart
// an owner could have intended instead:
//
//   - TSNET_FORCE_LOGIN: read by pinned v1.86.5 tsnet start
//     (envknob.Bool) to force interactive/auth-key re-login despite
//     existing state, potentially as a different identity. Any
//     non-empty value refuses, including "0": upstream log.Fatalf
//     on an unparseable boolean, so passing it through is never
//     safe.
//   - TS_CONTROL_URL: not read by v1.86.5 (ControlURL is struct-
//     only there, and newLiveBackend leaves it empty), but newer
//     tsnet resolves it from the environment, silently repointing
//     the node at a different control plane than its state, tags,
//     and WhoIs trust were established under. PLAN assumes
//     Tailscale control; a future custom-control-plane config can
//     carve out explicitly.
var alwaysRefusedEnv = []string{
	"TSNET_FORCE_LOGIN",
	"TS_CONTROL_URL",
}

var (
	// ErrLiveEnrollmentDisabled is returned by the public
	// constructors in !live_tsnet (prep) builds. It is the compile-
	// time half of the dual enrollment guard (O8).
	ErrLiveEnrollmentDisabled = errors.New("tsnettransport: live tsnet enrollment disabled in this build (rebuild with -tags=live_tsnet and enroll explicitly)")

	// ErrNotEnrolled is returned when StateDir has no existing node
	// state and Config.AllowEnroll is false, when enrollment-
	// credential environment is set without AllowEnroll, or when
	// always-refused environment (TSNET_FORCE_LOGIN,
	// TS_CONTROL_URL) is set at all. Startup refuses rather than
	// begin an implicit enrollment.
	ErrNotEnrolled = errors.New("tsnettransport: node not enrolled and AllowEnroll is false")

	// ErrInvalidConfig is returned for malformed Config: unknown
	// role, ephemeral node, tag/role mismatch, bad hostname or
	// coordinator address, non-positive UpTimeout.
	ErrInvalidConfig = errors.New("tsnettransport: invalid config")

	// ErrStateDir is returned when StateDir cannot be proven a
	// private credential directory (symlink, non-directory, or
	// permissions that cannot be tightened to owner-only).
	ErrStateDir = errors.New("tsnettransport: state dir is not private")
)

// Config configures a server or client transport. There is no
// AuthKey field by design (see package comment).
type Config struct {
	// Role is required: RoleCoord for NewServerTransport,
	// RoleExec or RoleCtl for NewClientTransport.
	Role Role
	// Hostname is the MagicDNS hostname to present. Required and
	// explicit: silently inheriting the binary name would make
	// node identity depend on argv[0]. Display/routing only;
	// authorization keys on StableID and tags, never the name.
	Hostname string
	// StateDir is the tsnet state directory (node private key,
	// N13). Required. Created owner-only if absent (enrollment
	// path only; see AllowEnroll).
	StateDir string
	// AdvertiseTags are the ACL tags this node requests. Nil means
	// the role default: [tag:r-ss-coord] for coord, [tag:p-ss-exec]
	// for exec, nil for ctl (owner device is untagged; a bounded
	// agent ctl passes [tag:p-ss-agent-ctl] explicitly). A non-nil
	// value must be consistent with the role: coord must include
	// tag:r-ss-coord, exec must include tag:p-ss-exec, ctl must
	// include neither. Advertising a tag does not grant it; the
	// control server decides based on tagOwners/ACLs.
	AdvertiseTags []string
	// Ephemeral must be false. Ephemeral nodes get a fresh
	// identity and disappear when offline, which breaks StableID
	// binding; true is refused, not ignored.
	Ephemeral bool
	// CoordAddr is the coordinator's host:port inside the tailnet.
	// Required for clients; the client dials exactly this address
	// and refuses any other. Must be empty for the server.
	CoordAddr string
	// ExpectedCoordTag is the tag the coordinator must carry
	// (O7). Empty means transport.TagCoord; the check cannot be
	// disabled by leaving it blank.
	ExpectedCoordTag string
	// ExpectedCoordNodeID optionally pins the coordinator's
	// StableID in addition to the tag check.
	ExpectedCoordNodeID string
	// UpTimeout bounds bring-up. Zero means DefaultUpTimeout;
	// negative is refused.
	UpTimeout time.Duration
	// AllowEnroll permits starting without existing node state
	// (and with enrollment-credential environment set, e.g.
	// TS_AUTHKEY/TS_AUTH_KEY). It must be true only for an
	// explicit owner enrollment action (--enroll) in a live_tsnet
	// build; prep builds refuse regardless, and
	// TSNET_FORCE_LOGIN/TS_CONTROL_URL refuse even with it.
	AllowEnroll bool
	// UseTLS selects tsnet.ListenTLS on the server instead of
	// plain Listen over WireGuard AEAD (O8 default). Clients are
	// plain-HTTP only and refuse UseTLS rather than silently
	// mismatching the coordinator.
	UseTLS bool
	// Logf optionally overrides the backend debug log sink. Input
	// is scrubbed (AuthURL, auth keys) before it reaches the
	// override. Nil wraps the obs logger at Debug level.
	Logf func(string, ...any)
	// UserLogf optionally overrides the user-facing log sink
	// (where tsnet would print the login AuthURL). Input is
	// scrubbed before it reaches the override; the AuthURL never
	// reaches structured logs. Nil wraps the obs logger at Info.
	UserLogf func(string, ...any)
}

// tsBackend is the offline-testable seam over tsnet.Server. The
// live implementation (guard_live.go) is the only code that imports
// tailscale.com. WhoIs returns a converted PeerIdentity (convertWhoIs
// has already applied O9); any error means "unknown peer" to
// callers, who fail closed.
type tsBackend interface {
	Up(ctx context.Context) error
	Listen(network, addr string) (net.Listener, error)
	ListenTLS(network, addr string) (net.Listener, error)
	Dial(ctx context.Context, network, addr string) (net.Conn, error)
	WhoIs(ctx context.Context, remoteAddr string) (transport.PeerIdentity, error)
	Close() error
}

// rawWhoIs is the build-tag-free shape of an apitype.WhoIsResponse:
// exactly the fields PeerIdentity needs, nothing else. Keeping it
// local lets convertWhoIs be unit-tested in prep builds without
// importing tailscale.com.
type rawWhoIs struct {
	NodeID    string // tailcfg.Node.StableID
	NodeName  string // tailcfg.Node.ComputedName (display only)
	UserLogin string // tailcfg.UserProfile.LoginName
	Tags      []string
}

// convertWhoIs converts a raw WhoIs result to a PeerIdentity,
// applying O9 via transport.NormalizePeerIdentity: whenever the
// node carries any tag, UserLogin is blanked, so the
// "tagged-devices" pseudo-login can never be mistaken for the
// owner. A missing NodeID is an error: an identity that cannot be
// bound to a StableID authorizes nothing.
func convertWhoIs(raw rawWhoIs) (transport.PeerIdentity, error) {
	if raw.NodeID == "" {
		return transport.PeerIdentity{}, fmt.Errorf("%w: empty StableID", transport.ErrUnknownPeer)
	}
	return transport.NormalizePeerIdentity(transport.PeerIdentity{
		NodeID:    raw.NodeID,
		NodeName:  raw.NodeName,
		UserLogin: raw.UserLogin,
		Tags:      raw.Tags,
	}), nil
}

// normalizedConfig is Config with defaults applied and validated.
// Construction paths work only with this shape, so defaults are
// decided exactly once.
type normalizedConfig struct {
	Config
	advertiseTags []string // resolved; nil only for untagged ctl
	upTimeout     time.Duration
	expectedTag   string
}

var (
	// tagPattern is the Tailscale tag shape: "tag:" plus a
	// lowercase DNS-ish label.
	tagPattern = regexp.MustCompile(`^tag:[a-z0-9][a-z0-9-]*$`)
	// hostnamePattern is a single DNS label.
	hostnamePattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$`)
)

func validTag(tag string) bool { return tagPattern.MatchString(tag) }

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if t == want {
			return true
		}
	}
	return false
}

// normalizeConfig validates cfg for the given constructor kind
// (server=true means coordinator) and applies defaults. It touches
// neither disk nor environment; enrollment and state-dir checks
// are separate, ordered steps in the constructors.
func normalizeConfig(cfg Config, server bool) (normalizedConfig, error) {
	out := normalizedConfig{Config: cfg, upTimeout: cfg.UpTimeout, expectedTag: cfg.ExpectedCoordTag}
	if out.upTimeout == 0 {
		out.upTimeout = DefaultUpTimeout
	}
	if out.upTimeout < 0 {
		return out, fmt.Errorf("%w: UpTimeout must not be negative", ErrInvalidConfig)
	}
	if out.expectedTag == "" {
		out.expectedTag = transport.TagCoord
	}
	if !validTag(out.expectedTag) {
		return out, fmt.Errorf("%w: ExpectedCoordTag %q is not a valid tag", ErrInvalidConfig, cfg.ExpectedCoordTag)
	}
	if cfg.Ephemeral {
		return out, fmt.Errorf("%w: Ephemeral must be false for StableID binding", ErrInvalidConfig)
	}
	if cfg.Hostname == "" || len(cfg.Hostname) > 63 || !hostnamePattern.MatchString(cfg.Hostname) {
		return out, fmt.Errorf("%w: Hostname %q is not a single DNS label", ErrInvalidConfig, cfg.Hostname)
	}
	if cfg.StateDir == "" {
		return out, fmt.Errorf("%w: StateDir is required (node private key location)", ErrInvalidConfig)
	}
	switch cfg.Role {
	case RoleCoord:
		if !server {
			return out, fmt.Errorf("%w: RoleCoord requires NewServerTransport", ErrInvalidConfig)
		}
	case RoleExec, RoleCtl:
		if server {
			return out, fmt.Errorf("%w: role %q requires NewClientTransport", ErrInvalidConfig, cfg.Role)
		}
	default:
		return out, fmt.Errorf("%w: unknown Role %q", ErrInvalidConfig, cfg.Role)
	}
	if server {
		if cfg.CoordAddr != "" {
			return out, fmt.Errorf("%w: CoordAddr must be empty for the coordinator", ErrInvalidConfig)
		}
	} else {
		if cfg.UseTLS {
			return out, fmt.Errorf("%w: client transport is plain HTTP over WireGuard; UseTLS is server-only", ErrInvalidConfig)
		}
		if err := validateCoordAddr(cfg.CoordAddr); err != nil {
			return out, err
		}
	}

	tags := cfg.AdvertiseTags
	if tags == nil {
		switch cfg.Role {
		case RoleCoord:
			tags = []string{transport.TagCoord}
		case RoleExec:
			tags = []string{transport.TagExec}
		case RoleCtl:
			tags = nil
		}
	}
	seen := make(map[string]bool, len(tags))
	for _, tag := range tags {
		if !validTag(tag) {
			return out, fmt.Errorf("%w: AdvertiseTags entry %q is not a valid tag", ErrInvalidConfig, tag)
		}
		if seen[tag] {
			return out, fmt.Errorf("%w: AdvertiseTags entry %q is duplicated", ErrInvalidConfig, tag)
		}
		seen[tag] = true
	}
	switch cfg.Role {
	case RoleCoord:
		if !hasTag(tags, transport.TagCoord) {
			return out, fmt.Errorf("%w: coordinator must advertise %s", ErrInvalidConfig, transport.TagCoord)
		}
	case RoleExec:
		if !hasTag(tags, transport.TagExec) {
			return out, fmt.Errorf("%w: executor must advertise %s", ErrInvalidConfig, transport.TagExec)
		}
		if hasTag(tags, transport.TagCoord) {
			return out, fmt.Errorf("%w: executor must not advertise %s", ErrInvalidConfig, transport.TagCoord)
		}
	case RoleCtl:
		if hasTag(tags, transport.TagCoord) || hasTag(tags, transport.TagExec) {
			return out, fmt.Errorf("%w: ctl must not advertise %s or %s", ErrInvalidConfig, transport.TagCoord, transport.TagExec)
		}
	}
	if tags != nil {
		out.advertiseTags = append([]string(nil), tags...)
	}
	return out, nil
}

// validateCoordAddr requires an explicit host:port with a numeric
// port. The host is a tailnet MagicDNS name or Tailscale IP; it is
// routing only — identity comes from WhoIs after dialing (O7).
func validateCoordAddr(addr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || host == "" {
		return fmt.Errorf("%w: CoordAddr %q is not host:port", ErrInvalidConfig, addr)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("%w: CoordAddr %q has invalid port", ErrInvalidConfig, addr)
	}
	return nil
}

// checkEnrollment is the runtime half of the dual enrollment guard
// (O8), shared by live construction and the offline fake-backend
// seam so tests exercise the real rule. It runs at construction
// and again in ensureUp, because tsnet reads the environment at
// first Up (lazy Listen/Dial), not when the transport is built:
//
//   - Non-empty TSNET_FORCE_LOGIN or TS_CONTROL_URL refuses
//     unconditionally (see alwaysRefusedEnv): forced re-login and
//     control-plane repointing are never an ordinary start, and
//     neither has a Config counterpart.
//   - A non-empty enrollment-credential variable (TS_AUTHKEY, its
//     TS_AUTH_KEY alias, OAuth/WIF names; see
//     enrollmentCredentialEnv) without AllowEnroll refuses, even
//     if node state exists: an ordinary start must never be one
//     env var away from re-enrolling as a different node. The
//     error names the variable, never its value.
//   - Without AllowEnroll, StateDir/tailscaled.state must exist as
//     a regular non-empty file. Absent, empty, a directory, or a
//     symlink all refuse: none of them prove a prior explicit
//     enrollment, and tsnet would otherwise begin a fresh login
//     flow (printing an AuthURL) as a startup side effect.
//   - With AllowEnroll, the credential and state checks pass; the
//     live build then performs the owner-requested enrollment.
//     Prep builds never reach here (guard_prep.go refuses first).
func checkEnrollment(cfg normalizedConfig) error {
	for _, name := range alwaysRefusedEnv {
		if os.Getenv(name) != "" {
			return fmt.Errorf("%w: %s is set; refusing to start (unset it; there is no config counterpart)", ErrNotEnrolled, name)
		}
	}
	if cfg.AllowEnroll {
		return nil
	}
	for _, name := range enrollmentCredentialEnv {
		if os.Getenv(name) != "" {
			return fmt.Errorf("%w: %s is set but AllowEnroll is false; refusing to enroll implicitly", ErrNotEnrolled, name)
		}
	}
	statePath := filepath.Join(cfg.StateDir, stateFileName)
	info, err := os.Lstat(statePath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: no existing node state in StateDir; enroll explicitly with --enroll in a live_tsnet build", ErrNotEnrolled)
		}
		return fmt.Errorf("%w: cannot inspect node state: %v", ErrNotEnrolled, err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return fmt.Errorf("%w: node state file is not a regular non-empty file; refusing to treat it as enrolled", ErrNotEnrolled)
	}
	return nil
}

// AuthURL and auth-key scrubbing for Logf/UserLogf (B7). tsnet's
// UserLogf is where the login URL is printed; it must never reach
// structured logs, where it would be a bearer enrollment link.
// Scrubbing runs before both the obs logger and any caller
// override, and obs redaction is a second layer, not the only one.
var (
	authURLPattern = regexp.MustCompile(`https?://login\.tailscale\.com/\S*`)
	authKeyPattern = regexp.MustCompile(`tskey-[A-Za-z0-9-]+`)
)

func scrubLogMessage(msg string) string {
	msg = authURLPattern.ReplaceAllString(msg, "[redacted-auth-url]")
	msg = authKeyPattern.ReplaceAllString(msg, "[redacted-auth-key]")
	return msg
}

// logfFuncs resolves the effective Logf/UserLogf pair: caller
// overrides win, otherwise the obs logger (Debug for backend Logf,
// Info for UserLogf). Either way the formatted message is scrubbed
// first. Formatting follows logger.Logf semantics (fmt.Sprintf).
func logfFuncs(cfg normalizedConfig, logger *slog.Logger) (logf, userLogf func(string, ...any)) {
	if logger == nil {
		logger = obs.NewLogger(os.Stderr, slog.LevelInfo, nil)
	}
	wrap := func(override func(string, ...any), level slog.Level) func(string, ...any) {
		return func(format string, args ...any) {
			msg := scrubLogMessage(fmt.Sprintf(format, args...))
			if override != nil {
				override("%s", msg)
				return
			}
			logger.Log(context.Background(), level, msg, "component", "tsnet")
		}
	}
	return wrap(cfg.Logf, slog.LevelDebug), wrap(cfg.UserLogf, slog.LevelInfo)
}

// core is the shared transport state: config, backend, bring-up
// and close lifecycle. Up is lazy (constructors take no ctx) and
// happens exactly once successfully; a failed Up may be retried by
// a later Listen/Dial, so a transient bring-up failure or a
// cancelled first attempt does not wedge the transport.
type core struct {
	cfg     normalizedConfig
	backend tsBackend
	logger  *slog.Logger

	mu     sync.Mutex
	up     bool
	closed bool
}

func (c *core) ensureUp(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	if c.up {
		return nil
	}
	// Re-run the enrollment guard at bring-up: tsnet resolves its
	// auth key / force-login environment at first Up, so env set
	// (or a state file deleted) between construction and here must
	// refuse before the backend starts, not enroll. With
	// AllowEnroll the credential/state checks still pass, so a
	// legitimate explicit enrollment is unaffected.
	if err := checkEnrollment(c.cfg); err != nil {
		return err
	}
	upCtx, cancel := context.WithTimeout(ctx, c.cfg.upTimeout)
	defer cancel()
	if err := c.backend.Up(upCtx); err != nil {
		return fmt.Errorf("tsnettransport: bring-up: %w", err)
	}
	c.up = true
	return nil
}

func (c *core) isUp() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.up && !c.closed
}

func (c *core) close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	return c.backend.Close()
}

// whoIs resolves remoteAddr through the backend, failing closed:
// not-yet-up, unparseable address, backend error, and empty
// NodeID all return an error wrapping transport.ErrUnknownPeer.
// The backend's raw error is not echoed (it can carry peer
// addressing detail); callers map this to 401.
func (c *core) whoIs(ctx context.Context, remoteAddr string) (transport.PeerIdentity, error) {
	if !c.isUp() {
		return transport.PeerIdentity{}, transport.ErrUnknownPeer
	}
	if _, _, err := net.SplitHostPort(remoteAddr); err != nil {
		return transport.PeerIdentity{}, transport.ErrUnknownPeer
	}
	identity, err := c.backend.WhoIs(ctx, remoteAddr)
	if err != nil || identity.NodeID == "" {
		return transport.PeerIdentity{}, transport.ErrUnknownPeer
	}
	// Defense in depth: the live backend already converted via
	// convertWhoIs, but normalize again so no backend (fake or
	// future) can hand back a tagged login (O9).
	return transport.NormalizePeerIdentity(identity), nil
}

// serverTransport is the coordinator side.
type serverTransport struct {
	core *core
}

var (
	_ transport.ServerTransport = (*serverTransport)(nil)
	_ transport.WhoIsResolver   = (*serverTransport)(nil)
)

// Listen brings the node up under ctx's deadline (bounded by
// UpTimeout) and binds addr on the tailnet. Plain Listen over
// WireGuard AEAD by default; ListenTLS only when UseTLS was set,
// and only after the bounded Up (O8).
func (s *serverTransport) Listen(ctx context.Context, addr string) (net.Listener, error) {
	if err := s.core.ensureUp(ctx); err != nil {
		return nil, err
	}
	if s.core.cfg.UseTLS {
		return s.core.backend.ListenTLS("tcp", addr)
	}
	return s.core.backend.Listen("tcp", addr)
}

func (s *serverTransport) WhoIsResolver() transport.WhoIsResolver { return s }

func (s *serverTransport) WhoIs(ctx context.Context, remoteAddr string) (transport.PeerIdentity, error) {
	return s.core.whoIs(ctx, remoteAddr)
}

func (s *serverTransport) Close() error { return s.core.close() }

// clientTransport is the executor/ctl side.
type clientTransport struct {
	core *core

	mu         sync.Mutex
	httpClient *http.Client
}

var _ transport.ClientTransport = (*clientTransport)(nil)

// HTTPClient returns the shared client (same instance every call,
// preserving keep-alive pooling). Plain http only: confidentiality
// and peer authentication come from WireGuard + WhoIs (O7/O8),
// and an https URL would silently change the trust model.
func (c *clientTransport) HTTPClient() *http.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.httpClient == nil {
		c.httpClient = &http.Client{
			Transport: &clientRoundTripper{
				client: c,
				base: &http.Transport{
					DialContext:         c.dialContext,
					MaxIdleConnsPerHost: 32,
					IdleConnTimeout:     90 * time.Second,
				},
			},
		}
	}
	return c.httpClient
}

// dialContext dials exactly Config.CoordAddr through the tailnet
// and verifies the coordinator's WhoIs identity before returning
// the connection (O7): required tag plus optional pinned StableID.
// Any other address, an unknown peer, or an impostor closes the
// connection and fails; no request bytes are ever sent to an
// unverified peer. Pooled connections were verified when dialed.
func (c *clientTransport) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("%w: unsupported network %q", ErrInvalidConfig, network)
	}
	if !sameHostPort(addr, c.core.cfg.CoordAddr) {
		return nil, fmt.Errorf("%w: refusing to dial %q; coordinator is %q", ErrInvalidConfig, addr, c.core.cfg.CoordAddr)
	}
	if err := c.core.ensureUp(ctx); err != nil {
		return nil, err
	}
	conn, err := c.core.backend.Dial(ctx, "tcp", c.core.cfg.CoordAddr)
	if err != nil {
		return nil, err
	}
	peer, err := c.core.whoIs(ctx, conn.RemoteAddr().String())
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: coordinator WhoIs failed", transport.ErrImpostorCoordinator)
	}
	if err := transport.VerifyCoordPeer(peer, c.core.cfg.expectedTag, c.core.cfg.ExpectedCoordNodeID); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// sameHostPort compares host:port with case-insensitive host and
// exact numeric port, so "Coord.Example:443" matches the config
// spelling but a different port or host never does.
func sameHostPort(a, b string) bool {
	aHost, aPort, aErr := net.SplitHostPort(strings.TrimSpace(a))
	bHost, bPort, bErr := net.SplitHostPort(strings.TrimSpace(b))
	if aErr != nil || bErr != nil {
		return false
	}
	return strings.EqualFold(aHost, bHost) && aPort == bPort
}

func (c *clientTransport) Close() error {
	c.mu.Lock()
	httpClient := c.httpClient
	c.mu.Unlock()
	if httpClient != nil {
		httpClient.CloseIdleConnections()
	}
	return c.core.close()
}

type clientRoundTripper struct {
	client *clientTransport
	base   http.RoundTripper
}

func (t *clientRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || req.URL.Scheme != "http" {
		return nil, fmt.Errorf("%w: coordinator RPC is plain http over WireGuard only", ErrInvalidConfig)
	}
	if !sameHostPort(req.URL.Host, t.client.core.cfg.CoordAddr) {
		return nil, fmt.Errorf("%w: refusing request to %q; coordinator is %q", ErrInvalidConfig, req.URL.Host, t.client.core.cfg.CoordAddr)
	}
	return t.base.RoundTrip(req)
}

// newServerTransportWithBackend / newClientTransportWithBackend are
// the offline construction seams (R3-8): full config validation,
// enrollment guard, and state-dir securing, with an injected
// backend instead of tsnet.Server. Only the live-guard step is
// bypassed, which is exactly what lets tests prove every other
// invariant without enrolling.
func newServerTransportWithBackend(cfg Config, backend tsBackend, logger *slog.Logger) (transport.ServerTransport, error) {
	normalized, err := prepareConfig(cfg, true)
	if err != nil {
		return nil, err
	}
	if backend == nil {
		return nil, fmt.Errorf("%w: nil backend", ErrInvalidConfig)
	}
	return &serverTransport{core: &core{cfg: normalized, backend: backend, logger: logger}}, nil
}

func newClientTransportWithBackend(cfg Config, backend tsBackend, logger *slog.Logger) (transport.ClientTransport, error) {
	normalized, err := prepareConfig(cfg, false)
	if err != nil {
		return nil, err
	}
	if backend == nil {
		return nil, fmt.Errorf("%w: nil backend", ErrInvalidConfig)
	}
	return &clientTransport{core: &core{cfg: normalized, backend: backend, logger: logger}}, nil
}

// prepareConfig runs the shared construction gauntlet in order:
// validate, enrollment guard, secure the state dir. The public
// constructors run liveGuard before this, so prep builds touch
// neither disk nor environment.
func prepareConfig(cfg Config, server bool) (normalizedConfig, error) {
	normalized, err := normalizeConfig(cfg, server)
	if err != nil {
		return normalized, err
	}
	if err := checkEnrollment(normalized); err != nil {
		return normalized, err
	}
	if err := secureStateDir(normalized.StateDir); err != nil {
		return normalized, err
	}
	return normalized, nil
}

// NewServerTransport constructs the coordinator transport. In prep
// builds it always returns ErrLiveEnrollmentDisabled. In live
// builds it additionally refuses implicit enrollment (see
// checkEnrollment). No network activity happens until Listen.
func NewServerTransport(cfg Config, logger *slog.Logger) (transport.ServerTransport, error) {
	if err := liveGuard(); err != nil {
		return nil, err
	}
	normalized, err := prepareConfig(cfg, true)
	if err != nil {
		return nil, err
	}
	backend, err := newLiveBackend(normalized, logger)
	if err != nil {
		return nil, err
	}
	return &serverTransport{core: &core{cfg: normalized, backend: backend, logger: logger}}, nil
}

// NewClientTransport constructs the executor/ctl transport, with
// the same guard ordering as NewServerTransport. No network
// activity happens until the first request.
func NewClientTransport(cfg Config, logger *slog.Logger) (transport.ClientTransport, error) {
	if err := liveGuard(); err != nil {
		return nil, err
	}
	normalized, err := prepareConfig(cfg, false)
	if err != nil {
		return nil, err
	}
	backend, err := newLiveBackend(normalized, logger)
	if err != nil {
		return nil, err
	}
	return &clientTransport{core: &core{cfg: normalized, backend: backend, logger: logger}}, nil
}
