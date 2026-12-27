package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"slot-sniper/internal/config"
	"slot-sniper/internal/coord"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/execnode"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/store"
	"slot-sniper/internal/transport"
	"slot-sniper/internal/transport/loopback"
	tsnettransport "slot-sniper/internal/transport/tsnet"
)

// runCoord dispatches `coord` (serve) and `coord backup`.
func runCoord(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "backup" {
		return exitFor(coordBackup(ctx, args[1:], stdout, stderr), stderr)
	}
	return exitFor(coordServe(ctx, args, stdout, stderr), stderr)
}

func coordServe(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flagSet("coord", stderr)
	configPath := fs.String("config", "", "coordinator config TOML (required)")
	unsafeLoopback := fs.Bool("unsafe-loopback-test", false, "127.0.0.1-only synthetic-peer transport (prep/local only)")
	enroll := fs.Bool("enroll", false, "allow first tsnet enrollment (live_tsnet builds only; owner action)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usagef("coord: unexpected arguments %q", fs.Args())
	}
	if *configPath == "" {
		return usagef("coord: --config is required")
	}
	if *unsafeLoopback && *enroll {
		return usagef("coord: --enroll and --unsafe-loopback-test are mutually exclusive")
	}
	cfg, err := config.LoadCoord(*configPath)
	if err != nil {
		return err
	}
	logger := newLogger(stderr)

	var serverTransport transport.ServerTransport
	if *unsafeLoopback {
		peers, err := loopbackPeers(cfg)
		if err != nil {
			return err
		}
		// loopback.NewServer enforces the guard (TS_AUTHKEY set or
		// tsnet_state_dir exists => refuse) and logs LOUD.
		serverTransport, err = loopback.NewServer(loopback.ServerConfig{
			Peers: peers, TSNetStateDir: cfg.TSNetStateDir, Logger: logger,
		})
		if err != nil {
			return err
		}
	} else {
		// Prep builds refuse here with ErrLiveEnrollmentDisabled
		// before touching disk/env/network (tsnet guard).
		serverTransport, err = tsnettransport.NewServerTransport(tsnettransport.Config{
			Role:        tsnettransport.RoleCoord,
			Hostname:    cfg.TSNetHostname,
			StateDir:    cfg.TSNetStateDir,
			AllowEnroll: *enroll,
			UseTLS:      cfg.UseTLS,
		}, logger)
		if err != nil {
			return err
		}
	}

	// Email-code relay (route #43): config-gated mailbox
	// source. Only "none" is accepted today (config
	// validation), wiring the fail-closed unavailable source
	// — every relay request returns typed needs_code. No
	// real source exists: agent_mail is VM-only and its
	// connector redacts verification codes
	// (docs/EXAMPLE_CAFE.md).
	codeRelay, err := execnode.CodeRelayForSourceKind(cfg.CodeRelaySource)
	if err != nil {
		_ = serverTransport.Close()
		return err
	}
	svc, err := coord.New(coord.Config{Coord: *cfg, Logger: logger, CodeRelay: codeRelay}, serverTransport)
	if err != nil {
		_ = serverTransport.Close()
		return err
	}
	defer func() { _ = svc.Close() }()

	logger.Info("slot-sniper coord serving",
		"listen_addr", cfg.ListenAddr, "unsafe_loopback_test", *unsafeLoopback)
	// Service.Run drains HTTP + dispatcher/watchdog loops on ctx
	// cancel and returns nil; Close then closes transport + store.
	if err := svc.Run(ctx); err != nil {
		return err
	}
	logger.Info("slot-sniper coord stopped")
	return nil
}

// loopbackPeers derives the synthetic peer table from the coord
// config principals plus the policy file's executors. Peer IDs
// (the --loopback-peer value on exec/ctl) are principal IDs:
// owner/agent from [[principals]], executors from policy
// principal_id. Owner identity uses the first allowed StableID.
func loopbackPeers(cfg *config.CoordConfig) (map[string]transport.PeerIdentity, error) {
	peers := map[string]transport.PeerIdentity{}
	for _, p := range cfg.Principals {
		switch p.Class {
		case config.ClassOwner:
			peers[p.ID] = transport.PeerIdentity{
				NodeID: p.AllowedNodeIDs[0], UserLogin: p.UserLogin,
			}
		case config.ClassAgentCtl:
			peers[p.ID] = transport.PeerIdentity{
				NodeID: p.NodeID, Tags: []string{transport.TagAgentCtl},
			}
		default:
			return nil, fmt.Errorf("coord: loopback: unknown principal class %q", p.Class)
		}
	}
	policy, _, err := config.LoadPolicy(cfg.PolicyPath)
	if err != nil {
		return nil, fmt.Errorf("coord: loopback: load policy for executor peers: %w", err)
	}
	for nodeID, exec := range policy.Executors {
		if _, dup := peers[exec.PrincipalID]; dup {
			return nil, fmt.Errorf("coord: loopback: peer id %q collides with a principal id", exec.PrincipalID)
		}
		peers[exec.PrincipalID] = transport.PeerIdentity{
			NodeID: nodeID, Tags: []string{transport.TagExec},
		}
	}
	return peers, nil
}

// coordBackup implements `coord backup --config --out`: online
// SQLite VACUUM INTO via store.BackupInto (0600 output enforced
// where POSIX mode bits apply; see backupModeError). The backup is
// the database file only — tsnet_state_dir (node private key,
// N13) is explicitly excluded, and --out inside it is refused so
// a backup can never be mistaken for (or overwrite) credential
// material. Refuses to create a fresh empty DB just to back it up.
func coordBackup(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flagSet("coord backup", stderr)
	configPath := fs.String("config", "", "coordinator config TOML (required)")
	out := fs.String("out", "", "backup destination path (required, must not exist)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usagef("coord backup: unexpected arguments %q", fs.Args())
	}
	if *configPath == "" || *out == "" {
		return usagef("coord backup: --config and --out are required")
	}
	cfg, err := config.LoadCoord(*configPath)
	if err != nil {
		return err
	}
	if err := refusePathInside(*out, cfg.TSNetStateDir, "tsnet_state_dir (credential dir, N13)"); err != nil {
		return err
	}
	info, err := os.Stat(cfg.DBPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("coord backup: database %s does not exist; refusing to create an empty database to back up", cfg.DBPath)
		}
		return fmt.Errorf("coord backup: stat database: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return fmt.Errorf("coord backup: database %s is not a non-empty regular file", cfg.DBPath)
	}
	logger := newLogger(stderr)
	_ = logger
	st, err := store.Open(ctx, cfg.DBPath, domain.RealClock{}, domain.NewRealMonotonicClock(),
		store.NewSystemClockSyncChecker(), cfg.Retention, store.TTLConfig{
			ApprovalTTL:      time.Duration(cfg.ApprovalTTLSeconds) * time.Second,
			TokenTTL:         time.Duration(cfg.TokenTTLSeconds) * time.Second,
			BudgetReserveTTL: time.Duration(cfg.BudgetReserveTTLSecs) * time.Second,
		}, obs.NewMetrics(nil))
	if err != nil {
		return fmt.Errorf("coord backup: open store: %w", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.BackupInto(ctx, *out); err != nil {
		return fmt.Errorf("coord backup: %w", err)
	}
	outInfo, err := os.Stat(*out)
	if err != nil {
		return fmt.Errorf("coord backup: stat output: %w", err)
	}
	if err := backupModeError(outInfo.Mode().Perm(), permEnforced()); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "backup written: %s (%d bytes, %s, database only; tsnet_state_dir excluded)\n",
		*out, outInfo.Size(), backupModeNote(permEnforced()))
	return nil
}

// backupModeError enforces the 0600 output mode only where POSIX
// mode bits are meaningful (review-t61 B2): Go on Windows reports
// 0666/0444, never 0600, so an unguarded check made every Windows
// backup write a valid file and then exit 1. Mirrors doctor's
// permEnforced() guard. enforced is a parameter so the Windows
// branch is unit-testable on POSIX.
func backupModeError(perm os.FileMode, enforced bool) error {
	if enforced && perm != 0o600 {
		return fmt.Errorf("coord backup: output mode %04o, want 0600", perm)
	}
	return nil
}

// backupModeNote is the mode claim in the backup success message;
// it must not claim 0600 where mode bits are not enforced (B2).
func backupModeNote(enforced bool) string {
	if enforced {
		return "mode 0600"
	}
	return "mode check n/a (non-POSIX)"
}

// refusePathInside errors if path is dir or inside dir (lexically,
// after absolutizing; symlinks in existing ancestors are resolved
// best-effort so a symlinked alias of the credential dir is also
// refused).
func refusePathInside(path, dir, what string) error {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(absDir); err == nil {
		absDir = resolved
	}
	if parent, err := filepath.EvalSymlinks(filepath.Dir(absPath)); err == nil {
		absPath = filepath.Join(parent, filepath.Base(absPath))
	}
	rel, err := filepath.Rel(absDir, absPath)
	if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("refusing path %s inside %s %s", path, what, dir)
	}
	return nil
}

// clientTransport builds the exec/ctl client transport: loopback
// (guarded, synthetic peer) or tsnet (prep-refused). It returns
// the transport and the coordinator base URL to hand rpc.NewClient.
// Plain HTTP over WireGuard is the production shape (O8); a
// CoordUseTLS config is refused for clients by the tsnet adapter
// itself rather than silently mismatching the coordinator.
func clientTransport(role tsnettransport.Role, hostname, stateDir, coordAddr string,
	expectedTag, pinnedNodeID string, unsafeLoopback bool, loopbackPeer string,
	enroll, agentCtl bool, logger *slog.Logger) (transport.ClientTransport, string, error) {
	if unsafeLoopback && enroll {
		return nil, "", usagef("--enroll and --unsafe-loopback-test are mutually exclusive")
	}
	if unsafeLoopback {
		if loopbackPeer == "" {
			return nil, "", usagef("--unsafe-loopback-test requires --loopback-peer <principal_id>")
		}
		// Guard (TS_AUTHKEY / existing tsnet_state_dir) and LOUD
		// warning live in loopback.NewClient; dial is 127.0.0.1-only,
		// so coord_addr must literally be 127.0.0.1:<port>.
		client, err := loopback.NewClient(loopback.ClientConfig{
			PeerID: loopbackPeer, TSNetStateDir: stateDir, Logger: logger,
		})
		if err != nil {
			return nil, "", err
		}
		return client, "http://" + coordAddr, nil
	}
	var tags []string // nil = role default (exec: tag:p-ss-exec, ctl: untagged owner)
	if agentCtl {
		if role != tsnettransport.RoleCtl {
			return nil, "", usagef("--agent-ctl is only valid for ctl")
		}
		tags = []string{transport.TagAgentCtl}
	}
	client, err := tsnettransport.NewClientTransport(tsnettransport.Config{
		Role:                role,
		Hostname:            hostname,
		StateDir:            stateDir,
		AdvertiseTags:       tags,
		CoordAddr:           coordAddr,
		ExpectedCoordTag:    expectedTag,
		ExpectedCoordNodeID: pinnedNodeID,
		AllowEnroll:         enroll,
	}, logger)
	if err != nil {
		return nil, "", err
	}
	return client, "http://" + coordAddr, nil
}
