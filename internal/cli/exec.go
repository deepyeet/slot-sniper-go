package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"slot-sniper/internal/config"
	"slot-sniper/internal/execnode"
	"slot-sniper/internal/obs"
	tsnettransport "slot-sniper/internal/transport/tsnet"
)

// runExec implements `exec --config [--unsafe-loopback-test
// --loopback-peer <id>] [--enroll]`: assemble the executor node
// (execnode.Assemble — journal, rpcclient state, engine, distinct
// deterministic/agent gates, provenance-blocked providers) and run
// its worker loop until ctx cancel.
func runExec(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return exitFor(execServe(ctx, args, stderr), stderr)
}

func execServe(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flagSet("exec", stderr)
	configPath := fs.String("config", "", "executor config TOML (required)")
	unsafeLoopback := fs.Bool("unsafe-loopback-test", false, "127.0.0.1-only synthetic-peer transport (prep/local only)")
	loopbackPeer := fs.String("loopback-peer", "", "synthetic peer id (executor principal_id) for --unsafe-loopback-test")
	enroll := fs.Bool("enroll", false, "allow first tsnet enrollment (live_tsnet builds only; owner action)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usagef("exec: unexpected arguments %q", fs.Args())
	}
	if *configPath == "" {
		return usagef("exec: --config is required")
	}
	cfg, err := config.LoadExec(*configPath)
	if err != nil {
		return err
	}
	if cfg.CoordUseTLS {
		return fmt.Errorf("exec: coord_use_tls=true is not supported by the client transport (plain HTTP over WireGuard, O8); refusing rather than mismatching the coordinator")
	}
	redactor := obs.NewRedactor()
	logger := newLoggerWithRedactor(stderr, redactor)
	client, baseURL, err := clientTransport(tsnettransport.RoleExec,
		cfg.TSNetHostname, cfg.TSNetStateDir, cfg.CoordAddr,
		cfg.ExpectedCoordTag, cfg.ExpectedCoordNodeID,
		*unsafeLoopback, *loopbackPeer, *enroll, false, logger)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()

	node, closeNode, err := execnode.Assemble(*cfg, baseURL, client.HTTPClient(), logger, redactor, obs.NewMetrics(nil))
	if err != nil {
		return err
	}
	defer func() { _ = closeNode() }()

	logger.Info("slot-sniper exec running",
		"coord_addr", cfg.CoordAddr, "unsafe_loopback_test", *unsafeLoopback,
		"max_concurrent_watches", cfg.MaxConcurrentWatches, "max_concurrent_sagas", cfg.MaxConcurrentSagas)
	// Node.Run returns ctx.Err() on shutdown; that is graceful.
	if err := node.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	logger.Info("slot-sniper exec stopped")
	return nil
}
