// Command slot-sniper is the thin entrypoint for the unified
// binary (PLAN.md Rev 7 T6.1): signal-aware context in, exit code
// out. All behavior lives in internal/cli.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"slot-sniper/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
