// Package cli is the unified slot-sniper command line (PLAN.md
// Rev 7, T6.1): one static binary, three runtime roles (coord,
// exec, ctl) plus offline diagnostics (doctor, version) and
// `coord backup`.
//
// Safety shape:
//   - Production transports are tsnet (build-tag guarded:
//     !live_tsnet prep builds refuse enrollment before touching
//     disk/env/network). --unsafe-loopback-test is the only
//     alternative and inherits loopback's guards verbatim: binds/
//     dials 127.0.0.1 only, refuses if TS_AUTHKEY is set or the
//     configured tsnet_state_dir exists, logs LOUD.
//   - Zero credentials in argv: credential-shaped flags are
//     rejected before dispatch; the pause assistance token is
//     read strictly from stdin (--token-stdin) or a TTY prompt.
//   - Graceful shutdown: ctx cancellation (SIGINT/SIGTERM wired
//     in cmd/slot-sniper) drains coord HTTP + loops and stops
//     exec workers; a clean daemon cancel exits 0. A cancelled
//     one-shot (ctl, coord backup, doctor) exits 1: its outcome
//     is unknown, so it must never report success (review-t61 B1).
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"runtime"
	"strings"

	"slot-sniper/internal/obs"
)

// Version is stamped at release build time via
// -ldflags "-X slot-sniper/internal/cli.Version=<v>".
var Version = "dev"

const usageText = `slot-sniper — wait-to-sequence reservation engine (prep build)

Usage:
  slot-sniper coord  --config <coord.toml> [--unsafe-loopback-test] [--enroll]
  slot-sniper coord backup --config <coord.toml> --out <path>
  slot-sniper exec   --config <exec.toml> [--unsafe-loopback-test --loopback-peer <id>] [--enroll]
  slot-sniper ctl    --config <ctl.toml> [--unsafe-loopback-test --loopback-peer <id>] [--enroll] [--agent-ctl] <command> [args]
  slot-sniper doctor --coord-config <coord.toml> --policy <policy.toml>
  slot-sniper capture --provider <name> --out <manifest.json> --i-have-owner-capture-go --dry-run
  slot-sniper version

ctl commands:
  status | metrics
  watch list | watch pause <watch_id> | watch resume <watch_id>
  policy apply --file <policy.toml>
  executor register --file <executor.json> | executor revoke <node_id>
  approval show <approval_id> | approve <approval_id> [--reason <text>]
  approve-compile <approval_id> [--reason <text>] | approval deny <approval_id>
  pause show <pause_id> | pause issue-token <pause_id>
  pause resume <pause_id> --token-stdin
  changer force-release <provider> <account_id>
  run show <run_id> | run clear <run_id> --reason-code <code> [--resume-watch]
  watch-gates [--follow] [--interval-ms <100..60000>]  (help-state wake-up lines)
  code submit --run <run_id> --hold <hold_id> --watch <watch_id> --slot <slot_id> --date <YYYY-MM-DD> --code-stdin

Notes:
  Production transport is tsnet; prep builds (!live_tsnet) refuse
  enrollment. --unsafe-loopback-test is 127.0.0.1-only, refuses if
  TS_AUTHKEY is set or tsnet_state_dir exists, and takes synthetic
  peer identity from --loopback-peer (a principal_id from the coord
  config/policy; coord derives its peer table from those files).
  No credential may appear in argv; tokens come from stdin/TTY only.
`

// Run is the single entrypoint cmd/slot-sniper calls. It returns
// a process exit code: 0 success (including graceful daemon ctx
// cancel), 1 runtime failure (including a cancelled one-shot),
// 2 usage error.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if err := rejectCredentialArgv(args); err != nil {
		fmt.Fprintln(stderr, "slot-sniper:", err)
		return 2
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "version", "--version", "-version":
		fmt.Fprintf(stdout, "slot-sniper %s %s/%s %s\n", Version, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	case "coord":
		return runCoord(ctx, args[1:], stdout, stderr)
	case "exec":
		return runExec(ctx, args[1:], stdout, stderr)
	case "ctl":
		return runCtl(ctx, args[1:], stdin, stdout, stderr)
	case "doctor":
		return runDoctor(ctx, args[1:], stdout, stderr)
	case "capture":
		return runCapture(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "slot-sniper: unknown subcommand %q\n\n%s", args[0], usageText)
		return 2
	}
}

// rejectCredentialArgv refuses credential-shaped flags anywhere in
// argv (argv is world-readable via ps/proc). --token-stdin is the
// one sanctioned token flag and carries no value.
func rejectCredentialArgv(args []string) error {
	for _, a := range args {
		name := strings.TrimLeft(a, "-")
		if i := strings.IndexByte(name, '='); i >= 0 {
			name = name[:i]
		}
		switch strings.ToLower(name) {
		case "token", "password", "passwd", "secret", "authkey", "auth-key", "code",
			"api-key", "apikey", "ts-authkey", "credential", "credentials":
			return fmt.Errorf("credential flag --%s refused: credentials must never appear in argv (use --token-stdin or a TTY prompt)", name)
		}
	}
	return nil
}

func newLogger(stderr io.Writer) *slog.Logger {
	return newLoggerWithRedactor(stderr, obs.NewRedactor())
}

// newLoggerWithRedactor builds the CLI logger over a caller-owned
// redactor so secret producers (session store, secret resolver) can
// register values into the same redactor the logger scrubs with
// (T10.0: previously exec created a private redactor here and the
// producers got nil, so resolved secrets were never registered).
func newLoggerWithRedactor(stderr io.Writer, redactor *obs.Redactor) *slog.Logger {
	return obs.NewLogger(stderr, slog.LevelInfo, redactor)
}

// flagSet builds a ContinueOnError FlagSet that reports to stderr
// and never calls os.Exit; parse failures are usage errors (2),
// -h/--help is success (0) handled by callers via flag.ErrHelp.
func flagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// exitFor maps a subcommand error to an exit code, printing it
// once. flag.ErrHelp is a clean 0. Context cancellation is NOT
// mapped to 0 here (review-t61 B1): the daemon paths already
// normalize a graceful cancel to a nil error (coordServe via
// svc.Run, execServe explicitly), so a context.Canceled reaching
// exitFor is an interrupted one-shot (ctl mutation, coord
// backup, doctor) whose outcome is unknown — that is a failure
// (1), never a false success for scripts trusting the exit code.
func exitFor(err error, stderr io.Writer) int {
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return 0
	}
	var ue *usageError
	if errors.As(err, &ue) {
		fmt.Fprintln(stderr, "slot-sniper:", ue.Error())
		return 2
	}
	fmt.Fprintln(stderr, "slot-sniper:", err)
	return 1
}

// extractFlags splits intermixed positional/flag args for ctl
// subcommands where the natural order is `<id> --flag value`
// (stdlib flag stops at the first positional). stringFlags take
// --name value or --name=value; boolFlags take --name[=true|false].
// Unknown flags are a usage error, never silently positional.
func extractFlags(args []string, stringFlags, boolFlags []string) (positional []string, values map[string]string, bools map[string]bool, err error) {
	values = map[string]string{}
	bools = map[string]bool{}
	isString := map[string]bool{}
	for _, f := range stringFlags {
		isString[f] = true
	}
	isBool := map[string]bool{}
	for _, f := range boolFlags {
		isBool[f] = true
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "--") || a == "--" {
			positional = append(positional, a)
			continue
		}
		name, val, hasVal := strings.Cut(strings.TrimPrefix(a, "--"), "=")
		switch {
		case isString[name]:
			if !hasVal {
				i++
				if i >= len(args) {
					return nil, nil, nil, usagef("--%s requires a value", name)
				}
				val = args[i]
			}
			values[name] = val
		case isBool[name]:
			if hasVal {
				bools[name] = val == "true" || val == "1"
				if val != "true" && val != "false" && val != "1" && val != "0" {
					return nil, nil, nil, usagef("--%s must be true or false", name)
				}
			} else {
				bools[name] = true
			}
		default:
			return nil, nil, nil, usagef("unknown flag --%s", name)
		}
	}
	return positional, values, bools, nil
}

type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }
func usagef(format string, args ...any) error {
	return &usageError{msg: fmt.Sprintf(format, args...)}
}
