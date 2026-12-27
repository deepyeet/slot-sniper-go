package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"slot-sniper/internal/config"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/rpc"
	tsnettransport "slot-sniper/internal/transport/tsnet"
)

// runCtl implements `ctl --config <toml> [transport flags]
// <command> [args]`. Every command is one RPC (mutations carry a
// fresh idempotency key; a retry is a new owner action, never a
// silent replay of a stale decision). Output is JSON for machine
// reads except approval show, which is human-first (R4-9: owner
// never approves blind) with the full preimage/recipe printed.
func runCtl(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return exitFor(ctlDispatch(ctx, args, stdin, stdout, stderr), stderr)
}

func ctlDispatch(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flagSet("ctl", stderr)
	configPath := fs.String("config", "", "ctl config TOML (required)")
	unsafeLoopback := fs.Bool("unsafe-loopback-test", false, "127.0.0.1-only synthetic-peer transport (prep/local only)")
	loopbackPeer := fs.String("loopback-peer", "", "synthetic peer id (owner/agent principal_id) for --unsafe-loopback-test")
	enroll := fs.Bool("enroll", false, "allow first tsnet enrollment (live_tsnet builds only; owner action)")
	agentCtl := fs.Bool("agent-ctl", false, "advertise tag:p-ss-agent-ctl (bounded agent identity) instead of untagged owner")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		return usagef("ctl: --config is required")
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return usagef("ctl: command required (status|metrics|watch|policy|executor|approval|approve|approve-compile|pause|changer|run)")
	}
	cfg, err := config.LoadCtl(*configPath)
	if err != nil {
		return err
	}
	if cfg.CoordUseTLS {
		return fmt.Errorf("ctl: coord_use_tls=true is not supported by the client transport (plain HTTP over WireGuard, O8)")
	}
	logger := newLogger(stderr)
	client, baseURL, err := clientTransport(tsnettransport.RoleCtl,
		cfg.TSNetHostname, cfg.TSNetStateDir, cfg.CoordAddr,
		cfg.ExpectedCoordTag, cfg.ExpectedCoordNodeID,
		*unsafeLoopback, *loopbackPeer, *enroll, *agentCtl, logger)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	rpcClient, err := rpc.NewClient(baseURL, client.HTTPClient(), domain.NewRealMonotonicClock())
	if err != nil {
		return err
	}
	c := &ctl{ctx: ctx, rpc: rpcClient, stdin: stdin, stdout: stdout, stderr: stderr}
	return c.dispatch(rest)
}

type ctl struct {
	ctx    context.Context
	rpc    *rpc.Client
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
}

func (c *ctl) idem() (string, error) { return rpc.NewIdempotencyKey() }

func (c *ctl) printJSON(v any) error {
	enc := json.NewEncoder(c.stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (c *ctl) dispatch(args []string) error {
	switch args[0] {
	case "status":
		if len(args) != 1 {
			return usagef("ctl status: no arguments")
		}
		resp, err := c.rpc.Status(c.ctx)
		if err != nil {
			return err
		}
		return c.printJSON(resp)
	case "metrics":
		if len(args) != 1 {
			return usagef("ctl metrics: no arguments")
		}
		resp, err := c.rpc.Metrics(c.ctx)
		if err != nil {
			return err
		}
		_, err = c.stdout.Write(append(resp.Metrics, '\n'))
		return err
	case "watch":
		return c.watch(args[1:])
	case "policy":
		return c.policy(args[1:])
	case "executor":
		return c.executor(args[1:])
	case "approval":
		return c.approval(args[1:])
	case "approve":
		return c.decide(args[1:], false, true)
	case "approve-compile":
		return c.decide(args[1:], true, true)
	case "pause":
		return c.pause(args[1:])
	case "changer":
		return c.changer(args[1:])
	case "run":
		return c.run(args[1:])
	case "watch-gates":
		return c.watchGates(args[1:])
	case "code":
		return c.code(args[1:])
	default:
		return usagef("ctl: unknown command %q", args[0])
	}
}

func (c *ctl) watch(args []string) error {
	if len(args) == 0 {
		return usagef("ctl watch: list|pause|resume required")
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return usagef("ctl watch list: no arguments")
		}
		watches, err := c.rpc.Watches(c.ctx)
		if err != nil {
			return err
		}
		dtos := make([]rpc.WatchDTO, 0, len(watches))
		for _, w := range watches {
			dtos = append(dtos, rpc.WatchToDTO(w))
		}
		return c.printJSON(rpc.WatchesResponse{Watches: dtos})
	case "pause", "resume":
		if len(args) != 2 {
			return usagef("ctl watch %s <watch_id>", args[0])
		}
		key, err := c.idem()
		if err != nil {
			return err
		}
		var resp rpc.PolicyMutationResponse
		if args[0] == "pause" {
			resp, err = c.rpc.PauseWatch(c.ctx, args[1], key)
		} else {
			resp, err = c.rpc.ResumeWatch(c.ctx, args[1], key)
		}
		if err != nil {
			return err
		}
		return c.printJSON(resp)
	default:
		return usagef("ctl watch: unknown subcommand %q", args[0])
	}
}

func (c *ctl) policy(args []string) error {
	if len(args) == 0 || args[0] != "apply" {
		return usagef("ctl policy apply --file <policy.toml>")
	}
	fs := flagSet("ctl policy apply", c.stderr)
	file := fs.String("file", "", "policy TOML to apply (required)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *file == "" || fs.NArg() != 0 {
		return usagef("ctl policy apply --file <policy.toml>")
	}
	policy, hash, err := config.LoadPolicy(*file)
	if err != nil {
		return err
	}
	key, err := c.idem()
	if err != nil {
		return err
	}
	resp, err := c.rpc.ApplyPolicy(c.ctx, *policy, key)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "policy hash %s\n", hash)
	return c.printJSON(resp)
}

func (c *ctl) executor(args []string) error {
	if len(args) == 0 {
		return usagef("ctl executor register|revoke required")
	}
	switch args[0] {
	case "register":
		fs := flagSet("ctl executor register", c.stderr)
		file := fs.String("file", "", "executor policy JSON file (required)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *file == "" || fs.NArg() != 0 {
			return usagef("ctl executor register --file <executor.json>")
		}
		data, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		var exec domain.ExecutorPolicy
		dec := json.NewDecoder(strings.NewReader(string(data)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&exec); err != nil {
			return fmt.Errorf("ctl executor register: decode %s: %w", *file, err)
		}
		if err := exec.Validate(); err != nil {
			return err
		}
		key, err := c.idem()
		if err != nil {
			return err
		}
		resp, err := c.rpc.RegisterExecutor(c.ctx, exec, key)
		if err != nil {
			return err
		}
		return c.printJSON(resp)
	case "revoke":
		if len(args) != 2 {
			return usagef("ctl executor revoke <node_id>")
		}
		key, err := c.idem()
		if err != nil {
			return err
		}
		resp, err := c.rpc.RevokeExecutor(c.ctx, args[1], key)
		if err != nil {
			return err
		}
		return c.printJSON(resp)
	default:
		return usagef("ctl executor: unknown subcommand %q", args[0])
	}
}

func (c *ctl) approval(args []string) error {
	if len(args) == 0 {
		return usagef("ctl approval show|approve|deny required")
	}
	switch args[0] {
	case "show":
		if len(args) != 2 {
			return usagef("ctl approval show <approval_id>")
		}
		rec, err := c.rpc.PollApproval(c.ctx, args[1])
		if err != nil {
			return err
		}
		_, err = io.WriteString(c.stdout, formatApproval(rpc.ApprovalToDTO(rec)))
		return err
	case "approve":
		return c.decide(args[1:], false, true)
	case "deny":
		return c.decide(args[1:], false, false)
	default:
		return usagef("ctl approval: unknown subcommand %q", args[0])
	}
}

// decide handles approve / approve-compile / approval deny. The
// approval is shown first (stderr) so the decision is never blind
// even when invoked directly (R4-9).
func (c *ctl) decide(args []string, compile, approve bool) error {
	pos, vals, _, err := extractFlags(args, []string{"reason"}, nil)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("ctl approve <approval_id> [--reason <text>]")
	}
	approvalID := pos[0]
	reason := vals["reason"]
	rec, err := c.rpc.PollApproval(c.ctx, approvalID)
	if err != nil {
		return err
	}
	fmt.Fprint(c.stderr, formatApproval(rpc.ApprovalToDTO(rec)))
	key, err := c.idem()
	if err != nil {
		return err
	}
	if compile {
		out, err := c.rpc.ApproveCompile(c.ctx, approvalID, approve, reason, key)
		if err != nil {
			return err
		}
		return c.printJSON(rpc.ApprovalToDTO(out))
	}
	out, err := c.rpc.DecideApproval(c.ctx, approvalID, approve, reason, key)
	if err != nil {
		return err
	}
	return c.printJSON(rpc.ApprovalToDTO(out))
}

// formatApproval renders an approval for the owner: identity,
// status, target_hash, the full preimage_json, and for
// compile_down the full recipe steps + carried gates (R4-9).
func formatApproval(a rpc.ApprovalDTO) string {
	var b strings.Builder
	fmt.Fprintf(&b, "approval_id: %s\n", a.ApprovalID)
	fmt.Fprintf(&b, "kind: %s\nstatus: %s\n", a.Kind, a.Status)
	fmt.Fprintf(&b, "watch_id: %s\naccount_id: %s\n", a.WatchID, a.AccountID)
	if a.RunID != "" {
		fmt.Fprintf(&b, "run_id: %s\n", a.RunID)
	}
	fmt.Fprintf(&b, "target_hash: %s\n", a.TargetHash)
	fmt.Fprintf(&b, "requested_at: %s\nexpires_at: %s\n",
		a.RequestedAt.Format("2006-01-02T15:04:05Z07:00"),
		a.ExpiresAt.Format("2006-01-02T15:04:05Z07:00"))
	if a.DecidedBy != "" {
		fmt.Fprintf(&b, "decided_by: %s\n", a.DecidedBy)
	}
	b.WriteString("preimage_json:\n")
	if a.PreimageJSON == "" {
		b.WriteString("  <empty — coordinator stripped it or none recorded; do not approve blind>\n")
	} else {
		var pretty strings.Builder
		var v any
		if err := json.Unmarshal([]byte(a.PreimageJSON), &v); err == nil {
			if data, err := json.MarshalIndent(v, "  ", "  "); err == nil {
				pretty.WriteString("  ")
				pretty.Write(data)
				pretty.WriteString("\n")
			}
		}
		if pretty.Len() == 0 {
			fmt.Fprintf(&b, "  %s\n", a.PreimageJSON)
		} else {
			b.WriteString(pretty.String())
		}
	}
	if a.Recipe != nil {
		fmt.Fprintf(&b, "recipe (compile_down):\n  action_key: %s\n  recipe_hash: %s\n  steps:\n",
			a.Recipe.ActionKey, a.Recipe.RecipeHash)
		for i, step := range a.Recipe.Steps {
			fmt.Fprintf(&b, "    %d. kind=%s endpoint=%s selector=%q\n",
				i+1, step.Kind, step.EndpointName, step.Selector)
		}
		b.WriteString("  carried_gates:")
		if len(a.CarriedGates) == 0 {
			b.WriteString(" <none>")
		}
		for _, g := range a.CarriedGates {
			fmt.Fprintf(&b, " %s", g)
		}
		b.WriteString("\n")
	} else if len(a.CarriedGates) > 0 {
		b.WriteString("carried_gates:")
		for _, g := range a.CarriedGates {
			fmt.Fprintf(&b, " %s", g)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func (c *ctl) pause(args []string) error {
	if len(args) == 0 {
		return usagef("ctl pause show|issue-token|resume required")
	}
	switch args[0] {
	case "show":
		if len(args) != 2 {
			return usagef("ctl pause show <pause_id>")
		}
		rec, err := c.rpc.PollPause(c.ctx, args[1])
		if err != nil {
			return err
		}
		return c.printJSON(rpc.PauseToDTO(rec))
	case "issue-token":
		if len(args) != 2 {
			return usagef("ctl pause issue-token <pause_id>")
		}
		// The raw token is printed exactly once, to stdout, for the
		// owner to hand to the human at the browser. It is never
		// logged by this process.
		resp, err := c.rpc.IssuePauseToken(c.ctx, args[1])
		if err != nil {
			return err
		}
		return c.printJSON(resp)
	case "resume":
		pos, _, bools, err := extractFlags(args[1:], nil, []string{"token-stdin"})
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return usagef("ctl pause resume <pause_id> --token-stdin")
		}
		token, err := c.readToken(bools["token-stdin"])
		if err != nil {
			return err
		}
		rec, err := c.rpc.ResumePause(c.ctx, pos[0], token)
		if err != nil {
			return err
		}
		return c.printJSON(rpc.PauseToDTO(rec))
	default:
		return usagef("ctl pause: unknown subcommand %q", args[0])
	}
}

// readToken obtains the assistance token strictly from stdin
// (--token-stdin) or, when stdin is a TTY and the flag is absent,
// a no-echo-style prompt on stderr reading one line. The token is
// never taken from argv and never echoed/logged.
func (c *ctl) readToken(tokenStdin bool) (string, error) {
	if !tokenStdin {
		if f, ok := c.stdin.(*os.File); ok {
			if info, err := f.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
				fmt.Fprint(c.stderr, "assistance token: ")
				return readTokenLine(c.stdin)
			}
		}
		return "", usagef("ctl pause resume: --token-stdin is required (tokens must never appear in argv)")
	}
	return readTokenLine(c.stdin)
}

func readTokenLine(r io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(r, 4096)).ReadString('\n')
	token := strings.TrimSpace(line)
	if token == "" {
		if err != nil && err != io.EOF {
			return "", fmt.Errorf("ctl pause resume: read token: %w", err)
		}
		return "", usagef("ctl pause resume: empty token on stdin")
	}
	return token, nil
}

func (c *ctl) changer(args []string) error {
	if len(args) != 3 || args[0] != "force-release" {
		return usagef("ctl changer force-release <provider> <account_id>")
	}
	key, err := c.idem()
	if err != nil {
		return err
	}
	if err := c.rpc.ForceReleaseChanger(c.ctx, args[1], args[2], key); err != nil {
		return err
	}
	return c.printJSON(rpc.AckResponse{OK: true})
}

func (c *ctl) run(args []string) error {
	if len(args) == 0 {
		return usagef("ctl run show|clear required")
	}
	switch args[0] {
	case "show":
		if len(args) != 2 {
			return usagef("ctl run show <run_id>")
		}
		rec, err := c.rpc.Run(c.ctx, args[1])
		if err != nil {
			return err
		}
		return c.printJSON(rpc.RunToDTO(rec))
	case "clear":
		// POST /v1/runs/owner-clear (R3-1).
		pos, vals, bools, err := extractFlags(args[1:], []string{"reason-code"}, []string{"resume-watch"})
		if err != nil {
			return err
		}
		if len(pos) != 1 || vals["reason-code"] == "" {
			return usagef("ctl run clear <run_id> --reason-code <code> [--resume-watch]")
		}
		reasonCode, resumeWatch := vals["reason-code"], bools["resume-watch"]
		key, err := c.idem()
		if err != nil {
			return err
		}
		if err := c.rpc.OwnerClearRun(c.ctx, pos[0], reasonCode, resumeWatch, key); err != nil {
			return err
		}
		return c.printJSON(rpc.AckResponse{OK: true})
	default:
		return usagef("ctl run: unknown subcommand %q", args[0])
	}
}

// code implements `ctl code submit`: the operator manual
// email-code relay. The code is read from stdin only
// (--code-stdin required; --code in argv is rejected before
// dispatch), bound to the exact pending run/hold/watch/slot/
// date from the needs_code help notification, and never echoed.
func (c *ctl) code(args []string) error {
	if len(args) == 0 || args[0] != "submit" {
		return usagef("ctl code submit --run <run_id> --hold <hold_id> --watch <watch_id> --slot <slot_id> --date <YYYY-MM-DD> --code-stdin")
	}
	pos, vals, bools, err := extractFlags(args[1:],
		[]string{"run", "hold", "watch", "slot", "date"}, []string{"code-stdin"})
	if err != nil {
		return err
	}
	if len(pos) != 0 || vals["run"] == "" || vals["hold"] == "" ||
		vals["watch"] == "" || vals["slot"] == "" || vals["date"] == "" {
		return usagef("ctl code submit --run <run_id> --hold <hold_id> --watch <watch_id> --slot <slot_id> --date <YYYY-MM-DD> --code-stdin")
	}
	if !bools["code-stdin"] {
		return usagef("ctl code submit: --code-stdin is required (codes must never appear in argv)")
	}
	code, err := readTokenLine(c.stdin)
	if err != nil {
		return err
	}
	resp, err := c.rpc.SubmitEmailCode(c.ctx, rpc.ManualCodeSubmitRequest{
		RunID: vals["run"], HoldID: vals["hold"], WatchID: vals["watch"],
		SlotID: vals["slot"], Date: vals["date"], Code: code,
	})
	if err != nil {
		return err
	}
	return c.printJSON(resp)
}
