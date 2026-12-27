package cli

// ctl watch-gates: the operator wake-up surface for help states.
//
// Help states (pending approval, open pause, open gate episode,
// pending outbox) already enqueue outbox rows in the same
// transaction as the state change; the coordinator dispatcher
// delivers them to the configured sink (log floor, signed
// webhook) within its 2s tick. This command is the pull side a
// supervisor/cron can run: it polls GET /v1/status (owner or
// bounded agent identity) and prints one JSON line per *change*
// in the help signature — deduped, typed, and within one poll
// interval (default 1s) of the state appearing. Without
// --follow it prints the current signature once and exits 0
// (cron-friendly); with --follow it streams changes until
// interrupted.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"time"

	"slot-sniper/internal/rpc"
)

// helpSignature is the dedupe identity of one help-state
// snapshot. Counts only: IDs ride the outbox payloads, so this
// line never carries identity material or codes.
type helpSignature struct {
	PendingApprovals int64 `json:"pending_approvals"`
	OpenPauses       int64 `json:"open_pauses"`
	OpenGateEpisodes int64 `json:"open_gate_episodes"`
	NeedsCode        int64 `json:"needs_code_requests"`
	PendingOutbox    int64 `json:"pending_outbox"`
}

func signatureOf(s rpc.StatusResponse) helpSignature {
	return helpSignature{
		PendingApprovals: s.PendingApprovals,
		OpenPauses:       s.OpenPauses,
		OpenGateEpisodes: s.OpenGateEpisodes,
		NeedsCode:        s.NeedsCodeRequests,
		PendingOutbox:    s.PendingOutbox,
	}
}

// states names the typed help states present in the signature,
// in a stable order, for consumers that branch on state names
// rather than counts.
func (h helpSignature) states() []string {
	states := []string{}
	if h.NeedsCode > 0 {
		states = append(states, "needs_code")
	}
	if h.OpenGateEpisodes > 0 {
		states = append(states, "gate_open")
	}
	if h.OpenPauses > 0 {
		states = append(states, "pause_open")
	}
	if h.PendingApprovals > 0 {
		states = append(states, "approval_pending")
	}
	if h.PendingOutbox > 0 {
		states = append(states, "outbox_pending")
	}
	return states
}

type helpLine struct {
	Type      string        `json:"type"` // always "help_state"
	Help      bool          `json:"help"`
	States    []string      `json:"states"`
	Signature helpSignature `json:"signature"`
	CoordNow  time.Time     `json:"coord_now"`
}

func (c *ctl) watchGates(args []string) error {
	_, vals, bools, err := extractFlags(args, []string{"interval-ms"}, []string{"follow"})
	if err != nil {
		return err
	}
	interval := time.Second
	if raw := vals["interval-ms"]; raw != "" {
		ms, err := strconv.Atoi(raw)
		if err != nil || ms < 100 || ms > 60000 {
			return usagef("ctl watch-gates --interval-ms must be 100..60000")
		}
		interval = time.Duration(ms) * time.Millisecond
	}
	return watchGatesLoop(c.ctx, func() (rpc.StatusResponse, error) {
		return c.rpc.Status(c.ctx)
	}, c.stdout, bools["follow"], interval)
}

// watchGatesLoop polls fetch and emits a helpLine whenever the
// signature changes (first poll always emits). One-shot mode
// emits once and returns; follow mode runs until ctx ends,
// which is a clean stop for a supervisor (exit 0 via caller
// only in one-shot; follow interruption is ctx error).
func watchGatesLoop(ctx context.Context, fetch func() (rpc.StatusResponse, error), out io.Writer, follow bool, interval time.Duration) error {
	if interval <= 0 {
		interval = time.Second
	}
	enc := json.NewEncoder(out)
	var last *helpSignature
	for {
		status, err := fetch()
		if err != nil {
			return err
		}
		sig := signatureOf(status)
		if last == nil || *last != sig {
			states := sig.states()
			if err := enc.Encode(helpLine{
				Type: "help_state", Help: len(states) > 0,
				States: states, Signature: sig, CoordNow: status.CoordNow,
			}); err != nil {
				return fmt.Errorf("ctl watch-gates: write: %w", err)
			}
			last = &sig
		}
		if !follow {
			return nil
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
