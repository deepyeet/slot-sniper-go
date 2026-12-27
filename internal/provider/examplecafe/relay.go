package examplecafe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"slot-sniper/internal/domain"
)

// Email-code relay mechanism (owner decision 2026-12-22): the
// booking email is the agent mailbox, so the auth code and the
// confirmation email land in a mailbox agent can already read via
// the agent_mail connector — no personal mail access, ever. The
// executor must not hold mailbox credentials: mailbox reading is
// coordinator/relay-tier only, and the code crosses to the
// executor as a typed, single-use relay step.
//
// Exact mechanism (typed RPC built 2026-12-22 — route #43,
// executor-only, agent ceiling unchanged; the live mailbox
// source is BLOCKED, see below — this file is the interface +
// coordinator-side broker + fakes):
//
// LIVE-SOURCE BLOCKER (exact, verified 2026-12-22): the
// agent_mail CLI exists only on the agent VM
// (/opt/agent/bin/agent-mail); the coordinator runs in Pi Docker
// with no such access, so the coordinator cannot read the agent
// mailbox. Independently, the agent_mail connector doc states
// verification codes in message/thread reads appear as a
// [credential:<id>] placeholder and must never be recovered —
// so even a VM-side reader using the connector cannot extract
// the café code. There is therefore NO real MailboxSource
// today: production wiring is config-gated
// (code_relay_source = "none", the only accepted value) to
// UnavailableMailboxSource, and every relay request fails
// closed typed needs_code. Design options are in
// docs/EXAMPLE_CAFE.md; none is implemented or faked here.
//
//  1. Watch config carries identity/email SecretRefs only —
//     exactly ExampleIdentityRef / ExampleEmailRef for the standing
//     scope (deploy must use those names verbatim). The booking
//     identity (name/phone) lives in executor/coordinator config
//     at the appropriate tier — never in docs, commits, logs,
//     memory, or test fixtures.
//  2. When the saga reaches the code step, the executor sends a
//     typed CodeRequest (run, hold, watch, email ref, slot, date,
//     hold deadline)
//     to the coordinator over the existing authenticated RPC. No
//     code, no mailbox credential, and no identity material ride
//     that request.
//  3. The coordinator tier — the only tier that may hold
//     mailbox access (today it has none: blocker above) —
//     polls the mailbox during the hold window only,
//     sender-filtered to the exact café mail domain, extracts the
//     code, and returns it single-use (consumed registry keyed on
//     the mailbox message ID), bound to that run/hold, with the
//     hold deadline as its TTL. The code is never journaled or logged
//     on either side (EmailCode redacts itself).
//  4. The executor-side CodeRelay adapter consumes the returned
//     code immediately in SubmitEmailCode. A timeout is typed
//     needs_code; the hold expires and the slot releases.
//  5. The confirmation email lands in the same agent mailbox; the
//     coordinator reads it and notifies the owner with the full
//     reservation details under the booking name. Read-back via
//     the provider remains the booking proof; the email is the
//     owner-facing receipt.
//
// One-reservation-per-email implication: the agent mailbox is
// unused for the café, so this watch is fine. Future café watches
// need distinct booking emails, or reuse of this mailbox only
// after the prior reservation is cancelled/completed; policy
// should enforce one active watch per email ref.

// CafeMailDomain is the documented sender domain of the auth-code
// and confirmation mail. The coordinator filters on it; mail from
// any other sender is never treated as a code source.
const CafeMailDomain = "mail-example-cafe.jp"

// MailboxMessage is one message read by the coordinator-tier
// mailbox source. MessageID is the mailbox's stable message
// identity and is mandatory: the relay's consumed registry keys
// single-use on it, so a message without an ID can never supply
// a code. ReceivedAt is likewise mandatory. Body is consumed by
// the extractor and never logged or journaled; String/GoString
// redact it (and the subject) so formatting cannot leak a code.
type MailboxMessage struct {
	MessageID  string
	From       string
	Subject    string
	Body       string
	ReceivedAt time.Time
}

func (m MailboxMessage) String() string {
	return fmt.Sprintf("MailboxMessage{MessageID:%q From:%q ReceivedAt:%s Subject:[redacted] Body:[redacted]}",
		m.MessageID, m.From, m.ReceivedAt.Format(time.RFC3339))
}

// GoString redacts %#v formatting, which would otherwise render
// Subject/Body directly.
func (m MailboxMessage) GoString() string { return m.String() }

// MarshalJSON redacts Subject/Body: a journaled or logged message
// keeps only its identity metadata (message ID, sender,
// received-at), never the code-bearing subject or body.
func (m MailboxMessage) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		MessageID  string    `json:"message_id"`
		From       string    `json:"from"`
		Subject    string    `json:"subject"`
		Body       string    `json:"body"`
		ReceivedAt time.Time `json:"received_at"`
	}{
		MessageID:  m.MessageID,
		From:       m.From,
		Subject:    "[redacted]",
		Body:       "[redacted]",
		ReceivedAt: m.ReceivedAt,
	})
}

// MailboxQuery bounds a coordinator mailbox wait to exactly one
// run/hold: the binding IDs from the CodeRequest, sender domain,
// not-before instant (code requests only match mail that arrives
// for this hold, never a stale code from an earlier attempt),
// and the hold deadline.
type MailboxQuery struct {
	RunID        string
	HoldID       string
	WatchID      string
	EmailRef     domain.SecretRef
	SlotID       string
	Date         string
	SenderDomain string
	NotBefore    time.Time
	Deadline     time.Time
}

// MailboxSource is the coordinator-tier mailbox seam. No live
// implementation exists today (blocker in the package comment
// above): the config-gated production source is
// UnavailableMailboxSource. It must never be wired into the
// executor.
type MailboxSource interface {
	WaitMessage(ctx context.Context, query MailboxQuery) (MailboxMessage, error)
}

// CodeExtractor extracts the auth code from a message body. The
// real code format is unverified until fixture capture, so
// extraction is injected rather than guessed here.
type CodeExtractor func(body string) (EmailCode, bool)

// AgentMailboxRelay is the coordinator-side CodeRelay broker: it
// waits on the mailbox source for café-domain mail inside the
// hold window and returns the extracted code single-use, bound
// to one run/hold. It holds no credentials itself — the source
// does, at coordinator tier.
//
// Single-use is enforced by a consumed registry keyed on
// MessageID: once a message has supplied a code, the same
// message can never supply another — not for the same hold, and
// not reused across a different watch, slot, run, or hold. The
// registry lives as long as the relay; a coordinator restart
// must not resurrect consumed messages inside a live hold window
// (the deploy unit owns that persistence, or restarts fail the
// hold closed into needs_code).
type AgentMailboxRelay struct {
	Source  MailboxSource
	Extract CodeExtractor
	Now     func() time.Time

	mu       sync.Mutex
	consumed map[string]consumedCode
}

// consumedCode records which run/hold consumed a message. It
// carries no code material.
type consumedCode struct {
	runID   string
	holdID  string
	watchID string
	slotID  string
	at      time.Time
}

var ErrMailboxUnavailable = errors.New("examplecafe: mailbox relay unavailable")

// WaitEmailCode implements CodeRelay. It fails closed
// (ErrCodeUnavailable) on: an unbound request (missing
// run/hold/watch/slot IDs or date, bad email ref, zero or
// incoherent timestamps — checked before the mailbox is
// touched); a nil source/extractor; a message with no MessageID
// or a zero ReceivedAt; a sender outside the exact café mail
// domain; a stale message predating the request (one minute of
// pre-request clock-skew grace only: the code mail is triggered
// by the identity submit just before the request is minted, and
// mailbox/coordinator clocks may skew) or arriving at/after the
// hold deadline (NO after-deadline grace — at expiry the hold
// is dead and the code is unusable, fail-closed); an
// unextractable body; or a message already consumed for any
// run/hold/watch/slot.
func (r *AgentMailboxRelay) WaitEmailCode(ctx context.Context, req CodeRequest) (EmailCode, error) {
	if r == nil || r.Source == nil || r.Extract == nil {
		return "", ErrCodeUnavailable
	}
	if err := req.Validate(); err != nil {
		return "", ErrCodeUnavailable
	}
	msg, err := r.Source.WaitMessage(ctx, MailboxQuery{
		RunID:        req.RunID,
		HoldID:       req.HoldID,
		WatchID:      req.WatchID,
		EmailRef:     req.EmailRef,
		SlotID:       req.SlotID,
		Date:         req.Date,
		SenderDomain: CafeMailDomain,
		NotBefore:    req.RequestedAt,
		Deadline:     req.HoldExpiresAt,
	})
	if err != nil {
		return "", ErrCodeUnavailable
	}
	if msg.MessageID == "" || msg.ReceivedAt.IsZero() {
		// No stable identity or no timestamp: single-use and
		// freshness cannot be proven, so the code is unusable.
		return "", ErrCodeUnavailable
	}
	if !senderInDomain(msg.From, CafeMailDomain) {
		return "", ErrCodeUnavailable
	}
	if msg.ReceivedAt.Before(req.RequestedAt.Add(-time.Minute)) ||
		!msg.ReceivedAt.Before(req.HoldExpiresAt) {
		// Stale code from an earlier attempt/hold, or mail that
		// arrived at/after this hold's deadline (no grace on
		// that side): never consume.
		return "", ErrCodeUnavailable
	}
	code, ok := r.Extract(msg.Body)
	if !ok || code == "" {
		return "", ErrCodeUnavailable
	}
	// Single-use: atomically claim the message for this
	// run/hold. A prior claim — same or different
	// watch/slot/run/hold — refuses, and the extracted code is
	// dropped rather than returned.
	now := time.Now()
	if r.Now != nil {
		now = r.Now()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.consumed == nil {
		r.consumed = map[string]consumedCode{}
	}
	if _, seen := r.consumed[msg.MessageID]; seen {
		return "", ErrCodeUnavailable
	}
	r.consumed[msg.MessageID] = consumedCode{
		runID: req.RunID, holdID: req.HoldID,
		watchID: req.WatchID, slotID: req.SlotID, at: now,
	}
	return code, nil
}

// senderInDomain reports whether from is a single addr-spec
// whose host is exactly domain, optionally with a display name:
// `Name <addr@domain>` or bare `addr@domain`, nothing else.
// Subdomains, suffix lookalikes (domain.evil.example), multiple
// @ signs, display-name spoofing, and any trailing junk after
// the closing angle bracket all fail: angle form requires
// exactly one < and one >, the string must END at that >, the
// display part must carry no @ or bracket, and the addr-spec
// must contain exactly one @ with a non-empty local part, no
// whitespace/quoting/comment characters, and the exact host.
func senderInDomain(from, domain string) bool {
	addr := strings.TrimSpace(from)
	if strings.ContainsAny(addr, "<>") {
		if strings.Count(addr, "<") != 1 || strings.Count(addr, ">") != 1 ||
			!strings.HasSuffix(addr, ">") {
			return false
		}
		lt := strings.Index(addr, "<")
		display := strings.TrimSpace(addr[:lt])
		if strings.ContainsAny(display, "@<>") {
			return false
		}
		addr = strings.TrimSpace(addr[lt+1 : len(addr)-1])
	}
	if strings.Count(addr, "@") != 1 ||
		strings.ContainsAny(addr, " \t<>\"'(),:;[]\\") {
		return false
	}
	local, host, _ := strings.Cut(addr, "@")
	if local == "" {
		return false
	}
	return strings.ToLower(host) == domain
}

// DigitCodeExtractor extracts the first run of exactly n digits
// as a code. It is a hypothesis about code shape for fakesite
// tests; the live extractor is set at fixture capture.
func DigitCodeExtractor(n int) CodeExtractor {
	return func(body string) (EmailCode, bool) {
		run := 0
		start := 0
		for i := 0; i <= len(body); i++ {
			if i < len(body) && body[i] >= '0' && body[i] <= '9' {
				if run == 0 {
					start = i
				}
				run++
				continue
			}
			if run == n {
				return EmailCode(body[start:i]), true
			}
			run = 0
		}
		return "", false
	}
}

// UnavailableMailboxSource is the config-gated production
// MailboxSource while no real source exists (blocker above):
// every wait fails closed ErrMailboxUnavailable, which the
// broker maps to ErrCodeUnavailable and the saga to typed
// needs_code. It reads no mailbox and guesses no code.
type UnavailableMailboxSource struct{}

// WaitMessage always fails closed; the query is not inspected
// and no mailbox is touched.
func (UnavailableMailboxSource) WaitMessage(context.Context, MailboxQuery) (MailboxMessage, error) {
	return MailboxMessage{}, ErrMailboxUnavailable
}

// ValidateOwnerScope reports whether req is inside the exact
// owner standing-book scope the relay may serve: the pinned
// watch ID, the pinned email ref, and a date inside the owner
// window (2027-03-10..11). The coordinator handler checks
// binding shape and principal account/provider binding
// generically; this provider-side check is the second lock, so
// a code can never be relayed for another watch, mailbox, or
// date even if a future watch is added to policy. It does not
// replace CodeRequest.Validate (binding shape) — callers run
// both, before any mailbox is touched.
func (r CodeRequest) ValidateOwnerScope() error {
	if r.WatchID != ExampleWatchID || r.EmailRef != ExampleEmailRef {
		return ErrCodeUnavailable
	}
	for _, d := range exampleScopeDates {
		if r.Date == d {
			return nil
		}
	}
	return ErrCodeUnavailable
}
