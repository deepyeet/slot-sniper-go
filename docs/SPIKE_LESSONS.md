# Spike lessons — Python slot-sniper (2026-12-20) → Go rewrite

The Python implementation (`../slot-sniper-python/`, P0–P4,
767 tests green, stdlib-only) is treated as a **first spike**: it proved
the domain model and, more valuably, surfaced where the design breaks.
The Go rewrite keeps the proven semantics, fixes the structural issues
below by construction where possible, and does not port code line-by-line.

## Semantics that proved correct — keep

- Success = verified read-back (VERIFY), never submit response/click/200.
- Capacity ≠ reservable; selection gates on `reservable` only, structured
  fields only, strict floor (`starts_at > floor`), no fallback relaxation.
- Idempotency classes read / idempotent_write / once; `once` steps never
  blind-retry; ambiguous outcome → re-verify held state first.
- Partial-effects guard: mutating failure + fingerprint change = replay
  forbidden, resume refuses, human/agent inspects.
- Book-only default; destructive steps blocked unless policy explicitly
  allows; changer lease (provider, account) never auto-reclaimed; delete
  permit one-per-held_id consumed before POST; change requires explicit
  `allow_change_risk` + strictly-better reservable target + fresh read.
- Payment/captcha/consent/otp/auth gates → NEEDS_HUMAN even in AUTO.
  Captcha = detect → pause → takeover in same session → verify → resume.
  No solver services, ever.
- Tier ladder monotonic + classified dispatch only: deterministic →
  observe_act cache → agent_step → human_pause. Compile-down only after
  VERIFY read-back, hash-bound approval, human-boundary gates carry over.
- Policy AUTO/ASK/NOTIFY; terms gate (stale/missing/unclear posture caps
  mode); alert-only providers NOTIFY-only, never reservable.
- Observed state + notify decision in one transaction, dedupe by key;
  booked/verified supersedes pending watching/triggered.
- Session state 0600 atomic replace every cycle, profile 0700, cleanup
  after task; secrets by name, domain-scoped, redacted from journal/logs;
  literal secrets rejected in step params.
- Only `fixture_verified` endpoint candidates back request builders;
  bundle/page sightings are leads. Unknown parse → maybe/site_changed,
  never assume open or sold-out. Loaded-state verified before judging.
- Multi-node: fenced leases (generation CAS), monotonic self-fencing,
  coordinator clock for expiry, policy version+hash with ack fencing,
  tightening re-gates, loosening new-runs-only, floor lowering ack-all,
  fail-slow partition table (destructive fails closed; booking only on
  last-acked policy within TTL + held re-read; partitioned quotas sum ≤ cap).
- Assistance tokens scoped/hash-only/single-use/expiring; pause_id alone
  never resumes. Agent ceiling: agent-class principals cannot reach
  owner-only ops regardless of roles. Empty accounts = none; `["*"]` is
  the only wildcard. Idempotency replay re-authorizes against current state.

## Structural issues found — fix by construction in Go

1. **Free-text failure classification is a whack-a-mole sink.** The single
   biggest cost in the spike: ~10 review rounds of morphology/synonym/
   camelCase/plural/split key-value leaks in `core/classify.py` (presses→
   presse, `{"approval":"held"}`, ancestor-action booleans, result-flag
   roots…). Every round closed a class and the next probe found kin.
   Lesson: **safety gates must never parse prose.** In Go: closed typed
   error/failure enums end-to-end; drivers return structured outcomes;
   any unstructured text is advisory display only, and unknown/untyped
   outcomes fail closed (human) by type, not by string matching. If a
   text classifier exists at all, it may only *escalate toward human*,
   never clear a gate.
2. **Black-box tiers can't be intercepted or timed out.** Agent/delegate
   actions were audited post-hoc, not prevented; timeouts were post-hoc
   because a tier call couldn't be interrupted. Go fix: `context.Context`
   cancellation through every tier/driver call, hard deadlines enforced
   by the seam, and driver tool-calls routed through the policy gate
   hook *before* execution (design the driver interface around this).
3. **Seams designed but never wired.** Approval issuance (runner never
   called `issue_approval`), `approval_requery`/`pause_resume_requery`
   execution, drift NOTICE/LOUD → outbox, notification approval actions,
   human wait-time metrics. Lesson: no seam without a consumer in the
   same milestone; an unwired seam is a bug, tracked as such.
4. **Cross-seam invariants fell between phases.** Pause inertness relied
   on planner honoring `enabled=0`, but job claiming didn't check watch
   enabled — a paused watch's job could still be claimed. Lesson:
   invariants get one enforcement point (claim path checks enabled +
   policy ack + lease in one transaction), tested at that point.
5. **Legacy unfenced paths linger.** Unfenced `claim_job/complete_job/
   fail_job` kept "for compat" next to fenced versions. Go: one path,
   fenced, from day one; delete compat shims in the milestone that
   obsoletes them.
6. **Authz was deployment-load-bearing.** CLI uid→principal + root-owned
   config + forced-command flag pinning; anyone with writable DB access
   bypasses authz by editing SQLite. Go + tsnet fix: identity from
   tailnet WhoIs (node/user/tags) at the transport, service owns the DB,
   no shell-accessible state dir as a trust boundary. Keep agent ceiling
   and owner/account binding; drop flag-pinning theatre.
7. **Watchdog pause bound keyed on frozen progress** — a human_pause
   heartbeat incrementing `progress_seq` and renewing its deadline is
   never wedged (P2 residual gap 9). Fix: bound total pause duration
   regardless of claimed progress; progress claims don't renew caps.
8. **Snapshot grace was a time bound, not a count bound** — multiple
   pre-staged intents could all issue inside the 180s grace window.
   Fix: per-lease single-saga limit enforced in the store.
9. **In-memory coordinator state** (watchdog progress baselines) lost on
   restart; budget windows fixed-window phase-unaligned across nodes;
   saga local clock had to be injected or timestamps froze at snapshot.
   Fix: persist baselines, coordinator time is the only clock and is
   passed explicitly, budget accounting in the store transaction.
10. **Event-table scans for idempotency/approval lookup** (limit 10k
    newest-first). Fix: indexed tables from the first schema.
11. **Unbounded growth**: audit/idempotency/assistance tables, no
    retention. Fix: retention job + TTL columns in schema v1.
12. **Cost cap depended on caller-supplied estimate**; with no estimate
    it only stopped subsequent engagements. Fix: driver-reported usage
    per call, cap checked pre-engagement with a conservative default
    estimate owned by the seam, not the caller.
13. **Legacy cache grandfathering** (unbound observe_act entries) was a
    migration concession. Go: cache entries bound to params+target from
    birth; no grandfathering path exists.
14. **Fixtures synthesized, shapes unverified.** Weverse JP fixtures from
    documented shapes; Weverse Shop endpoint a hypothesis, client
    blocked until capture. Keep the provenance gate; do not let the
    rewrite quietly promote hypotheses. First live use still needs an
    owner-run capture + terms re-read.
15. **Session kill/restart only file-level tested** (no real browser).
    Go milestone must include a real-browser-process kill/restart test
    against a local fake site before any provider is called done.
16. **Review sign-off debt.** Independent P1 sign-off never landed;
    P3/P4 post-fix sign-offs unrecorded. Process fix (standing loop):
    design review → implement → multiple independent reviews →
    test+review to sign-off, per unit, no self-sign-off.
17. **Stdlib-only constraint cost more than it saved** (hand-rolled
    everything, no real transport/driver). Go rewrite may use libraries
    freely; each dependency justified in one line (what it replaces,
    license, maintenance, cross-compile impact).

## What Go + tsnet changes (the point of the rewrite)

- **In-process tailnet**: each role (coordinator, executor node, control
  client) embeds tsnet as its own node — no SSH forced commands, no
  separate sidecar, identity via WhoIs, ListenTLS with tailnet certs.
  This replaces the spike's unbuilt "live transport" and the P4 CLI/SSH
  authz deployment. **Prep only for now**: code + compile + fake-transport
  tests; no live enrollment, no auth keys, no ACL/tag changes without
  Owner's explicit go-ahead.
- **Single static binary**, cross-compiled: Pi linux/arm64 (coordinator),
  WSL/Windows + cloud linux/amd64 (executors). Pure-Go SQLite preferred
  if it doesn't compromise WAL/concurrency semantics; cgo decision is
  reviewer's to make and justify.
- **Real concurrency + cancellation**: goroutines/context for pollers,
  tier timeouts, watchdog; race detector in CI-equivalent test runs.
- **Typed everything**: failure kinds, gates, statuses as closed enums
  with exhaustive switches; `go vet` + staticcheck-class linting.

## Non-goals (unchanged from spike DESIGN §11)

No Kubernetes/Postgres/multi-tenancy, no Temporal-class workflow engine,
no captcha solving, no stealth arms race, no live test-booking ever,
no credentials in config/argv/logs/journal/model context.
