# Simple runbook

What runs, what it can and cannot do today, how it asks for
help, and the exact owner steps for the two human moments:
submitting an email code and the supervised capture walk.
This is a sanitized example (`example_cafe`); no real site,
identity, or booking scope is configured.

## Current posture (read this first)

- Two services: `slot-sniper coord` (coordinator: state,
  leases, outbox notifications, code relay) and
  `slot-sniper exec` (executor: observe + booking engine).
  In the current deployment both run on one host under
  systemd, talking over loopback.
- The cafe watch is observe/notify. Every cafe endpoint spec
  is provenance `hypothesis`, so the provider is hard-blocked:
  any live attempt fails closed as `fixture_unverified`
  before any network call. Nothing books live today, under
  any flag.
- The booking saga IS wired into the engine
  (`prepare_book` = observe/scan the exact target, no hold;
  `book` = hold -> identity -> email-code gate -> confirm ->
  read-back). It is proven end-to-end against the loopback
  fakesite only. Success is only ever a read-back match;
  a confirm response alone never counts as booked.
- Production assembly wires no standing authorization, no
  identity, and no automatic mailbox source, so even a
  promoted watch would refuse before select. Wiring alone
  enables nothing live.

## How it wakes you up (help states)

Help states surface two ways, both within seconds:

1. Outbox notifications. State changes enqueue a deduped
   outbox row in the same transaction; the dispatcher ticks
   every 2s to the log sink and, if configured, a signed
   webhook (Idempotency-Key = dedupe key). Help kinds:
   `gate_help` (a gate episode opened; payload carries
   episode/gate/watch/run/deadline), `needs_code` (payload
   carries run/hold/watch/slot/date/hold expiry — everything
   the code submit needs), plus pause and approval notices.
   Repeated polls of the same state notify once.
2. Status watch CLI, for a cron/hook check or a terminal:

       slot-sniper ctl --config <ctl.toml> watch-gates
       slot-sniper ctl --config <ctl.toml> watch-gates --follow

   One-shot prints one JSON line and exits 0 (cron-friendly:
   alert when `"help":true`). `--follow` polls every 1s by
   default and prints only when the help signature changes.
   Typed states, stable order: `needs_code`, `gate_open`,
   `pause_open`, `approval_pending`, `outbox_pending`.
   Counts only — no IDs or codes in these lines; IDs ride
   the outbox payloads above.

## Email code: manual relay (the only code source)

Honest state of the mailbox question:

- Agent mail tooling redacts verification codes to a
  placeholder reference; the raw code cannot and must not be
  recovered from it. There is **no automatic code source**.
- The coordinator holds no mailbox credentials and reads no
  mailbox. A dedicated mailbox reader would need explicit
  owner approval and a scoped credential; it is **not
  built**. Do not assume one exists.
- What exists is a manual relay: the operator reads the
  code in their own mailbox and submits it, bound to the
  exact pending run/hold.

Exact steps when a `needs_code` help state fires:

1. Note `run_id`, `hold_id`, `watch_id`, `slot_id`, `date`,
   and `hold_expires_at` from the `needs_code` outbox
   payload. The code window is the hold: the saga waits
   until hold expiry minus a safety margin, and the mailbox
   gate budget is 5 minutes. Be at the mailbox before the
   hold starts, not after the notification.
2. Read the code in your own mailbox.
3. Submit it on stdin (never in argv; `--code` is rejected):

       printf '%s\n' '<code>' | slot-sniper ctl --config <ctl.toml> \
         code submit --run <run_id> --hold <hold_id> \
         --watch <watch_id> --slot <slot_id> --date <YYYY-MM-DD> \
         --code-stdin

4. The executor polls the coordinator about every 2s and
   takes the code exactly once. Behavior on mistakes:
   wrong binding -> generic 404 (nothing consumed);
   second submit -> 409, first code wins; after hold
   expiry -> refused; non-digit/overlong code -> 400.
   Only the owner principal may submit (agent/executor 403).
5. If the site rejects the code, the saga may ask again
   inside the same hold: a fresh `needs_code` notification
   fires (new attempt) and you submit the new code the
   same way.
6. The pending code lives in coordinator RAM only. If the
   coordinator restarts inside the hold, the pending state
   is gone and the hold fails closed as `needs_code`;
   nothing is replayed from disk.

## Capture prep and the supervised walk

Capture is dry-run prep only today. It refuses live booking
unconditionally and makes zero network calls:

    slot-sniper capture --provider example_cafe \
      --out <manifest.json> --i-have-owner-capture-go --dry-run

`--dry-run` is required — there is no implicit mode; omitting
it (without `--live`) is a usage error and writes nothing.
The manifest is a structural fixture: endpoint shapes with
`hypothesis` provenance, the flow-state skeleton (S0-S11 +
gates G1/G2 with kinds/levels/budgets), and the redaction
list. No PII, no cookies, no codes. It refuses unknown
providers and refuses to overwrite an existing manifest.
`--live` refuses as `live_capture_unavailable`, writes
nothing, and dials nothing. The capture gate additionally
allows nothing today because every spec is
`capture_safe=false`; select/identity/code/confirm/payment
shapes are forbidden to capture regardless.

Owner steps for the supervised walk, once it is approved
and built (not available yet — do not improvise it):

1. Re-read the provider terms posture; confirm capture is
   still acceptable. Generate a fresh dry-run manifest and
   review it: every endpoint `hypothesis`, every state
   `hypothesis`, booking `refused`.
2. Be present for the whole walk with your mailbox open.
   Challenge budgets are short: site challenge (G1) 2
   minutes, mailbox code (G2) 5 minutes, inside a 15-minute
   hold. Plan on roughly 5 minutes of hands-on challenge
   time; do not start if you cannot stay.
3. Walk read-only states first. Stop immediately on any
   state that does not match the manifest skeleton, any
   payment/destructive shape, or any request for identity
   or code material outside the two known gates.
4. Record structural evidence only (paths, shapes, state
   anchors) with the redaction list applied. Promote
   provenance per endpoint/state from evidence, never from
   memory; anything unobserved stays `hypothesis`.
5. After promotion: re-pin scope, take a fresh owner
   acknowledgement, deploy observe-only first, and only
   then consider standing-book posture. A fixture-verified
   spec is not a booking authorization.

## Failure reading

- `fixture_unverified`: expected today; specs are
  hypothesis-only and live contact is blocked by design.
- `needs_code`: waiting on the manual submit above, or the
  hold expired/restarted and it failed closed.
- `gate_open` / `pause_open` / `approval_pending`: a human
  decision is the next step; `watch-gates` shows when it
  clears.
