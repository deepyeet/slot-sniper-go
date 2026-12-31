# slot-sniper

One editable Python script. It polls a reservation site, asks for help at
gates (email code / human verification / unknown page) through a file
queue an AI or human answers, and books only inside the pinned scope in
its config. No coordinator, no enrollment, no deploy ceremony.

## Quickstart

```sh
python3 -m venv .venv && . .venv/bin/activate && pip install playwright
playwright install chromium             # or set browser.executable to Chrome
./slot-sniper self-test                 # end-to-end vs built-in fake site
./slot-sniper init cafe.json            # write example config (0600)
# edit cafe.json: base_url, identity, site map, scope
./slot-sniper run --config cafe.json --observe   # poll only, never book
./slot-sniper run --config cafe.json             # poll + book when book:true
```

HTTP-only flows (no `driver:"browser"`, no browser steps) need no
Playwright: stdlib Python 3.10+ is enough.

Example config (`init` writes this; no separate example file to keep):

```json
{
  "name": "example-cafe",
  "base_url": "https://reserve.example.jp",
  "driver": "browser",
  "browser": {"executable": "", "headless": true},
  "book": false,
  "poll_seconds": [90, 180],
  "scope": {"dates": ["2027-03-10", "2027-03-11"], "party": 6, "seat": "C",
            "time_from": "10:30", "time_to": "19:00", "max_price": 0},
  "identity": {"name": "", "phone": "", "email": "you@example.invalid"},
  "site": {"kind": "reserve_calendar",
           "agree_text": "Agree to terms",
           "proceed_text": "Go to the Reservation Page",
           "auth_path": "/reserve/auth_confirm",
           "seat_times": ["11:10", "13:15", "15:20", "17:25", "19:30"]}
}
```

Config hot-reloads between poll cycles: edit scope or flip `book`
while it runs, no restart. `cafe.json` and `gates/` are gitignored;
identity stays local.

## Gates (how the helper helps)

When the script hits an email code, a challenge, or an unknown page it
writes `gates/<id>.json` (0600), logs `GATE ...`, and waits up to 840s
(inside a typical 15-minute hold). The helper reads the request, does
the human/AI part (read mailbox, solve challenge from the screenshot),
and answers:

```sh
./slot-sniper answer --config cafe.json <gate-id> <value>
# or: echo <value> > gates/<gate-id>.answer
```

Answered gate requests are deleted; screenshots stay in `gates/` for
the helper to inspect, then clean up.

## Safety

- Scope pin in config: dates/party/seat/time window/max price. Booking
  outside scope is refused in code, not by convention. Config is
  validated on load and on every hot-reload.
- `book:false` or `--observe` = poll and report only. Observe refuses
  generic flows containing once/payment steps.
- Success = read-back page shows completion/reservation ID. Select and
  confirm are once-steps, never blind-retried; after any booking
  attempt the script exits for the helper to judge.
- Only agree/terms checkboxes are checked; goods/newsletter opt-ins are
  left alone. A payment page stops the attempt (scope is ¥0) after
  trying a goods-skip button.
- Identity/payment values are redacted from page-text logs.
- Poll jitter 90-180s, floor 60s on live hosts.

## Adding a target

`./slot-sniper init other.json`, fill `base_url` + `site` paths/labels
from one captured walk of the real flow, set scope + identity. No code
edits for a site with the same shape; edit the flow functions in
`slot-sniper` for a new shape. That editability is the point.

## Reservation-calendar flow (site.kind: reserve_calendar)

Captured 2026-12-31: terms checkbox label, proceed, human-verification
gate (screenshot, helper answers grid cells 1-9), email-auth info,
step1 party select + calendar month navigation + date cell (Full/N/A
status logged), step2 seat/time cells parsed with full/N/A markers and
no-seats bounce banner. Seat C times 11:10/13:15/15:20/17:25/19:30;
a 10:30-19:00 scope window excludes 19:30 in code.

Booking path wired: available in-scope cell click (hold) -> identity
fill (multi-signal) -> email-code gate (urgent relay inside the hold)
-> goods-skip/confirm advance -> read-back completion required.
Live observe verified 2026-12-31: challenge gate answered, party 6,
target month reached, both target dates Full, 0 slots, no hold placed.
The post-hold pages have not been seen live yet (no slot has opened);
they are driven generically with a screenshot help-gate on any unknown
page, and the first real attempt is the test.

## Generic flows (login / captcha / email / payment / JS sites)

Add a `flow` list to config; steps run in order, config hot-reloads
between steps. Step kinds: `get`, `post_form`, `post_json`, `gate`,
`extract`, `assert`, plus browser steps `goto`, `fill`, `click`,
`press`, `eval`, `assert_text`, `screenshot` (with `"gate":true` it
writes a PNG gate request). Field values: `$identity.email`,
`$payment.card`, `$gate:email_code`, `$ctx.<extracted>`, or literal.

Field matching is multi-signal (label text, aria-label, placeholder,
name, autocomplete, type, role) and ignores dynamic class/id churn;
hidden CSRF fields carry automatically. JS-rendered shell with no form:
script gates with API endpoint hints + HTML snapshot, helper patches
config to `post_json` steps live and answers `retry`. Payment refused
in code when extracted price exceeds `scope.max_price`.

Tested 2026-12-30 against three local simulators (ticket-like wizard
with login/captcha/email/payment; JS shell + JSON API patched live;
over-price payment refused) and live demo sites end to end
(the-internet login, demoqa React form, saucedemo checkout wizard,
todomvc React, expandtesting register -> login). Honest limits: visual
captcha is a screenshot gate the helper answers, not auto-solved;
bot-wall/queue systems (real Ticketmaster) untested.

## License

MIT. See LICENSE.
