# slot-sniper

One Python script, stdlib only, runs anywhere. Muse runs it, it polls,
it asks for help at gates, Muse answers, it books only inside pinned scope.
No coordinator, no enrollment, no deploy ceremony.

## Quickstart

```sh
./slot-sniper self-test                  # end-to-end vs built-in fake site
./slot-sniper init cafe.json             # write example config
# edit cafe.json: base_url, identity, site map, scope
./slot-sniper run --config cafe.json --observe   # poll only, never book
./slot-sniper run --config cafe.json             # poll + book when book:true
```

Example config (`init` writes this; no separate example file to keep):

```json
{
  "name": "example-cafe",
  "base_url": "https://reserve.example.jp",
  "driver": "browser",
  "browser": {"executable": "/usr/bin/google-chrome", "headless": true},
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

## Gates (how Muse helps)

When the script hits an email code, a challenge, or an unknown page it
writes `gates/<id>.json`, logs `GATE ...`, and waits. Muse reads the
request, does the human/AI part (read mailbox, solve challenge in browser),
and answers:

```sh
./slot-sniper answer --config cafe.json <gate-id> <value>
# or: echo <value> > gates/<gate-id>.answer
```

Gate wait defaults to 840s, inside a typical 15-minute hold.

## Safety

- Scope pin in config: dates/party/seat/time window/max price. Booking
  outside scope is refused in code, not by convention.
- `book:false` or `--observe` = poll and report only.
- Success = read-back page contains confirmation + date + time + party.
- Select and confirm are once-steps, never blind-retried; after any
  booking attempt the script exits for Muse to judge.
- Poll jitter 90-180s, floor 60s on live hosts.

## Adding a target

`./slot-sniper init other.json`, fill `base_url` + `site` paths/regex from
one captured walk of the real flow, set scope + identity. No code edits
for a new site with the same shape; edit `poll_once`/`book` in
`slot-sniper` for a new shape. That editability is the point.

## Honest state

Flow, gates, scope pin, read-back: working, `self-test` passes end to end.
Captured reservation flow (site.kind reserve_calendar, 2026-12-31):
terms checkbox label, proceed, human-verification gate (screenshot,
Muse answers grid cells 1-9), email-auth info, step1 party select +
calendar month navigation + date cell (Full/N/A status logged), step2
seat/time cells parsed with full/N/A markers and no-seats bounce banner.
Seat C times 11:10/13:15/15:20/17:25/19:30; scope window 10:30-19:00
excludes 19:30 in code. Live observe verified 2026-12-31: challenge gate
answered, party 6, target month reached, both target dates Full, 0 slots,
no hold/booking. Observe only for this flow today: book:true refuses
until hold/identity/code/confirm steps are wired from a live slot.
Identity stays in local gitignored config (cafe.json, gates/).

The Go code under `cmd/`/`internal/` is the earlier platform experiment,
kept for reference; it is not needed to run slot-sniper.

## Generic flows (login / captcha / email / payment / JS sites)

Add a `flow` list to config; steps run in order, config hot-reloads
between steps (edit file while running, script picks it up, no restart).
Step kinds: `get`, `post_form`, `post_json`, `gate`, `extract`, `assert`.
Field values: `$identity.email`, `$payment.card`, `$gate:email_code`,
`$ctx.<extracted>`, or literal.

Field matching is multi-signal (label text, aria-label, placeholder, name,
autocomplete, type) and ignores dynamic class/id churn; hidden CSRF fields
carry automatically. JS-rendered shell with no form: script gates with API
endpoint hints + HTML snapshot, Muse patches config to `post_json` steps
live and answers `retry`. Unknown field/page: same gate-snapshot-patch loop.
Payment refused in code when extracted price exceeds `scope.max_price`.

Tested 2026-12-30 against three local simulators: (A) ticket-like wizard
login + visual captcha gate + email code + fake payment, obfuscated field
names, rotating CSRF, dynamic classes — pass, read-back verified.
(B) JS shell + JSON API, config patched live mid-run — pass.
(C) wizard with aria/placeholder-only fields, price above pin — payment
refused.

## Browser driver (JS execution)

Set `"driver":"browser"` and `"browser":{"executable":"/usr/bin/google-chrome"}`
(or empty executable for Playwright's bundled Chromium; `pip install
playwright`). New flow steps: `goto`, `fill`, `click`, `press`, `eval`,
`assert_text`, `screenshot` (with `"gate":true` it writes a PNG gate request
Muse answers). fill/click resolve multi-signal: label, placeholder,
role+name, text, or explicit `{"css":...}` target. Failed browser step
dumps URL + page text + screenshot.

Tested live 2026-12-30 on a desktop Chrome, end to end, read-back verified:
the-internet.herokuapp.com login; demoqa.com React text-box form;
saucedemo.com login → cart → checkout → finish ("Thank you for your
order"); todomvc React add-todo; practice.expandtesting.com register
(new account) → login → secure area. Honest limits: visual captcha is a
screenshot gate Muse answers, not auto-solved; bot-wall/queue systems
(real Ticketmaster) untested; Muse VM's bundled Chromium is
policy-blocked for Playwright and its Playwright browser download failed,
so browser runs on a desktop Chrome today.
