# Rev 8 amendment — AI-first captcha handling (2026-12-20)

Status: design v2 for implementation against `fakesite` only. v1 passed
independent reviewer design review approve-with-fixes (9 blocking,
`design notes`); v2 incorporates B1–B9 + N1–N10. adversarial-review
adversarial safety review runs on v2 in parallel with implementation
prep. adversarial reviewer reviewed v1 (309 lines): 8 blocking C8-B1..B8, mostly
convergent with reviewer B1–B9 and fixed in v2; v2.1 additionally folds
adversarial reviewer-only items: split-gate false-clear (C8-B3), intent/attempt
pairing on reserve failure (C8-B4), seq offset +3, owner-clear
correction (C8-B7), compile-down eligibility (C8-B8). No live
provider, no real challenge, no credentials, no enrollment in this unit.
Final M6 gates (-race, Chromium) re-run on final code.

## 0. Owner decision and provenance

Owner, 2026-12-20 evening: "the reason we have AI is so that it can solve
these, please don't involve a human unless absolutely necessary."
AI-first, human last resort. This supersedes the Rev 7 / spike rule
"captcha = detect → pause → takeover" for the captcha gate only.

Routing note: reviewer xhigh (design) was briefed first (`design notes`)
and declined to author an automated captcha-solving design under its
anti-bypass guideline; it delivered only the Docker deployment checklist
(item 10, folded into `design notes`). This amendment is
therefore coordinator-authored and must pass independent reviewer design
review plus a adversarial-review adversarial safety review before implementation,
and independent review + test loop after. That substitution is recorded,
not hidden: design authorship was attempted and refused.

Hard exclusions, unchanged: no third-party captcha solver farms/services
(session/cookie leakage to a stranger, ToS, sketchy supply chain) unless
owner explicitly overrides after seeing this paragraph. The only solver
is our own bounded agent harness, in the executor's own browser session,
on the owner's own account, under the same gates as every agent step.

## 1. Escalation ladder

1. **Avoid triggering.** Real browser profile with persistent per-account
   session (existing `SessionStore`, 0700 profile), human cadence
   (existing poll/backoff bounds; no burst retries), session reuse
   instead of fresh logins. Policy/config seam now; no new code in this
   unit beyond attempt backoff (§5). A challenge that never fires is the
   cheapest solve.
2. **Deterministic legitimate flow.** Where the provider itself exposes
   a legitimate path (e.g. "verify it's you" email link, passkey,
   already-trusted device), a deterministic provider step may take it.
   Provider-specific, fixture-verified only; none exists yet, none is
   invented here.
3. **AI attempt in-session.** Bounded agent harness (`agent.Manager.
   RunBounded`: budget reserve first, `GuardedToolProxy`, typed outcome,
   hard deadline, proxy revoked on return) attempts the challenge in the
   same browser session. Attempt budget + cost window cap + backoff
   (§5). Success is never the agent's claim: §4 read-back decides.
   Honest scope (review B8): the current tool surface (navigate / click /
   secret-only input / GET-only registered-endpoint fetch, `ToolResult`
   with no observation channel) cannot actually solve a real challenge.
   This unit proves routing, journaling, budgets, and fail-closed
   behavior with a scripted fake harness; the real-harness seam widening
   (observation channel, free-text input bounds, POST endpoint
   registration, challenge-host gate rules) is a separate
   design-reviewed unit (§8), never smuggled in as "wiring".
4. **Human takeover, last resort.** Only when: AI budget exhausted or
   AI outcome is fail-closed (§3), OTP, payment, consent, auth,
   unknown gate, or irreversible confirmation. Existing pause/takeover
   machinery unchanged.

Gate routing after Rev 8:

| Gate | Route |
|---|---|
| captcha | AI-first (this doc), human on exhaustion/fail-closed |
| otp, payment, consent, auth | human-first, unchanged (code possession / money / legal agreement / credentials are not agent work) |
| unknown | human, unchanged (typed fail-closed, spike lesson #1) |
| none | normal ladder |

## 2. Typed challenge state

New `domain.CaptchaState` closed enum (same pattern as other domain
enums: Validate/String/marshal, tolerant unmarshal to unknown sentinel):

Per-episode instance (a second episode is a new instance starting at
`detected`). Full transition table, everything else illegal:

| From | To |
|---|---|
| detected | ai_attempting, human_pause (kill switch / no budget / unconfigured harness) |
| ai_attempting | ai_attempting (retry within budget), ai_cleared_verified, ai_exhausted, human_pause (fail-closed outcome) |
| ai_exhausted | human_pause |
| ai_cleared_verified, human_pause | — (terminal for the episode) |
| unknown | human_pause |

`CaptchaState.CanTransition(next)` enforces it; illegal/unknown routes
to human pause. Internal control state, saga-memory only, never
serialized: closed-reject parsing (no tolerant unmarshal), `String()`
of an invalid value is `"<invalid>"`, `AllCaptchaStates()` provided.
Durable evidence is the journaled step attempts (§6), not a new table.
No schema migration.

The engine switches only on typed values (`GateKind`, `AgentOutcome`,
`FailureKind`, `CaptchaState`). Page prose, agent prose, and screenshot
content never clear or classify a gate (spike lesson #1).

## 3. Hook points — where an AI attempt may run

An "episode" is one contiguous captcha gate at one hook point.
Episode counters/deadline/backoff live on the saga and reset **only**
when the gated step itself completes without gate=captcha (adversarial reviewer
C8-B3 split-gate: snapshot endpoint ungated while prepare endpoint
gated must not false-clear and reset the cap — re-gate after a
"clear" is the same episode, backoff unconditional before attempt
k≥2, attempt count keeps rising). An intervening successful step
ends the episode; a later gate is a new episode, run cap still
applies. **Allowlist, this unit: book-kind
saga only, `!onceDispatched`, configured harness (§5).** Change-kind
sagas get zero AI attempts at every hook including resume paths where
tools are threaded (review B3) — first agent activity inside a
destructive saga needs its own design. Captcha at observe/poll (no
saga promoted) and at ASK-approval phase: no episode, existing routing
(review N3).

| # | Hook point | AI attempt? | After verified clear |
|---|---|---|---|
| i | `heldGuard` snapshot gate=captcha (both call sites: saga entry and post-prepare) | yes | re-evaluate held state from the clear snapshot (§4 guard re-proof), then continue |
| ii | Pre-step snapshot gate=captcha in `executeLadderStep` | yes | re-snapshot, then dispatch |
| iii | Ladder step outcome gate=captcha from deterministic or cache tier | yes | re-dispatch at the **same tier** (deterministic dispatch or cache replay; never agent tier, review B6), bounded by caps. Gate at agent tier → human |
| iv | Pre-once snapshot gate=captcha (book step), before intent | yes | held-guard re-proof (§4), then dispatch once exactly once |
| v | Once step dispatched, outcome gate=captcha or ambiguous | **no** | existing resolve path (VERIFY grace for ambiguous; explicit gate + post-snapshot error derives partial-blocked) then human. Never AI-then-redispatch |
| vi | Verify read-back / change saga / delete hook | deferred (§8) | human, Rev 7 routing |

Hook (iii) partial-guard interaction (review B1): if prepare returns
gate=captcha and the post-failure snapshot also errors gate=captcha,
the partial guard does not fire first. Run the episode, then
re-snapshot and compare fingerprint to pre-step: unchanged → bounded
same-tier re-dispatch; changed or still erroring → partial/human,
never solve-then-blind-redispatch. Any other post-snapshot error keeps
existing partial semantics.

Outcome routing inside an episode — exhaustive, fail-closed default
(review B5). Keyed on (outcome, failure, gate, err, ctx):

| Harness result | Route |
|---|---|
| ActionDone, failure none, gate none, err nil | claim; §4 read-back decides |
| NeedHuman, gate captcha, failure gate_triggered or none | failed attempt; retry within budget |
| TimedOut, ctx alive (step deadline) | failed attempt; retry within budget |
| Gate morph: any outcome with gate otp/payment/consent/auth/unknown | human immediately, zero further attempts |
| NeedHuman with failure auth_expired/unknown/policy_blocked/partial_effects/budget_exceeded | human immediately |
| Blocked, BudgetExceeded, Unknown, invalid enum | human immediately |
| RunBounded err (reserve failure, reconcile failure even after verified clear, manager unconfigured) | human; budget accounting unproven means no proceed (gate stays cleared for owner resume) |
| ctx cancelled / force-stop / fence during harness or backoff, no unresolved once | mirror ladder disposition: abort-failed (policy_blocked on force-stop, deadline otherwise), **not** human pause on a dead lease |
| anything else | human |

## 4. Success proof — read-back, not the agent's word

An attempt clears the challenge only when **both** hold:

1. harness returns `ActionDone`, gate none, failure none; and
2. a fresh `Snapshot` succeeds (gate-none read-back) — snapshot error
   with gate=captcha means not cleared (failed attempt, retry within
   budget); snapshot error with any other gate/failure means human.

**Guard re-proof (review B2): an episode is a mutation-capable
interval** — the agent tool surface includes arbitrary-selector click,
and page content is untrusted input to the harness. Every guard that
ran before the episode must be re-proven on the clear snapshot before
any once dispatch: target already held → VERIFY/booked completion with
zero engine once-dispatch; different held state or fingerprint moved
vs last known-good → human (partial semantics), no dispatch. This
applies at hooks (i) post-prepare and (iv); at saga entry it is the
heldGuard evaluation itself, run on the clear snapshot.

Then the original step proceeds (dispatch or bounded same-tier
re-dispatch per §3). Booking success still requires the existing
VERIFY read-back; clearing a captcha proves nothing about a
reservation.

## 5. Budgets, backoff, account-flagging

Defaults (engine options, hard caps in code; review B7 arithmetic):

- **2 AI attempts per episode, 3 per saga invocation.** Per-invocation
  is the honest name: pause→resume is a new invocation. `ResumeInput`
  gains `CaptchaAttemptsUsed` so execnode can carry the count (precedent:
  `NextSeq`); default 0 means owner resume deliberately re-arms, stated
  here rather than discovered. Store blocking-run guard serializes
  sagas per (provider, account), so the cap is an account cap during a
  saga. Cross-run account window needs coordinator state — deferred.
- **Option semantics:** `WithCaptchaAttempts(episode, run)`; hard caps
  episode ≤3, run ≤5 (clamped); episode clamped to run; **either value
  ≤0 disables AI attempts entirely** (kill switch → Rev 7 human
  routing, zero solve intents).
- **Configured-harness gate (review B8):** episode entry requires
  `Manager.Configured()` (state client + harness both present).
  Production assembly wires a nil harness today; without this check
  every production captcha would journal phantom solve attempts.
  Unconfigured → human, zero intents, zero reserves.
- **Timeouts that close:** per-attempt timeout =
  `min(agentTimeout, 60s, episode remaining)`; episode wall cap
  **180s** enforced by an episode deadline context threaded through
  harness, backoff, and read-back snapshots; an attempt that cannot
  start with ≥10s remaining does not start (exhaustion). 2×60 + 10
  backoff + read-backs fits inside 180 with margin.
- **Backoff: 10s between attempts** (one inter-attempt gap at 2
  attempts; cross-episode attempts in one invocation also wait 10s
  from the last attempt end). Sleeper-injected, ctx-respecting.
  No rapid-fire solving; repeated fast failures flag accounts.
- **Cost:** every attempt is a full `RunBounded` — coordinator reserve
  (fixed `DefaultReserveMicros`) before the harness, reconcile after
  (may settle above reserve), unknown usage expires at full reserved
  cost. The cap is the policy **window cap**, not a per-attempt cap.
  Reserve failure = human, harness never invoked.
- **Tool bounds:** `GoalCode="solve_captcha"`, `MaxSteps=8`
  (captcha-specific, below engine agent default 16), `SecretRefNames`
  empty, `AllowedDomains` = watch domains. Challenge-iframe hosts are
  never auto-allowlisted: owner naming a challenge host in watch
  policy must come with endpoint gate rules for that host, not just a
  domain entry (review N5), fixture-verified. Request context note
  (N4): gated snapshot means the harness `StateSnapshot` may be
  empty; goal code carries no step context. Real-harness design input,
  not smuggled via RouteKey.
- **No compile-down:** captcha attempts never propose recipes (engine
  drops any `ProposedRecipe` from a solve attempt — the only guard,
  review N2). Solutions are session-bound, single-use.

## 6. Journaling and evidence

Each AI attempt is journaled as its own step: `step_key="solve_captcha"`,
idempotency class `read` (partial-effects exempt in store derivation),
tier `agent_step`, seq allocated above the saga's reserved seqs
(`max(nextSeq, seqBase+3)`, incrementing — +3 so a future 3-step
change layout can never collide, adversarial reviewer C8-B4; `RunResult.NextSeq`
reports the high-water mark). Intent before dispatch, attempt record
after; intent failure = no attempt, human. **Every succeeded intent
is paired with an attempt record**, including reserve failure and
ctx cancellation inside RunBounded (typed failure per §6 table) —
an orphaned `intent_dispatched` row blocks the account.

Params: `EndpointName="solve_captcha"`, target slot ID, **no secret
ref, no held ID** (review B4). Pre-fingerprint: last known-good
snapshot fingerprint when one exists; otherwise the defined gate-state
hash `sha256("slot-sniper/captcha-gate/v1\ncaptcha")` — honest evidence
that no snapshot was obtainable, never a fabricated empty-snapshot
fingerprint. Post-fingerprint: clear-snapshot fingerprint when
obtained, else empty (store-legal).

Outcome encoding table — a non-cleared attempt **never** records
failure=none+gate=none (that derives `succeeded`):

| Episode exit | Recorded failure / gate | Pause gate |
|---|---|---|
| cleared + verified (§4) | none / none | — |
| failed attempt (NeedHuman captcha, TimedOut, claim-but-still-gated) | gate_triggered / captcha | captcha on exhaustion |
| gate morph | gate_triggered / morphed gate | morphed gate |
| Blocked / BudgetExceeded / Unknown / invalid | typed failure (unknown if none) / captcha | captcha |
| reserve / reconcile / unconfigured err | unknown / captcha | captcha |
| force-stop/fence abort | policy_blocked or deadline_exceeded / captcha | — (abort, §3) |

Recorded: typed failure/gate, outcome hash, fingerprints, attempt
count, cost via budget reconcile, episode metrics counters (attempts,
cleared, exhausted — distinguishable from Rev 7 captcha pauses,
review N9). **Never recorded:** screenshot bytes/content or hashes,
page text, prompts, cookies, challenge answers/tokens, credentials.
Logs carry typed enums and IDs only.

## 7. Cloud executors and compile-down

Cloud behavior is **unchanged in this unit** (review B9). Store lease
checks, execnode promotion refusal, and needs_human resume capability
checks all stay conservative: a `RequiresTakeover` watch still cannot
be claimed by a non-takeover executor, and a needs_human pause still
resumes only on a takeover-capable executor against its own session.
AI-first cloud availability arrives with the §8 capability split
(AI-capable vs human-takeover-capable), which must also design pause
expiry and session-non-migration consequences. Until then: watches
already claimable by a cloud executor (`RequiresTakeover=false`) may
run episodes there; exhaustion pauses, the session cannot migrate,
and there is **no clean exit today**: `OwnerClearRun` rejects
needs_human runs and pause expiry does not clear the blocking guard
(adversarial reviewer C8-B7) — a cloud needs_human can deadlock the
(provider, account) pair. That is a pre-existing Rev 7 hole, not
created by Rev 8, but AI-first must not be sold as cloud availability
until the capability-split unit fixes needs_human exit. Recorded in
§8. Regression test asserts current claim/resume
refusals remain — no accidental loosening as a side effect.

Compile-down: store `mandatoryHumanGates` keeps captcha carried on
recipes. Carried gates are stored but not enforced executor-side today
(`RunCached` ignores them; the provider outcome is what gates, review
N2) — so no semantics change is claimed. A cached prepare returning
gate=captcha enters §3 hook (iii) like any cache-tier gate.

## 8. Deferred, explicitly

- Verify-read-back captcha AI attempt (hook v) and change-saga tools
  threading (hook vi; `ExecuteChange`/`ResumeAfterPause` tool proxy).
- Coordinator-enforced per-account captcha attempt window across runs.
- needs_human owner-exit (pre-existing: OwnerClearRun rejects
  needs_human; pause expiry keeps blocking guard) — required before
  cloud AI-first availability or capability split.
- Executor capability split AI-capable vs human-takeover-capable +
  policy tightening rules.
- Deterministic legitimate-flow provider steps (rung 2), per provider,
  fixture-verified.
- Real harness implementation and seam widening (observation channel,
  free-text input bounds, POST endpoint registration, challenge-host
  gate rules, vision/snapshot solver): separate design-reviewed unit.
  This unit wires routing/journaling/budgets with a scripted fake
  harness; CLI exec wires no harness, `Manager.Configured()` keeps
  production episodes from journaling phantom attempts, human routing
  holds until owner wires a harness.
- Change-saga episodes (delete hook, prepare after delete) and
  verify-read-back episodes; observe/poll captcha handling.
- `needs_human` owner-exit and restart-resume snapshot (pre-existing
  Rev 8 items, untouched here).

## 9. Executor spec (one reviewer unit)

Files:
- `internal/domain/captcha.go` (+ test): `CaptchaState` per §2,
  transition table tested all-pairs.
- `internal/agent/manager.go`: `Configured()` accessor.
- `internal/engine/captcha.go`: episode runner on `saga`; options
  `WithCaptchaAttempts` per §5; `ResumeInput.CaptchaAttemptsUsed`.
- `internal/engine/ladder.go`: `decideNext` takes a small input struct
  (tier, outcome, attempts, onceDispatched, agentAvailable,
  captchaRemaining); `actSolveCaptcha` only gate=captcha, tier
  deterministic/cache, `!onceDispatched`, attempts remain. Table-test
  gate×tier×budget incl. invalid enums.
- `internal/engine/engine.go`: hooks (i) heldGuard both sites,
  (ii) ladder snapshot, (iii) ladder action, (iv) pre-once snapshot
  before intent; guard re-proof §4; book-kind allowlist enforced in
  episode entry (change-kind → zero attempts even with tools).
  Agent request builder parameterized by goal code; captcha request:
  no secret refs, MaxSteps 8, recipe dropped.
- `internal/store` compile-down: `ProposeCompileDown` eligibility
  must reject `step_key="solve_captcha"` rows store-side (adversarial reviewer
  C8-B8; engine recipe-drop is not the only guard) + test.
- `internal/testutil/fakesite`: solvable fake challenge. Auth required
  (unauthenticated solve verifies nothing), session-cookie-bound
  verification, clears **only** the captcha fault, solve route exempt
  from gate-blocking but not auth, wrong answer keeps gate + returns
  X-Slot-Gate captcha, `SetFault`/`SetSessionCookie` reset
  verification+attempts, `CaptchaSolveAttempts()` oracle (global;
  tests are single-session). Challenge page carries fixture answer
  attribute. Existing gate fixtures keep passing unsolved. This is a
  test fixture, not a solving technique; fake harness flips fakesite
  state out-of-band (scripted), it does not fetch through the real
  tool proxy (review B8 — test must not model credential leakage).
- Tests (`internal/engine/captcha_test.go` + store-backed journaling
  test):
  1. Captcha at initial heldGuard → AI clears → book → VERIFY booked;
     reserve POST exactly once.
  2. Captcha at post-prepare heldGuard → clears → guard re-proof →
     book once.
  3. Prepare gate + post-snapshot gate → episode → FP unchanged →
     same-tier re-dispatch → booked. FP changed variant → partial/human.
  4. AI fails twice → needs_human gate=captcha, no reserve POST.
  5. Run cap binds across episodes (prepare episode 2 attempts, book
     pre-once episode gets 1, then human); backoff recorded.
  6. Mid-once gate → zero AI attempts, zero second reserve POST.
  7. Agent flips held to target during pre-once episode → engine
     dispatches zero book POSTs, completes via VERIFY; different-slot
     variant → human, zero dispatch.
  8. Claim-done-but-still-gated → failed attempt → retry → human;
     never dispatches behind gate.
  9. Gate morph captcha→otp → human immediately, attempts stop.
  10. OTP/payment gate → human, zero AI attempts. Agent-tier gate →
      human. Change saga (fresh + all resume phases, tools present,
      captcha) → zero AI attempts.
  11. Kill switch (either option ≤0) and nil-harness manager → human,
      zero solve intents, zero reserves.
  12. Unknown outcome, reconcile error, reserve failure (harness
      calls 0) → human. Force-stop during harness and during backoff
      → abort disposition, not pause.
  13. Store-backed: solve_captcha intent/attempt derive
      succeeded/failed per §6 table, read-class partial-exempt;
      resume NextSeq monotonic after solve attempts.
  14. Split-gate: snapshot ungated, prepare gated, agent claims done
      without clearing → re-gate is same episode, backoff slept,
      cap binds at 2, then human. Reserve failure after intent →
      attempt record present, step failed not intent_dispatched.
  15. Request shape asserted: GoalCode, empty SecretRefNames,
      AllowedDomains, recipe dropped (zero proposals).
- Docs: this file; `PLAN.md` changelog line (repo root); `project notes`
  append-only Rev 8 section. Not `project notes` (gate runner owns it;
  CDP worker fix unit updates it after browser rerun).

Invariants: partial guard before captcha routing except §3(iii)
carve-out; once never re-dispatched; guard re-proof after episodes;
intent before every attempt; reserve before harness; no secret refs,
no recipe, no prose classification; force-stop stops episodes;
existing tests green on Pi (`go vet ./... && go test -count=1 ./...`).

Escalate, don't improvise: seq collision, store rejecting solve
records, fakesite challenge breaking gate fixtures — stop, report
with evidence.

## 10. Rejected alternatives

- Solver farms: excluded above.
- Agent completes the whole saga step after solving (instead of
  re-dispatching deterministically): wider agent authority, weaker
  proof; rejected. Agent solves the gate, deterministic code books.
- Unlimited attempts until success: account flagging + lease hostage;
  rejected.
- Treating explicit gate failure on a once step as safe to retry after
  solving: provider assertion, double-book path; rejected.
- New coordinator table for challenge state now: schema churn before
  the seam is proven; journaled attempts are sufficient evidence.
- Auto-allowlisting challenge hosts discovered at runtime: egress
  widening by page content; rejected.

## 11. Verification ledger

Verified by reading code 2026-12-20 (coordinator + independent reviewer
review with file:line evidence): ladder gate routing, heldGuard
snapshot sites, harness normalize/reserve/proxy bounds, saga seq
allocation, store attempt derivation (read class partial-exempt),
fakesite gate fault, resume tool threading, compile-down carried
gates stored-not-enforced, nil-harness production assembly.
Assumed, to be proven by tests: fakesite solve endpoint shape, seq
allocation vs resume, fake-agent tool path. Not verified: any real
provider challenge behavior (by constraint; fixture capture is a
separate owner-approved unit).

## 12. Open owner items

- Solver-farm exclusion stands unless owner overrides.
- Real harness wiring (which model, vision path, cost ceiling) before
  any live use; until then AI attempts exist only in tests and the
  kill switch default in CLI remains no-harness → human.
- Deferred §8 items scheduling.
