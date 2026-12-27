# `slot-sniper-go` — Relay-to-agent Agent Harness Design (§8 Unit, design Spec, v2)

> **Status:** Design v2 — incorporates independent reviewer design review (`design notes`, B1–B10 + N1–N10 + owner pull-channel coverage points 1–5). Design-only; no Go code, `PLAN.md`, `project notes`, or `project notes` edited.  
> **Baseline Verified:** `HEAD` (M6 gates closed; 42 routes / 39 ops; fakesite-only; no live enrollment, no credentials, no live providers).  
> **Scope & Hard Safety Boundary:** This specification defines a **generic, bounded, typed agent-step relay harness** (`RelayHarness` implementing `agent.AgentHarness`) between an executor (`tag:p-ss-exec`), the coordinator (`tag:r-ss-coord`), and agent (`tag:p-ss-agent-ctl` on VM) for **owner-account automation states** (UI drift / `FailureSiteChanged`, unexpected non-gate modals/dialogs, classified recovery steps, and structured state triage).  
> **Explicit Anti-Bypass Exclusion:** Consistent with design's anti-bypass boundary recorded in `docs/CAPTCHA.md §0`, **this design does NOT design, enable, or endorse automated CAPTCHA, "verify you are human", anti-bot, or proof-of-work challenge solving or bypass.** Third-party challenge hosts remain permanently off-allowlist (zero runtime auto-allowlist), `AllowedGoalCodes` defaults closed to non-bypass UI-drift/triage goals (e.g., `prepare_book`), third-party solver farms remain hard-excluded, and human-boundary gates (`otp`, `payment`, `consent`, `auth`, `unknown`, and under this spec's default policy, `captcha`/anti-bot challenges) fail closed to human takeover in the dedicated ungated `TakeoverMode` browser.

---

## 0. reviewer Design Review Adjudication (`design notes` → v2)

| ID | Finding / Coverage Point | Disposition | v2 Resolution |
|---|---|---|---|
| **B1** | Doc truncated at 49 KB mid-§6.1 | **Reject (sync artifact)** | Verified on Pi: v1 was already 750 lines / 85,783 bytes with full §§1–11. All substantive gaps surfaced by review are folded in below. |
| **B2** | 90s wall cap / 8–16 actions unrealistic for agent subagent spin-up + vision turns; unreachable 120s bound | **Accept** | Raised default `MaxWall` to **`120s`** (bounds `[30s, 180s]`, reconciling with `engine.agentTimeout = 120s` and `< BudgetReserveTTL = 300s`), narrowed default `MaxActionsPerStep` to **`4`** (hard cap `8`), added explicit owner-visible latency budget table (§1.6) with assumed spin-up numbers, worker-liveness-coupled heartbeats + per-turn deadlines (`45s`/`30s`), and `MaxInitialObsAge = 60s`. |
| **B3** | Missing capacity / backpressure contract on pull side | **Accept** | Added explicit Pull-vs-Push rationale & backpressure contract (§1.2): VM claims **only** when a worker slot is free, never polls/claims while saturated (`available_slots == 0`), pending list ordered by `claim_deadline_ms ASC`, claim-race loser loops cleanly, saturation fail-closed behavior explicit. |
| **B4** | Real ceiling expansion (4 → 11 ops); missing VM process isolation (bearer); wildcard `Accounts: ["*"]` vacuous | **Accept** | Framed honestly as an **explicit owner-approved ceiling expansion** for relay-enabled `agent_ctl` bindings (non-relay bindings stay 4-op read-only); required **`RelayBearerSHA256`** constant-time bearer check on every relay-consumer route (matching `MCP_SURFACE.md Q3`); prohibited `Accounts: ["*"]` when `EnableRelay == true`. |
| **B5** | Weak `page_fingerprint` (omits label/checked/selected); **`click` can trigger non-destructive `once`/reserve POST through `agentGate`** | **Accept (critical)** | (a) Added `scrubbed_label_sha256`, `checked`, `selected`, `has_value` to `dom_structure_hash`, and extended executor live pre-action FP check to `POST` `fetch`. (b) Added `provider.ToAgentEndpointRules(specs)` excluding **all** `IsDestructive`, `IsPayment`, `IdempotencyOnce`, and non-`AgentFetchAllowed` `POST` endpoints from `agentGate` so a click-triggered commit POST fails closed at CDP `Fetch` egress. |
| **B6** | Visual/DOM redaction & VM retention stated as hard guarantees rather than best-effort | **Accept** | Separated structural guarantees (no input values, hidden fields, cookies, queries, or SQLite/disk persistence) from best-effort visual blackout & text scrubbing (accounting for CDP race, shadow/iframe/canvas limits, 2×2 box-filter downscale in stdlib Go, and VM subagent transcript controls). Stated explicit owner-VM trust model for residual account PII. |
| **B7** | RAM blob ring bounds inconsistent (`8 MiB` vs `9.4 MiB`), admission/full-ring/swap claims unspecified | **Accept** | Unified cap: `MaxActiveRelaySteps = 8` default (hard cap `16`), `MaxTotalBlobBytes = 8 MiB` hard admission cap, `1` active step per `run_id` AND per `(provider, account_id)`. Full ring fails closed (`503 relay_capacity_exceeded`, **never** evicts an active blob). Softened swap/zeroing claim honestly (`clear(buf)` + Docker `--memory-swap == --memory`). |
| **B8** | Missing DDL cross-checks, DTOs, config shapes, migration/rollback, `captcha`/relay interaction, `hint_expires_at_ms` producer | **Accept** | Added `status`/`close_reason`/`closed_at_ms` `CHECK`, `idx_relay_steps_one_active_per_account`, all concrete DTO/config structs, forward-only migration/rollback note, `ConfiguredForGoal` / `RelayEnabled=false` nil-harness interaction (closes N1), and `hint_expires_at_ms` producer spec (§8.2–§8.3). |
| **B9** | `CacheableResponse: true` replays stale `200 OK` after step terminates; risk of observation bytes in `idempotency_keys` | **Accept** | Made **ALL mutating relay routes `CacheableResponse: false`** (zero writes to `idempotency_keys`), replacing cache replay with in-tx state-machine dedupe (`client_open_token`, `client_claim_token`, `client_action_token`, `client_report_token`) that checks terminal step state first and returns live status / `409 relay_step_closed`. |
| **B10** | `R1` (~1,100 LOC) underestimated; realistic 2,500–4,000 LOC | **Accept** | Re-sized honestly and split `R1` into `R1a` (~500–650 LOC pre-enrollment pure seam), `R1b` (~1,100–1,400 LOC store/migration/ring/watchdog), and `R1c` (~1,100–1,400 LOC authz/RPC/backend/e2e); total ~2,700–3,450 LOC. Endorsed design-only until enrollment (or `R1a` only if prep seam desired). |
| **Cov #1–#5** | Pull vs push rationale (#1), staleness (#2), claim expiry caveat (#3), agent pending long-poll (#4), executor claim analogy + VM mono fencing (#5) | **Accept** | Added §1.2 (full pull-vs-push rationale + backpressure + executor pull-claim analogy + VM monotonic local deadline fencing), upgraded pending pickup to bounded long-poll `POST /v1/relay/pending` (`wait_ms ≤ 10s`, cutting pickup `<50 ms` and 5× idle load), strengthened FP (#2), and coupled heartbeat to worker liveness (#3/N2). |
| **N1–N10** | `28→24` executor ops (N1), liveness heartbeat + `409` cancel (N2), pending `POST` long-poll (N3), daemon holds fence tokens (N4), authoritative action counter (N5), `AllowedInputSelectors` required + reverse-PII (N6), upload/download wire sums (N7), empty `ArmedSecretRefs` default (N8), `2s` watchdog sweep (N9), shared persistent `tsnet` client with MCP Path 2B (N10) | **Accept** | All 10 folded directly into §§1–10; fixed `server.go:146-148` citation and dynamic `authz.AllOps()` enumeration. |

---

## Summary (Read This First)

- **Relay Shape (In-Saga Hub-and-Spoke Pull-Claim over Existing HTTP+JSON RPC):**
  - Mirrors the executor's own `ClaimPollLease` pull-claim architecture: when `agent.Manager.RunBounded` invokes `RelayHarness.Execute(stepCtx, req, guardedTools)`, the executor **keeps its saga lease and live Chromium session hot** (`LeaseTracker` renews every `20s`) and opens a bounded `relay_steps` record on the coordinator (`POST /v1/relay/exec/open`).
  - **Coordinator (`tag:r-ss-coord`) is the sole rendezvous hub and authority:** SQLite stores durable metadata, claim leases, action queues, budgets, and audit rows (`0002_relay.sql`, zero `idempotency_keys` caching for relay); a **bounded RAM-only ring** (`MaxActiveRelaySteps = 8` default / `16` max, `MaxTotalBlobBytes = 8 MiB`, fail-closed `503` when full — never evicts active blobs) holds active observation payloads.
  - **agent VM worker (`tag:p-ss-agent-ctl`) pulls only when a worker slot is ready** via bounded long-poll `POST /v1/relay/pending` (`wait_ms ≤ 10s`, `< 50 ms` pickup, 5× lower idle load than 2s polling; `20s` `UnclaimedTTL`; `20s` fenced claim lease with VM monotonic fencing and worker-liveness-coupled `8s` heartbeats that **never** extend the immutable **`120s`** hard wall cap; **`4`** default / `8` max serial actions, `1` action in flight at a time).
  - **Executor drains actions** via `POST /v1/relay/exec/poll` (`wait_ms ≤ 10s`, inside `http.Server.WriteTimeout = 30s`, zero query params per `rpc/server.go:146-148`).
- **Observation & Action Safety:**
  - **Observations (`≤ 584 KiB` upload/download, fits inside `rpc.MaxBodyBytes = 1 MiB`):** Structured, pruned interactive A11y/DOM snapshot (`≤ 250` nodes, `≤ 64 KiB`, **zero `<input>` values, zero hidden inputs, zero cookies/headers/URL queries/scripts**) + best-effort Go-side visually redacted viewport JPEG (`≤ 384 KiB` raw / `≤ 512 KiB` base64) + semantic `page_fingerprint` (including `scrubbed_label_sha256`, `checked`, `selected`, `has_value`) for two-layer staleness CAS. Residual owner-account PII is explicitly accepted under the owner-VM trust model with zero coordinator persistence.
  - **Actions:** Typed actions only (`navigate`, `click`, `input` [secret-ref only, `ArmedSecretRefs` empty by default], opt-in `input_text` [requiring `AllowedInputSelectors`, `1..128` B, single-line printable, never `password`/`file`/`hidden`/auth/payment], `fetch` [GET-only default; POST requires 7 static fixture-verified non-`once` conditions]). **`agentGate` is compiled via `provider.ToAgentEndpointRules`** excluding all `IsDestructive`, `IsPayment`, `IdempotencyOnce`, and non-`AgentFetchAllowed` `POST` endpoints — closing click-triggered booking commits at CDP `Fetch` egress.
- **Authz & MCP Impact:**
  - **Explicit owner-approved ceiling expansion for relay-enabled `agent_ctl` (`4 → 11` ops) with mandatory VM process isolation:** Non-relay `agent_ctl` bindings remain hard-locked to the 4 read-only ops; an `agent_ctl` binding opting into `enable_relay = true` (requiring explicit non-wildcard `Accounts` AND mandatory `RelayBearerSHA256` vault-swapped bearer defense-in-depth, plus coordinator `relay.enabled = true`) gains the 7 relay-consumer ops — mechanically proven disjoint from all **11 owner ops** and all **24 executor-only ops** (+ shared `OpHealth`). Total RPC surface: `39 ops / 42 routes` → `50 ops / 53 routes`.
  - **MCP remains deferred post-enrollment:** Relay ops live strictly on `/v1/relay/*` HTTP+JSON RPC, keeping Phase 2 `/mcp` strictly read-only; `R3`'s persistent VM `tsnet` client shares the transport core with `MCP_SURFACE.md` Path 2B.
- **Sizing:** **Design-only until live enrollment + first fixture capture** remains the recommended path. Realistic implementation size is **~2,700–3,450 LOC** across `R1a` (pure seam, ~500–650 LOC), `R1b` (store/ring/watchdog, ~1,100–1,400 LOC), and `R1c` (authz/RPC/e2e, ~1,100–1,400 LOC), followed by `R2` (CDP observation/redaction/`InputText`, ~700–900 LOC) and `R3` (VM worker daemon, ~600–800 LOC, post-enrollment).

---

## 1. Relay Shape, State Ownership & Timing Architecture

### 1.1 Hub-and-Spoke Topology & Authority Split

Neither coordinator nor executor can push inbound connections to agent (proposed tailnet grants in `PLAN.md §1.6` allow only `tag:p-ss-exec → tag:r-ss-coord:443` and `tag:p-ss-agent-ctl → tag:r-ss-coord:443`). The coordinator therefore acts as the **sole rendezvous hub and state authority**:

```mermaid
sequenceDiagram
    participant ENG as Engine + agent.Manager (tag:p-ss-exec)
    participant CDP as GuardedToolProxy + Chromium (tag:p-ss-exec)
    participant COORD as Coordinator SQLite + RAM Blob Ring (tag:r-ss-coord)
    participant AGENT as VM Relay Daemon + Isolated Subagent (tag:p-ss-agent-ctl)

    ENG->>COORD: POST /v1/budgets/reserve (budget before brains)
    ENG->>CDP: Observe() -> pruned DOM + redacted JPEG + page_fp
    ENG->>COORD: POST /v1/relay/exec/open (lease, budget_entry_id, obs_seq=1)
    Note over COORD: SQLite: relay_steps(open, claim_deadline=+20s, hard_deadline<=+120s)<br/>RAM ring: store obs_seq=1 bytes (zero disk persistence)

    loop Executor wait loop (wait_ms <= 10s, inside WriteTimeout=30s)
        ENG->>COORD: POST /v1/relay/exec/poll (after_action_seq=0, wait_ms=10000)
    end

    AGENT->>COORD: POST /v1/relay/pending (wait_ms=10000, available_slots=1 — only when worker ready!)
    COORD-->>AGENT: [{relay_step_id, watch_id, account_id, goal_code, claim_deadline_ms}] (ordered ASC, <50ms wake)
    AGENT->>COORD: POST /v1/relay/steps/{id}/claim (Idempotency-Key + Authorization: Bearer)
    COORD-->>AGENT: {claim_session_id, claim_gen=1, claim_ttl_ms=20000, hard_remaining_ms, TrustedRelayContext}
    Note over AGENT: VM anchors mono_send -> local_claim_deadline & local_hard_deadline<br/>Worker-liveness-coupled heartbeat starts (every 8s)

    AGENT->>COORD: POST /v1/relay/steps/{id}/observation (after_obs_seq=0)
    COORD-->>AGENT: UntrustedObservation(obs_seq=1, dom, jpeg, page_fp) + BudgetRemaining

    loop Action turns (default max_actions=4, hard cap 8; 1 in-flight at a time)
        AGENT->>COORD: POST /v1/relay/steps/{id}/actions (expected_obs_seq, expected_page_fp, ToolAction)
        Note over COORD: BEGIN IMMEDIATE: authz + bearer + claim lease + 0 in-flight + fp CAS + action budget
        COORD-->>ENG: exec/poll wakes (<50ms) with action_seq=k
        ENG->>CDP: Live pre-action FP check -> GuardedToolProxy -> agentGate (no once/commit!) -> CDP Fetch
        ENG->>CDP: Observe() -> obs_seq=k+1, new page_fp
        ENG->>COORD: POST /v1/relay/exec/action-result (ToolResult + obs_seq=k+1)
        Note over COORD: RAM ring replaces obs_seq=k with obs_seq=k+1
        AGENT->>COORD: POST /v1/relay/steps/{id}/observation (after_obs_seq=k, wait_ms=10000)
        COORD-->>AGENT: ActionResult(k) + UntrustedObservation(obs_seq=k+1) + BudgetRemaining
    end

    AGENT->>COORD: POST /v1/relay/steps/{id}/complete (typed AgentOutcome, Gate, Failure, Usage)
    Note over COORD: SQLite: status=completed; RAM ring clears blob; wakes exec/poll
    COORD-->>ENG: exec/poll wakes with terminal outcome
    ENG->>ENG: GuardedToolProxy.Close() + ReconcileBudget + Read-Back Verification
```

### 1.2 Pull-vs-Push Rationale, Backpressure Contract & Executor Pull-Claim Consistency

**Why Pull-Claim Beats Inbound Push (4 Structural Pillars):**
1. **Network & ACL Isolation:** Proposed tailnet grants (`PLAN.md §1.6`) are strictly hub-and-spoke (`tag:p-ss-exec → tag:r-ss-coord:443`, `tag:p-ss-agent-ctl → tag:r-ss-coord:443`). Neither coordinator nor executors need inbound reachability to agent's VM, and NAT/WSL/cloud executors expose zero listening ports.
2. **Durable Coordinator-Owned State:** Coordinator SQLite (`synchronous=FULL`, WAL) is the sole durable state machine for step lifecycle, deadlines, budgets, and audit. A push delivery queue would duplicate state or lose delivery tracking across Pi/VM restarts.
3. **Cryptographic Identity & Authz at Claim Time:** Every pull/claim evaluates `WhoIs` (`tag:p-ss-agent-ctl` + pinned `StableID`), `RelayBearerSHA256` (process-level VM isolation), `EnableRelay`, and `AllowsAccount` atomically inside `BEGIN IMMEDIATE` — eliminating ambient webhook push credentials.
4. **Offline Tolerance & Natural Backpressure (Capacity Signaling):** Because the VM daemon pulls **only** when healthy and when a local subagent worker slot is free (`available_slots > 0`), VM downtime or saturation converts cleanly into bounded `UnclaimedTTL` (`20s`) fail-closed expiry rather than unbounded coordinator retry queues or claim-then-starve thrashing.

**Explicit Capacity & Backpressure Contract:**
- **Claim-Only-When-Worker-Ready Invariant:** The VM daemon maintains a fixed worker semaphore (`max_concurrent_claims`, default `1`, hard cap `2`). While all worker slots are occupied (`available_slots == 0`), the daemon **MUST NOT call `POST /v1/relay/pending` or `OpRelayClaim`**. Because expired claims are never re-offered (§1.4), claiming without a free worker would burn the step permanently.
- **Bounded Long-Poll Discovery (`POST /v1/relay/pending`):** Replaces fixed 2s polling with `POST /v1/relay/pending` carrying `{wait_ms, available_slots}` (`wait_ms` clamped to `[0, 10000]` ms inside `WriteTimeout = 30s`, `available_slots >= 1` required — `0` returns `400`). Coordinator wakes the waiter immediately (`< 50 ms`) when `OpenRelayStep` commits a matching-account step, cutting mean pickup latency from `~1s` to `< 50 ms` and idle RPC volume by ~5× (`~8.6k req/day` vs `~43.2k req/day`).
- **Deterministic Pending Order & Claim-Race Loser Behavior:** Coordinator returns claimable `open` steps ordered by **`claim_deadline_ms ASC, created_at_ms ASC`** (earliest-expiring first). If two VM instances race `OpRelayClaim`, the `BEGIN IMMEDIATE` loser receives `409 relay_already_claimed` and immediately attempts the next pending step (or re-enters `POST /v1/relay/pending`) without releasing or leaking its worker slot.
- **Saturation Failure Mode (Explicit):** If all VM worker slots stay busy past `UnclaimedTTL` (`20s`), newly opened steps expire `unclaimed_timeout` → executor fails closed to `StatusNeedsHuman`, and their `budget_ledger` reservation expires at `expired_assumed_full` (acting as an explicit circuit breaker during sustained VM saturation; see §11 for optional future zero-reconcile on `never_claimed`).

**Consistency with Executor Pull-Claim Pattern (`leases.go` / `execnode/fence.go`):**
Relay steps treat an agent step as a **claimable unit** mirroring `ClaimPollLease` / `ClaimResumeLease` 1:1:

| Mechanism | Executor Watch Lease (`tag:p-ss-exec`) | Relay Step Claim (`tag:p-ss-agent-ctl`) |
|---|---|---|
| Atomic claim & monotonic fence | `ClaimPollLease` CAS (`BEGIN IMMEDIATE`), `generation++` | `OpRelayClaim` CAS (`BEGIN IMMEDIATE`), `claim_gen = 1` |
| Retry dedupe without stale TTL | Non-cacheable `client_claim_token` (`R3-4`), recomputes remaining `LeaseTTL` | Non-cacheable `client_claim_token`, recomputes remaining `claim_ttl_ms` & `hard_remaining_ms` |
| Uniqueness / serialization guard | Blocking-run guard serializes sagas per `(provider, account_id)` | `idx_relay_steps_one_active_per_run` AND `idx_relay_steps_one_active_per_account` |
| Liveness renewal | `RenewLease` at `TTL/3` (`20s`) | Worker-liveness-coupled `OpRelayHeartbeat` every `8s` (never extends `hard_deadline_ms`) |
| **Client-side monotonic self-fencing (`O4`)** | `mono_send + LeaseTTL - 15s` (`execnode/fence.go:85-97`) | **Same rule on VM:** record `mono_send = mono.NowMono()` before `OpRelayClaim`/`OpRelayHeartbeat`; compute `local_claim_deadline = mono_send + claim_ttl - 3s` and `local_hard_deadline = mono_send + hard_remaining_ttl - 5s`. Never compare coordinator wall timestamps against VM wall clock! |

### 1.3 Why In-Saga Synchronous Relay (Not Lease-Releasing Async Suspend)

A relay step runs **synchronously inside `agent.Manager.RunBounded`** while the executor holds its active saga lease (`leases.phase = 'saga'`, renewed every `20s` by `execnode.LeaseTracker`):

1. **Browser sessions cannot migrate:** The executor holds the live Chromium process, DOM state, cookies, and SPA in-memory state. Releasing the saga lease would destroy tab state and allow a different executor to claim resume with no session.
2. **Zero `runs.status` schema churn:** The run remains `status = 'running'` under existing fenced-lease and orphan-recovery semantics. If the executor dies mid-relay, the 60s dual-clock lease expires, watchdog orphans the run, and `ExecuteVerifyOnly` proves provider state — completely avoiding the pre-existing `needs_human` `OwnerClearRun` deadlock documented in `docs/CAPTCHA.md §7–§8`.
3. **Budget & cancellation alignment:** `agent.Manager.RunBounded` already reserves coordinator budget (`BudgetReserveTTL = 300s`) before calling `harness.Execute`, enforces `stepCtx` hard deadlines, closes `GuardedToolProxy` on exit, and propagates `ErrPolicyForceStopped` / `ErrLeaseFenced` immediately.
4. **Fits `http.Server` timeouts:** `internal/rpc/server.go:65–72` enforces `ReadHeaderTimeout: 5s`, `ReadTimeout: 15s`, `WriteTimeout: 30s`, and `server.go:146–148` rejects all URL query parameters. Using `POST` short-bounded long-polls (`wait_ms` clamped to `[0, 10000]` ms) keeps every HTTP request strictly within `WriteTimeout` with zero query params and `< 50 ms` coordinator-in-memory channel wakeup.

### 1.4 Coordinator State Split: SQLite Metadata vs Bounded RAM Blob Ring

| Storage Tier | Contents | Persistence, Admission & Bounds | Wipe / Retention Rule |
|---|---|---|---|
| **SQLite (`relay_steps`, `relay_actions`, `audit_log`)** | IDs, `run_id`, `watch_id`, `provider`, `account_id`, `budget_entry_id`, `goal_code`, closed status/close_reason enums, claim holder/session/gen/expiry, immutable `hard_deadline_ms`, `max_actions`, `current_obs_seq`, `current_page_fp`, `dom_sha256`, `screenshot_sha256`, redacted typed action metadata (zero raw input text or POST body), typed `ToolResult` & `AgentStepResult`, usage counters, `retain_until_ms`. Zero `idempotency_keys` writes for relay routes (§4.2, B9). | Durable (`synchronous=FULL`, WAL). Safe for `coord backup` (zero screenshots, DOM labels, or secrets). | Deleted by `watchdog` retention job after `Retention.RunsDays` once parent run is `IsTerminalForRetention()` (`relay_actions` before `relay_steps` for FK safety). |
| **Coordinator RAM (`relayBlobStore`)** | Latest `ObservationBundle` payload (`DomSnapshot` JSON + redacted JPEG bytes) + transient queued `input_text`/`BodyJSON` payload (`≤ 4 KiB`) per active `open`/`claimed` `relay_step_id`. | **Never persisted by application code to SQLite, disk, logs, or backups.** Admission control in `OpenRelayStep` (`BEGIN IMMEDIATE`): max `1` active step per `run_id`, max `1` active step per `(provider, account_id)`, global `MaxActiveRelaySteps = 8` (hard cap `16`), and `MaxTotalBlobBytes = 8 MiB` (`8 × 588 KiB = 4.6 MiB` steady-state; ~`3×` transient Go JSON encode/decode peak `≤ 28 MiB`, well inside Pi Docker `256 MiB` memory limit). **Full-ring behavior:** fail closed on `OpenRelayStep` with `503 relay_capacity_exceeded` — **NEVER evict an active `open`/`claimed` blob.** | `clear(buf)` + map delete immediately on: (a) newer `obs_seq` upload, (b) terminal transition (`completed`/`abandoned`/`expired`/`cancelled`), (c) `hard_deadline_ms` sweep, or (d) coordinator shutdown/restart. *(Honest Go/OS note: `clear(buf)` releases references promptly but cannot wipe transient Go JSON heap copies or OS swap; disable swap operationally in Pi root Docker via `--memory-swap == --memory` rather than relying on `mlock`.)* |

### 1.5 Exact Relay State Machines (Closed-Reject Enums)

#### `domain.RelayStepStatus` (Persisted in `relay_steps.status`)

| From | Allowed To | Actor / Trigger | Side Effects |
|---|---|---|---|
| `open` | `claimed` | agent (`OpRelayClaim`) | `BEGIN IMMEDIATE`: verifies account, `now < claim_deadline_ms`, `now < hard_deadline_ms`, parent run `running` + lease valid; sets `claim_gen = 1`, `claim_holder_id`, `claim_session_id`, `claim_expires_at_ms = min(now + claimTTL, hard_deadline_ms)`, `client_claim_token`. |
| `open` | `expired` | Watchdog (`2s` sweep) or lazy check (`now >= claim_deadline_ms` or `now >= hard_deadline_ms`) | Sets `close_reason = unclaimed_timeout \| hard_deadline`, `closed_at_ms = now`; clears RAM blob; wakes `exec/poll`. |
| `open` | `cancelled` | Executor (`OpRelayExecCancel`), watchdog (parent run/lease dead), or coordinator startup recovery | Sets `close_reason`, `closed_at_ms = now`; clears RAM blob; wakes waiters. |
| `claimed` | `completed` | Claim holder (`OpRelayComplete`) | Validates `(claim_holder_id, claim_session_id, claim_gen)` + unexpired claim + no `dispatched` action (cancels any `queued` action); normalizes outcome fail-closed; sets `close_reason = completed`, `closed_at_ms = now`; clears RAM blob; wakes `exec/poll`. |
| `claimed` | `abandoned` | Claim holder (`OpRelayAbandon`) OR watchdog/lazy check (`now >= claim_expires_at_ms`) | Marks any `queued` action `cancelled`; sets `close_reason = abandoned \| claim_expired`, `closed_at_ms = now`; clears RAM blob; wakes `exec/poll` to fail closed to human. **Never re-claimable.** |
| `claimed` | `expired` | Watchdog (`2s` sweep) or lazy check (`now >= hard_deadline_ms`) | Marks any `queued` action `cancelled`; sets `close_reason = hard_deadline`, `closed_at_ms = now`; clears RAM blob; wakes `exec/poll`. |
| `claimed` | `cancelled` | Executor (`OpRelayExecCancel`), watchdog (parent run/lease dead), or coordinator startup recovery | Marks any `queued` action `cancelled`; sets `close_reason`, `closed_at_ms = now`; clears RAM blob; wakes waiters. |
| `completed`, `abandoned`, `expired`, `cancelled` | *(terminal — none)* | — | Any mutating transition returns `409 relay_step_closed`. |

#### `domain.RelayActionStatus` (Persisted in `relay_actions.status`)

- `queued` → `dispatched` (when delivered to executor by `OpRelayExecPoll`) | `cancelled` (if step terminates before dispatch)
- `dispatched` → `completed` (when executor submits `OpRelayActionReport`) | `cancelled` (if step terminates/cancels while executor was unreachable)
- **Strict Serial Invariant:** At most **one** `relay_actions` row per `relay_step_id` may have `status IN ('queued', 'dispatched')` at any instant (`idx_relay_actions_one_inflight`).

### 1.6 Reconciled Timing Constants & Realistic agent Latency Budget

#### Constants (Reconciled with `engine.agentTimeout = 120s`, `WriteTimeout = 30s`, `BudgetReserveTTL = 300s`)

| Parameter | Default | Hard Bounds | Owner / Enforcement |
|---|---|---|---|
| **Relay step hard wall cap (`MaxWall`)** | **`120s`** | `[30s, 180s]`, clamped to `min(stepTimeout, policy.Relay.MaxWall, 180s)` | Coordinator sets immutable `hard_deadline_ms` at `OpenRelayStep` (matches `engine.agentTimeout = 120s`; caller with shorter `stepCtx` e.g. `60s` clamps naturally; strictly `< BudgetReserveTTL = 300s`). |
| **Unclaimed pickup timeout (`UnclaimedTTL`)** | `20s` | `[5s, 30s]` | Coordinator sets `claim_deadline_ms = min(now + UnclaimedTTL, hard_deadline_ms)`. Fast fail-closed when agent is offline or saturated. |
| **Claim lease TTL (`ClaimLeaseTTL`)** | `20s` | `[10s, 30s]` | Coordinator sets `claim_expires_at_ms = min(now + ClaimLeaseTTL, hard_deadline_ms)`. **Heartbeats NEVER extend `hard_deadline_ms`** (spike lesson #7). |
| **VM worker-liveness-coupled heartbeat** | `8s` | `<= ClaimLeaseTTL / 2` | Daemon background goroutine tied to active subagent turn deadline (`45s` turn 1, `30s` turns 2..N); stops heartbeating & calls `OpRelayAbandon` immediately if subagent dies or stalls past turn deadline. |
| **Pending / exec / observation long-poll (`wait_ms`)** | `10s` | `[0, 10000]` ms | Coordinator clamps on all 3 wait endpoints (`20s` margin inside `WriteTimeout = 30s`). |
| **Watchdog relay sweep cadence** | **`2s`** | `[1s, 5s]` | Runs in coordinator `watchdog` loop; lazy expiry checks also execute on every relay RPC (`0ms` active detection, `<= 2s` worst-case). |
| **Per-action execution timeout** | `15s` | `[2s, 20s]`, clamped to `stepCtx` | Executor per `ToolAction` + post-action observation capture. |
| **Max initial observation age (`MaxInitialObsAge`)** | **`60s`** | `[15s, 90s]` | If `now - obs.observed_at_ms > MaxInitialObsAge` when action #1 arrives on executor, executor refuses stale action and uploads fresh `obs_seq + 1`. |
| **Hinted state/gate expiry clamp** | optional (`0` = none) | If `hint_expires_at_ms > 0`, `hard_deadline_ms = min(hard_deadline_ms, hint_expires_at_ms - 5000)` | Coordinator rejects opening a step with `< 15s` remaining (`409 relay_window_too_short`). |
| **Max actions per relay step** | **`4`** | `[1, 8]`, clamped to `min(req.MaxSteps, policy.Relay.MaxActions, 8)` | **Coordinator `actions_enqueued < max_actions` is authoritative** (including stale-obs retries); `GuardedToolProxy.max` is local backstop. |

#### Owner-Visible Realistic agent Subagent Latency Budget *(Spin-up/Inference Numbers Assumed — Measure in `R3`!)*

| Phase | Target / Assumed Latency | Cumulative Elapsed | Notes |
|---|---|---|---|
| Executor `OpenRelayStep` + `obs_seq=1` upload | `0.5–1.5s` *(assumed)* | `1.5s` | CDP capture + Go redaction + `≤ 584 KiB` WireGuard POST |
| VM long-poll pickup (`POST /v1/relay/pending`) + `OpRelayClaim` + `OpRelayGetObservation` | `0.1–0.5s` *(assumed)* | `2.0s` | `<50 ms` wake when worker ready (vs `1–2s` on fixed 2s poll); well inside `20s` `UnclaimedTTL` |
| agent subagent spin-up + Turn 1 vision inference (action #1) | **`15–35s`** *(assumed, unmeasured)* | `17–37s` | Single biggest budget consumer; `45s` turn-1 watchdog ceiling; daemon heartbeats at `8s` intervals while subagent runs |
| Executor action #1 + `obs_seq=2` capture & report | `1–4s` *(assumed)* | `18–41s` | Live FP check + click/input + DOM settle + redacted JPEG |
| Turn 2–4 vision inference + actions #2–#4 (3 more turns × `12–22s`) | **`36–66s`** *(assumed)* | `54–107s` | Fits inside **`120s` hard wall cap** with `13–66s` margin for 1–4 actions! |
| Final `OpRelayComplete` + executor read-back (`Snapshot` + `ReconcileBudget`) | `1–3s` | `55–110s` | Leaves clean headroom under `120s` wall cap & `300s` `BudgetReserveTTL` |

*Honest scoping:* A relayed agent subagent is sized for **1–4 targeted UI-drift recovery actions** (dismiss modal, select shifted slot control, click updated prepare trigger) inside `120s` — **NOT** 16-step exploratory browsing. If a subagent stalls past its turn deadline (`45s` turn 1 / `30s` turn 2+), the daemon aborts and abandons cleanly rather than holding the lease to `120s`.

---

## 2. Observation Channel (Untrusted Data, Redaction, Size Caps & Retention)

Today `agent.ToolResult` (`internal/agent/harness.go:142–149`) carries only `{OK, HTTPStatus, Failure, Gate, SnippetHash}` and `domain.StateSnapshot` (`internal/domain/params.go:258–264`) carries only `{AccountID, Held, PendingCartIDs, RouteKey}`. Neither gives a real agent harness visibility into changed UI layout.

### 2.1 Wire Schema: Strict Trusted vs Untrusted Separation

Every observation delivered by `POST /v1/relay/steps/{id}/observation` splits **coordinator-authoritative control metadata** from **untrusted webpage content**:

```go
// In internal/domain/relay.go (stdlib only)

type TrustedRelayContext struct {
    RelayStepID       string          `json:"relay_step_id"`
    RunID             string          `json:"run_id"`
    WatchID           string          `json:"watch_id"`
    Provider          string          `json:"provider"`
    AccountID         string          `json:"account_id"`
    GoalCode          string          `json:"goal_code"`
    TriggerFailure    FailureKind     `json:"trigger_failure"`
    DetectedGate      GateKind        `json:"detected_gate"`
    AllowedDomains    []string        `json:"allowed_domains"`
    AllowedTools      []string        `json:"allowed_tools"`      // e.g. ["navigate","click","fetch"] (+ "input_text" only if opted in)
    AllowedEndpoints      []string      `json:"allowed_endpoints"`                // registered fetch endpoint names only
    AllowedInputSelectors []string      `json:"allowed_input_selectors,omitempty"` // required non-empty when AllowFreeTextInput == true
    ArmedSecretRefs       []SecretRef   `json:"armed_secret_refs,omitempty"`      // empty by default for relay steps (N8); opaque ref names only
    TargetSlot            SlotSummary   `json:"target_slot"`                      // {slot_id, event_key, starts_at_utc, zone}
    StateSnapshot         StateSnapshot `json:"state_snapshot"`
    ActionsRemaining      int           `json:"actions_remaining"`
    HardDeadlineMS        int64         `json:"hard_deadline_ms"`
    CoordNowMS            int64         `json:"coord_now_ms"`
}
```
*(To avoid duplicating `TrustedRelayContext` on every turn [N7], `OpRelayClaim` returns the immutable `TrustedRelayContext` once; `OpRelayGetObservation` returns `{observation, last_action_result, actions_remaining, hard_remaining_ms, coord_now_ms}` only!)*

type ObservationBundle struct {
    TrustLevel          string             `json:"trust_level"` // constant "untrusted_page_data"
    ObsSeq              int                `json:"obs_seq"`     // 1-indexed, monotonic per relay step
    ObservedAtMS        int64              `json:"observed_at_ms"`
    PageFingerprint     string             `json:"page_fingerprint"` // 64-hex SHA-256 for staleness CAS
    PageOrigin          string             `json:"page_origin"`      // scheme://host[:port] ONLY; NO query/fragment/userinfo
    PagePath            string             `json:"page_path"`        // path ONLY, <=256 bytes, Redactor-scrubbed
    PageTitle           string             `json:"page_title"`       // <=128 bytes, control chars stripped, scrubbed
    HTTPStatus          int                `json:"http_status,omitempty"`
    DetectedGate        GateKind           `json:"detected_gate"`
    DOM                 DomSnapshot        `json:"dom"`
    DOMSHA256           string             `json:"dom_sha256"`
    Screenshot          *ScreenshotPayload `json:"screenshot,omitempty"`
    ScreenshotSHA256    string             `json:"screenshot_sha256,omitempty"`
    ScreenshotOmitted   string             `json:"screenshot_omitted_reason,omitempty"` // "" | "disabled" | "size_cap" | "capture_failed"
}
```

### 2.2 Pruned Interactive A11y/DOM Snapshot (Zero Raw HTML)

Raw HTML is **forbidden** (leaks inline script tokens, hidden CSRF fields, comments, and inflates prompt-injection surface). `cdp.Browser.CaptureObservation` runs a fixed executor-internal extraction script (never exposed as `EvalStructured` to the agent) producing `DomSnapshot`:

- **Included elements only:** Visible (`offsetParent !== null`, non-zero bounding box, `visibility !== 'hidden'`) interactive elements (`a`, `button`, `input`, `select`, `textarea`, `label`, `[role=button|link|checkbox|radio|combobox|listbox|option|tab|dialog|alert|status]`), headings (`h1..h4`), and landmark containers (`main`, `form`, `dialog`, `[role=dialog]`). Main frame ONLY (no cross-origin iframe DOM extraction).
- **Per-node fields (`DomNode`):**
  - `node_ref` (`"n1".."n250"`), `selector` (unique verified CSS selector, `<= 256` bytes), `tag`, `role` (`<= 32` bytes), `input_type` (for `<input>` only), `label` (visible text / `aria-label` / associated `<label>`, `<= 120` bytes, scrubbed), `placeholder` (`<= 80` bytes, scrubbed), `disabled`/`checked`/`selected`/`required` booleans, `has_value` bool (**always `false` / omitted for `type="password"`**), `bbox` (`{x,y,w,h}` CSS px), `data_gate` (only if matching known `GateKind` vocabulary).
- **Structurally excluded (NEVER extracted, NEVER serialized):**
  - **ZERO `<input>` / `<textarea>` `.value` strings** (prevents leaking autofilled passwords, emails, phone numbers, card numbers, OTPs, or CSRF tokens).
  - **ZERO `<input type="hidden">` elements**, `<script>`, `<style>`, `<meta>`, HTML comments.
  - **ZERO `document.cookie`, `localStorage`, `sessionStorage`, `Authorization`/`Cookie`/`Set-Cookie` headers, `window.*` globals.**
  - **ZERO URL query strings or fragments** (`PageOrigin` + `PagePath` only; link `href`s omitted or stripped to `origin + path`).
- **Hard caps:** Max **`250` nodes**, max **`64 KiB`** serialized JSON (excess nodes truncated in DOM order with `truncated: true`, `total_nodes_seen`). Every string passes `obs.Redactor.ScrubString` and strips ASCII control chars (`< 0x20`, `0x7F`).

### 2.3 Viewport Screenshot Capture, Best-Effort Visual Redaction & Wire Size Arithmetic

**Honest Security Classification (Structural vs Best-Effort, B6):**
- **Hard Structural Guarantees:** Zero `<input>`/`.value` extraction, zero `<input type="hidden">`, zero cookies/`localStorage`/headers/URL queries, zero persistence of screenshots/DOM/text in coordinator SQLite, `idempotency_keys`, `execjournal`, `audit_log`, `slog`, or `coord backup`.
- **Best-Effort Visual & Text Exposure Reduction (NOT a Hard DLP Boundary):** Visual blackout and `obs.Redactor` scrubbing reduce casual exposure of credentials and PII, **but cannot guarantee zero PII leakage** because: (a) bounding-rect collection and `Page.captureScreenshot` are two sequential CDP operations (mid-capture scroll, animation, or modal shift can offset blackout boxes — mitigated by reading `scrollX/scrollY` before/after and re-capturing once on scroll change, still best-effort); (b) cross-origin iframes, closed shadow DOM, and `<canvas>`-rendered text are invisible to the rect collector; and (c) page-rendered owner names, emails, or membership IDs without per-provider redaction selectors remain visible in pixels and DOM text. **Why residual PII is acceptable here:** The sole authorized consumer is the **owner's own personal agent (agent) on the owner's own VM** (authenticated via `WhoIs` + pinned `StableID` + vault bearer + explicit account allowlist), never a third-party service.

**Capture & Downscale Pipeline:**
1. **Viewport-only capture:** Fixed viewport `1280×720` (`captureBeyondViewport: false`), captured to PNG bytes in executor RAM under `b.opMu`.
2. **Go-side pixel blackout (zero DOM mutation, zero new `go.mod` deps):**
   - Under `b.opMu`, executor collects DPR-scaled bounding rects of `<input type="password">`, `autocomplete` matching `password|one-time-code|cc-|email|tel|street-address`, `<input type="email"|"tel">` (when `RedactPIIInputs == true`, default `true`), `[data-sensitive]`, and optional per-provider CSS selectors.
   - Decodes PNG via stdlib `image/png`, draws opaque `#000000` rects (`+4 px` padding) via `image/draw`, downscales via a small (~30 LOC) stdlib **2×2 box-filter** helper if wider than `1280 px` (preserving text legibility better than nearest-neighbor), encodes to JPEG (`image/jpeg`, quality `70`), and `clear()`s the raw PNG buffer.
3. **Both-Direction Wire Size Budget (fits inside `rpc.MaxBodyBytes = 1 MiB`, N7):**
   - Raw JPEG hard cap: **`384 KiB`** (`≤ 512 KiB` base64 JSON). If quality `70` exceeds `384 KiB`, retry once at `960×540` quality `50`; if still `> 384 KiB`, omit `Screenshot` (`screenshot_omitted_reason = "size_cap"`).
   - **Upload (`POST /v1/relay/exec/open`, largest request):** `≤ 512 KiB` base64 JPEG + `≤ 64 KiB` serialized DOM JSON (capped *after* JSON escaping!) + `≤ 12 KiB` `TrustedRelayContext` & metadata = **`≤ 588 KiB`** (`56%` of `1 MiB` `MaxBodyBytes`).
   - **Upload (`POST /v1/relay/exec/action-result`) & Download (`POST /v1/relay/steps/{id}/observation`):** `≤ 512 KiB` base64 JPEG + `≤ 64 KiB` DOM JSON + `≤ 8 KiB` `ToolResult` & envelope (no duplicated `TrustedRelayContext`) = **`≤ 584 KiB`**.

### 2.4 Page Fingerprint Formula (Semantic Staleness CAS, B5a)

```text
page_fingerprint = sha256Hex(
    "slot-sniper/relay-page-fp/v1\n" +
    page_origin + "\n" +
    page_path + "\n" +
    state_snapshot.Fingerprint() + "\n" +
    dom_structure_hash
)
// where dom_structure_hash = sha256 of canonical sorted DomNode tuples:
//   {selector, tag, role, input_type, sha256(scrubbed_label), disabled, checked, selected, has_value, data_gate}
```

Including `sha256(scrubbed_label)`, `checked`, `selected`, and `has_value` catches modal button-text swaps, pre-selected slot/checkbox changes, and confirm-target substitutions with identical DOM skeletons, while remaining immune to CSS layout/animation jitter and avoiding raw label persistence in hashes.

### 2.5 Retention Policy (Zero Coordinator Persistence & Honest VM Boundary, B6)

- **Coordinator SQLite / `idempotency_keys` / `execjournal` / `audit_log` / `slog`:** Store **hashes and counts ONLY** (`page_fingerprint`, `dom_sha256`, `screenshot_sha256`, `dom_node_count`, `screenshot_bytes`). **Never** persist screenshots, base64 blobs, DOM labels, page titles, or free-text inputs.
- **Coordinator RAM (`relayBlobStore`):** `clear()`ed and evicted immediately on supersede, terminal state, expiry, or restart.
- **VM Consumer (agent) — Honest Boundary:** The Go relay worker daemon unlinks its own `0600` tmpfs image files via `defer` immediately upon turn exit or next `obs_seq`. However, the LLM subagent runtime's own provider inference logs or session transcripts live outside the Go daemon's `defer unlink` control — therefore `R3` **requires** invoking the agent subagent in ephemeral/no-transcript mode (and scrubbing any subagent scratch directory on exit), tracked explicitly in §10 as a VM-runtime assumption.

### 2.6 Prompt-Injection Defense (Named Threat)

Page text and screenshots are **adversarial untrusted input**. Four independent layers contain prompt injection:

1. **Structural Trust Separation:** Untrusted page data is quarantined under `ObservationBundle` (`trust_level: "untrusted_page_data"`), structurally separated from `TrustedRelayContext`.
2. **Mechanical Executor & Coordinator Enforcement (Zero Trust in agent's Output, incl. B5b):** Even if an injected webpage convinces agent to navigate off-site, click a booking-commit/delete/payment button, type into a password/file input, extend its budget, or claim fake success:
   - `--host-resolver-rules` + CDP `Fetch` `PolicyGate` blocks off-allowlist egress;
   - **`agentGate` is compiled via `provider.ToAgentEndpointRules`** (§3.4), which **excludes** all `IsDestructive`, `IsPayment`, **`IdempotencyOnce` (reserve/book commit)**, and non-`AgentFetchAllowed` `POST` endpoints — so even a **click-triggered** commit/delete/pay POST fails closed at CDP `Fetch` egress;
   - `GuardedToolProxy` enforces exact `AllowedDomains`, `SecretRefNames` (empty by default for relay steps), `AllowFreeTextInput` + `AllowedInputSelectors`, and `MaxSteps`;
   - Coordinator enforces immutable `hard_deadline_ms`, `max_actions`, `budget_ledger`, and `AllowedGoalCodes`;
   - Engine verifies every `ActionDone` via fresh read-back (`Snapshot` + `VerifyReadBack`) and partial-effects / guard re-proof.
3. **Zero Prose in Routing Contracts:** `CompleteRelayStepRequest` carries closed typed enums (`AgentOutcome`, `GateKind`, `FailureKind`) + optional `CompileRecipe` (store-verified, owner-approved, destructive/payment/captcha endpoints rejected). Neither coordinator nor engine parses prose.
4. **Daemon-Isolated VM Subagent Execution (N4):** The Go relay daemon — **not** the LLM subagent — holds `claim_session_id`, `claim_gen`, `RelayBearer`, and the RPC client. The LLM subagent emits structured tool calls to the daemon over a narrow tool adapter (assumed isolated from shell/filesystem/web/owner-`ctl` in `R3`, verified in §10), and the daemon enforces local bounds before calling coordinator RPC.

---

## 3. Action Channel & Safety Bounds

All actions traverse **three independent enforcement gates**: (1) coordinator SQLite + schema validation on enqueue (`OpRelayEnqueueAction`), (2) `agent.GuardedToolProxy` (bounds from `AgentStepRequest`, revoked via `Close()` when step ends), and (3) `execnode.toolProxyAdapter` + dedicated `driver.NewAgentPolicyGate` + Chromium `--host-resolver-rules` / CDP `Fetch` `CheckNetwork` (`internal/driver/gate.go:207`, `internal/driver/cdp/fetch_gate.go:180`).

### 3.1 Complete Typed Action Vocabulary (`agent.ToolAction`)

| Kind | Required Fields | Forbidden Fields | Execution Path & Hard Bounds |
|---|---|---|---|
| `navigate` | `URL` | `Selector`, `SecretRef`, `Text`, `BodyJSON`, `EndpointName` | Exact host in `req.AllowedDomains` (no wildcards); `https` only (loopback `http` in fakesite test only); `agentGate.CheckAction` + CDP `Fetch` `CheckNetwork` + `--host-resolver-rules`. |
| `click` | `Selector` (`1..256` B, no control chars) | `SecretRef`, `Text`, `BodyJSON`, `EndpointName` | Main-frame CSS selector only (no coordinate click in v1); live pre-action semantic `page_fingerprint` CAS; `agentGate.CheckAction(curURL)`; **any triggered `once`/commit/delete/payment HTTP request fails closed at CDP `Fetch` via `ToAgentEndpointRules` (§3.4)**. |
| `input` *(secret-only, existing)* | `Selector`, `SecretRef` | `Text`, `BodyJSON`, `EndpointName`, `URL` | `SecretRef` MUST be in `req.SecretRefNames` (**empty by default for relay steps**, N8); resolved ONLY inside `cdp.Browser.InputSecret` with double-origin TOCTOU `CheckAction` (`cdp.go:748–800`); value never leaves executor or enters agent context. |
| `input_text` *(new, opt-in)* | `Selector`, `Text` | `SecretRef`, `BodyJSON`, `EndpointName`, `URL` | **Opt-in only** (`req.AllowFreeTextInput == true`, default `false`) + **mandatory `AllowedInputSelectors` pinning** (§3.2); strict length/charset/element/surface/redaction bounds. |
| `fetch` | `EndpointName` (+ `Method`, optional `BodyJSON` for registered POST) | `Selector`, `SecretRef`, `Text` | Must match registered `EndpointTarget`; GET-only by default; POST allowed only under the 7 static rules in §3.3 AND executes live pre-action `page_fingerprint` CAS before dispatch; routed through `driver.NewGatedHTTPClient(agentGate, ...)`; response classified via `provider.MapHTTPOutcome` + `MapDOMGateMarkers` (`toolproxy.go:258–280`). |

*Still structurally unreachable (unchanged from `PLAN.md O6`):* `eval` / `EvalStructured`, `delete`, `PUT`/`PATCH`/`DELETE` HTTP methods, `once`-class booking-commit POSTs (even if triggered by `click`!), delete `PermitBinding`, raw cookie/storage access, file upload, and cross-origin iframe interaction.

### 3.2 Free-Text Input Bounds (`ToolInputText`)

To support legitimate non-secret UI inputs during UI-drift recovery (e.g. searching an event title, filtering a date/zone, entering a non-sensitive form field) without opening credential or injection holes:

1. **Explicit Per-Step Opt-In + Mandatory Selector Pinning (N6):** `AgentStepRequest.AllowFreeTextInput` defaults to **`false`**. When `AllowFreeTextInput == true`, **`AllowedInputSelectors` MUST be non-empty** — coordinator and `GuardedToolProxy` reject any `ToolInputText` whose `Selector` is not an exact match in `AllowedInputSelectors` (unpinned arbitrary-selector free-text input is rejected in v1).
2. **Length Bound:** **`1..128` UTF-8 bytes** AND **`1..64` Unicode runes** (valid UTF-8 required). Empty strings and over-length strings fail closed at `ToolAction.Validate()`, coordinator decode, and `GuardedToolProxy`.
3. **Charset Bound (Single-Line Printable Only):**
   - Reject ANY ASCII control char (`0x00..0x1F`, `0x7F`) — specifically **NO `\r`, `\n`, `\t`, `\x00`** (prevents synthesized Enter/form-submit via `SendKeys`, matching `cdp.go:783`).
   - Reject ANY Unicode control or format/bidi-override rune (`unicode.IsControl(r)` or `unicode.Is(unicode.Cf, r)`).
4. **Target Element & Surface Gate (`cdp.Browser.InputText`):**
   - Runs under `b.opMu.Lock()`. Reads current URL and verifies `agentGate.CheckAction(ActionInput, curURL)` AND `!provider.GateForPath(u.Path)` (forbidden on `/otp`, `/checkout/pay`, `/consent`, `*/login`).
   - Inspects target element in main frame via fixed internal JS (selector JSON-encoded, never interpolated):
     - **Allowed ONLY:** `<textarea>` OR `<input>` with `type ∈ {"", "text", "search", "number"}`.
     - **FORBIDDEN (fail closed with `ErrUnsafeTextInputTarget`):** `type="password"` (must use `ToolInput` + `SecretRef`), `type="file"` (prevents arbitrary local disk upload), `type="hidden"`, `type="email"`, `type="tel"`, any `autocomplete` token matching `password|one-time-code|cc-|card|cvc|csc|iban`, or any element inside an `<iframe>`.
   - Re-reads `location` immediately before `SendKeys` (TOCTOU guard mirroring `InputSecret`).
5. **Anti-Secret-Smuggling, Reverse-PII Risk & Zero-Plaintext Logging (N6):**
   - Reject `Text` if `obs.Redactor` detects a registered secret or credential marker (`Bearer `, `tskey-`, `Cookie:`, `Authorization:`, `login.tailscale.com`).
   - **Honest residual risk (N6):** Pattern scrubbing cannot prevent an injected page from tricking a context-rich agent subagent into typing owner PII it knows from memory into an allowlisted search box that logs queries. This is mitigated operationally by running the subagent in a **fresh, zero-owner-memory context** (§7.2) and requiring `AllowedInputSelectors` pinning.
   - Coordinator SQLite (`relay_actions`), `audit_log`, and `slog` **NEVER** store raw `Text` after dispatch (SQLite stores `text_len` and `text_sha256` for audit; the transient text value needed for dispatch lives ONLY in `relayBlobStore` RAM alongside the queued action and is `clear()`ed immediately upon `dispatched` / `completed` / `cancelled`).
   - `ToolInputText` is **never** eligible as a `CompileRecipe` step kind (literal free-text from an agent turn cannot compile into a cached recipe).

### 3.3 POST Endpoint Registration Rules (`ToolFetch`)

Today `execnode.EndpointTargets()` (`internal/execnode/toolproxy.go:108–140`) excludes all `POST` endpoints unconditionally because `provider.EndpointSpec` has no flag separating a read/prepare POST from a `once` booking-commit POST (e.g. `weversejp` reserve is `POST`, `!IsDestructive`, `!IsPayment`).

**Rule: `ToolFetch` stays GET-only by default.** A `POST` endpoint may enter `EndpointTargets` **ONLY when ALL 7 static conditions hold** (verified at `EndpointTargets()` build time AND re-verified in `toolProxyAdapter.fetch` before `httpClient.Do`):

1. **`spec.Provenance == domain.ProvenanceFixtureVerified`** (no hypotheses or bundle sightings; spike lesson #14).
2. **`!spec.IsDestructive && !spec.IsPayment`** (hard invariants).
3. **`spec.AgentFetchAllowed == true`** — explicit opt-in field on `provider.EndpointSpec` (default `false`).
4. **`spec.IdempotencyClass != "" && spec.IdempotencyClass != domain.IdempotencyOnce`** — `once` endpoints (reserve/book/commit/delete) are **structurally forbidden** from setting `AgentFetchAllowed = true` (startup/unit validation fails closed if both are set).
5. **`!unsafeEndpointName(spec.Name)` AND `!provider.GateForPath(spec.PathPattern)`** — blocks delete/cancel/payment/checkout/refund/captcha/otp/consent/login names & paths.
6. **Capture-free path** (`!strings.Contains(spec.PathPattern, "{")`) — agent cannot forge path parameters.
7. **Strict JSON body contract (`spec.AllowedBodyKeys []string`):**
   - `BodyJSON` (if non-empty) MUST be `<= 4096` bytes, pass single-JSON-object / no-duplicate-key / depth `<= 8` validation, contain **only** top-level keys declared in `spec.AllowedBodyKeys` (empty allowlist = `{}` only), pass `obs.Redactor` anti-secret check, and send strictly `Content-Type: application/json`.

### 3.4 `agentGate` Commit-Endpoint Exclusion (B5b) & Third-Party / Challenge-Host Rules

- **Closing Click-Triggered Commit POSTs (`provider.ToAgentEndpointRules`, B5b):** Today `execnode/assemble.go:147` compiles `detGate` and `agentGate` from the **same** `provider.ToEndpointRules(specs)` slice — meaning a `once`-class booking-commit POST (`!IsDestructive && !IsPayment`) is allowlisted on `agentGate` and could be triggered by a `click` action! **v2 Fix:** `execnode/assemble.go` MUST compile `detGate` via `provider.ToEndpointRules(specs)` and `agentGate` via **`provider.ToAgentEndpointRules(specs)`**, which **excludes every `EndpointSpec` where `IsDestructive || IsPayment || IdempotencyClass == domain.IdempotencyOnce || (Method == "POST" && !AgentFetchAllowed)`**. Result: a click-triggered booking commit, delete, or payment POST fails closed at Chromium CDP `Fetch` (`ErrOffAllowlist` / `ErrPaymentBlocked`) before a single byte leaves the browser; only the deterministic engine (`detGate`) can dispatch `once` commits!
- **Static compile-time allowlist only (zero runtime auto-allowlist):** `WatchSpec.AllowedDomains` (compiled into Chromium `--host-resolver-rules` and `GuardedToolProxy.domains`) and `[]provider.EndpointSpec` (compiled into `driver.PolicyGate` rules) are fixed before the run starts. Neither page DOM, HTTP redirects, iframe `src` URLs, nor agent actions can add hosts or paths.
- **Double-lock on newly configured hosts:** Even if an owner adds a legitimate provider-owned subdomain to `WatchSpec.AllowedDomains`, Chromium's CDP `Fetch` gate STILL denies every request to that host unless matching `ProvenanceFixtureVerified` `EndpointSpec` rules exist in `agentGate`.
- **Anti-bot / challenge / payment / third-party IdP hosts:** Hosts belonging to CAPTCHA / anti-bot / proof-of-work providers (reCAPTCHA, hCaptcha, Cloudflare Turnstile, Altcha, etc.), payment/3DS processors, or third-party auth providers remain **permanently off-allowlist** in automated mode. Encountering a blocked off-allowlist gate fails closed to human takeover in the dedicated ungated `TakeoverMode` browser (`cdp.go:19–30`).

### 3.5 Coordinator-Side Budget, Attempt & Deadline Enforcement

agent (`tag:p-ss-agent-ctl`) **cannot** mint, extend, or bypass any bound:

- **Cost budget (`budget_ledger`):** Executor reserves `DefaultReserveMicros` via `POST /v1/budgets/reserve` (inside `agent.Manager.RunBounded`) *before* calling `POST /v1/relay/exec/open`. `OpenRelayStep` verifies in SQLite that `budget_entry_id` exists, belongs to `run_id`, and has `status = 'reserved'`. agent has zero access to `OpBudgetReserve`, `OpBudgetReconcile`, or `OpPolicyApply`. On `CompleteRelayStep`, agent's reported `Usage` is passed back to `ReconcileBudget`, where coordinator enforces `effectiveBudgetCostMicros` (token floor + min cost floor, `store/budgets_cache.go:239`); if agent times out/abandons without usage, the reservation expires at full `expired_assumed_full` cost.
- **Action cap (`max_actions`, N5):** Computed by coordinator at `OpenRelayStep` as `min(req.MaxSteps, policy.Relay.MaxActionsPerStep, 8)` (default `4`). **Coordinator `actions_enqueued < max_actions` (including stale-obs actions) is the sole authoritative counter**; executor's `GuardedToolProxy.max` is strictly a local backstop (`max = max_actions`) that counts inner executions.
- **Hard wall deadline (`hard_deadline_ms`):** Computed once by coordinator at `OpenRelayStep` as `nowMS + min(req.StepTimeoutMS, policy.Relay.MaxWallMS, 180_000)` (default `120s`, clamped by `hint_expires_at_ms - 5000` if present). Column is **immutable** — no `UPDATE` statement modifies `hard_deadline_ms`. Heartbeats clamp `claim_expires_at_ms <= hard_deadline_ms`.

---

## 4. Identity, Authz, Agent Ceiling Expansion & Route Table

### 4.1 Explicit Ceiling Expansion (`4 → 11` Ops), Mandatory VM Bearer & Account Isolation (B4)

agent runs on the VM under `tag:p-ss-agent-ctl` + pinned `StableID` (`config.PrincipalBinding` with `Class = "agent_ctl"`). **Be completely explicit:** enabling relay on agent's `agent_ctl` binding **IS a deliberate ceiling expansion from 4 read-only ops to 11 ops (4 reads + 7 relay-consumer ops including mutating claim/enqueue/complete/abandon)** and requires **explicit owner sign-off** (matching `docs/MCP_SURFACE.md` Q1 / owner approval item 3). Four independent safeguards keep this expansion tightly bounded:

1. **Opt-in capability flag + non-relay ceiling preserved:** Add `EnableRelay bool` (`toml:"enable_relay,omitempty"`, default **`false`**) on `config.PrincipalBinding`. Any `agent_ctl` binding with `EnableRelay == false` remains hard-locked to the original **4 read-only ops** (`OpHealth`, `OpStatusRead`, `OpWatchRead`, `OpRunRead`). `PrincipalBinding.Validate()` rejects `EnableRelay == true` on `Class == "owner"`.
2. **Mandatory Process-Level Bearer Defense-in-Depth on Shared VM (B4, mirroring `MCP_SURFACE.md Q3`):** WireGuard `WhoIs` authenticates the VM *node* (`tag:p-ss-agent-ctl` + `StableID`), not which local Unix process on that VM originated the request. Therefore, whenever `EnableRelay == true`, `PrincipalBinding.Validate()` **requires** a non-empty **`RelayBearerSHA256`** (`64-hex` SHA-256 digest in `CoordConfig`, fail-closed at startup if missing/malformed). Every relay-consumer route (#47–#53) validates `Authorization: Bearer <token>` via `crypto/subtle.ConstantTimeCompare` against `RelayBearerSHA256` before dispatch (`401` on missing/mismatch; raw bearer never in `CoordConfig`, argv, or logs; scrubbed by `obs.Redactor`).
3. **No Wildcard Accounts on Relay Bindings (B4):** `PrincipalBinding.Validate()` **rejects** `EnableRelay == true` when `len(Accounts) == 0` OR `Accounts` contains `"*"`! A relay-enabled principal MUST name explicit owner account IDs so per-account SQLite isolation can never be vacuous.
4. **Coordinator kill switch + double-locked disjoint allowlists (N1):** `CoordConfig.Relay.Enabled` defaults to **`false`**. Both `internal/authz/authz.go` and `internal/rpc/middleware.go` enforce two independent allowlists:
   - `agentReadCeiling` (4 ops, **unchanged**): `{OpHealth, OpStatusRead, OpWatchRead, OpRunRead}`.
   - `agentRelayCeiling` (7 ops, **only** when `p.Class == PrincipalClassAgent && p.EnableRelay && relayEnabled && validBearer`).
   - **Mechanical Disjointness Invariant (enumerated dynamically from `authz.AllOps()` in `authz_test.go` + `rpc/authz_matrix_test.go`, N1):**
     - `agentRelayCeiling ∩ ownerOnlyOps(11) == ∅`
     - `agentRelayCeiling ∩ executorOnlyOps(24 + 4 relay-exec = 28) == ∅` *(verifying existing `authz.go` has exactly **11 owner-only ops**, **24 executor-only ops**, **4 agent-read ops** [of which `OpHealth` is shared across all 3 classes]; adding 4 executor-relay + 7 agent-relay yields `39 + 11 = 50` ops / `42 + 11 = 53` routes!)*
     - `agent_ctl` with `EnableRelay == false` gets `403 Forbidden` on all 11 relay routes.
     - `agent_ctl` with `EnableRelay == true` gets `403 Forbidden` on all 11 owner ops AND all 28 executor-only ops.
     - `owner` gets `403 Forbidden` on all 11 relay routes.

### 4.2 Complete Route-Table Additions (+11 Ops / +11 Routes → 50 Ops / 53 Routes Total)

*(Zero query parameters on any route, preserving `internal/rpc/server.go:146-148`. **ALL mutating relay routes are `CacheableResponse: false` (B9)** — zero writes to `idempotency_keys`; retries use in-transaction state-machine dedupe checking live terminal status first so a stale retry never replays `200 OK` over an abandoned/expired step and no observation payload can ever land in `idempotency_keys.response_json`!)*

| # | Method & Path | `authz.Op` | Allowed Class | Extra Gate | `Idem-Key` | Cacheable | Purpose |
|---|---|---|---|---|---|---|---|
| **43** | `POST /v1/relay/exec/open` | `OpRelayStepOpen` | `executor` | Active saga lease + `budget_entry_id` reserved + `goal_code ∈ AllowedGoalCodes` + `0` `once` steps + RAM ring admission | Yes (`client_open_token`) | **No** *(in-tx dedupe)* | Open `relay_steps` row + upload `obs_seq=1` to RAM ring. |
| **44** | `POST /v1/relay/exec/poll` | `OpRelayExecPoll` | `executor` | Active saga lease (`lease_id`, `lease_gen`) | No | No | Wait `<= 10s` for next `queued` action (`action_seq > after`) or terminal step state; transitions action `queued` → `dispatched`. |
| **45** | `POST /v1/relay/exec/action-result` | `OpRelayActionReport` | `executor` | Active saga lease (`lease_id`, `lease_gen`) | Yes (`client_report_token`) | **No** *(in-tx dedupe)* | Record typed `ToolResult` for `action_seq`, advance `current_obs_seq`/`current_page_fp`, replace RAM blob, wake agent `observation` waiter; always returns live step status. |
| **46** | `POST /v1/relay/exec/cancel` | `OpRelayExecCancel` | `executor` | Active saga lease (or holder `node_id` on `stepCtx` cancel) | Yes | **No** *(idempotent state)* | Cancel active relay step on `ForceStopRun`/fence/timeout; clear RAM blob. |
| **47** | **`POST /v1/relay/pending`** | `OpRelayListPending` | `agent_ctl` | `EnableRelay` + Bearer + `available_slots >= 1` + SQLite `account_id` filter | No | No | Bounded long-poll (`wait_ms <= 10s`) returning claimable `open` step summaries ordered `claim_deadline_ms ASC` (zero observation blobs). |
| **48** | `POST /v1/relay/steps/{relay_step_id}/claim` | `OpRelayClaim` | `agent_ctl` | `EnableRelay` + Bearer + `AllowsAccount(step.AccountID)` | Yes (`client_claim_token`) | **No** *(recomputes remaining TTL per `R3-4`)* | Atomic `open` → `claimed` CAS; returns `(claim_session_id, claim_gen, claim_ttl_ms, hard_remaining_ms, TrustedRelayContext)`. |
| **49** | `POST /v1/relay/steps/{relay_step_id}/observation` | `OpRelayGetObservation` | `agent_ctl` | `EnableRelay` + Bearer + `AllowsAccount` + exact `(claim_holder_id, claim_session_id, claim_gen)` | No | No | Wait `<= 10s` for `current_obs_seq > after_obs_seq` (or return latest if `after_obs_seq == 0`); returns `ObservationBundle` + latest `ToolResult` + `actions_remaining`/`hard_remaining_ms`. |
| **50** | `POST /v1/relay/steps/{relay_step_id}/heartbeat` | `OpRelayHeartbeat` | `agent_ctl` | `EnableRelay` + Bearer + `AllowsAccount` + exact claim fence | No | No | Renew `claim_expires_at_ms = min(now + claimTTL, hard_deadline_ms)`; returns recomputed `claim_ttl_ms` & `hard_remaining_ms`. |
| **51** | `POST /v1/relay/steps/{relay_step_id}/actions` | `OpRelayEnqueueAction` | `agent_ctl` | `EnableRelay` + Bearer + `AllowsAccount` + exact claim fence + `0` in-flight + `expected_obs_seq`/`expected_page_fp` CAS + `actions_enqueued < max_actions` | Yes (`client_action_token`) | **No** *(in-tx dedupe after live-state check)* | Enqueue 1 typed `ToolAction`; wakes executor `exec/poll` immediately. |
| **52** | `POST /v1/relay/steps/{relay_step_id}/complete` | `OpRelayComplete` | `agent_ctl` | `EnableRelay` + Bearer + `AllowsAccount` + exact claim fence | Yes | **No** *(idempotent state)* | Submit typed `AgentStepResult` (`outcome`, `gate`, `failure`, optional `proposed_recipe`, `usage`); clears RAM blob; wakes `exec/poll`. |
| **53** | `POST /v1/relay/steps/{relay_step_id}/abandon` | `OpRelayAbandon` | `agent_ctl` | `EnableRelay` + Bearer + `AllowsAccount` + exact claim fence | Yes | **No** *(idempotent state)* | Transition `claimed` → `abandoned` (terminal); clears RAM blob; wakes `exec/poll` to fail closed to human. |

### 4.3 Per-Account Filtering, Immutable Audit Trail & Read-Back Truth

- **Account filtering:** Every consumer op (#47–#53) enforces `call.Principal.AllowsAccount(step.AccountID)` inside SQLite (identical to `Watches`/`Run` in `internal/coord/backend.go:58–62`), with wildcard `["*"]` prohibited on relay-enabled bindings. An `agent_ctl` bound to `["acct-a"]` never sees `acct-b` in `POST /v1/relay/pending` and receives `403 Forbidden` if it guesses an `acct-b` `relay_step_id`.
- **Per-event `audit_log` rows:** Every `open`, `claim`, `action_enqueued`, `action_result`, `complete`, `abandon`, `expire`, and `cancel` inserts an `audit_log` row inside the **same `BEGIN IMMEDIATE` transaction** with `principal_id`, `action = "relay_<event>"`, `target_id = relay_step_id`, `outcome`, and `meta_json` containing **only** `{run_id, watch_id, account_id, goal_code, claim_gen, action_seq, action_kind, endpoint_name, selector_hash, text_len, obs_seq, page_fp, dom_sha256, screenshot_sha256, agent_outcome, failure_kind, gate_kind}` — **zero raw text, screenshots, DOM labels, or secrets**.
- **Success = read-back, never agent claim:** `OpRelayComplete` with `AgentOutcomeActionDone` only closes the relay step and delivers the normalized claim to `agent.Manager.RunBounded` → `engine`. The engine still executes post-step `Snapshot` / guard re-proof, deterministic `StepBook` (`once` via `detGate`), and `VerifyReadBack` inside `verifyWithGrace` (`engine.go:1100–1150`) — only `VerifyResult` transitions a run to `StatusBooked`.

---

## 5. Failure Modes & Recovery Matrix

| Failure Mode | Exact Detection Mechanism | Coordinator Action | Executor & Engine Action | Safety Invariant Preserved |
|---|---|---|---|---|
| **1. agent offline or saturated** | `nowMS >= claim_deadline_ms` (`created_at_ms + 20s`) detected by `2s` watchdog sweep or `0ms` lazy check inside `exec/poll`. | `open` → `expired` (`unclaimed_timeout`), clear RAM blob, write `audit_log`, wake `exec/poll`. | `RelayHarness.Execute` returns `{Outcome: AgentOutcomeTimedOut, Failure: FailureDeadlineExceeded}`; engine escalates to `StatusNeedsHuman` + pause outbox. | Bounded `≤ 22s` fail-closed latency; zero silent hang; budget reservation expires cleanly (circuit breaker). |
| **2. Claim expiry / subagent stall mid-step (action `queued` or none)** | Daemon stops heartbeating & calls `OpRelayAbandon` if subagent dies or exceeds turn deadline (`45s`/`30s`, N2); if daemon itself dies, `nowMS >= claim_expires_at_ms` (`20s`) fires via `2s` watchdog / lazy check. | `claimed` → `abandoned` (`abandoned \| claim_expired`), `queued` action → `cancelled`, clear RAM blob, wake `exec/poll`. | Executor never dispatches cancelled action; returns `AgentOutcomeTimedOut` → `StatusNeedsHuman`. | Dead/stalled subagent fails closed in `~20–30s` (not `120s`); **never re-claimed**. |
| **3. Claim expiry mid-action (action ALREADY `dispatched` to browser)** | Claim expires while executor runs the `<= 15s` tool call in Chromium. | `claimed` → `abandoned`, clear RAM blob. Late `exec/action-result` still records audit fact and returns live `step_status = abandoned`. | Executor finishes/aborts single tool call, revokes `GuardedToolProxy`, returns `AgentOutcomeTimedOut` / `NeedHuman`. Engine runs post-failure `Snapshot` partial-effects guard (`engine.go:755–760`). | If in-flight click mutated state (`postFP != preFP` or snapshot error), engine sets `StatusPartialEffectsBlocked` (`replay_forbidden = 1`); never blind-retries. |
| **4. Executor crash / `ForceStopRun` / saga lease fence** | **Graceful (`ForceStopRun`/fence):** `LeaseTracker` cancels `sagaCtx` → `stepCtx`; executor fires best-effort detached `POST /v1/relay/exec/cancel` (`2s` timeout) and calls `GuardedToolProxy.Close()`. **Hard crash (`SIGKILL`):** `60s` dual-clock saga lease expires → `SweepExpiredLeases` marks run `orphaned`. | Watchdog (`2s` tick) runs `SweepOrphanedRelaySteps`: any non-terminal `relay_steps` whose run is not `running` or lease holder/gen mismatches → `cancelled`, clear RAM blob. Late agent calls get `409 relay_step_closed` → daemon cancels subagent `ctx` immediately. | Next healthy executor promotes `verify_only` (`ExecuteVerifyOnly`) to prove true provider state before any new booking. | Zero zombie relay steps; zero actions after lease fence; orphan recovery proves truth. |
| **5. `once`-step in flight or click-triggered commit** | **4-layer lock:** (a) `engine` never enters ladder/agent once `s.onceDispatched`/`s.onceUnresolved` (`engine.go:34`, `ladder.go:103`); (b) `OpenRelayStep` rejects `run_id` with any `once` row in `run_steps` (`409`); (c) `ToolFetch` forbids `IdempotencyOnce`; (d) **`agentGate` compiled via `provider.ToAgentEndpointRules` excludes all `once`/commit/delete/payment endpoints at CDP `Fetch` egress (B5b)**. | Refuses `OpenRelayStep` (`409 ErrOnceStepAlreadyDispatched`). | Engine resolves in-flight `once` step strictly via separate-ctx `verifyWithGrace` or human pause (`O10`); click-triggered commits fail closed with `ErrOffAllowlist`. | **Once steps are never blind-retried, never handed to relay, and unreachable via click or fetch.** |
| **6. Duplicate delivery & idempotency (B9)** | All mutating relay routes are **`CacheableResponse: false`** (zero `idempotency_keys` writes). Each uses in-tx state-machine dedupe (`client_open_token`, `client_claim_token`, `client_action_token`, `client_report_token`) checked **after** verifying live non-terminal step state. Executor tracks `lastExecutedActionSeq`. | Retry on live step returns existing result (recomputing remaining TTL on claim); retry after step terminated returns **`409 relay_step_closed`** (never replays stale `200 OK`). | Executes each `action_seq` at most once. | Exactly-once sequencing; zero stale-`200` replays over terminal steps; zero observation leakage into `idempotency_keys`. |
| **7. Stale observation / initial obs too old (B5a, B2)** | **Layer 1 (Coordinator CAS):** `OpRelayEnqueueAction` requires `expected_obs_seq == current_obs_seq && expected_page_fp == current_page_fp` (`409 relay_stale_observation`). **Layer 2 (Executor TOCTOU):** Before `click`, `input`, `input_text`, AND `POST` `fetch`, executor checks `now - obs.observed_at_ms <= MaxInitialObsAge (60s)` (for action #1) AND live semantic `page_fp` (including `scrubbed_label_sha256`, `checked`, `selected`, `has_value`). Mismatch aborts action, captures `obs_seq + 1`, reports `StaleObservation: true`. | Advances `current_obs_seq`, stores fresh RAM blob, wakes agent `observation` waiter. Counts against coordinator's authoritative `max_actions` (prevents infinite stale-spin; N5). | Never clicks/types/POSTs onto a semantically mutated DOM. | Eliminates click-on-shifted-UI, label-swap, and pre-selected-slot races. |
| **8. RAM blob ring full / coordinator restart mid-relay (B7)** | **Full ring:** `OpenRelayStep` checks active steps `< MaxActiveRelaySteps` and total bytes `<= MaxTotalBlobBytes (8 MiB)`. **Coord restart:** `Store.Open` runs `CancelActiveRelayStepsOnStartup`. | Full ring returns `503 relay_capacity_exceeded` (never evicts an active blob). Restart cancels all leftover `open`/`claimed` steps (`coord_restart`). | Full ring / restart fails closed immediately (`AgentOutcomeBlocked` / `Unknown` → human pause); agent receives `409 relay_step_closed` and cleans up. | Bounded Pi RAM; zero wedged RAM-less relay steps across reboots. |
| **9. Cloud headless executor + relay exhaustion** | Pre-existing hole (`docs/CAPTCHA.md §7–§8`): `OwnerClearRun` rejects `needs_human`. | Unchanged: `RequiresTakeover` capability checks in `leases.go` and `execnode/node.go:473` remain strict. | Headless cloud executors MUST NOT gain takeover-watch eligibility from relay until the separate `needs_human` owner-exit + capability-split unit lands. | No accidental cloud-deadlock regression. |

---

## 6. Alternatives Analysis & MCP Sequencing

### 6.1 Harness Architecture Alternatives

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| **A. Relay-to-agent via Coordinator RPC (Chosen)** | Zero LLM API keys on executors or Pi coordinator; zero outbound internet egress from executors beyond provider allowlist; central coordinator audit/authz/budget/deadline enforcement; agent brings owner context and isolated subagent supervision; works uniformly across WSL2, Windows, and cloud executors. | `<50 ms` long-poll pickup + ~50–100 ms/action over WireGuard (dominant cost is agent subagent spin-up `15–35s`, §1.6); +11 RPC routes, 2 SQLite tables, bounded RAM blob ring. | **APPROVED & SPECIFIED HERE.** Transport overhead is negligible inside a `120s` `TierAgentStep` recovery budget while preserving credential and egress isolation. |
| **B. Direct Model API from Executor** | 1-hop latency (~1–2s faster pickup); no coordinator relay tables/routes. | Breaks credential isolation (LLM keys distributed to every executor host); breaks egress isolation (browser-hosting executor opens HTTPS to external LLM APIs); loses agent owner context and fragments billing/quota control. | **REJECTED.** |
| **C. Third-Party Solver Farms** | Off-the-shelf API. | Session/screenshot/account leakage to untrusted third parties; ToS and supply-chain risk; crosses anti-bypass boundary; explicitly excluded by owner (`docs/CAPTCHA.md §0`). | **HARD-REJECTED.** |
| **D. Human-First Only (Rev 7 Baseline)** | Smallest attack surface; zero relay code. | Forces human interruption even on benign UI layout drift (`FailureSiteChanged` on `prepare_book`) that a bounded agent can recover and propose for owner-approved compile-down (`ObserveActCache`). | **SUPERSEDED for UI-drift / non-gate automation states.** Remains the hard rule for human-boundary gates (`otp`, `payment`, `consent`, `auth`, `unknown`, and under this spec's default safety policy, `captcha`/anti-bot challenges). |

### 6.2 Impact on MCP Deferral (`docs/MCP_SURFACE.md`) & Sequencing

**Verdict: NO CHANGE to MCP deferral.** Keep `POST /mcp` deferred until post-enrollment Phase 2, and put **ALL relay operations strictly on the existing HTTP+JSON RPC (`/v1/relay/*`), NOT on MCP.**

Why relay belongs on `/v1/relay/*` instead of `/mcp`:
1. **Single authoritative security pipeline:** Executors MUST speak `/v1/relay/exec/*` over HTTP+JSON RPC. Placing agent's consumer routes (`/v1/relay/pending`, `/v1/relay/steps/*`) on the exact same `internal/rpc` middleware pipeline shares `WhoIs`, `authz.Resolve`, `agentRelayCeiling`, `StrictDecodeJSON`, `MaxBodyBytes = 1 MiB`, and header-based `Idempotency-Key` + `idempotency_keys` in-tx replay (`R4-6`) with zero duplication.
2. **Preserves MCP's read-only simplicity:** `docs/MCP_SURFACE.md` deliberately restricts `/mcp` to 4 tiny read-only `GET` observability tools + `ss_batch` (`256 KiB` cap, slim `_ack`, zero mutations). Folding mutating lease-claim/action-enqueue RPCs, `584 KiB` screenshot bundles, and `10s` long-polls into `/mcp` would break its read-only threat model and batch invariants.
3. **No `Idempotency-Key` reinvention:** JSON-RPC 2.0 MCP has no standard `Idempotency-Key` header/replay contract; `internal/rpc` already has one proven by M2–M6 tests.
4. **Clean VM separation & shared persistent `tsnet` transport (N10):** `R3`'s VM relay worker daemon holds one persistent `tsnet` client connection to `tag:r-ss-coord:443` — the exact persistent transport core needed by `MCP_SURFACE.md` Phase 2 Path 2B. Build ONE shared persistent VM `tsnet` client module (used by relay worker in `R3` and optionally reused by read-only `ctl` / Phase 2 `/mcp` client) so it is never built twice.

**Recommended End-to-End Sequence:**
1. **Now:** reviewer re-review of v2 (or sign-off after adjudication).
2. **Owner Infra Gate:** Deploy `coord` in Pi root Docker stack (`--memory-swap == --memory`, `256m` cap) + live `tsnet` enrollment (`tag:r-ss-coord`, `tag:p-ss-exec`, `tag:p-ss-agent-ctl`, owner `ctl`) + first fixture-verified provider capture.
3. **Relay Build (`R1a` → `R1b` → `R1c` → `R2` → `R3`):**
   - **Recommended:** Keep design-only until after Step 2 (lowest pre-live debt).
   - **Optional small pre-enrollment seam (`R1a` only, ~500–650 LOC):** Pure domain types + `ToAgentEndpointRules` + `RelayHarness` state loop + fake-client unit tests (zero schema/RPC churn).
   - **`R1b` + `R1c` (Coordinator store/ring/watchdog + authz/RPC/fakesite e2e, default-off `relay.enabled = false`)** → **`R2` (CDP observation + box-filter redaction + `InputText`)** → **`R3` (VM persistent `tsnet` relay worker + agent subagent adapter, post-enrollment)**.
4. **Optional Phase 2 (Post-Enrollment):** Read-only `POST /mcp` (`T7.1` / `T7.2` from `docs/MCP_SURFACE.md`) strictly for the 4 read-only observability tools, reusing `R3`'s persistent VM `tsnet` client.

---

## 7. VM-Side Consumer Architecture (agent on VM, `tag:p-ss-agent-ctl`)

### 7.1 Persistent Relay Worker Daemon & Capacity-Gated Long-Poll

- **Cron / one-shot CLI polling is rejected:** Cold `tsnet.Up()` costs `2–5s` per invocation and `60s` cron granularity misses the `20s` `UnclaimedTTL`.
- **Recommended shape (`slot-sniper relay-worker` subcommand or standalone VM daemon — sharing the persistent `tsnet` client base with `MCP_SURFACE.md` Path 2B, N10):**
  - Holds **one persistent `tsnet` client connection** (`tag:p-ss-agent-ctl`, verifying `ExpectedCoordTag = "tag:r-ss-coord"` + pinned `ExpectedCoordNodeID` via mutual `WhoIs`, `O7`; `CheckRedirect` always fails closed; attaches vault-swapped `Authorization: Bearer <token>` matching `RelayBearerSHA256`; **zero automatic retries on mutating RPCs** except safe idempotent retries using the exact persisted per-step UUIDv4 `Idempotency-Key`).
  - **Capacity-gated long-poll loop (B3, N3):** Maintains a fixed worker semaphore (`max_concurrent_claims`, default `1`, hard max `2`). **ONLY when `available_slots >= 1`** (a worker slot is idle and ready!) does the daemon call `POST /v1/relay/pending` with `{wait_ms: 10000, available_slots}` (exponential backoff up to `15s` if coordinator is unreachable). While saturated (`available_slots == 0`), the daemon does **not** poll or claim.
  - **Optional Advisory Wake Hook:** Can listen on `$XDG_RUNTIME_DIR/slot-sniper-relay.sock` (`0600`) to wake a backed-off idle loop; carries zero secrets/observations.

### 7.2 Step Claim → Monotonic Fence → Liveness-Coupled Heartbeat → Daemon-Mediated Subagent

1. **Filter & Claim:** Worker checks local defense-in-depth allowlists (`allowed_goal_codes`, `allowed_accounts`), mints a fresh UUIDv4 `claim_session_id` + per-step `Idempotency-Key`, captures `mono_send = mono.NowMono()`, and calls `POST /v1/relay/steps/{id}/claim`. On `409 relay_already_claimed`, try the next pending item or return to `POST /v1/relay/pending` without releasing the worker slot.
2. **VM Monotonic Self-Fencing (Coverage #5):** Immediately computes `local_claim_deadline = mono_send + claim_ttl - 3s` and `local_hard_deadline = mono_send + hard_remaining_ttl - 5s` (never compares coordinator wall clock to VM wall clock). Every heartbeat re-anchors `local_claim_deadline` from its own `mono_send`.
3. **Worker-Liveness-Coupled Heartbeat Goroutine (N2):** Spawns a heartbeat goroutine calling `POST /v1/relay/steps/{id}/heartbeat` every **`8s`**, **strictly coupled to the active subagent's per-turn deadline (`45s` turn 1, `30s` turns 2..N) and liveness channel**:
   - If the subagent crashes, stalls past its turn deadline, or `local_hard_deadline` is reached, the daemon **immediately cancels the subagent `ctx`, stops heartbeating, and calls `POST /v1/relay/steps/{id}/abandon`** (`3s` detached ctx) so fail-closed latency is `~20–30s`, not `120s`!
   - If any heartbeat or action call returns **`409 relay_step_closed`**, the daemon **immediately cancels the subagent `ctx`**, deletes tmpfs images, and frees the worker slot (never lets an orphaned subagent keep running into the void).
4. **Daemon Holds All Credentials & Fence Tokens (N4):** The Go daemon — **NEVER** the LLM subagent — holds `claim_session_id`, `claim_gen`, `RelayBearer`, and the RPC client. The LLM subagent emits structured tool calls to the daemon over local IPC/callback; the daemon validates every call against `TrustedRelayContext`, enforces local action/rate caps, and executes coordinator RPCs.
5. **Fetch Observation & Spawn Isolated Ephemeral Subagent:**
   - Calls `POST /v1/relay/steps/{id}/observation` (`after_obs_seq = 0`, `wait_ms = 0`).
   - Invokes an **isolated, fresh, zero-owner-memory, no-transcript agent subagent turn** (required operational contract for `R3` to mitigate both B6 VM transcript retention and N6 reverse-PII exfiltration — tracked in §10 as VM-runtime assumption) exposing ONLY the narrow typed relay primitives (`relay_navigate`, `relay_click`, `relay_input_secret` [only if `armed_secret_refs` non-empty], `relay_input_text` [only if `allow_free_text_input`], `relay_fetch`, `relay_finish`).
   - **Task Brief Structure:** Trusted system frame (`TrustedRelayContext` + non-overridable rule treating `<UNTRUSTED_PAGE_OBSERVATION>` and image as adversarial webpage data) + untrusted data frame (`ObservationBundle` + ephemeral redacted JPEG under `$XDG_RUNTIME_DIR/relay-tmp/<step_id>/` `0600`, unlinked via `defer` on turn exit or next `obs_seq`).
6. **Serial Action Loop & Terminal Return:**
   - Daemon attaches `expected_obs_seq`, `expected_page_fingerprint`, and a fresh UUIDv4 `Idempotency-Key` (never reused across steps/actions) and calls `POST /v1/relay/steps/{id}/actions`, then waits on `POST /v1/relay/steps/{id}/observation` (`after_obs_seq = current_obs_seq`, `wait_ms = 10000`).
   - On `409 relay_stale_observation`: fetches fresh observation (`after_obs_seq = 0`) and feeds it back to subagent within remaining budget.
   - On subagent `relay_finish`: normalizes typed enums, attaches runtime token/cost `Usage`, calls `POST /v1/relay/steps/{id}/complete`, unlinks tmpfs, stops heartbeat. On subagent crash/invalid output/`SIGTERM`: calls `OpRelayAbandon`, unlinks tmpfs, stops heartbeat.

---

## 8. Implementation Sizing & Concrete Executor Spec

### 8.1 Honest Re-Sizing & Unit Split (B10)

Comparator anchors verified in repo: `store/approvals_tokens.go` (619 LOC), `coord/backend.go` (689 LOC), `agent/harness.go` (473 LOC). Realistic total for the core relay stack is **~2,700–3,450 LOC** (including tests), split into independently reviewable units:

| Unit | Scope | Realistic Size (Prod + Tests) | Safe Pre-Enrollment? | Dependencies |
|---|---|---|---|---|
| **R1a (Pure Seam — optional prep)** | `domain/relay.go` (closed enums, `ObservationBundle`, `DomSnapshot`, `ComputePageFingerprint`), `state/relay.go`, `provider.ToAgentEndpointRules` (`once` exclusion from `agentGate`), `agent` seam widening (`ToolInputText`, `ObservableToolProxy`, `ConfiguredForGoal`, `RelayHarness` loop vs fake `RelayClient`) + unit tests. **Zero schema/RPC churn.** | ~500–650 LOC total (1 reviewer turn + review) | **Yes** (only if a small pre-enrollment seam is desired) | reviewer v2 sign-off. |
| **R1b (Coordinator Store, Ring & Watchdog)** | `0002_relay.sql`, `store/relay.go` (11 in-tx methods, non-cacheable state-machine dedupe, admission control, audit), `store/relay_blobs.go` (RAM ring + waiters), `watchdog` `2s` sweep + startup cancel + retention + store race/expiry tests. | ~1,100–1,400 LOC total (1–2 reviewer turns + review) | Prefer post-enrollment (or default-off `relay.enabled=false`) | `R1a`. |
| **R1c (Authz, RPC, Backend & E2E)** | `config` (`RelayCoordConfig`, `EnableRelay`, `RelayBearerSHA256`), `authz` ceiling split (`4 → 11` opt-in + bearer + non-wildcard account check), 11 `rpc` routes/handlers/DTOs/client, `coord/backend.go`, `state/rpcclient`, `archtest` enum update, fake-relay `fakesite` e2e tests. | ~1,100–1,400 LOC total (1–2 reviewer turns + review) | Prefer post-enrollment (default-off) | `R1b`. |
| **R2 (CDP Observation & Safe Text Input)** | `driver/cdp/observe.go` (pruned DOM extraction, Go stdlib `image/png`+`image/jpeg`+`image/draw` + ~30 LOC 2×2 box-filter downscale + pixel blackout, live semantic FP), `cdp.Browser.InputText`, `execnode/toolproxy.go` wiring + 7-condition POST registration, `-tags=browser` Chromium `fakesite` tests. | ~700–900 LOC total (1 reviewer turn + review) | **Yes** (Chromium `fakesite` tests; zero live hosts) | `R1c`. |
| **R3 (VM Relay Worker & agent Adapter)** | Shared persistent `tsnet` VM client (reusable by `MCP_SURFACE.md` Path 2B, N10), `relay-worker` capacity-gated long-poll + monotonic fence + liveness heartbeat + isolated agent subagent adapter + `0600` tmpfs cleanup + `faketsnet` e2e tests. | ~600–800 LOC total (1 reviewer turn + review) | **Build post-enrollment ONLY** (requires live `tag:p-ss-agent-ctl` → `tag:r-ss-coord`) | `R1c` + `R2` + Pi Docker & `tsnet` enrollment. |

*Zero new `go.mod` dependencies across all units. Zero new internal import edges in `internal/archtest/arch_test.go`.*

### 8.2 SQLite Migration (`internal/store/migrations/0002_relay.sql`) & Runner/Rollback Rules (B8)

- **Forward-only migration:** `internal/store/migrate.go` discovers embedded `0002_relay.sql`, applies it transactionally, and records its SHA-256 checksum in `schema_migrations` (matching `0001_init.sql`). There is no down-migration: operational rollback disables `CoordConfig.Relay.Enabled = false` (inert tables, zero runtime effect) or restores a pre-upgrade `coord backup`.
- **Retention:** `watchdog` deletes `relay_actions` before `relay_steps` where `retain_until_ms <= nowMS` AND parent `runs.status` satisfies `IsTerminalForRetention()`.

```sql
-- slot-sniper-go coordinator store, migration 0002 (Relay-to-agent §8 unit, v2).
-- Stores durable relay metadata, claim leases, typed action audit, and hashes ONLY.
-- NEVER stores screenshot bytes, raw DOM text, cookies, credentials, raw input_text, or raw POST body.

CREATE TABLE relay_steps (
    relay_step_id          TEXT PRIMARY KEY,
    run_id                 TEXT NOT NULL REFERENCES runs (run_id),
    watch_id               TEXT NOT NULL REFERENCES watches (watch_id),
    provider               TEXT NOT NULL,
    account_id             TEXT NOT NULL,
    executor_node_id       TEXT NOT NULL REFERENCES executors (node_id),
    lease_id               TEXT NOT NULL,
    lease_generation       INTEGER NOT NULL,
    budget_entry_id        TEXT NOT NULL REFERENCES budget_ledger (entry_id),
    client_open_token      TEXT NOT NULL,
    goal_code              TEXT NOT NULL,
    trigger_failure        TEXT NOT NULL,
    detected_gate          TEXT NOT NULL,
    allow_free_text_input  INTEGER NOT NULL DEFAULT 0 CHECK (allow_free_text_input IN (0, 1)),
    trusted_context_json   TEXT NOT NULL, -- AllowedDomains/Endpoints/InputSelectors/SecretRefNames/TargetSlot/StateSnapshot ONLY
    status                 TEXT NOT NULL CHECK (status IN ('open', 'claimed', 'completed', 'abandoned', 'expired', 'cancelled')),
    close_reason           TEXT NOT NULL DEFAULT 'none' CHECK (close_reason IN (
                               'none', 'completed', 'unclaimed_timeout', 'claim_expired',
                               'abandoned', 'hard_deadline', 'action_budget',
                               'exec_cancel', 'lease_orphaned', 'coord_restart'
                           )),
    claim_holder_id        TEXT,
    claim_session_id       TEXT,
    client_claim_token     TEXT,
    claim_gen              INTEGER NOT NULL DEFAULT 0 CHECK (claim_gen >= 0),
    claim_deadline_ms      INTEGER NOT NULL,
    claim_expires_at_ms    INTEGER NOT NULL DEFAULT 0,
    hard_deadline_ms       INTEGER NOT NULL, -- IMMUTABLE after INSERT
    max_actions            INTEGER NOT NULL CHECK (max_actions BETWEEN 1 AND 8),
    actions_enqueued       INTEGER NOT NULL DEFAULT 0 CHECK (actions_enqueued >= 0),
    current_obs_seq        INTEGER NOT NULL DEFAULT 1 CHECK (current_obs_seq >= 1),
    current_page_fp        TEXT NOT NULL,
    current_dom_sha256     TEXT NOT NULL,
    current_shot_sha256    TEXT NOT NULL DEFAULT '',
    result_outcome         TEXT,
    result_gate            TEXT,
    result_failure         TEXT,
    proposed_recipe_json   TEXT,
    usage_input_tokens     INTEGER NOT NULL DEFAULT 0 CHECK (usage_input_tokens >= 0),
    usage_output_tokens    INTEGER NOT NULL DEFAULT 0 CHECK (usage_output_tokens >= 0),
    usage_cost_micros      INTEGER NOT NULL DEFAULT 0 CHECK (usage_cost_micros >= 0),
    created_at_ms          INTEGER NOT NULL,
    updated_at_ms          INTEGER NOT NULL,
    closed_at_ms           INTEGER,
    retain_until_ms        INTEGER NOT NULL,
    UNIQUE (executor_node_id, run_id, client_open_token),
    CHECK (
        (status IN ('open', 'claimed') AND close_reason = 'none' AND closed_at_ms IS NULL) OR
        (status NOT IN ('open', 'claimed') AND close_reason != 'none' AND closed_at_ms IS NOT NULL)
    )
);

-- At most one active (open or claimed) relay step per run AND per (provider, account_id).
CREATE UNIQUE INDEX idx_relay_steps_one_active_per_run
    ON relay_steps (run_id) WHERE status IN ('open', 'claimed');
CREATE UNIQUE INDEX idx_relay_steps_one_active_per_account
    ON relay_steps (provider, account_id) WHERE status IN ('open', 'claimed');
CREATE INDEX idx_relay_steps_status_deadlines
    ON relay_steps (status, claim_deadline_ms, claim_expires_at_ms, hard_deadline_ms);
CREATE INDEX idx_relay_steps_account_status
    ON relay_steps (account_id, status, claim_deadline_ms);
CREATE INDEX idx_relay_steps_retain
    ON relay_steps (retain_until_ms);

CREATE TABLE relay_actions (
    action_id              TEXT PRIMARY KEY,
    relay_step_id          TEXT NOT NULL REFERENCES relay_steps (relay_step_id),
    action_seq             INTEGER NOT NULL CHECK (action_seq >= 1),
    claim_gen              INTEGER NOT NULL CHECK (claim_gen >= 1),
    client_action_token    TEXT NOT NULL,
    client_report_token    TEXT,
    expected_obs_seq       INTEGER NOT NULL CHECK (expected_obs_seq >= 1),
    expected_page_fp       TEXT NOT NULL,
    action_kind            TEXT NOT NULL CHECK (action_kind IN ('navigate', 'click', 'input', 'input_text', 'fetch')),
    action_meta_json       TEXT NOT NULL, -- redacted metadata ONLY (selector_hash, url_host_path, endpoint_name, secret_ref, text_len, text_sha256, body_sha256 — NEVER raw Text/BodyJSON!)
    status                 TEXT NOT NULL CHECK (status IN ('queued', 'dispatched', 'completed', 'cancelled')),
    result_ok              INTEGER CHECK (result_ok IN (0, 1)),
    result_http_status     INTEGER,
    result_failure         TEXT,
    result_gate            TEXT,
    result_stale_obs       INTEGER NOT NULL DEFAULT 0 CHECK (result_stale_obs IN (0, 1)),
    result_snippet_hash    TEXT,
    post_obs_seq           INTEGER,
    post_page_fp           TEXT,
    created_at_ms          INTEGER NOT NULL,
    dispatched_at_ms       INTEGER,
    finished_at_ms         INTEGER,
    retain_until_ms        INTEGER NOT NULL,
    UNIQUE (relay_step_id, action_seq),
    UNIQUE (relay_step_id, client_action_token)
);

-- Strict serial execution: at most one queued or dispatched action per relay step.
CREATE UNIQUE INDEX idx_relay_actions_one_inflight
    ON relay_actions (relay_step_id) WHERE status IN ('queued', 'dispatched');
CREATE INDEX idx_relay_actions_retain
    ON relay_actions (retain_until_ms);
```

### 8.3 Exact Go Types, DTOs, Interfaces & `captcha`/Relay Interaction (B8, N1)

#### `internal/domain/relay.go` (Stdlib only)
```go
package domain

type SlotSummary struct {
    SlotID      string `json:"slot_id"`
    EventKey    string `json:"event_key"`
    StartsAtUTC string `json:"starts_at_utc"`
    Zone        string `json:"zone,omitempty"`
}

type DomBBox struct {
    X int `json:"x"`
    Y int `json:"y"`
    W int `json:"w"`
    H int `json:"h"`
}

type DomNode struct {
    NodeRef     string  `json:"node_ref"`
    Selector    string  `json:"selector"`
    Tag         string  `json:"tag"`
    Role        string  `json:"role,omitempty"`
    InputType   string  `json:"input_type,omitempty"`
    Label       string  `json:"label,omitempty"`       // <=120 B, scrubbed
    Placeholder string  `json:"placeholder,omitempty"` // <=80 B, scrubbed
    Disabled    bool    `json:"disabled,omitempty"`
    Checked     bool    `json:"checked,omitempty"`
    Selected    bool    `json:"selected,omitempty"`
    Required    bool    `json:"required,omitempty"`
    HasValue    bool    `json:"has_value,omitempty"` // always false for password inputs
    BBox        DomBBox `json:"bbox"`
    DataGate    string  `json:"data_gate,omitempty"`
}

type DomSnapshot struct {
    Nodes          []DomNode `json:"nodes"` // max 250; serialized JSON <= 64 KiB
    Truncated      bool      `json:"truncated,omitempty"`
    TotalNodesSeen int       `json:"total_nodes_seen"`
}

type ScreenshotPayload struct {
    MIMEType string `json:"mime_type"` // "image/jpeg"
    Width    int    `json:"width"`
    Height   int    `json:"height"`
    Bytes    int    `json:"bytes"`  // raw JPEG bytes <= 393280 (384 KiB)
    Base64   string `json:"base64"` // <= 524288 bytes
}

type RelayPolicyConfig struct {
    MaxWallSeconds       int      `toml:"max_wall_seconds" json:"max_wall_seconds"`               // default 120 (30..180)
    UnclaimedTTLSeconds  int      `toml:"unclaimed_ttl_seconds" json:"unclaimed_ttl_seconds"`     // default 20 (5..30)
    ClaimLeaseTTLSeconds int      `toml:"claim_lease_ttl_seconds" json:"claim_lease_ttl_seconds"` // default 20 (10..30)
    MaxActionsPerStep    int      `toml:"max_actions_per_step" json:"max_actions_per_step"`       // default 4 (1..8)
    MaxInitialObsAgeSec  int      `toml:"max_initial_obs_age_sec" json:"max_initial_obs_age_sec"` // default 60 (15..90)
    AllowedGoalCodes     []string `toml:"allowed_goal_codes" json:"allowed_goal_codes"`           // default ["prepare_book"]
}
```
*(Producer of `HintExpiresAtMS`: optional `int64` on `AgentStepRequest` populated from a future fixture-verified provider's structured cart/hold expiry field; `0` today = no hint.)*

#### `internal/state/relay.go` & `internal/rpc/types.go` (Core DTOs)
```go
package state

type RelayOpenReq struct {
    LeaseID         string                   `json:"lease_id"`
    LeaseGen        int64                    `json:"lease_gen"`
    RunID           string                   `json:"run_id"`
    BudgetEntryID   string                   `json:"budget_entry_id"`
    GoalCode        string                   `json:"goal_code"`
    StepTimeoutMS   int64                    `json:"step_timeout_ms"`
    HintExpiresAtMS int64                    `json:"hint_expires_at_ms,omitempty"`
    MaxSteps        int                      `json:"max_steps"`
    AllowFreeText   bool                     `json:"allow_free_text_input,omitempty"`
    TrustedContext  domain.TrustedRelayContext `json:"trusted_context"`
    InitialObs      domain.ObservationBundle `json:"initial_obs"`
}

type RelayExecPollReq struct {
    LeaseID        string `json:"lease_id"`
    LeaseGen       int64  `json:"lease_gen"`
    RelayStepID    string `json:"relay_step_id"`
    AfterActionSeq int    `json:"after_action_seq"`
    WaitMS         int64  `json:"wait_ms"` // server-clamped [0, 10000]
}

type RelayExecPollResp struct {
    Status      domain.RelayStepStatus `json:"status"`
    CloseReason domain.RelayCloseReason `json:"close_reason"`
    NextAction  *RelayQueuedAction     `json:"next_action,omitempty"`
    Outcome     *RelayTerminalOutcome  `json:"outcome,omitempty"`
}

type RelayActionReportReq struct {
    LeaseID          string                   `json:"lease_id"`
    LeaseGen         int64                    `json:"lease_gen"`
    RelayStepID      string                   `json:"relay_step_id"`
    ActionSeq        int                      `json:"action_seq"`
    OK               bool                     `json:"ok"`
    HTTPStatus       int                      `json:"http_status,omitempty"`
    Failure          domain.FailureKind       `json:"failure"`
    Gate             domain.GateKind          `json:"gate"`
    StaleObservation bool                     `json:"stale_observation,omitempty"`
    SnippetHash      string                   `json:"snippet_hash,omitempty"`
    PostObs          domain.ObservationBundle `json:"post_obs"`
}

type RelayClient interface {
    OpenRelayStep(ctx context.Context, req RelayOpenReq) (RelayStepRecord, error)
    PollRelayExec(ctx context.Context, req RelayExecPollReq) (RelayExecPollResp, error)
    ReportRelayAction(ctx context.Context, req RelayActionReportReq) (RelayStepRecord, error)
    CancelRelayStep(ctx context.Context, req RelayCancelReq) error
}
```
*(Consumer DTOs on `rpc`: `RelayPendingReq{WaitMS, AvailableSlots}` → `RelayPendingResp{Steps []RelayPendingSummary}`; `RelayClaimResp{ClaimSessionID, ClaimGen, ClaimTTLMS, HardRemainingMS, TrustedContext}`; `RelayObsReq{ClaimSessionID, ClaimGen, AfterObsSeq, WaitMS}` → `RelayObsResp{Status, ActionsRemaining, HardRemainingMS, CoordNowMS, LastActionResult, Observation}`; `RelayCompleteReq{ClaimSessionID, ClaimGen, Outcome, Gate, Failure, ProposedRecipe, Usage}`.)*

#### `internal/agent/harness.go`, `internal/agent/manager.go`, `internal/provider/provider.go` & `captcha` Interaction
```go
// In internal/provider/provider.go (B5b):
// EndpointSpec gains: IdempotencyClass domain.IdempotencyClass, AgentFetchAllowed bool, AllowedBodyKeys []string.
// ToAgentEndpointRules compiles ONLY non-destructive, non-payment, non-once, GET (or AgentFetchAllowed POST)
// specs for driver.NewAgentPolicyGate — closing click-triggered booking commits at CDP Fetch egress!
func ToAgentEndpointRules(specs []EndpointSpec) []driver.EndpointRule

// In internal/agent/harness.go:
const ToolInputText = "input_text"
const (
    MaxFreeTextBytes   = 128
    MaxFreeTextRunes   = 64
    MaxSelectorBytes   = 256
    MaxFetchBodyBytes  = 4096
    MaxRelayActionsCap = 8
)

type ObservableToolProxy interface {
    ToolProxy
    Observe(ctx context.Context) (domain.ObservationBundle, error)
    LivePageFingerprint(ctx context.Context) (string, error)
}

// Optional interface implemented by RelayHarness so Manager.ConfiguredForGoal(goalCode)
// returns false for excluded goals (e.g. "solve_captcha") — preventing engine/captcha.go
// from journaling phantom solve attempts or reserving budget for disabled/excluded goals (N1, B8)!
type GoalScopedHarness interface {
    SupportsGoal(goalCode string) bool
}

// Manager.ConfiguredForGoal(goalCode) checks m.Configured() && (no GoalScopedHarness || h.SupportsGoal(goalCode)).
// When ExecConfig.RelayEnabled == false, execnode.Assemble wires a nil harness (Configured() == false).
```

#### `internal/driver/cdp/observe.go` & `internal/driver/cdp/cdp.go` (Unit `R2`)
```go
package cdp

type ObservationOptions struct {
    IncludeScreenshot      bool          // default true
    MaxScreenshotBytes     int           // default 393280 (384 KiB), hard max 393280
    MaxDOMNodes            int           // default 250, hard max 250
    MaxDOMBytes            int           // default 65536 (64 KiB), hard max 65536
    RedactPIIInputs        bool          // default true
    ExtraRedactSelectors   []string      // optional per-provider CSS selectors
    Redactor               *obs.Redactor // required non-nil in production
    StateSnapshot          domain.StateSnapshot
    DetectedGate           domain.GateKind
}

type TextInputOptions struct {
    Redactor *obs.Redactor
}

var ErrUnsafeTextInputTarget = errors.New("cdp: target element is not an allowed non-secret text input")

func (b *Browser) CaptureObservation(ctx context.Context, opts ObservationOptions) (domain.ObservationBundle, error)
func (b *Browser) LivePageFingerprint(ctx context.Context, stateFP string) (string, error)
func (b *Browser) InputText(ctx context.Context, selector, text string, opts TextInputOptions) error
```

#### `internal/config/config.go` & `internal/authz/authz.go`
```go
// In config.PrincipalBinding:
EnableRelay       bool   `toml:"enable_relay,omitempty" json:"enable_relay,omitempty"`               // agent_ctl only; default false; forbids Accounts==[] or ["*"]
RelayBearerSHA256 string `toml:"relay_bearer_sha256,omitempty" json:"relay_bearer_sha256,omitempty"` // REQUIRED 64-hex SHA-256 when EnableRelay==true (B4)

// In config.CoordConfig:
Relay RelayCoordConfig `toml:"relay"`
// RelayCoordConfig{Enabled bool (default false), MaxWallSeconds int (120, 30..180),
//   UnclaimedTTLSeconds int (20, 5..30), ClaimLeaseTTLSeconds int (20, 10..30),
//   MaxActionsPerStep int (4, 1..8), MaxActiveRelaySteps int (8, 1..16),
//   MaxTotalBlobBytes int (8<<20), MaxInitialObsAgeSec int (60, 15..90),
//   AllowedGoalCodes []string (default ["prepare_book"])}
```

#### `internal/archtest/arch_test.go` Updates
- `allowedInternalImports`: **unchanged** (zero new internal edges).
- `safetyEnumTypes`: add `"RelayStepStatus"` and `"RelayActionStatus"` so every switch on relay state is mechanically verified exhaustive or fail-closed (`R3-12`).

### 8.4 Non-Negotiable Invariants & Edge Cases

1. **Default-off everywhere:** `CoordConfig.Relay.Enabled = false`, `ExecConfig.RelayEnabled = false` (`nil` harness wired), `PrincipalBinding.EnableRelay = false`, `AgentStepRequest.AllowFreeTextInput = false`, `EndpointSpec.AgentFetchAllowed = false`.
2. **Budget before relay & goal-scoped eligibility:** `OpenRelayStep` fails closed (`409`) unless `budget_entry_id` is `'reserved'` for `run_id` and `goal_code ∈ AllowedGoalCodes`; `Manager.ConfiguredForGoal(goal)` prevents phantom attempts for excluded goals (`solve_captcha`).
3. **Zero relay after `once` AND zero click-triggered `once` commits:** `OpenRelayStep` rejects any `run_id` with a `once` step row, AND `provider.ToAgentEndpointRules` excludes all `IdempotencyOnce`/destructive/payment/non-`AgentFetchAllowed` POST rules from `agentGate`.
4. **Zero persistence of sensitive page payloads:** SQLite (`relay_steps`, `relay_actions`, `idempotency_keys`, `audit_log`), `execjournal`, and `slog` never contain screenshot bytes, DOM labels, page titles, raw `ToolInputText.Text`, or raw `ToolFetch.BodyJSON`.
5. **Non-cacheable in-tx state-machine dedupe:** Every mutating relay route has `CacheableResponse: false` and checks live non-terminal state before dedupe — a retry after step termination returns `409 relay_step_closed`, never a stale cached `200 OK`.
6. **Immutable deadline, non-renewable caps & RAM admission:** No RPC/heartbeat extends `hard_deadline_ms` or `max_actions`; full RAM ring returns `503 relay_capacity_exceeded` and never evicts active blobs.
7. **Disjoint authz ceilings + mandatory VM bearer + explicit accounts:** `agent_ctl` without `EnableRelay` stays 4-op read-only; with `EnableRelay` requires `RelayBearerSHA256` and explicit non-wildcard `Accounts`, and stays locked out of all 11 owner ops and all 28 executor-only ops.
8. **Edge cases to test explicitly:**
   - Two agent sessions race `OpRelayClaim` concurrently → 1 wins, 1 gets `409` and loops cleanly; same session retries with identical `Idempotency-Key` → recomputed remaining TTL; retry after step `abandoned` → `409 relay_step_closed` (NOT cached `200`!).
   - Saturated VM (`available_slots == 0`) → `POST /v1/relay/pending` rejected (`400`) and daemon does not claim; pending steps expire cleanly at `20s`.
   - agent heartbeat arrives at `hard_deadline_ms - 5s` → `claim_expires_at_ms` clamps to `hard_deadline_ms`; dead/hung subagent stops heartbeat & calls `OpRelayAbandon` inside turn deadline.
   - Modal button label or `checked`/`selected` slot changes with identical DOM skeleton → semantic `page_fingerprint` changes and blocks stale click/POST fetch.
   - Prompt-injected fake agent clicks a real "Confirm Reserve" button on `fakesite` → `agentGate` (`ToAgentEndpointRules`) blocks `POST /api/v1/reservations` at CDP `Fetch` (`ErrOffAllowlist`), zero bookings created!
   - RAM blob ring full (`8` active steps or `8 MiB`) → 9th `OpenRelayStep` fails closed with `503 relay_capacity_exceeded`; existing 8 active blobs remain intact.
   - `EnableRelay = true` with missing `RelayBearerSHA256` or `Accounts: ["*"]` → `config.LoadCoord` fails closed at startup; wrong bearer header → `401` with bearer scrubbed from logs.
   - `ToolInputText` with empty `AllowedInputSelectors`, selector off-allowlist, `<input type="password"|"file"|"hidden">`, `autocomplete="one-time-code"`, `\n`, or registered secret → denied before `SendKeys`.

### 8.5 Exact Required Tests & Verification Commands

#### `R1a` / `R1b` / `R1c` Tests
- `TestRelayClaimRaceSingleWinnerAndIdempotentRemainingTTL`
- `TestRelayNonCacheableRetriesReturn409AfterStepTerminates` *(B9)*
- `TestRelayPendingLongPollOrderingAndAvailableSlotsBackpressure` *(B3, N3)*
- `TestRelayHeartbeatCannotExtendHardDeadline`
- `TestRelayUnclaimedTimeoutAndClaimExpiryFailClosedNoReclaim`
- `TestRelaySingleInFlightActionAndAuthoritativeMaxActionsCap` *(N5)*
- `TestRelaySemanticFingerprintCatchesLabelAndCheckedSwapsAndPostFetchTOCTOU` *(B5a)*
- `TestRelayAgentGateBlocksClickTriggeredOnceCommitPOST` *(B5b)*
- `TestRelayOpenRequiresActiveBudgetReserveZeroOnceStepsAndGoalAllowlist` *(B8, N1)*
- `TestRelayRAMRingAdmissionRejects503WithoutEvictingActiveBlobs` *(B7)*
- `TestRelayAuthzCeilingDisjointnessBearerConstantTimeAndNoWildcardAccounts` *(B4, N1 — dynamically enumerates `authz.AllOps()`)*
- `TestRelayNoSensitivePayloadInSQLiteIdempotencyKeysOrLogs` *(B6, B9)*
- `TestRelayHarnessEndToEndFakesitePrepareRecoveryAndReadBack`
- `TestRelayForceStopExecutorCrashOrphanSweepAndCoordRestartCancel`
- `TestRelayToolInputTextSelectorPinningAndPostFetch7Conditions` *(N6)*

#### `R2` Tests (`internal/driver/cdp/observe_test.go`, pure unit + `//go:build browser`)
- `TestCDPRedactImageRectsBoxFilterDownscaleAndSizeCap` (pure Go, no Chromium)
- `TestCDPCaptureObservationExcludesInputValuesHiddenCookiesAndQueries` (`-tags=browser` against `fakesite`)
- `TestCDPInputTextRejectsPasswordFileHiddenOTPAndNewlines` (`-tags=browser` against `fakesite`)
- `TestCDPClickTriggeredReserveAndThirdPartyIframesBlockedByAgentFetchGate` (`-tags=browser`)

#### Verification Commands
```bash
GOTOOLCHAIN=local go vet ./...
GOTOOLCHAIN=local go test -count=1 ./internal/domain/... ./internal/authz/... ./internal/rpc/... ./internal/store/... ./internal/agent/... ./internal/engine/... ./internal/execnode/... ./internal/archtest/...
# On linux/amd64 gate host:
GOTOOLCHAIN=local go test -race -count=1 ./...
GOTOOLCHAIN=local go test -tags=browser -v -count=1 ./internal/driver/cdp/...
```

---

## 9. Rejected Alternatives (Explicit)

| Alternative | Why Rejected |
|---|---|
| **agent connects directly to Executor (`tag:p-ss-agent-ctl → tag:p-ss-exec`)** | Breaks hub-and-spoke tailnet isolation; requires inbound listener on NAT/WSL/cloud executors; bypasses coordinator authz, clock, budget, and audit authority. |
| **Fixed `2s` `GET /v1/relay/pending` polling instead of bounded long-poll `POST /v1/relay/pending`** | Adds `~1s` mean pickup latency, generates `~43k req/day` idle churn, and cannot carry `{wait_ms, available_slots}` cleanly without violating `server.go:146-148`'s query-param ban. |
| **`CacheableResponse: true` (`idempotency_keys`) on mutating relay routes** | Replays stale `200 OK` after a step terminates (`abandoned`/`expired`/`cancelled`) and risks persisting observation payloads in `idempotency_keys.response_json`. In-tx state-machine dedupe is strictly safer. |
| **Reuse `provider.ToEndpointRules` unchanged for `agentGate`** | Leaves non-destructive `once` booking-commit POSTs allowlisted on `agentGate`, enabling click-triggered bookings via prompt injection (B5b). Dedicated `ToAgentEndpointRules` closes this structurally. |
| **Node-only `WhoIs` without `RelayBearerSHA256` for relay-enabled `agent_ctl`** | Any process on the shared VM reaching the `tsnet` client could claim steps and drive the browser (B4). Mandatory vault-swapped bearer adds process-level isolation matching `MCP_SURFACE.md Q3`. |
| **Evict oldest active blob when RAM ring is full** | Breaks an in-flight claimed step and loses observations mid-turn; failing closed with `503 relay_capacity_exceeded` on `OpenRelayStep` is deterministic and safe. |
| **Persist screenshots & DOM snapshots in SQLite or disk files** | Bloats Pi SD card/WAL; leaks owner account UI into `coord backup`; violates zero-coordinator-retention privacy posture. |
| **Release saga lease during relay (async suspend/resume)** | Browser session/DOM cannot migrate across executors; destroys live tab state; inherits pre-existing `needs_human` `OwnerClearRun` deadlock hole. |
| **Allow re-claiming an expired relay claim by a second agent session** | First session may have mutated DOM or queued an action right at expiry; handing a half-mutated tab to a fresh session risks duplicate actions. Fail closed to human instead. |
| **Put relay ops on MCP (`POST /mcp`)** | Destroys MCP's read-only 4-tool observability threat model, duplicates authz/dedupe middleware, and forces `584 KiB` images + `10s` waits through a `256 KiB` JSON-RPC batch endpoint. |
| **Create a 4th Tailscale tag (`tag:ss-relay`)** | Requires new Tailscale ACL/tagOwner edits and a second `tsnet` node on VM (`authz.Resolve` rejects dual-tagged nodes). |
| **Runtime auto-allowlist for third-party / challenge hosts** | Page-controlled egress widening defeats `--host-resolver-rules` and `PolicyGate` and crosses the anti-bypass boundary. |

---

## 10. Verification Ledger (Verified by Reading Code vs Assumed)

| Fact | Status | Source Verified |
|---|---|---|
| `agent.ToolAction` (`navigate`/`click`/`input`/`fetch`), `ToolResult` (no observation channel), `GuardedToolProxy` (`Close()` revocation, exact hosts, secret refs, `MaxSteps`), `ValidateProposedRecipe`, `unsafeEndpointName` | **Verified by reading** | [internal/agent/harness.go](internal/agent/harness.go#L46-L473) |
| `agent.Manager.RunBounded` (`ReserveBudget` before harness, `stepTimeout`, `GuardedToolProxy`, detached `10s` `ReconcileBudget`, `ErrReconcileBudget`, `Configured()`) | **Verified by reading** | [internal/agent/manager.go](internal/agent/manager.go#L17-L195) |
| `engine` saga step layout (`prepare_book` ladder; `book`/`delete_held` `once` deterministic-only), `buildAgentRequest`, `agentTimeout=120s`, `snapshotTimeout=10s`, partial-effects guard, `verifyWithGrace` | **Verified by reading** | [internal/engine/engine.go](internal/engine/engine.go#L14-L37), [internal/engine/engine.go](internal/engine/engine.go#L225-L255), [internal/engine/engine.go](internal/engine/engine.go#L880-L1155) |
| Rev 8 coordinator-authored `engine/captcha.go` (`StepSolveCaptcha`, `60s` attempt / `180s` episode caps, `Manager.Configured()` check); `execnode/assemble.go` currently wires `nil` harness AND compiles `detGate` + `agentGate` from the same `provider.ToEndpointRules` (the B5b exposure fixed in v2) | **Verified by reading** | [internal/engine/captcha.go](internal/engine/captcha.go#L37-L140), [internal/execnode/assemble.go](internal/execnode/assemble.go#L135-L160) |
| `execnode/toolproxy.go` (`Browser` excludes `EvalStructured`; `EndpointTargets` is GET-only; `ToolInput` requires `SecretRef`; `fetch` classifies `MapHTTPOutcome` + `MapDOMGateMarkers`) | **Verified by reading** | [internal/execnode/toolproxy.go](internal/execnode/toolproxy.go#L24-L285) |
| `driver.PolicyGate` (`NewAgentPolicyGate` refuses `BindSingleUsePermit`; `CheckAction` peek vs `CheckNetwork` burn; `EndpointRule` exact/wildcard hosts) & `cdp/fetch_gate.go` (2s fail-closed worker pool, sidecar OOPIF/worker gating) | **Verified by reading** | [internal/driver/gate.go](internal/driver/gate.go#L197-L220), [internal/driver/cdp/fetch_gate.go](internal/driver/cdp/fetch_gate.go#L160-L280) |
| `cdp.Browser` currently has `Navigate`/`Click`/`WaitLoaded`/`EvalStructured`/`InputSecret`/`SaveSession`/`RestoreSession` — no `CaptureObservation` or `InputText` yet; `--host-resolver-rules` + `--site-per-process` enforced in automated mode | **Verified by reading** | [internal/driver/cdp/cdp.go](internal/driver/cdp/cdp.go#L670-L810), [internal/driver/cdp/cdp.go](internal/driver/cdp/cdp.go#L1215-L1275) |
| Exact 39 ops (4 agent reads + 11 owner-only + 24 executor-only) / 42 routes, double-locked 4-op `agent_ctl` ceiling, `authz.Resolve` rejects dual-tagged nodes, `rpc/server.go` rejects all URL query params (`400`, lines 146–148) & sets `WriteTimeout: 30s`, `ReadTimeout: 15s`, `MaxBodyBytes: 1 MiB` | **Verified by reading** | [internal/authz/authz.go](internal/authz/authz.go#L67-L380), [internal/rpc/routes.go](internal/rpc/routes.go#L90-L170), [internal/rpc/server.go](internal/rpc/server.go#L65-L150), [internal/rpc/codec.go](internal/rpc/codec.go#L17) |
| `LeaseTracker` renews 60s saga leases at `TTL/3 = 20s`, local hard deadline `mono_send + TTL - 15s`, `ForceStopRun` cancels with `engine.ErrPolicyForceStopped` | **Verified by reading** | [internal/execnode/fence.go](internal/execnode/fence.go#L72-L310), [internal/config/config.go](internal/config/config.go#L150-L185) |
| `store` schema `0001_init.sql` (`INTEGER *_ms` timestamps, `budget_ledger`, `audit_log`, `idempotency_keys`, `runs`/`run_steps`), `BudgetReserveTTL = 300s`, `OwnerClearRun` rejects `needs_human`, `writeTxIdempotent` replays cached response before state preconditions | **Verified by reading** | [internal/store/migrations/0001_init.sql](internal/store/migrations/0001_init.sql#L1-L343), [internal/store/budgets_cache.go](internal/store/budgets_cache.go#L128-L260), [internal/store/runs_pauses.go](internal/store/runs_pauses.go#L86-L90) |
| `archtest` literal production-import DAG across 6 build contexts + AST safety-enum switch enforcement | **Verified by reading** | [internal/archtest/arch_test.go](internal/archtest/arch_test.go#L32-L120) |
| `obs.Redactor` registered-secret & credential-pattern scrubbing (`Bearer`, `tskey-`, `Authorization`, `Cookie`, `login.tailscale.com`) | **Verified by reading** | [internal/obs/redact.go](internal/obs/redact.go#L35-L180) |
| agent VM subagent spin-up (`15–35s`) & per-turn vision latency (`10–25s`), ephemeral/no-transcript subagent mode, strict per-subagent tool isolation (zero shell/fs/web/owner-`ctl`), and `$XDG_RUNTIME_DIR` tmpfs availability | **Assumed / unverified** | VM runtime outside Pi workspace (not inspected per workspace guardrail); must be measured and verified during `R3` before enabling `AUTO` relay. |
| Real provider DOM complexity, screenshot compression ratio on live Weverse pages, and real UI-drift patterns | **Assumed / unverified** | No live provider or capture fixture exists yet (`execnode/assemble.go` hypothesis-blocked). Validate `384 KiB` JPEG / `250` node caps and `120s` / `4`-action budget against first owner-captured fixture. |

---

## 11. Open Owner Decisions

1. **Sequencing vs Enrollment (Recommended: Design-Only Until Enrollment):** Confirm keeping relay **design-only until after Pi root Docker enrollment + first live fixture capture**, OR authorize building only the small pure seam `R1a` (~500–650 LOC) pre-enrollment.
2. **Explicit Agent Ceiling Expansion Sign-Off (`4 → 11` Ops, B4):** Explicitly approve expanding a relay-enabled `tag:p-ss-agent-ctl` binding from 4 read-only ops to 11 ops (4 reads + 7 relay-consumer ops), gated by mandatory `RelayBearerSHA256` vault-swapped bearer (process isolation on VM), explicit non-wildcard `Accounts`, and coordinator `relay.enabled` kill switch — while keeping all non-relay `agent_ctl` bindings locked to 4 read-only ops.
3. **Confirm Default `AllowedGoalCodes` & Anti-Bypass Scope:** Confirm default `AllowedGoalCodes = ["prepare_book"]` (UI-drift / classified non-gate recovery only; zero automated CAPTCHA/anti-bot solving or third-party challenge-host egress widening).
4. **Confirm Residual Owner-Account PII Trust Model (B6):** Confirm accepting best-effort visual/DOM redaction (residual owner-account PII visible to agent on owner's own VM, zero coordinator disk persistence, ephemeral no-transcript subagent requirement on VM).
5. **Confirm Unclaimed Budget Circuit-Breaker Tradeoff (B3):** Confirm leaving `unclaimed_timeout` budget reservations to expire at `expired_assumed_full` as a natural circuit breaker when agent is offline/saturated (or opt into a future zero-reconcile path strictly when `never_claimed == true`).
6. **Confirm MCP Deferral & Shared VM Client (N10):** Confirm relay ops stay strictly on `/v1/relay/*`, optional read-only `POST /mcp` stays deferred to post-enrollment Phase 2, and `R3` builds one shared persistent VM `tsnet` client reusable by both.
7. **Pre-Existing `needs_human` Owner-Exit Dependency:** Confirm headless cloud executors remain blocked from `RequiresTakeover` watches until the separate `needs_human` owner-exit (`OwnerClearRun` / pause-expiry) unit lands.
