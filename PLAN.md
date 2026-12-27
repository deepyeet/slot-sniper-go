# `slot-sniper-go` — Architecture & Execution Plan (Design, Rev 7)

> **Plan-Version:** `Rev 7` *(executors MUST cite `PLAN.md Rev 7` in commit/review headers).*  
> **Status:** Revision 7 (Surgical M1 Sign-Off Patch) — resolves ONLY the 3 narrow blocking M1 findings **R6-1..R6-3** from `design notes` directly in the spec body, building on Rev 2–6 (**B1–B20**, **O1–O10**, **N1–N16**, **R3-1..R3-12**, **R4-1..R4-10**, **R5-1..R5-9**). Prep-only build plan (no live tailnet enrollment, no auth keys, no ACL edits, no live provider calls, no credentials).  
> **Target Toolchain:** Go `1.24` (`go 1.24` in `go.mod`, built with Pi `/usr/bin/go` `1.24.4`, `GOTOOLCHAIN=local`), `CGO_ENABLED=0` static binaries for `linux/arm64` (Raspberry Pi coordinator), `linux/amd64` (cloud VM & WSL2 executors), and `windows/amd64` (optional native Windows executor/control client).  
> **Domain Authority:** Preserves all proven semantics from `docs/SPIKE_LESSONS.md` and eliminates structural issues #1–#17 by construction.

---

> **Rev 8 (2026-12-20):** AI-first captcha seam per `docs/CAPTCHA.md` v2.1 — book-kind allowlist, saga-persistent episode caps/deadline/backoff (split-gate safe), journaled `solve_captcha` attempts, guard re-proof, store-side compile-down rejection, solvable fakesite challenge; scripted fake harness only, no live harness wiring (human routing holds in production until owner wires one), no solver farms.

## 0. Revision Changelog (Rev 6 → Rev 7 Surgical M1 Patch: R6-1..R6-3)

### 0.1 Rev 7 Patch Map (`design notes` R6-1..R6-3 — Narrow M1 Freeze Fixes Only)

| Finding | Disposition | Invariant & Resolution / Named Test(s) |
|---|---|---|
| **R6-1** | **Patched in Body (Rev 7)** | Replaced table-level `UNIQUE(provider, account_id, target_key)` on `watches` in `0001_init.sql` (`T1.1`) with partial unique index **`UNIQUE(provider, account_id, target_key) WHERE enabled = 1`**, and required `syncActivePolicyToTablesTx` (`T1.3a1`) to execute **removals/disables BEFORE upserts** in the same `BEGIN IMMEDIATE` tx. Historical removed watches stay disabled forever (preserving all FKs and permanent `leases`), duplicate enabled targets remain forbidden by DB index + `Validate()`, and watch rename (post ack-all) & remove-then-re-add under a new `watch_id` sync cleanly. Tests: `TestRenameWatchIDActivatesAfterAckAllAndSyncs`, `TestRemoveThenReAddSameTargetNewWatchIDSyncs`. |
| **R6-2** | **Patched in Body (Rev 7)** | Eliminated in-place `policies` body/hash mutation in `RevokeExecutor` (`T1.3a1`): inside ONE `BEGIN IMMEDIATE` tx, revoking `nodeID` inserts a **new immutable `active` policy row** (`version = max+1`, `body_json` without `nodeID`, recomputed `hash = CanonicalHash()`, `is_tightening=1`, `tightening_rev++`), carries remaining active executors' exact-matching old-active acks forward to `(new_active_ver, new_active_hash)`, and if a `pending_ack_all` row exists, supersedes it with a **new immutable `pending_ack_all` row** (`version = new_active_ver+1`, `body_json` without `nodeID`, recomputed `hash`), carries remaining active executors' exact-matching old-pending acks forward to `(new_pending_ver, new_pending_hash)`, and auto-promotes iff all remaining active executors now ack it. Stated explicit resurrection rule: a later `ApplyPolicy` listing a revoked `node_id` re-activates it with old acks cleared. Test: `TestRevokeExecutorPreservesCanonicalHashAndAutoPromotesPending`. |
| **R6-3** | **Patched in Body (Rev 7)** | Completed `PromoteToSaga` (`T1.2`) target & floor enforcement: for BOTH `book` and `change`, looks up `req.TargetSlotID` in `obs.slots_json` (rejects if absent), verifies `target.SlotID != "" && target.Reservable && target.StartsAt.UTC().After(watch.FloorAt.UTC())` (strict `>`), and explicitly specifies server-side derivation of `RunRecord` (`TargetStartsAt`, `FloorAt`, `PolicyVersion`, `PolicyHash`, `ObsID`, `MaxTotalPauseMS`) from the observation slot + watch + active policy. Named exact duplicate-held match predicate `held.EventKey == watch.TargetKey` (`T1.2`, `T1.3a1`). Tests: `TestPromoteRejectsTargetAtOrBeforeFloor`, `TestPromoteRejectsTargetAbsentFromObservation`. |

### 0.2 In-Flight Units & Explicit Follow-Up Delta Split (`T0.1b` / `T0.1c` / `T0.2b` / `T4.2b`)

- **`T0.1b` (In-Flight Domain Review Fixes + Core Rev 4–6 Types — SAFE NOW):** Fix R1/R2 bugs (delete `RejectLiteralSecrets`, `String()="<invalid>"`, `TierRank(-1,err)`, `MarshalText`/`UnmarshalText` on all enums, outcome enums decode unknown to sentinel vs config/control enums strictly closed, reject empty `SlotID` & zero `floor` + UTC-normalize) AND add core types (`UnixMilliUTC`/`FromUnixMilliUTC`, `MonotonicClock`, `RunKind`, `RunStatusExpired`/`Orphaned`/`VerifiedClear`, `IsTerminalForRetention`, `FailureClockUnsynced`, `OutboxSeverity`, `MandatoryHumanGates`, `ConsumedPermit`, `StepParams`, `ApprovalPreimage` binding `EffectiveFloorAtUTC`/`EffectiveMode`, `StateSnapshot.Fingerprint()`, `IsStrictlyBetter`, `FuzzEnumUnmarshal`).
- **`T0.1c` (`internal/domain/policy_types.go` — SAFE NOW):** Zero-dep value structs (`RetentionConfig`, `TermsRecord`, `BudgetPolicy`, `ExecutorPolicy`, `ScheduleWindow`, `WatchSpec` with `Window *ScheduleWindow`, `PolicySpec`) + `ApplyPolicyDefaults` + complete `Validate()` + normalized `CanonicalHash()` (`R4-1`, `R5-1`). Unblocks `T0.3`, `T0.4`, `T1.4`, and M1!
- **`T0.2b` (`internal/obs` Fixes + Rev 5 Reconcile — SAFE NOW):** `NewMetrics(knownProviders []string)` + `ExecutorMetricsBatch` + `MergeExecutorBatch`, `https://login.tailscale.com/` + `login_url` scrub, `<4` secret guard, dynamic redaction across `With`/`WithGroup` + nested `Any` maps, `"unknown"` invalid-enum bucket, atomic histogram snapshot consistency.
- **`T4.2b` (`internal/testutil/fakesite` Fixes + Rev 5 Delta — SAFE NOW):** `X-Slot-Gate` + `/otp`, `/checkout/pay`, `/consent`, trap routes, same-session cookie-bound takeover, synchronized ambiguous-timeout assertion, PLUS `DELETE /api/v1/reservations/{held_id}`, cross-origin payment iframe, lagging read-model fault after ambiguous commit, and takeover-crash route.

### 0.3 Prior Revision Summaries (Rev 1 → Rev 6)

- **Rev 1 → Rev 6:** Established `internal/state.Client` + run-fact-only `execjournal` (`CompactRun`, ≤50 chunking, quarantine local halt), 42-route / 39-op default-deny authz, plain `tsnet.Listen` WireGuard AEAD + mutual `WhoIs` + `!live_tsnet` build-tag guard, `faketsnet` `net.Pipe` unique `connID`, Pi no-RTC monotonic takeover + NTP gate, `mono_send + LeaseTTL` self-fencing, historical `POST /v1/runs/reconcile`, `verify_only` + `owner-clear`, non-cacheable remaining-TTL lease retries + `writeTxIdempotent[T]`, settled burned-permit default (`B15`), `EndpointSpec` `CheckAction`/`CheckNetwork` + single-use `PermitBinding` + dedicated `agentGate`, dedicated takeover browser w/o `--host-resolver-rules`, `synchronous=FULL` encapsulated SQLite store, single-owner `ApplyPolicyDefaults`/`Validate`/`CanonicalHash`, simplified pending-policy supersession, exhaustive `Evaluate`/`EvaluatePartition` tables, `CompleteRun` ambiguity lock, FK-safe retention (observations day-14/day-30 fix), and literal non-test `archtest` allowlist.

---

## 1. Architecture

### 1.1 System Topology & Component Boundaries

`slot-sniper` ships as a **single static multi-subcommand binary** (`cmd/slot-sniper`) with three runtime roles (`coord`, `exec`, `ctl`) plus offline diagnostics (`doctor`, `version`). Package boundaries are enforced mechanically by `internal/archtest` (`go list -deps` + `go/ast`).

```mermaid
flowchart LR
    subgraph Control["Control Plane (Owner Untagged Device / Bounded Agent)"]
        CTL["slot-sniper ctl<br/>(owner: untagged UserLogin+StableID;<br/>agent: tag:p-ss-agent-ctl read-only)"]
    end

    subgraph Pi["Coordinator Node — Raspberry Pi (linux/arm64, tag:r-ss-coord)"]
        SRV["HTTP+JSON RPC Server<br/>(plain tsnet.Listen WireGuard AEAD<br/>+ Mutual WhoIs + 42-Route Table)"]
        POL["Policy & Terms Engine<br/>(pending_ack_all / active,<br/>store-verified gates, budgets)"]
        STORE["SQLite WAL Store (Encapsulated)<br/>(synchronous=FULL, _txlock=immediate,<br/>query_only reader, 0600/0700)"]
        WD["Watchdog & Outbox Dispatcher<br/>(run pause cap, orphan sweep,<br/>budget TTL, LogSink/WebhookSink)"]
    end

    subgraph Exec["Executor Nodes — Cloud VM & WSL2 (linux/amd64), Native Win (windows/amd64)"]
        PLAN["Planner & ExecNode Daemon<br/>(MaxConcurrentWatches=4, Sagas=1,<br/>per-lease mono_send+TTL fence)"]
        RPCSTATE["state/rpcclient + execjournal<br/>(dispatch-fact journal + 0600 state,<br/>historical /v1/runs/reconcile)"]
        ENG["Sequence Engine (Store-Free)<br/>(step-intent, VERIFY-only, separate-ctx<br/>VERIFY/Snapshot, per-step tier ladder)"]
        AG["Agent Manager<br/>(provider-derived budget,<br/>dedicated agentGate w/o permits)"]
        GATE["Two-Layer Egress & Endpoint Gate<br/>(host-resolver-rules + EndpointSpec<br/>CheckAction/CheckNetwork + PermitBinding)"]
        DRV["Browser/HTTP Driver<br/>(chromedp + OOPIF Fetch + GatedHTTP<br/>+ dedicated takeover browser)"]
    end

    subgraph External["External Boundary (Local FakeSite in Prep)"]
        SITE["Provider Site / FakeSite"]
        HUMAN["Owner Same-Session Browser<br/>(Dedicated Takeover Process, 127.0.0.1)"]
    end

    CTL -- "HTTP+JSON over tsnet WireGuard (Mutual WhoIs)" --> SRV
    PLAN -- "HTTP+JSON over tsnet WireGuard (Mutual WhoIs)" --> SRV
    RPCSTATE -- "HTTP+JSON over tsnet WireGuard" --> SRV
    SRV --> POL
    SRV --> STORE
    WD --> STORE
    PLAN --> ENG --> RPCSTATE
    ENG --> AG --> RPCSTATE
    ENG --> GATE --> DRV
    DRV -- "EndpointSpec-allowlisted HTTP/CDP" --> SITE
    HUMAN -. "Takeover in dedicated pass-through browser" .-> DRV
```

### 1.2 Honest Package Layout & Enforced Import DAG (`R3-11`)

```text
slot-sniper-go/
├── go.mod                          # module slot-sniper (go 1.24)
├── go.sum
├── Makefile
├── cmd/slot-sniper/main.go         # Thin entrypoint -> internal/cli
└── internal/
    ├── domain/                     # Stdlib ONLY: enums, Clock, UnixMilliUTC, Slot, StepParams, ConsumedPermit, ApprovalPreimage, StateSnapshot, PolicySpec/WatchSpec value types
    ├── obs/                        # domain: redacting slog handler + fixed-cardinality atomic metrics
    ├── config/                     # domain, toml: TOML decoding & validation for CoordConfig, ExecConfig, CtlConfig, PolicySpec
    ├── policy/                     # domain: pure policy/terms/diff/partition evaluators (zero store/net/toml)
    ├── state/                      # domain: executor<->coordinator Client interface, UnconfirmedOnce & all shared state DTOs (zero config/store/http)
    │   ├── storeclient/            # state, store: coordinator/test in-process adapter over *store.Store
    │   └── rpcclient/              # state, rpc, execjournal, domain, obs: production executor client + partition table + DrainAndReconcile
    ├── execjournal/                # domain, state, obs: fsynced append-only run-fact journal + atomic 0600 exec_state.json + CompactRun()
    ├── store/                      # domain, obs, policy, state, sqlite, uuid, x/sys: encapsulated WAL DB + //go:embed migrations/*.sql + ClockSyncChecker
    ├── transport/                  # stdlib only: PeerIdentity, WhoIsResolver, ServerTransport, ClientTransport
    │   ├── loopback/               # transport, obs: --unsafe-loopback-test 127.0.0.1 transport (X-Test-Peer-ID, prep/local dev only)
    │   └── tsnet/                  # transport, obs, tailscale.com, x/sys: build-tag-guarded adapter + offline tsBackend seam (ONLY imported by cli)
    ├── authz/                      # domain, config, transport: PrincipalClass, 39 Op constants, agent ceiling, binding resolution
    ├── rpc/                        # domain, state, authz, transport, obs, uuid: DTOs, strict codec, 42-route table, Backend interface, server, client (ZERO store import!)
    ├── notify/                     # domain, state, obs: outbox dispatcher, LogSink, WebhookSink
    ├── watchdog/                   # domain, store, notify, obs: run pause cap, orphan sweep, budget/approval TTL, retention
    ├── coord/                      # domain, config, store, policy, authz, state, transport, rpc, notify, watchdog, obs, x/sync: implements rpc.Backend + coordinator service assembly
    ├── agent/                      # domain, state, obs: bounded AgentHarness, ToolAction/ToolProxy, budget-bounded manager
    ├── engine/                     # domain, policy, state, agent, obs: store-free sequence engine (ZERO store, ZERO execjournal import!)
    ├── driver/                     # domain, obs, x/sys: EndpointRule PolicyGate (CheckAction/CheckNetwork + PermitBinding), GatedHTTPClient, EnvSecretResolver, SessionStore
    │   └── cdp/                    # driver, domain, obs, chromedp, x/sys: ExecAllocator, RemoteAllocator, OOPIF Fetch, OS proc kill, dedicated takeover launcher
    ├── provider/                   # domain, driver, obs: Provenance gate, HTTP/DOM->FailureKind/GateKind tables, Provider interface (ZERO engine/store!)
    │   ├── weversejp/              # provider, domain, driver: synthetic Weverse JP benefits provider
    │   ├── weverseshop/            # provider, domain, driver: read-only, alert-only, hypothesis-blocked watcher
    │   └── examplecafe/            # provider, domain, driver: Example Café Example cancellation watch, hypothesis-blocked (docs/EXAMPLE_CAFE.md)
    ├── planner/                    # domain, state: pure poll scheduler (cadence, preheat, provider floor, orphan priority)
    ├── execnode/                   # config, planner, domain, policy, rpc, state, state/rpcclient, execjournal, engine, agent, driver, driver/cdp, provider, provider/weversejp, provider/weverseshop, provider/examplecafe, obs, x/sync
    ├── cli/                        # domain, store, authz, coord, execnode, rpc, config, transport, transport/loopback, transport/tsnet, obs, x/sync: subcommands + doctor
    ├── archtest/                   # go/ast + go list enforcement tests (complete literal allowlist DAG on non-test production imports + exhaustive non-evasive switches)
    └── testutil/
        ├── faketsnet/              # transport, uuid: net.Pipe + unique connID DialContext + mutual coord WhoIs + pooled-conn partition teardown
        └── fakesite/               # domain: programmable loopback httptest provider simulator
```

**Mechanically Enforced DAG Invariants (`internal/archtest`, `R3-11`, `R3-12`, `R4-10`, `R5-9`):**
1. **Complete Literal Production-Import Allowlist (`R5-9`):** `archtest` inspects **non-test production imports ONLY** via `go list -f '{{.ImportPath}} {{.Imports}}' ./cmd/... ./internal/...` (explicitly excluding `TestImports`/`XTestImports` so M3/M5 integration tests like `engine_rpc_integration_test.go` and `coord/e2e_test.go` compile freely!) against the exact literal `allowedInternalImports` Go map specified in `T0.4`. Any unlisted internal production import fails `go test ./internal/archtest/...`!
2. `internal/domain` imports **stdlib only**.
3. `database/sql` and `modernc.org/sqlite` are imported **only** by `internal/store`.
4. `tailscale.com/...` is imported **only** by `internal/transport/tsnet`.
5. `internal/transport/tsnet` and `internal/transport/loopback` are imported **only** by `internal/cli`.
6. Every `switch` over safety enums (`FailureKind`, `GateKind`, `RunStatus`, `RunKind`, `Tier`, `PolicyMode`, `AgentOutcome`, `ObserveVerdict`) must EITHER enumerate every constant explicitly with no catch-all `default:`, OR have a `default:` body that AST-verifiably assigns/returns a fail-closed sentinel (`FailureUnknown`, `GateUnknown`, `StatusNeedsHuman`, `ObserveMaybeSiteChanged`, `AgentOutcomeUnknown`, or non-nil `error`) — empty/no-op `default:` blocks fail `archtest` (`R3-12`)!

### 1.3 Executor ↔ Coordinator State Contract & Partition Semantics (`B1`, `B10`)

`engine`, `agent`, and `execnode` never touch SQLite directly. All persistent state operations go through `internal/state.Client`:
- On the coordinator (and in fast unit tests), `state/storeclient` implements `state.Client` directly over `*store.Store`.
- On production executors (and in M3/M5 production-path integration tests), `state/rpcclient` implements `state.Client` over HTTP+JSON `rpc.Client` (over `tsnet.Listen` WireGuard AEAD) paired with `internal/execjournal` (an `fsync`-per-line append-only JSONL journal + atomic `0600` `exec_state.json`).

#### Local Durable Executor State (`exec_state.json` + `journal.jsonl`, `0600`) (`B1`, `O2`)
Persisted atomically on every state transition so executor crash/restart **never** resets partition quotas, `max_seen_gen`, or unconfirmed `once` steps. **Authority Rule (`O2`):** `journal.jsonl` records **local dispatch facts only** — it is **never** an authority for leases, permits, or approvals, and every buffered dispatch fact must be uploaded/reconciled with the coordinator before the executor dispatches any subsequent mutating action:
- `exec_state.json`: `{self_node_id, last_acked_policy_version, last_acked_policy_hash, last_acked_policy_body, last_acked_coord_ms, max_seen_gen_by_watch, partition_quota_used_by_window, local_poll_seq_by_watch, pending_op_tokens, locally_halted_watches}` (`R4-6`, `R5-6`: `self_node_id` from `ExecSyncSnapshot.SelfNodeID`; `local_poll_seq_by_watch` monotonically increments per poll for observation idempotency keys; `pending_op_tokens map[string]string` keyed by `"claim_poll:<watch>"`, `"claim_resume:<run>"`, `"promote:<watch>"`, `"pause:<run>:<step>"`, `"approval:<run>"`, `"budget:<run>:<step>"` persists per-operation client UUIDv4 nonces atomically before send and clears on completion!)
- `journal.jsonl`: append-only **run-fact** records `{seq, ts_mono_ns, coord_ms_est, kind, run_id, lease_id, lease_gen, step_seq, attempt_no, idempotency_class, payload_json, crc32}` (`kind` ∈ `intent`, `attempt`, `completion`, `budget_usage`) — **`fsync`ed BEFORE every step dispatch** (`R5-7`: non-run facts are NOT journaled!).
- **Crash recovery after `once` POST while partitioned:** On startup, `execnode` scans `journal.jsonl` before claiming any work. Any `once` step whose last record is `intent_dispatched` with no `attempt_finished` enters mandatory `VERIFY` read-back (or syncs with coordinator upon reconnect) and **never blind-retries**.

#### Conservative Coordinator-Clock & Monotonic Partition Bounding (Eliminates Double-Book, `B10`, `O4`)
1. Before sending any lease claim/renew RPC, the executor captures Go's monotonic timestamp **`mono_send = time.Now()`**. Every lease grant/renewal response returns **`{coord_now_ms, lease_ttl_ms, expires_at_ms}`** (carrying an explicit **TTL duration**, never forcing wall-clock comparison across nodes!).
2. Executor computes:
   - `est_coord_base = coord_now` anchored to `mono_send` (so `estimated_coord_now() = est_coord_base + time.Since(mono_send)` — never executor wall clock!).
   - **`local_hard_deadline = mono_send + lease_ttl - clock_drift_margin(5s) - safety_margin(10s)`** (automatically absorbs full RTT using `mono_send`, strictly monotonic!).
3. Executor **self-fences immediately** when `time.Now()` reaches `local_hard_deadline` (cancelling the active run `ctx` strictly *before* the coordinator can expire the lease and grant `generation+1` to another executor!).
4. **Partitioned booking** is allowed ONLY when ALL 5 conditions hold: (a) executor already holds an unexpired **saga lease** with `time.Now() < local_hard_deadline` (remaining lease validity bounds partition booking so it can **never** outlive the lease!), (b) monotonic elapsed since `last_acked_mono <= active_policy.PartitionTTL`, (c) last-acked policy allows `AUTO` + terms are fresh against `estimated_coord_now()`, (d) fresh held-state re-read confirms no existing reservation, (e) persisted `partition_quota_used_by_window[win] < executor_policy.PartitionQuotaCap` (incremented & fsynced *before* dispatch!). Cold-starting while partitioned has no active lease and therefore **never books**.

#### Per-Operation Partition Behavior Table

| `state.Client` Operation | Connected Behavior | Partitioned Behavior (Coordinator Unreachable) |
|---|---|---|
| `SyncPolicyAndWatches` | `GET /v1/exec/sync` | Use persisted `last_acked_policy`; no new claims |
| `ClaimPollLease` / `PromoteToSaga` | `POST /v1/leases/claim-poll` / `promote-saga` | **Fail closed** (no new lease or saga while partitioned) |
| `RenewLease` | `POST /v1/leases/renew` | Retry until `local_hard_deadline`, then self-fence & cancel run `ctx` |
| `ReportObservation` | `POST /v1/observations` | Ephemeral in-memory only (not journaled; next connected poll observes fresh state, `R5-7`) |
| `RecordStepIntent` (pre-dispatch) | Local `fsync` + `POST /v1/runs/step-intent` | Allowed **only** for active non-destructive `AUTO` book saga satisfying all 5 partition conditions above; local `fsync` before dispatch + queue reconcile |
| `RecordStepAttempt` | Local `fsync` + `POST /v1/runs/step-attempt` | Local `fsync` + queue reconcile |
| `PrepareChangerAndPermit` / `ConsumeDeletePermit` | `POST /v1/changer/prepare` / `permits/consume` | **ALWAYS FAIL CLOSED** (destructive ops prohibited when partitioned) |
| `ReserveBudget` (`AgentStep`) | `POST /v1/budgets/reserve` | **FAIL CLOSED** (cannot verify global window cap; escalate to `needs_human` or abort) |
| `ReconcileBudget` | `POST /v1/budgets/reconcile` | Queue locally in `execjournal` (`budget_usage`); coordinator also expires stale reservations at full reserved cost after 5m |
| `LookupBoundCache` | `POST /v1/cache/lookup` (or synced snapshot) | Read-only from last synced cache snapshot bound by `(provider, account_id, action_key, params_hash, target_hash)` |
| `RequestApproval` / `OpenPause` | `POST /v1/approvals/request` / `pauses/open` | **Fail closed locally:** halt driver, record `completion(StatusNeedsHuman)` in `execjournal` (`R5-7`) to reconcile on reconnect (owner sees `stand_down` + `LOUD` alert; no dead offline pause/approval queue!) |
| `CompleteRun` (`booked` / `failed` / `partial_effects_blocked` / `needs_human`) | Local `fsync` + `POST /v1/runs/complete` | Local `fsync` (`completion`), mark watch locally halted (`locally_halted_watches`) so it cannot re-book, reconcile on reconnect |
| `POST /v1/runs/reconcile` (after partition/reconnect, `R3-2`, `R5-7`) | `POST /v1/runs/reconcile` (historical `(run_id, lease_id, gen)` owned by `executor_node_id == WhoIs`) | Drains queued per-run `execjournal` batches (chunked ≤50 items/call) upon reconnect **before** claiming new watches, then calls `execjournal.CompactRun(runID, item.MaxSeq)` |
| `ProposeCompileDown` | `POST /v1/cache/propose-compile` | Skip when partitioned (`R5-7` — best-effort optimization only; never blocks or journals!) |

### 1.4 Core Execution Lifecycles (`B2`, `B9`, `B11`, `B12`, `B15`, `O2`, `O3`, `O10`, `N7`, `N8`, `R3-1`–`R3-4`, `R3-7`)

1. **Complete Two-Phase Non-ABA Lease Lifecycle, Account/Suspended Guards & Orphan Resolution (`B9`, `O2`, `O3`, `R4-3`, `R4-4`, `R4-5`):**
   - Each watch has **one permanent row** in `leases` created atomically inside `syncActivePolicyToTablesTx` (`expires_at_ms = 0 NOT NULL`, `generation = 0`, `saga_completed_gen = -1`, `phase = 'idle'`; never deleted!). At most **one saga per `(lease_id, generation)`**.
   - **Exact Blocking/Unresolved Run Guard Predicate (`R4-3`, `R4-4` — enforced on BOTH `watch_id` AND `(provider, account_id)` inside `PromoteToSaga` & `ClaimResumeLease`):**
     A run `r` blocks new `book`/`change` sagas on its `watch_id` AND its `(provider, account_id)` iff:
     1. `r.status IN ('pending','running','verifying','awaiting_approval','needs_human','partial_effects_blocked','change_slot_lost_needs_human')` (prevents double-book during human takeover / pending approval or across sibling watches on the same account!), OR
     2. `r.status == 'orphaned' AND r.orphan_resolved_by_run_id IS NULL AND r.orphan_cleared_by_owner IS NULL`, OR
     3. EXISTS `run_steps s` on `r.run_id` with `s.status IN ('intent_dispatched','ambiguous')` while `r` is neither terminal-for-retention nor resolved/cleared.
   - **Exact Orphan & Blocking-Run Resolution State Machine (`R4-4`):**
     | Trigger | Affected Run(s) | New Status / Fields | Watch Lifecycle | Retention Eligible? |
     |---|---|---|---|---|
     | Expired takeover / sweep / executor revoke on `active_run_id` | Prior `active_run_id` **ONLY IF** `status IN ('pending','running','verifying')` (NEVER overwrites `partial_effects_blocked`/`needs_human`/`awaiting_approval`/`change_slot_lost_needs_human`!) | `status = 'orphaned'` | unchanged | No (until resolved/cleared) |
     | `verify_only` `CompleteRun`: `Verified == true && ObservedSlotID == target` | All unresolved `orphaned` runs on `watch_id` + `verify_only` run | Orphans: `orphan_resolved_by_run_id = verify_run_id`, `retain_until_ms = now + RunsDays`; `verify_only` → `booked` + `booked` outbox | `booked`, `booked_held_id = verify.HeldID` | Yes (both) |
     | `verify_only` `CompleteRun`: `Verified == true && ObservedSlotID != target` (different held slot!) | All unresolved `orphaned` runs on `watch_id` + `verify_only` run | Orphans: `orphan_resolved_by_run_id = verify_run_id`, `retain_until_ms = now + RunsDays`; `verify_only` → `verified_clear` + `NOTICE` outbox | `stand_down`, `booked_held_id = verify.HeldID` | Yes (both) |
     | `verify_only` `CompleteRun`: `Verified == false` (nothing held) | All unresolved `orphaned` runs on `watch_id` + `verify_only` run | Orphans: `orphan_resolved_by_run_id = verify_run_id`, `retain_until_ms = now + RunsDays`; `verify_only` → `verified_clear` | `watching` (unblocked!) | Yes (both) |
     | Owner `POST /v1/runs/owner-clear` (`OwnerClearRun`) | Target `run_id` (`orphaned` / `partial_effects_blocked` / `change_slot_lost_needs_human`) | `status = 'cancelled_by_owner'`, `orphan_cleared_by_owner = ownerID`, `retain_until_ms = now + RunsDays`; sets any `intent_dispatched`/`ambiguous` steps on `run_id` → `'failed'` | If `resume_watch == true` and watch is `stand_down`, sets `watching` (else unchanged) | Yes |
   - **Exact Lease State Transitions (`R4-3`, `R4-5`):**
     - `ClaimPollLease(nodeID, watchID, clientClaimToken)`: requires `ClockSyncChecker.IsSynchronized()`, executor active + account/provider/takeover capability (`!watch.requires_takeover || executor.enable_takeover == 1`), ack matches `(active.version, active.hash)` (or `pending_ack_all`), `watch.enabled == 1`, `watch.lifecycle_state == 'watching'`. Checks retry dedupe `(holder_node_id == nodeID && client_claim_token == token && expires_at_ms > now_ms)` **BEFORE** idle/expired CAS (`R5-6`), returning recomputed remaining `LeaseTTL = max(0, expires_at_ms - now_ms)` WITHOUT re-anchoring `lastGrantOrRenewMono`! Otherwise allowed when `phase=='idle'` OR (`wall_now_ms >= expires_at_ms` AND coordinator monotonic elapsed since `lastGrantOrRenewMono[watchID]` / `processStartMono` `>= lease_ttl_ms`). Expired `phase=='saga'` atomically orphans eligible prior run. Increments `generation++`, mints `lease_id`, sets `phase='polling'`, `claimed_at_ms=now_ms`, anchors `lastGrantOrRenewMono`.
     - `PromoteToSaga(nodeID, req PromoteToSagaReq)` (**IDs only, `R4-3`, `R5-3`, `R5-6`**): retry dedupe on `(holder_node_id == nodeID && client_claim_token == token && phase=='saga' && expires_at_ms > now_ms)` checked BEFORE CAS (returns existing `LeaseGrant` with remaining TTL + existing `RunRecord`!). Otherwise CAS on `phase=='polling' AND active_run_id IS NULL AND saga_completed_gen < generation`; verifies watch/policy/terms/enabled/lifecycle/takeover/ack, enforces blocking-run guard on `watch_id` AND `(provider, account_id)` (permits `verify_only` with required `req.OrphanRunID`), enforces `watch.GlobalQuotaCap` via `runs` count (`R5-6`), validates `observations(req.ObsID)` (`watch_id`, `observed_at_ms >= leases.claimed_at_ms`, age `<= 30s`, verdict/gate/duplicate-held), mints coordinator-derived `RunRecord`, anchors `lastGrantOrRenewMono`, returns `(LeaseGrant, RunRecord)`.
     - `OpenPause` / `RequestApproval` (Suspend): atomically marks run `needs_human` / `awaiting_approval`, burns `saga_completed_gen = generation`, clears `active_run_id = NULL`, `client_claim_token = NULL`, sets `phase='idle'`, `holder_node_id=NULL`, `expires_at_ms=0`.
     - `ClaimResumeLease(nodeID, watchID, runID, clientClaimToken)` (`R4-3`, `R5-3`, `R5-6`): checks retry dedupe BEFORE CAS; requires `ClockSyncChecker.IsSynchronized()`, `phase=='idle'` (or expired by dual-clock), `watch.enabled==1 && watch.lifecycle_state=='watching'`, no OTHER blocking run on `(provider, account_id)`, executor active + account/provider + exact policy ack. For `awaiting_approval`: requires latest `approvals` (`ORDER BY requested_at_ms DESC LIMIT 1`) `status=='approved' AND consumed_at_ms IS NULL AND expires_at_ms > now_ms` AND `approvals.target_hash == expectedPreimageHash(run, activeWatch)` and marks `consumed_at_ms = now_ms` (single-use!). For `needs_human`: requires latest `pauses` (`ORDER BY created_at_ms DESC LIMIT 1`) `status=='resumed_by_owner'` AND `run.total_paused_ms < run.max_total_pause_ms` AND `executor.enable_takeover == 1`. Bumps `generation++`, mints new `lease_id`, updates `runs(lease_id, lease_generation, executor_node_id, status='running')`, anchors `lastGrantOrRenewMono`.
     - `CompleteRun` / `ReleasePollLease` / `ForceReleaseLease` / `SweepExpiredLeases` / `RevokeExecutor`: exact transition tables specified in `T1.2` & `T1.3a2` (`R4-5`, `R5-4`, `R5-6` — every exit clears `client_claim_token = NULL`, and `CompleteRun` NEVER allows `failed`/`verified_clear` while any `once` step is `intent_dispatched`/`ambiguous`!).
2. **Step-Intent, Attempts, Separate-Ctx `VERIFY` Grace Window, Fingerprint & Per-Step Tier Monotonicity (`B2`, `O10`, `N8`):**
   - Before invoking the driver, engine records `StepIntent` (`run_steps` + `step_attempts(attempt_no)` with `status='dispatched'`) using a typed `domain.StepParams` struct (zero free-form maps) and **refuses to dispatch if the intent commit fails**.
   - `StepOutcome` has **no** `ConfirmedBooked` boolean. Only `VerifyResult` returned by `VerifyReadBack` — executing under its **own budgeted `ctx` derived from `runCtx`** (never the expired `stepCtx`!) and retried inside `verify_grace_window = 15s` (`0s, 1s, 2s, 4s, 8s`) — can write `runs.verified_at_ms` / `runs.verified_held_id` and transition to `StatusBooked`.
   - **Post-Failure Fingerprint (`O10`):** Post-failure `Snapshot` also runs under its **own budgeted `ctx` from `runCtx`**. If `Snapshot` returns an error after a mutating step failure, the engine treats state as **changed** (`replay_forbidden = 1`, `StatusPartialEffectsBlocked`, human inspect only).
   - **Tier Monotonicity Scope (`N8`):** Monotonic escalation (`TierDeterministic` → `TierObserveActCache` → `TierAgentStep` → `TierHumanPause`) is enforced **per step-attempt sequence** (`run_steps.current_tier`), while `runs.max_tier_reached` is display-only high-water mark (so resolving a captcha on step 1 does not force step 2 to stay at human tier).
   - **Exact Tier Escalation Trigger Table:**
     - `TierDeterministic` → `TierObserveActCache`: **only** on `FailureSiteChanged` with `replay_forbidden == false` and no `once` step dispatched.
     - `TierObserveActCache` → `TierAgentStep`: **only** on cache miss or `FailureSiteChanged` from cached recipe (`replay_forbidden == false`, no `once` step dispatched).
     - `TierAgentStep` → `TierHumanPause`: on `AgentOutcomeNeedHuman`, `AgentOutcomeBlocked`, `AgentOutcomeBudgetExceeded`, `AgentOutcomeTimedOut`, `AgentOutcomeUnknown`, or any `GateKind != GateNone`.
     - Any tier → `TierHumanPause` immediately: any `GateKind != GateNone`, `FailureAuthExpired`, `FailureUnknown`, or `VERIFY` incomplete/nothing found after grace window on an ambiguous `once` step (`O10`).
     - Any tier → `StatusPartialEffectsBlocked` (human inspect only, no replay): mutating failure + (`PostFingerprint != PreFingerprint` OR post-failure `Snapshot` error).
     - `FailureTransientNet` / `FailureRateLimited`: bounded retry on `read` / `idempotent_write` in the **same tier** (never `once`, never escalate to agent).
     - `FailureSlotUnavailable` / `FailureOptimisticRace` / `FailurePolicyBlocked` / `FailureFixtureUnverified`: abort run cleanly (never escalate to agent).
3. **Destructive Change Sequence (Delete-Then-Book, Settled Burned-Permit Semantics, `B15`, `O5`, `O6`):**
   - Book-only is the default. When `allow_change_risk == true` on a single-held-benefit provider (Weverse JP):
     1. Fresh coordinator-recorded observation (age ≤ `15s`) confirms existing `held_id` and a `target_slot_id` satisfying `IsStrictlyBetter(target, held, floor)`.
     2. Single atomic `POST /v1/changer/prepare` (passing **IDs only**: `obs_id`, `target_slot_id`, `held_id`) verifies all policy/terms/held/freshness/strictly-better predicates **from coordinator store records** and atomically acquires `changer_leases(provider, account_id)` + issues `delete_permits(provider, account_id, held_id)` (strict `UNIQUE(provider, account_id, held_id)` — **one permit per `held_id`**, settled spike semantics!).
     3. `POST /v1/permits/consume` consumes the permit **before** outbound delete POST (with `once` step intent journaled first), returning a single-request `PermitBinding{PermitID, HeldID}` bound to `driver.PolicyGate` for **exactly one matching delete request** (`O6`).
     4. Dispatch delete POST → `VerifyReadBack` confirms `held_id` gone. **If delete fails or is ambiguous (permit already burned):** run transitions to `StatusNeedsHuman` (changer lease held until owner resolves and calls `ctl changer force-release`; **no automatic or silent permit reissue** — see §7 Owner Decision on optional future reissue!).
     5. Dispatch book POST for `target_slot_id` (`once` step) → `VerifyReadBack` confirms `target_slot_id` booked → release changer lease + mark watch `booked`.
     6. If delete succeeded but book fails (`slot lost`), set `runs.status = 'change_slot_lost_needs_human'`, emit `LOUD` alert, and **keep changer lease held** until owner runs `ctl changer force-release`.

### 1.5 Trust Boundaries & Consistent Identity Model (`B3`, `B6`, `B13`, `B17`, `O1`, `O6`, `O7`, `O8`, `O9`, `N9`, `N11`, `N13`)

| Boundary | Enforcement Mechanism & Preconditions |
|---|---|
| **B1: Mutual Tailnet Identity (`B6`, `O7`, `O8`, `O9`)** | Plain **`tsnet.Listen` over WireGuard AEAD** + **mutual `WhoIs`**: (a) **Coordinator verifies caller:** **Owner** = untagged user device (`UserLogin == binding.UserLogin && len(Tags) == 0` **AND** `NodeID` in non-empty `AllowedNodeIDs` `StableID` allowlist; `ConvertWhoIs` blanks `UserLogin=""` whenever `len(Tags)>0` and config rejects `"tagged-devices"`); **Executor** = `tag:p-ss-exec` + exact registered `StableID`; **Bounded Agent** = `tag:p-ss-agent-ctl` + exact `StableID` (read-only only). (b) **Clients verify coordinator (`O7`):** `DialContext` runs `WhoIs` on server tailnet IP and requires `tag:r-ss-coord` (+ optional pinned `CoordStableID`). |
| **B2: Route-Table Authz, Agent Ceiling & Honest Executor Trust (`B3`, `B4`, `B5`, `R3-9`)** | Every HTTP route (42 routes / 39 ops) declares `{Op, AllowedClasses, CacheableResponse}`. Default-deny. `agent_ctl` is restricted to 4 read-only `GET` endpoints (blocked from all owner AND executor ops). **Honest executor trust model (`R3-9`):** because coordinator never fetches provider sites directly, coordinator trusts a bound, non-revoked executor's `Observation` and `VerifyResult` for its own bound account/lease — while enforcing cross-account isolation, policy/floor/mode authority, provider-derived budgets, DB-verified compile-downs, and owner-only ops strictly on the coordinator. |
| **B3: OS-Isolated Coordinator Store (`B18`, `O1`)** | **OS Precondition (`O1`):** In live deployment, `coord` MUST run as a dedicated Unix user (or separate host) unreachable by any AI agent process; until owner provisions that isolation on the Pi (where agent currently runs as `agent`), the **agent ceiling is advisory on the Pi** (`doctor` checks & warns on UID match). SQLite is `0600`/`0700`, `synchronous=FULL`, zero exported `WriteTx` or raw `*sql.DB`. |
| **B4: Two-Layer Egress & Endpoint-Signature Gate (`B17`, `O6`, `N9`, `N11`)** | Hard egress layer: Chromium `--host-resolver-rules` blocking non-allowlisted hosts before DNS/preconnect. Policy layer: `driver.PolicyGate` enforces `(Method, Host, PathPattern, IsDestructive, IsPayment)` compiled from `[]EndpointSpec` synchronously before `chromedp` actions, CDP `Fetch` + `SetAutoAttach` (per-session OOPIF/workers, worker-goroutine dispatch, 2s fail-closed), and `GatedHTTPClient`. Destructive signatures require a single-request consumed `PermitBinding` (never given to agent tier; `EvalStructured` unreachable from `ToolProxy`). Takeover CDP (`127.0.0.1:<ephemeral>`, dedicated `0700` profile) carries local-user exposure documented on workstations; headless cloud executors do not run takeover-gated providers (`N11`). |
| **B5: Type-Safe Secret & Credential Isolation (`B13`, `B16`, `N13`)** | Step params are typed structs (`domain.StepParams`, never `map[string]any`). Secrets exist only as `domain.SecretRef` names resolved at injection time by `EnvSecretResolver`. **`tsnet_state_dir` (node private key) is classified as a credential (`N13`)**: `0700` (or Windows user-only DACL), `.gitignore`d, `doctor`-audited, never logged, **excluded from `coord backup`**. |
| **B6: Fixture Provenance (`#14`)** | `provider.NewRequestBuilder` rejects any `EndpointSpec` where `Provenance != ProvenanceFixtureVerified`. |

### 1.6 Proposed Tailnet Tag, ACL & Executor Lifecycle (Paper Design ONLY — DO NOT APPLY) (`B6`, `B7`, `O8`, `O9`, `N16`)

> **HARD STOP:** Paper design only for future owner review. Do **not** enroll nodes, generate auth keys, set `TS_AUTHKEY`, or modify tailnet ACLs during prep.

| Principal Class | Tailnet Identity Shape | Host | `tsnet` Settings (Live Mode Only, `-tags=live_tsnet`) |
|---|---|---|---|
| **Coordinator** | Tagged node `tag:r-ss-coord` | Raspberry Pi (`linux/arm64`, dedicated Unix user per `O1`) | Plain `tsnet.Listen(":443")` (WireGuard AEAD, no CT-log/HTTPS admin req; optional TLS per §7), `Up(upCtx)` 30s deadline, `AdvertiseTags: ["tag:r-ss-coord"]`, `Ephemeral: false`, `StateDir` (`0700`) |
| **Executor** | Tagged node `tag:p-ss-exec` + registered `StableID` | Cloud VM (`linux/amd64`), WSL2 (`linux/amd64`), or optional native Windows (`windows/amd64`) | `AdvertiseTags: ["tag:p-ss-exec"]`, `Ephemeral: false`, `StateDir` (`0700` / Win DACL), verifies coordinator `tag:r-ss-coord` via `WhoIs` (`O7`) |
| **Owner (`ctl`)** | **Untagged** user-owned device (`UserLogin` **AND** pinned `StableID` allowlist, `len(Tags)==0`) | Owner designated workstation(s) | `AdvertiseTags: nil`, `Ephemeral: false`, verifies coordinator `tag:r-ss-coord` via `WhoIs` (`O7`) |
| **Bounded Agent (`ctl`, optional future)** | Tagged node `tag:p-ss-agent-ctl` + registered `StableID` | Agent VM | `AdvertiseTags: ["tag:p-ss-agent-ctl"]`, `Ephemeral: false`, read-only endpoints ONLY |

**Paper-Only Executor Enrollment & Revocation Lifecycle (`B6`):**
1. **Enroll (owner-only, post-M6):** Owner builds with `-tags=live_tsnet` and enrolls executor node onto tailnet with `tag:p-ss-exec` using explicit `--enroll` flag (never committed, never in config/argv, `AuthURL` never written to structured logs).
2. **Bind:** Owner records the node's Tailscale `StableID` (`NodeID`) in coordinator `PolicyFile.Executors` (or `POST /v1/executors/register`) with explicit `Accounts` (`[]` = none, `["*"]` = sole wildcard), `Providers`, `EnableTakeoverUI`, and `PartitionQuotaCap`. Unregistered `tag:p-ss-exec` nodes receive `403` at `ResolvePrincipal`.
3. **Revoke:** Owner runs `slot-sniper ctl executor revoke --node-id <stable_id>` (`POST /v1/executors/revoke`) — atomically revokes executor in SQLite (blocking all RPCs & replays immediately), force-releases active leases (`generation++`, marking active sagas `orphaned`), and updates ack-all quorum — then owner deletes the node in Tailscale admin console.

**Proposed Tailnet Grants (Illustrative HuJSON — DO NOT APPLY; `N16` removes unverified `autogroup:owner`):**
```jsonc
// PROPOSAL ONLY — DO NOT APPLY WITHOUT OWNER APPROVAL
{
  "tagOwners": {
    "tag:r-ss-coord":     ["autogroup:admin"],
    "tag:p-ss-exec":      ["autogroup:admin"],
    "tag:p-ss-agent-ctl": ["autogroup:admin"]
  },
  "grants": [
    {
      // Executors talk ONLY to Coordinator port 443 over WireGuard
      "src": ["tag:p-ss-exec"],
      "dst": ["tag:r-ss-coord"],
      "ip":  ["tcp:443"]
    },
    {
      // Owner explicit Tailscale user identity (further pinned to AllowedNodeIDs StableIDs in app authz!)
      "src": ["owner@example.invalid"],
      "dst": ["tag:r-ss-coord"],
      "ip":  ["tcp:443"]
    },
    {
      // Optional future bounded agent control (app authz limits to 4 read-only GET endpoints)
      "src": ["tag:p-ss-agent-ctl"],
      "dst": ["tag:r-ss-coord"],
      "ip":  ["tcp:443"]
    }
  ]
}
```

---

## 2. Library & Design Decisions

### 2.1 Dependency Table (Pinned to Go 1.24.4 `GOTOOLCHAIN=local`)

| Dependency | Version | Replaces | License | Maintenance Health | Cross-Compile Impact (`CGO_ENABLED=0`) |
|---|---|---|---|---|---|
| `tailscale.com` (`tsnet`, `client/local`, `tailcfg`) | `v1.86.5` | Spike's unbuilt live transport + SSH forced-command authz | BSD-3-Clause | Active (Tailscale Inc.; `v1.86.5` is highest Go 1.24.4 release; `v1.88+` require Go 1.25/1.26) | Pure Go; compiles cleanly for `linux/arm64`, `linux/amd64`, `windows/amd64`; isolated in `internal/transport/tsnet` |
| `modernc.org/sqlite` | `v1.46.1` | cgo SQLite (`mattn/go-sqlite3`) / WASM overhead (`ncruces`) | BSD-3-Clause (SQLite: Public Domain) | Active (`v1.46.1` highest Go 1.24 release) | Pure Go; zero cgo; compiles cleanly for all 3 targets; WAL + `BEGIN IMMEDIATE` verified on Pi |
| `github.com/chromedp/chromedp` (+ `cdproto`) | `v0.14.2` | Hand-rolled CDP harness / Playwright Node sidecar | MIT | Active (`v0.14.2` highest Go 1.24 release) | Pure Go WebSocket/CDP; zero cgo/Node; compiles cleanly for all 3 targets |
| `github.com/BurntSushi/toml` | `v1.6.0` | YAML footguns / hand-rolled config | MIT | Active, mature, zero transitive deps | Pure Go; negligible impact |
| `github.com/google/uuid` | `v1.6.0` | Ad-hoc IDs (used in `store` for lease/run/step/approval IDs + `rpc` deterministic UUIDv5 idempotency keys) | BSD-3-Clause | Active, zero deps | Pure Go; negligible impact |
| `golang.org/x/sync` (`errgroup`) | `v0.19.0` | Ad-hoc goroutine coordination (`coord`, `execnode`, `cli` shutdown & pollers) | BSD-3-Clause | Official Go extended stdlib (`v0.19.0` highest Go 1.24) | Pure Go; negligible impact |
| `golang.org/x/sys` (`unix`, `windows`) | `v0.37.0` | Linux `unix.Adjtimex` NTP sync check (`O3`/`R3-10`) & Windows `windows` DACL / Job Object (`N12`, `T2.3`, `T4.1`, `T4.3`) | BSD-3-Clause | Official Go extended stdlib (`v0.37.0` verified in Go 1.24.4 `_probe`!) | Pure Go syscall wrappers; zero cgo; compiles cleanly for all 3 targets |

**Stdlib-Only Choices:** `net/http` + `encoding/json` HTTP+JSON RPC (over plain `tsnet.Listen` WireGuard AEAD); `log/slog` JSON with redacting handler; zero-dep atomic fixed-cardinality metrics; `//go:embed` forward-only transactional SQL migrations; `flag.FlagSet` CLI tree; `go/ast` + `go list -deps` architecture linter (`internal/archtest`).

### 2.2 Key Design Justifications (Updated for Rev 3)

1. **SQLite Driver & Durability (`B18`, `N1`, `N5`, `N14`):** `modernc.org/sqlite@v1.46.1` with dual internal pools (`writer` `SetMaxOpenConns(1)`, `reader` `SetMaxOpenConns(4)` with `PRAGMA query_only=1`), **zero exported `WriteTx(*sql.Conn)` or raw `*sql.DB`**. Every connection uses explicit DSN `_pragma=` parameters:
   - Writer DSN: `file:<abs_path>?_txlock=immediate&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(FULL)`
   - Reader DSN: `file:<abs_path>?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=query_only(1)`
   - Internal `s.writeTx` uses `BeginTx` (`_txlock=immediate`) AND `context.WithoutCancel` on `Rollback()`, discarding the connection (`driver.ErrBadConn`) if rollback fails so a cancelled `ctx` can **never** wedge the size-1 writer pool (`N5`). All SQLite timestamp columns store **`INTEGER` Unix milliseconds UTC (`*_ms`)** (`N1`).
   - **Explicit durability decision:** We choose **`synchronous=FULL`** (full WAL fsync on commit) over `NORMAL` because Pi write volume is low while losing a committed `once` step intent, consumed delete permit, or lease generation bump on sudden Pi power loss would violate safety invariants.
2. **RPC over `tsnet` (`O7`, `O8`):** Plain HTTP+JSON over **`tsnet.Listen`** (WireGuard AEAD provides authenticated encryption + mutual `WhoIs` identity without requiring tailnet-wide MagicDNS/HTTPS admin changes or public CT-log `*.ts.net` disclosure; optional `tsnet.ListenTLS` remains an owner decision in §7). Shared `internal/rpc` DTOs, 1 MiB body limit, `DisallowUnknownFields`, single-object check, and explicit route table (§2.4). Rejected ConnectRPC/gRPC.
3. **Browser Driver (`O6`, `N9`, `N10`, `N11`):** `chromedp@v0.14.2` with two-layer gating: `--host-resolver-rules` (hard egress layer before DNS/preconnect) + `driver.PolicyGate` over `(Method, Host, PathPattern, IsDestructive, IsPayment)` compiled from `[]EndpointSpec` (destructive signatures require a single-request consumed `PermitBinding`, never given to agent tier). CDP `fetch.Enable` + `target.SetAutoAttach(true, true)` + per-session `Fetch.enable` (OOPIF/workers) dispatched via worker goroutines (never synchronous inside `ListenTarget`, 2s fail-closed timeout). Human takeover disables `Fetch` (`fetch.Disable`) on handoff so executor crashes never freeze human tabs, using a dedicated `0700` `--user-data-dir` (Chrome 136+ safe).
4. **Config Format:** `BurntSushi/toml@v1.6.0` with strict `len(md.Undecoded()) == 0` rejection and canonical JSON SHA-256 hashing over `PolicyFile`.
5. **Single Static Binary (`N12`):** 23–25 MB across `linux/arm64` (Pi), `linux/amd64` (cloud VM & WSL2), and `windows/amd64` (optional native Windows).
6. **Observability:** `log/slog` JSON wrapped in `obs.Redactor` (defense-in-depth scrubbing; never a primary safety gate) + fixed-cardinality atomic metrics served on owner-only `GET /v1/metrics`. `ObserveHumanWait` is recorded **exclusively on the coordinator** on pause resume/expiry.

### 2.3 Verification Ledger — Verified by Running vs Assumed

| Item | Status | Observed Evidence / Reproducibility |
|---|---|---|
| Local Pi environment (`linux/arm64`, Go `1.24.4`, gcc, git, 4 cores, 3.7 GiB RAM, no Chromium) | **Verified by running** | `go version` → `go1.24.4 linux/arm64`; `uname -a` → `Linux coordinator-host 6.12.62+rpt-rpi-v8 aarch64`; `which chromium google-chrome` empty. |
| Exact Go 1.24.4 module pins (`GOTOOLCHAIN=local`) | **Verified by running** | `go get` + `go mod tidy` resolved all 6 pinned modules in §2.1 cleanly (`tailscale.com@v1.88+`, `modernc.org/sqlite@v1.47+`, `chromedp@v0.15+` verified to require Go 1.25+). |
| `modernc.org/sqlite` WAL + `BEGIN IMMEDIATE` contention on Pi | **Verified by running** | 4 readers × 50 reads + 4 writers × 25 `BEGIN IMMEDIATE` tx passed `-count=3` in `0.03–0.04s`/run. *(Note: dual-pool per-connection `_pragma=` assertion + `synchronous=FULL` will be verified in `T1.1` `TestDualPoolPerConnectionPragmas`, not assumed from the scratch probe.)* |
| `CGO_ENABLED=0` static cross-compile of all 6 deps | **Verified by running** | `linux/arm64` **24 MB** (executed `probe ok`), `linux/amd64` **25 MB**, `windows/amd64` **23 MB** (~240–265s cold/target on Pi). *(Reproducibility note: scratch `_probe/` was cleaned up per plan-only turn constraints; `T2.3` + `T6.2` `Makefile` `build-all` permanently reproduce these builds on real code.)* |
| Go `-race` on Pi (`rpi-v8` 39-bit VA) | **Verified limitation** | `FATAL: ThreadSanitizer: unsupported VMA range (Found 39 - Supported 48)`. Race runs MUST execute on `linux/amd64` (see §7 `R1`). |
| Real Chromium kill/restart & CDP Fetch gate | **Deferred to M4** | Requires Chromium host (WSL/cloud `linux/amd64` executor, §7 `R3`). |
| Live `tsnet` enrollment / ACLs / live providers / credentials | **Prohibited in prep** | Enforced by compile-time `!live_tsnet` build tag guard (§5 `T2.3`). |

### 2.4 Complete 42-Route / 39-Op RPC Authz Matrix & Middleware Contract (`B3`, `B4`, `B5`, `R3-1`, `R3-2`, `R3-4`, `R3-9`, `R3-11`)

**Exact Middleware Pipeline (Order Enforced in `internal/rpc/middleware.go`):**
1. `Recover` + `RequestID` + `MaxBytesReader(1 MiB)`
2. `WhoIs(ctx, r.RemoteAddr)` → `PeerIdentity` (`401` on error)
3. `ResolvePrincipal(peer)` → `Principal{ID, Class, NodeID, Accounts, Providers, Revoked}` (`403` if unknown or revoked)
4. `AuthorizeOpClass(principal, route.Op)` — coarse op-class & **agent ceiling** check BEFORE body decode (`403` immediately for disallowed class; default-deny for any unlisted route!)
5. `StrictDecodeJSON(r.Body, &req)` — `DisallowUnknownFields`, single JSON object, strict enum validation (`400` on malformed JSON/config; outcome enums `FailureKind`/`GateKind`/`ObserveVerdict`/`AgentOutcome` decode unrecognized strings to fail-closed sentinels per `B13`!)
6. **Handler + Transactional Authz + Composable Atomic Idempotency (inside ONE `BEGIN IMMEDIATE` tx via internal `s.writeTxIdempotent`, `R4-6`):**
   - Derive `NodeID` strictly from `principal.NodeID` (NEVER from request body).
   - Resolve target resource (`watch_id`, `run_id`, `lease_id`, `pause_id`, `approval_id`, `account_id`) from DB.
   - **Exact Replay-vs-Authz Order (`R4-6`, `R5-6`):**
     1. Principal active + class: checked in middleware step 3/4 AND **re-verified inside the `BEGIN IMMEDIATE` tx** by re-reading `executors(status, accounts_json)` for executors (eliminates TOCTOU race with concurrent `RevokeExecutor` — revoked principal ALWAYS gets `403`, even on replay!).
     2. Fine-grained account binding `AllowsAccount(resolvedAccountID)` checked inside the tx against the fresh executor row (narrowed account ALWAYS gets `403`, even on replay!).
     3. **Idempotency Replay (`idem.Cacheable == true`):** lookup `idempotency_keys(principal_id, endpoint, idem_key)` where `PrincipalID = principal.NodeID` (executors) or `principal.ID` (owner/agent), `Endpoint = route.Pattern` (exact route template e.g. `POST /v1/runs/complete`), `RequestHash = sha256Hex(route.Pattern + "\n" + rawBodyBytes)` inside the same `BEGIN IMMEDIATE` tx: mismatched `request_hash` → `409 Conflict`; matching `request_hash` → **unmarshal `response_json` directly into the store method's typed return value `T` (identical to the RPC JSON payload — zero wire mismatch!) and return BEFORE state-precondition checks**!
     4. **State Preconditions (new execution only):** active-lease check `(holder_node_id, generation, expires_at_ms > now_ms)` / CAS / O2 guard (exception: `POST /v1/runs/reconcile` verifies historical `runs(run_id, lease_id, lease_generation, executor_node_id == principal.NodeID)`, `R3-2`).
     5. Execute state write + marshal typed response `T` + insert `idempotency_keys` (ONLY if `idem.Cacheable == true`; **non-cacheable endpoints NEVER insert into `idempotency_keys`!**).
   - **Non-cacheable lease grants (`R3-4`, `R4-6`, `R5-6`):** `claim-poll`, `claim-resume`, `promote-saga`, `renew` set `CacheableResponse: false`; duplicate `Idempotency-Key` retries pass `clientClaimToken` into `leases.client_claim_token` for in-tx dedupe (evaluated BEFORE `idle`/`polling` CAS!) returning **recomputed remaining `LeaseTTL = max(0, expires_at_ms - now_ms)`** without re-anchoring `lastGrantOrRenewMono`!
   - **Complete Per-Endpoint Client `Idempotency-Key` Derivation (`R4-6`, `R5-6`, using `SelfNodeID` from `ExecSyncSnapshot`):**
     - Lease grants (`claim-poll`, `claim-resume`, `promote-saga`): random UUIDv4 nonce persisted in `exec_state.json.pending_op_tokens["claim_poll:<watch>" | "claim_resume:<run>" | "promote:<watch>"]` BEFORE send and cleared on grant/terminal failure.
     - `policy/ack`: `uuidv5(selfNodeID, endpoint, version, hash)`.
     - `step-intent` / `step-attempt`: `uuidv5(selfNodeID, endpoint, run_id, seq, attempt_no)`.
     - `complete`: `uuidv5(selfNodeID, endpoint, run_id, lease_gen)`.
     - `reconcile`: `uuidv5(selfNodeID, endpoint, run_id, lease_gen, min_seq, max_seq)`.
     - `open-pause` / `request-approval` / `reserve-budget`: random UUIDv4 nonce persisted in `exec_state.json.pending_op_tokens["pause:<run>:<step>" | "approval:<run>" | "budget:<run>:<step>"]` BEFORE send (zero collision across multiple pauses/budget reserves in one run!).
     - `observations`: `uuidv5(selfNodeID, endpoint, watch_id, lease_gen, local_poll_seq)` (`local_poll_seq_by_watch` persisted in `exec_state.json`).
     - `changer/prepare` / `permits/consume` / `changer/release`: `uuidv5(selfNodeID, endpoint, run_id, held_id)` / `permit_id` / `changer_lease_id`.
     - `cache/propose-compile`: `uuidv5(selfNodeID, endpoint, run_id, step_seq, recipe_hash)`.
     - Owner CLI mutations (`watches/upsert|pause|resume`, `policy/apply`, `executors/register|revoke`, `leases/force-release`, `changer/force-release`, `runs/owner-clear`, `approvals/decide`, `cache/approve-compile`): fresh UUIDv4 per CLI invocation (overridable via `--idem-key` for manual retry).

| # | Method & Path | `authz.Op` | Allowed Classes | Lease/Account Binding | IdemKey / Cacheable |
|---|---|---|---|---|---|
| 1 | `GET /v1/health` | `OpHealth` | `owner`, `executor`, `agent_ctl` | None | N/A |
| 2 | `GET /v1/status` | `OpStatusRead` | `owner`, `agent_ctl` | Filtered to allowed accounts | N/A |
| 3 | `GET /v1/metrics` | `OpMetricsRead` | `owner` | Owner-only | N/A |
| 4 | `GET /v1/watches` | `OpWatchRead` | `owner`, `agent_ctl` | Filtered to allowed accounts | N/A |
| 5 | `GET /v1/runs/{run_id}` | `OpRunRead` | `owner`, `agent_ctl` | Resolved `run.account_id` | N/A |
| 6 | `POST /v1/watches/upsert` | `OpWatchWrite` | `owner` | `req.AccountID` (creates versioned policy + `ClassifyDiff`, `N3`) | Required / Yes |
| 7 | `POST /v1/watches/pause` | `OpWatchWrite` | `owner` | Resolved `watch.account_id` | Required / Yes |
| 8 | `POST /v1/watches/resume` | `OpWatchWrite` | `owner` | Resolved `watch.account_id` | Required / Yes |
| 9 | `POST /v1/policy/apply` | `OpPolicyApply` | `owner` | Owner-only (rejects mixed tighten+floor-lower, `R3-6`) | Required / Yes |
| 10 | `POST /v1/executors/register` | `OpExecutorAdmin` | `owner` | Owner-only (single SQLite `executors` authority, `R3-5`) | Required / Yes |
| 11 | `POST /v1/executors/revoke` | `OpExecutorAdmin` | `owner` | Owner-only (atomic revoke + lease release + ack-all re-check) | Required / Yes |
| 12 | `POST /v1/leases/force-release` | `OpLeaseForceRelease` | `owner` | Resolved `watch.account_id` | Required / Yes |
| 13 | `POST /v1/changer/force-release` | `OpChangerForceRelease` | `owner` | `req.AccountID` | Required / Yes |
| 14 | `POST /v1/runs/owner-clear` | `OpRunOwnerClear` | `owner` | Resolved `run.account_id` (clears orphaned/blocked run with audit, `R3-1`) | Required / Yes |
| 15 | `POST /v1/approvals/decide` | `OpApprovalDecide` | `owner` | Resolved `approval.account_id` (**rejects `kind=='compile_down'`, `R3-9`!**) | Required / Yes |
| 16 | `POST /v1/cache/approve-compile` | `OpCompileApprove` | `owner` | Resolved `approval.account_id` (atomic decide + `CommitApprovedCompile`, `R3-9`) | Required / Yes |
| 17 | `POST /v1/pauses/issue-token` | `OpPauseIssueToken` | `owner` | Resolved `pause.account_id` | **No / Cacheable=FALSE** (raw token once!) |
| 18 | `POST /v1/pauses/resume` | `OpPauseResume` | `owner` | Valid single-use token + `pause.account_id` | **No / Cacheable=FALSE** (single-use!) |
| 19 | `GET /v1/exec/sync` | `OpExecSync` | `executor` | WhoIs `NodeID` active; returns `ActivePolicy` + `PendingPolicy` + own limits (`R3-5`, `R3-6`) | N/A |
| 20 | `POST /v1/policy/ack` | `OpPolicyAck` | `executor` | WhoIs `NodeID` | Required / Yes |
| 21 | `POST /v1/exec/metrics` | `OpExecMetrics` | `executor` | WhoIs `NodeID` | No / No |
| 22 | `POST /v1/leases/claim-poll` | `OpLeaseClaimPoll` | `executor` | WhoIs `NodeID` + NTP sync + account/provider/takeover/policy/`watching` | Required / **Cacheable=FALSE** (`R3-4` remaining TTL!) |
| 23 | `POST /v1/leases/claim-resume` | `OpLeaseClaimResume` | `executor` | WhoIs `NodeID` + NTP sync + suspended run (approved hash match OR owner-resumed + `enable_takeover` for takeover pause only, `R4-3`) | Required / **Cacheable=FALSE** (`R3-4` remaining TTL!) |
| 24 | `POST /v1/leases/renew` | `OpLeaseRenew` | `executor` | `(lease_id, gen, WhoIs NodeID, phase!='idle')` | No / **Cacheable=FALSE** |
| 25 | `POST /v1/leases/promote-saga` | `OpLeasePromoteSaga` | `executor` | `(lease_id, gen, WhoIs NodeID, phase='polling', active_run_id IS NULL)` + IDs-only coordinator derivation + watch&account blocking-run guard (`R4-3`) | Required / **Cacheable=FALSE** (`R3-4` remaining TTL!) |
| 26 | `POST /v1/leases/release` | `OpLeaseReleaseOwn` | `executor` | `(lease_id, gen, WhoIs NodeID, phase='polling')` | Required / Yes |
| 27 | `POST /v1/observations` | `OpObserveReport` | `executor` | `(lease_id, gen, WhoIs NodeID, watch_id, account_id)` → returns `ObsID` | Required / Yes |
| 28 | `POST /v1/runs/step-intent` | `OpRunStepIntent` | `executor` | `(lease_id, gen, WhoIs NodeID, active_run_id)` (`verify_only` allows `read` only!) | Required / Yes |
| 29 | `POST /v1/runs/step-attempt` | `OpRunStepAttempt` | `executor` | `(lease_id, gen, WhoIs NodeID, active_run_id)` | Required / Yes |
| 30 | `POST /v1/runs/complete` | `OpRunComplete` | `executor` | `(lease_id, gen, WhoIs NodeID, active_run_id)` + `VerifyResult` if `booked` | Required / Yes |
| 31 | `POST /v1/runs/reconcile` | `OpRunReconcile` | `executor` | Historical `runs(run_id, lease_id, gen, executor_node_id == WhoIs)` (`R3-2`!) | Required / Yes |
| 32 | `POST /v1/approvals/request` | `OpApprovalRequest` | `executor` | `(lease_id, gen, WhoIs NodeID, active_run_id)` (coordinator computes hash + preimage) | Required / Yes |
| 33 | `GET /v1/approvals/{approval_id}` | `OpApprovalPoll` | `executor`, `owner` | Executor: bound `watch.account_id`; Owner: `account_id` (includes `preimage_json`) | N/A |
| 34 | `POST /v1/pauses/open` | `OpPauseOpen` | `executor` | `(lease_id, gen, WhoIs NodeID, active_run_id)` (coordinator computes run-capped deadline) | Required / Yes |
| 35 | `GET /v1/pauses/{pause_id}` | `OpPausePoll` | `executor`, `owner` | Executor: bound `watch.account_id`; Owner: `account_id` | N/A |
| 36 | `POST /v1/budgets/reserve` | `OpBudgetReserve` | `executor` | `(lease_id, gen, WhoIs NodeID, active_run_id)` (scope/cap/window derived from `runs.provider` + policy, `R3-9`!) | Required / Yes |
| 37 | `POST /v1/budgets/reconcile` | `OpBudgetReconcile` | `executor` | `(lease_id, gen, WhoIs NodeID, entry.run_id)` | Required / Yes |
| 38 | `POST /v1/changer/prepare` | `OpChangerPrepare` | `executor` | `(lease_id, gen, WhoIs NodeID, active_run_id, obs_id, target_slot_id, held_id)` (IDs only!) | Required / Yes |
| 39 | `POST /v1/changer/release` | `OpChangerReleaseOwn` | `executor` | `(lease_id, gen, WhoIs NodeID, active_run_id)` | Required / Yes |
| 40 | `POST /v1/permits/consume` | `OpPermitConsume` | `executor` | `(lease_id, gen, WhoIs NodeID, active_run_id, held_id)` → returns `ConsumedPermit` (`R3-7`) | Required / Yes |
| 41 | `POST /v1/cache/lookup` | `OpCacheLookup` | `executor` | `(lease_id, gen, WhoIs NodeID, watch_id)` | N/A |
| 42 | `POST /v1/cache/propose-compile` | `OpCompilePropose` | `executor` | `(WhoIs NodeID, run_id, step_seq, action_key)` — DB verifies `verified_at_ms` & `tier=='agent_step'` (`R3-9`!) | Required / Yes |

*Exact counts:* **42 routes**, **39 distinct `authz.Op` constants** (`OpWatchWrite` covers 3 routes, `OpExecutorAdmin` covers 2 routes). *Default-deny invariant:* any unlisted path/method fails closed; `agent_ctl` appears ONLY on the 4 read-only `GET` routes (#1, #2, #4, #5).

---

## 3. Proven Semantics Preserved & 17 Spike Issues Fixed by Construction

All proven semantics from `docs/SPIKE_LESSONS.md` remain intact without silent alteration.

| Spike # | Structural Issue | Fixed by Construction in Go (Rev 2) |
|---|---|---|
| **#1** | Free-text failure classification whack-a-mole | Closed enums (`FailureKind`, `GateKind`, `ObserveVerdict`) + SQL `CHECK` constraints + structured HTTP/DOM marker tables (`T5.1`) + fail-closed tolerant wire decode on executor outcomes (`T0.1`/`T2.4a`) + `go/ast` exhaustive-switch `archtest` (`T0.4`). Zero prose parsing. |
| **#2** | Black-box tiers uninterruptible / post-hoc auditing | `context.Context` hard deadlines through every tier/driver/HTTP call; `driver.PolicyGate` enforces `(Method, Host, PathTemplate, IsDestructive, IsPayment)` compiled from `[]EndpointSpec` synchronously before `chromedp`, CDP `Fetch`+`SetAutoAttach` (2s fail-closed), and `GatedHTTPClient` (`T4.1`, `T4.3`). |
| **#3** | Unwired seams | Early `coord` assembly in M2 (`T2.4b`), wired outbox `LogSink`/`WebhookSink` + flush loop (`T3.1`), wired approval issuance/requery & pause open/poll/resume (`T3.4`), wired drift `NOTICE`/`LOUD` → outbox (`T3.1`/`T3.4`), coordinator-only `human_wait_seconds` (`T1.3a`/`T3.1`), `toolProxyAdapter` (`T5.3a`). |
| **#4** | Cross-seam invariants split | Single atomic `BEGIN IMMEDIATE` tx in `store.ClaimPollLease` verifies executor active + account binding + provider cap + `watch.enabled=1` + `watch.lifecycle_state='watching'` + policy ack + no conflicting lease (`T1.2`). |
| **#5** | Legacy unfenced paths / raw DB access | Zero unfenced shims; `Store.Reader()` and `Store.WriteTx(*sql.Conn)` removed from public API (`T1.1`); `archtest` forbids `database/sql` outside `internal/store`. |
| **#6** | CLI/SSH authz + writable DB | Unified `WhoIs` identity (untagged owner `UserLogin` vs tagged `NodeID`-bound executor/agent), route-table default-deny authz, coordinator-owned `0600`/`0700` SQLite (`T2.2`, `T2.4a`). |
| **#7** | Watchdog pause cap renewed by heartbeats | First-class `pauses.hard_deadline` immutable once opened; heartbeats/liveness never extend `hard_deadline` (`T1.3a`, `T3.1`). |
| **#8** | Snapshot grace allowed multiple sagas | `leases.active_run_id UNIQUE` + `PromoteToSaga` CAS (`phase='polling' AND active_run_id IS NULL`) enforces strictly 1 saga per lease (`T1.2`). |
| **#9** | In-memory coordinator state / local clock drift | Coordinator UTC clock is sole authoritative clock; executors use Go monotonic offset from `coord_now` (`local_hard_deadline`); `watchdog_cursors` persisted in SQLite; budgets computed in coordinator store tx (`T1.3b`, `T3.1`, `T3.2`). |
| **#10** | Event-table scans for lookups | Indexed `idempotency_keys(principal_id, endpoint, idem_key)`, `approvals`, `pauses`, `assistance_tokens`, `leases`, `outbox` from `0001_init.sql` (`T1.1`). |
| **#11** | Unbounded table growth | Per-table `retain_until` + separate `outbox.dedupe_until` + child-before-parent transactional `RunRetention` with mandatory 30-day `audit_log` floor (`T1.1`, `T1.3b`, `T3.1`). |
| **#12** | Caller-supplied budget estimate / post-hoc cap | Coordinator derives `window_key`, `cap_micros`, `DefaultReserveMicros` solely from active policy; `5m` orphan reservation TTL (`expired_assumed_full`); token+policy cost floor on reconciliation (`T1.3b`, `T3.3`). |
| **#13** | Unbound `observe_act` cache grandfathering | `observe_act_cache` `NOT NULL` bound columns + store-verified `runs.verified_at IS NOT NULL` + recorded pause gates UNION mandatory baseline gates (`T1.3b`, `T3.3`). |
| **#14** | Unverified fixtures promoted | `EndpointSpec.Provenance == ProvenanceFixtureVerified` enforced in `NewRequestBuilder`; Weverse Shop stays `ProvenanceHypothesis` (blocked) + `AlertOnly=true` (`T5.1`, `T5.2`). |
| **#15** | Session kill/restart only file-tested | `TestRealBrowserKillRestart`, `TestRealBrowserPreActionFetchGate`, `TestRealBrowserSameSessionTakeover` (`//go:build browser`, `SLOT_SNIPER_REQUIRE_BROWSER=1`) against local `fakesite` (`T4.3`). |
| **#16** | Review sign-off debt | Standing independent review + test loop per unit; explicit host assignment / `design notes` deferral record for `amd64 -race` & Chromium gates (`§4`, `§6`, `§7`). |
| **#17** | Stdlib-only overhead | Minimal 6-module pinned Go dependency set, every module actively used and cross-compile verified (`§2.1`). |

---

## 4. Milestones (Dependency-Ordered, Independently Verifiable)

Every milestone M1–M6 ends with:
1. `GOTOOLCHAIN=local go vet ./...` and `GOTOOLCHAIN=local go test -count=1 ./...` on Pi (`linux/arm64`).
2. `GOTOOLCHAIN=local go test -count=1 ./internal/archtest/...` verifying import DAG & exhaustive switches.
3. Fast per-milestone `CGO_ENABLED=0` cross-compile verification (`GOOS=linux GOARCH=amd64` + `GOOS=windows GOARCH=amd64` `go build` on non-`tsnet` packages; full `cmd/slot-sniper` cross-compile at M2/M6).
4. **Concurrency `-race` gate (M1–M6) & Browser gate (M4, M6) (`R3-12`):** Executed on an assigned `linux/amd64` host (cloud VM or WSL2 executor). Interim deferral during M1–M5 requires an explicit owner-approved entry in `design notes` naming the target host; **M6 final sign-off CANNOT defer either `-race` on `amd64` or `-tags=browser` (`SLOT_SNIPER_REQUIRE_BROWSER=1`) — both must be 100% green before M6 closes!**

| Milestone | Scope | Tasks | Exit Gate |
|---|---|---|---|
| **M0: Foundation & State Contract** | Closed/tolerant enums, `Clock`, `MonotonicClock`, `Slot` ordering, `StepParams`, `ConsumedPermit`, `ApprovalPreimage`, `domain/policy_types.go` (`PolicySpec` + `RetentionConfig`), redacting `obs`, strict TOML `config`, transport-free `internal/state` + `internal/archtest` | `T0.1`, `T0.1b`, `T0.1c`, `T0.2`, `T0.2b`, `T0.3`, `T0.4` | `go vet`, `go test -count=1`, fuzz smoke, `archtest` green |
| **M1: Encapsulated Store, Leases & Policy** | SQLite WAL (`synchronous=FULL`, `_txlock=immediate`, `query_only` reader, `MonotonicClock` + `ClockSyncChecker`), `0001_init.sql`, two-phase non-ABA leases + O2 orphan guard + non-cacheable remaining-TTL retry, policy/ack-all/`tightening_rev`/versioned watches, runs/steps/pauses/`reconcile`, approvals/tokens/idempotency/budgets/cache/retention/`storeclient`, pure `policy` | `T1.1`, `T1.2`, `T1.3a1`, `T1.3a2`, `T1.3b`, `T1.4` | Store + policy + clock-jump + property tests green; `CGO_ENABLED=0` cross-compile green; `amd64 -race` gate |
| **M2: Transport, Authz, RPC, Early `coord` & `tsnet` Prep** | `faketsnet` + `transport/loopback`, unified `authz`, build-tag-guarded plain `tsnet.Listen` adapter + mutual `WhoIs` + offline `tsBackend`, 42-route RPC DTOs/middleware/server/client over `rpc.Backend`, early `internal/coord` | `T2.1`, `T2.2`, `T2.3`, `T2.4a`, `T2.4b`, `T2.4c` | Route-enumerating 42-route authz matrix test green; RPC over `faketsnet` green; `tsnet` offline tests + cross-compile green; `amd64 -race` gate |
| **M3: Production-Path Engine, Journal, Agent Seam, Notify & Watchdog** | `notify` (`LogSink`/`WebhookSink`/claim/retry), `watchdog` (run pause cap, orphan sweep, budget TTL, retention), `execjournal` + `state/rpcclient` (`DrainAndReconcile` + `Compact`), `agent` (provider-derived budget + DB-verified compile-down), store-free `engine` (`ExecuteBook`/`ExecuteChange`/`ExecuteVerifyOnly`) + production-path `rpcclient`/`faketsnet`/partition E2E | `T3.1`, `T3.2`, `T3.3`, `T3.4a`, `T3.4b` | Zero unwired seams; production-path RPC+partition+crash engine tests & property tests green; `amd64 -race` gate |
| **M4: Endpoint-Gated Driver, `fakesite` & Real-Browser Kill/Restart** | `driver.PolicyGate` (`CheckAction`/`CheckNetwork` + single-use `PermitBinding` + named `PathPattern` capture), `GatedHTTPClient`, `EnvSecretResolver`, per-account `SessionStore`, `fakesite` + Rev 4 delta, `chromedp` + `--host-resolver-rules` + OOPIF `Fetch` + dedicated takeover browser + `//go:build browser` tests | `T4.1`, `T4.2`, `T4.2b`, `T4.3` | Unit tests + cross-compile green; Chromium `SLOT_SNIPER_REQUIRE_BROWSER=1 go test -tags=browser` green on assigned Chromium host |
| **M5: Providers, Planner & Multi-Node E2E** | Provenance gate + HTTP/DOM mapping tables + Weverse JP synthetic provider, Weverse Shop (alert-only, hypothesis-blocked), `execnode` planner + dedicated `agentGate`/`toolProxyAdapter` + daemon loop (per-lease concurrency, monotonic fencing, `DrainAndReconcile`) + takeover/metrics, 11-scenario multi-node E2E suite | `T5.1`, `T5.2`, `T5.3a`, `T5.3b`, `T5.3c`, `T5.4` | All 11 multi-node E2E scenarios green; `amd64 -race` gate |
| **M6: Unified CLI, Doctor, Backup, Full Cross-Compile & Sign-Off** | `cmd/slot-sniper` (`coord`, `exec`, `ctl`, `doctor`, `version`, guarded `--unsafe-loopback-test`, `coord backup` excluding `tsnet_state_dir`), `Makefile`, 3-target static build, mandatory `amd64 -race` + Chromium sign-off bundle | `T6.1`, `T6.2` | 3 static binaries build; full `amd64 -race`, `archtest`, Chromium gate & `doctor` green (zero waivers!) |

---

## 5. Per-Task Executor Specifications

> **No Overlapping File Edits:** Parallel tasks never edit the same file. Each task lists its exact owned files, exported types/signatures, invariants, edge cases, and verification commands.

### Milestone M0: Foundation & State Contract

#### Task `T0.1` — Module Scaffold & Closed Domain Types
- **Depends on:** Coordinator `git init`.
- **Parallel group:** M0-A (unblocks Wave 1: `T0.2`, `T0.3`, `T2.1`, `T4.2`).
- **Files to create (`T0.1` + follow-up `T0.1b`):**
  - `go.mod`, `go.sum` (`module slot-sniper`, `go 1.24`, pinned to §2.1 versions)
  - `internal/domain/enums.go`
  - `internal/domain/types.go`
  - `internal/domain/policy_types.go` *(pure value structs for `PolicySpec`/`WatchSpec`/`TermsRecord`/`BudgetPolicy`/`ExecutorPolicy`/`ScheduleWindow` — keeps `state` & `policy` free of `config`/TOML!)*
  - `internal/domain/clock.go`
  - `internal/domain/secret.go`
  - `internal/domain/domain_test.go`
- **Exported Types & Signatures (Reconciling T0.1 Review Findings + Rev 4):**
  ```go
  package domain

  // SQLite timestamps are stored as INTEGER Unix milliseconds UTC (N1 — zero TEXT sort bugs).
  // JSON/human display uses fixed-width 9-digit UTC TSFormat (explicitly NOT time.RFC3339Nano!).
  const TSFormat = "2006-01-02T15:04:05.000000000Z"
  func UnixMilliUTC(t time.Time) int64
  func FromUnixMilliUTC(ms int64) time.Time
  func FormatTS(t time.Time) string
  func ParseTS(s string) (time.Time, error)

  type Clock interface { Now() time.Time } // always UTC
  type RealClock struct{}
  func (RealClock) Now() time.Time
  // MonotonicClock enables sleep-free independent wall vs monotonic jump tests in store (R3-10).
  type MonotonicClock interface { NowMono() time.Duration }
  type RealMonotonicClock struct{ base time.Time }
  func NewRealMonotonicClock() RealMonotonicClock
  func (c RealMonotonicClock) NowMono() time.Duration

  // ALL enums implement Validate() error, String() string (returns "<invalid>" on invalid casts!),
  // MarshalJSON/UnmarshalJSON, AND MarshalText/UnmarshalText (for TOML & map-key safety!).
  // OUTCOME enums (FailureKind, GateKind, ObserveVerdict, AgentOutcome) decode unknown wire values
  // to their fail-closed sentinel (FailureUnknown, GateUnknown, ObserveMaybeSiteChanged, AgentOutcomeUnknown).
  // CONFIG/CONTROL enums (RunKind, RunStatus, WatchLifecycle, LeasePhase, Tier, IdempotencyClass,
  // PolicyMode, TermsPosture, FixtureProvenance, ApprovalKind, ApprovalStatus, PauseStatus, DriftLevel)
  // STRICTLY reject unknown values in UnmarshalJSON / UnmarshalText!
  type FailureKind string // none, transient_net, rate_limited, slot_unavailable, optimistic_race, ambiguous_submit, partial_effects, auth_expired, gate_triggered, policy_blocked, site_changed, deadline_exceeded, budget_exceeded, fixture_unverified, clock_unsynced, unknown
  func (f FailureKind) Validate() error
  func (f FailureKind) RequiresHuman() bool // true for unknown, partial_effects, auth_expired, gate_triggered

  type GateKind string // none, captcha, otp, payment, consent, auth, unknown
  func (g GateKind) Precedence() int // payment(6) > captcha(5) > otp(4) > consent(3) > auth(2) > unknown(1) > none(0)
  func HighestGate(gates ...GateKind) GateKind

  type RunKind string   // book, change, verify_only (R3-1!)
  type RunStatus string // pending, running, awaiting_approval, needs_human, verifying, booked, verified_clear, failed, cancelled_by_owner, expired, orphaned, partial_effects_blocked, change_slot_lost_needs_human
  func (s RunStatus) IsTerminalForRetention() bool // explicit allowlist: booked, verified_clear, failed, cancelled_by_owner, expired ONLY (N6)
  type WatchLifecycle string // watching, booked, paused, stand_down
  type LeasePhase string // idle, polling, saga
  type Tier string // deterministic, observe_act_cache, agent_step, human_pause
  type IdempotencyClass string // read, idempotent_write, once
  type PolicyMode string // AUTO, ASK, NOTIFY
  type TermsPosture string // clear, stale, missing, unclear
  type FixtureProvenance string // fixture_verified, hypothesis, bundle_sighting
  type ObserveVerdict string // open_reservable, open_not_reservable, sold_out, maybe_site_changed, auth_required, gate_blocked
  type ApprovalKind string // ask_book, ask_change, compile_down
  type ApprovalStatus string // pending, approved, denied, expired
  type PauseStatus string // open, resumed_by_owner, expired, cancelled
  type DriftLevel string     // NOTICE, LOUD
  type OutboxSeverity string // INFO, NOTICE, LOUD (matches SQL outbox.severity CHECK, R4-8!)
  type AgentOutcome string   // action_done, need_human, blocked, budget_exceeded, timed_out, unknown

  // Mandatory human-boundary baseline gates carried over on every compile-down (R4-9).
  var MandatoryHumanGates = []GateKind{GateCaptcha, GateOTP, GatePayment, GateConsent, GateAuth}

  // TierRank returns (-1, err) on invalid Tier (never 0, which is TierDeterministic!).
  func TierRank(t Tier) (int, error)
  func CanEscalate(from, to Tier) bool // monotonic only

  // SecretRef is an opaque identifier ("ref:[a-z0-9][a-z0-9._-]{0,63}"); never holds secret material.
  // NOTE: RejectLiteralSecrets is DELETED — secrets are excluded by type via StepParams below!
  type SecretRef string
  func ParseSecretRef(s string) (SecretRef, error)

  // ConsumedPermit is a value token returned by ConsumeDeletePermit and passed explicitly to RunDeterministic (R3-7).
  type ConsumedPermit struct {
      PermitID   string    `json:"permit_id"`
      HeldID     string    `json:"held_id"`
      ConsumedAt time.Time `json:"consumed_at"`
  }

  // Typed step params (B13: eliminates free-form map[string]any so secrets are excluded by type).
  type StepParams struct {
      EndpointName string    `json:"endpoint_name"`
      TargetSlotID string    `json:"target_slot_id,omitempty"`
      ZoneCode     string    `json:"zone_code,omitempty"`
      HeldID       string    `json:"held_id,omitempty"`
      Quantity     int       `json:"quantity,omitempty"`
      SecretRef    SecretRef `json:"secret_ref,omitempty"`
  }
  func (p StepParams) CanonicalHash() string

  // Canonical approval target preimage (B12, R5-3: binds EffectiveFloorAtUTC + EffectiveMode rather
  // than PolicyVersion/PolicyHash so unrelated policy edits on other watches do NOT invalidate an
  // owner's approval, while floor/mode/target changes on this watch ALWAYS invalidate it!).
  type ApprovalPreimage struct {
      Kind                ApprovalKind `json:"kind"`
      WatchID             string       `json:"watch_id"`
      Provider            string       `json:"provider"`
      AccountID           string       `json:"account_id"`
      RunID               string       `json:"run_id"`
      TargetSlotID        string       `json:"target_slot_id,omitempty"`
      TargetStartsAtUTC   string       `json:"target_starts_at_utc,omitempty"`
      HeldIDToDelete      string       `json:"held_id_to_delete,omitempty"`
      EffectiveFloorAtUTC string       `json:"effective_floor_at_utc"`
      EffectiveMode       PolicyMode   `json:"effective_mode"`
      RecipeHash          string       `json:"recipe_hash,omitempty"`
  }
  func (a ApprovalPreimage) Hash() string // canonical sorted JSON SHA-256 hex

  // Canonical noise-free state fingerprint (B2).
  type HeldSummary struct {
      HeldID string `json:"held_id"`
      SlotID string `json:"slot_id"`
      Status string `json:"status"`
  }
  type StateSnapshot struct {
      AccountID       string        `json:"account_id"`
      Held            []HeldSummary `json:"held"`
      PendingCartIDs  []string      `json:"pending_cart_ids"`
      RouteKey        string        `json:"route_key"`
  }
  func (s StateSnapshot) Fingerprint() string // sorts slices, canonical SHA-256 hex

  // Structured slot & explicit deterministic ordering (non-blocking fix).
  type Slot struct {
      SlotID       string    `json:"slot_id"`
      EventKey     string    `json:"event_key"`
      StartsAt     time.Time `json:"starts_at"`
      Capacity     int       `json:"capacity"`
      Reservable   bool      `json:"reservable"`
      Zone         string    `json:"zone,omitempty"`
      ZonePriority int       `json:"zone_priority,omitempty"` // higher = better
      RawHash      string    `json:"raw_hash"`
  }
  // SelectEligibleSlot rejects empty SlotID or zero floor (UTC-normalized); requires Reservable==true &&
  // StartsAt.UTC().After(floor.UTC()) (strict >); ranks by earliest StartsAt, highest ZonePriority, lexicographic SlotID.
  func SelectEligibleSlot(slots []Slot, floor time.Time) (Slot, bool)
  func IsStrictlyBetter(candidate, held Slot, floor time.Time) bool
  ```
- **Invariants:** Config/control enums reject unknown values in `UnmarshalJSON`/`UnmarshalText`; outcome enums (`FailureKind`, `GateKind`, `ObserveVerdict`, `AgentOutcome`) decode unknown wire values to their fail-closed sentinel; `String()` returns `"<invalid>"` on invalid casts; `TierRank` returns `(-1, err)` on invalid `Tier`; `SelectEligibleSlot` rejects empty `SlotID` and `floor.IsZero()`, normalizing timestamps to UTC; `StateSnapshot.Fingerprint()` is permutation-invariant on `Held` and `PendingCartIDs`; `RejectLiteralSecrets` does NOT exist.
- **Edge cases & Fuzzing:** `StartsAt == floor` rejected; `Capacity > 0 && !Reservable` rejected; `IsStrictlyBetter` rejects different `EventKey` or equal `(ZonePriority, StartsAt)`; `FuzzEnumUnmarshal` fuzzes random JSON bytes into every closed enum ensuring no panics and invalid strings fail closed.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/domain/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/domain/...
  GOTOOLCHAIN=local go test -fuzz=FuzzEnumUnmarshal -fuzztime=5s ./internal/domain/...
  ```

#### Task `T0.1c` — Pure Policy & Retention Value Types (`internal/domain/policy_types.go`) (`R4-1`)
- **Depends on:** `T0.1b`.
- **Parallel group:** M0-A2 (immediately unblocks `T0.3`, `T0.4`, `T1.4`, and M1!).
- **Files to create:**
  - `internal/domain/policy_types.go`
  - `internal/domain/policy_types_test.go`
- **Complete Exported Types (Zero External Deps; Both `toml` and `json` Tags Defined Verbatim):**
  ```go
  package domain

  type RetentionConfig struct {
      ObservationsDays  int `toml:"observations_days" json:"observations_days"`       // default 14
      OutboxPayloadDays int `toml:"outbox_payload_days" json:"outbox_payload_days"`   // default 14
      OutboxDedupeDays  int `toml:"outbox_dedupe_days" json:"outbox_dedupe_days"`     // default 30 (>= payload)
      RunsDays          int `toml:"runs_days" json:"runs_days"`                       // default 30
      ApprovalsDays     int `toml:"approvals_days" json:"approvals_days"`             // default 30
      TokensDays        int `toml:"tokens_days" json:"tokens_days"`                   // default 7
      IdempotencyHours  int `toml:"idempotency_hours" json:"idempotency_hours"`       // default 24
      AuditMinFloorDays int `toml:"audit_min_floor_days" json:"audit_min_floor_days"` // MUST be >= 30
  }
  type TermsRecord struct {
      Posture    TermsPosture `toml:"posture" json:"posture"`
      ReviewedAt time.Time    `toml:"reviewed_at" json:"reviewed_at"`
      MaxAgeDays int          `toml:"max_age_days" json:"max_age_days"` // default 30
      SourceURL  string       `toml:"source_url" json:"source_url"`
  }
  type BudgetPolicy struct {
      WindowKind             string `toml:"window_kind" json:"window_kind"` // "utc_day" | "utc_hour"
      CapMicros              int64  `toml:"cap_micros" json:"cap_micros"`
      DefaultReserveMicros   int64  `toml:"default_reserve_micros" json:"default_reserve_micros"`
      MinCostFloorMicros     int64  `toml:"min_cost_floor_micros" json:"min_cost_floor_micros"`
      InputTokenMicrosPer1K  int64  `toml:"input_token_micros_per_1k" json:"input_token_micros_per_1k"`
      OutputTokenMicrosPer1K int64  `toml:"output_token_micros_per_1k" json:"output_token_micros_per_1k"`
  }
  type ExecutorPolicy struct {
      PrincipalID       string   `toml:"principal_id" json:"principal_id"`               // audit label
      NodeID            string   `toml:"node_id" json:"node_id"`                         // Tailscale StableID (MUST match map key in PolicySpec.Executors!)
      Accounts          []string `toml:"accounts" json:"accounts"`                       // [] == none; ["*"] == sole wildcard
      Providers         []string `toml:"providers" json:"providers"`                     // allowed provider names
      EnableTakeover    bool     `toml:"enable_takeover" json:"enable_takeover"`         // false on headless cloud VM (N11/R12)
      PartitionQuotaCap int64    `toml:"partition_quota_cap" json:"partition_quota_cap"` // per quota window cap when partitioned
  }
  type ScheduleWindow struct {
      StartUTC time.Time `toml:"start_utc,omitempty" json:"start_utc,omitempty"`
      EndUTC   time.Time `toml:"end_utc,omitempty" json:"end_utc,omitempty"`
  }
  type WatchSpec struct {
      WatchID             string         `toml:"watch_id" json:"watch_id"`
      Provider            string         `toml:"provider" json:"provider"`
      AccountID           string         `toml:"account_id" json:"account_id"`
      TargetKey           string         `toml:"target_key" json:"target_key"`
      Enabled             bool           `toml:"enabled" json:"enabled"`
      Mode                PolicyMode     `toml:"mode" json:"mode"`
      FloorAt             time.Time      `toml:"floor_at" json:"floor_at"`
      AllowChangeRisk     bool           `toml:"allow_change_risk" json:"allow_change_risk"`
      AlertOnly           bool           `toml:"alert_only" json:"alert_only"`
      RequiresTakeover    bool           `toml:"requires_takeover" json:"requires_takeover"`       // true for interactive booking providers; false for read-only watchers (R4-5/R12)
      PollIntervalSeconds int            `toml:"poll_interval_seconds" json:"poll_interval_seconds"`
      MinIntervalSeconds  int            `toml:"min_interval_seconds" json:"min_interval_seconds"` // per-provider rate-limit floor (B16)
      PreheatSeconds      int            `toml:"preheat_seconds" json:"preheat_seconds"`
      PreheatIntervalSecs int            `toml:"preheat_interval_secs" json:"preheat_interval_secs"`
      Window              *ScheduleWindow `toml:"window,omitempty" json:"window,omitempty"` // pointer so omitempty omits unset windows cleanly in TOML/JSON! (R5-1)
      AllowedDomains      []string        `toml:"allowed_domains" json:"allowed_domains"`
      SecretRef           SecretRef       `toml:"secret_ref,omitempty" json:"secret_ref,omitempty"`
      GlobalQuotaCap      int64           `toml:"global_quota_cap" json:"global_quota_cap"`
      QuotaWindowKind     string          `toml:"quota_window_kind" json:"quota_window_kind"` // "utc_day" | "utc_hour"
  }
  type PolicySpec struct {
      RevisionNote          string                    `toml:"revision_note,omitempty" json:"revision_note,omitempty"` // excluded from CanonicalHash!
      DefaultMode           PolicyMode                `toml:"default_mode" json:"default_mode"`
      GlobalAllowChangeRisk bool                      `toml:"global_allow_change_risk" json:"global_allow_change_risk"` // hard kill-switch (R3-6)
      PartitionTTLSeconds   int                       `toml:"partition_ttl_seconds" json:"partition_ttl_seconds"`
      VerifyGraceSeconds    int                       `toml:"verify_grace_seconds" json:"verify_grace_seconds"`
      MaxTotalPauseSeconds  int                       `toml:"max_total_pause_seconds" json:"max_total_pause_seconds"`
      Terms                 map[string]TermsRecord    `toml:"terms" json:"terms"`         // keyed by provider name
      Budgets               map[string]BudgetPolicy   `toml:"budgets" json:"budgets"`     // keyed by provider name or "default"
      Executors             map[string]ExecutorPolicy `toml:"executors" json:"executors"` // keyed by Tailscale StableID (NodeID)
      Watches               []WatchSpec               `toml:"watches" json:"watches"`
  }
  // Single defaults owner (R5-1): called by BOTH config.LoadPolicy AND store Bootstrap/Apply before Validate().
  // Applies: Terms[].MaxAgeDays=30, Watch.PollIntervalSeconds=10, Watch.MinIntervalSeconds=5,
  // Watch.QuotaWindowKind="utc_day", Policy.PartitionTTLSeconds=180, VerifyGraceSeconds=15, MaxTotalPauseSeconds=600.
  func ApplyPolicyDefaults(p *PolicySpec)
  func ApplyRetentionDefaults(r *RetentionConfig) // {14, 14, 30, 30, 30, 7, 24, 30}
  // Validate() complete checklist (R5-1): rejects nil p; invalid DefaultMode; negative PartitionTTL/VerifyGrace/
  // MaxTotalPause; duplicate watch_id; duplicate (provider,account_id,target_key); empty WatchID/Provider/AccountID/
  // TargetKey; zero FloorAt; invalid Watch.Mode/QuotaWindowKind/SecretRef; negative PollInterval/MinInterval/Preheat/
  // GlobalQuotaCap; Window!=nil && !Window.EndUTC.IsZero() && !Window.EndUTC.After(Window.StartUTC); missing
  // Terms[watch.Provider] or invalid TermsPosture/MaxAgeDays<=0; missing both Budgets[watch.Provider] and
  // Budgets["default"] or invalid BudgetPolicy.WindowKind/negative caps/prices; duplicate ExecutorPolicy.PrincipalID;
  // mapKey != ep.NodeID or empty NodeID/PrincipalID; mixed ["*","x"] in Accounts/Providers; negative PartitionQuotaCap;
  // sum(active executor PartitionQuotaCap for watch's account+provider) > watch.GlobalQuotaCap (when cap > 0).
  func (p *PolicySpec) Validate() error
  // CanonicalHash() normalization (R5-1): deep-copies p with RevisionNote="", sorts Watches by WatchID, converts nil
  // maps to empty maps and nil slices to []string{}, sorts+dedupes Accounts/Providers/AllowedDomains, normalizes all
  // time.Time fields via .UTC().Truncate(time.Millisecond) (stripping TZ & monotonic readings), marshals with
  // encoding/json.Marshal (Go deterministic key order), returns SHA-256 hex.
  func (p *PolicySpec) CanonicalHash() (string, error)
  ```
- **Required Tests (`R5-1`):** `TestPolicyCanonicalHashStableAcrossOrderAndTOML` (reordered watches/slices + different timezones/monotonic clocks + `RevisionNote` produce identical hash across TOML & JSON round-trips), `TestPolicyValidateRejectsMalformedFields` (covers every checklist rule above).
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/domain/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/domain/...
  ```

#### Task `T0.2` — Redacting Observability (`slog` + Fixed-Cardinality Metrics)
- **Depends on:** `T0.1`.
- **Parallel group:** M0-B (Wave 1: parallel with `T0.3`, `T2.1`, `T4.2`).
- **Files to create:**
  - `internal/obs/logger.go`
  - `internal/obs/redact.go`
  - `internal/obs/metrics.go`
  - `internal/obs/obs_test.go`
- **Exported Types & Signatures:**
  ```go
  package obs

  type Redactor struct { ... }
  func NewRedactor(sensitiveValues ...string) *Redactor
  func (r *Redactor) RegisterSecret(val string) // ignores len(val) < 4 to avoid corrupting normal logs
  func (r *Redactor) ScrubString(s string) string
  func NewLogger(w io.Writer, level slog.Level, redactor *Redactor) *slog.Logger

  type PollCountEntry struct {
      Provider string                `json:"provider"`
      Verdict  domain.ObserveVerdict `json:"verdict"`
      Delta    int64                 `json:"delta"`
  }
  type TierEscEntry struct {
      From  domain.Tier `json:"from"`
      To    domain.Tier `json:"to"`
      Delta int64       `json:"delta"`
  }
  type ExecutorMetricsBatch struct {
      Polls           []PollCountEntry `json:"polls,omitempty"`
      TierEscalations []TierEscEntry   `json:"tier_escalations,omitempty"`
      AgentCostMicros map[string]int64 `json:"agent_cost_micros,omitempty"`
      // NEVER carries human_wait_seconds (coordinator-only)!
  }

  // Fixed-cardinality metrics: provider labels validated against registered allowlist (else "other");
  // enum labels validated via closed enum Validate() (else "unknown").
  type Metrics struct { ... }
  func NewMetrics(knownProviders []string) *Metrics
  func (m *Metrics) IncPoll(provider string, verdict domain.ObserveVerdict)
  func (m *Metrics) IncTierEscalation(from, to domain.Tier)
  func (m *Metrics) IncLeaseOp(op string, ok bool)
  func (m *Metrics) ObserveHumanWait(provider string, d time.Duration) // called ONLY by coordinator!
  func (m *Metrics) ObserveSQLiteWrite(op string, d time.Duration)
  func (m *Metrics) AddAgentCostMicros(provider string, micros int64)
  func (m *Metrics) SetOutboxPending(n int64)
  func (m *Metrics) MergeExecutorBatch(nodeID string, batch ExecutorMetricsBatch) // bounded cardinality
  func (m *Metrics) SnapshotJSON() ([]byte, error)
  func (m *Metrics) WritePrometheus(w io.Writer) error
  ```
- **Invariants:** Defense-in-depth scrubbing recursively masks sensitive keys (`password`, `token`, `secret`, `cookie`, `authorization`, `auth_key`, `login_url`, `session`), registered secret values, and `Bearer `/`tskey-`/`https://login.tailscale.com/` substrings across nested `slog.Group`s. Label cardinality is strictly bounded (unregistered provider maps to `"other"`).
- **Edge cases:** Empty/short secret ignored; nested `slog.Group`; Prometheus text format escapes quotes/newlines; concurrent `MergeExecutorBatch` + `WritePrometheus`.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/obs/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/obs/...
  ```

#### Task `T0.3` — Complete Strict TOML Config Loader (`B6`, `B11`, `B19`, `R4-1`)
- **Depends on:** `T0.1c`.
- **Parallel group:** M0-B (parallel with `T0.4`, `T1.4`).
- **Files to create:**
  - `internal/config/config.go`
  - `internal/config/policy_file.go`
  - `internal/config/validate.go`
  - `internal/config/config_test.go`
- **Exported Types & Signatures (Reusing `domain.RetentionConfig` & `domain.PolicySpec` — Zero Duplication!):**
  ```go
  package config

  type PrincipalBinding struct {
      // Static identity bindings for "owner" and "agent_ctl" ONLY (R3-5).
      ID             string   `toml:"id" json:"id"`
      Class          string   `toml:"class" json:"class"`                                   // "owner" | "agent_ctl"
      UserLogin      string   `toml:"user_login,omitempty" json:"user_login,omitempty"`     // REQUIRED for owner (rejects "tagged-devices", O9); MUST be empty for agent_ctl
      RequiredTag    string   `toml:"required_tag,omitempty" json:"required_tag,omitempty"` // MUST be empty for owner; "tag:p-ss-agent-ctl" for agent_ctl
      NodeID         string   `toml:"node_id,omitempty" json:"node_id,omitempty"`           // REQUIRED Tailscale StableID for agent_ctl
      AllowedNodeIDs []string `toml:"allowed_node_ids,omitempty" json:"allowed_node_ids,omitempty"` // REQUIRED non-empty StableID allowlist for owner (O9!)
      Accounts       []string `toml:"accounts" json:"accounts"`                             // [] == none; ["*"] == sole wildcard
  }

  type CoordConfig struct {
      DataDir              string                 `toml:"data_dir"`
      DBPath               string                 `toml:"db_path"`
      TSNetHostname        string                 `toml:"tsnet_hostname"`
      TSNetStateDir        string                 `toml:"tsnet_state_dir"`
      ListenAddr           string                 `toml:"listen_addr"` // default ":443" (plain WireGuard unless UseTLS=true)
      UseTLS               bool                   `toml:"use_tls"`     // default false (O8/R3-8)
      PolicyPath           string                 `toml:"policy_path"`
      PollLeaseTTLSeconds  int                    `toml:"poll_lease_ttl_seconds"`  // default 30
      SagaLeaseTTLSeconds  int                    `toml:"saga_lease_ttl_seconds"`  // default 60
      ApprovalTTLSeconds   int                    `toml:"approval_ttl_seconds"`    // default 300
      TokenTTLSeconds      int                    `toml:"token_ttl_seconds"`       // default 300
      BudgetReserveTTLSecs int                    `toml:"budget_reserve_ttl_secs"` // default 300
      WebhookURL           string                 `toml:"webhook_url,omitempty"`
      WebhookAllowHosts    []string               `toml:"webhook_allow_hosts,omitempty"`
      Principals           []PrincipalBinding     `toml:"principals"`
      Retention            domain.RetentionConfig `toml:"retention"`
  }

  type ExecConfig struct {
      CoordAddr            string `toml:"coord_addr"`              // tailnet host:port e.g. "ss-coord:443" (plain WireGuard AEAD, O8/R3-8)
      CoordUseTLS          bool   `toml:"coord_use_tls"`           // default false (O8)
      ExpectedCoordTag     string `toml:"expected_coord_tag"`      // default "tag:r-ss-coord" (O7)
      ExpectedCoordNodeID  string `toml:"expected_coord_node_id,omitempty"` // optional pinned coordinator StableID (O7)
      TSNetHostname        string `toml:"tsnet_hostname"`
      TSNetStateDir        string `toml:"tsnet_state_dir"`         // credential dir (N13)
      WorkDir              string `toml:"work_dir"`
      BrowserBin           string `toml:"browser_bin,omitempty"`
      Headless             bool   `toml:"headless"`
      MaxConcurrentWatches int    `toml:"max_concurrent_watches"`  // default 4 (R3-3)
      MaxConcurrentSagas   int    `toml:"max_concurrent_sagas"`    // default 1 (R3-3)
      SyncIntervalSeconds  int    `toml:"sync_interval_seconds"`   // default 5
      LeaseSafetyMarginSec int    `toml:"lease_safety_margin_sec"` // default 10
      ClockDriftMarginSec  int    `toml:"clock_drift_margin_sec"`  // default 5
      EnableTakeoverUI     bool   `toml:"enable_takeover_ui"`      // local host display capability (N11)
  }

  type CtlConfig struct {
      CoordAddr           string `toml:"coord_addr"`
      CoordUseTLS         bool   `toml:"coord_use_tls"`
      ExpectedCoordTag    string `toml:"expected_coord_tag"`
      ExpectedCoordNodeID string `toml:"expected_coord_node_id,omitempty"`
      TSNetHostname       string `toml:"tsnet_hostname"`
      TSNetStateDir       string `toml:"tsnet_state_dir"`
  }

  // PolicySpec & nested structs (TermsRecord, BudgetPolicy, ExecutorPolicy, ScheduleWindow, WatchSpec)
  // live in internal/domain/policy_types.go so internal/state & internal/policy never import internal/config (R3-11)!
  // PolicySpec fields:
  //   RevisionNote string (informational; DB policies.version is assigned monotonically by coordinator, R3-6!)
  //   DefaultMode domain.PolicyMode
  //   GlobalAllowChangeRisk bool (default false; hard kill-switch: effective = GlobalAllowChangeRisk && Watch.AllowChangeRisk, R3-6)
  //   PartitionTTLSeconds, VerifyGraceSeconds, MaxTotalPauseSeconds int
  //   Terms map[string]domain.TermsRecord
  //   Budgets map[string]domain.BudgetPolicy (keyed by provider name or "default", R3-9)
  //   Executors map[string]domain.ExecutorPolicy (includes NodeID, Accounts, Providers, EnableTakeover, PartitionQuotaCap, R3-5)
  //   Watches []domain.WatchSpec
  func LoadCoord(path string) (*CoordConfig, error)
  func LoadExec(path string) (*ExecConfig, error)
  func LoadCtl(path string) (*CtlConfig, error)
  func LoadPolicy(path string) (*domain.PolicySpec, string, error) // calls domain.ApplyPolicyDefaults -> Validate() -> CanonicalHash() (R5-1 single defaults owner!)
  func CanonicalPolicyHash(p *domain.PolicySpec) (string, error)   // thin wrapper calling p.CanonicalHash()
  ```
- **Invariants:** `len(md.Undecoded()) > 0` fails closed; rejects owner binding with `RequiredTag != ""`, empty `UserLogin`, `"tagged-devices"` login, or empty `AllowedNodeIDs`; rejects `class == "executor"` in `CoordConfig.Principals` (single authority in `PolicySpec.Executors` / SQLite `executors`, `R3-5`); rejects `["*", "acc1"]` mixed wildcard; rejects `AuditMinFloorDays < 30`; rejects `OutboxDedupeDays < OutboxPayloadDays`; rejects invalid `SecretRef`; validates `sum(ExecutorPolicy.PartitionQuotaCap) <= min GlobalQuotaCap` for shared accounts/watches.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/config/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/config/...
  ```

#### Task `T0.4` — Transport-Free State Contract (`internal/state`) & Non-Evasive Architecture Linter (`internal/archtest`) (`B1`, `B13`, `B19`, `R3-1`, `R3-2`, `R3-11`, `R3-12`)
- **Depends on:** `T0.1b`, `T0.3`.
- **Parallel group:** M0-C (runs immediately after `T0.1b` + `T0.3`, unblocks M1 & M3!).
- **Files to create:**
  - `internal/state/client.go`
  - `internal/state/records.go`
  - `internal/archtest/arch_test.go`
- **Exported Interfaces & Complete Core DTOs (`internal/state` — imports ONLY `internal/domain` + stdlib!):**
  ```go
  package state

  type LeaseGrant struct {
      LeaseID       string
      WatchID       string
      NodeID        string
      Generation    int64
      Phase         domain.LeasePhase
      ActiveRun     string
      CoordNow      time.Time
      LeaseTTL      time.Duration // remaining TTL duration for monotonic(mono_send) fencing (O4, R3-4)
      ExpiresAt     time.Time
      TighteningRev int64
      ForceStopRun  bool
  }
  type WatchRecord struct {
      Spec           domain.WatchSpec
      LifecycleState domain.WatchLifecycle
      BookedHeldID   string
      UpdatedAt      time.Time
  }
  type RunRecord struct {
      RunID                 string
      WatchID               string
      RunKind               domain.RunKind // book | change | verify_only (R3-1)
      ExecutorNodeID        string
      Provider              string
      AccountID             string
      LeaseID               string
      LeaseGeneration       int64
      PolicyVersion         int64
      PolicyHash            string
      FloorAt               time.Time
      TargetSlotID          string
      TargetStartsAt        time.Time
      HeldIDBefore          string
      VerifiedHeldID        string
      VerifiedAt            *time.Time
      VerifiedEvidenceHash  string
      Status                domain.RunStatus
      MaxTierReached        domain.Tier
      TotalPausedMS         int64
      MaxTotalPauseMS       int64
      ReplayForbidden       bool
      OrphanResolvedByRunID string
      OrphanClearedByOwner  string
      CreatedAt             time.Time
      UpdatedAt             time.Time
  }
  type StepIntentReq struct {
      LeaseID          string
      LeaseGen         int64
      RunID            string
      Seq              int
      AttemptNo        int
      StepKey          string
      IdempotencyClass domain.IdempotencyClass
      Tier             domain.Tier
      PreFingerprint   string
      Params           domain.StepParams
  }
  type StepAttemptReq struct {
      LeaseID         string
      LeaseGen        int64
      RunID           string
      Seq             int
      AttemptNo       int
      PostFingerprint string
      Failure         domain.FailureKind
      Gate            domain.GateKind
      Ambiguous       bool
      OutcomeHash     string
  }
  type ObservationInput struct {
      WatchID   string
      Verdict   domain.ObserveVerdict
      Gate      domain.GateKind
      Slots     []domain.Slot
      HeldSlots []domain.Slot
      RawHash   string
  }
  type ObservationAck struct {
      ObsID          string
      DedupedOutbox  bool
      WatchLifecycle domain.WatchLifecycle // may transition to stand_down on duplicate-held!
  }
  type VerifyResult struct {
      Verified       bool
      HeldID         string
      ObservedSlotID string
      VerifiedAt     time.Time
      EvidenceHash   string
  }
  type PauseOpenInput struct {
      RunID string
      Gate  domain.GateKind
  }
  type PauseRecord struct {
      PauseID      string
      RunID        string
      WatchID      string
      Provider     string
      AccountID    string
      Gate         domain.GateKind
      Status       domain.PauseStatus
      CreatedAt    time.Time
      HardDeadline time.Time
      ResumedAt    *time.Time
  }
  // PromoteToSagaReq carries IDs ONLY; coordinator derives provider/account/policy/floor/max_total_pause_ms
  // from DB watch + active policy + fresh observation (R4-3)!
  type PromoteToSagaReq struct {
      WatchID      string
      LeaseID      string
      LeaseGen     int64
      RunKind      domain.RunKind // book | change | verify_only
      ObsID        string         // required for book/change; empty for verify_only
      TargetSlotID string         // required for book/change; empty for verify_only (derived from orphan!)
      HeldIDBefore string         // required for change
      OrphanRunID  string         // REQUIRED for verify_only (must be unresolved orphan on watch_id or same (provider,account_id), R5-3!)
  }
  type ApprovalRequestInput struct {
      RunID string              // IDs ONLY! coordinator reads target/held/policy from DB runs (R4-9)
      Kind  domain.ApprovalKind // ask_book | ask_change
  }
  type ApprovalRecord struct {
      ApprovalID   string
      RunID        string
      WatchID      string
      Kind         domain.ApprovalKind
      AccountID    string
      TargetHash   string
      PreimageJSON string            // human-readable preimage for `ctl approval show` (R3-9)
      Recipe       *CompileRecipe    // populated for compile_down so owner NEVER approves blind! (R4-9)
      CarriedGates []domain.GateKind // populated for compile_down (R4-9)
      Status       domain.ApprovalStatus
      RequestedAt  time.Time
      DecidedAt    *time.Time
      DecidedBy    string
      ExpiresAt    time.Time
  }
  type BudgetReservation struct {
      EntryID        string
      Scope          string
      WindowKey      string
      ReservedMicros int64
      CapMicros      int64
      ExpiresAt      time.Time
  }
  type AgentUsageInput struct {
      InputTokens  int64
      OutputTokens int64
      CostMicros   int64
  }
  type RecipeAction struct {
      Kind         string `json:"kind"` // "navigate" | "click" | "input" | "submit"
      EndpointName string `json:"endpoint_name"`
      Selector     string `json:"selector,omitempty"`
  }
  type CompileRecipe struct {
      ActionKey  string         `json:"action_key"`
      Steps      []RecipeAction `json:"steps"`
      RecipeHash string         `json:"recipe_hash"`
  }
  type CacheEntry struct {
      CacheID      string
      Provider     string
      AccountID    string // per-account isolation (R4-9)
      ActionKey    string
      ParamsHash   string
      TargetHash   string
      Recipe       CompileRecipe
      CarriedGates []domain.GateKind
      ApprovalID   string
      ApprovalHash string
  }
  type OutboxRecord struct {
      OutboxID     string
      DedupeKey    string
      WatchID      string
      Kind         string
      Severity     domain.OutboxSeverity // INFO | NOTICE | LOUD (R4-8)
      PayloadJSON  string
      Status       string
      AttemptCount int
      NextRetryAt  time.Time
      CreatedAt    time.Time
  }
  type ChangerPrepResult struct{ ChangerLeaseID, PermitID string }
  type UnconfirmedOnce struct { // defined in state so engine never imports execjournal! (R3-11)
      RunID            string
      LeaseID          string
      LeaseGen         int64
      WatchID          string
      StepSeq          int
      AttemptNo        int
      StepKey          string
      Params           domain.StepParams
      DispatchedMonoNS int64
  }
  type ReconcileBatchReq struct { // historical-lease upload after partition (R3-2)
      RunID           string
      LeaseID         string
      LeaseGeneration int64
      Intents         []StepIntentReq
      Attempts        []StepAttemptReq
      FinalStatus     domain.RunStatus // optional terminal status if completed partitioned
      Verify          *VerifyResult
      Failure         domain.FailureKind
      BudgetUsages    map[string]AgentUsageInput // entryID -> usage
  }
  type ReconcileBatchResp struct {
      AcceptedCount   int
      DuplicateBooked bool
  }
  type ExecSyncSnapshot struct {
      CoordNow              time.Time
      SelfNodeID            string             // Tailscale StableID from WhoIs (used in exec_state & idem keys, R4-6)
      ActivePolicyVersion   int64
      ActivePolicy          domain.PolicySpec
      ActivePolicyHash      string
      TighteningRev         int64
      PendingPolicyVersion  int64
      PendingPolicy         *domain.PolicySpec // full body so executor can inspect before ack! (R3-6)
      PendingPolicyHash     string
      SelfPartitionQuotaCap int64              // executor's own authoritative limits (R3-5)
      SelfEnableTakeover    bool
      SelfAccounts          []string
      SelfProviders         []string
      Watches               []WatchRecord
      ResumableRuns         []RunRecord
      UnresolvedOrphans     []RunRecord        // watches needing VERIFY-only run! (R3-1)
      CacheEntries          []CacheEntry
  }

  type Client interface {
      Sync(ctx context.Context) (ExecSyncSnapshot, error)
      AckPolicy(ctx context.Context, version int64, hash string) error
      ClaimPollLease(ctx context.Context, watchID string) (LeaseGrant, error)
      ClaimResumeLease(ctx context.Context, watchID, runID string) (LeaseGrant, error)
      RenewLease(ctx context.Context, leaseID string, gen int64) (LeaseGrant, error)
      PromoteToSaga(ctx context.Context, req PromoteToSagaReq) (LeaseGrant, RunRecord, error) // IDs-only; coordinator derives RunRecord! (R4-3)
      ReleasePollLease(ctx context.Context, leaseID string, gen int64) error
      ReportObservation(ctx context.Context, leaseID string, gen int64, obs ObservationInput) (ObservationAck, error)
      RecordStepIntent(ctx context.Context, req StepIntentReq) error
      RecordStepAttempt(ctx context.Context, req StepAttemptReq) error
      CompleteRun(ctx context.Context, leaseID string, gen int64, runID string, status domain.RunStatus, verify *VerifyResult, failure domain.FailureKind) error
      ReconcileHistoricalRun(ctx context.Context, req ReconcileBatchReq) (ReconcileBatchResp, error)
      RequestApproval(ctx context.Context, leaseID string, gen int64, req ApprovalRequestInput) (ApprovalRecord, error)
      PollApproval(ctx context.Context, approvalID string) (ApprovalRecord, error)
      OpenPause(ctx context.Context, leaseID string, gen int64, req PauseOpenInput) (PauseRecord, error)
      PollPause(ctx context.Context, pauseID string) (PauseRecord, error)
      ReserveBudget(ctx context.Context, leaseID string, gen int64, runID string) (BudgetReservation, error)
      ReconcileBudget(ctx context.Context, leaseID string, gen int64, entryID string, usage AgentUsageInput) error
      PrepareChangerAndPermit(ctx context.Context, leaseID string, gen int64, runID, obsID, targetSlotID, heldID string) (ChangerPrepResult, error)
      ConsumeDeletePermit(ctx context.Context, leaseID string, gen int64, runID, permitID, heldID string) (domain.ConsumedPermit, error)
      ReleaseChangerOwn(ctx context.Context, leaseID string, gen int64, runID, changerLeaseID string) error
      LookupBoundCache(ctx context.Context, leaseID string, gen int64, watchID, provider, accountID, actionKey, paramsHash, targetHash string) (*CacheEntry, bool, error)
      ProposeCompileDown(ctx context.Context, runID string, stepSeq int, actionKey string, recipe CompileRecipe) (string, error)
  }
  ```
- **`internal/archtest/arch_test.go` Invariants & Literal Allowlist (`R3-11`, `R3-12`, `R4-10`, `R5-9`):**
  - Runs `go list -f '{{.ImportPath}} {{.Imports}}' ./cmd/... ./internal/...` (**non-test production imports ONLY** — explicitly excludes `TestImports`/`XTestImports` so M3/M5 integration tests compile freely!) and verifies every `slot-sniper/...` import against this exact literal table:
    ```go
    var allowedInternalImports = map[string][]string{
        "slot-sniper/cmd/slot-sniper":            {"slot-sniper/internal/cli"},
        "slot-sniper/internal/domain":            {}, // stdlib ONLY
        "slot-sniper/internal/obs":               {"slot-sniper/internal/domain"},
        "slot-sniper/internal/config":            {"slot-sniper/internal/domain"},
        "slot-sniper/internal/policy":            {"slot-sniper/internal/domain"},
        "slot-sniper/internal/state":             {"slot-sniper/internal/domain"},
        "slot-sniper/internal/state/storeclient": {"slot-sniper/internal/domain", "slot-sniper/internal/state", "slot-sniper/internal/store"},
        "slot-sniper/internal/state/rpcclient":   {"slot-sniper/internal/domain", "slot-sniper/internal/state", "slot-sniper/internal/rpc", "slot-sniper/internal/execjournal", "slot-sniper/internal/obs"},
        "slot-sniper/internal/execjournal":       {"slot-sniper/internal/domain", "slot-sniper/internal/state", "slot-sniper/internal/obs"},
        "slot-sniper/internal/store":             {"slot-sniper/internal/domain", "slot-sniper/internal/obs", "slot-sniper/internal/policy", "slot-sniper/internal/state"},
        "slot-sniper/internal/transport":         {}, // stdlib ONLY
        "slot-sniper/internal/transport/loopback":{"slot-sniper/internal/transport", "slot-sniper/internal/obs"},
        "slot-sniper/internal/transport/tsnet":   {"slot-sniper/internal/transport", "slot-sniper/internal/obs"},
        "slot-sniper/internal/authz":             {"slot-sniper/internal/domain", "slot-sniper/internal/config", "slot-sniper/internal/transport"},
        "slot-sniper/internal/rpc":               {"slot-sniper/internal/domain", "slot-sniper/internal/state", "slot-sniper/internal/authz", "slot-sniper/internal/transport", "slot-sniper/internal/obs"},
        "slot-sniper/internal/notify":            {"slot-sniper/internal/domain", "slot-sniper/internal/state", "slot-sniper/internal/obs"},
        "slot-sniper/internal/watchdog":          {"slot-sniper/internal/domain", "slot-sniper/internal/store", "slot-sniper/internal/notify", "slot-sniper/internal/obs"},
        "slot-sniper/internal/coord":             {"slot-sniper/internal/domain", "slot-sniper/internal/config", "slot-sniper/internal/store", "slot-sniper/internal/policy", "slot-sniper/internal/authz", "slot-sniper/internal/state", "slot-sniper/internal/transport", "slot-sniper/internal/rpc", "slot-sniper/internal/notify", "slot-sniper/internal/watchdog", "slot-sniper/internal/obs"},
        "slot-sniper/internal/agent":             {"slot-sniper/internal/domain", "slot-sniper/internal/state", "slot-sniper/internal/obs"},
        "slot-sniper/internal/engine":            {"slot-sniper/internal/domain", "slot-sniper/internal/policy", "slot-sniper/internal/state", "slot-sniper/internal/agent", "slot-sniper/internal/obs"},
        "slot-sniper/internal/driver":            {"slot-sniper/internal/domain", "slot-sniper/internal/obs"},
        "slot-sniper/internal/driver/cdp":        {"slot-sniper/internal/driver", "slot-sniper/internal/domain", "slot-sniper/internal/obs"},
        "slot-sniper/internal/provider":          {"slot-sniper/internal/domain", "slot-sniper/internal/driver", "slot-sniper/internal/obs"},
        "slot-sniper/internal/provider/weversejp":{"slot-sniper/internal/provider", "slot-sniper/internal/domain", "slot-sniper/internal/driver"},
        "slot-sniper/internal/provider/weverseshop":{"slot-sniper/internal/provider", "slot-sniper/internal/domain", "slot-sniper/internal/driver"},
        "slot-sniper/internal/provider/examplecafe":{"slot-sniper/internal/provider", "slot-sniper/internal/domain", "slot-sniper/internal/driver"},
        "slot-sniper/internal/planner":            {"slot-sniper/internal/domain", "slot-sniper/internal/state"},
        "slot-sniper/internal/execnode":          {"slot-sniper/internal/config", "slot-sniper/internal/planner", "slot-sniper/internal/domain", "slot-sniper/internal/policy", "slot-sniper/internal/rpc", "slot-sniper/internal/state", "slot-sniper/internal/state/rpcclient", "slot-sniper/internal/execjournal", "slot-sniper/internal/engine", "slot-sniper/internal/agent", "slot-sniper/internal/driver", "slot-sniper/internal/driver/cdp", "slot-sniper/internal/provider", "slot-sniper/internal/provider/weversejp", "slot-sniper/internal/provider/weverseshop", "slot-sniper/internal/provider/examplecafe", "slot-sniper/internal/obs"},
        "slot-sniper/internal/cli":               {"slot-sniper/internal/domain", "slot-sniper/internal/store", "slot-sniper/internal/authz", "slot-sniper/internal/coord", "slot-sniper/internal/execnode", "slot-sniper/internal/rpc", "slot-sniper/internal/config", "slot-sniper/internal/transport", "slot-sniper/internal/transport/loopback", "slot-sniper/internal/transport/tsnet", "slot-sniper/internal/obs"},
        "slot-sniper/internal/testutil/faketsnet":{"slot-sniper/internal/transport"},
        "slot-sniper/internal/testutil/fakesite": {"slot-sniper/internal/domain"},
    }
    ```
  - Also enforces external-dep isolation (`database/sql` & `modernc.org/sqlite` ONLY in `internal/store`; `tailscale.com/...` ONLY in `internal/transport/tsnet`) and non-evasive exhaustive safety-enum switches via `go/ast` (explicitly rejecting empty/no-op `default:` blocks!).
  - **Required test (`R5-9`):** `TestArchImportAllowlistAndNonEvasiveSwitches`.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/state/... ./internal/archtest/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/state/... ./internal/archtest/...
  ```

---

### Milestone M1: Encapsulated Store, Leases & Policy Engine

#### Task `T1.1` — Encapsulated SQLite WAL Store (`synchronous=FULL`) & Schema `0001_init.sql` (`B18`)
- **Depends on:** `T0.1`, `T0.2`, `T0.4`.
- **Parallel group:** M1-A (parallel with `T1.4`).
- **Files to create:**
  - `internal/store/store.go`
  - `internal/store/migrate.go`
  - `internal/store/migrations/0001_init.sql`
  - `internal/store/testhelpers_test.go` *(owned by `T1.1`, `R5-9`: exports unexported `seedTestFixture(t, s)` inserting valid policy, active executor, watch, permanent lease, and policy ack rows so `T1.2` tests run cleanly before `T1.3a1` lands!)*
  - `internal/store/store_test.go`
- **Exported Signatures (NO raw `*sql.DB` or `*sql.Conn` exposed!):**
  ```go
  package store

  type Store struct { ... } // unexported writer *sql.DB (MaxOpenConns=1), reader *sql.DB (MaxOpenConns=4, query_only=1), processStartMono time.Duration (O3 restart grace!)
  type ClockSyncChecker interface { IsSynchronized() (bool, error) }
  type TTLConfig struct { // wired from CoordConfig (R5-5); defaults {5m, 5m, 5m}
      ApprovalTTL      time.Duration
      TokenTTL         time.Duration
      BudgetReserveTTL time.Duration
  }
  // IdemMeta carries request-level idempotency metadata into mutating store methods so in-tx executor
  // authz + replay + state write compose inside ONE BEGIN IMMEDIATE tx (R4-6, R5-6 — zero nested tx!).
  type IdemMeta struct {
      PrincipalID string // NodeID for executors, Principal.ID for owner/agent
      Endpoint    string // exact route pattern e.g. "POST /v1/runs/complete"
      Key         string // Idempotency-Key header
      RequestHash string // sha256Hex(Endpoint + "\n" + rawBodyBytes)
      Cacheable   bool   // false on lease grants & token endpoints (NEVER inserts into idempotency_keys!)
  }
  type IdemReplay struct {
      Replayed     bool
      ResponseCode int
      ResponseJSON []byte
  }
  // Package-internal generic composition helper (R5-6): runs in ONE BEGIN IMMEDIATE tx:
  // (1) authzCheck(tx) (re-reads executors(status, accounts_json) for executors — never trusts stale middleware!),
  // (2) idempotency_keys lookup if idem!=nil && idem.Cacheable (409 on RequestHash mismatch; on match unmarshals
  //     response_json into T and returns (val, IdemReplay{Replayed:true, ...}, nil) BEFORE mutate!),
  // (3) mutate(tx) -> (statusCode, val, err), marshals val to canonical JSON, inserts idempotency_keys if Cacheable.
  func writeTxIdempotent[T any](s *Store, ctx context.Context, idem *IdemMeta, authzCheck func(tx *sql.Tx) error, mutate func(tx *sql.Tx) (int, T, error)) (T, IdemReplay, error)

  func Open(ctx context.Context, dbPath string, clk domain.Clock, mono domain.MonotonicClock, clockSync ClockSyncChecker, retCfg domain.RetentionConfig, ttlCfg TTLConfig, metrics *obs.Metrics) (*Store, error)
  func (s *Store) Close() error
  func (s *Store) BackupInto(ctx context.Context, destPath string) error // SQLite VACUUM INTO + chmod 0600 (excludes tsnet_state_dir!)
  ```
- **Exact DSN & Pragmas (`B18`, `N1`, `N5`, `N14`):**
  - Writer DSN: `file:<abs>?_txlock=immediate&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(FULL)`
  - Reader DSN: `file:<abs>?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=query_only(1)`
  - Internal `s.writeTx` uses `context.WithoutCancel` on `Rollback()` and returns `driver.ErrBadConn` if rollback fails (tested under cancelled `ctx` to prove writer pool never wedges, `N5`).
- **Schema (`0001_init.sql`) — Complete Tables, `INTEGER` Unix-ms Timestamps (`N1`), FKs, SQL `CHECK`s & Indexes:**
  - `schema_migrations(version INTEGER PRIMARY KEY, sha256 TEXT NOT NULL, applied_at_ms INTEGER NOT NULL)`
  - `executors(node_id TEXT PRIMARY KEY, principal_id TEXT NOT NULL UNIQUE, accounts_json TEXT NOT NULL, providers_json TEXT NOT NULL, enable_takeover INTEGER NOT NULL DEFAULT 0 CHECK(enable_takeover IN (0,1)), partition_quota_cap INTEGER NOT NULL CHECK(partition_quota_cap >= 0), status TEXT NOT NULL CHECK(status IN ('active','revoked')), registered_at_ms INTEGER NOT NULL, revoked_at_ms INTEGER)`
  - `policies(version INTEGER PRIMARY KEY, hash TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('pending_ack_all','active','superseded')), is_tightening INTEGER NOT NULL CHECK(is_tightening IN (0,1)), floor_lowered INTEGER NOT NULL CHECK(floor_lowered IN (0,1)), tightening_rev INTEGER NOT NULL DEFAULT 0, body_json TEXT NOT NULL, applied_at_ms INTEGER NOT NULL, activated_at_ms INTEGER)` — **non-unique `hash` (`N2`) + explicit `tightening_rev` (`R3-6`)!** Unique partial indexes: `UNIQUE(status) WHERE status = 'active'` and `WHERE status = 'pending_ack_all'`.
  - `node_policy_acks(node_id TEXT PRIMARY KEY REFERENCES executors(node_id), policy_version INTEGER NOT NULL REFERENCES policies(version), policy_hash TEXT NOT NULL, acked_at_ms INTEGER NOT NULL)`
  - `watches(watch_id TEXT PRIMARY KEY, provider TEXT NOT NULL, account_id TEXT NOT NULL, target_key TEXT NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), lifecycle_state TEXT NOT NULL CHECK(lifecycle_state IN ('watching','booked','paused','stand_down')), booked_held_id TEXT, mode TEXT NOT NULL CHECK(mode IN ('AUTO','ASK','NOTIFY')), floor_at_ms INTEGER NOT NULL, allow_change_risk INTEGER NOT NULL DEFAULT 0 CHECK(allow_change_risk IN (0,1)), alert_only INTEGER NOT NULL DEFAULT 0 CHECK(alert_only IN (0,1)), requires_takeover INTEGER NOT NULL DEFAULT 1 CHECK(requires_takeover IN (0,1)), config_json TEXT NOT NULL, updated_at_ms INTEGER NOT NULL)` + partial unique index **`CREATE UNIQUE INDEX idx_watches_enabled_target ON watches(provider, account_id, target_key) WHERE enabled = 1`** (`R4-3`, `R6-1`: prevents duplicate *enabled* watches on the same account/target while allowing removed/disabled historical watches to remain in-table preserving all FKs and permanent `leases`!)
  - `leases(watch_id TEXT PRIMARY KEY REFERENCES watches(watch_id), lease_id TEXT NOT NULL UNIQUE, holder_node_id TEXT REFERENCES executors(node_id), client_claim_token TEXT, generation INTEGER NOT NULL DEFAULT 0 CHECK(generation >= 0), saga_completed_gen INTEGER NOT NULL DEFAULT -1, phase TEXT NOT NULL CHECK(phase IN ('idle','polling','saga')), active_run_id TEXT UNIQUE, claimed_at_ms INTEGER NOT NULL DEFAULT 0, lease_ttl_ms INTEGER NOT NULL DEFAULT 30000, expires_at_ms INTEGER NOT NULL DEFAULT 0, updated_at_ms INTEGER NOT NULL)` — **created atomically in `syncActivePolicyToTablesTx`, NEVER deleted (`R4-5`); `claimed_at_ms` & `expires_at_ms` are `NOT NULL DEFAULT 0` (`R5-3`)!**
  - `runs(run_id TEXT PRIMARY KEY, watch_id TEXT NOT NULL REFERENCES watches(watch_id), run_kind TEXT NOT NULL CHECK(run_kind IN ('book','change','verify_only')), executor_node_id TEXT NOT NULL REFERENCES executors(node_id), obs_id TEXT REFERENCES observations(obs_id), provider TEXT NOT NULL, account_id TEXT NOT NULL, lease_id TEXT NOT NULL, lease_generation INTEGER NOT NULL, policy_version INTEGER NOT NULL REFERENCES policies(version), policy_hash TEXT NOT NULL, floor_at_ms INTEGER NOT NULL, target_slot_id TEXT NOT NULL, target_starts_at_ms INTEGER NOT NULL, held_id_before TEXT, verified_held_id TEXT, verified_at_ms INTEGER, verified_evidence_hash TEXT, status TEXT NOT NULL CHECK(status IN ('pending','running','awaiting_approval','needs_human','verifying','booked','verified_clear','failed','cancelled_by_owner','expired','orphaned','partial_effects_blocked','change_slot_lost_needs_human')), max_tier_reached TEXT NOT NULL CHECK(max_tier_reached IN ('deterministic','observe_act_cache','agent_step','human_pause')), total_paused_ms INTEGER NOT NULL DEFAULT 0 CHECK(total_paused_ms >= 0), max_total_pause_ms INTEGER NOT NULL CHECK(max_total_pause_ms > 0), replay_forbidden INTEGER NOT NULL DEFAULT 0 CHECK(replay_forbidden IN (0,1)), orphan_resolved_by_run_id TEXT REFERENCES runs(run_id), orphan_cleared_by_owner TEXT, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL, retain_until_ms INTEGER)` + index `(watch_id, status)`, `(provider, account_id, status)`, and `(retain_until_ms)`
  - `run_steps(step_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(run_id), seq INTEGER NOT NULL, step_key TEXT NOT NULL, idempotency_class TEXT NOT NULL CHECK(idempotency_class IN ('read','idempotent_write','once')), current_tier TEXT NOT NULL CHECK(current_tier IN ('deterministic','observe_act_cache','agent_step','human_pause')), pre_fingerprint TEXT NOT NULL, params_json TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('intent_dispatched','succeeded','failed','ambiguous','partial_effects')), created_at_ms INTEGER NOT NULL, finished_at_ms INTEGER, UNIQUE(run_id, seq))`
  - `step_attempts(attempt_id TEXT PRIMARY KEY, step_id TEXT NOT NULL REFERENCES run_steps(step_id), attempt_no INTEGER NOT NULL CHECK(attempt_no >= 1), tier TEXT NOT NULL CHECK(tier IN ('deterministic','observe_act_cache','agent_step','human_pause')), intent_written_at_ms INTEGER NOT NULL, finished_at_ms INTEGER, post_fingerprint TEXT, failure_kind TEXT NOT NULL CHECK(failure_kind IN ('none','transient_net','rate_limited','slot_unavailable','optimistic_race','ambiguous_submit','partial_effects','auth_expired','gate_triggered','policy_blocked','site_changed','deadline_exceeded','budget_exceeded','fixture_unverified','clock_unsynced','unknown')), gate_kind TEXT NOT NULL CHECK(gate_kind IN ('none','captcha','otp','payment','consent','auth','unknown')), ambiguous INTEGER NOT NULL DEFAULT 0 CHECK(ambiguous IN (0,1)), outcome_hash TEXT, UNIQUE(step_id, attempt_no))`
  - `pauses(pause_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(run_id), watch_id TEXT NOT NULL REFERENCES watches(watch_id), provider TEXT NOT NULL, account_id TEXT NOT NULL, gate_kind TEXT NOT NULL CHECK(gate_kind IN ('captcha','otp','payment','consent','auth','unknown')), status TEXT NOT NULL CHECK(status IN ('open','resumed_by_owner','expired','cancelled')), created_at_ms INTEGER NOT NULL, hard_deadline_ms INTEGER NOT NULL, last_heartbeat_at_ms INTEGER, resumed_at_ms INTEGER, resumed_by TEXT, retain_until_ms INTEGER NOT NULL)` + index `(status, hard_deadline_ms)` and `(run_id)`
  - `assistance_tokens(token_hash TEXT PRIMARY KEY, pause_id TEXT NOT NULL REFERENCES pauses(pause_id), run_id TEXT NOT NULL REFERENCES runs(run_id), scope TEXT NOT NULL CHECK(scope IN ('pause_resume')), issued_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, used_at_ms INTEGER, retain_until_ms INTEGER NOT NULL)` + index `(pause_id)`
  - `changer_leases(provider TEXT NOT NULL, account_id TEXT NOT NULL, lease_id TEXT NOT NULL UNIQUE, holder_run_id TEXT NOT NULL REFERENCES runs(run_id), acquired_at_ms INTEGER NOT NULL, PRIMARY KEY(provider, account_id))` — **no TTL, never auto-reclaimed!**
  - `delete_permits(permit_id TEXT PRIMARY KEY, provider TEXT NOT NULL, account_id TEXT NOT NULL, held_id TEXT NOT NULL, run_id TEXT NOT NULL REFERENCES runs(run_id), status TEXT NOT NULL CHECK(status IN ('issued','consumed')), issued_at_ms INTEGER NOT NULL, consumed_at_ms INTEGER, UNIQUE(provider, account_id, held_id))` — **settled spike semantics (`B15`): strictly ONE permit per `(provider, account_id, held_id)`; burned permit → human!**
  - `observations(obs_id TEXT PRIMARY KEY, watch_id TEXT NOT NULL REFERENCES watches(watch_id), verdict TEXT NOT NULL CHECK(verdict IN ('open_reservable','open_not_reservable','sold_out','maybe_site_changed','auth_required','gate_blocked')), gate_kind TEXT NOT NULL, slots_json TEXT NOT NULL, held_slots_json TEXT NOT NULL, observed_at_ms INTEGER NOT NULL, retain_until_ms INTEGER NOT NULL)` + index `(watch_id, observed_at_ms)` and `(retain_until_ms)`
  - `outbox(outbox_id TEXT PRIMARY KEY, dedupe_key TEXT NOT NULL UNIQUE, watch_id TEXT NOT NULL REFERENCES watches(watch_id), kind TEXT NOT NULL, severity TEXT NOT NULL CHECK(severity IN ('INFO','NOTICE','LOUD')), payload_json TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('pending','sent','superseded','dead_letter')), attempt_count INTEGER NOT NULL DEFAULT 0, next_retry_at_ms INTEGER NOT NULL, claimed_until_ms INTEGER, created_at_ms INTEGER NOT NULL, sent_at_ms INTEGER, superseded_by TEXT, retain_payload_until_ms INTEGER NOT NULL, retain_dedupe_until_ms INTEGER NOT NULL)` + index `(status, next_retry_at_ms)`
  - `approvals(approval_id TEXT PRIMARY KEY, run_id TEXT REFERENCES runs(run_id), watch_id TEXT NOT NULL REFERENCES watches(watch_id), account_id TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('ask_book','ask_change','compile_down')), target_hash TEXT NOT NULL, preimage_json TEXT NOT NULL, recipe_json TEXT, carried_gates_json TEXT, status TEXT NOT NULL CHECK(status IN ('pending','approved','denied','expired')), requested_at_ms INTEGER NOT NULL, decided_at_ms INTEGER, decided_by TEXT, consumed_at_ms INTEGER, expires_at_ms INTEGER NOT NULL, retain_until_ms INTEGER NOT NULL)` + index `(status, expires_at_ms)` and `(run_id)` (`R5-3`: `consumed_at_ms` enforces single-use approval consumption in `ClaimResumeLease`!)
  - `idempotency_keys(principal_id TEXT NOT NULL, endpoint TEXT NOT NULL, idem_key TEXT NOT NULL, request_hash TEXT NOT NULL, response_code INTEGER NOT NULL, response_json TEXT NOT NULL, created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, PRIMARY KEY(principal_id, endpoint, idem_key))` + index `(expires_at_ms)`
  - `observe_act_cache(cache_id TEXT PRIMARY KEY, provider TEXT NOT NULL, account_id TEXT NOT NULL, action_key TEXT NOT NULL, params_hash TEXT NOT NULL, target_hash TEXT NOT NULL, recipe_json TEXT NOT NULL, human_gates_json TEXT NOT NULL, approval_id TEXT NOT NULL REFERENCES approvals(approval_id), approval_hash TEXT NOT NULL, created_at_ms INTEGER NOT NULL, UNIQUE(provider, account_id, action_key, params_hash, target_hash))` (`R4-9`: per-account cache isolation!)
  - `budget_ledger(entry_id TEXT PRIMARY KEY, scope TEXT NOT NULL, window_key TEXT NOT NULL, run_id TEXT REFERENCES runs(run_id), reserved_micros INTEGER NOT NULL CHECK(reserved_micros > 0), actual_micros INTEGER, status TEXT NOT NULL CHECK(status IN ('reserved','reconciled','expired_assumed_full')), expires_at_ms INTEGER NOT NULL, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL, retain_until_ms INTEGER NOT NULL)` + index `(scope, window_key, status)` and `(status, expires_at_ms)`
  - `watchdog_cursors(key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at_ms INTEGER NOT NULL)`
  - `audit_log(audit_id TEXT PRIMARY KEY, principal_id TEXT NOT NULL, action TEXT NOT NULL, target_id TEXT NOT NULL, outcome TEXT NOT NULL, meta_json TEXT NOT NULL, created_at_ms INTEGER NOT NULL, retain_until_ms INTEGER NOT NULL)` + index `(retain_until_ms)`
- **Edge cases & Required Tests:** `TestDualPoolPerConnectionPragmas` opens 4 concurrent reader connections + writer connection and verifies `journal_mode=wal`, `foreign_keys=1`, `busy_timeout=5000`, `synchronous=2 (FULL)` on writer and `query_only=1` on every reader; `TestWriteTxCancelDoesNotWedgeWriter` cancels `ctx` mid-tx and proves next write succeeds (`N5`); tampered migration checksum fails `Open`; invalid enum fails SQL `CHECK`; `BackupInto` produces readable `0600` SQLite copy excluding `tsnet_state_dir`.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/store/...
  GOTOOLCHAIN=local go test -v -count=3 -run 'TestOpen|TestDualPool|TestMigration|TestBackup|TestCheckConstraints' ./internal/store/...
  ```

#### Task `T1.2` — Two-Phase Non-ABA Leases, Pi Clock-Jump Safety, Suspended/Account Guards & Atomic Changer+Permit (`B5`, `B9`, `B15`, `O2`, `O3`, `O5`, `R4-2`, `R4-3`, `R4-5`, `R4-10`)
- **Depends on:** `T1.1`, `T1.4` (`store` invokes `policy.Evaluate` directly inside `PromoteToSaga` & `PrepareChangerAndPermit`, `R4-10`).
- **Parallel group:** M1-B (sequential merge into `internal/store`: `T1.1` → `T1.2` → `T1.3a1` → `T1.3a2` → `T1.3b`).
- **Files to create:**
  - `internal/store/leases.go`
  - `internal/store/clock_sync_linux.go` (`//go:build linux` — exports `NewSystemClockSyncChecker() ClockSyncChecker` via `unix.Adjtimex`, `R4-5`)
  - `internal/store/clock_sync_other.go` (`//go:build !linux` — exports `NewSystemClockSyncChecker() ClockSyncChecker` returning `synced=true`)
  - `internal/store/changer.go`
  - `internal/store/leases_test.go`
- **Exported Methods:**
  ```go
  func NewSystemClockSyncChecker() ClockSyncChecker // called by coord (R4-5)
  func (s *Store) ClaimPollLease(ctx context.Context, nodeID, watchID, clientClaimToken string, ttl time.Duration) (state.LeaseGrant, error)
  func (s *Store) ClaimResumeLease(ctx context.Context, nodeID, watchID, runID, clientClaimToken string, ttl time.Duration) (state.LeaseGrant, error)
  func (s *Store) RenewLease(ctx context.Context, nodeID, leaseID string, gen int64, ttl time.Duration) (state.LeaseGrant, error)
  // PromoteToSaga accepts IDs ONLY; coordinator derives RunRecord from DB watch + active policy + fresh observation (R4-3)!
  func (s *Store) PromoteToSaga(ctx context.Context, nodeID, clientClaimToken string, req state.PromoteToSagaReq, sagaTTL time.Duration) (state.LeaseGrant, state.RunRecord, error)
  func (s *Store) ReleasePollLease(ctx context.Context, nodeID, leaseID string, gen int64, idem *IdemMeta) (IdemReplay, error)
  func (s *Store) ForceReleaseLease(ctx context.Context, ownerID, watchID string, idem *IdemMeta) (IdemReplay, error)
  func (s *Store) SweepExpiredLeases(ctx context.Context) (orphanedRuns []string, err error)

  func (s *Store) PrepareChangerAndPermit(ctx context.Context, nodeID, leaseID string, gen int64, runID, obsID, targetSlotID, heldID string, idem *IdemMeta) (state.ChangerPrepResult, IdemReplay, error)
  func (s *Store) ConsumeDeletePermit(ctx context.Context, nodeID, leaseID string, gen int64, runID, permitID, heldID string, idem *IdemMeta) (domain.ConsumedPermit, IdemReplay, error)
  func (s *Store) ReleaseChangerOwn(ctx context.Context, nodeID, leaseID string, gen int64, runID, changerLeaseID string, idem *IdemMeta) (IdemReplay, error)
  func (s *Store) ForceReleaseChanger(ctx context.Context, ownerID, provider, accountID string, idem *IdemMeta) (IdemReplay, error)
  ```
- **Complete Lease, Quota & Changer Invariants (`R4-2`, `R4-3`, `R4-5`, `R5-2e`, `R5-3`, `R5-5b`, `R5-6`):**
  - **Row Creation & Token Clearing (`R5-6`):** Permanent `leases` row created inside `syncActivePolicyToTablesTx` (`generation=0`, `saga_completed_gen=-1`, `phase='idle'`, `claimed_at_ms=0`, `expires_at_ms=0`). Every lease exit transition (`CompleteRun`, `ReleasePollLease`, `OpenPause`, `RequestApproval`, `ForceReleaseLease`, `SweepExpiredLeases`, `RevokeExecutor`) clears `client_claim_token = NULL`.
  - **Retry-Dedupe Ordering (`R5-6`):** `ClaimPollLease`, `ClaimResumeLease`, and `PromoteToSaga` check retry dedupe `(holder_node_id == nodeID && client_claim_token == token && expires_at_ms > now_ms)` **BEFORE** the `phase=='idle'`/`phase=='polling'` CAS — returning the existing `LeaseGrant` (and existing `RunRecord` on `PromoteToSaga`) with **recomputed remaining `LeaseTTL = max(0, expires_at_ms - now_ms)`** WITHOUT re-anchoring `lastGrantOrRenewMono`!
  - **`RenewLease` & `ForceStopRun` Producer (`R4-2`, `R5-2e`):** CAS on `(lease_id, holder_node_id, generation, phase != 'idle', expires_at_ms > now_ms)`. When `phase == 'saga'` and `active.tightening_rev > run_policy.tightening_rev`, constructs `EvalInput` from active policy + active watch + DB run (`ActionIsDestruct=(run.RunKind==RunKindChange)`, `Gate=GateNone`, `FreshReadAge=0`, `HasChangerLease=true`, `HasDeletePermit=true`, `TargetBetter=true`) and verifies `watch.Enabled`, `run.TargetStartsAt.After(activeWatch.FloorAt)`, executor active & allows `(account, provider)`. If disallowed, **`RenewLease` does NOT extend `expires_at_ms`**, does NOT re-anchor `lastGrantOrRenewMono`, and returns `LeaseGrant{ForceStopRun: true, TighteningRev: active.tightening_rev}`! Otherwise updates `expires_at_ms = now_ms + ttl_ms`, `lease_ttl_ms = ttl_ms`, `lastGrantOrRenewMono[watchID] = s.mono.NowMono()`.
  - **`PromoteToSaga` Complete Derivation & Quota Checklist (`R4-3`, `R5-3`, `R5-6`, `R6-3`):** (1) Retry dedupe check; (2) CAS `phase=='polling' AND active_run_id IS NULL AND saga_completed_gen < generation`; (3) executor active + allows `(watch.AccountID, watch.Provider)` + `!watch.RequiresTakeover || executor.EnableTakeover` + policy ack matches `(active.version, active.hash)` (or `pending_ack_all`); (4) `watch.Enabled == 1 && watch.LifecycleState == 'watching'`; (5) blocking-run guard across BOTH `watch_id` AND `(provider, account_id)`; (6) for `book`/`change`: enforce `watch.GlobalQuotaCap` (when `> 0`) via `SELECT COUNT(*) FROM runs WHERE watch_id = ? AND status = 'booked' AND created_at_ms >= windowStartMS` over `watch.QuotaWindowKind` (`ErrQuotaExceeded`), load `observations(req.ObsID)` and verify `obs.watch_id == req.WatchID`, `obs.observed_at_ms >= leases.claimed_at_ms`, `now - obs.observed_at <= 30s`, `obs.verdict == ObserveOpenReservable && obs.gate_kind == GateNone`; **target & floor verification (`R6-3`):** look up `req.TargetSlotID` in `obs.slots_json` (absent → reject `ErrTargetSlotNotInObservation`), require `target.SlotID != "" && target.Reservable && target.StartsAt.UTC().After(watch.FloorAt.UTC())` (strict `>`, rejecting `<=` with `ErrTargetAtOrBeforeFloor`!), and derive `RunRecord` server-side (`Provider = watch.Provider`, `AccountID = watch.AccountID`, `TargetSlotID = target.SlotID`, `TargetStartsAt = target.StartsAt.UTC()`, `FloorAt = watch.FloorAt.UTC()`, `PolicyVersion = active.Version`, `PolicyHash = active.Hash`, `ObsID = req.ObsID`, `MaxTotalPauseMS = int64(activePol.MaxTotalPauseSeconds)*1000`); verify `policy.Evaluate(...)` returns `Allowed || RequiresAsk` (rejects `NOTIFY`/`AlertOnly`); for `book`: reject with `ErrDuplicateHeldStandDown` if any slot `h` in `obs.held_slots_json` satisfies **`h.EventKey == watch.TargetKey`** (`R6-3`); for `change`: verify `GlobalAllowChangeRisk && WatchAllowChangeRisk`, `req.HeldIDBefore` in `obs.held_slots_json`, and `domain.IsStrictlyBetter(target, held, watch.FloorAt)`; for `verify_only`: **`req.OrphanRunID` is REQUIRED** (must be an unresolved `orphaned` run on `watch_id` or same `(provider, account_id)`) and copies `target_slot_id`, `target_starts_at_ms`, `floor_at_ms`, `policy_version`, `policy_hash`, `max_total_pause_ms` directly from that orphan run!
  - **`ClaimResumeLease` Exact Eligibility (`R4-3`, `R5-3`):** Checks retry dedupe BEFORE CAS; enforces `ClockSyncChecker`, `watch.Enabled==1 && watch.LifecycleState=='watching'`, no other blocking run on `(provider, account_id)`, executor active + account/provider + exact policy ack. For `awaiting_approval`: queries latest `approvals` (`ORDER BY requested_at_ms DESC LIMIT 1`), requires `status=='approved' && consumed_at_ms IS NULL && expires_at_ms > now_ms && target_hash == expectedPreimageHash(run, activeWatch)` (binding `EffectiveFloorAtUTC`/`EffectiveMode`, NOT `PolicyVersion`!), and atomically sets `approvals.consumed_at_ms = now_ms` (single-use!). For `needs_human`: queries latest `pauses` (`ORDER BY created_at_ms DESC LIMIT 1`), requires `status=='resumed_by_owner' && run.total_paused_ms < run.max_total_pause_ms && executor.enable_takeover == 1`.
  - **`ForceReleaseLease` / `SweepExpiredLeases` (`R4-5`):** `ForceReleaseLease` bypasses `ClockSyncChecker`, sets eligible `active_run` → `cancelled_by_owner` + `retain_until_ms`, bumps `generation++`, clears `client_claim_token=NULL`, writes `audit_log` with `retain_until_ms`. `SweepExpiredLeases` checks `ClockSyncChecker`, dual-clock (`wall_now >= expires_at_ms` AND `s.mono.NowMono() - anchorMono >= lease_ttl` using `s.processStartMono` restart grace), transitions eligible `active_run` → `orphaned` + enqueues `orphan:<run_id>` `NOTICE` outbox, resets lease to `idle` clearing `client_claim_token=NULL`.
  - **Changer & Permit Invariants (`R5-5b`):** `PrepareChangerAndPermit` verifies active saga lease `(lease_id, gen, nodeID, active_run_id == runID)`, `run.RunKind == RunKindChange`, `obs` belongs to `run.WatchID` with age `<= 15s`, `heldID == run.HeldIDBefore` present in `obs.held_slots_json`, `targetSlotID == run.TargetSlotID` present in `obs.slots_json`, `IsStrictlyBetter(target, held, watch.FloorAt)`, `policy.Evaluate` allows destructive change, and atomically inserts `changer_leases(provider, account_id)` + `delete_permits(provider, account_id, held_id)` (`UNIQUE` conflict → `ErrChangerLeaseHeld` / `ErrDeletePermitAlreadyIssued`). `ConsumeDeletePermit` verifies active saga lease + `changer_leases.holder_run_id == runID` + `delete_permits(permit_id, run_id, held_id, status=='issued')`, sets `status='consumed', consumed_at_ms=now_ms`, returns `domain.ConsumedPermit`. `ReleaseChangerOwn` verifies active saga lease + `changer_leases(lease_id, holder_run_id == runID)` and deletes row; `ForceReleaseChanger` deletes `changer_leases(provider, account_id)` and writes `audit_log` with `retain_until_ms`.
  - **Required tests (`R5-2e`, `R5-3`, `R5-5b`, `R5-6`, `R6-3`):** `TestClockForwardJumpBlocksPrematureTakeover`, `TestClockBackwardJumpSafe`, `TestRestartGraceFullTTL`, `TestUnsyncedNTPBlocksClaim`, `TestLeaseClaimRetryReturnsRemainingTTLNotFullTTL`, `TestPromoteRetryDedupeReturnsExistingRunAndRemainingTTL`, `TestUnuploadedOrphanBlocksNewMutatingSagaUntilVerifyOnly`, `TestPromoteBlockedBySuspendedRunOnSameAccount`, `TestPromoteRejectsStaleOrWrongWatchObs`, `TestPromoteRejectsTargetAtOrBeforeFloor`, `TestPromoteRejectsTargetAbsentFromObservation`, `TestGlobalWatchQuotaEnforcedAtPromote`, `TestClaimResumeConsumesApprovalOnceAndRechecksPreimage`, `TestTighteningSetsForceStopRunOnRenew`, `TestChangerPrepareConsumeReleaseAtomicity`.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/store/...
  GOTOOLCHAIN=local go test -v -count=1 -run 'Test.*Lease|Test.*Clock|Test.*Orphan|Test.*Promote|Test.*Resume|Test.*Tightening|Test.*Changer|Test.*Permit' ./internal/store/...
  ```

#### Task `T1.3a1` — Store: Policy Activation Sync, Ack-All, Single-Authority Executors, Versioned Watches & Observations/Outbox (`B11`, `N2`, `N3`, `R4-2`, `R4-5`, `R4-10`)
- **Depends on:** `T1.1`, `T1.2`, `T1.4` (calls `policy.ClassifyDiff` directly inside `ApplyPolicy`/`UpsertWatch`, `R4-10`).
- **Parallel group:** M1-B1.
- **Files to create:**
  - `internal/store/policy_watches.go`
  - `internal/store/policy_watches_test.go`
- **Exported Methods & Simplified Activation-Sync Invariants (`R4-2`, `R4-5`, `R5-1`, `R5-2`, `R5-5a`, `R5-5d`):**
  - `GetActivePolicy(ctx) (version int64, pol *domain.PolicySpec, hash string, tighteningRev int64, err error)`
  - `BootstrapPolicyIfEmpty(ctx, pol *domain.PolicySpec) error` *(caller `hash` param DELETED per `R5-1`: calls `domain.ApplyPolicyDefaults(pol)` → `pol.Validate()` → `pol.CanonicalHash()` internally; inserts `version=1, status='active'` + calls `syncActivePolicyToTablesTx` ONLY when `policies` is empty).*
  - **Internal `syncActivePolicyToTablesTx(tx, pol, nowMS)` (`R4-2`, `R4-5`, `R5-3`, `R5-5a`, `R6-1`):** called **ONLY when a policy row becomes `status='active'`** (NEVER while `pending_ack_all`!). Atomically reconciles:
    - `watches` **(STRICT ORDER: removals/disables BEFORE upserts so `idx_watches_enabled_target` allows watch rename & remove-then-re-add under a new `watch_id` cleanly!, `R6-1`):**
      1. First, for every watch row in DB whose `watch_id` is NOT in `pol.Watches` (or whose `enabled == false` in `pol.Watches`), **NEVER delete the `watches` row** (preserves FKs + permanent lease generation): set `enabled = 0, lifecycle_state = 'paused'` (for removed watches) or `enabled = 0` (for explicitly disabled watches).
      2. Second, upsert every watch in `pol.Watches` (preserving `lifecycle_state` & `booked_held_id`, creating permanent `leases` rows with `expires_at_ms=0, claimed_at_ms=0` for new `watch_id`s, and **forbidding `(provider, account_id, target_key)` mutation on an existing `watch_id` while any non-terminal/unresolved run exists on that `watch_id`** with `ErrWatchIdentityLockedByActiveRun`, `R5-3`).
    - `executors`: upserts active executors (**explicit resurrection rule, `R6-2`:** if a later `ApplyPolicy` explicitly lists a previously `revoked` `node_id`, sync re-activates `status='active', revoked_at_ms=NULL` and deletes its stale `node_policy_acks` row so it must explicitly re-ack the new active policy before claiming leases; enforces `principal_id` unique); marks removed executors `revoked` + orphans eligible active sagas + releases leases with `generation++, client_claim_token=NULL`.
  - **Simplified Pending-Policy Lifecycle (`R5-2a` — zero stale pending overwrite!):**
    - `ApplyPolicy(ctx, ownerID string, pol *domain.PolicySpec, idem *IdemMeta) (newVersion int64, status string, replay IdemReplay, err error)` *(caller `hash` param DELETED per `R5-1`; store runs `ApplyPolicyDefaults` → `Validate()` → `CanonicalHash()` internally!)*: computes `diff := policy.ClassifyDiff(activePol, pol)`; rejects mixed `IsTightening && FloorLowered` (`ErrPolicyMixedTightenAndFloorLower`); if `FloorLowered`:
      - If 0 `executors(status='active')` exist → marks any existing `pending_ack_all` AND prior `active` `status='superseded'`, activates immediately + calls `syncActivePolicyToTablesTx`!
      - Otherwise → marks any existing `pending_ack_all` row `status='superseded'` first (never violates unique partial index!), then inserts new `status='pending_ack_all'` (does NOT touch `watches`/`executors` until ack-all!).
    - Otherwise (immediate activation: tightening, loosening, or mixed tightening+loosening without `FloorLowered`): marks any existing `pending_ack_all` row `status='superseded'` AND prior `active` row `status='superseded'`, increments `tightening_rev` iff `diff.IsTightening`, inserts `status='active'`, calls `syncActivePolicyToTablesTx`, writes `audit_log` with `retain_until_ms`!
  - `RegisterExecutor(ctx, ownerID string, ep domain.ExecutorPolicy, idem *IdemMeta)` derives new `PolicySpec` from current active policy and routes through `ApplyPolicy` immediate activation (**superseding any stale `pending_ack_all`**, so a newly registered executor can NEVER be revoked by an old pending snapshot!).
  - **`RevokeExecutor(ctx, ownerID, nodeID string, idem *IdemMeta)` (`R5-2a`, `R6-2` — ZERO in-place `policies` mutation!):** inside ONE `BEGIN IMMEDIATE` tx:
    1. Marks `executors.status='revoked', revoked_at_ms=now_ms`, orphans eligible active sagas of `nodeID`, releases its leases (`generation++, client_claim_token=NULL`), and deletes `node_policy_acks` for `nodeID`.
    2. Builds `newActivePol` = active policy with `nodeID` removed from `Executors`, computes `newActiveHash := newActivePol.CanonicalHash()`, marks prior `active` `status='superseded'`, inserts a **new immutable `active` row** (`version = max_version + 1`, `hash = newActiveHash`, `is_tightening = 1`, `tightening_rev = old.tightening_rev + 1`), and carries forward remaining active executors' `node_policy_acks` rows matching `(old_active_ver, old_active_hash)` → `(new_active_ver, newActiveHash)`.
    3. If a `pending_ack_all` policy existed: builds `newPendingPol` = old pending policy with `nodeID` removed from `Executors`, computes `newPendingHash := newPendingPol.CanonicalHash()`, marks old `pending_ack_all` `status='superseded'`, inserts a **new immutable `pending_ack_all` row** (`version = new_active_ver + 1`, `hash = newPendingHash`, `floor_lowered = 1`, `tightening_rev = new_active.tightening_rev`), carries forward remaining active executors' `node_policy_acks` rows matching `(old_pending_ver, old_pending_hash)` → `(new_pending_ver, newPendingHash)`, AND if ALL remaining `executors(status='active')` have now acked `(new_pending_ver, newPendingHash)` (including 0 remaining active executors), promotes `new_pending` → `active` (superseding `new_active`) and calls `syncActivePolicyToTablesTx` in the same tx!
    4. Writes `audit_log` with `retain_until_ms`. *(Invariant: NO `policies` row's `body_json` or `hash` is ever mutated in place; `CanonicalHash(GetExecSync.ActivePolicy) == ActivePolicyHash` and `CanonicalHash(GetExecSync.PendingPolicy) == PendingPolicyHash` ALWAYS hold!)*
  - `RecordPolicyAck(ctx, nodeID string, version int64, hash string, idem *IdemMeta)` (`R5-2d`): MUST match `(version, hash)` of either `status='active'` OR `status='pending_ack_all'` (`400 ErrUnknownPolicyVersionHash`) AND `version >= existing node_policy_acks.policy_version` (never regresses!). Upserts `node_policy_acks`; if matching `pending_ack_all` and ALL `executors(status='active')` have acked `(pending.version, pending.hash)`, promotes `pending_ack_all` → `active` + calls `syncActivePolicyToTablesTx` in the same tx!
  - `GetExecSync(ctx, nodeID string) (state.ExecSyncSnapshot, error)` (populates `SelfNodeID = nodeID`, `ActivePolicy`, full `PendingPolicy`, `TighteningRev`, own `Self*` limits, active `Watches`, `ResumableRuns`, `UnresolvedOrphans`, `CacheEntries`).
  - `UpsertWatch(ctx, ownerID string, w domain.WatchSpec, idem *IdemMeta)` (routes through `ApplyPolicy` in ONE tx). `SetWatchEnabled(ctx, ownerID, watchID string, enabled bool, idem *IdemMeta)` (`R5-5a`: implements `POST /v1/watches/pause` → versioned tightening `enabled=0, lifecycle_state='paused'` triggering `ForceStopRun`; `POST /v1/watches/resume` → versioned loosening `enabled=1, lifecycle_state='watching'` from `paused`/`stand_down`, rejecting `booked` with `409 ErrWatchAlreadyBooked`!). `ListWatches(ctx, allowedAccounts []string)`.
  - `RecordObservationAndOutbox(ctx, nodeID, leaseID string, gen int64, obs state.ObservationInput, idem *IdemMeta) (state.ObservationAck, IdemReplay, error)` (sets `observations.retain_until_ms = now + ObservationsDays`, `outbox.retain_payload_until_ms` & `retain_dedupe_until_ms`; duplicate-held = any slot `h` in `obs.HeldSlots` where **`h.EventKey == watch.TargetKey`** (`R6-3`) while `!effective_allow_change` → sets `watches.lifecycle_state='stand_down'` + `NOTICE` outbox; enqueues `NOTICE` drift outbox on `ObserveMaybeSiteChanged`).
  - **Explicit Outbox Dedupe-Key Formulas (`R5-5d` — zero accidental collisions):** `obs:<watch_id>:<verdict>:<raw_hash>`, `booked:<watch_id>:<run_id>`, `drift:<watch_id>:<run_or_obs_id>:<kind>`, `approval:<approval_id>`, `pause:<pause_id>`, `orphan:<run_id>`, `dupheld:<watch_id>:<held_id>`, `changer_alert:<provider>:<account_id>:<yyyy-mm-dd_utc>`.
  - `ClaimPendingOutbox`, `MarkOutboxSent`, `MarkOutboxRetryOrDeadLetter`, `CountPendingOutbox`.
  - **Required tests (`R5-1`, `R5-2`, `R5-5a`, `R5-5d`, `R6-1`, `R6-2`):** `TestFloorLowerViaUpsertNotEffectiveBeforeAckAll`, `TestPolicyRollbackSameHashNewVersion`, `TestRegisterThenAckAllDoesNotRevokeNewExecutor`, `TestRevokeExecutorPreservesCanonicalHashAndAutoPromotesPending`, `TestRevokeOrphansSagaAndAutoPromotesPendingAckAll`, `TestRenameWatchIDActivatesAfterAckAllAndSyncs`, `TestRemoveThenReAddSameTargetNewWatchIDSyncs`, `TestAckRejectsWrongHashAndRegression`, `TestWatchPauseStopsSagaAndRemovedWatchPreservesFK`, `TestDuplicateHeldStandDown`, `TestOutboxDedupeKeysNoFalseCollision`.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/store/...
  GOTOOLCHAIN=local go test -v -count=1 -run 'TestPolicy|TestFloorLower|TestRevoke|TestExecutor|TestWatch|TestDuplicateHeld|TestObservation' ./internal/store/...
  ```

#### Task `T1.3a2` — Store: Runs, Steps/Attempts, Run-Capped Pauses, Orphan Resolution, Owner-Clear & Historical Reconcile (`B2`, `B12`, `N7`, `N8`, `R4-4`, `R4-7`)
- **Depends on:** `T1.1`, `T1.2`, `T1.3a1`.
- **Parallel group:** M1-B2.
- **Files to create:**
  - `internal/store/runs_pauses.go`
  - `internal/store/reconcile.go`
  - `internal/store/runs_pauses_test.go`
- **Exported Methods & Exact Transition Tables (`R4-4`, `R4-7`, `R5-4`, `R5-7`):**
  - `RecordStepIntent(ctx, nodeID string, req state.StepIntentReq, idem *IdemMeta) (IdemReplay, error)`: rejects `idempotency_class != 'read'` on `verify_only`; **for `idempotency_class == 'once'`, rejects `attempt_no > 1` OR duplicate `(run_id, step_key)` (`ErrOnceStepNoRetry`, `R5-4`!)**; enforces per-step tier monotonicity on `run_steps.current_tier` + updates display-only `runs.max_tier_reached`.
  - `RecordStepAttempt(ctx, nodeID string, req state.StepAttemptReq, idem *IdemMeta) (IdemReplay, error)`: requires matching `(run_id, seq)` intent; rejects conflicting duplicate `(step_id, attempt_no)` (`409`); updates `run_steps.status` (`ambiguous` if `req.Ambiguous`, `partial_effects` if mutating failure with `PostFingerprint != PreFingerprint`, `succeeded` if `Failure==FailureNone && Gate==GateNone`, else `failed`); **applies partial-effects (`replay_forbidden=1, status='partial_effects_blocked'` + `LOUD` outbox) ONLY to mutating classes (`idempotent_write`, `once`), NEVER `read` (`R5-4`)**!
  - **`CompleteRun` Exact Transition Table (`R5-4` — NEVER terminalizes ambiguous `once`!):**
    - Signature: `CompleteRun(ctx, nodeID, leaseID string, gen int64, runID string, status domain.RunStatus, verify *state.VerifyResult, failure domain.FailureKind, idem *IdemMeta) (IdemReplay, error)`.
    - Precondition: active saga lease `(lease_id, gen, nodeID, active_run_id == runID)` AND `run.status IN ('running','verifying')`.
    - Computes `hasUnresolvedOnce := EXISTS (SELECT 1 FROM run_steps WHERE run_id=? AND idempotency_class='once' AND status IN ('intent_dispatched','ambiguous'))`. **If `hasUnresolvedOnce` is true, `status == StatusFailed` and `status == StatusVerifiedClear` are REJECTED with `ErrUnresolvedOnceMustVerifyOrHuman`!** (Caller must complete via `StatusBooked` with `verify`, `StatusPartialEffectsBlocked`, `StatusChangeSlotLostNeedsHuman`, or call `OpenPause` → `StatusNeedsHuman`!).
    - Allowed targets by `run.RunKind`:
      - `book`: `{booked (verify != nil && Verified && ObservedSlotID == TargetSlotID), failed (!hasUnresolvedOnce), partial_effects_blocked}`.
      - `change`: `{booked (same verify), failed (!hasUnresolvedOnce), partial_effects_blocked, change_slot_lost_needs_human (sets watch stand_down + LOUD outbox, keeps changer lease!)}`.
      - `verify_only`: `{booked (verify != nil && Verified && ObservedSlotID == TargetSlotID → links unresolved orphans on watch_id + sets retain_until_ms + booked outbox), verified_clear (verify != nil → links unresolved orphans + sets retain_until_ms; if Verified && ObservedSlotID != TargetSlotID → watch stand_down + NOTICE outbox; else watch watching), failed (does NOT link/resolve orphans!)}`.
      - Forbidden targets on `CompleteRun`: `verified_clear` (for `book`/`change`), `cancelled_by_owner`, `orphaned`, `expired`, `awaiting_approval`, `needs_human`, `pending`, `running`, `verifying`.
    - Side effects: sets `runs.retain_until_ms = now + RunsDays` iff `status.IsTerminalForRetention()`; burns `leases.saga_completed_gen = generation` and resets `phase='idle', holder_node_id=NULL, active_run_id=NULL, client_claim_token=NULL, expires_at_ms=0`.
  - `OwnerClearRun(ctx, ownerID, runID, reasonCode string, resumeWatch bool, idem *IdemMeta) (IdemReplay, error)` (`R4-4`: transitions `orphaned`/`partial_effects_blocked`/`change_slot_lost_needs_human` → `status='cancelled_by_owner'`, `orphan_cleared_by_owner=ownerID`, `retain_until_ms = now + RunsDays`; sets any `intent_dispatched`/`ambiguous` steps on `run_id` → `'failed'`; optionally sets `stand_down` watch → `'watching'`; writes `audit_log` with `retain_until_ms`).
  - **`ReconcileHistoricalRun` Exact State Machine (`R4-7`, `R5-7`):**
    - Signature: `ReconcileHistoricalRun(ctx, nodeID string, req state.ReconcileBatchReq, idem *IdemMeta) (state.ReconcileBatchResp, IdemReplay, error)`.
    - Verifies `runs(run_id, lease_id, lease_generation, executor_node_id == nodeID)` + in-tx executor active & account binding (no unexpired lease required!).
    - Intents: `INSERT OR IGNORE`; conflicting `params_json`/`step_key` on existing `(run_id, seq)` → `409 ErrReconcileConflict`.
    - Attempts: require matching intent in DB or batch (`400 ErrAttemptWithoutIntent`), require monotonic `attempt_no` without gaps (`400`), reject conflicting duplicate `(step_id, attempt_no)` (`409`); derives `run_steps.status` & `runs.replay_forbidden` identically to `RecordStepAttempt` (unconfirmed `once` intents set `run_steps.status='ambiguous'`).
    - **`FinalStatus` Table (monotonic — if DB `run.status.IsTerminalForRetention()` already true, skips status update and keeps steps/budgets idempotent):**
      - `""` (partial batch): leaves `run.status` unchanged (unless mutating partial-effects observed → `partial_effects_blocked`).
      - `booked`: requires `Verify != nil && Verify.Verified && Verify.ObservedSlotID == run.TargetSlotID` (`400` mismatch). If watch already has a non-empty `booked_held_id != Verify.HeldID` (regardless of whether watch is `booked`, `stand_down`, or `watching`!), sets `DuplicateBooked=true`, `watches.lifecycle_state='stand_down'` + `LOUD` outbox; otherwise sets `watches.lifecycle_state='booked', booked_held_id=Verify.HeldID` + `booked` outbox + `runs.retain_until_ms`.
      - `verified_clear` (`verify_only` only, `!hasUnresolvedOnce`): links orphans & updates watch per `CompleteRun`.
      - `needs_human` / `partial_effects_blocked` / `change_slot_lost_needs_human`: transitions run + sets watch `stand_down` + enqueues `LOUD` outbox (does NOT set `retain_until_ms`).
      - `failed`: if `hasUnresolvedOnce` is true, **UPGRADES target to `StatusOrphaned`** + `orphan:<run_id>` `NOTICE` outbox (NEVER silently terminalizes an ambiguous `once` step!); else sets `StatusFailed` + `retain_until_ms`.
    - `BudgetUsages`: verifies `budget_ledger.run_id == req.RunID`; if entry is already `reconciled`, skips idempotently; if `reserved`, reconciles with token/min floor; if `expired_assumed_full`, sets `actual_micros = max(reserved_micros, effective_cost)` (never reduces below reserved!).
  - `OpenPause(ctx, nodeID, leaseID string, gen int64, req state.PauseOpenInput, idem *IdemMeta) (state.PauseRecord, IdemReplay, error)` (allowed even when `hasUnresolvedOnce == true`; sets `pauses.retain_until_ms = now + RunsDays`, caps `hard_deadline_ms` by remaining run pause budget, burns `saga_completed_gen`, resets lease to `idle` clearing `client_claim_token=NULL`, enqueues `pause:<pause_id>` `LOUD` outbox), `PollPause`, `ExpireOverduePauses`.
  - **Required tests (`R4-4`, `R4-7`, `R5-4`, `R5-7`):** `TestOrphanResolutionMatrix`, `TestCompleteRunForbidsFailedWithAmbiguousOnce`, `TestVerifyOnlyFailedDoesNotUnblockOrphan`, `TestRecordStepIntentForbidsSecondOnceAttempt`, `TestReconcileFinalStatusTableAndAmbiguousOnceUpgrade`, `TestReconcileMonotonicityAndExpiredBudgetFloor`.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/store/...
  GOTOOLCHAIN=local go test -v -count=1 -run 'TestRuns|TestPauses|TestOrphanResolution|TestReconcile|TestOwnerClear' ./internal/store/...
  ```

#### Task `T1.3b` — Store: Approvals (CAS), Assistance Tokens, Composable Idempotency, Budgets, Per-Account Cache, FK-Safe Retention & `storeclient` (`B4`, `B12`, `B14`, `B18`, `N6`, `R4-6`, `R4-8`, `R4-9`, `R4-10`)
- **Depends on:** `T1.1`, `T1.2`, `T1.3a1`, `T1.3a2`.
- **Parallel group:** M1-C.
- **Files to create:**
  - `internal/store/approvals_tokens.go`
  - `internal/store/budgets_cache.go`
  - `internal/store/retention.go`
  - `internal/store/budgets_cache_test.go`
  - `internal/state/storeclient/client.go`
- **Explicit Exported Signatures (`R5-5c` — Zero Ambiguity for Executor):**
  ```go
  // approvals_tokens.go
  func (s *Store) RequestApproval(ctx context.Context, nodeID, leaseID string, gen int64, req state.ApprovalRequestInput, idem *IdemMeta) (state.ApprovalRecord, IdemReplay, error)
  func (s *Store) GetApproval(ctx context.Context, approvalID string) (state.ApprovalRecord, error)
  func (s *Store) DecideApproval(ctx context.Context, ownerID, approvalID string, approve bool, reason string, idem *IdemMeta) (state.ApprovalRecord, IdemReplay, error)
  func (s *Store) ExpireApprovals(ctx context.Context) (int, error)
  func (s *Store) IssueAssistanceToken(ctx context.Context, ownerID, pauseID string) (rawToken string, expiresAt time.Time, err error) // Cacheable=false!
  func (s *Store) ConsumeAssistanceTokenAndResumePause(ctx context.Context, ownerID, pauseID, rawToken string) (state.PauseRecord, error) // Cacheable=false!

  // budgets_cache.go
  func (s *Store) ReserveBudget(ctx context.Context, nodeID, leaseID string, gen int64, runID string, idem *IdemMeta) (state.BudgetReservation, IdemReplay, error)
  func (s *Store) ReconcileBudget(ctx context.Context, nodeID, leaseID string, gen int64, entryID string, usage state.AgentUsageInput, idem *IdemMeta) (IdemReplay, error)
  func (s *Store) ExpireBudgetReservations(ctx context.Context) (int, error)
  func (s *Store) LookupBoundCache(ctx context.Context, nodeID, leaseID string, gen int64, watchID, provider, accountID, actionKey, paramsHash, targetHash string) (*state.CacheEntry, bool, error)
  func (s *Store) ProposeCompileDown(ctx context.Context, nodeID, runID string, stepSeq int, actionKey string, recipe state.CompileRecipe, idem *IdemMeta) (approvalID string, replay IdemReplay, err error)
  func (s *Store) ApproveAndCommitCompile(ctx context.Context, ownerID, approvalID string, approve bool, reason string, idem *IdemMeta) (state.ApprovalRecord, IdemReplay, error)

  // retention.go
  type RetentionReport struct { IdemDeleted, ObsDeleted, BudgetsDeleted, RunsDeleted, OutboxScrubbed, OutboxDeleted, AuditDeleted int }
  func (s *Store) RunRetention(ctx context.Context, batchLimit int) (RetentionReport, error) // default batchLimit=200 if <=0
  ```
- **Exact Invariants & Formulas (`R4-6`, `R4-8`, `R4-9`, `R5-5c`, `R5-6`, `R5-8`):**
  - **Composable Idempotency (`R4-6`, `R5-6`):** Every mutating method uses `writeTxIdempotent[T]` (defined in `T1.1`): inside ONE `BEGIN IMMEDIATE` tx, `authzCheck(tx)` re-reads `executors(status, accounts_json)` for executors (revoked or narrowed account ALWAYS gets `403`, even on replay!), then checks `idempotency_keys` (unmarshaling `response_json` directly into `T` on match; `409` on `RequestHash` mismatch), then executes `mutate(tx)` and saves `idempotency_keys` (`expires_at_ms = now + retCfg.IdempotencyHours`) if `Cacheable`.
  - **Approvals & Tokens (`R4-9`, `R5-3`, `R5-5c`):** `RequestApproval` rejects duplicate `pending` approval on the same `run_id`, verifies `ask_book` ↔ `RunKindBook` & `ask_change` ↔ `RunKindChange`, reads target/held/floor/mode from DB `runs` + active `watches`, computes `ApprovalPreimage` (binding `EffectiveFloorAtUTC`/`EffectiveMode`), sets `expires_at_ms = now + ttlCfg.ApprovalTTL`, `retain_until_ms = now + ApprovalsDays`, burns `saga_completed_gen`, resets lease to `idle` clearing `client_claim_token=NULL`, enqueues `approval:<approval_id>` outbox. `GetApproval` populates `Recipe` & `CarriedGates` for `compile_down`. `DecideApproval` rejects `kind == 'compile_down'` (`ErrUseCompileApproveEndpoint`) with CAS `status='pending' AND expires_at_ms > now_ms` + writes `audit_log` (`retain_until_ms`). `IssueAssistanceToken` expires any prior unused tokens on `pause_id`, hashes 32-byte random token with SHA-256, sets `expires_at_ms = now + ttlCfg.TokenTTL`, `retain_until_ms = now + TokensDays`, returns raw token once. `ConsumeAssistanceTokenAndResumePause` verifies unused/unexpired hash + `pause.status == 'open'`, marks token used, marks pause `resumed_by_owner`, accumulates `runs.total_paused_ms`, records single coordinator `ObserveHumanWait`, writes `audit_log`.
  - **Budgets (`R4-9`, `R5-5c`):** `ReserveBudget` derives `scope = run.Provider` (fallback `"default"`; fail closed `ErrBudgetPolicyMissing` if neither exists!), `window_key` (`now.UTC().Format("2006-01-02")` for `"utc_day"`, `"2006-01-02T15"` for `"utc_hour"`), computes `used := SELECT COALESCE(SUM(COALESCE(actual_micros, reserved_micros)), 0) FROM budget_ledger WHERE scope=? AND window_key=?` and checks overflow-safe `used > bp.CapMicros - bp.DefaultReserveMicros` (`ErrBudgetExceeded`), sets `expires_at_ms = now + ttlCfg.BudgetReserveTTL`, `retain_until_ms = now + RunsDays`. `ReconcileBudget` rejects negative `InputTokens`/`OutputTokens`/`CostMicros` (`400`), returns `ErrBudgetAlreadyReconciled` if `status == 'reconciled'`, computes `token_floor = ceil(InputTokens * InputTokenMicrosPer1K / 1000) + ceil(OutputTokens * OutputTokenMicrosPer1K / 1000)` and `effective_cost = max(usage.CostMicros, token_floor, bp.MinCostFloorMicros)` (for `expired_assumed_full`, floors at `max(reserved_micros, effective_cost)`).
  - **Per-Account Cache (`R4-9`, `R5-5c`):** `LookupBoundCache` filters by `account_id = watch.account_id`. `ProposeCompileDown` verifies `runs.verified_at_ms IS NOT NULL && runs.status == 'booked'`, `run_steps(run_id, step_seq).current_tier == 'agent_step'`, recomputes & verifies `recipe.RecipeHash`, **rejects any `RecipeAction` targeting a destructive/payment endpoint or empty `Steps`** (`ErrUnsafeCompileRecipe`), derives `params_hash`/`target_hash` from DB, unions `pauses.gate_kind` with `domain.MandatoryHumanGates`, stores `recipe_json` + `carried_gates_json` + `preimage_json` on `approvals`. `ApproveAndCommitCompile` atomically CAS-approves & upserts `observe_act_cache` on `(provider, account_id, action_key, params_hash, target_hash)` + writes `audit_log`!
  - **FK-Safe Retention (`R4-8`, `R5-8`):** `RunRetention(ctx, batchLimit int)` caps **every step independently at `batchLimit`** (default 200) in strict FK order:
    1. `DELETE FROM idempotency_keys WHERE rowid IN (SELECT rowid FROM idempotency_keys WHERE expires_at_ms <= now LIMIT ?)`.
    2. **Observations FK fix (`R5-8`):** `DELETE FROM observations WHERE obs_id IN (SELECT obs_id FROM observations WHERE retain_until_ms <= now AND obs_id NOT IN (SELECT obs_id FROM runs WHERE obs_id IS NOT NULL) LIMIT ?)` *(never deletes a day-14 observation still referenced by a day-30 run; cleaned automatically on next tick after run deletion!)*.
    3. `DELETE FROM budget_ledger WHERE entry_id IN (SELECT entry_id FROM budget_ledger WHERE status != 'reserved' AND retain_until_ms <= now LIMIT ?)`.
    4. `eligible_runs` (`LIMIT batchLimit`): `retain_until_ms IS NOT NULL AND retain_until_ms <= now` AND (`status IN ('booked','verified_clear','failed','cancelled_by_owner','expired')` OR (`status = 'orphaned' AND (orphan_resolved_by_run_id IS NOT NULL OR orphan_cleared_by_owner IS NOT NULL)`)) AND NOT in `changer_leases.holder_run_id`, `delete_permits.run_id`, `observe_act_cache`-pinned `approvals.run_id`, or `orphan_resolved_by_run_id` of an un-deleted orphan. Clears self-FK `UPDATE runs SET orphan_resolved_by_run_id = NULL WHERE run_id IN (eligible_runs)`, deletes scoped to `eligible_runs`: `step_attempts` → `run_steps` → `assistance_tokens` → `pauses` → unpinned `approvals` → `runs`. Also deletes up to `batchLimit` expired standalone `assistance_tokens`/`pauses`/unpinned `approvals` past `retain_until_ms` on already-deleted or terminal runs.
    5. `outbox`: scrubs `payload_json = '{}'` **ONLY where `status != 'pending' AND retain_payload_until_ms <= now`** (`LIMIT batchLimit`); deletes where `status != 'pending' AND retain_dedupe_until_ms <= now` (`LIMIT batchLimit`).
    6. `audit_log`: every audit writer sets `retain_until_ms = now + max(AuditMinFloorDays, 30)*86400*1000`, AND `RunRetention` deletes `WHERE retain_until_ms <= now AND created_at_ms <= now - 30*86400*1000 LIMIT ?`.
    - **Immortal Small Control-Plane Tables (`R5-8`, intentionally NOT pruned):** `schema_migrations`, `policies`, `node_policy_acks`, `executors`, `watches`, `leases`, `watchdog_cursors`, `changer_leases`, `delete_permits`, `observe_act_cache` (+ pinned `approvals` & their parent `runs`).
  - **`storeclient` Constructor (`R4-10`):** `func New(st *store.Store, nodeID string, pollTTL, sagaTTL time.Duration) *Client` — implements `state.Client`, minting per-call UUIDv4 `clientClaimToken` for lease grants and passing `idem == nil` (in-process coordinator/test use).
  - **Required tests (`R4-8`, `R4-9`, `R5-5c`, `R5-6`, `R5-8`):** `TestRunRetentionFKSafeWithForeignKeysOn`, `TestRetentionDay14ObservationReferencedByDay30RunNoFKError`, `TestCacheAccountIsolationAndCompileApprovalRecipeExposed`, `TestWriteTxIdempotentGenericReplayAndRevokeInTx`, `TestIdempotencyReplayAfterLeaseReleaseSucceeds`, `TestBudgetCapOverflowAndFallbackDefault`.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/store/... ./internal/state/storeclient/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/store/... ./internal/state/storeclient/...
  ```

#### Task `T1.4` — Pure Policy Evaluator, Complete `ClassifyDiff` Taxonomy & Partition Matrix (`B10`, `B11`, `O4`, `O5`, `R4-2`)
- **Depends on:** `T0.1c`.
- **Parallel group:** M1-A (parallel with `T1.1`!).
- **Files to create:**
  - `internal/policy/engine.go`
  - `internal/policy/diff.go`
  - `internal/policy/partition.go`
  - `internal/policy/policy_test.go`
- **Exported Signatures (imports ONLY `internal/domain` — zero `config`/TOML!):**
  ```go
  package policy

  // EvalInput is constructed EXCLUSIVELY on the coordinator from store records (O5).
  type EvalInput struct {
      Now                   time.Time
      WatchMode             domain.PolicyMode
      AlertOnly             bool
      Terms                 domain.TermsRecord
      ActionIsDestruct      bool
      GlobalAllowChangeRisk bool // hard kill-switch (R3-6)
      WatchAllowChangeRisk  bool // effective = GlobalAllowChangeRisk && WatchAllowChangeRisk
      HasChangerLease       bool // from coordinator changer_leases table
      HasDeletePermit       bool // from coordinator delete_permits table
      TargetBetter          bool // computed via domain.IsStrictlyBetter from coordinator observations
      FreshReadAge          time.Duration
      Gate                  domain.GateKind
  }
  type Decision struct {
      EffectiveMode domain.PolicyMode
      Allowed       bool
      RequiresHuman bool
      RequiresAsk   bool
      Reason        domain.FailureKind
  }
  func Evaluate(in EvalInput) Decision

  type DiffResult struct {
      IsTightening bool // immediate active + tightening_rev++
      IsLoosening  bool // immediate active, new runs only
      FloorLowered bool // pending_ack_all until all active executors ack
  }
  func ClassifyDiff(oldPol, newPol *domain.PolicySpec) DiffResult

  type PartitionInput struct {
      ActionIsDestruct      bool
      HasActiveSagaLease    bool
      BeforeLocalHardFence  bool          // monotonic time.Now() < mono_send + lease_ttl - drift - safety (O4!)
      MonoElapsedSinceAck   time.Duration // monotonic elapsed since coordinator-anchored ack (O4/B10!)
      EstCoordNow           time.Time     // last_coord_now + mono_elapsed
      PartitionTTL          time.Duration
      LastAckedPolicy       *domain.PolicySpec
      WatchID               string
      HeldReReadFresh       bool
      LocalQuotaUsed        int64
      PartitionQuotaCap     int64
  }
  func EvaluatePartition(in PartitionInput) Decision
  func ValidatePartitionQuotas(p *domain.PolicySpec) error
  ```
- **Exhaustive `policy.Evaluate(in EvalInput)` 6-Row Priority Table (top-to-bottom, `R5-3`):**
  1. `in.Gate != GateNone` → `Allowed=false, RequiresHuman=true, Reason=FailureGateTriggered`.
  2. `in.AlertOnly || in.WatchMode == PolicyModeNotify` → `EffectiveMode=PolicyModeNotify, Allowed=false, Reason=FailurePolicyBlocked`.
  3. **Terms Freshness Cap:** if `in.Terms.Posture != TermsClear || in.Terms.ReviewedAt.IsZero() || in.Terms.ReviewedAt.After(in.Now) || in.Terms.MaxAgeDays <= 0 || in.Now.Sub(in.Terms.ReviewedAt) > time.Duration(in.Terms.MaxAgeDays)*24*time.Hour` → caps `AUTO` to `EffectiveMode=PolicyModeAsk` (`ASK` stays `ASK`).
  4. **Destructive Change Predicate (all 6 required):** if `in.ActionIsDestruct` and ANY of `!(in.GlobalAllowChangeRisk && in.WatchAllowChangeRisk && in.HasChangerLease && in.HasDeletePermit && in.TargetBetter && in.FreshReadAge >= 0 && in.FreshReadAge <= 15*time.Second)` → `Allowed=false, Reason=FailurePolicyBlocked`.
  5. `EffectiveMode == PolicyModeAsk` → `Allowed=false, RequiresAsk=true, Reason=FailureNone`.
  6. `EffectiveMode == PolicyModeAuto` → `Allowed=true, Reason=FailureNone`.
- **Exhaustive `policy.EvaluatePartition(in PartitionInput)` 6-Row Priority Table (top-to-bottom, `R5-3`):**
  1. `in.ActionIsDestruct` → `Allowed=false, Reason=FailurePolicyBlocked` (destructive ops NEVER run partitioned!).
  2. `!in.HasActiveSagaLease || !in.BeforeLocalHardFence` → `Allowed=false, Reason=FailureDeadlineExceeded`.
  3. `in.LastAckedPolicy == nil || in.MonoElapsedSinceAck < 0 || in.MonoElapsedSinceAck > in.PartitionTTL` → `Allowed=false, Reason=FailurePolicyBlocked`.
  4. `in.LocalQuotaUsed >= in.PartitionQuotaCap` → `Allowed=false, Reason=FailureBudgetExceeded`.
  5. `!in.HeldReReadFresh` → `Allowed=false, Reason=FailurePolicyBlocked`.
  6. Look up watch `in.WatchID` & provider terms in `in.LastAckedPolicy` and run `Evaluate` at `Now = in.EstCoordNow`: allow **ONLY** if `d.EffectiveMode == PolicyModeAuto && d.Allowed` (else `Allowed=false, Reason=FailurePolicyBlocked`).
- **Complete `ClassifyDiff` Identity Rule & Field-by-Field Taxonomy (`R4-2`, `R5-2b`, `R5-2c`):**
  - **Identity Match (closes rename bypass, `R5-2b`):** For every watch `nw` in `newPol.Watches`, match against `oldPol.Watches` by **`ow.WatchID == nw.WatchID` OR canonical `(ow.Provider, ow.AccountID, ow.TargetKey) == (nw.Provider, nw.AccountID, nw.TargetKey)`** — renaming `watch_id` on the same `(provider, account_id, target_key)` with an earlier `FloorAt` STILL sets **`FloorLowered = true`**!
  - **`FloorLowered = true`:** any matched watch has `nw.FloorAt.Before(ow.FloorAt)`.
  - **`IsTightening = true`:** `DefaultMode` narrowed (`AUTO→ASK→NOTIFY`); `GlobalAllowChangeRisk` `true→false`; `PartitionTTLSeconds` lowered; `VerifyGraceSeconds` lowered; `MaxTotalPauseSeconds` lowered; watch removed; matched watch `Enabled` `true→false`, `Mode` narrowed, `FloorAt` raised (`nw.FloorAt.After(ow.FloorAt)`), `AllowChangeRisk` `true→false`, `AlertOnly` `false→true`, `RequiresTakeover` `false→true`, `AllowedDomains` shrunk, `GlobalQuotaCap` lowered (or changed from `0` unlimited to `>0`), `QuotaWindowKind` changed; `Terms`: provider removed, `Posture` degraded (`clear→non-clear`), `MaxAgeDays` lowered, or `ReviewedAt` moved earlier; `Budgets`: provider removed, `CapMicros` lowered, `DefaultReserveMicros`/`MinCostFloorMicros`/token prices raised, or `WindowKind` changed; `Executors`: executor removed, `EnableTakeover` `true→false`, `PartitionQuotaCap` lowered, or `Accounts`/`Providers` narrowed.
  - **`IsLoosening = true`:** opposite direction on any field above, watch added, executor added, or schedule/poll-interval/preheat/secret-ref/terms-`SourceURL` changes.
  - **No-op (neither tightening nor loosening):** `RevisionNote`, `ExecutorPolicy.PrincipalID` label change.
  - *(Mixed `IsTightening && IsLoosening` with `!FloorLowered` activates immediately with `is_tightening=1, tightening_rev++`; `ApplyPolicy` rejects `IsTightening && FloorLowered` with `ErrPolicyMixedTightenAndFloorLower` so tightening is never delayed behind ack-all!)*
- **Required Tests (`R5-2b`, `R5-2c`, `R5-3`):** `TestPolicyEvaluateDecisionTableExhaustive`, `TestPolicyEvaluatePartitionDecisionTable`, `TestRenameWatchIDWithLowerFloorStillTriggersPendingAckAll`, `TestClassifyDiffCompleteFieldTaxonomy`.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/policy/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/policy/...
  # M1 per-milestone cross-compile check (non-tsnet):
  GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build ./internal/domain/... ./internal/obs/... ./internal/config/... ./internal/policy/... ./internal/state/... ./internal/store/...
  GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./internal/domain/... ./internal/obs/... ./internal/config/... ./internal/policy/... ./internal/state/... ./internal/store/...
  ```

---

### Milestone M2: Transport, Authz, HTTP+JSON RPC, Early `coord` & `tsnet` Prep

#### Task `T2.1` — Transport Interfaces, Race-Free `faketsnet` & Guarded `transport/loopback` (`B8`, `O7`, `R3-8`)
- **Depends on:** `T0.1b`, `T0.2b`.
- **Parallel group:** M2-A (Wave 1/2).
- **Files to create:**
  - `internal/transport/transport.go`
  - `internal/transport/loopback/loopback.go` (`--unsafe-loopback-test` `127.0.0.1`-only transport mapping `X-Test-Peer-ID` header → configured synthetic `PeerIdentity`; refuses startup if `tsnet_state_dir` exists or `TS_AUTHKEY` set, `R3-8`!)
  - `internal/transport/loopback/loopback_test.go`
  - `internal/testutil/faketsnet/faketsnet.go`
  - `internal/testutil/faketsnet/faketsnet_test.go`
- **Exported Interfaces & Signatures:**
  ```go
  package transport

  type PeerIdentity struct {
      NodeID    string
      NodeName  string
      UserLogin string
      Tags      []string
  }
  type WhoIsResolver interface {
      WhoIs(ctx context.Context, remoteAddr string) (PeerIdentity, error)
  }
  type ServerTransport interface {
      Listen(ctx context.Context, addr string) (net.Listener, error) // plain tsnet.Listen (WireGuard AEAD) by default (O8); optional TLS when configured
      WhoIsResolver() WhoIsResolver
      Close() error
  }
  type ClientTransport interface {
      HTTPClient() *http.Client // DialContext verifies server WhoIs tag:r-ss-coord + optional pinned StableID (O7!)
      Close() error
  }
  ```
- **Invariants (`B8`, `O7`):**
  - `faketsnet` uses an in-memory `net.Pipe`-backed `memListener` + per-client `DialContext` wrapping every `net.Conn` with a unique immutable `fakeAddr{connID: uuid}` so `r.RemoteAddr` maps 1-to-1 to the dialing client's `PeerIdentity` with **zero TCP port reuse, zero registration race, and full HTTP/2 connection-pooling fidelity**.
  - **Mutual identity (`O7`):** `faketsnet` attaches a `ServerIdentity` (`PeerIdentity`) to each server and runs the client's `VerifyCoordPeer(peer)` check inside `DialContext` on every new connection, refusing impostor servers that present the right hostname but lack `tag:r-ss-coord` or pinned `CoordStableID`.
  - `faketsnet` tracks active `net.Conn`s per `NodeID`; calling `SetPartitioned(nodeID, true)` **immediately closes all open pooled connections** for `nodeID` and causes new dials to return `ErrPartitioned` until `SetPartitioned(nodeID, false)`.
- **Edge cases & Required Tests:** 3 distinct synthetic peers (`owner`, `exec-1`, `agent-ctl`) firing concurrent pooled requests on one server (zero identity bleed); `TestImpostorCoordinatorRefused` verifies client refuses server lacking `tag:r-ss-coord` or wrong `StableID`; `SetPartitioned("exec-1", true)` breaks in-flight & pooled keep-alive connections immediately while `exec-2` keeps working.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/transport/... ./internal/testutil/faketsnet/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/testutil/faketsnet/...
  ```

#### Task `T2.2` — Unified `authz` (`PrincipalBinding`, Agent Ceiling, Owner/Executor/Agent Resolution) (`B3`, `B6`)
- **Depends on:** `T0.1`, `T0.3`, `T2.1`.
- **Parallel group:** M2-B (parallel with `T2.3`).
- **Files to create:**
  - `internal/authz/authz.go`
  - `internal/authz/authz_test.go`
- **Exported Types & Signatures:**
  ```go
  package authz

  type PrincipalClass string // "owner" | "executor" | "agent_ctl"
  type Op string             // ALL 39 distinct Op constants covering all 42 routes in §2.4 verbatim!

  type Principal struct {
      ID             string
      Class          PrincipalClass
      NodeID         string
      Accounts       []string // [] == NONE; ["*"] == sole wildcard
      Providers      []string
      EnableTakeover bool
      Revoked        bool // set by ExecutorLookup if executor row is revoked (R4-10)
  }
  func (p Principal) AllowsAccount(accountID string) bool
  func (p Principal) AllowsProvider(provider string) bool

  // ExecutorLookup resolves tag:p-ss-exec nodes from the single SQLite `executors` authority (R3-5, R4-10).
  // Returns (principal, found, err); if principal.Revoked == true, Resolve returns ErrPrincipalRevoked (403).
  type ExecutorLookup func(nodeID string) (Principal, bool, error)

  type Authorizer struct { ... }
  func NewAuthorizer(staticBindings []config.PrincipalBinding, execLookup ExecutorLookup) (*Authorizer, error)
  func (a *Authorizer) Resolve(peer transport.PeerIdentity) (Principal, error)
  func (a *Authorizer) AuthorizeClass(p Principal, op Op) error
  func (a *Authorizer) AuthorizeAccount(p Principal, op Op, accountID string) error
  ```
- **Invariants (`B3`, `B6`, `O9`, `R4-10`):**
  - **Owner resolution:** matches ONLY untagged user devices (`peer.UserLogin == b.UserLogin && len(peer.Tags) == 0` **AND** `peer.NodeID` in non-empty `b.AllowedNodeIDs` `StableID` allowlist). Constructor rejects `b.UserLogin == "tagged-devices"`, empty `AllowedNodeIDs`, or `Class == "executor"` in `staticBindings`.
  - **Agent resolution:** matches static `agent_ctl` binding requiring `tag:p-ss-agent-ctl` in `peer.Tags` AND `peer.NodeID == b.NodeID`.
  - **Executor resolution (`R3-5`, `R4-10`):** requires `tag:p-ss-exec` in `peer.Tags` AND resolves `peer.NodeID` exclusively via `execLookup(peer.NodeID)` against SQLite `executors`; returns `403 ErrPrincipalRevoked` if not found or `p.Revoked == true`.
  - **Hard agent ceiling:** `PrincipalClassAgent` is allowed ONLY `{OpHealth, OpStatusRead, OpWatchRead, OpRunRead}` — denied every owner op AND every executor op; default-deny for unknown `Op`.
  - Empty `Accounts` allows zero accounts; `["*"]` is the sole wildcard.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/authz/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/authz/...
  ```

#### Task `T2.3` — Build-Tag-Guarded `tsnet` Adapter, Mutual `WhoIs`, `Up(ctx)` Deadline & Offline `tsBackend` Seam (`B7`, `O7`, `O8`, `O9`, `N12`, `N13`)
- **Depends on:** `T0.2`, `T2.1`.
- **Parallel group:** M2-B (parallel with `T2.2`).
- **Files to create:**
  - `internal/transport/tsnet/tsnet.go`
  - `internal/transport/tsnet/guard_prep.go` (`//go:build !live_tsnet`)
  - `internal/transport/tsnet/guard_live.go` (`//go:build live_tsnet`)
  - `internal/transport/tsnet/statedir_unix.go` (`//go:build unix`)
  - `internal/transport/tsnet/statedir_windows.go` (`//go:build windows`)
  - `internal/transport/tsnet/tsnet_test.go`
- **Exported Signatures & Internal Seam:**
  ```go
  package tsnettransport

  type Role string // "coord" | "exec" | "ctl"
  type Config struct {
      Role                Role
      Hostname            string
      StateDir            string               // credential dir (N13): 0700 Unix / owner-only DACL Windows
      AdvertiseTags       []string             // role defaults: ["tag:r-ss-coord"], ["tag:p-ss-exec"], nil for owner ctl (R3-8)
      Ephemeral           bool                 // false for stable StableID binding (R3-8)
      CoordAddr           string               // required for exec/ctl: host:port inside tailnet
      ExpectedCoordTag    string               // default "tag:r-ss-coord" (O7)
      ExpectedCoordNodeID string               // optional pinned coordinator StableID (O7)
      UpTimeout           time.Duration        // default 30s (O8: NEVER Up(context.Background())!)
      AllowEnroll         bool                 // MUST be false unless explicit CLI --enroll in live_tsnet build (O8)
      UseTLS              bool                 // default false (plain tsnet.Listen over WireGuard AEAD, O8)
      Logf                func(string, ...any) // optional override; default wraps redacted obs.Logger (R3-8)
      UserLogf            func(string, ...any) // optional override; default scrubs AuthURL (R3-8)
      // NO AuthKey field!
  }
  // Private seam for 100% offline adapter testing:
  type tsBackend interface {
      Up(ctx context.Context) error
      Listen(network, addr string) (net.Listener, error)
      ListenTLS(network, addr string) (net.Listener, error)
      Dial(ctx context.Context, network, addr string) (net.Conn, error)
      WhoIs(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error)
      Close() error
  }
  func ConvertWhoIs(resp *apitype.WhoIsResponse) (transport.PeerIdentity, error) // sets UserLogin="" whenever len(Tags)>0! (O9)
  func NewServerTransport(cfg Config, logger *slog.Logger) (transport.ServerTransport, error)
  func NewClientTransport(cfg Config, logger *slog.Logger) (transport.ClientTransport, error)
  // Offline construction seams used by tsnet_test.go so real adapter validation/wiring is tested without enrollment (R3-8):
  func newServerTransportWithBackend(cfg Config, b tsBackend, logger *slog.Logger) (transport.ServerTransport, error)
  func newClientTransportWithBackend(cfg Config, b tsBackend, logger *slog.Logger) (transport.ClientTransport, error)
  ```
- **Invariants (`B7`, `O7`, `O8`, `O9`, `N12`, `N13`):**
  - **Dual enrollment guard (`O8`):** (1) Default prep builds (`!live_tsnet`) fail closed with `ErrLiveEnrollmentDisabled` before ever touching `tsnet.Server`; (2) Live builds (`-tags=live_tsnet`) ALSO refuse startup if `StateDir` lacks an existing node state file (`tailscaled.state`) unless `cfg.AllowEnroll == true`, AND reject non-empty `TS_AUTHKEY` unless `AllowEnroll` is explicitly set.
  - **Cancellable `Up(upCtx)` (`O8`):** Always calls `backend.Up(upCtx)` with `UpTimeout` (default `30s`) derived from parent `ctx` BEFORE calling `backend.Listen(...)` (never hits `ListenTLS`'s uncancellable `Up(context.Background())`). Default transport is plain `tsnet.Listen` over WireGuard AEAD.
  - **Mutual coordinator auth (`O7`):** Client `DialContext` dials via `backend.Dial`, calls `backend.WhoIs(ctx, conn.RemoteAddr().String())`, and closes/refuses the connection unless `ExpectedCoordTag` (`tag:r-ss-coord`) is present AND (if set) `StableID == ExpectedCoordNodeID`.
  - **`ConvertWhoIs` (`O9`):** Whenever `len(resp.Node.Tags) > 0`, **explicitly sets `PeerIdentity.UserLogin = ""`** (never copies `"tagged-devices"`!).
  - **`UserLogf`/`Logf` scrubbing (`B7`, `O8`):** Any `login.tailscale.com` `AuthURL` is stripped before reaching `obs.Logger`.
  - **OS-honest `StateDir` security (`N12`, `N13`):** Unix enforces `0700`; Windows applies user-only DACL via `x/sys/windows` (no broken POSIX `Perm()` check on NTFS).
  - `tsnet_test.go` tests every invariant above offline against a fake `tsBackend` (including `TestConvertWhoIsTaggedDevicesBlanked`, `TestClientRefusesImpostorCoordinator`, `TestUpContextCancelledCleanly`, `TestNoStateKeyRefusedWithoutEnroll`).
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/transport/tsnet/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/transport/tsnet/...
  ```

#### Task `T2.4a` — RPC DTOs, `rpc.Backend` Interface, Strict Codec, 42-Route Table & Middleware (`B3`, `B4`, `B13`, `B19`, `R3-11`)
- **Depends on:** `T0.4`, `T2.1`, `T2.2`.
- **Parallel group:** M2-C (unblocks `T2.4b` and `T3.2`).
- **Files to create:**
  - `internal/rpc/types.go` (complete request/response DTOs for ALL 42 routes in §2.4!)
  - `internal/rpc/backend.go` (`rpc.Backend` interface consumed by `rpc.Server` — keeps `internal/rpc` 100% free of `internal/store` import, `R3-11`!)
  - `internal/rpc/codec.go` (1 MiB cap, `DisallowUnknownFields`, single JSON object, `APIError`)
  - `internal/rpc/routes.go` (single source-of-truth 42-route table matching §2.4 verbatim!)
  - `internal/rpc/middleware.go` (exact order: Recover → RequestID → BodyLimit → WhoIs → ResolvePrincipal → AuthorizeOpClass → Decode)
  - `internal/rpc/authz_matrix_test.go`
- **Invariants & Required Tests (`B3`, `B4`, `B20`, `R3-4`, `R3-9`):**
  - `TestRouteTableAuthzMatrixExhaustive` iterates over **all 42 routes in `rpc.RouteTable`** × `{unauthenticated, revoked, owner, executor, agent_ctl}` and verifies exact `401`/`403` vs allowed dispatch.
  - Asserts `CacheableResponse == false` on `issue-token`, `pause/resume`, `claim-poll`, `claim-resume`, `promote-saga`, and `renew` (`R3-4`).
  - Asserts outcome enums (`FailureKind`/`GateKind`/`ObserveVerdict`/`AgentOutcome`) decode unknown strings to fail-closed sentinels, while unknown JSON fields return `400` and body > 1 MiB returns `413`.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/rpc/...
  GOTOOLCHAIN=local go test -v -count=1 -run 'TestRouteTable|TestCodec|TestMiddleware' ./internal/rpc/...
  ```

#### Task `T2.4b` — RPC HTTP Server Handlers & Typed `rpc.Client` (`B4`, `B5`, `R3-2`, `R3-4`, `R3-11`)
- **Depends on:** `T2.4a`.
- **Parallel group:** M2-D1 (can run in parallel with `T1.3b` once `T2.4a` lands!).
- **Files to create:**
  - `internal/rpc/server.go` (all 42 handlers wired solely to `rpc.Backend` + `authz` + `obs.Metrics`!)
  - `internal/rpc/client.go` (all typed client methods + deterministic UUIDv5 `Idempotency-Key` derivation + `mono_send` capture for lease calls!)
  - `internal/rpc/rpc_test.go` (tests against fake `rpc.Backend` + `faketsnet`)
- **Invariants:** Every handler derives `NodeID` strictly from WhoIs `principal.NodeID`; `http.Server` sets `ReadHeaderTimeout: 5s`, `ReadTimeout: 15s`, `WriteTimeout: 30s`, `IdleTimeout: 60s`; `POST /v1/approvals/decide` rejects `compile_down`; lease grant retries never hit cached TTL.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/rpc/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/rpc/...
  ```

#### Task `T2.4c` — Early Coordinator Service Assembly (`internal/coord` Implementing `rpc.Backend`) (`B16`, `R3-11`)
- **Depends on:** `T1.2`, `T1.3a1`, `T1.3a2`, `T1.3b`, `T1.4`, `T2.4b`.
- **Parallel group:** M2-D2.
- **Files to create:**
  - `internal/coord/backend.go` (implements `rpc.Backend` over `*store.Store` + `policy` + `authz` + `obs.Metrics`)
  - `internal/coord/coord.go` (coordinator service lifecycle via `errgroup`; `notify`/`watchdog` loops attached in `T3.1`)
  - `internal/coord/coord_test.go` (full RPC + SQLite + `faketsnet` integration test including remaining-TTL lease retry `R3-4` and revoked-principal idempotency replay `403`!)
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/coord/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/coord/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/archtest/...
  # M2 per-milestone cross-compile check (including isolated tsnet):
  GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build ./internal/...
  GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./internal/...
  ```

---

### Milestone M3: Production-Path Engine, Local Journal, Agent Seam, Notify & Watchdog

#### Task `T3.1` — Outbox Dispatcher (`LogSink`/`WebhookSink`) & Watchdog (`B14`, `B16`, `#7`, `#9`, `#11`, `R3-11`)
- **Depends on:** `T1.2`, `T1.3a1`, `T1.3a2`, `T1.3b`, `T2.4c`.
- **Parallel group:** M3-A (parallel with `T3.2`, `T3.3`).
- **Files to create:**
  - `internal/notify/outbox.go`
  - `internal/notify/sinks.go`
  - `internal/notify/notify_test.go`
  - `internal/watchdog/watchdog.go`
  - `internal/watchdog/watchdog_test.go`
  - Update `internal/coord/coord.go` to start `notify.Dispatcher` (2s tick) + `watchdog.Watchdog` (`errgroup`)
- **Exported Signatures (`R3-11`):**
  ```go
  // package notify (imports ONLY domain, state, obs — zero store import!)
  type OutboxStore interface {
      ClaimPendingOutbox(ctx context.Context, limit int, claimDur time.Duration) ([]state.OutboxRecord, error)
      MarkOutboxSent(ctx context.Context, outboxID string) error
      MarkOutboxRetryOrDeadLetter(ctx context.Context, outboxID string, nextRetry time.Time, maxAttempts int) error
      CountPendingOutbox(ctx context.Context) (int64, error)
  }
  type Sink interface { Deliver(ctx context.Context, msg state.OutboxRecord) error }
  func NewLogSink(logger *slog.Logger) Sink
  func NewWebhookSink(url string, allowHosts []string, client *http.Client) (Sink, error)
  type Dispatcher struct { ... }
  func NewDispatcher(os OutboxStore, sink Sink, clk domain.Clock, metrics *obs.Metrics, logger *slog.Logger) *Dispatcher
  func (d *Dispatcher) FlushPending(ctx context.Context, limit int) (sent int, err error)
  func (d *Dispatcher) Run(ctx context.Context, interval time.Duration) error

  // package watchdog
  type Config struct { TickInterval, RetentionInterval, ChangerAlertAfter time.Duration; RetentionBatchSize int }
  type Watchdog struct { ... }
  func New(cfg Config, st *store.Store, clk domain.Clock, metrics *obs.Metrics, logger *slog.Logger) *Watchdog
  func (w *Watchdog) TickOnce(ctx context.Context) (TickReport, error)
  func (w *Watchdog) Run(ctx context.Context) error
  ```
- **Invariants:** Store atomically enqueues all drift/approval/pause/booked outbox rows inside state-change transactions (`R3-12`); `Dispatcher` claims, delivers with exponential backoff (dead-letter after 10 attempts), and updates `SetOutboxPending`; `Watchdog` sweeps expired leases (respecting `O3` monotonic+NTP rules!), run-capped overdue pauses (recording single coordinator `ObserveHumanWait`), 5m budget reservations (`expired_assumed_full`), expired approvals, `changer_leases` held-too-long `LOUD` alerts (never reclaiming!), and `RunRetention` using persisted `watchdog_cursors`.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/notify/... ./internal/watchdog/... ./internal/coord/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/notify/... ./internal/watchdog/...
  ```

#### Task `T3.2` — Executor Durable Local Journal & `state/rpcclient` (`B1`, `B10`, `R3-2`, `R3-12`)
- **Depends on:** `T0.4`, `T1.4`, `T2.4b`.
- **Parallel group:** M3-A (parallel with `T3.1`, `T3.3`).
- **Files to create:**
  - `internal/execjournal/journal.go`
  - `internal/execjournal/journal_test.go`
  - `internal/state/rpcclient/client.go`
  - `internal/state/rpcclient/rpcclient_test.go`
- **Exported Signatures (`R3-2`, `R3-11`, `R3-12`, `R5-7`):**
  ```go
  // package execjournal (R5-7 simplified: stores ONLY run facts uploaded by POST /v1/runs/reconcile —
  // dead non-run appends AppendObservation/AppendLocalPauseOrApproval/AppendCompileCandidate DELETED!)
  type ExecState struct { ... } // persisted atomically 0600 to exec_state.json (SelfNodeID, LocalPollSeqByWatch, PendingOpTokens, LocallyHaltedWatches, MaxSeenGenByWatch, PartitionQuotaUsedByWindow, LastAckedPolicy*)
  type ReconcileBatchItem struct {
      RunID     string
      WatchID   string
      AccountID string
      MinSeq    int64
      MaxSeq    int64
      Req       state.ReconcileBatchReq // chunked <= 50 intents+attempts per call (well under 1 MiB cap, R5-7!)
  }
  type Journal struct { ... }
  func Open(workDir string, clk domain.Clock, logger *slog.Logger) (*Journal, error)
  func (j *Journal) AppendIntent(req state.StepIntentReq, monoNS int64) error        // fsync before return!
  func (j *Journal) AppendAttempt(req state.StepAttemptReq, monoNS int64) error      // fsync before return!
  func (j *Journal) AppendCompletion(runID, leaseID string, gen int64, st domain.RunStatus, verify *state.VerifyResult, fail domain.FailureKind) error
  func (j *Journal) AppendBudgetUsage(runID, entryID string, usage state.AgentUsageInput) error
  func (j *Journal) ScanUnconfirmedOnce() ([]state.UnconfirmedOnce, error)
  func (j *Journal) PendingReconcileBatches(maxItemsPerBatch int) ([]ReconcileBatchItem, error) // default maxItemsPerBatch=50; per-run chunks! (R5-7)
  // QuarantineBatch moves a permanent-4xx poison batch to work_dir/quarantine/ (0600) AND atomically adds
  // (item.WatchID, item.AccountID) to exec_state.json.LocallyHaltedWatches so executor NEVER claims/books
  // that watch/account again until owner resolves! (R5-7)
  func (j *Journal) QuarantineBatch(item ReconcileBatchItem, reason string) error
  // CompactRun removes ONLY records belonging to runID with seq <= upToSeq (never deletes interleaved runs! R5-7)
  func (j *Journal) CompactRun(runID string, upToSeq int64) error
  func (j *Journal) LoadState() (ExecState, error)
  func (j *Journal) SaveStateAtomic(st ExecState) error

  // package rpcclient
  type Client struct { ... } // implements state.Client + DrainAndReconcile(ctx) + LocalHardDeadline(watchID)
  func New(rpcClient *rpc.Client, journal *execjournal.Journal, safetyMargin, driftMargin time.Duration, logger *slog.Logger) *Client
  // DrainAndReconcile uploads each chunked ReconcileBatchItem:
  // - 2xx -> journal.CompactRun(item.RunID, item.MaxSeq)
  // - permanent 4xx ({400, 403, 409, 413, 422}) -> journal.QuarantineBatch(item, err) + CompactRun(item.RunID, item.MaxSeq)
  // - transient ({408, 429, 5xx, net err}) -> stop & retry next tick without compacting! (R5-7)
  func (c *Client) DrainAndReconcile(ctx context.Context) error
  func (c *Client) LocalHardDeadline(watchID string) (time.Time, bool) // monotonic mono_send + LeaseTTL - drift - safety (O4!)
  ```
- **Invariants & Required Tests (`B1`, `B10`, `O4`, `R3-2`, `R4-7`, `R5-7`):** `RecordStepIntent` `fsync`s to `journal.jsonl` **before** returning; partitioned `OpenPause`/`RequestApproval` fail closed locally by writing `AppendCompletion(..., StatusNeedsHuman, ...)` into `execjournal` (zero offline pause/approval queue!); `DrainAndReconcile` runs before claiming any new watch, compacts strictly per-run via `CompactRun`, and halts `(watchID, accountID)` locally on permanent `4xx` quarantine; `IsWithinPartitionBookEnvelope()` checks all 5 conditions in §1.3 using Go monotonic `time.Now() < LocalHardDeadline(watchID)`; partitioned calls to `PrepareChangerAndPermit`, `ConsumeDeletePermit`, `ReserveBudget`, `ClaimPollLease`, `PromoteToSaga` always fail closed. **Required tests:** `TestJournalCompactRunPreservesInterleavedRun`, `TestReconcileChunkingUnder50Items`, `TestQuarantineHaltsWatchLocally`.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/execjournal/... ./internal/state/rpcclient/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/execjournal/... ./internal/state/rpcclient/...
  ```

#### Task `T3.3` — Bounded `AgentHarness` Seam & Store-Verified Compile-Down (`B1`, `B12`, `B14`, `R3-9`)
- **Depends on:** `T0.4`, `T0.2b`.
- **Parallel group:** M3-A (parallel with `T3.1`, `T3.2`!).
- **Files to create:**
  - `internal/agent/harness.go`
  - `internal/agent/manager.go`
  - `internal/agent/agent_test.go`
- **Exported Interfaces & Signatures (Store-Free — Uses `state.Client`!):**
  ```go
  package agent

  type ToolAction struct {
      Kind         string           // "navigate" | "click" | "input" | "fetch" (NO EvalStructured! O6)
      URL          string
      Method       string
      Selector     string
      EndpointName string
      SecretRef    domain.SecretRef // opaque ref ONLY
  }
  type ToolResult struct {
      OK          bool
      HTTPStatus  int
      Failure     domain.FailureKind
      Gate        domain.GateKind
      SnippetHash string
  }
  type ToolProxy interface { Execute(ctx context.Context, action ToolAction) (ToolResult, error) }
  type AgentStepRequest struct {
      RunID          string
      WatchID        string
      Provider       string
      AllowedDomains []string
      SecretRefNames []domain.SecretRef
      GoalCode       string
      StateSnapshot  domain.StateSnapshot
      MaxSteps       int
  }
  type Usage struct{ InputTokens, OutputTokens, CostMicros int64 }
  type AgentStepResult struct {
      Outcome        domain.AgentOutcome
      Gate           domain.GateKind
      Failure        domain.FailureKind
      ProposedRecipe *state.CompileRecipe
      Usage          Usage
  }
  type AgentHarness interface {
      Execute(ctx context.Context, req AgentStepRequest, tools ToolProxy) (AgentStepResult, error)
  }

  type Manager struct { ... }
  func NewManager(st state.Client, harness AgentHarness, metrics *obs.Metrics, logger *slog.Logger) *Manager
  // RunBounded calls st.ReserveBudget(lease, gen, runID) BEFORE harness.Execute (NO caller scope/cap/window! R3-9),
  // wraps harness with hard ctx deadline, maps unknown outcome -> AgentOutcomeUnknown (human),
  // and calls st.ReconcileBudget with driver-reported Usage.
  func (m *Manager) RunBounded(ctx context.Context, lease state.LeaseGrant, runID string, stepTimeout time.Duration, req AgentStepRequest, tools ToolProxy) (AgentStepResult, error)
  ```
- **Invariants:** Zero `*store.Store` imports; coordinator derives budget scope/cap/window from `runs.provider` + active policy (`R3-9`); harness is never called if `ReserveBudget` fails (including when partitioned).
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/agent/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/agent/...
  ```

#### Task `T3.4a` — Store-Free Sequence Engine (`ExecuteBook`, `ExecuteChange`, `ExecuteVerifyOnly`, `ProposeCompileDown`) (`B1`, `B2`, `O10`, `R3-1`, `R3-7`, `R3-11`, `R3-12`)
- **Depends on:** `T0.4`, `T1.3b`, `T3.3`.
- **Parallel group:** M3-B1.
- **Files to create:**
  - `internal/engine/engine.go`
  - `internal/engine/ladder.go`
  - `internal/engine/change.go`
  - `internal/engine/verify_only.go` (`R3-1`)
  - `internal/engine/engine_test.go` (unit suite over `storeclient` + Post-Mutating-Step Outcome State Table tests + randomized property test on per-step tier monotonicity & no-`once`-double-POST!)
- **Exported Interfaces & Signatures (ZERO `store` or `execjournal` import!):**
  ```go
  package engine

  type StepSpec struct {
      Key              string
      IdempotencyClass domain.IdempotencyClass
      Timeout          time.Duration
      Params           domain.StepParams
  }
  type StepOutcome struct {
      OK              bool
      Failure         domain.FailureKind
      Gate            domain.GateKind
      PostFingerprint string
      Ambiguous       bool
  }
  type StepExecutor interface {
      Snapshot(ctx context.Context) (domain.StateSnapshot, error)
      // permit is nil for all non-destructive steps; non-nil ONLY inside ExecuteChange after ConsumeDeletePermit (R3-7)!
      RunDeterministic(ctx context.Context, step StepSpec, permit *domain.ConsumedPermit) (StepOutcome, error)
      RunCached(ctx context.Context, step StepSpec, entry state.CacheEntry) (StepOutcome, error)
      VerifyReadBack(ctx context.Context, watchID, targetSlotID string) (state.VerifyResult, domain.FailureKind, error)
  }
  type RunResult struct {
      RunID, PauseID, ApprovalID string
      Status                     domain.RunStatus
      Tier                       domain.Tier
      Failure                    domain.FailureKind
      Gate                       domain.GateKind
      Verify                     *state.VerifyResult
  }

  type Engine struct { ... }
  func New(st state.Client, ag *agent.Manager, clk domain.Clock, metrics *obs.Metrics, logger *slog.Logger) *Engine
  func (e *Engine) ExecuteBook(ctx context.Context, lease state.LeaseGrant, watch state.WatchRecord, target domain.Slot, exec StepExecutor, tools agent.ToolProxy) (RunResult, error)
  // ExecuteChange receives obsID from ReportObservation (R3-7) and passes IDs-only to PrepareChangerAndPermit!
  func (e *Engine) ExecuteChange(ctx context.Context, lease state.LeaseGrant, watch state.WatchRecord, obsID string, held, target domain.Slot, exec StepExecutor) (RunResult, error)
  // ExecuteVerifyOnly resolves an orphaned run with read-only VERIFY (R3-1)!
  func (e *Engine) ExecuteVerifyOnly(ctx context.Context, lease state.LeaseGrant, watch state.WatchRecord, orphan state.RunRecord, exec StepExecutor) (RunResult, error)
  func (e *Engine) ResumeAfterApproval(ctx context.Context, lease state.LeaseGrant, run state.RunRecord, approvalID string, exec StepExecutor, tools agent.ToolProxy) (RunResult, error)
  func (e *Engine) ResumeAfterPause(ctx context.Context, lease state.LeaseGrant, run state.RunRecord, pauseID string, exec StepExecutor, tools agent.ToolProxy) (RunResult, error)
  func (e *Engine) RecoverUnconfirmedOnce(ctx context.Context, lease state.LeaseGrant, unconfirmed state.UnconfirmedOnce, exec StepExecutor) (RunResult, error)
  ```
- **Invariants (`B2`, `O10`, `N8`, `R3-1`, `R3-7`, `R3-12`):**
  - Every step calls `st.RecordStepIntent` **before** `exec.Run*` (refusing to dispatch if intent commit fails), then `st.RecordStepAttempt`; tier monotonicity enforced **per step-attempt sequence** (`N8`).
  - **Bound-Cache Lookup Derivation (`R4-9`):** On `TierObserveActCache` escalation, engine calls `st.LookupBoundCache(ctx, leaseID, gen, watch.Spec.WatchID, watch.Spec.Provider, watch.Spec.AccountID, step.Key, step.Params.CanonicalHash(), sha256Hex(watch.Spec.TargetKey))` — strictly per-account and params+target bound from birth!
  - **Wired `ProposeCompileDown` (`R3-12`):** Inside `ExecuteBook`, immediately after `CompleteRun(..., StatusBooked, verify)` succeeds, if any step succeeded via `TierAgentStep` with a non-nil `ProposedRecipe`, engine calls `st.ProposeCompileDown(ctx, runID, stepSeq, recipe.ActionKey, *recipe)`!
  - `VerifyReadBack` and post-failure `Snapshot` each get their **own budgeted `ctx` from `runCtx`** (never expired `stepCtx`, `O10`!).
  - **Post-Mutating-Step Outcome State Table (`O10`):**
    | Step Event | Post-Failure `Snapshot` (own ctx) | `VerifyReadBack` (own ctx + grace) | Next State |
    |---|---|---|---|
    | `once` step times out / ambiguous | N/A (straight to `VERIFY`) | `Verified == true` | `StatusBooked` (no duplicate POST!) |
    | `once` step times out / ambiguous | N/A | `Verified == false` after grace OR error/timeout | **`StatusNeedsHuman` (NEVER retry!)** |
    | Mutating step returns explicit failure | `PostFingerprint == PreFingerprint` | N/A | Escalate/abort per §1.4 table (no `once` retry) |
    | Mutating step returns explicit failure | `PostFingerprint != PreFingerprint` **OR `Snapshot` error** | N/A | **`StatusPartialEffectsBlocked` (`replay_forbidden=1`, human inspect only!)** |
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/engine/...
  GOTOOLCHAIN=local go test -v -count=1 -run 'TestEngine|TestLadder|TestChange|TestVerifyOnly|TestProperty' ./internal/engine/...
  ```

#### Task `T3.4b` — Production-Path Engine Integration Suite (`coord` + `faketsnet` + `rpcclient` + `execjournal` + Partition/Crash) (`B1`, `B20`, `R3-1`, `R3-2`, `R3-11`)
- **Depends on:** `T2.4c`, `T3.1`, `T3.2`, `T3.4a`.
- **Parallel group:** M3-B2.
- **Files to create:**
  - `internal/engine/engine_rpc_integration_test.go`
- **Scenarios Verified Over Real RPC + `faketsnet` + `execjournal` + SQLite:**
  1. Partitioned `once` booking within `local_hard_deadline` → lease expires while partitioned → reconnects → `DrainAndReconcile` (`POST /v1/runs/reconcile`) uploads historical intent/attempt/booked verify cleanly (`R3-2`) → `execjournal.CompactRun()` runs (`R3-12`, `R5-7`).
  2. Partitioned crash before intent upload → takeover executor hits `ErrOrphanVerifyRequired` (`R3-1`) → runs `ExecuteVerifyOnly` → discovers held booking (or clears orphan cleanly) with zero double-POST.
  3. Agent-step win → `CompleteRun(booked)` → automatic `ProposeCompileDown` → generic `approvals/decide` rejected (`R3-9`) → owner `cache/approve-compile` commits bound `observe_act_cache` entry!
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/engine/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/engine/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/archtest/...
  # M3 cross-compile check:
  GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build ./internal/engine/... ./internal/agent/... ./internal/notify/... ./internal/watchdog/... ./internal/state/... ./internal/execjournal/...
  GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./internal/engine/... ./internal/agent/... ./internal/notify/... ./internal/watchdog/... ./internal/state/... ./internal/execjournal/...
  ```

---

### Milestone M4: Endpoint-Gated Browser/HTTP Driver, `fakesite` & Real-Browser Kill/Restart

#### Task `T4.1` — `EndpointSpec` Pre-Action Gate, `GatedHTTPClient`, `EnvSecretResolver` & Per-Account `SessionStore` (`B16`, `B17`)
- **Depends on:** `T0.1`, `T0.2`.
- **Parallel group:** M4-A (can run as soon as M0 finishes, parallel with `T4.2`!).
- **Files to create:**
  - `internal/driver/gate.go`
  - `internal/driver/http.go`
  - `internal/driver/secrets.go`
  - `internal/driver/session.go`
  - `internal/driver/session_unix.go` (`//go:build unix`)
  - `internal/driver/session_windows.go` (`//go:build windows`)
  - `internal/driver/driver_test.go`
- **Exported Types & Signatures:**
  ```go
  package driver

  type EndpointRule struct {
      Name          string
      Method        string // "GET", "POST", "DELETE", ...
      Host          string // exact host or "*.example.com"
      PathPattern   string // supports named segment captures e.g. "/api/v1/reservations/{held_id}" (R3-7!)
      IsDestructive bool
      IsPayment     bool
  }
  type ActionKind string // "navigate" | "click" | "input" | "submit" | "http_request" | "websocket"
  type ActionIntent struct {
      Kind         ActionKind
      Method       string
      URL          string
      Selector     string
      EndpointName string
      HeldID       string           // populated from PathPattern `{held_id}` capture or explicit intent (R3-7)
      SecretRef    domain.SecretRef
  }
  type PreActionGate interface {
      // CheckAction: read-only pre-DOM/nav check (peeks PermitBinding without burning, R3-7).
      CheckAction(ctx context.Context, intent ActionIntent) error
      // CheckNetwork: exact network egress gate (CDP Fetch / GatedHTTPClient); atomically consumes PermitBinding via CAS! (R3-7)
      CheckNetwork(ctx context.Context, intent ActionIntent) error
  }
  type PermitBinding struct {
      PermitID string
      HeldID   string
      // unexported atomic.Bool consumed exactly once in CheckNetwork!
  }
  type PolicyGate struct { ... }
  func NewPolicyGate(rules []EndpointRule, secretDomains map[domain.SecretRef][]string, allowLoopbackHTTP bool) (*PolicyGate, error)
  func (g *PolicyGate) BindSingleUsePermit(p domain.ConsumedPermit) (*PermitBinding, error)
  func (g *PolicyGate) ClearPermit()
  func (g *PolicyGate) CheckAction(ctx context.Context, intent ActionIntent) error
  func (g *PolicyGate) CheckNetwork(ctx context.Context, intent ActionIntent) error

  func NewGatedHTTPClient(gate PreActionGate, base http.RoundTripper, timeout time.Duration) *http.Client

  type SecretResolver interface { Resolve(ref domain.SecretRef) (string, error) }
  func NewEnvSecretResolver(redactor *obs.Redactor) SecretResolver

  type SessionCookie struct {
      Name, Value, Domain, Path string
      Expires                   time.Time
      HTTPOnly, Secure          bool
  }
  type SessionSnapshot struct {
      UpdatedAt time.Time                    `json:"updated_at"`
      Cookies   []SessionCookie              `json:"cookies"`
      OriginLS  map[string]map[string]string `json:"origin_ls,omitempty"`
  }
  type SessionStore struct { ... }
  func NewSessionStore(baseDir string, redactor *obs.Redactor) (*SessionStore, error)
  func (ss *SessionStore) SaveAtomic(provider, accountID, taskID string, snap SessionSnapshot) error
  func (ss *SessionStore) Load(provider, accountID, taskID string) (*SessionSnapshot, error)
  func (ss *SessionStore) NewProfileDir(provider, accountID, taskID string) (string, error)
  func (ss *SessionStore) CleanupTask(provider, accountID, taskID string) error
  ```
- **Invariants (`B16`, `B17`, `O6`, `N12`, `R3-7`):**
  - `PolicyGate.CheckAction` (read-only peek before DOM/nav) and `PolicyGate.CheckNetwork` (atomic CAS burn at exact network egress) match `(Method, Host, PathPattern)` against compiled `EndpointRule`s — **zero static `allowDestructive bool` and zero caller-supplied destructiveness flags!** `rule.IsPayment` → **always blocked** in automated mode (`GatePayment`); `rule.IsDestructive` → **blocked unconditionally unless an unconsumed single-request `PermitBinding` matching `HeldID` (extracted from `PathPattern` `{held_id}`) is active on the gate** (atomically consumed on the first matching request in `CheckNetwork`, `O6`/`R3-7`!). Any unmatched URL/method/path or `WebSocket` upgrade to a non-allowlisted host is denied by default!
  - `GatedHTTPClient` routes every outbound request and automatic HTTP redirect (`CheckRedirect`) through `gate.CheckNetwork`!
  - **OS ACL honesty (`N12`):** WSL2 runs the `linux/amd64` binary (full POSIX `0600`/`0700` in `session_unix.go`); native Windows (`windows/amd64`, `session_windows.go`) places dirs under `%LOCALAPPDATA%\slot-sniper` and restricts the directory/file DACL to the current user SID via `golang.org/x/sys/windows` (`SetNamedSecurityInfo` protected DACL), failing closed if ACL restriction fails.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/driver/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/driver/...
  ```

#### Task `T4.2` (+ `T4.2b`) — Programmable Loopback Fake Provider Site (`fakesite`)
- **Depends on:** `T0.1` (`T4.2b` depends on `T0.1b`).
- **Parallel group:** M4-A (safe now; `T4.2b` adds Rev 4/5 routes).
- **Files to create:**
  - `internal/testutil/fakesite/fakesite.go`
  - `internal/testutil/fakesite/weversejp.go`
  - `internal/testutil/fakesite/weverseshop.go`
  - `internal/testutil/fakesite/fakesite_test.go`
- **Invariants (`T4.2` + `T4.2b`):** Strictly loopback `127.0.0.1`; simulates JS hydration (`data-loaded="true"`), `capacity > 0 && !reservable`, strict floor, optimistic race (`409`), ambiguous timeout (synchronized server-side commit channel before stalling response, eliminating test flake!), partial-effects mutation (`500` after mutating cart/held), structured gate markers (`[data-gate="captcha"]`, `X-Slot-Gate`, `/otp`, `/checkout/pay`, `/consent`, `401`), blocked off-allowlist trap routes (`/api/v1/admin/delete`, `/forbidden-third-party`), destructive reservation endpoint (`DELETE /api/v1/reservations/{held_id}`, `O6`), cross-origin payment iframe route (`N9`), lagging read-model fault after ambiguous commit (`O2`), cookie-bound same-session takeover + takeover-crash route (`N10`), and Weverse Shop stock fixture.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/testutil/fakesite/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/testutil/fakesite/...
  ```

#### Task `T4.3` — `chromedp` Browser Driver, Complete OOPIF Fetch Gate, Dedicated Takeover Browser & Real-Browser Kill/Restart (`B16`, `B17`, `#15`, `N9`, `N10`, `N11`, `R3-11`, `R3-12`)
- **Depends on:** `T4.1`, `T4.2b`.
- **Parallel group:** M4-B.
- **Files to create:**
  - `internal/driver/cdp/cdp.go`
  - `internal/driver/cdp/fetch_gate.go`
  - `internal/driver/cdp/proc_unix.go` (`//go:build unix`)
  - `internal/driver/cdp/proc_windows.go` (`//go:build windows`)
  - `internal/driver/cdp/cdp_unit_test.go` (always runs without Chromium)
  - `internal/driver/cdp/cdp_browser_test.go` (`//go:build browser`)
- **Exported Signatures (`R3-11`):**
  ```go
  package cdp

  type Options struct {
      BrowserBin        string
      ProfileDir        string   // dedicated 0700 user-data-dir (Chrome 136+ safe!)
      AllowedHosts      []string // compiled into --host-resolver-rules for automated mode ONLY
      TakeoverMode      bool     // true = dedicated headful takeover browser WITHOUT --host-resolver-rules & WITHOUT Fetch.enable! (R3-12)
      RemoteDebugURL    string   // loopback 127.0.0.1 only for RemoteAllocator attach
      AllowLoopbackHTTP bool
  }
  type Browser struct { ... }
  func Launch(ctx context.Context, opts Options, gate driver.PreActionGate, ss *driver.SessionStore, logger *slog.Logger) (*Browser, error)
  func (b *Browser) RestoreSession(ctx context.Context, provider, accountID, taskID string) error
  func (b *Browser) SaveSession(ctx context.Context, provider, accountID, taskID string) error
  func (b *Browser) Navigate(ctx context.Context, rawURL string) error
  func (b *Browser) Click(ctx context.Context, selector string) error
  func (b *Browser) InputSecret(ctx context.Context, selector string, ref domain.SecretRef, resolver driver.SecretResolver) error
  func (b *Browser) WaitLoaded(ctx context.Context, readySelector string) error
  func (b *Browser) EvalStructured(ctx context.Context, js string, out any) error // NEVER exposed on agent.ToolProxy! (O6)
  func (b *Browser) DebugURL() string // non-empty in TakeoverMode (127.0.0.1:<ephemeral>)
  func (b *Browser) KillProcessGroup() error
  func (b *Browser) Close() error
  ```
- **Invariants (`B17`, `N9`, `N10`, `N11`, `R3-12`):**
  - **Two-Layer Automated Mode vs Dedicated Takeover Browser (`N9`, `N10`, `R3-12`):**
    1. *Automated mode (`TakeoverMode == false`):* Launches Chromium with `--remote-debugging-pipe`, `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE <AllowedHosts>"` (hard egress layer before DNS/preconnect), AND enables `fetch.Enable()` + `target.SetAutoAttach(true, true)` + per-child-session `fetch.Enable()` (covering OOPIF cross-origin payment iframes/popups/workers) dispatched onto a bounded worker goroutine pool (never synchronous inside `ListenTarget`!) calling `gate.CheckNetwork` with a **2-second fail-closed timeout**.
    2. *Dedicated Takeover Browser (`TakeoverMode == true`, resolves Chrome `--host-resolver-rules` immutability + `N10`!):* On human takeover handoff, automated browser saves per-account `SessionSnapshot` (`0600` atomic) and closes cleanly; executor spawns a **dedicated headful takeover Chromium process** into a dedicated `0700` `--user-data-dir` (Chrome 136+ safe) on randomized `127.0.0.1:<ephemeral>` **WITHOUT `--host-resolver-rules` and WITHOUT `fetch.Enable()`** and calls `RestoreSession` — so human 3DS/payment/captcha iframes work seamlessly AND an executor crash mid-takeover can **NEVER** freeze the human's browser! After owner resumes, executor attaches/verifies read-back and transfers updated session back to automated mode!
  - **`InputSecret` TOCTOU Fix:** Reads active frame URL via `chromedp.Location(&curURL)`, verifies `gate.CheckAction` on `curURL` + `SecretRef` domain match, and rejects cross-domain form submit in `CheckNetwork`.
  - **Reliable PID Capture (`ModifyCmdFunc`):** `proc_unix.go` sets `Setpgid: true` and captures `cmd.Process.Pid` atomically for `syscall.Kill(-pid, syscall.SIGKILL)`. `proc_windows.go` binds a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
  - **Real-Browser Tests (`//go:build browser`):**
    1. `TestRealBrowserKillRestart`: real Chromium against `fakesite`, authenticates, `SaveSession` (`0600` atomic), hard `KillProcessGroup()`, asserts PID dead, launches fresh Chromium into new `0700` profile, `RestoreSession`, verifies authenticated read-back, `CleanupTask` removes profile dir.
    2. `TestRealBrowserPreActionFetchGate`: verifies page JS `fetch("/forbidden-third-party")`, cross-origin payment iframe (`N9`), AND `DELETE /api/v1/reservations/1` without a `PermitBinding` are blocked with **0 hits** in `fakesite.RequestLog()`.
    3. `TestRealBrowserSameSessionTakeover` + `TestTakeoverExecutorCrashDoesNotFreezeBrowser` (`N10`): verifies dedicated takeover browser continues loading human pages even after executor context/process dies mid-takeover, and `RemoteAllocator` completes read-back verification cleanly.
- **Verification commands:**
  ```bash
  # Always (Pi & amd64):
  GOTOOLCHAIN=local go vet ./internal/driver/cdp/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/driver/cdp/...
  # M4 cross-compile check (verifies proc_unix.go + proc_windows.go + session_windows.go!):
  GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build ./internal/driver/...
  GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./internal/driver/...
  # On assigned Chromium host (M4 exit gate; fails if Chromium missing):
  GOTOOLCHAIN=local SLOT_SNIPER_REQUIRE_BROWSER=1 go test -v -tags=browser -count=1 ./internal/driver/cdp/...
  ```

---

### Milestone M5: Providers, Planner, Executor Daemon & Multi-Node E2E

#### Task `T5.1` — Provider Provenance Gate, HTTP/DOM Mapping Tables & Weverse JP Provider (`B13`, `B15`, `B17`, `#14`)
- **Depends on:** `T0.1`, `T4.1`, `T4.2` (Note: zero dependency on `internal/engine` or `internal/store`!).
- **Parallel group:** M5-A (parallel with `T5.3a`!).
- **Files to create:**
  - `internal/provider/provider.go`
  - `internal/provider/provenance.go`
  - `internal/provider/mapping.go` (explicit HTTP status + structured DOM marker → `FailureKind` / `GateKind` mapping tables, zero prose!)
  - `internal/provider/weversejp/spec.go`
  - `internal/provider/weversejp/provider.go`
  - `internal/provider/weversejp/weversejp_test.go`
  - `internal/provider/weversejp/testdata/fixtures.json` (explicit provenance metadata)
- **Exported Interfaces & Signatures (Store-Free, Engine-Free):**
  ```go
  package provider

  type EndpointSpec struct {
      Name          string
      Method        string
      Host          string
      PathPattern   string
      IsDestructive bool
      IsPayment     bool
      Provenance    domain.FixtureProvenance
      SourceNote    string
  }
  type RequestBuilder struct { ... }
  func NewRequestBuilder(baseURL string, spec EndpointSpec) (*RequestBuilder, error) // fails closed unless ProvenanceFixtureVerified!
  func (rb *RequestBuilder) Build(ctx context.Context, params domain.StepParams) (*http.Request, error)
  func ToEndpointRules(specs []EndpointSpec) []driver.EndpointRule

  // Structured HTTP/DOM mapping tables (B13):
  func MapHTTPOutcome(status int, gateHeader string, redirectPath string, afterOnceDispatch bool) (domain.FailureKind, domain.GateKind)
  func MapDOMGateMarkers(markers []string) domain.GateKind // applies domain.HighestGate precedence

  type StepResult struct {
      OK              bool
      Failure         domain.FailureKind
      Gate            domain.GateKind
      Ambiguous       bool
      PostFingerprint string
  }
  type VerifyEvidence struct {
      Verified       bool
      HeldID         string
      ObservedSlotID string
      VerifiedAt     time.Time
      EvidenceHash   string
  }
  type WatchTarget struct {
      WatchID   string
      AccountID string
      TargetKey string
      FloorAt   time.Time
      SecretRef domain.SecretRef
  }
  type Observation struct {
      Verdict    domain.ObserveVerdict
      Gate       domain.GateKind // if Gate != GateNone, Verdict MUST be ObserveGateBlocked!
      Slots      []domain.Slot
      HeldSlots  []domain.Slot
      LoadedOK   bool
      RawHash    string
  }
  type Provider interface {
      Name() string
      AlertOnly() bool
      EndpointSpecs() []EndpointSpec
      Observe(ctx context.Context, watch WatchTarget) (Observation, error)
      Snapshot(ctx context.Context, watch WatchTarget) (domain.StateSnapshot, error)
      ExecuteStep(ctx context.Context, watch WatchTarget, stepKey string, params domain.StepParams, permit *domain.ConsumedPermit) (StepResult, error)
      VerifyReadBack(ctx context.Context, watch WatchTarget, targetSlotID string) (VerifyEvidence, domain.FailureKind, error)
  }
  ```
- **Invariants:** All provider HTTP calls use `driver.NewGatedHTTPClient(policyGate, ...)` (same gate as browser!); loaded-state verified before judging slots; `Gate != GateNone` overrides `Verdict = ObserveGateBlocked`; `capacity > 0 && !reservable` never selected; Weverse JP synthetic fixtures explicitly tagged for test-only loopback `fakesite` use (live host config fails provenance check until owner capture).
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/provider/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/provider/...
  ```

#### Task `T5.2` — Weverse Shop Stock Watcher (Read-Only, Alert-Only, Hypothesis-Blocked) (`#14`)
- **Depends on:** `T5.1`.
- **Parallel group:** M5-B (parallel with `T5.3b`).
- **Files to create:**
  - `internal/provider/weverseshop/spec.go`
  - `internal/provider/weverseshop/provider.go`
  - `internal/provider/weverseshop/weverseshop_test.go`
- **Invariants:** `AlertOnly() == true`; `ExecuteStep` always fails closed with `domain.FailurePolicyBlocked`; default `EndpointSpec.Provenance == domain.ProvenanceHypothesis` so `Observe` fails closed with `domain.FailureFixtureUnverified` without making any network call; parser unit tests validate stock parsing & `ObserveMaybeSiteChanged` on unknown schema from local JSON fixtures only.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/provider/weverseshop/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/provider/weverseshop/...
  ```

#### Task `T5.3a` — Executor Planner, Dedicated `agentGate` `ToolProxy` & `StepExecutor` Adapter (`B16`, `B19`, `O6`, `R3-7`, `R3-11`)
- **Depends on:** `T0.4`, `T3.3`, `T4.1`, `T5.1`.
- **Parallel group:** M5-B (parallel with `T5.2`).
- **Files to create:**
  - `internal/planner/planner.go` (own package per T5.3 tasking; allowlist updated)
  - `internal/execnode/toolproxy.go`
  - `internal/execnode/step_adapter.go` (bridges `provider.Provider` + `deterministicGate` → `engine.StepExecutor`, binding `permit` on `deterministicGate` ONLY for the duration of a delete step via `defer ClearPermit()`, `R3-7`!)
  - `internal/planner/planner_test.go`
- **Exported Signatures (`R3-11`):**
  ```go
  package execnode

  type Planner struct { ... }
  func NewPlanner(clk domain.Clock) *Planner
  func (p *Planner) UpdateWatches(watches []state.WatchRecord)
  func (p *Planner) NextDue(now time.Time) (state.WatchRecord, bool) // coalesces ticks, honors preheat & per-provider min interval, skips booked/paused/stand_down
  func NewToolProxy(agentGate *driver.PolicyGate, browser *cdp.Browser, httpClient *http.Client, resolver driver.SecretResolver, allowedRefs []domain.SecretRef) agent.ToolProxy
  ```
- **Invariants (`B16`, `O6`, `R3-7`):** `toolProxyAdapter` receives its **own dedicated `agentGate` instance** that NEVER has `BindSingleUsePermit` called on it (structurally impossible for agent tier to consume a delete permit!), AND `cdp.Browser.EvalStructured` is never exposed on `ToolProxy`.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/execnode/...
  GOTOOLCHAIN=local go test -v -count=1 -run 'TestPlanner|TestToolProxy|TestStepAdapter' ./internal/execnode/...
  ```

#### Task `T5.3b` — Executor Daemon Loop, Per-Lease Concurrency, Monotonic Fencing & Planner→Observe→Decide→Promote Glue (`B1`, `B10`, `R3-2`, `R3-3`, `R3-11`, `R3-12`)
- **Depends on:** `T3.2`, `T3.4a`, `T5.3a`.
- **Parallel group:** M5-C1.
- **Files to create:**
  - `internal/execnode/node.go`
  - `internal/execnode/fence.go` (`LeaseTracker` map keyed by `watchID`, per-lease monotonic `local_hard_deadline`, background renewer at `ttl/3`)
  - `internal/execnode/execnode_test.go`
- **Exported Constructor & Methods:**
  ```go
  package execnode

  type Dependencies struct {
      Config         *config.ExecConfig
      State          *rpcclient.Client
      RPC            *rpc.Client
      Engine         *engine.Engine
      AgentMgr       *agent.Manager
      Providers      map[string]provider.Provider
      SessionStore   *driver.SessionStore
      SecretResolver driver.SecretResolver
      Clock          domain.Clock
      Logger         *slog.Logger
  }
  type Node struct { ... }
  func New(deps Dependencies) (*Node, error)
  func (n *Node) RecoverOnStartup(ctx context.Context) error // DrainAndReconcile + ScanUnconfirmedOnce BEFORE claiming!
  func (n *Node) Run(ctx context.Context) error              // errgroup: sync loop + bounded workers (MaxConcurrentWatches=4, MaxConcurrentSagas=1) + renewers + metrics push
  func (n *Node) StepOnce(ctx context.Context) error         // deterministic glue: DrainAndReconcile -> Planner.NextDue -> ClaimPollLease -> Observe -> ReportObservation -> Decide -> PromoteToSaga(Book|Change|VerifyOnly) OR ReleasePollLease (NOTIFY stays in polling!)
  ```
- **Invariants (`R3-2`, `R3-3`, `R3-12`, `R5-2e`):** `StepOnce` drains `execjournal` via `POST /v1/runs/reconcile` (and calls `CompactRun`) before claiming, and refuses watches listed in `locally_halted_watches`; `NOTIFY`/`AlertOnly`/`sold_out`/`stand_down` watches release polling lease without ever promoting to `saga`; `UnresolvedOrphans` watches promote strictly to `RunKindVerifyOnly` (`Engine.ExecuteVerifyOnly`); bounded `MaxConcurrentWatches` (default `4`) & `MaxConcurrentSagas` (default `1`) with independent per-watch `LeaseTracker` deadlines. **`ForceStopRun` Consumer (`R5-2e`):** when `RenewLease` returns `grant.ForceStopRun == true`, `execnode/fence.go` immediately cancels the active run's `ctx` with sentinel cause `ErrPolicyForceStopped`; `engine` handles `ErrPolicyForceStopped` by calling `CompleteRun(..., StatusFailed, nil, FailurePolicyBlocked)` if no unresolved `once` step was dispatched, OR running `O10` separate-ctx `VERIFY` (completing `booked` or `OpenPause(needs_human)`) if a `once` step was already dispatched! **Required test:** `TestTighteningForceStopCancelsRunningSaga`.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/execnode/...
  GOTOOLCHAIN=local go test -v -count=1 -run 'TestExecNode|TestFence|TestStepOnce' ./internal/execnode/...
  ```

#### Task `T5.3c` — Executor Takeover Handoff, Pause-Status Polling & Metrics Push (`B16`, `N10`, `N11`, `R3-11`, `R3-12`)
- **Depends on:** `T4.3`, `T5.3b`.
- **Parallel group:** M5-C2.
- **Files to create:**
  - `internal/execnode/takeover.go`
  - `internal/execnode/takeover_test.go`
- **Invariants (`N10`, `N11`, `R3-12`):** Headless executors (`SelfEnableTakeover == false` or `EnableTakeoverUI == false`) refuse takeover-gated providers/pauses; on `StatusNeedsHuman`, saves per-account session (`0600` atomic), closes automated browser, spawns dedicated takeover browser (`Options{TakeoverMode: true}` — NO `--host-resolver-rules`, NO `Fetch.enable`!), polls `PollPause`/`Sync` for `resumed_by_owner`, claims resume lease, runs `ResumeAfterPause` (`VerifyReadBack`), and cleans up task profile on terminal completion. Pushes fixed-cardinality metrics batch to `POST /v1/exec/metrics` every 15s (never reporting `human_wait_seconds`).
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/execnode/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/execnode/...
  ```

#### Task `T5.4` — Multi-Node End-to-End & Partition Simulation Suite (11 Mandatory Scenarios) (`B20`, `R3-11`)
- **Depends on:** `T2.4c`, `T3.1`, `T5.2`, `T5.3c`.
- **Parallel group:** M5-D.
- **Files to create:**
  - `internal/coord/e2e_test.go`
- **All 11 Mandatory Production-Path E2E Scenarios (Real SQLite WAL + `coord` + `faketsnet` + 2 `execnode`s + `fakesite`):**
  1. Happy-path book → `VERIFY` read-back → `watches.lifecycle_state='booked'` (next poll does NOT re-book!) → booked outbox supersedes pending watching.
  2. Duplicate-held detection when `allow_change_risk=false` → watch transitions to `stand_down`.
  3. Two executors compete → 1 claims; exec-1 partitioned (`SetPartitioned` closes pooled conns!) → exec-1 hits `local_hard_deadline` and self-fences *strictly before* coordinator expires lease and grants `gen+1` to exec-2 → **verified zero double-POST in `fakesite.RequestLog()`**!
  4. Partitioned crash after `once` POST (simulated process kill mid-write) → restarted exec-1 scans `execjournal`, enters `VERIFY` read-back without duplicate POST, confirms booking.
  5. Captcha gate in `AUTO` → `pauses` row opened → owner calls `issue-token` (raw token NOT in DB/idempotency!) → human resolves on `fakesite` → owner calls `pause/resume` with token → exec polls resume → `VerifyReadBack` confirms booked → coordinator records `human_wait_seconds` exactly once.
  6. `ASK` mode / stale terms (`ReviewedAt` > `MaxAgeDays`) → approval requested + outbox prompt → owner CAS approves → `approval_requery` re-reads fresh state → books & verifies.
  7. Ambiguous timeout on `once` POST → `VERIFY` grace window discovers server booking → marks `booked` cleanly without duplicate POST.
  8. Partial-effects mutation + error → `replay_forbidden=1`, `LOUD` drift alert in outbox, automated resume refused.
  9. Destructive change: atomic `changer/prepare` (IDs only) → `permit/consume` before delete POST → single-request `PermitBinding` → (a) happy-path delete+book+verify releases changer, (b) delete succeeds + book fails → `change_slot_lost_needs_human`, changer lease HELD until owner `changer/force-release`, (c) delete fails after permit consumed → burned permit routes to `StatusNeedsHuman` (settled `B15`, no auto-reissue!).
  10. Policy tightening re-gates active run within 1 heartbeat; floor lowering (via `policy/apply` OR `watches/upsert`, `N3`) stays `pending_ack_all` until **both** executors ack (revoking exec-2 unblocks ack-all!).
  11. Coordinator Pi forward clock jump (+40m) does NOT cause premature lease takeover (`O3`), orphaned in-flight `once` step blocks new mutating saga until `VERIFY`-only run (`O2`), and impostor coordinator missing `tag:r-ss-coord` is refused (`O7`).
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/coord/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/coord/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/archtest/...
  # M5 cross-compile check:
  GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build ./internal/...
  GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./internal/...
  ```

---

### Milestone M6: Unified CLI, Doctor, Online Backup, Cross-Compile & Sign-Off

#### Task `T6.1` — Unified CLI (`cmd/slot-sniper`), `doctor`, Backup & Loopback Guardrails (`B7`, `B16`, Non-blocking)
- **Depends on:** `T2.3`, `T5.4`.
- **Parallel group:** M6-A.
- **Files to create:**
  - `cmd/slot-sniper/main.go`
  - `internal/cli/cli.go`
  - `internal/cli/coord.go`
  - `internal/cli/exec.go`
  - `internal/cli/ctl.go`
  - `internal/cli/doctor.go`
  - `internal/cli/cli_test.go`
- **Exported Entrypoint & Subcommands (`R3-1`, `R3-9`, `R3-11`):**
  - `func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int` (`internal/cli/cli.go`)
  - `slot-sniper coord --config <toml> [--unsafe-loopback-test]` (production default uses `tsnettransport` guarded by `!live_tsnet` in prep builds!)
  - `slot-sniper coord backup --config <toml> --out <path>` (online SQLite `VACUUM INTO`, `0600` output; explicitly **excludes `tsnet_state_dir`** credential files, `N13`!)
  - `slot-sniper exec --config <toml> [--unsafe-loopback-test]`
  - `slot-sniper ctl --config <toml> <status|metrics|watch|policy|executor|approval show|approve|approve-compile|pause|changer|run clear>` (`approval show` prints `preimage_json`, `target_hash`, AND for `compile_down` prints full `Recipe.Steps` + `CarriedGates` per `R4-9` so owner never approves blind; `run clear` calls `POST /v1/runs/owner-clear` per `R3-1`!)
  - `slot-sniper doctor --coord-config <toml> --policy <toml>` (offline audit: strict TOML, owner `UserLogin`+`StableID` & `"tagged-devices"` rejection, **warns if coordinator Unix user == current invoking agent user per `O1`**, audits `tsnet_state_dir` permissions/ownership as credential per `N13`, terms freshness, partition quota sum ≤ global cap, fixture provenance report, DB schema check)
  - `slot-sniper version`
- **Invariants:**
  - `--unsafe-loopback-test` binds strictly to `127.0.0.1`, refuses startup if a real `tsnet` state dir exists or `TS_AUTHKEY` is set, and logs a prominent `LOUD` warning.
  - Zero credentials/tokens in CLI flags (`argv`); `ctl pause resume` reads the assistance token **strictly from stdin (`--token-stdin`)** or TTY prompt.
  - Graceful `SIGINT`/`SIGTERM` shutdown via `errgroup` draining HTTP, pollers, and SQLite.
- **Verification commands:**
  ```bash
  GOTOOLCHAIN=local go vet ./...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/cli/...
  ```

#### Task `T6.2` — `Makefile`, Full 3-Target Cross-Compile, `amd64 -race` & Sign-Off Gate (`B20`)
- **Depends on:** `T6.1`.
- **Parallel group:** M6-B (final gate).
- **Files to create:**
  - `Makefile` (`vet`, `test`, `test-arch`, `test-race`, `test-browser`, `build-all`, `doctor-sample`)
  - `design notes` (sign-off checklist template recording Pi runs, `amd64 -race` host + output, Chromium `-tags=browser` host + output, and independent reviewer sign-offs)
- **Exact Release Gate Commands:**
  ```bash
  # 1. Pi (linux/arm64) or amd64:
  GOTOOLCHAIN=local go vet ./...
  GOTOOLCHAIN=local go test -count=1 ./...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/archtest/...

  # 2. All 3 static binaries (prep build, !live_tsnet guard active):
  GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/slot-sniper-linux-arm64   ./cmd/slot-sniper
  GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/slot-sniper-linux-amd64   ./cmd/slot-sniper
  GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/slot-sniper-windows-amd64.exe ./cmd/slot-sniper
  ./dist/slot-sniper-linux-arm64 version

  # 3. Assigned linux/amd64 host (48-bit VA required for TSan):
  GOTOOLCHAIN=local go test -race -count=1 ./...

  # 4. Assigned Chromium-equipped host (WSL / cloud amd64):
  GOTOOLCHAIN=local SLOT_SNIPER_REQUIRE_BROWSER=1 go test -v -tags=browser -count=1 ./internal/driver/cdp/...
  ```

---

## 6. Escalation Rules (Executors vs design vs Coordinator/Owner)

Executors implement their assigned task unit strictly against §5 without making unreviewed architectural, wire-contract, or safety trade-offs.

| Category | Must Escalate to **design** (Architecture/Design) | Must Escalate to **Coordinator / Owner** | Executor **Decides Locally** |
|---|---|---|---|
| **Dependencies & Toolchain** | Adding, removing, or bumping any module in `go.mod`; enabling `cgo`; changing SQLite/browser/RPC libraries | Upgrading system Go toolchain past `1.24.4` (e.g. for `tailscale.com@v1.106+` pre-enrollment) | Stdlib helper usage inside owned package |
| **Domain Semantics & Safety** | Changing any closed enum, route-table authz rule (§2.4), partition table (§1.3), tier escalation table (§1.4), `StateFingerprint` contents, or `EndpointSpec` gate invariant | Any proposal to alter settled semantics from `docs/SPIKE_LESSONS.md` or waive a milestone gate | Internal unexported helpers, error formatting text (never parsed by gates!), table-driven test fixtures |
| **Schema & Contracts** | Changing `0001_init.sql` constraints/CHECKs/FKs, adding `0002_*.sql`, altering `internal/state.Client` or `internal/rpc` DTOs, or modifying `internal/archtest` DAG rules | Breaking changes to deployed DB files post-M6 | Internal SQL phrasing, prepared statements, private struct layout |
| **Tailnet, Credentials & Live Sites** | Changing `internal/transport` seam or `PrincipalClass` rules | **ALL** live tailnet enrollment (`-tags=live_tsnet`), auth keys, ACLs, **ALL** live provider calls/captures, **ALL** secret provisioning, or installing Chromium | Synthetic fixtures in `testdata/`, local `fakesite` routes, `faketsnet` peers |
| **Test Hosts & Failures** | Cross-package race or architectural conflict unfixable inside owned files | Assigning/provisioning the `linux/amd64` host for `-race` and Chromium host for `-tags=browser` (or recording an owner-approved gate deferral in `design notes`); running `git init` | Extra unit/table/fuzz/property test cases in `*_test.go` |

**Standing Sign-Off Discipline (fixes spike #16):** Every task unit runs through: implementation → `go vet` + unit tests + `archtest` → independent review against §5 invariants & edge cases → coordinator verification (including `amd64 -race` on concurrency packages) logged in `design notes`. Zero self-sign-off.

---

## 7. Risks & Open Questions (with Recommended Defaults)

| ID | Risk / Open Question | Impact | Recommended Default & Gate Owner |
|---|---|---|---|
| **R1** | **Pi `rpi-v8` 39-bit VA breaks `go test -race`** (verified: `FATAL: ThreadSanitizer: unsupported VMA range (Found 39 - Supported 48)`). | `-race` cannot execute on this Pi. | **Default:** Assign the `linux/amd64` cloud VM or WSL2 executor as the mandatory `-race` host for M1–M6. If unavailable during early milestones, **coordinator + owner** must record an explicit gate deferral in `design notes` naming the target host before advancing (zero silent skips). |
| **R2** | **`tailscale.com@v1.86.5` pinned for Go 1.24.4 vs current `v1.106.x`**. | Safe for prep (`!live_tsnet` prevents enrollment), but **blocking before live tailnet enrollment** to stay current on Tailscale security/control-plane updates. | **Default:** Keep Go `1.24.4` (`GOTOOLCHAIN=local`) + `v1.86.5` for M0–M6 prep; before first live enrollment (post-M6), owner approves upgrading Go to `1.25`/`1.26` and bumping `tailscale.com` inside isolated `internal/transport/tsnet`. |
| **R3** | **No Chromium binary on Pi for M4 `//go:build browser` tests**. | M4 requires real-Chromium kill/restart, CDP `Fetch` gate, and takeover proof (`#15`). | **Default:** Assign the WSL/Windows or cloud `linux/amd64` executor with Chromium installed as the M4/M6 browser gate host (`SLOT_SNIPER_REQUIRE_BROWSER=1`). If not yet provisioned at M4, log explicit owner-approved deferral in `design notes`; M6 cannot sign off without it green. |
| **R4** | **SQLite `synchronous=FULL` write latency on Raspberry Pi SD card**. | Trades peak write throughput for power-loss durability on committed `once` intents, permits, and lease generations. | **Default:** Keep `synchronous=FULL` (`T1.1`); measure p99 write latency via `obs.ObserveSQLiteWrite` during M1/M5 tests. Only reconsider if p99 exceeds 50ms under realistic poll/run load (requires design review). |
| **R5** | **Windows DACL (`session_windows.go`) & Job Object (`proc_windows.go`) runtime behavior**. | Cross-compilation (`GOOS=windows GOARCH=amd64`) is verified on Pi, but runtime Win32 API execution can only be observed on Windows. | **Default:** Verify `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build` at M4 & M6 on Pi, and run `go test ./internal/driver/...` on Owner's Windows/WSL executor before deploying a Windows executor. |
| **R6** | **Fixture provenance for Weverse JP & Weverse Shop (`#14`)**. | Synthetic fixtures validate mechanics only; Weverse Shop endpoint remains a hypothesis. | **Default:** Keep `ProvenanceFixtureVerified` gate enforced; Weverse Shop stays `ProvenanceHypothesis` (blocked) + `AlertOnly=true` until owner runs offline capture + terms re-read post-M6. |
| **R7** | **Git repo hygiene & `.gitignore`** (`git init` already performed by coordinator). | Ensure build artifacts, DBs, and logs stay untracked during parallel execution. | **Default:** Keep `.gitignore` excluding `dist/`, `*.db*`, `*.log`, `*.exe` across all executor units. |
| **R8** | **Executor `execjournal` + `exec_state.json` disk growth on long-lived executors**. | Unbounded `journal.jsonl` would eventually grow on disk. | **Default:** `execjournal.CompactRun(runID, upToSeq)` (called on clean sync after coordinator acks each per-run reconcile chunk) rotates/truncates synced records atomically (`0600`) while keeping other interleaved/unsynced runs intact (`R5-7`). |
| **R9** | **Owner Decision (`O1`): Coordinator OS user isolation on Raspberry Pi.** | Running `coord` as Unix user `agent` alongside the agent AI agent lets the agent bypass SQLite & `tsnet_state_dir` permissions, making the agent ceiling **advisory on the Pi**. | **Default:** Prep code is unaffected; `doctor` warns on user collision. **Owner decision required before live enrollment:** provision a dedicated Unix user (e.g. `slotsniper`) or separate host for `coord` that `agent` cannot access. |
| **R10** | **Owner Decision (`O8`): Plain `tsnet.Listen` (WireGuard AEAD) vs `tsnet.ListenTLS`.** | `ListenTLS` requires enabling tailnet-wide MagicDNS + HTTPS certificates (publishing `*.ts.net` hostnames to public CT logs). | **Default:** Plain `tsnet.Listen` over WireGuard AEAD + mutual `WhoIs` (zero tailnet admin changes, zero CT-log disclosure). Owner may optionally opt into `UseTLS: true` before live deployment. |
| **R11** | **Owner Decision (`B15`): Delete-permit reissue semantics (Proposed Change).** | Settled spike semantics: strictly one permit per `(provider, account_id, held_id)` — burned permit goes to human. Optional owner-only `POST /v1/permits/reissue` (after verified-still-held read-back) would alter settled semantics. | **Default:** Keep settled semantics (burned permit → `StatusNeedsHuman` + manual resolution / `ctl changer force-release`; **no** `permits/reissue` endpoint in M1–M6). Add `permits/reissue` ONLY if owner explicitly approves this proposed semantic change. |
| **R12** | **Owner Decision (`N11`): Takeover-gated providers on headless cloud VM executors.** | Cloud VM executors have no human-reachable display for same-session captcha/OTP/payment takeover. | **Default:** Headless executors (`EnableTakeoverUI=false`) cannot claim takeover-gated providers or takeover pauses; route takeover-capable watches to owner workstation / WSL2 (`linux/amd64`) executor. |

---

## 8. Execution & Parallelism Map (For Coordinator Dispatch, Rev 7)

```mermaid
flowchart TD
    T01["T0.1+T0.1b Domain Core + Fixes"] --> T01c["T0.1c domain/policy_types.go + RetentionConfig"]
    T01 --> T02["T0.2+T0.2b Obs/Redact/Metrics"]
    T01 --> T42["T4.2+T4.2b Local fakesite"]
    T02 --> T21["T2.1 Transport + faketsnet + loopback"]
    T02 --> T41["T4.1 Driver Gate + HTTP + Secrets + Session"]

    T01c --> T03["T0.3 Strict TOML Config"]
    T01c --> T04["T0.4 internal/state + Full-Table archtest"]
    T03 --> T04
    T01c --> T14["T1.4 Policy + Full Diff Taxonomy + Partition"]

    T04 --> T11["T1.1 Encapsulated SQLite WAL + 0001_init.sql"]
    T02 --> T11
    T11 --> T12["T1.2 Leases + ClockSync + Guards + Changer"]
    T14 --> T12
    T12 --> T13a1["T1.3a1 Policy Sync/AckAll/Executors/Watches/Obs"]
    T14 --> T13a1
    T13a1 --> T13a2["T1.3a2 Runs/Steps/Pauses/Orphans/Reconcile"]
    T13a2 --> T13b["T1.3b Approvals/Tokens/Idem/Budgets/Cache/Retention/storeclient"]

    T03 --> T22["T2.2 Unified authz (39 Ops)"]
    T21 --> T22
    T21 --> T23["T2.3 Guarded tsnet + Mutual WhoIs"]
    T04 --> T24a["T2.4a RPC DTOs + Backend + 42-Route Table"]
    T22 --> T24a
    T24a --> T24b["T2.4b RPC Server Handlers + Client"]
    T24b --> T24c["T2.4c Early coord Assembly"]
    T13b --> T24c
    T14 --> T24c

    T24c --> T31["T3.1 Notify Sinks + Watchdog + coord loops"]
    T24b --> T32["T3.2 execjournal + state/rpcclient + Quarantine"]
    T14 --> T32
    T04 --> T33["T3.3 AgentHarness + Manager"]
    T13b --> T34a["T3.4a Store-Free Engine + VerifyOnly"]
    T33 --> T34a
    T34a --> T34b["T3.4b Production-Path Engine RPC/Partition E2E"]
    T31 --> T34b
    T32 --> T34b

    T41 --> T43["T4.3 chromedp + OOPIF Fetch + Takeover + Browser Kill"]
    T42 --> T43

    T41 --> T51["T5.1 Provenance + Mapping + Weverse JP"]
    T42 --> T51
    T51 --> T52["T5.2 Weverse Shop (Hypothesis-Blocked)"]
    T51 --> T53a["T5.3a Planner + agentGate ToolProxy + StepAdapter"]
    T33 --> T53a
    T53a --> T53b["T5.3b ExecNode Daemon + Concurrency + Fence"]
    T32 --> T53b
    T34a --> T53b
    T53b --> T53c["T5.3c Takeover Handoff + Metrics Push"]
    T43 --> T53c
    T52 --> T54["T5.4 11-Scenario Multi-Node E2E"]
    T53c --> T54
    T34b --> T54

    T23 --> T61["T6.1 Unified CLI + Doctor + Backup"]
    T54 --> T61
    T61 --> T62["T6.2 Makefile + Cross-Compile + Mandatory -race/Browser Sign-Off"]
```

**Immediate Safe & Next Unblocked Waves:**
1. **Safe immediately (no blockers):** `T0.1b` (domain fixes + core types), `T0.2b` (`obs` fixes + `ExecutorMetricsBatch`), `T4.2b` (`fakesite` fixes + Rev 5 routes), `T2.1` (`transport` + `faketsnet` + `loopback`), `T2.3` (`tsnet` prep adapter), `T4.1` (`driver`).
2. **Unblocked immediately on Rev 7 M1 sign-off:** Full M1 freeze (`0001_init.sql` in `T1.1` → `T1.2` → `T1.3a1` → `T1.3a2` → `T1.3b`), alongside already-cleared `T0.1c`, `T0.3`, `T0.4`, `T1.4`.
