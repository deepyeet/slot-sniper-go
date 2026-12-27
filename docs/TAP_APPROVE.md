# `slot-sniper-go` — Phone Tap-Approve Owner Surface & Pre-Approved Spend Envelope (Design, v2)

> **Status:** **Design v2 — design Adjudicated & Approved** (incorporates all 16 blocking findings `B1–B16` and 14 non-blocking findings `N1–N14` from independent independent review [design notes](design notes)). **Design-only this turn:** zero Go code, SQLite schema, `coord.toml`, `policy.toml`, Tailscale ACLs/tags, or live configs were modified.  
> **design Final Approval Verdict:**
> - **Track A (Phone Tap-Approve Surface, `T8.1`–`T8.3`):** **APPROVED FOR IMPLEMENTATION (design)** once the owner completes two non-design pre-build gates: (1) confirm/apply Diff 1 owner bindings + run the 5-minute phone Chrome plain-HTTP `:443` probe (§4.3), and (2) confirm the Track A config toggles in §7.2 (chat-bridge webhook + HMAC secret file, `display_timezone`, 30s resume-grace toggle).
> - **Track B (Pre-Approved Spend Envelope, `T9.1`–`T9.6`):** **ARCHITECTURE APPROVED, HELD DESIGN-ONLY** until (1) Track A is live, (2) `ss-exec-1` is re-enrolled with a non-ephemeral key, (3) at least one real paid checkout flow is captured to `ProvenanceFixtureVerified`, and (4) [design notes](design notes) is approved if non-empty `payment_method_ref` is used.  
> **Baseline Verified:** `HEAD` (`slot-sniper-go` on Pi; `ss-coord` deployed in root Docker stack at `ss-coord.example.ts.net:443`, `tag:r-ss-coord`, plain `tsnet.Listen :443` over WireGuard AEAD; `ss-agent-ctl` bound read-only with `accounts = []`; owner binding still placeholder; `weversejp` and `weverseshop` both `ProvenanceHypothesis`).  
> **Hard Safety Boundary:** No link is bearer-capable; every request authenticates via coordinator-side Tailscale `WhoIs` (`UserLogin` + pinned `AllowedNodeIDs` + `len(Tags) == 0`). `agent_ctl` (`tag:p-ss-agent-ctl`) and `executor` (`tag:p-ss-exec`) are explicitly denied (`403`) on every tap-approve route. Fail closed everywhere.

---

## 0. reviewer Independent Design Review Adjudication (`design notes` → v2)

Every finding from [design notes](design notes) was verified directly against the repository before adjudication.

### 0.1 Blocking Findings (`B1–B16`)

| ID | Finding Summary | Disposition | v2 Resolution |
|---|---|---|---|
| **B1** | Notification path assumed, unauthenticated `WebhookSink`, LLM-reformatted chat message & missing `approval_url`/timezone | **Accept** | Coordinator deterministically renders `message_text` + `approval_url` (from `TapUIConfig.PublicBaseURL`) + timezone-labeled expiry (`TapUIConfig.DisplayTimezone`) into `outbox` payloads for `approval`, `approval_remind`, and `spend_receipt`; agent forwards `message_text` verbatim (zero LLM reformatting). Added config-only `WebhookHMACSecretFile` (`0600` file, never literal in TOML; fail-closed required when `TapUI.Enabled && WebhookURL != ""`) so `WebhookSink` signs `X-Slot-Sniper-Timestamp` + `X-Slot-Sniper-Signature: sha256=<hmac>` (§1.4.6, §1.5, `T8.1`). External chat-bridge receiver remains an explicit owner/agent wiring prerequisite (§7.2). |
| **B2** | "agent can check status/run" is false when `agent-1` has `accounts = []` (`reads.go:170`, `backend.go:148`) | **Accept** | Verified in code (`accountFilter` returns `1 = 0` for empty accounts). Dropped the false tracking claim under `accounts = []`: default posture keeps `agent-1` at `accounts = []` and relies strictly on HMAC-signed `WebhookSink` push (B1). Documented explicit owner opt-in option to bind specific named accounts (never `"*"`) on `agent-1` if status/run polling is desired, calling out the read-visibility widening explicitly (§1.4.6). |
| **B3** | CSRF token lacks purpose/resource binding across `decide`, `pause_watch`, and `kill_envelope` | **Accept** | Added mandatory `Purpose` (`"decide_approval"` \| `"pause_watch"` \| `"kill_envelope"` \| `"kill_all_envelopes"`) and `ResourceID` (`approval_id` \| `watch_id` \| `envelope_id` \| `"*"`) to `csrfPayload`, verified server-side. Each confirmation view mints only its own purpose token; specified `GET /approve/envelopes/{id}` account authz & `404` behavior; added cross-purpose replay tests to `TestTapUICSRFMatrix` (§1.3, `T8.2`). |
| **B4** | Track A asserts `Cost: ¥0` and event names that do not exist in `Slot` / `WatchSpec` / `approvalPreimage` | **Accept** | Removed fabricated `¥0 (free benefit)` and event-title claims from Track A. Track A renders strictly fields verified in coordinator state (`provider`, `account_id`, `watch_id`, `target_key`, `target_slot_id`, `target_starts_at_utc`, `held_id_to_delete`, `effective_floor_at_utc`, `effective_mode`) and states honestly: `"Price: Not verified in v1 — any payment screen will pause for manual takeover"` (§1.5). |
| **B5** | `coord.go` mount wiring (`NewHTTPServer(combined)` vs `Serve` `Wrap`) + tapui `WhoIs` 5s timeout wrapper | **Accept** | Verified in `internal/coord/coord.go:246-247,391-395` and `internal/rpc/server.go:25-38`. Pinned exact wiring in §1.1 & `T8.2`: construct `combined`, assign BOTH `svc.handler = combined` AND `svc.server = rpc.NewHTTPServer(combined)`, update `Service.Handler()` contract, require a non-`Wrap` `faketsnet` `Serve()` test hitting `/approve`, and wrap `deps.WhoIs` with a 5s timeout inside `tapui.NewHandler`. |
| **B6** | `classMatchesPeerShape` unexported (`middleware.go:533`), `tapui.Backend` vs `rpc.Call` mismatch, `OpApprovalPoll` allows executors | **Accept** | Exported single shared `authz.ClassMatchesPeerShape(class, peer)` in `internal/authz` used by both `rpc` and `tapui`; pinned concrete `coord.backend` adapter helper `requireOwnerAccount(p authz.Principal, accountID string)` in `T8.1`; stated explicitly that the pre-route `principal.Class == PrincipalClassOwner` gate is **load-bearing** for denying executors while `AuthorizeClass(p, op)` is secondary defense (§1.1, `T8.1`, `T8.2`). |
| **B7** | Overnight `ASK` re-request storm (~12 alerts/hr) deferred as optional; `EnableWatchPauseButton` default conflicted | **Accept** | Pulled **auto-pause after `N` consecutive unanswered expiries** (`MaxConsecutiveExpiredApprovals`, default `2`, pure tightening + single `watch_auto_paused` `NOTICE`) directly into Track A (`T8.1`, zero schema change). Unified `EnableWatchPauseButton` default to `true` across `T8.1`, §4.2, and §7.2 (§1.4.2, `T8.1`). |
| **B8** | `ask_spend` named but not plumbed across `RequestApproval`, `approvalPreimageForRun`, `ClaimResumeLease`, engine | **Accept** | Specified complete end-to-end `ask_spend` lifecycle in §2.6 & dedicated Track B unit `T9.3`: `SpendApprovalInput`, preimage v3 quote fields bound into `target_hash`, resume re-derivation enforcing `envelope.Enabled && now < ExpiresAtUTC && AskOnOverage && cap`, and strict kill/expiry fail-closed between tap and resume. |
| **B9** | Envelope state never reaches `policy.Evaluate` / `evalDecision` / `RenewLease`; "paid" determination unspecified | **Accept** | Specified `policy.EvalInput` paid/envelope fields, listed every call site (`store/leases.go:evalDecision`, `engine/engine.go:policyGate`, `policy/partition.go:EvaluatePartition`), defined deterministic fail-closed `ActionIsPaid` rules, and verified `RenewLease` force-stop path on kill-switch + added `TestKillEnvelopeForceStopsInFlightRunAtRenewLease` (§2.2, §2.4, `T9.1`–`T9.2`). |
| **B10** | Price provenance executor-asserted; actual-underreporting cap leak; `ActionIntent.AmountMinor` egress trust gap | **Accept** | Specified: (a) coordinator derives initial `ReserveSpend` price from `observations.slots_json` (`runs.obs_id`), (b) cap accounting counts `MAX(reserved_minor, actual_minor)` against `max_total_spend_minor` so under-reported actuals never free cap (only pre-permit `released_unspent` frees cap), and (c) stated honest egress trust model for `PaymentPermitBinding` (`ActionIntent.AmountMinor`/`Currency` supplied by deterministic `ProvenanceFixtureVerified` provider step, never agent tier; body-vs-intent residual trust explicitly named per `PLAN.md §1.5 B2`) (§2.2, §2.5, §2.8). |
| **B11** | Quantity unsafe (`qty <= max` vs `qty == intended`, engine hardcodes `Quantity: 1`), unit/total & `int64` overflow | **Accept** | Added `WatchSpec.IntendedQuantity` (default `1`, validated `<= envelope.MaxQuantityPerOrder`), passed to `engine.bookPhase` (removing hardcoded `1`), enforced **exact `quote.Quantity == watch.IntendedQuantity`** at checkout re-read, unified all-in total basis (`quote.TotalMinor <= max_unit * qty` and `>= min_unit * qty`, `TapOverageCapMinor` per-unit all-in), and added magnitude caps (`MaxUnitPriceMinor <= 1e12`, `MaxQuantityPerOrder <= 100`, `MaxTotalSpendMinor <= 1e13`) eliminating `int64` overflow (§2.2, §2.5, §2.8). |
| **B12** | Cap accounting per status, order counting, `WindowKind` (`utc_month`/`lifetime`), shared envelopes, watch↔envelope validation | **Accept** | Added exact money+order accounting table per `spend_ledger.status` (§2.2), added `WindowKindUTCMonth` (`YYYY-MM`) and `WindowKindLifetime` (`"lifetime"`) in UTC, defined shared-envelope pooling semantics, and enumerated all 6 `PolicySpec.Validate` watch↔envelope cross-checks (§2.2, §2.8). |
| **B13** | Incomplete `ClassifyDiff` taxonomy for envelope fields; identity matching; "ack-gated" wording | **Accept** | Added exhaustive field-by-field `ClassifyDiff` table covering every `SpendEnvelope` field + `WatchSpec.SpendEnvelopeID` + `WatchSpec.IntendedQuantity`, specified `EnvelopeID` + `(Provider, AccountID)` identity matching (strict OR), and clarified that loosening activates immediately while executors must ack before claiming new leases (§2.3). |
| **B14** | Migration `0002` FK rebuild (`observe_act_cache`), missing `step_attempts.failure_kind` CHECK rebuild, retention, `CanonicalHash` v2→v3 | **Accept** | Specified exact FK-safe migration procedure in `migrate.go`/`0002` (toggle `PRAGMA foreign_keys = OFF` outside tx + `PRAGMA legacy_alter_table = ON` + rebuild BOTH `approvals` and `step_attempts` + recreate indexes + `PRAGMA foreign_key_check` = 0 before commit), `RunRetention` order (`payment_permits` before `spend_ledger`), `CanonicalHash` v2→v3 compatibility (verified `requireAck` compares DB `policies.hash` so existing v2 active policy stays acked until next `ApplyPolicy`), and mandatory populated-0001 DB migration test (§2.8, `T9.2`). |
| **B15** | Track B omits `rpc` DTOs/handlers/client, `state`/`rpcclient`, `execnode`, `provider` quote seam, `ctl envelope kill`, `ask_spend`; LOC not credible | **Accept** | Re-broke Track B into 6 complete units (`T9.1`–`T9.6`) explicitly naming every omitted layer, and re-estimated honestly: Track A **~1,150–1,350 prod / ~950–1,150 test (~2,100–2,500 total)**, Track B **~3,200 prod / ~3,080 test (~6,280 total)** (§3, §7.1). |
| **B16** | Spend RPC request fields, `requireSagaLease` binding, idempotency/cacheability, consume→submit crash window | **Accept** | Added complete Track B per-RPC authz/lease/idempotency table mirroring `changer.go` & `budgets_cache.go`, plus explicit consume→submit crash recovery via `execjournal.ScanUnconfirmedOnce()` → `VerifyReadBack` → `needs_human` + `LOUD` (§2.8). |

### 0.2 Non-Blocking Findings (`N1–N14`)

| ID | Finding Summary | Disposition | v2 Resolution |
|---|---|---|---|
| **N1** | `Origin` vs short-name `AllowedHosts`; absolute-form URI; `X-Forwarded-*` ignored | **Accept** | Derive expected `Origin` from the validated (allowlisted) `r.Host` of the same request; reject absolute-form URIs; ignore all `X-Forwarded-*` headers; test both FQDN and short-name hosts (§1.3, `T8.2`). |
| **N2** | `RequestHash` derivation, distinct tap endpoint scope, restart-replay caveat, pause idem key | **Accept** | Defined distinct tap idempotency endpoints (`POST /approve/{approval_id}/decide`, `POST /approve/watches/{watch_id}/pause`), exact `RequestHash` formulas (excluding ephemeral `csrf_token`), and scoped replay-200 claim to same-process retries (§1.3, `T8.2`). |
| **N3** | `SetWatchEnabled(false)` / `KillSpendEnvelope` policy-version churn on repeat; global spend kill unspecified | **Accept** | Verified in `internal/store/policy_watches.go:1283-1360`. Specified idempotent no-op when watch/envelope is already disabled (zero version/tightening churn), and specified Global Spend Kill-Switch (`POST /approve/envelopes/kill-all`, `ctl envelope kill --all`, owner `Accounts == ["*"]`) (§1.4.2, §2.4, `T8.1`, `T9.5`–`T9.6`). |
| **N4** | Rate-limit placement vs `WhoIs` amplification; bounded map eviction; concurrent POST cap scope | **Accept** | Added pre-`WhoIs` per-IP token bucket (LRU-capped at 1,024 IPs, `20/min` burst `10`), kept per-`NodeID` buckets post-`Resolve`, and scoped max `4` concurrent POSTs per `NodeID` (§1.4.5, `T8.2`). |
| **N5** | 30s resume-grace interaction with preimage invalidation; explicit receipt states; cite `resumeLoop` | **Accept** | Verified exact resume cadence at `internal/execnode/takeover.go:676-693` (`SyncIntervalSeconds`, default `5s`); enumerated all 6 receipt states on `GET /approve/{id}`; kept 30s grace floor as explicit owner toggle recording `grace_extended` in audit (§1.4.2, §7.2). |
| **N6** | Timezone rendering hardcoded to JST in examples | **Accept** | Added `TapUIConfig.DisplayTimezone` (IANA tz, default `"UTC"`, validated via `time.LoadLocation`); chat carries explicit zone abbreviation; web embeds UTC ISO-8601 + `Intl.DateTimeFormat` localization (§1.5, `T8.1`, `T8.2`). |
| **N7** | `ask_change` confirm displacement/delay; selectable text (no clipboard on `http://`); CLI syntax; queue projection; disabled 403 test | **Accept** *(code note: `ctl approval approve` also dispatches at `ctl.go:258`, standardized on canonical `cli.go:53-54`)* | Displaced `ask_change` confirm button + 600ms enable delay; rendered CLI commands (`ctl approve <id>`, `ctl approval show <id>`, `ctl approve-compile <id>`) in selectable `<pre>` blocks; projected queue recent receipts without raw `preimage_json`; added `TestTapUIDisabledByDefaultDeniesAgentAndExecutor` (§1.5, `T8.2`). |
| **N8** | Failed-attempt log fields per failure class; tapui `reason` sanitization; `grace_extended` audit flag | **Accept** | Specified exact log attributes per failure class (`401` vs `403`), required tapui to strip control chars & cap `reason <= 200` B before calling backend, and added `GraceExtended bool` to `DecideAuditMeta` (§1.4.4, `T8.1`, `T8.2`). |
| **N9** | `TapUIConfig` defaults vs validation when disabled; `AllowedHosts` port vs `ListenAddr`; `EnableWatchPauseButton` default | **Accept** | Applied defaults in `applyDefaults()`/`normalizeCoordConfig()` when `Enabled == true`, allowed zero struct when `Enabled == false`, validated `AllowedHosts` port vs `ListenAddr` and `PublicBaseURL`, and unified `EnableWatchPauseButton = true` (§4.2, `T8.1`). |
| **N10** | Stale file:line citations in v1 (`gate.go:549-552`, `leases.go:571-577`, `config.go:93-94`) | **Accept** | Verified and refreshed every single citation across the entire doc + Verification Ledger (§6) and re-ran baseline tests on Pi. |
| **N11** | phone probe should test exact chat app, Tailscale split-tunneling, persistence across app restarts; note Chrome PNA | **Accept** | Expanded §4.3 probe checklist with chat-app Custom Tab vs full Chrome, split-tunneling state, and app-restart persistence; noted Chrome PNA as non-load-bearing context in §1.3. |
| **N12** | `PaymentMethodRef` depends on `design notes`; empty-ref semantics unstated | **Accept** | Verified `design notes` exists; added it as a Track B gate (§7.2) and defined empty `PaymentMethodRef == ""` = saved-payment-method / account-bound checkout only (§2.8). |
| **N13** | Case D auto-disable mechanism & race safety; partial read-back evidence without charged amount | **Accept** | Specified in-tx `disableEnvelopeOnAnomalyTx` inside `ReconcileSpend` (`principal_id = "system:anomaly"`, `tightening_rev++`, `LOUD` outbox — serialized by `BEGIN IMMEDIATE`, zero race with `ApplyPolicy`), and specified partial read-back without amount → `expired_assumed_full` + `needs_human` + `LOUD` (§2.5, §2.8). |
| **N14** | Coordinator `checkClockSync()` gate on spend paths vs emergency kill | **Accept** | Required `checkClockSync()` on `ReserveSpend`, `AdjustSpendReservation`, `ConsumePaymentPermit`, and `ExpireSpendReservations`; explicitly exempted `KillSpendEnvelope` (emergency stop must always work, matching `ForceReleaseLease`) (§2.4, §2.8). |

---

## Summary (Read This First)

- **How phone tap-approve works (Track A — Approved for build post-probe):**
  1. When an `ASK` watch (or `AUTO` capped to `ASK` by stale terms) needs approval to book or change a slot, the coordinator persists the `approvals` row and renders a deterministic plain-language `message_text` + FQDN link (`http://ss-coord.example.ts.net:443/approve/<approval_id>`) directly into `outbox`.
  2. Coordinator delivers the outbox record to the chat bridge via `WebhookSink` signed with `X-Slot-Sniper-Signature` (HMAC-SHA256 from a `0600` secret file). agent forwards `message_text` verbatim (no LLM reformatting, no tokens/secrets in chat, and `agent-1` stays locked at `accounts = []` by default).
  3. Owner taps the link on phone over Tailscale. **No app install, no password:** the coordinator verifies phone's cryptographic Tailscale `WhoIs` identity (`owner@example.invalid` + pinned phone `StableID`, untagged) on every request. Anyone else — including agent (`tag:p-ss-agent-ctl`), an executor, or anyone with a leaked link — gets `401`/`403`.
  4. The page is dark, one-handed, self-contained plain English showing only verified state (explicitly noting Track A does not verify item price; any payment screen pauses for manual takeover). One tap for `ask_book`; displaced, delay-guarded 2-step confirm for destructive `ask_change`; `compile_down` shows read-only CLI instructions. `GET` is strictly read-only; `POST` enforces a 4-layer cookie-free CSRF defense with purpose- and resource-bound tokens. Unanswered approvals auto-pause the watch after 2 consecutive expiries (preventing overnight alert storms).
- **How spending money works without losing fast drops (Track B — Architecture Approved, Held Design-Only):**
  1. **Standing policy = pre-approval:** For paid slots or products that vanish in seconds, Owner defines a bounded `SpendEnvelope` in `policy.toml` via CLI (`account`, `provider`, exact target/SKU allowlist, `currency`, `min_unit_price_minor` sanity floor, `max_unit_price_minor` ceiling, UTC window `max_total_spend_minor` & `max_orders_per_window`, `expires_at_utc`, optional `payment_method_ref`).
  2. **Inside envelope = ZERO TAP:** In `AUTO` mode with fresh `Terms`, exact `quote.Quantity == watch.IntendedQuantity`, and all-in checkout total inside the envelope, the executor reserves spend (coordinator-derived from observation), consumes a single-use deterministic `PaymentPermitBinding` (structurally unreachable by LLM/agent tier), submits payment, and verifies via `VerifyReadBack`. Owner immediately receives a verified receipt + remaining cap + emergency kill-switch link in chat.
  3. **Outside envelope = FAIL CLOSED:** Price in the optional bounded overage band falls back to an exact-price-bound phone tap (`ask_spend`, where even +1 minor unit above the tapped quote aborts); expired/killed envelope, exhausted cap, wrong currency/quantity, or network partition hard-blocks with ¥0 spent. Single-envelope and global emergency kill-switches work from the phone in 1 tap (pure tightening, idempotent no-op on repeat, force-stops in-flight runs at both `RenewLease` and synchronous `ConsumePaymentPermit`).
- **Honest Build Sizing (§7.1):**
  - **Track A (`T8.1`–`T8.3`):** **~1,150–1,350 prod LOC + ~950–1,150 test LOC (~2,100–2,500 total LOC)**, **0 SQLite migrations**, **0 new `go.mod` deps**, **0 ACL changes**.
  - **Track B (`T9.1`–`T9.6`):** **~3,200 prod LOC + ~3,080 test LOC (~6,280 total LOC)**, **1 forward-only SQLite migration (`0002_spend_envelope.sql`)** + full `amd64 -race` gate re-run.

---

## 1. Architectural Decisions (Decisions 1–6)

### 1.1 Decision 1: Serving Surface, Plain-HTTP Tailnet UX, Route Table & `archtest` Boundaries

#### Surface Choice: In-Process `internal/tapui` Mounted on Coordinator `:443` (RECOMMENDED)

| Criterion | Option 1A: In-Process `internal/tapui` on Coordinator `:443` **(CHOSEN)** | Option 1B: Separate Sidecar Container | Option 1C: agent-App / Chat Button Relay |
|---|---|---|---|
| **End-to-end `WhoIs` owner identity** | **Native 1:1** — coordinator inspects phone's WireGuard peer directly (`UserLogin` + pinned `StableID` + `len(Tags)==0`). | **BROKEN** — coordinator sees sidecar's `NodeID`, not phone's, forcing header-trusted identity (forbidden by `PLAN.md`) or an owner-privileged proxy. | **BROKEN (catastrophic)** — requires giving agent (`tag:p-ss-agent-ctl`) `OpApprovalDecide`, destroying the 4-op read-only agent ceiling. |
| **Containers / `tsnet` nodes / Tailscale ACLs** | **0 new containers, 0 new nodes, 0 new tags, 0 ACL edits** — reuses already-deployed grant `owner -> tag:r-ss-coord tcp:443` (`design notes §11`). | +1 container, +1 `tsnet_state_dir` private key, +1 tag, +2 ACL grant edges, +1 Ansible role. | Breaks agent ceiling; widens blast radius of VM/prompt-injection compromise to live bookings/spends. |
| **RPC 42-route table & `archtest` impact** | **Zero pollution of `internal/rpc`** — top-level prefix dispatch in `coord.go` routes `/approve*` to `internal/tapui`, leaving the 42-route JSON-RPC mux verbatim. Zero `internal/store` import in `tapui`. | Separate binary/process. | Widens `authz.agentCeiling` and `rpc.agentCeilingOps`. |
| **New `go.mod` deps** | **0** (`html/template`, `crypto/hmac`, `crypto/sha256`, `crypto/rand`, `net/http` — pure stdlib). | +1 deployment unit. | External chat platform coupling. |

#### Plain HTTP over WireGuard (`:443`) on phone Chrome — Verified Code Constraints vs On-Device Unknowns

1. **Why v1 stays plain HTTP on `:443` (verified in code):**
   - Coordinator currently binds plain `tsnet.Listen(":443")` (`CoordConfig.UseTLS = false`, `internal/config/config.go:93-94`, `internal/transport/tsnet/tsnet.go:630-637`).
   - Existing `exec` and `ctl` clients refuse TLS: `internal/transport/tsnet/tsnet.go:349-351` rejects `cfg.UseTLS` for clients, `internal/transport/tsnet/tsnet.go:697-698` rejects non-`http` request schemes, and `internal/cli/ctl.go:53-55` refuses `coord_use_tls = true`.
   - Deployed Tailscale grants (`design notes §11`, 2026-12-20 23:47 JST) authorize **only** `tcp:443` to `tag:r-ss-coord`. Binding `:80` or `:8443` would be dropped without an ACL edit.
   - Switching `:443` to `tsnet.ListenTLS` today would break `ss-agent-ctl`, `ss-exec-1`, and owner `ctl`, and requires enabling Tailscale HTTPS certificates (publishing `ss-coord.example.ts.net` to public CT logs, deferred in `PLAN.md §1.6 / O8`).
2. **Known browser behavior over `http://ss-coord.example.ts.net:443/approve/<id>`:**
   - WireGuard AEAD encrypts and authenticates every packet at L3, while Chrome shows a **"Not secure"** omnibox badge because it only sees cleartext HTTP above L3.
   - Using the full MagicDNS FQDN `ss-coord.example.ts.net` ensures chat apps auto-linkify cleanly.
   - **Zero mixed-content risk:** all HTML, inline CSS, and ~40-line nonce-gated inline JS are served same-origin under `Content-Security-Policy: default-src 'none'; ...`.
   - **No Secure Context APIs required:** `fetch()`, `performance.now()`, `Intl.DateTimeFormat`, and custom headers all work over plain `http://` (and `navigator.clipboard` is explicitly avoided — selectable `<pre>` text is used instead).
3. **Needs On-Device Verification on Owner's phone Chrome (§4.3 Gate Before `T8.2`):**
   - HTTPS-First / "Always use secure connections" upgrade behavior on explicit `http://...:443`, chat-app Custom Tab vs full Chrome exemption persistence across app restarts, and Tailscale Android per-app split-tunneling & MagicDNS over Wi-Fi/cellular.
4. **Clean Phase-2 TLS Escape Hatch (ONLY if §4.3 probe shows blocking HTTPS-First friction):**
   - **Option 1A-TLS-8443 (zero breaking change to RPC clients):** Optional dedicated `tap_ui.listen_addr = ":8443"` with `tsnet.ListenTLS` (requires Tailscale HTTPS certs + one ACL grant `owner -> tag:r-ss-coord tcp:8443`).
   - **Option 1A-TLS-443 (zero ACL change, clean `https://ss-coord.example.ts.net/approve/<id>`):** Lift client `UseTLS` refusal in `internal/transport/tsnet/tsnet.go:349,697` and `internal/cli/ctl.go:53` (keeping mutual `WhoIs` `VerifyCoordPeer` mandatory), enable Tailscale HTTPS certs (accepting CT-log visibility), and set `use_tls = true` on `:443`.

#### Exact Coordinator Mount Wiring, Shared Shape Check & `archtest` Boundaries (`B5`, `B6`)

- **JSON-RPC stays strictly untouched:** `internal/rpc/routes.go` remains the verbatim 42-route / 39-op table verified by `internal/rpc/authz_matrix_test.go:100-175`.
- **Exact `internal/coord/coord.go` wiring (`B5`):**
  - Inside `assemble()` (`internal/coord/coord.go:246-247`):
    ```go
    combined := rpcHandler
    if coordCfg.TapUI.Enabled {
        tapHandler, err := tapui.NewHandler(tapCfg, tapDeps)
        if err != nil {
            return nil, fmt.Errorf("coord: tapui: %w", err)
        }
        combined = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            if r.URL.Path == "/approve" || strings.HasPrefix(r.URL.Path, "/approve/") {
                tapHandler.ServeHTTP(w, r)
                return
            }
            rpcHandler.ServeHTTP(w, r)
        })
    }
    svc.handler = combined
    svc.server = rpc.NewHTTPServer(combined) // CRITICAL: combined passed to NewHTTPServer so non-Wrap tsnet/faketsnet serve /approve*!
    ```
  - `Service.Handler()` (`internal/coord/coord.go:331`) returns `s.handler` (the full coordinator HTTP handler: 42-route RPC, plus `/approve*` when `TapUI.Enabled == true`). When `s.transport` implements `Wrap` (loopback only, `coord.go:391-395`), `s.server.Handler = wrapper.Wrap(s.handler)` wraps the same combined handler; for non-`Wrap` `tsnet` and `faketsnet`, `s.server.Handler` is ALREADY `combined`.
  - When `TapUI.Enabled == false`, `/approve*` falls straight into `rpcHandler`, returning `401` (unauthenticated) / `403` (unknown/revoked/agent/executor via `Resolve`+route check? Note: verified in `internal/rpc/middleware.go:336-340` that authenticated `owner`/`agent`/`executor` hit step 4a `matchRoute` → `404`, while unauthenticated gets `401` and revoked/unknown gets `403` — zero route-existence oracle for unauthenticated/unknown peers!).
- **Single Authoritative `WhoIs` Timeout & Peer-Shape Check (`B5`, `B6`):**
  - `tapui.NewHandler` wraps `deps.WhoIs` internally with a `5s` timeout (`timeoutWhoIs`, matching `internal/rpc/server.go:25-38`) so a wedged resolver can never hang a handler goroutine.
  - Export `authz.ClassMatchesPeerShape(class authz.PrincipalClass, peer transport.PeerIdentity) bool` in `internal/authz/authz.go` and call it from **both** `internal/rpc/middleware.go` (replacing unexported `classMatchesPeerShape` at line 533) and `internal/tapui` — one definition, zero drift.
  - **Load-bearing owner gate note (`B6`):** Because `OpApprovalPoll` is permitted for both `owner` and `executor` (`internal/authz/authz.go:180`), the **pre-route `principal.Class == authz.PrincipalClassOwner` check is the load-bearing barrier denying executors on `GET /approve*`**; subsequent `AuthorizeClass(principal, op)` calls are secondary defense-in-depth and must never replace the class gate.
- **`archtest` import DAG (`internal/archtest/arch_test.go:32-69`):**
  - Add `"slot-sniper/internal/tapui": {"slot-sniper/internal/authz", "slot-sniper/internal/domain", "slot-sniper/internal/obs", "slot-sniper/internal/rpc", "slot-sniper/internal/state", "slot-sniper/internal/transport"}`.
  - Add `"slot-sniper/internal/tapui"` to `"slot-sniper/internal/coord"`.
  - **`internal/tapui` NEVER imports `internal/store`, `database/sql`, or `tailscale.com`.**

---

### 1.2 Decision 2: Approval & Action Classification Matrix (Tap-Approvable vs CLI-Only)

**Governing Asymmetry Principle:** Time-sensitive, single-instance decisions with bounded blast radius — plus emergency **tightening/kill** actions that halt automation — belong on the phone. Non-urgent standing-policy broadenings, code/recipe commits, incident recovery requiring manual site inspection, and interactive workstation takeover tokens stay strictly **CLI-only**.

| # | Class / Operation | Codebase Seam (Verified) | Phone Tap? | Exact Justification & Safeguards |
|---|---|---|---|---|
| 1 | **`ask_book`** (`domain.ApprovalAskBook`) | `POST /v1/approvals/decide` → `store.DecideApproval` (`approvals_tokens.go:369`) | **YES (Track A, 1-tap)** | Time-critical (`ApprovalTTL=300s`). Non-destructive (`RunKindBook`), bound to one `watch_id`/`run_id`/`target_slot_id`/`effective_floor`/`effective_mode` via `target_hash`, single-use `consumed_at_ms` CAS in `ClaimResumeLease` (`leases.go:1355-1388`), verified by `VerifyReadBack`. |
| 2 | **`ask_change`** (`domain.ApprovalAskChange`) | `POST /v1/approvals/decide` → `store.DecideApproval` (`approvals_tokens.go:369`) | **YES (Track A, displaced 2-step confirm)** | Time-critical (better slot vanishes fast). Destructive delete-then-book: UI renders high-contrast warning naming **both** `held_id_to_delete` and `target_slot_id` + slot-loss risk, and requires a **displaced** 2-step unlock with a **600ms enable delay** (`N7`) to defeat pocket/double-tap. Server still enforces `GlobalAllowChangeRisk && WatchAllowChangeRisk`, fresh `<=15s` obs, `IsStrictlyBetter`, `changer_leases`, and single-use `delete_permits` (`changer.go:132-206`). |
| 3 | **`compile_down`** (`domain.ApprovalCompileDown`) | `POST /v1/cache/approve-compile` → `store.ApproveAndCommitCompile` (`budgets_cache.go:604`) | **NO — CLI-ONLY** | Not urgent (run already `booked` + verified). Commits a persistent replayable recipe into `observe_act_cache` (`R3-9`/`R4-9`). `store.DecideApproval` rejects `compile_down` with `ErrUseCompileApproveEndpoint` (`approvals_tokens.go:383-385`). Phone renders read-only notice with selectable `slot-sniper ctl approval show <id>` & `slot-sniper ctl approve-compile <id>`, minting **zero** CSRF token. |
| 4 | **`pause resume`** (`OpPauseIssueToken` / `OpPauseResume`) | `POST /v1/pauses/issue-token`, `POST /v1/pauses/resume` (`approvals_tokens.go:507-619`) | **NO — CLI-ONLY** | Human pauses (`GateCaptcha`/`GateOTP`/`GatePayment`/`GateConsent`/`GateAuth`/`GateUnknown`) require solving the gate in the executor's workstation `TakeoverMode` browser (`execnode/takeover.go`). Stays strictly on `ctl pause issue-token` + `ctl pause resume --token-stdin` (`ctl.go:370-436`). |
| 5 | **`delete permit` / `changer force-release`** | `OpPermitConsume` (executor-only); `POST /v1/changer/force-release` (`changer.go:292`) | **NO — CLI-ONLY** | Delete permits are executor-only (`PrepareChangerAndPermit`). `ForceReleaseChanger` is incident recovery after a burned permit or `change_slot_lost_needs_human` requiring manual provider verification first. |
| 6 | **`policy ack` / `policy apply`** | `OpPolicyAck` is **`executorOnly`** (`authz.go:177`, `routes.go:118`); `OpPolicyApply` is owner | **NO — CLI-ONLY** | `policy ack` is executor-only, not an owner op. `policy apply` replaces the full `PolicySpec` and belongs in versioned TOML + `ctl policy apply --file`. |
| 7 | **`budget raise`** (standing LLM `Budgets` or standing `SpendEnvelope` cap) | `POST /v1/policy/apply` | **NO — CLI-ONLY** *(one-off overage `ask_spend` = YES in Track B)* | Standing cap raises widen unattended spend (CLI TOML only). One-off `ask_spend` (§2.6) authorizes one exact price/quantity for one run without changing standing policy. |
| 8 | **`executor bind / revoke`** (`OpExecutorAdmin`) | `POST /v1/executors/register`, `POST /v1/executors/revoke` (`routes.go:108-109`) | **NO — CLI-ONLY** | Binding requires StableID/account/provider/quota verification; revocation alters policy/ack quorums and requires Tailscale console cleanup. |
| 9 | **`owner-clear`** (`OpRunOwnerClear`) | `POST /v1/runs/owner-clear` (`runs_pauses.go:887-935`) | **NO — CLI-ONLY** | Force-marks unresolved `once` steps `failed` and can un-stand-down watches; clearing without manual site verification risks double-book / double-charge. Requires CLI `--reason-code`. |
| 10 | **Emergency Watch Pause / Spend Envelope Kill-Switch (Single & Global)** | `POST /v1/watches/pause` (`OpWatchWrite`); Track B `POST /v1/envelopes/kill` & `kill-all` | **YES — Phone Emergency Stop ONLY** (NEVER unpause/enable on phone!) | Pure **tightening** (`enabled: true → false`, `tightening_rev++`), idempotent no-op if already paused/killed (`N3`). Re-enabling stays strictly CLI-only. |

---

### 1.3 Decision 3: Link Design, Purpose-Bound 4-Layer Cookie-Free CSRF Defense, Replay & Prefetcher Safety

#### Non-Bearer Link Design

- **URLs:** `http://ss-coord.example.ts.net:443/approve/<approval_id>` (direct card) and `http://ss-coord.example.ts.net:443/approve` (pending queue).
- **Why `approval_id` only:** `approval_id` is already 128-bit random (`mintID("approval-")`, `internal/store/leases.go:571-577`). Possessing the link confers **zero authority** — every `GET` and `POST` must pass `WhoIs(r.RemoteAddr)` → `Authorizer.Resolve(peer)` → `authz.ClassMatchesPeerShape` → `principal.Class == PrincipalClassOwner` → `principal.AllowsAccount(accountID)`.

#### 4-Layer Cookie-Free CSRF & DNS-Rebinding Defense (`B3`, `N1`, `N11`)

Ambient Tailscale IP authentication over plain HTTP has no `Secure`/`SameSite` cookie layer (and while Chrome Private Network Access provides extra defense-in-depth against public→private requests, we do **not** rely on it). Four independent server-enforced layers close CSRF and DNS rebinding completely:

1. **Layer 1 — Non-Simple Request Gate (`POST` requires `Content-Type: application/json` AND `X-Slot-Sniper-Approve: 1`):**
   - Plain HTML `<form method="POST">` and `no-cors` `fetch()` cannot set `application/json` or custom headers. Cross-origin `fetch()` forces a CORS `OPTIONS` preflight; coordinator emits no `Access-Control-Allow-*` headers and rejects `OPTIONS` (`405`), aborting before `POST`.
   - `<noscript>` degrades fail-closed to a read-only view with selectable canonical CLI commands (`slot-sniper ctl approve <id>` / `slot-sniper ctl approval deny <id>`).
2. **Layer 2 — Stateless, Purpose-, Resource-, Peer- & Preimage-Bound HMAC Token (`csrf_token`, `B3`):**
   - On startup, `tapui` generates a 32-byte process-ephemeral HMAC-SHA256 key `K` in RAM (`crypto/rand`, never persisted or logged).
   - Token format: `base64url(payloadJSON) + "." + base64url(HMAC_SHA256(K, "slot-sniper/tap-csrf/v1\n" + payloadJSON))`:
     ```go
     type CSRFPurpose string
     const (
         PurposeDecideApproval   CSRFPurpose = "decide_approval"
         PurposePauseWatch       CSRFPurpose = "pause_watch"
         PurposeKillEnvelope     CSRFPurpose = "kill_envelope"
         PurposeKillAllEnvelopes CSRFPurpose = "kill_all_envelopes"
     )

     type csrfPayload struct {
         V           int         `json:"v"`                      // 1
         Purpose     CSRFPurpose `json:"purpose"`                // REQUIRED exact action binding (B3!)
         ResourceID  string      `json:"resource_id"`            // approval_id | watch_id | envelope_id | "*"
         TargetHash  string      `json:"target_hash,omitempty"`  // REQUIRED non-empty for decide_approval; empty for pause/kill
         PrincipalID string      `json:"principal_id"`           // WhoIs owner binding ID
         NodeID      string      `json:"node_id"`                // exact WhoIs device StableID (phone != workstation!)
         IssuedAtMS  int64       `json:"issued_at_ms"`
         ExpiresAtMS int64       `json:"expires_at_ms"`          // decide: min(now+300s, approval.ExpiresAt); pause/kill: now+300s
         Nonce       string      `json:"nonce"`                  // 128-bit crypto/rand hex (seeds per-tap Idempotency-Key)
     }
     ```
   - Every `POST` verifies in constant time (`hmac.Equal`): signature, `v == 1`, exact `Purpose` for that route, exact `ResourceID == pathParam` (or `"*"` for `kill_all_envelopes`), `PrincipalID == principal.ID`, `NodeID == principal.NodeID`, `nowMS < ExpiresAtMS`, and for `PurposeDecideApproval` confirms `approval.TargetHash == payload.TargetHash`.
   - Each view mints ONLY tokens for actions valid on that view (`GET /approve/{id}` mints `PurposeDecideApproval` only if pending & decidable, plus `PurposePauseWatch` scoped to that `watch_id` only if `EnableWatchPauseButton && watch.Enabled`; `compile_down` mints zero decide token; `GET /approve/envelopes/{id}` mints `PurposeKillEnvelope` only after verifying `principal.AllowsAccount(env.AccountID)`).
3. **Layer 3 — Strict `Host` Allowlist + Request-Matched `Origin` + Conditional `Sec-Fetch-Site` + Header Hygiene (`N1`):**
   - **Ignore proxy headers:** `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`, and `Forwarded` are **never consulted** (`RemoteAddr` WhoIs is the sole identity source). Reject absolute-form request targets (`r.RequestURI` starting with `http://`/`https://` → `400`).
   - **DNS rebinding defense:** Every `/approve*` request (`GET` and `POST`) checks `strings.ToLower(r.Host)` against `TapUIConfig.AllowedHosts` (required non-empty when enabled; e.g. `["ss-coord.example.ts.net:443", "ss-coord:443"]`). Any other `Host` returns `403`.
   - **Exact `Origin` match derived from validated `r.Host` (`N1`):** Every `POST` requires `Origin` header equal to `expectedScheme + "://" + strings.ToLower(r.Host)` (so both `http://ss-coord.example.ts.net:443` and `http://ss-coord:443` work seamlessly while any other origin — including `null` or cross-host — gets `403`).
   - **Conditional `Sec-Fetch-Site`:** Over plain `http://` to non-localhost, browsers omit Fetch Metadata. Rule: **if `Sec-Fetch-Site` is present, require `== "same-origin"` (reject any other value with `403`); when `UseTLS == true`, require `Sec-Fetch-Site == "same-origin"` unconditionally.**
4. **Layer 4 — Framing & Response Isolation Headers (Every Response):**
   - `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-<128-bit-rand>'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`
   - `X-Frame-Options: DENY`, `Cross-Origin-Resource-Policy: same-origin`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.

#### Prefetcher, Double-Tap, Replay & Back-Button Safety (`N2`)

- **Prefetcher / link-preview safety:** `GET /approve` and `GET /approve/{id}` use `s.reader` (`query_only=1`) exclusively — zero writes, zero state transitions. Any `HEAD`/`PUT`/`DELETE`/`PATCH`/`OPTIONS` or non-empty `r.URL.RawQuery` fails closed (`405`/`400`) after owner authz.
- **Double-tap & idempotency (`N2`):**
  - Tap endpoints use **distinct idempotency endpoint scopes** (`"POST /approve/{approval_id}/decide"`, `"POST /approve/watches/{watch_id}/pause"`, never colliding with `/v1/*`).
  - Client JS locks buttons immediately on tap and sends deterministic `Idempotency-Key`:
    - Decide: `tap-decide-<csrf_nonce>-<approve|deny>` with `RequestHash = sha256Hex("POST /approve/{approval_id}/decide\n" + canonicalJSON({approval_id, approve, reason}))` (deliberately excluding ephemeral `csrf_token`).
    - Pause watch: `tap-pause-<csrf_nonce>` with `RequestHash = sha256Hex("POST /approve/watches/{watch_id}/pause\n" + watch_id)`.
  - **Same-process retry:** Retrying the exact same tap over flaky mobile network hits `idempotency_keys` inside `writeTxIdempotent` (`internal/store/store.go:462-477`) and replays the original `200 OK` receipt cleanly.
  - **Restart-retry caveat (`N2`):** Across a coordinator restart, the ephemeral HMAC key `K` rotates, so a stale-tab retry fails Layer 2 CSRF (`403`) — still completely safe: client prompts reload, which renders the already-committed receipt from SQLite.
- **Concurrent double-decide race (e.g., phone Approve vs workstation Deny):** `store.DecideApproval` CAS (`UPDATE approvals ... WHERE approval_id = ? AND status = 'pending' AND expires_at_ms > ?`, `approvals_tokens.go:390-396`) admits exactly one `200 OK` winner inside `BEGIN IMMEDIATE`; the loser gets `ErrApprovalNotDecidable` (`409`), and `tapui` re-reads the committed row and returns `409` JSON carrying the truthful committed status so the losing screen renders the final state immediately.
- **Back-button & reload:** Because mutations use `fetch()` and all responses carry `Cache-Control: no-store`, browser Back never shows "Confirm Form Resubmission", and reload renders the immutable receipt with zero action buttons.

---

### 1.4 Decision 4: Preimage Binding, CAS Consume, Expiry, Storm Guard, Reminders, Audit, Rate Limiting & Agent Visibility

1. **Preimage Binding & Single-Use Consumption (Verified):**
   - `RequestApproval` (`internal/store/approvals_tokens.go:220-250`) derives coordinator-side v2 `approvalPreimage` (`internal/store/leases.go:1218-1267`): `{kind, watch_id, provider, account_id, run_id, target_slot_id, target_starts_at_utc, held_id_to_delete, effective_floor_at_utc, effective_mode, recipe_hash}` and hashes with `"slot-sniper/approval-preimage/v2\n"`.
   - `tapui` binds `target_hash` in `csrf_token` and re-verifies `approval.TargetHash == csrf.TargetHash` before deciding.
   - `ClaimResumeLease` (`internal/store/leases.go:1355-1388`) re-derives `expectedPreimageHash(active, spec, run, now)` and CAS-consumes `consumed_at_ms` once.
2. **Expiry Behavior, Last-Second Tap Race, Receipt States & Overnight Storm Guard (`B7`, `N3`, `N5`):**
   - **Verified code semantics (`approvals_tokens.go:324-362, 421-475`):** Denial or expiry settles `awaiting_approval` → `failed` (when no unresolved `once` step exists, keeping watch unblocked), or `needs_human` + `LOUD` if an unresolved `once` step exists (`R5-4`). `GET /approve/{id}` applies lazy expiry (`clock.Now() >= approval.ExpiresAt`) so an expired approval shows zero buttons even before the 15s watchdog sweep flips the DB row.
   - **Executor resume cadence (`N5`):** Verified at `internal/execnode/takeover.go:676-693` — `resumeLoop` polls `PollResumableOnce` every `SyncIntervalSeconds` (default `5s`).
   - **Optional 30s post-approve resume-grace floor (`N5`, owner toggle in §7.2):** If enabled, `DecideApproval` on `approve == true` sets `expires_at_ms = MAX(expires_at_ms, nowMS + 30_000)` and records `grace_extended: true` in `DecideAuditMeta`, preventing a tap at `t = 297s` from racing the 5s `resumeLoop`. Trade-off explicitly noted: extends the window in which a policy change can invalidate `target_hash` before resume; receipt page distinguishes all **6 explicit states**:
     1. `Pending` (live countdown + buttons)
     2. `Approved — Waiting for executor to resume` (`status == approved && consumed_at_ms == NULL && now < expires_at`)
     3. `Approved & Resumed` (`status == approved && consumed_at_ms != NULL`)
     4. `Approved — Expired / Invalidated Before Resume` (`status == expired && decided_at_ms != NULL` OR preimage mismatch on active policy)
     5. `Denied` (`status == denied`)
     6. `Expired — No Action Taken` (`status == expired && decided_at_ms == NULL`, or lazy `now >= expires_at` while pending)
   - **Overnight Re-Request Storm Guard — IN TRACK A SCOPE (`B7`):**
     - `TapUIConfig.MaxConsecutiveExpiredApprovals` (default **`2`**, min `1`) bounds unanswered `ASK` prompts.
     - Inside `ExpireApprovals` (`internal/store/approvals_tokens.go:421`), after expiring an `ask_book`/`ask_change` approval, count consecutive most-recent `approvals` rows on `watch_id` with `status == 'expired'` (stopping at any `approved`/`denied` or prior watch pause). When `count >= MaxConsecutiveExpiredApprovals`, atomically auto-pause the watch inside the same tx (`enabled = 0`, `lifecycle_state = 'paused'` unless `booked`/`stand_down`, tightening policy version, `audit_log` with `principal_id = "system:watchdog"`) and enqueue ONE `NOTICE` outbox (`dedupe_key = "watch_auto_paused:" + watch_id + ":" + approval_id`) with deterministic `message_text`: `"Paused watch <watch_id> after 2 unanswered approvals — nothing booked. Resume via CLI when ready."` Zero schema change!
   - **Idempotent no-op on repeat phone pause (`N3`):** `SetWatchEnabled(false)` (used by `PauseWatchTap`) checks if `watch.Enabled == false` inside `BEGIN IMMEDIATE`; if already disabled, returns current active policy version as a clean no-op without minting a new policy version or incrementing `tightening_rev`.
3. **Reminder Cadence (`T8.3`):**
   - `T+0s`: Initial `outbox` row `approval:<approval_id>` (`NOTICE`, flushed every `2s` by `notify.Dispatcher`, `notify/outbox.go:53`).
   - `T+180s` (only when `ApprovalTTL >= 240s` and `status == 'pending'`): At most ONE reminder (`dedupe_key = "approval_remind:" + approval_id`, `NOTICE`) carrying coordinator-rendered `message_text` ("Reminder: ~2m left to decide ...") + `approval_url`.
4. **Audit Log & Structured Failure Logging (`N8`):**
   - `DecideApprovalWithMeta` writes `DecideAuditMeta{Surface, OwnerNodeID, RequestID, GraceExtended}` into `audit_log.meta_json` (existing schema `0001_init.sql:325-334`, `>= 30d` retention) alongside `approve`, `reason`, `kind`, `time_to_decide_ms`. `tapui` strips control chars and caps `reason <= 200` UTF-8 bytes before calling `Backend`.
   - Structured failure logs (`obs.Logger`) by failure class (never echoing raw tokens, cookies, or bodies):
     - `401 WhoIs`: `{request_id, surface: "tap_web", event: "whois_failed", remote_ip, http_status: 401}`.
     - `403 authz/non-owner`: `{request_id, surface: "tap_web", event: "authz_denied", principal_class, node_id, remote_ip, http_status: 403}` (omitting `node_id` if peer unresolved).
     - `403 Host/Origin/CSRF`: `{request_id, surface: "tap_web", event: "csrf_or_host_denied", reason_cat, principal_id, node_id, approval_id?, http_status: 403}`.
     - `409 race/expired` / `429 rate_limited`: `{request_id, surface: "tap_web", event, principal_id, node_id, approval_id?, http_status}`.
5. **Rate Limiting (`N4`):**
   - **Pre-`WhoIs` per-IP gate (prevents `WhoIs` amplification):** In-memory token bucket keyed by remote IP (LRU-evicted, hard cap `1,024` entries), `20 req/min`, burst `10` for unauthenticated/denied traffic (or `60/min` burst `20` overall per IP before `WhoIs`) → `429 Too Many Requests` (`Retry-After: 5`).
   - **Post-`Resolve` per-`NodeID` limits:** `GET /approve*` = `30 req/min` burst `10`; `POST /approve/*` = `10 req/min` burst `5`, max **`4` concurrent in-flight POSTs per `NodeID`**.
6. **Agent Visibility (`agent_ctl`) & Authenticated Notification Delivery (`B1`, `B2`):**
   - **Hard ceiling preserved:** `agent_ctl` (`tag:p-ss-agent-ctl`) stays strictly at 4 read-only ops (`OpHealth`, `OpStatusRead`, `OpWatchRead`, `OpRunRead`) and gets **`403`** on every `/approve*` route.
   - **Honest accounting of `agent-1` (`accounts = []`) (`B2`):** Under the deployed `agent-1` binding (`accounts = []`, §4.1), `StatusCounts` returns `pending_approvals: 0` (`internal/store/reads.go:170`) and `GET /v1/runs/{run_id}` returns `403` (`internal/coord/backend.go:148`). Therefore, **agent does NOT poll status/runs under the default `accounts = []` binding!**
   - **Authenticated Notification Bridge (`B1`):** Coordinator pushes outbox rows (`approval`, `approval_remind`, `watch_auto_paused`, and Track B `spend_receipt`) via `notify.WebhookSink` signed with HMAC-SHA256 (`X-Slot-Sniper-Timestamp` + `X-Slot-Sniper-Signature: sha256=<hex>` using `CoordConfig.WebhookHMACSecretFile`, `0600` file, fail-closed required whenever `TapUI.Enabled && WebhookURL != ""`). The chat bridge verifies the HMAC + `±300s` timestamp window and forwards coordinator-rendered `payload.message_text` verbatim to Owner's chat!
   - **Optional Owner Opt-In for Agent Read Tracking (`B2`):** If the owner later wants agent to also answer "any approvals pending?" via `ctl --agent-ctl status`, the owner explicitly binds named accounts (e.g. `accounts = ["acc-main"]`, never `"*"`) on `agent-1` — explicitly accepting that `agent-1` then gains read-only visibility into watches/runs for those accounts. No account-unfiltered bypass is ever added to `StatusCounts`.

---

### 1.5 Decision 5: Deterministic Notification Payload, Chat Hygiene, Timezones & Summary Mobile UX (`B1`, `B4`, `N6`, `N7`)

#### Coordinator-Rendered Outbox Payload (`B1`, `B4`, `N6`)

Every `approval` (and `approval_remind`) outbox row carries structured metadata PLUS a deterministic coordinator-rendered `message_text` and `approval_url` (never reformatted by an LLM):

```json
{
  "approval_id": "approval-a1b2c3...",
  "run_id": "run-...",
  "watch_id": "w-jp-1",
  "kind": "ask_book",
  "provider": "weversejp",
  "account_id": "acc-main",
  "target_key": "event-2027-01",
  "target_slot_id": "slot-42",
  "target_starts_at_utc": "2027-03-10T05:00:00.000Z",
  "held_id_to_delete": "",
  "effective_mode": "ASK",
  "expires_at_utc": "2026-12-21T01:15:00.000Z",
  "approval_url": "http://ss-coord.example.ts.net:443/approve/approval-a1b2c3...",
  "message_text": "[slot-sniper] Approval needed: Book slot (expires 01:15 PST / 09:15 UTC — 5m)\n\nTarget: weversejp / event-2027-01 (slot slot-42, starts 2027-03-10 05:00 UTC)\nAccount: acc-main  |  Price: Not verified in v1 (any payment screen pauses for manual takeover)\nRisk: Non-destructive (books 1 slot; nothing cancelled)\nIf you do nothing: Expires at 01:15 PST; nothing is booked.\n\nReview & decide (Tailnet required):\nhttp://ss-coord.example.ts.net:443/approve/approval-a1b2c3..."
}
```
*(In Track B, once structured `Slot.Price` exists, the `Price:` line switches truthfully to the exact observed currency/amount, e.g. `Price: ¥8,800 JPY (¥800 over ¥8,000 cap)`.)*

- **STRICTLY FORBIDDEN in outbox / chat messages:** Any bearer token, CSRF token, pause assistance token, `TS_AUTHKEY`, Tailscale login URL, `SecretRef` value, cookie, payment instrument detail, raw HTML/DOM, raw `recipe_json`/selectors, or `GET`-mutating approve link.

#### Summary Mobile Page Design (`B4`, `N6`, `N7`)

- **Dark one-handed layout:** `#0f1115` canvas, `#181c24` card, `#eef1f6` text, system sans-serif, `max-width: 480px`, sticky thumb-zone bottom bar (`min-height: 56px`, `env(safe-area-inset-bottom)`), zero external assets.
- **Timezone localization (`N6`):** Server emits `<time datetime="<RFC3339-UTC>">` plus `DisplayTimezone` formatted string; inline JS enhances `<time>` via `Intl.DateTimeFormat(..., {timeZoneName: 'short'})` while keeping slot start shown in UTC + local. Countdown anchors to server `remaining_ms` + `performance.now()`.
- **Self-contained card sections (truthful Track A fields only, `B4`):**
  1. **Status + Live Monotonic Countdown Pill** (amber `<60s`; locks buttons at `0s`).
  2. **What Will Happen:** Provider, Account, Watch/Target Key, Slot ID, Slot Start Time (UTC + local).
  3. **Why It's Asking You:** Deterministic explanation from `kind` + `effective_mode`.
  4. **Price & Risk Box:**
     - Track A `ask_book`: `"Price: Not verified in v1 (any payment screen pauses for manual takeover). Non-destructive — nothing cancelled."`
     - Track A `ask_change`: High-contrast red/amber box naming `Cancels held: <held_id_to_delete>` → `Requests slot: <target_slot_id>` + `"DESTRUCTIVE: if the target sells out after cancellation, you lose both and must intervene manually."`
     - Track B `ask_spend`: Exact all-in quoted total vs standing envelope cap, currency, quantity, and `"+1 minor unit price increase aborts automatically"`.
  5. **What Deny / Do Nothing Do:** Explicit plain-English outcomes (including `"Watch auto-pauses after 2 unanswered expiries"`).
  6. **Collapsible `<details>` "Technical Details":** `approval_id`, `run_id`, `watch_id`, `target_hash`, `effective_floor_at_utc`, `effective_mode`, connected device `StableID`.
  7. **Thumb-Zone Action Bar (`N7`):**
     - `ask_book`: **[Deny]** (outline) + **[Approve Booking]** (solid green).
     - `ask_change`: **[Deny]** + **[Unlock Cancel & Rebook]**; tapping Unlock opens a **displaced** confirmation panel above the bar whose **[Confirm Cancel & Rebook]** button stays disabled for **600ms** before activating (defeats accidental double-tap!).
     - `compile_down`: **NO approve buttons** — informational banner with selectable `<pre>` CLI commands (`slot-sniper ctl approval show <id>` and `slot-sniper ctl approve-compile <id>`, no `navigator.clipboard`).
     - Below the fold (when `EnableWatchPauseButton == true` and watch is enabled): **"Emergency: Pause this watch"** → dedicated confirm panel with its own `PurposePauseWatch` CSRF token (`B3`).
- **Pending Queue Page (`GET /approve`, `N7`):** Lists pending unexpired approvals ordered `expires_at_ms ASC` (links to per-approval cards; zero blind approve buttons on list view), plus a **minimal projection** of the last 5 decided/expired approvals (`approval_id`, `kind`, `watch_id`, `status`, timestamp — zero raw `preimage_json`).

---

### 1.6 Decision 6: Implementation Scope & Final design Sizing Verdict (`B15`)

- **Design-only this turn (unchanged).**
- **Track A (`T8.1`–`T8.3` — Phone Tap-Approve Surface):** Re-estimated honestly at **~1,150–1,350 prod LOC + ~950–1,150 test LOC (~2,100–2,500 total LOC)** after folding in B1 (HMAC webhook + rendered messages), B3 (purpose-bound CSRF), B6 (shared `ClassMatchesPeerShape`), B7 (auto-pause storm guard), N3 (idempotent pause), and N4 (pre-WhoIs bucket). Still **0 SQLite migrations**, **0 new `go.mod` deps**, **0 ACL changes**. **design design approved** for implementation in 2–3 clean reviewer turns once the owner runs the §4.3 phone probe and confirms §7.2 toggles.
- **Track B (`T9.1`–`T9.6` — Pre-Approved Spend Envelope):** Re-broken across all missing layers (`B15`) and re-estimated honestly at **~3,200 prod LOC + ~3,080 test LOC (~6,280 total LOC)**, **1 forward-only SQLite migration (`0002_spend_envelope.sql`)**, full `amd64 -race` gate re-run. **Architecture approved; held design-only** until Track A is live, `ss-exec-1` is non-ephemerally re-enrolled, a live paid checkout flow is captured to `ProvenanceFixtureVerified`, and [design notes](design notes) is approved (for non-empty `payment_method_ref`).

---

## 2. Addendum: Pre-Approved Spend Envelope Architecture (Track B)

> **Owner Requirement (2026-12-21 00:43 JST, verbatim):** *"Spending money - pre-approved? Otherwise a slot availability or product comes up and you still need me and that ruine[s it]"*

### 2.1 Core Principle, Latency Rationale & Verified Current Codebase Gaps

High-demand slots and limited drops sell out in **1–15 seconds**. Waiting for a human tap adds **15–120+ seconds**, guaranteeing missed drops. Therefore, **standing policy authorization (`SpendEnvelope`) IS owner pre-approval**: inside the bounded envelope, the executor books and pays with **zero tap**; phone tap-approve triggers **only** when price lands in an optional bounded overage band (`ask_spend`) or the watch runs in `ASK` mode.

**Three Verified Structural Gaps in `HEAD`:**
1. `domain.Slot` (`internal/domain/types.go:65-74`) carries no price/currency/SKU fields, and `PolicySpec.Budgets` (`internal/domain/policy_types.go:196-204`) + `budget_ledger` (`internal/store/migrations/0001_init.sql:305-318`) track **LLM/API agent micros**, not merchant money.
2. `GatePayment.RequiresHuman()` (`internal/domain/enums.go:349-352`), `policy.Evaluate` Row 1 (`internal/policy/engine.go:89-96`), and `driver.PolicyGate.check` (`internal/driver/gate.go:549-552`) unconditionally block `IsPayment: true` with `ErrPaymentBlocked` → `needs_human`.
3. Both `weversejp` (`internal/provider/weversejp/spec.go:103-114`) and `weverseshop` (`internal/provider/weverseshop/spec.go:1-25`, structurally `AlertOnly = true` / `NOTIFY`-only) are `ProvenanceHypothesis`.

### 2.2 Mapping to Existing Policy Modes, `EvalInput`, Floors, Budgets, Cap Accounting, Partitions & Changer/Permits (`B9`, `B10`, `B11`, `B12`)

#### Deterministic "Paid" Determination & `policy.EvalInput` Integration (`B9`)

A run or watch is classified **`ActionIsPaid = true`** if **ANY** of the following holds:
1. `watch.SpendEnvelopeID != ""`, OR
2. Observed `target.Price != nil && target.Price.AmountMinor > 0`, OR
3. The provider checkout step targets any `EndpointSpec` with `IsPayment == true`.
*(If a provider declares an `IsPayment` checkout endpoint and `target.Price == nil`, fail closed with `FailureSiteChanged` / `GatePayment` — never assume free!)*

Extend `policy.EvalInput` (`internal/policy/engine.go:25-39`) with explicit paid/envelope inputs populated at **every** constructor call site (`store/leases.go:evalDecision`, `engine/engine.go:policyGate`, `policy/partition.go:EvaluatePartition`):

```go
type EvalInput struct {
    // ... existing 12 fields unchanged ...
    ActionIsPaid          bool // true per deterministic rule above
    HasSpendEnvelope      bool // watch references an existing SpendEnvelope
    EnvelopeEnabled       bool // envelope.Enabled == true
    EnvelopeWithinWindow  bool // (ValidFromUTC.IsZero() || !Now.Before(ValidFromUTC)) && Now.Before(ExpiresAtUTC)
    EnvelopeAllowsChange  bool // envelope.AllowPaidChange
    PriceInsideEnvelope   bool // all-in total in [MinUnit*qty, MaxUnit*qty], qty == IntendedQuantity, currency matches
    PriceInTapOverageBand bool // envelope.AskOnOverage && all-in total in (MaxUnit*qty, TapOverageCap*qty], qty == IntendedQuantity, currency matches
}
```

**Updated Priority Evaluation (`policy.Evaluate`):**
- **Row 1 (Human gates):** `Gate != GateNone` → `RequiresHuman` (`GateCaptcha`, `GateOTP`, `GateConsent`, `GateAuth`, `GateUnknown` ALWAYS pause even inside a `SpendEnvelope`; `GatePayment` is raised only when `ActionIsPaid` lacks a valid envelope/permit).
- **Row 2 (`AlertOnly` / `NOTIFY`):** Never acts or spends, even with an envelope attached.
- **Row 3 (`Terms` cap):** Stale/missing/unclear `Terms` caps `AUTO` → `ASK` (never auto-spends on stale terms!).
- **Row 4 (Destructive change predicate):** All 6 existing predicates PLUS if `ActionIsPaid`, require `EnvelopeAllowsChange == true` (gross replacement price covered, never netting pending refunds).
- **Row 4b (Paid spend envelope gate):** When `ActionIsPaid == true`:
  - If `!HasSpendEnvelope || !EnvelopeEnabled || !EnvelopeWithinWindow` → **BLOCK** (`FailurePolicyBlocked`, `Allowed = false`, `RequiresAsk = false`). *(This is what causes `RenewLease` at `internal/store/leases.go:1496-1530` to return `ForceStopRun = true` immediately when the owner hits the kill-switch!)*
  - If `PriceInTapOverageBand` → **ASK** (`RequiresAsk = true`, `Allowed = false` — routes to `ask_spend` tap approval!).
  - If `!PriceInsideEnvelope` (above overage cap, below `MinUnitPriceMinor` sanity floor, wrong currency, or `qty != IntendedQuantity`) → **BLOCK** (`FailurePriceExceeded` / `FailurePolicyBlocked`).
- **Row 5 (`ASK`):** `RequiresAsk = true`, `Allowed = false`.
- **Row 6 (`AUTO`):** `Allowed = true` (zero-tap automated payment permitted!).

**Partitioned Execution (`EvaluatePartition`, `internal/policy/partition.go:65-120`):**
- **Row 1b (HARD BAN):** `if in.ActionIsPaid { return blocked(domain.FailurePolicyBlocked) }` — **paid runs NEVER execute while partitioned** (cannot check global `spend_ledger` cap or owner kill-switch).

#### Exact `spend_ledger` Cap & Order Accounting Table (`B10`, `B12`)

`spend_ledger` is strictly separate from LLM `budget_ledger` and accounts in integer minor currency units (`JPY` yen, `KRW` won, `USD` cents) with exact ISO-4217 `currency` match. All cap windows are **UTC** (`WindowKindUTCDay` = `YYYY-MM-DD`, `WindowKindUTCMonth` = `YYYY-MM`, `WindowKindLifetime` = `"lifetime"`).

| `spend_ledger.status` | Counts toward `max_total_spend_minor` | Counts toward `max_orders_per_window` | Transition Rule |
|---|---|---|---|
| `reserved` | `reserved_minor` | `+1` | Created by `ReserveSpend` (coordinator-derived from observation `target.Price`); expires after `SpendReserveTTL` (300s) |
| `reconciled` | **`MAX(reserved_minor, actual_minor)`** (`B10`: anti-underreporting; true `actual_minor` stored for audit/receipt) | `+1` | Settled by `ReconcileSpend` after `VerifyReadBack` |
| `expired_assumed_full` | `reserved_minor` | `+1` | Set by `watchdog.ExpireSpendReservations` or partial read-back without amount (`N13`) |
| `released_unspent` | **`0`** (excluded) | **`0`** (excluded) | Allowed **ONLY** if `NOT EXISTS payment_permits WHERE entry_id = ? AND status = 'consumed'` (zero post-permit release!) |

- **Shared Envelopes (`B12`):** Multiple watches on the same `(provider, account_id)` MAY reference one `SpendEnvelopeID`; they share its `max_total_spend_minor` and `max_orders_per_window` atomically inside SQLite `BEGIN IMMEDIATE`.
- **Watch ↔ Envelope `PolicySpec.Validate` Cross-Checks (`B12`):** For every watch with `SpendEnvelopeID != ""`:
  1. `SpendEnvelopeID` exists in `PolicySpec.SpendEnvelopes`.
  2. `watch.Provider == env.Provider` AND `watch.AccountID == env.AccountID`.
  3. `slices.Contains(env.AllowedTargetKeys, watch.TargetKey)` (no wildcard `"*"`).
  4. `watch.IntendedQuantity >= 1 && watch.IntendedQuantity <= env.MaxQuantityPerOrder`.
  5. `!watch.AlertOnly` (alert-only watches cannot attach spend envelopes).
  6. Magnitude overflow bounds: `0 <= MinUnitPriceMinor <= MaxUnitPriceMinor <= 1_000_000_000_000` (`1e12`), `1 <= MaxQuantityPerOrder <= 100`, `MaxUnitPriceMinor <= MaxTotalSpendMinor <= 10_000_000_000_000` (`1e13`), `1 <= MaxOrdersPerWindow <= 10_000` — guarantees `MaxUnitPriceMinor * MaxQuantityPerOrder` and `TapOverageCapMinor * MaxQuantityPerOrder` can never overflow `int64` (`B11`).

### 2.3 Exhaustive Envelope Lifecycle & `ClassifyDiff` Taxonomy (`B13`)

**Important activation note:** In `slot-sniper`, `IsLoosening` activates immediately on the coordinator for new runs (`internal/store/policy_watches.go:678-690`); executors must ack the new active policy before claiming new leases. `IsTightening` activates immediately AND increments `tightening_rev++` so in-flight runs re-gate to `ForceStopRun` at `RenewLease`.

**Identity Matching (`B13`):** New envelopes match every old envelope with the same `EnvelopeID` OR overlapping `(Provider, AccountID)` + `AllowedTargetKeys` (taking the strict OR of diff flags, preventing rename-plus-retarget bypasses).

| Field / Change | Tap on Phone? | CLI (`ctl`)? | `ClassifyDiff` Result |
|---|---|---|---|
| Envelope added (enabled or disabled) | NO (CLI) | YES (`ctl policy apply`) | `IsLoosening` |
| Envelope removed | NO (CLI) | YES (`ctl policy apply`) | `IsTightening` |
| `Enabled`: `true → false` (single or global kill) | **YES (1-tap w/ confirm)** | **YES** (`ctl envelope kill`) | `IsTightening` (idempotent no-op if already `false`, `N3`) |
| `Enabled`: `false → true` | NO (CLI) | YES (`ctl policy apply`) | `IsLoosening` |
| `MaxUnitPriceMinor` / `MaxTotalSpendMinor` / `MaxQuantityPerOrder` / `MaxOrdersPerWindow` / `TapOverageCapMinor` **lowered** | NO (CLI) | YES (`ctl policy apply`) | `IsTightening` |
| Same caps **raised** | NO (CLI) | YES (`ctl policy apply`) | `IsLoosening` |
| `MinUnitPriceMinor` **raised** (narrows band) / **lowered** (widens band) | NO (CLI) | YES (`ctl policy apply`) | Raised = `IsTightening`; Lowered = `IsLoosening` |
| `ExpiresAtUTC` moved **earlier** / **later** | NO (CLI) | YES (`ctl policy apply`) | Earlier = `IsTightening`; Later = `IsLoosening` |
| `ValidFromUTC` moved **later** / **earlier** | NO (CLI) | YES (`ctl policy apply`) | Later = `IsTightening`; Earlier = `IsLoosening` |
| `AllowedTargetKeys` **entry removed** / **entry added** | NO (CLI) | YES (`ctl policy apply`) | Removed = `IsTightening`; Added = `IsLoosening` |
| `AllowPaidChange` / `AskOnOverage`: `true → false` / `false → true` | NO (CLI) | YES (`ctl policy apply`) | `true→false` = `IsTightening`; `false→true` = `IsLoosening` |
| `Currency` / `WindowKind` / `Provider` / `AccountID` changed | NO (CLI) | YES (`ctl policy apply`) | `IsTightening` |
| `PaymentMethodRef` changed | NO (CLI) | YES (`ctl policy apply`) | `IsLoosening` |
| `WatchSpec.SpendEnvelopeID`: detached (`non-empty → ""`) / attached (`"" → non-empty`) / swapped (`A → B`) | NO (CLI) | YES (`ctl policy apply`) | Detach = `IsTightening`; Attach = `IsLoosening`; Swap = `IsTightening` (and strict OR of A vs B!) |
| `WatchSpec.IntendedQuantity`: lowered / raised | NO (CLI) | YES (`ctl policy apply`) | Lowered = `IsTightening`; Raised = `IsLoosening` |
| One-off over-envelope purchase (`ask_spend`) | **YES (exact-price tap)** | **YES** (`ctl approve <id>`) | Does NOT mutate standing policy |

### 2.4 Emergency Kill-Switch (Single & Global) & Exact In-Flight Effect (`B9`, `N3`, `N14`)

- **Single-envelope kill:** `POST /approve/envelopes/{envelope_id}/kill` (phone, requires `PurposeKillEnvelope` CSRF token + `principal.AllowsAccount(env.AccountID)`) or `ctl envelope kill <envelope_id>`.
- **Global spend kill (`N3`):** `POST /approve/envelopes/kill-all` (phone, requires `PurposeKillAllEnvelopes` CSRF token + `Accounts == ["*"]`) or `ctl envelope kill --all`. Disables **every** enabled `SpendEnvelope` in ONE atomic policy version (`tightening_rev++`).
- **Idempotent no-op & clock-sync exemption (`N3`, `N14`):** If target envelope(s) are already disabled, returns current active version without minting a new policy row or incrementing `tightening_rev`. Bypasses `checkClockSync()` so emergency stops ALWAYS succeed (mirroring `ForceReleaseLease`).
- **Exact In-Flight Effect (Two Independent Barriers):**
  1. **Before `ReserveSpend`:** Blocked at `PromoteToSaga` / `ReserveSpend` (`ErrEnvelopeDisabled`) → ¥0 spent.
  2. **After `ReserveSpend`, BEFORE `ConsumePaymentPermit`:** (a) Next `RenewLease` sees `active.TighteningRev > run.TighteningRev`, re-runs `evalDecision` with `EnvelopeEnabled = false` (`B9`), and returns `ForceStopRun = true` → `LeaseTracker` cancels `runCtx` with `ErrPolicyForceStopped`; (b) **Zero-window synchronous backstop:** `ConsumePaymentPermit` re-reads active `envelope.Enabled && ValidFrom <= now < ExpiresAt` inside `BEGIN IMMEDIATE` before issuing the permit → refused synchronously (`ErrEnvelopeDisabled`), releasing reservation `released_unspent` → ¥0 spent.
  3. **AFTER `ConsumePaymentPermit` / payment `once` POST on the wire:** Cannot recall HTTP request; engine runs detached-context `VerifyReadBack` across grace window (`0/1/2/4/8s`), reconciles `spend_ledger`, and notifies owner with verified truth (never blind-retried, `O10`/`R5-4`).

### 2.5 Price Movement Between Observation and Submit (`B10`, `B11`, `N13`)

**Unified Price & Quantity Basis (`B11`):** Every price check uses the **all-in checkout total** `quote.TotalMinor = unit*qty + tax + fees + shipping` parsed strictly from structured provider checkout fields (overflow-checked `int64`; missing/unparseable/negative fails closed). Quantity MUST satisfy **exact equality `quote.Quantity == watch.IntendedQuantity`** (never accepting silent cart quantity changes!).

Immediately before `ConsumePaymentPermit`, deterministic `prepare_book` evaluates:

| Case | Condition | Exact Behavior |
|---|---|---|
| **Case A: Unchanged or Decreased** | `quote.Quantity == intended`, `quote.Currency == env.Currency`, `env.MinUnitPriceMinor*qty <= quote.TotalMinor <= reserved_minor` | Proceed immediately (**zero tap**). Consume payment permit capped at `quote.TotalMinor`. On `VerifyReadBack`, reconcile `actual_minor` for audit (cap counts `MAX(reserved_minor, actual_minor)` per `B10`). *(If `quote.TotalMinor < env.MinUnitPriceMinor * qty`, abort before permit consume → `needs_human` + `LOUD` alert as parser/SKU sanity-floor violation!)* |
| **Case B: Increased, Still Inside Standing Envelope** | `quote.Quantity == intended`, `quote.Currency == env.Currency`, `reserved_minor < quote.TotalMinor <= env.MaxUnitPriceMinor * qty` | - **`AUTO` standing envelope run:** Call `POST /v1/spend/adjust` (atomic CAS checking remaining window cap + enabled + unexpired). If approved → proceed (**zero tap**). If window cap exceeded → Case C.<br>- **Tap-approved `ask_spend` run:** **NEVER auto-top-up!** Even **+1 minor unit** above `approved_max_total_minor` aborts before permit consume (`FailurePriceExceeded`) and releases reservation `released_unspent`. |
| **Case C: Exceeded Ceiling / Cap / Wrong Currency or Quantity** | `quote.TotalMinor > env.MaxUnitPriceMinor * qty` OR window cap exceeded OR currency/qty mismatch | **HARD ABORT BEFORE `ConsumePaymentPermit` (¥0 spent).** Call `ReleaseUnspentReservation`. If `env.AskOnOverage && quote.Currency == env.Currency && quote.Quantity == intended && quote.TotalMinor <= env.TapOverageCapMinor * qty` and window cap covers `quote.TotalMinor` → suspend run to `awaiting_approval` (`ApprovalAskSpend`, §2.6). Otherwise complete `failed` (`FailurePriceExceeded`) + `NOTICE` outbox. |
| **Case D: Silent Merchant Reprice At Submit** | Provider charges more than quoted during `once` payment POST | Pass expected total / `checkout_quote_hash` / cart version wherever provider API supports it. After submit, `VerifyReadBack` checks actual receipt total: if `verified_actual_minor > approved_cap`, `ReconcileSpend` records truthful `actual_minor`, invokes in-tx **`disableEnvelopeOnAnomalyTx`** (clones active policy, disables envelope, `tightening_rev++`, writes `audit_log` with `principal_id = "system:anomaly"`, emits `LOUD` `spend_overage_anomaly` outbox — serialized in `BEGIN IMMEDIATE`, zero race with `ApplyPolicy`! `N13`). If `VerifyReadBack` proves an order exists but **cannot read charged amount** (`N13`), settle `spend_ledger` as `expired_assumed_full` at `reserved_minor` and transition run to `needs_human` + `LOUD` alert. |

### 2.6 Complete `ask_spend` Over-Envelope Approval Lifecycle (`B8`)

1. **Trigger:** Runs on `RunKindBook` (or `RunKindChange` when `AllowPaidChange == true`) when checkout quote lands in Case C's `PriceInTapOverageBand`.
2. **Request (`POST /v1/approvals/request` extended with optional `spend *SpendApprovalInput`):**
   - `SpendApprovalInput{EnvelopeID, Currency, Quantity, QuotedTotalMinor, CheckoutQuoteHash}`.
   - Store validates inside `BEGIN IMMEDIATE`: active `SpendEnvelope` matches watch, `Enabled == true`, `ValidFrom <= now < ExpiresAt`, `AskOnOverage == true`, `Currency == env.Currency`, `Quantity == watch.IntendedQuantity`, `QuotedTotalMinor <= env.TapOverageCapMinor * Quantity`, and current window `spend_ledger` cap + order count cover `QuotedTotalMinor`.
   - Releases any existing pre-permit `spend_ledger` reservation as `released_unspent` (so waiting for human does not pin spend cap while suspended).
   - Inserts `approvals` row with `kind = 'ask_spend'`, preimage v3 binding `{kind: "ask_spend", watch_id, provider, account_id, run_id, target_slot_id, target_starts_at_utc, held_id_to_delete, effective_floor_at_utc, effective_mode, envelope_id, currency, quantity, approved_max_total_minor: QuotedTotalMinor, checkout_quote_hash}` → `target_hash = sha256("slot-sniper/approval-preimage/v3\n" + json)`.
   - Moves run to `awaiting_approval`, burns lease, enqueues `approval:<id>` outbox with deterministic `message_text` showing exact quoted price vs cap + overage delta + `approval_url`.
3. **Owner Tap Decision:** `GET /approve/{id}` renders the over-envelope card (price, cap, overage, quantity, `"+1 minor unit aborts"`). `POST /approve/{id}/decide` CAS-decides via `DecideApproval`.
4. **Resume (`ClaimResumeLease`):**
   - When `run.Status == awaiting_approval` and latest approval has `kind == 'ask_spend'`:
     - Parses immutable quote fields `{envelope_id, currency, quantity, approved_max_total_minor, checkout_quote_hash}` from `approvals.preimage_json`.
     - Re-verifies against **current** active policy: `envelope.Enabled == true`, `ValidFrom <= now < ExpiresAt`, `envelope.AskOnOverage == true`, `approved_max_total_minor <= env.TapOverageCapMinor * quantity`, `quantity == watch.IntendedQuantity`, and window cap covers `approved_max_total_minor`. **If the owner killed the envelope or it expired between tap and resume, `ClaimResumeLease` fails closed (`ErrApprovalNotResumable`)!**
     - Re-derives preimage v3 hash (`effective_floor`, `effective_mode` from current active policy + recorded quote fields) and verifies `target_hash == expected` before CAS-consuming `consumed_at_ms`.
5. **Resumed Execution (`engine.ResumeAfterApproval`):** Calls `ReserveSpend` with `approved_max_total_minor` ceiling (bound to consumed `approval_id`), re-reads live checkout quote (Case B auto-top-up disabled: even +1 minor unit aborts!), consumes payment permit, submits, and verifies via `VerifyReadBack`.

### 2.7 Audit + `VERIFY` Read-Back After Every Spend

- `VerifyResult` gains additive optional fields `{OrderID, ChargedAmountMinor *int64, Currency, Quantity, ReceiptHash}`.
- In ONE `BEGIN IMMEDIATE` tx (`ReconcileSpend` / `CompleteRun`): settles `spend_ledger`, writes `audit_log` (`action = 'spend_completed'`, `quoted_minor`, `actual_minor`, `order_id`, `auth_mode: "auto_envelope"|"tap_approved"`, `approval_id`), and enqueues deterministic `NOTICE` outbox (`dedupe_key = "spend_receipt:" + run_id`) containing coordinator-rendered `message_text` with order ID, charged amount, remaining window cap, and single/global kill-switch URL.

### 2.8 Concrete Schema (`0002_spend_envelope.sql`), Domain Structs, Driver Seam & Spend RPC Table (`B10`, `B12`, `B14`, `B16`, `N12`, `N14`)

#### Domain Structs (`internal/domain/spend.go`, stdlib-only)

```go
type Money struct {
    AmountMinor int64  `toml:"amount_minor" json:"amount_minor"` // >= 0 integer minor units
    Currency    string `toml:"currency" json:"currency"`         // exact 3-letter uppercase ISO-4217
}

type SpendEnvelope struct {
    EnvelopeID          string    `toml:"envelope_id" json:"envelope_id"`
    Enabled             bool      `toml:"enabled" json:"enabled"`
    Provider            string    `toml:"provider" json:"provider"`
    AccountID           string    `toml:"account_id" json:"account_id"`
    AllowedTargetKeys   []string  `toml:"allowed_target_keys" json:"allowed_target_keys"` // non-empty exact match (no "*")
    Currency            string    `toml:"currency" json:"currency"`
    MinUnitPriceMinor   int64     `toml:"min_unit_price_minor" json:"min_unit_price_minor"`     // [0, MaxUnitPriceMinor]
    MaxUnitPriceMinor   int64     `toml:"max_unit_price_minor" json:"max_unit_price_minor"`     // [1, 1e12]
    MaxTotalSpendMinor  int64     `toml:"max_total_spend_minor" json:"max_total_spend_minor"`   // [MaxUnitPriceMinor, 1e13]
    WindowKind          string    `toml:"window_kind" json:"window_kind"`                       // "utc_day" | "utc_month" | "lifetime"
    MaxQuantityPerOrder int       `toml:"max_quantity_per_order" json:"max_quantity_per_order"` // [1, 100]
    MaxOrdersPerWindow  int       `toml:"max_orders_per_window" json:"max_orders_per_window"`   // [1, 10000]
    ValidFromUTC        time.Time `toml:"valid_from_utc,omitempty" json:"valid_from_utc,omitempty"`
    ExpiresAtUTC        time.Time `toml:"expires_at_utc" json:"expires_at_utc"`                 // REQUIRED non-zero
    // PaymentMethodRef: empty ("") = saved-payment-method / account-bound checkout only (N12);
    // non-empty requires companion design notes resolution seam before live use.
    PaymentMethodRef    SecretRef `toml:"payment_method_ref,omitempty" json:"payment_method_ref,omitempty"`
    AllowPaidChange     bool      `toml:"allow_paid_change" json:"allow_paid_change"`           // default false
    AskOnOverage        bool      `toml:"ask_on_overage" json:"ask_on_overage"`                 // default false
    TapOverageCapMinor  int64     `toml:"tap_overage_cap_minor,omitempty" json:"tap_overage_cap_minor,omitempty"` // per-unit all-in; required in (MaxUnit, 1e12] when AskOnOverage
}
```

#### FK-Safe Migration `0002_spend_envelope.sql`, Retention & `CanonicalHash` v3 Rollout (`B14`)

- **FK-safe rebuild procedure in `internal/store/migrate.go`:** Because SQLite ignores `PRAGMA foreign_keys = OFF` inside a transaction (`store.go:283` sets `foreign_keys(ON)` in DSN), `migrate.go` executes `PRAGMA foreign_keys = OFF; PRAGMA legacy_alter_table = ON;` on the single writer connection **immediately before** `BEGIN IMMEDIATE` for migration `0002`, runs `0002_spend_envelope.sql` which:
  1. Creates `spend_ledger` (with `idx_spend_ledger_env_win_status`, `idx_spend_ledger_status_expires`, `idx_spend_ledger_one_active_per_run`) and `payment_permits` (1 per `run_id` `UNIQUE`, `REFERENCES spend_ledger(entry_id)`).
  2. Rebuilds `approvals` (`CREATE TABLE approvals_new` widening `kind CHECK (kind IN ('ask_book','ask_change','compile_down','ask_spend'))` → `INSERT INTO approvals_new SELECT ... FROM approvals` → `DROP TABLE approvals` → `ALTER TABLE approvals_new RENAME TO approvals` → recreate `idx_approvals_status_expires` and `idx_approvals_run`), preserving `observe_act_cache.approval_id REFERENCES approvals` intact!
  3. Rebuilds `step_attempts` identically to widen `failure_kind CHECK` with `'price_exceeded'` (recreating `UNIQUE (step_id, attempt_no)`).
  4. Runs `PRAGMA foreign_key_check;` inside the tx (must return **0 rows** or rollback!) before `COMMIT`, then restores `PRAGMA legacy_alter_table = OFF; PRAGMA foreign_keys = ON;`.
- **Retention (`internal/store/retention.go`):** Delete `payment_permits` first, then `spend_ledger`, where `status != 'reserved'`, `retain_until_ms <= nowMS`, and parent `run` is `IsTerminalForRetention()`.
- **`CanonicalHash` v2 → v3 Rollout (`B14`):** Verified in `internal/store/leases.go:506` and `internal/store/policy_watches.go:978-984` that `requireAck` and `RecordPolicyAck` compare executor acks against the **stored `policies.hash` column** (never re-hashing historical policy rows). Therefore, bumping `CanonicalHash` to `"slot-sniper/policy/v3\n"` leaves the existing active v2 policy and all executor acks unbroken across binary upgrade; the next `ctl policy apply` mints a v3 policy version that executors ack normally.

#### Driver Gate Seam & Honest Egress Trust Model (`B10`, `driver/gate.go:549-552`)

- `ActionIntent` gains `AmountMinor int64` and `Currency string` (zero-valued for non-payment intents).
- `PolicyGate` (deterministic `NewPolicyGate` ONLY; `NewAgentPolicyGate` returns `ErrPaymentBindingRefused`) gains `BindPaymentPermit(p domain.ConsumedPaymentPermit) (*PaymentPermitBinding, error)` and `ClearPaymentPermit()`, serialized under `g.mu` (exact mirror of `BindSingleUsePermit` / `ClearPermit`).
- At `CheckNetwork` for `IsPayment: true`: verifies non-nil unconsumed binding, `intent.AmountMinor > 0 && intent.AmountMinor <= binding.MaxAmountMinor && intent.Currency == binding.Currency`, `ctx.Err() == nil`, and atomically CAS-burns `binding.consumed`.
- **Honest residual trust (`B10`):** Unlike `delete_permits` (where `held_id` is extracted from the URL path), checkout amounts usually travel in POST bodies not parsed generically by `PolicyGate`. `AmountMinor`/`Currency` are asserted by the deterministic `ProvenanceFixtureVerified` provider step that constructs the body; this aligns with `PLAN.md §1.5 B2`'s honest-executor trust model and is backstopped by deterministic code (never agent tier), merchant quote-hash/expected-total parameters, and post-spend `VerifyReadBack` + Case D anomaly lock.

#### Track B Per-RPC Authz, Lease Binding, Idempotency & Crash Recovery Table (`B16`, `N14`)

| Route | Op & Allowed Class | Lease / Authz Binding (In-Tx) | Idempotency & Cacheability | `checkClockSync()`? |
|---|---|---|---|---|
| `POST /v1/spend/reserve` | `OpSpendReserve` (`executorOnly`) | `requireSagaLease(nodeID, leaseID, gen, runID)` + `sagaAuthzCheck`; derives observed price from `runs.obs_id` → `observations.slots_json` (or consumed `ask_spend` approval) | `RequireKey: true`, `Cacheable: true` | **YES** |
| `POST /v1/spend/adjust` | `OpSpendAdjust` (`executorOnly`) | `requireSagaLease` + `entry_id` belongs to `run_id` + `status == 'reserved'` + `!isAskSpendRun`; caps at `MaxUnitPriceMinor * qty` | `RequireKey: true`, `Cacheable: true` | **YES** |
| `POST /v1/spend/consume-permit` | `OpPaymentPermitConsume` (`executorOnly`) | `requireSagaLease` + `entry_id` belongs to `run_id`; **re-checks active `envelope.Enabled && ValidFrom <= now < ExpiresAt` in-tx!** Burns `issued → consumed` once | `RequireKey: true`, `Cacheable: true` *(same-key retry recovers receipt, matching `POST /v1/permits/consume`)* | **YES** |
| `POST /v1/spend/reconcile` | `OpSpendReconcile` (`executorOnly`) | `runBindingOf(run_id)` + `requireSagaLease` (also supported via historical `POST /v1/runs/reconcile` on reconnect); handles `reconciled`, `released_unspent` (pre-permit only), or Case D `disableEnvelopeOnAnomalyTx` | `RequireKey: true`, `Cacheable: true` | No (accounting/cleanup always lands) |
| `POST /v1/envelopes/kill` | `OpEnvelopeKill` (`ownerOnly`) | Account check for single `envelope_id`, or `Accounts == ["*"]` for `all: true`; idempotent no-op if already disabled (`N3`) | `RequireKey: true`, `Cacheable: true` | **NO** (emergency stop must always work) |

- **Crash between `ConsumePaymentPermit` and outbound payment POST (`B16`):** Because `RecordStepIntent(StepBook, IdempotencyOnce)` is `fsync`ed to `execjournal` BEFORE `ConsumePaymentPermit`, restart recovery (`execjournal.ScanUnconfirmedOnce()`) forces `VerifyReadBack` (never blind-retried). If `VerifyReadBack` proves an order, reconcile settles normally; if no order exists, the run transitions to `needs_human` + `LOUD` alert (permit permanently burned, reservation expires `expired_assumed_full` unless owner clears).

---

## 3. Executor-Ready Task Breakdown

### Track A — Phone Tap-Approve Surface (`T8.1`–`T8.3`, Zero Schema Migrations, Zero ACL Changes)

#### Unit `T8.1` — Shared Shape Check, Store Reads & Auto-Pause Storm Guard, HMAC Webhook, Config `TapUIConfig` & Coord Adapters
- **Depends on:** Owner confirmation of §7.2 Track A toggles + §4.3 phone probe.
- **Files to edit:**
  - `internal/authz/authz.go` & `internal/rpc/middleware.go`:
    - Export `authz.ClassMatchesPeerShape(class authz.PrincipalClass, peer transport.PeerIdentity) bool` (`B6`); replace unexported `classMatchesPeerShape` in `internal/rpc/middleware.go:533` with call to `authz.ClassMatchesPeerShape`.
  - `internal/store/reads.go`:
    - Add `ListPendingApprovals(ctx, allowedAccounts []string, limit int) ([]state.ApprovalRecord, error)` (`s.reader`, fail-closed `accountFilter`, `WHERE status = 'pending' AND expires_at_ms > ? ORDER BY expires_at_ms ASC, approval_id ASC LIMIT ?`, `limit` clamped `[1, 100]`).
    - Add `ListRecentApprovals(ctx, allowedAccounts []string, sinceMS int64, limit int) ([]state.ApprovalRecord, error)` (`status != 'pending'`, `ORDER BY COALESCE(decided_at_ms, expires_at_ms) DESC LIMIT ?`).
    - Add `GetWatch(ctx, watchID string) (state.WatchRecord, error)` (`s.reader`, single-row lookup).
  - `internal/store/approvals_tokens.go` & `internal/store/policy_watches.go`:
    - Add `DecideAuditMeta{Surface, OwnerNodeID, RequestID string; GraceExtended bool}` and `DecideApprovalWithMeta(...)` (existing `DecideApproval` delegates with `Surface: "rpc_ctl"`; optional 30s post-approve resume-grace floor gated by `TTLConfig.ApproveResumeGrace`, `N5`).
    - In `RequestApproval`, render deterministic `message_text` + `approval_url` (from `publicBaseURL` + `displayTZ`, `B1`/`B4`/`N6`) and non-secret summary fields into `outbox.payload_json` (explicitly stating Track A price disclaimer, zero fabricated ¥0!).
    - In `ExpireApprovals`, implement auto-pause storm guard (`B7`): when `maxConsecutiveExpired > 0` and consecutive expired approvals on `watch_id` reach the threshold, atomically disable the watch (`enabled = 0`, `lifecycle_state = 'paused'` preserving `booked`/`stand_down`, `audit_log` with `principal_id = "system:watchdog"`) and enqueue one `watch_auto_paused:<watch_id>:<approval_id>` `NOTICE` with deterministic `message_text`.
    - In `SetWatchEnabled` (`internal/store/policy_watches.go:1283-1360`), make `enabled == false` on an already-disabled watch an **idempotent no-op** returning current active version without minting a new policy version (`N3`).
  - `internal/notify/sinks.go`:
    - Add optional `WebhookHMACSecret []byte` to `NewWebhookSink` (or `NewSignedWebhookSink`); when set, add headers `X-Slot-Sniper-Timestamp: <unix_sec>` and `X-Slot-Sniper-Signature: sha256=<hex(HMAC_SHA256(secret, ts + "\n" + body))>` (`B1`). Secret never logged.
  - `internal/config/config.go` & `internal/config/validate.go`:
    - Add `WebhookHMACSecretFile string` (`toml:"webhook_hmac_secret_file,omitempty"`) and `TapUIConfig` on `CoordConfig`:
      ```go
      type TapUIConfig struct {
          Enabled                        bool     `toml:"enabled"`                          // default false
          AllowedHosts                   []string `toml:"allowed_hosts,omitempty"`          // REQUIRED non-empty when Enabled
          PublicBaseURL                  string   `toml:"public_base_url,omitempty"`        // REQUIRED when Enabled & WebhookURL set
          DisplayTimezone                string   `toml:"display_timezone,omitempty"`       // IANA tz, default "UTC" (N6)
          RateLimitPerMin                int      `toml:"rate_limit_per_min"`               // default 30 when Enabled (N9)
          DecideRateLimitPerMin          int      `toml:"decide_rate_limit_per_min"`        // default 10 when Enabled (N9)
          MaxConsecutiveExpiredApprovals int      `toml:"max_consecutive_expired_approvals"`// default 2 when Enabled (B7)
          ApproveResumeGraceSeconds      int      `toml:"approve_resume_grace_seconds"`     // default 0 (off) or 30 if opted in (N5)
          EnableWatchPauseButton         bool     `toml:"enable_watch_pause_button"`        // default true when Enabled (B7/N9)
      }
      ```
    - Validation (`N9`): zero `TapUIConfig` with `Enabled == false` validates cleanly (preserves existing `coord.toml` files). When `Enabled == true`: `AllowedHosts` non-empty, each valid `host[:port]` with port matching `ListenAddr` port, `DisplayTimezone` valid via `time.LoadLocation`, positive rate limits & `MaxConsecutiveExpiredApprovals >= 1`, `PublicBaseURL` scheme/host/port consistent with `UseTLS` and `AllowedHosts`, and if `WebhookURL != ""` then `WebhookHMACSecretFile` is **required** (non-empty path, audited `0600` regular file by `coord`/doctor — `B1`).
  - `internal/coord/backend.go`:
    - Add `requireOwnerAccount(p authz.Principal, accountID string) error` (`p.Class == authz.PrincipalClassOwner && p.AllowsAccount(accountID)`, `B6`) and concrete `tapui.Backend` adapter methods (`ListPendingApprovals`, `ListRecentApprovals`, `GetApprovalContext`, `DecideApprovalTap`, `PauseWatchTap`).
- **Exact Tests:**
  - `TestClassMatchesPeerShapeSharedBetweenRPCAndTapUI`
  - `TestListPendingApprovalsAccountFilterAndExpiry`
  - `TestDecideApprovalWithMetaRecordsSurfaceNodeIDAndGraceFlag`
  - `TestRequestApprovalOutboxRendersDeterministicMessageAndURLWithNoPriceFabrication`
  - `TestExpireApprovalsAutoPausesWatchAfterMaxConsecutiveExpired`
  - `TestSetWatchEnabledFalseIsIdempotentNoOpWhenAlreadyPaused`
  - `TestWebhookSinkHMACSignatureVerifiedAndSecretNotLogged`
  - `TestTapUIConfigDefaultsAndValidateFailClosed`

#### Unit `T8.2` — `internal/tapui` Package + `coord` Mounting + `archtest` Update
- **Depends on:** `T8.1`.
- **Files to create:**
  - `internal/tapui/tapui.go` — `Config`, `Backend` interface, `Dependencies`, `NewHandler(cfg, deps) (http.Handler, error)`, internal 5s `timeoutWhoIs` wrapper (`B5`), middleware pipeline:
    1. `Recover` + `RequestID` + reject absolute-form URI + ignore `X-Forwarded-*` (`N1`) + `MaxBytesReader(8 KiB)`
    2. **Pre-`WhoIs` per-IP rate limit** (LRU-capped 1,024 IPs, `N4`)
    3. `timeoutWhoIs.WhoIs(ctx, r.RemoteAddr)` → `401`
    4. `Authorizer.Resolve(peer)` + `authz.ClassMatchesPeerShape(p.Class, peer)` + **load-bearing `p.Class == authz.PrincipalClassOwner` gate** (`B6`) → `403` for `agent_ctl`/`executor`/revoked/unknown BEFORE route match!
    5. Strict `Host` allowlist check (`strings.ToLower(r.Host)` in `AllowedHosts`) → `403`
    6. Post-`Resolve` per-`NodeID` rate limit (`GET` 30/min, `POST` 10/min, max 4 concurrent POSTs per `NodeID`, `N4`)
    7. Security headers (`CSP` w/ fresh 128-bit nonce, `X-Frame-Options: DENY`, `CORP: same-origin`, `nosniff`, `no-referrer`, `no-store`)
    8. Reject non-empty `r.URL.RawQuery` (`400`) + exact route dispatch + secondary `Authorizer.AuthorizeClass(p, op)`.
  - `internal/tapui/csrf.go` — process-ephemeral 32B `crypto/rand` HMAC-SHA256 key, purpose- & resource-bound `mintToken(purpose, resourceID, targetHash, principal, expiresMS)` & `verifyToken(...)` (`B3`), request-`Host`-matched `Origin` (`N1`) + `X-Slot-Sniper-Approve: 1` + `Content-Type: application/json` + conditional `Sec-Fetch-Site`.
  - `internal/tapui/ratelimit.go` — bounded LRU per-IP bucket + per-`NodeID` buckets + per-`NodeID` concurrency limiter.
  - `internal/tapui/render.go` — auto-escaping `html/template`, truthful Track A field rendering (`B4`), 6 explicit receipt states (`N5`), `Intl.DateTimeFormat` timezone enhancement (`N6`), displaced 600ms-delayed 2-step `ask_change` confirm (`N7`), selectable `<pre>` canonical CLI commands for `compile_down` & `<noscript>` (`N7`), projected queue recent receipts (`N7`), `reason` control-char stripping & 200B cap (`N8`).
  - `internal/tapui/tapui_test.go` — exhaustive unit + `faketsnet` integration tests.
- **Files to edit:**
  - `internal/coord/coord.go` — construct `combined` handler in `assemble()`, assign BOTH `svc.handler = combined` AND `svc.server = rpc.NewHTTPServer(combined)` (`B5`), load `WebhookHMACSecretFile` (`0600` check) when configured.
  - `internal/archtest/arch_test.go` — add `"slot-sniper/internal/tapui"` (ZERO `internal/store` import!) and permit `internal/coord` to import it.
- **Exact Routes Inside `internal/tapui` (Default-Deny Everything Else):**
  1. `GET /approve` — pending queue + projected recent 24h receipts (`OpApprovalPoll`).
  2. `GET /approve/{approval_id}` — self-contained decision card or 6-state receipt (`OpApprovalPoll`).
  3. `POST /approve/{approval_id}/decide` — JSON `{csrf_token, approve, reason?}`, `PurposeDecideApproval`, distinct idem endpoint `"POST /approve/{approval_id}/decide"`, rejects `compile_down` (`400`) (`OpApprovalDecide`).
  4. `POST /approve/watches/{watch_id}/pause` — ONLY when `EnableWatchPauseButton == true`; JSON `{csrf_token}`, `PurposePauseWatch`, distinct idem endpoint `"POST /approve/watches/{watch_id}/pause"`, idempotent no-op if already paused (`OpWatchWrite`).
- **Exact Required Tests (`T8.2`):**
  - `TestTapUIDisabledByDefaultDeniesAgentAndExecutorAnd404sOwner` (`N7`)
  - `TestTapUIServedOverNonWrapFakeTSNetTransport` (`B5` — serves through real `svc.Serve(ctx, ln)` without `Wrap`!)
  - `TestTapUIAuthzCeilingDeniesAgentExecutorRevokedUnknown` (over `faketsnet` across ALL 4 routes + unlisted routes, plus tagged peer with forged owner login → `403`!)
  - `TestTapUIAccountIsolationDeniesUnboundAccount`
  - `TestTapUIGETIsStrictlyNoOp`
  - `TestTapUICSRFMatrix` (missing custom header, form `Content-Type`, missing/cross/`null` `Origin`, FQDN & short-name `Host` both accepted with matching `Origin`, DNS-rebind `Host` rejected, `X-Forwarded-Host` ignored, absolute-form URI rejected, `Sec-Fetch-Site: cross-site` rejected, tampered/expired HMAC, wrong `NodeID`, wrong `ResourceID`, stale `target_hash`, **AND cross-purpose replay `decide_approval` ↔ `pause_watch`**!)
  - `TestTapUIApproveBookAndDenyFlowEndToEnd` (including `ClaimResumeLease` single-use consumption + 6-state receipt rendering)
  - `TestTapUIAskChangeDisplacedConfirmAndRejectsCompileDown`
  - `TestTapUIExpiryAndLazyDisplay`
  - `TestTapUIDoubleTapReplayRestartSafeAndConcurrentRace` (`-race`)
  - `TestTapUIPreWhoIsIPRateLimitAndPerNodeConcurrencyCap` (`N4`)
  - `TestTapUIXSSAutoEscapingCSPAndReasonSanitization`
- **Verification Commands (Track A):**
  ```bash
  GOTOOLCHAIN=local go vet ./internal/tapui/... ./internal/coord/... ./internal/store/... ./internal/config/... ./internal/authz/... ./internal/notify/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/tapui/... ./internal/coord/... ./internal/store/... ./internal/config/... ./internal/authz/... ./internal/rpc/... ./internal/notify/... ./internal/archtest/...
  # On linux/amd64 gate host (mandatory for concurrency / double-decide race test):
  GOTOOLCHAIN=local go test -race -count=1 ./internal/tapui/... ./internal/coord/... ./internal/store/...
  ```

#### Unit `T8.3` — Single Approval Reminder Sweep (`T+180s`)
- **Depends on:** `T8.1`.
- **Files to edit:** `internal/store/approvals_tokens.go` (`RemindPendingApprovals(ctx, after time.Duration)` enqueuing `approval_remind:<id>` `NOTICE` with deterministic `message_text` + `approval_url` once at `T+180s` when `ApprovalTTL >= 240s`), `internal/watchdog/watchdog.go`.
- **Tests:** `TestRemindPendingApprovalsFiresOnceAt180sWithRenderedMessageAndSkipsDecidedOrExpired`.

---

### Track B — Pre-Approved Spend Envelope (Re-Broken Across All 6 Units `T9.1`–`T9.6`, Held Design-Only) (`B15`)

| Unit | Exact Scope & Files | Key Interfaces / Invariants | Mandatory Tests & Gates |
|---|---|---|---|
| **`T9.1`** | **Domain, Policy & Config (`domain/spend.go`, `domain/policy_types.go`, `domain/enums.go`, `domain/types.go`, `policy/engine.go`, `policy/partition.go`, `policy/diff.go`, `config/policy_file.go`)** | `Money`, `SpendEnvelope`, `Slot.Price *Money`, `WatchSpec.SpendEnvelopeID`/`IntendedQuantity`, `ApprovalAskSpend`, `FailurePriceExceeded`, `WindowKindUTCMonth`/`Lifetime`, `CanonicalHash` v3, `EvalInput` paid/envelope fields (`B9`), `EvaluatePartition` Row 1b paid ban, exhaustive field-by-field `ClassifyDiff` (`B13`), all 6 watch↔envelope + magnitude overflow `Validate()` checks (`B11`/`B12`). | Exhaustive `Evaluate` / `EvaluatePartition` / single-field `ClassifyDiff` mutation suite, `CanonicalHash` v3 stability, `archtest` exhaustive switch check. |
| **`T9.2`** | **Store Migration `0002`, Spend Ledger, `evalDecision` & `RenewLease` (`store/migrate.go`, `store/migrations/0002_spend_envelope.sql`, `store/spend.go`, `store/leases.go`, `store/retention.go`, `watchdog/watchdog.go`)** | FK-safe rebuild of `approvals` + `step_attempts` + `PRAGMA foreign_key_check` (`B14`), `spend_ledger` + `payment_permits` (1 per `run_id`), `ReserveSpend` (derived from `observations.slots_json`), `AdjustSpendReservation`, `ConsumePaymentPermit` (re-checks active envelope + `checkClockSync()`), `ReconcileSpend` (`MAX(reserved, actual)` cap accounting + Case D `disableEnvelopeOnAnomalyTx` + `spend_receipt` outbox), `KillSpendEnvelope` (single + global, idempotent no-op, bypasses clock sync), `evalDecision` + `RenewLease` force-stop on kill (`B9`), `RunRetention` order. | **Populated-0001 DB migration test** (with `approvals` + `observe_act_cache` + `step_attempts` rows + `foreign_key_check`), concurrent double-spend cap race (`-race`), `TestKillEnvelopeForceStopsInFlightRunAtRenewLease`, Case D anomaly disable, partial read-back `expired_assumed_full`. |
| **`T9.3`** | **`ask_spend` End-to-End Lifecycle & Engine Price-Movement Guard (`store/approvals_tokens.go`, `store/leases.go`, `engine/engine.go`, `engine/change.go`)** | `SpendApprovalInput`, preimage v3 quote binding, `ClaimResumeLease` re-verification & kill/expiry fail-closed (`B8`), engine `WatchSpec.IntendedQuantity` propagation (`B11`), mandatory checkout quote re-read covering Cases A/B/C/D + `+1 minor unit` abort on tapped `ask_spend`. | `TestAskSpendRequestTapResumeAndKillBetweenTapAndResumeFailsClosed`, `TestPriceMovementCasesABCD`, `TestTapApprovedAskSpendRefusesPlusOneMinorUnit`, `TestQuoteQuantityMismatchFailsClosed`. |
| **`T9.4`** | **Driver `PaymentPermitBinding`, Provider Quote Seam & `execnode` Plumbing (`driver/gate.go`, `provider/provider.go`, `execnode/step_adapter.go`, `execnode/node.go`, `planner/planner.go`)** | `ActionIntent.AmountMinor`/`Currency`, `PolicyGate.BindPaymentPermit`/`ClearPaymentPermit` (`NewAgentPolicyGate` returns `ErrPaymentBindingRefused`), `provider` structured `CheckoutQuote` extraction seam, `execnode.stepAdapter` permit bind/defer-clear mirroring `StepDeleteHeld` (`step_adapter.go:76-112`), `Slot.Price` observation plumbing. | `TestAgentGateRefusesPaymentPermit`, `TestPaymentPermitSingleUseBurnAndClearLinearization` (`-race`), `TestStepAdapterClearsPaymentPermitOnAllExits`. |
| **`T9.5`** | **RPC, `state`/`rpcclient`, `execjournal` & CLI Plumbing (`authz/authz.go`, `rpc/{routes,types,backend,server,client}.go`, `coord/backend.go`, `state/{client,records}.go`, `state/storeclient`, `state/rpcclient/client.go`, `execjournal`, `cli/{cli,ctl}.go`)** | `+5` ops (`OpSpendReserve/Adjust/PermitConsume/Reconcile`, `OpEnvelopeKill`) strictly disjoint from 4-op `agent_ctl` ceiling; `+5` RPC routes/DTOs/handlers/client methods; `state/rpcclient` fail-closed partition behavior (`ErrPartitioned` on reserve/adjust/consume, journaled reconcile matching `ReserveBudget` at `rpcclient/client.go:1144-1165`); `ctl envelope kill <id> \| --all`. | `TestRouteTableAuthzMatrixExhaustive` (`47` routes / `44` ops, agent ceiling still 4 ops), `TestRPCClientSpendFailsClosedWhenPartitioned`, `TestConsumeToSubmitCrashRecoveryViaScanUnconfirmedOnce`, `TestCtlEnvelopeKillAndKillAll`. |
| **`T9.6`** | **Tap-UI Over-Envelope Card & Kill-Switch (`internal/tapui`)** | `ask_spend` card (quoted vs cap vs overage, currency, quantity, `"+1 minor unit aborts"`), `GET /approve/envelopes`, `GET /approve/envelopes/{id}` (account-checked, `404` missing), `POST /approve/envelopes/{id}/kill` (`PurposeKillEnvelope`), `POST /approve/envelopes/kill-all` (`PurposeKillAllEnvelopes`, `Accounts == ["*"]`). | `TestTapUIAskSpendRendersPriceOverage`, `TestTapUIEnvelopeSingleAndGlobalKillAndCrossPurposeCSRFRejected`, `TestTapUIEnvelopeKillDeniesAgentAndUnboundAccount`. |

**Track B Gate Requirement:** Full `amd64 -race` suite across `store`, `driver`, `engine`, `rpc`, `coord`, `tapui`, `state/rpcclient`, `execnode`, `e2e`, plus `archtest` across all 6 build contexts.

---

## 4. Ready-to-Apply Owner Config Diff (NOT Applied) & phone On-Device Test

> **HARD STOP:** Prepared for owner review ONLY — **NOT applied** to `/srv/slot-sniper/config/coord.toml`, not committed to Ansible, and owner StableIDs are unconfirmed candidates from `design notes §11` (2026-12-20 23:55 JST). Confirm both device StableIDs and `user_login` in the Tailscale admin console before applying.

Because `config.LoadCoord` uses strict TOML decoding (`internal/config/config.go:236-256`, rejecting any unknown key), the config update is split into two distinct diffs:

### 4.1 Diff 1 — Owner Principal Binding (Applicable TODAY on Deployed `d7f9ff9` Binary)

Replaces the placeholder `[[principals]]` owner entry in `/srv/slot-sniper/config/coord.toml` without adding any new TOML keys (validated against `internal/config/config.go:64-72` and `internal/config/validate.go:129-160`):

```diff
--- /srv/slot-sniper/config/coord.toml (placeholder owner)
+++ /srv/slot-sniper/config/coord.toml (owner-bound, ready to apply after console confirmation)
@@ -18,12 +18,15 @@
 [[principals]]
-id = "owner-placeholder"
+id = "owner-owner"
 class = "owner"
-user_login = "placeholder@example.invalid"
+user_login = "owner@example.invalid"
 allowed_node_ids = [
-  "node-owner-placeholder",
+  "nEXAMPLE000000CNTRL", # phone (candidate — confirm untagged & exact StableID in Tailscale console)
+  "nEXAMPLE000000CNTRL", # workstation (candidate — confirm untagged & exact StableID in Tailscale console)
 ]
 accounts = ["*"]
 
+# Unchanged: agent_ctl stays read-only with accounts = [] by default (B2);
+# webhook push delivers notifications without widening agent read visibility.
 [[principals]]
 id = "agent-1"
 class = "agent_ctl"
 required_tag = "tag:p-ss-agent-ctl"
 node_id = "nEXAMPLE000000CNTRL"
 accounts = []
```

**Post-apply check (owner, on Pi root Docker):**
1. Verify both `nEXAMPLE000000CNTRL` (phone) and `nEXAMPLE000000CNTRL` (workstation) show **no tags** (`len(Tags) == 0`) and exact login `owner@example.invalid` in the Tailscale console.
2. Run pre-start `doctor` (`slot-sniper doctor --coord-config /etc/slot-sniper/coord.toml --policy /etc/slot-sniper/policy.toml`) — must report `0 fail` and `PASS owner owner-owner: UserLogin set, 2 StableID(s) allowlisted, tagged-devices rejected`.
3. Recreate `slot-sniper-coord`; verify `ss-agent-ctl` ceiling still holds (`status` 200, `watch pause` 403, `metrics` 403) and owner `ctl` from workstation succeeds (`status` 200, `metrics` 200).

### 4.2 Diff 2 — Tap-UI & Signed Webhook Config Block (Apply ONLY AFTER Track A `T8.1`+`T8.2` Binary Is Deployed)

Adding `[tap_ui]` or `webhook_hmac_secret_file` to the current `d7f9ff9` binary will fail `decodeStrict`. Apply only when deploying the Track A image (and provision the `0600` HMAC secret file root-side in `/srv/slot-sniper/config/`, owned `root:10001` mode `0640` matching `coord.toml`, shared with the chat-bridge receiver):

```diff
--- /srv/slot-sniper/config/coord.toml (owner-bound)
+++ /srv/slot-sniper/config/coord.toml (owner-bound + tap_ui + HMAC-signed webhook)
@@ -16,6 +16,22 @@
 budget_reserve_ttl_secs = 300
+# webhook_url = "https://<bridge-host>/slot-sniper/outbox"
+# webhook_allow_hosts = ["<bridge-host>"]
+# webhook_hmac_secret_file = "/etc/slot-sniper/webhook-hmac.key" # REQUIRED when tap_ui.enabled && webhook_url set (B1)
 
+[tap_ui]
+enabled = true
+allowed_hosts = [
+  "ss-coord.example.ts.net:443",
+  "ss-coord:443",
+]
+public_base_url = "http://ss-coord.example.ts.net:443"
+display_timezone = "America/Los_Angeles" # or "Asia/Example" when traveling (IANA tz, N6)
+rate_limit_per_min = 30
+decide_rate_limit_per_min = 10
+max_consecutive_expired_approvals = 2    # auto-pause watch after 2 unanswered expiries (B7)
+approve_resume_grace_seconds = 0         # set 30 if owner opts into post-approve grace floor (N5)
+enable_watch_pause_button = true         # pure tightening emergency stop on phone (B7/N9)
+
 [[principals]]
 id = "owner-owner"
```

### 4.3 5-Minute On-Device phone Chrome Plain-HTTP `:443` Probe (Before Track A `T8.2` Build) (`N11`)

Once Diff 1 (owner binding) is applied on `ss-coord`, Owner can test phone Chrome's real behavior against the **already-running** `d7f9ff9` coordinator **before `T8.2` is written**:

1. Record Tailscale Android state on phone: VPN ON, note any per-app split-tunnel exclusions (ensure BOTH Chrome AND the chat app are routed through Tailscale!), test once on Wi-Fi and once on cellular.
2. Send `http://ss-coord.example.ts.net:443/v1/health` in the **exact chat app** Owner will use and tap it directly from chat.
3. **Observe & record 5 facts:**
   - **Auto-linkify:** Did the chat app make `http://ss-coord.example.ts.net:443/v1/health` clickable?
   - **Browser surface:** Did it open in a chat-app Custom Tab or full Chrome?
   - **HTTPS-First / upgrade behavior:** Did it load directly (`200 OK {"status":"ok",...}` with "Not secure" badge), show a one-time "Continue to site" interstitial, or fail with `ERR_SSL_PROTOCOL_ERROR`?
   - **Persistence across app restart (`N11`):** Force-close the chat app (and Chrome), reopen chat 60s later, and tap the link again — did any interstitial stay dismissed or reappear every time?
   - **Owner `WhoIs` proof:** Open `http://ss-coord.example.ts.net:443/v1/status` — confirm `200 OK` JSON (proves phone `WhoIs` resolves as `owner-owner` from mobile browser!).
4. **Decision gate:**
   - Direct load OR sticky one-time exemption → proceed with **Track A Option 1A** on plain HTTP `:443` (zero ACL/CT-log changes).
   - `ERR_SSL_PROTOCOL_ERROR` or blocking interstitial on every tap → choose **Option 1A-TLS-8443** (`ListenTLS(":8443")` + 1 ACL line) or **Option 1A-TLS-443** (client `CoordUseTLS` + `use_tls=true` on `:443`) before writing `T8.2`.

---

## 5. Rejected Alternatives

| Alternative | Why Rejected |
|---|---|
| **agent / Chat Approval-Card Relay (Owner taps button in chat → agent calls coordinator)** | Destroys the 4-op read-only `agent_ctl` ceiling (`internal/authz/authz.go:196-201`). Giving agent `OpApprovalDecide` turns a VM or prompt-injection compromise into unauthorized bookings/spends. |
| **Separate Approval Web Sidecar Container** | Breaks cryptographic `WhoIs` caller identity propagation (coordinator sees sidecar's `NodeID` instead of phone's), adds a second `tsnet_state_dir` private key, new Docker container, new tag, and two ACL hops. |
| **Bearer Token / Signed Magic Link in URL (`?token=...`)** | Violates non-bearer constraint: leaking a chat message, notification preview, or browser history entry grants approval capability. Per-request server-side `WhoIs` owner binding is strictly stronger. |
| **GET-Based One-Click Approve Link (`GET /approve/<id>?decision=yes`)** | Vulnerable to link-preview crawlers, Android Chrome prerender/prefetch, chat unfurlers, accidental browser history replays, and `<img>` CSRF. `GET` MUST stay strictly read-only. |
| **Cookie-Only / Plain HTML `<form>` Without Custom Header & Purpose-Bound Token** | Plain HTTP lacks `Secure` cookies and Fetch Metadata, while `<form method="POST">` bypasses CORS preflight with ambient Tailscale IP auth. Requiring `application/json` + `X-Slot-Sniper-Approve: 1` + purpose/resource/peer/preimage-bound HMAC token + `Host` allowlist + request-matched `Origin` defeats cross-origin `<form>` CSRF, cross-action replay, and DNS rebinding. |
| **Account-Unfiltered Exception in `StatusCounts` for `agent-1` (`B2`)** | Weakens the fail-closed `accountFilter` invariant (`internal/store/reads.go:170`). HMAC-signed `WebhookSink` push delivers notifications with zero `agent_ctl` widening. |
| **LLM-Formatted Chat Messages From Raw JSON (`B1`)** | An LLM summarizing approval/price/expiry/URL fields under time pressure can hallucinate price or mangle URLs. Coordinator renders `message_text` deterministically and agent forwards verbatim. |
| **Mounting HTML Routes Inside `internal/rpc/routes.go`** | Corrupts the verbatim 42-route / 39-op JSON-only RPC table (`internal/rpc/authz_matrix_test.go:100-175`). Sibling `internal/tapui` behind a top-level `/approve` prefix mux in `coord.go` keeps both surfaces clean. |
| **Tap-Approving `compile_down`, `pause resume`, `owner-clear`, `changer force-release`, or Standing Policy/Budget Raises** | `compile_down` commits persistent replay recipes (`R3-9`/`R4-9`); `pause resume` requires workstation takeover + stdin token; `owner-clear`/`changer force-release` require manual site verification; standing raises widen unattended spend. All remain CLI-only. |
| **Reusing `PolicySpec.Budgets` / `budget_ledger` for Purchase Spend** | `budget_ledger` tracks LLM/API spend in micros (`InputTokenMicrosPer1K`). Mixing real merchant currencies (`JPY`/`USD`/`KRW`) into LLM micros corrupts accounting, currency isolation, and kill-switch semantics. |
| **Allowing Paid Spend While Partitioned OR From Agent Tier** | Partitioned spending cannot enforce global `spend_ledger` caps or honor owner kill-switches. Agent-tier payment access allows prompt-injected pages to spend money (`NewAgentPolicyGate` structurally refuses `BindPaymentPermit`). |
| **Dual-Protocol Byte-Peeking TLS+HTTP Multiplexer on Single `:443` Socket** | Unnecessary custom `net.Listener`/`tls.Config` complexity inside `tsnet` when plain HTTP `:443` (tested via §4.3 first) or clean `ListenTLS` (Option 1A-TLS-8443 / 1A-TLS-443) uses standard `tsnet` APIs. |

---

## 6. Verification Ledger (Verified-by-Reading vs Verified-by-Running vs Assumed) (`N10`)

| Claim / Fact | Status | Exact Source / Evidence |
|---|---|---|
| Exact 39 ops / 42 routes, hard 4-op `agent_ctl` ceiling (`OpHealth`, `OpStatusRead`, `OpWatchRead`, `OpRunRead`), `OpPolicyAck` is `executorOnly`, `OpApprovalDecide` is `ownerOnly`, `OpApprovalPoll` is `owner`+`executor` | **Verified by reading** | [internal/authz/authz.go](internal/authz/authz.go#L69-L202), [internal/rpc/routes.go](internal/rpc/routes.go#L93-L180), [internal/rpc/authz_matrix_test.go](internal/rpc/authz_matrix_test.go#L100-L175) |
| Owner principal binding requires `UserLogin`, non-empty `AllowedNodeIDs`, `len(Tags)==0`, rejects `"tagged-devices"`; `NormalizePeerIdentity` blanks `UserLogin` whenever `len(Tags)>0` | **Verified by reading** | [internal/config/config.go](internal/config/config.go#L64-L72), [internal/config/validate.go](internal/config/validate.go#L129-L160), [internal/transport/transport.go](internal/transport/transport.go#L116-L122), [internal/authz/authz.go](internal/authz/authz.go#L367-L445) |
| Strict TOML loader rejects unknown keys (`len(md.Undecoded()) > 0`) | **Verified by reading** | [internal/config/config.go](internal/config/config.go#L236-L256) |
| `tsnet` server defaults to plain `Listen(":443")` (`UseTLS=false`); clients refuse `UseTLS` and non-`http` schemes | **Verified by reading** | [internal/config/config.go](internal/config/config.go#L93-L94), [internal/transport/tsnet/tsnet.go](internal/transport/tsnet/tsnet.go#L349-L352), [internal/transport/tsnet/tsnet.go](internal/transport/tsnet/tsnet.go#L630-L637), [internal/transport/tsnet/tsnet.go](internal/transport/tsnet/tsnet.go#L697-L704), [internal/cli/ctl.go](internal/cli/ctl.go#L53-L55) |
| `coord.go` sets `svc.handler = handler; svc.server = rpc.NewHTTPServer(handler)`, and `Serve` only swaps `s.server.Handler` when `transport` exposes `Wrap`; `timeoutWhoIs` is private to `rpc/server.go`; `classMatchesPeerShape` is unexported in `rpc/middleware.go` | **Verified by reading** | [internal/coord/coord.go](internal/coord/coord.go#L246-L247), [internal/coord/coord.go](internal/coord/coord.go#L391-L395), [internal/rpc/server.go](internal/rpc/server.go#L25-L38), [internal/rpc/middleware.go](internal/rpc/middleware.go#L533-L545) |
| `approvals` schema, `observe_act_cache.approval_id` FK, `step_attempts.failure_kind` CHECK, `foreign_keys(ON)` DSN, transactional `migrate.go`, `DecideApproval` CAS & `compile_down` rejection, `settleDeniedOrExpiredApprovalTx` | **Verified by reading** | [internal/store/migrations/0001_init.sql](internal/store/migrations/0001_init.sql#L167-L167), [internal/store/migrations/0001_init.sql](internal/store/migrations/0001_init.sql#L261-L318), [internal/store/store.go](internal/store/store.go#L283-L291), [internal/store/migrate.go](internal/store/migrate.go#L93-L160), [internal/store/approvals_tokens.go](internal/store/approvals_tokens.go#L175-L476) |
| `mintID` (128-bit random), `requireAck` compares stored DB `policies.hash`, `ClaimResumeLease` re-derives v2 preimage & CAS-consumes `consumed_at_ms`, `RenewLease` force-stops via `evalDecision` on `tightening_rev++`, `domain.ApprovalPreimage` v1 drift | **Verified by reading** | [internal/store/leases.go](internal/store/leases.go#L506-L506), [internal/store/leases.go](internal/store/leases.go#L571-L577), [internal/store/leases.go](internal/store/leases.go#L1209-L1388), [internal/store/leases.go](internal/store/leases.go#L1455-L1530), [internal/domain/params.go](internal/domain/params.go#L142-L154) |
| `StatusCounts` (`accountFilter` returns `1 = 0` on empty `accounts`), `backend.Run` enforces `requireAccount`, `SetWatchEnabled(false)` currently mints a new version even if already disabled, no `ListPendingApprovals` yet | **Verified by reading & grep** | [internal/store/reads.go](internal/store/reads.go#L129-L215), [internal/coord/backend.go](internal/coord/backend.go#L57-L62), [internal/coord/backend.go](internal/coord/backend.go#L148-L151), [internal/store/policy_watches.go](internal/store/policy_watches.go#L1283-L1360) |
| `domain.Slot` has no price/currency; `WindowKind` only `utc_day`/`utc_hour`; `Budgets`/`budget_ledger` track LLM spend only; `driver.PolicyGate` unconditionally blocks `IsPayment` with `ErrPaymentBlocked`; `weversejp` & `weverseshop` are `ProvenanceHypothesis` | **Verified by reading** | [internal/domain/types.go](internal/domain/types.go#L65-L74), [internal/domain/policy_types.go](internal/domain/policy_types.go#L48-L55), [internal/domain/policy_types.go](internal/domain/policy_types.go#L196-L204), [internal/driver/gate.go](internal/driver/gate.go#L549-L552), [internal/provider/weversejp/spec.go](internal/provider/weversejp/spec.go#L103-L114), [internal/provider/weverseshop/spec.go](internal/provider/weverseshop/spec.go#L1-L25) |
| Executor `resumeLoop` polls at `SyncIntervalSeconds` (default 5s); `rpcclient.ReserveBudget` fails closed partitioned; `execnode.stepAdapter` binds/clears delete permit on `StepDeleteHeld` | **Verified by reading** | [internal/execnode/takeover.go](internal/execnode/takeover.go#L676-L693), [internal/state/rpcclient/client.go](internal/state/rpcclient/client.go#L1144-L1165), [internal/execnode/step_adapter.go](internal/execnode/step_adapter.go#L76-L112) |
| Canonical `ctl` usage text is `approval show <id> \| approve <id> \| approve-compile <id> \| approval deny <id>` (`ctl approval approve` also aliases in `ctl.go`) | **Verified by reading** | [internal/cli/cli.go](internal/cli/cli.go#L53-L54), [internal/cli/ctl.go](internal/cli/ctl.go#L108-L111), [internal/cli/ctl.go](internal/cli/ctl.go#L248-L262) |
| `archtest` enforces literal production-import allowlist across 6 `GOOS/GOARCH/tags` build contexts; `notify.WebhookSink` enforces HTTPS + `allowHosts` + zero redirects + `Idempotency-Key` (no HMAC header yet) | **Verified by reading** | [internal/archtest/arch_test.go](internal/archtest/arch_test.go#L32-L135), [internal/notify/sinks.go](internal/notify/sinks.go#L69-L190), [internal/notify/outbox.go](internal/notify/outbox.go#L53-L53) |
| Sibling `design notes` exists in repo (Track B dependency for non-empty `PaymentMethodRef`) | **Verified by running** | `ls -la docs/PAYMENT*` (`design notes`, 16,765 bytes) |
| `HEAD` commit is `ec15b3f`; baseline `archtest`, `authz`, `rpc`, `config`, `store`, `notify` suites pass on Pi | **Verified by running** | `git status -sb`, `git log -n 5 --oneline`, `GOTOOLCHAIN=local go test -count=1 ./internal/archtest/... ./internal/authz/... ./internal/rpc/... ./internal/config/... ./internal/store/... ./internal/notify/...` |
| Current deployed state (`ss-coord` healthy on `:443`, grants, `agent-1` ceiling proven live, candidate owner StableIDs, exec ephemeral-key blocker) | **Assumed from deployment log & brief** | [design notes](design notes#L335-L515), [design notes](design notes#L13-L30) (live container & Tailscale console not queried) |
| phone Chrome plain-HTTP `:443` UX (HTTPS-First, Custom Tab vs Chrome, split-tunneling, persistence across app restarts) | **Assumed / Needs On-Device Test** | Verify via 5-minute §4.3 checklist on phone before building `T8.2` |
| External chat-bridge HTTPS webhook receiver endpoint & HMAC verification side | **Assumed (outside repo)** | Lives outside `slot-sniper-go`; owner/agent wiring prerequisite (§7.2) |

---

## 7. Honest Build-Size Estimate (LOC by Unit) & Final design Sign-Off

### 7.1 Re-Estimated LOC by Unit (v2 — Post-Review Honest Bounds) (`B15`)

| Track / Unit | Scope Summary | Prod LOC | Test LOC | Total LOC | Schema Migration? |
|---|---|---:|---:|---:|---|
| **Track A — `T8.1`** | Shared `authz.ClassMatchesPeerShape`, store reads (`ListPending`/`ListRecent`/`GetWatch`), `DecideAuditMeta`, deterministic outbox `message_text` + `approval_url`, auto-pause storm guard (`B7`), idempotent `SetWatchEnabled(false)` (`N3`), HMAC `WebhookSink` (`B1`), `TapUIConfig`, `coord` adapters | ~350–420 | ~300–360 | ~650–780 | **No** |
| **Track A — `T8.2`** | `internal/tapui` (handler + 5s `WhoIs` + pre-`WhoIs` LRU IP bucket + per-`NodeID` limits + purpose/resource-bound 4-layer CSRF + dark Summary HTML/JS templates + 6 receipt states + displaced 600ms `ask_change` confirm + selectable CLI fallback), `coord.go` `NewHTTPServer(combined)` mount, `archtest` | ~730–840 | ~580–690 | ~1,310–1,530 | **No** |
| **Track A — `T8.3`** | Single `approval_remind:<id>` watchdog sweep (`T+180s`) with deterministic `message_text` | ~70–90 | ~70–100 | ~140–190 | **No** |
| **Track A Subtotal** | **Phone Tap-Approve Surface (`ask_book` + `ask_change` + emergency watch pause + auto-pause storm guard + HMAC webhook)** | **~1,150–1,350** | **~950–1,150** | **~2,100–2,500** | **None (0)** |
| **Track B — `T9.1`** | `domain` (`Money`, `SpendEnvelope`, `Slot.Price`, `IntendedQuantity`, `ApprovalAskSpend`, `FailurePriceExceeded`, `WindowKindUTCMonth`/`Lifetime`, `CanonicalHash` v3) + `policy` (`Evaluate`, `EvaluatePartition`, exhaustive `ClassifyDiff`) + `config` validation | ~550 | ~550 | ~1,100 | No |
| **Track B — `T9.2`** | Migration `0002_spend_envelope.sql` (FK-safe `approvals` + `step_attempts` rebuilds + `spend_ledger` + `payment_permits`), `store/spend.go`, `evalDecision`/`RenewLease`, `RunRetention`, `watchdog` | ~750 | ~700 | ~1,450 | **Yes (`0002`)** |
| **Track B — `T9.3`** | Complete `ask_spend` lifecycle (`store` + `engine` + preimage v3) & checkout price-movement guard (Cases A–D) | ~500 | ~500 | ~1,000 | No |
| **Track B — `T9.4`** | `driver.PolicyGate` `PaymentPermitBinding`, `provider` quote seam, `execnode.stepAdapter` permit bind & observation price plumbing | ~450 | ~450 | ~900 | No |
| **Track B — `T9.5`** | `+5` ops/routes/DTOs/handlers/client in `authz`/`rpc`/`coord`, `state`/`storeclient`/`rpcclient` partition & journal reconcile, `cli` `ctl envelope kill` & `kill --all` | ~650 | ~600 | ~1,250 | No |
| **Track B — `T9.6`** | `tapui` `ask_spend` card + single & global envelope kill-switch pages/endpoints | ~300 | ~280 | ~580 | No |
| **Track B Subtotal** | **Pre-Approved Spend Envelope (all layers explicitly accounted)** | **~3,200** | **~3,080** | **~6,280** | **Yes (`0002`)** |
| **Combined Total** | Track A + Track B | **~4,350–4,550** | **~4,030–4,230** | **~8,380–8,780** | `0002` (Track B only) |

### 7.2 Final design Approval & Explicit Remaining Owner Gates

- **Design Verdict:** All 16 blocking (`B1–B16`) and 14 non-blocking (`N1–N14`) independent review findings are resolved in v2 with zero remaining design ambiguities.
- **Track A (`T8.1`–`T8.3`) — DESIGN APPROVED (design); remaining owner pre-build gates (non-design):**
  1. **Confirm & apply Diff 1 (§4.1):** Verify `owner@example.invalid`, phone (`nEXAMPLE000000CNTRL`), and workstation (`nEXAMPLE000000CNTRL`) are untagged & exact in Tailscale console, then apply Diff 1 to `/srv/slot-sniper/config/coord.toml`.
  2. **Run 5-minute phone Chrome plain-HTTP `:443` probe (§4.3):** Confirm direct load / sticky exemption across chat app + restart + split-tunneling, or select TLS escape hatch (`:8443` vs `:443`) before starting `T8.2`.
  3. **Confirm Track A operational toggles (§4.2):**
     - Chat-bridge HTTPS `webhook_url` / `webhook_allow_hosts` + `webhook_hmac_secret_file` path (and whether `agent-1` stays at `accounts = []` — recommended — or opts into explicit named accounts),
     - `display_timezone` (e.g. `"America/Los_Angeles"` vs `"Asia/Example"`),
     - `approve_resume_grace_seconds` (`0` off vs `30` recommended),
     - `enable_watch_pause_button = true` & `max_consecutive_expired_approvals = 2` (recommended defaults).
- **Track B (`T9.1`–`T9.6`) — ARCHITECTURE APPROVED (design), HELD DESIGN-ONLY; remaining pre-build gates:**
  1. Track A deployed and verified live,
  2. Executor `ss-exec-1` re-enrolled with a non-ephemeral key,
  3. At least one real paid checkout flow captured to `ProvenanceFixtureVerified`,
  4. Companion payment-secrets design ([design notes](design notes)) approved before any non-empty `payment_method_ref` is activated.
