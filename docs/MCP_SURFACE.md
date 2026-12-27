# `slot-sniper-go` — MCP Surface Architecture & Direction (Design)

> **Status:** Architecture direction & design spec (no implementation this turn; `project notes`, `project notes`, and Go code untouched).  
> **Scope:** Evaluates whether `slot-sniper-go` should expose an MCP surface alongside its existing 42-route / 39-op HTTP+JSON RPC, chooses the architectural shape and sequencing, and provides an executor-ready build spec if approved for Phase 2.  
> **Hard Safety Invariant:** Coordinator isolation inside the Pi root Docker stack (`agent` cannot reach the root Docker socket or DB/state volumes) is the security boundary that makes the `agent_ctl` ceiling real. No MCP surface may bypass `WhoIs`, weaken the 4-op agent ceiling, or expose owner-only / executor-internal operations.

---

## Summary (Read This First)

- **Direction Verdict:** **Defer MCP until after M6 sign-off and first live enrollment.** Ship the existing RPC + `ctl --agent-ctl` first. If/when the owner wants fleet-uniform `agent-pi`/`agent-vm` MCP connector ergonomics post-enrollment (**Phase 2**), build **Option C: a thin, read-only, stdlib-only in-process `POST /mcp` handler inside `coord`** (same `tsnet` node, same `WhoIs` + `authz` + `rpc.Backend`, zero external SDK, zero new containers/tags/ACLs).
- **What the owner gets (if built in Phase 2):**
  - Fleet-uniform MCP connector UX on the VM matching `agent-pi`/`agent-vm` (persistent Unix-socket daemon eliminating 2–5s `tsnet.Up()` cold starts, batch reads up to 64 calls, slim server-side `_ack` keeping LLM context small, redacted JSONL audit log, vault-swapped bearer defense-in-depth).
  - Strictly read-only access to the **4 agent-ceiling ops** (`health`, `status`, `watches`, `run`), with per-account filtering enforced inside SQLite.
- **What it costs:**
  - **Code:** ~500–650 LOC Go + ~400 LOC tests in a new `internal/mcp` package + minor wiring in `config`, `coord`, `archtest` (1–2 reviewer turns + 1 independent review loop). Separate small unit for the VM persistent client daemon + connector doc.
  - **Deps / Infra / Schema:** **Zero** new `go.mod` dependencies, **zero** SQLite migrations, **zero** new Docker containers, **zero** new Tailscale nodes/tags/ACLs.
  - **Risk:** Small additional HTTP handler surface inside the coordinator process (mitigated by strict 256 KiB body cap, per-principal rate limits, read-only tool registry, and double-locked `authz` + `AgentCeilingAllows`).
- **What happens if we skip MCP entirely:**
  - **Nothing breaks.** All 4 agent-ceiling reads already work over `GET /v1/{health,status,watches,runs/{run_id}}` and `slot-sniper ctl --agent-ctl`. If the owner only wants persistent speed + slim summaries without MCP JSON-RPC framing, a **VM-only persistent RPC client helper** over the existing 4 `GET` routes gives 90% of the ergonomic benefit with **zero** coordinator changes.

---

## 1. Direction Verdict

**Recommended Decision:**
1. **Now (M6 → First Live Enrollment): NO MCP.** Do not delay M6 closure (`amd64 -race`, Chromium `-tags=browser`, `project notes`, `Makefile`) or first live Pi Docker deployment to wrap **4 tiny read-only `GET` endpoints** (`100 B` – `2 KB` JSON payloads). Validate the real root-Docker + `tsnet` + `tag:p-ss-agent-ctl` boundary on the existing RPC surface first.
2. **Post-Enrollment (Phase 2, Owner Opt-In): Build Option C (Thin In-Process Read-Only `POST /mcp` on `coord`)** if fleet-wide MCP connector uniformity across `agent-pi`, `agent-vm`, and `slot-sniper` is valued enough to justify ~1K LOC (code + tests).
3. **Hard Rejections (Both Now and Future):**
   - **Never build Option B (separate MCP sidecar process):** creates a confused-deputy / `WhoIs` identity-propagation defect (coordinator sees sidecar's `NodeID` instead of caller's `NodeID`) and doubles Docker/Ansible/`tsnet_state_dir`/ACL operational overhead to proxy 4 read-only GETs.
   - **Never expose owner-only mutations or executor-internal protocol ops over MCP:** owner authority (policy, approvals, pause tokens, changer force-release, run clear) stays strictly on untagged owner `slot-sniper ctl`.

---

## 2. Per-Question Architectural Decisions

### Q1. Architectural Shape: In-Process vs Sidecar vs No MCP

| Criterion | Option A: No MCP (RPC + `ctl` / VM RPC helper) | Option B: Separate Sidecar (`tsnet` wrapper → RPC) | Option C: Thin In-Process `/mcp` in `coord` |
|---|---|---|---|
| **Blast radius on `coord` / DB / `tsnet_state_dir`** | **Lowest** (zero new server code) | Low on `coord`, but introduces a **2nd privileged credential (`tsnet_state_dir`)** + proxy hop | **Low & bounded** (read-only handler over `rpc.Backend`; zero `store` import; behind `mcp.enabled=false` default) |
| **`WhoIs` caller identity propagation** | **Native 1:1** (`coord` sees caller `NodeID`) | **BROKEN without header trust** (`coord` sees sidecar `NodeID`, violating Rev 7's "identity from `WhoIs`, never headers" invariant!) | **Native 1:1** (`coord` sees caller `NodeID` directly on the same `tsnet` listener) |
| **Docker / Ansible / Tailnet footprint** | 0 new containers, 0 new nodes, 0 new ACLs | +1 Docker container, +1 `tsnet` node + state dir, +1 tag (`tag:ss-mcp`), +2 ACL hops | **0 new containers, 0 new nodes, 0 new ACLs** (reuses `tag:r-ss-coord` `:443` + existing `tag:p-ss-agent-ctl` grant!) |
| **Code & Dependency Cost** | 0 LOC in `coord` (~200 LOC if VM-side RPC daemon added) | ~800+ LOC + Dockerfile + Ansible role + auth proxy | ~500–650 LOC Go + ~400 LOC tests; **0 new `go.mod` deps** (stdlib JSON-RPC 2.0) |
| **Fleet Connector Uniformity (`agent-pi`/`agent-vm`)** | Diverges (custom RPC helper instead of MCP) | Matches MCP | **Matches MCP** (batch + `_ack` + VM daemon + vault bearer) |

- **Decision:** **Option A now (through M6 + first live enrollment); Option C for Phase 2 if owner opts into fleet-uniform MCP.**
- **Why MCP does NOT earn its keep pre-enrollment:** Today `slot-sniper` exposes only 4 read-only ops to agents, and `internal/cli/ctl.go` already ships `--agent-ctl` with `status`, `watch list`, and `run show`. Adding an MCP server before first live enrollment adds attack surface and review debt before the core coordinator has even served live traffic.
- **Why Option C beats Option B when MCP IS built:** Reusing `coord`'s single `tsnet` listener and `http.Handler` preserves end-to-end cryptographic `WhoIs` identity propagation into `authz.Authorizer` and `rpc.Backend` with zero new containers, zero new `tsnet_state_dir` credentials, and zero new tailnet ACLs.

---

### Q2. Tool Surface, Batch Semantics & Slim Pre-Emptive `_ack`

#### Complete Mapping of All 39 Ops / 42 Routes (Verified Against `internal/authz/authz.go` & `internal/rpc/routes.go`)

| Bucket | Count | Operations / Routes | MCP Exposure | Rationale |
|---|---|---|---|---|
| **1. Agent Ceiling (Read-Only)** | **4 ops / 4 routes** | `OpHealth` (`GET /v1/health`), `OpStatusRead` (`GET /v1/status`), `OpWatchRead` (`GET /v1/watches`), `OpRunRead` (`GET /v1/runs/{run_id}`) | **EXPOSED** as `ss_health`, `ss_status`, `ss_watches`, `ss_run_get` (+ read-only `ss_batch`) | Exact `authz.PrincipalClassAgent` / `rpc.AgentCeilingAllows` ceiling; pure reads; account-filtered in `rpc.Backend`/SQLite. |
| **2. Owner-Only Surface** | **11 ops / 14 routes** | `OpMetricsRead` (`GET /v1/metrics`), `OpWatchWrite` (`upsert`/`pause`/`resume`), `OpPolicyApply`, `OpExecutorAdmin` (`register`/`revoke`), `OpLeaseForceRelease`, `OpChangerForceRelease`, `OpRunOwnerClear`, `OpApprovalDecide`, `OpCompileApprove`, `OpPauseIssueToken`, `OpPauseResume` | **NEVER EXPOSED ON MCP** | Owner actions mutate policy, approve bookings/compile-downs, clear orphans, release changer leases, or handle single-use pause tokens. Must remain on untagged owner `slot-sniper ctl` (stdin token, human `approval show`, zero prompt-injection path). |
| **3. Executor-Internal Protocol** | **24 ops / 24 routes** | `OpExecSync`, `OpPolicyAck`, `OpExecMetrics`, `OpLeaseClaimPoll`, `OpLeaseClaimResume`, `OpLeaseRenew`, `OpLeasePromoteSaga`, `OpLeaseReleaseOwn`, `OpObserveReport`, `OpRunStepIntent`, `OpRunStepAttempt`, `OpRunComplete`, `OpRunReconcile`, `OpApprovalRequest`, `OpApprovalPoll`*, `OpPauseOpen`, `OpPausePoll`*, `OpBudgetReserve`, `OpBudgetReconcile`, `OpChangerPrepare`, `OpChangerReleaseOwn`, `OpPermitConsume`, `OpCacheLookup`, `OpCompilePropose` | **NEVER EXPOSED ON MCP** | Lease-fenced, monotonic-clock, journal-coupled executor state machine (`tag:p-ss-exec` only). (*`OpApprovalPoll`/`OpPausePoll` allow `owner`+`executor`, not `agent_ctl`; keep off MCP unless owner explicitly approves a future `authz` ceiling expansion for read-only approval/pause inspection.) |
| **Total** | **39 ops / 42 routes** | Verified 100% coverage (`4 + 11 + 24 = 39 ops`, `4 + 14 + 24 = 42 routes`) | **4 read tools + `ss_batch`** | Default-deny: any tool not in the 5-tool allowlist returns JSON-RPC `-32601` / `tool_not_found`. |

*(Note: Even if an untagged `owner` principal ever calls `POST /mcp`, `/mcp` STILL exposes only the 4 read-only tools — MCP is structurally a read-only observability connector, never an admin backdoor!)*

#### Batch Semantics (`ss_batch`)
- **Invocation:** Single MCP `tools/call` named `ss_batch` with `{calls: [{id, tool, arguments}, ...]}` (also rejects JSON-RPC top-level batch arrays so one uniform schema and rate-limiter accounting path applies).
- **Max batch size:** **64 calls** (`len(calls) < 1 || len(calls) > 64` → fail closed with `-32602 Invalid params` before executing any item).
- **No nesting:** `tool == "ss_batch"` inside `calls` is rejected before execution (`-32602`).
- **Pre-execution allowlist validation:** Every item's `tool` name is validated against the 4-tool read allowlist and strict-decoded (`DisallowUnknownFields`) **before** the first backend call runs.
- **Ordering & Partial Failure:** Executes sequentially in declared array order under the parent request `ctx`. Each item returns `{id, ok, _ack, data?, error?}`. A per-item error (e.g., `404` unknown `run_id`, `403` run belongs to an account outside principal's `Accounts`) fails **only that item** (`ok: false, error: {code, message}`) without aborting subsequent items. Context deadline/cancellation aborts remaining items with `deadline_exceeded`.
- **Idempotency keys:** Not applicable to v1 (all 4 tools are pure reads). **Standing invariant for any future mutating tool:** mutating tools are forbidden inside `ss_batch` unless explicitly opted in with per-item caller-supplied `idempotency_key`, zero automatic retries, and mandatory read-back verification on unknown outcome.

#### Slim Pre-Emptive `_ack` & Data Shape
Every tool (`ss_health`, `ss_status`, `ss_watches`, `ss_run_get`) accepts optional arguments:
- `include_data` (`bool`, default **`false`**) — when `false`, response omits `data` and returns `_ack` only.
- `max_bytes` (`int`, optional, default `65536`, hard server ceiling **`262144` / 256 KiB** per item; **`1048576` / 1 MiB** total HTTP response cap for `ss_batch`).

```json
{
  "ok": true,
  "_ack": {
    "tool": "ss_watches",
    "bytes": 1842,
    "truncated": false,
    "summary": {
      "count": 3,
      "watch_ids": ["w-jp-1", "w-jp-2", "w-shop-1"],
      "by_lifecycle": {"watching": 2, "booked": 1}
    },
    "nested_keys": ["watches"]
  }
}
```
- **Exact per-tool `_ack.summary` scalars:**
  - `ss_health`: `{status, coord_now, active_policy_version}`
  - `ss_status`: `{coord_now, active_policy_version, active_policy_hash, tightening_rev, pending_approvals, open_pauses, pending_outbox, active_executors, revoked_executors}` + `nested_keys: ["watches_by_lifecycle", "runs_by_status"]`
  - `ss_watches`: `{count, watch_ids (capped at 64), by_lifecycle}` + `nested_keys: ["watches"]`
  - `ss_run_get`: `{run_id, watch_id, run_kind, status, provider, account_id, max_tier_reached, replay_forbidden}` + `nested_keys` of non-empty optional fields
- **Truncation:** If `include_data: true` and full serialized `data` exceeds `max_bytes`, omit `data`, set `_ack.truncated = true` and `_ack.bytes = <full_len>` (never emit broken/partial JSON).

---

### Q3. Auth Model: `WhoIs` Propagation, Bearer Defense-in-Depth & Compromised-VM Threat Model

1. **Single Authoritative Identity Pipeline (Zero Bypass):**
   - `POST /mcp` is mounted on the **same `coord` `http.Server` and `tsnet` listener** (`tag:r-ss-coord:443`) as `/v1/*`.
   - Every `/mcp` HTTP request executes the exact same middleware prefix:
     1. `Recover` → `RequestID` → `MaxBytesReader(256 KiB)`
     2. `timeoutWhoIs.WhoIs(ctx, r.RemoteAddr)` → `PeerIdentity` (`401` on error)
     3. `authz.Resolve(peer)` → `Principal{ID, Class, NodeID, Accounts, Revoked}` (`403` if unknown/revoked)
     4. **MCP Class Gate:** allow ONLY `PrincipalClassAgent` (and optionally `PrincipalClassOwner` for read-only diagnostics if configured; **default: `PrincipalClassAgent` ONLY**, strictly rejecting `PrincipalClassExecutor`!).
     5. **Optional Vault-Swapped Bearer Check (see below):** `401` on missing/mismatch.
     6. **Per-Tool Authz (Double Lock):** Before calling `rpc.Backend.<Method>`, MCP handler invokes **BOTH** `authz.AuthorizeClass(principal, op)` **AND** `rpc.AgentCeilingAllows(op)`! Fine-grained account filtering (`Watches`, `Status`, `Run`) then runs inside `coord`'s `rpc.Backend` / SQLite queries identically to `/v1/*`.
2. **Is a Bearer Token Needed in Addition to `WhoIs`?**
   - **Decision:** **YES as mandatory defense-in-depth whenever `mcp.enabled = true`, NEVER as a replacement for `WhoIs`.**
   - **Why:** WireGuard AEAD + `WhoIs` authenticates the **VM node** (`tag:p-ss-agent-ctl` + pinned `StableID`), not which local Unix process on that VM originated the TCP connection. On a shared VM running multiple tools/services, requiring an `Authorization: Bearer <token>` header validated via `crypto/subtle.ConstantTimeCompare` against a SHA-256 hash (`mcp.bearer_sha256` in `CoordConfig`, fail-closed at startup if `mcp.enabled == true && bearer_sha256 == ""`) adds **process-level isolation** (only the VM connector daemon holding the vault-swapped secret can invoke `/mcp`) AND matches the established `agent-pi`/`agent-vm` connector pattern.
   - **Hygiene:** Raw bearer token never appears in `CoordConfig` (only `sha256:<hex>`), never in argv, never in connector docs, and is scrubbed by `obs.Redactor` (`Authorization`/`Bearer ` rules already verified in `internal/obs`).
3. **What Stops a Compromised VM-Side Client From Minting Owner Ops?**
   - **4 independent barriers (all on the coordinator / tailnet, none trusting the VM):**
     1. **Cryptographic tailnet identity:** VM's WireGuard key maps to `tag:p-ss-agent-ctl` + its `StableID`; `transport.NormalizePeerIdentity` blanks `UserLogin` on every tagged node (`O9`), so it can never match an untagged `owner` binding.
     2. **Coordinator `authz` hard ceiling:** `authz.AuthorizeClass` and `rpc.AgentCeilingAllows` hard-lock `PrincipalClassAgent` to `{OpHealth, OpStatusRead, OpWatchRead, OpRunRead}` regardless of route or MCP wrapper.
     3. **Structural non-wiring in `internal/mcp`:** `internal/mcp` accepts a narrow 4-method `ReadBackend` interface (`Health`, `Status`, `Watches`, `Run` ONLY) — owner and executor methods of `rpc.Backend` are not even reachable by type inside `internal/mcp`!
     4. **OS / Docker isolation on Pi:** `coord` runs in the root Docker stack (`agent` cannot access `/var/run/docker.sock`, SQLite DB, or `tsnet_state_dir`), so a compromised agent cannot bypass RPC/MCP via local filesystem access.

---

### Q4. Audit Logging, Rate Limits, Timeouts & Unknown-Outcome Semantics

- **Authoritative Redacted JSONL Audit Log (Coordinator-Side):**
  - **Where stored:** Inside `coord`'s root-Docker-owned `data_dir` (e.g., `mcp_audit.jsonl`, `0600`, max-size rotated or emitted on `obs.Logger` JSON stream captured by root-owned Docker rotated logs). **Never** rely solely on VM-side logs, because a compromised VM controls its own disk.
  - **Fields per MCP HTTP request:** `ts_utc`, `request_id`, `principal_id`, `node_id`, `class`, `jsonrpc_method` (`initialize`|`tools/list`|`tools/call`), `tool` (`ss_batch` or single tool), `batch_size`, `sub_tools` (names only), `ok_count`, `err_count`, `include_data`, `response_bytes`, `duration_ms`, `http_status`, `error_code`.
  - **Strict exclusions:** Zero bearer tokens, zero raw request/response bodies, zero cookies/credentials, zero raw `run_id` values outside bounded opaque IDs; every string passes `obs.Redactor`.
- **Per-Principal Rate Limits & Concurrency Caps (In-Memory Token Bucket in `internal/mcp`):**
  - Requests: **`30 req/min`** refill, burst **`10`** per `principal.ID`.
  - Tool invocations (counting each item inside `ss_batch`): **`120 tool-calls/min`**, burst **`64`** per `principal.ID`.
  - Concurrent in-flight MCP requests: max **`4`** per `principal.ID` (returns `429 Too Many Requests` with `Retry-After: 2`).
- **Timeouts & Transport Hygiene:**
  - `MaxBytesReader`: `256 KiB` request cap; `1 MiB` response cap.
  - Per-request execution timeout: `10s` (strictly inside `rpc.NewHTTPServer`'s `WriteTimeout: 30s`); `WhoIs` timeout: `5s`.
  - Client HTTP transport: `CheckRedirect` returns error (**zero redirects**).
- **Unknown-Outcome Semantics:**
  - v1 tools are strictly read-only (`ss_health`, `ss_status`, `ss_watches`, `ss_run_get`): transport errors/timeouts leave coordinator state unchanged and are safe to re-read.
  - **Mutating-tool ban / future guard:** Zero mutating tools exist in MCP v1. If a future revision ever adds a mutating tool, the client daemon MUST **never auto-retry** on unknown outcome — it must surface `unknown_outcome` and perform a read-back (`ss_status`/`ss_run_get`) first.

---

### Q5. VM-Side Connector Pattern (Defense-in-Depth & Persistent Daemon)

Matches the owner's established `agent-pi` / `agent-vm` connector shape on the VM (`tag:p-ss-agent-ctl`):
1. **Persistent Local Client Daemon (`slot-sniper-mcp-client` / optional `ctl` helper):**
   - Holds **one persistent `tsnet` client connection** (`tag:p-ss-agent-ctl`, verifying coordinator `ExpectedCoordTag = "tag:r-ss-coord"` + pinned `ExpectedCoordNodeID` via `WhoIs`, `O7`), eliminating the 2–5s `tsnet.Up()` cold start on every agent invocation.
   - Listens locally on a **Unix domain socket (`0600`)** under a user-private runtime dir (e.g., `$XDG_RUNTIME_DIR/slot-sniper-mcp.sock`), with idle auto-shutdown (`15m` default) and periodic `GET /v1/health` / `ss_health` keepalive (`60s`).
   - Enforces **zero HTTP redirects** (`CheckRedirect` always fails closed) and **zero automatic retries** on transport failures.
2. **Client-Side Tool Allowlist (Defense in Depth):**
   - Validates every requested tool name (`ss_health`, `ss_status`, `ss_watches`, `ss_run_get`, `ss_batch` + inner sub-tools) and batch size (`1..64`) **before connecting or sending bytes** to the coordinator. (Defense in depth only — coordinator remains sole enforcement authority.)
3. **Vault Surrogate Credential Registration Flow:**
   - Owner provisions one random 32-byte bearer token into the VM's secure credential vault (surrogate swap at the client transport layer) and stores **only its `sha256:<hex>` digest** in coordinator `CoordConfig.MCP.BearerSHA256` via Ansible Vault.
   - Raw bearer token never appears in connector docs, `argv`, env dumps, or local trace logs; rotation is a clean two-step (or brief dual-hash list if zero-downtime rotation is later desired).
4. **Connector Doc + Client Helper:**
   - One concise connector doc on the VM documenting the 5 tool names, default `_ack` behavior (`include_data: false`), `ss_batch` max 64, and "never pass secrets / read-only only" rules, paired with a thin CLI helper that talks over the `0600` Unix socket and writes a local redacted JSONL trace log (non-authoritative; coordinator's JSONL log is authoritative).

---

### Q6. Concrete Executor Spec (If Owner Approves Phase 2 Build)

#### Honest Sizing
- **Coordinator side (`T7.1` — `internal/mcp` + `coord`/`config`/`archtest` wiring):** **Small, self-contained additive unit** — ~500–650 LOC production Go + ~400 LOC tests (**1–2 reviewer turns + 1 independent review loop**). **Zero** new `go.mod` deps, **zero** SQLite schema changes, **zero** Docker/Ansible/ACL changes.
- **VM client daemon + connector doc (`T7.2`):** **Small separate unit** — ~300–400 LOC + tests (can live in `cmd/slot-sniper` subcommand or standalone VM helper; reuses `internal/transport/tsnet` + `internal/obs`).
- Not a new milestone rewrite; cleanly fits as an optional post-enrollment Phase 2 pair (`T7.1`, `T7.2`).

#### Coordinator Unit `T7.1` — Thin Read-Only In-Process MCP Server (`internal/mcp`)
- **Depends on:** M6 sign-off + owner opt-in.
- **Files to create:**
  - `internal/mcp/protocol.go` — stdlib JSON-RPC 2.0 Streamable-HTTP subset (`initialize`, `tools/list`, `tools/call`), strict decoding (`DisallowUnknownFields`, `MaxBytesReader(256 KiB)`), error codes.
  - `internal/mcp/tools.go` — 4-tool read-only registry (`ss_health`, `ss_status`, `ss_watches`, `ss_run_get`) + `ss_batch` (max 64, no nesting, pre-validated), `_ack` builders, `max_bytes` / `1 MiB` response caps.
  - `internal/mcp/ratelimit.go` — per-principal token bucket (`30 req/min`, `120 calls/min`, max `4` concurrent in-flight).
  - `internal/mcp/server.go` — `http.Handler` running `WhoIs → authz.Resolve → class gate → constant-time bearer SHA-256 → rate limit → double-lock AuthorizeClass + AgentCeilingAllows → ReadBackend` + redacted JSONL audit log.
  - `internal/mcp/mcp_test.go` — unit + `faketsnet` integration tests (zero live enrollment!).
- **Minimal files to edit (strictly additive):**
  - `internal/config/config.go` — add `MCPConfig` (`Enabled bool`, `Path string` default `"/mcp"`, `BearerSHA256 string`, `AllowOwnerRead bool` default `false`, `MaxBatchSize int` default `64`, `RateLimitPerMin int` default `30`, `ToolCallsPerMin int` default `120`, `MaxInFlight int` default `4`, `RequestTimeoutSecs int` default `10`) on `CoordConfig`; fail closed if `Enabled && BearerSHA256 == ""` or invalid hex/path (`!= "/mcp"`).
  - `internal/coord/coord.go` — when `coordCfg.MCP.Enabled`, wrap `rpc.NewServer` handler with a top-level dispatch mux routing `POST <MCP.Path>` to `mcp.NewHandler(...)` and all other paths to the existing 42-route `rpc` handler (same `http.Server`, same `tsnet.Listen` listener).
  - `internal/archtest/arch_test.go` — add `"slot-sniper/internal/mcp": {"slot-sniper/internal/authz", "slot-sniper/internal/domain", "slot-sniper/internal/obs", "slot-sniper/internal/rpc", "slot-sniper/internal/transport"}` and add `"slot-sniper/internal/mcp"` to `slot-sniper/internal/coord`'s allowlist. (**ZERO `internal/store` import in `internal/mcp`!**)

#### Exact Go Interfaces & Signatures (`internal/mcp`)
```go
package mcp

// Narrow 4-method read-only projection of rpc.Backend: owner and executor
// methods are structurally unreachable by type inside internal/mcp!
type ReadBackend interface {
	Health(ctx context.Context, call rpc.Call) (rpc.HealthResponse, error)
	Status(ctx context.Context, call rpc.Call) (rpc.StatusResponse, error)
	Watches(ctx context.Context, call rpc.Call) (rpc.WatchesResponse, error)
	Run(ctx context.Context, call rpc.Call, runID string) (rpc.RunResponse, error)
}

type Config struct {
	BearerSHA256    string        // required 64-hex SHA-256 digest when enabled
	AllowOwnerRead  bool          // default false (agent_ctl only)
	MaxBatchSize    int           // default 64, hard max 64
	MaxItemBytes    int           // default 262144 (256 KiB)
	MaxRespBytes    int           // default 1048576 (1 MiB)
	RateLimitPerMin int           // default 30
	ToolCallsPerMin int           // default 120
	MaxInFlight     int           // default 4
	RequestTimeout  time.Duration // default 10s
}

type Dependencies struct {
	WhoIs      transport.WhoIsResolver
	Authorizer *authz.Authorizer
	Backend    ReadBackend
	Clock      domain.Clock
	Logger     *slog.Logger // redacted JSONL audit sink (obs.NewLogger)
	Redactor   *obs.Redactor
}

func NewHandler(cfg Config, deps Dependencies) (http.Handler, error)
```

#### Non-Negotiable Invariants & Edge Cases
1. **Default-off:** `MCPConfig.Enabled` defaults to `false`; when `false`, `POST /mcp` hits the existing RPC default-deny mux and returns `404`.
2. **Fail-closed config:** `NewHandler` rejects empty/malformed `BearerSHA256`, `MaxBatchSize > 64`, or nil `WhoIs`/`Authorizer`/`Backend`.
3. **Compile-time & runtime ceiling:** `ReadBackend` exposes only 4 read methods, AND every tool dispatch checks `authz.AuthorizeClass(p, op)` + `rpc.AgentCeilingAllows(op)` before invoking `Backend`.
4. **No identity spoofing:** No MCP tool argument accepts `node_id`, `principal_id`, or `account_id` override; `rpc.Call.Principal` comes strictly from `WhoIs`.
5. **Constant-time bearer + zero leakage:** `sha256.Sum256([]byte(bearer))` compared via `subtle.ConstantTimeCompare`; bearer value never echoed in errors or audit JSONL.
6. **Batch edge cases:** empty batch (`0`), oversized batch (`65`), nested `ss_batch`, unknown tool inside batch, duplicate/empty item `id`, partial `403`/`404` mixed with `200`, mid-batch `ctx` cancellation, total batch response exceeding `1 MiB` (returns `-32001 response_too_large` cleanly).

#### Required Tests & Verification Commands (`T7.1`)
- `TestMCPDisabledByDefaultReturns404`
- `TestMCPAuthzCeilingCannotExceedAgentOps` (proves `tools/list` contains strictly the 5 read/batch tools and every other op name fails closed; cross-checks against `authz.AllOps()` so all 35 non-agent ops are structurally absent!)
- `TestMCPRejectsExecutorAndRevokedAndUnknownPeers` (over `faketsnet`)
- `TestMCPWhoIsIdentityPropagationAccountFilter` (two `agent_ctl` peers bound to different accounts over `faketsnet` see only their own watches/runs — zero cross-account bleed!)
- `TestMCPBearerConstantTimeAndRedacted` (missing/wrong bearer → `401`; audit log contains zero raw bearer substring)
- `TestMCPBatchPartialFailureAndMax64` (`0` and `65` rejected; nested `ss_batch` rejected; mixed valid + forbidden `run_id` returns partial results in order)
- `TestMCPSlimAckDefaultAndIncludeDataCap` (`include_data: false` omits `data` and populates `_ack.bytes`/`summary`; `include_data: true` over `max_bytes` sets `truncated: true` and omits broken JSON)
- `TestMCPRateLimitPerPrincipal` (burst exceeded returns `429` for caller A without throttling caller B)
- Verification commands:
  ```bash
  GOTOOLCHAIN=local go vet ./internal/mcp/... ./internal/coord/... ./internal/config/...
  GOTOOLCHAIN=local go test -v -count=1 ./internal/mcp/... ./internal/coord/... ./internal/archtest/...
  # On linux/amd64 gate host:
  GOTOOLCHAIN=local go test -race -count=1 ./internal/mcp/... ./internal/coord/...
  ```

---

### Q7. Sequencing vs Live Enrollment & Tailnet Grants

1. **Recommended Sequencing:**
   - **Step 1 (Now):** Close M6 gates (`amd64 -race`, Chromium `-tags=browser`, `Makefile`, `design notes`, M1–M6 review sign-offs) on the existing Rev 7 codebase.
   - **Step 2:** Deploy `coord` into Pi root Docker stack via Ansible (incorporating the `adjtimex(2)` seccomp fix) and complete first live `tsnet` enrollment (`tag:r-ss-coord`, `tag:p-ss-exec`, untagged owner `ctl`, and `tag:p-ss-agent-ctl`).
   - **Step 3:** Operate briefly with `ctl --agent-ctl` / HTTP+JSON RPC to confirm real agent query patterns.
   - **Step 4 (Optional Phase 2):** If fleet-uniform MCP ergonomics are desired after Step 3, land `T7.1` (+ `T7.2` VM daemon) behind `mcp.enabled = true`, re-run `archtest` + `amd64 -race`, and roll the updated container image.
2. **Tailnet Tag & ACL Impact (Paper Proposal Only — Do Not Apply):**
   - Under **Option C (in-process `POST /mcp` on `:443`)**: **ZERO new Tailscale tags, ZERO new `tagOwners`, and ZERO new ACL grants**! The existing paper grant in `PLAN.md §1.6`:
     ```jsonc
     { "src": ["tag:p-ss-agent-ctl"], "dst": ["tag:r-ss-coord"], "ip": ["tcp:443"] }
     ```
     already authorizes the VM node (`tag:p-ss-agent-ctl`) to reach `POST /mcp` on `tag:r-ss-coord:443`.
   - Under rejected Option B (sidecar): would have required a new `tag:ss-mcp`, a new `tagOwners` entry, and two grant edges (`tag:p-ss-agent-ctl → tag:ss-mcp` and `tag:ss-mcp → tag:r-ss-coord`).

---

## 3. Rejected Alternatives (Explicit)

| Alternative | Why Rejected |
|---|---|
| **Separate MCP Sidecar Process (Option B)** | Breaks `WhoIs` caller identity propagation (coordinator sees sidecar's `NodeID`, not caller's, forcing either shared-principal collapse or header-trusted identity forbidden by Rev 7); adds a 2nd Docker container, 2nd `tsnet_state_dir` credential, new tag, and 2 ACL hops to proxy 4 read-only GETs. |
| **Exposing Owner Mutations on MCP** (`policy/apply`, `approvals/decide`, `pauses/issue-token`, `pauses/resume`, `changer/force-release`, `runs/owner-clear`) | Turns a prompt-injection or compromised VM connector into a money/booking/policy blast radius and undermines the untagged-owner `ctl` trust boundary (human `approval show`, stdin pause token). |
| **Third-Party Go MCP SDK in `go.mod`** | Adds external dependency churn and Go-version/cross-compile risk for a 3-method JSON-RPC 2.0 read-only subset (`initialize`, `tools/list`, `tools/call`) easily implemented in ~200 LOC of stdlib `encoding/json` + `net/http`. |
| **Bearer Token Replacing `WhoIs`** | Static shared secrets can leak and cannot enforce cryptographic Tailscale node/tag binding (`O9`). Bearer is strictly additive process-level defense-in-depth alongside `WhoIs`. |
| **Building MCP Before M6 Closure & First Live Enrollment** | Expands coordinator server surface and delays M6 sign-off / live Docker validation before the core 42-route RPC has served real traffic. |
| **Automatic Retries on Client Daemon** | Safe for v1 reads, but establishes a dangerous habit if any mutating tool is ever added later; keep uniform zero-retry / read-back discipline matching existing connectors. |

---

## 4. Verification Ledger (Verified by Reading vs Assumed)

| Fact | Status | Source Verified |
|---|---|---|
| Exact 39 ops / 42 routes, hard 4-op `agent_ctl` ceiling (`OpHealth`, `OpStatusRead`, `OpWatchRead`, `OpRunRead`) | **Verified by reading** | [internal/authz/authz.go](internal/authz/authz.go#L67-L160), [internal/rpc/routes.go](internal/rpc/routes.go#L90-L185) |
| Exact response shapes (`HealthResponse`, `StatusResponse`, `WatchesResponse`, `RunDTO`) & `rpc.Backend` interface | **Verified by reading** | [internal/rpc/backend.go](internal/rpc/backend.go#L82-L128), [internal/rpc/types.go](internal/rpc/types.go#L25-L90) |
| Coordinator `http.Server` timeouts (`5s`/`15s`/`30s`/`60s`), `timeoutWhoIs` (`5s`), and `coord.Service` assembly | **Verified by reading** | [internal/rpc/server.go](internal/rpc/server.go#L27-L72), [internal/coord/coord.go](internal/coord/coord.go#L65-L130) |
| `slot-sniper ctl --agent-ctl` already supports `status`, `watch list`, `run show` over `tsnet` + mutual `WhoIs` | **Verified by reading** | [internal/cli/ctl.go](internal/cli/ctl.go#L31-L120), [internal/cli/cli.go](internal/cli/cli.go#L37-L60) |
| `archtest` literal allowlist enforcement across all 6 `GOOS/GOARCH/tags` build contexts | **Verified by reading** | [internal/archtest/arch_test.go](internal/archtest/arch_test.go#L32-L140) |
| Established `agent-pi`/`agent-vm` connector pattern (max 64 batch, `_ack`, `0600` Unix socket daemon, vault surrogate swap) | **Assumed from brief** | [design notes](design notes#L22-L31) (other repos not inspected, per workspace guardrail) |

---

## 5. Owner Approval Items

1. **Approve Sequencing (Recommended):** Defer MCP until after M6 sign-off and first live Pi Docker enrollment; start with `ctl --agent-ctl` / existing HTTP+JSON RPC.
2. **Choose Phase 2 Path (Post-Enrollment):**
   - **Path 2A (Recommended if fleet MCP uniformity is desired):** Approve `T7.1` (thin in-process read-only `POST /mcp` on `coord`, 4 agent-ceiling ops + `ss_batch`, `WhoIs` + mandatory `bearer_sha256` defense-in-depth, zero new tags/ACLs/containers) + `T7.2` (VM persistent Unix-socket client daemon).
   - **Path 2B (Lightest — zero coordinator changes):** Skip MCP entirely; build only a tiny VM-side persistent RPC client daemon over the existing 4 `GET /v1/*` routes.
3. **Confirm Future Read-Only Scope (Optional):** Confirm `OpApprovalPoll` / `OpPausePoll` stay excluded from `agent_ctl` (and MCP) for now — adding them later is a deliberate `authz` ceiling expansion requiring owner sign-off.
