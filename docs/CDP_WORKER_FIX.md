# CDP Child-Target Gating Fix (`internal/driver/cdp`)

## 1. Failure & Empirical Root Cause (Chrome for Testing 159 on `workstation`)

Gate 2 (`SLOT_SNIPER_REQUIRE_BROWSER=1 go test -v -tags=browser -count=1 ./internal/driver/cdp/...`) passed 3/4 tests and hung in `TestRealBrowserPreActionFetchGate` at the blob-worker assertion (`cdp_browser_test.go:321`, 30s evaluate deadline), leaving the payment-iframe checks unreached.

Empirical probe measurements on `workstation` (Chrome for Testing 159 headless-shell + full) established four facts:

1. **Dedicated worker targets do not implement the CDP `Fetch` domain.** Calling `Fetch.enable` on a dedicated worker session returns `{'Fetch.enable' wasn't found (-32601)}` on both a chromedp re-attached session and a raw flat-session CDP connection. The previous `setupChild` therefore failed on `Fetch.enable`, `evictChild` cancelled the child context (killing the worker without firing `onerror`), and the test's `new Promise` never settled.
2. **All other gated target types DO implement `Fetch.enable`.** `page` (popup), `iframe` (OOPIF), `service_worker`, and `shared_worker` all succeeded with `Fetch.enable` (measured `200,blocked` with 0 trap hits).
3. **Page-session `Target.setAutoAttach` misses popups (and browser-scoped workers).** Under the previous page-session auto-attach, a popup fetched the trap route ungated with server hits recorded. Browser-level `Target.setAutoAttach` attaches `page`, `service_worker`, and `shared_worker`, while dedicated `worker` and `iframe` targets attach via the parent session chain.
4. **`chromedp` cannot drive flat auto-attach sessions.** `chromedp`'s `Browser.run` drops events for session IDs it did not create, and `Browser.Execute` cannot address an arbitrary `sessionId`.
5. **Paused dedicated workers block on `self.location` (and potentially other `WorkerGlobalScope` getters) before resume.** On the first `workstation` rerun, `Launch` and login succeeded, and `Target.setAutoAttach` + `Runtime.enable` + `Runtime.addBinding` on the paused worker succeeded, but `Runtime.evaluate(bootstrap)` timed out at 10s. Bisection on `workstation` proved that the preamble before `G.location` (binding capture/delete, intrinsics, `crypto.getRandomValues`, prototype getters) ran in ~5ms, whereas `typeof self.location` alone hung >6s on a `waitForDebuggerOnStart`-paused dedicated worker. The bootstrap therefore MUST NOT touch `G.location` (or eagerly invoke `G.navigator` / `G.caches` getters) while paused.

## 2. Architecture

Child-target gating now runs over a dedicated flat-session CDP WebSocket connection (**sidecar**, `internal/driver/cdp/sidecar.go`) to the same loopback browser endpoint, while `chromedp`'s main tab session owns only main-tab `Fetch.enable`:

```text
chromedp main session                         CDP Sidecar WebSocket (sidecar.go)
─────────────────────                         ──────────────────────────────────
1. Target.setAutoAttach(false, false)         2. Dial ws://127.0.0.1:<port>/devtools/browser/<guid>
   (disables chromedp child auto-attach)      3. [spawn] Browser-level Target.setAutoAttach(
   + Fetch.enable(stage=Request)                 autoAttach=true, waitForDebuggerOnStart=true,
   -> main tab Fetch.requestPaused               flatten=true,
      routes to shared fetchGatekeeper           filter=[page, service_worker, shared_worker, !*])
                                              4. Existing main target attaches on sidecar ->
                                                 arm chain Target.setAutoAttach(
                                                   filter=[worker, iframe, !*]) ONLY
                                                 (NO Fetch.enable on sidecar main session)
                                                 -> signal mainArmedCh; Launch returns only now.
                                              5. Every attached child target:
                                                 a) chain Target.setAutoAttach(worker, iframe)
                                                 b) Fetch.enable (page/iframe/SW/shared_worker)
                                                    OR JS binding gate (dedicated worker)
                                                 c) Runtime.runIfWaitingForDebugger
                                                 d) Any setup error -> Target.closeTarget +
                                                    never resume / never detach (fail closed)
```

All policy decisions — main tab `Fetch.requestPaused`, sidecar child `Fetch.requestPaused`, and dedicated-worker `Runtime.bindingCalled` — converge on the single `fetchGatekeeper` / `decidePaused` path in `fetch_gate.go` (same scheme floor, loopback rule, 2-second fail-closed budget, intent classification, and single-use `PermitBinding` burn in `gate.CheckNetwork`).

Takeover mode (`Options.TakeoverMode`) is completely unchanged: no `Fetch.enable`, no sidecar connection, no `waitForDebuggerOnStart`.

## 3. Per-Target-Type Gating Table

| Target type | Discovery path (spawn) | Discovery path (remote automated) | Egress gate mechanism | Recursive child chain | Setup failure action |
|---|---|---|---|---|---|
| Main `page` | `chromedp` tab + sidecar browser-level attach (chain only) | `chromedp` tab + sidecar `Target.attachToTarget` (chain only) | Native `Fetch.enable` on `chromedp` session | `worker`, `iframe` via sidecar main session | `Launch` fails closed & tears down |
| Popup (`page`) | Browser-level `Target.setAutoAttach` | **Not gated** (see §4.2) | Native `Fetch.enable` on sidecar session | `worker`, `iframe` | `Target.closeTarget`, never resumed/detached |
| OOPIF `iframe` | Session chain (`chainAttachFilter`) | Session chain (`chainAttachFilter`) | Native `Fetch.enable` on sidecar session | `worker`, `iframe` | `Target.closeTarget`, never resumed/detached |
| Same-process `iframe` | Main/parent frame loader | Main/parent frame loader | Parent session `Fetch.enable` | Inherited | Parent Fetch fail-closed |
| `service_worker` | Browser-level `Target.setAutoAttach` | **Not gated** (see §4.2) | Native `Fetch.enable` on sidecar session | `worker`, `iframe` | `Target.closeTarget`, never resumed/detached |
| `shared_worker` | Browser-level `Target.setAutoAttach` | **Not gated** (see §4.2) | Native `Fetch.enable` on sidecar session | `worker`, `iframe` | `Target.closeTarget`, never resumed/detached |
| Dedicated `worker` | Session chain (`chainAttachFilter`) | Session chain (`chainAttachFilter`) | JS binding gate (`worker_gate.go`) + `decidePaused` | `worker`, `iframe` (nested workers) | `Target.closeTarget`, left paused (never resumed/detached) |
| Nested dedicated `worker` | Parent worker session chain | Parent worker session chain | JS binding gate (`worker_gate.go`) + `decidePaused` | `worker`, `iframe` | `Target.closeTarget`, left paused (never resumed/detached) |
| Other (`browser`, `tab`, etc.) | Excluded by filters (`{exclude: true}`) | Excluded by filters | Not gated; if ever attached, logged loudly & never resumed | N/A | Never resumed ungated |

## 4. Key Design Decisions

### 4.1 Sidecar Transport (`sidecar.go`)
- **WebSocket library:** Promoted `github.com/coder/websocket v1.8.12` (already in `go.mod` as an indirect dependency; minimal 2-line `go.mod` move, zero `go.sum` changes) rather than maintaining a custom stdlib WebSocket parser.
- **Per-call timeout isolation:** `coder/websocket` closes the entire connection if any `Conn.Write` context expires. `sidecarClient` therefore binds writes to a 10s timeout derived from the sidecar's own `connCtx` (never the caller's short RPC context), while `select` enforces the caller's `ctx` on response delivery. A timed-out RPC cleans up its pending map entry without killing the healthy sidecar connection.
- **Bounds & forward compatibility:** 16 MiB read limit (`sidecarReadLimit`), 512 max concurrent pending RPCs (`maxSidecarPending`), serialized writes, single read loop. Incoming sidecar events and `Runtime.evaluate` responses decode into lightweight plain-string wire structs rather than `cdproto` enum types so newer Chrome 159 enum values cannot cause `UnmarshalJSON` event drops.
- **Unexpected sidecar death:** If the sidecar drops mid-operation (not via `Close`/`KillProcessGroup`/`teardown`), `onSidecarDisconnect` logs an error, marks `sidecarDead`, cancels `workerCtx`, `tabCtx`, and (in spawn mode) `allocStop` so the automated browser terminates immediately and nothing continues ungated. `Close()` and `KillProcessGroup()` remain idempotent and deadlock-free afterward.

### 4.2 Remote-Attach Automated Mode (`cdp.go`)
- **Choice:** Session-chain auto-attach only (`Target.attachToTarget(mainTargetID, flatten=true)` + `chainAttachFilter` on our driver-owned tab), with a loud `Warn` log at `Launch`. No browser-level `Target.setAutoAttach`.
- **Rationale:** A remote browser is not owned by this driver (it may be a human takeover browser with other tabs). Browser-level `Target.setAutoAttach(waitForDebuggerOnStart=true)` would pause every new tab the human opens (and every `service_worker`/`shared_worker`, which carry no `openerId` to distinguish owner tabs), violating N10 if the driver lags or dies. No caller in the codebase uses automated-remote mode today (takeover re-attach uses `TakeoverMode: true`).
- **Residual hole (explicit):** In automated-remote mode, popups (`window.open`), service workers, and shared workers created by the remote tab are **not** gated (nor are `--host-resolver-rules` active, since the browser was already running). Main-tab Fetch, OOPIF iframes, and dedicated/nested workers remain gated.

### 4.3 Child Registry, Deduplication, and Cap (`fetch_gate.go`)
- Tracked by `target.ID -> childTarget{targetID, sessionID, targetType, state, dupSessions}` plus `sessionToTarget` and `workerGates` maps.
- **Duplicate `Target.attachedToTarget` for the same `targetID`:** Even though `browserAttachFilter` and `chainAttachFilter` are disjoint, duplicate attaches are handled deterministically:
  - While primary is `childArming`: secondary session is queued untouched (never double `Fetch.enable`, never resumed prematurely). Once primary reaches `childArmed`, secondary is resumed (if paused) and detached via `Target.detachFromTarget`.
  - If primary is already `childArmed`: secondary is immediately resumed (if paused) and detached.
  - If primary is `childFailed`: secondary is never resumed and never detached.
  - Detaching a secondary session never evicts the primary target (`sessionToTarget` maps only the primary session).
- **Never detach a failed/capped paused target:** In Chromium, detaching the last debugger session holding `waitForDebuggerOnStart` releases the pause and lets the target execute ungated. On setup failure or cap overflow (`maxChildTargets = 64`), the driver issues best-effort `Target.closeTarget(targetId)` (which cleanly closes popups) and deliberately neither calls `Runtime.runIfWaitingForDebugger` nor detaches the auto-attach session, so workers/iframes that ignore `closeTarget` stay permanently paused (fail closed).

### 4.4 Dedicated-Worker JS Gate (`worker_gate.go`)
Installed via `Runtime.enable` + `Runtime.addBinding` + `Runtime.evaluate(bootstrap)` while the worker is paused at `waitForDebuggerOnStart`, returning sentinel `"ok"` (any exception or non-`"ok"` fails closed before resume).

- **API coverage & synchronous API choices:**
  - `fetch`: async gated (`http_request`). Snapshots `new OrigRequest(input, init)` once inside the returned `Promise` (handles string/`URL`/`Request`, `init.method` override, relative URL failure rejects Promise rather than sync throw, defeats stateful `toString()` / getter TOCTOU attacks).
  - `XMLHttpRequest`: async gated on `send()` (`http_request`); `open()` snapshots method/URL once; `abort()` / re-`open()` generation counter prevents race sends; denied sends abort and dispatch synthetic `error` + `loadend`. **Synchronous XHR (`async === false`) and explicit `open(..., user, password)` credentials are blocked fail-closed (throw `TypeError`).**
  - `WebSocket`: **async-gating proxy** (`websocket` intent -> `ActionWebSocket` with `ws`/`wss` scheme rules). Snapshots URL and protocols once; exposes `CONNECTING` state (and rejects premature `send()` with `InvalidStateError` per spec) until approved; never constructs native `WebSocket` on deny/timeout/early-`close`, emitting `error` + `close(1006)`. Chosen over blanket blocking to preserve allowlisted provider live-queue/ticketing WebSockets while remaining fail-closed.
  - `EventSource`: **async-gating proxy** (`GET http_request`). Tracks custom event listener types; never constructs native `EventSource` on deny/timeout/early-`close`, emitting `error`.
  - `Cache.prototype.add` / `Cache.prototype.addAll`: async gated (`http_request`); `addAll` snapshots the iterable once and approves every request before invoking native `addAll`.
  - `navigator.sendBeacon`: async gated (`POST http_request`) if exposed on worker navigator; native `sendBeacon` is only called after approval.
  - **`importScripts`**: **blocked fail-closed (throws `TypeError`)** because it is synchronous and cannot await an async host decision. Availability tradeoff: dedicated workers that rely on `importScripts(...)` will throw and fail; classic single-file or bundled/module workers are unaffected.
  - **`WebSocketStream`, `WebTransport`, `RTCPeerConnection`**: **blocked fail-closed (throw `TypeError`)** if present on the worker global/prototype chain, closing auxiliary Chrome worker transports.
- **Wrapper fail-closed timeout:** 5 seconds in JS (`> 2s` host `fetchGateTimeout` budget) plus max 256 concurrent pending requests per worker.
- **Paused-worker attribute safety & `baseHref` threading:** Because `WorkerGlobalScope.location` hangs on a `waitForDebuggerOnStart`-paused worker, `sidecarAttachedEvent` captures `targetInfo.url` and threads it into `buildWorkerGateBootstrap(..., baseHref, timeout)` as a JSON-encoded string. Relative URL resolution in `XMLHttpRequest`, `WebSocket`, `EventSource`, and `navigator.sendBeacon` resolves against that host-supplied `baseHref` (with empty, `blob:`, or unparseable bases causing relative resolution to throw `TypeError`, matching native behavior) without ever reading `G.location`. Similarly, the bootstrap never invokes the `G.navigator` or `G.caches` accessor getters while paused: `Cache` is patched via `G.Cache.prototype` (`hasPropOnChain` guard), `sendBeacon` is patched on `WorkerNavigator.prototype` when present plus a lazy getter wrapper on `navigator` for any own `sendBeacon`, and blocked auxiliary APIs (`WebSocketStream`, `WebTransport`, `RTCPeerConnection`) are checked with `Object.prototype.hasOwnProperty` (`hasPropOnChain`) rather than reading `G[apiName]`.
- **Tamper resistance & permit-burn DoS mitigation:**
  - Every wrapped global is locked (`writable: false, configurable: false`) on both `self` and every prototype up to `Object.prototype`, preventing recovery via `delete self.fetch` or `WorkerGlobalScope.prototype`.
  - All intrinsics (`Function.prototype.call`/`apply`, `Object.defineProperty`, `Promise`, `Map`, `WeakMap`, `Set`, `JSON.stringify`, `URL`, `Request`, `URL.prototype.href`/`protocol` getters, `Request.prototype.url`/`method` getters, `crypto.getRandomValues`, timers) are captured before worker code runs; JSON payloads are assembled from primitive strings so `Object.prototype.toJSON` or getter pollution cannot rewrite gated URLs.
  - **Binding deletion + per-worker `sessionSecret` (permit-burn DoS defense):** The host generates random 128-bit `bindingName`, `resolverName`, and `sessionSecret` per worker. The bootstrap captures `sendBinding = self[bindingName]` into its closure and immediately runs `delete self[bindingName]`. Every binding payload includes `sessionSecret`, which the Go host verifies in constant time before calling `gate.CheckNetwork`. Worker scripts therefore cannot access the binding function or forge payloads to burn a bound single-use permit.
  - **Resolver authentication (self-approval defense):** `self[resolverName]` is non-enumerable, non-writable, and non-configurable, and requires BOTH `sessionSecret` AND a per-request 128-bit random token from `crypto.getRandomValues` (single-use, deleted on resolve/timeout). Host resolution accesses the global object via sloppy-mode `((function(){return this;})()||self)[resolverName](...)`, preventing `globalThis`/`self` shadowing from hijacking resolution, and passes `allowUnsafeEvalBlockedByCSP: true`.

## 5. Residual Risks & Tradeoffs (Honest Accounting)

1. **Dynamic `import(specifier)` inside dedicated workers:** `import()` is JS syntax, not a global property, so the JS wrapper cannot intercept it, and Chromium does not implement CDP `Fetch` on dedicated workers. Off-allowlist hosts remain hard-blocked by `--host-resolver-rules` at DNS, and `import()` can only issue `GET` (cannot trigger `POST`/`DELETE` destructive signatures), so the residual gap is limited to `GET` module loads of off-allowlist paths on already-allowlisted hosts from inside a dedicated worker.
2. **HTTP redirects on approved dedicated-worker requests:** Unlike native CDP `Fetch.enable` (which pauses every redirect hop), an approved `fetch`/`XHR` inside a dedicated worker follows same-origin/allowlisted-host HTTP redirects inside Blink's network stack without re-entering the JS wrapper. Off-allowlist redirect targets remain hard-blocked by `--host-resolver-rules`.
3. **Availability loss for `importScripts`, sync XHR, `WebSocketStream`, `WebTransport` in dedicated workers:** All fail closed by design. If a future provider worker legitimately requires `WebSocketStream` or `importScripts`, a dedicated design review is required.
4. **Remote-attach automated mode:** Popups, service workers, and shared workers are not gated (documented in §4.2 and logged at `Warn` on launch).
5. **Real Chromium verification (done 2026-12-20 on `workstation`):** Browser suite PASS on Chrome for Testing 159 headless-shell and full Chrome (40 top-level, 4/4 real-browser tests), plus `go vet ./...`, `go test -count=1 ./...` (31 pkgs), and `go test -race -tags=browser ./internal/driver/cdp/...` PASS. See `design notes` Gate 2 rerun section.

## 6. Coordinator Verification Checklist on `workstation`

Sync `internal/driver/cdp/**`, `docs/CDP_WORKER_FIX.md`, and `go.mod` to `workstation` and run:

1. `go vet ./...`
2. `go test -count=1 ./...`
3. `SLOT_SNIPER_REQUIRE_BROWSER=1 go test -v -tags=browser -count=1 ./internal/driver/cdp/...`
   - Verify all 4 browser tests pass (`TestRealBrowserKillRestart`, `TestRealBrowserPreActionFetchGate` including blob worker fetch, worker XHR + sync-XHR/importScripts/tamper checks, nested worker, popup, and payment iframe with 0 trap/delete/payment hits, `TestRealBrowserSameSessionTakeover`, and `TestTakeoverExecutorCrashDoesNotFreezeBrowser`).
4. Optional: `go test -race -count=1 ./internal/driver/cdp/...` on `workstation` (x86_64/48-bit VMA supports `-race`, unlike the Pi's 39-bit VMA kernel).
