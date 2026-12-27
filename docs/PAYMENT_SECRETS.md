# `slot-sniper-go` — Payment-Secret Storage & Injection for Non-Saved-Card Providers (Design, v2 Adjudicated)

> **Status:** **Design v2 (adjudicated by design — awaiting owner sign-off).** Adjudicated against reviewer independent review (`design notes`, `S1`–`S20`) and adversarial-review second-opinion review (`design notes`, `C1`–`C6`, `L1`–`L5`, Trims `CT1`–`CT5`, Top-5); full adjudication table in §12 with every accepted fix folded into the body below. Design-only, docs-only; zero Go code, SQLite schema, TOML config, Tailscale ACLs/tags, or live provider state modified. No commits.  
> **Baseline Verified:** `HEAD` (`slot-sniper-go` on Pi, Go `1.24.4`, `CGO_ENABLED=0` static binaries; `docs/TAP_APPROVE.md` Track B read-only; `weversejp` and `weverseshop` both `ProvenanceHypothesis`; `ss-coord` deployed on Pi root Docker `:443`, `agent_ctl` read-only 4-op ceiling).  
> **Scope:** Resolves the executor-side payment-secret storage, authorization-bound injection, redaction, and lifecycle layer assumed by `SpendEnvelope.PaymentMethodRef` in `docs/TAP_APPROVE.md` Track B — **strictly for providers that cannot save a card / tokenize a billing agreement**. Where a provider supports saved cards (Tier 0), saved cards remain strictly preferred and this vault is never invoked.  
> **Hard Safety Boundary:** Coordinator **NEVER** holds decryptable card material (nor opaque encrypted card blobs in v1). Agent tier (LLM, `RelayHarness`, `agent_ctl`) **NEVER** resolves, observes, or triggers injection outside a coordinator-issued single-use deterministic payment permit. No real card data appears anywhere in this document (examples use obviously-fake test PANs such as `4242424242424242`, explicitly labeled fake). Fail closed everywhere.

---

## Summary (Read This First)

- **The Problem:** Inside a pre-approved `SpendEnvelope` (`docs/TAP_APPROVE.md` Track B), fast drops sell out in 1–15 seconds, so payment must happen with **zero human tap**. Providers that let you save a card on file need no local card storage. Providers that **do not** save a card require the executor to type card details into checkout at drop time.
- **The Adjudicated v2 Recommendation (Trimmed, Hardened, Zero New External Dependencies):**
  1. **Tier 0 (Preferred whenever offered — Gate #0 before building Track C!):** Use the provider's own **saved card / tokenized checkout** (`payment_method_mode = "saved_card"`). Zero card material touches the executor. **Do NOT build Track C (`T10.1`–`T10.5`, ~6–7k total LOC) until capturing 1 real paid checkout proves a target provider actually lacks saved cards** (only the tiny standalone ~150-LOC nil-redactor + child-env bugfix `T10.0` is ready to land immediately!).
  2. **Instrument Layer (ONLY control surviving active executor compromise):** Load an **issuer/bank-issued capped or merchant-locked virtual card** — or, if JP/KR payment gateways reject virtual BINs / force 3DS2, a **dedicated low-limit secondary credit card** (NEVER your primary everyday card!). Coordinator `SpendEnvelope` caps cannot stop an attacker who extracts a PAN from the executor; an issuer cap can.
  3. **Storage Layer (Executor-local only; Pi coordinator holds refs + keyed hashes only; Cloud VMs NEVER hold cards; BitLocker on `C:` REQUIRED):**
     - **Primary on WSL2 (`workstation`):** AEAD-sealed local vault (`payvault.enc`, Argon2id `m=256 MiB, t=3, p=4` + HKDF-SHA256 + XChaCha20-Poly1305 using Go stdlib + `golang.org/x/crypto` already in `go.mod`, **0 new modules**) stored **outside `work_dir`**, **passphrase-unlocked at executor start** (`KEK` + RAM-CVV held in dedicated off-heap `mmap`/`VirtualAlloc` locked pages; zero key on disk; **no passphrase escrow — losing the passphrase means `vault destroy --all` + re-provision**).
     - **Fallback (unattended Windows reboot survival):** Run `slot-sniper exec` natively on `windows/amd64` with **Windows DPAPI (`CryptProtectData` via `crypt32.dll`, zero new deps)** wrapping the vault KEK. *(v2 trim: fragile `dpapi-wsl` interop and plaintext-file `vault import` are CUT.)*
     - **Hard Host Prerequisite (`C3`):** **BitLocker ON for `C:` (and any pagefile drive)** is mandatory before storing any real card on `workstation` (WSL2 guest `mlock` cannot stop Windows `pagefile.sys` / Fast Startup `hiberfil.sys` from paging `vmmemWSL` RAM).
  4. **CVV Default (Session-Bound RAM-Only):** **Never written to disk** — entered once locally on `workstation` via `slot-sniper vault arm-cvv <ref>` (default lifetime bound to the current `vault unlock` session, capped by bound envelope expiry, with optional `--ttl 4h` for scheduled drops and local `--max-uses 1` drain cap). Executor restart/lock clears CVV fail-closed AND coordinator immediately fires a **`LOUD` alert** (`vault_not_ready`) so you are never surprised at drop time. *(Fallback opt-in: sealed in `payvault.enc` alongside PAN ONLY with an issuer-capped virtual card.)*
  5. **Injection & Safety Wall:** Single sealed bundle per `ref:pay.<alias>` with mandatory `ExpectedInstrumentFP` + `AccountID` binding + local per-currency caps + local `max_uses` cap, resolved **strictly AFTER** coordinator `ConsumePaymentPermit` (`120s` TTL) + deterministic `PolicyGate.BindPaymentPermit` (multi-phase bounded PSP `tokenize <= 1` → merchant `confirm <= 1`). Dedicated **`--incognito` ephemeral checkout Chromium** (`tmpfs` profile, unconditionally `os.RemoveAll`'d on teardown) enforces exact dual-origin binding (zero wildcards), typed field/control checks (`<input>` + `<select>` expiry), in-frame `blur`/`focusout` focus-steal trap, length-only fill verification (never reading back value), hard `SaveSession` refusal when `paymentTainted`, and zero blind retry on ambiguous timeout.
- **What Happens If You Do Nothing:**
  - Free-slot watches, `NOTIFY` stock alerts, phone tap-approve (Track A), and Tier 0 saved-card checkouts are **completely unaffected**.
  - Paid checkouts on providers without saved cards stay **permanently blocked fail-closed** at `ErrPaymentBlocked` / `GatePayment` (`needs_human` pause), meaning manual checkout only (missing 1–15s drops), zero card data stored, ¥0 auto-spent.
- **What Is Left For You (5 Decisions + 2-Minute `workstation` Probes):**
  1. Confirm **Storage unlock mode**: WSL2 passphrase-at-start (recommended) vs native `windows/amd64` DPAPI unattended KEK.
  2. Confirm **CVV stance**: Session-bound RAM-only (default, zero disk CVV, `LOUD` alert on lock/restart) vs sealed in `payvault.enc` (only with issuer-capped virtual card).
  3. Confirm **Card instrument & legal/cardholder comfort**: Issuer-capped virtual card (or dedicated low-limit secondary card if JP/KR PG rejects virtual BINs); confirm personal cardholder-agreement posture (not legal advice).
  4. Run **2-minute read-only probes on `workstation`** (§10.2) — **confirm BitLocker ON on `C:`** (hard prerequisite!), `ulimit -l`, `swapon --show`, `powercfg /a`.
  5. Confirm **Implementation Gate**: Ship standalone ~150-LOC bugfix `T10.0` (redactor wiring + Chromium env scrub) now; hold Track C (`T10.1`–`T10.5`) behind Track B + 1st real paid checkout capture (confirming non-saved-card need & real PSP/DOM shape).

---

## 1. Decision 1: Payment-Secret Storage Architecture

### 1.1 Evaluation of All Nine Storage Options (a–i)

| Option | Classification | Unattended Zero-Tap at Drop? | Offline Disk / VHDX Theft Safe? | Active Same-UID / Desktop Compromise Bounded? | Honest Engineering Assessment (v2 Adjudicated) |
|---|---|---|---|---|---|
| **(h) Provider tokenization / saved card** | **PREFERRED TIER 0 (Gate #0)** | **Yes** (unless 3DS2 challenge) | **Yes** (no PAN on host) | **Yes** (session cookies scoped to 1 merchant; no raw PAN) | Always preferred; never displaced. **PSP-hosted fields nuance** (Stripe Elements / Adyen / Braintree / PG iframes): hosted fields keep PAN out of the *merchant's* DOM/JS, but when no card is saved the executor **still must hold and type the PAN** into the PSP iframe — requiring cross-origin iframe injection, dual-origin binding, and multi-phase PSP permit support (§2.3, §4.2). |
| **(i) Bank/issuer-issued capped or merchant-locked virtual card (or dedicated low-limit secondary card)** | **STRONGLY RECOMMENDED INSTRUMENT LAYER** | **Yes** (where BIN accepted & frictionless) | Depends on vault (Yes w/ d1) | **YES — ONLY real hard cap!** | Orthogonal to storage. Coordinator `SpendEnvelope` caps cannot stop an attacker who extracts a PAN from the executor; an **issuer-enforced cap / merchant lock** bounds loss outside our trust boundary. **Honest JP/KR co-equal reality (`adversarial reviewer §1`):** JP/KR PGs (GMO-PG, SB Payment, Veritrans, Eximbay) routinely reject foreign prepaid/virtual BINs or force 3DS2 challenges (which kill zero-tap). Treat a **dedicated low-limit secondary credit card** as co-equal fallback where virtual BINs are rejected — NEVER a primary high-limit everyday card. Compatibility is pinned per `(provider, expected_instrument_fp)` (`S19`). |
| **(d1) Sealed local vault (`payvault.enc`) + Passphrase unlocked at executor start (Argon2id `256 MiB` + XChaCha20-Poly1305; `KEK` in off-heap locked pages)** | **PRIMARY (WSL2 `linux/amd64`)** | **Yes** (zero-tap during drops; human unlock at start/reboot ONLY) | **Yes** (ciphertext only in `ext4.vhdx` / backups; zero plaintext metadata!) | **NO** for active desktop/WSL user compromise (`C3`) — bounded by instrument (i), RAM-only CVV, keeping vault locked outside drop windows, & local `max_uses` cap | Uses Go stdlib + `golang.org/x/crypto` (`argon2`, `chacha20poly1305`, `hkdf`) & `golang.org/x/term` **already in `go.mod`** (**0 new external modules**). Eliminates offline `ext4.vhdx`/backup theft even if `ext4.vhdx` is copied; fails closed (`vault_locked` + `LOUD` alert `S8`) across unexpected Windows Update reboots. **Honest recovery:** zero passphrase escrow; forgotten passphrase = `vault destroy --all` + re-provision (`S20`). **Hard prerequisite (`C3`):** BitLocker ON on `C:` (protects Windows `pagefile.sys` / Fast Startup `hiberfil.sys`). |
| **(c-win / d2) Sealed local vault + Native Windows DPAPI-wrapped 32B KEK (`CryptProtectData` via `crypt32.dll`, user-only protected DACL)** | **PRIMARY (native `windows/amd64`) / FALLBACK for unattended reboot survival** | **Yes** (including across unattended reboots) | **Yes** (tied to Windows LSA/user credential; BitLocker still required for pagefile) | **NO** (any process running as owner's Windows user can call `CryptUnprotectData` too) | Clean, zero new deps (`syscall.NewLazyDLL("crypt32.dll")`, mirroring `internal/driver/session_windows.go:41-55`), unattended across reboots. Uses an external DPAPI-wrapped 32B `epoch_secret` mixed into `KEK` derivation to defeat `payvault.enc`-only rollback (`L2`). **v2 Trim (`CT1`):** **`dpapi-wsl` (`kek_wsl_dpapi.go`) is CUT from v1** — maintaining a 3rd fragile `binfmt_misc` WSL-to-Windows interop backend for one desktop adds complexity while collapsing WSL isolation into Windows user-space (`C3`). If Owner wants DPAPI unattended reboots, run the native `windows/amd64` binary directly. |
| **(d3) Sealed local vault + raw `0600` KEK file on same filesystem** | **REJECTED** | Yes | **NO** | **NO** | A raw `0600` key beside `payvault.enc` under the same UID/filesystem buys **zero confidentiality** against active compromise or full-VHDX theft. Strictly dominated by (d1)/(c-win). |
| **(b) Executor-local plaintext file `0600` / Windows user-only DACL** | **REJECTED** | Yes | **NO** (plaintext sits in `ext4.vhdx` / VSS / SSD blocks) | **NO** | Better than env vars, but strictly dominated by (d1)/(c-win) at modest crypto cost using deps already in `go.mod`. |
| **(a) Executor-local env var (`EnvSecretResolver` today)** | **REJECTED (hard-refused for `ref:pay.*`)** | Yes | Depends on source | **NO — worst exposure** | Exposed via `/proc/<pid>/environ`, inherited by Chromium and child processes (fixed for all secrets via `cmd.Env` scrubbing in `T10.0`!), leaks into crash dumps/shell history, stays materialized from boot. `EnvSecretResolver.Resolve` hard-refuses `ref:pay.*`. |
| **(c-linux) Linux Secret Service (D-Bus) & Kernel Keyring (`keyctl`) on WSL2** | **REJECTED (Secret Service); NOT USED (`keyctl`)** | Secret Service: **NO**; `keyctl`: volatile | `keyctl`: RAM-only | Same-UID processes share user keyring | Headless WSL2 has no persistent unlocked desktop D-Bus Secret Service daemon. Kernel keyring (`keyctl`) is volatile across WSL2 shutdown and offers no advantage over dedicated off-heap `mmap` locked pages (`L3`). |
| **(e) Hardware: TPM 2.0, YubiKey/PIV, Secure Enclave** | **REJECTED for v1** | **YubiKey/PIV: NO** (touch/PIN kills zero-tap); **WSL2 TPM: absent** | Yes | YubiKey: Yes (at-use) | YubiKey presence/PIN at checkout **abandons zero-tap**. WSL2 does **not** expose `/dev/tpmrm0` to the Linux guest. Apple Secure Enclave is N/A (no macOS executor target). |
| **(f) Coordinator-held encrypted blob (X25519 executor-public-key sealed)** | **REJECTED for v1 (Deferred Phase-2 multi-executor option)** | Yes | Yes | Coordinator breach = ciphertext only | Even opaque ciphertext on the Pi puts card ciphertext into `slot-sniper.db`, `coord backup`, and Pi SD card ("harvest now, decrypt later"), and requires out-of-band executor public-key pinning (to prevent coordinator MITM). Unjustified for 1 executor (`ss-exec-1`). **Revival condition:** `>= 3` stateless executors needing central rotation, with out-of-band pinned X25519 keys and blobs excluded from `coord backup`. |
| **(g) agent Wallet / Dynamic One-Time Virtual Card (Link / Shop Pay / Privacy / Stripe Issuing / Lithic)** | **REJECTED / DEFERRED for v1** | **NO** for consumer wallets; API unavailable for personal use | **Ideal** | **Ideal** (per-tx issuer cap) | **Concrete blockers:** (1) Link / Shop Pay / Apple Pay / Google Pay lack deterministic headless APIs and require interactive passkey/SMS/biometric tap (kills zero-tap) + anti-bot checks. (2) Stripe Issuing / Lithic / Marqeta require commercial KYB entities + reserves. (3) Consumer virtual-card apps lack documented `<1s` personal instant-mint APIs without mobile SCA push and face JP/KR PG BIN/3DS2 declines. **Revival condition:** An issuer accessible to Owner provides a documented personal API minting a merchant/amount-capped single-use PAN in `<1s` with zero human push AND passes frictionless JP/KR fixture acceptance — plugs cleanly behind `domain.PaymentVault`. |

### 1.2 Per-Platform Storage Policy (Hard Boundaries)

| Platform / Node | May Hold Local Card Material? | Vault Backend | Enforcement & Prerequisites |
|---|---|---|---|
| **WSL2 `linux/amd64` (`workstation`, PRIMARY)** | **YES** (opt-in) | **`passphrase`** ONLY (`dpapi-wsl` cut in v2!) | Requires: (1) coordinator `ExecutorSpec.AllowPaymentVault = true` (`IsLoosening`), (2) local `ExecConfig.PaymentVault.Enabled = true`, (3) **BitLocker ON for `C:` + pagefile drive** (hard prerequisite `C3`!). |
| **Native `windows/amd64` (`workstation`, OPTIONAL)** | **YES** (opt-in) | **`dpapi`** (primary for unattended reboots) or **`passphrase`** | Same dual opt-in + **BitLocker ON for `C:`**. Uses protected user-only DACL + `crypt32.dll` DPAPI + external rotated `epoch_secret` (`L2`). |
| **Cloud VM `linux/amd64` (VPS / multi-tenant)** | **HARD NO — NEVER** | **FORBIDDEN** | Policy `ExecutorSpec.AllowPaymentVault` MUST remain `false`; coordinator `ConsumePaymentPermit` refuses `vault_inject` permits to non-vault executors. Cloud VMs run read-only watches (`weverseshop`), free slots, and Tier 0 saved cards only. |
| **Coordinator `linux/arm64` (Pi Docker `ss-coord`)** | **HARD NO — NEVER** | **NONE** | Mechanically enforced by `archtest`: `internal/coord`, `internal/store`, `internal/rpc`, and `internal/agent` CANNOT import `internal/payvault`. |

### 1.3 Cryptographic Vault File Format v1 Specification (`internal/payvault`, `S1`/`S6`/`L1`/`L2`/`L5`)

Verified in `go.mod:1-94`: `golang.org/x/crypto v0.43.0`, `golang.org/x/term v0.36.0`, and `golang.org/x/sys v0.37.0` are **already in `go.mod`** (**0 new external modules added to `go.sum`**; `CGO_ENABLED=0` static binaries preserved across all 6 `archtest` contexts). `filippo.io/age` and `sops` are rejected as unnecessary external dependencies.

#### Length-Prefixed Framing Rule (`L5`)
Every HKDF `info`, AEAD `AAD`, and HMAC input uses explicit `uint32be(len(part)) || part` framing (helper `frameParts(parts ...[]byte) []byte`), with strict ASCII regex validation on every identifier (`vault_id`: 32 lowercase hex chars; `key_epoch`: unsigned decimal ASCII; `ref`: validated `ref:pay.*`; `canonical_pan`: 13–19 ASCII digits). Zero delimiter-collision risk.

#### Exact On-Disk Format (`payvault.enc`, mode `0600` inside `0700` `payment_vault_dir`, outside `work_dir`)
Strict versioned JSON envelope (max file size `1 MiB`; unknown fields rejected; zero plaintext card metadata — `brand`, `last4`, `account_ids`, `instrument_fp`, and `ref` list live ONLY inside the AEAD-authenticated `encrypted_meta_index`, closing `S6` & `L2`!):

```json
{
  "magic": "SSPV0001",
  "format_version": 1,
  "vault_id": "<32-lowercase-hex>",
  "backend": "passphrase | dpapi",
  "kdf": {
    "alg": "argon2id",
    "memory_kib": 262144,
    "time": 3,
    "threads": 4,
    "salt_b64": "<32-byte random KDF salt; IMMUTABLE across add/delete/rotate!>"
  },
  "key_epoch": 1,
  "wrapped_dek": {
    "nonce_b64": "<24-byte random nonce>",
    "ct_b64": "<XChaCha20-Poly1305(KEK, nonce, DEK_32B, AAD=frame('slot-sniper/payvault-dek/v1', vault_id, key_epoch, backend))>"
  },
  "encrypted_meta_index": {
    "nonce_b64": "<24-byte random nonce>",
    "ct_b64": "<XChaCha20-Poly1305(meta_key, nonce, metaIndexJSON, AAD=frame('slot-sniper/payvault-meta/v1', vault_id, key_epoch))>"
  },
  "entries": [
    {
      "slot_id": "<opaque 16-byte random hex ID — does NOT leak ref name in plaintext!>",
      "entry_salt_b64": "<32-byte random per-entry HKDF salt>",
      "nonce_b64": "<24-byte random nonce>",
      "ct_b64": "<XChaCha20-Poly1305(entry_key, nonce, entryPlaintextJSON, AAD=frame('slot-sniper/payvault-entry/v1', vault_id, key_epoch, slot_id))>"
    }
  ]
}
```

#### Key Hierarchy & Lifecycle Invariants (`S1`, `S6`, `S10`, `L1`, `L2`)
1. **Master `KEK` (32 bytes, stored ONLY in dedicated off-heap locked page `L3`):**
   - `passphrase` backend: `KEK = Argon2id(passphrase, kdf.salt, time=3, memory=256 MiB, threads=4, keyLen=32)` (~0.5–1.5s on `workstation`, paid once at unlock; never in drop hot path). Minimum passphrase length: `>= 16` chars recommended, `< 12` chars hard-rejected (`S10`).
   - `dpapi` backend (native `windows/amd64` only): `KEK = HKDF-SHA256(ikm=dpapi_master_secret_32B || dpapi_epoch_secret_32B, salt=kdf.salt, info=frame("slot-sniper/payvault-dpapi-kek/v1", vault_id))`, where `dpapi_master_secret` and `dpapi_epoch_secret` are stored in separate DPAPI-wrapped files (`CRYPTPROTECT_UI_FORBIDDEN`, user-only DACL). Rotating `dpapi_epoch_secret` on delete/rekey defeats `payvault.enc`-only rollback (`L2`).
2. **Immutable `kdf.salt` Across Ordinary `add`/`delete`/`rotate` (`L1` CRITICAL FIX):**
   - Ordinary `vault add`, `vault delete`, and `vault rotate` keep `kdf.salt` and `KEK` **UNCHANGED**! They mint a fresh random 32B `DEK'`, increment `key_epoch++`, wrap `DEK'` under the existing `KEK` with a fresh 24B random nonce, re-encrypt `encrypted_meta_index` and surviving `entries`, atomically rename `payvault.enc` under exclusive `flock`/`LockFileEx` (`vault.lock`), and send a local IPC `reload` signal so the running daemon immediately reloads `DEK'` + `metaIndex` using its live `mlock`ed `KEK` — **zero daemon bricking!**
   - `kdf.salt` + `KEK` rotate **ONLY** on explicit `vault passwd` / `vault rekey` (which prompts for the new passphrase and pushes re-unlock or locks the daemon cleanly!).
3. **Stable Vault-Lifetime `fp_hmac_key` (`S1` CRITICAL FIX):**
   - Inside `encrypted_meta_index` (encrypted under `meta_key = HKDF-SHA256(DEK, kdf.salt, frame("slot-sniper/payvault-meta-key/v1", vault_id))`):
     - `fp_hmac_key_b64`: 32 random bytes minted **once at `vault init`** and carried forward unchanged across ordinary `add`/`delete`/`rotate`!
     - `entries_meta`: map `ref -> {slot_id, account_ids, brand, last4, instrument_fp, persisted_cvv, exp_month, exp_year, created_utc}`.
   - `instrument_fp = "payfp:" + hex(HMAC-SHA256(fp_hmac_key, frame("slot-sniper/pay-fp/v1", ref, canonical_pan))[:16])`.
   - **Invariant (`S1`):** Deleting or rotating `ref:pay.a` **NEVER** changes `ref:pay.b`'s `instrument_fp`! `fp_hmac_key` rotates ONLY via explicit `vault rekey --rotate-fp` (compromise workflow requiring coordinated `policy.toml` pin updates).
4. **Zero Plaintext Metadata + Authenticated Pre-Permit `CheckReady` (`S6`, `L2`):**
   - Because `encrypted_meta_index` is verified and loaded into daemon RAM **once at `vault unlock`** (and refreshed on IPC `reload`), pre-permit `CheckReady` inspects ONLY that authenticated in-memory index — **zero per-checkout PAN/CVV decryption AND zero unauthenticated outer metadata spoofing!**
   - `last_used_utc` is recorded ONLY in append-only `vault_audit.jsonl` (`0600`), **never** rewriting `payvault.enc` during hot-path checkout (`L1`).
5. **Wrong-Passphrase vs Corrupt-File Semantics (`S6`):**
   - Structural parse / unsupported `magic` or `format_version` returns `ErrVaultFormatInvalid` (never echoing file bytes).
   - AEAD authentication failure on `wrapped_dek` or `encrypted_meta_index` returns one opaque `ErrVaultUnlockFailed` (making wrong passphrase and tampered ciphertext indistinguishable).

---

## 2. Decision 2: Injection Architecture, Origin/Frame/Field Binding, Exclusion, Redaction & Memory Hygiene

### 2.1 Verified Code Gaps in `HEAD` Secret Machinery
1. **Unwired Redactor in Production `exec` (VERIFIED BUG → Extracted to Standalone `T10.0`!):** `internal/cli/exec.go:53` creates a private `obs.NewRedactor()` inside `newLogger(stderr)` (`internal/cli/cli.go:130-132`) and never passes it to `execnode.Assemble`; `internal/execnode/assemble.go:164,175` passes `nil` to both `driver.NewSessionStore` and `driver.NewEnvSecretResolver`. Also `cdp.go:310-312` does not scrub `cmd.Env`, letting child Chromium inherit `SLOT_SNIPER_SECRET_*` or `SSLKEYLOGFILE` (`C1`). **Both fixed immediately in standalone `T10.0` (~60 prod LOC), independent of Track B/C!**
2. **Wildcard Secret Domains (`internal/driver/gate.go:200-209, 643-676`):** `secretDomains` allows `"*.example.com"` any subdomain depth — unacceptable for payment refs.
3. **Main-Frame-Only & Permissive Input Shape (`internal/driver/cdp/cdp.go:725-806`):** `InputSecret` reads `b.location(ctx)` (main frame only), accepts `<textarea>` and `type="search"`, checks no attributes/`form.action`/permit, and has no focus-steal or length-readback checks.
4. **Shared `SecretResolver` / Agent `ToolProxy` Coupling (`internal/execnode/toolproxy.go:167-180`):** Must isolate payment credentials by BOTH Go type (`domain.PaymentVault` never handed to `ToolProxy`) AND ref prefix (`ref:pay.*`).
5. **CVV `<4`-Byte Redactor Gap & Missing Payment Key Words (`internal/obs/redact.go:90, 184-228`):** `RegisterSecret` ignores `len < 4`; `sensitiveKeyParts` omits `pan`/`cvv`/`csc`/`cardnumber`.

### 2.2 Single Sealed Bundle (`ref:pay.<alias>`) vs Per-Field `SecretRef`s
- **PRIMARY (CHOSEN):** One sealed local bundle per `PaymentMethodRef` (`ref:pay.<alias>`), exposed ONLY via typed `domain.PaymentVault.ResolveField(ctx, proof domain.PaymentPermitProof, field domain.PaymentFieldKind) (*domain.SecretBytes, error)` (fixing `S3` import cycle cleanly — see §8.2!).
  - Matches Track B's single `SpendEnvelope.PaymentMethodRef`, gives atomic rotation, and enforces closed per-field typing (`PaymentFieldKind` safety enum audited by `archtest`: `cc_number`, `cc_pan_part1`..`cc_pan_part4` if split-PAN capture requires it, `cc_exp_month`, `cc_exp_year_2`, `cc_exp_year_4`, `cc_exp_mmyy`, `cc_csc`, `cc_name`, `billing_postal`).
- **Namespace Wall:** `ref:pay.*` (`domain.IsPaymentSecretRef`) is rejected by `WatchSpec.Validate()`, `driver.EnvSecretResolver`, `driver.NewAgentPolicyGate`, `agent.AgentStepRequest.Validate()`, `execnode.NewToolProxy`, and `cdp.Browser.InputSecret`.
- **REJECTED:** 5 separate `SecretRef`s per envelope in `policy.toml` (split-brain rotation hazard, 5× config churn, breaks Track B schema).

### 2.3 Exact Origin Binding, Multi-Phase PSP Permit, Field Controls & Focus-Steal Defense (`S4`, `S5`, `S14`, `S15`, `S16`, `C4`)

#### Exact Dual-Origin Matching (Zero Wildcards)
- `driver.PolicyGate` keeps `secretDomains` untouched for non-payment login refs and adds a dedicated **exact-origin** matcher `paymentOrigins` rejecting any `*` wildcard, userinfo, path, query, or non-`https` scheme (except loopback when `allowLoopbackHTTP == true`).
- Every `ActionPaymentInject` requires **dual exact match** of `(topOrigin, frameOrigin)` against the **intersection** of `PaymentPermitBinding.AllowedPaymentOrigins` AND compiled `ProvenanceFixtureVerified` provider checkout origins.

#### Typed `driver.PaymentFieldDescriptor` (Owned by `internal/driver` — `S16`, Frozen After 1st Live Capture — `CT5`)
> **Package ownership (`S16`):** `PaymentFieldKind`, `PaymentMethodMode`, `PaymentPermitProof`, `PaymentVault`, and `SecretBytes` live in `internal/domain` (stdlib-only, DOM-free). `PaymentFieldDescriptor` and `PaymentInputControl` live in `internal/driver` — both `internal/provider/*` (`provider -> driver`) and `internal/driver/cdp` (`cdp -> driver`) already import `internal/driver`, keeping `internal/domain` free of DOM/CSS details and keeping `internal/payvault` cleanly at `{domain, obs}`!

```go
// Owned by internal/driver; compiled ONLY in ProvenanceFixtureVerified provider specs
// (NEVER constructed from observe_act_cache or agent tool calls; exact field shapes
// frozen after first live paid checkout capture per CT5!).
type PaymentInputControl string
const (
    ControlTextInput    PaymentInputControl = "input"  // <input> text/tel/password
    ControlSelectOption PaymentInputControl = "select" // <select> ONLY for cc_exp_month / cc_exp_year_{2,4} (S14)
)

type PaymentFieldDescriptor struct {
    FieldKind            domain.PaymentFieldKind
    Control              PaymentInputControl // input | select (select forbidden for PAN/CVV!)
    ExpectedTopOrigin    string              // exact "https://merchant.example:443"
    ExpectedFrameOrigin  string              // exact "https://js.psp.example:443" (or == ExpectedTopOrigin)
    IframeSelector       string              // empty for top-frame; CSS selector in top frame for iframe
    Selector             string              // CSS selector inside target frame (must match exactly 1 element)
    AllowedInputTypes    []string            // for ControlTextInput: subset of {"text","tel","password"}; NEVER search/file/hidden/email/url/<textarea>
    RequiredAutocomplete []string            // optional HTML5 autofill token pin; if PSP omits autocomplete, RequiredAttrMatch MUST be non-empty
    RequiredAttrMatch    map[string]string   // exact attribute=value pins from captured fixture (supports <div>/SPA & JP/KR PGs without autocomplete!)
    ExpectedFormAction   string              // exact "origin+path" ONLY when element is inside a <form>; "" for XHR/SPA fetch-only checkouts (gated by Fetch EndpointRule!)
    ExpectedSubmitRule   string              // name of compiled IsPayment EndpointRule
}
```
- **Honest Egress Amount Framing (`S5`):** `driver.PolicyGate.CheckNetwork` inspects HTTP method, origin, path, and payment phase ONLY — it **does not** parse opaque PSP/merchant POST bodies for amount. Real amount enforcement is (1) Track B pre-submit structured quote check (Cases A/B/C) + coordinator `ConsumePaymentPermit(MaxAmountMinor, Currency)`, (2) executor local per-currency cap (`local_max_tx_by_currency`), and (3) post-submit `VerifyReadBack` Case D detection + auto-disable!

#### Exact `cdp.Browser.InputPaymentField` Execution & Hardened TOCTOU Protocol (`S14`, `S15`, `C4`)
1. **Pre-Resolve Permit & Gate Check:** Assert `b.gate != nil`, `permit != nil`, `permit.IsActive(now)` (unconsumed AND before `120s` `ExpiresAt` `S13`), and call `b.gate.CheckAction(ctx, ActionPaymentInject{...})`. **Any failure returns immediately — ZERO bytes decrypted!**
2. **Resolve Exact Target Frame & Session:** Main frame via `Page.getFrameTree`; OOPIF cross-origin iframe via `sidecar.go` auto-attached `b.children` (`chainAttachFilter`, `fetch_gate.go:74-78`); same-process cross-origin iframe via `Page.getFrameTree` + `DOM.describeNode` + frame-scoped execution context. Read live `location.origin` inside the frame itself (NEVER trusting parent `<iframe src>`). Reject `"null"`/opaque/`about:blank`/`data:` or origin mismatch.
3. **Element Control, Attribute & `form.action` Check #1 + Focus-Steal Trap (`S14`, `C4`):** Evaluate one atomic in-frame check:
   - `document.querySelectorAll(Selector).length === 1` (multi-match fails closed),
   - Match `Control`: `<input>` with `!disabled && !readOnly`, visible, `type ∈ AllowedInputTypes` (NEVER `<textarea>`, `contenteditable`, `search`, `file`, `hidden`, `email`, `url`), OR `<select>` strictly for `cc_exp_month`/`cc_exp_year_{2,4}`,
   - Match `RequiredAutocomplete` / `RequiredAttrMatch`,
   - If `el.form !== null`: `ExpectedFormAction` MUST be non-empty and match resolved `origin + pathname` of `el.form.action` (rejects `javascript:` or cross-origin form hijacking); if `el.form === null` (XHR/SPA checkout), `ExpectedFormAction` must be `""` and submit egress is guarded by Fetch gate `ExpectedSubmitRule`,
   - Focus `el`, hold CDP `RemoteObjectId` + frame `loaderId`, and **install an in-frame `blur`/`focusout` listener on `el` setting a local closure flag `focusLost = true`** (`C4`!).
4. **Latch `paymentTainted` BEFORE Decryption:** `b.paymentTainted.Store(true)` (blocks all observation/screenshot/`SaveSession` calls before any secret byte materializes!).
5. **Just-In-Time Single-Field Resolution:** Call `secret, err := vault.ResolveField(ctx, permit, desc.FieldKind)` (`defer secret.Zero()`). Registers PAN variants with shared `*obs.Redactor` before returning; re-verifies `permit.ExpectedInstrumentFP()` atomically under vault lock (`L4`).
6. **Arm Navigation Abort Listener + TOCTOU Re-Check #2:** Watch `Page.frameNavigated` / `Target.targetDestroyed` / `Target.detachedFromTarget`; re-read `topOrigin`, `frameOrigin`, `loaderId`, `!focusLost && el.isConnected && document.activeElement === el`, and re-call `b.gate.CheckAction` + `ctx.Err() == nil`.
7. **Input Dispatch With Mid-Field Focus-Steal Guard & Length-Only Fill Verification (`C4`, `S14`, `S15`):**
   - For `ControlSelectOption` (expiry month/year `<select>`): set exact validated `<option value>` and dispatch `change` event; verify selected option matches expected length/format without returning PAN/CVV.
   - For `ControlTextInput`: dispatch keystrokes via `Input.dispatchKeyEvent` in small chunks (e.g. 4-byte chunks for PAN), re-checking `!focusLost && document.activeElement === el` between chunks and immediately after final byte (`C4`) — if focus was stolen mid-field, immediately `SanitizeAfterPayment` and abort before submit!
   - **Length-Only Readback (`S15`):** Run in-frame JS returning ONLY integer `el.value.replace(/\D/g, "").length` (numeric fields) or `el.value.length` (name/postal) — **NEVER returning `el.value` over CDP!** If length disagrees with expected field length (masked input drop / `maxlength` truncation), abort BEFORE submit and run `SanitizeAfterPayment`!
   - `defer secret.Zero()` immediately zeroes `SecretBytes`.
8. **Multi-Phase Egress Backstop at Submit (`S4`):** `--host-resolver-rules` + Fetch gate `CheckNetwork` enforce monotonic phase progression (`tokenize <= 1` on exact PSP origin → `confirm <= 1` on exact merchant origin → permanently burned!).

### 2.4 Dedicated Ephemeral Checkout Browser, Session Continuity & Observation Exclusion (`S7`, `C1`, `C6`)
- **Zero Screenshot / DOM / Observation Capture While Filled:**
  - Verified today: zero screenshot APIs exist in `internal/`. Future `RelayHarness` capture (`docs/RELAY_HARNESS.md §2.3`) and `EvalStructured` observation export MUST call `b.AssertNotPaymentTainted()` (returns `ErrPaymentSurfaceTainted`) as their first line.
  - **Hard `SaveSession` Refusal (`C6`):** `cdp.Browser.SaveSession` MUST immediately return **`ErrPaymentSurfaceTainted`** whenever `b.paymentTainted.Load() == true` (NEVER dumping `storage.GetCookies()` from a payment browser, which would capture PSP tokenization cookies into `session.json` and `obs.Redactor`!).
- **Ephemeral `--incognito` Checkout Browser & Session Continuity (`S7`, `C1`):**
  1. **Before entering checkout:** The untainted watch browser saves the merchant auth session (`SaveSession` for merchant origin only — zero PSP cookies).
  2. **Dedicated checkout Chromium launch (`C1`):** Spawns a short-lived automated Chromium with:
     - `--incognito`, `--disable-features=AutofillServerCommunication,PasswordManagerOnboarding`, `--disk-cache-size=1`, `--media-cache-size=1` (prevents Chromium Autofill `Web Data` SQLite and session-restore `SNSS` persistence!),
     - **Ephemeral `ProfileDir` on `tmpfs`** (`/run/user/$UID/slot-sniper-pay-<rand>` or `/dev/shm/slot-sniper-pay-<rand>`, `0700` on Linux; `%TEMP%\slot-sniper-pay-<rand>` with protected user-only DACL on Windows — **NEVER inside `WorkDir`!**),
     - **Scrubbed `cmd.Env`** (strict minimal allowlist: `PATH`, `HOME`, `TMPDIR`/`TEMP`, `XDG_RUNTIME_DIR`, `DISPLAY` only — stripping `SLOT_SNIPER_SECRET_*`, `TS_AUTHKEY`, `SSLKEYLOGFILE`!),
     - `RestoreSession` loads ONLY the pre-checkout merchant auth cookies into the checkout browser before navigating to checkout and re-reading the live cart/quote (`prepare_book`).
  3. **Immediate Teardown (`Browser.SanitizeAfterPayment`, `defer` on EVERY exit path):**
     - Best-effort DOM clear → navigate `about:blank` → `Browser.Close()` (fallback `KillProcessGroup()`) and wait for process reap → **unconditionally `os.RemoveAll(ephemeralProfileDir)`** (`C1`) → **`Redactor.UnregisterSecrets(panForms)` (`S11`)**!
  4. **Watch Continuity (`S7`):** The watch browser was never tainted and remains clean; `VerifyReadBack` runs over `GatedHTTPClient` or the clean watch browser using the pre-checkout merchant session!
- **`observe_act_cache` & Captcha Exclusion:**
  - Payment steps execute at `TierDeterministic` ONLY (never `TierObserveActCache` / `TierAgentStep`).
  - `ValidateProposedRecipe`, `validateCompileRecipe`, and `RunCached` reject any recipe referencing `ref:pay.*` OR any endpoint marked `IsPayment: true` in compiled provider `EndpointSpec`s (structural metadata check, not just token-name filter!).
  - If `GateCaptcha` or `GateOTP` appears *after* `paymentTainted == true`, `engine` NEVER invokes AI captcha (`Rev 8`) or `RelayHarness` — it calls `SanitizeAfterPayment` and pauses directly to `TierHumanPause`.

### 2.5 Redaction, CVV `<4`-Byte Gap, Keyed-Hash Audit & Brutally Honest Memory Hygiene (`S11`, `C1`, `C3`, `L3`)
- **Shared `*obs.Redactor` Wiring (`T10.0`):** Single `*obs.Redactor` constructed in `cli/exec.go`, wired into `obs.NewLogger`, `SessionStore`, `EnvSecretResolver`, and `PaymentVault`.
- **PAN Variant Registration & Bounded Retention (`S11`):** `obs.Redactor.RegisterPAN(pan []byte)` registers raw digits + 4-4-4-4 spaced/dashed + 4-6-5 Amex spaced/dashed (never `last4`) BEFORE `ResolveField` returns, and **`SanitizeAfterPayment` calls `Redactor.UnregisterSecrets(panForms)` immediately after checkout teardown** (limiting PAN string presence in Go heap to the ~2–10s checkout window instead of daemon lifetime; `vault lock`/`delete` also unregisters).
- **CVV `<4`-Byte Gap (`redact.go:90`):** `SecretBytes` implements `String() == "[REDACTED]"`, `GoString() == "[REDACTED]"`, `slog.LogValuer` (`S20`), and refuses `MarshalJSON`/`MarshalText`; `obs.sensitiveKeyParts`/`sensitiveKeyPairs` add `pan`, `cardnumber`, `ccnumber`, `cvv`, `cvc`, `csc`, `ccv`, `securitycode`, `cardholder`, `expiry`, `expiration` for wholesale key-based redaction regardless of value length.
- **Audit Hashing:** Executor-keyed `HMAC-SHA256` (`payfp:...`, using stable vault-lifetime `fp_hmac_key` `S1`, length-prefixed `L5`); plain `SHA-256(PAN)` is forbidden ($10^7$–$10^9$ GPU brute-forceable).
- **Memory Hygiene — Brutally Honest Assessment (Real Defense vs Residual Reality):**

| Measure | Genuine Security Value | Honest Residual Limitation (No Theater) |
|---|---|---|
| **Dedicated off-heap `mmap`/`VirtualAlloc` locked pages for `KEK` + fixed RAM-CVV slots (`L3`)** | Eliminates Go `mspan` shared-page `munlock` bugs! Locked once at daemon start (`4–8 KiB`), zeroed in-place on `PurgeCVV` (never calling `Munlock` per ref!), unmapped only on `vault lock`/exit. | Inside WSL2, guest `unix.Mlock` ONLY prevents Linux `swap.vhdx` swap — **Windows can still page `vmmemWSL` physical pages into `C:\pagefile.sys` / Fast Startup `C:\hiberfil.sys` (`C3`)!** Hence **BitLocker ON for `C:` is a hard prerequisite!** Also `argon2.IDKey`'s `256 MiB` scratch block is ordinary un-`mlock`ed Go heap (`L3`). |
| **`SecretBytes` (`[]byte`) + `clear(b)` + `runtime.KeepAlive(b)`** | Avoids long-lived Go `string` copies in vault/driver code; `slog.LogValuer` + `MarshalJSON` block accidental serialization. | Go goroutine stack growth can copy stack slabs unzeroed; `obs.Redactor` briefly holds registered PAN strings during the ~2–10s checkout until `UnregisterSecrets` + GC sweep (`S11`). |
| **CDP `Fetch.requestPaused` `PostData` handling (`C1`)** | `fetch_gate.go:137-143` never retains/logs `Request.PostData`; `sidecar.go` zeroes its raw WS `[]byte` read buffer immediately after `json.Unmarshal`. | **Honest disclosure (`C1`):** Because `Fetch.enable` pauses at `RequestStageRequest`, Chromium echoes the outbound payment POST body (containing PAN+CVV) back over loopback CDP into `chromedp`'s `*fetch.EventRequestPaused.Request.PostData` (`string`), briefly leaving an immutable copy on Go's GC heap until GC reclaims it. |
| **Ephemeral `--incognito` `tmpfs` checkout Chromium + `os.RemoveAll` (`C1`)** | Zero Autofill/cache/`ProfileDir` persistence inside `WorkDir` on `ext4.vhdx`; reaps V8/Blink renderer memory immediately on teardown. | During the 2–10s checkout window, loopback CDP `127.0.0.1:<ephemeral>` (`chromedp v0.14.2`, `cdp.go:35-44`) is reachable by same-user local processes. |
| **Linux `RLIMIT_CORE=0` + `PR_SET_DUMPABLE=0`** | Prevents core dump files on Linux/WSL2. | **Honest WSL2 reality (`C3`):** Does **NOT** contain active same-UID or Windows desktop compromise (`wsl.exe -u root` via interop + Medium-Integrity Windows desktop processes reading `\\wsl.localhost\<distro>\`). |

---

## 3. Decision 3: CVV Stance

### 3.1 Security & Legal/Standards Honesty
- **PCI DSS Req 3.3.1** prohibits *merchants, processors, and service providers* from storing Sensitive Authentication Data (CVV/CVC/CID) post-authorization.
- **Personal automation posture (NOT legal advice — marked Assumed / Owner-Check):** Owner storing his own personal card's CVV on his own personal workstation for his own purchases is not merchant/service-provider PCI scope, though cardholder agreements generally require reasonable safeguarding of credentials. **Security blast radius is identical:** PAN + expiry + CVV together enable card-not-present (CNP) fraud at any non-3DS merchant.

### 3.2 Evaluated Options & Recommendation (v2 Updated per `CT3` & `S8`)

| Option | Stored on Disk? | Zero-Tap Inside Envelope? | Unattended Reboot Survival? | Verdict |
|---|---|---|---|---|
| **3A-i: Per-Purchase Human CVV Entry** | No | **NO — ABANDONS ZERO-TAP** (adds 15–60s; misses 1–15s drops) | N/A | **REJECTED for fast drops** (manual `ASK`/takeover fallback only). |
| **3A-ii: Session-Bound RAM-Only CVV (`slot-sniper vault arm-cvv <ref> [--ttl <dur>] [--max-uses 1]`)** | **NEVER** (not even encrypted in `payvault.enc`) | **YES** (zero-tap across standing multi-day watches OR timed drops!) | **NO** (reboot/lock clears RAM CVV → fails closed `ErrCVVNotArmed` + **`LOUD` coordinator alert `S8`**!) | **RECOMMENDED DEFAULT (v2 refined per `CT3`).** Held ONLY in the dedicated off-heap `mmap`/`VirtualAlloc` locked page (`L3`). **Default lifetime = bound to the current `vault unlock` session (capped by bound `envelope.ExpiresAtUTC`)**, eliminating the v1 4h cliff on multi-day random-restock watches; optional `--ttl 4h` narrows window for scheduled drops, and `--max-uses 1` (default) bounds compromised-coordinator drain (`C2`)! |
| **3B: CVV Sealed Inside `payvault.enc` Alongside PAN** | Yes (AEAD-encrypted under `entry_key`) | **YES** | **YES** (with native Windows `dpapi` backend) | **FALLBACK / EXPLICIT OPT-IN ONLY** (`--allow-persisted-cvv`, loud CLI warning + persistent `WARN` in `vault doctor`). Acceptable **ONLY** with an **issuer-capped / merchant-locked virtual card (Option 1i)**, NEVER a primary high-limit card. |
| **3C: No CVV Requested (`cvv_policy = "none"`)** | No | **YES** | **YES** | **AUTOMATIC** for Tier 0 saved-card providers or `ProvenanceFixtureVerified` checkouts proven not to prompt for CVV. |

- **Flagged as Owner Decision #2 (§11):** Genuinely Owner's trade-off between **session-bound zero-disk CVV (3A-ii)** vs **unattended Windows DPAPI reboot survival with an issuer-capped virtual card (3B)**.

---

## 4. Decision 4: Authorization Binding, Multi-Phase Permit Ordering, Ambiguous Timeout, Kill-Switch & Rotation

### 4.1 Envelope & Local Vault Binding (`D1`–`D4`, `S19`, `C2`, `L2`)
A `vault_inject` purchase is authorized **only when Coordinator Policy, Compiled Verified Provider Spec, and Local Executor Vault ALL agree**:
- **Coordinator `SpendEnvelope` binds:** `provider`, `account_id`, `allowed_target_keys` (exact, non-empty, no `*`), `currency`, `min_unit_price_minor`, `max_unit_price_minor`, `max_total_spend_minor`, `window_kind`, `max_quantity_per_order`, `max_orders_per_window`, `valid_from_utc`, `expires_at_utc`, **`payment_method_mode = "vault_inject"`**, **`payment_method_ref = "ref:pay.<alias>"`**, **`allowed_payment_origins = ["https://..."]`** (exact, zero wildcards), **MANDATORY `expected_instrument_fp = "payfp:..."` (`L2` — never `omitempty` for `vault_inject`!)**, and **`frictionless_verified_at_utc` (`S19` — proves `(provider, expected_instrument_fp)` passed fixture capture without forced 3DS2 challenge; swapping cards invalidates it fail-closed!)**.
- **Executor compiled `ProvenanceFixtureVerified` provider spec binds:** exact verified top origin, exact verified PSP iframe origin(s), ordered payment egress phases (`tokenize <= 1` → `confirm <= 1`), `PaymentFieldDescriptor`s, and `IsPayment: true` `EndpointRule`s.
- **Local Executor Vault & Config bind (`C2`, `S5`):**
  1. Each vault entry binds an explicit non-empty `account_ids` list (no `"*"` — blocks cross-account hijacking by a compromised coordinator!),
  2. `ExecConfig.PaymentVault.LocalMaxTxByCurrency map[string]int64` enforces a local hard single-tx cap per ISO-4217 currency (missing currency fails closed!),
  3. Local per-unlock / per-`arm-cvv` **`max_uses` counter (default `1`)** + **`local_session_spend_by_currency` ceiling**, decremented atomically BEFORE `ResolveField` (blocks compromised-coordinator N-permit drain `C2`!).
- **Intersection rule:** `effectiveOrigins = intersect(envelope.AllowedPaymentOrigins, providerSpec.VerifiedPaymentOrigins)`.

### 4.2 Strict Ordering: Metadata Check → `ConsumePaymentPermit` (`120s` TTL) → Multi-Phase `BindPaymentPermit` → Resolve & Inject → Submit → Teardown → `VerifyReadBack` (`S4`, `S5`, `S13`, `L4`, `C1`, `C2`)

**Decision: STRICTLY Resolve-After-Permit (with Zero-Decryption Authenticated Pre-Permit Readiness Check).**

| Step | Action | Vault PAN/CVV Decrypted? | Permit State | Failure Behavior |
|---|---|---|---|---|
| **1** | **Pre-Checkout Session Transfer (`S7`):** Untainted watch browser saves merchant auth cookies; ephemeral `--incognito` `tmpfs` checkout browser (`C1`) restores merchant cookies only, loads checkout, and parses structured all-in quote (`unit_price + tax + fees + shipping`, ISO-4217 currency, qty — Track B Cases A/B/C). | **No** | Not issued | Missing/unparseable/over-cap quote → abort (`FailurePriceExceeded` / `FailureSiteChanged`), `SanitizeAfterPayment`, release `spend_ledger` unspent (¥0). |
| **2** | **Pre-Permit Authenticated Metadata Check (`L2`, `L4`, `C2`, `S5`):** `vault.CheckReady(ref, accountID, currency, liveTotalMinor, needCVV, expectedFP, now)` inspects ONLY the daemon's authenticated in-memory metadata index (loaded at unlock): vault unlocked, `ref` exists, `accountID ∈ entry.AccountIDs`, `entry.InstrumentFP == expectedFP`, card `(ExpYear, ExpMonth)` unexpired with conservative `+36h` timezone grace (`L4` — never burns a permit on clock skew!), CVV armed if required, `liveTotalMinor <= LocalMaxTxByCurrency[currency]`, AND local session `remaining_uses >= 1` & cumulative cap sufficient! | **No** | Not issued | Any check fails → release `spend_ledger` unspent, pause `GatePayment` (`needs_human`), emit `LOUD` alert if readiness lost (`S8`), **permit NOT burned, ¥0 spent**. |
| **3** | Record `once` step intent (`RecordStepIntent` + `execjournal.AppendIntent` fsync'd, carrying ONLY `PaymentMethodRef`). | **No** | Not issued | Fail closed before permit. |
| **4** | `POST /v1/spend/consume-permit` (coordinator `BEGIN IMMEDIATE` tx): re-verifies `envelope.Enabled && now < ExpiresAt && executor.AllowPaymentVault && envelope.AccountID == run.AccountID`, verifies reservation covers `live_total`, burns `payment_permits` row (`status='consumed'`), returns `ConsumedPaymentPermit` with explicit **`ExpiresAt = ConsumedAt + 120s` (`S13`)**, `AccountID`, `PaymentMethodRef`, `AllowedPaymentOrigins`, `ExpectedInstrumentFP`, `AllowedPhases`. | **No** | Coordinator row burned (`120s` TTL) | Denied (kill-switch / expired / revoked / partitioned / cloud executor) → release reservation unspent, `SanitizeAfterPayment`, **vault NEVER decrypted, ¥0 spent!** |
| **5** | `binding, err := detGate.BindPaymentPermit(consumedPermit)` + `defer detGate.ClearPaymentPermit()`. (Agent gate always returns `ErrPaymentBindingRefused`.) | **No** | Bound (Phase 0; `120s` TTL) | Binding refusal → fail closed; never resolve. |
| **6** | **Local Use Decrement + Field Injection (`C2`, `C4`, `S14`, `S15`, `L4`):** Atomically decrement local `remaining_uses` once per `PermitID` (idempotent across fields of the same permit!), re-verify `ExpectedInstrumentFP` atomically under vault lock, then for each `PaymentFieldDescriptor`: `checkoutBrowser.InputPaymentField(ctx, desc, binding, vault)` → checks `binding.IsActive(now)` → latches `paymentTainted=true` → decrypts 1 field into `SecretBytes` → registers PAN variants → TOCTOU + `blur`/`focusout` trap + chunked keystrokes (or `<select>`) + length-only readback → `secret.Zero()`. | **YES (1 field at a time, zeroed immediately)** | Bound (`IsActive` checked before every field!) | Mid-injection expiry (`120s` `S13`), focus-steal (`C4`), length mismatch (`S15`), redirect, or kill-switch → `SanitizeAfterPayment` immediately, `ClearPaymentPermit`, zero confirm POST egressed! |
| **7** | **Multi-Phase Bounded Egress Submit (`S4`, `S5`):** Fetch gate `CheckNetwork` enforces monotonic phase table under `PolicyGate.mu` (`ctx.Err()==nil` & `now < binding.ExpiresAt`):<br>• **Optional Phase 1 (`PaymentPhaseTokenize`):** `<= 1` POST to exact fixture-verified PSP origin (if checkout uses hosted-field tokenization). Cannot run after `confirm`.<br>• **Mandatory Phase 2 (`PaymentPhaseConfirm`):** `<= 1` POST to exact fixture-verified merchant origin → **atomically sets `binding.consumed = true` (permanently burned!)**.<br>• *(Single-phase direct merchant checkout skips Phase 1 and burns immediately on Phase 2.)*<br>• **3DS2 / ACS Policy (`S4`):** Frictionless 3DS2 allowed ONLY on explicitly compiled fixture-verified origins; any 3DS2 **challenge / bank ACS redirect** is NEVER auto-allowlisted — blocked at Fetch gate (if pre-confirm → abort ¥0 + `GateOTP` human pause; if post-confirm → ambiguous path below!). | No (already zeroed; note `C1` CDP `PostData` heap honesty in §2.5) | Phase 1 (`<=1`) → Phase 2 (`<=1`, **permanently burned**) | Out-of-order, repeated, or unallowlisted request blocked before wire; `SanitizeAfterPayment`. |
| **8** | **Unconditional Teardown (`Browser.SanitizeAfterPayment`, `defer` on EVERY exit path — `C1`, `S11`):** Best-effort DOM clear → `about:blank` → close/reap checkout Chromium → **`os.RemoveAll(ephemeralProfileDir)`** → **`Redactor.UnregisterSecrets(panForms)`**. | No | Burned | Ephemeral profile & renderer memory destroyed; PAN strings unregistered from `Redactor`. |
| **9** | Detached bounded `VerifyReadBack` across grace window (`0/1/2/4/8s`) via `GatedHTTPClient` / clean watch browser → `ReconcileSpend` (records `payment_method_ref` + `instrument_fp` + truthful `actual_minor`; Track B Case D if overcharged) + `CompleteRun`. | No | Burned | Verified → `booked` + `reconciled` + chat receipt. Inconclusive → `needs_human` + `expired_assumed_full` + `LOUD` alert. |

### 4.3 Ambiguous Timeout After Submit (and Pre-Confirm Failure Handling)
- **Case 1 — `PaymentPhaseConfirm` POST egressed (`binding.ConfirmSent() == true`), then timeout / TCP reset / 500 / 3DS redirect / crash:**
  - **NEVER blind-retry** (`O10` / `R5-4`). `onceUnresolved == true`, coordinator `payment_permits` is burned (unique per `run_id`), and `binding.consumed == true` blocks any second egress.
  - `defer SanitizeAfterPayment` immediately tears down the checkout browser & `os.RemoveAll`s its `tmpfs` `ProfileDir` (`C1`) and unregisters PANs (`S11`).
  - Detached bounded `VerifyReadBack` across `0/1/2/4/8s`: verified order → reconcile truthful `actual_minor`; inconclusive → **`expired_assumed_full`** + **`needs_human`** (`GatePayment`) + **`LOUD`** outbox alert (`payment_outcome_ambiguous: page torn down, no retry — verify provider orders & card statement before owner-clear`).
- **Case 2 — Failure / mid-injection `120s` permit expiry (`S13`) / focus-steal (`C4`) / length mismatch (`S15`) / 3DS challenge / kill-switch BEFORE `PaymentPhaseConfirm` hit Fetch gate (`binding.ConfirmSent() == false`):**
  - Still **NEVER retry on this `run_id`** (coordinator `payment_permits` row is already burned, and Phase 1 PSP `tokenize` may have sent a non-charging token request).
  - Run `SanitizeAfterPayment` immediately (`about:blank` + reap + `os.RemoveAll` + unregister PANs).
  - Run 1 defensive `VerifyReadBack`: ONLY if `VerifyReadBack` confirms zero order AND `binding.ConfirmSent() == false` proves zero merchant confirm POST egressed, mark run `failed` and release `spend_ledger` unspent (`released_unspent`); otherwise fail closed to `needs_human` + `expired_assumed_full`.

### 4.4 Kill-Switch / Revocation vs Local Lock vs Deletion vs Breach Recovery (`S2`, `C2`, `L1`)

| Owner Action | Where Executed | Authoritative Under Coordinator Compromise? | Effect on Executor RAM | Effect on Local `payvault.enc` Disk |
|---|---|---|---|---|
| **1. Envelope Kill-Switch** (`POST /approve/envelopes/{id}/kill` or `ctl envelope kill <id>`) | Phone Tap-UI or `ctl` | **NO (`C2`)!** Terminates at coordinator; compromised coord can ignore it. | Cancels pre-confirm saga via `ForceStopRun` → `SanitizeAfterPayment`. Vault stays unlocked for OTHER active envelopes. | **UNCHANGED.** |
| **2. Local Vault Lock** (`slot-sniper vault lock`) | Local `workstation` CLI only | **YES (`C2`)!** | Immediately zeroes off-heap `KEK` + all RAM CVVs + `Munmap`/`VirtualFree` + `Redactor.UnregisterSecrets`. | **UNCHANGED** (sealed ciphertext stays locked on disk; coordinator fires `LOUD` `vault_not_ready` alert `S8` if envelopes remain active). |
| **3. Local Secret Deletion** (`slot-sniper vault delete <ref>`) | Local `workstation` CLI only | **YES** (live vault) | Zeroes RAM CVV for `<ref>`, sends IPC `reload` (daemon keeps live `KEK` because `kdf.salt` stays immutable `L1`!), unregisters PANs. | Removes `<ref>`, mints fresh `DEK'`, `key_epoch++`, preserves `fp_hmac_key` so OTHER refs' FPs stay stable (`S1`!). **Honesty (`S2`):** does NOT shred old VHDX/backup snapshots decryptable with the same passphrase! |
| **4. Compromise Shred & Revocation** | Bank app + local `workstation` + `ctl` | **YES (Bank Freeze = Sole True Hard Stop!)** | Kill executor / `vault lock`. | **1. Freeze/cancel card at bank issuer first.** 2. `ctl envelope kill` + `ctl executor revoke`. 3. `vault delete <ref>` + **`vault passwd`** (rotates `kdf.salt` + `KEK`, or rotates Windows DPAPI `epoch_secret`) + purge old VHDX/VSS/backups (`S2`). |

### 4.5 Card Rotation & Reissue Policy (`S1`, `S19`, `L1`, `L2`)
- **RECOMMENDED: Immutable Versioned Refs (`ref:pay.weverse-virt-2026-12` → `ref:pay.weverse-virt-2027-03`).**
  1. `slot-sniper vault add ref:pay.weverse-virt-2027-03 --accounts acc-main` (outputs new `instrument_fp`; keeps `kdf.salt` & `fp_hmac_key` stable; sends IPC `reload` so running daemon picks it up live without restart `L1`!).
  2. Verify frictionless compatibility on provider (`S19`), update `policy.toml` `PaymentMethodRef` + mandatory `ExpectedInstrumentFP` + `FrictionlessVerifiedAtUTC`, and run `ctl policy apply` (`IsLoosening`, ack-gated).
  3. Retire old ref via `slot-sniper vault delete ref:pay.weverse-virt-2026-12` (other refs' `instrument_fp`s remain 100% unchanged `S1`!).
- **Fallback (`slot-sniper vault rotate <ref> --in-place`):** Allowed with explicit flag; updates `instrument_fp` (which automatically fails closed against the old mandatory `ExpectedInstrumentFP` pin in `policy.toml` until owner updates policy `L2`!), clears old RAM CVV, sends IPC `reload`.

---

## 5. Decision 5: Threat Model & PCI Honesty (v2 Hardened per `C1`–`C6`, `S2`, `S5`, `L2`, `L3`)

| Threat Scenario | What Attacker Gains Under Primary Design | What Structurally Bounds / Stops the Damage | Honest Residual Risk |
|---|---|---|---|
| **1. Compromised Executor / Windows Desktop Malware on `workstation` (Active, Unlocked — `C3`)** | **Brutal WSL2 honesty (`C3`):** On `workstation`, ANY Medium-Integrity Windows desktop process under Owner's user can read `\\wsl.localhost\<distro>\` AND exec `wsl.exe -u root` (passwordless root inside WSL2!) to dump `/proc/<pid>/mem`, read `DevToolsActivePort`, or hook `~/.bashrc` to steal the next `vault unlock`. **Coordinator `SpendEnvelope` caps are 100% bypassed once PAN is extracted!** | 1. **Tier 0 saved cards:** no PAN on host.<br>2. **Issuer-capped / merchant-locked virtual card (Option 1i) or low-limit secondary card:** ONLY hard loss cap under active compromise.<br>3. **Keeping vault LOCKED outside drop windows** + **session-bound RAM-only CVV (3A-ii)**: cold compromise yields `256 MiB` Argon2id ciphertext only.<br>4. Optional hardening: disable WSL interop (`[interop] enabled=false` in `/etc/wsl.conf`) on a dedicated WSL distro. | Active malware running under Owner's Windows desktop account while the vault is unlocked can exfiltrate the decrypted PAN (+ armed CVV). **Never load a primary high-limit card!** |
| **2. Compromised Coordinator (Pi Docker `ss-coord` — `C2`, `S5`, `S12`)** | **ZERO card material — proven by construction** (SQLite, TOML, `audit_log`, `coord backup` hold ONLY `ref:pay.*` + executor-keyed `HMAC-SHA256` `payfp:...`). Attacker *could* attempt to mint N back-to-back synthetic `ConsumedPaymentPermit`s or hijack `AccountID` (`C2`) and suppress phone kill-switches. | **4 local executor barriers (independent of coordinator!):** (1) `AllowedPaymentOrigins` intersected with compiled `ProvenanceFixtureVerified` origins; (2) `AccountID` verified against vault entry's local `account_ids` list (`C2`); (3) `LocalMaxTxByCurrency[currency]` hard single-tx cap (`S5`); (4) **local per-unlock/arm `max_uses` (default `1`) & cumulative spend cap** decremented before `ResolveField` (`C2`). Local `vault lock` & bank freeze stay authoritative even if coord is owned! | Compromised coordinator can trigger at most `max_uses` (default `1`) purchase `<= LocalMaxTxByCurrency[cur]` on an already-verified provider+account while vault is armed. |
| **3. Prompt-Injected Agent Tier / `RelayHarness` (`docs/RELAY_HARNESS.md`)** | Hostile page tries to steer agent/LLM or poison `observe_act_cache` to read/inject cards. | **5 structural walls:** `NewAgentPolicyGate` refuses `BindPaymentPermit`/`IsPayment`/`ref:pay.*`; `ToolProxy` never holds `domain.PaymentVault`; payment steps are `TierDeterministic` only; `ValidateProposedRecipe`/`validateCompileRecipe` reject `ref:pay.*` & `IsPayment` specs structurally; `InputPaymentField` ONLY accepts compiled `driver.PaymentFieldDescriptor`s + `blur`/`focusout` trap (`C4`) + length-only readback (`S15`). | None for card material unless a Go code bug breaks the type/gate wall (tested in `T10.2`/`T10.3`). |
| **4. Checkout Disk Remnants, CDP `PostData`, Screenshots, Logs & Backups (`C1`, `C6`, `S11`)** | Risk of PAN/CVV leaking to `WorkDir` Chromium profile, `session.json`, screenshots, Go heap, `slog`, `execjournal`, or backups. | Dedicated `--incognito` `tmpfs` checkout Chromium unconditionally `os.RemoveAll`'d on teardown (`C1`); `SaveSession` hard-refuses when `paymentTainted` (`C6`); `AssertNotPaymentTainted` blocks future screenshots/DOM dumps; shared `*obs.Redactor` fixed (`T10.0`); PAN variants unregistered in `SanitizeAfterPayment` (`S11`); `sidecar` raw WS buffers zeroed (`C1`); `cmd.Env` scrubbed (`T10.0`); `payvault.enc` outside `work_dir` & zero card data in `coord backup`. | `chromedp`'s `*fetch.EventRequestPaused.Request.PostData` (`string`) briefly holds outbound submit POST body on Go heap until GC (`C1`); 3-digit CVV relies on typed `SecretBytes` + key-name redaction rather than substring scrubbing. |
| **5. Physical Theft, Offline VHDX Copy, Windows `pagefile.sys` / Fast Startup `hiberfil.sys` (`C3`, `L3`)** | Offline disk/VHDX copy or Windows host paging `vmmemWSL` memory (`KEK`, `argon2.IDKey` `256 MiB` scratch, Chromium heap) into `C:\pagefile.sys` / `C:\hiberfil.sys`. | **HARD PREREQUISITE (`C3`):** **BitLocker ON for `C:` (and any pagefile drive)** protects `pagefile.sys`, `hiberfil.sys`, and `ext4.vhdx` at rest. Vault ciphertext uses `256 MiB` Argon2id + XChaCha20-Poly1305 with zero plaintext metadata (`S6`), and `KEK`/RAM-CVV live in dedicated off-heap locked pages (`L3`). | Without BitLocker, Windows host paging/Fast Startup exposes unlocked RAM pages on disk. **Refuse real card provisioning if `manage-bde -status C:` shows BitLocker OFF!** |
| **6. Full-File Rollback & IPC Squatting (`S9`, `C5`, `L2`)** | Attacker swaps an older `payvault.enc` snapshot or squats `unlock.sock` / Named Pipe to capture passphrase. | Mandatory `ExpectedInstrumentFP` detects rolled-back rotated cards (`L2`); authenticated `encrypted_meta_index` stops metadata spoofing (`L2`); native Windows DPAPI mixes rotated external `epoch_secret` (`L2`); Unix `flock` + `SO_PEERCRED` + `/proc/<pid>/exe` (`S9`/`C5`) and Windows `FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS` + server-SID check + serialized Argon2id backoff (`C5`) harden IPC. | Under passphrase backend, rolling back an old snapshot of a *deleted* ref under the same passphrase still decrypts if the ref is not also removed from `policy.toml` / passphrase rotated (`S2`/`L2`). |
| **7. Supply Chain** | Third-party crypto/keyring deps. | **0 new external `go.mod` modules!** Pure Go 1.24 stdlib + already-present `golang.org/x/crypto`, `golang.org/x/term`, `golang.org/x/sys`; `dpapi-wsl` cut (`CT1`). | Standard `chromedp v0.14.2` loopback CDP port trust boundary (`cdp.go:35-44`). |

- **PCI & Legal Posture Honesty (Not Legal Advice — Assumed / Owner-Check):** Storing raw PAN on `workstation` makes it a cardholder-data environment **in security spirit**, even though personal cardholder self-use is not merchant/service-provider PCI DSS scope. Legal/cardholder-agreement posture is **assumed / owner-check** (not legal advice). Strict hierarchy: **Tier 0 saved card** > **issuer-capped virtual card** > **dedicated low-limit secondary card**, NEVER primary everyday card.

---

## 6. Decision 6: Owner Provisioning UX, Deletion Proof, Doctor/Audit & agent Visibility (v2 Hardened per `CT2`, `S2`, `S8`, `S9`, `S20`, `C5`, `L1`)

### 6.1 Provisioning Flow (Direct Local TTY Only — `vault import --file` CUT per `CT2`)
- **SOLE PROVISIONING PATH — Local Interactive CLI on Executor Host (`slot-sniper vault init` & `slot-sniper vault add <ref> --accounts <acc1,...>`):**
  - Run directly by Owner in a local terminal on `workstation` (never via chat, git, coordinator, or agent!).
  - Expands `rejectCredentialArgv` (`internal/cli/cli.go:114-127`) to reject `--pan`, `--cvv`, `--cvc`, `--csc`, `--card`, `--card-number`, `--expiry`, `--passphrase`, `--pin`.
  - Reads passphrase (min 12 chars enforced, `>= 16` recommended; **explicit banner: no passphrase escrow — loss requires `vault destroy --all` + re-provision `S20`**), PAN (Luhn-validated), expiry (`MM/YY`, validated non-expired `L4`), cardholder name, and optional billing postal code via `golang.org/x/term.ReadPassword` (no echo, zero history, zero argv).
  - Prints **ONLY** non-secret confirmation (`ref`, `accounts`, `brand`, `last4`, `instrument_fp`, `persisted_cvv=false`).
- **CUT / REJECTED in v2:**
  - **`vault import --file` (`CT2`):** Cut! Writing plaintext card JSON/TOML to SSD/VHDX then zero-overwriting contradicts the zero-disk-plaintext premise when interactive no-echo TTY `vault add` exists.
  - **QR / Phone Web Provisioning:** Rejected (either transits coordinator or opens new inbound executor HTTP surface + mobile keyboard/browser caches).

### 6.2 Runtime Unlock, Session-Bound RAM-CVV Arming & Hardened Local IPC (`S9`, `S10`, `C2`, `C5`, `CT3`)
- Local-host-only IPC inside verified `0700` `payment_vault_dir` (never over Tailscale/network!):
  - **Linux / WSL2 (`S9`, `C5`):** Daemon acquires exclusive `flock` on `<payment_vault_dir>/daemon.lock` (writing its PID) BEFORE setting `umask(0077)` + unlinking/binding `<payment_vault_dir>/unlock.sock` (`0600`). Server authenticates `SO_PEERCRED` (`cred.Uid == geteuid()`); **CLI verifies `daemon.lock` is held AND verifies peer PID via `SO_PEERCRED` + `/proc/<pid>/exe == os.Executable()`** (defeats offline socket squatting!).
  - **Windows (`C5`):** Named Pipe `\\.\pipe\slot-sniper-vault-<sid-hash>` created with **`FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS`** and protected user-only DACL; CLI verifies server token SID matches current user SID!
  - **IPC DoS & Brute-Force Protection (`S10`, `C5`):** Max `1` in-flight `unlock` RPC (serialized Argon2id prevents `256 MiB` concurrent OOM!), max frame size `4 KiB`, request buffers zeroed immediately after handling, exponential backoff (`1s, 2s, 4s, 8s, cap 30s`) on failed unlock attempts.
- **Commands:**
  - `slot-sniper vault unlock --exec-config <exec.toml> [--max-uses 1]` (TTY no-echo passphrase → derives `KEK` into off-heap locked page, verifies & loads `encrypted_meta_index`).
  - `slot-sniper vault arm-cvv <ref> --exec-config <exec.toml> [--ttl <dur>] [--max-uses 1]` (TTY no-echo CVV → stored ONLY in off-heap locked RAM slot; **default lifetime = current unlock session capped by bound envelope expiry `CT3`**, optional `--ttl` for timed drops, default `--max-uses 1` `C2`).
  - `slot-sniper vault purge-cvv <ref>` / `slot-sniper vault lock` (instant fail-closed lock without passphrase — explicitly accepting same-UID fail-closed lock DoS so emergency local locking is instant `S9`!).

### 6.3 Honest Deletion Proof & Crypto-Shredding Scope (`S1`, `S2`, `L1`)
- Command: `slot-sniper vault delete <ref>` (or `slot-sniper vault destroy --all`).
- **Mechanism:** Under exclusive `flock`/`LockFileEx` (`vault.lock`), removes `<ref>`, mints fresh `DEK'`, `key_epoch++`, **preserves `kdf.salt` (so running daemon's `KEK` stays valid `L1`!) and preserves `fp_hmac_key` (so surviving cards' `instrument_fp`s stay stable `S1`!)**, atomically replaces `payvault.enc`, sends IPC `reload` to running daemon (which reloads `DEK'`/`metaIndex`, zeroes `<ref>`'s RAM CVV, unregisters PANs), and logs `{ts_utc, event: "delete", ref, old_instrument_fp, new_key_epoch}` to `vault_audit.jsonl` (`0600`).
- **Owner Verification Proof (Live Vault):**
  1. `slot-sniper vault list` no longer shows `<ref>`,
  2. `slot-sniper vault verify-absent <ref>` exits `0` (`ABSENT`, confirming `ErrPaymentRefNotFound` & incremented `key_epoch`),
  3. `vault_audit.jsonl` shows timestamped `delete` entry with `old_instrument_fp`.
- **Honest Snapshot/SSD Shredding Statement (`S2`):** `vault delete` removes the card from the **live** `payvault.enc` only — it does **NOT** shred older copies of `payvault.enc` sitting in WSL2 `ext4.vhdx` blocks, Windows VSS shadow copies, or backups that can still be decrypted with the same passphrase (or Windows DPAPI credential). **Compromise-driven deletion requires:** (1) freeze/cancel card at bank issuer, (2) `vault delete <ref>` **AND `vault passwd`** (rotates `kdf.salt` + `KEK`, or rotates Windows DPAPI `epoch_secret`), and (3) expiring/purging old disk snapshots!

### 6.4 Doctor, Audit & Locked-Vault `LOUD` Readiness Alerting (`S8`, `S10`, `C3`)
- `slot-sniper vault list` (requires unlocked daemon or passphrase prompt because metadata is encrypted `S6`/`L2`!): prints `{ref, account_ids, brand, last4, instrument_fp, persisted_cvv, cvv_armed, cvv_expires_utc, remaining_uses, created_utc, last_used_utc (from vault_audit.jsonl), bound_envelopes}` — **NEVER prints PAN, expiry, CVV, or cardholder name**.
- `slot-sniper vault doctor --exec-config <exec.toml> [--policy <policy.toml>]`:
  - Checks `payment_vault_dir` (`0700`, real dir, not symlink, outside `work_dir`, not under `/mnt/` Windows mounts),
  - Checks `payvault.enc` (`0600` / protected user-only DACL, valid header magic/version, `key_epoch`), `daemon.lock`, `unlock.sock` (`0600`),
  - Checks `RLIMIT_MEMLOCK` (`FAIL` on Linux if insufficient for locked `mmap` pages `S10`), `PR_SET_DUMPABLE`, and **surfaces BitLocker prerequisite checklist (`C3` — `FAIL`/hard gate unless confirmed ON on `C:`!)**,
  - Warns if any `SLOT_SNIPER_SECRET_PAY_*` env var is present or any vault entry has `persisted_cvv = true`,
  - Cross-checks every `vault_inject` `SpendEnvelope` in `policy.toml`: verifies `ref` exists, `AccountID` matches, mandatory `ExpectedInstrumentFP` matches, `FrictionlessVerifiedAtUTC` is set (`S19`), `AllowedPaymentOrigins` has zero wildcards and is a subset of compiled `ProvenanceFixtureVerified` specs, and `LocalMaxTxByCurrency[envelope.Currency]` is configured (`S5`).
- **Proactive Locked-Vault `LOUD` Alerting (`S8`):**
  - Executor heartbeat reports per-envelope readiness booleans `{envelope_id -> ready | vault_locked | cvv_unarmed | cvv_expiring_soon | local_uses_exhausted}` (zero card metadata!).
  - Coordinator watchdog fires an immediate **`LOUD` outbox alert (`dedupe_key = "vault_not_ready:" + envelope_id + ":" + reason`)** whenever ANY enabled, unexpired `vault_inject` envelope transitions to not-ready (e.g., after a Windows Update reboot, `vault lock`, CVV expiry, or `max_uses` hit) plus a daily preflight reminder — guaranteeing zero silent drop-time surprises!

### 6.5 What agent (`agent_ctl`) Can See — Explicit Boundary Decision
- **Visible to agent** (inside existing 4-op read-only ceiling, zero new ops): `envelope_enabled`, remaining cap, and non-secret readiness enum `payment_vault_status: "ready" | "locked" | "cvv_unarmed" | "uses_exhausted"` (so agent can relay/highlight readiness alerts to Owner!).
- **Invisible & unreachable to agent:** `vault` CLI/IPC, `ref:pay.*` strings, `last4`, `brand`, `instrument_fp`, `ConsumePaymentPermit`, `BindPaymentPermit`, and `/approve/envelopes/*`.

---

## 7. Consistency Audit Against `docs/TAP_APPROVE.md` Track B (Flagged Deltas — Zero Silent Divergence)

Reading `docs/TAP_APPROVE.md` Track B (`§2.2`–`§2.7`, `T9.1`–`T9.4`) verbatim confirms full compatibility and establishes **5 concrete alignment deltas** (updated in v2 for `S4`, `S8`, `S13`, `S19`, `C2`, `L2`) to fold into Track B (`T9.1`–`T9.3`) before Track B is implemented:

| # | Track B v1 (`docs/TAP_APPROVE.md`) | Gap / Inconsistency Found | Required Alignment Delta (Fold Into `T9.1`–`T9.3`) |
|---|---|---|---|
| **D1** | `SpendEnvelope` (`TAP_APPROVE.md §2.7`) carries `PaymentMethodRef SecretRef` (`omitempty`), but has no `payment_method_mode`, `allowed_payment_origins`, mandatory `expected_instrument_fp`, or `frictionless_verified_at_utc`. | Decision 4, `L2`, and `S19` require exact origin binding, rollback-defeating mandatory FP pinning, explicit Tier 0 distinction, and per-(provider, card) frictionless verification. | Add to `domain.SpendEnvelope` in `T9.1`: `PaymentMethodMode` (`"saved_card"` default \| `"vault_inject"`), `AllowedPaymentOrigins []string` (exact, zero wildcards, required non-empty when `vault_inject`), **`ExpectedInstrumentFP string` (MANDATORY non-empty `payfp:...` when `vault_inject` `L2`!)**, `FrictionlessVerifiedAtUTC time.Time` (required non-zero when `vault_inject` `S19`!). In `ClassifyDiff`: narrowing origins or `vault_inject → saved_card` = `IsTightening`; widening origins, `saved_card → vault_inject`, or changing `PaymentMethodRef`/`ExpectedInstrumentFP` = `IsLoosening`. |
| **D2** | `PaymentPermitBinding` (`TAP_APPROVE.md §2.7`) omits `AccountID`, `PaymentMethodRef`, `AllowedPaymentOrigins`, `ExpectedInstrumentFP`, `AllowedPhases`, and `ExpiresAt`. | Resolve-after-permit, multi-phase PSP (`S4`), `120s` TTL (`S13`), rollback pin (`L2`), and cross-account hijack defense (`C2`) require these bound in the permit! | Add `AccountID`, `PaymentMethodRef`, `AllowedPaymentOrigins`, `ExpectedInstrumentFP`, `AllowedPhases`, and `ExpiresAt` (`ConsumedAt + 120s`) to `domain.ConsumedPaymentPermit` and `payment_permits` in `0002_spend_envelope.sql` (`T9.2`/`T9.3`). |
| **D3** | `ExecutorSpec` has no flag separating trusted workstation executors from cloud VM executors for local PAN storage; watchdog has no `vault_not_ready` alert. | Cloud VMs must NEVER receive `vault_inject` permits (§1.2); active envelopes losing vault readiness must `LOUD`-alert (`S8`). | Add `ExecutorSpec.AllowPaymentVault bool` (default `false`; `false→true` = `IsLoosening`, `true→false` = `IsTightening`) in `T9.1`; coordinator `ConsumePaymentPermit` rejects `vault_inject` unless `AllowPaymentVault == true`; add `vault_not_ready:<env>:<reason>` `LOUD` watchdog alert in `T9.2`/`T10.5`. |
| **D4** | `spend_ledger` / `audit_log` omits `payment_method_ref` + keyed `instrument_fp`. | Decision 2/6 requires keyed-HMAC audit trail recording which instrument paid. | Add nullable `payment_method_ref TEXT` and `instrument_fp TEXT` columns to `spend_ledger` (`0002_spend_envelope.sql`) and include them in `spend_completed` `audit_log.meta_json`. |
| **D5** | `execnode.Assemble` (`assemble.go:164,175`) passes `nil` redactor; `cdp.go` doesn't scrub `cmd.Env`; `WatchSpec.SecretRef` doesn't block `ref:pay.*`. | Verified production redactor bug + child-env secret leak (`C1`) + ref namespace collision. | **Redactor wiring + `cmd.Env` scrub extracted to standalone `T10.0` (ready now, ~60 prod LOC)!** `ref:pay.*` segregation lands in `T10.1`. |

---

## 8. Decision 7: Executor-Ready Build Plan (`T10.0` Immediate Bugfix + Track C `T10.1`–`T10.5`)

### 8.1 Sequencing vs Track B (`T9.1`–`T9.4`) & design Gate Decision (`CT4`, `CT5`, `S17`)

**design Adjudicated Sequencing Verdict:**
1. **Immediate Standalone Bugfix — `T10.0` (~60 prod / ~90 test LOC, ZERO deps on Track B or Track C):**
   - Fixes the verified production nil-`*obs.Redactor` wiring bug in `internal/cli/exec.go:53` & `internal/execnode/assemble.go:164,175` AND scrubs `cmd.Env` in `internal/driver/cdp/cdp.go:310-312` (`C1`, stripping `SLOT_SNIPER_SECRET_*`, `TS_AUTHKEY`, `SSLKEYLOGFILE` from child Chromium).
   - Ready to implement immediately in a single tiny PR — protects today's login secrets and session cookies regardless of whether Track C is ever built!
2. **Gate #0 (Before Building Track C `T10.1`–`T10.5`, ~5.9k–7.2k Total LOC — `CT5`):**
   - **Hold ALL of `T10.2`–`T10.5` strictly behind the first real `ProvenanceFixtureVerified` paid checkout capture!** Reason (Spike Lessons #3 & #14): we have zero captured paid checkouts today. Capturing 1 real checkout first proves (a) whether Tier 0 saved cards already eliminate local PAN storage for the target provider, (b) exact multi-phase PSP endpoints (`tokenize` → `confirm` + 3DS2 frictionless `S4`), and (c) exact DOM controls (`<select>` expiry, split PAN, `<div>` SPA forms `S14`) before writing ~3.5k+ LOC of CDP/fakesite code.
   - **Default recommendation for `T10.1` (`internal/payvault` core):** **Also hold behind Gate #0** (confirm at least ONE target provider lacks Tier 0 saved card!). *Optional early exception:* ONLY if Owner confirms an active non-saved-card target provider before capture AND explicitly approves starting `T10.1`, `T10.1` is DOM-independent pure crypto/storage infrastructure and safe to land ahead of capture — `T10.2`–`T10.5` remain strictly gated behind capture!
   - **Hard Live-Checkout Gate (before `T10.5` or any live paid run):** Track A live on phone + `ss-exec-1` non-ephemeral re-enrollment + Track B (`T9.1`–`T9.4` + Deltas `D1`–`D4`) green under `linux/amd64 -race` + 1st `ProvenanceFixtureVerified` paid checkout + **BitLocker confirmed ON on `workstation` `C:` (`C3`)** + owner sign-off on §11!

```text
NOW (Independent Bugfix)           Track B (SpendEnvelope)                 Track C (Payment Secrets — Gated on Gate #0)
────────────────────────           ───────────────────────                 ────────────────────────────────────────────
T10.0 (Redactor wiring +           [Gate: Track A live +                   [GATE #0: 1st real paid checkout capture
       cdp cmd.Env scrub;           exec non-ephemeral +                    confirms non-saved-card need + reveals
       ~60 prod / ~90 test]         1st checkout fixture]                   real PSP phases & DOM controls;
                                           │                                BitLocker ON on workstation C:]
                                           ▼                                       │
                                   T9.1 (+ D1, D3)                                 ▼
                                           │                               T10.1 (Domain PaymentVault/Proof +
                                           ▼                                      obs.RegisterPAN + internal/payvault)
                                   T9.2 (0002 + D2, D4)                            │
                                           │                                       ▼
                                           ▼                               T10.2 (Gate Multi-Phase + Exact-Origin +
                                   T9.3 (Gate/Engine/RPC)                         CDP InputPaymentField + Incognito tmpfs)
                                           │                                       │
                                           ▼                                       ▼
                                   T9.4 (Tap-UI ask_spend                  T10.3 (Fakesite Multi-Phase Payment &
                                         + kill-switch)                           Fault Test Suite — loopback only)
                                           │                                       │
                                           │                                       ▼
                                           │                               T10.4 (Local Vault CLI + Hardened IPC +
                                           │                                      Vault Doctor w/ BitLocker/mlock)
                                           └──────────────────┬────────────────────┘
                                                              ▼
                                                     T10.5 (Execnode/Engine E2E Wiring +
                                                            Session Transfer + LOUD Alerting)
```

### 8.2 Per-Unit Concrete Executor Instructions

---

#### Unit `T10.0` — Standalone Immediate Bugfix: Shared `*obs.Redactor` Wiring & Chromium `cmd.Env` Scrubbing (`CT4`, `C1`)
- **Depends on:** None (can land immediately on `HEAD`; zero schema/RPC/Track-B/Track-C deps).
- **Files to edit:**
  - `internal/cli/exec.go`, `internal/cli/cli.go`, `internal/execnode/assemble.go`: construct a single `redactor := obs.NewRedactor()` in `cli/exec.go`, pass it to `obs.NewLogger(stderr, slog.LevelInfo, redactor)` AND to `execnode.Assemble(..., redactor)`, wiring it into `driver.NewEnvSecretResolver(redactor)` and `driver.NewSessionStore(..., redactor)` (replacing both `nil`s at `assemble.go:164,175`).
  - `internal/driver/cdp/cdp.go`: inside `ModifyCmdFunc` (`cdp.go:310-312`), filter `cmd.Env` to a minimal allowlist (`PATH`, `HOME`, `USER`, `LOGNAME`, `TMPDIR`, `TEMP`, `TMP`, `LOCALAPPDATA`, `USERPROFILE`, `SYSTEMROOT`, `XDG_RUNTIME_DIR`, `DISPLAY`, `WAYLAND_DISPLAY`, `DBUS_SESSION_BUS_ADDRESS`, `LANG`, `LC_*`, `TZ`) — explicitly stripping `SLOT_SNIPER_SECRET_*`, `TS_AUTHKEY`, `SSLKEYLOGFILE`, and proxy/credential env vars.
- **Exact Tests (`T10.0`):**
  - `TestExecAssembleSharesRedactorAcrossLoggerSessionAndSecretResolver` (resolved secret & saved cookie value scrubbed from `slog` output).
  - `TestCDPModifyCmdScrubsSecretAndSSLKeylogEnvVars` (verifies `SLOT_SNIPER_SECRET_MAIN`, `TS_AUTHKEY`, `SSLKEYLOGFILE` stripped while `PATH`/`HOME`/`TMPDIR` preserved).

---

#### Unit `T10.1` — Domain Payment Interfaces (`S3`/`S16`), `obs.RegisterPAN` & `internal/payvault` Core (`S1`/`S6`/`S10`/`S20`/`L1`–`L5`/`CT1`)
- **Depends on:** Gate #0 (or explicit owner sign-off to pre-build crypto core ahead of capture) + `T10.0`.
- **Dependencies (`go.mod`):** Promote already-present `golang.org/x/crypto` (`argon2`, `chacha20poly1305`, `hkdf`) and `golang.org/x/term` from indirect to direct (**0 new external modules in `go.sum`**).
- **Exact Import-Cycle-Free Interfaces in `internal/domain/payment_secret.go` (`S3`, `S16`, `C2`, `S20`):**
  ```go
  package domain

  import (
      "context"
      "log/slog"
      "time"
  )

  const PaymentSecretRefPrefix = "ref:pay."
  func IsPaymentSecretRef(r SecretRef) bool

  type PaymentFieldKind string // closed safety enum in archtest
  type PaymentMethodMode string // "saved_card" | "vault_inject" (closed safety enum in archtest)
  type PaymentPhase string // "tokenize" | "confirm" (closed safety enum in archtest)

  // SecretBytes prevents accidental string/JSON/slog leakage (S20).
  // Caller MUST NOT retain slices returned by Bytes() and MUST call defer Zero().
  type SecretBytes struct { buf []byte }
  func (s *SecretBytes) Bytes() []byte
  func (s *SecretBytes) Zero() // clear(s.buf); runtime.KeepAlive(s.buf); s.buf = nil
  func (s *SecretBytes) String() string          { return "[REDACTED]" }
  func (s *SecretBytes) GoString() string        { return "[REDACTED]" }
  func (s *SecretBytes) LogValue() slog.Value    { return slog.StringValue("[REDACTED]") }
  func (s *SecretBytes) MarshalJSON() ([]byte, error) // ErrSecretMarshalForbidden
  func (s *SecretBytes) MarshalText() ([]byte, error) // ErrSecretMarshalForbidden

  // PaymentPermitProof is the read-only permit view implemented by driver.PaymentPermitBinding.
  // Living in domain breaks the payvault -> driver import cycle cleanly under archtest (S3)!
  type PaymentPermitProof interface {
      PermitID() string
      RunID() string
      AccountID() string
      EnvelopeID() string
      PaymentMethodRef() SecretRef
      ExpectedInstrumentFP() string
      Currency() string
      MaxAmountMinor() int64
      ExpiresAt() time.Time
      IsActive(now time.Time) bool // !Consumed() && now.Before(ExpiresAt())
  }

  // PaymentVault is implemented by internal/payvault.Vault and consumed by driver/cdp.
  // Never passed to agent.ToolProxy (structural Go type wall).
  type PaymentVault interface {
      // CheckReady inspects ONLY the daemon's authenticated in-memory metadata index
      // (loaded at unlock — zero per-checkout PAN/CVV decryption, L2/L4/C2/S5).
      CheckReady(ref SecretRef, accountID, currency string, amountMinor int64, needCVV bool, expectedFP string, now time.Time) error

      // ResolveField decrypts ONE typed field strictly for an active PaymentPermitProof,
      // decrements local max_uses once per PermitID, re-verifies ExpectedInstrumentFP
      // atomically under vault lock (L4), and registers PAN variants with *obs.Redactor.
      ResolveField(ctx context.Context, proof PaymentPermitProof, field PaymentFieldKind) (*SecretBytes, error)
  }
  ```
- **Files to edit:**
  - `internal/domain/payment_secret.go` (above types + `Validate()` + `IsPaymentSecretRef`).
  - `internal/domain/policy_types.go`: `WatchSpec.Validate()` rejects `domain.IsPaymentSecretRef(w.SecretRef)`.
  - `internal/obs/redact.go`: add payment sensitive key parts (`pan`, `cardnumber`, `ccnumber`, `cvv`, `cvc`, `csc`, `ccv`, `securitycode`, `cardholder`, `expiry`, `expiration`), `RegisterPAN(pan []byte) []string` (returns registered forms so `SanitizeAfterPayment` can pass them to `UnregisterSecrets` `S11`!), and `UnregisterSecrets(vals ...string)`.
  - `internal/driver/secrets.go`: `EnvSecretResolver.Resolve` returns `ErrPaymentSecretRefForbidden` on `ref:pay.*`.
  - `internal/archtest/arch_test.go`:
    - Add `"slot-sniper/internal/payvault": {"slot-sniper/internal/domain", "slot-sniper/internal/obs"}` (strictly NO `driver`, `store`, `coord`, `rpc`, `agent`, `engine`!).
    - Add `"slot-sniper/internal/payvault"` to `internal/execnode` and `internal/cli` allowlists only.
    - Add `"PaymentFieldKind"`, `"PaymentMethodMode"`, `"PaymentPhase"` to `safetyEnumTypes`.
- **Files to create (`internal/payvault/`, 2 backends ONLY — `dpapi-wsl` cut per `CT1`!):**
  - `internal/payvault/format.go`: exact v1 JSON envelope schema (§1.3, `S6`), `frameParts` uint32be length-prefixed framing (`L5`), Argon2id `m=256 MiB, t=3, p=4` (`S10`), immutable `kdf.salt` across ordinary add/delete/rotate (`L1`), stable `fp_hmac_key` inside `encrypted_meta_index` (`S1`/`L2`), opaque `ErrVaultUnlockFailed` on AEAD errors (`S6`).
  - `internal/payvault/vault.go`: `Vault` implementing `domain.PaymentVault`, `flock`/`LockFileEx` (`vault.lock`) serialization (`L1`), local `AccountID` + `LocalMaxTxByCurrency` (`S5`) + per-unlock/arm `max_uses` & cumulative spend counter (`C2`), pre-permit `(ExpYear, ExpMonth)` `+36h` grace validation (`L4`), atomic `ExpectedInstrumentFP` re-check inside `ResolveField` (`L4`), append-only `vault_audit.jsonl` (`0600`) recording `last_used_utc` (`L1`).
  - `internal/payvault/lockedmem_unix.go` / `lockedmem_windows.go`: dedicated off-heap page-aligned `unix.Mmap(..., MAP_PRIVATE|MAP_ANONYMOUS)` + `unix.Mlock` (Windows: `VirtualAlloc` + `VirtualLock`) arena holding `KEK` + fixed RAM-CVV slots (`L3`); `PurgeCVV` zeroes slot in-place without calling `Munlock`; `Lock()` zeroes whole arena + `Munmap`/`VirtualFree`; `RLIMIT_CORE=0` + `PR_SET_DUMPABLE=0` on Unix.
  - `internal/payvault/perm_unix.go` / `perm_windows.go`: `0700`/`0600` + symlink refusal on Unix; protected user-only DACL (`advapi32.dll`) + native Windows DPAPI (`crypt32.dll`, `CRYPTPROTECT_UI_FORBIDDEN`) + rotated external `epoch_secret` (`L2`) on Windows.
- **Exact Tests (`T10.1`):**
  - `TestVaultDeleteRefAPreservesRefBFingerprint` (`S1` regression test!).
  - `TestVaultDeleteOrRotatePreservesRunningDaemonKEKAndReloadsLive` (`L1` regression test — separate writer updates `payvault.enc` while daemon keeps cached `KEK` and reloads `DEK'` + `metaIndex` cleanly!).
  - `TestVaultFormatV1RejectsTamperedMetadataAndCrossSlotSwapAndUnifiesAuthError` (`S6`, `L2`).
  - `TestVaultOffHeapLockedArenaPurgeCVVLeavesKEKLocked` (`L3` — verifies `PurgeCVV` zeroes slot without calling `Munlock`).
  - `TestVaultCheckReadyExpiryMonthTimezoneGraceAndAtomicFPCheck` (`L4`).
  - `TestVaultLocalMaxUsesAndCurrencyCapAndAccountIDBinding` (`C2`, `S5` — second permit after `max_uses=1` rejected; missing currency fails closed; mismatched `AccountID` rejected).
  - `TestVaultRAMCVVSessionBoundAndZeroedOnLockOrTTL` (`CT3` — verifies zero CVV bytes on disk + session lifetime + optional `--ttl` expiry).
  - `TestSecretBytesLogValuerAndRedactorPANLifecycleAndEnvRefusal` (`S11`, `S20`).
  - `TestArchImportAllowlistAndSafetyEnumsAllSixContexts` (`S3` — proves zero import cycle across all 6 GOOS/GOARCH/tags contexts!).

---

#### Unit `T10.2` — `driver.PolicyGate` Multi-Phase Exact-Origin Permit + `cdp.Browser.InputPaymentField` + Ephemeral `--incognito` `tmpfs` Checkout (`S4`/`S5`/`S13`/`S14`/`S15`/`S16`/`C1`/`C4`/`C6`)
- **Depends on:** Gate #0 (1st real paid checkout capture!) + `T10.1`.
- **Files to edit / create:**
  - `internal/driver/payment_descriptor.go`: `PaymentInputControl` (`input` | `select`) and `PaymentFieldDescriptor` (`S14`, `S16`).
  - `internal/driver/gate.go`:
    - `ActionPaymentInject ActionKind = "payment_inject"`, `ActionIntent` fields `TopOrigin`, `PaymentField`, `PaymentPhase`.
    - `PaymentPermitBinding` implementing `domain.PaymentPermitProof` (`PermitID`, `RunID`, `AccountID`, `EnvelopeID`, `PaymentMethodRef`, `AllowedPaymentOrigins`, `ExpectedInstrumentFP`, `Currency`, `MaxAmountMinor`, `AllowedPhases`, `ExpiresAt`, monotonic phase state `phaseMask` + `confirmSent` + `consumed` guarded by `PolicyGate.mu`).
    - `BindPaymentPermit` / `ClearPaymentPermit` (refused by `NewAgentPolicyGate` with `ErrPaymentBindingRefused`).
    - Exact-origin parser `parseExactOrigin` (zero `*` wildcards!).
    - Multi-phase `CheckNetwork` for `IsPayment: true` rules (`S4`, `S5`): verifies `ctx.Err()==nil`, `now < ExpiresAt` (`120s` TTL `S13`), exact origin/endpoint rule, and monotonic phase (`tokenize <= 1` before `confirm`; `confirm <= 1` permanently sets `consumed = true`). Honest comment: `CheckNetwork` enforces endpoint/origin/phase/single-use ONLY, not HTTP body amount (`S5`).
  - `internal/driver/cdp/payment.go` (+ minimal hooks in `cdp.go`, `fetch_gate.go`, `sidecar.go`):
    - `Options.EphemeralPaymentProfile bool` (`C1`): sets `--incognito`, disables autofill/cache, creates `0700` `ProfileDir` on `tmpfs` (`/run/user/$UID` or `/dev/shm` on Linux; owner-DACL `%TEMP%` on Windows), NEVER under `WorkDir`.
    - `paymentTainted atomic.Bool`, `IsPaymentTainted()`, `AssertNotPaymentTainted() error`, **`SaveSession` hard-refuses `ErrPaymentSurfaceTainted` when `paymentTainted == true` (`C6`)**, `SanitizeAfterPayment(ctx, redactor, panForms)` (DOM clear → `about:blank` → close/reap process → `os.RemoveAll(ephemeralProfileDir)` `C1` → `redactor.UnregisterSecrets(panForms)` `S11`).
    - `cdp.Browser.InputSecret` rejects `ref:pay.*` (`ErrUseInputPaymentField`).
    - `cdp.Browser.InputPaymentField(ctx, desc driver.PaymentFieldDescriptor, permit domain.PaymentPermitProof, vault domain.PaymentVault) ([]string, error)`: enforces all 8 barriers (§2.3), including `<select>` expiry (`S14`), in-frame `blur`/`focusout` focus-steal trap + chunked re-check (`C4`), and length-only readback (`S15`).
    - `sidecar.go`: zero raw WebSocket `[]byte` payload slice immediately after `json.Unmarshal` (`C1`).
  - `internal/agent/harness.go`, `internal/execnode/toolproxy.go`, `internal/store/budgets_cache.go`: refuse `ref:pay.*` and structural `IsPayment` endpoints in `AgentStepRequest`, `ToolProxy`, and `CompileRecipe`.
- **Exact Tests (`T10.2`, pure unit):**
  - `TestPolicyGateExactPaymentOriginRejectsWildcardsSubdomainsAndWrongPort`
  - `TestPolicyGateMultiPhasePermitTokenizeThenConfirmAndRejectsOutOfOrderOrRepeat` (`S4`, `-race`)
  - `TestPolicyGatePermitExpiresAt120sAndClearLinearization` (`S13`, `-race`)
  - `TestAgentGateToolProxyAndCompileRecipeRefusePaymentPermitsAndPayRefs`
  - `TestBrowserSaveSessionHardRefusesWhenPaymentTainted` (`C6`)

---

#### Unit `T10.3` — Fakesite Multi-Phase Payment & Fault Test Suite (Loopback-Only, Fake Test PANs Only)
- **Depends on:** `T10.2`.
- **Files to create / edit:**
  - `internal/testutil/fakesite/payment.go`: loopback-only programmable fake checkout fixtures (using ONLY labeled fake test PAN `4242424242424242`, `RequestLog` records method+path only — never bodies!):
    - Clean single-phase merchant checkout (`<input>` + `<select>` expiry `S14`),
    - Clean 2-phase hosted-field PSP iframe (`POST /payment/tokenize` on `paymentTS` → `POST /checkout/confirm` on main origin `S4`),
    - 3DS2 challenge ACS redirect trap (`302` / `challenge_url` to unallowlisted third origin `acsTS` `S4`),
    - Wrong-host iframe, wildcard/alternate-port trap, mid-injection iframe swap (`frame_swap_on_focus`), submit redirect to `/forbidden-third-party`,
    - Wrong field types (`search`, `textarea`, `file`, `hidden`, mismatched `autocomplete`), form-action hijack,
    - **Focus-stealing trap (`C4`)**: `keydown` on digit 1 calls `decoyInput.focus()` without navigating,
    - **Truncating input trap (`S15`)**: `maxlength="12"` silently drops digits 13–16,
    - **Ambiguous timeout on confirm (`PaymentFixtureAmbiguousTimeout`)** composable with `SetReadModelLag`.
  - `internal/driver/cdp/payment_fakesite_test.go` (unit + `//go:build browser` real Chromium fakesite tests):
    1. `TestFakesitePaymentOriginBinding` (clean top-frame & cross-origin iframe pass; wrong host, wildcard/alt-port, mid-injection iframe swap, submit redirect, and unallowlisted 3DS ACS redirect ALL fail closed with 0 hits to trap/ACS origins).
    2. `TestFakesitePaymentFieldControlsFocusStealAndLengthReadback` (`<select>` expiry passes `S14`; `search`/`textarea`/`file`/`hidden`/wrong `autocomplete`/form-action hijack rejected; mid-keystroke focus-steal trap aborts & sanitizes with 0 submit hits `C4`; `maxlength` truncating input caught by length-only readback before submit `S15`).
    3. `TestFakesitePaymentRedactionZeroLeak` (`S18`-hardened: asserts raw/spaced/dashed fake PAN `4242424242424242` appear 0 times anywhere in logs/journal/errors, decodes every JSON log line to assert every payment-keyed attribute is `"[REDACTED]"` and no message/string attribute carries the fake CVV, AND asserts PAN is unregistered from `Redactor` after `SanitizeAfterPayment` `S11`).
    4. `TestFakesitePaymentMultiPhasePermitAndResolveAfterPermitAndMidExpiry` (`S4`, `S13`: spy vault proves `ResolveFieldCalls == 0` on denied/missing/expired permit; valid 2-phase permit allows `<=1` tokenize + `<=1` confirm then denies repeat; mid-injection `120s` permit expiry aborts pre-confirm and sanitizes!).
    5. `TestFakesitePaymentAgentGateAndToolProxyRefusal` (agent gate & `ToolProxy` fail closed with `ResolveFieldCalls == 0` and 0 hits to payment endpoints).
    6. `TestFakesitePaymentObservationExclusionSaveSessionRefusalAndProfileRemoval` (`C1`, `C6`: `IsPaymentTainted()==true` refuses `AssertNotPaymentTainted()` and `SaveSession()`; after `SanitizeAfterPayment`, `os.Stat(ephemeralProfileDir)` returns `ErrNotExist`!).
    7. `TestFakesitePaymentAmbiguousTimeoutNoRetryWithFilledFields` (`PaymentFixtureAmbiguousTimeout` + `SetReadModelLag(1)`: immediate teardown + profile removal, exactly 1 confirm POST in `RequestLog`, `VerifyReadBack` reconciles truthful order; persistent lag → `needs_human` + `expired_assumed_full` + zero retry).

---

#### Unit `T10.4` — Local Provisioning CLI (No `vault import`), Hardened Local IPC & Vault Doctor (`S9`/`S10`/`C2`/`C3`/`C5`/`CT2`)
- **Depends on:** `T10.1`.
- **Files to edit / create:**
  - `internal/config/config.go` & `validate.go`:
    ```go
    type PaymentVaultConfig struct {
        Enabled              bool             `toml:"enabled"`                            // default false
        Dir                  string           `toml:"dir,omitempty"`                      // REQUIRED outside WorkDir
        Backend              string           `toml:"backend,omitempty"`                  // "passphrase" (default) | "dpapi" (windows only)
        LocalMaxTxByCurrency map[string]int64 `toml:"local_max_tx_by_currency,omitempty"` // REQUIRED non-empty when Enabled (S5!)
        DefaultMaxUses       int              `toml:"default_max_uses,omitempty"`         // default 1 (C2!)
        RequireMlock         bool             `toml:"require_mlock"`                      // default true on Linux (S10)
    }
    ```
  - `internal/payvault/ipc_unix.go` / `ipc_windows.go`: `flock`-pinned `daemon.lock` + `0600` `unlock.sock` + `SO_PEERCRED` UID & `/proc/<pid>/exe` check (`S9`, `C5`); Windows `FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS` + server-SID check (`C5`); max 1 in-flight `unlock` + `4 KiB` frame cap + buffer zeroing + exponential backoff (`S10`, `C5`); `reload` RPC (`L1`).
  - `internal/cli/vault.go` & `internal/cli/cli.go`: expand `rejectCredentialArgv` (`--pan`, `--cvv`, `--cvc`, `--csc`, `--card`, `--card-number`, `--expiry`, `--passphrase`, `--pin`); implement `slot-sniper vault <init|add|rotate|delete|destroy|passwd|rekey|list|verify-absent|unlock|lock|arm-cvv|purge-cvv|doctor>` (NO `import` subcommand `CT2`!).
- **Exact Tests (`T10.4`):**
  - `TestRejectCredentialArgvBlocksPaymentFlags`
  - `TestVaultCLILifecycleAddListDeleteVerifyAbsentPasswdAndAuditNoPAN`
  - `TestVaultIPCFlockPreventsSquattingAndSerializesUnlockWithBackoff` (`S9`, `C5`)
  - `TestExecConfigPaymentVaultRequiresCurrencyMapAndOutsideWorkDirAndValidBackend` (`S5`, `CT1`)
  - `TestVaultDoctorChecksPermsMlockBitLockerReminderOriginsAndPersistedCVV` (`S10`, `C3`)

---

#### Unit `T10.5` — End-to-End `execnode` / `engine` Checkout Wiring, Session Handoff & `LOUD` Readiness Alerting (`S7`/`S8`/`S19`/`C2`)
- **Depends on:** Track B (`T9.1`–`T9.4` + Deltas `D1`–`D4`) + `T10.1`–`T10.4` + Gate #0 (1st `ProvenanceFixtureVerified` paid checkout) + BitLocker ON on `workstation` `C:`.
- **Files to edit:**
  - `internal/execnode/assemble.go`, `node.go`, `step_adapter.go`: wire `payvault.Vault` ONLY into deterministic `stepAdapter` (never `toolProxyAdapter`); implement pre-checkout watch-to-ephemeral-checkout merchant cookie handoff (`S7`); execute §4.2 Steps 1–9; report per-envelope readiness booleans (`ready | vault_locked | cvv_unarmed | cvv_expiring_soon | local_uses_exhausted`) on executor heartbeat (`S8`).
  - `internal/engine/engine.go`, `ladder.go`: enforce deterministic-only payment steps, refuse AI captcha/`RelayHarness` while `paymentTainted`, wire ambiguous-timeout teardown + `VerifyReadBack` + `expired_assumed_full` / `needs_human` + `LOUD` alert.
  - `internal/watchdog/watchdog.go`: emit `LOUD` outbox alert (`vault_not_ready:<envelope_id>:<reason>`) whenever an active `vault_inject` envelope loses vault readiness (`S8`).
- **Exact Tests (`T10.5`, end-to-end `faketsnet` + `fakesite` + real SQLite under `linux/amd64 -race`):**
  1. Happy-path zero-tap 2-phase PSP `vault_inject` inside envelope → verified receipt with `instrument_fp`, zero PAN/CVV in SQLite/logs/journal/outbox, ephemeral profile deleted.
  2. Kill-switch pre-permit → `ResolveFieldCalls == 0`, ¥0 spent.
  3. Vault locked / RAM-CVV expired / `max_uses` hit → pre-permit fail-closed `GatePayment` + **`LOUD` `vault_not_ready` alert fires (`S8`)**, permit NOT burned, ¥0 spent.
  4. Compromised-coordinator simulation: 2nd back-to-back permit after `max_uses=1` OR mismatched `AccountID` → rejected locally in `payvault` (`C2`)!
  5. Cloud executor (`AllowPaymentVault = false`) → coordinator refuses `ConsumePaymentPermit`, ¥0 spent.
  6. `agent_ctl` (`agent`) sees aggregate `payment_vault_status` only — zero `ref:pay.*`/`last4`/`instrument_fp`; `403` on all spend/envelope ops.

### 8.3 Verification Commands (When Units Are Implemented)
```bash
# Cross-platform build & architecture DAG + safety-enum check (all 6 GOOS/GOARCH/tags contexts):
GOTOOLCHAIN=local go test -v -count=1 ./internal/archtest/...

# Standalone T10.0 bugfix verification:
GOTOOLCHAIN=local go test -v -count=1 ./internal/cli/... ./internal/execnode/... ./internal/driver/cdp/...

# Full Track C unit suites:
GOTOOLCHAIN=local go vet ./internal/domain/... ./internal/obs/... ./internal/payvault/... ./internal/driver/... ./internal/agent/... ./internal/execnode/... ./internal/cli/... ./internal/testutil/fakesite/...
GOTOOLCHAIN=local go test -v -count=1 ./internal/domain/... ./internal/obs/... ./internal/payvault/... ./internal/driver/... ./internal/agent/... ./internal/testutil/fakesite/... ./internal/cli/...

# Mandatory race detector gate (linux/amd64 host):
GOTOOLCHAIN=local go test -race -count=1 ./internal/payvault/... ./internal/driver/... ./internal/execnode/... ./internal/engine/... ./internal/store/... ./internal/e2e/...

# Real-Chromium fakesite browser payment tests (loopback fakesite only):
GOTOOLCHAIN=local go test -tags browser -v -count=1 ./internal/driver/cdp/... -run TestFakesitePayment
```

### 8.4 Honest Revised Build-Size Estimate (LOC by Unit — Adjusted per `S17` & adversarial reviewer Trims)

| Track / Unit | Scope Summary | Prod LOC | Test LOC | Total LOC | Coord SQLite Migration? |
|---|---|---:|---:|---:|---|
| **Standalone `T10.0`** | **Immediate bugfix:** shared `*obs.Redactor` wiring (`cli/exec.go`, `execnode/assemble.go`) + `cdp` `cmd.Env` scrubbing (`CT4`, `C1`) | ~60 | ~90 | ~150 | **No** |
| **Track C — `T10.1`** | `domain` `PaymentVault`/`PaymentPermitProof`/`SecretBytes` (`S3`/`S20`), `obs.RegisterPAN`, `internal/payvault` v1 format (`S6`), off-heap locked pages (`L3`), stable `fp_hmac_key` (`S1`), `flock` (`L1`), `AccountID`/`max_uses`/currency caps (`C2`/`S5`), native Windows DPAPI (`dpapi-wsl` cut `CT1`) | ~680–820 | ~720–860 | ~1,400–1,680 | **No** |
| **Track C — `T10.2`** | `driver.PolicyGate` exact-origin + multi-phase PSP permit (`S4`/`S13`), `cdp.Browser.InputPaymentField` (`<select>` `S14`, `blur`/`focusout` `C4`, length-only readback `S15`), ephemeral `--incognito` `tmpfs` checkout + `os.RemoveAll` (`C1`), `SaveSession` hard refusal (`C6`), `sidecar` zeroing (`C1`), agent/cache refusals | ~740–920 | ~850–1,020 | ~1,590–1,940 | **No** |
| **Track C — `T10.3`** | `fakesite` multi-phase PSP + 3DS ACS + focus-steal + truncating-input + `<select>` + ambiguous-timeout fixtures & all 7 fakesite test classes (`S18`-hardened) | ~280–340 | ~900–1,050 | ~1,180–1,390 | **No** |
| **Track C — `T10.4`** | `ExecConfig.PaymentVault` (per-currency caps `S5`), hardened `flock`+`SO_PEERCRED`+Named-Pipe IPC w/ serialized Argon2id backoff (`S9`/`C5`), `vault` CLI (`vault import` cut `CT2`) + `vault doctor` (BitLocker + `mlock`) | ~460–560 | ~420–520 | ~880–1,080 | **No** |
| **Track C — `T10.5`** | `execnode`/`engine` E2E checkout wiring + pre-checkout session handoff (`S7`) + `LOUD` locked-vault readiness alerting (`S8`) | ~400–480 | ~500–600 | ~900–1,080 | **No** |
| **Track C Subtotal (`T10.1`–`T10.5`)** | **Gated on Gate #0 (1st real paid checkout confirms non-saved-card need)** | **~2,560–3,120** | **~3,390–4,050** | **~5,950–7,170** | **None (0)** |
| **Track B Deltas (`D1`–`D4`)** | Folded into Track B `T9.1`–`T9.3` (`PaymentMethodMode`, `AllowedPaymentOrigins`, mandatory `ExpectedInstrumentFP`, `FrictionlessVerifiedAtUTC`, `AccountID`, `120s` TTL, `AllowPaymentVault`, `spend_ledger` ref/fp, `vault_not_ready` alert) | ~+110 | ~+110 | ~+220 | Folded into Track B `0002` |

---

## 9. Consolidated Rejected Alternatives (v2 Updated)

| # | Rejected Alternative | Decision | Concrete Reason Rejected |
|---|---|---|---|
| **R1** | **Executor-local env vars (`EnvSecretResolver`) for cards** | Decision 1 | Exposed via `/proc/<pid>/environ`, child-process inheritance, crash dumps/shell history; hard-refused for `ref:pay.*`. |
| **R2** | **Plaintext `0600` file (or raw `0600` KEK next to ciphertext)** | Decision 1 | Plaintext sits in `ext4.vhdx`/VSS/SSD blocks; raw KEK beside ciphertext adds zero confidentiality. |
| **R3** | **WSL2→Windows DPAPI interop (`dpapi-wsl` / `kek_wsl_dpapi.go`)** | Decision 1 (`CT1`) | **Cut in v2:** 3rd backend for one desktop adds `binfmt_misc` fragility while collapsing WSL isolation into Windows user-space (`C3`). Use native `windows/amd64` binary directly if DPAPI unattended reboots are desired. |
| **R4** | **Linux Secret Service (D-Bus), YubiKey/PIV at checkout, direct WSL2 `/dev/tpmrm0`** | Decision 1 | Secret Service fails headless WSL2; YubiKey touch/PIN abandons zero-tap; WSL2 does not expose `/dev/tpmrm0`. |
| **R5** | **Coordinator-held encrypted card blob (X25519)** | Decision 1 | Places card ciphertext into coordinator SQLite/`coord backup`/Pi SD card; requires out-of-band pubkey pinning; unjustified for 1 executor. Deferred unless `>= 3` stateless executors exist. |
| **R6** | **agent Wallet / Link / Shop Pay / Privacy / Stripe Issuing dynamic virtual cards (v1)** | Decision 1 | Consumer wallets demand interactive tap/passkey/3DS; issuing APIs require commercial KYB; consumer virtual apps lack `<1s` non-SCA personal APIs & face JP/KR PG declines. Revival condition stated (§1.1g). |
| **R7** | **Cloud VM executors holding card material** | Decision 1 | Multi-tenant hypervisor/snapshot/VPS exposure; blocked structurally by `ExecutorSpec.AllowPaymentVault = false`. |
| **R8** | **Adding `filippo.io/age` or shelling out to `sops`/`age`** | Decision 1 | Unnecessary new supply-chain dep when `golang.org/x/crypto` + Go stdlib are already in `go.mod`. |
| **R9** | **5 separate `SecretRef`s per envelope in `policy.toml`** | Decision 2 | Split-brain rotation hazard, 5× config noise, breaks Track B single `PaymentMethodRef`. |
| **R10** | **Wildcard `*.domain.com` matching in `secretDomains` for payment refs** | Decision 2 | Subdomain inheritance exposes PAN/CVV to unrelated tenant/marketing hosts. Exact dual-origin match required. |
| **R11** | **Plain `SHA-256(PAN)` for audit logs** | Decision 2 | Brute-forceable in seconds on consumer GPU ($10^7$–$10^9$ space). Replaced by stable-key `HMAC-SHA256` (`payfp:...`). |
| **R12** | **Single-POST payment permit burn (rigid 1-request cap)** | Decision 4 (`S4`) | Breaks real hosted-field PSP checkouts (`tokenize` POST + merchant `confirm` POST). Replaced by ordered multi-phase permit (`tokenize <= 1` → `confirm <= 1`). |
| **R13** | **Per-purchase human CVV prompt; or hard 4h default RAM-CVV cliff** | Decision 3 (`CT3`) | Per-purchase prompt abandons zero-tap; hard 4h default cliff breaks multi-day random-restock watches. Default RAM-CVV binds to `vault unlock` session (capped by envelope expiry) with optional `--ttl`. |
| **R14** | **Resolve-before-permit ordering** | Decision 4 | Materializes PAN/CVV even when permit is denied/killed/expired. Replaced by authenticated in-memory `CheckReady` → `ConsumePaymentPermit` → `ResolveField`. |
| **R15** | **Duplicating full `(provider, ref, origin, currency, cap)` policy tuples in `exec.toml`** | Decision 5 (`S12`/`C2`) | Creates dual-config drift for one owner without stopping N-permit drain. Replaced by compiled-origin intersection + local `AccountID` binding + `LocalMaxTxByCurrency` + local `max_uses` (default `1`)! |
| **R16** | **Plaintext file drop `vault import --file` & QR/phone web provisioning** | Decision 6 (`CT2`) | **Cut in v2:** temp plaintext file contradicts zero-disk-plaintext premise when no-echo TTY `vault add` exists; QR/phone widens network/mobile surface. |
| **R17** | **Building `T10.2`–`T10.5` (~5k+ LOC) before 1st live paid checkout capture** | Decision 7 (`CT5`) | Risks building unused code if Tier 0 saved cards work and freezing wrong DOM/PSP shapes before observing a real checkout (Spike Lessons #3 & #14). Ship only standalone `T10.0` (~150 LOC) now. |
| **R18** | **Exposing `ref:pay.*` / `last4` / `instrument_fp` to agent (`agent_ctl`)** | Decision 6 | Unnecessary metadata exposure on agent VM; readiness enum `payment_vault_status` gives agent everything needed to relay alerts. |

---

## 10. Verification Ledger & Exact Owner/Executor Probes

### 10.1 Verification Ledger (Verified-by-Reading vs Verified-by-Running vs Assumed)

| Claim / Fact | Status | Exact Source / Evidence |
|---|---|---|
| `domain.SecretRef` syntax (`ref:[a-z0-9][a-z0-9._-]{0,63}`), error safety without echoing literals, no pattern-scan barrier (B13) | **Verified by reading** | [internal/domain/secret.go](internal/domain/secret.go#L25-L142) |
| `driver.SecretResolver` & `EnvSecretResolver` register value with `obs.Redactor` before returning | **Verified by reading** | [internal/driver/secrets.go](internal/driver/secrets.go#L14-L89) |
| **BUG VERIFIED (`T10.0`):** `cli/exec.go` allocates private redactor in `newLogger`, `execnode.Assemble` passes `nil` to `NewSessionStore` and `NewEnvSecretResolver`; `cdp.go` `ModifyCmdFunc` does not scrub `cmd.Env` | **Verified by reading** (re-verified by reviewer & adversarial reviewer) | [internal/cli/exec.go](internal/cli/exec.go#L53), [internal/cli/cli.go](internal/cli/cli.go#L130-L132), [internal/execnode/assemble.go](internal/execnode/assemble.go#L164-L175), [internal/driver/cdp/cdp.go](internal/driver/cdp/cdp.go#L310-L312) |
| `driver.PolicyGate`: `secretDomains` allows `"*.example.com"` any depth; `IsPayment` unconditionally fails with `ErrPaymentBlocked`; `PermitBinding` single-use CAS under `g.mu`; `NewAgentPolicyGate` refuses `BindSingleUsePermit` | **Verified by reading** | [internal/driver/gate.go](internal/driver/gate.go#L172-L215), [internal/driver/gate.go](internal/driver/gate.go#L417-L567), [internal/driver/gate.go](internal/driver/gate.go#L639-L676) |
| `cdp.Browser`: `InputSecret` reads main-tab `b.location(ctx)` only & accepts `<textarea>`/`type="search"`; `allocatorFlags` omits `--incognito`; `Close()` leaves `ProfileDir` on disk; `Fetch.enable` pauses at `RequestStageRequest` (`pausedRequest` omits `PostData` but `chromedp`/`sidecar` receive raw request); `SaveSession` reads all profile cookies via `storage.GetCookies()` | **Verified by reading** | [internal/driver/cdp/cdp.go](internal/driver/cdp/cdp.go#L35-L58), [internal/driver/cdp/cdp.go](internal/driver/cdp/cdp.go#L725-L830), [internal/driver/cdp/cdp.go](internal/driver/cdp/cdp.go#L1085-L1099), [internal/driver/cdp/fetch_gate.go](internal/driver/cdp/fetch_gate.go#L137-L143), [internal/driver/cdp/sidecar.go](internal/driver/cdp/sidecar.go#L28-L30) |
| **ZERO screenshot APIs exist in `internal/` today**; future screenshot capture is design-only in `docs/RELAY_HARNESS.md §2.3` | **Verified by running grep & reading** | `grep -rn -i "screenshot\|CaptureScreenshot\|PageCapture" internal/` (0 matches); [docs/RELAY_HARNESS.md](docs/RELAY_HARNESS.md#L255-L267) |
| `obs.Redactor`: ignores `<4` bytes (drops 3-digit CVVs); `sensitiveKeyParts` lacks payment words | **Verified by reading** | [internal/obs/redact.go](internal/obs/redact.go#L89-L92), [internal/obs/redact.go](internal/obs/redact.go#L184-L228) |
| `archtest` DAG allows `provider -> driver`, `driver/cdp -> driver`, `domain` stdlib-only (`S3`, `S16` verified cycle-free) | **Verified by reading** | [internal/archtest/arch_test.go](internal/archtest/arch_test.go#L32-L69) |
| `go.mod` ALREADY contains `golang.org/x/sys v0.37.0` (direct) + `golang.org/x/crypto v0.43.0` & `golang.org/x/term v0.36.0` (indirect) — Go `1.24.4` | **Verified by reading & running** | [go.mod](go.mod#L1-L94), `GOTOOLCHAIN=local go version` (`go1.24.4 linux/arm64`) |
| `weversejp` & `weverseshop` are `ProvenanceHypothesis`; `fakesite` has cross-origin `paymentTS` + `RequestLog` + `FaultAmbiguousTimeout` + `SetReadModelLag` | **Verified by reading** | [internal/provider/weversejp/spec.go](internal/provider/weversejp/spec.go#L103-L120), [internal/provider/weverseshop/spec.go](internal/provider/weverseshop/spec.go#L1-L89), [internal/testutil/fakesite/fakesite.go](internal/testutil/fakesite/fakesite.go#L49-L66) |
| Baseline tests pass on Pi (`HEAD`) across `domain`, `driver`, `driver/cdp`, `obs`, `testutil/fakesite`, `archtest` | **Verified by running** | `GOTOOLCHAIN=local go test -count=1 ./internal/domain/... ./internal/driver/... ./internal/obs/... ./internal/testutil/fakesite/... ./internal/archtest/...` (all 6 `ok`) |
| `workstation` Windows **BitLocker status on `C:` & pagefile drive**, Fast Startup/`hiberfil.sys`, TPM 2.0, WSL2 `ulimit -l` / `swapon`, native Windows `CryptProtectData` runtime | **Assumed / Unverified on Pi — BitLocker is HARD PREREQUISITE (`C3`)** | Run §10.2 read-only probes on `workstation` before storing any real card! |
| Real provider checkout flow shape (Tier 0 saved card availability, PSP `tokenize`+`confirm` phases, `<select>` expiry / split PAN, JP/KR virtual BIN & 3DS2 frictionless acceptance) | **Assumed / Unverified — Gate #0 (`CT5`)** | Verified only by capturing 1 real paid checkout to `ProvenanceFixtureVerified` (Spike Lesson #14). |
| Personal cardholder PCI DSS non-applicability / cardholder-agreement posture | **Assumed / Owner-Check (NOT legal advice)** | Engineering posture only; owner confirms own cardholder agreement. |

### 10.2 Exact Read-Only Probes to Run on `workstation` (~2 Minutes, Zero Secrets)

1. **BitLocker (HARD PREREQUISITE `C3`), Pagefile, Fast Startup & TPM (Windows PowerShell on `workstation`):**
   ```powershell
   # HARD PREREQUISITE: C: (and any pagefile drive) MUST show Protection On / BitLocker encrypted:
   manage-bde -status C:
   # Check which drives host Windows pagefile.sys:
   Get-CimInstance Win32_PageFileSetting | Select-Object Name
   # Check hibernation / Fast Startup (hiberfil.sys) posture:
   powercfg /a
   # Check TPM 2.0 status:
   Get-Tpm | Select-Object TpmPresent, TpmReady
   ```
2. **WSL2 `mlock`, TPM absence, swap & interop posture (inside `workstation` WSL2 shell):**
   ```bash
   # 1. Check memlock limit (need >= 64 KB for 4-8 KiB off-heap mmap locked arena):
   ulimit -l
   # 2. Confirm /dev/tpmrm0 absence in WSL2:
   ls -la /dev/tpm* 2>&1 || true
   # 3. Check WSL2 swapfile status (swap.vhdx):
   swapon --show
   # 4. Check whether /run/user/$(id -u) or /dev/shm is tmpfs (for ephemeral checkout ProfileDir C1):
   df -T /run/user/$(id -u) /dev/shm 2>&1 || true
   ```
3. **Native Windows DPAPI probe (ONLY if selecting native `windows/amd64` `dpapi` fallback — uses dummy `"probe-only"`):**
   ```powershell
   Add-Type -AssemblyName System.Security
   $b = [Text.Encoding]::UTF8.GetBytes("probe-only")
   $p = [Security.Cryptography.ProtectedData]::Protect($b, $null, 'CurrentUser')
   $u = [Security.Cryptography.ProtectedData]::Unprotect($p, $null, 'CurrentUser')
   [Text.Encoding]::UTF8.GetString($u) # expects: probe-only
   ```

---

## 11. Summary Owner-Decision List (Ready for Sign-Off)

Design v2 is adjudicated and ready. No Track C code will be written until you sign off on these **5 quick decisions** (only the tiny ~150-LOC `T10.0` bugfix is ready immediately):

1. **Storage Unlock Mode on `workstation` (`dpapi-wsl` cut in v2):**
   - **Option A (RECOMMENDED):** **WSL2 Passphrase-unlocked at executor start** (`payvault.enc`, Argon2id `256 MiB` + XChaCha20-Poly1305, off-heap locked `KEK`, zero key on disk; requires 1 local `slot-sniper vault unlock` after a reboot; **no passphrase escrow — loss = destroy & re-provision**).
   - **Option B (Fallback):** Run `slot-sniper exec` natively on **`windows/amd64` with Windows DPAPI** (unattended reboot survival, weaker if desktop user session is compromised).
2. **CVV Stance (When a Provider Requires CVV & Cannot Save a Card):**
   - **Option A (RECOMMENDED DEFAULT):** **Session-bound RAM-only CVV** — never written to disk; you run `slot-sniper vault arm-cvv <ref>` once per unlock session (survives multi-day watches until reboot/lock/envelope-expiry, optional `--ttl 4h`, default `--max-uses 1`; reboot fires immediate **`LOUD` alert** so you are never surprised at drop time!).
   - **Option B (Fallback opt-in):** **Sealed inside `payvault.enc` alongside PAN** — survives reboots under Option 1B, **ONLY if using an issuer-capped / merchant-locked virtual card**.
3. **Card Instrument & Cardholder-Agreement Check:**
   - Plan for an **issuer-capped / merchant-locked virtual card** OR (if JP/KR PGs reject virtual BINs / force 3DS2) a **dedicated low-limit secondary credit card** — NEVER a primary high-limit everyday card. Confirm personal cardholder-agreement comfort (not legal advice).
4. **Run the 2-Minute `workstation` Probes (§10.2) — Confirm BitLocker ON (`C3`):**
   - **Hard prerequisite:** confirm `manage-bde -status C:` shows BitLocker Protection **ON** (and check `ulimit -l` + `tmpfs` `/run/user/$UID` or `/dev/shm`) before ever provisioning real card material.
5. **Implementation Gate Approval:**
   - **Approve `T10.0` now (~60 prod / ~90 test LOC):** Fixes the verified nil-`*obs.Redactor` wiring bug + Chromium `cmd.Env` scrubbing immediately (protects today's login secrets & cookies, zero Track B/C coupling).
   - **Approve Gate #0 for Track C (`T10.1`–`T10.5`, ~5,950–7,170 total LOC):** Hold Track C strictly behind Track A/B + **first real `ProvenanceFixtureVerified` paid checkout capture** (so we confirm Tier 0 saved cards aren't already available and freeze `PaymentFieldDescriptor` / PSP phases against real DOM/network shapes!). *(Confirm if you want `T10.1` held with the rest [RECOMMENDED] or pre-built only if you already know a target provider lacks saved cards.)*

---

## 12. design Adjudication Table (reviewer `S1`–`S20` & adversarial reviewer `C1`–`C6`, `L1`–`L5`, Trims `CT1`–`CT5`, Top-5)

> **Adjudication Summary:** **36 distinct review items** (`S1`–`S20` + `C1`–`C6` + `L1`–`L5` + `CT1`–`CT5`; adversarial reviewer Top-5 is a ranked synthesis of these items): **35 ACCEPTED, 1 PARTIAL (`S12`), 0 REJECTED.** Every accepted and partial fix has been folded directly into v2 sections §1–§11 above so the design document is internally consistent end-to-end.

### 12.1 reviewer Independent Review (`design notes`, `S1`–`S20`)

| ID | Summary | design Verdict | Reason & Exact Folded Resolution in v2 |
|---|---|---|---|
| **S1** | `instrument_fp` breaks on unrelated `vault delete`/`rotate` because `audit_hmac_key` was derived from rotated `DEK`. | **ACCEPT** | Correct and blocking. Mint a dedicated 32B vault-lifetime `fp_hmac_key` once at `vault init` inside `encrypted_meta_index` (unchanged across ordinary add/delete/rotate; rotated only via explicit `vault rekey --rotate-fp`). Added `TestVaultDeleteRefAPreservesRefBFingerprint` (§1.3, §4.4, §6.3, `T10.1`). |
| **S2** | Crypto-shredding overclaimed: minting new `DEK` does not shred deleted card from old VHDX/VSS/backup copies decryptable with same passphrase/DPAPI cred. | **ACCEPT** | Correct. Removed overclaim across Summary, §1.1, §4.4, §6.3. Restated honestly: `vault delete` removes from live vault only; compromise-driven shredding requires bank card freeze + `vault delete` + `vault passwd` (or DPAPI `epoch_secret` rotation) + expiring old disk snapshots. |
| **S3** | Import cycle: `driver.PaymentVault.ResolveField` took `*driver.PaymentPermitBinding`, forcing `internal/payvault` to import `driver` against `archtest` `{domain, obs}`. | **ACCEPT** | Correct and blocking. Defined read-only `domain.PaymentPermitProof` and `domain.PaymentVault` in `internal/domain`; `driver.PaymentPermitBinding` implements `PaymentPermitProof` and `payvault.Vault` implements `PaymentVault` — zero cycle across all 6 `archtest` contexts (§2.2, `T10.1`, `T10.2`). |
| **S4** | Rigid 1-POST payment permit breaks real hosted-field PSP flows (`tokenize` POST + merchant `confirm` POST + 3DS2). | **ACCEPT** | Correct and blocking. Replaced with ordered bounded multi-phase `PaymentPermitBinding` (`PaymentPhaseTokenize <= 1` on exact PSP origin → `PaymentPhaseConfirm <= 1` on exact merchant origin, permanently burning on confirm). Explicitly defined 3DS2 policy: frictionless only on compiled fixture origins; bank ACS challenge redirects blocked/aborted pre-confirm → `GateOTP` human pause (or ambiguous read-back if post-confirm) (§2.3, §4.2, §4.3, `T10.2`, `T10.3`). |
| **S5** | Egress amount/currency check is caller-asserted (`CheckNetwork` doesn't parse PSP bodies); `LocalMaxTxMinor` is currency-blind (`100×` JPY vs USD). | **ACCEPT** | Correct. Restated honestly that `CheckNetwork` enforces origin/endpoint/phase/single-use ONLY (amount enforcement = Track B pre-submit quote check + local cap + Case D read-back). Replaced `LocalMaxTxMinor` with `LocalMaxTxByCurrency map[string]int64` failing closed on missing currency (§2.3, §4.1, §4.2, `T10.1`, `T10.4`). |
| **S6** | Vault file format underspecified (header, plaintext vs encrypted metadata, DEK wrap, wrong-passphrase vs corrupt errors). | **ACCEPT** | Correct and blocking. Specified complete v1 JSON envelope schema in §1.3 (`SSPV0001`, `format_version=1`, immutable `kdf.salt`, `wrapped_dek`, AEAD-authenticated `encrypted_meta_index` with zero plaintext card metadata, opaque `slot_id` entries, unified `ErrVaultUnlockFailed` on AEAD errors). |
| **S7** | Dedicated checkout browser session continuity (merchant cookies/cart transfer & watch continuity) unspecified. | **ACCEPT** | Correct. Specified pre-checkout `SaveSession` on untainted watch browser → `RestoreSession` (merchant origin only) into ephemeral checkout browser → `SanitizeAfterPayment` teardown → `VerifyReadBack` on clean watch browser/`GatedHTTPClient` (§2.4, §4.2, `T10.5`). |
| **S8** | Missing proactive `LOUD` alerting when active `vault_inject` envelope loses vault readiness (reboot / CVV expiry / `max_uses`). | **ACCEPT** | Correct. Added per-envelope readiness reporting on heartbeat + coordinator watchdog `LOUD` alert `vault_not_ready:<env>:<reason>` + daily preflight reminder (§4.2, §6.4, §7 D3, `T10.5`). |
| **S9** | Unix `unlock.sock` squatting when daemon is down; same-UID `lock`/`purge-cvv` DoS posture unstated. | **ACCEPT** | Correct (merged with `C5`). Daemon holds exclusive `flock` on `daemon.lock` (with PID) before binding `unlock.sock` (`0600`); CLI checks `flock` + `SO_PEERCRED` UID + `/proc/<pid>/exe == os.Executable()`. Explicitly accepted passwordless fail-closed `vault lock` DoS so emergency local lock is instant (§6.2, `T10.4`). |
| **S10** | Argon2id `64 MiB` modest; no passphrase length rule / IPC unlock rate-limit; `mlock` fail-open policy unclear. | **ACCEPT** | Correct (merged with `C5`). Upgraded Argon2id default to `m=256 MiB, t=3, p=4`, enforced `>= 12` char minimum (`>= 16` recommended), serialized IPC `unlock` (`max 1`) + exponential backoff (`1s..30s`), and defaulted `RequireMlock = true` on Linux (`vault doctor` `FAIL` if insufficient `ulimit -l`) (§1.3, §6.2, §6.4, `T10.1`, `T10.4`). |
| **S11** | `obs.Redactor` PAN string retention lifetime undecided (daemon lifetime vs post-checkout unregister). | **ACCEPT** | Correct. Decided explicitly: **`SanitizeAfterPayment` calls `Redactor.UnregisterSecrets(panForms)` immediately after checkout teardown** (bounding Go heap PAN string lifetime to ~2–10s instead of days; `vault lock`/`delete` also unregisters) (§2.4, §2.5, §4.2, `T10.1`–`T10.3`). |
| **S12** | Executor-local `(provider, ref, origin, currency, cap)` tuple allowlist in `exec.toml` vs coordinator compromise. | **PARTIAL** | Agree with adversarial reviewer §4: duplicating full policy tuples in `exec.toml` causes dual-config drift for one owner while still failing to stop N-permit drain (`C2`). Rejected full tuple mirroring; adopted the stronger, lower-drift combination: compiled-origin intersection + vault-entry `AccountID` binding + `LocalMaxTxByCurrency` (`S5`) + **local per-unlock/arm `max_uses` (default `1`) & cumulative spend ceiling (`C2`)** (§4.1, §5, §9 R15). |
| **S13** | `PaymentPermitBinding.ExpiresAt` TTL duration and mid-injection expiry behavior unspecified. | **ACCEPT** | Correct. Fixed `PaymentPermitTTL = 120s` from coordinator `ConsumePaymentPermit`; checked before every field & egress phase; mid-injection expiry aborts pre-confirm, runs `SanitizeAfterPayment`, no retry. Added fakesite test (§4.2, §4.3, §7 D2, `T10.2`, `T10.3`). |
| **S14** | Expiry `<select>` controls, radio saved-card pickers, and 4×4 split PAN inputs unaddressed. | **ACCEPT** | Correct. Added `driver.PaymentInputControl` (`ControlTextInput` + `ControlSelectOption` strictly for expiry month/year — never PAN/CVV), noted split-PAN typed `PaymentFieldPANPart1..4` (only if live capture uses it), and noted radio pickers are Tier 0 saved-card (§2.2, §2.3, `T10.2`, `T10.3`). |
| **S15** | No post-typing field fill verification (masked inputs / `maxlength` truncation). | **ACCEPT** | Correct. Added length-only in-frame JS readback (returns digit/char count ONLY — never `el.value` over CDP!); mismatch aborts pre-submit + `SanitizeAfterPayment`. Added truncating-input fakesite fixture & test (§2.3, `T10.2`, `T10.3`). |
| **S16** | `PaymentFieldDescriptor` missing from `T10.1` file list & package ownership unclear. | **ACCEPT** | Correct. Placed `PaymentFieldDescriptor` & `PaymentInputControl` in `internal/driver/payment_descriptor.go` (`provider -> driver` and `driver/cdp -> driver` already allowed in `archtest`), keeping `internal/domain` DOM-free and `internal/payvault` at `{domain, obs}` (§2.3, `T10.2`). |
| **S17** | LOC estimates optimistic (~1.5–2× tight on `T10.1`/`T10.2`). | **ACCEPT** | Correct. Revised LOC estimates honestly with ranges in §8.4 (`T10.1`–`T10.5`: ~2,560–3,120 prod / ~3,390–4,050 test = ~5,950–7,170 total LOC, plus standalone `T10.0` ~150 LOC). |
| **S18** | 3-digit fake CVV `739` substring assertion across raw logs is flaky (collides with ms/ports/sizes). | **ACCEPT** | Correct. Scoped `T10.3` redaction test to raw zero-occurrence for full PAN forms + JSON-decoded structured inspection verifying every payment-keyed attribute is `"[REDACTED]"` and no message/string attribute carries the fake CVV (`T10.3`). |
| **S19** | Per-(provider, instrument) virtual-card BIN / frictionless 3DS2 compatibility record missing. | **ACCEPT** | Correct. Added mandatory `FrictionlessVerifiedAtUTC` bound alongside mandatory `ExpectedInstrumentFP` on `vault_inject` envelopes — rotating/swapping cards forces re-verification instead of inheriting frictionless status (§1.1, §4.1, §4.5, §7 D1). |
| **S20** | Minor: `SecretBytes` `slog.LogValuer`, `Bytes()` non-retention doc, passphrase loss = re-provision in Summary. | **ACCEPT** | All 3 folded cleanly (`LogValue() slog.Value` in `T10.1`, caller non-retention doc, explicit "no escrow — loss = destroy & re-provision" in Summary & §6.1). |

### 12.2 adversarial reviewer-High Second-Opinion Review (`design notes`, `C1`–`C6`, `L1`–`L5`, Trims `CT1`–`CT5`)

| ID | Summary | design Verdict | Reason & Exact Folded Resolution in v2 |
|---|---|---|---|
| **C1** | **CRITICAL:** Checkout Chromium leaves `ProfileDir` on disk inside `WorkDir` (no `--incognito` / autofill-disable / `os.RemoveAll`); `Fetch.requestPaused` echoes raw `PostData` (PAN+CVV) into unzeroed Go heap; `ModifyCmdFunc` fails to scrub `cmd.Env`. | **ACCEPT** | Outstanding catch! (1) Ephemeral `--incognito` checkout browser with autofill/cache disabled + `tmpfs` `ProfileDir` unconditionally `os.RemoveAll`'d after process reap in `SanitizeAfterPayment`; (2) `cmd.Env` minimal allowlist scrubbing extracted to immediate `T10.0`; (3) zero `sidecar` raw WS read buffer immediately after unmarshal + honest disclosure in §2.5 that `chromedp`'s `EventRequestPaused.Request.PostData` (`string`) briefly hits Go GC heap (§2.4, §2.5, §4.2, §5, `T10.0`, `T10.2`, `T10.3`). |
| **C2** | **HIGH:** Compromised coordinator can drain card via N back-to-back permits `<= LocalMaxTxMinor`; `AccountID` missing from permit/vault; phone kill-switch defeated by compromised coord. | **ACCEPT** | Critical catch. Added `AccountID` binding to `ConsumedPaymentPermit`, `domain.PaymentPermitProof`, `PaymentPermitBinding`, and vault entry `account_ids` (no `"*"`); added local per-unlock/arm `max_uses` (default `1`) + local cumulative spend cap decremented before `ResolveField`; stated explicitly in §4.4/§5 that local `vault lock` and bank freeze (NOT phone kill-switch) are authoritative under coordinator compromise (§4.1, §4.2, §4.4, §5, §7 D2, `T10.1`, `T10.5`). |
| **C3** | **HIGH:** WSL2 host trust reality: non-root WSL2 can exec `wsl.exe -u root`; Medium-Integrity Windows desktop reads `\\wsl.localhost\`; guest `unix.Mlock` cannot prevent Windows `pagefile.sys` / Fast Startup `hiberfil.sys` paging `vmmemWSL`. | **ACCEPT** | Dead-on honesty fix. Stopped claiming active same-UID/desktop containment from `PR_SET_DUMPABLE=0`; documented Medium-Integrity Windows desktop & `wsl.exe -u root` exposure honestly; elevated **BitLocker ON for `C:` (and any pagefile drive)** to a **HARD PREREQUISITE** in Summary, §1.2, §2.5, §5, §6.4, §10.2, §11! |
| **C4** | **HIGH:** Per-keystroke focus-stealing TOCTOU in `Input.dispatchKeyEvent` (`keydown` calls `otherInput.focus()` without navigating). | **ACCEPT** | Sharp catch. Installed in-frame `blur`/`focusout` listener on verified `RemoteObjectId` latching `focusLost=true`, re-checked `!focusLost && document.activeElement === el` across 4-byte typing chunks and post-typing, aborting + `SanitizeAfterPayment` immediately on steal. Added focus-steal trap fixture & test (§2.3, `T10.2`, `T10.3`). |
| **C5** | **MEDIUM:** Windows Named Pipe squatting (`FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS`), Unix `Listen` umask race, concurrent Argon2id OOM/brute-force DoS. | **ACCEPT** | Correct (merged with `S9`/`S10`). Added `flock`+`umask(0077)`+`0600` on Unix, `FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS` + user DACL + client server-SID check on Windows, max `1` in-flight serialized `unlock`, `4 KiB` frame cap, immediate buffer zeroing, and exponential backoff (§6.2, `T10.4`). |
| **C6** | **MEDIUM:** `SaveSession` on `paymentTainted` browser only skipped `localStorage`, still calling `storage.GetCookies()` and dumping PSP cookies to `session.json` & `Redactor`. | **ACCEPT** | Correct. `cdp.Browser.SaveSession` now **hard-refuses with `ErrPaymentSurfaceTainted`** whenever `b.paymentTainted.Load() == true` (merchant cookies are snapshotted pre-checkout on the untainted watch browser) (§2.4, `T10.2`, `T10.3`). |
| **L1** | **CRITICAL:** Rotating Argon2id `kdf.salt` on CLI `vault delete`/`rotate` bricks the running daemon's cached `mlock`ed `KEK`; missing `flock` + hot-path `last_used_utc` mutation. | **ACCEPT** | Critical catch. Kept `kdf.salt` **immutable** across ordinary `add`/`delete`/`rotate` (rotate `kdf.salt`+`KEK` ONLY on explicit `vault passwd`/`rekey`), serialized file access under `flock`/`LockFileEx` + IPC `reload` notification, and moved `last_used_utc` exclusively to append-only `vault_audit.jsonl` (§1.3, §4.4, §6.3, `T10.1`). |
| **L2** | **HIGH:** Full-file rollback resurrects deleted/in-place-rotated cards; unauthenticated outer metadata spoofs `CheckReady` into burning permits. | **ACCEPT** | Correct. Made `SpendEnvelope.ExpectedInstrumentFP` **MANDATORY** (never `omitempty`) on `vault_inject`; moved ALL vault metadata into AEAD-authenticated `encrypted_meta_index` verified & cached in daemon RAM at unlock (read by `CheckReady`); added external DPAPI-wrapped `epoch_secret` rotated on delete/rekey for native Windows `dpapi` (§1.3, §4.1, §4.2, §5, §7 D1, `T10.1`). |
| **L3** | **HIGH:** `unix.Mlock`/`Munlock` on small Go heap slices collides on shared 4 KiB `mspan` pages (`PurgeCVV` silently unlocks `KEK`); `argon2.IDKey` scratch is un-`mlock`ed Go heap. | **ACCEPT** | Crucial systems catch. Moved `KEK` + fixed RAM-CVV slots into a dedicated page-aligned off-heap `unix.Mmap(..., MAP_PRIVATE|MAP_ANONYMOUS)` / Windows `VirtualAlloc` locked arena (`4–8 KiB`), locked once at start; `PurgeCVV` zeroes in-place without calling `Munlock`; `Munmap`/`VirtualFree` only on `vault lock`/exit. Disclosed un-`mlock`ed Argon2id Go heap scratch honestly (§1.3, §2.5, `T10.1`). |
| **L4** | **MEDIUM:** Post-permit wall-clock expiry check in `ResolveField` misses month comparison and burns single-use permits on timezone boundaries; `CheckReady`→`ResolveField` FP race. | **ACCEPT** | Correct. Validate `(ExpYear, ExpMonth)` at `vault add` AND pre-permit `CheckReady` with `+36h` timezone grace (never failing a burned permit in `ResolveField` for clock skew), plus atomic `ExpectedInstrumentFP` re-check inside `ResolveField` under vault lock (§4.2, `T10.1`). |
| **L5** | **LOW:** Delimiter-concatenated AAD/HMAC inputs lack length framing. | **ACCEPT** | Correct. Added strict ASCII regex checks + `uint32be(len) || bytes` length-prefixed framing (`frameParts`) for all HKDF `info`, AEAD `AAD`, and HMAC inputs (§1.3, `T10.1`). |
| **CT1** | **Trim:** Cut `dpapi-wsl` (`kek_wsl_dpapi.go`). | **ACCEPT** | Right call: 2 clean backends (`passphrase` on WSL2/Linux, native `dpapi` on `windows/amd64`) eliminate `binfmt_misc` fragility and desktop-isolation collapse (`C3`) (§1.1, §1.2, §9 R3, `T10.1`). |
| **CT2** | **Trim:** Cut `vault import --file`. | **ACCEPT** | Right call: direct no-echo TTY `vault add` eliminates writing plaintext card files to SSD/VHDX (§6.1, §9 R16, `T10.4`). |
| **CT3** | **Trim:** Bind default RAM-CVV TTL to `vault unlock` session (capped by bound envelope expiry), with optional `--ttl` override. | **ACCEPT** | Right call: eliminates the 4h cliff on multi-day random-restock watches while staying 100% RAM-only (§3.2, §6.2, §9 R13). |
| **CT4** | **Trim:** Ship nil-`*obs.Redactor` wiring bugfix immediately as a tiny standalone patch outside Track C. | **ACCEPT** | Right call: extracted as standalone **`T10.0`** (~60 prod / ~90 test LOC, bundled with `cdp.go` `cmd.Env` scrub `C1`), zero Track B/C deps (§2.1, §8.1, `T10.0`). |
| **CT5** | **Trim / Gate (adversarial reviewer Top-5 #1):** Hold `T10.2`–`T10.5` (and default-hold `T10.1`) behind 1st real paid checkout capture (`ProvenanceFixtureVerified`) instead of pre-building ~4.5k LOC fakesite subset. | **ACCEPT (design Final Call)** | Decisive Spike Lesson #3/#14 win: ship ONLY standalone `T10.0` (~150 LOC) now; hold ALL of Track C (`T10.1`–`T10.5`) behind Gate #0 (1st real paid checkout capture confirming non-saved-card need & real PSP phases / DOM shapes). Only if owner confirms a non-saved-card target before capture is DOM-independent `T10.1` optionally buildable early; `T10.2`–`T10.5` stay strictly post-capture (§8.1, §9 R17, §11). |

*(adversarial reviewer Top-5 Ranked Must-Fixes #1–#5 are 100% satisfied by the accepted entries above: Rank #1 → `CT5`/`S4`/`S14`/`C4`/`S15`/`CT4`; Rank #2 → `L1`/`L2`/`S1`/`S6`/`CT1`/`CT2`; Rank #3 → `C1`/`C6`/`L3`; Rank #4 → `C2`/`C3`/`C5`/`S5`/`S9`; Rank #5 → `S3`/`S7`/`S8`/`CT3`.)*
