# slot-sniper-go

A prep-only Go implementation of a bounded slot-watching and
booking-assistance system: a coordinator holds policy, leases,
approvals, and budgets; executors poll providers at human cadence
and act only inside an exact, pre-authorized scope. Success is
verified read-back, never a submit response. `once` steps are never
blind-retried; ambiguous outcomes resolve by re-verification.

## Layout

- `cmd/slot-sniper` — single static binary: `coord`, `exec`, `ctl`,
  `doctor`, `version` subcommands.
- `internal/domain`, `internal/config`, `internal/policy` — typed
  domain model, config validation, policy evaluation.
- `internal/store` — encapsulated SQLite store (leases, policy,
  runs, approvals, budgets, retention, gates).
- `internal/coord`, `internal/rpc`, `internal/authz` — coordinator
  service, HTTP+JSON RPC over tsnet, default-deny authorization.
- `internal/engine`, `internal/execnode`, `internal/planner`,
  `internal/agent` — sequence engine, executor node, planner, and
  the bounded agent seam.
- `internal/driver` — egress/endpoint gate and browser (CDP) driver.
- `internal/provider` — provider implementations exercised against
  a synthetic fake site. Provider specs are hypothesis-provenance:
  live operation fails closed until fixtures are verified against a
  real capture. `examplecafe` is a worked example provider with
  synthetic fixtures and example watch values (see
  `docs/EXAMPLE_CAFE.md`).
- `internal/transport/tsnet` — tsnet transport, enrollment guarded
  behind the `live_tsnet` build tag.

## Build and test

```sh
make vet
make test        # go test ./...
make test-race
make build-all   # linux/arm64, linux/amd64, windows/amd64
```

Go 1.24, `CGO_ENABLED=0` static binaries. Browser tests are behind
the `browser` build tag (`make test-browser`) and need Chromium.

## Design docs

- `PLAN.md` — architecture and execution plan.
- `docs/GATES_AND_FLOWS.md` — gate abstraction and flow modeling.
- `docs/CAPTCHA.md` — challenge-gate handling design.
- `docs/TAP_APPROVE.md` — tap-approve surface and spend envelopes.
- `docs/PAYMENT_SECRETS.md` — payment-secret storage and injection.
- `docs/RELAY_HARNESS.md` — bounded agent-step relay harness.
- `docs/MCP_SURFACE.md` — MCP surface direction.
- `docs/EXAMPLE_CAFE.md` — example provider mechanics and scope.
- `docs/SPIKE_LESSONS.md`, `docs/CDP_WORKER_FIX.md` — lessons and
  driver notes.

## Safety posture

Book-only by default; destructive steps need explicit policy.
No solver farms. No literal secrets in config — `SecretRef` names
only, resolved just-in-time on the executor. Standing authorization
is exact-scope: any deviation in dates, party, seats, time bounds,
identity refs, or price fails closed. Nothing in this repository
contains live credentials, and the example values in code and docs
must be re-pinned before any real deployment.

