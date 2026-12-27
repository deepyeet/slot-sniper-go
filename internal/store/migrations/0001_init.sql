-- slot-sniper-go coordinator store, migration 0001 (PLAN.md Rev 7, T1.1).
-- All timestamps are INTEGER Unix milliseconds UTC (*_ms, N1).
-- Forward-only; applied transactionally by migrate.go, which records
-- (version, sha256 of this file, applied_at_ms) in schema_migrations
-- and refuses to open a database whose recorded checksum differs.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version       INTEGER PRIMARY KEY,
    sha256        TEXT NOT NULL,
    applied_at_ms INTEGER NOT NULL
);

CREATE TABLE executors (
    node_id             TEXT PRIMARY KEY,
    principal_id        TEXT NOT NULL UNIQUE,
    accounts_json       TEXT NOT NULL,
    providers_json      TEXT NOT NULL,
    enable_takeover     INTEGER NOT NULL DEFAULT 0 CHECK (enable_takeover IN (0, 1)),
    partition_quota_cap INTEGER NOT NULL CHECK (partition_quota_cap >= 0),
    status              TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    registered_at_ms    INTEGER NOT NULL,
    revoked_at_ms       INTEGER
);

-- hash is deliberately non-unique (N2): identical bodies may recur at
-- different versions (e.g. revoke-then-re-add). At most one active and
-- one pending_ack_all row may exist at any time.
CREATE TABLE policies (
    version         INTEGER PRIMARY KEY,
    hash            TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('pending_ack_all', 'active', 'superseded')),
    is_tightening   INTEGER NOT NULL CHECK (is_tightening IN (0, 1)),
    floor_lowered   INTEGER NOT NULL CHECK (floor_lowered IN (0, 1)),
    tightening_rev  INTEGER NOT NULL DEFAULT 0,
    body_json       TEXT NOT NULL,
    applied_at_ms   INTEGER NOT NULL,
    activated_at_ms INTEGER
);
CREATE UNIQUE INDEX idx_policies_one_active
    ON policies (status) WHERE status = 'active';
CREATE UNIQUE INDEX idx_policies_one_pending
    ON policies (status) WHERE status = 'pending_ack_all';

CREATE TABLE node_policy_acks (
    node_id        TEXT PRIMARY KEY REFERENCES executors (node_id),
    policy_version INTEGER NOT NULL REFERENCES policies (version),
    policy_hash    TEXT NOT NULL,
    acked_at_ms    INTEGER NOT NULL
);

CREATE TABLE watches (
    watch_id          TEXT PRIMARY KEY,
    provider          TEXT NOT NULL,
    account_id        TEXT NOT NULL,
    target_key        TEXT NOT NULL,
    enabled           INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    lifecycle_state   TEXT NOT NULL CHECK (lifecycle_state IN ('watching', 'booked', 'paused', 'stand_down')),
    booked_held_id    TEXT,
    mode              TEXT NOT NULL CHECK (mode IN ('AUTO', 'ASK', 'NOTIFY')),
    floor_at_ms       INTEGER NOT NULL,
    allow_change_risk INTEGER NOT NULL DEFAULT 0 CHECK (allow_change_risk IN (0, 1)),
    alert_only        INTEGER NOT NULL DEFAULT 0 CHECK (alert_only IN (0, 1)),
    requires_takeover INTEGER NOT NULL DEFAULT 1 CHECK (requires_takeover IN (0, 1)),
    config_json       TEXT NOT NULL,
    updated_at_ms     INTEGER NOT NULL
);
-- R6-1: only enabled watches must be unique per target. Removed
-- watches stay in-table disabled forever, preserving FKs and the
-- permanent leases row; remove-then-re-add under a new watch_id and
-- post-ack-all rename therefore sync cleanly.
CREATE UNIQUE INDEX idx_watches_enabled_target
    ON watches (provider, account_id, target_key) WHERE enabled = 1;

-- One permanent lease row per watch, created atomically in
-- syncActivePolicyToTablesTx and NEVER deleted (R4-5), so generation
-- is monotonic for the life of the watch (non-ABA).
CREATE TABLE leases (
    watch_id            TEXT PRIMARY KEY REFERENCES watches (watch_id),
    lease_id            TEXT NOT NULL UNIQUE,
    holder_node_id      TEXT REFERENCES executors (node_id),
    client_claim_token  TEXT,
    generation          INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
    saga_completed_gen  INTEGER NOT NULL DEFAULT -1,
    phase               TEXT NOT NULL CHECK (phase IN ('idle', 'polling', 'saga')),
    active_run_id       TEXT UNIQUE,
    claimed_at_ms       INTEGER NOT NULL DEFAULT 0,
    lease_ttl_ms        INTEGER NOT NULL DEFAULT 30000,
    expires_at_ms       INTEGER NOT NULL DEFAULT 0,
    updated_at_ms       INTEGER NOT NULL
);

CREATE TABLE observations (
    obs_id           TEXT PRIMARY KEY,
    watch_id         TEXT NOT NULL REFERENCES watches (watch_id),
    verdict          TEXT NOT NULL CHECK (verdict IN ('open_reservable', 'open_not_reservable', 'sold_out', 'maybe_site_changed', 'auth_required', 'gate_blocked')),
    gate_kind        TEXT NOT NULL,
    slots_json       TEXT NOT NULL,
    held_slots_json  TEXT NOT NULL,
    observed_at_ms   INTEGER NOT NULL,
    retain_until_ms  INTEGER NOT NULL
);
CREATE INDEX idx_observations_watch_observed
    ON observations (watch_id, observed_at_ms);
CREATE INDEX idx_observations_retain
    ON observations (retain_until_ms);

CREATE TABLE runs (
    run_id                    TEXT PRIMARY KEY,
    watch_id                  TEXT NOT NULL REFERENCES watches (watch_id),
    run_kind                  TEXT NOT NULL CHECK (run_kind IN ('book', 'change', 'verify_only')),
    executor_node_id          TEXT NOT NULL REFERENCES executors (node_id),
    obs_id                    TEXT REFERENCES observations (obs_id),
    provider                  TEXT NOT NULL,
    account_id                TEXT NOT NULL,
    lease_id                  TEXT NOT NULL,
    lease_generation          INTEGER NOT NULL,
    policy_version            INTEGER NOT NULL REFERENCES policies (version),
    policy_hash               TEXT NOT NULL,
    floor_at_ms               INTEGER NOT NULL,
    target_slot_id            TEXT NOT NULL,
    target_starts_at_ms       INTEGER NOT NULL,
    held_id_before            TEXT,
    verified_held_id          TEXT,
    verified_at_ms            INTEGER,
    verified_evidence_hash    TEXT,
    status                    TEXT NOT NULL CHECK (status IN ('pending', 'running', 'awaiting_approval', 'needs_human', 'verifying', 'booked', 'verified_clear', 'failed', 'cancelled_by_owner', 'expired', 'orphaned', 'partial_effects_blocked', 'change_slot_lost_needs_human')),
    max_tier_reached          TEXT NOT NULL CHECK (max_tier_reached IN ('deterministic', 'observe_act_cache', 'agent_step', 'human_pause')),
    total_paused_ms           INTEGER NOT NULL DEFAULT 0 CHECK (total_paused_ms >= 0),
    max_total_pause_ms        INTEGER NOT NULL CHECK (max_total_pause_ms > 0),
    replay_forbidden          INTEGER NOT NULL DEFAULT 0 CHECK (replay_forbidden IN (0, 1)),
    orphan_resolved_by_run_id TEXT REFERENCES runs (run_id),
    orphan_cleared_by_owner   TEXT,
    created_at_ms             INTEGER NOT NULL,
    updated_at_ms             INTEGER NOT NULL,
    retain_until_ms           INTEGER
);
CREATE INDEX idx_runs_watch_status
    ON runs (watch_id, status);
CREATE INDEX idx_runs_provider_account_status
    ON runs (provider, account_id, status);
CREATE INDEX idx_runs_retain
    ON runs (retain_until_ms);

CREATE TABLE run_steps (
    step_id           TEXT PRIMARY KEY,
    run_id            TEXT NOT NULL REFERENCES runs (run_id),
    seq               INTEGER NOT NULL,
    step_key          TEXT NOT NULL,
    idempotency_class TEXT NOT NULL CHECK (idempotency_class IN ('read', 'idempotent_write', 'once')),
    current_tier      TEXT NOT NULL CHECK (current_tier IN ('deterministic', 'observe_act_cache', 'agent_step', 'human_pause')),
    pre_fingerprint   TEXT NOT NULL,
    params_json       TEXT NOT NULL,
    status            TEXT NOT NULL CHECK (status IN ('intent_dispatched', 'succeeded', 'failed', 'ambiguous', 'partial_effects')),
    created_at_ms     INTEGER NOT NULL,
    finished_at_ms    INTEGER,
    UNIQUE (run_id, seq)
);

CREATE TABLE step_attempts (
    attempt_id           TEXT PRIMARY KEY,
    step_id              TEXT NOT NULL REFERENCES run_steps (step_id),
    attempt_no           INTEGER NOT NULL CHECK (attempt_no >= 1),
    tier                 TEXT NOT NULL CHECK (tier IN ('deterministic', 'observe_act_cache', 'agent_step', 'human_pause')),
    intent_written_at_ms INTEGER NOT NULL,
    finished_at_ms       INTEGER,
    post_fingerprint     TEXT,
    failure_kind         TEXT NOT NULL CHECK (failure_kind IN ('none', 'transient_net', 'rate_limited', 'slot_unavailable', 'optimistic_race', 'ambiguous_submit', 'partial_effects', 'auth_expired', 'gate_triggered', 'policy_blocked', 'site_changed', 'deadline_exceeded', 'budget_exceeded', 'fixture_unverified', 'clock_unsynced', 'unknown')),
    gate_kind            TEXT NOT NULL CHECK (gate_kind IN ('none', 'captcha', 'otp', 'payment', 'consent', 'auth', 'unknown')),
    ambiguous            INTEGER NOT NULL DEFAULT 0 CHECK (ambiguous IN (0, 1)),
    outcome_hash         TEXT,
    UNIQUE (step_id, attempt_no)
);

CREATE TABLE pauses (
    pause_id             TEXT PRIMARY KEY,
    run_id               TEXT NOT NULL REFERENCES runs (run_id),
    watch_id             TEXT NOT NULL REFERENCES watches (watch_id),
    provider             TEXT NOT NULL,
    account_id           TEXT NOT NULL,
    gate_kind            TEXT NOT NULL CHECK (gate_kind IN ('captcha', 'otp', 'payment', 'consent', 'auth', 'unknown')),
    status               TEXT NOT NULL CHECK (status IN ('open', 'resumed_by_owner', 'expired', 'cancelled')),
    created_at_ms        INTEGER NOT NULL,
    hard_deadline_ms     INTEGER NOT NULL,
    last_heartbeat_at_ms INTEGER,
    resumed_at_ms        INTEGER,
    resumed_by           TEXT,
    retain_until_ms      INTEGER NOT NULL
);
CREATE INDEX idx_pauses_status_deadline
    ON pauses (status, hard_deadline_ms);
CREATE INDEX idx_pauses_run
    ON pauses (run_id);

CREATE TABLE assistance_tokens (
    token_hash      TEXT PRIMARY KEY,
    pause_id        TEXT NOT NULL REFERENCES pauses (pause_id),
    run_id          TEXT NOT NULL REFERENCES runs (run_id),
    scope           TEXT NOT NULL CHECK (scope IN ('pause_resume')),
    issued_at_ms    INTEGER NOT NULL,
    expires_at_ms   INTEGER NOT NULL,
    used_at_ms      INTEGER,
    retain_until_ms INTEGER NOT NULL
);
CREATE INDEX idx_assistance_tokens_pause
    ON assistance_tokens (pause_id);

-- No TTL, never auto-reclaimed: a changer lease is released only by
-- its holder run reaching a terminal state (or owner intervention).
CREATE TABLE changer_leases (
    provider       TEXT NOT NULL,
    account_id     TEXT NOT NULL,
    lease_id       TEXT NOT NULL UNIQUE,
    holder_run_id  TEXT NOT NULL REFERENCES runs (run_id),
    acquired_at_ms INTEGER NOT NULL,
    PRIMARY KEY (provider, account_id)
);

-- B15: strictly ONE permit per (provider, account_id, held_id) for
-- all time; a burned (consumed without verified effect) permit means
-- a human decides, never a second automated delete.
CREATE TABLE delete_permits (
    permit_id      TEXT PRIMARY KEY,
    provider       TEXT NOT NULL,
    account_id     TEXT NOT NULL,
    held_id        TEXT NOT NULL,
    run_id         TEXT NOT NULL REFERENCES runs (run_id),
    status         TEXT NOT NULL CHECK (status IN ('issued', 'consumed')),
    issued_at_ms   INTEGER NOT NULL,
    consumed_at_ms INTEGER,
    UNIQUE (provider, account_id, held_id)
);

CREATE TABLE outbox (
    outbox_id              TEXT PRIMARY KEY,
    dedupe_key             TEXT NOT NULL UNIQUE,
    watch_id               TEXT NOT NULL REFERENCES watches (watch_id),
    kind                   TEXT NOT NULL,
    severity               TEXT NOT NULL CHECK (severity IN ('INFO', 'NOTICE', 'LOUD')),
    payload_json           TEXT NOT NULL,
    status                 TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'superseded', 'dead_letter')),
    attempt_count          INTEGER NOT NULL DEFAULT 0,
    next_retry_at_ms       INTEGER NOT NULL,
    claimed_until_ms       INTEGER,
    created_at_ms          INTEGER NOT NULL,
    sent_at_ms             INTEGER,
    superseded_by          TEXT,
    retain_payload_until_ms INTEGER NOT NULL,
    retain_dedupe_until_ms  INTEGER NOT NULL
);
CREATE INDEX idx_outbox_status_retry
    ON outbox (status, next_retry_at_ms);

-- consumed_at_ms enforces single-use approval consumption (R5-3).
CREATE TABLE approvals (
    approval_id       TEXT PRIMARY KEY,
    run_id            TEXT REFERENCES runs (run_id),
    watch_id          TEXT NOT NULL REFERENCES watches (watch_id),
    account_id        TEXT NOT NULL,
    kind              TEXT NOT NULL CHECK (kind IN ('ask_book', 'ask_change', 'compile_down')),
    target_hash       TEXT NOT NULL,
    preimage_json     TEXT NOT NULL,
    recipe_json       TEXT,
    carried_gates_json TEXT,
    status            TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
    requested_at_ms   INTEGER NOT NULL,
    decided_at_ms     INTEGER,
    decided_by        TEXT,
    consumed_at_ms    INTEGER,
    expires_at_ms     INTEGER NOT NULL,
    retain_until_ms   INTEGER NOT NULL
);
CREATE INDEX idx_approvals_status_expires
    ON approvals (status, expires_at_ms);
CREATE INDEX idx_approvals_run
    ON approvals (run_id);

CREATE TABLE idempotency_keys (
    principal_id  TEXT NOT NULL,
    endpoint      TEXT NOT NULL,
    idem_key      TEXT NOT NULL,
    request_hash  TEXT NOT NULL,
    response_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (principal_id, endpoint, idem_key)
);
CREATE INDEX idx_idempotency_keys_expires
    ON idempotency_keys (expires_at_ms);

-- R4-9: per-account cache isolation; a recipe approved for one
-- account must never replay under another.
CREATE TABLE observe_act_cache (
    cache_id        TEXT PRIMARY KEY,
    provider        TEXT NOT NULL,
    account_id      TEXT NOT NULL,
    action_key      TEXT NOT NULL,
    params_hash     TEXT NOT NULL,
    target_hash     TEXT NOT NULL,
    recipe_json     TEXT NOT NULL,
    human_gates_json TEXT NOT NULL,
    approval_id     TEXT NOT NULL REFERENCES approvals (approval_id),
    approval_hash   TEXT NOT NULL,
    created_at_ms   INTEGER NOT NULL,
    UNIQUE (provider, account_id, action_key, params_hash, target_hash)
);

CREATE TABLE budget_ledger (
    entry_id        TEXT PRIMARY KEY,
    scope           TEXT NOT NULL,
    window_key      TEXT NOT NULL,
    run_id          TEXT REFERENCES runs (run_id),
    reserved_micros INTEGER NOT NULL CHECK (reserved_micros > 0),
    actual_micros   INTEGER,
    status          TEXT NOT NULL CHECK (status IN ('reserved', 'reconciled', 'expired_assumed_full')),
    expires_at_ms   INTEGER NOT NULL,
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL,
    retain_until_ms INTEGER NOT NULL
);
CREATE INDEX idx_budget_ledger_scope_window_status
    ON budget_ledger (scope, window_key, status);
CREATE INDEX idx_budget_ledger_status_expires
    ON budget_ledger (status, expires_at_ms);

CREATE TABLE watchdog_cursors (
    key           TEXT PRIMARY KEY,
    value_json    TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE audit_log (
    audit_id        TEXT PRIMARY KEY,
    principal_id    TEXT NOT NULL,
    action          TEXT NOT NULL,
    target_id       TEXT NOT NULL,
    outcome         TEXT NOT NULL,
    meta_json       TEXT NOT NULL,
    created_at_ms   INTEGER NOT NULL,
    retain_until_ms INTEGER NOT NULL
);
CREATE INDEX idx_audit_log_retain
    ON audit_log (retain_until_ms);
