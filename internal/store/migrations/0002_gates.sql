-- Gates/flows G1 (docs/GATES_AND_FLOWS.md §5.2): unified gate
-- episodes, action idempotency, consumed mailbox messages,
-- flow-state health. Forward-only; zero edits to 0001_init.sql.
-- (TAP_APPROVE's spend-envelope migration was also numbered 0002
-- in its design; it renumbers when Phase 2 G9 lands.)
--
-- Run-less approvals: run_id/watch_id/executor_node_id/lease_* are
-- nullable ONLY as the CHECKs below tie them to approval_kind
-- (flow_patch: all NULL; first_attempt pre-run: watch-bound, run
-- tuple NULL; everything else fully bound).
CREATE TABLE gate_episodes (
    episode_id       TEXT PRIMARY KEY,
    gate_type        TEXT NOT NULL CHECK (gate_type IN (
                         'gate_human_approval','gate_mailbox_check','gate_site_challenge',
                         'gate_payment_permit','gate_agent_interpret','gate_terms_ack',
                         'gate_secret_inject','gate_owner_intervention','gate_delete_permit',
                         'gate_consent_ack','gate_reauth')),
    approval_kind    TEXT NOT NULL DEFAULT '' CHECK (approval_kind IN (
                         '','ask_book','ask_change','ask_spend','compile_down',
                         'flow_patch','first_attempt')),
    run_id           TEXT REFERENCES runs (run_id),
    watch_id         TEXT REFERENCES watches (watch_id),
    provider         TEXT NOT NULL,
    account_id       TEXT NOT NULL,
    executor_node_id TEXT REFERENCES executors (node_id),
    lease_id         TEXT,
    lease_generation INTEGER CHECK (lease_generation IS NULL OR lease_generation >= 0),
    hold_id          TEXT NOT NULL DEFAULT '',
    step_key         TEXT NOT NULL,
    route_id         TEXT NOT NULL DEFAULT '',
    stage_idx        INTEGER NOT NULL DEFAULT 0,
    stage_deadline_ms INTEGER,
    responder_class  TEXT NOT NULL CHECK (responder_class IN (
                         'human_push','agent_claim','mailbox_poller',
                         'ai_harness','deterministic')),
    claim_principal  TEXT NOT NULL DEFAULT '',
    claim_gen        INTEGER NOT NULL DEFAULT 0,
    claim_expires_ms INTEGER,
    claim_token_hash TEXT NOT NULL DEFAULT '',
    progress_seq     INTEGER NOT NULL DEFAULT 0,
    last_heartbeat_ms INTEGER,
    answer_token_hash TEXT NOT NULL DEFAULT '',
    actions_enqueued INTEGER NOT NULL DEFAULT 0,
    budget_ms        INTEGER NOT NULL DEFAULT 0,
    blocking         INTEGER NOT NULL DEFAULT 1 CHECK (blocking IN (0,1)),
    parent_episode_id TEXT REFERENCES gate_episodes (episode_id),
    suspended_at_ms  INTEGER,
    scope_hash       TEXT NOT NULL DEFAULT '',
    client_open_tok  TEXT NOT NULL,
    target_hash      TEXT NOT NULL DEFAULT '',
    pause_id         TEXT REFERENCES pauses (pause_id),
    approval_id      TEXT REFERENCES approvals (approval_id),
    status           TEXT NOT NULL CHECK (status IN (
                         'open','claimed','suspended','answered','expired','cancelled','failed','abandoned','withdrawn')),
    close_reason     TEXT NOT NULL DEFAULT 'none',
    outcome_enum     TEXT NOT NULL DEFAULT '' CHECK (outcome_enum IN (
                         '','answered','declined','expired','cancelled','failed','abandoned','withdrawn')),
    failure_kind     TEXT NOT NULL DEFAULT 'none',
    gate_kind        TEXT NOT NULL DEFAULT 'none',
    opened_at_ms     INTEGER NOT NULL,
    deadline_ms      INTEGER NOT NULL,
    answered_at_ms   INTEGER,
    closed_at_ms     INTEGER,
    retain_until_ms  INTEGER NOT NULL,
    CHECK ((gate_type = 'gate_human_approval') = (approval_kind <> '')),
    -- Run tuple is all-or-none: no partial lease/executor binding.
    CHECK (
        (run_id IS NOT NULL AND executor_node_id IS NOT NULL
         AND lease_id IS NOT NULL AND lease_generation IS NOT NULL) OR
        (run_id IS NULL AND executor_node_id IS NULL
         AND lease_id IS NULL AND lease_generation IS NULL)),
    -- Nullability tied to approval kind: flow_patch is
    -- run-less/watch-less; first_attempt may open pre-run but
    -- stays watch-bound; all else fully bound.
    CHECK (CASE
        WHEN approval_kind = 'flow_patch'
            THEN run_id IS NULL AND watch_id IS NULL
        WHEN approval_kind = 'first_attempt' AND run_id IS NULL
            THEN watch_id IS NOT NULL
        ELSE run_id IS NOT NULL AND watch_id IS NOT NULL
    END),
    -- Run-less episodes block nothing and must carry their bound
    -- preimage hash.
    CHECK (run_id IS NOT NULL OR (blocking = 0 AND parent_episode_id IS NULL
        AND pause_id IS NULL AND hold_id = '' AND target_hash <> '')),
    CHECK ((status = 'withdrawn') = (outcome_enum = 'withdrawn')),
    CHECK (status <> 'withdrawn' OR approval_kind = 'flow_patch'),
    CHECK (
        (status IN ('open','claimed','suspended') AND closed_at_ms IS NULL) OR
        (status NOT IN ('open','claimed','suspended') AND closed_at_ms IS NOT NULL)
    )
);
CREATE UNIQUE INDEX idx_gate_episodes_one_active_blocking_per_run
    ON gate_episodes (run_id) WHERE status IN ('open','claimed') AND blocking = 1;
-- Open-token dedupe (NULLs would defeat a table UNIQUE): scoped
-- per run when run-bound, per bound preimage when run-less.
CREATE UNIQUE INDEX idx_gate_episodes_open_tok_runbound
    ON gate_episodes (executor_node_id, run_id, client_open_tok) WHERE run_id IS NOT NULL;
CREATE UNIQUE INDEX idx_gate_episodes_open_tok_runless
    ON gate_episodes (gate_type, approval_kind, provider, target_hash, client_open_tok)
    WHERE run_id IS NULL;
CREATE TABLE gate_actions (
    episode_id TEXT NOT NULL REFERENCES gate_episodes (episode_id),
    claim_gen INTEGER NOT NULL,
    client_action_token TEXT NOT NULL,
    result_hash TEXT NOT NULL DEFAULT '',
    created_at_ms INTEGER NOT NULL,
    retain_until_ms INTEGER NOT NULL,
    UNIQUE (episode_id, claim_gen, client_action_token)
);  -- idempotency, retained 7 days (F17)
CREATE INDEX idx_gate_episodes_status_deadline
    ON gate_episodes (status, deadline_ms);
CREATE INDEX idx_gate_episodes_provider_acct_type_opened
    ON gate_episodes (provider, account_id, gate_type, opened_at_ms);
CREATE INDEX idx_gate_episodes_retain ON gate_episodes (retain_until_ms);

-- Restart-safe single-use registry for mailbox messages (zero
-- values stored!).
CREATE TABLE consumed_gate_messages (
    mailbox_ref      TEXT NOT NULL,
    message_id_hash  TEXT NOT NULL,
    episode_id       TEXT NOT NULL REFERENCES gate_episodes (episode_id),
    run_id           TEXT NOT NULL REFERENCES runs (run_id),
    hold_id          TEXT NOT NULL,
    watch_id         TEXT NOT NULL REFERENCES watches (watch_id),
    consumed_at_ms   INTEGER NOT NULL,
    retain_until_ms  INTEGER NOT NULL,
    PRIMARY KEY (mailbox_ref, message_id_hash)
);
CREATE INDEX idx_consumed_gate_messages_retain ON consumed_gate_messages (retain_until_ms);

-- Live selector-rot / anchor drift health per (provider, state_id).
CREATE TABLE flow_state_health (
    provider           TEXT NOT NULL,
    state_id           TEXT NOT NULL,
    runtime_status     TEXT NOT NULL CHECK (runtime_status IN ('healthy', 'demoted_rot')),
    consecutive_misses INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_misses >= 0),
    drift_events_1h    INTEGER NOT NULL DEFAULT 0 CHECK (drift_events_1h >= 0),
    obs_window_json    TEXT NOT NULL DEFAULT '',  -- last-20 obs bitset (F25)
    health_rev         INTEGER NOT NULL DEFAULT 0,
    last_reason        TEXT NOT NULL DEFAULT '',
    demoted_at_ms      INTEGER,
    updated_at_ms      INTEGER NOT NULL,
    PRIMARY KEY (provider, state_id)
);

-- Coordinator-stamped once intent (F11): hold-bearing gates bind
-- to a recorded intent, not a bare executor assertion.
CREATE TABLE gate_once_intents (
    run_id         TEXT NOT NULL REFERENCES runs (run_id),
    step_key       TEXT NOT NULL,
    recorded_at_ms INTEGER NOT NULL,
    PRIMARY KEY (run_id, step_key)
);

-- Pull-responder heartbeats for the availability predicate
-- (§2.3): coordinator-observed, never caller-asserted capability.
CREATE TABLE gate_responder_heartbeats (
    principal_id      TEXT PRIMARY KEY,
    responder_class   TEXT NOT NULL CHECK (responder_class IN (
                          'agent_claim','mailbox_poller','ai_harness')),
    last_heartbeat_ms INTEGER NOT NULL,
    available_slots   INTEGER NOT NULL DEFAULT 0 CHECK (available_slots >= 0),
    last_probe_ok_ms  INTEGER NOT NULL DEFAULT 0
);
