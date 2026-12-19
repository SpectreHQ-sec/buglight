-- buglight store: one SQLite file per project (~/bugbounty/<name>/data/db.sqlite).
-- Two linked graphs (asset + exploration) and everything that hangs off them.
-- Idempotent: applied in full on every open, then migrations run on top.

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

-- =====================================================================
-- Asset graph - what exists. Shared by everything in this project.
-- =====================================================================

CREATE TABLE IF NOT EXISTS asset (
    id          INTEGER PRIMARY KEY,
    type        TEXT NOT NULL CHECK (type IN
                  ('root_domain','subdomain','ip','service','app','endpoint')),
    parent_id   INTEGER REFERENCES asset(id) ON DELETE CASCADE,
    -- Dedup identity per type: host for domains, 'ip:port/service' for services,
    -- 'METHOD url' for endpoints. Code computes it; the DB enforces uniqueness.
    key         TEXT NOT NULL,
    -- Structured attributes: ports, technologies, params, status, title, ...
    data        TEXT NOT NULL DEFAULT '{}',
    first_seen  TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    last_seen   TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_asset_key ON asset(type, key);
CREATE INDEX IF NOT EXISTS idx_asset_parent   ON asset(parent_id);
CREATE INDEX IF NOT EXISTS idx_asset_seen     ON asset(last_seen DESC);

-- =====================================================================
-- Exploration graph - what was tried, what it produced, and why.
-- =====================================================================

CREATE TABLE IF NOT EXISTS node (
    id             INTEGER PRIMARY KEY,
    kind           TEXT NOT NULL CHECK (kind IN ('goal','intent','fact','finding','hint','digest')),
    state          TEXT NOT NULL,
    payload        TEXT NOT NULL DEFAULT '{}',
    priority       INTEGER NOT NULL DEFAULT 0,
    -- Cold-digest bookkeeping (see coldgraph.py): the round a node went cold
    -- (NULL = hot or not yet measured) and a content version the digest
    -- signature reads for change detection.
    cold_since_round INTEGER,
    content_version  INTEGER NOT NULL DEFAULT 1,
    -- Intent claim lease: owner holds the claim, unclaim_token fences stale
    -- claimers out, heartbeat_at renews the lease. Sweeper reopens stale rows.
    owner          TEXT,
    unclaim_token  TEXT,
    heartbeat_at   TEXT,
    blocked_reason TEXT,
    created_at     TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    updated_at     TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    completed_at   TEXT,
    CONSTRAINT ck_node_state CHECK (
        (kind='intent'  AND state IN ('open','running','paused','done','blocked','exhausted','stopped','deleted')) OR
        (kind='goal'    AND state IN ('open','met','abandoned')) OR
        (kind='fact'    AND state IN ('confirmed','dismissed')) OR
        (kind='finding' AND state IN ('confirmed','dismissed')) OR
        (kind='hint'    AND state IN ('active','consumed','abandoned')) OR
        (kind='digest'  AND state IN ('active','superseded'))
    )
);

-- content_version is the digest signature's change key: any write that
-- touches a node's content (state or payload) bumps it. A trigger, so every
-- write path is covered - the store methods and the raw SQL in tools.py -
-- without each of them remembering. It fires on state/payload updates only,
-- so its own content_version write does not re-fire it.
CREATE TRIGGER IF NOT EXISTS node_content_touch
AFTER UPDATE OF state, payload ON node
BEGIN
    UPDATE node SET content_version = content_version + 1 WHERE id = NEW.id;
END;
CREATE INDEX IF NOT EXISTS idx_node_kind     ON node(kind, state);
CREATE INDEX IF NOT EXISTS idx_node_frontier ON node(priority DESC)
    WHERE kind='intent' AND state='open';
CREATE INDEX IF NOT EXISTS idx_node_lease    ON node(heartbeat_at)
    WHERE kind='intent' AND state='running';

CREATE TABLE IF NOT EXISTS edge (
    src_id  INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
    dst_id  INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
    -- covers is the cold-digest layer (digest → folded member), not
    -- exploration causality - see coldgraph.py.
    rel     TEXT NOT NULL CHECK (rel IN ('spawns','derived_from','yields','proves','covers')),
    created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    PRIMARY KEY (src_id, rel, dst_id),
    CHECK (src_id <> dst_id)
);
CREATE INDEX IF NOT EXISTS idx_edge_src ON edge(src_id, rel);
CREATE INDEX IF NOT EXISTS idx_edge_dst ON edge(dst_id, rel);

-- =====================================================================
-- Meta - small engagement-wide counters. Today: the planner-round counter
-- the cold-digest debounce measures age against (coldgraph.py).
-- =====================================================================

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Anchors tie exploration nodes to the assets they concern: which assets a
-- direction touched, which intents tested an asset. This powers coverage.
CREATE TABLE IF NOT EXISTS anchor (
    node_id  INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
    asset_id INTEGER NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
    PRIMARY KEY (node_id, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_anchor_asset ON anchor(asset_id);

-- =====================================================================
-- Coverage ledger - what was examined for which risk class, incl. negatives,
-- so an absent finding is never read as a clean target.
-- =====================================================================

CREATE TABLE IF NOT EXISTS coverage (
    id         INTEGER PRIMARY KEY,
    surface    TEXT NOT NULL,          -- URL, endpoint, parameter, host, feature
    asset_id   INTEGER REFERENCES asset(id) ON DELETE SET NULL,
    risk_area  TEXT NOT NULL,          -- risk class: sqli, xss, idor, authz, ...
    outcome    TEXT NOT NULL CHECK (outcome IN
                 ('reported','no_issue_found','ruled_out','not_applicable','needs_follow_up')),
    evidence   TEXT,                   -- node/traffic id that shows the test (required for no_issue_found)
    reason     TEXT,                   -- why ruled out / not applicable
    discovery  TEXT,                   -- JSON artifact when claiming a route space exhausted
    intent_id  INTEGER REFERENCES node(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_coverage_surface ON coverage(surface, risk_area);
CREATE INDEX IF NOT EXISTS idx_coverage_asset   ON coverage(asset_id);

-- =====================================================================
-- Traffic + blobs - captured exchanges. Traffic is disposable; evidence
-- (below) keeps the proof alive independently of it.
-- =====================================================================

CREATE TABLE IF NOT EXISTS blob (
    sha        TEXT PRIMARY KEY,
    size       INTEGER NOT NULL,
    mime       TEXT NOT NULL DEFAULT 'application/octet-stream',
    path       TEXT NOT NULL,          -- relative to data/blobs/
    ref_count  INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);

CREATE TABLE IF NOT EXISTS traffic (
    id           INTEGER PRIMARY KEY,
    asset_id     INTEGER REFERENCES asset(id) ON DELETE SET NULL,
    intent_id    INTEGER REFERENCES node(id) ON DELETE SET NULL,
    actor        TEXT NOT NULL DEFAULT 'client',  -- which tool/agent sent it
    method       TEXT NOT NULL,
    url          TEXT NOT NULL,
    host         TEXT NOT NULL,
    status       INTEGER,
    req_headers  TEXT NOT NULL DEFAULT '{}',
    req_body_sha TEXT REFERENCES blob(sha),
    resp_headers TEXT NOT NULL DEFAULT '{}',
    resp_body_sha TEXT REFERENCES blob(sha),
    resp_len     INTEGER,
    mime         TEXT,
    duration_ms  INTEGER,
    identity_id  INTEGER REFERENCES identity(id),
    created_at   TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_traffic_host   ON traffic(host, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_traffic_intent ON traffic(intent_id);
CREATE INDEX IF NOT EXISTS idx_traffic_url    ON traffic(url);

-- =====================================================================
-- Evidence + reports - a finding's proof survives traffic pruning.
-- =====================================================================

CREATE TABLE IF NOT EXISTS evidence (
    id         INTEGER PRIMARY KEY,
    node_id    INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,  -- the finding node
    kind       TEXT NOT NULL CHECK (kind IN ('traffic','blob','text')),
    ref        TEXT,                   -- traffic id / blob sha / null for text
    quote      TEXT,                   -- verbatim excerpt that proves it
    created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_evidence_node ON evidence(node_id);

CREATE TABLE IF NOT EXISTS report (
    id         INTEGER PRIMARY KEY,
    node_id    INTEGER REFERENCES node(id) ON DELETE CASCADE,  -- NULL = engagement summary
    version    INTEGER NOT NULL,
    body       TEXT NOT NULL,
    state      TEXT NOT NULL DEFAULT 'draft' CHECK (state IN ('draft','exported')),
    flags      TEXT NOT NULL DEFAULT '[]',  -- redaction linter: kind+line, never values
    created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
-- versions run per subject: a finding's own line, or the engagement's
CREATE UNIQUE INDEX IF NOT EXISTS report_node_version
    ON report(node_id, version) WHERE node_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS report_engagement_version
    ON report(version) WHERE node_id IS NULL;

-- =====================================================================
-- Retests - a re-run of a finding's proof against the target. The snapshot
-- freezes what is being retested (finding + assets + constraints) so a later
-- edit cannot rewrite history. One active retest per finding (partial unique
-- index); a concluded retest accepts an identical retry of its result but
-- refuses a second, different verdict.
-- =====================================================================

CREATE TABLE IF NOT EXISTS retest (
    id             INTEGER PRIMARY KEY,
    finding_id     INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
    run_id         INTEGER REFERENCES run(id) ON DELETE SET NULL,
    state          TEXT NOT NULL DEFAULT 'pending'
                   CHECK (state IN ('pending','running','reproduced','fixed',
                                    'inconclusive','stopped','failed')),
    snapshot       TEXT NOT NULL,   -- {finding, assets, constraints, frozen_at}
    summary        TEXT,
    evidence       TEXT,
    verification_level INTEGER,     -- 0-4, set with the verdict only
    created_by     TEXT NOT NULL DEFAULT 'human',
    created_at     TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    updated_at     TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    verdict_set_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_retest_active ON retest(finding_id)
    WHERE state IN ('pending','running');
CREATE INDEX IF NOT EXISTS idx_retest_finding ON retest(finding_id, id);

-- =====================================================================
-- Identity - which account sent a request. Fingerprints only, no secrets:
-- secrets live in ~/.config/buglight/config.toml.
-- =====================================================================

CREATE TABLE IF NOT EXISTS identity (
    id          INTEGER PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,   -- SHA-256 of the credential
    kind        TEXT NOT NULL DEFAULT 'unknown',
    label       TEXT NOT NULL DEFAULT '',
    data        TEXT NOT NULL DEFAULT '{}',
    first_seen  TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    last_seen   TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);

-- =====================================================================
-- OAST - out-of-band callback sessions and the interactions they catch.
-- What a session row holds is workbench-generated polling material
-- (correlation id, poll secret, our decryption key) - like a claim lease
-- token, not a user credential. Events are evidence: what touched the
-- callback, from where, and what it said.
-- =====================================================================

CREATE TABLE IF NOT EXISTS oob_session (
    id             INTEGER PRIMARY KEY,
    base_url       TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    secret_key     TEXT NOT NULL,
    private_key    TEXT NOT NULL,       -- PKCS#8 PEM, ours to decrypt with
    token          TEXT NOT NULL DEFAULT '',
    created_at     TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    last_poll_at   TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_oob_session
    ON oob_session(base_url, correlation_id);

CREATE TABLE IF NOT EXISTS oob_event (
    id              INTEGER PRIMARY KEY,
    session_id      INTEGER REFERENCES oob_session(id) ON DELETE CASCADE,
    intent_id       INTEGER REFERENCES node(id) ON DELETE SET NULL,
    protocol        TEXT NOT NULL,      -- dns | http | smtp | ...
    unique_id       TEXT NOT NULL,
    full_id         TEXT,
    q_type          TEXT,
    remote_address  TEXT,
    raw_request     TEXT,
    raw_response    TEXT,
    event_time      TEXT,
    note            TEXT,               -- what the planter claims this proves
    created_at      TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    UNIQUE (session_id, unique_id, event_time, protocol)
);
CREATE INDEX IF NOT EXISTS idx_oob_event_intent ON oob_event(intent_id);

-- =====================================================================
-- Mailbox - messages fetched for a named identity. Evidence like a traffic
-- row: who wrote, what they said, and the links/codes that can be acted on.
-- The IMAP credential is config-only and never lands here.
-- =====================================================================

CREATE TABLE IF NOT EXISTS mail_message (
    id             INTEGER PRIMARY KEY,
    identity_label TEXT NOT NULL,           -- the identity as named in config
    intent_id      INTEGER REFERENCES node(id) ON DELETE SET NULL,
    message_id     TEXT NOT NULL,           -- Message-ID header; dedup key
    from_addr      TEXT NOT NULL DEFAULT '',
    to_addr        TEXT NOT NULL DEFAULT '',
    subject        TEXT NOT NULL DEFAULT '',
    body           TEXT NOT NULL DEFAULT '',
    links          TEXT NOT NULL DEFAULT '[]',   -- json array, in order
    codes          TEXT NOT NULL DEFAULT '[]',   -- json array, one-time codes
    received_at    TEXT NOT NULL DEFAULT '',
    note           TEXT,                    -- what the checker expects from this mail
    created_at     TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    UNIQUE (identity_label, message_id)
);
CREATE INDEX IF NOT EXISTS idx_mail_message_intent ON mail_message(intent_id);

-- =====================================================================
-- Runs + activity - one row per agent run; every tool call and write-back
-- lands in activity. This is the worker trace and the audit log in one.
-- =====================================================================

CREATE TABLE IF NOT EXISTS run (
    id            INTEGER PRIMARY KEY,
    agent         TEXT NOT NULL,
    objective     TEXT NOT NULL DEFAULT '',
    state         TEXT NOT NULL DEFAULT 'running'
                    CHECK (state IN ('running','done','stopped','exhausted','failed')),
    budget_tokens INTEGER,
    budget_turns  INTEGER,
    spent_tokens  INTEGER NOT NULL DEFAULT 0,
    spent_turns   INTEGER NOT NULL DEFAULT 0,
    started_at    TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    ended_at      TEXT
);

CREATE TABLE IF NOT EXISTS activity (
    id         INTEGER PRIMARY KEY,
    run_id     INTEGER REFERENCES run(id) ON DELETE SET NULL,
    node_id    INTEGER REFERENCES node(id) ON DELETE SET NULL,
    actor      TEXT NOT NULL,           -- 'planner', 'worker#1', 'cli', 'human'
    kind       TEXT NOT NULL,           -- tool_call | result | writeback | decision | error
    summary    TEXT NOT NULL,
    detail     TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_activity_run  ON activity(run_id, id);
CREATE INDEX IF NOT EXISTS idx_activity_node ON activity(node_id, id);

-- LLM call metering - one row per model call: who asked, what it cost,
-- how it ended. The debugging surface for a tour that misbehaves; the
-- optional trace column holds the exchange itself when llm_trace is on.
CREATE TABLE IF NOT EXISTS llm_call (
    id                INTEGER PRIMARY KEY,
    run_id            INTEGER REFERENCES run(id) ON DELETE SET NULL,
    actor             TEXT NOT NULL,
    intent_id         INTEGER REFERENCES node(id) ON DELETE SET NULL,
    model             TEXT NOT NULL DEFAULT '',
    latency_ms        INTEGER,
    prompt_tokens     INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    cached_tokens     INTEGER NOT NULL DEFAULT 0,
    status            TEXT NOT NULL DEFAULT 'ok',
    error             TEXT,
    trace             TEXT,
    created_at        TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_llm_call_run ON llm_call(run_id, id);

-- =====================================================================
-- Views - findings are nodes; this is the queryable face of kind='finding'.
-- Two independent axes live in the payload: verification (machine, set only
-- by checked proof) and triage (human, never touched by agents).
-- =====================================================================

-- IF NOT EXISTS on a view just dropped looks redundant. It is the guard for
-- two connections running this script at once: if the other one's CREATE
-- lands between our DROP and our CREATE, we skip instead of dying.
DROP VIEW IF EXISTS finding;
CREATE VIEW IF NOT EXISTS finding AS
SELECT id,
       json_extract(payload, '$.title')        AS title,
       json_extract(payload, '$.class')        AS class,
       json_extract(payload, '$.severity')     AS severity,
       json_extract(payload, '$.cvss_vector')  AS cvss_vector,
       json_extract(payload, '$.cvss_score')   AS cvss_score,
       json_extract(payload, '$.confidence')   AS confidence,
       json_extract(payload, '$.proof_basis')  AS proof_basis,
       json_extract(payload, '$.verification') AS verification,
       json_extract(payload, '$.verification_level') AS verification_level,
       json_extract(payload, '$.triage')       AS triage,
       -- a composite finding is a proven chain: its links compose into one
       -- higher-impact defect, scored from the chained end state.
       json_extract(payload, '$.composite')     AS composite,
       json_extract(payload, '$.chain')         AS chain,
       state, payload, created_at, completed_at
FROM node WHERE kind = 'finding';

CREATE VIEW IF NOT EXISTS frontier AS
SELECT id, payload, priority, created_at
FROM node WHERE kind = 'intent' AND state = 'open'
ORDER BY priority DESC, id;
