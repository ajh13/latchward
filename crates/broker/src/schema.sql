CREATE TABLE IF NOT EXISTS control (
    id INTEGER PRIMARY KEY CHECK(id=1), epoch INTEGER NOT NULL,
    paused INTEGER NOT NULL, policy TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS inventory (
    name TEXT PRIMARY KEY, binding TEXT NOT NULL, enabled INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
    id TEXT PRIMARY KEY, rev INTEGER NOT NULL, workload TEXT NOT NULL,
    target TEXT NOT NULL, verb TEXT NOT NULL, allowed TEXT NOT NULL,
    start INTEGER NOT NULL, end INTEGER NOT NULL, expires INTEGER NOT NULL,
    remaining INTEGER NOT NULL, per_minute INTEGER NOT NULL,
    bucket INTEGER, uses INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS admissions (
    fence INTEGER PRIMARY KEY AUTOINCREMENT, intent TEXT UNIQUE NOT NULL,
    slot TEXT, active INTEGER NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX IF NOT EXISTS busy ON admissions(slot) WHERE active=1;
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY, event TEXT NOT NULL, previous TEXT NOT NULL, digest TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS immutable BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'immutable'); END;
CREATE TRIGGER IF NOT EXISTS permanent BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'permanent'); END;
CREATE TABLE IF NOT EXISTS agents (
    sender TEXT PRIMARY KEY, workload TEXT UNIQUE NOT NULL, expires INTEGER NOT NULL,
    restricted INTEGER NOT NULL, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS tasks (
    handle TEXT PRIMARY KEY, id TEXT UNIQUE NOT NULL, sender TEXT NOT NULL REFERENCES agents(sender),
    grant_id TEXT NOT NULL REFERENCES grants(id), rev INTEGER NOT NULL, epoch INTEGER NOT NULL,
    expires INTEGER NOT NULL, budget INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS approvals (
    intent TEXT PRIMARY KEY, valid_until INTEGER NOT NULL, spent INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS requests (
    key TEXT PRIMARY KEY, shape TEXT NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS frames (
    sender TEXT PRIMARY KEY, minute INTEGER NOT NULL, hits INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rollouts (
    intent TEXT PRIMARY KEY REFERENCES admissions(intent),
    commit_id TEXT NOT NULL, artifact TEXT NOT NULL, verifier BLOB NOT NULL,
    phase TEXT NOT NULL, receipt TEXT
);
CREATE TABLE IF NOT EXISTS synthetic_admin (
    action TEXT PRIMARY KEY, change_digest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS deployment_scope (
    service TEXT PRIMARY KEY, environment TEXT NOT NULL, repository TEXT NOT NULL
);
-- One pinned synthetic executor. Resume stays locally paused until acknowledged.
CREATE TABLE IF NOT EXISTS executor_control (
    id INTEGER PRIMARY KEY CHECK(id=1), verifier BLOB NOT NULL,
    issuer TEXT NOT NULL, target_paused INTEGER NOT NULL, acknowledged INTEGER NOT NULL, receipt BLOB
);
CREATE TABLE IF NOT EXISTS seals (
    intent TEXT PRIMARY KEY REFERENCES admissions(intent), proof BLOB NOT NULL
);
-- Retain generation transitions, including on verified audit restore.
CREATE INDEX IF NOT EXISTS executor_transitions ON audit(seq)
    WHERE json_extract(event,'$.kind') IN ('executor_lost','executor_replaced');
-- Broker-local evidence only. No bearer handle or signed ticket.
CREATE TABLE IF NOT EXISTS recovery (
    intent TEXT PRIMARY KEY REFERENCES admissions(intent), body BLOB NOT NULL
);
-- Unsigned, immutable evidence. No path signs a retained ticket again.
CREATE TABLE IF NOT EXISTS tickets (
    intent TEXT PRIMARY KEY REFERENCES admissions(intent), body BLOB NOT NULL
);
CREATE TRIGGER IF NOT EXISTS ticket_immutable BEFORE UPDATE ON tickets BEGIN SELECT RAISE(ABORT,'immutable'); END;
CREATE TRIGGER IF NOT EXISTS ticket_permanent BEFORE DELETE ON tickets BEGIN SELECT RAISE(ABORT,'permanent'); END;
CREATE TABLE IF NOT EXISTS signed_history (
    intent TEXT REFERENCES admissions(intent), phase TEXT, proof BLOB NOT NULL,
    PRIMARY KEY(intent,phase)
);
CREATE TRIGGER IF NOT EXISTS proof_immutable BEFORE UPDATE ON signed_history BEGIN SELECT RAISE(ABORT,'immutable'); END;
CREATE TRIGGER IF NOT EXISTS proof_permanent BEFORE DELETE ON signed_history BEGIN SELECT RAISE(ABORT,'permanent'); END;

-- SQLite REPLACE can remove conflicting rows without firing DELETE
-- triggers. Protect the natural key and any separate SQLite row ID.
CREATE TRIGGER IF NOT EXISTS audit_unique BEFORE INSERT ON audit
WHEN EXISTS(SELECT 1 FROM audit WHERE seq=NEW.seq)
BEGIN SELECT RAISE(ABORT,'duplicate'); END;
CREATE TRIGGER IF NOT EXISTS ticket_unique BEFORE INSERT ON tickets
WHEN EXISTS(SELECT 1 FROM tickets WHERE intent=NEW.intent OR rowid=NEW.rowid)
BEGIN SELECT RAISE(ABORT,'duplicate'); END;
CREATE TRIGGER IF NOT EXISTS proof_unique BEFORE INSERT ON signed_history
WHEN EXISTS(SELECT 1 FROM signed_history WHERE (intent=NEW.intent AND phase=NEW.phase) OR rowid=NEW.rowid)
BEGIN SELECT RAISE(ABORT,'duplicate'); END;

CREATE TRIGGER IF NOT EXISTS seal_immutable BEFORE UPDATE ON seals BEGIN SELECT RAISE(ABORT,'immutable seal'); END;
CREATE TRIGGER IF NOT EXISTS seal_permanent BEFORE DELETE ON seals BEGIN SELECT RAISE(ABORT,'permanent seal'); END;
CREATE TRIGGER IF NOT EXISTS seal_unique BEFORE INSERT ON seals
WHEN EXISTS(SELECT 1 FROM seals WHERE intent=NEW.intent OR rowid=NEW.rowid)
BEGIN SELECT RAISE(ABORT,'duplicate seal'); END;
