/// Reference PostgreSQL schema for multi-node durable queue storage in `mailox`.
///
/// Designed around `SELECT ... FOR UPDATE SKIP LOCKED` for horizontal worker scaling.
pub const POSTGRES_SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS crate::queue (
    id              UUID PRIMARY KEY,
    sender          TEXT NOT NULL,
    recipients      TEXT[] NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('active', 'deferred', 'in_flight', 'delivered', 'bounced', 'held')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    size_bytes      BIGINT NOT NULL,
    last_error      TEXT,
    client_ip       INET,
    auth_user       TEXT,
    body            BYTEA NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mxwire_queue_due
    ON crate::queue (next_attempt_at)
    WHERE status IN ('active', 'deferred');
";
