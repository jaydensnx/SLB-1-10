-- Phase 2: host log (FR-09) -> Postgres. Run after schema.sql:
--   psql "$PGDSN" -f schema_host.sql

CREATE TABLE IF NOT EXISTS host_event (
    event_id    BIGSERIAL PRIMARY KEY,
    line_id     TEXT UNIQUE NOT NULL,          -- sha1 of the raw log line, so re-reads are safe
    ts          TIMESTAMPTZ NOT NULL,
    client_ip   INET,
    server_port INTEGER,
    method      TEXT,
    path        TEXT,
    status      INTEGER,                       -- 401 = failed login
    resp_bytes  BIGINT,
    username    TEXT,                          -- account name the client tried (may be wrong)
    user_agent  TEXT,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_host_event_ts  ON host_event (ts);
CREATE INDEX IF NOT EXISTS idx_host_event_src ON host_event (client_ip, ts);
