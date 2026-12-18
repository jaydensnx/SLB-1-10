-- Spike schema: Zeek telemetry -> Postgres (matches D4 TrafficEvent entity)
-- Run with: psql -d cve_spike -f schema.sql

CREATE TABLE IF NOT EXISTS traffic_event (
    event_id    BIGSERIAL PRIMARY KEY,
    zeek_uid    TEXT UNIQUE NOT NULL,          -- dedupe key so re-reads are safe
    ts          TIMESTAMPTZ NOT NULL,
    src_ip      INET,
    src_port    INTEGER,
    dst_ip      INET,
    dst_port    INTEGER,
    proto       TEXT,
    service     TEXT,
    duration    DOUBLE PRECISION,
    orig_bytes  BIGINT,
    resp_bytes  BIGINT,
    conn_state  TEXT,                          -- e.g. S0 (no reply), REJ, SF
    history     TEXT,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_traffic_event_ts  ON traffic_event (ts);
CREATE INDEX IF NOT EXISTS idx_traffic_event_src ON traffic_event (src_ip, ts);

-- Zeek's own detections, kept so you can measure how much Zeek catches by itself
CREATE TABLE IF NOT EXISTS zeek_notice (
    notice_id   BIGSERIAL PRIMARY KEY,
    ts          TIMESTAMPTZ NOT NULL,
    note        TEXT,                          -- e.g. Scan::Port_Scan
    msg         TEXT,
    src_ip      INET,
    dst_ip      INET,
    dst_port    INTEGER,
    raw         JSONB,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (ts, note, src_ip, dst_ip)
);

CREATE INDEX IF NOT EXISTS idx_zeek_notice_ts ON zeek_notice (ts);
