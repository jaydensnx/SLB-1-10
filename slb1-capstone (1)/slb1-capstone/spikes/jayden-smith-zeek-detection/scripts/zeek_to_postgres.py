#!/usr/bin/env python3
"""
Telemetry collector (spike): tail Zeek JSON logs and insert into Postgres.

Live capture:
    export ZEEK_LOG_DIR=/opt/zeek/logs/current
    export PGDSN="dbname=cve_spike user=spike password=changeme host=localhost"
    python3 zeek_to_postgres.py

Replay a pcap (logs land in the current directory), then ingest once and exit:
    zeek -C -r sample.pcap LogAscii::use_json=T
    ZEEK_LOG_DIR=. python3 zeek_to_postgres.py --once

Requires: pip install psycopg2-binary
"""
import argparse
import json
import logging
import os
import time
from datetime import datetime, timezone

import psycopg2
from psycopg2.extras import Json, execute_values

LOG_DIR = os.environ.get("ZEEK_LOG_DIR", "/opt/zeek/logs/current")
PGDSN = os.environ.get("PGDSN", "dbname=cve_spike user=spike host=localhost")
BATCH_SIZE = int(os.environ.get("BATCH_SIZE", "200"))
FLUSH_SECONDS = float(os.environ.get("FLUSH_SECONDS", "2"))
POLL_SECONDS = float(os.environ.get("POLL_SECONDS", "0.5"))

log = logging.getLogger("collector")


class LogTailer:
    """Follows one Zeek log file, surviving rotation (Zeek replaces the file)."""

    def __init__(self, path, from_end=False):
        self.path = path
        self.from_end = from_end
        self.fh = None
        self.inode = None

    def _open(self):
        try:
            fh = open(self.path, "r")
        except FileNotFoundError:
            return False
        if self.from_end:
            fh.seek(0, os.SEEK_END)
            self.from_end = False  # only skip history on the very first open
        self.fh = fh
        self.inode = os.fstat(fh.fileno()).st_ino
        return True

    def read_lines(self):
        if self.fh is None and not self._open():
            return []
        lines = []
        while True:
            pos = self.fh.tell()
            line = self.fh.readline()
            if not line:
                break
            if not line.endswith("\n"):  # partial line still being written
                self.fh.seek(pos)
                break
            lines.append(line)
        # Detect rotation after draining the old file
        try:
            if os.stat(self.path).st_ino != self.inode:
                self.fh.close()
                self.fh = None
        except FileNotFoundError:
            self.fh.close()
            self.fh = None
        return lines


def to_ts(epoch):
    return datetime.fromtimestamp(float(epoch), tz=timezone.utc)


def parse_conn(line):
    r = json.loads(line)
    if "uid" not in r or "ts" not in r:
        return None
    return (
        r["uid"],
        to_ts(r["ts"]),
        r.get("id.orig_h"),
        r.get("id.orig_p"),
        r.get("id.resp_h"),
        r.get("id.resp_p"),
        r.get("proto"),
        r.get("service"),
        r.get("duration"),
        r.get("orig_bytes"),
        r.get("resp_bytes"),
        r.get("conn_state"),
        r.get("history"),
    )


def parse_notice(line):
    r = json.loads(line)
    if "ts" not in r:
        return None
    return (
        to_ts(r["ts"]),
        r.get("note"),
        r.get("msg"),
        r.get("src"),
        r.get("dst"),
        r.get("p"),
        Json(r),
    )


CONN_SQL = """
INSERT INTO traffic_event
 (zeek_uid, ts, src_ip, src_port, dst_ip, dst_port, proto, service,
  duration, orig_bytes, resp_bytes, conn_state, history)
VALUES %s ON CONFLICT (zeek_uid) DO NOTHING
"""

NOTICE_SQL = """
INSERT INTO zeek_notice (ts, note, msg, src_ip, dst_ip, dst_port, raw)
VALUES %s ON CONFLICT DO NOTHING
"""

SOURCES = {
    "conn": ("conn.log", parse_conn, CONN_SQL),
    "notice": ("notice.log", parse_notice, NOTICE_SQL),
}


def connect():
    while True:
        try:
            conn = psycopg2.connect(PGDSN)
            conn.autocommit = False
            return conn
        except psycopg2.OperationalError as exc:
            log.warning("DB unavailable (%s); retrying in 5s", exc)
            time.sleep(5)


def flush(conn, sql, rows):
    """Insert rows; on failure keep them buffered (never drop telemetry silently)."""
    if not rows:
        return conn, True
    try:
        with conn.cursor() as cur:
            execute_values(cur, sql, rows)
        conn.commit()
        return conn, True
    except psycopg2.Error as exc:
        log.warning("Insert failed (%s); keeping %d rows buffered", exc, len(rows))
        try:
            conn.close()
        except Exception:
            pass
        return connect(), False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true",
                    help="ingest what's on disk, flush, and exit (pcap replay)")
    ap.add_argument("--from-end", action="store_true",
                    help="skip existing log history and only ingest new lines")
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    tailers = {
        name: LogTailer(os.path.join(LOG_DIR, fname), from_end=args.from_end)
        for name, (fname, _, _) in SOURCES.items()
    }
    buffers = {name: [] for name in SOURCES}
    counts = {name: 0 for name in SOURCES}
    last_flush = time.monotonic()
    conn = connect()

    log.info("Watching %s", LOG_DIR)
    while True:
        got_any = False
        for name, tailer in tailers.items():
            _, parser, _ = SOURCES[name]
            for line in tailer.read_lines():
                got_any = True
                try:
                    row = parser(line)
                except (ValueError, KeyError) as exc:
                    log.warning("Skipping bad %s line: %s", name, exc)
                    continue
                if row:
                    buffers[name].append(row)

        due = time.monotonic() - last_flush >= FLUSH_SECONDS
        full = any(len(b) >= BATCH_SIZE for b in buffers.values())
        if due or full or (args.once and not got_any):
            for name, (_, _, sql) in SOURCES.items():
                n = len(buffers[name])
                conn, ok = flush(conn, sql, buffers[name])
                if ok:
                    counts[name] += n
                    buffers[name] = []
            last_flush = time.monotonic()

        if args.once and not got_any and not any(buffers.values()):
            log.info("Done. Processed conn=%d notice=%d (duplicates are skipped; "
                     "check SELECT count(*) for rows actually stored)",
                     counts["conn"], counts["notice"])
            break
        if not got_any:
            time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
