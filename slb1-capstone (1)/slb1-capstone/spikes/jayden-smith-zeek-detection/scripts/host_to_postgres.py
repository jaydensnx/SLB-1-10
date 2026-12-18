#!/usr/bin/env python3
"""
Host-log collector (phase 2, FR-09): tail target_server.py's JSON access log into Postgres.

    export PGDSN="dbname=cve_spike user=spike password=... host=localhost"
    export HOST_LOG=$HOME/spike/host_access.log      # default: ./host_access.log
    python3 host_to_postgres.py            # keep running during the test
    python3 host_to_postgres.py --once     # ingest what is on disk, then exit

Reuses the rotation-safe tailer and DB retry logic from zeek_to_postgres.py.
"""
import argparse
import hashlib
import json
import logging
import os
import time

from zeek_to_postgres import LogTailer, flush, connect, to_ts

HOST_LOG = os.environ.get("HOST_LOG", "host_access.log")
FLUSH_SECONDS = float(os.environ.get("FLUSH_SECONDS", "2"))
POLL_SECONDS = float(os.environ.get("POLL_SECONDS", "0.5"))
log = logging.getLogger("host-collector")

SQL = """
INSERT INTO host_event
 (line_id, ts, client_ip, server_port, method, path, status, resp_bytes, username, user_agent)
VALUES %s ON CONFLICT (line_id) DO NOTHING
"""


def parse(line):
    r = json.loads(line)
    if "ts" not in r:
        return None
    return (hashlib.sha1(line.strip().encode()).hexdigest(), to_ts(r["ts"]),
            r.get("client_ip"), r.get("server_port"), r.get("method"), r.get("path"),
            r.get("status"), r.get("resp_bytes"), r.get("username"), r.get("user_agent"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    tailer, buf, total = LogTailer(HOST_LOG), [], 0
    conn, last = connect(), time.monotonic()
    log.info("Watching %s", HOST_LOG)
    while True:
        lines = tailer.read_lines()
        for line in lines:
            try:
                row = parse(line)
            except ValueError as exc:
                log.warning("Skipping bad line: %s", exc)
                continue
            if row:
                buf.append(row)
        if time.monotonic() - last >= FLUSH_SECONDS or len(buf) >= 200 or (args.once and not lines):
            n = len(buf)
            conn, ok = flush(conn, SQL, buf)
            if ok:
                total, buf = total + n, []
            last = time.monotonic()
        if args.once and not lines and not buf:
            log.info("Done. Processed %d host log lines (check SELECT count(*) FROM host_event)", total)
            break
        if not lines:
            time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
