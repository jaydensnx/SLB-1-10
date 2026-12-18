#!/usr/bin/env python3
"""
Writes SYNTHETIC Zeek-style JSON logs plus a matching ground_truth.csv, so you can
smoke-test the database, the collector, the SQL rules and the scorer BEFORE Zeek is
working. These logs are fake. Do not report results from them.

    python3 make_sample_logs.py ./sample_logs
    ZEEK_LOG_DIR=./sample_logs python3 zeek_to_postgres.py --once
    psql "$PGDSN" -A -t -F, -f detect_thresholds.sql -o flags.csv
    python3 evaluate_spike.py ./sample_logs/ground_truth.csv ./sample_logs/notice.log --flags flags.csv
"""
import csv
import json
import os
import random
import sys
import time

random.seed(7)
out_dir = sys.argv[1] if len(sys.argv) > 1 else "./sample_logs"
os.makedirs(out_dir, exist_ok=True)

ATTACKER, TARGET = "192.168.56.10", "192.168.56.20"
t0 = time.time() - 3600
conns, notices, truth = [], [], []
uid = 0


def conn(ts, dport, state="SF", ob=120, rb=400, proto="tcp", svc="http", src=ATTACKER):
    global uid
    uid += 1
    conns.append({
        "ts": round(ts, 6), "uid": f"C{uid:08d}", "id.orig_h": src,
        "id.orig_p": random.randint(32768, 60999), "id.resp_h": TARGET,
        "id.resp_p": dport, "proto": proto, "service": svc,
        "duration": round(random.uniform(0.001, 0.3), 6),
        "orig_bytes": ob, "resp_bytes": rb, "conn_state": state, "history": "ShADadFf",
    })


t = t0
while t < t0 + 20 * 60:                               # 20 min of normal traffic
    conn(t, 80)
    conn(t + 0.2, 8443, svc="ssl", ob=900, rb=3000)
    t += random.uniform(1.5, 5)

t = t0 + 21 * 60                                      # port scan: 1000 ports in ~4 s
start = t
for p in range(1, 1001):
    conn(t, p, state="REJ", ob=0, rb=0, svc=None)
    t += 0.004
truth.append((start, t, "port_scan", "synthetic scan 1-1000"))
notices.append({"ts": t + 3, "note": "Scan::Port_Scan", "src": ATTACKER, "dst": TARGET,
                "msg": f"{ATTACKER} scanned at least 15 unique ports of host {TARGET}"})

t += 90                                               # burst to one closed port
start = t
for _ in range(200):
    conn(t, 4444, state="REJ", ob=0, rb=0, svc=None)
    t += 0.03
truth.append((start, t, "conn_burst", "synthetic burst to 4444"))      # Zeek misses this

t += 90                                               # odd-port probe
start = t
for p in (23, 2323, 5900, 8888, 31337):
    conn(t, p, state="REJ", ob=0, rb=0, svc=None)
    t += 0.1
truth.append((start, t, "odd_port_probe", "synthetic probe"))          # Zeek misses this

t += 90                                               # TLS bulk transfer
start = t
for _ in range(3):
    conn(t, 8443, svc="ssl", ob=2000, rb=50 * 1024 * 1024)
    t += 6
truth.append((start, t, "tls_bulk", "synthetic 3x50MB"))               # Zeek misses this

conns.sort(key=lambda r: r["ts"])
with open(os.path.join(out_dir, "conn.log"), "w") as fh:
    for r in conns:
        fh.write(json.dumps({k: v for k, v in r.items() if v is not None}) + "\n")
with open(os.path.join(out_dir, "notice.log"), "w") as fh:
    for r in notices:
        fh.write(json.dumps(r) + "\n")
with open(os.path.join(out_dir, "ground_truth.csv"), "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["ts_start", "ts_end", "type", "description"])
    for s, e, k, d in truth:
        w.writerow([int(s), int(e) + 1, k, d])
print(f"Wrote {len(conns)} conn records, {len(notices)} notice, {len(truth)} anomalies to {out_dir}")
