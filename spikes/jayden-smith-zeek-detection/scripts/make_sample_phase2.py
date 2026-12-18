#!/usr/bin/env python3
"""
SYNTHETIC phase 2 data (fake Zeek logs + fake host log + ground truth) to smoke-test the
host collector, host rules, scorer and TLS comparison before the real run. Do not report
results from this.

    python3 make_sample_phase2.py ./sample_p2
"""
import csv, json, os, random, sys, time

random.seed(11)
out = sys.argv[1] if len(sys.argv) > 1 else "./sample_p2"
os.makedirs(out, exist_ok=True)
ATT, BEN, TGT = "192.168.56.10", "192.168.56.11", "192.168.56.20"
t0 = time.time() - 3600
conns, ssls, host, truth = [], [], [], []
n = 0


def req(ts, src, path, status, nbytes, user, port=8443, dur=0.05):
    global n
    n += 1
    uid = f"C{n:07d}"
    conns.append({"ts": round(ts, 6), "uid": uid, "id.orig_h": src, "id.orig_p": random.randint(33000, 60000),
                  "id.resp_h": TGT, "id.resp_p": port, "proto": "tcp", "service": "ssl",
                  "duration": dur, "orig_bytes": 700, "resp_bytes": nbytes, "conn_state": "SF"})
    ssls.append({"ts": round(ts, 6), "uid": uid, "version": "TLSv13", "cipher": "TLS_AES_256_GCM_SHA384",
                 "established": True})
    host.append({"ts": round(ts + 0.01, 6), "client_ip": src, "server_port": port, "method": "GET",
                 "path": path, "status": status, "resp_bytes": nbytes, "username": user, "user_agent": "curl/8.5.0"})


def bulk(ts, src, path, user, count):
    for i in range(count):
        req(ts + i * 2, src, path, 200, 50 * 1024 * 1024, user, dur=1.8)
    return ts, ts + count * 2


t = t0
while t < t0 + 5 * 60:                                   # normal phase
    req(t, ATT, "/", 200, 40, None)
    req(t + 0.3, ATT, "/secure/index.html", 200, 39, "backup")
    t += random.uniform(1.5, 4)
req(t0 + 120, BEN, "/secure/index.html", 401, 14, "backup")     # one typo


def event(kind, expected, desc, start, end):
    truth.append((int(start), int(end) + 1, kind, expected, desc))


t = t0 + 6 * 60
s, e = bulk(t, BEN, "/secure/bigfile.bin", "backup", 3); event("benign_backup", "benign", "fake", s, e)
t += 90
s = t
for i in range(25):
    req(t + i * 0.1, ATT, "/secure/index.html", 401, 14, "admin")
e = bulk(t + 4, ATT, "/secure/bigfile.bin", "admin", 3)[1]; event("exfil_after_bruteforce", "anomaly", "fake", s, e)
t += 90
s, e = bulk(t, BEN, "/bigfile.bin", None, 1); event("benign_update", "benign", "fake", s, e)
t += 90
s = t
for i in range(50):
    req(t + i * 0.1, ATT, "/secure/index.html", 401, 14, "admin")
event("bruteforce_only", "anomaly", "fake", s, t + 5)
t += 90
s, e = bulk(t, BEN, "/secure/bigfile.bin", "backup", 3); event("benign_backup", "benign", "fake", s, e)

conns.sort(key=lambda r: r["ts"]); host.sort(key=lambda r: r["ts"])
for name, rows in (("conn.log", conns), ("ssl.log", ssls), ("host_access.log", host)):
    with open(os.path.join(out, name), "w") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
open(os.path.join(out, "notice.log"), "w").close()
with open(os.path.join(out, "ground_truth_phase2.csv"), "w", newline="") as fh:
    w = csv.writer(fh); w.writerow(["ts_start", "ts_end", "type", "expected", "description"]); w.writerows(truth)
print(f"Wrote {len(conns)} conn, {len(ssls)} ssl, {len(host)} host lines and {len(truth)} events to {out}")
