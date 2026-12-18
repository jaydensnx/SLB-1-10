#!/usr/bin/env python3
"""
Evidence that Zeek's TLS metadata cannot tell the benign and malicious bulk transfers apart.

    python3 compare_tls.py ground_truth_phase2.csv ZEEK_LOG_DIR [MIN_MB]

For every connection of MIN_MB megabytes or more (default 10), prints the labeled event it
falls in, plus the fields from conn.log (bytes, duration) and ssl.log (version, cipher,
server name, established). Identical rows for benign and anomalous events are the point:
those fields cannot separate them, so a second signal (the host log) is needed.
"""
import csv
import json
import os
import sys

PAD_BEFORE, PAD_AFTER = 5, 60


def read_json(path):
    out = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
    return out


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    truth_path, logdir = sys.argv[1], sys.argv[2]
    min_bytes = float(sys.argv[3] if len(sys.argv) > 3 else 10) * 1024 * 1024
    with open(truth_path, newline="") as fh:
        truth = [{"start": float(r["ts_start"]), "end": float(r["ts_end"]), "type": r["type"],
                  "expected": r["expected"]} for r in csv.DictReader(fh)]
    ssl_by_uid = {r["uid"]: r for r in read_json(os.path.join(logdir, "ssl.log")) if "uid" in r}
    rows = []
    for c in read_json(os.path.join(logdir, "conn.log")):
        total = (c.get("orig_bytes") or 0) + (c.get("resp_bytes") or 0)
        if total < min_bytes:
            continue
        ev = next((t for t in truth if t["start"] - PAD_BEFORE <= c["ts"] <= t["end"] + PAD_AFTER), None)
        s = ssl_by_uid.get(c["uid"], {})
        rows.append((c["ts"], ev["type"] if ev else "(no event)", ev["expected"] if ev else "-",
                     c.get("id.orig_h"), round(total / 1048576, 1), round(c.get("duration") or 0, 2),
                     s.get("version", "-"), s.get("cipher", "-"), s.get("server_name", "-"),
                     s.get("established", "-")))
    hdr = ("event", "expected", "src", "MB", "dur_s", "tls", "cipher", "sni", "established")
    print("{:<28}{:<9}{:<16}{:<7}{:<8}{:<9}{:<26}{:<6}{}".format(*hdr))
    for r in sorted(rows):
        print("{:<28}{:<9}{:<16}{:<7}{:<8}{:<9}{:<26}{:<6}{}".format(*[str(x) for x in r[1:]]))
    print(f"\n{len(rows)} connections of {min_bytes/1048576:.0f} MB or more. Compare the benign and anomaly rows: "
          "bytes, duration and the TLS fields look alike, so they cannot separate the two.")


if __name__ == "__main__":
    main()
