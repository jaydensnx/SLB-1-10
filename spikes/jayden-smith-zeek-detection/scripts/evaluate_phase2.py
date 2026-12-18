#!/usr/bin/env python3
"""
Phase 2 scoring: does the host log (FR-09) help separate benign from malicious bulk HTTPS?

    python3 evaluate_phase2.py ground_truth_phase2.csv flags_meta.csv flags_host.csv

  flags_meta.csv  output of detect_thresholds.sql   (network metadata rules)
  flags_host.csv  output of detect_host.sql         (host-log rules)

Two detectors are compared on the same labeled events:
  A  metadata only        every rule in detect_thresholds.sql, incl. big_transfer_rule
  B  metadata + host log  the same, EXCEPT a big transfer alone is not alerted; it only
                          alerts when the host log corroborates it (exfil_after_bruteforce_rule).
                          Host-only rule auth_bruteforce_rule is added.

An event is "fired" by a detector if any of its alerts falls inside the event window
(5 s before to 60 s after). Alerts outside every window count as false positives.
Counting: anomaly+fired = true positive, benign+fired = false positive,
anomaly+not fired = missed.  Policy B is a design choice: it trades away detection of a
big transfer from a client with no failed-login history (see the printed note).
"""
import csv
import sys

PAD_BEFORE, PAD_AFTER = 5, 60


def load_truth(path):
    with open(path, newline="") as fh:
        return [{"start": float(r["ts_start"]), "end": float(r["ts_end"]), "type": r["type"],
                 "expected": r["expected"], "desc": r["description"]} for r in csv.DictReader(fh)]


def load_flags(path):
    out = []
    with open(path, newline="") as fh:
        for row in csv.reader(fh):
            if len(row) >= 3 and row[0].strip():
                try:
                    out.append({"ts": float(row[0]), "rule": row[1], "src": row[2]})
                except ValueError:
                    pass
    return out


def in_window(ev, f):
    return ev["start"] - PAD_BEFORE <= f["ts"] <= ev["end"] + PAD_AFTER


def score(truth, alerts):
    rows, used = [], set()
    for ev in truth:
        hits = [i for i, f in enumerate(alerts) if in_window(ev, f)]
        used.update(hits)
        rows.append((ev, sorted({alerts[i]["rule"] for i in hits})))
    stray = [f for i, f in enumerate(alerts) if i not in used]
    tp = sum(1 for ev, h in rows if ev["expected"] == "anomaly" and h)
    fn = sum(1 for ev, h in rows if ev["expected"] == "anomaly" and not h)
    fp_benign = sum(1 for ev, h in rows if ev["expected"] == "benign" and h)
    return rows, stray, tp, fn, fp_benign


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    truth = load_truth(sys.argv[1])
    meta, host = load_flags(sys.argv[2]), load_flags(sys.argv[3])
    det_a = meta
    det_b = [f for f in meta if f["rule"] != "big_transfer_rule"] + host

    n_anom = sum(1 for e in truth if e["expected"] == "anomaly")
    n_ben = sum(1 for e in truth if e["expected"] == "benign")
    results = {}
    for name, alerts in (("A  metadata only", det_a), ("B  metadata + host log", det_b)):
        rows, stray, tp, fn, fpb = score(truth, alerts)
        results[name] = (tp, fn, fpb, len(stray))
        print(f"\n=== Detector {name} ===")
        print(f"{'event':<28}{'expected':<9}{'fired?':<8}rules")
        print("-" * 78)
        for ev, hits in rows:
            ok = (ev["expected"] == "anomaly") == bool(hits)
            print(f"{ev['type']:<28}{ev['expected']:<9}{'yes' if hits else 'no':<8}"
                  f"{', '.join(hits) or '-'}   {'' if ok else '<-- wrong'}")
        print(f"Anomalies caught: {tp}/{n_anom}   Benign events wrongly flagged: {fpb}/{n_ben}"
              f"   Alerts outside every event window: {len(stray)}")

    print("\n=== Summary ===")
    print(f"{'detector':<26}{'caught':<10}{'false alarms (benign events)':<32}stray alerts")
    for name, (tp, fn, fpb, stray) in results.items():
        print(f"{name:<26}{tp}/{n_anom:<8}{fpb}/{n_ben:<30}{stray}")
    print("\nNote: policy B alerts on a big transfer only after earlier failed logins from the same IP.\n"
          "An attacker who already has valid credentials and no failed-login history would be missed by B.")


if __name__ == "__main__":
    main()
