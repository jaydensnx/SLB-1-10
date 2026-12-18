#!/usr/bin/env python3
"""
Score detections against your ground-truth file.

    # Zeek alone (its own notice.log):
    python3 evaluate_spike.py ground_truth.csv /path/to/notice.log

    # Zeek notices plus the SQL threshold rules from detect_thresholds.sql:
    python3 evaluate_spike.py ground_truth.csv /path/to/notice.log --flags flags.csv

A detection counts as catching an anomaly if its timestamp falls inside the
anomaly window, padded by PAD_BEFORE/PAD_AFTER seconds (Zeek often fires a scan
notice shortly after the scan ends). Detections outside every window are false
positives. Note: a false positive here means "outside the injected windows", so
it assumes no other unlabeled activity was happening on the test network.

flags.csv has no header and three columns: ts_epoch,rule,src
(produced by the psql command in the runbook).
"""
import argparse
import csv
import json
from collections import Counter

PAD_BEFORE = 5
PAD_AFTER = 60


def load_truth(path):
    with open(path, newline="") as fh:
        return [
            {
                "start": float(r["ts_start"]),
                "end": float(r["ts_end"]),
                "type": r["type"],
                "desc": r["description"],
            }
            for r in csv.DictReader(fh)
        ]


def load_notices(path):
    out = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                r = json.loads(line)
                out.append({"ts": float(r["ts"]), "label": r.get("note", "?")})
            except (ValueError, KeyError):
                continue
    return out


def load_flags(path):
    out = []
    with open(path, newline="") as fh:
        for row in csv.reader(fh):
            if len(row) < 2 or not row[0].strip():
                continue
            try:
                out.append({"ts": float(row[0]), "label": row[1]})
            except ValueError:
                continue
    return out


def score(truth, events):
    matched = set()
    rows = []
    for a in truth:
        hits = [
            i for i, e in enumerate(events)
            if a["start"] - PAD_BEFORE <= e["ts"] <= a["end"] + PAD_AFTER
        ]
        matched.update(hits)
        kinds = sorted({events[i]["label"] for i in hits})
        rows.append((a["type"], bool(hits), kinds))
    false_pos = [e for i, e in enumerate(events) if i not in matched]
    return rows, false_pos


def report(title, truth, events):
    rows, false_pos = score(truth, events)
    caught = sum(1 for _, hit, _ in rows if hit)
    print(f"\n=== {title} ===")
    print(f"{'anomaly':<18} {'caught':<7} matched by")
    print("-" * 60)
    for kind, hit, labels in rows:
        print(f"{kind:<18} {'yes' if hit else 'NO':<7} {', '.join(labels) or '-'}")
    print(f"\nCaught: {caught}/{len(truth)}")
    print(f"Detections outside any anomaly window (false positives): {len(false_pos)}")
    for label, count in Counter(e["label"] for e in false_pos).most_common():
        print(f"  {label}: {count}")
    return caught, len(false_pos)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("ground_truth")
    ap.add_argument("notice_log")
    ap.add_argument("--flags", help="CSV of SQL-rule detections (ts_epoch,rule,src)")
    args = ap.parse_args()

    truth = load_truth(args.ground_truth)
    notices = load_notices(args.notice_log)
    report("Zeek notice.log alone", truth, notices)

    if args.flags:
        flags = load_flags(args.flags)
        report("SQL threshold rules alone", truth, flags)
        report("Zeek notices + SQL rules combined", truth, notices + flags)

    print("\nAnomalies missed by Zeek alone are the work the detection layer "
          "(thresholds, then the AI agent) has to add.")


if __name__ == "__main__":
    main()
