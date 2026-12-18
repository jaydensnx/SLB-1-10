#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
export ROOT

section() {
  echo
  echo "=== $1 ==="
  echo
}

section "MCP tool calls"
if [[ -x "$ROOT/mcp/print_results.sh" ]]; then
  (cd "$ROOT/mcp" && ./print_results.sh) || echo "(no MCP results yet — run mcp/run.sh)"
else
  echo "(mcp/print_results.sh missing)"
fi

section "CVE identification"
if [[ -x "$ROOT/cve/print_results.sh" ]]; then
  (cd "$ROOT/cve" && ./print_results.sh) || echo "(no CVE results yet — run cve/run.sh)"
else
  echo "(cve/print_results.sh missing)"
fi

section "Response time"
if [[ -x "$ROOT/runtime/print_results.sh" ]]; then
  if compgen -G "$ROOT/runtime/bench_results/results_*.json" >/dev/null; then
    (cd "$ROOT/runtime" && ./print_results.sh)
    echo
    # Pass mark: 5/5 runs with worst sample under 5 seconds for pp1024+tg128
    python3 - <<'PY'
import json, glob, os
root = os.environ["ROOT"]
files = sorted(glob.glob(os.path.join(root, "runtime/bench_results/results_*.json")))
under = 0
worst_overall = 0.0
for path in files:
    data = json.load(open(path))
    for row in data:
        worst = max(row["samples_ns"]) / 1e9
        worst_overall = max(worst_overall, worst)
        if worst < 5.0:
            under += 1
total = len(files)
passed = under == total and total == 5
print(f"Under 5s: {under}/{total}  Pass mark: 5/5  {'PASS' if passed else 'FAIL'}")
print(f"Worst sample: {worst_overall:.3f}s")
PY
  else
    echo "(no runtime results yet — run runtime/run.sh)"
  fi
else
  echo "(runtime/print_results.sh missing)"
fi

echo
