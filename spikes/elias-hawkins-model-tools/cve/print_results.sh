#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

LATEST="$(ls -td results/run_* 2>/dev/null | head -1 || true)"
if [[ -z "${LATEST}" || ! -f "${LATEST}/summary.json" ]]; then
  echo "No results found. Run ./run.sh first." >&2
  exit 1
fi

echo "Run: ${LATEST}"
jq -r '
  "Correct: \(.correct)/\(.total)  Pass mark: \(.pass_mark)/\(.total)  \(if .passed then "PASS" else "FAIL" end)",
  "",
  (["id","expected_cve","correct","error"] | @tsv),
  (.cases[] | [.id, .expected_cve, .correct, (.error // "")] | @tsv)
' "${LATEST}/summary.json" | column -t -s $'\t'
