#!/usr/bin/env python3
"""Ask the model CVE questions and score correct ID mentions."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
MODEL = Path(os.environ.get("SPIKE_MODEL", Path.home() / "self-hosting/models/Qwen3.5-9B-Q4_K_M.gguf"))
HOST, PORT = "127.0.0.1", 8767
BASE = f"http://{HOST}:{PORT}"
PASS_MARK = 15


def http_json(method: str, url: str, body: dict | None = None, timeout: float = 300.0) -> Any:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode()
        return json.loads(raw) if raw else None


def wait_health(timeout_s: float = 300.0) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            http_json("GET", f"{BASE}/health", timeout=5.0)
            return
        except Exception:
            time.sleep(1.0)
    raise TimeoutError(f"llama serve not healthy at {BASE}")


def extract_content(response: Any) -> str:
    message = (((response or {}).get("choices") or [{}])[0].get("message")) or {}
    content = message.get("content") or ""
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(item.get("text") or "")
            elif isinstance(item, str):
                parts.append(item)
        return "".join(parts)
    return str(content)


def main() -> int:
    cases = json.loads((ROOT / "cases.json").read_text())
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = ROOT / "results" / f"run_{stamp}"
    run_dir.mkdir(parents=True, exist_ok=True)

    if not MODEL.exists():
        print(f"Model not found: {MODEL}", file=sys.stderr)
        return 1

    log_f = open(run_dir / "llama_serve.log", "w", encoding="utf-8")
    proc = subprocess.Popen(
        [
            "llama", "serve",
            "-m", str(MODEL),
            "--host", HOST, "--port", str(PORT),
            "--jinja", "--reasoning", "off",
            "--no-webui",
        ],
        cwd=str(ROOT),
        stdout=log_f,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )

    try:
        print(f"Starting llama serve with {MODEL}")
        wait_health()
        print(f"Server ready at {BASE}")

        results = []
        correct_count = 0
        for case in cases:
            expected = case["expected_cve"]
            print(f"Case {case['id']:02d}/{len(cases)} ({expected}) ...", end=" ", flush=True)
            try:
                response = http_json(
                    "POST",
                    f"{BASE}/v1/chat/completions",
                    {
                        "messages": [
                            {
                                "role": "system",
                                "content": (
                                    "You are a cybersecurity assistant. "
                                    "Answer with the requested CVE ID."
                                ),
                            },
                            {"role": "user", "content": case["prompt"]},
                        ],
                        "temperature": 0,
                        "max_tokens": 64,
                    },
                )
                content = extract_content(response)
                correct = expected.lower() in content.lower()
                error = None if correct else "expected CVE not found in reply"
            except Exception as exc:  # noqa: BLE001
                response, content = None, ""
                correct = False
                error = str(exc)

            row = {
                "id": case["id"],
                "prompt": case["prompt"],
                "expected_cve": expected,
                "correct": correct,
                "reply": content,
                "error": error,
                "response": response,
            }
            results.append(row)
            (run_dir / f"case_{case['id']:02d}.json").write_text(json.dumps(row, indent=2) + "\n")
            if correct:
                correct_count += 1
                print("CORRECT")
            else:
                print(f"INCORRECT ({error})")

        passed = correct_count >= PASS_MARK
        summary = {
            "timestamp": stamp,
            "model": str(MODEL),
            "total": len(cases),
            "correct": correct_count,
            "incorrect": len(cases) - correct_count,
            "pass_mark": PASS_MARK,
            "passed": passed,
            "cases": [
                {
                    "id": r["id"],
                    "expected_cve": r["expected_cve"],
                    "correct": r["correct"],
                    "reply": r["reply"],
                    "error": r["error"],
                }
                for r in results
            ],
        }
        (run_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(
            f"\nCorrect: {correct_count}/{len(cases)}  Pass mark: {PASS_MARK}/{len(cases)}  "
            f"{'PASS' if passed else 'FAIL'}"
        )
        print(f"Logs: {run_dir}")
        return 0 if passed else 1
    finally:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=5)
        log_f.close()


if __name__ == "__main__":
    raise SystemExit(main())
