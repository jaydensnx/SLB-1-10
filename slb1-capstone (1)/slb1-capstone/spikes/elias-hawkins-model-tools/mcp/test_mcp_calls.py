#!/usr/bin/env python3
"""Run 20 add() MCP tool-call prompts against llama.cpp and score validity."""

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
HOST, PORT = "127.0.0.1", 8765
BASE = f"http://{HOST}:{PORT}"
PASS_MARK = 19
TOOL = "spike_add"

OPENAI_TOOL = {
    "type": "function",
    "function": {
        "name": TOOL,
        "description": "Add two numbers and return their sum.",
        "parameters": {
            "type": "object",
            "properties": {
                "a": {"type": "number"},
                "b": {"type": "number"},
            },
            "required": ["a", "b"],
        },
    },
}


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


def parse_args(raw: Any) -> dict | None:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            value = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None
    return None


def nums_equal(got: Any, expected: float) -> bool:
    try:
        return abs(float(got) - float(expected)) < 1e-6
    except (TypeError, ValueError):
        return False


def evaluate(tool_calls: list | None, a: float, b: float) -> dict[str, Any]:
    if not tool_calls:
        return {"valid": False, "error": "no tool_calls"}
    for call in tool_calls:
        fn = call.get("function") or {}
        args = parse_args(fn.get("arguments"))
        if fn.get("name") != TOOL:
            continue
        if args is None:
            return {"valid": False, "error": "invalid JSON arguments", "raw": fn.get("arguments")}
        if nums_equal(args.get("a"), a) and nums_equal(args.get("b"), b):
            return {"valid": True, "args": args}
        return {
            "valid": False,
            "error": "wrong arguments",
            "args": args,
            "expected": {"a": a, "b": b},
        }
    return {"valid": False, "error": f"expected tool {TOOL}"}


def main() -> int:
    cases = json.loads((ROOT / "cases.json").read_text())
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = ROOT / "results" / f"run_{stamp}"
    run_dir.mkdir(parents=True, exist_ok=True)

    mcp_config = {
        "mcpServers": {
            "spike": {
                "command": "uv",
                "args": ["run", "--directory", str(ROOT), "spike-mcp"],
                "cwd": str(ROOT),
            }
        }
    }
    cfg_path = run_dir / "mcp.runtime.json"
    cfg_path.write_text(json.dumps(mcp_config, indent=2) + "\n")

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
            "--mcp-servers-config", str(cfg_path),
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

        tools = http_json("GET", f"{BASE}/tools", timeout=30.0) or []
        names = [t.get("tool") for t in tools if isinstance(t, dict)]
        print(f"MCP tools: {names}")
        if TOOL not in names:
            print(f"warning: {TOOL} not listed by GET /tools", file=sys.stderr)

        results = []
        valid_count = 0
        for case in cases:
            a, b = case["a"], case["b"]
            prompt = (
                f"Use the add tool to compute {a} + {b}. "
                "Call the tool; do not calculate yourself."
            )
            print(f"Case {case['id']:02d}/20 ...", end=" ", flush=True)
            try:
                response = http_json(
                    "POST",
                    f"{BASE}/v1/chat/completions",
                    {
                        "messages": [
                            {
                                "role": "system",
                                "content": "Always call the add tool. Do not answer with plain text.",
                            },
                            {"role": "user", "content": prompt},
                        ],
                        "tools": [OPENAI_TOOL],
                        "tool_choice": "required",
                        "temperature": 0,
                        "max_tokens": 256,
                    },
                )
                message = (((response or {}).get("choices") or [{}])[0].get("message")) or {}
                evaluation = evaluate(message.get("tool_calls"), a, b)
            except Exception as exc:  # noqa: BLE001
                response, message = None, None
                evaluation = {"valid": False, "error": str(exc)}

            row = {
                "id": case["id"],
                "a": a,
                "b": b,
                "valid": evaluation["valid"],
                "evaluation": evaluation,
                "message": message,
                "response": response,
            }
            results.append(row)
            (run_dir / f"case_{case['id']:02d}.json").write_text(json.dumps(row, indent=2) + "\n")
            if evaluation["valid"]:
                valid_count += 1
                print("VALID")
            else:
                print(f"INVALID ({evaluation.get('error')})")

        passed = valid_count >= PASS_MARK
        summary = {
            "timestamp": stamp,
            "model": str(MODEL),
            "total": len(cases),
            "valid": valid_count,
            "invalid": len(cases) - valid_count,
            "pass_mark": PASS_MARK,
            "passed": passed,
            "cases": [
                {"id": r["id"], "a": r["a"], "b": r["b"], "valid": r["valid"],
                 "error": r["evaluation"].get("error")}
                for r in results
            ],
        }
        (run_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(f"\nValid: {valid_count}/{len(cases)}  Pass mark: {PASS_MARK}/20  "
              f"{'PASS' if passed else 'FAIL'}")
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
