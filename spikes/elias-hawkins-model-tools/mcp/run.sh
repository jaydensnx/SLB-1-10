#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
uv sync -q
uv run python test_mcp_calls.py
