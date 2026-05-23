#!/usr/bin/env bash
# Example: score combined recon JSONL from fixtures
set -euo pipefail
cd "$(dirname "$0")/.."
uv run riskrank -i fixtures/webprobe.jsonl -i fixtures/urlsmith.jsonl --format markdown
