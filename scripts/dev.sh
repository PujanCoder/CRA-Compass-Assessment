#!/usr/bin/env bash
# CRA Compass — run the API (port 8000) and the web app (port 3000).
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

(cd "$root/backend" && .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload) &
api_pid=$!
trap 'kill $api_pid 2>/dev/null || true' EXIT

sleep 3
(cd "$root/frontend" && npm run dev)
