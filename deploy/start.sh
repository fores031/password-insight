#!/usr/bin/env bash
set -euo pipefail

BASE_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$BASE_DIR"

export APP_HOST="${APP_HOST:-0.0.0.0}"
export APP_PORT="${APP_PORT:-8000}"

if pgrep -f "uvicorn app.server:app --host ${APP_HOST} --port ${APP_PORT}" >/dev/null 2>&1; then
  echo "already running"
  exit 0
fi

nohup python3 -m uvicorn app.server:app \
  --host "$APP_HOST" --port "$APP_PORT" \
  >> "$BASE_DIR/app.log" 2>&1 &

echo $! > "$BASE_DIR/app.pid"
echo "started pid $(cat "$BASE_DIR/app.pid")"
