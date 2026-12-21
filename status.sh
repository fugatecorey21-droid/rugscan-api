#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
PID_FILE="$DIR/data/uvicorn.pid"
HOST="${RUGSCAN_API_HOST:-127.0.0.1}"
PORT="${RUGSCAN_API_PORT:-8088}"

if [ -f "$PID_FILE" ]; then
  PID="$(cat "$PID_FILE" || true)"
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    echo "rugscan-api process: RUNNING (PID $PID)"
  else
    echo "rugscan-api process: NOT RUNNING (stale PID $PID)"
  fi
else
  echo "rugscan-api process: NOT RUNNING (no pid file)"
fi

curl -fsS "http://$HOST:$PORT/health" | python3 -m json.tool
