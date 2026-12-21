#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"

mkdir -p "$DIR/data"
PID_FILE="$DIR/data/uvicorn.pid"
LOG_FILE="$DIR/data/uvicorn.log"
HOST="${RUGSCAN_API_HOST:-127.0.0.1}"
PORT="${RUGSCAN_API_PORT:-8088}"

if [ -f "$PID_FILE" ]; then
  OLD_PID="$(cat "$PID_FILE" || true)"
  if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
    echo "Stopping previous rugscan-api uvicorn (PID $OLD_PID)..."
    kill "$OLD_PID" 2>/dev/null || true
    sleep 1
  fi
  rm -f "$PID_FILE"
fi

nohup "$DIR/venv/bin/uvicorn" app:app --host "$HOST" --port "$PORT" > "$LOG_FILE" 2>&1 &
NEW_PID=$!
echo "$NEW_PID" > "$PID_FILE"

for _ in $(seq 1 20); do
  if curl -fsS "http://$HOST:$PORT/health" >/dev/null 2>&1; then
    echo "rugscan-api started cleanly on http://$HOST:$PORT (PID $NEW_PID)"
    exit 0
  fi
  sleep 0.5
done

echo "rugscan-api failed health check on http://$HOST:$PORT (see $LOG_FILE)" >&2
exit 1
