#!/usr/bin/env bash
set -u

PROJECT_DIR="/home/dragon/tools/thw-vapt/web-posture-auditor"
cd "$PROJECT_DIR" || exit 1

if ! pgrep -f "scripts/thw_janitor_10m.sh" >/dev/null 2>&1; then
  nohup bash "$PROJECT_DIR/scripts/thw_janitor_10m.sh" >/dev/null 2>&1 &
fi

if ! pgrep -f "scripts/thw_ram_guard.sh" >/dev/null 2>&1; then
  nohup bash "$PROJECT_DIR/scripts/thw_ram_guard.sh" >/dev/null 2>&1 &
fi

# Start server in background and show live RAM status right in this terminal
bash "$PROJECT_DIR/start_all.sh" &
SERVER_PID=$!

bash "$PROJECT_DIR/scripts/thw_live_ram_bar.sh" &
BAR_PID=$!

cleanup_live_bar() {
  kill "$BAR_PID" 2>/dev/null || true
  printf "\n"
}
trap cleanup_live_bar EXIT INT TERM

wait "$SERVER_PID" 2>/dev/null || true
