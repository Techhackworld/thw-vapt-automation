#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
source venv/bin/activate
export PORT="${PORT:-8081}"
echo "Starting Web Security Posture Auditor on http://127.0.0.1:${PORT}"
# [THW-START-SH-LIVE-RAM] Show live RAM status while start.sh runs and stop cleanly on exit/CTRL+C
_THW_RAM_BAR_PID=""
_thw_cleanup_start_sh() {
  if [ -n "${_THW_RAM_BAR_PID:-}" ] && kill -0 "$_THW_RAM_BAR_PID" 2>/dev/null; then
    kill "$_THW_RAM_BAR_PID" 2>/dev/null || true
    wait "$_THW_RAM_BAR_PID" 2>/dev/null || true
  fi
  printf "\r\033[K"
}
trap _thw_cleanup_start_sh EXIT INT TERM

if [ -f "scripts/thw_live_ram_bar.sh" ]; then
  bash scripts/thw_live_ram_bar.sh &
  _THW_RAM_BAR_PID=$!
fi
python app.py
