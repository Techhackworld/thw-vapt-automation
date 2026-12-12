#!/usr/bin/env bash
set -u

PROJECT_DIR="/home/dragon/tools/thw-vapt/web-posture-auditor"
cd "$PROJECT_DIR" || exit 1

HIGH_RAM_PCT="${THW_RAM_THRESHOLD_PCT:-90}"
RESUME_RAM_PCT="${THW_RAM_RESUME_PCT:-85}"
CHECK_INTERVAL="${THW_RAM_CHECK_SEC:-10}"

LOCK_FILE="/tmp/thw_ram_guard.lock"
STEP_QUEUE_LOCK="/tmp/thw_one_by_one_step.lock"
PAUSED_PIDS_FILE="/tmp/thw_paused_pids.list"
GUARD_LOG="/tmp/thw_ram_guard.log"

if [ -f "$LOCK_FILE" ]; then
  OLD_PID="$(cat "$LOCK_FILE" 2>/dev/null || true)"
  if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
    exit 0
  fi
fi
echo "$$" > "$LOCK_FILE"
trap 'rm -f "$LOCK_FILE"' EXIT

# Helper for one-by-one step execution:
# Usage: bash scripts/thw_ram_guard.sh --step -- <command...>
if [ "${1:-}" = "--step" ] && [ "${2:-}" = "--" ] && [ "$#" -ge 3 ]; then
  shift 2
  exec 9>"$STEP_QUEUE_LOCK"
  flock -x 9
  "$@"
  rc=$?
  flock -u 9
  exit "$rc"
fi

get_ram_used_pct() {
  awk '
    /^MemTotal:/ { tot = $2 }
    /^MemAvailable:/ { avail = $2 }
    END {
      if (tot > 0 && avail >= 0) {
        used = tot - avail
        printf "%.0f\n", (used * 100) / tot
      } else {
        print 0
      }
    }
  ' /proc/meminfo 2>/dev/null || echo 0
}

free_light_cache() {
  find . -path "./venv" -prune -o -type d \( -name "__pycache__" -o -name ".pytest_cache" \) -exec rm -rf {} + 2>/dev/null || true
  find /tmp -maxdepth 1 \( -name "thw_*.tmp" -o -name "playwright*" -o -name "tmp*thw*" \) -mmin +5 -exec rm -rf {} + 2>/dev/null || true
  sync 2>/dev/null || true
  if [ "$(id -u)" -eq 0 ]; then
    echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true
  elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    sudo sh -c 'sync; echo 3 > /proc/sys/vm/drop_caches' 2>/dev/null || true
  fi
}

pause_heavy_workers() {
  local ts paused_now=0
  ts="$(date '+%Y-%m-%d %H:%M:%S')"
  : > "$PAUSED_PIDS_FILE"

  while IFS= read -r line; do
    [ -z "$line" ] && continue
    pid="$(echo "$line" | awk '{print $1}')"
    cmd="$(echo "$line" | awk '{$1=""; print substr($0,2)}')"
    [ -z "$pid" ] && continue
    [ "$pid" = "$$" ] && continue

    # Never pause main server, janitor, guard, or desktop/shell
    case "$cmd" in
      *"app.py"*|*"thw_janitor_10m.sh"*|*"thw_ram_guard.sh"*|*"start_all.sh"*|*"start_with_janitor.sh"*)
        continue
        ;;
    esac

    if echo "$cmd" | grep -Eiq '(^|[ /])(nuclei|whatweb|nmap|playwright|chromium|headless_shell)([ ]|$)'; then
      if kill -STOP "$pid" 2>/dev/null; then
        echo "$pid" >> "$PAUSED_PIDS_FILE"
        paused_now=$((paused_now + 1))
      fi
    fi
  done < <(ps -eo pid=,args= 2>/dev/null || true)

  if [ "$paused_now" -gt 0 ]; then
    echo "[$ts] Paused $paused_now heavy worker(s) (SIGSTOP, not killed) to ease RAM." >> "$GUARD_LOG"
  fi
}

resume_paused_workers() {
  [ -f "$PAUSED_PIDS_FILE" ] || return 0
  local ts resumed_now=0
  ts="$(date '+%Y-%m-%d %H:%M:%S')"

  while IFS= read -r pid; do
    [ -z "$pid" ] && continue
    if kill -0 "$pid" 2>/dev/null; then
      if kill -CONT "$pid" 2>/dev/null; then
        resumed_now=$((resumed_now + 1))
      fi
    fi
  done < "$PAUSED_PIDS_FILE"

  : > "$PAUSED_PIDS_FILE"
  if [ "$resumed_now" -gt 0 ]; then
    echo "[$ts] Resumed $resumed_now paused worker(s) (SIGCONT) as RAM is safe." >> "$GUARD_LOG"
  fi
}

run_guard_cycle() {
  local pct ts
  pct="$(get_ram_used_pct)"
  ts="$(date '+%Y-%m-%d %H:%M:%S')"

  if [ "${pct:-0}" -ge "$HIGH_RAM_PCT" ]; then
    echo "[$ts] RAM at ${pct}% (>= ${HIGH_RAM_PCT}%): pausing heavy workers & freeing cache." >> "$GUARD_LOG"
    pause_heavy_workers
    free_light_cache
  elif [ "${pct:-0}" -le "$RESUME_RAM_PCT" ]; then
    resume_paused_workers
  fi

  if [ -f "$GUARD_LOG" ]; then
    g_sz="$(stat -c%s "$GUARD_LOG" 2>/dev/null || echo 0)"
    if [ "${g_sz:-0}" -gt 262144 ]; then
      tail -n 80 "$GUARD_LOG" > "${GUARD_LOG}.keep" && mv -f "${GUARD_LOG}.keep" "$GUARD_LOG"
    fi
  fi
}

if [ "${1:-}" = "--once" ]; then
  run_guard_cycle
  exit 0
fi

while true; do
  run_guard_cycle
  sleep "$CHECK_INTERVAL"
done
