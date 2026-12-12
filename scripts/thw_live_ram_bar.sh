#!/usr/bin/env bash
set -u

INTERVAL="${THW_LIVE_RAM_SEC:-3}"
HIGH_PCT="${THW_RAM_THRESHOLD_PCT:-90}"

read_ram_stats() {
  awk '
    /^MemTotal:/ { tot_kb = $2 }
    /^MemAvailable:/ { avail_kb = $2 }
    END {
      if (tot_kb > 0 && avail_kb >= 0) {
        used_kb = tot_kb - avail_kb
        pct = int((used_kb * 100) / tot_kb + 0.5)
        used_g = used_kb / 1048576
        tot_g = tot_kb / 1048576
        printf "%d %.1fG %.1fG\n", pct, used_g, tot_g
      } else {
        print "0 0.0G 0.0G"
      }
    }
  ' /proc/meminfo 2>/dev/null || echo "0 0.0G 0.0G"
}

while true; do
  read -r pct used_str tot_str < <(read_ram_stats)
  paused_cnt=0
  if [ -f /tmp/thw_paused_pids.list ]; then
    paused_cnt="$(grep -cE '^[0-9]+$' /tmp/thw_paused_pids.list 2>/dev/null || echo 0)"
  fi

  if [ "${pct:-0}" -ge "$HIGH_PCT" ]; then
    state="HIGH(>=${HIGH_PCT}%)"
  elif [ "${paused_cnt:-0}" -gt 0 ]; then
    state="PAUSED(${paused_cnt})"
  else
    state="OK"
  fi

  # Update one live line in the server terminal without flooding logs
  printf "\r\033[K[LIVE RAM] %s%% (%s / %s) | %s " "$pct" "$used_str" "$tot_str" "$state"
  sleep "$INTERVAL"
done
