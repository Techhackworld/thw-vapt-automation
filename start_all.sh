#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
source venv/bin/activate
if [ -f .env ]; then set -a; source .env; set +a; fi

if command -v zaproxy >/dev/null 2>&1; then
  if ! curl -s "http://127.0.0.1:8090/JSON/core/view/version/?apikey=thwzapkey" >/dev/null 2>&1; then
    echo '[*] Starting OWASP ZAP headless daemon on 127.0.0.1:8090...'
    zaproxy -daemon -host 127.0.0.1 -port 8090 -config api.key=thwzapkey > /tmp/zap_daemon.log 2>&1 &
  fi
fi
