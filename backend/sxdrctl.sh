#!/usr/bin/env bash
set -euo pipefail

sxdr_dashboard_start() {
  local script_dir
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  DASH_DIR="${SXDR_DASHBOARD:-$(cd "$script_dir/../dashboard" 2>/dev/null && pwd)}"
  if [ ! -d "$DASH_DIR" ]; then
    echo "Dashboard directory not found: $DASH_DIR"
    return 1
  fi

  PID="$(ss -ltnp 2>/dev/null | awk '/:3000/ {print $NF}' | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)"
  if [ -n "$PID" ]; then
    echo "Dashboard already running on port 3000 (PID=$PID)"
    return 0
  fi

  cd "$DASH_DIR"
  npm run start > /tmp/sxdr_dashboard.log 2>&1 &
  echo $! > /tmp/sxdr_dashboard.pid
  sleep 2
  tail -20 /tmp/sxdr_dashboard.log || true
}

sxdr_dashboard_stop() {
  PID="$(ss -ltnp 2>/dev/null | awk '/:3000/ {print $NF}' | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)"
  if [ -n "$PID" ]; then
    kill "$PID" || true
    sleep 1
  fi
  rm -f /tmp/sxdr_dashboard.pid
  echo "Dashboard stopped or was not running."
}


# ─────────────────────────────────────────────
# Paths (edit if your layout differs)
# ─────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SXDR_DIR="${SXDR_DIR:-$SCRIPT_DIR}"

# Prefer v3 compose if present
if [[ -f "$SXDR_DIR/docker-compose-sxdr.v3.yml" ]]; then
  SXDR_COMPOSE="docker-compose-sxdr.v3.yml"
else
  SXDR_COMPOSE="${SXDR_COMPOSE:-docker-compose-sxdr.yml}"
fi

# Wazuh stack is optional and may live elsewhere
WAZUH_DIR="${WAZUH_DIR:-$HOME/wazuh-docker/single-node}"
WAZUH_COMPOSE="${WAZUH_COMPOSE:-docker-compose.yml}"

DC="${DC:-docker compose}"

sxdr()  { (cd "$SXDR_DIR"  && $DC -f "$SXDR_COMPOSE" "$@"); }
wazuh() { (cd "$WAZUH_DIR" && $DC -f "$WAZUH_COMPOSE" "$@"); }

usage() {
  cat <<'EOF'
Usage: sxdrctl.sh <command>

Core commands:
  up            Start S-XDR (core-system + redis + suricata)
  start         Alias for up
  dashboard     Start S-XDR Dashboard on port 3000
  dashboard-stop Stop S-XDR Dashboard
  full-up       Start S-XDR + Dashboard
  full-down     Stop S-XDR + Dashboard
  down          Stop S-XDR
  restart       Restart S-XDR
  build         Build core-system (uses cache)
  status        Show containers status
  logs          Tail core-system logs
  health        Call /health
  wait          Wait until /health returns healthy
  reset-state   Flush Redis DB (sxdr state) + restart core-system

Optional Wazuh commands:
  wazuh-up      Start Wazuh stack (if installed)
  wazuh-down    Stop Wazuh stack
  wazuh-status  Show Wazuh containers
EOF
}

health_url() {
  # you can override CORE_SYSTEM_PORT in .env; default 8000
  local port="${CORE_SYSTEM_PORT:-8000}"
  echo "http://127.0.0.1:${port}/health"
}

wait_health() {
  local url; url="$(health_url)"
  local tries="${1:-60}"
  local sleep_s="${2:-2}"

  echo "[*] Waiting for health at: $url"
  for ((i=1;i<=tries;i++)); do
    if curl -fsS "$url" >/dev/null 2>&1; then
      echo "[+] Healthy"
      curl -sS "$url" || true
      echo
      return 0
    fi
    echo "  - not ready ($i/$tries)"
    sleep "$sleep_s"
  done

  echo "[!] Timed out waiting for health"
  return 1
}

case "${1:-}" in
  up|start)
    echo "[+] Starting S-XDR..."
    sxdr up -d 
    ;;

  down)
    echo "[-] Stopping S-XDR..."
    sxdr down
    ;;

  restart)
    echo "[*] Restarting S-XDR..."
    sxdr restart
    ;;

  build)
    echo "[*] Building core-system (cached)..."
    sxdr build core-system
    ;;

  status)
    echo "== S-XDR =="
    sxdr ps
    ;;

  logs)
    sxdr logs -f --tail=50 core-system
    ;;

  health)
    curl -sS "$(health_url)" || true
    echo
    ;;

  wait)
    wait_health "${2:-60}" "${3:-2}"
    ;;

  reset-state)
    echo "[!] This will FLUSH Redis DB (sxdr state) and restart core-system."
    echo "[*] Flushing Redis..."
    sxdr exec -T redis redis-cli FLUSHDB
    echo "[*] Restarting core-system..."
    sxdr restart core-system
    wait_health 60 2
    ;;

  wazuh-up)
    echo "[+] Starting Wazuh stack..."
    wazuh up -d
    ;;

  wazuh-down)
    echo "[-] Stopping Wazuh stack..."
    wazuh down
    ;;

  wazuh-status)
    echo "== Wazuh =="
    wazuh ps
    ;;


  dashboard)
    sxdr_dashboard_start
    ;;
  dashboard-stop)
    sxdr_dashboard_stop
    ;;
  full-up)
    "$0" up
    sxdr_dashboard_start
    ;;
  full-down)
    sxdr_dashboard_stop
    "$0" down
    ;;
  *)
    usage
    exit 1
    ;;
esac
