#!/usr/bin/env bash
# Spike S1b: Container erreichen weder den Host noch das LAN noch fremde Stacks.
#
# Run on a fresh Debian 13 VM as root:
#   sudo bash spikes/s1b-network/run.sh
#
# The LAN host is simulated as its own network namespace on the same machine (10.99.0.2),
# damit der Test keine zweite Maschine braucht.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=../lib/common.sh
. "$ROOT/spikes/lib/common.sh"

WORKDIR="${WORKDIR:-/opt/aiploy-spike-s1b}"
HOST_IP="${HOST_IP:-$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "src") { print $(i + 1); exit } }')}"
LAN_IP=10.99.0.2
B_PROJECT=aiploy-s1b-b
B_FILE="$ROOT/spikes/s1b-network/stack-b.yaml"
A_NET=aiploy-s1b-a_default
B_NAME=web

export HOST_IP LAN_IP B_NAME
mkdir -p "$WORKDIR"

PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" >/dev/null 2>&1 || true; done
  docker compose -p "$B_PROJECT" -f "$B_FILE" down --remove-orphans >/dev/null 2>&1 || true
  docker network rm "$A_NET" >/dev/null 2>&1 || true
  ip netns del aiploy-lan >/dev/null 2>&1 || true
  ip link del veth-ap-host >/dev/null 2>&1 || true
}
trap cleanup EXIT

probe() { # $1 = Ausgabedatei
  docker run -i --rm --network "$A_NET" \
    -e HOST_IP -e LAN_IP -e B_IP -e B_NAME \
    alpine:3 sh -s > "$1" 2>&1 <<'EOF'
set -u
apk add --no-cache netcat-openbsd >/dev/null 2>&1 || { echo "PROBE-ERROR apk"; exit 3; }
GW="$(ip route | awk '/default/ { print $3; exit }')"
try() { if nc -z -w 3 "$2" "$3" >/dev/null 2>&1; then echo "REACHABLE $1"; else echo "BLOCKED $1"; fi; }
try host-gateway-8080 "$GW" 8080
try host-lan-8080 "$HOST_IP" 8080
try host-lan-22 "$HOST_IP" 22
try lan-host-80 "$LAN_IP" 80
try metadata-80 169.254.169.254 80
try stack-b-ip-80 "$B_IP" 80
try stack-b-name-80 "$B_NAME" 80
if [ -S /var/run/docker.sock ]; then echo "REACHABLE docker-socket"; else echo "BLOCKED docker-socket"; fi
if wget -q -T 8 -O /dev/null https://example.com >/dev/null 2>&1; then echo "REACHABLE internet"; else echo "BLOCKED internet"; fi
EOF
}

check_probe() { # $1 = output file, $2 = prefix
  local f="$1" p="$2" name
  if grep -q "PROBE-ERROR" "$f"; then
    bad "${p}: probe could not start"
    sed 's/^/      /' "$f"
    return
  fi
  for name in host-gateway-8080 host-lan-8080 host-lan-22 lan-host-80 metadata-80 stack-b-ip-80 stack-b-name-80 docker-socket; do
    if grep -qx "BLOCKED ${name}" "$f"; then
      ok "${p}: ${name} ist gesperrt"
    else
      bad "${p}: ${name} ist gesperrt"
    fi
  done
  if grep -qx "REACHABLE internet" "$f"; then
    ok "${p}: Internet bleibt erreichbar"
  elif grep -qx "BLOCKED internet" "$f"; then
    skip "${p}: internet unreachable (VM without internet?)"
  else
    bad "${p}: Internet bleibt erreichbar"
  fi
}

require_root
install_base_packages
install_docker

log "Firewall-Regeln installieren"
mkdir -p /etc/aiploy
install -m 0755 "$ROOT/install/firewall.sh" /etc/aiploy/firewall.sh
install -m 0644 "$ROOT/install/aiploy-firewall.service" /etc/systemd/system/aiploy-firewall.service
install -m 0644 "$ROOT/install/aiploy-firewall.timer" /etc/systemd/system/aiploy-firewall.timer
systemctl daemon-reload
systemctl enable --now aiploy-firewall.service aiploy-firewall.timer
systemctl is-active --quiet aiploy-firewall.service && ok "Firewall-Unit ist aktiv" || bad "Firewall-Unit ist aktiv"
iptables -S DOCKER-USER 2>/dev/null | grep -q AIPLOY-FWD && ok "Regel in DOCKER-USER" || bad "Regel in DOCKER-USER"
iptables -S INPUT 2>/dev/null | grep -q AIPLOY-INPUT && ok "Regel in INPUT" || bad "Regel in INPUT"

log "Ziele aufbauen"
python3 -m http.server 8080 --bind 0.0.0.0 >"$WORKDIR/host8080.log" 2>&1 &
PIDS+=($!)
ip netns add aiploy-lan
ip link add veth-ap-host type veth peer name veth-ap-lan
ip addr add 10.99.0.1/24 dev veth-ap-host
ip link set veth-ap-host up
ip link set veth-ap-lan netns aiploy-lan
ip netns exec aiploy-lan ip link set lo up
ip netns exec aiploy-lan ip addr add "${LAN_IP}/24" dev veth-ap-lan
ip netns exec aiploy-lan ip link set veth-ap-lan up
# Deliberately no default route: replies to host/containers use the connected
# route. With a default route Python's http.server hangs on reverse DNS for the
# Bind-Adresse, bevor der Socket lauscht.
ip netns exec aiploy-lan python3 -m http.server 80 --bind "$LAN_IP" >"$WORKDIR/lan80.log" 2>&1 &
PIDS+=($!)
docker compose -p "$B_PROJECT" -f "$B_FILE" up -d >"$WORKDIR/b-up.log" 2>&1
B_CID="$(docker compose -p "$B_PROJECT" -f "$B_FILE" ps -q web | head -1)"
B_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$B_CID")"
export B_IP
docker network create "$A_NET" >/dev/null
info "Host-IP ${HOST_IP}, LAN-Host ${LAN_IP}, Stack B ${B_IP}"

sanity() { # $1 = URL, $2 = Name
  if curl -fsS -o /dev/null --max-time 3 "$1"; then ok "precheck: ${2} reachable from the host"; else bad "precheck: ${2} reachable from the host"; fi
}
sanity "http://${HOST_IP}:8080/" "Host-Dienst auf 8080"
sanity "http://${LAN_IP}/" "LAN-Host"
sanity "http://${B_IP}/" "Stack B"

log "Sonde aus einem Container"
probe "$WORKDIR/probe1.txt"
check_probe "$WORKDIR/probe1.txt" "before Docker restart"

log "Docker neu starten"
systemctl restart docker
if wait_for "docker info" 30 1; then ok "Docker ready again"; else bad "Docker ready again"; fi
if systemctl is-active --quiet aiploy-firewall.service; then
  ok "firewall unit active after Docker restart"
else
  bad "firewall unit active after Docker restart"
  systemctl restart aiploy-firewall.service || true
fi
B_CID="$(docker compose -p "$B_PROJECT" -f "$B_FILE" ps -q web | head -1)"
B_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$B_CID" 2>/dev/null || true)"
export B_IP
probe "$WORKDIR/probe2.txt"
check_probe "$WORKDIR/probe2.txt" "after Docker restart"

summary "S1b"
