#!/usr/bin/env bash
# Spike S1: Caddy mit interner CA + Docker Compose ergeben eine erreichbare HTTPS-URL.
#
# Run on a fresh Debian 13 VM as root:
#   sudo bash spikes/s1-caddy-compose/run.sh
#
# The Caddy part can be tested locally without Docker and without root:
#   bash spikes/s1-caddy-compose/local-caddy-smoke.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=../lib/common.sh
. "$ROOT/spikes/lib/common.sh"
# shellcheck source=../lib/caddyfile.sh
. "$ROOT/spikes/lib/caddyfile.sh"

DOMAIN="${DOMAIN:-spike.test}"
PROJECT="${PROJECT:-shop}"
ENVNAME="${ENVNAME:-dev}"
HOST="${PROJECT}.${ENVNAME}.${DOMAIN}"
KEEP="${KEEP:-0}"

CADDY_DIR=/var/lib/aiploy/caddy
CA_DIR=/var/lib/caddy/.local/share/caddy/pki/authorities/local
ADMIN_SOCK=/run/caddy/admin.sock
STACK="$ROOT/spikes/s1-caddy-compose/stack"
WORKDIR="${WORKDIR:-/opt/aiploy-spike}"
OVERRIDE="$WORKDIR/override.yaml"
COMPOSE=(docker compose -p "aiploy-${PROJECT}-${ENVNAME}" --project-directory "$STACK" -f "$STACK/compose.yaml" -f "$OVERRIDE")

cleanup() {
  if [ "$KEEP" != "1" ]; then
    "${COMPOSE[@]}" down --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# Override as the platform generates it (see docs/spec/04-deployments.md).
render_override() { # $1 = Image-Tag
  mkdir -p "$WORKDIR"
  cat > "$OVERRIDE" <<EOF
name: aiploy-${PROJECT}-${ENVNAME}
services:
  web:
    image: aiploy-${PROJECT}-${ENVNAME}-web:$1
    ports: ["127.0.0.1::80"]
    labels:
      aiploy.project: ${PROJECT}
      aiploy.env: ${ENVNAME}
    restart: unless-stopped
    security_opt: ["no-new-privileges:true"]
    cap_drop: ["NET_RAW"]
    mem_limit: 256m
    cpus: 0.5
    pids_limit: 128
    logging: { driver: json-file, options: { max-size: "10m", max-file: "3" } }
  cache:
    restart: unless-stopped
    security_opt: ["no-new-privileges:true"]
    cap_drop: ["NET_RAW"]
    mem_limit: 256m
    cpus: 0.5
    pids_limit: 128
    logging: { driver: json-file, options: { max-size: "10m", max-file: "3" } }
EOF
}

deploy() { # $1 = image tag, $2 = build|nobuild; prints the published port
  render_override "$1"
  local up_args=(up -d --remove-orphans)
  if [ "$2" = "build" ]; then up_args+=(--build); else up_args+=(--force-recreate); fi
  if ! "${COMPOSE[@]}" "${up_args[@]}" >"$WORKDIR/up.log" 2>&1; then
    tail -30 "$WORKDIR/up.log"
    return 1
  fi
  local addr
  addr="$("${COMPOSE[@]}" port web 80 2>/dev/null | head -1)"
  [ -n "$addr" ] || return 1
  printf '%s' "${addr##*:}"
}

health_check() { # $1 = Port, $2 = Pfad
  local i
  for i in $(seq 1 30); do
    curl -fsS -o /dev/null --max-time 3 -H "Host: ${HOST}" "http://127.0.0.1:$1$2" && return 0
    sleep 2
  done
  return 1
}

load_caddy() { # $1 = Port
  unset BIND_ADDR HTTP_PORT HTTPS_PORT
  CADDY_ADMIN="unix//${ADMIN_SOCK}" CA_DIR="$CA_DIR" BASE_DOMAIN="$DOMAIN" \
    ROUTES="${HOST} 127.0.0.1:$1" render_caddyfile > "${CADDY_DIR}/Caddyfile.tmp"
  mv "${CADDY_DIR}/Caddyfile.tmp" "${CADDY_DIR}/Caddyfile"
  curl -fsS --unix-socket "$ADMIN_SOCK" -H 'Content-Type: text/caddyfile' -H 'Cache-Control: must-revalidate' \
    --data-binary @"${CADDY_DIR}/Caddyfile" http://localhost/load
}

https_get() { # $1 = path; verifies only against the issued CA.
  # The first certificate issuance can answer a handshake with "internal error";
  # therefore retry with short pauses until the leaf certificate is cached.
  local i out=""
  for i in $(seq 1 30); do
    if out="$(curl -fsS --cacert "$CA_DIR/root.crt" --capath "$WORKDIR/emptycap" --resolve "${HOST}:443:127.0.0.1" "https://${HOST}$1" 2>/dev/null)"; then
      printf '%s' "$out"
      return 0
    fi
    sleep 1
  done
  return 1
}

require_root
install_base_packages
install_docker
install_caddy

log "Caddy konfigurieren"
mkdir -p "$CADDY_DIR" "$WORKDIR/emptycap" /etc/systemd/system/caddy.service.d
cat > /etc/systemd/system/caddy.service.d/aiploy.conf <<'EOF'
[Service]
RuntimeDirectory=caddy
RuntimeDirectoryMode=0755
ExecStart=
ExecStart=/usr/bin/caddy run --environ --config /var/lib/aiploy/caddy/Caddyfile
ExecReload=
ExecReload=/usr/bin/caddy reload --config /var/lib/aiploy/caddy/Caddyfile --force
EOF
unset BIND_ADDR HTTP_PORT HTTPS_PORT
CADDY_ADMIN="unix//${ADMIN_SOCK}" CA_DIR="$CA_DIR" BASE_DOMAIN="$DOMAIN" ROUTES="" render_caddyfile > "$CADDY_DIR/Caddyfile"
systemctl daemon-reload
systemctl restart caddy
if wait_for "[ -S '$ADMIN_SOCK' ]" 50 0.2; then
  ok "Caddy running, admin socket present"
else
  bad "Caddy running, admin socket present"
  journalctl -u caddy -n 30 --no-pager || true
  exit 1
fi

log "Resolve and check the example stack"
# The policy checks only the agent's file, before the platform override
# (der Override setzt selbst Ports, Logging und Labels).
AGENT_COMPOSE=(docker compose -p "aiploy-${PROJECT}-${ENVNAME}" --project-directory "$STACK" -f "$STACK/compose.yaml")
if "${AGENT_COMPOSE[@]}" config --format json > "$WORKDIR/resolved-agent.json" 2>"$WORKDIR/config.err"; then
  ok "agent compose file resolves"
else
  bad "agent compose file resolves"
  cat "$WORKDIR/config.err"
fi
if python3 "$ROOT/spikes/s2-policy/policycheck.py" --repo-root "$STACK" "$WORKDIR/resolved-agent.json" > "$WORKDIR/policy.json" 2>&1; then
  ok "example stack passes the policy"
else
  bad "example stack passes the policy"
  cat "$WORKDIR/policy.json"
fi
render_override "spike"
if "${COMPOSE[@]}" config --format json > "$WORKDIR/resolved.json" 2>"$WORKDIR/config.err"; then
  ok "compose configuration with override resolves"
else
  bad "compose configuration with override resolves"
  cat "$WORKDIR/config.err"
fi

log "Deployment 1 (mit Build)"
if port1="$(deploy spike build)"; then
  ok "stack started, published port ${port1}"
else
  bad "stack started"
  exit 1
fi
health_check "$port1" /healthz && ok "health check via the published port" || bad "health check via the published port"
load_caddy "$port1" && ok "Caddy configuration loaded via the admin API" || bad "Caddy configuration loaded via the admin API"
body="$(https_get /healthz || true)"
[ "$body" = "ok" ] && ok "HTTPS URL serves the app" || bad "HTTPS URL serves the app ($body)"
if curl -fsS --capath "$WORKDIR/emptycap" --resolve "${HOST}:443:127.0.0.1" "https://${HOST}/healthz" >/dev/null 2>&1; then
  bad "without CA the connection is rejected"
else
  ok "without CA the connection is rejected"
fi
code="$(curl -s -o /dev/null -w '%{http_code}' --resolve "${HOST}:80:127.0.0.1" "http://${HOST}/")"
[ "$code" = "308" ] && ok "HTTP redirects to HTTPS" || bad "HTTP redirects to HTTPS (HTTP $code)"
code="$(curl -s -o /dev/null -w '%{http_code}' --resolve "ca.${DOMAIN}:80:127.0.0.1" "http://ca.${DOMAIN}/root.crt")"
[ "$code" = "200" ] && ok "root CA reachable via HTTP" || bad "root CA reachable via HTTP (HTTP $code)"
info "SHA-256 der Root-CA: $(openssl x509 -in "$CA_DIR/root.crt" -noout -fingerprint -sha256 | sed 's/.*=//')"

log "Checking container settings"
cid="$("${COMPOSE[@]}" ps -q web 2>/dev/null | head -1)"
if [ -n "$cid" ]; then
  priv="$(docker inspect -f '{{.HostConfig.Privileged}}' "$cid")"
  [ "$priv" = "false" ] && ok "container is not privileged" || bad "container is not privileged ($priv)"
  caps="$(docker inspect -f '{{json .HostConfig.CapAdd}}' "$cid")"
  [ "$caps" = "null" ] && ok "no additional capabilities" || bad "no additional capabilities ($caps)"
  sec="$(docker inspect -f '{{json .HostConfig.SecurityOpt}}' "$cid")"
  case "$sec" in *no-new-privileges*) ok "no-new-privileges set" ;; *) bad "no-new-privileges set ($sec)" ;; esac
  bind="$(ss -ltnH "sport = :${port1}" 2>/dev/null | awk '{print $4}' | head -1)"
  case "$bind" in 127.0.0.1:*) ok "port bound to loopback only ($bind)" ;; *) bad "port bound to loopback only ($bind)" ;; esac
else
  bad "web service container found"
fi

log "Deployment 2 (neuer Port, dynamisches Neuladen)"
docker tag "aiploy-${PROJECT}-${ENVNAME}-web:spike" "aiploy-${PROJECT}-${ENVNAME}-web:spike2" >/dev/null 2>&1 || true
if port2="$(deploy spike2 nobuild)"; then
  ok "stack restarted, published port ${port2}"
  load_caddy "$port2" && ok "Caddy reloaded" || bad "Caddy reloaded"
  body="$(https_get /healthz || true)"
  [ "$body" = "ok" ] && ok "HTTPS after reload" || bad "HTTPS after reload ($body)"
else
  bad "deployment 2"
fi

log "Rollback auf den vorherigen Stand (ohne Build)"
if port3="$(deploy spike nobuild)"; then
  health_check "$port3" /healthz && ok "rollback is healthy" || bad "rollback is healthy"
  load_caddy "$port3" && ok "Caddy loaded after rollback" || bad "Caddy loaded after rollback"
else
  bad "rollback"
fi

summary "S1"
