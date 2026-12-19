#!/usr/bin/env bash
# Spike S1: Caddy mit interner CA + Docker Compose ergeben eine erreichbare HTTPS-URL.
#
# Auf einer frischen Debian-13-VM als root ausführen:
#   sudo bash spikes/s1-caddy-compose/run.sh
#
# Der Caddy-Teil lässt sich ohne Docker und ohne root lokal prüfen:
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

# Override, wie die Plattform ihn erzeugen wird (siehe docs/spec/04-deployments.md).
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

deploy() { # $1 = Image-Tag, $2 = build|nobuild; gibt den veröffentlichten Port aus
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

https_get() { # $1 = Pfad; prüft nur gegen die ausgelieferte CA.
  # Die erste Zertifikatsausstellung kann einen Handshake mit "internal error" beantworten;
  # deshalb mit kurzen Pausen wiederholen, bis das Blattzertifikat im Cache liegt.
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
  ok "Caddy läuft, Admin-Socket vorhanden"
else
  bad "Caddy läuft, Admin-Socket vorhanden"
  journalctl -u caddy -n 30 --no-pager || true
  exit 1
fi

log "Beispiel-Stack auflösen und prüfen"
# Die Policy prüft nur die Datei des Agenten, vor dem Plattform-Override
# (der Override setzt selbst Ports, Logging und Labels).
AGENT_COMPOSE=(docker compose -p "aiploy-${PROJECT}-${ENVNAME}" --project-directory "$STACK" -f "$STACK/compose.yaml")
if "${AGENT_COMPOSE[@]}" config --format json > "$WORKDIR/resolved-agent.json" 2>"$WORKDIR/config.err"; then
  ok "Compose-Datei des Agenten lässt sich auflösen"
else
  bad "Compose-Datei des Agenten lässt sich auflösen"
  cat "$WORKDIR/config.err"
fi
if python3 "$ROOT/spikes/s2-policy/policycheck.py" --repo-root "$STACK" "$WORKDIR/resolved-agent.json" > "$WORKDIR/policy.json" 2>&1; then
  ok "Beispiel-Stack besteht die Policy"
else
  bad "Beispiel-Stack besteht die Policy"
  cat "$WORKDIR/policy.json"
fi
render_override "spike"
if "${COMPOSE[@]}" config --format json > "$WORKDIR/resolved.json" 2>"$WORKDIR/config.err"; then
  ok "Compose-Konfiguration mit Override lässt sich auflösen"
else
  bad "Compose-Konfiguration mit Override lässt sich auflösen"
  cat "$WORKDIR/config.err"
fi

log "Deployment 1 (mit Build)"
if port1="$(deploy spike build)"; then
  ok "Stack gestartet, veröffentlichter Port ${port1}"
else
  bad "Stack gestartet"
  exit 1
fi
health_check "$port1" /healthz && ok "Health-Check über den veröffentlichten Port" || bad "Health-Check über den veröffentlichten Port"
load_caddy "$port1" && ok "Caddy-Konfiguration über die Admin-API geladen" || bad "Caddy-Konfiguration über die Admin-API geladen"
body="$(https_get /healthz || true)"
[ "$body" = "ok" ] && ok "HTTPS-URL liefert die App" || bad "HTTPS-URL liefert die App ($body)"
if curl -fsS --capath "$WORKDIR/emptycap" --resolve "${HOST}:443:127.0.0.1" "https://${HOST}/healthz" >/dev/null 2>&1; then
  bad "ohne CA wird die Verbindung abgelehnt"
else
  ok "ohne CA wird die Verbindung abgelehnt"
fi
code="$(curl -s -o /dev/null -w '%{http_code}' --resolve "${HOST}:80:127.0.0.1" "http://${HOST}/")"
[ "$code" = "308" ] && ok "HTTP leitet auf HTTPS weiter" || bad "HTTP leitet auf HTTPS weiter (HTTP $code)"
code="$(curl -s -o /dev/null -w '%{http_code}' --resolve "ca.${DOMAIN}:80:127.0.0.1" "http://ca.${DOMAIN}/root.crt")"
[ "$code" = "200" ] && ok "Root-CA über HTTP erreichbar" || bad "Root-CA über HTTP erreichbar (HTTP $code)"
info "SHA-256 der Root-CA: $(openssl x509 -in "$CA_DIR/root.crt" -noout -fingerprint -sha256 | sed 's/.*=//')"

log "Container-Vorgaben prüfen"
cid="$("${COMPOSE[@]}" ps -q web 2>/dev/null | head -1)"
if [ -n "$cid" ]; then
  priv="$(docker inspect -f '{{.HostConfig.Privileged}}' "$cid")"
  [ "$priv" = "false" ] && ok "Container ist nicht privileged" || bad "Container ist nicht privileged ($priv)"
  caps="$(docker inspect -f '{{json .HostConfig.CapAdd}}' "$cid")"
  [ "$caps" = "null" ] && ok "keine zusätzlichen Capabilities" || bad "keine zusätzlichen Capabilities ($caps)"
  sec="$(docker inspect -f '{{json .HostConfig.SecurityOpt}}' "$cid")"
  case "$sec" in *no-new-privileges*) ok "no-new-privileges gesetzt" ;; *) bad "no-new-privileges gesetzt ($sec)" ;; esac
  bind="$(ss -ltnH "sport = :${port1}" 2>/dev/null | awk '{print $4}' | head -1)"
  case "$bind" in 127.0.0.1:*) ok "Port nur an Loopback gebunden ($bind)" ;; *) bad "Port nur an Loopback gebunden ($bind)" ;; esac
else
  bad "Container des Web-Service gefunden"
fi

log "Deployment 2 (neuer Port, dynamisches Neuladen)"
docker tag "aiploy-${PROJECT}-${ENVNAME}-web:spike" "aiploy-${PROJECT}-${ENVNAME}-web:spike2" >/dev/null 2>&1 || true
if port2="$(deploy spike2 nobuild)"; then
  ok "Stack neu gestartet, veröffentlichter Port ${port2}"
  load_caddy "$port2" && ok "Caddy neu geladen" || bad "Caddy neu geladen"
  body="$(https_get /healthz || true)"
  [ "$body" = "ok" ] && ok "HTTPS nach dem Neuladen" || bad "HTTPS nach dem Neuladen ($body)"
else
  bad "Deployment 2"
fi

log "Rollback auf den vorherigen Stand (ohne Build)"
if port3="$(deploy spike nobuild)"; then
  health_check "$port3" /healthz && ok "Rollback ist gesund" || bad "Rollback ist gesund"
  load_caddy "$port3" && ok "Caddy nach dem Rollback geladen" || bad "Caddy nach dem Rollback geladen"
else
  bad "Rollback"
fi

summary "S1"
