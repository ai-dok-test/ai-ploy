#!/usr/bin/env bash
# ai-ploy Hosting-Host-Installer (Phase 1).
#
# Auf einer frischen Debian-13- oder Ubuntu-24.04-Maschine als root:
#   curl -fsSL <release-url>/install-host.sh | sudo bash -s -- --domain example.com --dns external
#
# Testmodus ohne Release (Binary liegt lokal):
#   AIPLOY_BINARY=/pfad/aiployd bash install/install-host.sh --domain test-03.lan --dns external
#
# Optionen:
#   --domain D        Basisdomain (Pflicht, z. B. test-03.lan oder example.com)
#   --dns MODE        install|external (Standard: external; Leistungsumfang siehe Spec 05)
#   --binary PFAD     aiployd-Binary lokal kopieren statt Release-Download
#   --release URL     Basis-URL des Releases (Standard: $AIPLOY_RELEASE_URL)
#   --exposure MODE   lan|public (Standard: lan)
#   --non-interactive keine Rückfragen (in Phase 1 ohnehin nicht vorgesehen)
#   --dry-run         nur Plan ausgeben, nichts verändern (nach Vorprüfung)
set -euo pipefail

DOMAIN="" DNS_MODE="external" BINARY="${AIPLOY_BINARY:-}" RELEASE_URL="${AIPLOY_RELEASE_URL:-}" EXPOSURE="lan" DRY=0 TLS_MODE="internal" ACME_EMAIL="" ALLOW_PUBLIC_CA=0 UNINSTALL=0 PURGE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --dns) DNS_MODE="$2"; shift 2 ;;
    --binary) BINARY="$2"; shift 2 ;;
    --release) RELEASE_URL="$2"; shift 2 ;;
    --exposure) EXPOSURE="$2"; shift 2 ;;
    --tls) TLS_MODE="$2"; shift 2 ;;
    --acme-email) ACME_EMAIL="$2"; shift 2 ;;
    --allow-public-internal-ca) ALLOW_PUBLIC_CA=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge) PURGE=1; shift ;;
    --non-interactive) shift ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unbekannte Option: $1" >&2; exit 2 ;;
  esac
done
# --- Deinstallation (vor der Domain-Pflicht, da dafür keine Domain nötig ist) ---
if [ "$UNINSTALL" = 1 ]; then
  echo "== Deinstallation ai-ploy (purge=$PURGE)"
  systemctl disable --now aiployd >/dev/null 2>&1 || true
  # Firewall-Ketten entfernen (Sprungregeln zuerst)
  iptables -D INPUT -s 172.16.0.0/12 -j AIPLOY-INPUT >/dev/null 2>&1 || true
  iptables -D DOCKER-USER -s 172.16.0.0/12 -j AIPLOY-FWD >/dev/null 2>&1 || true
  iptables -F AIPLOY-INPUT >/dev/null 2>&1 || true
  iptables -F AIPLOY-FWD >/dev/null 2>&1 || true
  iptables -X AIPLOY-INPUT >/dev/null 2>&1 || true
  iptables -X AIPLOY-FWD >/dev/null 2>&1 || true
  systemctl disable --now aiploy-firewall.timer >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/aiployd.service \
        /etc/systemd/system/aiploy-firewall.service \
        /etc/systemd/system/aiploy-firewall.timer \
        /etc/systemd/system/caddy.service.d/aiploy.conf \
        /usr/local/bin/aiployd \
        /etc/aiploy/config.yaml /etc/aiploy/firewall.sh /etc/aiploy/firewall.env
  if [ -f /etc/dnsmasq.d/aiploy.conf ]; then
    rm -f /etc/dnsmasq.d/aiploy.conf
    systemctl disable --now dnsmasq >/dev/null 2>&1 || true
  fi
  systemctl daemon-reload
  if [ -f /etc/aiploy/restic-passphrase ]; then
    echo "Hinweis: /etc/aiploy/restic-passphrase bleibt erhalten (für beta-Backups). Mit --purge wird sie entfernt."
  fi
  if [ "$PURGE" = 1 ]; then
    rm -rf /var/lib/aiploy /etc/aiploy \
           /var/lib/caddy/.local/share/caddy/pki
    echo "Purge: State, Konfiguration und CA-Daten entfernt. Docker-Container/Volumes bleiben unverändert."
  else
    echo "State (/var/lib/aiploy), CA und Docker-Daten bleiben erhalten. Mit --purge vollständig entfernen."
  fi
  echo "Deinstallation abgeschlossen."
  exit 0
fi

[ -n "$DOMAIN" ] || { echo "--domain ist Pflicht" >&2; exit 2; }
if [ "$EXPOSURE" = public ] && [ "$TLS_MODE" != acme ] && [ "$ALLOW_PUBLIC_CA" != 1 ]; then
  echo "--exposure public verlangt --tls acme --acme-email <adresse> (oder --allow-public-internal-ca)" >&2; exit 2
fi
if [ "$TLS_MODE" = acme ] && [ -z "$ACME_EMAIL" ]; then
  echo "--tls acme verlangt --acme-email" >&2; exit 2
fi

log()  { printf '\n== %s\n' "$*"; }
info() { printf '   %s\n' "$*"; }
die()  { printf 'FEHLER: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "bitte als root ausführen"
# shellcheck disable=SC1091
. /etc/os-release
case "${ID:-}" in debian|ubuntu) ;; *) die "nicht unterstützte Distribution: ${ID:-unbekannt}" ;; esac
info "Distribution: ${PRETTY_NAME} (${VERSION_CODENAME})"
case "$(dpkg --print-architecture)" in amd64|arm64) ;; *) die "Architektur nicht unterstützt" ;; esac

plan() {
  if [ "$DRY" = 1 ]; then printf '[dry-run] %s\n' "$*"; return 1; fi
  return 0
}

log "Vorprüfung"
for p in 80 443; do
  if ss -ltn "( sport = :$p )" 2>/dev/null | grep -q LISTEN; then
    # Caddy aus einer früheren Installation ist kein Blocker.
    if ! systemctl is-active --quiet caddy 2>/dev/null; then
      die "Port $p ist bereits belegt"
    fi
  fi
done
if [ "$DNS_MODE" = install ] && ss -ltn "( sport = :53 )" 2>/dev/null | grep -q LISTEN; then
  info "Port 53 ist belegt (systemd-resolved-Stub ist ok, wird behandelt)"
fi
FREE_GB=$(df --output=avail -BG / 2>/dev/null | tail -1 | tr -dc '0-9')
[ "${FREE_GB:-0}" -ge 15 ] || die "zu wenig Plattenplatz (${FREE_GB}G frei, mindestens 15G nötig)"
info "Platte: ${FREE_GB}G frei, Ports 80/443 prüft ok"

if plan "apt: Grundpakete"; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl gnupg jq python3 python3-yaml git iproute2 iptables ssh restic >/dev/null
fi

# --- Docker (offizielles Repository, wie in den Spikes bewährt) ---
log "Docker"
if command -v docker >/dev/null && docker compose version >/dev/null 2>&1; then
  info "bereits vorhanden: $(docker --version)"
else
  REPO_ID="$ID"
  # Distributions-Pakete (docker.io & Co.) kollidieren mit Docker CE und vorher entfernen.
  CONFLICTS=$(dpkg --get-selections docker.io docker-compose docker-doc docker-buildx podman-docker containerd runc 2>/dev/null | awk '$2=="install"{print $1}' || true)
  if [ -n "$CONFLICTS" ]; then
    info "entferne Distributions-Dockerpakete: $CONFLICTS"
    apt-get remove -y -qq $CONFLICTS >/dev/null 2>&1 || true
  fi
  if plan "docker repo ${REPO_ID} ${VERSION_CODENAME}"; then
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL "https://download.docker.com/linux/${REPO_ID}/gpg" -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/${REPO_ID}
Suites: ${VERSION_CODENAME}
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
    apt-get update -qq
    apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
    mkdir -p /etc/docker
    cat > /etc/docker/daemon.json <<'JSON'
{"log-driver":"json-file","log-opts":{"max-size":"10m","max-file":"3"},"live-restore":true,"ipv6":false}
JSON
    systemctl enable --now docker
  fi
fi
info "$(docker --version), $(docker compose version)"

# --- Caddy (Cloudsmith, Datei heißt debian.deb.txt) ---
log "Caddy"
if command -v caddy >/dev/null; then
  info "bereits vorhanden: $(caddy version)"
else
  if plan "caddy repo + install"; then
    apt-get install -y -qq debian-keyring debian-archive-keyring apt-transport-https >/dev/null
    install -m 0755 -d /usr/share/keyrings
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
      | gpg --batch --yes --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    chmod o+r /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
    chmod o+r /etc/apt/sources.list.d/caddy-stable.list
    apt-get update -qq
    apt-get install -y -qq caddy >/dev/null
  fi
fi
info "$(caddy version)"

# --- Verzeichnisse, Config, Binary ---
log "aiployd"
STATE_DIR=/var/lib/aiploy
if plan "binary + config"; then
  mkdir -p "$STATE_DIR" /etc/aiploy /var/lib/aiploy/caddy /var/lib/aiploy/work /var/lib/aiploy/keys /var/lib/aiploy/logs
  if [ -n "$BINARY" ]; then
    install -m 0755 "$BINARY" /usr/local/bin/aiployd
  elif [ -n "$RELEASE_URL" ]; then
    ARCH=$(dpkg --print-architecture)
    curl -fsSL "$RELEASE_URL/aiployd-$ARCH" -o "/tmp/aiployd-$ARCH"
    # Prüfsumme ist Pflicht: ohne sie wird nichts installiert.
    curl -fsSL "$RELEASE_URL/aiployd-$ARCH.sha256" -o "/tmp/aiployd-$ARCH.sha256" || die "Prüfsumme fehlt (aiployd-$ARCH.sha256) — Installation abgebrochen"
    (cd /tmp && sha256sum -c "aiployd-$ARCH.sha256") || die "Prüfsumme stimmt nicht — Installation abgebrochen"
    install -m 0755 "/tmp/aiployd-$ARCH" /usr/local/bin/aiployd
    rm -f "/tmp/aiployd-$ARCH"
  else
    die "--binary oder --release ist nötig (Phase 1: Testmodus mit lokalem Binary)"
  fi
  HOST_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
  DNS_ADDR=""
  if [ "$DNS_MODE" = install ]; then DNS_ADDR="${HOST_IP}"; else DNS_ADDR=$(awk '/nameserver/{print $2; exit}' /etc/resolv.conf); fi
  cat > /etc/aiploy/config.yaml <<EOF
domain: ${DOMAIN}
listen: 127.0.0.1:8080
state_dir: ${STATE_DIR}
caddy_admin_socket: /run/caddy/admin.sock
caddy_config_path: ${STATE_DIR}/caddy/Caddyfile
ca_dir: /var/lib/caddy/.local/share/caddy/pki/authorities/local
dns_addr: ${DNS_ADDR}
exposure: ${EXPOSURE}
tls_mode: ${TLS_MODE}
acme_email: ${ACME_EMAIL}
backup_repo: /var/lib/aiploy/backups/restic
backup_passphrase_file: /etc/aiploy/restic-passphrase
allow_local_repos: ${AIPLOY_ALLOW_LOCAL_REPOS:-false}
EOF
  # restic-Passphrase erzeugen (falls fehlend) und Repository initialisieren
  if [ ! -f /etc/aiploy/restic-passphrase ]; then
    (umask 077; openssl rand -hex 32 > /etc/aiploy/restic-passphrase)
  fi
  mkdir -p /var/lib/aiploy/backups/restic
  RESTIC_REPOSITORY=/var/lib/aiploy/backups/restic RESTIC_PASSWORD_FILE=/etc/aiploy/restic-passphrase \
    restic snapshots >/dev/null 2>&1 || \
  RESTIC_REPOSITORY=/var/lib/aiploy/backups/restic RESTIC_PASSWORD_FILE=/etc/aiploy/restic-passphrase \
    restic init >/dev/null 2>&1 || true
  cat > /etc/systemd/system/aiployd.service <<'UNIT'
[Unit]
Description=ai-ploy Steuerung (aiployd)
After=docker.service caddy.service network.target
Wants=docker.service caddy.service

[Service]
Type=simple
ExecStart=/usr/local/bin/aiployd --config /etc/aiploy/config.yaml
Restart=on-failure
RestartSec=3
SupplementaryGroups=docker
Environment=HOME=/var/lib/aiploy/home
ExecStartPre=/usr/bin/mkdir -p /var/lib/aiploy/home/.docker
NoNewPrivileges=true
ProtectSystem=full
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT
  mkdir -p /etc/systemd/system/caddy.service.d
  cat > /etc/systemd/system/caddy.service.d/aiploy.conf <<'DROPIN'
[Service]
RuntimeDirectory=caddy
RuntimeDirectoryMode=0755
ExecStart=
ExecStart=/usr/bin/caddy run --environ --config /var/lib/aiploy/caddy/Caddyfile
ExecReload=
ExecReload=/usr/bin/caddy reload --config /var/lib/aiploy/caddy/Caddyfile --force
DROPIN
fi

# --- Firewall (Container-Netzregeln) ---
# Dateien kommen aus dem Repo-Verzeichnis oder (curl|bash-Betrieb) aus dem Release.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo .)"
FW_SH=""; FW_SERVICE=""; FW_TIMER=""
if [ -f "$SCRIPT_DIR/firewall.sh" ]; then
  FW_SH="$SCRIPT_DIR/firewall.sh"; FW_SERVICE="$SCRIPT_DIR/aiploy-firewall.service"; FW_TIMER="$SCRIPT_DIR/aiploy-firewall.timer"
elif [ -n "$RELEASE_URL" ]; then
  mkdir -p /tmp/aiploy-fw
  curl -fsSL "$RELEASE_URL/firewall.sh" -o /tmp/aiploy-fw/firewall.sh \
    && curl -fsSL "$RELEASE_URL/aiploy-firewall.service" -o /tmp/aiploy-fw/aiploy-firewall.service \
    && curl -fsSL "$RELEASE_URL/aiploy-firewall.timer" -o /tmp/aiploy-fw/aiploy-firewall.timer \
    && { FW_SH=/tmp/aiploy-fw/firewall.sh; FW_SERVICE=/tmp/aiploy-fw/aiploy-firewall.service; FW_TIMER=/tmp/aiploy-fw/aiploy-firewall.timer; }
fi
if [ -n "$FW_SH" ]; then
  if plan "firewall units"; then
    install -m 0755 "$FW_SH" /etc/aiploy/firewall.sh
    install -m 0644 "$FW_SERVICE" /etc/systemd/system/aiploy-firewall.service 2>/dev/null || true
    install -m 0644 "$FW_TIMER" /etc/systemd/system/aiploy-firewall.timer 2>/dev/null || true
    # dns_addr in die Firewall-Env übernehmen
    DNS_NOW=$(awk -F': ' '/^dns_addr:/{print $2}' /etc/aiploy/config.yaml 2>/dev/null || true)
    [ -n "$DNS_NOW" ] && printf 'AIPLOY_DNS_ADDR=%s\n' "$DNS_NOW" > /etc/aiploy/firewall.env
    systemctl daemon-reload
    systemctl enable --now aiploy-firewall.service aiploy-firewall.timer >/dev/null 2>&1 || true
  fi
else
  info "firewall.sh weder neben dem Skript noch im Release gefunden — Firewall-Regeln werden übersprungen (für Produktion nachholen)"
fi

# --- DNS-Modus install (Phase 1 Basis; Details Spec 05) ---
if [ "$DNS_MODE" = install ]; then
  log "dnsmasq (install-Modus)"
  if plan "dnsmasq"; then
    apt-get install -y -qq dnsmasq >/dev/null
    HOST_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
    UPSTREAM=$(awk '/nameserver/{print $2; exit}' /etc/resolv.conf)
    cat > /etc/dnsmasq.d/aiploy.conf <<EOF
address=/${DOMAIN}/${HOST_IP}
address=/dev.${DOMAIN}/${HOST_IP}
address=/prev.${DOMAIN}/${HOST_IP}
address=/beta.${DOMAIN}/${HOST_IP}
server=${UPSTREAM}
local-service
EOF
    # Stub-Listener auf 127.0.0.53:53 abschalten (Debian + Ubuntu), sonst Konflikt mit dnsmasq.
    mkdir -p /etc/systemd/resolved.conf.d
    printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/aiploy-no-stub.conf
    systemctl restart systemd-resolved || true
    systemctl enable --now dnsmasq || true
  fi
else
  info "DNS-Modus external: Records für den Router/externen DNS:"
  HOST_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
  cat <<EOF
   ca.${DOMAIN}            A ${HOST_IP}
   api.${DOMAIN}           A ${HOST_IP}
   *.${DOMAIN}             A ${HOST_IP}
   *.dev.${DOMAIN}         A ${HOST_IP}
   *.prev.${DOMAIN}        A ${HOST_IP}
   *.beta.${DOMAIN}        A ${HOST_IP}
EOF
fi

# --- Dienste starten ---
log "Dienste starten"
if plan "systemd: caddy + aiployd"; then
  mkdir -p /var/lib/aiploy/caddy
  if [ ! -f /var/lib/aiploy/caddy/Caddyfile ]; then
    cat > /var/lib/aiploy/caddy/Caddyfile <<EOF
{
	admin unix//run/caddy/admin.sock
	skip_install_trust
	local_certs
	pki {
		ca local {
			name "ai-ploy Local Authority"
		}
	}
}
EOF
  fi
  # Caddyfile muss vom caddy-User lesbar sein (aiployd schreibt es später mit Gruppe caddy neu).
  chgrp caddy /var/lib/aiploy/caddy/Caddyfile 2>/dev/null || chmod 644 /var/lib/aiploy/caddy/Caddyfile
  systemctl daemon-reload
  systemctl enable --now caddy
  systemctl enable aiployd
  systemctl restart aiployd
  for _ in $(seq 1 50); do curl -fsS -o /dev/null http://127.0.0.1:8080/v1/ping 2>/dev/null && break; sleep 0.2; done
  curl -fsS http://127.0.0.1:8080/v1/ping >/dev/null || die "aiployd antwortet nicht auf /v1/ping (siehe journalctl -u aiployd)"
fi

log "Ergebnis"
BOOTSTRAP="$STATE_DIR/bootstrap-tokens.txt"
if [ -f "$BOOTSTRAP" ]; then
  echo "Bootstrap-Tokens (einmal ansehen, dann sicher verwahren):"
  cat "$BOOTSTRAP"
fi
CA_DIR=/var/lib/caddy/.local/share/caddy/pki/authorities/local
if [ -f "$CA_DIR/root.crt" ]; then
  FP=$(openssl x509 -in "$CA_DIR/root.crt" -noout -fingerprint -sha256 | sed 's/.*=//')
  echo "CA-Fingerabdruck (SHA-256): $FP"
  echo "Root-CA: http://ca.${DOMAIN}/root.crt"
fi
echo "API: https://api.${DOMAIN}/v1"
echo "Agent-Installer:"
echo "  curl -fsSL <release>/install-agent.sh | bash -s -- --api https://api.${DOMAIN} --ca-fingerprint sha256:${FP:-} --token-file <(ausgabe oben: agent-Zeile)"
info "Fertig. Logs: journalctl -u aiployd -f"
