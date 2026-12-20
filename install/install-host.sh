#!/usr/bin/env bash
# ai-ploy hosting-host installer (phase 1).
#
# On a fresh Debian 13 or Ubuntu 24.04 machine as root:
#   curl -fsSL <release-url>/install-host.sh | sudo bash -s -- --domain example.com --dns external
#
# Test mode without a release (binary is local):
#   AIPLOY_BINARY=/pfad/aiployd bash install/install-host.sh --domain test-03.lan --dns external
#
# Options:
#   --domain D        base domain (required, e.g. test-03.lan or example.com)
#   --dns MODE        install|external (default: external; scope see spec 05)
#   --binary PATH     copy the aiployd binary locally instead of downloading the release
#   --release URL     base URL of the release (default: $AIPLOY_RELEASE_URL)
#   --exposure MODE   lan|public (default: lan)
#   --restic-repo PATH|URL
#                   restic repository (default: /var/lib/aiploy/backups/restic).
#                   Remote URLs (sftp:…, s3:…, rest:…) are supported.
#   --restic-env-file PATH
#                   root-only KEY=VALUE file with the credentials of a remote
#                   restic repository; installed as /etc/aiploy/restic.env (0600)
#   --offhost-target [user@]host:/path
#                   off-host target for the state backup (rsync over SSH or a
#                   local path); enables the aiploy-state-backup timer
#   --offhost-ssh-key PATH
#                   identity file for the off-host SSH transport
#   --non-interactive no prompts (not needed in phase 1 anyway)
#   --dry-run         print the plan only, change nothing (after prechecks)
set -euo pipefail

DOMAIN="" DNS_MODE="external" BINARY="${AIPLOY_BINARY:-}" RELEASE_URL="${AIPLOY_RELEASE_URL:-}" EXPOSURE="lan" DRY=0 TLS_MODE="internal" ACME_EMAIL="" ALLOW_PUBLIC_CA=0 UNINSTALL=0 PURGE=0
RESTIC_REPO="/var/lib/aiploy/backups/restic" RESTIC_ENV_FILE="" OFFHOST_TARGET="" OFFHOST_SSH_KEY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --dns) DNS_MODE="$2"; shift 2 ;;
    --binary) BINARY="$2"; shift 2 ;;
    --release) RELEASE_URL="$2"; shift 2 ;;
    --exposure) EXPOSURE="$2"; shift 2 ;;
    --tls) TLS_MODE="$2"; shift 2 ;;
    --acme-email) ACME_EMAIL="$2"; shift 2 ;;
    --restic-repo) RESTIC_REPO="$2"; shift 2 ;;
    --restic-env-file) RESTIC_ENV_FILE="$2"; shift 2 ;;
    --offhost-target) OFFHOST_TARGET="$2"; shift 2 ;;
    --offhost-ssh-key) OFFHOST_SSH_KEY="$2"; shift 2 ;;
    --allow-public-internal-ca) ALLOW_PUBLIC_CA=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge) PURGE=1; shift ;;
    --non-interactive) shift ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unbekannte Option: $1" >&2; exit 2 ;;
  esac
done
# --- Uninstall (before the domain requirement, since no domain is needed for this) ---
if [ "$UNINSTALL" = 1 ]; then
  echo "== Uninstalling ai-ploy (purge=$PURGE)"
  systemctl disable --now aiployd >/dev/null 2>&1 || true
  # Remove firewall chains (jump rules first)
  iptables -D INPUT -s 172.16.0.0/12 -j AIPLOY-INPUT >/dev/null 2>&1 || true
  iptables -D DOCKER-USER -s 172.16.0.0/12 -j AIPLOY-FWD >/dev/null 2>&1 || true
  iptables -F AIPLOY-INPUT >/dev/null 2>&1 || true
  iptables -F AIPLOY-FWD >/dev/null 2>&1 || true
  iptables -X AIPLOY-INPUT >/dev/null 2>&1 || true
  iptables -X AIPLOY-FWD >/dev/null 2>&1 || true
  systemctl disable --now aiploy-firewall.timer >/dev/null 2>&1 || true
  systemctl disable --now aiploy-state-backup.timer >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/aiployd.service \
        /etc/systemd/system/aiploy-firewall.service \
        /etc/systemd/system/aiploy-firewall.timer \
        /etc/systemd/system/aiploy-state-backup.service \
        /etc/systemd/system/aiploy-state-backup.timer \
        /etc/systemd/system/caddy.service.d/aiploy.conf \
        /usr/local/bin/aiployd \
        /etc/aiploy/config.yaml /etc/aiploy/firewall.sh /etc/aiploy/firewall.env \
        /etc/aiploy/aiploy-state-backup.sh
  if [ -f /etc/dnsmasq.d/aiploy.conf ]; then
    rm -f /etc/dnsmasq.d/aiploy.conf
    systemctl disable --now dnsmasq >/dev/null 2>&1 || true
  fi
  systemctl daemon-reload
  if [ -f /etc/aiploy/restic-passphrase ]; then
    echo "Note: /etc/aiploy/restic-passphrase is kept (for beta backups). It is removed with --purge."
  fi
  if [ -f /etc/aiploy/offhost-backup.env ] || [ -f /etc/aiploy/restic.env ]; then
    echo "Note: /etc/aiploy/offhost-backup.env and /etc/aiploy/restic.env are kept. They are removed with --purge."
  fi
  if [ "$PURGE" = 1 ]; then
    rm -rf /var/lib/aiploy /etc/aiploy \
           /var/lib/caddy/.local/share/caddy/pki
    echo "Purge: state, configuration and CA data removed. Docker containers/volumes are untouched."
  else
    echo "State (/var/lib/aiploy), CA and Docker data are kept. Use --purge to remove them completely."
  fi
  echo "Uninstall complete."
  exit 0
fi

[ -n "$DOMAIN" ] || { echo "--domain ist Pflicht" >&2; exit 2; }
if [ "$EXPOSURE" = public ] && [ "$TLS_MODE" != acme ] && [ "$ALLOW_PUBLIC_CA" != 1 ]; then
  echo "--exposure public verlangt --tls acme --acme-email <address> (or --allow-public-internal-ca)" >&2; exit 2
fi
if [ "$TLS_MODE" = acme ] && [ -z "$ACME_EMAIL" ]; then
  echo "--tls acme verlangt --acme-email" >&2; exit 2
fi

log()  { printf '\n== %s\n' "$*"; }
info() { printf '   %s\n' "$*"; }
die()  { printf 'FEHLER: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "please run as root"
# shellcheck disable=SC1091
. /etc/os-release
case "${ID:-}" in debian|ubuntu) ;; *) die "unsupported distribution: ${ID:-unknown}" ;; esac
info "Distribution: ${PRETTY_NAME} (${VERSION_CODENAME})"
case "$(dpkg --print-architecture)" in amd64|arm64) ;; *) die "unsupported architecture" ;; esac

plan() {
  if [ "$DRY" = 1 ]; then printf '[dry-run] %s\n' "$*"; return 1; fi
  return 0
}

# is_remote_repo: restic backends that live off-host (not a local directory).
is_remote_repo() {
  case "$1" in
    sftp:*|rest:*|s3:*|b2:*|azure:*|gs:*|rclone:*|swift:*) return 0 ;;
    *) return 1 ;;
  esac
}

log "Prechecks"
for p in 80 443; do
  if ss -ltn "( sport = :$p )" 2>/dev/null | grep -q LISTEN; then
    # Caddy from an earlier installation is not a blocker.
    if ! systemctl is-active --quiet caddy 2>/dev/null; then
      die "port $p is already in use"
    fi
  fi
done
if [ "$DNS_MODE" = install ] && ss -ltn "( sport = :53 )" 2>/dev/null | grep -q LISTEN; then
  info "port 53 is in use (systemd-resolved stub is fine, handled below)"
fi
FREE_GB=$(df --output=avail -BG / 2>/dev/null | tail -1 | tr -dc '0-9')
[ "${FREE_GB:-0}" -ge 15 ] || die "not enough disk space (${FREE_GB}G free, at least 15G required)"
info "disk: ${FREE_GB}G free, ports 80/443 check ok"

if plan "apt: Grundpakete"; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl gnupg jq python3 python3-yaml git iproute2 iptables ssh restic >/dev/null
fi

# --- Docker (official repository, as proven in the spikes) ---
log "Docker"
if command -v docker >/dev/null && docker compose version >/dev/null 2>&1; then
  info "bereits vorhanden: $(docker --version)"
else
  REPO_ID="$ID"
  # Distribution packages (docker.io & co.) conflict with Docker CE and are removed first.
  CONFLICTS=$(dpkg --get-selections docker.io docker-compose docker-doc docker-buildx podman-docker containerd runc 2>/dev/null | awk '$2=="install"{print $1}' || true)
  if [ -n "$CONFLICTS" ]; then
    info "removing distribution Docker packages: $CONFLICTS"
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

# --- Caddy (Cloudsmith, file is called debian.deb.txt) ---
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
    # Checksum is mandatory: nothing is installed without it.
    curl -fsSL "$RELEASE_URL/aiployd-$ARCH.sha256" -o "/tmp/aiployd-$ARCH.sha256" || die "checksum missing (aiployd-$ARCH.sha256) — installation aborted"
    (cd /tmp && sha256sum -c "aiployd-$ARCH.sha256") || die "checksum mismatch — installation aborted"
    install -m 0755 "/tmp/aiployd-$ARCH" /usr/local/bin/aiployd
    rm -f "/tmp/aiployd-$ARCH"
  else
    die "--binary or --release is required (phase 1: test mode with a local binary)"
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
backup_repo: ${RESTIC_REPO}
backup_passphrase_file: /etc/aiploy/restic-passphrase
EOF
  if [ -n "$RESTIC_ENV_FILE" ]; then
    printf 'backup_restic_env_file: /etc/aiploy/restic.env\n' >> /etc/aiploy/config.yaml
  fi
  printf 'allow_local_repos: %s\n' "${AIPLOY_ALLOW_LOCAL_REPOS:-false}" >> /etc/aiploy/config.yaml
  # Credentials of a remote restic repository: root-only, never sourced.
  if [ -n "$RESTIC_ENV_FILE" ]; then
    if [ "$RESTIC_ENV_FILE" != "/etc/aiploy/restic.env" ]; then
      install -m 0600 -o root -g root "$RESTIC_ENV_FILE" /etc/aiploy/restic.env \
        || die "cannot install the restic env file $RESTIC_ENV_FILE"
    fi
    chown root:root /etc/aiploy/restic.env
    chmod 0600 /etc/aiploy/restic.env
  fi
  # Generate the restic passphrase (if missing) and initialize the repository
  if [ ! -f /etc/aiploy/restic-passphrase ]; then
    (umask 077; openssl rand -hex 32 > /etc/aiploy/restic-passphrase)
  fi
  RESTIC_ENV_VARS=()
  if [ -n "$RESTIC_ENV_FILE" ]; then
    restic_lineno=0
    while IFS= read -r line || [ -n "$line" ]; do
      restic_lineno=$((restic_lineno + 1))
      line="${line%$'\r'}"
      if [ -z "${line//[[:space:]]/}" ]; then continue; fi
      case "$line" in '#'*) continue ;; esac
      case "$line" in
        *=*) ;;
        *) die "restic env file /etc/aiploy/restic.env line $restic_lineno: malformed entry (expected KEY=VALUE)" ;;
      esac
      # Same rules as the aiployd parser: no empty key, no whitespace in the key
      # (this also rejects an "export " prefix).
      case "${line%%=*}" in
        ''|*[[:space:]]*) die "restic env file /etc/aiploy/restic.env line $restic_lineno: malformed key" ;;
      esac
      RESTIC_ENV_VARS+=("$line")
    done < /etc/aiploy/restic.env
  fi
  # Only a local repository is a directory; a remote URL is created by restic.
  if ! is_remote_repo "$RESTIC_REPO"; then
    mkdir -p "$RESTIC_REPO"
  fi
  # restic_run runs restic with the repository, the passphrase file and the
  # credentials of the env file. The variables are exported in a subshell and
  # never passed as arguments — credentials must not appear in the process list.
  restic_run() {
    (
      for restic_kv in ${RESTIC_ENV_VARS[@]+"${RESTIC_ENV_VARS[@]}"}; do
        if ! export "$restic_kv"; then
          printf 'restic env file /etc/aiploy/restic.env: invalid variable name: %s\n' "${restic_kv%%=*}" >&2
          exit 1
        fi
      done
      export RESTIC_REPOSITORY="$RESTIC_REPO" RESTIC_PASSWORD_FILE=/etc/aiploy/restic-passphrase
      exec "$@"
    )
  }
  # restic_output prints the last lines of a restic log. Lines that contain a
  # value of the env file are dropped (restic does not print credentials, but a
  # backend error could echo one).
  restic_output() {
    local restic_log="$1"
    [ -s "$restic_log" ] || return 0
    if [ ${#RESTIC_ENV_VARS[@]} -gt 0 ]; then
      tail -n 20 "$restic_log" \
        | grep -v -F -f <(printf '%s\n' "${RESTIC_ENV_VARS[@]}" | sed 's/^[^=]*=//' | grep -v '^$') || true
    else
      tail -n 20 "$restic_log"
    fi
  }
  # A silent failure here means all backups are broken — so it must abort.
  # The restic output is kept and shown if both calls fail (wrong passphrase,
  # unreachable host, missing ssh, ...).
  RESTIC_LOG_SNAP=$(mktemp /tmp/aiploy-restic-snapshots.XXXXXX)
  RESTIC_LOG_INIT=$(mktemp /tmp/aiploy-restic-init.XXXXXX)
  if ! restic_run restic snapshots >"$RESTIC_LOG_SNAP" 2>&1; then
    if ! restic_run restic init >"$RESTIC_LOG_INIT" 2>&1; then
      echo "--- restic snapshots ---" >&2
      restic_output "$RESTIC_LOG_SNAP" >&2
      echo "--- restic init ---" >&2
      restic_output "$RESTIC_LOG_INIT" >&2
      rm -f "$RESTIC_LOG_SNAP" "$RESTIC_LOG_INIT"
      die "restic repository '$RESTIC_REPO' could not be initialized (restic snapshots and restic init both failed)"
    fi
  fi
  rm -f "$RESTIC_LOG_SNAP" "$RESTIC_LOG_INIT"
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
# Files come from the repo directory or (curl|bash mode) from the release.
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
    # Copy dns_addr into the firewall env
    DNS_NOW=$(awk -F': ' '/^dns_addr:/{print $2}' /etc/aiploy/config.yaml 2>/dev/null || true)
    [ -n "$DNS_NOW" ] && printf 'AIPLOY_DNS_ADDR=%s\n' "$DNS_NOW" > /etc/aiploy/firewall.env
    systemctl daemon-reload
    systemctl enable --now aiploy-firewall.service aiploy-firewall.timer >/dev/null 2>&1 || true
  fi
else
  info "firewall.sh found neither next to the script nor in the release — firewall rules are skipped (catch up for production)"
fi

# --- Off-host state backup (feature A7) ---
# Only with --offhost-target; without it nothing of the state backup is
# installed or enabled and an existing configuration stays untouched.
if [ -n "$OFFHOST_TARGET" ]; then
  log "Off-host state backup"
  BK_SH=""; BK_SERVICE=""; BK_TIMER=""
  if [ -f "$SCRIPT_DIR/aiploy-state-backup.sh" ]; then
    BK_SH="$SCRIPT_DIR/aiploy-state-backup.sh"; BK_SERVICE="$SCRIPT_DIR/aiploy-state-backup.service"; BK_TIMER="$SCRIPT_DIR/aiploy-state-backup.timer"
  elif [ -n "$RELEASE_URL" ]; then
    mkdir -p /tmp/aiploy-backup
    curl -fsSL "$RELEASE_URL/aiploy-state-backup.sh" -o /tmp/aiploy-backup/aiploy-state-backup.sh \
      && curl -fsSL "$RELEASE_URL/aiploy-state-backup.service" -o /tmp/aiploy-backup/aiploy-state-backup.service \
      && curl -fsSL "$RELEASE_URL/aiploy-state-backup.timer" -o /tmp/aiploy-backup/aiploy-state-backup.timer \
      && { BK_SH=/tmp/aiploy-backup/aiploy-state-backup.sh; BK_SERVICE=/tmp/aiploy-backup/aiploy-state-backup.service; BK_TIMER=/tmp/aiploy-backup/aiploy-state-backup.timer; }
  fi
  # The operator asked for off-host backups — missing files are an error.
  [ -n "$BK_SH" ] || die "aiploy-state-backup.sh found neither next to the script nor in the release — installation aborted"
  if plan "off-host state backup"; then
    apt-get install -y -qq rsync >/dev/null
    mkdir -p /etc/aiploy
    (umask 077; printf 'AIPLOY_OFFHOST_TARGET=%s\n' "$OFFHOST_TARGET" > /etc/aiploy/offhost-backup.env)
    if [ -n "$OFFHOST_SSH_KEY" ]; then
      printf 'AIPLOY_OFFHOST_SSH_KEY=%s\n' "$OFFHOST_SSH_KEY" >> /etc/aiploy/offhost-backup.env
    fi
    chmod 0600 /etc/aiploy/offhost-backup.env
    install -m 0755 "$BK_SH" /etc/aiploy/aiploy-state-backup.sh
    install -m 0644 "$BK_SERVICE" /etc/systemd/system/aiploy-state-backup.service
    install -m 0644 "$BK_TIMER" /etc/systemd/system/aiploy-state-backup.timer
    systemctl daemon-reload
    systemctl enable --now aiploy-state-backup.timer
  fi
else
  info "no --offhost-target: the state backup stays on this host"
fi

# --- DNS mode install (phase 1 basis; details in spec 05) ---
if [ "$DNS_MODE" = install ]; then
  log "dnsmasq (install mode)"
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
  info "DNS mode external: records for the router/external DNS:"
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

# --- Starting services ---
log "Starting services"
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
  # The Caddyfile must be readable by the caddy user (aiployd rewrites it later with group caddy).
  chgrp caddy /var/lib/aiploy/caddy/Caddyfile 2>/dev/null || chmod 644 /var/lib/aiploy/caddy/Caddyfile
  systemctl daemon-reload
  systemctl enable --now caddy
  systemctl enable aiployd
  systemctl restart aiployd
  for _ in $(seq 1 50); do curl -fsS -o /dev/null http://127.0.0.1:8080/v1/ping 2>/dev/null && break; sleep 0.2; done
  curl -fsS http://127.0.0.1:8080/v1/ping >/dev/null || die "aiployd does not answer on /v1/ping (see journalctl -u aiployd)"
fi

log "Result"
BOOTSTRAP="$STATE_DIR/bootstrap-tokens.txt"
if [ -f "$BOOTSTRAP" ]; then
  echo "Bootstrap tokens (view once, then store safely):"
  cat "$BOOTSTRAP"
fi
CA_DIR=/var/lib/caddy/.local/share/caddy/pki/authorities/local
if [ -f "$CA_DIR/root.crt" ]; then
  FP=$(openssl x509 -in "$CA_DIR/root.crt" -noout -fingerprint -sha256 | sed 's/.*=//')
  echo "CA fingerprint (SHA-256): $FP"
  echo "Root-CA: http://ca.${DOMAIN}/root.crt"
fi
echo "API: https://api.${DOMAIN}/v1"
echo "Agent installer:"
echo "  curl -fsSL <release>/install-agent.sh | bash -s -- --api https://api.${DOMAIN} --ca-fingerprint sha256:${FP:-} --token-file <(ausgabe oben: agent-Zeile)"
info "Done. Logs: journalctl -u aiployd -f"
