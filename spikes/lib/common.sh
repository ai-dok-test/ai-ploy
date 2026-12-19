#!/usr/bin/env bash
# Gemeinsame Funktionen für die Spikes. Wird per `source` geladen.
set -euo pipefail

PASS_COUNT="${PASS_COUNT:-0}"
FAIL_COUNT="${FAIL_COUNT:-0}"
SKIP_COUNT="${SKIP_COUNT:-0}"

log()  { printf '\n== %s\n' "$*"; }
info() { printf '   %s\n' "$*"; }
ok()   { printf 'PASS  %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
bad()  { printf 'FAIL  %s\n' "$*"; FAIL_COUNT=$((FAIL_COUNT + 1)); }
skip() { printf 'SKIP  %s\n' "$*"; SKIP_COUNT=$((SKIP_COUNT + 1)); }

summary() {
  printf '\n%s: %d bestanden, %d fehlgeschlagen, %d übersprungen\n' "$1" "$PASS_COUNT" "$FAIL_COUNT" "$SKIP_COUNT"
  [ "$FAIL_COUNT" -eq 0 ]
}

require_root() {
  [ "$(id -u)" -eq 0 ] || { echo "Bitte als root ausführen: sudo bash $0" >&2; exit 2; }
}

install_base_packages() {
  log "Grundpakete installieren"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl gnupg jq python3 python3-yaml git iproute2 iptables >/dev/null
}

# Docker aus dem offiziellen Repository, wie in docs/spec/05-installer.md beschrieben.
install_docker() {
  log "Docker installieren"
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    info "bereits vorhanden: $(docker --version), $(docker compose version)"
    return 0
  fi
  local repo_id="" codename=""
  # shellcheck disable=SC1091
  . /etc/os-release
  codename="${VERSION_CODENAME:-}"
  case "${ID:-}" in
    debian) repo_id=debian ;;
    ubuntu) repo_id=ubuntu ;;
    *) echo "Nicht unterstützte Distribution: ${ID:-unbekannt}" >&2; exit 2 ;;
  esac
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL "https://download.docker.com/linux/${repo_id}/gpg" -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/${repo_id}
Suites: ${codename}
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
  systemctl enable --now docker
  info "$(docker --version), $(docker compose version)"
}

# Caddy aus dem offiziellen Cloudsmith-Repository.
install_caddy() {
  log "Caddy installieren"
  if command -v caddy >/dev/null 2>&1; then
    info "bereits vorhanden: $(caddy version)"
    return 0
  fi
  local list_file="/etc/apt/sources.list.d/caddy-stable.list"
  apt-get install -y -qq debian-keyring debian-archive-keyring apt-transport-https >/dev/null
  install -m 0755 -d /usr/share/keyrings
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
    | gpg --batch --yes --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  chmod o+r /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > "$list_file"
  chmod o+r "$list_file"
  apt-get update -qq
  apt-get install -y -qq caddy >/dev/null
  info "$(caddy version)"
}

wait_for() { # $1 = Befehl, $2 = Versuche, $3 = Pause in Sekunden
  local i
  for i in $(seq 1 "$2"); do
    if eval "$1" >/dev/null 2>&1; then return 0; fi
    sleep "$3"
  done
  return 1
}
