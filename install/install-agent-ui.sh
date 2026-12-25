#!/usr/bin/env bash
# ai-ploy Agent-UI installer (hosting host; plan docs/plan/agent-ui.md §9).
#
# Der Installer läuft AUF DEM HOSTING-HOST als root und richtet den
# Agent-UI-Container (OpenCode + OMOS) ein:
#
#   sudo install/install-agent-ui.sh \
#     --api https://api.test-03.lan \
#     --token-file /pfad/agent-token \
#     --ca-fingerprint sha256:<hex>
#
# Options:
#   --api URL              API base URL, e.g. https://api.test-03.lan
#   --setup-file F         file (mode 0600) with token= and enroll_token=
#                          lines, as the dashboard's bundled agent setup
#                          shows it. Explicit flags win over this file, the
#                          file wins over AIPLOY_TOKEN / AIPLOY_ENROLL_TOKEN.
#                          Unknown keys are an error.
#   --token-file F         file containing the agent token (one line)
#   --enroll-token-file F  one-time mTLS enrollment secret; the enrollment
#                          itself runs in the container, the private key
#                          never leaves it (plan §4.3)
#   --ca-fingerprint FP    SHA-256 fingerprint of the platform root CA
#                          (required, unless --insecure-ca)
#   --provider-auth PATH   provider credentials (JSON) to import into the
#                          OpenCode credential store; '-' reads the JSON from
#                          stdin (default: $AIPLOY_PROVIDER_AUTH)
#   --preset NAME          OMOS preset (default: openai)
#   --git-ssh-key PATH     IGNORIERT (kein Ersatz): der GitHub-Zugang des
#                          Agenten kommt aus der GitHub-App der Plattform
#                          (das Dashboard konfiguriert sie)
#   --git-token TOKEN      IGNORIERT (kein Ersatz), siehe --git-ssh-key
#   --release URL          base URL of the SIGNED release (required)
#   --binary PATH          local aiploy client (instead of the release asset)
#   --verify-only          verify the signed release only, change nothing
#   --dry-run              print the plan of actions, change nothing
#   --insecure-ca          skip the fingerprint check (tests only)
#   --rotate-password      rotate the OpenCode password (default: an
#                          existing password is kept on a re-run)
#
# Release assets (signed, plan §9.1): agent-ui-compose.yaml,
# agent-ui-Dockerfile, agent-ui-entrypoint.sh and aiploy-<arch>.
#
# The installer refuses a release without a valid Minisign signature —
# there is no unsigned fallback.
set -euo pipefail

API="" TOKEN="${AIPLOY_TOKEN:-}" TOKEN_EXPLICIT=0 CA_FP="" BINARY="${AIPLOY_BINARY:-}"
RELEASE_URL="${AIPLOY_RELEASE_URL:-}" VERIFY_ONLY=0 DRY_RUN=0 INSECURE_CA=0 ROTATE_PASSWORD=0
SETUP_FILE="" ENROLL_TOKEN_FILE="" ENROLL_EXPLICIT=0 ENROLL_TMP=""
PROVIDER_AUTH="${AIPLOY_PROVIDER_AUTH:-}" PRESET="openai"
GIT_SSH_KEY="" GIT_TOKEN=""

ENV_FILE=/etc/aiploy/agent-ui.env
CONF_FILE=/etc/aiploy/agent-ui.conf
COMPOSE_DIR=/etc/aiploy/agent-ui
COMPOSE_FILE="$COMPOSE_DIR/compose.yaml"
SECRETS_DIR=/var/lib/aiploy/agent-ui/secrets
AGENT_SUBNET=10.99.0.0/24
IMAGE_NAME=aiploy-agent-ui:latest
CONTAINER_NAME=aiploy-agent-ui
LISTEN_ADDR=127.0.0.1:4097
CADDY_DROPIN=/etc/systemd/system/caddy.service.d/aiploy.conf

while [ $# -gt 0 ]; do
  case "$1" in
    --api) API="$2"; shift 2 ;;
    --token-file) [ -f "$2" ] || { echo "--token-file not found: $2" >&2; exit 2; }; TOKEN="$(head -1 "$2")"; TOKEN_EXPLICIT=1; shift 2 ;;
    --setup-file) SETUP_FILE="$2"; shift 2 ;;
    --enroll-token-file) ENROLL_TOKEN_FILE="$2"; ENROLL_EXPLICIT=1; shift 2 ;;
    --ca-fingerprint) CA_FP="$2"; shift 2 ;;
    --provider-auth) PROVIDER_AUTH="$2"; shift 2 ;;
    --preset) PRESET="$2"; shift 2 ;;
    --git-ssh-key) GIT_SSH_KEY="$2"; shift 2 ;;
    --git-token) GIT_TOKEN="$2"; shift 2 ;;
    --release) RELEASE_URL="$2"; shift 2 ;;
    --binary) BINARY="$2"; shift 2 ;;
    --verify-only) VERIFY_ONLY=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --insecure-ca) INSECURE_CA=1; shift ;;
    --rotate-password) ROTATE_PASSWORD=1; shift ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unbekannte Option: $1" >&2; exit 2 ;;
  esac
done

log()  { printf '\n== %s\n' "$*"; }
info() { printf '   %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die()  { printf 'FEHLER: %s\n' "$*" >&2; exit 1; }

# --git-ssh-key/--git-token haben keine Bedeutung mehr (ADR 0005): der
# GitHub-Zugang des Agenten kommt aus der GitHub-App der Plattform, die
# im Dashboard konfiguriert wird. Die Optionen werden angenommen (alte
# Aufrufe sollen nicht brechen), aber ignoriert — es gibt keinen Ersatz.
# Der Wert wird nirgends ausgegeben (ein Token darf nicht im Log stehen).
if [ -n "$GIT_SSH_KEY" ] || [ -n "$GIT_TOKEN" ]; then
  warn "--git-ssh-key/--git-token werden ignoriert — der GitHub-Zugang des Agenten kommt jetzt aus der GitHub-App der Plattform (im Dashboard konfigurieren); fuer diese Optionen gibt es keinen Ersatz."
fi
# Das Verzeichnis dieses Skripts (die Firewall liegt neben ihm im Release).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo .)"

# Privates Arbeitsverzeichnis (0700): alles Geladene landet hier und wird
# im selben Lauf verbraucht; nichts, was der Installer spaeter braucht,
# bleibt zurueck.
AIPLOY_WORK_DIR=""
aiploy_workdir() {
  if [ -z "$AIPLOY_WORK_DIR" ]; then
    AIPLOY_WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/aiploy-agentui.XXXXXX") \
      || die "cannot create a private work directory"
    chmod 700 "$AIPLOY_WORK_DIR" || die "cannot secure the private work directory"
  fi
}
aiploy_cleanup() {
  if [ -n "${ENROLL_TMP:-}" ]; then rm -f "$ENROLL_TMP"; fi
  if [ -n "${AIPLOY_WORK_DIR:-}" ]; then rm -rf "$AIPLOY_WORK_DIR"; fi
  if [ -n "${AIPLOY_VERIFY_DIR:-}" ]; then rm -rf "$AIPLOY_VERIFY_DIR"; fi
}
trap aiploy_cleanup EXIT
trap 'aiploy_cleanup; exit 130' INT
trap 'aiploy_cleanup; exit 143' TERM

# --- Signed release verification (C2) -------------------------------------
#
# A release is only used when
#   1. a Minisign signature over SHA256SUMS verifies against one of the
#      pinned public keys below (any one match is enough),
#   2. the manifest's '# aiploy-release:' version matches the requested
#      release tag (when the tag can be derived from --release), and
#   3. every downloaded file is listed in the manifest and matches its
#      SHA-256 checksum (an unlisted asset is a hard failure).
#
# There is NO unsigned fallback for the agent-ui installer: an unsigned
# release is refused.

# BEGIN pinned release keys (keep in sync with install/release-keys.pub;
# scripts/check-release-keys.sh fails when this list diverges)
AIPLOY_MINISIGN_PUBKEYS=(
  # One raw Minisign public-key line per entry, single-quoted.
  # An empty list means: no signed release can be verified (fail-closed).
  # Key created 2026-12-21 on test-01; the secret key is stored there
  # (0700) and as the MINISIGN_SECRET_KEY repository secret. Keep in sync
  # with install/release-keys.pub (scripts/check-release-keys.sh).
  'RWQdmvCXXMOc/I0JzF14JrmGtuQeloNqf1wbw3FsoKTynjH93E1vv0fJ'
)
# END pinned release keys

AIPLOY_VERIFY_DIR="" AIPLOY_MANIFEST="" AIPLOY_SIGNED=0

aiploy_expected_version() {
  # Der Tag, den das Release tragen muss: das letzte Pfadsegment von
  # --release, wenn es wie ein Tag aussieht (v<digit>…).
  local seg
  seg=$(printf '%s\n' "$RELEASE_URL" | sed -E 's#/+$##; s#.*/##')
  case "$seg" in
    v[0-9]*) printf '%s\n' "$seg"; return 0 ;;
    *) return 1 ;;
  esac
}

aiploy_verify_manifest() {
  [ -n "$AIPLOY_VERIFY_DIR" ] && return 0
  local man sig want key ok got
  AIPLOY_VERIFY_DIR=$(mktemp -d "${TMPDIR:-/tmp}/aiploy-verify.XXXXXX")
  man="$AIPLOY_VERIFY_DIR/SHA256SUMS" sig="$AIPLOY_VERIFY_DIR/SHA256SUMS.minisig"
  curl -fsSL --max-time 60 "$RELEASE_URL/SHA256SUMS" -o "$man" 2>/dev/null \
    || { rm -rf "$AIPLOY_VERIFY_DIR"; AIPLOY_VERIFY_DIR=""
         die "could not download the release manifest $RELEASE_URL/SHA256SUMS — the release is unreachable"; }
  curl -fsSL --max-time 60 "$RELEASE_URL/SHA256SUMS.minisig" -o "$sig" 2>/dev/null \
    || { rm -rf "$AIPLOY_VERIFY_DIR"; AIPLOY_VERIFY_DIR=""
         die "the release has no SHA256SUMS.minisig signature — refusing (the agent-ui installer requires a signed release)"; }
  command -v minisign >/dev/null 2>&1 \
    || die "minisign is required to verify signed releases (apt-get install minisign)"
  if [ -n "${AIPLOY_TEST_MINISIGN_PUBKEY:-}" ]; then
    [ -f "$AIPLOY_TEST_MINISIGN_PUBKEY" ] || die "AIPLOY_TEST_MINISIGN_PUBKEY is not a file: $AIPLOY_TEST_MINISIGN_PUBKEY"
    minisign -V -q -p "$AIPLOY_TEST_MINISIGN_PUBKEY" -x "$sig" -m "$man" >/dev/null 2>&1 \
      || die "signature over SHA256SUMS does not verify against AIPLOY_TEST_MINISIGN_PUBKEY — refusing"
  else
    [ "${#AIPLOY_MINISIGN_PUBKEYS[@]}" -gt 0 ] \
      || die "the release is signed, but no Minisign public keys are pinned in this installer — refusing (fail-closed)"
    ok=0
    for key in ${AIPLOY_MINISIGN_PUBKEYS[@]+"${AIPLOY_MINISIGN_PUBKEYS[@]}"}; do
      if minisign -V -q -P "$key" -x "$sig" -m "$man" >/dev/null 2>&1; then ok=1; break; fi
    done
    [ "$ok" = 1 ] || die "the signature over SHA256SUMS verifies against none of the pinned public keys — refusing"
  fi
  AIPLOY_SIGNED=1
  info "release signature verified (Minisign)"
  got=$(sed -n 's/^# aiploy-release:[[:space:]]*//p' "$man" | head -n 1)
  [ -n "$got" ] || die "SHA256SUMS has no '# aiploy-release: <version>' line — refusing"
  if want=$(aiploy_expected_version); then
    [ "$got" = "$want" ] \
      || die "manifest version '$got' does not match the requested release '$want' — refusing"
  else
    info "the release URL carries no v… tag: the manifest version ('$got') is not compared (the signature is verified)"
  fi
  AIPLOY_MANIFEST="$man"
}

aiploy_fetch() { # aiploy_fetch ASSET DEST — only download what the signed manifest vouches for
  local asset="$1" dest="$2" want got
  # Manifest entries are flat, safe file names; anything else (path separators,
  # "..", spaces, leading '-' or '.') is refused before any download or write.
  case "$asset" in
    ''|-*|.*|*..*|*[!A-Za-z0-9._-]*) die "manifest entry '$asset' has an unsafe file name — refusing" ;;
  esac
  [ -n "$AIPLOY_MANIFEST" ] || die "internal: no verified release manifest"
  want=$(awk -v f="$asset" '$2 == f && length($1) == 64 && $1 ~ /^[0-9a-f]+$/ { print $1; ok = 1 } END { exit ok ? 0 : 1 }' "$AIPLOY_MANIFEST") \
    || die "asset '$asset' is not listed in the signed manifest — refusing (unlisted asset)"
  curl -fsSL --max-time 300 "$RELEASE_URL/$asset" -o "$dest" \
    || die "could not download $RELEASE_URL/$asset"
  got=$(sha256sum "$dest" | awk '{print $1}')
  [ "$got" = "$want" ] \
    || die "checksum mismatch for $asset (manifest: $want, downloaded: $got) — refusing"
}

aiploy_verify_only() {
  aiploy_verify_manifest
  local hash asset n=0 arch req
  arch=$(dpkg --print-architecture 2>/dev/null) || arch=$(uname -m | sed 's/^x86_64$/amd64/;s/^aarch64$/arm64/')
  # Everything an installation would fetch must be listed in the manifest —
  # an unlisted asset is a hard failure, checked before any download.
  for req in "aiploy-$arch" agent-ui-compose.yaml agent-ui-Dockerfile agent-ui-entrypoint.sh; do
    awk -v f="$req" '$2 == f { found = 1 } END { exit found ? 0 : 1 }' "$AIPLOY_MANIFEST" \
      || die "required asset '$req' is not listed in the signed manifest — refusing (unlisted asset)"
  done
  while read -r hash asset; do
    case "$hash" in '#'*) continue ;; esac
    case "$hash" in *[!0-9a-f]*) continue ;; esac
    [ ${#hash} -eq 64 ] || continue
    case "$asset" in SHA256SUMS|SHA256SUMS.minisig) continue ;; esac
    aiploy_fetch "$asset" "$AIPLOY_VERIFY_DIR/$asset"
    n=$((n + 1))
  done < "$AIPLOY_MANIFEST"
  info "verified $n release assets against the signed manifest"
}

# --- Verify-only: verify the release, change nothing ---
if [ "$VERIFY_ONLY" = 1 ]; then
  [ -n "$RELEASE_URL" ] || die "--verify-only requires --release <url> (it installs nothing)"
  command -v curl >/dev/null 2>&1 || die "--verify-only requires curl and installs nothing — install curl first"
  command -v minisign >/dev/null 2>&1 || die "--verify-only requires minisign and installs nothing — install it first (apt-get install minisign)"
  aiploy_verify_only
  echo "OK: all release assets at $RELEASE_URL verified (--verify-only changed nothing)."
  exit 0
fi

# --- Setup file (token= / enroll_token= lines, mode 0600) ---
if [ -n "$SETUP_FILE" ]; then
  [ -f "$SETUP_FILE" ] || { echo "--setup-file not found: $SETUP_FILE" >&2; exit 2; }
  SETUP_MODE=$(stat -c %a "$SETUP_FILE")
  if [ $((8#$SETUP_MODE & 077)) -ne 0 ]; then
    echo "--setup-file must be mode 0600 or stricter (found $SETUP_MODE): it carries secrets" >&2; exit 2
  fi
  FILE_TOKEN="" FILE_ENROLL=""
  while IFS='=' read -r SKEY SVAL || [ -n "${SKEY:-}" ]; do
    SVAL=$(printf '%s' "${SVAL:-}" | tr -d '\r' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
    case "$SKEY" in
      token) FILE_TOKEN="$SVAL" ;;
      enroll_token) FILE_ENROLL="$SVAL" ;;
      ''|'#'*) ;;
      *) echo "--setup-file: unknown key '$SKEY' (want token= or enroll_token=)" >&2; exit 2 ;;
    esac
  done < "$SETUP_FILE"
  if [ "$TOKEN_EXPLICIT" = 0 ] && [ -n "$FILE_TOKEN" ]; then TOKEN="$FILE_TOKEN"; fi
  if [ "$ENROLL_EXPLICIT" = 0 ] && [ -n "$FILE_ENROLL" ]; then
    ENROLL_TMP=$(mktemp "${TMPDIR:-/tmp}/aiploy-enroll.XXXXXX") || die "cannot create a private enrollment token file"
    chmod 600 "$ENROLL_TMP"
    printf '%s\n' "$FILE_ENROLL" > "$ENROLL_TMP"
    ENROLL_TOKEN_FILE="$ENROLL_TMP"
  fi
fi

[ -n "$API" ] || { echo "--api is required" >&2; exit 2; }
[ -n "$TOKEN" ] || { echo "--token-file or --setup-file is required" >&2; exit 2; }
if [ -z "$CA_FP" ] && [ "$INSECURE_CA" != 1 ]; then
  echo "--ca-fingerprint is required (or --insecure-ca for tests only)" >&2; exit 2
fi

# --- Preflight (host) ---
# Die Architektur wird vor dem Release geprueft: sie steckt im Asset-Namen
# (aiploy-<arch>).
ARCH=$(dpkg --print-architecture 2>/dev/null) || ARCH=$(uname -m | sed 's/^x86_64$/amd64/;s/^aarch64$/arm64/')
case "$ARCH" in amd64|arm64) ;; *) die "unsupported architecture: $ARCH" ;; esac
info "architecture: $ARCH"

# The release is mandatory and must be signed.
[ -n "$RELEASE_URL" ] || die "--release is required (the agent-ui installer only installs a signed release)"
aiploy_verify_manifest

# The assets of the release (plan §9.1) — the build context and the
# compose file come from there, never from the internet.
REQUIRED_ASSETS="agent-ui-compose.yaml agent-ui-Dockerfile agent-ui-entrypoint.sh"
for asset in $REQUIRED_ASSETS "aiploy-$ARCH"; do
  awk -v f="$asset" '$2 == f { found = 1 } END { exit found ? 0 : 1 }' "$AIPLOY_MANIFEST" \
    || die "required asset '$asset' is not listed in the signed manifest — refusing (unlisted asset)"
done
for asset in $REQUIRED_ASSETS "aiploy-$ARCH"; do
  aiploy_fetch "$asset" "$AIPLOY_VERIFY_DIR/$asset"
done
info "release assets verified (compose, Dockerfile, entrypoint, aiploy-$ARCH)"

# --- Der aiploy-Client: lokal oder aus dem Release ---
if [ -n "$BINARY" ]; then
  [ -f "$BINARY" ] || die "--binary is not a file: $BINARY"
  CLIENT_BIN="$AIPLOY_VERIFY_DIR/aiploy-local"
  install -m 0755 "$BINARY" "$CLIENT_BIN"
  info "aiploy client taken from --binary (not verified by the manifest)"
else
  CLIENT_BIN="$AIPLOY_VERIFY_DIR/aiploy-$ARCH"
fi

# --- Dry run: plan ausgeben, nichts ändern ---
if [ "$DRY_RUN" = 1 ]; then
  log "Plan (--dry-run: es wird nichts geändert)"
  info "1. Release verifiziert: Manifest + Minisign-Signatur + Prüfsummen ($RELEASE_URL)"
  info "2. CA-Root holen: http://ca.<domain>/root.crt — Fingerabdruck prüfen$( [ "$INSECURE_CA" = 1 ] && printf ' (übersprungen: --insecure-ca)' )"
  info "3. $ENV_FILE anlegen (0600 root): OPENCODE_PASSWORD, AIPLOY_AGENTUI_BASIC, AIPLOY_PRESET=$PRESET"
  info "4. $SECRETS_DIR anlegen (0600, uid 1000): config.json, ca.crt$( [ -n "$ENROLL_TOKEN_FILE" ] && printf ', enroll-token' )$( [ -n "$PROVIDER_AUTH" ] && printf ', provider-auth.json' )"
  info "5. $COMPOSE_FILE schreiben (aus dem signierten Release-Asset agent-ui-compose.yaml)"
  info "6. Härtungsprüfung der compose-Datei (Plan §3.2)"
  info "7. docker build --build-arg AIPLOY_ARCH=$ARCH -t $IMAGE_NAME (Build-Kontext: privates 0700-Verzeichnis)"
  info "8. docker compose up -d → Netz aiploy-agent-ui mit Subnetz $AGENT_SUBNET"
  info "9. Readiness: GET http://$LISTEN_ADDR/api/info mit Basic-Auth (max. 60 s)"
  info "10. $CONF_FILE schreiben (0600 root): subnet=$AGENT_SUBNET, enabled=1"
  info "11. Caddy neu starten (EnvironmentFile $ENV_FILE) und aiployd neu starten — Caddy-Drop-in $CADDY_DROPIN prüfen"
  info "12. Persistierte Caddy-Konfiguration prüfen: sie muss 'handle_path /agent/*' tragen"
  info "13. URL: https://ai-ploy.$DOMAIN/agent/ — die WebUI hängt an der Sitzung des Dashboards"
  echo
  echo "[dry-run] nichts geändert."
  exit 0
fi

# --- Preflight (Host) ---
# Ab hier wird etwas geändert: der Installer braucht root und Docker.
if [ "$(id -u)" -ne 0 ]; then
  die "the agent-ui installer runs as root on the hosting host (sudo install/install-agent-ui.sh …)"
fi
for cmd in curl openssl base64 sha256sum docker; do
  command -v "$cmd" >/dev/null 2>&1 || die "$cmd is required but not installed"
done
docker compose version >/dev/null 2>&1 || die "docker compose (v2) is required but not available"

# --- Compose-Härtungsprüfung (Plan §3.2) ---
# Geprüft wird die verifizierte compose-Datei, bevor irgendetwas gebaut
# oder gestartet wird.
aiploy_compose_hardening_check() {
  local f="$1" m src mounts
  # Verbotene Schlüssel.
  grep -Eq '^[[:space:]]*privileged:[[:space:]]*true' "$f" \
    && die "die compose-Datei setzt privileged: true — das ist verboten (§3.2)"
  for key in cap_add devices userns_mode; do
    grep -Eq "^[[:space:]]*${key}:" "$f" \
      && die "die compose-Datei enthält den verbotenen Schlüssel '$key' (§3.2)"
  done
  for pair in "network_mode:[[:space:]]*host" "pid:[[:space:]]*host" "ipc:[[:space:]]*host"; do
    grep -Eq "^[[:space:]]*${pair}" "$f" \
      && die "die compose-Datei enthält '$pair' — das ist verboten (§3.2)"
  done
  # Vorgeschriebene Härtung.
  grep -Eq '^[[:space:]]*read_only:[[:space:]]*true[[:space:]]*$' "$f" \
    || die "die compose-Datei setzt read_only nicht auf true (§3.2)"
  grep -Eq '^[[:space:]]*cap_drop:[[:space:]]*\[[^]]*ALL[^]]*\]' "$f" \
    || die "die compose-Datei enthält cap_drop nicht mit ALL (§3.2)"
  # Verbotene Host-Pfade: nur Volume-Mounts (Liste unter 'volumes:') zählen —
  # env_file ist kein Mount.
  mounts=$(awk '
    { if (match($0, /^[[:space:]]*[A-Za-z0-9_.-]+:[[:space:]]*$/)) {
        key = $0; sub(/^[[:space:]]*/, "", key); sub(/:[[:space:]]*$/, "", key); cur = key; next } }
    { if (cur == "volumes" && match($0, /^[[:space:]]*-[[:space:]]/)) print $0 }
  ' "$f")
  while IFS= read -r m; do
    [ -n "$m" ] || continue
    src=$(printf '%s' "$m" | sed -e 's/^[[:space:]]*-[[:space:]]*//' -e 's/:.*$//')
    case "$src" in
      /var/run/docker.sock|/run/docker.sock|/var/lib/aiploy|/var/lib/aiploy/*|/etc/aiploy|/etc/aiploy/*|/var/run/caddy|/var/run/caddy/*|/proc|/proc/*|/sys|/sys/*|/root/.ssh|/root/.ssh/*)
        die "die compose-Datei mountet den verbotenen Host-Pfad '$src' (§3.2)" ;;
    esac
  done <<< "$mounts"
  return 0
}

log "Härtungsprüfung (Plan §3.2)"
aiploy_compose_hardening_check "$AIPLOY_VERIFY_DIR/agent-ui-compose.yaml"
info "compose-Datei erfüllt die Härtungsliste (kein Socket, kein Host-Pfad, read_only, cap_drop ALL)"

# --- CA-Root holen und den Fingerabdruck prüfen ---
log "CA trust"
API_HOST=$(printf '%s' "$API" | sed -E 's#^https?://([^/:]+).*#\1#')
CA_HOST=$(printf '%s' "$API_HOST" | sed -E 's#^api\.#ca.#')
CA_URL="http://${CA_HOST}/root.crt"
DOMAIN="${API_HOST#api.}"
mkdir -p "$SECRETS_DIR"
chmod 0700 "$SECRETS_DIR"
curl -fsSL --max-time 15 "$CA_URL" -o "$SECRETS_DIR/ca.crt" \
  || die "could not download the root CA from $CA_URL"
if [ "$INSECURE_CA" != 1 ]; then
  GOT=$(openssl x509 -in "$SECRETS_DIR/ca.crt" -noout -fingerprint -sha256 | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]')
  WANT=$(printf '%s' "$CA_FP" | sed -E 's/^sha256://;s/://g' | tr '[:upper:]' '[:lower:]')
  [ "$GOT" = "$WANT" ] || die "CA fingerprint mismatch (got $GOT, expected $WANT) — the connection may be tampered with"
  info "fingerprint OK"
else
  info "fingerprint check skipped (--insecure-ca)"
fi
chmod 0644 "$SECRETS_DIR/ca.crt"

# --- Client-Konfiguration (Token nie im argv, nie im Log) ---
log "Konfiguration"
ENROLL_URL_CFG=""
case "$API_HOST" in
  api.*) ENROLL_URL_CFG="https://enroll.${API_HOST#api.}" ;;
esac
{
  printf '{\n'
  printf '  "api": "%s",\n' "$API"
  printf '  "token": "%s",\n' "$TOKEN"
  printf '  "ca_file": "/home/opencode/.config/aiploy/ca.crt",\n'
  printf '  "enroll_url": "%s"\n' "$ENROLL_URL_CFG"
  printf '}\n'
} > "$SECRETS_DIR/config.json"
chmod 0600 "$SECRETS_DIR/config.json"

# Der Enrollment-Token wandert in das Secrets-Volume: das Enrollment läuft
# im Container, der private Schlüssel entsteht dort und verlaesst ihn nie.
if [ -n "$ENROLL_TOKEN_FILE" ]; then
  [ -f "$ENROLL_TOKEN_FILE" ] || die "enrollment token file not found: $ENROLL_TOKEN_FILE"
  install -m 0600 "$ENROLL_TOKEN_FILE" "$SECRETS_DIR/enroll-token"
  info "enrollment token staged for the container"
elif [ -n "${AIPLOY_ENROLL_TOKEN:-}" ]; then
  (umask 077; printf '%s\n' "$AIPLOY_ENROLL_TOKEN" > "$SECRETS_DIR/enroll-token")
  info "enrollment token (AIPLOY_ENROLL_TOKEN) staged for the container"
fi

# Provider-Credentials: der Import passiert im Container (entrypoint.sh),
# die Datei wird danach vernichtet.
if [ -n "$PROVIDER_AUTH" ]; then
  if [ "$PROVIDER_AUTH" = "-" ]; then
    (umask 077; cat > "$SECRETS_DIR/provider-auth.json")
  else
    [ -f "$PROVIDER_AUTH" ] || die "provider auth file not found: $PROVIDER_AUTH"
    PERMS=$(stat -c '%a' "$PROVIDER_AUTH") || die "could not read the permissions of $PROVIDER_AUTH"
    if [ $(( 8#$PERMS & 8#077 )) -ne 0 ]; then
      die "provider auth file $PROVIDER_AUTH is accessible for group/other (mode $PERMS) — fix it with: chmod 600 $PROVIDER_AUTH"
    fi
    install -m 0600 "$PROVIDER_AUTH" "$SECRETS_DIR/provider-auth.json"
  fi
  info "provider credentials staged for the container"
fi

# Git-Zugang des Agenten: es gibt keinen mehr von Hand (ADR 0005). Die
# GitHub-App der Plattform liefert den Zugang — der Credential-Helper
# steht in $HOME/.config/git/config im Container (Volume
# aiploy-agent-ui-git) und wird von der Plattform geschrieben. Der
# Installer stellt deshalb keine SSH-Keys und keine Tokens mehr bereit;
# --git-ssh-key/--git-token werden oben nur mit einer Warnung quittiert.

# Alles im Secrets-Verzeichnis gehört uid 1000 (dem Container-Benutzer).
chown -R 1000 "$SECRETS_DIR"

# --- /etc/aiploy/agent-ui.env (OPENCODE_PASSWORD + Basic-Header) ---
# Das Passwort und der Basic-Header werden nie ausgegeben.
mkdir -p /etc/aiploy
EXISTING_PW=""
if [ -f "$ENV_FILE" ]; then
  EXISTING_PW=$(sed -n 's/^OPENCODE_PASSWORD=//p' "$ENV_FILE" | head -n 1)
fi
if [ -n "$EXISTING_PW" ] && [ "$ROTATE_PASSWORD" != 1 ]; then
  PW="$EXISTING_PW"
  info "existing OpenCode password kept (--rotate-password rotates it)"
else
  PW=$(openssl rand -hex 24)
  [ "${#PW}" -ge 24 ] || die "internal: generated password is too short"
  if [ -n "$EXISTING_PW" ]; then
    info "OpenCode password rotated (--rotate-password)"
  else
    info "new OpenCode password generated (>= 24 characters)"
  fi
fi
BASIC="Basic $(printf '%s' "opencode:$PW" | base64 -w0)"
(umask 077; {
  printf 'OPENCODE_PASSWORD=%s\n' "$PW"
  printf 'AIPLOY_AGENTUI_BASIC=%s\n' "$BASIC"
  printf 'AIPLOY_PRESET=%s\n' "$PRESET"
} > "$ENV_FILE")
chmod 0600 "$ENV_FILE"
info "$ENV_FILE written (0600 root): OPENCODE_PASSWORD, AIPLOY_AGENTUI_BASIC, AIPLOY_PRESET=$PRESET"
unset PW BASIC EXISTING_PW

# --- aiployd-Konfiguration ---
# Die Agent-UI hat keinen eigenen Listener mehr: das Gate und die drei
# Start-up-Keys (agent_ui_listen, agent_ui_upstream, agent_ui_host) sind
# weg (ADR 0005) — die WebUI haengt unter /agent/ am Dashboard-Host,
# geschuetzt durch die Sitzung des Dashboards. Der Installer schreibt
# darum keine Start-up-Keys mehr; er liest aus der Konfiguration nur den
# Pfad der persistierten Caddy-Konfiguration (fuer die Pruefung der
# Route) und die Enrollment-CIDRs.
log "aiployd-Konfiguration"
AIPLOYD_CONFIG=/etc/aiploy/config.yaml
[ -f "$AIPLOYD_CONFIG" ] || die "the aiployd configuration $AIPLOYD_CONFIG is missing — the agent-UI installer runs on an installed hosting host"
# Der Pfad, an dem aiployd die gerenderte Caddy-Konfiguration ablegt
# (caddy_config_path; Default: /var/lib/aiploy/caddy/Caddyfile).
CADDYFILE=$(sed -n 's/^[[:space:]]*caddy_config_path:[[:space:]]*//p' "$AIPLOYD_CONFIG" | head -n 1 | sed -e 's/[[:space:]]*$//' -e 's/^"//' -e 's/"$//')
[ -n "$CADDYFILE" ] || CADDYFILE=/var/lib/aiploy/caddy/Caddyfile

# Der Enrollment-Host laesst nur die CIDRs aus mtls_enroll_cidrs zu. Das
# Agent-Netz muss dort enthalten sein, sonst bleibt der Client token-only
# (und erreicht die API ohne Zertifikat nicht).
ENROLL_CIDRS=$(sed -n 's/^[[:space:]]*mtls_enroll_cidrs:[[:space:]]*//p' "$AIPLOYD_CONFIG" | head -n 1)
case ",${ENROLL_CIDRS}," in
  *",$AGENT_SUBNET,"*) : ;;
  *) warn "mtls_enroll_cidrs enthaelt das Agent-Netz $AGENT_SUBNET nicht (gefunden: '${ENROLL_CIDRS:-leer}') — das mTLS-Enrollment im Container wird abgelehnt (HTTP 403). Das Netz ueber den bewachten Wechsel (Dashboard → Einstellungen → Erreichbarkeit) oder in der Konfiguration ergaenzen." ;;
esac

# --- Marker-Datei für die Firewall-Ausnahme ---
# Sie entsteht VOR dem Start des Containers: das Enrollment im Container
# braucht den Host (enroll.<domain>) — ohne die Ausnahme blockiert die
# Firewall den Zugriff (AIPLOY-INPUT verwirft alles aus dem Agent-Netz).
log "Marker-Datei"
case "$API_HOST" in
  api.*) ;;
  *) warn "the API host '$API_HOST' does not follow the api.<domain> scheme — the platform hosts (api./enroll./ca.) are derived from it and must match the aiployd configuration" ;;
esac
(umask 077; {
  printf '# Agent-UI marker file: the firewall chain AIPLOY-AGENT exists only while this file is present and enabled.\n'
  printf 'subnet=%s\n' "$AGENT_SUBNET"
  printf 'enabled=1\n'
  printf 'container=%s\n' "$CONTAINER_NAME"
  printf 'image=%s\n' "$IMAGE_NAME"
  printf 'listen=%s\n' "$LISTEN_ADDR"
  printf 'domain=%s\n' "$DOMAIN"
} > "$CONF_FILE")
chmod 0600 "$CONF_FILE"
info "$CONF_FILE written (0600 root): subnet=$AGENT_SUBNET, enabled=1"

# Die Firewall-Ausnahme aktivieren: die Kette AIPLOY-AGENT erlaubt dem
# Agent-Netz genau den Host auf TCP 443. Ohne sie kommt der Container
# nicht an den Enrollment-Host.
FIREWALL_SCRIPT=""
for f in /etc/aiploy/firewall.sh "$SCRIPT_DIR/firewall.sh"; do
  [ -x "$f" ] && FIREWALL_SCRIPT="$f" && break
done
if [ -n "$FIREWALL_SCRIPT" ]; then
  # Die Umgebung kommt aus der Datei — wie im systemd-Unit
  # (EnvironmentFile=-/etc/aiploy/firewall.env). Ohne sie fehlt die
  # DNS-Ausnahme und der Container kann nichts aufloesen.
  if [ -f /etc/aiploy/firewall.env ]; then
    set -a
    # shellcheck disable=SC1091
    . /etc/aiploy/firewall.env
    set +a
  fi
  if "$FIREWALL_SCRIPT" >/dev/null 2>&1; then
    info "die Firewall-Ausnahme ist aktiv (chain AIPLOY-AGENT, $FIREWALL_SCRIPT)"
  else
    warn "das Firewall-Skript $FIREWALL_SCRIPT meldete einen Fehler — die Ausnahme wird vom Timer (alle 10 Minuten) gesetzt; das Enrollment im Container kann dann erst danach laufen"
  fi
else
  warn "kein Firewall-Skript gefunden (/etc/aiploy/firewall.sh) — die Ausnahme muss von Hand gesetzt werden, sonst erreicht der Container den Enrollment-Host nicht"
fi

# --- compose-Datei ablegen ---
mkdir -p "$COMPOSE_DIR"
install -m 0644 "$AIPLOY_VERIFY_DIR/agent-ui-compose.yaml" "$COMPOSE_FILE"
info "$COMPOSE_FILE written (verified release asset)"

# --- Zusatz-Datei: die Plattform-Hosts auf das Gateway des Agent-Netzes ---
# Der Container muss die Plattform-Hosts (api./enroll./ca.<domain>) auf dem
# HOST erreichen. Auf der Agent-Maschine macht das die /etc/hosts; im
# Container uebernimmt extra_hosts (die Datei enthaelt KEIN Geheimnis und
# ist nicht Teil des signierten Release — die compose-Datei bleibt
# unveraendert). Ziel ist das Gateway des Agent-Netzes (10.99.0.1): der
# Weg dorthin ist die EINE Firewall-Ausnahme (TCP 443 aus 10.99.0.0/24).
AGENT_GATEWAY="${AGENT_SUBNET%.*}.1"
OVERRIDE_FILE="$COMPOSE_DIR/compose.override.yaml"
{
  printf '# Erzeugt von install-agent-ui.sh: die Plattform-Hosts zeigen auf das\n'
  printf '# Gateway des Agent-Netzes (%s) — die /etc/hosts der Agent-Maschine\n' "$AGENT_GATEWAY"
  printf '# als Entsprechung im Container.\n'
  printf 'services:\n'
  printf '  opencode:\n'
  printf '    extra_hosts:\n'
  for h in "api.$DOMAIN" "enroll.$DOMAIN" "ca.$DOMAIN"; do
    printf '      - "%s:%s"\n' "$h" "$AGENT_GATEWAY"
  done
} > "$OVERRIDE_FILE"
chmod 0644 "$OVERRIDE_FILE"
info "$OVERRIDE_FILE written (extra_hosts: die Plattform-Hosts auf $AGENT_GATEWAY)"

# Die compose-Aufrufe verwenden beide Dateien.
COMPOSE=(docker compose -f "$COMPOSE_FILE" -f "$OVERRIDE_FILE")

# --- Image bauen ---
log "Image bauen"
aiploy_workdir
BUILD_DIR="$AIPLOY_WORK_DIR/build"
mkdir -p "$BUILD_DIR"
chmod 0700 "$BUILD_DIR"
install -m 0644 "$AIPLOY_VERIFY_DIR/agent-ui-Dockerfile" "$BUILD_DIR/Dockerfile"
install -m 0755 "$AIPLOY_VERIFY_DIR/agent-ui-entrypoint.sh" "$BUILD_DIR/entrypoint.sh"
install -m 0755 "$CLIENT_BIN" "$BUILD_DIR/aiploy-$ARCH"
docker build --build-arg "AIPLOY_ARCH=$ARCH" -t "$IMAGE_NAME" "$BUILD_DIR" \
  || die "docker build failed — the image $IMAGE_NAME was not created"
info "image $IMAGE_NAME built"

# --- Container starten ---
log "Container starten"
"${COMPOSE[@]}" create \
  || die "docker compose create failed"
# Das Secrets-Volume (Named Volume) bekommt den Inhalt des Host-
# Verzeichnisses; der Container mountet es read-only.
CONTAINER_ID=$("${COMPOSE[@]}" ps -q -a opencode 2>/dev/null || true)
[ -n "$CONTAINER_ID" ] || die "the container was not created by docker compose"
VOL_NAME=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/home/opencode/.config/aiploy"}}{{.Name}}{{end}}{{end}}' "$CONTAINER_ID")
[ -n "$VOL_NAME" ] || die "the compose file does not mount the secrets volume at /home/opencode/.config/aiploy"
docker run --rm --user 0:0 --entrypoint /bin/sh \
  -v "$VOL_NAME":/dst -v "$SECRETS_DIR":/src:ro \
  "$IMAGE_NAME" -c 'cp -a /src/. /dst/ && chown -R 1000 /dst && chmod 0700 /dst' \
  || die "could not fill the secrets volume $VOL_NAME"
info "secrets volume $VOL_NAME filled (uid 1000)"
"${COMPOSE[@]}" up -d \
  || die "docker compose up failed"

# --- Netz prüfen: genau ein Subnetz, ausserhalb des gepinnten Docker-Pools ---
NET_NAME=$(sed -n 's/^[[:space:]]*name:[[:space:]]*\(aiploy-agent-ui\)[[:space:]]*$/\1/p' "$COMPOSE_FILE" | head -n 1)
[ -n "$NET_NAME" ] || NET_NAME=aiploy-agent-ui
NET_SUBNET=$(docker network inspect "$NET_NAME" --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}' 2>/dev/null || true)
[ -n "$NET_SUBNET" ] || die "the network $NET_NAME was not created"
[ "$NET_SUBNET" = "$AGENT_SUBNET" ] \
  || die "the network $NET_NAME has the subnet $NET_SUBNET, expected $AGENT_SUBNET — remove it with 'docker network rm $NET_NAME' and re-run"
info "network $NET_NAME: subnet $NET_SUBNET"

# --- Readiness: /api/info mit Basic-Auth ---
log "Readiness"
CURL_CFG="$AIPLOY_WORK_DIR/curl.cfg"
{
  printf 'header = "Authorization: %s"\n' \
    "$(sed -n 's/^AIPLOY_AGENTUI_BASIC=//p' "$ENV_FILE" | head -n 1)"
} > "$CURL_CFG"
chmod 0600 "$CURL_CFG"
READY=0
i=0
while [ "$i" -lt 60 ]; do
  if curl -fsS --max-time 2 --config "$CURL_CFG" "http://$LISTEN_ADDR/api/info" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 1
  i=$((i + 1))
done
if [ "$READY" != 1 ]; then
  echo "--- last 20 log lines of $CONTAINER_NAME ---" >&2
  docker logs --tail 20 "$CONTAINER_NAME" >&2 || true
  echo "--- Hinweis ---" >&2
  echo "Die Container der Agent-UI koennen aus einem frueheren Lauf stammen (die Volumes gehoeren dann root, der uid-1000-Prozess kann nicht schreiben)." >&2
  echo "Abhilfe: docker compose -f $COMPOSE_FILE -f $OVERRIDE_FILE down -v && docker network rm aiploy-agent-ui && den Installer erneut laufen lassen." >&2
  die "the container did not answer on http://$LISTEN_ADDR/api/info (60 attempts, ca. 60 s)"
fi
info "the container answers on http://$LISTEN_ADDR/api/info"

# --- Provider-Credentials aus dem Volume loeschen ---
# Der Import passiert im Container; danach soll die Datei nicht mehr im
# Secrets-Volume liegen (Plan §4.4: importiert, dann geloescht). Das
# Volume ist read-only gemountet — der uid-1000-Prozess kann es nicht
# leeren, der Installer kann es (er fuellt das Volume ohnehin mit einem
# Hilfscontainer).
if [ -n "$PROVIDER_AUTH" ] && [ -f "$SECRETS_DIR/provider-auth.json" ]; then
  MARKER=""
  if docker exec "$CONTAINER_NAME" sh -c 'test -f /home/opencode/.local/share/opencode/aiploy/provider-auth.imported' >/dev/null 2>&1; then
    MARKER=1
  fi
  if [ -n "$MARKER" ]; then
    docker run --rm --user 0:0 --entrypoint /bin/sh \
      -v "$VOL_NAME":/dst "$IMAGE_NAME" -c 'rm -f /dst/provider-auth.json' >/dev/null 2>&1 || true
    rm -f "$SECRETS_DIR/provider-auth.json"
    info "die Provider-Credentials wurden importiert und aus dem Secrets-Volume entfernt"
  else
    warn "der Import der Provider-Credentials ist nicht bestaetigt — die Datei bleibt im Secrets-Volume (Host: $SECRETS_DIR/provider-auth.json)"
  fi
fi

# --- Caddy-Hinweis ---
log "Caddy"
# Der Drop-in muss die EnvironmentFile-Zeile tragen: Caddy liest die
# Umgebung NUR beim Start (ein Reload liest sie nicht neu) — und ohne die
# Zeile ist der Basic-Header des OpenCode-Servers leer, alle Aufrufe der
# WebUI antworten mit 401.
if [ -f "$CADDY_DROPIN" ] && grep -q 'EnvironmentFile=-/etc/aiploy/agent-ui.env' "$CADDY_DROPIN"; then
  info "the Caddy drop-in $CADDY_DROPIN already contains 'EnvironmentFile=-/etc/aiploy/agent-ui.env'"
else
  info "the line 'EnvironmentFile=-/etc/aiploy/agent-ui.env' is added to $CADDY_DROPIN"
  if ! printf 'EnvironmentFile=-/etc/aiploy/agent-ui.env\n' >> "$CADDY_DROPIN"; then
    die "the Caddy drop-in $CADDY_DROPIN could not be extended — add the line by hand: EnvironmentFile=-/etc/aiploy/agent-ui.env"
  fi
fi
# systemd liest ein geaendertes Drop-in erst nach einem daemon-reload.
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || warn "systemctl daemon-reload failed — the drop-in is read at the next start of Caddy"
  if systemctl restart caddy >/dev/null 2>&1; then
    info "Caddy neu gestartet (die Umgebung wird nur beim Start gelesen)"
  else
    warn "Caddy konnte nicht neu gestartet werden — bitte 'systemctl restart caddy' von Hand (die WebUI antwortet bis dahin mit 401)"
  fi
  # Pruefen, ob die Variable wirklich im Prozess angekommen ist.
  CADDY_PID=$(pgrep -x caddy 2>/dev/null | head -1)
  if [ -n "$CADDY_PID" ] && [ -r "/proc/$CADDY_PID/environ" ]; then
    if tr '\0' '\n' < "/proc/$CADDY_PID/environ" | grep -q '^AIPLOY_AGENTUI_BASIC='; then
      info "Caddy kennt AIPLOY_AGENTUI_BASIC (der Basic-Header wird gesetzt)"
    else
      warn "Caddy kennt AIPLOY_AGENTUI_BASIC NICHT — die WebUI antwortet mit 401. Ursache: die EnvironmentFile-Zeile fehlt oder Caddy laeuft noch mit dem alten Drop-in (systemctl daemon-reload && systemctl restart caddy)"
    fi
  fi
else
  warn "kein systemctl — der Caddy-Neustart (fuer die EnvironmentFile) muss von Hand erfolgen"
fi

# --- aiployd neu starten: die Route der WebUI ---
# aiployd rendert beim Start die Caddy-Konfiguration neu: die WebUI
# haengt danach unter /agent/ am Dashboard-Host (handle_path /agent/*).
# Ohne den Neustart traegt die persistierte Konfiguration die Route
# nicht — die WebUI waere nicht erreichbar.
log "aiployd"
# Achtung: kein 'grep -q' in einer Pipeline — bei 'set -o pipefail' bricht
# grep nach dem Treffer ab, das SIGPIPE macht die Pipeline fehlgeschlagen
# und die Unit wuerde nicht erkannt.
if command -v systemctl >/dev/null 2>&1 && [ "$(systemctl list-unit-files 2>/dev/null | grep -c '^aiployd\.service')" -gt 0 ]; then
  if systemctl restart aiployd >/dev/null 2>&1; then
    info "aiployd neu gestartet (die Route der WebUI ist aktiv)"
  else
    warn "aiployd konnte nicht neu gestartet werden — bitte 'systemctl restart aiployd' von Hand, sonst traegt die Caddy-Konfiguration die Route nicht"
  fi
else
  warn "kein aiployd.service gefunden — bitte 'systemctl restart aiployd' von Hand (die Route der WebUI wird beim Start gerendert)"
fi

# --- Die persistierte Caddy-Konfiguration muss die Route tragen ---
# Die WebUI haengt unter /agent/ am Dashboard-Host; die gerenderte
# Konfiguration muss den Block 'handle_path /agent/*' enthalten. Der
# Pfad kommt aus der aiployd-Konfiguration (caddy_config_path) — ist
# die Datei nicht auffindbar, ist das eine Warnung und kein Fehler.
if [ -f "$CADDYFILE" ]; then
  i=0
  while [ "$i" -lt 20 ]; do
    if grep -Fq 'handle_path /agent/*' "$CADDYFILE"; then
      info "die persistierte Caddy-Konfiguration $CADDYFILE traegt die Route 'handle_path /agent/*'"
      break
    fi
    sleep 1
    i=$((i + 1))
  done
  [ "$i" -lt 20 ] || warn "die persistierte Caddy-Konfiguration $CADDYFILE traegt die Route 'handle_path /agent/*' NICHT — bitte 'journalctl -u aiployd' pruefen und aiployd neu starten"
else
  warn "die persistierte Caddy-Konfiguration $CADDYFILE wurde nicht gefunden — die Route 'handle_path /agent/*' konnte nicht geprueft werden (bitte 'journalctl -u aiployd' pruefen)"
fi

echo
echo "Done. Die Agent-UI ist erreichbar unter:"
echo "   https://ai-ploy.$DOMAIN/agent/"
echo "   (Caddy injiziert den Basic-Header; die WebUI haengt an der Sitzung des Dashboards)"
echo "   Firewall-Ausnahme: subnet=$AGENT_SUBNET (aktiviert über $CONF_FILE)"
