#!/usr/bin/env bash
# ai-ploy agent-machine installer (phase 1).
#
# On a fresh Debian/Ubuntu machine as a regular user (with sudo):
#   curl -fsSL <release-url>/install-agent.sh | bash -s -- \
#     --api https://api.example.com --ca-fingerprint sha256:<hex> --token-file /pfad/agent-token
#
# Options:
#   --api URL              API base URL, e.g. https://api.test-03.lan
#   --token TOKEN          agent token (prefer --token-file or $AIPLOY_TOKEN)
#   --token-file PATH      file containing the token (one line)
#   --ca-fingerprint FP    SHA-256 fingerprint of the root CA (required, unless --insecure-ca)
#   --binary PATH          copy the aiploy client locally instead of downloading the release
#   --release URL          base URL of the release (default: $AIPLOY_RELEASE_URL)
#   --preset NAME          OMOS preset (default: openai)
#   --provider-auth PATH   provider credentials (JSON) to import into the OpenCode
#                          credential store; '-' reads the JSON from stdin (only
#                          when this script runs from a file, not via curl|bash)
#                          (default: $AIPLOY_PROVIDER_AUTH)
#   --skip-opencode        skip the OpenCode installation
#   --skip-omos            skip the OMOS installation
#   --insecure-ca          skip the fingerprint check (tests only)
#
# Provider auth file format (--provider-auth):
#   [{"id":"cred_aiploy_1","integrationID":"opencode","label":"aiploy","active":true,"value":{"type":"key","key":"<API-KEY>"}}]
set -euo pipefail

API="" TOKEN="${AIPLOY_TOKEN:-}" CA_FP="" BINARY="${AIPLOY_BINARY:-}" RELEASE_URL="${AIPLOY_RELEASE_URL:-}"
PRESET="openai" SKIP_OPENCODE=0 SKIP_OMOS=0 INSECURE_CA=0 BIN_DIR="${HOME}/.local/bin"
PROVIDER_AUTH="${AIPLOY_PROVIDER_AUTH:-}" PROVIDER_AUTH_IMPORTED=0
PROVIDER_AUTH_EXAMPLE='[{"id":"cred_aiploy_1","integrationID":"opencode","label":"aiploy","active":true,"value":{"type":"key","key":"<API-KEY>"}}]'
while [ $# -gt 0 ]; do
  case "$1" in
    --api) API="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --token-file) TOKEN="$(head -1 "$2")"; shift 2 ;;
    --ca-fingerprint) CA_FP="$2"; shift 2 ;;
    --binary) BINARY="$2"; shift 2 ;;
    --release) RELEASE_URL="$2"; shift 2 ;;
    --preset) PRESET="$2"; shift 2 ;;
    --provider-auth) PROVIDER_AUTH="$2"; shift 2 ;;
    --skip-opencode) SKIP_OPENCODE=1; shift ;;
    --skip-omos) SKIP_OMOS=1; shift ;;
    --insecure-ca) INSECURE_CA=1; shift ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unbekannte Option: $1" >&2; exit 2 ;;
  esac
done
[ -n "$API" ] || { echo "--api is required" >&2; exit 2; }
[ -n "$TOKEN" ] || { echo "--token-file or AIPLOY_TOKEN is required" >&2; exit 2; }
if [ -z "$CA_FP" ] && [ "$INSECURE_CA" != 1 ]; then
  echo "--ca-fingerprint is required (or --insecure-ca for tests only)" >&2; exit 2
fi
if [ -n "$PROVIDER_AUTH" ] && [ "$SKIP_OPENCODE" = 1 ]; then
  echo "--provider-auth cannot be combined with --skip-opencode" >&2; exit 2
fi

log()  { printf '\n== %s\n' "$*"; }
info() { printf '   %s\n' "$*"; }
die()  { printf 'FEHLER: %s\n' "$*" >&2; exit 1; }
SUDO=""
[ "$(id -u)" -ne 0 ] && SUDO="sudo"

# --- Grundpakete ---
log "Base packages"
$SUDO apt-get update -qq
$SUDO apt-get install -y -qq ca-certificates curl git jq openssl unzip >/dev/null

# --- OpenCode ---
export PATH="$HOME/.opencode/bin:$PATH"
if [ "$SKIP_OPENCODE" != 1 ]; then
  log "OpenCode"
  if command -v opencode >/dev/null 2>&1; then
    info "already present: $(opencode --version 2>/dev/null | head -1)"
  else
    curl -fsSL https://opencode.ai/install | bash >/dev/null 2>&1 || curl -fsSL https://opencode.ai/install | bash
  fi
  command -v opencode >/dev/null || die "opencode is not on PATH after installation (open a new shell if needed)"
  info "$(opencode --version 2>/dev/null | head -1)"
fi

# --- Provider auth (persistent credential in the OpenCode credential store) ---
if [ -n "$PROVIDER_AUTH" ]; then
  log "Provider auth"
  command -v opencode >/dev/null || die "opencode is not on PATH — cannot import the provider credentials"
  AUTH_FILE=""
  if [ "$PROVIDER_AUTH" = "-" ]; then
    # The JSON arrives on stdin; keep it in a private file so the key never ends up
    # in an argument or in an environment variable.
    AUTH_FILE=$(mktemp "${TMPDIR:-/tmp}/aiploy-provider-auth.XXXXXX")
    chmod 600 "$AUTH_FILE"
    cat > "$AUTH_FILE"
    info "provider credentials read from stdin"
  else
    AUTH_FILE="$PROVIDER_AUTH"
    [ -e "$AUTH_FILE" ] || die "provider auth file not found: $AUTH_FILE"
    [ -f "$AUTH_FILE" ] || die "provider auth path is not a regular file: $AUTH_FILE"
    PERMS=$(stat -c '%a' "$AUTH_FILE") || die "could not read the permissions of $AUTH_FILE"
    if [ $(( 8#$PERMS & 8#077 )) -ne 0 ]; then
      die "provider auth file $AUTH_FILE is accessible for group/other (mode $PERMS) — fix it with: chmod 600 $AUTH_FILE"
    fi
  fi
  if [ "$PROVIDER_AUTH" = "-" ]; then
    IMPORT_OUT=$(opencode auth import < "$AUTH_FILE" 2>&1) || {
      shred -u "$AUTH_FILE" 2>/dev/null || rm -f "$AUTH_FILE"
      die "opencode auth import failed: $IMPORT_OUT"
    }
    shred -u "$AUTH_FILE" 2>/dev/null || rm -f "$AUTH_FILE"
  else
    IMPORT_OUT=$(opencode auth import "$AUTH_FILE" 2>&1) || die "opencode auth import failed: $IMPORT_OUT"
  fi
  info "$IMPORT_OUT"
  PROVIDER_AUTH_IMPORTED=1
  if AUTH_LIST=$(opencode auth list 2>&1); then
    printf '%s\n' "$AUTH_LIST" | sed '/^[[:space:]]*$/d' | while IFS= read -r line; do info "$line"; done
  else
    info "opencode auth list failed: $AUTH_LIST"
  fi
  if [ "$PROVIDER_AUTH" != "-" ]; then
    info "the credential file still holds the key — remove it with: shred -u $AUTH_FILE"
  fi
fi

# --- Bun (only if needed) + OMOS ---
if [ "$SKIP_OMOS" != 1 ]; then
  log "OMOS (oh-my-opencode-slim)"
  if ! command -v bunx >/dev/null 2>&1 && ! command -v npx >/dev/null 2>&1; then
    info "installing Bun"
    curl -fsSL https://bun.sh/install | bash >/dev/null 2>&1 || true
    export PATH="$HOME/.bun/bin:$PATH"
  fi
  if [ -f "$HOME/.config/opencode/oh-my-opencode-slim.json" ]; then
    info "existing OMOS configuration is kept unchanged"
  else
    if command -v bunx >/dev/null 2>&1; then
      bunx oh-my-opencode-slim@latest install --no-tui --preset="$PRESET"
    else
      npx -y oh-my-opencode-slim@latest install --no-tui --preset="$PRESET"
    fi
  fi
else
  info "OMOS skipped (--skip-omos)"
fi

# --- aiploy-Client ---
log "aiploy-Client"
mkdir -p "$BIN_DIR"
if [ -n "$BINARY" ]; then
  install -m 0755 "$BINARY" "$BIN_DIR/aiploy"
elif [ -n "$RELEASE_URL" ]; then
  ARCH=$(dpkg --print-architecture)
  curl -fsSL "$RELEASE_URL/aiploy-$ARCH" -o "/tmp/aiploy-$ARCH"
  curl -fsSL "$RELEASE_URL/aiploy-$ARCH.sha256" -o "/tmp/aiploy-$ARCH.sha256" || die "checksum missing (aiploy-$ARCH.sha256) — installation aborted"
  (cd /tmp && sha256sum -c "aiploy-$ARCH.sha256") || die "checksum mismatch — installation aborted"
  install -m 0755 "/tmp/aiploy-$ARCH" "$BIN_DIR/aiploy"; rm -f "/tmp/aiploy-$ARCH"
else
  die "--binary or --release is required"
fi
info "$("$BIN_DIR/aiploy" ping 2>/dev/null || echo installiert)"

# --- Fetch the CA and verify its fingerprint (before sending any token) ---
log "CA trust"
API_HOST=$(printf '%s' "$API" | sed -E 's#^https?://([^/:]+).*#\1#')
CA_HOST=$(printf '%s' "$API_HOST" | sed -E 's/^api\./ca./')
CA_URL="http://${CA_HOST}/root.crt"
CFG_DIR="$HOME/.config/aiploy"
mkdir -p "$CFG_DIR"
if curl -fsSL --max-time 15 "$CA_URL" -o "$CFG_DIR/ca.crt" 2>/dev/null; then
  if [ "$INSECURE_CA" != 1 ]; then
    GOT=$(openssl x509 -in "$CFG_DIR/ca.crt" -noout -fingerprint -sha256 | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]')
    WANT=$(printf '%s' "$CA_FP" | sed -E 's/^sha256://;s/://g' | tr '[:upper:]' '[:lower:]')
    [ "$GOT" = "$WANT" ] || die "CA fingerprint mismatch (got $GOT, expected $WANT) — the connection may be tampered with"
    info "fingerprint OK"
  else
    info "fingerprint check skipped (--insecure-ca)"
  fi
  $SUDO install -m 0644 "$CFG_DIR/ca.crt" /usr/local/share/ca-certificates/aiploy.crt
  $SUDO update-ca-certificates >/dev/null 2>&1 || true
else
  die "could not download the root CA from $CA_URL"
fi

# --- Write configuration (token never in the process list) ---
log "Configuration"
printf '{\n  "api": "%s",\n  "token": "%s",\n  "ca_file": "%s/.config/aiploy/ca.crt"\n}\n' "$API" "$TOKEN" "$HOME" > "$CFG_DIR/config.json"
chmod 600 "$CFG_DIR/config.json"

# --- Register MCP in OpenCode ---
if [ "$SKIP_OPENCODE" != 1 ] && command -v opencode >/dev/null 2>&1; then
  log "Registering MCP"
  export PATH="$BIN_DIR:$PATH"
  opencode mcp add --global aiploy -- "$BIN_DIR/aiploy" mcp 2>/dev/null \
    || info "could not register the MCP entry automatically (manually: opencode mcp add --global aiploy -- aiploy mcp)"
fi

# --- Agenten-Kontext: AGENTS.md-Block + aiploy-Skill ---
log "Agent context (AGENTS.md + skill)"
AGENT_SNIPPET=""
AGENT_SKILL=""
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo .)"
if [ -f "$SCRIPT_DIR/agents-snippet.md" ]; then
  AGENT_SNIPPET="$SCRIPT_DIR/agents-snippet.md"
elif [ -n "$RELEASE_URL" ] && curl -fsSL --max-time 20 "$RELEASE_URL/agents-snippet.md" -o /tmp/aiploy-agents-snippet.md 2>/dev/null; then
  AGENT_SNIPPET=/tmp/aiploy-agents-snippet.md
fi
if [ -f "$SCRIPT_DIR/skills/aiploy/SKILL.md" ]; then
  AGENT_SKILL="$SCRIPT_DIR/skills/aiploy/SKILL.md"
elif [ -n "$RELEASE_URL" ] && curl -fsSL --max-time 20 "$RELEASE_URL/aiploy-skill.md" -o /tmp/aiploy-skill.md 2>/dev/null; then
  AGENT_SKILL=/tmp/aiploy-skill.md
fi
if [ -n "$AGENT_SNIPPET" ]; then
  python3 - "$AGENT_SNIPPET" "$HOME/.config/opencode/AGENTS.md" <<'PY'
import re, sys
snippet = open(sys.argv[1], encoding="utf-8").read().strip()
path = sys.argv[2]
try:
    text = open(path, encoding="utf-8").read()
except FileNotFoundError:
    text = ""
block = snippet if "<!-- aiploy:begin -->" in snippet else "<!-- aiploy:begin -->\n" + snippet + "\n<!-- aiploy:end -->"
pattern = re.compile(r"<!-- aiploy:begin -->.*?<!-- aiploy:end -->\s*", re.S)
if pattern.search(text):
    text = pattern.sub(block + "\n", text)
else:
    if text and not text.endswith("\n"):
        text += "\n"
    text += "\n" + block + "\n"
import os
os.makedirs(os.path.dirname(path), exist_ok=True)
open(path, "w", encoding="utf-8").write(text)
print("AGENTS.md updated (aiploy block)")
PY
else
  info "no AGENTS snippet found — AGENTS.md unchanged (MCP tools still work)"
fi
if [ -n "$AGENT_SKILL" ]; then
  mkdir -p "$HOME/.config/opencode/skills/aiploy"
  install -m 0644 "$AGENT_SKILL" "$HOME/.config/opencode/skills/aiploy/SKILL.md"
  info "skill aiploy installed"
else
  info "no skill found — skipped"
fi
# OMOS-native: append file for the orchestrator (appended to its prompt).
ORCH_APPEND=""
if [ -f "$SCRIPT_DIR/orchestrator-append.md" ]; then
  ORCH_APPEND="$SCRIPT_DIR/orchestrator-append.md"
elif [ -n "$RELEASE_URL" ] && curl -fsSL --max-time 20 "$RELEASE_URL/orchestrator-append.md" -o /tmp/aiploy-orchestrator-append.md 2>/dev/null; then
  ORCH_APPEND=/tmp/aiploy-orchestrator-append.md
fi
if [ -n "$ORCH_APPEND" ]; then
  mkdir -p "$HOME/.config/opencode/oh-my-opencode-slim"
  install -m 0644 "$ORCH_APPEND" "$HOME/.config/opencode/oh-my-opencode-slim/orchestrator_append.md"
  info "OMOS orchestrator append installed (orchestrator_append.md)"
else
  info "no orchestrator-append.md found — skipped"
fi

# --- Verification ---
log "Verification"
export PATH="$BIN_DIR:$PATH"
"$BIN_DIR/aiploy" ping || die "aiploy ping failed"
"$BIN_DIR/aiploy" whoami || die "aiploy whoami failed (check the token)"

echo
echo "Done. Next steps:"
if [ "$PROVIDER_AUTH_IMPORTED" = 1 ]; then
  echo "  1. Provider auth is stored in OpenCode (check it with: opencode auth list)"
else
  echo "  1. Store a provider key: re-run with --provider-auth <file> (JSON: $PROVIDER_AUTH_EXAMPLE) or run 'opencode auth login'"
fi
echo "  2. Start OpenCode; the agent can now use the aiploy_* tools."
