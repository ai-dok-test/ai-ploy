#!/usr/bin/env bash
# ai-ploy Agenten-Maschinen-Installer (Phase 1).
#
# Auf einer frischen Debian-/Ubuntu-Maschine als normaler Benutzer (mit sudo):
#   curl -fsSL <release-url>/install-agent.sh | bash -s -- \
#     --api https://api.example.com --ca-fingerprint sha256:<hex> --token-file /pfad/agent-token
#
# Optionen:
#   --api URL              API-Basis-URL, z. B. https://api.test-03.lan
#   --token TOKEN          Agent-Token (lieber --token-file oder $AIPLOY_TOKEN)
#   --token-file PFAD      Datei mit dem Token (eine Zeile)
#   --ca-fingerprint FP    SHA-256-Fingerabdruck der Root-CA (Pflicht, außer --insecure-ca)
#   --binary PFAD          aiploy-Client lokal kopieren statt Release-Download
#   --release URL          Basis-URL des Releases (Standard: $AIPLOY_RELEASE_URL)
#   --preset NAME          OMOS-Preset (Standard: openai)
#   --skip-opencode        OpenCode-Installation überspringen
#   --skip-omos            OMOS-Installation überspringen
#   --insecure-ca          Fingerabdruck-Prüfung überspringen (nur Tests)
set -euo pipefail

API="" TOKEN="${AIPLOY_TOKEN:-}" CA_FP="" BINARY="${AIPLOY_BINARY:-}" RELEASE_URL="${AIPLOY_RELEASE_URL:-}"
PRESET="openai" SKIP_OPENCODE=0 SKIP_OMOS=0 INSECURE_CA=0 BIN_DIR="${HOME}/.local/bin"
while [ $# -gt 0 ]; do
  case "$1" in
    --api) API="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --token-file) TOKEN="$(head -1 "$2")"; shift 2 ;;
    --ca-fingerprint) CA_FP="$2"; shift 2 ;;
    --binary) BINARY="$2"; shift 2 ;;
    --release) RELEASE_URL="$2"; shift 2 ;;
    --preset) PRESET="$2"; shift 2 ;;
    --skip-opencode) SKIP_OPENCODE=1; shift ;;
    --skip-omos) SKIP_OMOS=1; shift ;;
    --insecure-ca) INSECURE_CA=1; shift ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unbekannte Option: $1" >&2; exit 2 ;;
  esac
done
[ -n "$API" ] || { echo "--api ist Pflicht" >&2; exit 2; }
[ -n "$TOKEN" ] || { echo "--token-file oder AIPLOY_TOKEN ist Pflicht" >&2; exit 2; }
if [ -z "$CA_FP" ] && [ "$INSECURE_CA" != 1 ]; then
  echo "--ca-fingerprint ist Pflicht (oder --insecure-ca nur für Tests)" >&2; exit 2
fi

log()  { printf '\n== %s\n' "$*"; }
info() { printf '   %s\n' "$*"; }
die()  { printf 'FEHLER: %s\n' "$*" >&2; exit 1; }
SUDO=""
[ "$(id -u)" -ne 0 ] && SUDO="sudo"

# --- Grundpakete ---
log "Grundpakete"
$SUDO apt-get update -qq
$SUDO apt-get install -y -qq ca-certificates curl git jq openssl unzip >/dev/null

# --- OpenCode ---
if [ "$SKIP_OPENCODE" != 1 ]; then
  log "OpenCode"
  if command -v opencode >/dev/null 2>&1; then
    info "bereits vorhanden: $(opencode --version 2>/dev/null | head -1)"
  else
    curl -fsSL https://opencode.ai/install | bash >/dev/null 2>&1 || curl -fsSL https://opencode.ai/install | bash
    export PATH="$HOME/.opencode/bin:$PATH"
  fi
  command -v opencode >/dev/null || die "opencode nach der Installation nicht im PATH (ggf. neue Shell öffnen)"
  info "$(opencode --version 2>/dev/null | head -1)"
fi

# --- Bun (nur wenn nötig) + OMOS ---
if [ "$SKIP_OMOS" != 1 ]; then
  log "OMOS (oh-my-opencode-slim)"
  if ! command -v bunx >/dev/null 2>&1 && ! command -v npx >/dev/null 2>&1; then
    info "installiere Bun"
    curl -fsSL https://bun.sh/install | bash >/dev/null 2>&1 || true
    export PATH="$HOME/.bun/bin:$PATH"
  fi
  if [ -f "$HOME/.config/opencode/oh-my-opencode-slim.json" ]; then
    info "vorhandene OMOS-Konfiguration bleibt unverändert"
  else
    if command -v bunx >/dev/null 2>&1; then
      bunx oh-my-opencode-slim@latest install --no-tui --preset="$PRESET"
    else
      npx -y oh-my-opencode-slim@latest install --no-tui --preset="$PRESET"
    fi
  fi
else
  info "OMOS übersprungen (--skip-omos)"
fi

# --- aiploy-Client ---
log "aiploy-Client"
mkdir -p "$BIN_DIR"
if [ -n "$BINARY" ]; then
  install -m 0755 "$BINARY" "$BIN_DIR/aiploy"
elif [ -n "$RELEASE_URL" ]; then
  ARCH=$(dpkg --print-architecture)
  curl -fsSL "$RELEASE_URL/aiploy-$ARCH" -o "/tmp/aiploy-$ARCH"
  curl -fsSL "$RELEASE_URL/aiploy-$ARCH.sha256" -o "/tmp/aiploy-$ARCH.sha256" || die "Prüfsumme fehlt (aiploy-$ARCH.sha256) — Installation abgebrochen"
  (cd /tmp && sha256sum -c "aiploy-$ARCH.sha256") || die "Prüfsumme stimmt nicht — Installation abgebrochen"
  install -m 0755 "/tmp/aiploy-$ARCH" "$BIN_DIR/aiploy"; rm -f "/tmp/aiploy-$ARCH"
else
  die "--binary oder --release ist nötig"
fi
info "$("$BIN_DIR/aiploy" ping 2>/dev/null || echo installiert)"

# --- CA holen und gegen Fingerabdruck prüfen (vor dem ersten Token-Versatz) ---
log "CA-Vertrauen"
API_HOST=$(printf '%s' "$API" | sed -E 's#^https?://([^/:]+).*#\1#')
CA_HOST=$(printf '%s' "$API_HOST" | sed -E 's/^api\./ca./')
CA_URL="http://${CA_HOST}/root.crt"
CFG_DIR="$HOME/.config/aiploy"
mkdir -p "$CFG_DIR"
if curl -fsSL --max-time 15 "$CA_URL" -o "$CFG_DIR/ca.crt" 2>/dev/null; then
  if [ "$INSECURE_CA" != 1 ]; then
    GOT=$(openssl x509 -in "$CFG_DIR/ca.crt" -noout -fingerprint -sha256 | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]')
    WANT=$(printf '%s' "$CA_FP" | sed -E 's/^sha256://;s/://g' | tr '[:upper:]' '[:lower:]')
    [ "$GOT" = "$WANT" ] || die "CA-Fingerabdruck stimmt nicht (erhalten $GOT, erwartet $WANT) — Verbindung könnte manipuliert sein"
    info "Fingerabdruck OK"
  else
    info "Fingerabdruck-Prüfung übersprungen (--insecure-ca)"
  fi
  $SUDO install -m 0644 "$CFG_DIR/ca.crt" /usr/local/share/ca-certificates/aiploy.crt
  $SUDO update-ca-certificates >/dev/null 2>&1 || true
else
  die "Root-CA konnte nicht von $CA_URL geladen werden"
fi

# --- Konfiguration schreiben (Token nie in Prozessliste) ---
log "Konfiguration"
printf '{\n  "api": "%s",\n  "token": "%s",\n  "ca_file": "%s/.config/aiploy/ca.crt"\n}\n' "$API" "$TOKEN" "$HOME" > "$CFG_DIR/config.json"
chmod 600 "$CFG_DIR/config.json"

# --- MCP in OpenCode registrieren ---
if [ "$SKIP_OPENCODE" != 1 ] && command -v opencode >/dev/null 2>&1; then
  log "MCP registrieren"
  export PATH="$BIN_DIR:$PATH"
  opencode mcp add --global aiploy -- "$BIN_DIR/aiploy" mcp 2>/dev/null \
    || info "MCP-Eintrag konnte nicht automatisch gesetzt werden (manuell: opencode mcp add --global aiploy -- aiploy mcp)"
fi

# --- Agenten-Kontext: AGENTS.md-Block + aiploy-Skill ---
log "Agenten-Kontext (AGENTS.md + Skill)"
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
print("AGENTS.md aktualisiert (aiploy-Block)")
PY
else
  info "Kein AGENTS-Snippet gefunden — AGENTS.md unverändert (MCP-Tools funktionieren trotzdem)"
fi
if [ -n "$AGENT_SKILL" ]; then
  mkdir -p "$HOME/.config/opencode/skills/aiploy"
  install -m 0644 "$AGENT_SKILL" "$HOME/.config/opencode/skills/aiploy/SKILL.md"
  info "Skill aiploy installiert"
else
  info "Kein Skill gefunden — übersprungen"
fi
# OMOS-nativ: Append-Datei für den Orchestrator (wird an dessen Prompt angehängt).
ORCH_APPEND=""
if [ -f "$SCRIPT_DIR/orchestrator-append.md" ]; then
  ORCH_APPEND="$SCRIPT_DIR/orchestrator-append.md"
elif [ -n "$RELEASE_URL" ] && curl -fsSL --max-time 20 "$RELEASE_URL/orchestrator-append.md" -o /tmp/aiploy-orchestrator-append.md 2>/dev/null; then
  ORCH_APPEND=/tmp/aiploy-orchestrator-append.md
fi
if [ -n "$ORCH_APPEND" ]; then
  mkdir -p "$HOME/.config/opencode/oh-my-opencode-slim"
  install -m 0644 "$ORCH_APPEND" "$HOME/.config/opencode/oh-my-opencode-slim/orchestrator_append.md"
  info "OMOS Orchestrator-Append installiert (orchestrator_append.md)"
else
  info "Keine orchestrator-append.md gefunden — übersprungen"
fi

# --- Prüfung ---
log "Prüfung"
export PATH="$BIN_DIR:$PATH"
"$BIN_DIR/aiploy" ping || die "aiploy ping fehlgeschlagen"
"$BIN_DIR/aiploy" whoami || die "aiploy whoami fehlgeschlagen (Token prüfen)"

echo
echo "Fertig. Nächste Schritte:"
echo "  1. Provider-Schlüssel setzen (z. B. export ANTHROPIC_API_KEY=...) oder 'opencode auth login'"
echo "  2. OpenCode starten; der Agent kann jetzt aiploy_*-Werkzeuge nutzen."
