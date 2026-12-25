#!/bin/sh
# Entrypoint des Agent-UI-Containers (Plan docs/plan/agent-ui.md §4.3).
#
# Idempotent, feste Reihenfolge:
#   1. Preflight (Härtungsliste §3.2)
#   2. OMOS (oh-my-opencode-slim)
#   3. Provider-Auth (Import, danach vernichtet)
#   4. mTLS-Enrollment (der private Schlüssel entsteht im Container)
#   5. Server
#
# Der MCP-Server 'aiploy' wird NICHT global registriert (ADR 0005): eine
# Sitzung ohne Projekt-Bezug darf kein Token haben. Der MCP-Server kommt
# aus dem Projekt-Verzeichnis (/workspace/<project>/opencode.json) und
# traegt dort seinen eigenen projekt-gebundenen Token.
#
# POSIX sh (Alpine/busybox ash) — keine Bashisms.
set -eu

HOME="${HOME:-/home/opencode}"
AI_DIR="$HOME/.config/aiploy"                     # Secrets-Volume (read-only)
AI_STATE_DIR="$HOME/.local/share/opencode/aiploy" # Daten-Volume (beschreibbar, persistent)

log()  { printf '[agent-ui] %s\n' "$*"; }
warn() { printf '[agent-ui] WARNUNG: %s\n' "$*" >&2; }
die()  { printf '[agent-ui] FEHLER: %s\n' "$*" >&2; exit 1; }

# is_mountpoint PFAD — true, wenn PFAD ein Mount-Punkt ist
# (/proc/self/mountinfo, Feld 5 ist der Mount-Punkt).
is_mountpoint() {
  awk -v mp="$1" '$5 == mp { found = 1 } END { exit found ? 0 : 1 }' /proc/self/mountinfo
}

# --- 1. Preflight (Härtungsliste §3.2) ---
CONTAINER_UID=$(id -u)
if [ "$CONTAINER_UID" = 0 ]; then
  die "der Container läuft als root (uid 0) — die Härtungsliste §3.2 verlangt uid 1000"
fi
if [ "$CONTAINER_UID" != 1000 ]; then
  die "der Container läuft als uid $CONTAINER_UID — erwartet wird uid 1000"
fi
[ -r /proc/self/mountinfo ] \
  || die "/proc/self/mountinfo ist nicht lesbar — die Härtungsprüfung kann nicht laufen"
if [ -e /var/run/docker.sock ] || [ -e /run/docker.sock ]; then
  die "/var/run/docker.sock ist im Container sichtbar — der Agent darf keinen Docker-Socket sehen (§3.2)"
fi
if is_mountpoint /var/lib/aiploy; then
  die "/var/lib/aiploy ist in den Container gemountet — der Agent darf keinen Host-Pfad sehen (§3.2)"
fi
if is_mountpoint /etc/aiploy; then
  die "/etc/aiploy ist in den Container gemountet — der Agent darf keinen Host-Pfad sehen (§3.2)"
fi
if is_mountpoint /var/run/caddy; then
  die "/var/run/caddy ist in den Container gemountet — der Agent darf keinen Host-Pfad sehen (§3.2)"
fi
log "Preflight ok (uid $CONTAINER_UID, kein Docker-Socket, kein Host-Pfad)"

# Das Root-Dateisystem ist read-only: alles Schreibbare liegt in den
# Volumes oder im tmpfs. TMPDIR/XDG_CACHE_HOME zeigen dorthin, damit
# bunx (OMOS) und opencode nicht gegen das read-only-FS arbeiten.
export TMPDIR=/tmp
export XDG_CACHE_HOME="$HOME/.cache"
# XDG_STATE_HOME zeigt in das Daten-Volume: das Root-Dateisystem ist
# read-only, und der Server (und OMOS) legen dort ihr Zustandsverzeichnis
# an ("EROFS: read-only file system, mkdir '/home/opencode/.local/state'").
export XDG_STATE_HOME="$HOME/.local/share/opencode/state"
export BUN_INSTALL_CACHE_DIR=/tmp/bun-cache
for d in "$HOME/.cache" "$HOME/.local/share/opencode" "$HOME/.config/opencode" "$HOME/.config/git" "$AI_STATE_DIR" "$XDG_STATE_HOME" /tmp/bun-cache; do
  if ! mkdir -p "$d" 2>/dev/null; then
    warn "das Verzeichnis $d konnte nicht angelegt werden (Volume oder Rechte)"
  fi
done
# Der Prozess laeuft als uid 1000 und darf kein chown: kann er in einem
# Verzeichnis nicht schreiben, ist das Volume (noch) im Besitz von root —
# der Agent startet dann nicht halb: ein Warnhinweis und ein Server, der
# sein Log nicht schreiben kann, waere stiller Betrieb mit Fehlern.
require_writable() {
  for d in "$@"; do
    if [ ! -d "$d" ]; then
      die "das Verzeichnis $d fehlt — das Volume gehoert vermutlich root: die Volumes mit 'docker compose -f /etc/aiploy/agent-ui/compose.yaml down -v' entfernen und den Installer erneut laufen lassen"
    fi
    if ! ( : > "$d/.aiploy-write-probe" ) 2>/dev/null; then
      die "das Verzeichnis $d ist fuer uid $(id -u) nicht beschreibbar — das Volume gehoert vermutlich root: die Volumes mit 'docker compose -f /etc/aiploy/agent-ui/compose.yaml down -v' entfernen und den Installer erneut laufen lassen"
    fi
    rm -f "$d/.aiploy-write-probe" 2>/dev/null || true
  done
}
require_writable "$HOME/.local/share/opencode" "$HOME/.config/opencode" "$AI_STATE_DIR" "$XDG_STATE_HOME" /workspace

# Die Client-Config wird in den beschreibbaren Bereich kopiert: das
# Secrets-Volume ist read-only gemountet, das Client-Zertifikat entsteht
# aber im Container. AIPLOY_CONFIG zeigt den Client auf die Kopie.
# (Auch wenn die Kopie schon existiert — z. B. aus einem frueheren Lauf —
# muss der Client dort schreiben: der Pfad im read-only Volume kann das
# Zertifikat nicht aufnehmen.)
AI_CFG="$AI_DIR/config.json"
if [ -f "$AI_DIR/config.json" ]; then
  if [ ! -f "$AI_STATE_DIR/config.json" ]; then
    if cp "$AI_DIR/config.json" "$AI_STATE_DIR/config.json" 2>/dev/null; then
      chmod 600 "$AI_STATE_DIR/config.json" 2>/dev/null || true
    else
      warn "die Client-Config konnte nicht kopiert werden — der Client nutzt $AI_DIR/config.json"
    fi
  fi
  if [ -f "$AI_STATE_DIR/config.json" ]; then
    AI_CFG="$AI_STATE_DIR/config.json"
  fi
fi
export AIPLOY_CONFIG="$AI_CFG"

# --- 2. OMOS ---
PRESET="${AIPLOY_PRESET:-openai}"
if [ -f "$HOME/.config/opencode/oh-my-opencode-slim.json" ]; then
  log "OMOS ist bereits konfiguriert — Installation übersprungen"
else
  log "OMOS wird installiert (Preset: $PRESET)"
  if bunx oh-my-opencode-slim@latest install --no-tui --preset="$PRESET"; then
    log "OMOS installiert"
  elif (cd "$HOME/.config/opencode" \
        && bun add oh-my-opencode-slim@latest >/dev/null 2>&1 \
        && bun node_modules/oh-my-opencode-slim/dist/cli/index.js install --no-tui --preset="$PRESET"); then
    # Zweitweg: bunx legt das Paket in einem temporaeren Verzeichnis ab und
    # startet es ueber die Shebang — das scheitert im read-only-Container
    # (EACCES beim Ausfuehren des Bins, LIVE-Befund test-03). Der Zweischritt
    # (bun add in das Config-Volume + direkter Aufruf mit bun) funktioniert
    # auch mit read-only Root-Dateisystem; die Abhaengigkeiten liegen dann
    # persistent im Config-Volume.
    log "OMOS installiert (Zweischritt: bun add + direkter Aufruf)"
  else
    warn "die OMOS-Installation ist fehlgeschlagen — der Start läuft weiter (der Agent arbeitet ohne OMOS)"
  fi
fi

# --- 3. Provider-Auth ---
# Der Key steht nie in argv und nie in einer Log-Zeile: der Import liest
# aus stdin, danach wird die Datei vernichtet.
if [ -f "$AI_DIR/provider-auth.json" ]; then
  log "Provider-Credentials werden importiert"
  if opencode auth import < "$AI_DIR/provider-auth.json" >/dev/null 2>&1; then
    log "Provider-Credentials importiert"
    # Der Installer loescht die Datei danach aus dem Volume (das
    # read-only gemountete Volume kann der uid-1000-Prozess nicht leeren).
    : > "$AI_STATE_DIR/provider-auth.imported" 2>/dev/null || true
  else
    warn "der Import der Provider-Credentials ist fehlgeschlagen"
  fi
  shred -u "$AI_DIR/provider-auth.json" 2>/dev/null || rm -f "$AI_DIR/provider-auth.json" 2>/dev/null || true
  if [ -e "$AI_DIR/provider-auth.json" ]; then
    warn "die Provider-Credentials sind read-only gemountet und konnten nicht vernichtet werden — auf dem Host entfernen: rm -f /var/lib/aiploy/agent-ui/secrets/provider-auth.json"
  fi
fi

# --- 4. mTLS-Enrollment ---
# Der private Schlüssel entsteht im Container und verlaesst ihn nie.
if [ ! -f "${AI_CFG%.json}.crt" ] && [ ! -f "$AI_DIR/config.crt" ]; then
  TOKEN_FILE=""
  if [ -f "$AI_DIR/enroll-token" ]; then
    TOKEN_FILE="$AI_DIR/enroll-token"
  elif [ -n "${AIPLOY_ENROLL_TOKEN:-}" ]; then
    TOKEN_FILE=$(mktemp /tmp/agent-ui-enroll.XXXXXX)
    chmod 600 "$TOKEN_FILE"
    printf '%s\n' "$AIPLOY_ENROLL_TOKEN" > "$TOKEN_FILE"
  fi
  if [ -n "$TOKEN_FILE" ]; then
    log "mTLS-Enrollment (Label: agent-ui)"
    if aiploy mtls enroll --enroll-token-file "$TOKEN_FILE" --label agent-ui; then
      log "Client-Zertifikat erzeugt (${AI_CFG%.json}.crt)"
      shred -u "$TOKEN_FILE" 2>/dev/null || rm -f "$TOKEN_FILE" 2>/dev/null || true
    else
      warn "das mTLS-Enrollment ist fehlgeschlagen — der Client bleibt token-only"
    fi
  else
    log "kein Enrollment-Token vorhanden — der Client bleibt token-only"
  fi
else
  log "Client-Zertifikat vorhanden — Enrollment übersprungen"
fi

# Das Client-Zertifikat wird dem MCP-Server (Kind des OpenCode-Servers)
# ueber die Umgebung durchgereicht.
if [ -f "${AI_CFG%.json}.crt" ] && [ -f "${AI_CFG%.json}.key" ]; then
  export AIPLOY_CLIENT_CERT="${AI_CFG%.json}.crt"
  export AIPLOY_CLIENT_KEY="${AI_CFG%.json}.key"
  # Und in die Client-Config geschrieben: jeder Aufruf des Clients
  # (MCP-Server, Handaufrufe) nutzt dann das Zertifikat — ohne dass die
  # Umgebung weitergereicht werden muss.
  if command -v jq >/dev/null 2>&1; then
    if jq --arg c "$AIPLOY_CLIENT_CERT" --arg k "$AIPLOY_CLIENT_KEY" \
         '. + {client_cert: $c, client_key: $k}' "$AI_CFG" > "$AI_CFG.tmp" 2>/dev/null; then
      chmod 600 "$AI_CFG.tmp" 2>/dev/null || true
      mv "$AI_CFG.tmp" "$AI_CFG"
      log "Client-Config um das Zertifikat ergaenzt"
    else
      rm -f "$AI_CFG.tmp" 2>/dev/null || true
      warn "die Client-Config konnte nicht um das Zertifikat ergaenzt werden"
    fi
  fi
fi

# --- Git-Zugang des Agenten ---
# Der Zugang kommt NICHT mehr von Hand gestellten Zugangsdaten: die
# Plattform schreibt den Credential-Helper der GitHub-App in das
# Git-Konfigurations-Verzeichnis des Containers ($HOME/.config/git) —
# git liest $HOME/.config/git/config von selbst. Es gibt hier nichts zu
# aktivieren (ADR 0005: keine Zugangsdaten von Hand).

# --- 5. Die alte globale MCP-Registrierung entfernen ---
# Der MCP-Server 'aiploy' wird NICHT global registriert (ADR 0005): eine
# Sitzung ohne Projekt-Bezug darf kein Token haben. Der MCP-Server kommt
# aus dem Projekt-Verzeichnis (/workspace/<project>/opencode.json) und
# traegt dort seinen eigenen projekt-gebundenen Token.
#
# Das Config-Volume ist persistent: eine Registrierung aus einer frueheren
# Installation (vor dem Cockpit) liegt dort noch und wuerde fuer JEDE
# Location starten — also mit dem Token des Containers. Sie wird entfernt.
# Die CLI kennt kein 'mcp remove' (nur list/add/auth/logout) — die Datei
# wird direkt bereinigt.
GLOBAL_CFG="$HOME/.config/opencode/opencode.json"
if [ -f "$GLOBAL_CFG" ] && command -v jq >/dev/null 2>&1; then
  CFG_TMP=$(mktemp /tmp/opencode-json.XXXXXX)
  if jq 'if (.mcp | type) == "object" then
        if (.mcp.servers | type) == "object" then .mcp.servers |= del(.aiploy)
        elif (.mcp | has("aiploy")) then .mcp |= del(.aiploy)
        else . end
      else . end' "$GLOBAL_CFG" > "$CFG_TMP" 2>/dev/null; then
    mv "$CFG_TMP" "$GLOBAL_CFG"
    chmod 0644 "$GLOBAL_CFG" 2>/dev/null || true
    log "die globale MCP-Registrierung von 'aiploy' ist entfernt (sie gehoert in das Projekt-Verzeichnis)"
  else
    rm -f "$CFG_TMP"
    warn "die globale MCP-Registrierung von 'aiploy' konnte nicht entfernt werden — der Agent haette in jeder Sitzung einen Token"
  fi
fi

# --- 6. Server ---
log "OpenCode-Server startet (0.0.0.0:4096)"
exec opencode serve --hostname 0.0.0.0 --port 4096
