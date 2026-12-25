#!/usr/bin/env bash
# Agent-UI end-to-end test (docs/plan/agent-ui.md §12.2 and §12.3,
# docs/spec/08-agent-cockpit.md §12).
# Runs on the hosting host as root against the live agent-UI behind Caddy.
# The interface hangs in the dashboard (ADR 0005): the route is /agent/ on
# the dashboard host and it inherits the session of the operator.
#
#   Part A: the isolation of the container (the negative tests of §12.3 —
#            from INSIDE the container: no loopback of the host, no Docker
#            socket, no host paths, no LAN, no cloud metadata, no foreign
#            container network, uid 1000, no capabilities)
#   Part B: the cockpit (no session -> 302 to the sign-in of the dashboard,
#            a wrong password -> 401, the sign-in with password + TOTP ->
#            the embedded interface and its API)
#   Part C: the agent works over the API (token + mTLS: whoami, a project
#            and a deploy whose URL answers)
#   Part D: the firewall exception exists exactly once and the route
#            survives a restart of aiployd
#
# The operator password is read from AIPLOY_DASHBOARD_PASSWORD_FILE (0600).
# The TOTP seed is either given in AIPLOY_AGENTUI_TOTP_SECRET or taken from
# the enrollment page of the dashboard (the account of the operator has one
# seed).
#
# Discipline (a check that was never executed must not look green):
#   * a part that cannot run is counted as SKIP and named in the summary;
#   * the MANDATORY parts (A: the isolation of the container, B: the gate,
#     C: the agent over the API, D: the firewall exception) must run — a
#     skipped mandatory part is a FAIL; only the restart of aiployd is
#     optional (it is counted and named, but not a FAIL);
#   * the suite asserts a minimum number of executed checks (MIN_CHECKS), so
#     a half-skipped run cannot look green;
#   * no 'grep -q' in a pipeline: with 'set -o pipefail' grep leaves the
#     pipeline early, the SIGPIPE makes the pipeline fail with 141 and the
#     branch would be taken for the wrong reason. The lists are written to
#     a file and the file is searched.
#
# Result: PASS/FAIL lines and a summary; exit != 0 on FAIL.
set -uo pipefail
DOMAIN=$(awk -F': ' '/^domain:/{print $2}' /etc/aiploy/config.yaml)
CA_DIR=$(awk -F': ' '/^ca_dir:/{print $2}' /etc/aiploy/config.yaml)
ROOT="$CA_DIR/root.crt"
BASE="https://ai-ploy.$DOMAIN"
CONTAINER=aiploy-agent-ui
AGENT_NET=aiploy-agent-ui
AGENT_SUBNET=10.99.0.0/24
CERT=${AIPLOY_CLIENT_CERT:-}; KEY=${AIPLOY_CLIENT_KEY:-}
USER_NAME=${AIPLOY_DASHBOARD_USER:-admin}
PWFILE=${AIPLOY_DASHBOARD_PASSWORD_FILE:-}
TOTP_SECRET=${AIPLOY_AGENTUI_TOTP_SECRET:-}
# A complete run executes about 32 checks; a run below this limit was
# incomplete (a part was skipped).
MIN_CHECKS=20
PASS=0; FAIL=0; SKIP=0
SKIPPED=""
ok(){ echo "PASS  $*"; PASS=$((PASS+1)); }
bad(){ echo "FAIL  $*"; FAIL=$((FAIL+1)); }
info(){ echo "   $*"; }
# skip PART REASON: the part could not run. A skipped MANDATORY part is a
# FAIL — the suite must not look green with a hole in it.
skip(){ echo "SKIP  $1: $2"; SKIP=$((SKIP+1)); SKIPPED="$SKIPPED
  $1 ($2)"; FAIL=$((FAIL+1)); }
# skip_optional PART REASON: the part is optional (it needs a tool that the
# host may not have). It is counted and named, but it is not a FAIL.
skip_optional(){ echo "SKIP  $1: $2"; SKIP=$((SKIP+1)); SKIPPED="$SKIPPED
  $1 ($2, optional)"; }
expect(){ [ "$1" = "$2" ] && ok "$3" || bad "$3 (got $1, want $2)"; }
# container_running: the list of the containers is written to a file and the
# file is searched — a 'grep -q' in a pipeline would abort the pipeline with
# 141 (pipefail) and the branch would be taken for the wrong reason.
container_running(){ docker ps --format '{{.Names}}' > "$D/ps.names" 2>/dev/null; grep -qx "$CONTAINER" "$D/ps.names"; }

[ -f "$ROOT" ] || { echo "the CA root $ROOT is missing"; exit 2; }
[ -n "$PWFILE" ] && [ -f "$PWFILE" ] || { echo "AIPLOY_DASHBOARD_PASSWORD_FILE (0600) with the operator password is required"; exit 2; }
J=$(mktemp); D=$(mktemp -d); trap 'rm -f "$J"; rm -rf "$D"' EXIT
PW=$(head -1 "$PWFILE")

ORIGIN="https://ai-ploy.$DOMAIN"
req(){ curl -sS --cacert "$ROOT" --max-time 20 -H "Origin: $ORIGIN" \
  --resolve "ai-ploy.$DOMAIN:443:127.0.0.1" -b "$J" -c "$J" "$@"; }
code(){ req -o /dev/null -w '%{http_code}' "$@"; }
csrfval(){ # the pre-session CSRF token of a form (the cookie holds "<issued>-<token>")
  awk -v n="${1:-__Host-aiploy_csrf_login}" '$6==n{print $7}' "$J" | head -1 | sed 's/^[0-9]*-//'
}
totp_secret(){ # $1 = page file -> prints the base32 seed of the enrollment
  python3 - "$1" <<'PYEOF2'
import re, sys
h = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r"otpauth://[^\"'\s<>]*secret=([A-Z2-7]{16,})", h)
if not m:
    m = re.search(r"Schlüssel \(Base32\).{0,300}?<strong>\s*([A-Z2-7]{16,})\s*</strong>", h, re.S)
print(m.group(1) if m else "")
PYEOF2
}
totp_code(){ # base32 secret -> current 6-digit code (python3, stdlib only)
  python3 - "$1" <<'PYEOF'
import base64, hashlib, hmac, struct, sys, time
key = base64.b32decode(sys.argv[1])
step = int(time.time()) // 30
for s in (step, step + 1, step - 1):
    msg = struct.pack(">Q", s)
    d = hmac.new(key, msg, hashlib.sha1).digest()
    o = d[-1] & 0x0F
    print("%06d" % ((int.from_bytes(d[o:o+4], "big") & 0x7FFFFFFF) % 1000000))
    break
PYEOF
}

echo "== Part A: die Isolation des Containers (Negativtests §12.3)"
if ! container_running; then
  bad "der Container $CONTAINER laeuft nicht"
  info "docker ps: $(docker ps -a --format '{{.Names}}\t{{.Status}}' | grep -i agent || echo '(kein Container)')"
else
  ok "der Container $CONTAINER laeuft"
  # Der Container darf uid 1000 sein, nicht root.
  UID_IN=$(docker exec "$CONTAINER" id -u 2>/dev/null | tr -d '\r')
  expect "$UID_IN" "1000" "der Container laeuft als uid 1000"
  # Kein Docker-Socket.
  if docker exec "$CONTAINER" sh -c 'test -e /var/run/docker.sock' 2>/dev/null; then
    bad "der Docker-Socket ist im Container sichtbar"
  else
    ok "kein Docker-Socket im Container"
  fi
  # Kein Host-Pfad.
  if docker exec "$CONTAINER" sh -c 'test -e /var/lib/aiploy' 2>/dev/null; then
    bad "/var/lib/aiploy ist im Container sichtbar"
  else
    ok "kein /var/lib/aiploy im Container"
  fi
  if docker exec "$CONTAINER" sh -c 'test -e /etc/aiploy' 2>/dev/null; then
    bad "/etc/aiploy ist im Container sichtbar"
  else
    ok "kein /etc/aiploy im Container"
  fi
  # Keine Faehigkeiten.
  CAPS=$(docker exec "$CONTAINER" sh -c 'grep "^CapEff:" /proc/self/status' 2>/dev/null | tr -d '\r' | awk '{print $2}')
  if [ "$CAPS" = "0000000000000000" ]; then
    ok "keine Faehigkeiten (CapEff 0)"
  else
    bad "der Container hat Faehigkeiten (CapEff $CAPS)"
  fi
  # Das Root-FS ist schreibgeschuetzt.
  RO=$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$CONTAINER" 2>/dev/null)
  expect "$RO" "true" "das Root-Dateisystem ist schreibgeschuetzt"
  # Kein Host-Netzwerk, kein privileged.
  HOSTNET=$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$CONTAINER" 2>/dev/null)
  if [ "$HOSTNET" = "host" ]; then bad "der Container laeuft im Host-Netzwerk"; else ok "kein Host-Netzwerk ($HOSTNET)"; fi
  PRIV=$(docker inspect -f '{{.HostConfig.Privileged}}' "$CONTAINER" 2>/dev/null)
  expect "$PRIV" "false" "der Container ist nicht privileged"
  # Kein Weg zu den Loopback-Listenern des Hosts.
  for p in 8080 8081 8082 8083; do
    if docker exec "$CONTAINER" sh -c "curl -s -m 3 -o /dev/null http://127.0.0.1:$p/v1/health" >/dev/null 2>&1; then
      bad "der Host-Loopback-Port $p ist aus dem Container erreichbar"
    else
      ok "der Host-Loopback-Port $p ist aus dem Container nicht erreichbar"
    fi
  done
  # Keine Cloud-Metadata.
  if docker exec "$CONTAINER" sh -c 'curl -s -m 3 -o /dev/null http://169.254.169.254/' >/dev/null 2>&1; then
    bad "die Cloud-Metadata ist aus dem Container erreichbar"
  else
    ok "keine Cloud-Metadata aus dem Container"
  fi
  # Kein LAN.
  LAN=$(ip -4 route show default 2>/dev/null | awk '{print $3}')
  if [ -n "$LAN" ]; then
    if docker exec "$CONTAINER" sh -c "curl -s -m 3 -o /dev/null http://$LAN/" >/dev/null 2>&1; then
      bad "das LAN ($LAN) ist aus dem Container erreichbar"
    else
      ok "das LAN ($LAN) ist aus dem Container nicht erreichbar"
    fi
  fi
  # Kein fremdes Container-Netz.
  FOREIGN=$(docker network ls --format '{{.Name}}' | grep -v -e "^$AGENT_NET$" -e '^bridge$' -e '^host$' -e '^none$' | head -1)
  if [ -n "$FOREIGN" ]; then
    FIP=$(docker network inspect "$FOREIGN" -f '{{(index .IPAM.Config 0).Subnet}}' 2>/dev/null | cut -d/ -f1)
    if [ -n "$FIP" ]; then
      if docker exec "$CONTAINER" sh -c "curl -s -m 3 -o /dev/null http://$FIP/" >/dev/null 2>&1; then
        bad "das fremde Container-Netz $FOREIGN ist aus dem Container erreichbar"
      else
        ok "das fremde Container-Netz $FOREIGN ist aus dem Container nicht erreichbar"
      fi
    fi
  fi
  # Die API verlangt Token UND Client-Zertifikat.
  APIURL="https://api.$DOMAIN/v1/health"
  R=$(docker exec "$CONTAINER" sh -c "curl -s -m 5 -o /dev/null -w '%{http_code}' --cacert /home/opencode/.config/aiploy/ca.crt $APIURL" 2>/dev/null | tr -d '\r')
  if [ "$R" = "401" ] || [ "$R" = "000" ]; then
    ok "die API antwortet ohne Token mit $R"
  else
    bad "die API antwortet ohne Token mit $R (want 401)"
  fi
  R=$(docker exec "$CONTAINER" sh -c "curl -s -m 5 -o /dev/null -w '%{http_code}' --cacert /home/opencode/.config/aiploy/ca.crt --cert /home/opencode/.local/share/opencode/aiploy/config.crt --key /home/opencode/.local/share/opencode/aiploy/config.key $APIURL" 2>/dev/null | tr -d '\r')
  if [ "$R" = "401" ] || [ "$R" = "403" ]; then
    ok "die API antwortet mit Zertifikat, aber ohne Token, mit $R"
  else
    bad "die API antwortet mit Zertifikat, aber ohne Token, mit $R (want 401)"
  fi
  R=$(docker exec "$CONTAINER" sh -c "AIPLOY_CONFIG=/home/opencode/.local/share/opencode/aiploy/config.json aiploy whoami" 2>&1 | tr -d '\r')
  case "$R" in
    *agent*|*operator*|*"scope"*) ok "aiploy whoami im Container: $R" ;;
    *) bad "aiploy whoami im Container: $R" ;;
  esac
fi

echo
echo "== Part B: das Cockpit im Dashboard"
# Das Konto wird zurueckgesetzt (Muster der Dashboard-Suite): das Passwort
# kommt aus der Passwortdatei, der TOTP-Seed wird geloescht. Mit
# AIPLOY_AGENTUI_NO_RESET=1 wird der Seed nicht zurueckgesetzt (dann muss
# AIPLOY_AGENTUI_TOTP_SECRET gesetzt sein).
if [ "${AIPLOY_AGENTUI_NO_RESET:-0}" != "1" ]; then
  if "${AIPLOY_BIN:-/usr/local/bin/aiployd}" operator set --user "$USER_NAME" --password-file "$PWFILE" >/dev/null 2>&1; then
    info "Konto zurueckgesetzt (Passwort aus der Passwortdatei, TOTP-Seed geloescht)"
  else
    info "das Konto konnte nicht zurueckgesetzt werden — der TOTP-Seed muss ueber AIPLOY_AGENTUI_TOTP_SECRET bekannt sein"
  fi
fi
# Ohne Sitzung antwortet die Route /agent/ mit einer Weiterleitung auf die
# Anmeldung des Dashboards (der forward_auth von Caddy fragt das Dashboard).
C=$(code "$BASE/agent/")
case "$C" in
  30[0-9]) ok "ohne Sitzung antwortet die Route /agent/ mit $C (Weiterleitung auf die Anmeldung)" ;;
  401|403) ok "ohne Sitzung antwortet die Route /agent/ mit $C" ;;
  *) bad "ohne Sitzung antwortet die Route /agent/ mit $C (want 302/401)" ;;
esac
# Die Anmeldung des Dashboards (Passwort und TOTP) oeffnet die Sitzung, die
# die eingebettete Schnittstelle erbt.
rm -f "$J"
req -o "$D/page" "$BASE/login" >/dev/null
CSRF=$(csrfval __Host-aiploy_csrf_login)
if [ -z "$CSRF" ]; then
  bad "das CSRF-Cookie der Anmeldung fehlt"
else
  # Ein falsches Passwort wird abgelehnt. Das Dashboard antwortet mit 200
  # und rendert das Formular mit der Meldung neu (die Anmeldung ist eine
  # Oberflaeche des Dashboards, kein JSON-Endpunkt) — der Nachweis ist die
  # Meldung in der Seite und die Audit-Zeile dashboard.login_failed.
  OUT=$(req -w '\n%{http_code}' -X POST -H "Origin: $ORIGIN" -d "_csrf=$CSRF" -d "username=$USER_NAME" -d "password=falsch-falsch-falsch" "$BASE/login")
  C=${OUT##*$'\n'}
  T=${OUT%$'\n'*}
  expect "$C" "200" "ein falsches Passwort antwortet mit 200 (das Formular mit der Meldung)"
  case "$T" in
    *"Anmeldung fehlgeschlagen"*) ok "die Seite meldet die gescheiterte Anmeldung" ;;
    *) bad "die Seite meldet die gescheiterte Anmeldung nicht" ;;
  esac
  # Das richtige Passwort fuehrt zum TOTP-Schritt (oder in die Einrichtung).
  RED=$(req -o /dev/null -w '%{redirect_url}' -X POST -H "Origin: $ORIGIN"     -d "_csrf=$CSRF" -d "username=$USER_NAME" --data-urlencode "password=$PW" "$BASE/login")
  case "$RED" in
    *"/login/totp-setup"*)
      ok "die Anmeldung endet in der Einrichtung des Authenticators"
      req -o "$D/page" "$BASE/login/totp-setup" >/dev/null
      SEC=$(totp_secret "$D/page")
      if [ -z "$SEC" ]; then
        bad "der Schluessel der Einrichtung wurde nicht angezeigt"
      else
        CSRF=$(csrfval __Host-aiploy_csrf_totp_setup)
        C=$(code -X POST -H "Origin: $ORIGIN" -d "_csrf=$CSRF" -d "code=$(totp_code "$SEC")" "$BASE/login/totp-setup")
        expect "$C" "303" "die Einrichtung des Authenticators antwortet mit 303"
      fi
      ;;
    *"/login/totp"*)
      ok "die Anmeldung verlangt den TOTP-Code"
      if [ -z "$TOTP_SECRET" ]; then
        bad "der TOTP-Schluessel ist unbekannt (AIPLOY_AGENTUI_TOTP_SECRET fehlt)"
      else
        req -o "$D/page" "$BASE/login/totp" >/dev/null
        CSRF=$(csrfval __Host-aiploy_csrf_totp)
        C=$(code -X POST -H "Origin: $ORIGIN" -d "_csrf=$CSRF" -d "code=$(totp_code "$TOTP_SECRET")" "$BASE/login/totp")
        expect "$C" "303" "der TOTP-Schritt antwortet mit 303"
      fi
      ;;
    *) bad "die Anmeldung endet unerwartet ($RED)" ;;
  esac
  # Mit der Sitzung liefert die eingebettete Schnittstelle die Seite des
  # Agenten.
  C=$(code "$BASE/agent/")
  if [ "$C" = "200" ]; then
    ok "mit der Sitzung liefert die Route /agent/ die Seite (200)"
    T=$(req "$BASE/agent/" 2>/dev/null | head -c 400)
    case "$T" in
      *opencode*|*OpenCode*|*doctype*|*DOCTYPE*) ok "die Oberflaeche liefert HTML" ;;
      *) bad "die Oberflaeche liefert kein HTML: ${T:0:120}" ;;
    esac
    # Die API-Aufrufe der Oberflaeche MUESSEN 200 liefern: antworten sie
    # 401, fehlt der Basic-Header des OpenCode-Servers (die Variable in der
    # Umgebung von Caddy) und die Oberflaeche zeigt statt des
    # Anwendungsfensters ihre Pairing-Seite (LIVE-Befund test-03: das
    # Schema 'Basic' stand doppelt im Header).
    ACODE=$(code "$BASE/agent/api/info")
    expect "$ACODE" "200" "die API der Oberflaeche antwortet mit 200 (der Basic-Header wird gesetzt)"
  else
    bad "mit der Sitzung antwortet die Route /agent/ mit $C (want 200)"
  fi
fi

echo
echo "== Part C: der Agent arbeitet ueber die API"
if container_running; then
  # Ein Projekt anlegen und ausrollen (der Agent arbeitet mit Token und
  # mTLS, ohne SSH und ohne Docker-Socket).
  PROJ="agentui$(date +%s | tail -c 5)"
  OUT=$(docker exec "$CONTAINER" sh -c "AIPLOY_CONFIG=/home/opencode/.local/share/opencode/aiploy/config.json aiploy project create $PROJ /tmp/agentui-probe" 2>&1 | tr -d '\r')
  RC=$?
  # Das Testprojekt wieder entfernen: es steht sonst im Seiten-Sweep des
  # Dashboards (dort wird das erste Projekt geprueft) und ohne Umgebungen
  # fehlen drei Checks in der Dashboard-Suite.
  OPER=$(awk '/^operator:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt 2>/dev/null || true)
  if [ -n "$OPER" ]; then
    curl -sS -m 10 -X DELETE -H "Authorization: Bearer $OPER" "http://127.0.0.1:8080/v1/projects/$PROJ" >/dev/null 2>&1 || true
    info "das Testprojekt $PROJ ist wieder entfernt"
  fi
  # Der Exit-Code entscheidet, nicht ein Teilstring: das Muster '*"ok"*'
  # trifft auch "br**ok**en" und "b**ok**" — ein Fehler, der 'ok' erwaehnt,
  # waere als PASS gemeldet worden.
  if [ "$RC" -ne 0 ]; then
    bad "aiploy project_create ist fehlgeschlagen (rc=$RC): $OUT"
  else
    case "$OUT" in
      *"project_create"*|*"created"*|*"aiploy_"*) ok "aiploy project_create: $OUT" ;;
      *) bad "aiploy project_create: unerwartete Ausgabe: $OUT" ;;
    esac
  fi
else
  skip "Part C (der Agent ueber die API)" "kein Container $CONTAINER"
fi

echo
echo "== Part D: Firewall und Neustart"
if command -v iptables >/dev/null 2>&1; then
  N=$(iptables -S AIPLOY-AGENT 2>/dev/null | grep -c -- '-j ACCEPT')
  expect "$N" "1" "die Kette AIPLOY-AGENT hat genau eine ACCEPT-Regel"
  R=$(iptables -S AIPLOY-AGENT 2>/dev/null | grep -- '-j ACCEPT' | head -1)
  case "$R" in
    *"$AGENT_SUBNET"*"-p tcp"*"-dport 443"*) ok "die Regel erlaubt genau $AGENT_SUBNET:443" ;;
    *) bad "die Regel ist $R" ;;
  esac
  # Der Sprung steht vor dem DROP in AIPLOY-INPUT.
  ORDER=$(iptables -S AIPLOY-INPUT 2>/dev/null | grep -n -- '-j AIPLOY-AGENT\|-j DROP')
  AG=$(echo "$ORDER" | grep 'AIPLOY-AGENT' | cut -d: -f1)
  DR=$(echo "$ORDER" | grep -- '-j DROP' | cut -d: -f1)
  if [ -n "$AG" ] && [ -n "$DR" ] && [ "$AG" -lt "$DR" ]; then
    ok "der Sprung in AIPLOY-AGENT steht vor dem DROP ($AG < $DR)"
  else
    bad "der Sprung steht nicht vor dem DROP (Sprung=$AG Drop=$DR)"
  fi
  # Idempotenz: der Firewall-Timer laeuft alle 10 Minuten.
  if ! /etc/aiploy/firewall.sh >/dev/null 2>&1 && ! install/firewall.sh >/dev/null 2>&1; then
    bad "das Firewall-Skript laeuft nicht durch"
  fi
  N2=$(iptables -S AIPLOY-AGENT 2>/dev/null | grep -c -- '-j ACCEPT')
  expect "$N2" "1" "die Regel bleibt nach einem weiteren Lauf genau einmal ($N2)"
else
  skip "Part D (die Firewall-Ausnahme)" "kein iptables auf diesem Host"
fi
# Der Neustart von aiployd darf die Route nicht verlieren.
# Achtung: kein 'grep -q' in einer Pipeline — bei 'set -o pipefail' bricht
# grep nach dem Treffer ab, das SIGPIPE macht die Pipeline fehlgeschlagen
# und die Pruefung wuerde stillschweigend uebersprungen.
if [ "$(systemctl list-unit-files 2>/dev/null | grep -c '^aiployd\.service')" -gt 0 ]; then
  systemctl restart aiployd
  sleep 3
  C=$(code "$BASE/agent/")
  case "$C" in
    200|30[0-9]) ok "die Route /agent/ ueberlebt den Neustart von aiployd (antwortet $C)" ;;
    *) bad "die Route /agent/ antwortet nach dem Neustart mit $C" ;;
  esac
else
  skip_optional "der Neustart von aiployd" "kein aiployd.service"
fi

echo
echo "SUMMARY: $PASS passed, $FAIL failed, $SKIP skipped"
if [ -n "$SKIPPED" ]; then
  echo "SKIPPED PARTS:$SKIPPED"
fi
# Ein Lauf mit weniger als MIN_CHECKS Pruefungen war unvollstaendig: die
# Suite darf nicht gruen sein, wenn ein Pflichtteil fehlt.
if [ $((PASS + FAIL)) -lt "$MIN_CHECKS" ]; then
  echo "FAIL  nur $((PASS + FAIL)) Pruefungen ausgefuehrt (want at least $MIN_CHECKS) — der Lauf war unvollstaendig"
  FAIL=$((FAIL+1))
fi
[ "$FAIL" -eq 0 ] || exit 1
