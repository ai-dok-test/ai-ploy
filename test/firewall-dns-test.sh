#!/usr/bin/env bash
# Hermetic test of the firewall steps of install/install-host.sh:
#
#   * /etc/aiploy/firewall.env only receives a VALIDATED IPv4 literal. A
#     missing or unusable resolver (an IPv6 resolver on an IPv6-preferring
#     host) empties the file — no stale resolver of an earlier installation
#     survives — and it never aborts the installer.
#   * a failed restart of aiploy-firewall.service aborts the installation
#     with a message that points to the journal: the rules are then not
#     applied and the operator must not read a "done".
#
# Both code blocks are extracted verbatim from install/install-host.sh (the
# marked blocks), so the test exercises the shipped code. Nothing is
# installed, no systemctl is called, no root is needed.
#
# Result: PASS/FAIL lines + summary counter, exit != 0 on FAIL.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INSTALLER="$ROOT/install/install-host.sh"

PASS=0; FAIL=0
ok(){ echo "PASS  $*"; PASS=$((PASS+1)); }
info(){ echo "   $*"; }
bad(){ echo "FAIL  $*"; FAIL=$((FAIL+1)); }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/firewall-dns-test.XXXXXX")"
cleanup(){ rm -rf "$TMP"; }
trap cleanup EXIT

CFG="$TMP/config.yaml"; ENVF="$TMP/firewall.env"
CFG_FN="$TMP/cfg_fn.sh"; ENV_FN="$TMP/env_fn.sh"; RESTART_FN="$TMP/restart_fn.sh"

[ -f "$INSTALLER" ] || { echo "FEHLER: $INSTALLER fehlt" >&2; exit 2; }

# --- extract the shipped code blocks ---------------------------------------
sed -n '/^aiploy_cfg_get() {/,/^}/p' "$INSTALLER" > "$CFG_FN"
sed -n '/# aiploy-firewall-env-begin/,/# aiploy-firewall-env-end/p' "$INSTALLER" > "$ENV_FN"
sed -n '/# aiploy-firewall-restart-begin/,/# aiploy-firewall-restart-end/p' "$INSTALLER" > "$RESTART_FN"

if [ ! -s "$CFG_FN" ] || [ ! -s "$ENV_FN" ] || [ ! -s "$RESTART_FN" ]; then
  bad "die markierten Bloecke wurden nicht gefunden in $INSTALLER (der Installer muss sie anbieten)"
  echo
  echo "FIREWALL-DNS-TEST: $PASS passed, $FAIL failed"
  exit 1
fi

# --- helpers ---------------------------------------------------------------
ENV_RC=0; ENV_OUT=""
RESTART_RC=0; RESTART_OUT=""

# write_env VALUE [OLD_CONTENT] — VALUE is the dns_addr of the configuration
# ("" = a configuration without a resolver). OLD_CONTENT is a firewall.env of
# an earlier installation (a stale resolver).
write_env(){
  local value="$1" old="${2:-}"
  printf 'domain: test.lan\ndns_addr: %s\n' "$value" > "$CFG"
  if [ -n "$old" ]; then printf '%s\n' "$old" > "$ENVF"; else rm -f "$ENVF"; fi
  AIPLOY_TEST_FIREWALL_CFG="$CFG" AIPLOY_TEST_FIREWALL_ENV="$ENVF" bash -c '
    set -euo pipefail
    info(){ printf "   %s\n" "$*"; }
    . "$1"
    . "$2"
    write_firewall_env
  ' _ "$CFG_FN" "$ENV_FN" > "$TMP/env.out" 2>&1
  ENV_RC=$?
  ENV_OUT="$(cat "$TMP/env.out")"
  return 0
}

# restart_firewall RC — runs the restart block with a fake systemctl that
# answers with RC.
restart_firewall(){
  FAKE_SYSTEMD_RC="$1" bash -c '
    set -euo pipefail
    systemctl(){ return "${FAKE_SYSTEMD_RC:-0}"; }
    info(){ printf "   %s\n" "$*"; }
    die(){ printf "DIE: %s\n" "$*" >&2; exit 1; }
    . "$2"
  ' _ "$1" "$RESTART_FN" > "$TMP/restart.out" 2>&1
  RESTART_RC=$?
  RESTART_OUT="$(cat "$TMP/restart.out")"
  return 0
}

echo "== firewall.env: ein gueltiger IPv4-Resolver"
write_env "1.1.1.1"
if [ "$ENV_RC" -eq 0 ]; then
  ok "write_firewall_env beendet sich ohne Fehler (rc=0)"
else
  bad "write_firewall_env bricht ab: rc=$ENV_RC $ENV_OUT"
fi
if [ "$(cat "$ENVF")" = "AIPLOY_DNS_ADDR=1.1.1.1" ]; then
  ok "firewall.env enthaelt AIPLOY_DNS_ADDR=1.1.1.1"
else
  bad "firewall.env ist falsch: $(cat "$ENVF")"
fi
if printf '%s' "$ENV_OUT" | grep -q "1.1.1.1"; then
  ok "der verwendete Resolver wird im Log genannt"
else
  bad "der verwendete Resolver wird nicht genannt: $ENV_OUT"
fi

echo "== firewall.env: ein IPv6-Resolver"
write_env "fe80::1" "AIPLOY_DNS_ADDR=9.9.9.9"
if [ "$ENV_RC" -eq 0 ]; then
  ok "write_firewall_env beendet sich ohne Fehler (rc=0)"
else
  bad "write_firewall_env bricht ab (der Installer waere abgebrochen): rc=$ENV_RC $ENV_OUT"
fi
if [ ! -s "$ENVF" ]; then
  ok "firewall.env bleibt leer (kein Resolver fuer die IPv4-Regeln)"
else
  bad "firewall.env enthaelt einen unbrauchbaren Resolver: $(cat "$ENVF")"
fi
if ! grep -q "9.9.9.9" "$ENVF" 2>/dev/null; then
  ok "der alte Resolver aus der frueheren Installation ist weg"
else
  bad "der alte Resolver ist noch in firewall.env: $(cat "$ENVF")"
fi
if printf '%s' "$ENV_OUT" | grep -q "fe80::1"; then
  ok "der unbrauchbare Resolver wird im Log genannt"
else
  bad "der unbrauchbare Resolver wird nicht genannt: $ENV_OUT"
fi

echo "== firewall.env: kein Resolver in der Konfiguration"
write_env "" "AIPLOY_DNS_ADDR=9.9.9.9"
if [ "$ENV_RC" -eq 0 ]; then
  ok "write_firewall_env beendet sich ohne Fehler (rc=0)"
else
  bad "write_firewall_env bricht ab: rc=$ENV_RC $ENV_OUT"
fi
if [ ! -s "$ENVF" ]; then
  ok "firewall.env bleibt leer"
else
  bad "firewall.env ist nicht leer: $(cat "$ENVF")"
fi

echo "== firewall.env: keine Konfiguration"
rm -f "$CFG"
AIPLOY_TEST_FIREWALL_CFG="$CFG" AIPLOY_TEST_FIREWALL_ENV="$ENVF" bash -c '
  set -euo pipefail
  info(){ printf "   %s\n" "$*"; }
  . "$1"
  . "$2"
  write_firewall_env
' _ "$CFG_FN" "$ENV_FN" > "$TMP/env.out" 2>&1
ENV_RC=$?
ENV_OUT="$(cat "$TMP/env.out")"
if [ "$ENV_RC" -eq 0 ]; then
  ok "write_firewall_env beendet sich ohne Fehler (rc=0)"
else
  bad "write_firewall_env bricht ab: rc=$ENV_RC $ENV_OUT"
fi
if [ ! -s "$ENVF" ]; then
  ok "firewall.env bleibt leer"
else
  bad "firewall.env ist nicht leer: $(cat "$ENVF")"
fi

echo "== firewall.env: eine kaputte Adresse"
for bad_addr in "999.1.1.1" "1.2.3" "10.0.0.0/8" "dns.example.com" "01.2.3.4"; do
  write_env "$bad_addr"
  if [ "$ENV_RC" -eq 0 ] && [ ! -s "$ENVF" ]; then
    ok "'$bad_addr' wird nicht als Resolver geschrieben (kein Abbruch)"
  else
    bad "'$bad_addr' wird geschrieben oder bricht ab: rc=$ENV_RC $(cat "$ENVF")"
  fi
done

echo "== firewall.env: die alte Zeile ist nicht mehr im Installer"
if grep -q 'DNS_NOW=\$(awk' "$INSTALLER"; then
  bad "die alte ungepruefte Kopie steht noch im Installer"
else
  ok "die alte ungepruefte Kopie ist entfernt"
fi

echo "== Neustart der Firewall-Einheit: Erfolg"
restart_firewall 0
if [ "$RESTART_RC" -eq 0 ]; then
  ok "der Neustart wird als Erfolg behandelt (rc=0)"
else
  bad "der Neustart wird als Fehler behandelt: rc=$RESTART_RC $RESTART_OUT"
fi
if printf '%s' "$RESTART_OUT" | grep -q "firewall rules applied"; then
  ok "der Erfolg wird gemeldet"
else
  bad "der Erfolg wird nicht gemeldet: $RESTART_OUT"
fi

echo "== Neustart der Firewall-Einheit: Fehler"
restart_firewall 1
if [ "$RESTART_RC" -ne 0 ]; then
  ok "der Installer bricht bei der fehlgeschlagenen Einheit ab (rc=$RESTART_RC)"
else
  bad "der Installer meldet Erfolg, obwohl die Einheit fehlschlug: $RESTART_OUT"
fi
if printf '%s' "$RESTART_OUT" | grep -q "journalctl -u aiploy-firewall"; then
  ok "die Meldung zeigt auf das Journal der Einheit"
else
  bad "die Meldung zeigt nicht auf das Journal: $RESTART_OUT"
fi
if grep -q 'systemctl restart aiploy-firewall.service 2>/dev/null || true' "$INSTALLER"; then
  bad "der Fehler des Neustarts wird noch geschluckt"
else
  ok "der Fehler des Neustarts wird nicht mehr geschluckt"
fi

echo
echo "FIREWALL-DNS-TEST: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
