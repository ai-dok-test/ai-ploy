#!/usr/bin/env bash
# Guarded switch drill (phase D, OPS-11; spec 07 §4.1.2). Runs on the hosting
# host as root, against the live platform:
#
#   (a) a switch that must fail (tls_mode acme on a LAN host) reverts by
#       itself at the deadline; the Caddyfile is never written while the
#       switch is pending; a confirmation without the generation marker
#       (Caddy was restarted and runs the file) does not count;
#   (b) a switch that succeeds (the enrollment CIDR list) is confirmed
#       through the switched configuration — the marker Caddy stamps on the
#       API site, sent by nobody by hand;
#   (c) a leftover pending switch at daemon start is discarded.
#
# Every HTTPS call through Caddy needs a client certificate of the platform
# (AIPLOY_CLIENT_CERT/AIPLOY_CLIENT_KEY, as in full-function.sh).
# Result: PASS/FAIL lines and a summary; exit != 0 on FAIL.
set -uo pipefail
API=http://127.0.0.1:8080/v1
DOMAIN=$(awk -F': ' '/^domain:/{print $2}' /etc/aiploy/config.yaml)
CA_DIR=$(awk -F': ' '/^ca_dir:/{print $2}' /etc/aiploy/config.yaml)
ROOT="$CA_DIR/root.crt"
CF=${CADDYFILE:-/var/lib/aiploy/caddy/Caddyfile}
OPER=$(awk '/^operator:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt)
CERT=${AIPLOY_CLIENT_CERT:-}; KEY=${AIPLOY_CLIENT_KEY:-}
EXTRA_CIDR=192.168.50.0/24
PASS=0; FAIL=0
ok(){ echo "PASS  $*"; PASS=$((PASS+1)); }
bad(){ echo "FAIL  $*"; FAIL=$((FAIL+1)); }
info(){ echo "   $*"; }
expect(){ [ "$1" = "$2" ] && ok "$3" || bad "$3 (got $1, want $2)"; }

api(){ curl -sS -H "Authorization: Bearer $OPER" -H 'Content-Type: application/json' "$@"; }
api_code(){ curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $OPER" -H 'Content-Type: application/json' "$@"; }
# Through Caddy with the platform root and a client certificate bound to
# the operator token: nobody sets the generation header here — Caddy
# stamps it.
via_caddy(){ curl -sS --cacert "$ROOT" --cert "$CERT" --key "$KEY" --max-time 15 \
  --resolve "api.$DOMAIN:443:127.0.0.1" -H "Authorization: Bearer $OPER" "$@"; }
# via_caddy_code gives the HTTP status AND the exit code of curl back
# ("<code> <rc>"): the status "000" alone does not prove that the platform
# is unreachable — a certificate problem (curl 60) or an unresolvable name
# (6) looks the same, and the check would pass for the wrong reason.
via_caddy_code(){ local rc=0 code; code=$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$ROOT" --cert "$CERT" --key "$KEY" --max-time 15 \
  --resolve "api.$DOMAIN:443:127.0.0.1" -H "Authorization: Bearer $OPER" "$@") || rc=$?; echo "$code $rc"; }
setting(){ api "$API/settings" | python3 -c "import json,sys; s=[x for x in json.load(sys.stdin)['settings'] if x['key']=='$1']; print(s[0]['value'], s[0]['source'])"; }
pending_gen(){ api "$API/settings/pending" | python3 -c "import json,sys; p=json.load(sys.stdin).get('pending'); print(p['generation'] if p else '')"; }
# The audits of the switch live in the audit table (not in the journal):
# audit_has checks that the action was audited within the last N minutes.
audit_has(){ api "$API/audit?action=$1&limit=5" | python3 -c "
import json,sys,datetime
window=int('$2'.rstrip('m'))
now=datetime.datetime.now(datetime.timezone.utc)
rows=json.load(sys.stdin).get('audit',[])
for a in rows:
    ts=datetime.datetime.fromisoformat(a['ts'].replace('Z','+00:00'))
    if (now-ts).total_seconds() <= window*60:
        sys.exit(0)
sys.exit(1)"; }

[ -n "$CERT" ] && [ -n "$KEY" ] || { echo "AIPLOY_CLIENT_CERT and AIPLOY_CLIENT_KEY are required (the drill confirms through Caddy)"; exit 2; }
H0=$(sha256sum "$CF" | cut -c1-16)
echo "== Preconditions"
[ -z "$(pending_gen)" ] && ok "no switch pending" || { bad "a switch is already pending"; exit 1; }
read -r C RC <<< "$(via_caddy_code "https://api.$DOMAIN/v1/ping")"; expect "$C" 200 "API reachable through Caddy before the drill (curl rc=$RC)"
read -r CUR_CIDR CUR_SRC < <(setting mtls_enroll_cidrs)
info "current mtls_enroll_cidrs: $CUR_CIDR ($CUR_SRC)"
NEW_CIDR="$CUR_CIDR,$EXTRA_CIDR"

echo "== Preconditions of the switch"
C=$(api_code -X PUT -d '{"settings":{"exposure":"public"},"confirm_seconds":60}' "$API/settings/proxy")
expect "$C" 400 "exposure public with tls internal refused (400 invalid_setting)"
C=$(api_code -X PUT -d '{"settings":{"monitor_interval_sec":10},"confirm_seconds":60}' "$API/settings/proxy")
expect "$C" 403 "runtime key in the guarded switch refused (403 setting_readonly)"
C=$(api_code -X PUT -d '{"settings":{"acme_email":"ops@example.invalid"},"confirm_seconds":5}' "$API/settings/proxy")
expect "$C" 400 "confirm_seconds below 30 refused (400)"
C=$(api_code -X PUT -d '{"settings":{"tls_mode":"internal"},"confirm_seconds":60}' "$API/settings/proxy")
expect "$C" 400 "a switch that changes nothing refused (400)"

echo "== (a) a switch that must fail: tls_mode acme on a LAN host, 60 s to confirm"
RESP=$(api -X PUT -d '{"settings":{"tls_mode":"acme","acme_email":"ops@'"$DOMAIN"'"},"confirm_seconds":60}' -w ' %{http_code}' "$API/settings/proxy")
CODE=${RESP##* }; GEN=$(printf '%s' "${RESP% *}" | python3 -c "import json,sys; print(json.load(sys.stdin).get('pending',{}).get('generation',''))" 2>/dev/null)
expect "$CODE" 202 "switch accepted (202, pending)"
[ -n "$GEN" ] && ok "pending carries a generation (${GEN:0:8}…)" || bad "no generation in the answer"
sleep 2
[ "$(sha256sum "$CF" | cut -c1-16)" = "$H0" ] && ok "Caddyfile not written while pending" || bad "Caddyfile changed during a pending switch"
P=$(pending_gen); [ "$P" = "$GEN" ] && ok "GET /settings/pending shows the switch" || bad "pending = '$P', want the generation"
audit_has settings.proxy_pending 2m && ok "audit settings.proxy_pending" || bad "settings.proxy_pending not audited"
# Die Plattform muss unter der gewechselten Konfiguration nicht antworten.
# Der Fehler muss ein Verbindungs-/TLS-Fehler sein (7 = keine Verbindung,
# 28 = Zeitueberschreitung, 35 = TLS-Fehler, 52 = leere Antwort) — ein
# Zertifikatsproblem (60) waere ein Fehler des Tests, nicht der Schalter.
read -r C RC <<< "$(via_caddy_code "https://api.$DOMAIN/v1/ping")"
case "$RC" in
  7|28|35|52) [ "$C" = "000" ] && ok "platform unreachable through the switched configuration (as expected, curl rc=$RC)" || bad "the platform answered ($C) although the switch is pending" ;;
  60) bad "the client certificate was rejected (curl rc=60) — the check would pass for the wrong reason" ;;
  *) bad "unexpected curl result (code=$C rc=$RC) — the platform could not be tested" ;;
esac
C=$(api_code -X POST "$API/settings/pending/confirm"); expect "$C" 409 "confirm without the generation marker does not count (409)"
audit_has settings.pending_reloaded 2m && ok "audit settings.pending_reloaded (marker-less confirm)" || bad "settings.pending_reloaded not audited"
info "waiting for the deadline (60 s) …"
sleep 63
audit_has settings.reverted 2m && ok "audit settings.reverted (timer)" || bad "settings.reverted not audited at the deadline"
[ -z "$(pending_gen)" ] && ok "nothing pending after the revert" || bad "still pending after the deadline"
read -r C RC <<< "$(via_caddy_code "https://api.$DOMAIN/v1/ping")"; expect "$C" 200 "API reachable again after the revert (curl rc=$RC)"
[ "$(sha256sum "$CF" | cut -c1-16)" = "$H0" ] && ok "Caddyfile byte-identical over the whole failed switch" || bad "Caddyfile changed"

echo "== (b) a switch that succeeds: enrollment CIDR list, with a Caddy restart in between"
RESP=$(api -X PUT -d '{"settings":{"mtls_enroll_cidrs":"'"$NEW_CIDR"'"},"confirm_seconds":120}' -w ' %{http_code}' "$API/settings/proxy")
CODE=${RESP##* }; GEN=$(printf '%s' "${RESP% *}" | python3 -c "import json,sys; print(json.load(sys.stdin).get('pending',{}).get('generation',''))" 2>/dev/null)
expect "$CODE" 202 "switch accepted (202, pending)"
C=$(api_code -X PUT -d '{"settings":{"acme_email":"x@'"$DOMAIN"'"},"confirm_seconds":120}' "$API/settings/proxy")
expect "$C" 409 "a second switch while one is pending refused (409 pending_settings)"
read -r V S < <(setting mtls_enroll_cidrs); [ "$V" = "$CUR_CIDR" ] && ok "handlers keep the confirmed value while pending ($V)" || bad "confirmed value changed while pending ($V)"
systemctl restart caddy
for _ in $(seq 1 50); do [ -S /run/caddy/admin.sock ] && break; sleep 0.2; done; sleep 1
info "Caddy restarted: it runs the file (the previous configuration)"
read -r C RC <<< "$(via_caddy_code -X POST "https://api.$DOMAIN/v1/settings/pending/confirm")"
expect "$C" 409 "confirmation after a Caddy restart does not count (409, marker missing)"
sleep 2
read -r C RC <<< "$(via_caddy_code -X POST "https://api.$DOMAIN/v1/settings/pending/confirm")"
expect "$C" 200 "second confirmation through the re-loaded switched configuration (200)"
audit_has settings.confirmed 2m && ok "audit settings.confirmed" || bad "settings.confirmed not audited"
read -r V S < <(setting mtls_enroll_cidrs)
[ "$V" = "$NEW_CIDR" ] && ok "setting now $V" || bad "setting = '$V', want '$NEW_CIDR'"
[ "$S" = database ] && ok "source of the switched setting: database" || bad "source = $S, want database"
grep -q "$EXTRA_CIDR" "$CF" && ok "Caddyfile carries the confirmed value" || bad "Caddyfile lacks the confirmed value"
grep -q "header_up -X-Aiploy-Proxy-Generation" "$CF" && ! grep -qE 'X-Aiploy-Proxy-Generation "?[0-9a-f]{8}' "$CF" && ok "Caddyfile has no generation marker (only the deletion rule)" || bad "generation marker persisted in the Caddyfile"
[ -z "$(pending_gen)" ] && ok "nothing pending after the confirmation" || bad "still pending after the confirmation"

echo "== (b2) back to the original value"
RESP=$(api -X PUT -d '{"settings":{"mtls_enroll_cidrs":"'"$CUR_CIDR"'"},"confirm_seconds":120}' -w ' %{http_code}' "$API/settings/proxy")
CODE=${RESP##* }; expect "$CODE" 202 "switch back accepted"
sleep 1
read -r C RC <<< "$(via_caddy_code -X POST "https://api.$DOMAIN/v1/settings/pending/confirm")"; expect "$C" 200 "switch back confirmed"
read -r V S < <(setting mtls_enroll_cidrs); [ "$V" = "$CUR_CIDR" ] && ok "mtls_enroll_cidrs back to $V (source $S)" || bad "mtls_enroll_cidrs = '$V'"

echo "== (c) a leftover pending switch at daemon start"
RESP=$(api -X PUT -d '{"settings":{"mtls_enroll_cidrs":"'"$NEW_CIDR"'"},"confirm_seconds":300}' -w ' %{http_code}' "$API/settings/proxy")
CODE=${RESP##* }; expect "$CODE" 202 "switch accepted, never confirmed"
systemctl restart aiployd
for _ in $(seq 1 60); do C=$(curl -s -o /dev/null -w '%{http_code}' "$API/ping" 2>/dev/null); [ "$C" = 200 ] && break; sleep 1; done
sleep 2
audit_has settings.reverted 2m && ok "audit settings.reverted at daemon start" || bad "settings.reverted not audited at daemon start"
[ -z "$(pending_gen)" ] && ok "nothing pending after the daemon restart" || bad "pending adopted or kept at daemon start"
read -r V S < <(setting mtls_enroll_cidrs); [ "$V" = "$CUR_CIDR" ] && ok "confirmed value intact ($V)" || bad "value after restart = '$V'"
grep -q "$EXTRA_CIDR" "$CF" && bad "the file carries the never confirmed value" || ok "Caddyfile carries the confirmed configuration only"
read -r C RC <<< "$(via_caddy_code "https://api.$DOMAIN/v1/ping")"; expect "$C" 200 "API reachable after the daemon restart (curl rc=$RC)"

echo
echo "GUARDED-SWITCH: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
