#!/usr/bin/env bash
# Browser-certificate end-to-end test (OPS-14): the platform issues the
# operator's browser certificate itself and hands it out as a ready PKCS#12
# file; the installer/dashboard print a one-time enrollment token for the
# first device, served by the enroll host. Runs on the hosting host as root,
# through Caddy with the host's own client certificate
# (AIPLOY_CLIENT_CERT/AIPLOY_CLIENT_KEY, as in full-function.sh).
#
#   1. GET /v1/mtls/browser-certs: operator 200 with token_id, agent 403.
#   2. POST /v1/mtls/browser-enroll-tokens → 201, token enr_….
#   3. https://enroll.<domain>/: 200, CSP frame-ancestors 'none', the three
#      steps' URLs (root.cer, enroll host, dashboard).
#   4. POST /browser-enroll (enroll_token, label, password) → 200
#      application/x-pkcs12, disposition aiploy-browser-e2e-laptop-<date>.p12;
#      the bundle carries MAC: sha1 + pbeWithSHA1And3-KeyTripleDES-CBC and the
#      key/certificate extract into a 0600 directory.
#   5. The same token again → 401; a short password → 400.
#   6. The certificate opens the dashboard site; the host's own client
#      certificate also does; without any certificate the TLS handshake fails.
#   7. Binding: the browser certificate does not authorize a foreign token on
#      the API (401); the certificate appears in the list with its label.
#   8. Dashboard path (session): POST /hosts/local/mtls/browser-cert streams
#      a parseable .p12; both certificates are revoked over the API and the
#      list shows them revoked.
# Result: PASS/FAIL lines and a summary; exit != 0 on FAIL.
set -uo pipefail
DOMAIN=$(awk -F': ' '/^domain:/{print $2}' /etc/aiploy/config.yaml)
CA_DIR=$(awk -F': ' '/^ca_dir:/{print $2}' /etc/aiploy/config.yaml)
ROOT="$CA_DIR/root.crt"
ENROLL="https://enroll.$DOMAIN"
DASH="https://ai-ploy.$DOMAIN"
API_SITE="https://api.$DOMAIN"
API=http://127.0.0.1:8080/v1
OPER=$(awk '/^operator:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt)
AGENT=$(awk '/^agent:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt)
CERT=${AIPLOY_CLIENT_CERT:-}; KEY=${AIPLOY_CLIENT_KEY:-}
PWFILE=${AIPLOY_DASHBOARD_PASSWORD_FILE:-}
USER_NAME=${AIPLOY_DASHBOARD_USER:-admin}
TODAY=$(date -u +%Y%m%d)
PASS=0; FAIL=0
ok(){ echo "PASS  $*"; PASS=$((PASS+1)); }
bad(){ echo "FAIL  $*"; FAIL=$((FAIL+1)); }
info(){ echo "   $*"; }
expect(){ [ "$1" = "$2" ] && ok "$3" || bad "$3 (got $1, want $2)"; }

[ -n "$DOMAIN" ] || { echo "no domain in /etc/aiploy/config.yaml"; exit 2; }
[ -f "$ROOT" ] || { echo "root certificate not found: $ROOT"; exit 2; }
[ -n "$OPER" ] || { echo "no operator bootstrap token"; exit 2; }
[ -n "$AGENT" ] || { echo "no agent bootstrap token"; exit 2; }
command -v openssl >/dev/null || { echo "openssl is required"; exit 2; }
[ -n "$CERT" ] && [ -n "$KEY" ] || { echo "AIPLOY_CLIENT_CERT/AIPLOY_CLIENT_KEY are required"; exit 2; }
[ -n "$PWFILE" ] && [ -f "$PWFILE" ] || { echo "AIPLOY_DASHBOARD_PASSWORD_FILE (0600) is required"; exit 2; }
D=$(mktemp -d); chmod 700 "$D"; J=$(mktemp)
trap 'rm -rf "$D" "$J"' EXIT
# Caddy serves all platform vhosts on 443; the enroll host is reachable
# without a client certificate (it hands out the FIRST one), restricted to
# the enrollment CIDRs — try loopback first, then the host address.
HOSTIP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
enroll_url(){ # path -> prints the base URL that answers (loopback first)
  for ip in 127.0.0.1 "$HOSTIP"; do
    [ -n "$ip" ] || continue
    if curl -fsS -o /dev/null --cacert "$ROOT" --resolve "enroll.$DOMAIN:443:$ip" --max-time 10 "$ENROLL/" 2>/dev/null; then
      echo "enroll.$DOMAIN:443:$ip"; return 0
    fi
  done
  echo "enroll.$DOMAIN:443:127.0.0.1"
}
RESOLVE_ENROLL=$(enroll_url)
info "enroll host via --resolve $RESOLVE_ENROLL"

echo "== 1. Liste der Browser-Zertifikate (Operator 200, Agent 403)"
C=$(curl -sS -H "Authorization: Bearer $OPER" -w '\n%{http_code}' "$API/mtls/browser-certs" | tail -1)
expect "$C" 200 "operator reads the browser certificate list (loopback)"
TOKEN_ID=$(curl -sS -H "Authorization: Bearer $OPER" "$API/mtls/browser-certs" | python3 -c "import json,sys; print(json.load(sys.stdin).get('token_id',''))")
[ -n "$TOKEN_ID" ] && ok "token_id is set ($TOKEN_ID)" || bad "token_id missing"
C=$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $AGENT" "$API/mtls/browser-certs")
expect "$C" 403 "agent is refused on the browser certificate list"

echo "== 2. Einrichtungs-Token über die Loopback-API"
ENROLL_OUT=$(curl -sS -X POST -H "Authorization: Bearer $OPER" -H 'Content-Type: application/json' \
  -d '{"ttl_minutes": 60}' "$API/mtls/browser-enroll-tokens")
TOKEN=$(printf '%s' "$ENROLL_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin).get('token',''))" 2>/dev/null)
case "$TOKEN" in
  enr_*) ok "enrollment token minted ($TOKEN)" ;;
  *) bad "no enr_ token in the answer: $(printf '%s' "$ENROLL_OUT" | head -c 120)" ;;
esac

echo "== 3. Enroll-Seite (drei Schritte, CSP)"
C=$(curl -sS -D "$D/enroll-h" -o "$D/enroll-page" -w '%{http_code}' --cacert "$ROOT" \
  --resolve "$RESOLVE_ENROLL" --max-time 15 "$ENROLL/")
expect "$C" 200 "enroll page answers 200"
grep -qi '^content-security-policy:' "$D/enroll-h" \
  && grep -qi "frame-ancestors 'none'" "$D/enroll-h" \
  && ok "CSP header carries frame-ancestors 'none'" \
  || bad "CSP header without frame-ancestors 'none'"
for want in "http://ca.$DOMAIN/root.cer" "https://enroll.$DOMAIN/" "https://ai-ploy.$DOMAIN/"; do
  grep -q "$want" "$D/enroll-page" && ok "page names $want" || bad "page misses $want"
done

echo "== 4. PKCS#12 über die Enroll-Seite"
PW="e2e-browser-import-pw-1"
C=$(curl -sS -D "$D/enroll-post-h" -o "$D/e2e-laptop.p12" -w '%{http_code}' --cacert "$ROOT" \
  --resolve "$RESOLVE_ENROLL" --max-time 20 \
  --data-urlencode "enroll_token=$TOKEN" --data-urlencode "label=e2e-laptop" \
  --data-urlencode "password=$PW" "$ENROLL/browser-enroll")
expect "$C" 200 "enroll form answers 200"
grep -qi '^content-type: application/x-pkcs12' "$D/enroll-post-h" && ok "Content-Type application/x-pkcs12" || bad "wrong Content-Type"
grep -qi "^content-disposition: attachment; filename=\"aiploy-browser-e2e-laptop-$TODAY.p12\"" "$D/enroll-post-h" \
  && ok "disposition names aiploy-browser-e2e-laptop-$TODAY.p12" \
  || bad "disposition wrong: $(grep -i '^content-disposition' "$D/enroll-post-h" | head -1)"
INFO=$(openssl pkcs12 -info -in "$D/e2e-laptop.p12" -passin "pass:$PW" -nokeys -nocerts 2>&1)
printf '%s' "$INFO" | grep -q "MAC: sha1" && ok "bundle MAC is sha1" || bad "bundle MAC is not sha1"
printf '%s' "$INFO" | grep -q "pbeWithSHA1And3-KeyTripleDES-CBC" && ok "bundle uses PBE-SHA1-3DES" || bad "bundle does not use PBE-SHA1-3DES"
openssl pkcs12 -in "$D/e2e-laptop.p12" -nocerts -nodes -passin "pass:$PW" -out "$D/e2e.key.pem" 2>/dev/null \
  && openssl pkcs12 -in "$D/e2e-laptop.p12" -clcerts -nokeys -passin "pass:$PW" -out "$D/e2e.crt.pem" 2>/dev/null \
  && [ -s "$D/e2e.key.pem" ] && [ -s "$D/e2e.crt.pem" ] \
  && chmod 600 "$D/e2e.key.pem" "$D/e2e.crt.pem" \
  && ok "key and certificate extracted (0600)" \
  || bad "the bundle did not open with the password"
openssl x509 -in "$D/e2e.crt.pem" -noout -subject >/dev/null 2>&1 && ok "extracted certificate parses" || bad "extracted certificate does not parse"

echo "== 5. Token einmalig, Passwort-Regel"
C=$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$ROOT" --resolve "$RESOLVE_ENROLL" --max-time 20 \
  --data-urlencode "enroll_token=$TOKEN" --data-urlencode "label=e2e-laptop" \
  --data-urlencode "password=$PW" "$ENROLL/browser-enroll")
expect "$C" 401 "the same token is refused (401)"
TOK2=$(curl -sS -X POST -H "Authorization: Bearer $OPER" -H 'Content-Type: application/json' \
  -d '{"ttl_minutes": 60}' "$API/mtls/browser-enroll-tokens" | python3 -c "import json,sys; print(json.load(sys.stdin).get('token',''))")
case "$TOK2" in enr_*) ok "second token minted" ;; *) bad "second token missing" ;; esac
C=$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$ROOT" --resolve "$RESOLVE_ENROLL" --max-time 20 \
  --data-urlencode "enroll_token=$TOK2" --data-urlencode "label=e2e-laptop" \
  --data-urlencode "password=abc" "$ENROLL/browser-enroll")
expect "$C" 400 "a short password is refused (400)"

echo "== 6. Das Zertifikat öffnet die Dashboard-Site"
C=$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$ROOT" --cert "$D/e2e.crt.pem" --key "$D/e2e.key.pem" \
  --resolve "ai-ploy.$DOMAIN:443:127.0.0.1" --max-time 15 "$DASH/login")
expect "$C" 200 "dashboard login page with the browser certificate"
C=$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$ROOT" --cert "$CERT" --key "$KEY" \
  --resolve "ai-ploy.$DOMAIN:443:127.0.0.1" --max-time 15 "$DASH/login")
expect "$C" 200 "dashboard login page with the host's own client certificate"
RC=0
curl -sS -o /dev/null --cacert "$ROOT" --resolve "ai-ploy.$DOMAIN:443:127.0.0.1" --max-time 15 "$DASH/login" 2>/dev/null || RC=$?
[ "$RC" != 0 ] && ok "without a client certificate the TLS handshake fails (curl exit $RC)" || bad "the dashboard site answered without any client certificate"

echo "== 7. Bindung an das Token „browser“"
C=$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$ROOT" --cert "$D/e2e.crt.pem" --key "$D/e2e.key.pem" \
  -H "Authorization: Bearer $OPER" --resolve "api.$DOMAIN:443:127.0.0.1" --max-time 15 "$API_SITE/v1/whoami")
expect "$C" 401 "the browser certificate does not authorize the operator token on the API"
LIST=$(curl -sS -H "Authorization: Bearer $OPER" "$API/mtls/browser-certs")
printf '%s' "$LIST" | python3 -c "
import json,sys
d=json.load(sys.stdin)
rows=[c for c in d['certificates'] if c['label']=='e2e-laptop' and not c['revoked_at']]
sys.exit(0 if rows else 1)" \
  && ok "the new certificate appears in the list with the label e2e-laptop" \
  || bad "the label e2e-laptop is missing from the list"
E2E_SERIAL=$(printf '%s' "$LIST" | python3 -c "
import json,sys
d=json.load(sys.stdin)
rows=[c['serial'] for c in d['certificates'] if c['label']=='e2e-laptop' and not c['revoked_at']]
print(rows[0] if rows else '')")

echo "== 8. Dashboard-Weg (Sitzung) und Widerruf"
# A self-contained browser: cookies in $J, no redirect following.
req(){ curl -sS --cacert "$ROOT" --cert "$CERT" --key "$KEY" --max-time 20 \
  --resolve "ai-ploy.$DOMAIN:443:127.0.0.1" -b "$J" -c "$J" "$@"; }
csrf(){
  if [ -f "$D/page" ] && grep -q 'name="_csrf"' "$D/page"; then
    sed -n 's/.*name="_csrf" value="\([^"]*\)".*/\1/p' "$D/page" | head -1
  else
    awk '$6=="__Host-aiploy_csrf"{print $7}' "$J"
  fi
}
login(){
  req -o /dev/null "$DASH/login"
  : > "$D/page"
  local c; c=$(awk '$6=="__Host-aiploy_csrf"{print $7}' "$J")
  req -o "$D/page" -w '%{http_code} %{redirect_url}' -X POST -H "Origin: $DASH" \
    --data-urlencode "_csrf=$c" --data-urlencode "username=$USER_NAME" \
    --data-urlencode "password=$(cat "$PWFILE")" "$DASH/login"
}
logout(){
  req -o "$D/page" -w '%{http_code}' "$DASH/account" >/dev/null
  req -o /dev/null -X POST -H "Origin: $DASH" --data-urlencode "_csrf=$(csrf)" "$DASH/logout" >/dev/null
  : > "$D/page"
}
LC=$(login)
case "$LC" in "303 "*) ok "dashboard session established" ;; *) bad "login failed: $LC" ;; esac
# The session's CSRF token comes from a rendered page (the pre-session
# cookie is gone after the login).
req -o "$D/page" -w '' "$DASH/hosts/local/mtls"
DASH_PW="e2e-dashboard-import-pw-2"
DC=$(req -D "$D/dash-h" -o "$D/browser-e2e.p12" -w '%{http_code}' -X POST -H "Origin: $DASH" \
  --data-urlencode "_csrf=$(csrf)" --data-urlencode "label=browser-e2e" \
  --data-urlencode "password=$DASH_PW" "$DASH/hosts/local/mtls/browser-cert")
expect "$DC" 201 "dashboard create form answers 201 with the bundle"
grep -qi '^content-type: application/x-pkcs12' "$D/dash-h" && ok "dashboard download carries application/x-pkcs12" || bad "dashboard download Content-Type wrong"
openssl pkcs12 -info -in "$D/browser-e2e.p12" -passin "pass:$DASH_PW" -nokeys -nocerts >/dev/null 2>&1 \
  && ok "the dashboard .p12 parses with the password" || bad "the dashboard .p12 does not parse"
logout
# Revoke both certificates over the API and read them back as revoked.
DASH_SERIAL=$(curl -sS -H "Authorization: Bearer $OPER" "$API/mtls/browser-certs" | python3 -c "
import json,sys
d=json.load(sys.stdin)
rows=[c['serial'] for c in d['certificates'] if c['label']=='browser-e2e' and not c['revoked_at']]
print(rows[0] if rows else '')")
RC=0
for s in "$E2E_SERIAL" "$DASH_SERIAL"; do
  [ -n "$s" ] || { bad "no serial to revoke (e2e='$E2E_SERIAL' dash='$DASH_SERIAL')"; RC=1; continue; }
  C=$(curl -sS -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $OPER" "$API/mtls/certs/$s")
  [ "$C" = 200 ] || { bad "revoke of $s answered $C"; RC=1; }
done
[ "$RC" = 0 ] && ok "both certificates revoked over DELETE /v1/mtls/certs/{serial}" || true
# Exactly the two certificates of THIS run must be revoked (earlier runs
# may have left revoked rows with the same labels).
REV=$(curl -sS -H "Authorization: Bearer $OPER" "$API/mtls/browser-certs" | E2E="$E2E_SERIAL" DASH="$DASH_SERIAL" python3 -c "
import json,os,sys
d=json.load(sys.stdin)
want={os.environ['E2E'],os.environ['DASH']} - {''}
print(sum(1 for c in d['certificates'] if c['serial'] in want and c['revoked_at']))")
expect "$REV" 2 "the list shows both certificates of this run revoked"

echo
echo "BROWSER-CERT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
