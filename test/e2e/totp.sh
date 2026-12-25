#!/usr/bin/env bash
# TOTP dashboard login end-to-end test (phase E): the dashboard sign-in is
# password + TOTP, no browser certificate. Runs on the hosting host as root
# against the live dashboard behind Caddy (no client certificate needed
# for the dashboard site any more).
#
#   1. The dashboard answers WITHOUT a client certificate (login page 200,
#      pre-session cookie); a session needs password AND code.
#   2. Setup with a one-time code lands on /login/totp-setup; the secret
#      is shown there once; activating with a valid code opens the session.
#   3. A wrong code is refused (generic message, no session); a replayed
#      code is refused; the next step's code works.
#   4. Recovery: a fresh setup code (aiployd operator setup-code) resets
#      password AND seed; the next login enrolls again.
#   5. The API site still requires a client certificate under
#      mtls_mode: required (TLS handshake fails without one; the host's
#      own client certificate works).
#   6. Bundled agent setup (Hebel 1): one dashboard action mints token +
#      enrollment token; the secrets enroll a certificate (via the CLI
#      with AIPLOY_ENROLL_TOKEN) that authorizes an API call; the issued
#      certificate carries the raised default lifetime (~8760 h).
#
# Prerequisites on the host: the new aiployd/aiploy binaries installed, a
# state backup taken, AIPLOY_DASHBOARD_PASSWORD_FILE (0600) with the
# password set via `aiployd operator set` (or the current account password).
# The account is reset through a setup code at the end (fresh password from
# AIPLOY_DASHBOARD_PASSWORD_OUT when given).
# Result: PASS/FAIL lines and a summary; exit != 0 on FAIL.
set -uo pipefail
DOMAIN=$(awk -F': ' '/^domain:/{print $2}' /etc/aiploy/config.yaml)
CA_DIR=$(awk -F': ' '/^ca_dir:/{print $2}' /etc/aiploy/config.yaml)
ROOT="$CA_DIR/root.crt"
BASE="https://ai-ploy.$DOMAIN"
API=http://127.0.0.1:8080/v1
PWFILE=${AIPLOY_DASHBOARD_PASSWORD_FILE:-}
OUTFILE=${AIPLOY_DASHBOARD_PASSWORD_OUT:-}
USER_NAME=${AIPLOY_DASHBOARD_USER:-admin}
PASS=0; FAIL=0
ok(){ echo "PASS  $*"; PASS=$((PASS+1)); }
bad(){ echo "FAIL  $*"; FAIL=$((FAIL+1)); }
info(){ echo "   $*"; }
expect(){ [ "$1" = "$2" ] && ok "$3" || bad "$3 (got $1, want $2)"; }
[ -n "$PWFILE" ] && [ -f "$PWFILE" ] || { echo "AIPLOY_DASHBOARD_PASSWORD_FILE (0600) is required"; exit 2; }
J=$(mktemp); J2=$(mktemp); D=$(mktemp -d); trap 'rm -rf "$D"; rm -f "$J" "$J2"' EXIT
# No client certificate: the dashboard must answer without one (phase E).
req(){ curl -sS --cacert "$ROOT" --max-time 20 \
  --resolve "ai-ploy.$DOMAIN:443:127.0.0.1" -b "$J" -c "$J" "$@"; }
req2(){ curl -sS --cacert "$ROOT" --max-time 20 \
  --resolve "ai-ploy.$DOMAIN:443:127.0.0.1" -b "$J2" -c "$J2" "$@"; }
csrfc(){ # the pre-session CSRF token of a form (the cookie holds
  # "<issued>-<token>"; every form has its own cookie)
  local n="${1:-__Host-aiploy_csrf_login}" jar="${2:-$J}"
  awk -v n="$n" '$6==n{print $7}' "$jar" | head -1 | sed 's/^[0-9]*-//'
}
totp_code(){ # secret [offset steps]
  python3 - "$1" "${2:-0}" <<'PYEOF'
import base64, hashlib, hmac, struct, sys, time
key = base64.b32decode(sys.argv[1])
step = int(time.time()) // 30 + int(sys.argv[2])
d = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
o = d[-1] & 0x0F
print("%06d" % ((int.from_bytes(d[o:o+4], "big") & 0x7FFFFFFF) % 1000000))
PYEOF
}
totp_secret(){ # $1 = page file -> prints the base32 seed of the enrollment
  # The seed is read from the page, not from a fixed markup: the layout of
  # the enrollment page may change (the label and the value may stand in
  # different elements), the seed is always the same value. The otpauth URI
  # is the first source (it carries the seed), the labelled value the second.
  python3 - "$1" <<'PYEOF'
import re, sys
h = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r"otpauth://[^\"'\s<>]*secret=([A-Z2-7]{16,})", h)
if not m:
    m = re.search(r"Schlüssel \(Base32\).{0,300}?<strong>\s*([A-Z2-7]{16,})\s*</strong>", h, re.S)
print(m.group(1) if m else "")
PYEOF
}
wait_fresh_minute(){ # stay clear of the per-minute login limit spillover
  local s=$(date +%S)
  [ "$s" -gt 45 ] && sleep $((62 - s))
}

echo "== 1. Dashboard without a client certificate"
C=$(req -o "$D/page" -w '%{http_code}' "$BASE/login")
expect "$C" 200 "login page answers without a client certificate"
grep -q '__Host-aiploy_pending\|name="password"' "$D/page" && ok "login form rendered" || bad "login form missing"

echo "== 2. Setup code -> TOTP enrollment -> session"
wait_fresh_minute
CODE_OUT=$(aiployd operator setup-code 2>/dev/null) || CODE_OUT=$(/usr/local/bin/aiployd operator setup-code)
SETUP_CODE=$(printf '%s\n' "$CODE_OUT" | grep -oE 'dsc_[0-9a-f]+_[0-9a-f]+' | head -1)
[ -n "$SETUP_CODE" ] || { echo "no setup code minted (aiployd operator setup-code failed)"; exit 2; }
PW=$(head -1 "$PWFILE")
req -o /dev/null "$BASE/setup"
C=$(req -o "$D/page" -w '%{http_code} %{redirect_url}' -X POST -H "Origin: $BASE" \
  --data-urlencode "_csrf=$(csrfc __Host-aiploy_csrf_setup)" --data-urlencode "code=$SETUP_CODE" \
  --data-urlencode "username=$USER_NAME" --data-urlencode "password=$PW" "$BASE/setup")
case "$C" in *"/login/totp-setup"*) ok "setup lands on TOTP enrollment ($C)" ;; *) bad "setup redirect (got $C)" ;; esac
grep -q "__Host-aiploy_session" "$J" && bad "session cookie issued before TOTP enrollment" || ok "no session before TOTP enrollment"
req -o "$D/page" "$BASE/login/totp-setup"
SEC=$(totp_secret "$D/page")
[ -n "$SEC" ] && ok "base32 secret shown once at enrollment" || bad "no secret on the enrollment page"
grep -q "otpauth://totp/aiploy:$USER_NAME" "$D/page" && ok "otpauth URI shown" || bad "otpauth URI missing"
TOTP_CODE=$(totp_code "$SEC")
C=$(req -o /dev/null -w '%{http_code} %{redirect_url}' -X POST -H "Origin: $BASE" \
  --data-urlencode "_csrf=$(csrfc __Host-aiploy_csrf_totp_setup)" --data-urlencode "code=$TOTP_CODE" "$BASE/login/totp-setup")
expect "$C" "303 $BASE/hosts/local" "enrollment activates and opens the session"
grep -q "__Host-aiploy_session" "$J" && ok "session cookie after enrollment" || bad "no session cookie after enrollment"
C=$(req -o /dev/null -w '%{http_code}' "$BASE/account")
expect "$C" 200 "account page with the session"
grep -q "Zwei-Faktor-Authentifizierung (TOTP)" "$D/page" || req -o "$D/page" "$BASE/account"
grep -q "aktiv" "$D/page" && ok "account page shows TOTP active" || bad "account page does not show TOTP active"
grep -q "$SEC" "$D/page" && bad "secret rendered again on the account page" || ok "secret not rendered again"

echo "== 3. Wrong code refused, replay refused, next step works"
# fresh login (second jar): password ok, wrong code refused
req2 -o /dev/null "$BASE/login"
C=$(req2 -o /dev/null -w '%{http_code} %{redirect_url}' -X POST -H "Origin: $BASE" \
  --data-urlencode "_csrf=$(csrfc __Host-aiploy_csrf_login "$J2")" \
  --data-urlencode "username=$USER_NAME" --data-urlencode "password=$PW" "$BASE/login")
case "$C" in *"/login/totp"*) ok "password step lands on the code step" ;; *) bad "password step redirect (got $C)" ;; esac
req2 -o "$D/page2" "$BASE/login/totp"
WRONG=$(totp_code "$SEC"); [ "$WRONG" = "000000" ] && WRONG="000001"
C=$(req2 -o "$D/page2" -w '%{http_code}' -X POST -H "Origin: $BASE" \
  --data-urlencode "_csrf=$(csrfc __Host-aiploy_csrf_totp "$J2")" \
  --data-urlencode "code=$WRONG" "$BASE/login/totp")
expect "$C" 200 "wrong code stays on the code form (generic message)"
grep -q "__Host-aiploy_session" "$J2" && bad "session after a wrong code" || ok "no session after a wrong code"
# correct code of the current/next step opens the session; replaying it right after (second jar already logged in — use a third jar) is refused after logout-free second attempt:
GOOD=$(totp_code "$SEC" 1)
C=$(req2 -o /dev/null -w '%{http_code} %{redirect_url}' -X POST -H "Origin: $BASE" \
  --data-urlencode "_csrf=$(csrfc __Host-aiploy_csrf_totp "$J2")" \
  --data-urlencode "code=$GOOD" "$BASE/login/totp")
expect "$C" "303 $BASE/hosts/local" "next-step code accepted"
# replay: same code, fresh password step
J3=$(mktemp); trap 'rm -rf "$D"; rm -f "$J" "$J2" "$J3"' EXIT
req3(){ curl -sS --cacert "$ROOT" --max-time 20 --resolve "ai-ploy.$DOMAIN:443:127.0.0.1" -b "$J3" -c "$J3" "$@"; }
req3 -o /dev/null "$BASE/login"
C=$(req3 -o /dev/null -w '%{http_code} %{redirect_url}' -X POST -H "Origin: $BASE" \
  --data-urlencode "_csrf=$(csrfc __Host-aiploy_csrf_login "$J3")" \
  --data-urlencode "username=$USER_NAME" --data-urlencode "password=$PW" "$BASE/login")
req3 -o /dev/null "$BASE/login/totp"
C=$(req3 -o "$D/page3" -w '%{http_code}' -X POST -H "Origin: $BASE" \
  --data-urlencode "_csrf=$(csrfc __Host-aiploy_csrf_totp "$J3")" \
  --data-urlencode "code=$GOOD" "$BASE/login/totp")
expect "$C" 200 "replayed code refused"
grep -q "__Host-aiploy_session" "$J3" && bad "session after replay" || ok "no session after replay"

echo "== 4. Recovery through a new setup code"
wait_fresh_minute
CODE_OUT=$(/usr/local/bin/aiployd operator setup-code)
SETUP_CODE2=$(printf '%s\n' "$CODE_OUT" | grep -oE 'dsc_[0-9a-f]+_[0-9a-f]+' | head -1)
req -o /dev/null "$BASE/setup"
C=$(req -o /dev/null -w '%{http_code} %{redirect_url}' -X POST -H "Origin: $BASE" \
  --data-urlencode "_csrf=$(csrfc __Host-aiploy_csrf_setup)" --data-urlencode "code=$SETUP_CODE2" \
  --data-urlencode "username=$USER_NAME" --data-urlencode "password=$PW" "$BASE/setup")
case "$C" in *"/login/totp-setup"*) ok "recovery setup enrolls again (old seed cleared)" ;; *) bad "recovery redirect (got $C)" ;; esac
req -o "$D/page" "$BASE/login/totp-setup"
SEC2=$(totp_secret "$D/page")
[ -n "$SEC2" ] && [ "$SEC2" != "$SEC" ] && ok "new secret after recovery" || bad "secret unchanged after recovery"
C=$(req -o /dev/null -w '%{http_code} %{redirect_url}' -X POST -H "Origin: $BASE" \
  --data-urlencode "_csrf=$(csrfc __Host-aiploy_csrf_totp_setup)" --data-urlencode "code=$(totp_code "$SEC2")" "$BASE/login/totp-setup")
expect "$C" "303 $BASE/hosts/local" "recovered login works"
SEC="$SEC2"

echo "== 5. API site still requires a client certificate (mtls_mode required)"
curl -sS --cacert "$ROOT" --max-time 10 --resolve "api.$DOMAIN:443:127.0.0.1" \
  "https://api.$DOMAIN/v1/ping" >/dev/null 2>&1 \
  && bad "API answered without a client certificate" || ok "API without a certificate fails the TLS handshake"
if [ -f /root/.config/aiploy/config.crt ]; then
  C=$(curl -sS --cacert "$ROOT" --cert /root/.config/aiploy/config.crt --key /root/.config/aiploy/config.key \
    --max-time 10 --resolve "api.$DOMAIN:443:127.0.0.1" -o /dev/null -w '%{http_code}' "https://api.$DOMAIN/v1/ping")
  expect "$C" 200 "API with the host client certificate"
else
  info "no host client certificate at /root/.config/aiploy — skipped"
fi

echo "== 6. Bundled agent setup over the dashboard action"
# session CSRF from a rendered page
req -o "$D/page" "$BASE/hosts/local/tokens"
CSRF=$(sed -n 's/.*name="_csrf" value="\([^"]*\)".*/\1/p' "$D/page" | head -1)
C=$(req -o /dev/null -w '%{http_code} %{redirect_url}' -X POST -H "Origin: $BASE" \
  --data-urlencode "_csrf=$CSRF" --data-urlencode "name=totp-e2e-agent" \
  --data-urlencode "scope_project=" --data-urlencode "label=totp-e2e" \
  --data-urlencode "ttl_minutes=60" "$BASE/hosts/local/tokens/setup")
expect "$C" "303 $BASE/hosts/local/tokens" "bundled setup redirects to the tokens page"
req -o "$D/page" "$BASE/hosts/local/tokens"
grep -q "token=aip_" "$D/page" && ok "setup file content shown once in the dashboard" || bad "setup file content missing"
ENR=$(sed -n 's/.*enroll_token=\(enr_[^[:space:]<]*\).*/\1/p' "$D/page" | head -1)
TOK=$(grep -oE 'token=aip_[^[:space:]<]+' "$D/page" | head -1 | cut -d= -f2-)
[ -n "$ENR" ] && [ -n "$TOK" ] && ok "both secrets extracted from the one-time block" || bad "secrets missing (enr='$ENR' tok='${TOK:0:9}…')"
if [ -n "$ENR" ] && [ -n "$TOK" ]; then
  mkdir -p "$D/agentcfg"
  cp "$ROOT" "$D/agentcfg/ca.crt"
  printf '{"ca_file":"%s/ca.crt","enroll_url":"https://enroll.%s"}\n' "$D/agentcfg" "$DOMAIN" > "$D/agentcfg/config.json"
  chmod 600 "$D/agentcfg/config.json"
  FP=$(openssl x509 -in "$ROOT" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr 'A-F' 'a-f')
  if AIPLOY_CONFIG="$D/agentcfg/config.json" AIPLOY_ENROLL_TOKEN="$ENR" /usr/local/bin/aiploy mtls enroll --label totp-e2e 2>"$D/enroll.err"; then
    ok "enrollment with AIPLOY_ENROLL_TOKEN"
    CERT="$D/agentcfg/config.crt"; KEY="$D/agentcfg/config.key"
    # the CLI writes next to the config file base: config.json -> config.crt/key
    if [ -f "$CERT" ] && [ -f "$KEY" ]; then
      C=$(curl -sS --cacert "$ROOT" --cert "$CERT" --key "$KEY" --max-time 10 \
        --resolve "api.$DOMAIN:443:127.0.0.1" -H "Authorization: Bearer $TOK" \
        -o "$D/who" -w '%{http_code}' "https://api.$DOMAIN/v1/whoami")
      expect "$C" 200 "whoami with the bundled token + enrolled certificate"
      # lifetime: notAfter - notBefore ~= 8760 h (allow slack)
      DIFF=$(python3 - "$CERT" <<'PYEOF'
import subprocess, sys
from datetime import datetime, timezone
out = subprocess.run(["openssl","x509","-in",sys.argv[1],"-noout","-dates"],capture_output=True,text=True).stdout
vals = dict(l.split("=",1) for l in out.strip().splitlines() if "=" in l)
fmt = "%b %d %H:%M:%S %Y %Z"
a = datetime.strptime(" ".join(vals["notBefore"].split()), fmt).replace(tzinfo=timezone.utc)
b = datetime.strptime(" ".join(vals["notAfter"].split()), fmt).replace(tzinfo=timezone.utc)
print(int((b-a).total_seconds()//3600))
PYEOF
)
      [ "$DIFF" -ge 8700 ] && ok "issued certificate lifetime ${DIFF}h (~8760h default)" || bad "certificate lifetime ${DIFF}h, want ~8760h"
    else
      bad "enrolled certificate files missing ($CERT)"
    fi
  else
    bad "enrollment failed: $(head -2 "$D/enroll.err")"
  fi
  # the setup file works through the installer parsing path (mode + keys):
  printf 'token=%s\nenroll_token=%s\n' "$TOK" "$ENR" > "$D/setup.env"; chmod 600 "$D/setup.env"
  bash -c 'set -euo pipefail; m=$(stat -c %a "$1"); [ $((8#$m & 077)) -eq 0 ]' _ "$D/setup.env" \
    && ok "setup file mode check passes" || bad "setup file mode check"
fi

echo
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
