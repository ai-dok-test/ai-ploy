#!/usr/bin/env bash
# Dashboard end-to-end test (phase D, OPS-09/SEC-17; spec 07 §2, §3, §7;
# phase E: the login completes the TOTP step in login()/finish_totp).
# Runs on the hosting host as root against the live dashboard behind Caddy
# (https://ai-ploy.<domain>, mTLS with a platform client certificate in
# AIPLOY_CLIENT_CERT/AIPLOY_CLIENT_KEY, as in full-function.sh).
#
#   headers and cookies, CSRF and Origin, generic login error, session,
#   every page for the local host and one attached host (sweep), the
#   marker test over all pages, settings save through the form, a guarded
#   switch started and reverted through the forms, password change,
#   lockout and recovery with a setup code, the per-address login limit.
#
# The operator's password is read from AIPLOY_DASHBOARD_PASSWORD_FILE
# (0600); after the run the account has the password written to
# AIPLOY_DASHBOARD_PASSWORD_OUT (so a changed password is not lost).
# Result: PASS/FAIL lines and a summary; exit != 0 on FAIL.
set -uo pipefail
DOMAIN=$(awk -F': ' '/^domain:/{print $2}' /etc/aiploy/config.yaml)
CA_DIR=$(awk -F': ' '/^ca_dir:/{print $2}' /etc/aiploy/config.yaml)
ROOT="$CA_DIR/root.crt"
BASE="https://ai-ploy.$DOMAIN"
API=http://127.0.0.1:8080/v1
OPER=$(awk '/^operator:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt)
CERT=${AIPLOY_CLIENT_CERT:-}; KEY=${AIPLOY_CLIENT_KEY:-}
USER_NAME=${AIPLOY_DASHBOARD_USER:-admin}
PWFILE=${AIPLOY_DASHBOARD_PASSWORD_FILE:-}
OUTFILE=${AIPLOY_DASHBOARD_PASSWORD_OUT:-}
PASS=0; FAIL=0
ok(){ echo "PASS  $*"; PASS=$((PASS+1)); }
bad(){ echo "FAIL  $*"; FAIL=$((FAIL+1)); }
info(){ echo "   $*"; }
expect(){ [ "$1" = "$2" ] && ok "$3" || bad "$3 (got $1, want $2)"; }

[ -n "$CERT" ] && [ -n "$KEY" ] || { echo "AIPLOY_CLIENT_CERT/AIPLOY_CLIENT_KEY are required"; exit 2; }
[ -n "$PWFILE" ] && [ -f "$PWFILE" ] || { echo "AIPLOY_DASHBOARD_PASSWORD_FILE (0600) with the dashboard password is required"; exit 2; }
J=$(mktemp); D=$(mktemp -d); trap 'rm -f "$J"; rm -rf "$D"' EXIT
# Every request goes through Caddy; the cookie jar carries the session.
req(){ curl -sS --cacert "$ROOT" --cert "$CERT" --key "$KEY" --max-time 20 \
  --resolve "ai-ploy.$DOMAIN:443:127.0.0.1" -b "$J" -c "$J" "$@"; }
code(){ req -o /dev/null -w '%{http_code}' "$@"; }
csrfval(){ # the pre-session CSRF token of a form (the cookie holds
  # "<issued>-<token>" since phase E; every form has its own cookie)
  awk -v n="${1:-__Host-aiploy_csrf_login}" '$6==n{print $7}' "$J" | head -1 | sed 's/^[0-9]*-//'
}
LAST_FORM_PATH=""
csrf(){ # the session's CSRF token from the last rendered page (or the
  # pre-session cookie of the form — every form has its own)
  if [ -f "$D/page" ] && grep -q 'name="_csrf"' "$D/page"; then
    sed -n 's/.*name="_csrf" value="\([^"]*\)".*/\1/p' "$D/page" | head -1
  else
    case "$LAST_FORM_PATH" in
      /setup*) csrfval __Host-aiploy_csrf_setup ;;
      /login/totp-setup*) csrfval __Host-aiploy_csrf_totp_setup ;;
      /login/totp*) csrfval __Host-aiploy_csrf_totp ;;
      *) csrfval __Host-aiploy_csrf_login ;;
    esac
  fi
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
finish_totp(){ # $1 = redirect target of the password step -> prints "code redirect_url" of the TOTP step
  local url=$1 sec="" c code try
  # $url is the absolute redirect_url (https://ai-ploy.<domain>/login/totp...)
  req -o "$D/page" "$url" >/dev/null
  case "$url" in
    *totp-setup*) c=$(csrfval __Host-aiploy_csrf_totp_setup) ;;
    *) c=$(csrfval __Host-aiploy_csrf_totp) ;;
  esac
  case "$url" in
    *totp-setup*)
      sec=$(totp_secret "$D/page")
      [ -n "$sec" ] && printf '%s' "$sec" > "$D/totp-secret"
      ;;
  esac
  sec=$(cat "$D/totp-secret" 2>/dev/null || true)
  [ -n "$sec" ] || { echo "200 "; return; }
  # A code belongs to one 30 s step and cannot be replayed; the next step
  # is accepted too (the server tolerates +/-1 step).
  for try in 0 1 2; do
    if [ "$try" = 2 ]; then
      # Both the current and the next step were refused (a replay raced
      # the step boundary, and an earlier login may already have consumed
      # the next step's code): wait into the step after next and retry.
      local now_s; now_s=$(date +%s); sleep $((62 - (now_s % 30)))
      case "$url" in
        *totp-setup*) c=$(csrfval __Host-aiploy_csrf_totp_setup) ;;
        *) c=$(csrfval __Host-aiploy_csrf_totp) ;;
      esac
    fi
    code=$(totp_code "$sec")
    [ "$try" = 1 ] && code=$(python3 -c "import base64,hashlib,hmac,struct,time,sys; k=base64.b32decode(sys.argv[1]); s=int(time.time())//30+1; d=hmac.new(k,struct.pack('>Q',s),hashlib.sha1).digest(); o=d[-1]&15; print('%06d'%((int.from_bytes(d[o:o+4],'big')&0x7fffffff)%1000000))" "$sec")
    local out; out=$(req -o /dev/null -w '%{http_code} %{redirect_url}' -X POST -H "Origin: $BASE" --data-urlencode "_csrf=$c" --data-urlencode "code=$code" "$BASE${url##*ai-ploy.$DOMAIN}")
    case "$out" in *"/hosts/local"*) echo "$out"; return ;; esac
    case "$url" in
      *totp-setup*) c=$(csrfval __Host-aiploy_csrf_totp_setup) ;;
      *) c=$(csrfval __Host-aiploy_csrf_totp) ;;
    esac
  done
  echo "$out"
}
form(){ # form URL key=value … -> posts the form with the CSRF token and the right Origin
  local url=$1; shift
  LAST_FORM_PATH="$url"
  local args=(--data-urlencode "_csrf=$(csrf)")
  local kv; for kv in "$@"; do args+=(--data-urlencode "$kv"); done
  # "code redirect_url": a 303 to /login is the unauthenticated redirect,
  # not a successful action — the callers compare the target.
  req -o /dev/null -w '%{http_code} %{redirect_url}' -X POST -H "Origin: $BASE" "${args[@]}" "$url"
}
page(){ # page URL -> stores the body in $D/page, prints the code
  req -o "$D/page" -w '%{http_code}' "$1"
}
login_referer(){ # like login, but without an Origin header and with the same-origin Referer
  req -o /dev/null "$BASE/login"
  : > "$D/page"
  local c; c=$(csrfval __Host-aiploy_csrf_login)
  local out; out=$(req -o /dev/null -w '%{http_code} %{redirect_url}' -X POST -H "Referer: $BASE/login" --data-urlencode "_csrf=$c" \
    --data-urlencode "username=$USER_NAME" --data-urlencode "password=$1" "$BASE/login")
  case "$out" in *"/login/totp"*) finish_totp "${out#* }" ;; *) echo "$out" ;; esac
}
logout(){ # ends the session (needs a rendered page for the session's CSRF token)
  page "$BASE/account" >/dev/null
  form "$BASE/logout" >/dev/null
  : > "$D/page"
}
login(){ # password -> code (fetches a fresh pre-session token first; the caller must be logged out)
  req -o /dev/null "$BASE/login"
  : > "$D/page"
  local c; c=$(csrfval __Host-aiploy_csrf_login)
  local out; out=$(req -o "$D/page" -w '%{http_code} %{redirect_url}' -X POST -H "Origin: $BASE" --data-urlencode "_csrf=$c" \
    --data-urlencode "username=$USER_NAME" --data-urlencode "password=$1" "$BASE/login")
  case "$out" in *"/login/totp"*) finish_totp "${out#* }" ;; *) echo "$out" ;; esac
}

# Phase E: the suite starts from a known account state. `aiployd operator set`
# sets the password from the password file and clears the TOTP seed (the
# first login of the suite then enrolls a fresh seed, which the suite reads
# from the enrollment page — the account may otherwise carry a seed of an
# earlier run, whose secret the suite does not know).
if [ -f "$PWFILE" ]; then
  if command -v aiployd >/dev/null 2>&1; then
    if aiployd operator set --user "$USER_NAME" --password-file "$PWFILE" >/dev/null 2>&1; then
      info "account reset: password from the password file, TOTP seed cleared"
    else
      info "could not reset the account (aiployd operator set) — the login may fail on an unknown TOTP seed"
    fi
  fi
fi

# The login limits count per calendar minute: a run right after another
# one would start blocked. Wait for a fresh minute (as full-function.sh
# does for the write limit).
sleep $(( (60 - $(date +%S) % 60) + 2 ))

echo "== Kopfzeilen, Cookies, Umleitung"
C=$(req -D "$D/h" -o "$D/page" -w '%{http_code}' "$BASE/login"); expect "$C" 200 "login page"
# Die CSP traegt frame-src 'self' (der Frame der eingebetteten
# Agent-Oberflaeche, spec 08 §3.2) — ohne sie blockiert der Browser den
# Frame. frame-ancestors 'none' bleibt: das Dashboard selbst wird nicht
# eingebettet.
CSP_EXPECTED="default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://github.com; connect-src 'self'; frame-src 'self'"
CSP_GOT=$(grep -i '^content-security-policy:' "$D/h" | head -1 | sed -E 's/^[^:]*: //; s/\r$//')
[ "$CSP_GOT" = "$CSP_EXPECTED" ] && ok "CSP exact (with connect-src)" || bad "CSP header differs: $CSP_GOT"
for h in "x-frame-options: DENY" "referrer-policy: same-origin" "x-content-type-options: nosniff" "cache-control: no-store"; do
  grep -qi "^$h" "$D/h" && ok "header ${h%%:*}" || bad "header missing: $h"
done
grep -qi '^set-cookie: __Host-aiploy_csrf_login=.*; Path=/; HttpOnly; Secure; SameSite=Lax' "$D/h" && ok "pre-session cookie __Host-aiploy_csrf_login (Secure, HttpOnly, Lax, Path=/, no Domain)" || bad "pre-session cookie flags"
# Die Cookie-Pruefung und die Inline-Pruefungen lesen eine Datei: sie
# duerfen nicht "gruen" melden, wenn die Datei ueberhaupt keine passende
# Zeile enthaelt (vorher loeste die leere Pipeline den PASS-Zweig aus).
grep -i "^set-cookie" "$D/h" > "$D/cookies" || true
if [ ! -s "$D/cookies" ]; then
  bad "die Antwort traegt kein Set-Cookie — die Cookie-Pruefung pruefte nichts"
elif grep -qi "domain=" "$D/cookies"; then
  bad "a cookie carries a Domain attribute"
else
  ok "no cookie carries a Domain"
fi
grep -qi '<script>[^<]' "$D/page" && bad "inline script in the login page" || ok "no inline script"
grep -qi ' style=' "$D/page" && bad "inline style in the login page" || ok "no inline style"
C=$(req -o /dev/null -w '%{http_code} %{redirect_url}' "$BASE/hosts/local"); expect "$C" "303 $BASE/login" "unauthenticated request redirects to /login"

echo "== Login: CSRF, Origin, generische Meldung"
C=$(req -o /dev/null -w '%{http_code}' -X POST -H "Origin: $BASE" --data-urlencode "username=$USER_NAME" --data-urlencode "password=$(cat "$PWFILE")" "$BASE/login"); expect "$C" 403 "login without CSRF token refused"
C=$(req -o /dev/null -w '%{http_code}' -X POST -H "Origin: https://evil.example" --data-urlencode "_csrf=$(csrf)" --data-urlencode "username=$USER_NAME" --data-urlencode "password=x" "$BASE/login"); expect "$C" 403 "login with a foreign Origin refused"
# What a real browser sends from a page under Referrer-Policy: no-referrer
# (Fetch Standard: form POSTs get "Origin: null") — the header above is
# same-origin since the operator report of 2026-12-23; null stays refused.
C=$(req -o /dev/null -w '%{http_code}' -X POST -H "Origin: null" --data-urlencode "_csrf=$(csrf)" --data-urlencode "username=$USER_NAME" --data-urlencode "password=$(cat "$PWFILE")" "$BASE/login"); expect "$C" 403 "login with Origin: null refused"
C=$(login "definitely-wrong-password"); expect "$C" "200 " "wrong password stays on the login page"
grep -q "Anmeldung fehlgeschlagen" "$D/page" && ok "generic failure message" || bad "no generic failure message"
C=$(login "$(cat "$PWFILE")"); expect "$C" "303 $BASE/hosts/local" "login with the correct password"
grep -q "aiploy_session" "$J" && ok "session cookie set" || bad "no session cookie"
grep -q "aiploy_csrf" "$J" && bad "pre-session cookie survived the login" || ok "pre-session cookie deleted"

echo "== Seiten-Sweep (lokal + angebundener Host) und Marker-Test"
MARKER="dash-e2e-marker-$(date +%s)"
PROJ=$(curl -sS -H "Authorization: Bearer $OPER" "$API/projects" | python3 -c "import json,sys; ps=[p['name'] for p in json.load(sys.stdin)['projects']]; print(ps[0] if ps else '')")
# Der Marker-Test prueft NICHTS, wenn es kein Projekt gibt (vorher wurde
# der Marker nie gesetzt, keine Seite geputzt — und trotzdem PASS gemeldet).
if [ -z "$PROJ" ]; then
  bad "kein Projekt fuer den Marker-Test (der Secret-Leck-Test pruefte nichts)"
fi
ENVS=""
[ -n "$PROJ" ] && ENVS=$(curl -sS -H "Authorization: Bearer $OPER" "$API/projects/$PROJ" | python3 -c "import json,sys; print(' '.join(e['env'] for e in json.load(sys.stdin)['project']['environments']))")
# Der Marker wird gesetzt und danach nachgelesen: die API gibt nur die
# NAMEN der Geheimnisse zurueck, der gesetzte NAME beweist aber, dass der
# Schreibpfad gearbeitet hat (vorher konnte der Marker nie gesetzt
# worden sein und der Sweep pruefte nichts).
PUT_CODE=0
if [ -n "$PROJ" ]; then
  PUT_CODE=$(curl -sS -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $OPER" -H 'Content-Type: application/json' -d "{\"secrets\":{\"E2E_MARKER\":\"$MARKER\"}}" "$API/projects/$PROJ/environments/dev/secrets")
fi
STORED=0
if [ -n "$PROJ" ]; then
  STORED=$(curl -sS -H "Authorization: Bearer $OPER" "$API/projects/$PROJ/environments/dev/secrets" | python3 -c "import json,sys; print(1 if 'E2E_MARKER' in json.load(sys.stdin).get('keys',[]) else 0)" 2>/dev/null || echo 0)
fi
if [ "$PUT_CODE" != "200" ] || [ "$STORED" != "1" ]; then
  bad "der Marker wurde nicht gespeichert (PUT=$PUT_CODE, zurueckgelesen=$STORED) — der Sweep pruefte nichts"
fi
HOSTID=$(curl -sS -H "Authorization: Bearer $OPER" "$API/hosts" | python3 -c "import json,sys; hs=json.load(sys.stdin)['hosts']; print(hs[0]['id'] if hs else '')")
PAGES=(/hosts /hosts/local /hosts/local/tokens /hosts/local/mtls /hosts/local/github-app /hosts/local/settings /hosts/local/logs /hosts/local/audit /hosts/local/metrics /account)
[ -n "$PROJ" ] && { PAGES+=("/hosts/local/projects/$PROJ" "/hosts/local/projects/$PROJ/production"); for e in $ENVS; do PAGES+=("/hosts/local/projects/$PROJ/environments/$e"); done; }
[ -n "$HOSTID" ] && PAGES+=("/hosts/$HOSTID" "/hosts/$HOSTID/tokens" "/hosts/$HOSTID/mtls" "/hosts/$HOSTID/logs" "/hosts/$HOSTID/audit" "/hosts/$HOSTID/metrics")
LEAK=0
for p in "${PAGES[@]}"; do
  C=$(page "$BASE$p"); expect "$C" 200 "page $p"
  grep -q "$MARKER" "$D/page" && { bad "marker found in $p"; LEAK=1; }
  grep -qi '<script>[^<]' "$D/page" && bad "inline script in $p"
  grep -Eo 'href="/[^"]*"' "$D/page" | sed -E 's/href="([^"]*)"/\1/' | grep -v "^/static/\|^/logout$" | sort -u > "$D/links"
done
[ "$LEAK" = 0 ] && ok "marker test: the secret value appears in no page" || bad "marker leaked"
[ -n "$PROJ" ] && curl -sS -o /dev/null -X PUT -H "Authorization: Bearer $OPER" -H 'Content-Type: application/json' -d '{"secrets":{"E2E_MARKER":null}}' "$API/projects/$PROJ/environments/dev/secrets"
C=$(page "$BASE/hosts/local/settings/pending"); expect "$C" 303 "pending page redirects while nothing is pending"
# Host actions go to the LOCAL API (the attached host's allowlist refuses
# /v1/hosts there — final-gate finding): check through the page.
if [ -n "$HOSTID" ]; then
  page "$BASE/hosts" >/dev/null
  C=$(form "$BASE/hosts/$HOSTID/check"); expect "$C" "303 $BASE/hosts" "host check through the page"
  C=$(page "$BASE/hosts"); expect "$C" 200 "hosts page after the check"
  grep -q "Erreichbar" "$D/page" && ok "host shown as reachable" || bad "host not shown as reachable"
fi
C=$(page "$BASE/hosts/local/does-not-exist"); expect "$C" 404 "unknown project answers 404"
C=$(page "$BASE/hosts/local/projects/%2e%2e"); [ "$C" = 404 ] || [ "$C" = 400 ] && ok "dot segment in the path refused ($C)" || bad "dot segment answered $C"

echo "== Einstellungen über das Formular, bewachter Wechsel über die Formulare"
page "$BASE/hosts/local/settings" >/dev/null
C=$(form "$BASE/hosts/local/settings/save" "set_monitor_interval_sec=31"); expect "$C" "303 $BASE/hosts/local/settings" "save runtime setting"
V=$(curl -sS -H "Authorization: Bearer $OPER" "$API/settings" | python3 -c "import json,sys; s=[x for x in json.load(sys.stdin)['settings'] if x['key']=='monitor_interval_sec'][0]; print(s['value'], s['source'])")
expect "$V" "31 database" "setting saved through the dashboard (31, source database)"
page "$BASE/hosts/local/settings" >/dev/null
page "$BASE/hosts/local/settings" >/dev/null
C=$(form "$BASE/hosts/local/settings/save" "set_monitor_interval_sec=30"); expect "$C" "303 $BASE/hosts/local/settings" "setting set back"
page "$BASE/hosts/local/settings" >/dev/null
C=$(form "$BASE/hosts/local/settings/save" "set_monitor_interval_sec=1"); expect "$C" "303 $BASE/hosts/local/settings" "invalid value refused (redirect with a flash, nothing changed)"
V=$(curl -sS -H "Authorization: Bearer $OPER" "$API/settings" | python3 -c "import json,sys; s=[x for x in json.load(sys.stdin)['settings'] if x['key']=='monitor_interval_sec'][0]; print(s['value'])"); expect "$V" 30 "invalid value changed nothing"
page "$BASE/hosts/local/settings" >/dev/null
CUR_MTLS=$(curl -sS -H "Authorization: Bearer $OPER" "$API/settings" | python3 -c "import json,sys; d={x['key']:x['value'] for x in json.load(sys.stdin)['settings']}; print(d['mtls_mode'], d['mtls_enroll_cidrs'])")
set -- $CUR_MTLS
C=$(form "$BASE/hosts/local/settings/proxy" "tls_mode=acme" "acme_email=ops@$DOMAIN" "exposure=lan" "mtls_mode=$1" "mtls_enroll_cidrs=$2" "confirm_seconds=120"); expect "$C" "303 $BASE/hosts/local/settings/pending" "guarded switch started through the form"
sleep 1
P=$(curl -sS -H "Authorization: Bearer $OPER" "$API/settings/pending" | python3 -c "import json,sys; print('yes' if json.load(sys.stdin).get('pending') else 'no')")
expect "$P" yes "switch is pending"
# The pending page is reached through the switched configuration (the marker
# is stamped by Caddy); the form confirms WITHOUT sending the generation.
# Here the switch cannot succeed on a LAN host: the pending page may be
# unreachable, so the revert goes over the loopback API (the drill of the
# guarded switch covers the confirmation through Caddy).
RC=$(curl -sS -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $OPER" "$API/settings/pending/revert"); expect "$RC" 200 "pending switch reverted"
P=$(curl -sS -H "Authorization: Bearer $OPER" "$API/settings/pending" | python3 -c "import json,sys; print('yes' if json.load(sys.stdin).get('pending') else 'no')"); expect "$P" no "nothing pending after the revert"

echo "== Konto: Passwort ändern, überall abmelden"
NEWPW="changed-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')-pw"
page "$BASE/account" >/dev/null
C=$(form "$BASE/account/password" "old_password=$(cat "$PWFILE")" "new_password=$NEWPW"); expect "$C" "303 $BASE/account" "password changed through the form"
if [ -n "$OUTFILE" ]; then umask 077; printf '%s\n' "$NEWPW" > "$OUTFILE"; fi
logout
C=$(login "$NEWPW"); expect "$C" "303 $BASE/hosts/local" "login with the new password"
logout
C=$(login_referer "$NEWPW"); expect "$C" "303 $BASE/hosts/local" "login without Origin, with the same-origin Referer"
page "$BASE/account" >/dev/null
C=$(form "$BASE/account/logout-all"); expect "$C" "303 $BASE/login" "logout everywhere"
C=$(req -o /dev/null -w '%{http_code} %{redirect_url}' "$BASE/account"); expect "$C" "303 $BASE/login" "session ended after logout everywhere"

echo "== Limit pro Adresse (10/min) auf /login"
# The counter counts within a sliding minute: start with an empty one.
sleep 62
HIT=0
for i in $(seq 1 15); do C=$(login "x"); [ "${C%% *}" = 429 ] && { HIT=1; break; }; done
[ "$HIT" = 1 ] && ok "login attempts from one address are rate limited (429)" || bad "no 429 after $i login attempts"

echo "== Sperre nach 5 Fehlversuchen und Wiederherstellung mit Setup-Code (zuletzt: endet entsperrt)"
# The per-address limit is a sliding minute: the five attempts below must
# reach the account lockout, not the address limit.
sleep 62
for i in 1 2 3 4 5; do login "wrong-password-$i" >/dev/null; done
C=$(login "$NEWPW"); expect "$C" "200 " "correct password refused while the account is locked"
grep -q "Anmeldung fehlgeschlagen" "$D/page" && ok "lockout shows the generic message" || bad "lockout message differs"
CODE=$(aiployd operator setup-code | awk '/^dsc_/{print $1}')
[ -n "$CODE" ] && ok "setup code minted on the host" || bad "no setup code"
# The setup form carries its own pre-session token: load the page first
# (since phase E every form has its own CSRF cookie).
req -o "$D/page" "$BASE/setup" >/dev/null
C=$(form "$BASE/setup" "code=$CODE" "username=$USER_NAME" "password=$NEWPW")
case "$C" in *"/login/totp-setup"*) C=$(finish_totp "${C#* }") ;; esac
expect "$C" "303 $BASE/hosts/local" "password reset with the setup code while locked (TOTP re-enrolled)"
# The reset logs in (a fresh session): the lockout does not outlive it.
C=$(req -o /dev/null -w '%{http_code}' "$BASE/account"); expect "$C" 200 "logged in right after the reset (the lockout was cleared)"
logout
# The per-address limit counts every auth POST (login, TOTP step, setup):
# start the following attempts in a fresh minute.
sleep 62
C=$(login "$NEWPW"); expect "$C" "303 $BASE/hosts/local" "login with the reset password"
logout
sleep 62
# Single use: the same code is refused with a fresh pre-session token.
req -o "$D/page" "$BASE/setup" >/dev/null
CS=$(csrfval __Host-aiploy_csrf_setup)
C=$(req -o /dev/null -w '%{http_code}' -X POST -H "Origin: $BASE" --data-urlencode "_csrf=$CS" --data-urlencode "code=$CODE" --data-urlencode "username=$USER_NAME" --data-urlencode "password=$NEWPW" "$BASE/setup"); expect "$C" 401 "the setup code cannot be used twice"

echo
echo "DASHBOARD: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
