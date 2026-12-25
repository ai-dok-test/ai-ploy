#!/usr/bin/env bash
# Full functional test of ai-ploy via the local domain (test-03.lan).
# Runs on the hosting host (.31). Covers every locally testable function.
# Result: PASS/FAIL lines + summary counter, exit != 0 on FAIL.
set -uo pipefail
API=http://127.0.0.1:8080/v1
API_HTTPS=https://api.test-03.lan/v1
# A previous run leaves project fulltest3 behind (the suite has no cleanup);
# this run needs the name free, so the remains of the previous run go first:
# environments over the API, containers and networks over Docker, the
# soft-deleted project row directly (a deleted name stays reserved).
cleanup_previous_run() {
  local prev_oper prev_agent e p
  prev_oper=$(awk '/^operator:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt 2>/dev/null)
  [ -n "$prev_oper" ] || return 0
  for e in dev preview beta; do
    curl -sS -X DELETE -H "Authorization: Bearer $prev_oper" "$API/projects/fulltest3/environments/$e" -o /dev/null 2>/dev/null
  done
  sleep 2
  curl -sS -X DELETE -H "Authorization: Bearer $prev_oper" "$API/projects/fulltest3" -o /dev/null 2>/dev/null
  for p in $(docker ps -a --filter label=com.docker.compose.project --format '{{.Label "com.docker.compose.project"}}' 2>/dev/null | grep '^aiploy-fulltest3' | sort -u); do
    docker compose -p "$p" down --remove-orphans --timeout 3 >/dev/null 2>&1
  done
  docker network ls --format '{{.Name}}' 2>/dev/null | grep fulltest3 | while read -r n; do docker network rm "$n" >/dev/null 2>&1; done
  docker volume ls -q --filter label=com.docker.compose.project 2>/dev/null | grep '^aiploy-fulltest3' | while read -r v; do docker volume rm "$v" >/dev/null 2>&1; done
  python3 - <<'PY' 2>/dev/null
import sqlite3
c = sqlite3.connect("/var/lib/aiploy/aiploy.db", timeout=10)
c.execute("BEGIN IMMEDIATE")
c.execute("delete from volume_quotas where environment_id in (select id from environments where project='fulltest3')")
c.execute("delete from secrets where environment_id in (select id from environments where project='fulltest3')")
c.execute("delete from deployments where project='fulltest3'")
c.execute("delete from environments where project='fulltest3'")
c.execute("delete from projects where name='fulltest3'")
c.commit()
PY
}
cleanup_previous_run
# ca_dir from the platform config (offline CA: /var/lib/aiploy/pki; managed: Caddy storage)
CA_DIR=$(awk -F': ' '/^ca_dir:/{print $2}' /etc/aiploy/config.yaml 2>/dev/null)
CA_DIR=${CA_DIR:-/var/lib/caddy/.local/share/caddy/pki/authorities/local}
CA="$CA_DIR/root.crt"
# mTLS (phase C2): pass a client certificate for the HTTPS checks against
# api.<domain> when one is configured (AIPLOY_CLIENT_CERT/AIPLOY_CLIENT_KEY).
# The loopback API calls stay unchanged; the client handles certificates.
CURL_TLS=()
if [ -n "${AIPLOY_CLIENT_CERT:-}" ] && [ -n "${AIPLOY_CLIENT_KEY:-}" ]; then
  CURL_TLS=(--cert "$AIPLOY_CLIENT_CERT" --key "$AIPLOY_CLIENT_KEY")
fi
AGENT=$(awk '/^agent:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt)
OPER=$(awk '/^operator:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt)
PASS=0; FAIL=0; SKIP=0
SKIPPED=""
ok(){ echo "PASS  $*"; PASS=$((PASS+1)); }
info(){ echo "   $*"; }
bad(){ echo "FAIL  $*"; FAIL=$((FAIL+1)); }
# skip PART REASON: der Teil konnte nicht laufen (ein Werkzeug fehlt). Er
# wird gezaehlt und in der Zusammenfassung genannt — ein stillschweigend
# uebersprungener Teil darf nicht wie ein vollstaendiger Lauf aussehen.
skip(){ echo "SKIP  $1: $2"; SKIP=$((SKIP+1)); SKIPPED="$SKIPPED
  $1 ($2)"; }
# api METHOD PATH TOKEN BODY -> setzt CODE und BODY_OUT
api(){
  local method=$1 path=$2 token=${3:-$AGENT} body=${4:-} attempt=0
  while :; do
    if [ -n "$body" ]; then
      BODY_OUT=$(curl -sS -X "$method" -H "Authorization: Bearer $token" -H 'Content-Type: application/json' -d "$body" -w '\n%{http_code}' "$API$path")
    else
      BODY_OUT=$(curl -sS -X "$method" -H "Authorization: Bearer $token" -w '\n%{http_code}' "$API$path")
    fi
    CODE=$(printf '%s' "$BODY_OUT" | tail -1)
    BODY_OUT=$(printf '%s' "$BODY_OUT" | sed '$d')
    # Schreib-Rate-Limit (20/min) ist gewollt: kurz warten und erneut versuchen.
    if [ "$CODE" = 429 ] && [ "$method" != GET ] && [ $attempt -lt 4 ]; then
      attempt=$((attempt+1)); sleep 15; continue
    fi
    break
  done
}
jget(){ printf '%s' "$BODY_OUT" | python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1" 2>/dev/null || echo ""; }
expect(){ # $1=code $2=erwartet $3=label
  if [ "$CODE" = "$2" ]; then ok "$3 (HTTP $CODE)"; else bad "$3 (HTTP $CODE, erwartet $2): $(printf '%s' "$BODY_OUT" | head -c 300)"; fi
}
wait_ready(){ # $1=projekt $2=env $3=auth $4=timeout
  local end=$((SECONDS+$4)) st
  while [ $SECONDS -lt $end ]; do
    api GET "/projects/$1/environments/$2" "${3:-$AGENT}"
    st=$(printf '%s' "$BODY_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin)['environment']['state'])" 2>/dev/null || echo "?")
    [ "$st" = ready ] && return 0
    sleep 3
  done
  return 1
}
wait_dep(){ # $1=dep-id $2=timeout -> echo state
  local end=$((SECONDS+$2))
  while [ $SECONDS -lt $end ]; do
    api GET "/deployments/$1" "$AGENT"
    st=$(printf '%s' "$BODY_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin)['deployment']['state'])" 2>/dev/null || echo "?")
    case "$st" in succeeded|failed) printf '%s' "$st"; return 0;; esac
    sleep 3
  done
  printf 'timeout'
}

echo "== Plattform-Basis"
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$API/ping"); [ "$CODE" = 200 ] && ok "ping without auth" || bad "ping code=$CODE"
api GET /whoami; expect "$CODE" 200 "whoami agent"; [ "$(jget "d['role']")" = agent ] && ok "whoami role=agent" || bad "whoami role wrong"
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$API/whoami"); expect "$CODE" 401 "whoami without token 401"
api GET /health; expect "$CODE" 200 "health"; printf '%s' "$BODY_OUT" | grep -q '"docker":"ok"' && ok "health docker ok" || bad "health docker not ok"
api GET /overview "$AGENT"; expect "$CODE" 403 "overview operator-only (agent 403)"
api GET /overview "$OPER"; expect "$CODE" 200 "overview operator"
api GET /audit "$AGENT"; expect "$CODE" 403 "audit operator-only"

echo "== Projekt-Validierung"
api POST /projects "$AGENT" '{"name":"Bad_Name","repo_url":"https://example.invalid/x.git"}'; expect "$CODE" 400 "invalid name 400"
api POST /projects "$AGENT" '{"name":"ca","repo_url":"https://example.invalid/x.git"}'; expect "$CODE" 409 "reserved name 409"
api POST /projects "$AGENT" '{"name":"evil","repo_url":"git@10.0.0.9:x/y.git"}'; expect "$CODE" 400 "private IP repo_url 400"
api POST /projects "$AGENT" '{"name":"evil2","repo_url":"/srv/aiploy-test/shop","compose_path":"../../etc/passwd"}'; expect "$CODE" 400 "compose_path traversal 400"
api POST /projects "$AGENT" '{"name":"fulltest3","repo_url":"/srv/aiploy-test/p7shop"}'; expect "$CODE" 201 "project fulltest3 created"
api POST /projects "$AGENT" '{"name":"fulltest3","repo_url":"/srv/aiploy-test/p7shop"}'; expect "$CODE" 409 "duplicate project 409"
api POST "/projects/fulltest3/verify" "$AGENT" '{}'; expect "$CODE" 200 "verify ok"
api POST /projects "$AGENT" '{"name":"badrepo","repo_url":"/srv/does-not-exist"}'; api POST /projects/badrepo/verify "$AGENT" '{}'; expect "$CODE" 424 "verify broken repo 424"
api GET /projects/fulltest3; expect "$CODE" 200 "get project"
api GET /projects/nichtda; expect "$CODE" 404 "get unknown project 404"
api GET /projects; printf '%s' "$BODY_OUT" | grep -q fulltest3 && ok "project in list" || bad "fulltest3 not in list"

echo "== Token-Scopes und Rechte"
api POST /tokens "$OPER" '{"name":"scoped-fulltest3","role":"agent","scope_project":"fulltest3"}'; expect "$CODE" 201 "scoped token created"
SCOPED=$(printf '%s' "$BODY_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin).get('token',''))")
[ -n "$SCOPED" ] && ok "scoped token received" || bad "scoped token empty"
api GET /projects/p7shop "$SCOPED"; expect "$CODE" 404 "scoped foreign project 404"
api GET /projects/fulltest3 "$SCOPED"; expect "$CODE" 200 "scoped own project 200"
api POST /tokens "$AGENT" '{"name":"x","role":"agent"}'; expect "$CODE" 403 "agent must not create tokens"
api GET /tokens "$AGENT"; expect "$CODE" 403 "agent must not list tokens"
api GET /tokens "$OPER"; expect "$CODE" 200 "operator lists tokens"
api DELETE "/tokens/$(printf '%s' "$BODY_OUT" | python3 -c "import json,sys; ts=json.load(sys.stdin)['tokens']; print([t['id'] for t in ts if t['name']=='scoped-fulltest3'][-1])" 2>/dev/null)" "$OPER"; expect "$CODE" 200 "scoped token revoked"
api GET /whoami "$SCOPED"; expect "$CODE" 401 "revoked token 401"

echo "== Umgebungen anlegen + URLs"
for env in dev preview beta; do
  api POST "/projects/fulltest3/environments/$env" "$AGENT" '{}'; expect "$CODE" 201 "env $env angelegt"
  api POST "/projects/fulltest3/environments/$env" "$AGENT" '{}'; expect "$CODE" 409 "env $env doppelt 409"
done
api POST /projects/fulltest3/environments/staging "$AGENT" '{}'; expect "$CODE" 400 "invalid env 400"
for env in dev preview beta; do
  api GET "/projects/fulltest3/environments/$env"
  URL=$(jget "d['environment']['url']")
  suffix=""; case $env in dev) suffix=".dev.test-03.lan";; preview) suffix=".prev.test-03.lan";; beta) suffix=".beta.test-03.lan";; esac
  case "$URL" in *"$suffix") ok "url $env = $URL";; *) bad "url $env wrong: $URL";; esac
done
for env in preview beta; do
  wait_ready fulltest3 "$env" "$AGENT" 180 && ok "$env ready (reconciler)" || bad "$env not ready"
done

echo "== Deployments: dev mit Branch, Fehlerfaelle, Logs"
git -C /srv/aiploy-test/p7shop checkout -q main 2>/dev/null || true
api POST /projects/fulltest3/environments/dev/deployments "$AGENT" '{"ref":"main"}'; expect "$CODE" 202 "dev deploy accepted"
DEPID=$(jget "d['deployment']['id']")
ST=$(wait_dep "$DEPID" 180)
[ "$ST" = succeeded ] && ok "dev deployment succeeded" || bad "dev deployment state=$ST"
api GET "/deployments/$DEPID"; expect "$CODE" 200 "get deployment"
[ "$(jget "d['deployment']['state']")" = succeeded ] && ok "deployment state succeeded in GET" || bad "deployment state wrong"
api GET "/deployments/$DEPID/logs?stream=build&tail=3"; expect "$CODE" 200 "build logs"
printf '%s' "$BODY_OUT" | grep -q logs && ok "build logs have content" || bad "build logs empty"
api GET "/deployments/$DEPID/logs?stream=run&tail=5"; expect "$CODE" 200 "run logs"
api GET /deployments/dep_gibt_es_nicht; expect "$CODE" 404 "unknown deployment id 404"
api POST /projects/fulltest3/environments/dev/deployments "$AGENT" '{"ref":"branch-does-not-exist-xyz"}'; expect "$CODE" 202 "deploy of unknown ref accepted"
BADDEP=$(jget "d['deployment']['id']")
ST=$(wait_dep "$BADDEP" 120)
[ "$ST" = failed ] && ok "unknown ref -> deployment failed" || bad "unknown ref state=$ST"
api GET "/deployments/$BADDEP"; [ "$(jget "d['deployment']['error']['code']")" = ref_not_found ] && ok "error code ref_not_found" || bad "error code wrong: $(jget "d['deployment']['error']['code']")"

echo "== preview/beta-Verhalten der API"
api POST /projects/fulltest3/environments/preview/deployments "$AGENT" '{"ref":"feature/fremd"}'; expect "$CODE" 409 "preview foreign ref 409"
api POST /projects/fulltest3/environments/preview/reconcile "$AGENT" '{}'; [ "$CODE" = 200 ] && ok "preview reconcile endpoint" || bad "preview reconcile code=$CODE"
api POST /projects/fulltest3/environments/dev/reconcile "$AGENT" '{}'; expect "$CODE" 409 "dev reconcile 409"

echo "== Rollback"
# Zweites erfolgreiches Deployment, damit "previous" existiert.
api POST /projects/fulltest3/environments/dev/deployments "$AGENT" '{"ref":"main"}' >/dev/null
DEP2=$(jget "d['deployment']['id']")
ST=$(wait_dep "$DEP2" 180)
[ "$ST" = succeeded ] && ok "second dev deployment as rollback basis" || bad "second deployment state=$ST"
api POST /projects/fulltest3/environments/dev/rollback "$AGENT" '{"to":"--upload-pack=x"}'; expect "$CODE" 400 "rollback injection 400"
api POST /projects/fulltest3/environments/dev/rollback "$AGENT" '{"to":"previous"}'
if [ "$CODE" = 200 ] || [ "$CODE" = 202 ]; then
  RBDEP=$(jget "d['deployment']['id']")
  ST=$(wait_dep "$RBDEP" 180)
  [ "$ST" = succeeded ] && ok "rollback to previous successful" || bad "rollback state=$ST"
else
  bad "rollback previous code=$CODE (expected 200/202)"
fi

echo "== Secrets"
api PUT /projects/fulltest3/environments/dev/secrets "$AGENT" '{"secrets":{"TEST_KEY":"geheim-wert-123","OTHER":"x"}}'; expect "$CODE" 200 "set secrets"
api GET /projects/fulltest3/environments/dev/secrets; expect "$CODE" 200 "list secrets"
printf '%s' "$BODY_OUT" | grep -q "geheim-wert-123" && bad "secret value visible in GET response" || ok "secret value not in GET response"
printf '%s' "$BODY_OUT" | grep -q TEST_KEY && ok "secret keys listed" || bad "secret keys missing"
api PUT /projects/fulltest3/environments/dev/secrets "$AGENT" '{"secrets":{"bad_key":"x"}}'; expect "$CODE" 400 "invalid secret key 400"
api PUT /projects/fulltest3/environments/dev/secrets "$AGENT" '{"secrets":{"TEST_KEY":null}}'; expect "$CODE" 200 "delete secret (null)"
api GET /projects/fulltest3/environments/dev/secrets; printf '%s' "$BODY_OUT" | grep -q TEST_KEY && bad "secret still present after deletion" || ok "secret deleted"
api PUT /projects/fulltest3/environments/beta/secrets "$AGENT" '{"secrets":{"BETA_KEY":"x"}}'; expect "$CODE" 403 "agent must not set beta secrets"
api PUT /projects/fulltest3/environments/beta/secrets "$OPER" '{"secrets":{"BETA_KEY":"operator-wert"}}'; expect "$CODE" 200 "operator sets beta secret"

echo "== HTTPS/CA/DNS (lokale Domain)"
for body_host in "shop.dev.test-03.lan" "fulltest3.dev.test-03.lan" "fulltest3.prev.test-03.lan" "fulltest3.beta.test-03.lan"; do
  R=$(curl -fsS --max-time 10 --cacert "$CA" --resolve "${body_host}:443:127.0.0.1" "https://${body_host}/healthz" 2>/dev/null || echo FAIL)
  [ "$R" = ok ] && ok "https $body_host healthz ok" || bad "https $body_host healthz ($R)"
done
R=$(curl -s -o /dev/null -w '%{http_code}' --resolve shop.dev.test-03.lan:80:127.0.0.1 http://shop.dev.test-03.lan/)
[ "$R" = 308 ] && ok "http->https 308" || bad "redirect code=$R"
R=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" --resolve ca.test-03.lan:443:127.0.0.1 https://ca.test-03.lan/root.crt)
[ "$R" = 200 ] && ok "ca.root.crt via https" || bad "ca https code=$R"
R=$(curl -s -o /dev/null -w '%{http_code}' --resolve ca.test-03.lan:80:127.0.0.1 http://ca.test-03.lan/root.key)
[ "$R" = 404 ] && ok "ca.root.key not fetchable (404)" || bad "ca.root.key code=$R"
# The root in DER form (phase D): the device key stores install this form;
# it must be the same certificate as the PEM.
R=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" --resolve ca.test-03.lan:443:127.0.0.1 https://ca.test-03.lan/root.cer)
[ "$R" = 200 ] && ok "ca.root.cer (DER) via https" || bad "ca cer code=$R"
FP_PEM=$(curl -s --resolve ca.test-03.lan:443:127.0.0.1 --cacert "$CA" https://ca.test-03.lan/root.crt | openssl x509 -noout -fingerprint -sha256 2>/dev/null)
FP_DER=$(curl -s --resolve ca.test-03.lan:443:127.0.0.1 --cacert "$CA" https://ca.test-03.lan/root.cer | openssl x509 -inform DER -noout -fingerprint -sha256 2>/dev/null)
[ -n "$FP_PEM" ] && [ "$FP_PEM" = "$FP_DER" ] && ok "root.cer is the same certificate as root.crt" || bad "DER root differs or unparsable (pem='$FP_PEM' der='$FP_DER')"
R=$(curl -fsS --cacert "$CA" "${CURL_TLS[@]}" "$API_HTTPS/ping" --resolve api.test-03.lan:443:127.0.0.1 2>/dev/null || echo FAIL)
printf '%s' "$R" | grep -q '"ok":true' && ok "api via https+CA" || bad "api https ($R)"
if command -v dig >/dev/null; then
  A=$(dig @10.10.10.31 +short fulltest3.prev.test-03.lan | head -1)
  [ "$A" = 10.10.10.31 ] && ok "dns wildcard resolves locally" || bad "dns local ($A)"
  A=$(dig @10.10.10.31 +short example.com | head -1)
  [ -n "$A" ] && ok "dns recursion via upstream" || bad "dns recursion empty"
else
  skip "die DNS-Pruefungen" "dig fehlt auf diesem Host"
fi

echo "== Backups (beta mit Volume: p9shop, operator)"
api GET /projects/p9shop/environments/beta/backups "$AGENT"; expect "$CODE" 200 "list backups (agent)"
api POST /projects/p9shop/environments/beta/backups "$AGENT" '{}'; expect "$CODE" 403 "agent must not create backups"
api POST /projects/p9shop/environments/beta/backups "$OPER" '{}'
if [ "$CODE" = 201 ]; then ok "operator created backup"; else bad "operator backup code=$CODE $(printf '%s' "$BODY_OUT" | head -c 300)"; fi
BID=$(printf '%s' "$BODY_OUT" | python3 -c "import json,sys; b=json.load(sys.stdin).get('backups') or []; print(b[-1]['id'] if b else '')" 2>/dev/null || true)
if [ -n "$BID" ]; then
  api POST "/projects/p9shop/environments/beta/backups/$BID/restore" "$OPER" '{}'; expect "$CODE" 202 "operator restore accepted"
  wait_ready p9shop beta "$OPER" 180 && ok "beta ready after restore" || bad "beta not ready after restore"
else
  bad "no backup id for restore"
fi

echo "== Destroy-Rechte"
api DELETE /projects/fulltest3/environments/beta "$AGENT"; expect "$CODE" 403 "agent must not destroy beta"
# Der Name muss neu sein: ein weich geloeschtes Projekt behaelt seinen Namen
# (das Projekt gibt es in der Liste nicht mehr, der Name bleibt belegt) —
# das Loeschen eines nicht vorhandenen Projekts antwortet 404.
WEGNAME="wegdamit-$(date +%s)"
api POST /projects "$AGENT" "{\"name\":\"$WEGNAME\",\"repo_url\":\"/srv/aiploy-test/shop\"}" >/dev/null
api DELETE "/projects/$WEGNAME" "$AGENT"; expect "$CODE" 200 "delete project (without beta)"
api GET "/projects/$WEGNAME"; expect "$CODE" 404 "project after deletion 404"

echo "== Audit"
api GET /audit "$OPER"; expect "$CODE" 200 "read audit"
printf '%s' "$BODY_OUT" | grep -q "project.create\|env.create\|secret.set" && ok "audit entries present" || bad "audit empty/unexpected"

echo "== Rate-Limit (dedizierter Token, Schreiblimit 20/min)"
# The limiter counts per calendar minute: a burst that straddles the
# boundary splits over two minutes and never reaches the limit (seen live
# on 2026-12-22 when the host was busy). The burst starts two seconds into
# a fresh minute.
sleep $(( (60 - $(date +%S) % 60) + 2 ))
api POST /tokens "$OPER" '{"name":"ratelimit-test","role":"agent"}'
RLTOK=$(printf '%s' "$BODY_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin).get('token',''))")
RLHIT=0
for i in $(seq 1 25); do
  C=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $RLTOK" -H 'Content-Type: application/json' -d '{"secrets":{"RL_KEY":"x"}}' "$API/projects/fulltest3/environments/dev/secrets")
  [ "$C" = 429 ] && RLHIT=1
done
[ "$RLHIT" = 1 ] && ok "rate limit 429 after >20 writes" || bad "no 429 observed"
api GET /tokens "$OPER" >/dev/null

echo
echo "FULL-FUNCTION: $PASS passed, $FAIL failed, $SKIP skipped"
if [ -n "$SKIPPED" ]; then
  echo "SKIPPED PARTS:$SKIPPED"
fi
[ "$FAIL" -eq 0 ]
