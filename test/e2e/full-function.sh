#!/usr/bin/env bash
# Vollständiger Funktionstest von ai-ploy über die lokale Domain (test-03.lan).
# Lauf auf dem Hosting-Host (.31). Deckt alle Funktionen ab, die lokal prüfbar sind.
# Ergebnis: PASS/FAIL-Zeilen + Abschlusszähler, Exit != 0 bei FAIL.
set -uo pipefail
API=http://127.0.0.1:8080/v1
API_HTTPS=https://api.test-03.lan/v1
CA=/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt
AGENT=$(awk '/^agent:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt)
OPER=$(awk '/^operator:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt)
PASS=0; FAIL=0
ok(){ echo "PASS  $*"; PASS=$((PASS+1)); }
info(){ echo "   $*"; }
bad(){ echo "FAIL  $*"; FAIL=$((FAIL+1)); }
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
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$API/ping"); [ "$CODE" = 200 ] && ok "ping ohne Auth" || bad "ping code=$CODE"
api GET /whoami; expect "$CODE" 200 "whoami agent"; [ "$(jget "d['role']")" = agent ] && ok "whoami role=agent" || bad "whoami role falsch"
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$API/whoami"); expect "$CODE" 401 "whoami ohne Token 401"
api GET /health; expect "$CODE" 200 "health"; printf '%s' "$BODY_OUT" | grep -q '"docker":"ok"' && ok "health docker ok" || bad "health docker nicht ok"
api GET /overview "$AGENT"; expect "$CODE" 403 "overview nur operator (agent 403)"
api GET /overview "$OPER"; expect "$CODE" 200 "overview operator"
api GET /audit "$AGENT"; expect "$CODE" 403 "audit nur operator"

echo "== Projekt-Validierung"
api POST /projects "$AGENT" '{"name":"Bad_Name","repo_url":"https://example.invalid/x.git"}'; expect "$CODE" 400 "invalid name 400"
api POST /projects "$AGENT" '{"name":"ca","repo_url":"https://example.invalid/x.git"}'; expect "$CODE" 409 "reservierter Name 409"
api POST /projects "$AGENT" '{"name":"evil","repo_url":"git@10.0.0.9:x/y.git"}'; expect "$CODE" 400 "private IP repo_url 400"
api POST /projects "$AGENT" '{"name":"evil2","repo_url":"/srv/aiploy-test/shop","compose_path":"../../etc/passwd"}'; expect "$CODE" 400 "compose_path traversal 400"
api POST /projects "$AGENT" '{"name":"fulltest3","repo_url":"/srv/aiploy-test/p7shop"}'; expect "$CODE" 201 "projekt fulltest3 angelegt"
api POST /projects "$AGENT" '{"name":"fulltest3","repo_url":"/srv/aiploy-test/p7shop"}'; expect "$CODE" 409 "projekt doppelt 409"
api POST "/projects/fulltest3/verify" "$AGENT" '{}'; expect "$CODE" 200 "verify ok"
api POST /projects "$AGENT" '{"name":"badrepo","repo_url":"/srv/gibt-es-nicht"}'; api POST /projects/badrepo/verify "$AGENT" '{}'; expect "$CODE" 424 "verify kaputtes Repo 424"
api GET /projects/fulltest3; expect "$CODE" 200 "get project"
api GET /projects/nichtda; expect "$CODE" 404 "get unbekanntes Projekt 404"
api GET /projects; printf '%s' "$BODY_OUT" | grep -q fulltest3 && ok "projekt in Liste" || bad "fulltest3 nicht in Liste"

echo "== Token-Scopes und Rechte"
api POST /tokens "$OPER" '{"name":"scoped-fulltest3","role":"agent","scope_project":"fulltest3"}'; expect "$CODE" 201 "scoped token erstellt"
SCOPED=$(printf '%s' "$BODY_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin).get('token',''))")
[ -n "$SCOPED" ] && ok "scoped token erhalten" || bad "scoped token leer"
api GET /projects/p7shop "$SCOPED"; expect "$CODE" 404 "scoped fremdes Projekt 404"
api GET /projects/fulltest3 "$SCOPED"; expect "$CODE" 200 "scoped eigenes Projekt 200"
api POST /tokens "$AGENT" '{"name":"x","role":"agent"}'; expect "$CODE" 403 "agent darf keine Tokens erstellen"
api GET /tokens "$AGENT"; expect "$CODE" 403 "agent darf Tokens nicht listen"
api GET /tokens "$OPER"; expect "$CODE" 200 "operator listet Tokens"
api DELETE "/tokens/$(printf '%s' "$BODY_OUT" | python3 -c "import json,sys; ts=json.load(sys.stdin)['tokens']; print([t['id'] for t in ts if t['name']=='scoped-fulltest3'][0])" 2>/dev/null)" "$OPER"; expect "$CODE" 200 "scoped token widerrufen"
api GET /whoami "$SCOPED"; expect "$CODE" 401 "widerrufenes Token 401"

echo "== Umgebungen anlegen + URLs"
for env in dev preview beta; do
  api POST "/projects/fulltest3/environments/$env" "$AGENT" '{}'; expect "$CODE" 201 "env $env angelegt"
  api POST "/projects/fulltest3/environments/$env" "$AGENT" '{}'; expect "$CODE" 409 "env $env doppelt 409"
done
api POST /projects/fulltest3/environments/staging "$AGENT" '{}'; expect "$CODE" 400 "ungueltige env 400"
for env in dev preview beta; do
  api GET "/projects/fulltest3/environments/$env"
  URL=$(jget "d['environment']['url']")
  suffix=""; case $env in dev) suffix=".dev.test-03.lan";; preview) suffix=".prev.test-03.lan";; beta) suffix=".beta.test-03.lan";; esac
  case "$URL" in *"$suffix") ok "url $env = $URL";; *) bad "url $env falsch: $URL";; esac
done
for env in preview beta; do
  wait_ready fulltest3 "$env" "$AGENT" 180 && ok "$env bereit (Reconciler)" || bad "$env nicht bereit"
done

echo "== Deployments: dev mit Branch, Fehlerfaelle, Logs"
git -C /srv/aiploy-test/p7shop checkout -q main 2>/dev/null || true
api POST /projects/fulltest3/environments/dev/deployments "$AGENT" '{"ref":"main"}'; expect "$CODE" 202 "dev deploy angenommen"
DEPID=$(jget "d['deployment']['id']")
ST=$(wait_dep "$DEPID" 180)
[ "$ST" = succeeded ] && ok "dev deployment succeeded" || bad "dev deployment state=$ST"
api GET "/deployments/$DEPID"; expect "$CODE" 200 "get deployment"
[ "$(jget "d['deployment']['state']")" = succeeded ] && ok "deployment state succeeded im GET" || bad "deployment state falsch"
api GET "/deployments/$DEPID/logs?stream=build&tail=3"; expect "$CODE" 200 "build logs"
printf '%s' "$BODY_OUT" | grep -q logs && ok "build logs inhalt vorhanden" || bad "build logs leer"
api GET "/deployments/$DEPID/logs?stream=run&tail=5"; expect "$CODE" 200 "run logs"
api GET /deployments/dep_gibt_es_nicht; expect "$CODE" 404 "unbekannte deployment-id 404"
api POST /projects/fulltest3/environments/dev/deployments "$AGENT" '{"ref":"branch-gibt-es-nicht-xyz"}'; expect "$CODE" 202 "deploy unbekannter ref angenommen"
BADDEP=$(jget "d['deployment']['id']")
ST=$(wait_dep "$BADDEP" 120)
[ "$ST" = failed ] && ok "unbekannter ref -> deployment failed" || bad "unbekannter ref state=$ST"
api GET "/deployments/$BADDEP"; [ "$(jget "d['deployment']['error']['code']")" = ref_not_found ] && ok "fehlercode ref_not_found" || bad "fehlercode falsch: $(jget "d['deployment']['error']['code']")"

echo "== preview/beta-Verhalten der API"
api POST /projects/fulltest3/environments/preview/deployments "$AGENT" '{"ref":"feature/fremd"}'; expect "$CODE" 409 "preview fremder ref 409"
api POST /projects/fulltest3/environments/preview/reconcile "$AGENT" '{}'; [ "$CODE" = 200 ] && ok "preview reconcile-endpoint" || bad "preview reconcile code=$CODE"
api POST /projects/fulltest3/environments/dev/reconcile "$AGENT" '{}'; expect "$CODE" 409 "dev reconcile 409"

echo "== Rollback"
# Zweites erfolgreiches Deployment, damit "previous" existiert.
api POST /projects/fulltest3/environments/dev/deployments "$AGENT" '{"ref":"main"}' >/dev/null
DEP2=$(jget "d['deployment']['id']")
ST=$(wait_dep "$DEP2" 180)
[ "$ST" = succeeded ] && ok "zweites dev-deployment fuer rollback-basis" || bad "zweites deployment state=$ST"
api POST /projects/fulltest3/environments/dev/rollback "$AGENT" '{"to":"--upload-pack=x"}'; expect "$CODE" 400 "rollback injection 400"
api POST /projects/fulltest3/environments/dev/rollback "$AGENT" '{"to":"previous"}'
if [ "$CODE" = 200 ] || [ "$CODE" = 202 ]; then
  RBDEP=$(jget "d['deployment']['id']")
  ST=$(wait_dep "$RBDEP" 180)
  [ "$ST" = succeeded ] && ok "rollback previous erfolgreich" || bad "rollback state=$ST"
else
  bad "rollback previous code=$CODE (erwartet 200/202)"
fi

echo "== Secrets"
api PUT /projects/fulltest3/environments/dev/secrets "$AGENT" '{"secrets":{"TEST_KEY":"geheim-wert-123","OTHER":"x"}}'; expect "$CODE" 200 "secrets setzen"
api GET /projects/fulltest3/environments/dev/secrets; expect "$CODE" 200 "secrets listen"
printf '%s' "$BODY_OUT" | grep -q "geheim-wert-123" && bad "secret-wert in GET-Antwort sichtbar" || ok "secret-wert nicht in GET-Antwort"
printf '%s' "$BODY_OUT" | grep -q TEST_KEY && ok "secret-schluessel aufgelistet" || bad "secret-schluessel fehlt"
api PUT /projects/fulltest3/environments/dev/secrets "$AGENT" '{"secrets":{"bad_key":"x"}}'; expect "$CODE" 400 "ungueltiger secret-key 400"
api PUT /projects/fulltest3/environments/dev/secrets "$AGENT" '{"secrets":{"TEST_KEY":null}}'; expect "$CODE" 200 "secret loeschen (null)"
api GET /projects/fulltest3/environments/dev/secrets; printf '%s' "$BODY_OUT" | grep -q TEST_KEY && bad "secret nach Loeschung noch da" || ok "secret geloescht"
api PUT /projects/fulltest3/environments/beta/secrets "$AGENT" '{"secrets":{"BETA_KEY":"x"}}'; expect "$CODE" 403 "agent darf beta-secrets nicht setzen"
api PUT /projects/fulltest3/environments/beta/secrets "$OPER" '{"secrets":{"BETA_KEY":"operator-wert"}}'; expect "$CODE" 200 "operator setzt beta-secret"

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
[ "$R" = 404 ] && ok "ca.root.key nicht abrufbar (404)" || bad "ca.root.key code=$R"
R=$(curl -fsS --cacert "$CA" "$API_HTTPS/ping" --resolve api.test-03.lan:443:127.0.0.1 2>/dev/null || echo FAIL)
printf '%s' "$R" | grep -q '"ok":true' && ok "api via https+ca origin" || bad "api https ($R)"
if command -v dig >/dev/null; then
  A=$(dig @10.10.10.31 +short fulltest3.prev.test-03.lan | head -1)
  [ "$A" = 10.10.10.31 ] && ok "dns wildcard lokal aufloesung" || bad "dns lokal ($A)"
  A=$(dig @10.10.10.31 +short example.com | head -1)
  [ -n "$A" ] && ok "dns rekursion via upstream" || bad "dns rekursion leer"
else
  info "dig fehlt, DNS-Pruefung uebersprungen"
fi

echo "== Backups (beta mit Volume: p9shop, operator)"
api GET /projects/p9shop/environments/beta/backups "$AGENT"; expect "$CODE" 200 "backups listen (agent)"
api POST /projects/p9shop/environments/beta/backups "$AGENT" '{}'; expect "$CODE" 403 "agent darf kein backup erstellen"
api POST /projects/p9shop/environments/beta/backups "$OPER" '{}'
if [ "$CODE" = 201 ]; then ok "operator backup erstellt"; else bad "operator backup code=$CODE $(printf '%s' "$BODY_OUT" | head -c 300)"; fi
BID=$(printf '%s' "$BODY_OUT" | python3 -c "import json,sys; b=json.load(sys.stdin).get('backups') or []; print(b[-1]['id'] if b else '')" 2>/dev/null || true)
if [ -n "$BID" ]; then
  api POST "/projects/p9shop/environments/beta/backups/$BID/restore" "$OPER" '{}'; expect "$CODE" 202 "operator restore angenommen"
  wait_ready p9shop beta "$OPER" 180 && ok "beta nach restore bereit" || bad "beta nach restore nicht bereit"
else
  bad "keine backup-id fuer restore"
fi

echo "== Destroy-Rechte"
api DELETE /projects/fulltest3/environments/beta "$AGENT"; expect "$CODE" 403 "agent darf beta nicht zerstoeren"
api POST /projects "$AGENT" '{"name":"wegdamit","repo_url":"/srv/aiploy-test/shop"}' >/dev/null
api DELETE /projects/wegdamit "$AGENT"; expect "$CODE" 200 "projekt loeschen (ohne beta)"
api GET /projects/wegdamit; expect "$CODE" 404 "projekt nach Loeschung 404"

echo "== Audit"
api GET /audit "$OPER"; expect "$CODE" 200 "audit lesen"
printf '%s' "$BODY_OUT" | grep -q "project.create\|env.create\|secret.set" && ok "audit-eintraege vorhanden" || bad "audit leer/unerwartet"

echo "== Rate-Limit (dedizierter Token, Schreiblimit 20/min)"
api POST /tokens "$OPER" '{"name":"ratelimit-test","role":"agent"}'
RLTOK=$(printf '%s' "$BODY_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin).get('token',''))")
RLHIT=0
for i in $(seq 1 25); do
  C=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $RLTOK" -H 'Content-Type: application/json' -d '{"secrets":{"RL_KEY":"x"}}' "$API/projects/fulltest3/environments/dev/secrets")
  [ "$C" = 429 ] && RLHIT=1
done
[ "$RLHIT" = 1 ] && ok "rate-limit 429 nach >20 Schreibaufrufen" || bad "kein 429 beobachtet"
api GET /tokens "$OPER" >/dev/null

echo
echo "FULL-FUNCTION: $PASS bestanden, $FAIL fehlgeschlagen"
[ "$FAIL" -eq 0 ]
