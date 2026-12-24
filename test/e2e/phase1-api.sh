#!/usr/bin/env bash
# Phase-1 API end-to-end test (FEAS-02): an agent creates a project, deploys
# the stack and gets a healthy HTTPS URL. Runs on the hosting host against
# the loopback API (127.0.0.1:8080).
#
# The suite ASSERTS what it prints. Before it only PRINTED the deployment
# state and swallowed a failing curl ("|| echo HTTPS healthz FAIL"), so the
# script always exited 0 — while verifikation.md (FEAS-02) cites it as the
# proof "deploy succeeded, HTTPS URL healthy". Now:
#   * the deployment must reach the state "succeeded",
#   * the HTTPS health check must answer with HTTP 200,
#   * a failing curl (curl -fsS) is counted as a FAIL and never hidden.
#
# Result: PASS/FAIL lines + summary counter, exit != 0 on FAIL.
set -uo pipefail
API=http://127.0.0.1:8080/v1
AGENT=$(awk '/^agent:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt 2>/dev/null)
H="Authorization: Bearer $AGENT"
PASS=0; FAIL=0
ok(){ echo "PASS  $*"; PASS=$((PASS+1)); }
bad(){ echo "FAIL  $*"; FAIL=$((FAIL+1)); }
info(){ echo "   $*"; }
[ -n "$AGENT" ] || { echo "kein Agent-Token in /var/lib/aiploy/bootstrap-tokens.txt"; exit 2; }
# http METHOD PATH [BODY] -> CODE (HTTP status), BODY_OUT (answer without the
# status line) and CURL_RC (the exit code of curl: 0 = the transfer worked).
http(){
  local method=$1 path=$2 body=${3:-}
  CURL_RC=0
  if [ -n "$body" ]; then
    BODY_OUT=$(curl -sS -X "$method" -H "$H" -H 'Content-Type: application/json' -d "$body" -w '\n%{http_code}' "$API$path") || CURL_RC=$?
  else
    BODY_OUT=$(curl -sS -X "$method" -H "$H" -w '\n%{http_code}' "$API$path") || CURL_RC=$?
  fi
  CODE=$(printf '%s' "$BODY_OUT" | tail -1)
  BODY_OUT=$(printf '%s' "$BODY_OUT" | sed '$d')
}

echo "== Creating the test repo (if needed)"
REPO=/srv/aiploy-test/shop
if [ ! -d "$REPO/.git" ]; then
  mkdir -p "$REPO"
  cp /root/ai-ploy/spikes/s1-caddy-compose/stack/Dockerfile /root/ai-ploy/spikes/s1-caddy-compose/stack/compose.yaml /root/ai-ploy/spikes/s1-caddy-compose/stack/aiploy.yaml /root/ai-ploy/spikes/s1-caddy-compose/stack/index.html "$REPO/" \
    || { bad "das Test-Repo $REPO liess sich nicht anlegen"; echo; echo "PHASE1-API: $PASS passed, $FAIL failed"; exit 1; }
  cd "$REPO" || exit 1
  git init -b main -q
  git config user.email test@aiploy.local
  git config user.name aiploy-test
  git add -A && git commit -qm "spike stack"
fi
[ -d "$REPO/.git" ] && ok "das Test-Repo $REPO ist bereit" || bad "das Test-Repo $REPO fehlt"
git -C "$REPO" log --oneline -1

echo "== Projekt anlegen (409 ok bei Wiederholung)"
http POST /projects "{\"name\":\"shop\",\"repo_url\":\"$REPO\"}"
echo "$BODY_OUT"
case "$CODE" in
  201) ok "Projekt shop angelegt (201)";;
  409) ok "Projekt shop existiert bereits (409)";;
  *) bad "Projekt shop: HTTP $CODE (erwartet 201 oder 409)";;
esac

echo "== Verify"
http POST /projects/shop/verify '{}'
echo "$BODY_OUT"
[ "$CODE" = 200 ] && ok "verify ok (200)" || bad "verify: HTTP $CODE (erwartet 200)"

echo "== Umgebung dev anlegen (409 ok bei Wiederholung)"
http POST /projects/shop/environments/dev '{}'
echo "$BODY_OUT"
case "$CODE" in
  201) ok "Umgebung dev angelegt (201)";;
  409) ok "Umgebung dev existiert bereits (409)";;
  *) bad "Umgebung dev: HTTP $CODE (erwartet 201 oder 409)";;
esac

echo "== Deployment starten"
http POST /projects/shop/environments/dev/deployments '{"ref":"main"}'
echo "$BODY_OUT"
[ "$CODE" = 202 ] && ok "Deployment angenommen (202)" || bad "Deployment: HTTP $CODE (erwartet 202)"
DEPID=$(printf '%s' "$BODY_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin)['deployment']['id'])" 2>/dev/null || echo "")
echo "deployment=$DEPID"
[ -n "$DEPID" ] && ok "Deployment-ID $DEPID" || bad "die Antwort enthaelt keine Deployment-ID"

echo "== Pollen"
STATE=""; PHASE=""
if [ -n "$DEPID" ]; then
  for i in $(seq 1 60); do
    http GET "/deployments/$DEPID"
    ST="$BODY_OUT"
    STATE=$(printf '%s' "$ST" | python3 -c "import json,sys; print(json.load(sys.stdin)['deployment']['state'])" 2>/dev/null || echo "?")
    PHASE=$(printf '%s' "$ST" | python3 -c "import json,sys; d=json.load(sys.stdin)['deployment']; print(d.get('phase',''))" 2>/dev/null || echo "?")
    echo "  [$i] state=$STATE phase=$PHASE"
    if [ "$STATE" = "succeeded" ] || [ "$STATE" = "failed" ]; then
      # sed instead of head: 'head' would close the pipe early and the
      # SIGPIPE would make the pipeline fail (pipefail).
      printf '%s\n' "$ST" | python3 -m json.tool | sed -n '1,40p'
      break
    fi
    sleep 3
  done
fi
if [ "$STATE" = "succeeded" ]; then
  ok "das Deployment ist succeeded"
else
  bad "das Deployment ist $STATE (erwartet succeeded)"
fi

echo "== Umgebungsstatus"
http GET /projects/shop/environments/dev
printf '%s\n' "$BODY_OUT" | python3 -m json.tool
[ "$CODE" = 200 ] && ok "Umgebungsstatus gelesen (200)" || bad "Umgebungsstatus: HTTP $CODE (erwartet 200)"

echo "== HTTPS via the issued CA"
# ca_dir from the platform config (offline CA: /var/lib/aiploy/pki)
CA_DIR=$(awk -F': ' '/^ca_dir:/{print $2}' /etc/aiploy/config.yaml 2>/dev/null)
CA="${CA_DIR:-/var/lib/caddy/.local/share/caddy/pki/authorities/local}/root.crt"
echo "-- healthz:"
HEALTH_RC=0
HEALTH_OUT=$(curl -fsS --cacert "$CA" --capath /tmp --resolve shop.dev.test-03.lan:443:127.0.0.1 -w '\n%{http_code}' https://shop.dev.test-03.lan/healthz) || HEALTH_RC=$?
HEALTH_CODE=$(printf '%s' "$HEALTH_OUT" | tail -1)
HEALTH_BODY=$(printf '%s' "$HEALTH_OUT" | sed '$d')
echo "$HEALTH_BODY"
if [ "$HEALTH_RC" -ne 0 ]; then
  bad "HTTPS healthz: curl ist fehlgeschlagen (rc=$HEALTH_RC)"
elif [ "$HEALTH_CODE" != "200" ]; then
  bad "HTTPS healthz: HTTP $HEALTH_CODE (erwartet 200)"
else
  ok "HTTPS healthz antwortet mit 200"
fi
echo "-- index:"
INDEX_RC=0
INDEX_OUT=$(curl -fsS --cacert "$CA" --resolve shop.dev.test-03.lan:443:127.0.0.1 https://shop.dev.test-03.lan/) || INDEX_RC=$?
if [ "$INDEX_RC" -ne 0 ]; then
  bad "HTTPS index: curl ist fehlgeschlagen (rc=$INDEX_RC)"
else
  ok "HTTPS index ist erreichbar"
  printf '%s\n' "$INDEX_OUT" | sed -n '1,3p'
fi

echo "== Build-Log (letzte Zeilen)"
LOG_RC=0
LOG_OUT=$(curl -fsS -H "$H" "$API/deployments/$DEPID/logs?stream=build&tail=5") || LOG_RC=$?
if [ "$LOG_RC" -ne 0 ]; then
  bad "Build-Log: curl ist fehlgeschlagen (rc=$LOG_RC)"
else
  printf '%s' "$LOG_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin).get('logs','')[-800:])" 2>/dev/null
  ok "Build-Log gelesen"
fi

echo
echo "PHASE1-API: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
