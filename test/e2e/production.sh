#!/usr/bin/env bash
# Production end-to-end test (phase D, SEC-18/OPS-10; spec 07 §4.2/§4.3).
# Runs on the hosting host as root, over the loopback API with the bootstrap
# operator and agent tokens. Covers:
#   - agents have no access to production: every route 403 (create,
#     GET env/deployments/logs/secrets/backups, PUT secrets, rollback,
#     deploy, reconcile, cancel, GET deployment, destroy, delete project)
#     and production is omitted from the agent's project view;
#   - releases: only stable tags, newest first, annotated tags peeled;
#   - operator: promote by stable tag (202), source promote, pin after
#     success, content over HTTPS, idempotent re-promote (200), promote of
#     the next tag, rollback previous, the pin stays;
#   - backups (only with the named-volume stack): create/list/restore with a
#     marker in the volume, agent 403 on list/create/restore;
#   - destroy production and delete the project are operator only;
#   - cleanup of the repo, containers, volumes and the project row.
# Result: PASS/FAIL lines + summary counter, exit != 0 on FAIL.
set -uo pipefail
API=http://127.0.0.1:8080/v1
PROJ=prodshop
REPO=/srv/aiploy-test/prod-e2e
DOMAIN=$(awk -F': ' '/^domain:/{print $2}' /etc/aiploy/config.yaml 2>/dev/null)
CA_DIR=$(awk -F': ' '/^ca_dir:/{print $2}' /etc/aiploy/config.yaml 2>/dev/null)
CA_DIR=${CA_DIR:-/var/lib/caddy/.local/share/caddy/pki/authorities/local}
CA="$CA_DIR/root.crt"
AGENT=$(awk '/^agent:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt 2>/dev/null)
OPER=$(awk '/^operator:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt 2>/dev/null)
[ -n "$DOMAIN" ] || { echo "no domain in /etc/aiploy/config.yaml — runs on the hosting host"; exit 2; }
[ -n "$AGENT" ] && [ -n "$OPER" ] || { echo "bootstrap tokens missing (/var/lib/aiploy/bootstrap-tokens.txt)"; exit 2; }
PASS=0; FAIL=0; SKIP=0
SKIPPED=""
ok(){ echo "PASS  $*"; PASS=$((PASS+1)); }
info(){ echo "   $*"; }
bad(){ echo "FAIL  $*"; FAIL=$((FAIL+1)); }
# skip PART REASON: der Teil konnte nicht laufen (eine Voraussetzung fehlt).
# Er wird gezaehlt und in der Zusammenfassung genannt — ein stillschweigend
# uebersprungener Teil darf nicht wie ein vollstaendiger Lauf aussehen.
skip(){ echo "SKIP  $1: $2"; SKIP=$((SKIP+1)); SKIPPED="$SKIPPED
  $1 ($2)"; }
# api METHOD PATH [TOKEN] [BODY] -> setzt CODE und BODY_OUT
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
wait_dep(){ # $1=dep-id $2=timeout -> echo state (operator token: agents see production not)
  local end=$((SECONDS+$2))
  while [ $SECONDS -lt $end ]; do
    api GET "/deployments/$1" "$OPER"
    st=$(printf '%s' "$BODY_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin)['deployment']['state'])" 2>/dev/null || echo "?")
    case "$st" in succeeded|failed) printf '%s' "$st"; return 0;; esac
    sleep 3
  done
  printf 'timeout'
}
wait_ready(){ # $1=timeout (productions env, operator token)
  local end=$((SECONDS+$1)) st
  while [ $SECONDS -lt $end ]; do
    api GET "/projects/$PROJ/environments/production" "$OPER"
    st=$(printf '%s' "$BODY_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin)['environment']['state'])" 2>/dev/null || echo "?")
    [ "$st" = ready ] && return 0
    sleep 3
  done
  return 1
}
prod_content(){ # Inhalt der Production-URL über HTTPS (Platform-CA, --resolve)
  curl -fsS --max-time 15 --cacert "$CA" --resolve "$PROJ.$DOMAIN:443:127.0.0.1" "https://$PROJ.$DOMAIN/" 2>/dev/null || echo FETCH-FAIL
}
prod_worker(){ # Container des worker-Service (Named Volume) im base-Projekt ODER im
  # aktiven Blue-Green-Slot (nach einem Restore stellt der Redeploy in einem Slot bereit).
  # Der Restore stellt den Stack neu auf: der Container ist in diesem Moment
  # nicht da — die Abfrage wartet, bis er laeuft (sonst meldete der Test
  # einen falschen Fehler).
  local i out
  for i in $(seq 1 30); do
    out=$(docker ps --format '{{.ID}} {{.Label "com.docker.compose.project"}} {{.Label "com.docker.compose.service"}}' 2>/dev/null \
      | awk -v p="aiploy-$PROJ-production" -v s=worker '$2==p || $2==p"-a" || $2==p"-b" {if ($3==s) {print $1; exit}}')
    if [ -n "$out" ]; then echo "$out"; return 0; fi
    sleep 2
  done
  echo ""
  return 1
}

# A previous run leaves project prodshop behind (deleted names stay
# reserved): environments via the API, containers/networks/volumes via
# Docker, the soft-deleted project row directly in the database.
cleanup_previous_run(){
  local prev_oper e p
  prev_oper=$(awk '/^operator:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt 2>/dev/null)
  [ -n "$prev_oper" ] || return 0
  curl -sS -X DELETE -H "Authorization: Bearer $prev_oper" "$API/projects/$PROJ/environments/production" -o /dev/null 2>/dev/null
  sleep 2
  curl -sS -X DELETE -H "Authorization: Bearer $prev_oper" "$API/projects/$PROJ" -o /dev/null 2>/dev/null
  for p in $(docker ps -a --filter label=com.docker.compose.project --format '{{.Label "com.docker.compose.project"}}' 2>/dev/null | grep "^aiploy-$PROJ" | sort -u); do
    docker compose -p "$p" down --remove-orphans --timeout 3 >/dev/null 2>&1
  done
  # The checkouts of the previous run keep their old remote in .git/config:
  # a new project row with the same name would fetch from the stale URL
  # (found live: the releases call answered 424 for the removed repo).
  rm -rf "/var/lib/aiploy/work/$PROJ"
  docker network ls --format '{{.Name}}' 2>/dev/null | grep "$PROJ" | while read -r n; do docker network rm "$n" >/dev/null 2>&1; done
  docker volume ls -q --filter label=com.docker.compose.project 2>/dev/null | grep "^aiploy-$PROJ" | while read -r v; do docker volume rm "$v" >/dev/null 2>&1; done
  python3 - <<PY 2>/dev/null
import sqlite3
c = sqlite3.connect("/var/lib/aiploy/aiploy.db", timeout=10)
c.execute("BEGIN IMMEDIATE")
c.execute("delete from volume_quotas where environment_id in (select id from environments where project='$PROJ')")
c.execute("delete from secrets where environment_id in (select id from environments where project='$PROJ')")
c.execute("delete from deployments where project='$PROJ'")
c.execute("delete from environments where project='$PROJ'")
c.execute("delete from projects where name='$PROJ'")
c.commit()
PY
}
cleanup_previous_run

echo "== Test-Stack mit stabilen Tags"
if [ -d /srv/aiploy-test/p9shop ]; then
  SRC=/srv/aiploy-test/p9shop
else
  SRC=/srv/aiploy-test/shop
  info "/srv/aiploy-test/p9shop fehlt — Fallback: $SRC"
fi
if [ ! -d "$SRC" ]; then
  bad "kein Test-Stack unter /srv/aiploy-test/p9shop oder /srv/aiploy-test/shop"
  echo; echo "PRODUCTION: $PASS passed, $FAIL failed"; exit 1
fi
HAS_VOLUME=0
rm -rf "$REPO"; cp -a "$SRC" "$REPO"
# Frische History im Test-Repo: deterministische Tag-Reihenfolge über feste
# Committer-Daten der annotierten Tags (neueste Creation-Date zuerst).
( cd "$REPO" || exit 1
  rm -rf .git
  [ -f compose.yaml ] || printf 'services:\n  web:\n    build: .\n' > compose.yaml
  git init -b main -q
  git config user.email t@aiploy.local; git config user.name aiploy-test
  printf '<!doctype html>\n<html><head><meta charset="utf-8"><title>prod-e2e</title></head>\n<body><h1>prod-e2e</h1><p>PROD-E2E v1</p></body></html>\n' > index.html
  git add -A; git commit -qm "prod-e2e v1"
  GIT_COMMITTER_DATE='2026-12-22T10:00:00 +0000' git tag -a v1.0.0 -m v1.0.0
  printf '<!doctype html>\n<html><head><meta charset="utf-8"><title>prod-e2e</title></head>\n<body><h1>prod-e2e</h1><p>PROD-E2E v2</p></body></html>\n' > index.html
  git commit -qam "prod-e2e v2"
  GIT_COMMITTER_DATE='2026-12-22T11:00:00 +0000' git tag -a v2.0.0 -m v2.0.0
  git tag v3.0.0-rc1; git tag v3.0.0-beta.1
) || { bad "Test-Repo $REPO konnte nicht angelegt werden"; echo; echo "PRODUCTION: $PASS passed, $FAIL failed"; exit 1; }
grep -q 'state:' "$REPO/compose.yaml" 2>/dev/null && HAS_VOLUME=1
if [ "$HAS_VOLUME" = 1 ]; then
  info "Stack mit benanntem Volume (state) — Backup-Teil läuft"
else
  skip "Backup-Teil (benanntes Volume)" "der Stack hat kein benanntes Volume"
fi

echo "== Projekt + Production-Rechte"
api POST /projects "$AGENT" "{\"name\":\"$PROJ\",\"repo_url\":\"$REPO\"}"; expect "$CODE" 201 "project $PROJ created"
api POST "/projects/$PROJ/verify" "$AGENT" '{}'; expect "$CODE" 200 "verify ok"
api POST "/projects/$PROJ/environments/production" "$AGENT" '{}'; expect "$CODE" 403 "agent must not create production"
api POST "/projects/$PROJ/environments/production" "$OPER" '{"access_mode":"public"}'; expect "$CODE" 400 "access_mode public on a lan platform 400"
api POST "/projects/$PROJ/environments/production" "$OPER" '{}'; expect "$CODE" 201 "operator creates production"
api POST "/projects/$PROJ/environments/production" "$OPER" '{}'; expect "$CODE" 409 "duplicate production 409"

echo "== Agent: Production unsichtbar (403 / nicht in Listen)"
api GET "/projects/$PROJ/environments/production" "$AGENT"; expect "$CODE" 403 "agent GET production env 403"
api GET "/projects/$PROJ/environments/production/deployments" "$AGENT"; expect "$CODE" 403 "agent GET production deployments 403"
api GET "/projects/$PROJ/environments/production/logs" "$AGENT"; expect "$CODE" 403 "agent GET production logs 403"
api GET "/projects/$PROJ/environments/production/secrets" "$AGENT"; expect "$CODE" 403 "agent GET production secrets 403"
api PUT "/projects/$PROJ/environments/production/secrets" "$AGENT" '{"secrets":{"PKEY":"v"}}'; expect "$CODE" 403 "agent PUT production secrets 403"
api GET "/projects/$PROJ/environments/production/backups" "$AGENT"; expect "$CODE" 403 "agent GET production backups 403"
api POST "/projects/$PROJ/environments/production/backups" "$AGENT" '{}'; expect "$CODE" 403 "agent create production backup 403"
api POST "/projects/$PROJ/environments/production/backups/none/restore" "$AGENT" '{}'; expect "$CODE" 403 "agent restore production backup 403"
api POST "/projects/$PROJ/environments/production/rollback" "$AGENT" '{"to":"previous"}'; expect "$CODE" 403 "agent rollback production 403"
api POST "/projects/$PROJ/environments/production/deployments" "$AGENT" '{"ref":"main"}'; expect "$CODE" 403 "agent deploy production 403 (not 409)"
api POST "/projects/$PROJ/environments/production/reconcile" "$AGENT" '{}'; expect "$CODE" 403 "agent reconcile production 403"
api GET "/projects/$PROJ" "$AGENT"; expect "$CODE" 200 "agent get project"
AGENVS=$(jget "[e['env'] for e in d['project']['environments']]")
printf '%s' "$AGENVS" | grep -q production && bad "agent sees production in project: $AGENVS" || ok "agent project view has no production ($AGENVS)"
api GET "/projects/$PROJ" "$OPER"; expect "$CODE" 200 "operator get project"
OPENVS=$(jget "[e['env'] for e in d['project']['environments']]")
printf '%s' "$OPENVS" | grep -q production && ok "operator project view shows production" || bad "operator project view lacks production ($OPENVS)"

echo "== Releases: nur stabile Tags, neueste zuerst (annotiert, peeled)"
api GET "/projects/$PROJ/releases" "$OPER"; expect "$CODE" 200 "releases operator"
RELTAGS=$(jget "[r['tag'] for r in d['releases']]")
[ "$RELTAGS" = "['v2.0.0', 'v1.0.0']" ] && ok "releases newest first, stable only ($RELTAGS)" || bad "releases wrong: $RELTAGS"
api GET "/projects/$PROJ/releases" "$AGENT"; expect "$CODE" 200 "releases readable by agent"

echo "== Promote, Idempotenz, Rollback, Pin"
api POST "/projects/$PROJ/environments/production/promote" "$OPER" '{"tag":"v9.9.9"}'; expect "$CODE" 400 "promote unknown tag 400"
api POST "/projects/$PROJ/environments/production/deployments" "$OPER" '{"ref":"v1.0.0"}'; expect "$CODE" 409 "operator deploy by ref 409"
[ "$(jget "d['error']['code']")" = ref_not_allowed ] && ok "deploy-by-ref code ref_not_allowed" || bad "deploy-by-ref code wrong: $(jget "d['error']['code']")"
api POST "/projects/$PROJ/environments/production/reconcile" "$OPER" '{}'; expect "$CODE" 409 "operator reconcile production 409"
[ "$(jget "d['error']['code']")" = ref_not_allowed ] && ok "reconcile code ref_not_allowed" || bad "reconcile code wrong: $(jget "d['error']['code']")"
api POST "/projects/$PROJ/environments/production/promote" "$OPER" '{"tag":"v1.0.0"}'; expect "$CODE" 202 "promote v1.0.0 202"
DEP1=$(jget "d['deployment']['id']")
[ "$(jget "d['deployment']['source']")" = promote ] && ok "deployment source=promote" || bad "deployment source wrong: $(jget "d['deployment']['source']")"
[ "$(jget "d['deployment']['ref']")" = v1.0.0 ] && ok "deployment ref=v1.0.0" || bad "deployment ref wrong: $(jget "d['deployment']['ref']")"
ST=$(wait_dep "$DEP1" 300)
[ "$ST" = succeeded ] && ok "promote v1.0.0 succeeded" || bad "promote v1.0.0 state=$ST"
sleep 2
R=$(prod_content)
printf '%s' "$R" | grep -q "PROD-E2E v1" && ok "content over HTTPS is v1" || bad "content wrong after promote v1: $(printf '%s' "$R" | head -c 120)"
api GET "/projects/$PROJ/environments/production" "$OPER"
[ "$(jget "d['environment']['pinned']")" = True ] && ok "production pinned after promote" || bad "production not pinned"
api POST "/projects/$PROJ/environments/production/promote" "$OPER" '{"tag":"v1.0.0"}'; expect "$CODE" 200 "re-promote v1.0.0 idempotent 200"
[ "$(jget "d['deployment']['id']")" = "$DEP1" ] && ok "re-promote returns the same deployment" || bad "re-promote created a new deployment: $(jget "d['deployment']['id']")"
api POST "/projects/$PROJ/environments/production/promote" "$OPER" '{"tag":"v2.0.0"}'; expect "$CODE" 202 "promote v2.0.0 202"
DEP2=$(jget "d['deployment']['id']")
ST=$(wait_dep "$DEP2" 300)
[ "$ST" = succeeded ] && ok "promote v2.0.0 succeeded" || bad "promote v2.0.0 state=$ST"
sleep 2
R=$(prod_content)
printf '%s' "$R" | grep -q "PROD-E2E v2" && ok "content over HTTPS is v2" || bad "content wrong after promote v2: $(printf '%s' "$R" | head -c 120)"
api POST "/projects/$PROJ/environments/production/rollback" "$OPER" '{"to":"previous"}'; expect "$CODE" 202 "rollback previous 202"
RB=$(jget "d['deployment']['id']")
[ "$(jget "d['deployment']['source']")" = rollback ] && ok "rollback source=rollback" || bad "rollback source wrong: $(jget "d['deployment']['source']")"
ST=$(wait_dep "$RB" 300)
[ "$ST" = succeeded ] && ok "rollback succeeded" || bad "rollback state=$ST"
sleep 2
R=$(prod_content)
printf '%s' "$R" | grep -q "PROD-E2E v1" && ok "content after rollback is v1 again" || bad "content wrong after rollback: $(printf '%s' "$R" | head -c 120)"
api GET "/projects/$PROJ/environments/production" "$OPER"
[ "$(jget "d['environment']['pinned']")" = True ] && ok "pin stays after rollback" || bad "pin lost after rollback"
api GET "/deployments/$DEP1" "$AGENT"; expect "$CODE" 403 "agent GET production deployment 403"
api GET "/deployments/$DEP1/logs" "$AGENT"; expect "$CODE" 403 "agent GET production deployment logs 403"
api POST "/deployments/$DEP1/cancel" "$AGENT" '{}'; expect "$CODE" 403 "agent cancel production deployment 403"

echo "== Backups (Named Volume, wie phase34.sh)"
if [ "$HAS_VOLUME" = 1 ]; then
  WORKER=$(prod_worker); info "worker=$WORKER"
  if [ -n "$WORKER" ]; then
    docker exec "$WORKER" sh -c 'echo MARKER1 > /state/marker'
    api GET "/projects/$PROJ/environments/production/backups" "$OPER"; expect "$CODE" 200 "list production backups (operator)"
    api POST "/projects/$PROJ/environments/production/backups" "$OPER" '{}'
    if [ "$CODE" = 201 ]; then ok "operator created backup"; else bad "operator backup code=$CODE $(printf '%s' "$BODY_OUT" | head -c 300)"; fi
    BID=$(printf '%s' "$BODY_OUT" | python3 -c "import json,sys; b=json.load(sys.stdin).get('backups') or []; print(b[-1]['id'] if b else '')" 2>/dev/null || true)
    docker exec "$WORKER" sh -c 'echo MARKER2 > /state/marker'
    info "marker jetzt: $(docker exec "$WORKER" cat /state/marker 2>/dev/null || echo '?')"
    api GET "/projects/$PROJ/environments/production/backups" "$AGENT"; expect "$CODE" 403 "agent must not list production backups"
    api POST "/projects/$PROJ/environments/production/backups" "$AGENT" '{}'; expect "$CODE" 403 "agent must not create production backups"
    api POST "/projects/$PROJ/environments/production/backups/$BID/restore" "$AGENT" '{}'; expect "$CODE" 403 "agent must not restore production backups"
    if [ -n "$BID" ]; then
      api POST "/projects/$PROJ/environments/production/backups/$BID/restore" "$OPER" '{}'; expect "$CODE" 202 "operator restore accepted"
      wait_ready 300 && ok "production ready after restore" || bad "production not ready after restore"
      WORKER=$(prod_worker)
      MARKER=$(docker exec "$WORKER" cat /state/marker 2>/dev/null || echo "?")
      [ "$MARKER" = MARKER1 ] && ok "Marker nach Restore = MARKER1" || bad "Marker nach Restore = $MARKER"
    else
      bad "no backup id for restore"
    fi
  else
    bad "worker container of aiploy-$PROJ-production not found"
  fi
else
  skip "Backup-Teil (benanntes Volume)" "kein benanntes Volume im Stack"
fi

echo "== Destroy und Projekt-Löschung (Operator only)"
api DELETE "/projects/$PROJ/environments/production" "$AGENT"; expect "$CODE" 403 "agent must not destroy production"
api DELETE "/projects/$PROJ" "$AGENT"; expect "$CODE" 403 "agent must not delete a project with production"
api DELETE "/projects/$PROJ/environments/production" "$OPER"; expect "$CODE" 200 "operator destroys production"
api DELETE "/projects/$PROJ" "$OPER"; expect "$CODE" 200 "operator deletes the project"
api GET "/projects/$PROJ" "$OPER"; expect "$CODE" 404 "project after deletion 404"

echo "== Aufräumen"
for p in $(docker ps -a --filter label=com.docker.compose.project --format '{{.Label "com.docker.compose.project"}}' 2>/dev/null | grep "^aiploy-$PROJ" | sort -u); do
  docker compose -p "$p" down --remove-orphans --timeout 3 >/dev/null 2>&1
done
docker network ls --format '{{.Name}}' 2>/dev/null | grep "$PROJ" | while read -r n; do docker network rm "$n" >/dev/null 2>&1; done
docker volume ls -q --filter label=com.docker.compose.project 2>/dev/null | grep "^aiploy-$PROJ" | while read -r v; do docker volume rm "$v" >/dev/null 2>&1; done
rm -rf "$REPO"
python3 - <<PY 2>/dev/null
import sqlite3
c = sqlite3.connect("/var/lib/aiploy/aiploy.db", timeout=10)
c.execute("BEGIN IMMEDIATE")
c.execute("delete from volume_quotas where environment_id in (select id from environments where project='$PROJ')")
c.execute("delete from secrets where environment_id in (select id from environments where project='$PROJ')")
c.execute("delete from deployments where project='$PROJ'")
c.execute("delete from environments where project='$PROJ'")
c.execute("delete from projects where name='$PROJ'")
c.commit()
PY
info "Repo, Container, Volumes, Networks und Projektzeile entfernt"

echo
echo "PRODUCTION: $PASS passed, $FAIL failed, $SKIP skipped"
if [ -n "$SKIPPED" ]; then
  echo "SKIPPED PARTS:$SKIPPED"
fi
[ "$FAIL" -eq 0 ]
