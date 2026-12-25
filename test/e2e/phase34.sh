#!/usr/bin/env bash
set -uo pipefail
API=http://127.0.0.1:8080/v1
AGENT=$(awk '/^agent:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt)
OPER=$(awk '/^operator:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt)
PASS=0; FAIL=0
ok(){ echo "PASS  $*"; PASS=$((PASS+1)); }
bad(){ echo "FAIL  $*"; FAIL=$((FAIL+1)); }
api(){ curl -sS -X "$1" -H "Authorization: Bearer ${4:-$AGENT}" -H 'Content-Type: application/json' ${3:+-d "$3"} "$API$2"; }

echo "== Testrepo p9shop mit benanntem Volume"
REPO=/srv/aiploy-test/p9shop
rm -rf "$REPO"; mkdir -p "$REPO"
cat > "$REPO/compose.yaml" <<'YAML'
services:
  web:
    build: .
  worker:
    image: alpine:3
    command: ["sleep", "600"]
    volumes:
      - state:/state
volumes:
  state: {}
YAML
cp /root/ai-ploy/spikes/s1-caddy-compose/stack/Dockerfile /root/ai-ploy/spikes/s1-caddy-compose/stack/aiploy.yaml /root/ai-ploy/spikes/s1-caddy-compose/stack/index.html "$REPO/"
cd "$REPO" || exit 1
git init -b main -q; git config user.email t@aiploy.local; git config user.name aiploy-test
git add -A; git commit -qm "volume stack"; git tag v1.0.0-beta.1

api POST /projects '{"name":"p9shop","repo_url":"/srv/aiploy-test/p9shop"}' >/dev/null
api POST /projects/p9shop/verify '{}' >/dev/null
api POST /projects/p9shop/environments/beta '{}' >/dev/null

wait_state(){ # $1 env $2 wanted $3 timeout
  local end=$((SECONDS+$3)) st
  while [ $SECONDS -lt $end ]; do
    st=$(api GET "/projects/p9shop/environments/$1" | python3 -c "import json,sys; print(json.load(sys.stdin)['environment']['state'])" 2>/dev/null || echo "?")
    [ "$st" = "$2" ] && return 0
    sleep 3
  done
  return 1
}
wait_state beta ready 120 && ok "beta ready" || bad "beta not ready"

# wait_worker: the container of the worker service of the beta stack (the
# restore replaces the stack — the container is not there for a moment).
wait_worker(){
  local i w
  for i in $(seq 1 30); do
    w=$(docker ps -q --filter label=com.docker.compose.project=aiploy-p9shop-beta --filter label=com.docker.compose.service=worker | head -1)
    if [ -n "$w" ]; then echo "$w"; return 0; fi
    sleep 2
  done
  echo ""
  return 1
}
WORKER=$(docker ps -q --filter label=com.docker.compose.project=aiploy-p9shop-beta --filter label=com.docker.compose.service=worker | head -1)
echo "   worker=$WORKER"
docker exec "$WORKER" sh -c 'echo MARKER1 > /state/marker'

echo "== Backup als Agent muss 403 sein"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $AGENT" -H 'Content-Type: application/json' -d '{}' "$API/projects/p9shop/environments/beta/backups")
[ "$CODE" = 403 ] && ok "Agent-Backup 403" || bad "Agent-Backup code=$CODE"

echo "== Backup als operator"
RESP=$(api POST /projects/p9shop/environments/beta/backups '{}' "$OPER")
echo "   $RESP" | head -c 400; echo
BID=$(printf '%s' "$RESP" | python3 -c "import json,sys; b=json.load(sys.stdin).get('backups') or []; print(b[0]['id'] if b else '')" 2>/dev/null || true)
[ -n "$BID" ] && ok "backup created id=${BID:0:12}" || bad "no backup in response"

docker exec "$WORKER" sh -c 'echo MARKER2 > /state/marker'
echo "   marker jetzt: $(docker exec "$WORKER" cat /state/marker)"

echo "== Restore als operator"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $OPER" -H 'Content-Type: application/json' -d '{}' "$API/projects/p9shop/environments/beta/backups/$BID/restore")
[ "$CODE" = 202 ] && ok "Restore angenommen (202)" || bad "Restore code=$CODE"
wait_state beta ready 150 && ok "beta ready after restore" || bad "beta not ready after restore"
# Der Restore stellt den Stack neu auf: der Worker-Container ist in diesem
# Moment nicht da (die Abfrage lief vorher ins Leere und meldete einen
# falschen Fehler). Die Abfrage wartet, bis der Container laeuft.
WORKER=$(wait_worker)
MARKER=$(docker exec "$WORKER" cat /state/marker 2>/dev/null || echo "?")
[ "$MARKER" = MARKER1 ] && ok "Marker nach Restore = MARKER1" || bad "Marker nach Restore = $MARKER"

echo "== backup-state"
rm -rf /root/state-backup-test
/usr/local/bin/aiployd backup-state /root/state-backup-test >/dev/null 2>&1
for f in aiploy.db master.key config.yaml; do
  [ -f "/root/state-backup-test/$f" ] && ok "backup-state contains $f" || bad "backup-state missing $f"
done
[ -d /root/state-backup-test/keys ] && ok "backup-state contains keys/" || bad "backup-state missing keys/"

echo "== TTL-Cleanup: dev-Umgebung alt machen, aiployd-Neustart"
api POST /projects/p9shop/environments/dev '{}' >/dev/null
api POST /projects/p9shop/environments/dev/deployments '{"ref":"main"}' >/dev/null
wait_state dev ready 120 && ok "dev ready" || bad "dev not ready"
python3 - <<'PY'
import sqlite3, datetime
db = sqlite3.connect("/var/lib/aiploy/aiploy.db")
old = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=8)).isoformat().replace("+00:00","Z")
db.execute("UPDATE environments SET last_activity_at=? WHERE project='p9shop' AND kind='dev'", (old,))
db.commit(); db.close()
print("   last_activity_at auf", old, "gesetzt")
PY
systemctl restart aiployd
CODE=200; for _ in $(seq 1 20); do
  sleep 3
  CODE=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $AGENT" "$API/projects/p9shop/environments/dev")
  [ "$CODE" = 404 ] && break
done
[ "$CODE" = 404 ] && ok "old dev environment destroyed by cleanup (404)" || bad "dev after cleanup code=$CODE (expected 404)"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $AGENT" "$API/projects/p9shop/environments/beta")
[ "$CODE" = 200 ] && ok "beta untouched by cleanup" || bad "beta code=$CODE"

echo
echo "Phase34 E2E: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
