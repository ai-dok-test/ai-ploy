#!/usr/bin/env bash
set -euo pipefail
API=http://127.0.0.1:8080/v1
AGENT=$(awk '/^agent:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt)
H="Authorization: Bearer $AGENT"

echo "== Creating the test repo (if needed)"
REPO=/srv/aiploy-test/shop
if [ ! -d "$REPO/.git" ]; then
  mkdir -p "$REPO"
  cp /root/ai-ploy/spikes/s1-caddy-compose/stack/Dockerfile /root/ai-ploy/spikes/s1-caddy-compose/stack/compose.yaml /root/ai-ploy/spikes/s1-caddy-compose/stack/aiploy.yaml /root/ai-ploy/spikes/s1-caddy-compose/stack/index.html "$REPO/"
  cd "$REPO"
  git init -b main -q
  git config user.email test@aiploy.local
  git config user.name aiploy-test
  git add -A && git commit -qm "spike stack"
fi
git -C "$REPO" log --oneline -1

echo "== Projekt anlegen (409 ok bei Wiederholung)"
curl -sS -X POST -H "$H" -H 'Content-Type: application/json' \
  -d "{\"name\":\"shop\",\"repo_url\":\"$REPO\"}" "$API/projects"; echo

echo "== Verify"
curl -fsS -X POST -H "$H" -H 'Content-Type: application/json' -d '{}' "$API/projects/shop/verify"; echo

echo "== Umgebung dev anlegen (409 ok bei Wiederholung)"
curl -sS -X POST -H "$H" -H 'Content-Type: application/json' -d '{}' "$API/projects/shop/environments/dev"; echo

echo "== Deployment starten"
RESP=$(curl -fsS -X POST -H "$H" -H 'Content-Type: application/json' -d '{"ref":"main"}' "$API/projects/shop/environments/dev/deployments")
echo "$RESP"
DEPID=$(printf '%s' "$RESP" | python3 -c "import json,sys; print(json.load(sys.stdin)['deployment']['id'])")
echo "deployment=$DEPID"

echo "== Pollen"
for i in $(seq 1 60); do
  ST=$(curl -fsS -H "$H" "$API/deployments/$DEPID")
  STATE=$(printf '%s' "$ST" | python3 -c "import json,sys; print(json.load(sys.stdin)['deployment']['state'])" 2>/dev/null || echo "?")
  PHASE=$(printf '%s' "$ST" | python3 -c "import json,sys; d=json.load(sys.stdin)['deployment']; print(d.get('phase',''))" 2>/dev/null || echo "?")
  echo "  [$i] state=$STATE phase=$PHASE"
  if [ "$STATE" = "succeeded" ] || [ "$STATE" = "failed" ]; then
    printf '%s\n' "$ST" | python3 -m json.tool | head -40
    break
  fi
  sleep 3
done

echo "== Umgebungsstatus"
curl -fsS -H "$H" "$API/projects/shop/environments/dev" | python3 -m json.tool

echo "== HTTPS via the issued CA"
# ca_dir from the platform config (offline CA: /var/lib/aiploy/pki)
CA_DIR=$(awk -F': ' '/^ca_dir:/{print $2}' /etc/aiploy/config.yaml 2>/dev/null)
CA="${CA_DIR:-/var/lib/caddy/.local/share/caddy/pki/authorities/local}/root.crt"
echo "-- healthz:"
curl -fsS --cacert "$CA" --capath /tmp --resolve shop.dev.test-03.lan:443:127.0.0.1 https://shop.dev.test-03.lan/healthz || echo "HTTPS healthz FAIL"
echo "-- index:"
curl -fsS --cacert "$CA" --resolve shop.dev.test-03.lan:443:127.0.0.1 https://shop.dev.test-03.lan/ | head -3 || echo "HTTPS index FAIL"

echo "== Build-Log (letzte Zeilen)"
curl -fsS -H "$H" "$API/deployments/$DEPID/logs?stream=build&tail=5" | python3 -c "import json,sys; print(json.load(sys.stdin).get('logs','')[-800:])"
