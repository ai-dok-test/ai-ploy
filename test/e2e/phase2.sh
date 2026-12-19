#!/usr/bin/env bash
# Phase-2-E2E auf dem Hosting-Host (läuft auf .31, API direkt auf 127.0.0.1:8080).
set -uo pipefail
API=http://127.0.0.1:8080/v1
AGENT=$(awk '/^agent:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt)
H="Authorization: Bearer $AGENT"
CA=/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt
PASS=0; FAIL=0
ok(){ echo "PASS  $*"; PASS=$((PASS+1)); }
bad(){ echo "FAIL  $*"; FAIL=$((FAIL+1)); }

api(){ curl -sS -X "$1" -H "$H" -H 'Content-Type: application/json' ${3:+-d "$3"} "$API$2"; }
sha_of(){ python3 -c "
import json,sys
d=json.load(sys.stdin)
try:
    print(d['environment']['current']['sha'])
except Exception:
    print('')
"; }
env_state(){ python3 -c "
import json,sys
d=json.load(sys.stdin)
e=d.get('environment',{})
c=e.get('current') or {}
print(e.get('state',''), c.get('sha',''))
"; }

wait_ready(){ # $1=env $2=timeout_s
  local end=$((SECONDS+$2)) st sha
  while [ $SECONDS -lt $end ]; do
    read -r st sha <<< "$(api GET "/projects/p7shop/environments/$1" | env_state)"
    [ "$st" = ready ] && [ -n "$sha" ] && { printf '%s' "$sha"; return 0; }
    sleep 3
  done
  return 1
}

echo "== Repo p7shop vorbereiten"
REPO=/srv/aiploy-test/p7shop
rm -rf "$REPO"; cp -r /srv/aiploy-test/shop "$REPO"
cd "$REPO" || exit 1
git config user.email test@aiploy.local; git config user.name aiploy-test

echo "== Projekt + preview"
api POST /projects '{"name":"p7shop","repo_url":"/srv/aiploy-test/p7shop"}' >/dev/null
api POST /projects/p7shop/verify '{}' >/dev/null
api POST /projects/p7shop/environments/preview '{}' >/dev/null
if SHA1=$(wait_ready preview 120); then ok "preview bereit, sha=${SHA1:0:8}"; else bad "preview nicht bereit"; fi
BODY=$(curl -fsS --cacert "$CA" --resolve p7shop.prev.test-03.lan:443:127.0.0.1 https://p7shop.prev.test-03.lan/healthz 2>/dev/null || true)
[ "$BODY" = ok ] && ok "preview HTTPS healthz ok" || bad "preview HTTPS healthz ($BODY)"

echo "== Agent darf Ref in preview nicht wählen"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "$H" -H 'Content-Type: application/json' -d '{"ref":"feature/x"}' "$API/projects/p7shop/environments/preview/deployments")
[ "$CODE" = 409 ] && ok "fremder Ref abgelehnt (409)" || bad "fremder Ref code=$CODE (erwartet 409)"

echo "== Defekten Commit auf main pushen -> Auto-Rollback erwartet"
printf '\nRUN exit 1\n' >> Dockerfile
git add -A; git commit -qm "break build"
# warte auf ein fehlgeschlagenes Deployment und danach einen erfolgreichen Rollback
DEADLINE=$((SECONDS+180)); SEEN_FAIL=0
while [ $SECONDS -lt $DEADLINE ]; do
  DEP=$(api GET /projects/p7shop/environments/preview/deployments)
  if printf '%s' "$DEP" | grep -q '"code": "build_failed"\|"code": *"build_failed"\|build_failed'; then SEEN_FAIL=1; fi
  # alternative Erkennung über python
  if python3 -c "
import json,sys
d=json.loads(sys.argv[1])
ds=d.get('deployments') or d.get('deployment') or []
if isinstance(ds,dict): ds=[ds]
states=[x.get('state') for x in ds]
srcs=[x.get('source') for x in ds]
ok_rb=any(s=='succeeded' and src=='rollback' for s,src in zip(states,srcs))
print('RB_OK' if ok_rb else '')
" "$DEP" | grep -q RB_OK; then
    # Umgebungsstatus kann dem Deployment-Status kurz hinterherhinken: bereit abwarten.
    RB_OK=0; RBDL=$((SECONDS+60))
    while [ $SECONDS -lt $RBDL ]; do
      read -r SST SSHA <<< "$(api GET /projects/p7shop/environments/preview | env_state)"
      if [ "$SST" = ready ] && [ "$SSHA" = "$SHA1" ]; then RB_OK=1; break; fi
      sleep 3
    done
    if [ "$RB_OK" = 1 ]; then ok "Auto-Rollback: preview wieder auf gutem Stand ${SHA1:0:8}"; else bad "Auto-Rollback Zustand: $SST $SSHA"; fi
    break
  fi
  sleep 5
done
[ "$SEEN_FAIL" = 1 ] && ok "fehlgeschlagenes Deployment sichtbar" || bad "kein fehlgeschlagenes Deployment gesehen"

echo "== Fix auf main -> preview zieht nach"
git checkout -q HEAD~1 -- Dockerfile
git add -A; git commit -qm "fix build (nur Marker)"
printf '<!-- v2 -->\n' >> index.html; git add -A; git commit -qm "marker v2"
SHA2=""; DEADLINE=$((SECONDS+150))
while [ $SECONDS -lt $DEADLINE ]; do
  read -r SST SSHA <<< "$(api GET /projects/p7shop/environments/preview | env_state)"
  if [ "$SST" = ready ] && [ -n "$SSHA" ] && [ "$SSHA" != "$SHA1" ]; then SHA2=$SSHA; break; fi
  sleep 5
done
[ -n "$SHA2" ] && ok "preview auf neuer SHA ${SHA2:0:8}" || bad "preview SHA unverändert"

echo "== Beta: Tag v1.0.0-beta.1 -> beta-Umgebung"
git tag v1.0.0-beta.1
api POST /projects/p7shop/environments/beta '{}' >/dev/null
if BSHA1=$(wait_ready beta 120); then ok "beta bereit sha=${BSHA1:0:8}"; else bad "beta nicht bereit"; fi
BODY=$(curl -fsS --cacert "$CA" --resolve p7shop.beta.test-03.lan:443:127.0.0.1 https://p7shop.beta.test-03.lan/healthz 2>/dev/null || true)
[ "$BODY" = ok ] && ok "beta HTTPS healthz ok" || bad "beta HTTPS healthz ($BODY)"

echo "== Neuer Beta-Tag v1.1.0-beta.1 -> beta folgt"
printf '<!-- beta2 -->\n' >> index.html; git add -A; git commit -qm "beta2 marker"; git tag v1.1.0-beta.1
DEADLINE=$((SECONDS+150)); BSHA2=""
while [ $SECONDS -lt $DEADLINE ]; do
  read -r SST SSHA <<< "$(api GET /projects/p7shop/environments/beta | env_state)"
  if [ "$SST" = ready ] && [ -n "$SSHA" ] && [ "$SSHA" != "$BSHA1" ]; then BSHA2=$SSHA; break; fi
  sleep 5
done
[ -n "$BSHA2" ] && ok "beta auf neuer SHA ${BSHA2:0:8}" || bad "beta SHA unverändert"

echo "== Manueller Rollback in beta (pinnt) und Stabilität über 2 Zyklen"
api POST /projects/p7shop/environments/beta/rollback '{"to":"previous"}' >/dev/null
DEADLINE=$((SECONDS+120)); PINNED_SHA=""
while [ $SECONDS -lt $DEADLINE ]; do
  read -r SST SSHA <<< "$(api GET /projects/p7shop/environments/beta | env_state)"
  if [ "$SST" = ready ] && [ "$SSHA" = "$BSHA1" ]; then PINNED_SHA=$SSHA; break; fi
  sleep 5
done
[ -n "$PINNED_SHA" ] && ok "beta nach Rollback auf ${PINNED_SHA:0:8}" || bad "beta Rollback nicht auf vorheriger SHA"
sleep 25
read -r SST SSHA <<< "$(api GET /projects/p7shop/environments/beta | env_state)"
[ "$SSHA" = "$BSHA1" ] && ok "Pin hält über Reconciler-Zyklen" || bad "Pin hält nicht ($SST $SSHA)"

echo "== Neuer Beta-Tag hebt Pin auf"
printf '<!-- beta3 -->\n' >> index.html; git add -A; git commit -qm "beta3 marker"; git tag v1.2.0-beta.1
DEADLINE=$((SECONDS+150)); BSHA3=""
while [ $SECONDS -lt $DEADLINE ]; do
  read -r SST SSHA <<< "$(api GET /projects/p7shop/environments/beta | env_state)"
  if [ "$SST" = ready ] && [ "$SSHA" != "$BSHA1" ]; then BSHA3=$SSHA; break; fi
  sleep 5
done
[ -n "$BSHA3" ] && ok "Pin aufgehoben, beta auf ${BSHA3:0:8}" || bad "Pin wurde nicht aufgehoben"

echo
echo "Phase2-E2E: $PASS bestanden, $FAIL fehlgeschlagen"
[ "$FAIL" -eq 0 ]
