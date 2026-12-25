#!/usr/bin/env bash
# Phase-2 E2E on the hosting host (runs on .31, API directly on 127.0.0.1:8080).
set -uo pipefail
API=http://127.0.0.1:8080/v1
AGENT=$(awk '/^agent:/{print $2}' /var/lib/aiploy/bootstrap-tokens.txt)
H="Authorization: Bearer $AGENT"
# ca_dir from the platform config (offline CA: /var/lib/aiploy/pki)
CA_DIR=$(awk -F': ' '/^ca_dir:/{print $2}' /etc/aiploy/config.yaml 2>/dev/null)
CA="${CA_DIR:-/var/lib/caddy/.local/share/caddy/pki/authorities/local}/root.crt"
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
if SHA1=$(wait_ready preview 120); then ok "preview ready, sha=${SHA1:0:8}"; else bad "preview not ready"; fi
BODY=$(curl -fsS --cacert "$CA" --resolve p7shop.prev.test-03.lan:443:127.0.0.1 https://p7shop.prev.test-03.lan/healthz 2>/dev/null || true)
[ "$BODY" = ok ] && ok "preview HTTPS healthz ok" || bad "preview HTTPS healthz ($BODY)"

echo "== Agent must not choose a ref in preview"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "$H" -H 'Content-Type: application/json' -d '{"ref":"feature/x"}' "$API/projects/p7shop/environments/preview/deployments")
[ "$CODE" = 409 ] && ok "fremder Ref abgelehnt (409)" || bad "fremder Ref code=$CODE (erwartet 409)"

echo "== Defekten Commit auf main pushen -> der gute Stand muss weiterlaufen"
printf '\nRUN exit 1\n' >> Dockerfile
git add -A; git commit -qm "break build"
# Der fehlschlagene Build darf den guten Stand nicht zerstoeren: in einer
# Blue-Green-Umgebung bleibt der alte Slot aktiv (kein Rollback-Deployment),
# im In-Place-Betrieb rollt die Plattform auf den letzten guten Stand
# zurueck. Der Test prueft das ERGEBNIS (der gute Stand laeuft), nicht den
# Mechanismus.
DEADLINE=$((SECONDS+180)); SEEN_FAIL=0; GOOD_RUNNING=0
while [ $SECONDS -lt $DEADLINE ]; do
  DEP=$(api GET /projects/p7shop/environments/preview/deployments)
  if printf '%s' "$DEP" | grep -q '"code": "build_failed"\|"code": *"build_failed"\|build_failed'; then SEEN_FAIL=1; fi
  # Erst wenn der fehlerhafte Commit gescheitert ist, zaehlt der Zustand:
  # vorher laeuft der gute Stand noch (die Umgebung ist auf dem alten SHA
  # "ready") und der Test waere zu frueh weiter.
  if [ "$SEEN_FAIL" = 1 ]; then
    read -r SST SSHA <<< "$(api GET /projects/p7shop/environments/preview | env_state)"
    if [ "$SST" = ready ] && [ "$SSHA" = "$SHA1" ]; then
      GOOD_RUNNING=1
      break
    fi
  fi
  sleep 5
done
[ "$SEEN_FAIL" = 1 ] && ok "fehlgeschlagenes Deployment sichtbar" || bad "kein fehlgeschlagenes Deployment gesehen"
# Der gute Stand muss weiterlaufen: ohne diese Zeile endete die Schleife nach
# 180 s ohne eine Fehlermeldung — der Test meldete Erfolg, obwohl der
# fehlerhafte Commit die Umgebung zerstoert hatte.
if [ "$GOOD_RUNNING" = 1 ]; then
  ok "der gute Stand laeuft weiter (preview ready auf ${SSHA:0:8})"
else
  bad "der gute Stand laeuft nicht (Zustand $SST $SSHA)"
fi
# Ein Rollback-Deployment ist nur im In-Place-Betrieb zu erwarten: in einer
# Blue-Green-Umgebung bleibt der alte Slot aktiv (der Kommentar im Code:
# "No automatic rollback: the old slot is the last good state"). Seine
# Anwesenheit wird gemeldet, aber nicht verlangt.
if printf '%s' "$(api GET /projects/p7shop/environments/preview/deployments)" | grep -q '"source": *"rollback"'; then
  echo "   ein Rollback-Deployment wurde gesehen (In-Place)"
else
  echo "   kein Rollback-Deployment: der alte Slot bleibt aktiv (Blue-Green)"
fi

echo "== Fix auf main -> preview zieht nach"
git checkout -q HEAD~1 -- Dockerfile
git add -A; git commit -qm "fix build (nur Marker)"
printf '<!-- v2 -->\n' >> index.html; git add -A; git commit -qm "marker v2"
SHA2=""; DEADLINE=$((SECONDS+240))
while [ $SECONDS -lt $DEADLINE ]; do
  read -r SST SSHA <<< "$(api GET /projects/p7shop/environments/preview | env_state)"
  if [ "$SST" = ready ] && [ -n "$SSHA" ] && [ "$SSHA" != "$SHA1" ]; then SHA2=$SSHA; break; fi
  sleep 5
done
[ -n "$SHA2" ] && ok "preview on new SHA ${SHA2:0:8}" || bad "preview SHA unchanged"

echo "== Beta: Tag v1.0.0-beta.1 -> beta-Umgebung"
git tag v1.0.0-beta.1
api POST /projects/p7shop/environments/beta '{}' >/dev/null
if BSHA1=$(wait_ready beta 120); then ok "beta ready sha=${BSHA1:0:8}"; else bad "beta not ready"; fi
BODY=$(curl -fsS --cacert "$CA" --resolve p7shop.beta.test-03.lan:443:127.0.0.1 https://p7shop.beta.test-03.lan/healthz 2>/dev/null || true)
[ "$BODY" = ok ] && ok "beta HTTPS healthz ok" || bad "beta HTTPS healthz ($BODY)"

echo "== Neuer Beta-Tag v1.1.0-beta.1 -> beta folgt"
printf '<!-- beta2 -->\n' >> index.html; git add -A; git commit -qm "beta2 marker"; git tag v1.1.0-beta.1
DEADLINE=$((SECONDS+240)); BSHA2=""
while [ $SECONDS -lt $DEADLINE ]; do
  read -r SST SSHA <<< "$(api GET /projects/p7shop/environments/beta | env_state)"
  if [ "$SST" = ready ] && [ -n "$SSHA" ] && [ "$SSHA" != "$BSHA1" ]; then BSHA2=$SSHA; break; fi
  sleep 5
done
[ -n "$BSHA2" ] && ok "beta on new SHA ${BSHA2:0:8}" || bad "beta SHA unchanged"

echo "== Manual rollback in beta (pins) and stability over 2 cycles"
api POST /projects/p7shop/environments/beta/rollback '{"to":"previous"}' >/dev/null
DEADLINE=$((SECONDS+120)); PINNED_SHA=""
while [ $SECONDS -lt $DEADLINE ]; do
  read -r SST SSHA <<< "$(api GET /projects/p7shop/environments/beta | env_state)"
  if [ "$SST" = ready ] && [ "$SSHA" = "$BSHA1" ]; then PINNED_SHA=$SSHA; break; fi
  sleep 5
done
[ -n "$PINNED_SHA" ] && ok "beta after rollback on ${PINNED_SHA:0:8}" || bad "beta rollback not on previous SHA"
sleep 25
read -r SST SSHA <<< "$(api GET /projects/p7shop/environments/beta | env_state)"
[ "$SSHA" = "$BSHA1" ] && ok "pin holds over reconciler cycles" || bad "pin does not hold ($SST $SSHA)"

echo "== Neuer Beta-Tag hebt Pin auf"
printf '<!-- beta3 -->\n' >> index.html; git add -A; git commit -qm "beta3 marker"; git tag v1.2.0-beta.1
DEADLINE=$((SECONDS+240)); BSHA3=""
while [ $SECONDS -lt $DEADLINE ]; do
  read -r SST SSHA <<< "$(api GET /projects/p7shop/environments/beta | env_state)"
  if [ "$SST" = ready ] && [ "$SSHA" != "$BSHA1" ]; then BSHA3=$SSHA; break; fi
  sleep 5
done
[ -n "$BSHA3" ] && ok "pin released, beta on ${BSHA3:0:8}" || bad "pin was not released"

echo
echo "Phase2 E2E: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
