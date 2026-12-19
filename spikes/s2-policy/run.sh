#!/usr/bin/env bash
# Spike S2: Policy-Validator gegen die echte Compose-Auflösung prüfen.
#
# Auf einer frischen Debian-13-VM als root ausführen:
#   sudo bash spikes/s2-policy/run.sh
#
# Der lokale Teil (ohne Docker) läuft mit:
#   bun spikes/s2-policy/local-check.js
#   python3 -m unittest spikes/s2-policy/test_policycheck.py
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=../lib/common.sh
. "$ROOT/spikes/lib/common.sh"

CORPUS="$ROOT/test/compose-corpus"
WORKDIR="${WORKDIR:-/opt/aiploy-spike-s2}"
mkdir -p "$WORKDIR"

resolve_and_check() { # $1 = compose-Datei, $2 = Projektverzeichnis
  local file="$1" dir="$2" out="$WORKDIR/resolved.json" err="$WORKDIR/config.err"
  if ! docker compose -f "$file" --project-directory "$dir" config --format json > "$out" 2> "$err"; then
    echo "compose-config-failed"
    sed 's/^/      config: /' "$err" | head -5
    return 2
  fi
  python3 "$ROOT/spikes/s2-policy/policycheck.py" --repo-root "$dir" --raw-compose "$file" "$out"
}

require_root
install_base_packages
install_docker

log "Korpus gegen die echte Compose-Auflösung prüfen"
mapfile -t malicious_names < <(python3 -c "
import json,sys
m=json.load(open('$CORPUS/manifest.json'))
for n,r in m['malicious'].items(): print(n+'\t'+r)
")
for entry in "${malicious_names[@]}"; do
  name="${entry%%$'\t'*}"; rule="${entry##*$'\t'}"
  dir="$CORPUS/malicious"
  if out="$(resolve_and_check "$dir/$name" "$dir")"; then
    bad "malicious/${name}: erwartet ${rule}, erhalten sauber"
  elif [ "${out%%$'\n'*}" = "compose-config-failed" ]; then
    bad "malicious/${name}: docker compose config ist fehlgeschlagen"
    printf '%s\n' "$out"
  elif printf '%s' "$out" | grep -q "\"rule\": \"${rule}\""; then
    ok "malicious/${name} → ${rule}"
  else
    bad "malicious/${name}: erwartet ${rule}, erhalten: $(printf '%s' "$out" | head -3 | tr '\n' ' ')"
  fi
done
mapfile -t benign_names < <(python3 -c "
import json
m=json.load(open('$CORPUS/manifest.json'))
print('\n'.join(m['benign']))
")
for name in "${benign_names[@]}"; do
  dir="$CORPUS/benign"
  if out="$(resolve_and_check "$dir/$name" "$dir")"; then
    ok "benign/${name}"
  else
    bad "benign/${name}: $(printf '%s' "$out" | head -3 | tr '\n' ' ')"
  fi
done

log "Override neutralisiert gefährliche Felder auch ohne Validator"
NEUTRAL_DIR="$WORKDIR/neutralize"
mkdir -p "$NEUTRAL_DIR"
cat > "$NEUTRAL_DIR/compose.yaml" <<'YAML'
services:
  web:
    image: nginx:alpine
    privileged: true
    network_mode: host
    cap_add: ["SYS_ADMIN"]
    security_opt: ["seccomp:unconfined"]
    sysctls:
      net.ipv4.ip_forward: "1"
    extra_hosts:
      host.docker.internal: 172.17.0.1
    devices:
      - "/dev/sda:/dev/sda"
    ports: ["8080:80"]
YAML
cat > "$NEUTRAL_DIR/platform-override.yaml" <<'YAML'
name: aiploy-spike-s2
services:
  web:
    privileged: !reset null
    network_mode: !reset null
    cap_add: !reset []
    security_opt: !override ["no-new-privileges:true"]
    sysctls: !reset null
    extra_hosts: !reset []
    devices: !reset []
    ports: !override ["127.0.0.1::80"]
    restart: unless-stopped
    mem_limit: 256m
    pids_limit: 128
YAML
if docker compose -f "$NEUTRAL_DIR/compose.yaml" -f "$NEUTRAL_DIR/platform-override.yaml" \
     --project-directory "$NEUTRAL_DIR" config --format json > "$WORKDIR/neutralized.json" 2> "$WORKDIR/neutralized.err"; then
  if python3 - "$WORKDIR/neutralized.json" <<'PY'
import json, sys
svc = json.load(open(sys.argv[1]))["services"]["web"]
problems = []
if svc.get("privileged"):
    problems.append("privileged ist noch gesetzt")
if svc.get("network_mode"):
    problems.append(f"network_mode={svc['network_mode']}")
if svc.get("cap_add"):
    problems.append(f"cap_add={svc['cap_add']}")
if svc.get("devices"):
    problems.append(f"devices={svc['devices']}")
if svc.get("sysctls"):
    problems.append(f"sysctls={svc['sysctls']}")
if svc.get("extra_hosts"):
    problems.append(f"extra_hosts={svc['extra_hosts']}")
sec = svc.get("security_opt") or []
if "seccomp:unconfined" in sec:
    problems.append(f"security_opt enthält seccomp:unconfined: {sec}")
ports = svc.get("ports") or []
if len(ports) != 1 or "host_ip" not in ports[0] or ports[0].get("host_ip") != "127.0.0.1":
    problems.append(f"ports={ports}")
if problems:
    for p in problems:
        print("      " + p)
    sys.exit(1)
PY
  then
    ok "Override setzt gefährliche Felder zurück, genau ein Loopback-Port bleibt"
  else
    bad "Override neutralisiert alle gefährlichen Felder"
  fi
else
  bad "Override-Datei lässt sich auflösen"
  sed 's/^/      /' "$WORKDIR/neutralized.err"
fi

summary "S2"
