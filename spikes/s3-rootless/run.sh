#!/usr/bin/env bash
# Spike S3 — rootless Docker evaluation (phase C, item C5).
#
# Purpose: measure whether rootless Docker is a viable engine for the aiploy
# platform. This is an EVALUATION, not a shipped mode: the rootful daemon and
# the live aiploy platform are never touched.
#
# Three modes, chosen automatically:
#   normal   - dockerd-rootless with slirp4netns networking: all measurements run
#   degraded - dockerd-rootless with ROOTLESSKIT_NET=host (no rootless networking;
#              bridge/iptables impossible unprivileged): daemon, storage driver,
#              volumes, exec, memory cgroups measurable; networking probes skipped
#   failed   - neither starts; only daemon-independent OS-level measurements
#
# What it measures (docs/plan/phaseC.md §2.6, Lane E):
#   1. Can dockerd-rootless start in this LXC (userns, subuid, /dev/net/tun, cgroups)?
#      Exact error text on failure.
#   2. Can a rootless container publish host ports 80/443, and what would it take?
#      (plus OS-level bind-capability measurement as an unprivileged user)
#   3. compose build/up wall time, rootless vs rootful (rootful under its own project)
#   4. Named-volume ownership/permissions/location; consequences for restic and exec
#   5. Isolation: host loopback API, LAN, metadata, foreign stacks from rootless
#      containers; do DOCKER-USER/AIPLOY-FWD/AIPLOY-INPUT see rootless traffic?
#   6. Overhead: RSS of the rootless daemon tree; HTTP latency via published port
#   7. qualitative: what aiployd would have to change (recorded, not implemented)
#
# Safety/guardrails honored:
#   - additive only: installs uidmap/slirp4netns/docker-ce-rootless-extras, creates a
#     throwaway user, runs its own daemon socket + data-root
#   - rootful daemon never restarted/pruned; /etc/docker/daemon.json, aiployd/caddy
#     units, /etc/aiploy/* untouched; the only rootful change is the comparison
#     compose project (removed afterwards, base images kept)
#   - net.ipv4.ip_unprivileged_port_start is set to 80 for one measurement (~seconds)
#     and restored from the saved original; the restore is verified in the output
#   - 80/443 are only bound in probes that fail against the running Caddy (EACCES /
#     EADDRINUSE) or bind for <1s in a process that exits immediately
#   - teardown on exit (unless --keep), memory guard stops everything below 800 MB
#
# Run ON the target host as root:   bash run.sh [--keep | --teardown-only]
# Artifacts: $ART_DIR (results.txt, rootless-dockerd*.log, sysctl.orig, stack/)
set -u
cd "$(dirname "$0")"
# shellcheck disable=SC1091
. ./s3-common.sh

require_root() { [ "$(id -u)" -eq 0 ] || { echo "Please run as root: sudo bash $0" >&2; exit 2; }; }
require_root

PASS_COUNT=0; FAIL_COUNT=0; SKIP_COUNT=0
log()  { printf '\n== %s\n' "$*"; }
info() { printf '   %s\n' "$*"; }
ok()   { printf 'PASS  %s\n' "$*"; PASS_COUNT=$((PASS_COUNT+1)); }
bad()  { printf 'FAIL  %s\n' "$*"; FAIL_COUNT=$((FAIL_COUNT+1)); }
skip() { printf 'SKIP  %s\n' "$*"; SKIP_COUNT=$((SKIP_COUNT+1)); }
measure() { printf 'MEASURE  %s\n' "$*"; }
note()  { printf 'NOTE  %s\n' "$*"; }
summary() { printf '\nS3: %d passed, %d failed, %d skipped\n' "$PASS_COUNT" "$FAIL_COUNT" "$SKIP_COUNT"; }

KEEP=0; TEARDOWN_ONLY=0
case "${1:-}" in
  --keep) KEEP=1 ;;
  --teardown-only) TEARDOWN_ONLY=1 ;;
  "") ;;
  *) echo "usage: $0 [--keep | --teardown-only]" >&2; exit 2 ;;
esac

mkdir -p "$ART_DIR"
if [ ! -f "$ART_DIR/sysctl.orig" ]; then
  sysctl -n net.ipv4.ip_unprivileged_port_start > "$ART_DIR/sysctl.orig"
fi
cat > "$ART_DIR/config.sh" <<EOF
ROOTLESS_USER="$ROOTLESS_USER"
DATA_ROOT="$DATA_ROOT"
ART_DIR="$ART_DIR"
EOF

RD() { DOCKER_HOST="unix://$SOCK" docker "$@"; }
timed() { # timed <label> <cmd...> -> prints wall time, returns cmd rc
  local label="$1"; shift
  local t0 t1 rc
  t0=$(date +%s.%N)
  "$@"; rc=$?
  t1=$(date +%s.%N)
  measure "$label wall=$(awk "BEGIN{printf \"%.2f\", $t1-$t0}")s rc=$rc"
  return $rc
}
latency() { # latency <url> <n> -> mean/p50/p95/max over n sequential requests
  seq 1 "$2" | xargs -I{} curl -so /dev/null -w '%{time_total}\n' "$1" 2>/dev/null \
    | sort -n \
    | awk '{v[NR]=$1; s+=$1} END{printf "mean=%.4f p50=%.4f p95=%.4f max=%.4f n=%d", s/NR, v[int(NR*0.5+0.5)], v[int(NR*0.95+0.5)], v[NR], NR}'
}
iptables_snapshot() { iptables -vnL DOCKER-USER 2>/dev/null; iptables -vnL AIPLOY-FWD 2>/dev/null; iptables -vnL AIPLOY-INPUT 2>/dev/null; }
iptables_snap() { iptables_snapshot > "$1"; }
unpriv_bind() { # unpriv_bind <port> -> tries to bind as the unprivileged user; prints result
  local port="$1" out rc
  out=$(timeout 1 runuser -u "$ROOTLESS_USER" -- sh -c "nc -l -p $port" 2>&1); rc=$?
  if [ "$rc" = 124 ]; then echo "BOUND (held until probe timeout)"; else echo "ERR: ${out:-rc=$rc}"; fi
}
rm_publish() { # force-remove rootless containers publishing a container port (rootless socket only)
  for c in $(DOCKER_HOST="unix://$SOCK" docker ps -q --filter "publish=$1" 2>/dev/null); do
    DOCKER_HOST="unix://$SOCK" docker rm -f "$c" >/dev/null 2>&1 || true
  done
}
teardown() { bash "$(dirname "$0")/cleanup.sh" --from-run || true; }
trap summary EXIT

if [ "$TEARDOWN_ONLY" = 1 ]; then teardown; exit 0; fi

########################################
log "0. Preflight — record baseline (read-only)"
########################################
info "host: $(uname -r), $(grep PRETTY_NAME /etc/os-release | cut -d'"' -f2)"
info "docker: $(docker --version), $(docker compose version)"
info "rootful driver/cgroup: $(docker info 2>/dev/null | grep -E 'Storage Driver|Cgroup (Driver|Version)' | tr '\n' ';')"
DOCKER_PS_BASE=$(docker ps -q | wc -l); info "rootful containers running: $DOCKER_PS_BASE"
DOCKER_NET_BASE=$(docker network ls -q | wc -l); info "rootful networks: $DOCKER_NET_BASE"
info "mem: $(free -m | awk '/^Mem/{printf "total=%s used=%s available=%s", $2, $3, $7}')"
SYSCTL_ORIG=$(cat "$ART_DIR/sysctl.orig")
info "net.ipv4.ip_unprivileged_port_start = $SYSCTL_ORIG (baseline, saved to $ART_DIR/sysctl.orig)"
info "user.max_user_namespaces = $(sysctl -n user.max_user_namespaces)"
info "root uid_map (LXC type): $(cat /proc/self/uid_map | tr -s ' ')"
info "cgroup.controllers (container root): $(cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null)"
ls -l /dev/fuse >/dev/null 2>&1 && info "/dev/fuse: present" || info "/dev/fuse: absent"
ls -l /dev/net/tun >/dev/null 2>&1 && info "/dev/net/tun: present" || info "/dev/net/tun: ABSENT (tun driver in /proc/misc: $(grep -cw tun /proc/misc))"
check_mem || { teardown; exit 1; }
iptables_snap "$ART_DIR/iptables-before.txt"

########################################
log "1. Packages (additive only)"
########################################
export DEBIAN_FRONTEND=noninteractive
NEED=""
for p in uidmap slirp4netns docker-ce-rootless-extras; do
  dpkg -s "$p" >/dev/null 2>&1 || NEED="$NEED $p"
done
if [ -n "$NEED" ]; then
  info "apt-get install:$NEED"
  apt-get update -qq >/dev/null 2>&1 || true
  apt-get install -y -qq $NEED >/dev/null 2>&1 || bad "apt-get install$NEED failed"
fi
for b in dockerd-rootless.sh rootlesskit slirp4netns newuidmap; do
  command -v "$b" >/dev/null 2>&1 && info "$b: $(command -v "$b")" || bad "$b missing"
done
info "rootlesskit $(rootlesskit --version 2>/dev/null | head -1); slirp4netns $(slirp4netns --version 2>/dev/null | head -1)"
dpkg -s docker-ce-rootless-extras >/dev/null 2>&1 && ok "docker-ce-rootless-extras installed" || bad "docker-ce-rootless-extras missing"

########################################
log "2. Throwaway user + subuid/subgid (measurement 1, part a)"
########################################
if ! id "$ROOTLESS_USER" >/dev/null 2>&1; then
  useradd -m -s /usr/sbin/nologin "$ROOTLESS_USER" && ok "user $ROOTLESS_USER created" || bad "useradd failed"
else
  info "user $ROOTLESS_USER already exists"
fi
# Debian's useradd pre-allocates 100000:65536 — unusable in an unprivileged LXC
# (its own uid space is 0..65535, see preflight uid_map): newuidmap would target
# nonexistent uids and fail with EPERM. Replace with the largest range that fits.
sed -i "/^${ROOTLESS_USER}:/d" /etc/subuid /etc/subgid
echo "$ROOTLESS_USER:$SUBUID_START:$SUBUID_COUNT" >> /etc/subuid
echo "$ROOTLESS_USER:$SUBUID_START:$SUBUID_COUNT" >> /etc/subgid
info "subuid line: $(grep "^${ROOTLESS_USER}:" /etc/subuid)"
RUID=$(id -u "$ROOTLESS_USER")
mkdir -p "/run/user/$RUID"; chown "$ROOTLESS_USER:$ROOTLESS_USER" "/run/user/$RUID"; chmod 700 "/run/user/$RUID"
SOCK="/run/user/$RUID/docker.sock"
printf 'RUID=%s\nSOCK=%s\n' "$RUID" "$SOCK" >> "$ART_DIR/config.sh"

########################################
log "3. Capability checks as the unprivileged user (measurement 1, part b)"
########################################
NS_OUT=$(runuser -u "$ROOTLESS_USER" -- unshare -Urn sh -c 'echo uid=$(id -u); cat /proc/self/uid_map' 2>&1) \
  && { ok "user namespace clone + network namespace works unprivileged"; info "$(echo "$NS_OUT" | head -3 | tr '\n' ' ')"; } \
  || { bad "user namespace clone failed"; info "exact error: $NS_OUT"; }
MNT_OUT=$(runuser -u "$ROOTLESS_USER" -- unshare -Urnm sh -c 'mount -t tmpfs none /tmp && echo mount-in-userns-ok' 2>&1) \
  && { ok "mount inside a user namespace works (no AppArmor/seccomp denial)"; info "$MNT_OUT"; } \
  || { bad "mount inside user namespace failed"; info "exact error: $MNT_OUT"; }
if [ ! -e /dev/net/tun ]; then
  MKNOD_ERR=$(mknod /dev/net/tun c 10 200 2>&1) || true
  if [ -e /dev/net/tun ]; then
    ok "/dev/net/tun was absent but mknod succeeded — node created (needed for slirp; removed by cleanup)"
    echo "TUN_CREATED=1" >> "$ART_DIR/config.sh"
  else
    bad "/dev/net/tun absent and cannot be created inside the container (mknod: ${MKNOD_ERR:-unknown}) — slirp4netns tap setup cannot work; needs a host-side LXC device entry"
  fi
else
  ok "/dev/net/tun present"
fi
systemctl is-active --quiet "user@${RUID}.service" 2>/dev/null \
  && info "systemd user manager for $ROOTLESS_USER is running" \
  || note "no systemd user session (no lingering) — daemon runs without cgroup delegation; memory limits tested later"
check_mem || { teardown; exit 1; }

########################################
log "4. Start rootless daemon (measurement 1, part c)"
########################################
MODE=""; CG_OK=0
# 4a. normal mode: rootlesskit netns + slirp4netns
runuser -u "$ROOTLESS_USER" -- env XDG_RUNTIME_DIR="/run/user/$RUID" HOME="/home/$ROOTLESS_USER" \
  bash -c "nohup dockerd-rootless.sh --data-root '$DATA_ROOT' >'/home/$ROOTLESS_USER/dockerd-rootless.log' 2>&1 & echo started"
DAEMON_OK=0
for i in $(seq 1 40); do
  RD info --format '{{.ServerVersion}}' >/dev/null 2>&1 && { DAEMON_OK=1; break; }
  sleep 0.5
done
if [ "$DAEMON_OK" = 1 ]; then
  MODE="normal"
  ok "rootless daemon (normal mode, slirp4netns) answers on unix://$SOCK (server $(RD info --format '{{.ServerVersion}}'))"
else
  cp -f "/home/$ROOTLESS_USER/dockerd-rootless.log" "$ART_DIR/rootless-dockerd.log" 2>/dev/null || true
  echo "--- normal-mode failure: exact error text from dockerd-rootless.log ---"
  grep -E 'error|Error|ERROR|not permitted|No such' "/home/$ROOTLESS_USER/dockerd-rootless.log" 2>/dev/null | tail -6 || tail -n 10 "/home/$ROOTLESS_USER/dockerd-rootless.log" 2>/dev/null
  bad "rootless daemon with slirp4netns networking did not start (see error above)"
  # 4b. degraded mode: direct rootlesskit invocation with --net=host.
  # dockerd-rootless.sh refuses net=host ("Unsupported RootlessKit network driver: host"),
  # so replicate its parent+child steps minus networking: --copy-up=/etc /run, removal of
  # the copy-up symlinks /run/docker, /run/containerd, /run/xtables.lock (child step —
  # otherwise the plugin manager writes through the symlink into the host's root-owned
  # /run/docker), own socket + data-root, iptables/bridge disabled (no CAP_NET_ADMIN).
  # The systemd user slice is needed for dockerd's systemd cgroup driver; enable it
  # (linger is reversible, removed by cleanup.sh).
  loginctl enable-linger "$ROOTLESS_USER" >/dev/null 2>&1 || true
  systemctl start "user@${RUID}.service" >/dev/null 2>&1 || true
  sleep 1
  systemctl is-active --quiet "user@${RUID}.service" 2>/dev/null \
    && note "systemd user slice active (linger enabled; reversible — removed by cleanup)" \
    || note "systemd user slice NOT available — container start will fail (cgroup delegation)"
  # fresh rootlesskit state dir (the failed normal attempt left a netns-bearing state dir)
  rm -rf "/run/user/$RUID/dockerd-rootless"
  # Start the daemon as a user-manager unit (systemd-run --user): dockerd then uses the
  # SESSION bus for its systemd cgroup scopes — via the system bus (runuser without a
  # session) systemd denies scope creation: 'unable to start unit "docker-....scope"
  # ... Permission denied'. This mirrors what dockerd-rootless-setuptool.sh installs.
  runuser -u "$ROOTLESS_USER" -- env XDG_RUNTIME_DIR="/run/user/$RUID" HOME="/home/$ROOTLESS_USER" \
    systemd-run --user --unit=s3-dockerd --collect \
    -p StandardOutput=append:"/home/$ROOTLESS_USER/dockerd-rootless-degraded.log" \
    -p StandardError=append:"/home/$ROOTLESS_USER/dockerd-rootless-degraded.log" \
    rootlesskit --state-dir="/run/user/$RUID/dockerd-rootless" --net=host --port-driver=none \
    --copy-up=/etc --copy-up=/run --propagation=rslave \
    sh -c "rm -f /run/docker /run/containerd /run/xtables.lock; exec dockerd --iptables=false --ip6tables=false --bridge=none --data-root '$DATA_ROOT' -H 'unix:///run/user/$RUID/docker.sock'" \
    >"$ART_DIR/rootless-dockerd-degraded-start.log" 2>&1 || true
  DEGRADED_OK=0
  for i in $(seq 1 40); do
    RD info --format '{{.ServerVersion}}' >/dev/null 2>&1 && { DEGRADED_OK=1; break; }
    sleep 0.5
  done
  if [ "$DEGRADED_OK" = 1 ]; then
    MODE="degraded"
    note "DEGRADED MODE: daemon runs with ROOTLESSKIT_NET=host (no rootless networking; slirp/tap impossible) — networking measurements are skipped, daemon/volume/exec/driver measurements proceed"
    ok "rootless daemon (degraded mode) answers on unix://$SOCK (server $(RD info --format '{{.ServerVersion}}'))"
  else
    MODE="failed"
    cp -f "/home/$ROOTLESS_USER/dockerd-rootless-degraded.log" "$ART_DIR/rootless-dockerd-degraded.log" 2>/dev/null || true
    echo "--- degraded-mode failure: exact error text ---"
    grep -E 'error|Error|ERROR' "/home/$ROOTLESS_USER/dockerd-rootless-degraded.log" 2>/dev/null | tail -6 || tail -n 10 "/home/$ROOTLESS_USER/dockerd-rootless-degraded.log" 2>/dev/null
    bad "rootless daemon did not start in any mode — measurements 2/3/4/5/6 limited to OS-level/rootful evidence"
  fi
fi
if [ "$MODE" != "failed" ]; then
  LOG_NOW="/home/$ROOTLESS_USER/dockerd-rootless$([ "$MODE" = degraded ] && echo -degraded).log"
  cp -f "$LOG_NOW" "$ART_DIR/rootless-dockerd$([ "$MODE" = degraded ] && echo -degraded).log" 2>/dev/null || true
  info "startup warnings/errors from the daemon log:"
  grep -iE 'warn|error|not support|cgroup|iptables' "$ART_DIR/rootless-dockerd$([ "$MODE" = degraded ] && echo -degraded).log" 2>/dev/null | head -15 || true
  info "rootlesskit invocation (from the normal-mode attempt log — shows the --disable-host-loopback default): $(grep -oE 'exec rootlesskit .*$' "$ART_DIR/rootless-dockerd.log" 2>/dev/null | head -1 | cut -c1-500 || echo 'normal mode succeeded (log overwritten by daemon output)')"
  info "storage driver (rootless): $(RD info --format '{{.Driver}}')"
  info "cgroup (rootless): $(RD info --format 'driver={{.CgroupDriver}} version={{.CgroupVersion}}')"
fi
check_mem || { teardown; exit 1; }

########################################
log "5. Port publishing 80/443 vs high ports (measurement 2)"
########################################
# 5a. OS-level bind capability as an unprivileged user (daemon-independent)
R80=$(unpriv_bind 80)
echo "$R80" | grep -q BOUND && bad "unprivileged process COULD bind host port 80 (unexpected under default sysctl)" || ok "unprivileged bind on host port 80 refused: $R80"
R443=$(unpriv_bind 443)
echo "$R443" | grep -q BOUND && bad "unprivileged process COULD bind host port 443 (unexpected)" || ok "unprivileged bind on host port 443 refused: $R443"
RHIGH=$(unpriv_bind "$STACK_PORT_A")
echo "$RHIGH" | grep -q BOUND && ok "unprivileged bind on high port $STACK_PORT_A works" || bad "unprivileged bind on high port failed: $RHIGH"
# 5b. temporary sysctl change: kernel allows the unprivileged bind, Caddy still owns the port
sysctl -w net.ipv4.ip_unprivileged_port_start=80 >/dev/null
note "sysctl net.ipv4.ip_unprivileged_port_start temporarily set to 80 (original: $SYSCTL_ORIG) — restored below"
R80B=$(unpriv_bind 80)
echo "$R80B" | grep -q BOUND && ok "with ip_unprivileged_port_start=80 an unprivileged process CAN bind 80 (kernel capability exists; held <1s by this probe)" \
  || info "with sysctl=80 the bind on 80 still fails: $R80B"
sysctl -w "net.ipv4.ip_unprivileged_port_start=$SYSCTL_ORIG" >/dev/null
if [ "$(sysctl -n net.ipv4.ip_unprivileged_port_start)" = "$SYSCTL_ORIG" ]; then
  ok "sysctl restored to $SYSCTL_ORIG"
else
  bad "sysctl restore FAILED — current value: $(sysctl -n net.ipv4.ip_unprivileged_port_start)"
fi
if [ "$MODE" = "normal" ]; then
  # 5c. docker-level publish experiments (rootlesskit port driver)
  P80_OUT=$(RD run --rm -p 80:80 nginx:alpine 2>&1); P80_RC=$?
  [ "$P80_RC" -ne 0 ] && { ok "rootless publish of host port 80 refused"; info "exact error: $(echo "$P80_OUT" | grep -iE 'bind|denied|address' | head -2 | tr '\n' ' ')"; } \
    || { bad "rootless publish of host port 80 unexpectedly SUCCEEDED"; rm_publish 80; }
  P443_OUT=$(RD run --rm -p 127.0.0.1:443:443 nginx:alpine 2>&1); P443_RC=$?
  [ "$P443_RC" -ne 0 ] && { ok "rootless publish of host port 443 refused"; info "exact error: $(echo "$P443_OUT" | grep -iE 'bind|denied|address' | head -1)"; } \
    || { bad "rootless publish of host port 443 unexpectedly succeeded"; rm_publish 443; }
  HIT_OUT=$(RD run --rm -d --name s3-hip -p "127.0.0.1:$STACK_PORT_A:80" nginx:alpine 2>&1)
  if [ $? -eq 0 ] && [ "$(curl -so /dev/null -w '%{http_code}' "http://127.0.0.1:$STACK_PORT_A/")" = 200 ]; then
    ok "rootless high loopback port 127.0.0.1:$STACK_PORT_A published and served (rootlesskit port driver)"
  else
    bad "rootless high port publish failed: $(echo "$HIT_OUT" | tail -1)"
  fi
  RD rm -f s3-hip >/dev/null 2>&1 || true
  RD run --rm -d --name s3-in80 nginx:alpine >/dev/null 2>&1; sleep 1.5
  S3STATE=$(RD inspect -f '{{.State.Status}}' s3-in80 2>/dev/null || echo gone)
  [ "$S3STATE" = running ] && ok "container-internal port 80 binds fine (rootless userns grants full caps inside the container)" \
    || bad "nginx inside container did not stay running (state: $S3STATE)"
  RD rm -f s3-in80 >/dev/null 2>&1 || true
elif [ "$MODE" = "degraded" ]; then
  skip "rootless docker-level publish experiments (no rootless networking in degraded mode) — OS-level capability measured above"
fi
check_mem || { teardown; exit 1; }

########################################
log "6. Sample stack: build/up timing (measurement 3)"
########################################
mkdir -p "$ART_DIR/stack"
cat > "$ART_DIR/stack/Dockerfile" <<'EOF'
FROM nginx:alpine
COPY index.html /usr/share/nginx/html/index.html
RUN printf 'ok\n' > /usr/share/nginx/html/healthz
EOF
echo '<!doctype html><html lang="en"><body><h1>aiploy s3 rootless spike</h1></body></html>' > "$ART_DIR/stack/index.html"
mk_compose() { # $1 = port, $2 = extra flag ("--network" placeholder unused in normal mode)
  cat > "$ART_DIR/stack/compose-$1.yaml" <<EOF
services:
  web:
    build: .
    ports: ["127.0.0.1:$1:80"]
  cache:
    image: redis:7-alpine
    command: ["redis-server", "--save", "", "--appendonly", "no"]
EOF
}
mk_compose "$STACK_PORT_A"; mk_compose "$STACK_PORT_B"; mk_compose "$STACK_PORT_ROOTFUL"
wait_ready() { local i; for i in $(seq 1 "$2"); do
  [ "$(curl -so /dev/null -w '%{http_code}' "$1" 2>/dev/null)" = 200 ] && return 0; sleep 0.3; done; return 1; }

if [ "$MODE" = "normal" ]; then
  info "rootless images before build (fresh data-root): $(RD images --format '{{.Repository}}:{{.Tag}}' | tr '\n' ' ')"
  timed "rootless cold compose build (incl. pulls from Docker Hub)" \
    bash -c "cd $ART_DIR/stack && DOCKER_HOST=unix://$SOCK docker compose -f compose-$STACK_PORT_A.yaml -p $PROJ_A build" \
    && ok "rootless cold build succeeded" || bad "rootless cold build failed"
  timed "rootless compose up -d --wait" \
    bash -c "cd $ART_DIR/stack && DOCKER_HOST=unix://$SOCK docker compose -f compose-$STACK_PORT_A.yaml -p $PROJ_A up -d --wait --wait-timeout 60" \
    && ok "rootless up succeeded" || bad "rootless up failed"
  U0=$(date +%s.%N); wait_ready "http://127.0.0.1:$STACK_PORT_A/healthz" 100; U1=$(date +%s.%N)
  measure "rootless up-to-first-200 total=$(awk "BEGIN{printf \"%.2f\", $U1-$U0}")s"
  echo '<html><body>s3 spike v2</body></html>' > "$ART_DIR/stack/index.html"
  timed "rootless warm compose build (one changed layer)" \
    bash -c "cd $ART_DIR/stack && DOCKER_HOST=unix://$SOCK docker compose -f compose-$STACK_PORT_A.yaml -p $PROJ_A build" \
    && ok "rootless warm build succeeded" || bad "rootless warm build failed"
  timed "rootless compose up (recreate after warm build)" \
    bash -c "cd $ART_DIR/stack && DOCKER_HOST=unix://$SOCK docker compose -f compose-$STACK_PORT_A.yaml -p $PROJ_A up -d --wait --wait-timeout 60" \
    && ok "rootless recreate succeeded" || bad "rootless recreate failed"
  check_mem || { teardown; exit 1; }
elif [ "$MODE" = "degraded" ]; then
  timed "rootless docker pull nginx:alpine (cold data-root, daemon-side fetch via host netns)" \
    RD pull nginx:alpine && ok "rootless pull succeeded" || bad "rootless pull failed"
  # container start requires the systemd user slice + session bus (see section 4b)
  CG_ERR=$(RD run --rm --network none nginx:alpine true 2>&1); CG_RC=$?
  if [ "$CG_RC" -eq 0 ]; then
    CG_OK=1; ok "container start works"
  else
    bad "container start failed"
    info "exact error: $(echo "$CG_ERR" | tail -1)"
    loginctl enable-linger "$ROOTLESS_USER" >/dev/null 2>&1 || true
    systemctl start "user@${RUID}.service" >/dev/null 2>&1 || true
    sleep 2
    CG_ERR=$(RD run --rm --network none nginx:alpine true 2>&1); CG_RC=$?
    if [ "$CG_RC" -eq 0 ]; then
      CG_OK=1; ok "container start works after enabling the systemd user slice (linger + user@.service)"
    else
      CG_OK=0; bad "container start still fails with the slice active"; info "exact error: $(echo "$CG_ERR" | tail -1)"
    fi
  fi
  RD build -t "$PROJ_A-web" "$ART_DIR/stack" >/dev/null 2>&1; BRC=$?
  if [ "$BRC" -eq 0 ]; then
    ok "rootless build succeeded in degraded mode"
  else
    bad "rootless build FAILED in degraded mode"
    info "exact error: $(RD build -t "$PROJ_A-web" "$ART_DIR/stack" 2>&1 | grep -iE 'error|failed|denied|could not|EOF' | head -3 | tr '\n' ' ')"
  fi
  skip "rootless compose up timing (bridge networking impossible unprivileged — the stack has no network)"
  if [ "$CG_OK" = 1 ]; then
    RD run -d --network none --name s3-ng nginx:alpine >/dev/null 2>&1 || true
  fi
fi
# --- rootful comparison (separate project; cleaned up in teardown) ---
info "rootful nginx/redis images present (shared cache of live platform): $(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^(nginx|redis)' | tr '\n' ' ')"
timed "rootful compose build (first build in this project)" \
  bash -c "cd $ART_DIR/stack && docker compose -f compose-$STACK_PORT_ROOTFUL.yaml -p $PROJ_ROOTFUL build" \
  && ok "rootful build succeeded" || bad "rootful build failed"
timed "rootful compose up -d --wait" \
  bash -c "cd $ART_DIR/stack && docker compose -f compose-$STACK_PORT_ROOTFUL.yaml -p $PROJ_ROOTFUL up -d --wait --wait-timeout 60" \
  && ok "rootful up succeeded" || bad "rootful up failed"
U0=$(date +%s.%N); wait_ready "http://127.0.0.1:$STACK_PORT_ROOTFUL/healthz" 100; U1=$(date +%s.%N)
measure "rootful up-to-first-200 total=$(awk "BEGIN{printf \"%.2f\", $U1-$U0}")s"
echo '<html><body>s3 spike v2</body></html>' > "$ART_DIR/stack/index.html"
timed "rootful warm compose build" \
  bash -c "cd $ART_DIR/stack && docker compose -f compose-$STACK_PORT_ROOTFUL.yaml -p $PROJ_ROOTFUL build" \
  && ok "rootful warm build succeeded" || bad "rootful warm build failed"

########################################
log "7. Volume semantics (measurement 4)"
########################################
if [ "$MODE" != "failed" ]; then
  RD volume create "$PROJ_A-vol" >/dev/null
  RD run --rm --network none -v "$PROJ_A-vol:/data" nginx:alpine sh -c 'echo marker > /data/marker.txt && ls -ln /data/marker.txt' > "$ART_DIR/volume-inside.txt" 2>&1
  VOL_MP=$(RD volume inspect -f '{{.Mountpoint}}' "$PROJ_A-vol")
  measure "rootless volume mountpoint: $VOL_MP"
  measure "rootless volume dir on host: $(stat -c 'owner=%U uid=%u gid=%g mode=%a' "$VOL_MP" 2>/dev/null)"
  measure "rootless volume marker.txt on host: $(stat -c 'owner=%U uid=%u gid=%g mode=%a' "$VOL_MP/marker.txt" 2>/dev/null)"
  measure "rootless volume as seen inside the container: $(grep marker "$ART_DIR/volume-inside.txt" | head -1)"
  info "rootful contrast (read-only ls of the live platform volume dir):"
  ls -ldn /var/lib/docker/volumes 2>/dev/null | awk '{print "   rootful volumes dir owner-uid=" $3 " gid=" $4 " path=" $NF}'
  ls -ln /var/lib/docker/volumes 2>/dev/null | grep -m1 '^d' | awk '{print "   rootful volume example uid=" $2}'
  RD exec "$PROJ_A-web-1" sh -c 'id -u' >/dev/null 2>&1 && EXEC_OK=1 || EXEC_OK=0
  if [ "$MODE" = "degraded" ] && [ "$CG_OK" = 1 ]; then
    EXEC_TARGET=s3-ng
    RD exec "$EXEC_TARGET" id -u >/dev/null 2>&1 && EXEC_OK=1 || EXEC_OK=0
  elif [ "$MODE" = "degraded" ]; then
    EXEC_OK=0
  else
    EXEC_TARGET="$PROJ_A-web-1"
  fi
  [ "$EXEC_OK" = 1 ] \
    && ok "docker exec into a rootless container works (uid inside: $(RD exec "$EXEC_TARGET" id -u))" \
    || note "docker exec probe needs a running rootless container — skipped (mode: $MODE)"
  CG_LIMIT=$(RD run --rm --network none --memory 64m nginx:alpine sh -c 'cat /sys/fs/cgroup/memory.max 2>/dev/null || echo no-cgroup-memory' 2>&1)
  echo "$CG_LIMIT" | grep -qE '^[0-9]+$' \
    && ok "memory limits apply in rootless mode (container sees memory.max=$(echo "$CG_LIMIT" | head -1))" \
    || { bad "memory limits do NOT apply in rootless mode (no cgroup delegation)"; info "exact output: $(echo "$CG_LIMIT" | head -2 | tr '\n' ' ')"; }
else
  skip "volume semantics (no rootless daemon)"
fi
check_mem || { teardown; exit 1; }

########################################
log "8. Isolation model (measurement 5)"
########################################
iptables_snap "$ART_DIR/iptables-pre-isolation.txt"
if [ "$MODE" = "normal" ]; then
  timed "rootless stack B up" \
    bash -c "cd $ART_DIR/stack && DOCKER_HOST=unix://$SOCK docker compose -f compose-$STACK_PORT_B.yaml -p $PROJ_B up -d --wait --wait-timeout 60" \
    && ok "stack B running" || bad "stack B failed"
  NET_A="$PROJ_A_default"
  RB_IP=$(RD inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$PROJ_B-web-1" 2>/dev/null)
  LIVE_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$(docker ps -q | head -1)" 2>/dev/null | awk '{print $1}')
  RGW=$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "${PROJ_ROOTFUL}_default" 2>/dev/null)
  info "targets: stackB-ip=$RB_IP live-rootful-ip=${LIVE_IP:-none} rootful-gw=$RGW"
  probe() { RD run --rm --network "$NET_A" nginx:alpine sh -c "nc -w 2 -z $1 $2 >/dev/null 2>&1 && echo OPEN || { echo | nc -w 2 $1 $2 >/dev/null 2>&1 && echo OPEN || echo CLOSED; }" 2>/dev/null; }
  R_API=$(RD run --rm --network "$NET_A" nginx:alpine wget -q -T 3 -O- http://10.0.2.2:8080/v1/ping 2>&1); R_API_RC=$?
  [ "$R_API_RC" -eq 0 ] && bad "ROOTLESS container REACHES the host-loopback aiployd API via 10.0.2.2:8080 (response: $(echo "$R_API" | head -1))" \
    || { ok "rootless container cannot reach host-loopback aiployd API via 10.0.2.2:8080 (slirp --disable-host-loopback blocks it)"; info "exact error: $(echo "$R_API" | head -2 | tr '\n' ' ')"; }
  [ "$(probe 10.0.2.2 443)" = OPEN ] && bad "ROOTLESS container reaches host-loopback Caddy TLS via 10.0.2.2:443" || ok "rootless container cannot reach 10.0.2.2:443"
  [ "$(probe 10.0.2.2 2375)" = OPEN ] && bad "rootless container reaches a TCP docker API on 10.0.2.2:2375" || ok "no TCP docker API on the host (10.0.2.2:2375 closed)"
  [ "$(probe 10.10.10.31 443)" = OPEN ] && bad "ROOTLESS container reaches LAN 10.10.10.31:443 (host DOCKER-USER/AIPLOY-FWD do not apply — slirp traffic is host OUTPUT, not FORWARD)" \
    || ok "rootless container cannot reach LAN 10.10.10.31:443"
  [ "$(probe 169.254.169.254 80)" = OPEN ] && bad "rootless container reaches 169.254.169.254:80" \
    || ok "169.254.169.254:80 unreachable from rootless container (nothing listens in this LAN; no DROP rule involved)"
  [ "$(probe "$RB_IP" 80)" = OPEN ] && bad "rootless stack A reaches stack B container directly ($RB_IP:80)" \
    || ok "bridge isolation blocks rootless stack A -> stack B ($RB_IP:80)"
  R_BPORT=$(RD run --rm --network "$NET_A" nginx:alpine wget -q -T 3 -O- "http://10.0.2.2:$STACK_PORT_B/" 2>&1)
  echo "$R_BPORT" | grep -q 's3 spike v2' && note "rootless stack A reaches stack B via host loopback 10.0.2.2:$STACK_PORT_B — published ports are loopback-reachable from all rootless containers" \
    || info "rootless stack A -> stack B via 10.0.2.2:$STACK_PORT_B not reachable ($(echo "$R_BPORT" | head -1))"
  if [ -n "$LIVE_IP" ]; then
    [ "$(probe "$LIVE_IP" 80)" = OPEN ] && bad "ROOTLESS container reaches the LIVE rootful platform container $LIVE_IP:80" \
      || ok "rootless container cannot reach live rootful container $LIVE_IP:80"
  else
    note "no live rootful container IP found (probe skipped)"
  fi
  R_INTERNET=$(RD run --rm --network "$NET_A" nginx:alpine sh -c 'wget -q -T 8 -O /dev/null https://download.docker.com/ && echo rc=0 || echo rc=1' 2>/dev/null)
  echo "$R_INTERNET" | grep -q 'rc=0' && ok "internet egress works from rootless container (DNS via slirp + HTTPS)" || note "internet egress check: $R_INTERNET"
  iptables_snap "$ART_DIR/iptables-post-rootless.txt"
else
  iptables_snap "$ART_DIR/iptables-post-rootless.txt"
  note "rootless networking probes UNMEASURABLE on this host (mode: $MODE). Architectural facts recorded instead of measurements:"
  note "  - dockerd-rootless.sh ALWAYS passes --disable-host-loopback to rootlesskit (verified in the captured invocation line): rootless containers cannot reach host loopback services via the slirp gateway 10.0.2.2 — this would have protected the loopback-only aiployd API"
  note "  - slirp4netns/pasta run as the unprivileged user IN THE HOST netns: every rootless-container connection to LAN targets leaves as an OUTPUT socket of that user; DOCKER-USER (a FORWARD-chain hook) and AIPLOY-INPUT (source 172.16/12) never match this traffic — the LAN egress rule would need a full rebuild"
  note "  - the host's firewall script chains would remain dead code for all rootless stack traffic"
fi
# rootful contrast probes on a dedicated network INSIDE 172.16.0.0/12 (the range the
# AIPLOY-* chains match). The compose project's own network may live in 192.168/16
# (Docker's newer default address pools), where the platform rules intentionally do not
# apply — measured in run 4: LAN was reachable from there, an artifact of the subnet.
CN=""
for sub in 172.16.254.0/24 172.16.253.0/24 172.16.252.0/24; do
  docker network create --subnet "$sub" s3-contrast >/dev/null 2>&1 && { CN=s3-contrast; break; }
done
if [ -n "$CN" ]; then
  CGW=$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$CN")
  info "contrast network: $CN (gateway $CGW) — inside AIPLOY's 172.16.0.0/12 match, outside Docker's default pools (the live platform's networks occupy 172.17–172.31)"
  G_API=$(docker run --rm --network "$CN" nginx:alpine wget -q -T 2 -O- "http://$CGW:8080/v1/ping" 2>&1); G_API_RC=$?
  [ "$G_API_RC" -ne 0 ] && ok "rootful contrast (172.16/12 network): container cannot reach host API via gateway $CGW:8080 (aiployd is loopback-only; AIPLOY-INPUT drops 172.16/12 sources)" \
    || bad "rootful contrast FAILED: container reached host API via gateway"
  G_LAN=$(docker run --rm --network "$CN" nginx:alpine sh -c "nc -w 2 -z 10.10.10.31 443 >/dev/null 2>&1 && echo OPEN || echo CLOSED" 2>/dev/null)
  [ "$G_LAN" = CLOSED ] && ok "rootful contrast (172.16/12 network): container cannot reach LAN 10.10.10.31:443 (AIPLOY-FWD drop applies)" \
    || bad "rootful contrast FAILED: container reached LAN from a 172.16/12 network — AIPLOY-FWD did not drop"
  G_LOOP=$(docker run --rm --network "$CN" nginx:alpine wget -q -T 2 -O- "http://$CGW:$STACK_PORT_ROOTFUL/" 2>&1); G_LOOP_RC=$?
  [ "$G_LOOP_RC" -ne 0 ] && ok "rootful contrast: container cannot reach other stacks via gateway + loopback-only publish" \
    || note "rootful: gateway:published-port reachable ($(echo "$G_LOOP" | head -1))"
  docker network rm "$CN" >/dev/null 2>&1 || true
else
  skip "rootful contrast probes (no free 172.16/12 subnet found)"
fi
iptables_snap "$ART_DIR/iptables-post-isolation.txt"
if [ -f "$ART_DIR/iptables-post-rootless.txt" ]; then
  D_ROOTLESS=$(diff "$ART_DIR/iptables-pre-isolation.txt" "$ART_DIR/iptables-post-rootless.txt" | grep -E '^[<>]' | grep -vE 'ESTABLISHED,RELATED' | head -6)
  [ -z "$D_ROOTLESS" ] && info "no AIPLOY-*/DOCKER-USER counter movement outside the rootful contrast probes" \
    || info "counter deltas during probes (excl. established): $D_ROOTLESS"
fi
check_mem || { teardown; exit 1; }

########################################
log "9. Overhead: memory + HTTP latency (measurement 6)"
########################################
if [ "$MODE" != "failed" ]; then
  MODE_NOTE=""
  [ "$MODE" = degraded ] && MODE_NOTE=", degraded mode: without slirp4netns/rootless-net components"
  measure "rootless daemon-tree processes (RSS KB by name): $(ps -o rss=,comm= -u "$ROOTLESS_USER" | awk '$2=="nginx" || $2=="redis-server" {next} {a[$2]+=$1} END {for (k in a) printf "%s=%d ", k, a[k]}')"
  DAEMON_RSS=$(ps -o rss=,comm= -u "$ROOTLESS_USER" | awk '$2=="nginx" || $2=="redis-server" {next} {s+=$1} END {print s+0}')
  CONT_RSS=$(ps -o rss=,comm= -u "$ROOTLESS_USER" | awk '$2=="nginx" || $2=="redis-server" {s+=$1} END {print s+0}')
  measure "rootless daemon tree total RSS = ${DAEMON_RSS} KB ($((DAEMON_RSS/1024)) MB${MODE_NOTE}); container app processes excluded = ${CONT_RSS} KB"
  # rootful processes only (uid root) — the rootless containerd shares the process name
  ROOTFUL_DOCKERD_RSS=$(ps -o rss=,user= -C dockerd --no-headers | awk '$2=="root"{s+=$1} END{print s+0}')
  ROOTFUL_CONTAINERD_RSS=$(ps -o rss=,user= -C containerd --no-headers | awk '$2=="root"{s+=$1} END{print s+0}')
  measure "rootful contrast (uid root only): dockerd=${ROOTFUL_DOCKERD_RSS} KB containerd=${ROOTFUL_CONTAINERD_RSS} KB"
  curl -so /dev/null "http://127.0.0.1:$STACK_PORT_ROOTFUL/healthz"
  for i in $(seq 1 10); do curl -so /dev/null "http://127.0.0.1:$STACK_PORT_ROOTFUL/healthz"; done
  measure "rootful HTTP via published loopback port, sequential new-connection requests: $(latency "http://127.0.0.1:$STACK_PORT_ROOTFUL/healthz" 200)"
  if [ "$MODE" = "normal" ]; then
    for i in $(seq 1 10); do curl -so /dev/null "http://127.0.0.1:$STACK_PORT_A/healthz"; done
    measure "rootless HTTP via published loopback port, sequential new-connection requests: $(latency "http://127.0.0.1:$STACK_PORT_A/healthz" 200)"
  else
    skip "rootless HTTP latency comparison (needs a served rootless stack; impossible in degraded mode)"
  fi
else
  skip "overhead measurements (no rootless daemon)"
fi
check_mem || { teardown; exit 1; }

########################################
log "10. Observations for aiployd (measurement 7 — recorded, no changes made)"
########################################
note "socket: rootful=/var/run/docker.sock (group docker; aiployd unit uses SupplementaryGroups=docker). rootless=/run/user/<uid>/docker.sock — owned by the daemon user only; SupplementaryGroups CANNOT grant access, so aiployd would have to run as that user (User= in the unit) or behind a privileged socket relay"
note "HOME: aiployd unit sets HOME=/var/lib/aiploy/home; docker/compose CLI state (context, config.json, buildx) lives in \$HOME/.docker — under rootless it must be the daemon user's home"
note "unit hardening: ProtectSystem=full + PrivateTmp are compatible with a non-root aiployd writing /var/lib/aiploy, but aiployd must then read /etc/aiploy/config.yaml, restic-passphrase (0600 root) and the intermediate key (0640 root:caddy) — ownership/permission changes required"
note "port refresh via compose labels: works identically; published ports are bound by the rootlesskit port driver in the host netns as the daemon user (loopback high ports only — which is the platform's policy; 80/443 stay with Caddy)"
note "blue-green slots: per-slot networks work as in rootful; slot isolation would be enforced by the rootless daemon's own bridge rules inside its netns, not by host iptables"
note "firewall.sh: DOCKER-USER/AIPLOY-FWD/AIPLOY-INPUT are dead code for rootless traffic — the isolation model SEC-02 verifies (LAN drops, metadata drop, host-API protection) would have to be rebuilt inside the rootless netns or accepted as weaker (LAN egress unfiltered)"

########################################
log "11. Teardown"
########################################
if [ "$KEEP" = 1 ]; then
  note "--keep: daemon left running (socket $SOCK); run cleanup.sh to tear down"
else
  teardown
  id "$ROOTLESS_USER" >/dev/null 2>&1 && bad "user $ROOTLESS_USER still present" || ok "user $ROOTLESS_USER removed"
  [ -S "$SOCK" ] && bad "rootless socket still present" || ok "rootless daemon socket gone"
  pgrep -u "$ROOTLESS_USER" >/dev/null 2>&1 && bad "processes of $ROOTLESS_USER still running" || ok "no processes left for $ROOTLESS_USER"
  [ "$(sysctl -n net.ipv4.ip_unprivileged_port_start)" = "$SYSCTL_ORIG" ] && ok "sysctl verified restored ($SYSCTL_ORIG)" || bad "sysctl NOT restored"
  [ "$(docker ps -q | wc -l)" = "$DOCKER_PS_BASE" ] && ok "rootful container count unchanged ($DOCKER_PS_BASE)" || bad "rootful container count changed: $(docker ps -q | wc -l) (was $DOCKER_PS_BASE)"
  [ "$(docker network ls -q | wc -l)" = "$DOCKER_NET_BASE" ] && ok "rootful network count unchanged ($DOCKER_NET_BASE)" || bad "rootful network count changed"
  ss -ltn 2>/dev/null | grep -E ":$STACK_PORT_A |:$STACK_PORT_B |:$STACK_PORT_ROOTFUL " >/dev/null && bad "test ports still listening" || ok "no test ports listening"
  info "aiployd /v1/ping after run: HTTP $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/v1/ping)"
  info "mem after teardown: available $(mem_avail_mb) MB"
fi
exit 0
