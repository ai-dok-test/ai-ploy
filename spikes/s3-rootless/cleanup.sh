#!/usr/bin/env bash
# Spike S3 — teardown/cleanup (idempotent, safe to run repeatedly and after a crash).
#
# Removes everything the evaluation added:
#   - rootless test containers/networks/volumes (own socket only)
#   - dockerd-rootless / rootlesskit / slirp4netns / containerd of the throwaway user
#   - the throwaway user, its subuid/subgid lines, /run/user/<uid> and the data-root
#   - the rootful comparison compose project (own project name only; base images kept)
#   - restores net.ipv4.ip_unprivileged_port_start from $ART_DIR/sysctl.orig
#
# Never touches: the rootful daemon (systemd), /etc/docker/daemon.json, aiployd/caddy
# units, /etc/aiploy/*, host firewall rules, or any other project's containers.
set -u
cd "$(dirname "$0")"
# shellcheck disable=SC1091
. ./s3-common.sh
load_config

[ "$(id -u)" -eq 0 ] || { echo "Please run as root" >&2; exit 2; }

FROM_RUN=0
[ "${1:-}" = "--from-run" ] && FROM_RUN=1

RUID=$(id -u "$ROOTLESS_USER" 2>/dev/null || true)
SOCK=""
[ -n "$RUID" ] && SOCK="/run/user/$RUID/docker.sock"
RD() { DOCKER_HOST="unix://$SOCK" docker "$@"; }

echo "== S3 cleanup"

# 1. rootless stacks/containers/networks/volumes via the rootless socket (if alive)
if [ -n "$SOCK" ] && [ -S "$SOCK" ]; then
  for proj in "$PROJ_A" "$PROJ_B"; do
    DOCKER_HOST="unix://$SOCK" docker compose -p "$proj" \
      -f "$ART_DIR/stack/compose-$STACK_PORT_A.yaml" -f "$ART_DIR/stack/compose-$STACK_PORT_B.yaml" \
      down -v --remove-orphans >/dev/null 2>&1 || true
  done
  for c in $(RD ps -aq 2>/dev/null); do RD rm -f "$c" >/dev/null 2>&1 || true; done
  for n in $(RD network ls -q 2>/dev/null); do RD network rm "$n" >/dev/null 2>&1 || true; done
  for v in $(RD volume ls -q 2>/dev/null); do RD volume rm "$v" >/dev/null 2>&1 || true; done
  echo "   rootless containers/networks/volumes removed"
else
  echo "   rootless socket not present — no rootless containers to remove"
fi

# 2. stop the rootless daemon tree (only processes of the throwaway user)
if [ -n "$RUID" ] && pgrep -u "$ROOTLESS_USER" >/dev/null 2>&1; then
  pkill -u "$ROOTLESS_USER" rootlesskit 2>/dev/null || true
  pkill -u "$ROOTLESS_USER" dockerd 2>/dev/null || true
  pkill -u "$ROOTLESS_USER" containerd 2>/dev/null || true
  pkill -u "$ROOTLESS_USER" slirp4netns 2>/dev/null || true
  pkill -u "$ROOTLESS_USER" docker-init 2>/dev/null || true
  pkill -u "$ROOTLESS_USER" docker-proxy 2>/dev/null || true
  pkill -u "$ROOTLESS_USER" fuse-overlayfs 2>/dev/null || true
  for i in $(seq 1 20); do pgrep -u "$ROOTLESS_USER" >/dev/null 2>&1 || break; sleep 0.5; done
  pgrep -u "$ROOTLESS_USER" >/dev/null 2>&1 && pkill -9 -u "$ROOTLESS_USER" 2>/dev/null || true
  sleep 1
  echo "   rootless daemon stopped"
else
  echo "   rootless daemon not running"
fi

# 3. restore the measured sysctl
if [ -f "$ART_DIR/sysctl.orig" ]; then
  ORIG=$(cat "$ART_DIR/sysctl.orig")
  CUR=$(sysctl -n net.ipv4.ip_unprivileged_port_start 2>/dev/null || echo "")
  if [ "$CUR" != "$ORIG" ]; then
    sysctl -w "net.ipv4.ip_unprivileged_port_start=$ORIG" >/dev/null
    echo "   sysctl net.ipv4.ip_unprivileged_port_start restored: $CUR -> $ORIG"
  else
    echo "   sysctl net.ipv4.ip_unprivileged_port_start already at original value ($ORIG)"
  fi
fi

# 4. stop the user-manager unit (degraded mode), user manager + linger
if [ -n "$RUID" ]; then
  if [ -S "/run/user/$RUID/bus" ]; then
    runuser -u "$ROOTLESS_USER" -- env XDG_RUNTIME_DIR="/run/user/$RUID" \
      systemctl --user stop s3-dockerd.service >/dev/null 2>&1 || true
  fi
  systemctl stop "user@${RUID}.service" >/dev/null 2>&1 || true
  loginctl disable-linger "$ROOTLESS_USER" >/dev/null 2>&1 || true
fi

# 5. remove user, subuid/subgid lines, runtime dir, data-root; remove the tun node
#    if the spike created it
if [ "${TUN_CREATED:-0}" = 1 ] && [ -e /dev/net/tun ]; then
  rm -f /dev/net/tun && rmdir /dev/net 2>/dev/null || true
  echo "   /dev/net/tun node removed (it did not exist before the spike)"
fi
if id "$ROOTLESS_USER" >/dev/null 2>&1; then
  userdel -r "$ROOTLESS_USER" >/dev/null 2>&1 || { userdel "$ROOTLESS_USER" >/dev/null 2>&1 || true; rm -rf "/home/$ROOTLESS_USER"; }
  echo "   user $ROOTLESS_USER removed"
fi
sed -i "/^${ROOTLESS_USER}:/d" /etc/subuid /etc/subgid 2>/dev/null || true
if [ -n "$RUID" ]; then
  umount "/run/user/$RUID" 2>/dev/null || true
  for i in 1 2 3 4 5 6 7 8 9 10; do
    rm -rf "/run/user/$RUID" 2>/dev/null && break
    sleep 1
  done
fi
rm -rf "$DATA_ROOT" "$DATA_ROOT.pid"
rm -f "$ART_DIR/rootless-dockerd.pid"

# 6. rootful comparison project: down -v (own project only), remove built image, keep base images
docker compose -p "$PROJ_ROOTFUL" -f "$ART_DIR/stack/compose-$STACK_PORT_ROOTFUL.yaml" down -v --remove-orphans >/dev/null 2>&1 || true
docker rmi "${PROJ_ROOTFUL}-web:latest" >/dev/null 2>&1 || true
docker images --format '{{.Repository}}:{{.Tag}}' | grep "^${PROJ_ROOTFUL}" | while read -r img; do docker rmi "$img" >/dev/null 2>&1 || true; done
docker network rm s3-contrast >/dev/null 2>&1 || true
echo "   rootful comparison project '$PROJ_ROOTFUL' removed (base images kept)"

# 7. final state report
echo "== Final state"
echo "   user $ROOTLESS_USER: $(id "$ROOTLESS_USER" 2>/dev/null || echo absent)"
echo "   socket $SOCK: $([ -n "$SOCK" ] && [ -S "$SOCK" ] && echo present || echo absent)"
echo "   data-root: $([ -e "$DATA_ROOT" ] && echo present || echo absent)"
echo "   sysctl net.ipv4.ip_unprivileged_port_start: $(sysctl -n net.ipv4.ip_unprivileged_port_start 2>/dev/null)"
echo "   rootless processes: $(pgrep -u "$ROOTLESS_USER" 2>/dev/null | wc -l)"
echo "   subuid lines: $(grep -c "^${ROOTLESS_USER}:" /etc/subuid 2>/dev/null)"
ss -ltn 2>/dev/null | grep -E ":$STACK_PORT_A |:$STACK_PORT_B |:$STACK_PORT_ROOTFUL " && echo "   WARNING: test ports still listening" || echo "   test ports $STACK_PORT_A/$STACK_PORT_ROOTFUL/$STACK_PORT_B: none listening"
echo "   aiployd /v1/ping: HTTP $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/v1/ping 2>/dev/null)"
echo "   mem available: $(free -m | awk '/^Mem/{print $7}') MB"
exit 0
