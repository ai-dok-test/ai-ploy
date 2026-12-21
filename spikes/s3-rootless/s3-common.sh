#!/usr/bin/env bash
# Shared constants for the rootless Docker spike (S3).
# Sourced by run.sh and cleanup.sh. Runs on the target host as root.
set -u

ROOTLESS_USER="rootless-eval"
# Unprivileged LXC: the container itself owns only container-uids 0..65535
# (root uid_map is "0 100000 65536"). A subuid range must therefore fit INSIDE
# that window; Debian's auto range (100000:65536) targets nonexistent uids and
# makes newuidmap fail with EPERM. Largest safe range below 65535:
SUBUID_START=20000
SUBUID_COUNT=45535
ART_DIR="/opt/aiploy-spike-s3"           # logs, results, sysctl backup
DATA_ROOT="/home/${ROOTLESS_USER}/.local/share/aiploy-s3-docker"
STACK_PORT_A=18080                       # rootless stack A (published loopback port)
STACK_PORT_B=18082                       # rootless stack B (published loopback port)
STACK_PORT_ROOTFUL=18081                 # rootful comparison stack
PROJ_A="s3-rootless-eval"
PROJ_B="s3-rootless-eval-b"
PROJ_ROOTFUL="s3-rootful-eval"

load_config() {
  # Values persisted by run.sh so cleanup.sh works even after a crash.
  # shellcheck disable=SC1091
  [ -f "$ART_DIR/config.sh" ] && . "$ART_DIR/config.sh"
  return 0
}

mem_avail_mb() { free -m | awk '/^Mem/{print $7}'; }

check_mem() {
  local av; av=$(mem_avail_mb)
  printf '   MEM available: %s MB\n' "$av"
  if [ "$av" -lt 800 ]; then
    printf 'FAIL  memory pressure (available %s MB < 800 MB) — stopping immediately\n' "$av"
    return 1
  fi
  return 0
}
