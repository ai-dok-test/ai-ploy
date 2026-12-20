#!/usr/bin/env bash
# ai-ploy off-host state backup (feature A7).
#
# Creates a platform state backup with "aiployd backup-state" and mirrors it to
# a storage location outside the host (rsync over SSH, or a local directory).
# The restic passphrase stays on the host: it is moved out of the backup
# directory before the copy and is never synchronized.
#
# Configuration: /etc/aiploy/offhost-backup.env (KEY=VALUE, never sourced).
#   AIPLOY_OFFHOST_TARGET     [user@]host:/path or a local path (required)
#   AIPLOY_OFFHOST_SSH_KEY    identity file for the SSH transport (optional)
#   AIPLOY_OFFHOST_LOCAL_DIR  local working directory
#                             (default /var/lib/aiploy/backups/state)
#   AIPLOY_AIPLOYD            aiployd binary (default /usr/local/bin/aiployd)
#   AIPLOY_CONFIG             aiployd config (default /etc/aiploy/config.yaml)
#
# Manual run: /etc/aiploy/aiploy-state-backup.sh
# Exit code 0 = backup created, copied and verified.
set -euo pipefail

ENV_FILE="${AIPLOY_OFFHOST_ENV_FILE:-/etc/aiploy/offhost-backup.env}"
LOCAL_DIR=""
TARGET=""
SSH_KEY=""
AIPLOY_BIN=""
CONFIG_FILE=""

die() { printf 'aiploy-state-backup: %s\n' "$*" >&2; exit 1; }

# shq quotes a string for the remote shell (single quotes).
shq() {
  printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

# read_env_file parses a KEY=VALUE file (no "export", no quoting, no spaces
# around "="). Blank lines and lines starting with "#" are ignored. The file is
# parsed, never sourced.
read_env_file() {
  local file="$1" line lineno=0 key value
  [ -f "$file" ] || die "env file not found: $file"
  [ -r "$file" ] || die "env file not readable: $file"
  while IFS= read -r line || [ -n "$line" ]; do
    lineno=$((lineno + 1))
    line="${line%$'\r'}"
    if [ -z "${line//[[:space:]]/}" ]; then
      continue
    fi
    case "$line" in
      '#'*) continue ;;
    esac
    case "$line" in
      *=*) ;;
      *) die "$file line $lineno: malformed entry (expected KEY=VALUE)" ;;
    esac
    key="${line%%=*}"
    value="${line#*=}"
    case "$key" in
      ''|*[[:space:]]*) die "$file line $lineno: malformed key" ;;
    esac
    case "$key" in
      AIPLOY_OFFHOST_TARGET) TARGET="$value" ;;
      AIPLOY_OFFHOST_SSH_KEY) SSH_KEY="$value" ;;
      AIPLOY_OFFHOST_LOCAL_DIR) LOCAL_DIR="$value" ;;
      AIPLOY_AIPLOYD) AIPLOY_BIN="$value" ;;
      AIPLOY_CONFIG) CONFIG_FILE="$value" ;;
      *) : ;; # unknown keys are ignored
    esac
  done < "$file"
}

[ "$(id -u)" -eq 0 ] || die "must run as root"

read_env_file "$ENV_FILE"
# The process environment overrides the env file (used by the tests).
TARGET="${AIPLOY_OFFHOST_TARGET:-$TARGET}"
SSH_KEY="${AIPLOY_OFFHOST_SSH_KEY:-$SSH_KEY}"
LOCAL_DIR="${AIPLOY_OFFHOST_LOCAL_DIR:-$LOCAL_DIR}"
AIPLOY_BIN="${AIPLOY_AIPLOYD:-$AIPLOY_BIN}"
CONFIG_FILE="${AIPLOY_CONFIG:-$CONFIG_FILE}"
LOCAL_DIR="${LOCAL_DIR:-/var/lib/aiploy/backups/state}"
AIPLOY_BIN="${AIPLOY_BIN:-/usr/local/bin/aiployd}"
CONFIG_FILE="${CONFIG_FILE:-/etc/aiploy/config.yaml}"
[ -n "$TARGET" ] || die "AIPLOY_OFFHOST_TARGET is not set in $ENV_FILE"
[ -x "$AIPLOY_BIN" ] || die "aiployd not executable: $AIPLOY_BIN"

# Target: "[user@]host:/path" is remote, a path without ":" is local.
REMOTE=0
SSH_HOST=""
SSH_PATH=""
case "$TARGET" in
  *:*)
    REMOTE=1
    SSH_HOST="${TARGET%%:*}"
    SSH_PATH="${TARGET#*:}"
    [ -n "$SSH_HOST" ] || die "invalid target: $TARGET"
    [ -n "$SSH_PATH" ] || die "invalid target: $TARGET"
    ;;
esac

# Required tools are checked before anything is created or copied.
command -v rsync >/dev/null 2>&1 || die "rsync is not installed (apt-get install -y rsync)"
if [ "$REMOTE" = 1 ]; then
  command -v ssh >/dev/null 2>&1 || die "ssh is not installed (apt-get install -y openssh-client)"
fi

# --- 1. local working directory ---
umask 077
mkdir -p "$LOCAL_DIR"

# --- 2. create the state backup ---
NEW_DIR="$LOCAL_DIR/new"
rm -rf "$NEW_DIR"
mkdir -p "$NEW_DIR"
"$AIPLOY_BIN" backup-state "$NEW_DIR" --config "$CONFIG_FILE" >&2

# --- 3. the restic passphrase stays on the host ---
if [ -f "$NEW_DIR/restic-passphrase" ]; then
  mv -f "$NEW_DIR/restic-passphrase" "$LOCAL_DIR/restic-passphrase"
  chmod 0600 "$LOCAL_DIR/restic-passphrase"
fi

# --- 4. manifest over all regular files (excluding the manifest itself) ---
( cd "$NEW_DIR" && find . -type f ! -name SHA256SUMS -printf '%P\0' \
    | LC_ALL=C sort -z | xargs -0 -r sha256sum ) > "$NEW_DIR/SHA256SUMS"
chmod 0600 "$NEW_DIR/SHA256SUMS"

# --- 5. rotate: current -> previous, new -> current ---
rm -rf "$LOCAL_DIR/previous"
if [ -d "$LOCAL_DIR/current" ]; then
  mv "$LOCAL_DIR/current" "$LOCAL_DIR/previous"
fi
mv "$NEW_DIR" "$LOCAL_DIR/current"

# --- 6. mirror to the target ---
SSH_OPTS="-o BatchMode=yes -o StrictHostKeyChecking=accept-new"
if [ -n "$SSH_KEY" ]; then
  [ -r "$SSH_KEY" ] || die "SSH key not readable: $SSH_KEY"
  SSH_OPTS="$SSH_OPTS -i $SSH_KEY"
fi
RSYNC_SSH="ssh $SSH_OPTS"

sync_dir() {
  # sync_dir <source-dir> <target-name>
  local src="$1" name="$2"
  if [ "$REMOTE" = 1 ]; then
    # shellcheck disable=SC2086
    ssh $SSH_OPTS "$SSH_HOST" "mkdir -p -- $(shq "$SSH_PATH/$name")" \
      || die "cannot create $SSH_PATH/$name on $SSH_HOST"
    # rsync escapes the remote path itself — no shell quoting here.
    # shellcheck disable=SC2086
    rsync -a --delete -e "$RSYNC_SSH" "$src/" "$SSH_HOST:$SSH_PATH/$name/" \
      || die "rsync of $src to $SSH_HOST failed"
  else
    mkdir -p -- "$TARGET/$name" || die "cannot create $TARGET/$name"
    rsync -a --delete "$src/" "$TARGET/$name/" || die "rsync of $src to $TARGET failed"
  fi
}

sync_dir "$LOCAL_DIR/current" "current"
if [ -d "$LOCAL_DIR/previous" ]; then
  sync_dir "$LOCAL_DIR/previous" "previous"
fi

# --- 7. verify the copy ---
if [ "$REMOTE" = 1 ]; then
  # shellcheck disable=SC2086
  if ! ssh $SSH_OPTS "$SSH_HOST" "cd -- $(shq "$SSH_PATH/current") && sha256sum -c --quiet SHA256SUMS"; then
    die "verification of the copied state backup failed on $SSH_HOST"
  fi
else
  if ! ( cd "$TARGET/current" && sha256sum -c --quiet SHA256SUMS ); then
    die "verification of the copied state backup failed in $TARGET/current"
  fi
fi

# --- 8. summary (one line) ---
FILES=$(find "$LOCAL_DIR/current" -type f | wc -l)
printf 'aiploy-state-backup: %s files verified in %s/current -> %s/current\n' \
  "$FILES" "$LOCAL_DIR" "$TARGET"
