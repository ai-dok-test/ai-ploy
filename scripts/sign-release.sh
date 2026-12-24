#!/usr/bin/env bash
# Signs a release directory with Minisign (C2 signed releases).
#
# Usage: scripts/sign-release.sh [release-dir]        (default: dist-release)
#
# Signs SHA256SUMS, install-host.sh, install-agent.sh and install-agent-ui.sh
# in the release directory, writing <file>.minisig next to each. Refuses to
# sign a manifest without the '# aiploy-release: <version>' line written by
# scripts/build-release.sh.
#
# Key: MINISIGN_SECRET_KEY (environment variable), either
#   - a path to the secret key file, or
#   - the key content itself (written to a private 0600 temp file).
# The key is never passed as an argument and never logged; the temp copy is
# removed on exit. The key must be UNENCRYPTED for non-interactive use
# (minisign -C -W -s <key> removes the password): minisign 0.12 cannot read a
# password non-interactively and fails fast without a terminal. Signing
# outside CI with the operator's own key is the stronger option — see
# docs/runbook.md, "Signed releases".
set -euo pipefail

DIR="${1:-dist-release}"
fail() { printf 'FEHLER: %s\n' "$*" >&2; exit 1; }

[ -d "$DIR" ] || fail "release directory not found: $DIR"
command -v minisign >/dev/null 2>&1 || fail "minisign is not installed (apt-get install minisign)"
[ -n "${MINISIGN_SECRET_KEY:-}" ] || fail "MINISIGN_SECRET_KEY is not set — refusing to sign (create a key pair as described in docs/runbook.md, 'Signed releases')"

KEYFILE="" KEYFILE_COPIED=0
if [ -f "$MINISIGN_SECRET_KEY" ]; then
  KEYFILE="$MINISIGN_SECRET_KEY"
else
  KEYFILE="$(mktemp "${TMPDIR:-/tmp}/aiploy-minisign-key.XXXXXX")"
  chmod 600 "$KEYFILE"
  printf '%s\n' "$MINISIGN_SECRET_KEY" > "$KEYFILE"
  KEYFILE_COPIED=1
fi
cleanup() {
  if [ "$KEYFILE_COPIED" = 1 ]; then rm -f "$KEYFILE"; fi
}
trap cleanup EXIT

# A signature over a manifest without the version line would let an old
# release masquerade as the requested tag — refuse.
grep -q '^# aiploy-release: ' "$DIR/SHA256SUMS" \
  || fail "$DIR/SHA256SUMS has no '# aiploy-release: <version>' line — run scripts/build-release.sh <version> first"

sign() {
  local f="$1"
  [ -f "$DIR/$f" ] || fail "$DIR/$f is missing"
  minisign -S -s "$KEYFILE" -x "$DIR/$f.minisig" -c "aiploy release: $f" -m "$DIR/$f"
}

sign SHA256SUMS
sign install-host.sh
sign install-agent.sh
sign install-agent-ui.sh
echo "Signed in $DIR: SHA256SUMS.minisig install-host.sh.minisig install-agent.sh.minisig install-agent-ui.sh.minisig"
