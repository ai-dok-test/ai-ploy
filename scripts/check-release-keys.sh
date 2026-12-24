#!/usr/bin/env bash
# Fails when the pinned Minisign public keys in the installers diverge
# from install/release-keys.pub (C2 signed releases).
#
# Every installer that verifies a signed release carries the pinned keys as
# a constant; all of them must carry exactly the same set of raw public-key
# lines, so a key rotation is applied to the file and all installer
# constants together. A listed installer that does not exist is a hard
# failure: a silently skipped installer would verify a release with a stale
# key set.
# Run by scripts/build-release.sh and by CI (.github/workflows/ci.yml).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KEYS_FILE="$ROOT/install/release-keys.pub"

# Explicit list of the installers carrying the pinned keys.
INSTALLERS=(
  "$ROOT/install/install-host.sh"
  "$ROOT/install/install-agent.sh"
  "$ROOT/install/install-agent-ui.sh"
)

fail() { printf 'FEHLER: %s\n' "$*" >&2; exit 1; }

[ -f "$KEYS_FILE" ] || fail "install/release-keys.pub is missing"

for f in "${INSTALLERS[@]}"; do
  [ -f "$f" ] || fail "installer missing: ${f#"$ROOT"/} (listed in scripts/check-release-keys.sh)"
done

# Key lines of the file, sorted (one raw key per line). Line 1 of a Minisign
# public key file is the untrusted comment; '#' lines are our own annotations.
file_keys=$( { tail -n +2 "$KEYS_FILE" | grep -vE '^[[:space:]]*(#|$)' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$' | sort; } || true)
# Entries quoted inside the AIPLOY_MINISIGN_PUBKEYS=( … ) block of one
# installer, sorted.
keys_of() {
  sed -n '/^AIPLOY_MINISIGN_PUBKEYS=(/,/^)/p' "$1" | sed -n "s/^[[:space:]]*'\(.*\)'[[:space:]]*\$/\1/p" | sort -u
}
# Entries of all installers, sorted.
installer_keys() {
  local f
  for f in "${INSTALLERS[@]}"; do
    keys_of "$f"
  done | sort -u || true
}
inst_keys=$(installer_keys)

check_format() {
  local src="$1" line
  # A Minisign public key is one base64 line starting with "RW" (Ed25519).
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    case "$line" in
      RW[0-9A-Za-z+/]*) ;;
      *) fail "$src: not a Minisign public-key line: $line" ;;
    esac
  done
}
printf '%s\n' "$file_keys" | check_format "install/release-keys.pub"
printf '%s\n' "$inst_keys" | check_format "installer constants"

# Per installer: every single installer must carry the full key set — an
# installer with a missing or additional key would drift away from
# install/release-keys.pub.
for f in "${INSTALLERS[@]}"; do
  if [ "$(keys_of "$f")" != "$file_keys" ]; then
    echo "FEHLER: pinned release keys diverge — ${f#"$ROOT"/} vs install/release-keys.pub:" >&2
    diff <(printf '%s\n' "$file_keys") <(keys_of "$f") >&2 || true
    exit 1
  fi
done

if [ "$file_keys" = "$inst_keys" ]; then
  count=$(printf '%s' "$file_keys" | grep -c . || true)
  echo "OK: pinned release keys consistent (installers == install/release-keys.pub, $count key(s))"
else
  echo "FEHLER: pinned release keys diverge — installers vs install/release-keys.pub:" >&2
  diff <(printf '%s\n' "$file_keys") <(printf '%s\n' "$inst_keys") >&2 || true
  exit 1
fi
