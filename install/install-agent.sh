#!/usr/bin/env bash
# ai-ploy agent-machine installer (phase 1).
#
# On a fresh Debian/Ubuntu machine as a regular user (with sudo):
#   curl -fsSL <release-url>/install-agent.sh | bash -s -- \
#     --api https://api.example.com --ca-fingerprint sha256:<hex> --token-file /pfad/agent-token
#
# Options:
#   --api URL              API base URL, e.g. https://api.test-03.lan
#   --token TOKEN          agent token (prefer --token-file or $AIPLOY_TOKEN)
#   --token-file PATH      file containing the token (one line)
#   --ca-fingerprint FP    SHA-256 fingerprint of the root CA (required, unless --insecure-ca)
#   --binary PATH          copy the aiploy client locally instead of downloading the release
#   --release URL          base URL of the release (default: $AIPLOY_RELEASE_URL)
#   --release-version TAG  expected release tag. Mandatory when the last path
#                          segment of --release is not a v<digit>… tag, and
#                          together with --allow-unsigned. Compared with the
#                          signed manifest.
#   --verify-only          download and verify everything the installer would
#                          use (Minisign signature, manifest version,
#                          checksums) and change nothing; installs nothing,
#                          needs minisign + curl
#   --allow-unsigned       accept an unsigned (legacy) release; only valid
#                          together with --release-version, weaker guarantee
#                          (the per-file .sha256 sums come from the same
#                          untrusted channel)
#   --preset NAME          OMOS preset (default: openai)
#   --setup-file F         file (mode 0600) with token= and enroll_token=
#                          lines, as the dashboard's bundled agent setup
#                          shows it (phase E). Explicit flags win over this
#                          file, the file wins over AIPLOY_TOKEN /
#                          AIPLOY_ENROLL_TOKEN. Unknown keys are an error.
#   --enroll-token-file F  one-time mTLS enrollment secret (phase C2): after
#                          the CA trust step the installer runs
#                          `aiploy mtls enroll` and writes client_cert,
#                          client_key and enroll_url into the client config.
#                          Without it an existing client.crt is kept as-is
#                          (idempotent re-run) and the client stays token-only.
#   --trust-system         install the platform root into the system trust
#                          store (opt-in). Without it a previously installed
#                          /usr/local/share/ca-certificates/aiploy.crt is
#                          REMOVED and the store rebuilt with
#                          `update-ca-certificates --fresh` (NOT --refresh:
#                          that option does not exist and failed silently,
#                          test-04) — the outcome is verified afterwards:
#                          after removal /etc/ssl/certs/aiploy.pem must be
#                          gone and the bundle must no longer verify the
#                          old root; with --trust-system the bundle must
#                          verify it. A failed check aborts with a hand
#                          remedy. ~/.config/aiploy/ca.crt stays either way
#                          (the client uses ca_file).
#   --provider-auth PATH   provider credentials (JSON) to import into the OpenCode
#                          credential store; '-' reads the JSON from stdin (only
#                          when this script runs from a file, not via curl|bash)
#                          (default: $AIPLOY_PROVIDER_AUTH)
#   --skip-opencode        skip the OpenCode installation
#   --skip-omos            skip the OMOS installation
#   --no-omos              skip the OMOS installation (alias of --skip-omos)
#   --no-trust             do NOT put the platform root into the system trust
#                          store (the default; the store entry of an earlier
#                          run is removed and the bundle is rebuilt). Cannot
#                          be combined with --trust-system.
#   --omos-config PATH|URL ready-made oh-my-opencode-slim.json (a path or a
#                          URL). It is placed as
#                          ~/.config/opencode/oh-my-opencode-slim.json and
#                          the OMOS installer is skipped.
#   --opencode-version VER version that "opencode upgrade" moves to after
#                          the installation (e.g. 0.14.3, latest)
#   --dry-run              print what would be done, change nothing
#   --uninstall            remove what this installer created (the client
#                          configuration, the credentials, the aiploy binary,
#                          the aiploy entries of the OpenCode configuration
#                          and the platform root in the system trust store).
#                          The OpenCode installation itself, Bun and the OMOS
#                          configuration are KEPT — they belong to the
#                          tools of the user, not to ai-ploy.
#   --insecure-ca          skip the fingerprint check (tests only)
#
# Provider auth file format (--provider-auth):
#   [{"id":"cred_aiploy_1","integrationID":"opencode","label":"aiploy","active":true,"value":{"type":"key","key":"<API-KEY>"}}]
set -euo pipefail

API="" TOKEN="${AIPLOY_TOKEN:-}" TOKEN_EXPLICIT=0 CA_FP="" BINARY="${AIPLOY_BINARY:-}" RELEASE_URL="${AIPLOY_RELEASE_URL:-}" VERIFY_ONLY=0 ALLOW_UNSIGNED=0 RELEASE_VERSION="" ENROLL_TOKEN_FILE="" ENROLL_EXPLICIT=0 SETUP_FILE="" ENROLL_TMP="" TRUST_SYSTEM=0
PRESET="openai" SKIP_OPENCODE=0 SKIP_OMOS=0 INSECURE_CA=0 BIN_DIR="${HOME}/.local/bin"
PROVIDER_AUTH="${AIPLOY_PROVIDER_AUTH:-}" PROVIDER_AUTH_IMPORTED=0
# New in this release (spec 05, parameter table of the agent installer).
DRY=0 UNINSTALL=0 OMOS_CONFIG="" OPENCODE_VERSION="" NO_TRUST=0
PROVIDER_AUTH_EXAMPLE='[{"id":"cred_aiploy_1","integrationID":"opencode","label":"aiploy","active":true,"value":{"type":"key","key":"<API-KEY>"}}]'
while [ $# -gt 0 ]; do
  case "$1" in
    --api) API="$2"; shift 2 ;;
    --token) TOKEN="$2"; TOKEN_EXPLICIT=1; shift 2 ;;
    --token-file) TOKEN="$(head -1 "$2")"; TOKEN_EXPLICIT=1; shift 2 ;;
    --setup-file) SETUP_FILE="$2"; shift 2 ;;
    --ca-fingerprint) CA_FP="$2"; shift 2 ;;
    --binary) BINARY="$2"; shift 2 ;;
    --release) RELEASE_URL="$2"; shift 2 ;;
    --release-version) RELEASE_VERSION="$2"; shift 2 ;;
    --verify-only) VERIFY_ONLY=1; shift ;;
    --allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
    --preset) PRESET="$2"; shift 2 ;;
    --enroll-token-file) ENROLL_TOKEN_FILE="$2"; ENROLL_EXPLICIT=1; shift 2 ;;
    --trust-system) TRUST_SYSTEM=1; shift ;;
    --no-trust) NO_TRUST=1; shift ;;
    --provider-auth) PROVIDER_AUTH="$2"; shift 2 ;;
    --skip-opencode) SKIP_OPENCODE=1; shift ;;
    --skip-omos) SKIP_OMOS=1; shift ;;
    --no-omos) SKIP_OMOS=1; shift ;;
    --omos-config) OMOS_CONFIG="$2"; shift 2 ;;
    --opencode-version) OPENCODE_VERSION="$2"; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --insecure-ca) INSECURE_CA=1; shift ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unbekannte Option: $1" >&2; exit 2 ;;
  esac
done

# --trust-system puts the platform root into the system trust store,
# --no-trust keeps it out — the two contradict each other.
if [ "$TRUST_SYSTEM" = 1 ] && [ "$NO_TRUST" = 1 ]; then
  echo "--trust-system and --no-trust contradict each other — pass only one" >&2
  exit 2
fi
if [ "$NO_TRUST" = 1 ]; then TRUST_SYSTEM=0; fi
# --omos-config places a ready-made OMOS configuration, --no-omos/--skip-omos
# skips OMOS entirely — the two contradict each other.
if [ -n "$OMOS_CONFIG" ] && [ "$SKIP_OMOS" = 1 ]; then
  echo "--omos-config and --no-omos (--skip-omos) contradict each other — pass only one" >&2
  exit 2
fi
# The version of OpenCode ends up as an argument of "opencode upgrade":
# only a version string is accepted (no spaces, no shell metacharacters).
if [ -n "$OPENCODE_VERSION" ]; then
  case "$OPENCODE_VERSION" in
    *[!A-Za-z0-9._+-]*) echo "--opencode-version must be a version (e.g. 0.14.3 or latest), got: $OPENCODE_VERSION" >&2; exit 2 ;;
  esac
fi

log()  { printf '\n== %s\n' "$*"; }
info() { printf '   %s\n' "$*"; }
die()  { printf 'FEHLER: %s\n' "$*" >&2; exit 1; }
# plan TEXT — in a dry run the step is only printed and nothing is changed;
# the function returns 1 so that the caller skips the change.
plan() {
  if [ "$DRY" = 1 ]; then printf '[dry-run] %s\n' "$*"; return 1; fi
  return 0
}
SUDO=""
[ "$(id -u)" -ne 0 ] && SUDO="sudo"

# Private per-run work directory (0700): no predictable root-owned paths in
# /tmp that a local user could pre-create or swap between checksum check and
# install. Everything downloaded lands here and is consumed in the same run;
# nothing the installer needs later lives in it after its last use.
AIPLOY_WORK_DIR=""
aiploy_workdir() {
  if [ -z "$AIPLOY_WORK_DIR" ]; then
    AIPLOY_WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/aiploy-work.XXXXXX") \
      || die "cannot create a private work directory"
    chmod 700 "$AIPLOY_WORK_DIR" || die "cannot secure the private work directory"
  fi
}
aiploy_cleanup() {
  if [ -n "${ENROLL_TMP:-}" ]; then rm -f "$ENROLL_TMP"; fi
  if [ -n "${AIPLOY_WORK_DIR:-}" ]; then rm -rf "$AIPLOY_WORK_DIR"; fi
  if [ -n "${AIPLOY_VERIFY_DIR:-}" ]; then rm -rf "$AIPLOY_VERIFY_DIR"; fi
}
trap aiploy_cleanup EXIT
trap 'aiploy_cleanup; exit 130' INT
trap 'aiploy_cleanup; exit 143' TERM

# --- Signed release verification (C2) -------------------------------------
#
# A release is only used when
#   1. a Minisign signature over SHA256SUMS verifies against one of the
#      pinned public keys below (any one match is enough),
#   2. the manifest's '# aiploy-release:' version matches the requested
#      release tag, and
#   3. every downloaded file is listed in the manifest and matches its
#      SHA-256 checksum (an unlisted asset is a hard failure).
#
# TEST ONLY: AIPLOY_TEST_MINISIGN_PUBKEY (path to a public key file) replaces
# the pinned key list. Not part of the documented interface, never set it in
# production; it exists for test/release-verify-drill.sh and hermetic tests.

# BEGIN pinned release keys (keep in sync with install/release-keys.pub;
# scripts/check-release-keys.sh fails when this list diverges)
AIPLOY_MINISIGN_PUBKEYS=(
  # One raw Minisign public-key line per entry, single-quoted.
  # An empty list means: no signed release can be verified (fail-closed).
  # Key created 2026-12-21 on test-01; the secret key is stored there
  # (0700) and as the MINISIGN_SECRET_KEY repository secret. Keep in sync
  # with install/release-keys.pub (scripts/check-release-keys.sh).
  'RWQdmvCXXMOc/I0JzF14JrmGtuQeloNqf1wbw3FsoKTynjH93E1vv0fJ'
)
# END pinned release keys

AIPLOY_VERIFY_DIR="" AIPLOY_MANIFEST="" AIPLOY_SIGNED=0

aiploy_expected_version() {
  # The tag the release must carry: --release-version wins, otherwise the
  # last path segment of --release when it looks like a tag (v<digit>…).
  local seg
  if [ -n "$RELEASE_VERSION" ]; then printf '%s\n' "$RELEASE_VERSION"; return 0; fi
  seg=$(printf '%s\n' "$RELEASE_URL" | sed -E 's#/+$##; s#.*/##')
  case "$seg" in
    v[0-9]*) printf '%s\n' "$seg" ;;
    *) return 1 ;;
  esac
}

aiploy_verify_manifest() {
  [ -n "$AIPLOY_VERIFY_DIR" ] && return 0
  command -v minisign >/dev/null 2>&1 \
    || die "minisign is required to verify signed releases (apt-get install minisign)"
  local man sig want key ok got
  AIPLOY_VERIFY_DIR=$(mktemp -d "${TMPDIR:-/tmp}/aiploy-verify.XXXXXX")
  man="$AIPLOY_VERIFY_DIR/SHA256SUMS" sig="$AIPLOY_VERIFY_DIR/SHA256SUMS.minisig"
  if ! curl -fsSL --max-time 60 "$RELEASE_URL/SHA256SUMS" -o "$man" 2>/dev/null; then
    # No manifest at all: an unsigned legacy release (per-binary .sha256 only).
    if [ "$ALLOW_UNSIGNED" = 1 ] && [ -n "$RELEASE_VERSION" ]; then
      printf 'WARNING: --allow-unsigned: this release carries no Minisign signature. Files are only checked against per-file .sha256 sums fetched from the same untrusted channel as the files themselves.\n' >&2
      return 0
    fi
    rm -rf "$AIPLOY_VERIFY_DIR"
    AIPLOY_VERIFY_DIR=""
    die "the release has no SHA256SUMS manifest — refusing (legacy releases need --allow-unsigned together with --release-version <tag>)"
  fi
  want=$(aiploy_expected_version) \
    || die "--release has no v… tag as its last path segment: pass --release-version <tag>"
  if curl -fsSL --max-time 60 "$RELEASE_URL/SHA256SUMS.minisig" -o "$sig" 2>/dev/null; then
    if [ -n "${AIPLOY_TEST_MINISIGN_PUBKEY:-}" ]; then
      [ -f "$AIPLOY_TEST_MINISIGN_PUBKEY" ] || die "AIPLOY_TEST_MINISIGN_PUBKEY is not a file: $AIPLOY_TEST_MINISIGN_PUBKEY"
      minisign -V -q -p "$AIPLOY_TEST_MINISIGN_PUBKEY" -x "$sig" -m "$man" >/dev/null 2>&1 \
        || die "signature over SHA256SUMS does not verify against AIPLOY_TEST_MINISIGN_PUBKEY — refusing"
    else
      [ "${#AIPLOY_MINISIGN_PUBKEYS[@]}" -gt 0 ] \
        || die "the release is signed, but no Minisign public keys are pinned in this installer — refusing (fail-closed)"
      ok=0
      for key in ${AIPLOY_MINISIGN_PUBKEYS[@]+"${AIPLOY_MINISIGN_PUBKEYS[@]}"}; do
        if minisign -V -q -P "$key" -x "$sig" -m "$man" >/dev/null 2>&1; then ok=1; break; fi
      done
      [ "$ok" = 1 ] || die "the signature over SHA256SUMS verifies against none of the pinned public keys — refusing"
    fi
    AIPLOY_SIGNED=1
    info "release signature verified (Minisign)"
  else
    rm -f "$sig"
    if [ "$ALLOW_UNSIGNED" = 1 ] && [ -n "$RELEASE_VERSION" ]; then
      printf 'WARNING: --allow-unsigned: this release carries no Minisign signature. Files are only checked against per-file .sha256 sums fetched from the same untrusted channel as the files themselves.\n' >&2
    else
      die "the release has no SHA256SUMS.minisig signature — refusing (legacy releases need --allow-unsigned together with --release-version <tag>)"
    fi
  fi
  got=$(sed -n 's/^# aiploy-release:[[:space:]]*//p' "$man" | head -n 1)
  [ -n "$got" ] || die "SHA256SUMS has no '# aiploy-release: <version>' line — refusing"
  [ "$got" = "$want" ] \
    || die "manifest version '$got' does not match the requested release '$want' — refusing"
  AIPLOY_MANIFEST="$man"
}

aiploy_fetch() { # aiploy_fetch ASSET DEST — only download what the signed manifest vouches for
  local asset="$1" dest="$2" want got
  # Manifest entries are flat, safe file names; anything else (path separators,
  # "..", spaces, leading '-' or '.') is refused before any download or write.
  case "$asset" in
    ''|-*|.*|*..*|*[!A-Za-z0-9._-]*) die "manifest entry '$asset' has an unsafe file name — refusing" ;;
  esac
  [ -n "$AIPLOY_MANIFEST" ] || die "internal: no verified release manifest"
  want=$(awk -v f="$asset" '$2 == f && length($1) == 64 && $1 ~ /^[0-9a-f]+$/ { print $1; ok = 1 } END { exit ok ? 0 : 1 }' "$AIPLOY_MANIFEST") \
    || die "asset '$asset' is not listed in the signed manifest — refusing (unlisted asset)"
  curl -fsSL --max-time 300 "$RELEASE_URL/$asset" -o "$dest" \
    || die "could not download $RELEASE_URL/$asset"
  got=$(sha256sum "$dest" | awk '{print $1}')
  [ "$got" = "$want" ] \
    || die "checksum mismatch for $asset (manifest: $want, downloaded: $got) — refusing"
}

aiploy_verify_only() {
  aiploy_verify_manifest
  local hash asset n=0 arch req
  arch=$(dpkg --print-architecture 2>/dev/null) || arch=$(uname -m | sed 's/^x86_64$/amd64/;s/^aarch64$/arm64/')
  if [ "$AIPLOY_SIGNED" = 1 ]; then
    # Everything an installation would fetch must be listed in the manifest —
    # an unlisted asset is a hard failure, checked before any download.
    for req in "aiploy-$arch" agents-snippet.md aiploy-skill.md orchestrator-append.md; do
      awk -v f="$req" '$2 == f { found = 1 } END { exit found ? 0 : 1 }' "$AIPLOY_MANIFEST" \
        || die "required asset '$req' is not listed in the signed manifest — refusing (unlisted asset)"
    done
    # Signed path: check every asset the manifest vouches for (superset of
    # what an installation would download).
    while read -r hash asset; do
      case "$hash" in '#'*) continue ;; esac
      case "$hash" in *[!0-9a-f]*) continue ;; esac
      [ ${#hash} -eq 64 ] || continue
      case "$asset" in SHA256SUMS|SHA256SUMS.minisig) continue ;; esac
      aiploy_fetch "$asset" "$AIPLOY_VERIFY_DIR/$asset"
      n=$((n + 1))
    done < "$AIPLOY_MANIFEST"
    info "verified $n release assets against the signed manifest"
  else
    # Legacy path: same files and the same (weaker) checks as an installation.
    info "legacy check: aiploy-$arch against its per-file .sha256 (unsigned release)"
    curl -fsSL --max-time 300 "$RELEASE_URL/aiploy-$arch" -o "$AIPLOY_VERIFY_DIR/aiploy-$arch" \
      || die "could not download aiploy-$arch"
    curl -fsSL --max-time 60 "$RELEASE_URL/aiploy-$arch.sha256" -o "$AIPLOY_VERIFY_DIR/aiploy-$arch.sha256" \
      || die "checksum missing (aiploy-$arch.sha256) — refusing"
    (cd "$AIPLOY_VERIFY_DIR" && sha256sum -c "aiploy-$arch.sha256") >/dev/null || die "checksum mismatch — refusing"
    n=1
    for asset in agents-snippet.md aiploy-skill.md orchestrator-append.md; do
      if curl -fsSL --max-time 60 "$RELEASE_URL/$asset" -o "$AIPLOY_VERIFY_DIR/$asset" 2>/dev/null; then
        n=$((n + 1))
      else
        info "note: $asset is not in this release"
      fi
    done
    info "legacy verify: fetched $n file(s); side assets were NOT verified (--allow-unsigned: same untrusted channel)"
  fi
}

if [ "$VERIFY_ONLY" = 1 ]; then
  if [ -n "$BINARY" ]; then die "--verify-only verifies release assets; --binary is a local file and stays unsigned (nothing to verify)"; fi
  [ -n "$RELEASE_URL" ] || die "--verify-only requires --release <url> (it installs nothing)"
  command -v curl >/dev/null 2>&1 || die "--verify-only requires curl and installs nothing — install curl first"
  command -v minisign >/dev/null 2>&1 || die "--verify-only requires minisign and installs nothing — install it first (apt-get install minisign)"
  aiploy_verify_only
  echo "OK: all release assets at $RELEASE_URL verified (--verify-only changed nothing)."
  exit 0
fi

# --- Uninstall (before the API/token requirement: the removal needs neither) ---
# Conservative by design: only what this installer created is removed. The
# OpenCode installation itself, Bun, the OMOS configuration and every other
# entry of the OpenCode configuration belong to the tools of the user and
# stay untouched.
if [ "$UNINSTALL" = 1 ]; then
  echo "== Uninstalling the ai-ploy agent"
  CFG_DIR="$HOME/.config/aiploy"
  echo "The following is removed:"
  # 1. The configuration of the client and its credentials (the token, the
  #    CA, the client certificate of the mTLS enrollment).
  for u_f in "$CFG_DIR/config.json" "$CFG_DIR/ca.crt" "$CFG_DIR/config.crt" "$CFG_DIR/config.key"; do
    if [ -e "$u_f" ]; then rm -f "$u_f"; echo "   removed $u_f"; fi
  done
  if [ -d "$CFG_DIR" ] && rmdir "$CFG_DIR" 2>/dev/null; then
    echo "   removed $CFG_DIR (was empty)"
  fi
  # 2. The client binary.
  if [ -e "$BIN_DIR/aiploy" ]; then rm -f "$BIN_DIR/aiploy"; echo "   removed $BIN_DIR/aiploy"; fi
  # 3. The MCP entry "aiploy" — ours; the other entries stay.
  if command -v opencode >/dev/null 2>&1; then
    if opencode mcp remove aiploy >/dev/null 2>&1; then
      echo "   removed the MCP entry 'aiploy' from the OpenCode configuration"
    else
      echo "   note: the MCP entry 'aiploy' could not be removed automatically (opencode mcp remove aiploy)"
    fi
  fi
  # 4. The block of AGENTS.md — only our marked block; the rest of the file
  #    (the notes of the user, the blocks of other tools) stays.
  if [ -f "$HOME/.config/opencode/AGENTS.md" ]; then
    if grep -q '<!-- aiploy:begin -->' "$HOME/.config/opencode/AGENTS.md" 2>/dev/null; then
      sed -i '/<!-- aiploy:begin -->/,/<!-- aiploy:end -->/d' "$HOME/.config/opencode/AGENTS.md"
      echo "   removed the aiploy block from $HOME/.config/opencode/AGENTS.md (the rest of the file stays)"
    fi
  fi
  # 5. The skill and the orchestrator append of ai-ploy (ours).
  if [ -d "$HOME/.config/opencode/skills/aiploy" ]; then
    rm -rf "$HOME/.config/opencode/skills/aiploy"
    echo "   removed $HOME/.config/opencode/skills/aiploy"
  fi
  if [ -f "$HOME/.config/opencode/oh-my-opencode-slim/orchestrator_append.md" ]; then
    rm -f "$HOME/.config/opencode/oh-my-opencode-slim/orchestrator_append.md"
    echo "   removed $HOME/.config/opencode/oh-my-opencode-slim/orchestrator_append.md"
  fi
  # 6. The platform root in the system trust store (our file: aiploy.crt).
  if [ -f /usr/local/share/ca-certificates/aiploy.crt ]; then
    $SUDO rm -f /usr/local/share/ca-certificates/aiploy.crt
    if $SUDO update-ca-certificates --fresh >/dev/null 2>&1; then
      echo "   removed /usr/local/share/ca-certificates/aiploy.crt and rebuilt the system trust store"
    else
      echo "   removed /usr/local/share/ca-certificates/aiploy.crt — update-ca-certificates --fresh FAILED, run it by hand: sudo update-ca-certificates --fresh"
    fi
  fi
  echo
  echo "Kept (they belong to your tools, not to ai-ploy): the OpenCode installation,"
  echo "Bun, the OMOS configuration (~/.config/opencode/oh-my-opencode-slim.json) and every"
  echo "other entry of the OpenCode configuration. Remove them yourself if you want to."
  echo "Uninstall complete."
  exit 0
fi

# --- Setup file (phase E): token= / enroll_token= lines, mode 0600 ---
if [ -n "$SETUP_FILE" ]; then
  [ -f "$SETUP_FILE" ] || { echo "--setup-file not found: $SETUP_FILE" >&2; exit 2; }
  SETUP_MODE=$(stat -c %a "$SETUP_FILE")
  if [ $((8#$SETUP_MODE & 077)) -ne 0 ]; then
    echo "--setup-file must be mode 0600 or stricter (found $SETUP_MODE): it carries secrets" >&2; exit 2
  fi
  FILE_TOKEN="" FILE_ENROLL=""
  while IFS='=' read -r SKEY SVAL || [ -n "${SKEY:-}" ]; do
    SVAL=$(printf '%s' "${SVAL:-}" | tr -d '\r' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
    case "$SKEY" in
      token) FILE_TOKEN="$SVAL" ;;
      enroll_token) FILE_ENROLL="$SVAL" ;;
      ''|'#'*) ;;
      *) echo "--setup-file: unknown key '$SKEY' (want token= or enroll_token=)" >&2; exit 2 ;;
    esac
  done < "$SETUP_FILE"
  if [ "$TOKEN_EXPLICIT" = 0 ] && [ -n "$FILE_TOKEN" ]; then TOKEN="$FILE_TOKEN"; fi
  if [ "$ENROLL_EXPLICIT" = 0 ] && [ -n "$FILE_ENROLL" ]; then
    ENROLL_TMP=$(mktemp "${TMPDIR:-/tmp}/aiploy-enroll.XXXXXX") || die "cannot create a private enrollment token file"
    chmod 600 "$ENROLL_TMP"
    printf '%s\n' "$FILE_ENROLL" > "$ENROLL_TMP"
    ENROLL_TOKEN_FILE="$ENROLL_TMP"
  fi
fi

[ -n "$API" ] || { echo "--api is required" >&2; exit 2; }
[ -n "$TOKEN" ] || { echo "--token-file or AIPLOY_TOKEN is required" >&2; exit 2; }
if [ -z "$CA_FP" ] && [ "$INSECURE_CA" != 1 ]; then
  echo "--ca-fingerprint is required (or --insecure-ca for tests only)" >&2; exit 2
fi
if [ -n "$PROVIDER_AUTH" ] && [ "$SKIP_OPENCODE" = 1 ]; then
  echo "--provider-auth cannot be combined with --skip-opencode" >&2; exit 2
fi

# --- Grundpakete ---
log "Base packages"
if plan "apt: ca-certificates curl git jq minisign openssl python3 unzip"; then
  $SUDO apt-get update -qq
  $SUDO apt-get install -y -qq ca-certificates curl git jq minisign openssl python3 unzip >/dev/null
fi

# C2: with a release URL, verify manifest + signature before anything else is
# installed, so a tampered release fails before side effects (OpenCode, OMOS).
# A dry run downloads nothing.
if [ -n "$RELEASE_URL" ]; then
  if [ "$DRY" = 1 ]; then
    info "[dry-run] the release at $RELEASE_URL would be verified (Minisign signature, manifest version, checksums)"
  else
    aiploy_verify_manifest
  fi
fi

# --- OpenCode ---
export PATH="$HOME/.opencode/bin:$PATH"
if [ "$SKIP_OPENCODE" != 1 ]; then
  log "OpenCode"
  if command -v opencode >/dev/null 2>&1; then
    info "already present: $(opencode --version 2>/dev/null | head -1)"
  elif plan "opencode: install (official installation script)"; then
    curl -fsSL https://opencode.ai/install | bash >/dev/null 2>&1 || curl -fsSL https://opencode.ai/install | bash
    command -v opencode >/dev/null || die "opencode is not on PATH after installation (open a new shell if needed)"
    info "$(opencode --version 2>/dev/null | head -1)"
  fi
  # --opencode-version: the version the installation moves to (spec 05,
  # "Agent Machine", step 2: "with --opencode-version, run
  # 'opencode upgrade <version>' afterwards").
  if [ -n "$OPENCODE_VERSION" ]; then
    if plan "opencode upgrade $OPENCODE_VERSION"; then
      if opencode upgrade "$OPENCODE_VERSION" >/dev/null 2>&1; then
        info "opencode moved to $OPENCODE_VERSION: $(opencode --version 2>/dev/null | head -1)"
      else
        die "opencode upgrade $OPENCODE_VERSION failed — check the output of 'opencode upgrade $OPENCODE_VERSION'"
      fi
    fi
  fi
fi

# --- Provider auth (persistent credential in the OpenCode credential store) ---
if [ -n "$PROVIDER_AUTH" ]; then
  log "Provider auth"
  command -v opencode >/dev/null || die "opencode is not on PATH — cannot import the provider credentials"
  AUTH_FILE=""
  if [ "$PROVIDER_AUTH" = "-" ]; then
    # The JSON arrives on stdin; keep it in a private file so the key never ends up
    # in an argument or in an environment variable.
    AUTH_FILE=$(mktemp "${TMPDIR:-/tmp}/aiploy-provider-auth.XXXXXX")
    chmod 600 "$AUTH_FILE"
    cat > "$AUTH_FILE"
    info "provider credentials read from stdin"
  else
    AUTH_FILE="$PROVIDER_AUTH"
    [ -e "$AUTH_FILE" ] || die "provider auth file not found: $AUTH_FILE"
    [ -f "$AUTH_FILE" ] || die "provider auth path is not a regular file: $AUTH_FILE"
    PERMS=$(stat -c '%a' "$AUTH_FILE") || die "could not read the permissions of $AUTH_FILE"
    if [ $(( 8#$PERMS & 8#077 )) -ne 0 ]; then
      die "provider auth file $AUTH_FILE is accessible for group/other (mode $PERMS) — fix it with: chmod 600 $AUTH_FILE"
    fi
  fi
  if [ "$PROVIDER_AUTH" = "-" ]; then
    IMPORT_OUT=$(opencode auth import < "$AUTH_FILE" 2>&1) || {
      shred -u "$AUTH_FILE" 2>/dev/null || rm -f "$AUTH_FILE"
      die "opencode auth import failed: $IMPORT_OUT"
    }
    shred -u "$AUTH_FILE" 2>/dev/null || rm -f "$AUTH_FILE"
  else
    IMPORT_OUT=$(opencode auth import "$AUTH_FILE" 2>&1) || die "opencode auth import failed: $IMPORT_OUT"
  fi
  info "$IMPORT_OUT"
  PROVIDER_AUTH_IMPORTED=1
  if AUTH_LIST=$(opencode auth list 2>&1); then
    printf '%s\n' "$AUTH_LIST" | sed '/^[[:space:]]*$/d' | while IFS= read -r line; do info "$line"; done
  else
    info "opencode auth list failed: $AUTH_LIST"
  fi
  if [ "$PROVIDER_AUTH" != "-" ]; then
    info "the credential file still holds the key — remove it with: shred -u $AUTH_FILE"
  fi
fi

# --- Bun (only if needed) + OMOS ---
if [ "$SKIP_OMOS" != 1 ]; then
  log "OMOS (oh-my-opencode-slim)"
  if ! command -v bunx >/dev/null 2>&1 && ! command -v npx >/dev/null 2>&1; then
    info "installing Bun"
    curl -fsSL https://bun.sh/install | bash >/dev/null 2>&1 || true
    export PATH="$HOME/.bun/bin:$PATH"
  fi
  if [ -f "$HOME/.config/opencode/oh-my-opencode-slim.json" ]; then
    info "existing OMOS configuration is kept unchanged"
  else
    if command -v bunx >/dev/null 2>&1; then
      bunx oh-my-opencode-slim@latest install --no-tui --preset="$PRESET"
    else
      npx -y oh-my-opencode-slim@latest install --no-tui --preset="$PRESET"
    fi
  fi
else
  info "OMOS skipped (--skip-omos)"
fi

# --- aiploy-Client ---
log "aiploy-Client"
mkdir -p "$BIN_DIR"
if [ -n "$BINARY" ]; then
  install -m 0755 "$BINARY" "$BIN_DIR/aiploy"
elif [ -n "$RELEASE_URL" ]; then
  ARCH=$(dpkg --print-architecture)
  aiploy_workdir
  if [ "$AIPLOY_SIGNED" = 1 ]; then
    # Signed path: the manifest vouches for the asset (listed + checksum).
    aiploy_fetch "aiploy-$ARCH" "$AIPLOY_WORK_DIR/aiploy-$ARCH"
  else
    # Legacy path: per-file checksum from the same untrusted channel.
    curl -fsSL "$RELEASE_URL/aiploy-$ARCH" -o "$AIPLOY_WORK_DIR/aiploy-$ARCH"
    curl -fsSL "$RELEASE_URL/aiploy-$ARCH.sha256" -o "$AIPLOY_WORK_DIR/aiploy-$ARCH.sha256" || die "checksum missing (aiploy-$ARCH.sha256) — installation aborted"
    (cd "$AIPLOY_WORK_DIR" && sha256sum -c "aiploy-$ARCH.sha256") || die "checksum mismatch — installation aborted"
  fi
  install -m 0755 "$AIPLOY_WORK_DIR/aiploy-$ARCH" "$BIN_DIR/aiploy"; rm -f "$AIPLOY_WORK_DIR/aiploy-$ARCH"
else
  die "--binary or --release is required"
fi
info "$("$BIN_DIR/aiploy" ping 2>/dev/null || echo installiert)"

# --- Fetch the CA and verify its fingerprint (before sending any token) ---
log "CA trust"
API_HOST=$(printf '%s' "$API" | sed -E 's#^https?://([^/:]+).*#\1#')
CA_HOST=$(printf '%s' "$API_HOST" | sed -E 's/^api\./ca./')
CA_URL="http://${CA_HOST}/root.crt"
CFG_DIR="$HOME/.config/aiploy"
mkdir -p "$CFG_DIR"
if curl -fsSL --max-time 15 "$CA_URL" -o "$CFG_DIR/ca.crt" 2>/dev/null; then
  if [ "$INSECURE_CA" != 1 ]; then
    GOT=$(openssl x509 -in "$CFG_DIR/ca.crt" -noout -fingerprint -sha256 | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]')
    WANT=$(printf '%s' "$CA_FP" | sed -E 's/^sha256://;s/://g' | tr '[:upper:]' '[:lower:]')
    [ "$GOT" = "$WANT" ] || die "CA fingerprint mismatch (got $GOT, expected $WANT) — the connection may be tampered with"
    info "fingerprint OK"
  else
    info "fingerprint check skipped (--insecure-ca)"
  fi
  # Trust store is opt-in since phase C (a long-lived platform root in the
  # system store would turn a host compromise into a MITM capability for all
  # HTTPS). The client uses ~/.config/aiploy/ca.crt via ca_file either way.
  # The bundle is REBUILT with `update-ca-certificates --fresh` (--refresh is
  # not an option of update-ca-certificates — it failed silently behind
  # `|| true` on test-04 and left a dangling aiploy.pem plus the old root in
  # the bundle) and the outcome is checked, not assumed.
  if [ "$TRUST_SYSTEM" = 1 ]; then
    $SUDO install -m 0644 "$CFG_DIR/ca.crt" /usr/local/share/ca-certificates/aiploy.crt
    if ! $SUDO update-ca-certificates --fresh >/dev/null 2>&1; then
      die "update-ca-certificates --fresh failed — fix by hand: sudo update-ca-certificates --fresh, then check: openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt $CFG_DIR/ca.crt (must be OK)"
    fi
    if ! openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt "$CFG_DIR/ca.crt" >/dev/null 2>&1; then
      die "the platform root is NOT trusted by the system bundle after update-ca-certificates --fresh — fix by hand: sudo update-ca-certificates --fresh && openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt $CFG_DIR/ca.crt (must be OK)"
    fi
    info "platform root installed into the system trust store (--trust-system; verified in /etc/ssl/certs/ca-certificates.crt)"
  elif [ -f /usr/local/share/ca-certificates/aiploy.crt ]; then
    $SUDO rm -f /usr/local/share/ca-certificates/aiploy.crt
    if ! $SUDO update-ca-certificates --fresh >/dev/null 2>&1; then
      die "update-ca-certificates --fresh failed — fix by hand: sudo update-ca-certificates --fresh (then check: /etc/ssl/certs/aiploy.pem must be gone and 'openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt $CFG_DIR/ca.crt' must FAIL)"
    fi
    if [ -e /etc/ssl/certs/aiploy.pem ]; then
      die "/etc/ssl/certs/aiploy.pem still exists after update-ca-certificates --fresh (dangling symlink) — fix by hand: sudo rm -f /usr/local/share/ca-certificates/aiploy.crt && sudo update-ca-certificates --fresh"
    fi
    if openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt "$CFG_DIR/ca.crt" >/dev/null 2>&1; then
      die "the system trust bundle still trusts the removed platform root — fix by hand: sudo update-ca-certificates --fresh (check with: openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt $CFG_DIR/ca.crt — this must FAIL)"
    fi
    info "removed /usr/local/share/ca-certificates/aiploy.crt and rebuilt the system trust store (--fresh; verified: aiploy.pem gone, bundle no longer trusts the root)"
  else
    info "system trust store untouched (opt in with --trust-system); $CFG_DIR/ca.crt stays as ca_file"
  fi
else
  die "could not download the root CA from $CA_URL"
fi

# --- Write configuration (token never in the process list) ---
log "Configuration"
# The enrollment URL follows the api. -> enroll. scheme; a deviating API host
# needs an explicit enroll_url (AIPLOY_ENROLL_URL or a later config edit).
ENROLL_URL_CFG=""
case "$API_HOST" in
  api.*) ENROLL_URL_CFG="https://enroll.${API_HOST#api.}" ;;
esac
if [ -z "$ENROLL_URL_CFG" ] && [ -n "${AIPLOY_ENROLL_URL:-}" ]; then
  ENROLL_URL_CFG="$AIPLOY_ENROLL_URL"
fi
aiploy_write_config() {
  {
    printf '{\n  "api": "%s",\n  "token": "%s",\n  "ca_file": "%s/.config/aiploy/ca.crt"' "$API" "$TOKEN" "$HOME"
    if [ -n "$CFG_CLIENT_CERT" ] && [ -n "$CFG_CLIENT_KEY" ]; then
      printf ',\n  "client_cert": "%s"' "$CFG_CLIENT_CERT"
      printf ',\n  "client_key": "%s"' "$CFG_CLIENT_KEY"
    fi
    if [ -n "$ENROLL_URL_CFG" ]; then
      printf ',\n  "enroll_url": "%s"' "$ENROLL_URL_CFG"
    fi
    printf '\n}\n'
  } > "$CFG_DIR/config.json"
  chmod 600 "$CFG_DIR/config.json"
}
CFG_CLIENT_CERT=""
CFG_CLIENT_KEY=""
CFG_PAIR_OK=0
aiploy_write_config

# --- mTLS enrollment (phase C2): one-time token -> client certificate ---
log "mTLS enrollment"
CFG_CERT="$CFG_DIR/config.crt"
CFG_KEY="$CFG_DIR/config.key"
if [ -n "$ENROLL_TOKEN_FILE" ] || [ -n "${AIPLOY_ENROLL_TOKEN:-}" ]; then
  if [ -n "$ENROLL_TOKEN_FILE" ]; then
    [ -f "$ENROLL_TOKEN_FILE" ] || die "enrollment token file not found: $ENROLL_TOKEN_FILE"
    ENROLL_ARGS=(mtls enroll --enroll-token-file "$ENROLL_TOKEN_FILE" --label "$(hostname)")
  else
    # AIPLOY_ENROLL_TOKEN carries the one-time secret (phase E); the CLI
    # reads it from the environment — never from argv.
    ENROLL_ARGS=(mtls enroll --label "$(hostname)")
  fi
  # The derived default only applies to the api.<domain> scheme; any other
  # API host must provide the URL via the config (written above) or
  # AIPLOY_ENROLL_URL — the CLI's --enroll-url overrides both.
  case "$API_HOST" in
    api.*) ENROLL_ARGS+=(--enroll-url "$ENROLL_URL_CFG") ;;
  esac
  if "$BIN_DIR/aiploy" "${ENROLL_ARGS[@]}"; then
    info "client certificate enrolled and stored as $CFG_CERT / $CFG_KEY"
    CFG_PAIR_OK=1
  else
    echo "WARNING: enrollment failed — the operator must mint a new one-time enrollment token (on the host: aiploy mtls enroll-token --token-id <tok_id> --label <machine>) and re-run this installer with --enroll-token-file." >&2
  fi
elif [ -f "$CFG_CERT" ] \
     && openssl x509 -in "$CFG_CERT" -noout >/dev/null 2>&1 \
     && openssl pkey -in "$CFG_KEY" -noout >/dev/null 2>&1 \
     && [ "$(openssl x509 -in "$CFG_CERT" -noout -pubkey 2>/dev/null)" = "$(openssl pkey -in "$CFG_KEY" -pubout 2>/dev/null)" ]; then
  info "existing client certificate $CFG_CERT kept — enrollment skipped (no --enroll-token-file given)"
  CFG_PAIR_OK=1
elif [ -f "$CFG_CERT" ] || [ -f "$CFG_KEY" ]; then
  echo "WARNING: $CFG_CERT and $CFG_KEY exist but are not a valid certificate/key pair — remove both or re-run with --enroll-token-file; the client runs token-only for now." >&2
else
  info "no enrollment token and no client certificate — the client stays token-only (enroll later with --enroll-token-file or AIPLOY_ENROLL_TOKEN)"
fi
# The enrollment writes config.crt/config.key next to the config; only
# reference them when a valid pair exists (a failed enrollment leaves a
# token-only client — the final verification fails when the platform requires
# mTLS).
if [ "$CFG_PAIR_OK" = 1 ] && [ -f "$CFG_CERT" ] && [ -f "$CFG_KEY" ]; then
  CFG_CLIENT_CERT="$CFG_CERT"
  CFG_CLIENT_KEY="$CFG_KEY"
fi
aiploy_write_config

# --- Register MCP in OpenCode ---
if [ "$SKIP_OPENCODE" != 1 ] && command -v opencode >/dev/null 2>&1; then
  log "Registering MCP"
  export PATH="$BIN_DIR:$PATH"
  opencode mcp add --global aiploy -- "$BIN_DIR/aiploy" mcp 2>/dev/null \
    || info "could not register the MCP entry automatically (manually: opencode mcp add --global aiploy -- aiploy mcp)"
fi

# --- Agenten-Kontext: AGENTS.md-Block + aiploy-Skill ---
log "Agent context (AGENTS.md + skill)"
AGENT_SNIPPET=""
AGENT_SKILL=""
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo .)"
if [ -f "$SCRIPT_DIR/agents-snippet.md" ]; then
  AGENT_SNIPPET="$SCRIPT_DIR/agents-snippet.md"
elif [ -n "$RELEASE_URL" ] && [ "$AIPLOY_SIGNED" = 1 ]; then
  aiploy_workdir
  aiploy_fetch agents-snippet.md "$AIPLOY_WORK_DIR/agents-snippet.md"
  AGENT_SNIPPET="$AIPLOY_WORK_DIR/agents-snippet.md"
elif [ -n "$RELEASE_URL" ] && { aiploy_workdir; curl -fsSL --max-time 20 "$RELEASE_URL/agents-snippet.md" -o "$AIPLOY_WORK_DIR/agents-snippet.md" 2>/dev/null; }; then
  AGENT_SNIPPET="$AIPLOY_WORK_DIR/agents-snippet.md"
fi
if [ -f "$SCRIPT_DIR/skills/aiploy/SKILL.md" ]; then
  AGENT_SKILL="$SCRIPT_DIR/skills/aiploy/SKILL.md"
elif [ -n "$RELEASE_URL" ] && [ "$AIPLOY_SIGNED" = 1 ]; then
  aiploy_workdir
  aiploy_fetch aiploy-skill.md "$AIPLOY_WORK_DIR/aiploy-skill.md"
  AGENT_SKILL="$AIPLOY_WORK_DIR/aiploy-skill.md"
elif [ -n "$RELEASE_URL" ] && { aiploy_workdir; curl -fsSL --max-time 20 "$RELEASE_URL/aiploy-skill.md" -o "$AIPLOY_WORK_DIR/aiploy-skill.md" 2>/dev/null; }; then
  AGENT_SKILL="$AIPLOY_WORK_DIR/aiploy-skill.md"
fi
if [ -n "$AGENT_SNIPPET" ]; then
  python3 - "$AGENT_SNIPPET" "$HOME/.config/opencode/AGENTS.md" <<'PY'
import re, sys
snippet = open(sys.argv[1], encoding="utf-8").read().strip()
path = sys.argv[2]
try:
    text = open(path, encoding="utf-8").read()
except FileNotFoundError:
    text = ""
block = snippet if "<!-- aiploy:begin -->" in snippet else "<!-- aiploy:begin -->\n" + snippet + "\n<!-- aiploy:end -->"
pattern = re.compile(r"<!-- aiploy:begin -->.*?<!-- aiploy:end -->\s*", re.S)
if pattern.search(text):
    text = pattern.sub(block + "\n", text)
else:
    if text and not text.endswith("\n"):
        text += "\n"
    text += "\n" + block + "\n"
import os
os.makedirs(os.path.dirname(path), exist_ok=True)
open(path, "w", encoding="utf-8").write(text)
print("AGENTS.md updated (aiploy block)")
PY
else
  info "no AGENTS snippet found — AGENTS.md unchanged (MCP tools still work)"
fi
if [ -n "$AGENT_SKILL" ]; then
  mkdir -p "$HOME/.config/opencode/skills/aiploy"
  install -m 0644 "$AGENT_SKILL" "$HOME/.config/opencode/skills/aiploy/SKILL.md"
  info "skill aiploy installed"
else
  info "no skill found — skipped"
fi
# OMOS-native: append file for the orchestrator (appended to its prompt).
ORCH_APPEND=""
if [ -f "$SCRIPT_DIR/orchestrator-append.md" ]; then
  ORCH_APPEND="$SCRIPT_DIR/orchestrator-append.md"
elif [ -n "$RELEASE_URL" ] && [ "$AIPLOY_SIGNED" = 1 ]; then
  aiploy_workdir
  aiploy_fetch orchestrator-append.md "$AIPLOY_WORK_DIR/orchestrator-append.md"
  ORCH_APPEND="$AIPLOY_WORK_DIR/orchestrator-append.md"
elif [ -n "$RELEASE_URL" ] && { aiploy_workdir; curl -fsSL --max-time 20 "$RELEASE_URL/orchestrator-append.md" -o "$AIPLOY_WORK_DIR/orchestrator-append.md" 2>/dev/null; }; then
  ORCH_APPEND="$AIPLOY_WORK_DIR/orchestrator-append.md"
fi
if [ -n "$ORCH_APPEND" ]; then
  mkdir -p "$HOME/.config/opencode/oh-my-opencode-slim"
  install -m 0644 "$ORCH_APPEND" "$HOME/.config/opencode/oh-my-opencode-slim/orchestrator_append.md"
  info "OMOS orchestrator append installed (orchestrator_append.md)"
else
  info "no orchestrator-append.md found — skipped"
fi

# --- Verification ---
log "Verification"
export PATH="$BIN_DIR:$PATH"
"$BIN_DIR/aiploy" ping || die "aiploy ping failed"
"$BIN_DIR/aiploy" whoami || die "aiploy whoami failed (check the token)"

echo
echo "Done. Next steps:"
if [ "$PROVIDER_AUTH_IMPORTED" = 1 ]; then
  echo "  1. Provider auth is stored in OpenCode (check it with: opencode auth list)"
else
  echo "  1. Store a provider key: re-run with --provider-auth <file> (JSON: $PROVIDER_AUTH_EXAMPLE) or run 'opencode auth login'"
fi
echo "  2. Start OpenCode; the agent can now use the aiploy_* tools."
