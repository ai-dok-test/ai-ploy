#!/usr/bin/env bash
# ai-ploy hosting-host installer (phase 1).
#
# On a fresh Debian 13 or Ubuntu 24.04 machine as root:
#   curl -fsSL <release-url>/install-host.sh | sudo bash -s -- --domain example.com --dns external
#
# Test mode without a release (binary is local):
#   AIPLOY_BINARY=/pfad/aiployd bash install/install-host.sh --domain test-03.lan --dns external
#
# Options:
#   --domain D        base domain (required, e.g. test-03.lan or example.com)
#   --dns MODE        install|external (default: external; scope see spec 05)
#   --binary PATH     copy the aiployd binary locally instead of downloading the release
#   --release URL     base URL of the release (default: $AIPLOY_RELEASE_URL)
#   --dns-addr ADDR   literal IPv4/IPv6 address written as dns_addr (the
#                   resolver the containers get and the firewall DNS
#                   exception). Default: host IP in --dns install mode, this
#                   host's resolver (from /etc/resolv.conf) in external mode.
#                   Re-runs without the option would recompute the value;
#                   pass the option to keep a deviating resolver stable.
#   --ca-root-cert F --ca-intermediate-cert F --ca-intermediate-key F
#                   offline root CA (phase C1): all three or none (usage
#                   error otherwise). The host receives only the intermediate;
#                   the root key never touches it. Preflight with openssl
#                   runs before anything is copied. Ordering (found in the
#                   test-03 migration): aiployd is restarted FIRST so its
#                   first reload loads the new Caddyfile; only then is Caddy
#                   stopped, the leaf cache cleared (on a managed->offline
#                   switch also the stale managed CA directory with the old
#                   root key) and Caddy started again — clearing the cache
#                   while Caddy still runs the old configuration is not
#                   enough, because Caddy keeps cached leaves across a
#                   reload (spike S-C1-d). The served chain is then verified
#                   against the installed root (openssl s_client) before the
#                   CA fingerprint is printed.
#   --mtls off|optional|required
#                   client-certificate second factor (phase C2). Default:
#                   required on a fresh installation (no aiploy.db),
#                   otherwise the configured value stays unchanged.
#   --mtls-enroll-cidrs CIDRS
#                   comma-separated CIDRs that may reach enroll.<domain>;
#                   mandatory together with --exposure public and mtls
#                   required (enrollment otherwise open to the internet)
#   --mtls-cert-ttl-hours N
#                   validity of issued client certificates (1-8760, default 168)
#   --release-version TAG
#                   expected release tag. Mandatory when the last path segment
#                   of --release is not a v<digit>… tag, and together with
#                   --allow-unsigned. Compared with the signed manifest.
#   --verify-only     download and verify everything the installer would use
#                   (Minisign signature, manifest version, checksums) and
#                   change nothing; installs nothing, needs minisign + curl
#   --allow-unsigned  accept an unsigned (legacy) release; only valid together
#                   with --release-version, weaker guarantee (the per-file
#                   .sha256 sums come from the same untrusted channel)
#   --exposure MODE   lan|public (default: lan)
#   --restic-repo PATH|URL
#                   restic repository (default: /var/lib/aiploy/backups/restic).
#                   Remote URLs (sftp:…, s3:…, rest:…) are supported.
#   --restic-env-file PATH
#                   root-only KEY=VALUE file with the credentials of a remote
#                   restic repository; installed as /etc/aiploy/restic.env (0600)
#   --offhost-target [user@]host:/path
#                   off-host target for the state backup (rsync over SSH or a
#                   local path); enables the aiploy-state-backup timer
#   --offhost-ssh-key PATH
#                   identity file for the off-host SSH transport
#   --operator-user NAME
#                   together with --operator-password-file only (usage error
#                   otherwise): creates or updates the dashboard account
#                   non-interactively once aiployd is running
#                   (aiployd operator set); no setup code is printed.
#   --operator-password-file FILE
#                   password file for --operator-user; mode 0600 or stricter
#                   (refused right after option parsing, before anything
#                   happens); the password itself appears in no argument and
#                   in no output.
#   --dashboard-reset
#                   revokes all dashboard sessions and mints a new one-time
#                   setup code once aiployd is running (forgotten password);
#                   the new code is printed regardless of an existing
#                   account.
#   --non-interactive no prompts (not needed in phase 1 anyway)
#   --dry-run         print the plan only, change nothing (after prechecks)
set -euo pipefail

DOMAIN="" DNS_MODE="external" BINARY="${AIPLOY_BINARY:-}" RELEASE_URL="${AIPLOY_RELEASE_URL:-}" EXPOSURE="lan" DRY=0 TLS_MODE="internal" ACME_EMAIL="" ALLOW_PUBLIC_CA=0 UNINSTALL=0 PURGE=0 VERIFY_ONLY=0 ALLOW_UNSIGNED=0 RELEASE_VERSION="" CA_ROOT_CERT="" CA_INTER_CERT="" CA_INTER_KEY="" MTLS_MODE="" MTLS_ENROLL_CIDRS="" MTLS_CERT_TTL_HOURS="" DNS_ADDR_OPT="" OPERATOR_USER="" OPERATOR_PASSWORD_FILE="" DASHBOARD_RESET=0
RESTIC_REPO="/var/lib/aiploy/backups/restic" RESTIC_ENV_FILE="" OFFHOST_TARGET="" OFFHOST_SSH_KEY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --dns) DNS_MODE="$2"; shift 2 ;;
    --binary) BINARY="$2"; shift 2 ;;
    --release) RELEASE_URL="$2"; shift 2 ;;
    --dns-addr) DNS_ADDR_OPT="$2"; shift 2 ;;
    --ca-root-cert) CA_ROOT_CERT="$2"; shift 2 ;;
    --ca-intermediate-cert) CA_INTER_CERT="$2"; shift 2 ;;
    --ca-intermediate-key) CA_INTER_KEY="$2"; shift 2 ;;
    --mtls) MTLS_MODE="$2"; shift 2 ;;
    --mtls-enroll-cidrs) MTLS_ENROLL_CIDRS="$2"; shift 2 ;;
    --mtls-cert-ttl-hours) MTLS_CERT_TTL_HOURS="$2"; shift 2 ;;
    --release-version) RELEASE_VERSION="$2"; shift 2 ;;
    --verify-only) VERIFY_ONLY=1; shift ;;
    --allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
    --exposure) EXPOSURE="$2"; shift 2 ;;
    --tls) TLS_MODE="$2"; shift 2 ;;
    --acme-email) ACME_EMAIL="$2"; shift 2 ;;
    --restic-repo) RESTIC_REPO="$2"; shift 2 ;;
    --restic-env-file) RESTIC_ENV_FILE="$2"; shift 2 ;;
    --offhost-target) OFFHOST_TARGET="$2"; shift 2 ;;
    --offhost-ssh-key) OFFHOST_SSH_KEY="$2"; shift 2 ;;
    --operator-user) OPERATOR_USER="$2"; shift 2 ;;
    --operator-password-file) OPERATOR_PASSWORD_FILE="$2"; shift 2 ;;
    --dashboard-reset) DASHBOARD_RESET=1; shift ;;
    --allow-public-internal-ca) ALLOW_PUBLIC_CA=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge) PURGE=1; shift ;;
    --non-interactive) shift ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unbekannte Option: $1" >&2; exit 2 ;;
  esac
done

# aiploy_cfg_get KEY FILE — YAML-tolerant scalar read of the flat server
# configuration: tolerates leading indentation and blank lines, strips
# surrounding single/double quotes and a trailing " # comment" (aiployd's
# yaml.v3 reads values the awk-based read used to misparse — e.g.
# ca_mode: "offline" silently reverted to managed on a re-run).
aiploy_cfg_get() {
  sed -n "s/^[[:space:]]*$1:[[:space:]]*//p" "$2" 2>/dev/null | head -n 1 \
    | sed -E "s/^\"([^\"]*)\"([[:space:]]+#.*)?$/\1/; s/^'([^']*)'([[:space:]]+#.*)?$/\1/; s/[[:space:]]+#.*$//"
}
die() { printf 'FEHLER: %s\n' "$*" >&2; exit 1; }

# --- Argument validation (usage errors exit 2, before anything runs) ---
if { [ -n "$CA_ROOT_CERT" ] || [ -n "$CA_INTER_CERT" ] || [ -n "$CA_INTER_KEY" ]; } \
   && { [ -z "$CA_ROOT_CERT" ] || [ -z "$CA_INTER_CERT" ] || [ -z "$CA_INTER_KEY" ]; }; then
  echo "--ca-root-cert, --ca-intermediate-cert and --ca-intermediate-key belong together (all three or none)" >&2
  exit 2
fi
# Dashboard account (phase D, spec 07 §8): both flags or none, and the
# password file must already be 0600 or stricter HERE — before anything is
# installed or restarted. The password itself is never read into a variable,
# never an argument and never printed; the file is only inspected.
if { [ -n "$OPERATOR_USER" ] || [ -n "$OPERATOR_PASSWORD_FILE" ]; } \
   && { [ -z "$OPERATOR_USER" ] || [ -z "$OPERATOR_PASSWORD_FILE" ]; }; then
  echo "--operator-user and --operator-password-file belong together (both or none)" >&2
  exit 2
fi
if [ -n "$OPERATOR_PASSWORD_FILE" ]; then
  # Same rules as `aiployd operator set` (cmd/aiployd/operator.go): a regular
  # file, readable, mode 0600 or stricter (group and others: no permission).
  [ -f "$OPERATOR_PASSWORD_FILE" ] || { echo "--operator-password-file must be a regular file: $OPERATOR_PASSWORD_FILE" >&2; exit 2; }
  [ -r "$OPERATOR_PASSWORD_FILE" ] || { echo "--operator-password-file: file is not readable: $OPERATOR_PASSWORD_FILE" >&2; exit 2; }
  PW_MODE=$(stat -c '%a' "$OPERATOR_PASSWORD_FILE")
  if [ $(( 8#$PW_MODE & 8#077 )) -ne 0 ]; then
    echo "--operator-password-file must have mode 0600 or stricter (got: $PW_MODE) — chmod 600 $OPERATOR_PASSWORD_FILE first; nothing was changed" >&2
    exit 2
  fi
fi
case "$MTLS_MODE" in
  ""|off|optional|required) ;;
  *) echo "--mtls must be off, optional or required (got: $MTLS_MODE)" >&2; exit 2 ;;
esac
if [ -n "$MTLS_CERT_TTL_HOURS" ]; then
  case "$MTLS_CERT_TTL_HOURS" in
    *[!0-9]*) echo "--mtls-cert-ttl-hours must be a number of hours (got: $MTLS_CERT_TTL_HOURS)" >&2; exit 2 ;;
  esac
  if [ "$MTLS_CERT_TTL_HOURS" -lt 1 ] || [ "$MTLS_CERT_TTL_HOURS" -gt 8760 ]; then
    echo "--mtls-cert-ttl-hours must be between 1 and 8760 (got: $MTLS_CERT_TTL_HOURS)" >&2
    exit 2
  fi
fi
if [ -n "$DNS_ADDR_OPT" ]; then
  DNS_ADDR_OK=0
  case "$DNS_ADDR_OPT" in
    *[!0-9A-Fa-f:.]*) DNS_ADDR_OK=0 ;;
    # contains ':' → IPv6 literal (hostnames cannot contain ':'); ip(8) parses it exactly
    *:*) ip -6 route get "$DNS_ADDR_OPT" >/dev/null 2>&1 && DNS_ADDR_OK=1 ;;
    *) printf '%s' "$DNS_ADDR_OPT" | grep -qE '^((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])$' && DNS_ADDR_OK=1 ;;
  esac
  if [ "$DNS_ADDR_OK" != 1 ]; then
    echo "--dns-addr must be a literal IPv4 or IPv6 address (got: $DNS_ADDR_OPT)" >&2
    exit 2
  fi
fi
if [ -n "$MTLS_ENROLL_CIDRS" ]; then
  cidr_rest="$MTLS_ENROLL_CIDRS"
  while [ -n "$cidr_rest" ]; do
    cidr="${cidr_rest%%,*}"; cidr_rest="${cidr_rest#"$cidr"}"; cidr_rest="${cidr_rest#,}"
    cidr=$(printf '%s' "$cidr" | tr -d '[:space:]')
    if [ -z "$cidr" ]; then continue; fi
    case "$cidr" in
      *[!0-9A-Fa-f.:/]*) echo "--mtls-enroll-cidrs: '$cidr' is not a valid CIDR" >&2; exit 2 ;;
      */*) ;;
      *) echo "--mtls-enroll-cidrs: '$cidr' is not a CIDR (prefix length required, e.g. 10.0.0.0/24)" >&2; exit 2 ;;
    esac
  done
fi
# Resolve the effective mTLS mode once: --mtls wins; a fresh installation
# (no database) defaults to required; an existing installation keeps its
# configured value. A present-but-unusable value is an abort, never an
# implicit fallback (aiployd would read it while the installer guessed).
# Re-run detection (read-only, phase D): the summary prints the settings
# the database overrides (aiployd settings show) only after a re-run.
AIPLOY_EXISTING=0
if [ -f /var/lib/aiploy/aiploy.db ]; then AIPLOY_EXISTING=1; fi
RESOLVED_MTLS_MODE="$MTLS_MODE"
if [ -z "$RESOLVED_MTLS_MODE" ]; then
  if [ ! -f /var/lib/aiploy/aiploy.db ]; then
    RESOLVED_MTLS_MODE=required
  elif [ -f /etc/aiploy/config.yaml ]; then
    cfg_mtls=$(aiploy_cfg_get mtls_mode /etc/aiploy/config.yaml)
    if [ -n "$cfg_mtls" ]; then
      case "$cfg_mtls" in
        off|optional|required) RESOLVED_MTLS_MODE="$cfg_mtls" ;;
        *) die "the existing /etc/aiploy/config.yaml has an unusable mtls_mode '$cfg_mtls' (line: $(grep -n '^[[:space:]]*mtls_mode:' /etc/aiploy/config.yaml | head -n 1)) — expected off, optional or required; fix the line or pass --mtls" ;;
      esac
    fi
  fi
fi
if [ "$RESOLVED_MTLS_MODE" = required ] && [ "$EXPOSURE" = public ] && [ -z "$MTLS_ENROLL_CIDRS" ]; then
  # The enrollment CIDRs may be carried over from the existing configuration;
  # only refuse when they are not.
  preserved_cidrs=""
  if [ -f /etc/aiploy/config.yaml ]; then
    preserved_cidrs=$(aiploy_cfg_get mtls_enroll_cidrs /etc/aiploy/config.yaml)
  fi
  if [ -z "$preserved_cidrs" ]; then
    echo "--mtls-enroll-cidrs is mandatory with --exposure public and mtls required (fresh installations default to required, and the existing configuration carries none)" >&2
    exit 2
  fi
fi
# --- Uninstall (before the domain requirement, since no domain is needed for this) ---
if [ "$UNINSTALL" = 1 ]; then
  echo "== Uninstalling ai-ploy (purge=$PURGE)"
  systemctl disable --now aiployd >/dev/null 2>&1 || true
  # Remove firewall chains (jump rules first): the old source-based jumps and
  # the interface-based jumps of the current firewall.sh (docker0 / br-+).
  iptables -D INPUT -s 172.16.0.0/12 -j AIPLOY-INPUT >/dev/null 2>&1 || true
  iptables -D DOCKER-USER -s 172.16.0.0/12 -j AIPLOY-FWD >/dev/null 2>&1 || true
  iptables -D INPUT -i docker0 -j AIPLOY-INPUT >/dev/null 2>&1 || true
  iptables -D INPUT -i br-+ -j AIPLOY-INPUT >/dev/null 2>&1 || true
  iptables -D DOCKER-USER -i docker0 -j AIPLOY-FWD >/dev/null 2>&1 || true
  iptables -D DOCKER-USER -i br-+ -j AIPLOY-FWD >/dev/null 2>&1 || true
  # Phase C3: the AIPLOY-ENV jump (environment allowlists), the aiployd-owned
  # sub-chains and the aiploy-egress-* ipsets. aiployd was stopped above, so
  # nothing re-creates them while the uninstall runs.
  iptables -D DOCKER-USER -i docker0 -j AIPLOY-ENV >/dev/null 2>&1 || true
  iptables -D DOCKER-USER -i br-+ -j AIPLOY-ENV >/dev/null 2>&1 || true
  iptables -D DOCKER-USER -s 172.16.0.0/12 -j AIPLOY-ENV >/dev/null 2>&1 || true
  iptables -F AIPLOY-ENV >/dev/null 2>&1 || true
  for chain in $(iptables -nL 2>/dev/null | awk '/^Chain AIPLOY-ENV-/{print $2}'); do
    iptables -F "$chain" >/dev/null 2>&1 || true
    iptables -X "$chain" >/dev/null 2>&1 || true
  done
  iptables -X AIPLOY-ENV >/dev/null 2>&1 || true
  if command -v ipset >/dev/null 2>&1; then
    ipset list -name 2>/dev/null | grep '^aiploy-egress-' | xargs -r -n1 ipset destroy >/dev/null 2>&1 || true
  fi
  iptables -F AIPLOY-INPUT >/dev/null 2>&1 || true
  iptables -F AIPLOY-FWD >/dev/null 2>&1 || true
  iptables -X AIPLOY-INPUT >/dev/null 2>&1 || true
  iptables -X AIPLOY-FWD >/dev/null 2>&1 || true
  systemctl disable --now aiploy-firewall.timer >/dev/null 2>&1 || true
  systemctl disable --now aiploy-state-backup.timer >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/aiployd.service \
        /etc/systemd/system/aiploy-firewall.service \
        /etc/systemd/system/aiploy-firewall.timer \
        /etc/systemd/system/aiploy-state-backup.service \
        /etc/systemd/system/aiploy-state-backup.timer \
        /etc/systemd/system/caddy.service.d/aiploy.conf \
        /usr/local/bin/aiployd \
        /etc/aiploy/config.yaml /etc/aiploy/firewall.sh /etc/aiploy/firewall.env \
        /etc/aiploy/aiploy-state-backup.sh
  if [ -f /etc/dnsmasq.d/aiploy.conf ]; then
    rm -f /etc/dnsmasq.d/aiploy.conf
    systemctl disable --now dnsmasq >/dev/null 2>&1 || true
  fi
  systemctl daemon-reload
  if [ -f /etc/aiploy/restic-passphrase ]; then
    echo "Note: /etc/aiploy/restic-passphrase is kept (for beta backups). It is removed with --purge."
  fi
  if [ -f /etc/aiploy/offhost-backup.env ] || [ -f /etc/aiploy/restic.env ]; then
    echo "Note: /etc/aiploy/offhost-backup.env and /etc/aiploy/restic.env are kept. They are removed with --purge."
  fi
  if [ "$PURGE" = 1 ]; then
    rm -rf /var/lib/aiploy /etc/aiploy \
           /var/lib/caddy/.local/share/caddy/pki \
           /var/lib/caddy/.local/share/caddy/certificates/local
    echo "Purge: state, configuration and CA data removed. Docker containers/volumes are untouched."
    echo "Dashboard: the operator account (password, sessions) was removed with the state."
    echo "Note: the offline root CA is NOT affected (its key never was on this host); the intermediate is re-issuable from the root at any time. Every agent must enroll again for mTLS."
  else
    echo "State (/var/lib/aiploy), CA and Docker data are kept. Use --purge to remove them completely."
    echo "Dashboard: the operator account stays with the state and is usable again after a re-install."
  fi
  echo "Uninstall complete."
  exit 0
fi

log()  { printf '\n== %s\n' "$*"; }
info() { printf '   %s\n' "$*"; }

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

# --- Offline root CA (phase C1) -------------------------------------------
# The host only ever receives root.crt, intermediate.crt and intermediate.key
# (0640 root:caddy). The root key is not accepted by any option.

aiploy_ca_preflight() { # aiploy_ca_preflight ROOT INT_CERT INT_KEY — read-only, runs before anything is copied
  local root="$1" intc="$2" intk="$3" pair f what end days certpub keypub
  command -v openssl >/dev/null 2>&1 || die "openssl is required for the offline CA preflight"
  for f in "$root" "$intc" "$intk"; do
    [ -f "$f" ] || die "offline CA file not found: $f"
  done
  openssl x509 -in "$root" -noout -text >/dev/null 2>&1 || die "--ca-root-cert is not a certificate: $root"
  openssl x509 -in "$intc" -noout -text >/dev/null 2>&1 || die "--ca-intermediate-cert is not a certificate: $intc"
  openssl pkey -in "$intk" -noout >/dev/null 2>&1 || die "--ca-intermediate-key is not a readable private key: $intk"
  openssl x509 -in "$root" -noout -text | grep -q 'CA:TRUE' \
    || die "the root certificate is not a CA (BasicConstraints CA:TRUE missing): $root"
  openssl verify -CAfile "$root" "$intc" >/dev/null 2>&1 \
    || die "the intermediate does not verify against the root (openssl verify failed)"
  certpub=$(openssl x509 -in "$intc" -noout -pubkey 2>/dev/null)
  keypub=$(openssl pkey -in "$intk" -pubout 2>/dev/null)
  if [ -z "$certpub" ] || [ "$certpub" != "$keypub" ]; then
    die "the intermediate key does not match the intermediate certificate"
  fi
  for pair in "$root:root" "$intc:intermediate"; do
    f="${pair%%:*}"; what="${pair#*:}"
    end=$(openssl x509 -in "$f" -noout -enddate | sed 's/^notAfter=//')
    days=$(( ( $(date -d "$end" +%s) - $(date +%s) ) / 86400 ))
    if [ "$days" -lt 0 ]; then
      die "the $what certificate expired on $end — installation aborted"
    fi
    if [ "$what" = intermediate ] && [ "$days" -lt 30 ]; then
      echo "WARNING: the intermediate expires in ${days} day(s) ($end) — rotate it soon (issue a new intermediate from the root and re-run the installer)" >&2
    fi
  done
}

# aiploy_caddy_test OP PATH — run `test OP PATH` as the caddy user
# (setpriv, then runuser). Return 2 when neither exists: the caller then
# falls back to a stat-based permission check.
aiploy_caddy_test() {
  local op="$1" p="$2"
  if command -v setpriv >/dev/null 2>&1 && getent passwd caddy >/dev/null 2>&1; then
    setpriv --reuid=caddy --regid=caddy --init-groups -- test "$op" "$p" 2>/dev/null && return 0
  fi
  if command -v runuser >/dev/null 2>&1 && getent passwd caddy >/dev/null 2>&1; then
    runuser -u caddy -- test "$op" "$p" 2>/dev/null && return 0
  fi
  return 2
}

aiploy_check_readable() { # caddy must be able to read this file (fail before Caddy is touched)
  aiploy_caddy_test -r "$1" && return 0
  local mode grp
  mode=$(stat -c '%a' "$1" 2>/dev/null); grp=$(stat -c '%G' "$1" 2>/dev/null)
  if [ "$grp" = caddy ]; then
    [ $(( 8#$mode & 8#040 )) -ne 0 ] \
      || die "the caddy user cannot read $1 (mode $mode, group caddy) — fix the permissions before installing (installation aborted)"
  else
    [ $(( 8#$mode & 8#004 )) -ne 0 ] \
      || die "the caddy user cannot read $1 (mode $mode, group $grp) — fix the permissions before installing (installation aborted)"
  fi
}

aiploy_check_traversable() { # caddy must be able to traverse this directory
  aiploy_caddy_test -x "$1" && return 0
  local mode grp
  mode=$(stat -c '%a' "$1" 2>/dev/null); grp=$(stat -c '%G' "$1" 2>/dev/null)
  if [ "$grp" = caddy ]; then
    [ $(( 8#$mode & 8#010 )) -ne 0 ] \
      || die "the caddy user cannot traverse $1 (mode $mode, group caddy) — fix the permissions before installing (installation aborted)"
  else
    [ $(( 8#$mode & 8#001 )) -ne 0 ] \
      || die "the caddy user cannot traverse $1 (mode $mode, group $grp) — fix the permissions before installing (installation aborted)"
  fi
}

aiploy_verify_only() {
  aiploy_verify_manifest
  local hash asset n=0 arch req
  arch=$(dpkg --print-architecture 2>/dev/null) || arch=$(uname -m | sed 's/^x86_64$/amd64/;s/^aarch64$/arm64/')
  if [ "$AIPLOY_SIGNED" = 1 ]; then
    # Everything an installation would fetch must be listed in the manifest —
    # an unlisted asset is a hard failure, checked before any download.
    for req in "aiployd-$arch" firewall.sh aiploy-firewall.service aiploy-firewall.timer; do
      awk -v f="$req" '$2 == f { found = 1 } END { exit found ? 0 : 1 }' "$AIPLOY_MANIFEST" \
        || die "required asset '$req' is not listed in the signed manifest — refusing (unlisted asset)"
    done
    if [ -n "$OFFHOST_TARGET" ]; then
      for req in aiploy-state-backup.sh aiploy-state-backup.service aiploy-state-backup.timer; do
        awk -v f="$req" '$2 == f { found = 1 } END { exit found ? 0 : 1 }' "$AIPLOY_MANIFEST" \
          || die "required asset '$req' is not listed in the signed manifest — refusing (unlisted asset)"
      done
    fi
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
    info "legacy check: aiployd-$arch against its per-file .sha256 (unsigned release)"
    curl -fsSL --max-time 300 "$RELEASE_URL/aiployd-$arch" -o "$AIPLOY_VERIFY_DIR/aiployd-$arch" \
      || die "could not download aiployd-$arch"
    curl -fsSL --max-time 60 "$RELEASE_URL/aiployd-$arch.sha256" -o "$AIPLOY_VERIFY_DIR/aiployd-$arch.sha256" \
      || die "checksum missing (aiployd-$arch.sha256) — refusing"
    (cd "$AIPLOY_VERIFY_DIR" && sha256sum -c "aiployd-$arch.sha256") >/dev/null || die "checksum mismatch — refusing"
    n=1
    for asset in firewall.sh aiploy-firewall.service aiploy-firewall.timer; do
      if curl -fsSL --max-time 60 "$RELEASE_URL/$asset" -o "$AIPLOY_VERIFY_DIR/$asset" 2>/dev/null; then
        n=$((n + 1))
      else
        info "note: $asset is not in this release"
      fi
    done
    if [ -n "$OFFHOST_TARGET" ]; then
      for asset in aiploy-state-backup.sh aiploy-state-backup.service aiploy-state-backup.timer; do
        if curl -fsSL --max-time 60 "$RELEASE_URL/$asset" -o "$AIPLOY_VERIFY_DIR/$asset" 2>/dev/null; then
          n=$((n + 1))
        else
          info "note: $asset is not in this release"
        fi
      done
    fi
    info "legacy verify: fetched $n file(s); side assets were NOT verified (--allow-unsigned: same untrusted channel)"
  fi
}

if [ "$VERIFY_ONLY" = 1 ]; then
  if [ -n "$BINARY" ]; then die "--verify-only verifies release assets; --binary is a local file and stays unsigned (nothing to verify)"; fi
  if [ "$UNINSTALL" = 1 ]; then die "--verify-only cannot be combined with --uninstall"; fi
  [ -n "$RELEASE_URL" ] || die "--verify-only requires --release <url> (it installs nothing)"
  command -v curl >/dev/null 2>&1 || die "--verify-only requires curl and installs nothing — install curl first"
  command -v minisign >/dev/null 2>&1 || die "--verify-only requires minisign and installs nothing — install it first (apt-get install minisign)"
  aiploy_verify_only
  echo "OK: all release assets at $RELEASE_URL verified (--verify-only changed nothing)."
  exit 0
fi

[ -n "$DOMAIN" ] || { echo "--domain ist Pflicht" >&2; exit 2; }
if [ "$EXPOSURE" = public ] && [ "$TLS_MODE" != acme ] && [ "$ALLOW_PUBLIC_CA" != 1 ]; then
  echo "--exposure public verlangt --tls acme --acme-email <address> (or --allow-public-internal-ca)" >&2; exit 2
fi
if [ "$TLS_MODE" = acme ] && [ -z "$ACME_EMAIL" ]; then
  echo "--tls acme verlangt --acme-email" >&2; exit 2
fi

[ "$(id -u)" -eq 0 ] || die "please run as root"

# shellcheck disable=SC1091
. /etc/os-release
case "${ID:-}" in debian|ubuntu) ;; *) die "unsupported distribution: ${ID:-unknown}" ;; esac
info "Distribution: ${PRETTY_NAME} (${VERSION_CODENAME})"
case "$(dpkg --print-architecture)" in amd64|arm64) ;; *) die "unsupported architecture" ;; esac

plan() {
  if [ "$DRY" = 1 ]; then printf '[dry-run] %s\n' "$*"; return 1; fi
  return 0
}

# is_remote_repo: restic backends that live off-host (not a local directory).
is_remote_repo() {
  case "$1" in
    sftp:*|rest:*|s3:*|b2:*|azure:*|gs:*|rclone:*|swift:*) return 0 ;;
    *) return 1 ;;
  esac
}

log "Prechecks"
for p in 80 443; do
  if ss -ltn "( sport = :$p )" 2>/dev/null | grep -q LISTEN; then
    # Caddy from an earlier installation is not a blocker.
    if ! systemctl is-active --quiet caddy 2>/dev/null; then
      die "port $p is already in use"
    fi
  fi
done
if [ "$DNS_MODE" = install ] && ss -ltn "( sport = :53 )" 2>/dev/null | grep -q LISTEN; then
  info "port 53 is in use (systemd-resolved stub is fine, handled below)"
fi
FREE_GB=$(df --output=avail -BG / 2>/dev/null | tail -1 | tr -dc '0-9')
[ "${FREE_GB:-0}" -ge 15 ] || die "not enough disk space (${FREE_GB}G free, at least 15G required)"
info "disk: ${FREE_GB}G free, ports 80/443 check ok"

if plan "apt: Grundpakete"; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl gnupg jq minisign openssl git iproute2 iptables ipset ssh restic >/dev/null
fi

# C2: with a release URL, verify manifest + signature once, before anything
# is downloaded or installed. A dry-run downloads nothing, so it stays
# verification-free (it installs nothing either).
if [ "$DRY" = 0 ] && [ -n "$RELEASE_URL" ]; then
  aiploy_verify_manifest
fi

# C1: offline root CA preflight — read-only (openssl), safe in a dry run,
# and it runs before anything is copied or written. The handover bookkeeping
# lives here too (read-only), so the dry run can show the new step order.
PKI_DIR=/var/lib/aiploy/pki
CA_OFFLINE=0
INTER_CHANGED=0
CA_SWITCHED=0
CA_CHANGED=0
# Previous CA mode (read-only): a managed->offline switch must warn (clients
# have to fetch the new root), and a re-run without the trio on an offline
# host must keep the offline mode. A present-but-unusable value is an abort,
# never an implicit fallback (aiployd's yaml.v3 would read what this parse
# used to misread).
PREV_CA_MODE=""
if [ -f /etc/aiploy/config.yaml ]; then
  PREV_CA_MODE=$(aiploy_cfg_get ca_mode /etc/aiploy/config.yaml)
  if [ -n "$PREV_CA_MODE" ]; then
    case "$PREV_CA_MODE" in
      managed|offline) ;;
      *) die "the existing /etc/aiploy/config.yaml has an unusable ca_mode '$PREV_CA_MODE' (line: $(grep -n '^[[:space:]]*ca_mode:' /etc/aiploy/config.yaml | head -n 1)) — expected managed or offline; fix the line first" ;;
    esac
  fi
  if [ -n "$PREV_CA_MODE" ] && [ "$PREV_CA_MODE" != offline ]; then CA_SWITCHED=1; fi
fi
# (a) Effective CA mode/dir of the resulting configuration. With the trio the
# host goes offline; without it an already-offline host STAYS offline —
# silently falling back to managed would put a root key back on the host and
# break every client that trusts only the offline root. Abort instead when
# the PKI files are missing from that directory.
CA_MODE_CFG="managed"
CA_DIR_CFG="/var/lib/caddy/.local/share/caddy/pki/authorities/local"
CA_OFFLINE_EFF=0
if [ "$PREV_CA_MODE" = offline ] && [ -z "$CA_ROOT_CERT" ]; then
  PREV_CA_DIR=$(aiploy_cfg_get ca_dir /etc/aiploy/config.yaml)
  if [ -z "$PREV_CA_DIR" ]; then
    die "the existing configuration is ca_mode: offline but carries no ca_dir — set ca_dir or pass --ca-root-cert/--ca-intermediate-cert/--ca-intermediate-key; refusing to guess"
  fi
  for pki_file in root.crt intermediate.crt intermediate.key; do
    if [ ! -f "$PREV_CA_DIR/$pki_file" ]; then
      die "the existing configuration is ca_mode: offline ($PREV_CA_DIR) but $pki_file is missing — pass --ca-root-cert/--ca-intermediate-cert/--ca-intermediate-key or restore the files; refusing to fall back to the managed CA"
    fi
  done
  # The same read-only checks as for an installed trio: chain, key match,
  # CA:TRUE, validity (abort on expiry, warning below 30 days).
  aiploy_ca_preflight "$PREV_CA_DIR/root.crt" "$PREV_CA_DIR/intermediate.crt" "$PREV_CA_DIR/intermediate.key"
  CA_MODE_CFG="offline"
  CA_DIR_CFG="$PREV_CA_DIR"
  CA_OFFLINE_EFF=1
  info "existing offline CA kept and verified ($PREV_CA_DIR) — this run does not change the CA (no handover needed)"
fi
if [ -n "$CA_ROOT_CERT" ]; then
  log "Offline root CA preflight"
  aiploy_ca_preflight "$CA_ROOT_CERT" "$CA_INTER_CERT" "$CA_INTER_KEY"
  info "chain, key match and validity OK (the root key is not part of the installation)"
  CA_OFFLINE=1
  CA_MODE_CFG="offline"
  CA_DIR_CFG="$PKI_DIR"
  CA_OFFLINE_EFF=1
  OLD_INTER_FP=""
  [ -f "$PKI_DIR/intermediate.crt" ] && OLD_INTER_FP=$(openssl x509 -in "$PKI_DIR/intermediate.crt" -noout -fingerprint -sha256 2>/dev/null || true)
  NEW_INTER_FP=$(openssl x509 -in "$CA_INTER_CERT" -noout -fingerprint -sha256)
  if [ -n "$OLD_INTER_FP" ] && [ "$OLD_INTER_FP" != "$NEW_INTER_FP" ]; then
    INTER_CHANGED=1
  fi
  # The CA handover (stop Caddy, clear cached leaves, remove a stale managed
  # CA, start Caddy, verify the served chain) runs AFTER aiployd's first
  # reload — see "Caddy CA handover" in "Starting services".
  if [ -z "$OLD_INTER_FP" ] || [ "$INTER_CHANGED" = 1 ] || { [ "$CA_SWITCHED" = 1 ] && [ "$PREV_CA_MODE" != offline ]; }; then
    CA_CHANGED=1
  fi
  if [ "$CA_CHANGED" = 1 ] && [ "$INTER_CHANGED" = 1 ]; then
    info "the intermediate changed (rotation): the leaf cache is cleared after aiployd's first reload"
  fi
fi

# --- Docker (official repository, as proven in the spikes) ---
log "Docker"
if command -v docker >/dev/null && docker compose version >/dev/null 2>&1; then
  info "bereits vorhanden: $(docker --version)"
else
  REPO_ID="$ID"
  # Distribution packages (docker.io & co.) conflict with Docker CE and are removed first.
  CONFLICTS=$(dpkg --get-selections docker.io docker-compose docker-doc docker-buildx podman-docker containerd runc 2>/dev/null | awk '$2=="install"{print $1}' || true)
  if [ -n "$CONFLICTS" ]; then
    info "removing distribution Docker packages: $CONFLICTS"
    apt-get remove -y -qq $CONFLICTS >/dev/null 2>&1 || true
  fi
  if plan "docker repo ${REPO_ID} ${VERSION_CODENAME}"; then
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL "https://download.docker.com/linux/${REPO_ID}/gpg" -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/${REPO_ID}
Suites: ${VERSION_CODENAME}
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
    apt-get update -qq
    apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
    mkdir -p /etc/docker
    cat > /etc/docker/daemon.json <<'JSON'
{"log-driver":"json-file","log-opts":{"max-size":"10m","max-file":"3"},"live-restore":true,"ipv6":false}
JSON
    systemctl enable --now docker
  fi
fi
info "$(docker --version), $(docker compose version)"

# --- Docker daemon configuration (phase C3) --------------------------------
# The installer manages /etc/docker/daemon.json on EVERY run (not only on a
# fresh install), with this policy:
#   - default-address-pools: the platform pins 172.16.0.0/12 (size 20) ONLY
#     when the key is absent — an operator-defined pool list is kept, with a
#     notice that pools outside 172.16.0.0/12 are not covered by the
#     firewall's destination drops (the interface match on docker0/br-+ still
#     protects host and LAN, and 100.64.0.0/10 is part of the protected
#     ranges). Docker 29 otherwise moves to 192.168.0.0/16 (/20) once the
#     172.17-172.31 pools are exhausted (measured on test-03; docs/plan/
#     phaseC.md §2.4).
#   - live-restore: true and ipv6: false are always enforced (spec 06 lists
#     IPv6 off as a measure: the egress chains and the firewall rules are
#     IPv4-only). An operator's ipv6: true is overridden with a notice.
#   - log-driver/log-opts: platform values are defaults; an operator's
#     existing values win, log-opts are merged key by key (never dropped or
#     replaced wholesale).
#   - every other key of an existing daemon.json is kept as-is.
# A change needs `systemctl restart docker` to take effect; the installer
# does not restart the daemon on its own (containers restart unless
# live-restore was already active).
log "Docker daemon configuration"
DAEMON_JSON=/etc/docker/daemon.json
DAEMON_BASE='{"log-driver":"json-file","log-opts":{"max-size":"10m","max-file":"3"}}'
DAEMON_ENFORCED='{"live-restore":true,"ipv6":false}'
DAEMON_POOLS='{"default-address-pools":[{"base":"172.16.0.0/12","size":20}]}'
if plan "docker daemon.json (default address pools, live-restore, ipv6 off)"; then
  mkdir -p /etc/docker
  DAEMON_TMP=$(mktemp "${TMPDIR:-/tmp}/aiploy-daemon.XXXXXX")
  DAEMON_NEW=$(mktemp "${TMPDIR:-/tmp}/aiploy-daemon.XXXXXX")
  if [ -s "$DAEMON_JSON" ]; then
    jq -e . "$DAEMON_JSON" >/dev/null 2>&1 \
      || die "/etc/docker/daemon.json is not valid JSON — fix or remove it first (the installer does not overwrite it)"
    # Platform defaults as base, operator values win per key (log-opts merge
    # key by key), live-restore/ipv6 always re-enforced, pools only when absent.
    if jq -e '.ipv6 == true' "$DAEMON_JSON" >/dev/null 2>&1; then
      echo "NOTICE: ipv6 in /etc/docker/daemon.json was overridden to false —"
      echo "        the egress chains and the firewall rules are IPv4-only (spec 06 lists IPv6 off as a measure)."
    fi
    jq --argjson enforced "$DAEMON_ENFORCED" --argjson pools "$DAEMON_POOLS" \
      '({"log-driver":"json-file","log-opts":{"max-size":"10m","max-file":"3"}} * .)
       * $enforced
       | . * (if .["default-address-pools"] == null then $pools else {} end)' \
      "$DAEMON_JSON" > "$DAEMON_NEW" \
      || die "could not merge the Docker daemon configuration into $DAEMON_JSON"
    if jq -e 'has("default-address-pools")' "$DAEMON_JSON" >/dev/null 2>&1; then
      echo "NOTICE: keeping the operator-defined default-address-pools in /etc/docker/daemon.json —"
      echo "        pools outside 172.16.0.0/12 are not covered by the firewall's destination drops"
      echo "        (the interface match on docker0/br-+ still protects host and LAN, and 100.64.0.0/10 is part of the protected ranges)."
    fi
  else
    printf '%s' "$DAEMON_BASE" | jq --argjson enforced "$DAEMON_ENFORCED" --argjson pools "$DAEMON_POOLS" \
      '. * $enforced * $pools' > "$DAEMON_NEW" \
      || die "could not build the Docker daemon configuration"
  fi
  if [ ! -f "$DAEMON_JSON" ] || ! jq -sS -e '.[0] == .[1]' "$DAEMON_JSON" "$DAEMON_NEW" >/dev/null 2>&1; then
    install -m 0644 "$DAEMON_NEW" "$DAEMON_JSON"
    echo "NOTICE: /etc/docker/daemon.json changed (live-restore on, ipv6 off; default-address-pools pinned to 172.16.0.0/12/20 unless the operator defined own pools; log-opts merged key by key)."
    echo "        Run 'systemctl restart docker' for the pools to take effect — containers restart unless live-restore was already active."
  else
    info "daemon.json already up to date"
  fi
  rm -f "$DAEMON_TMP" "$DAEMON_NEW"
fi

# --- Caddy (Cloudsmith, file is called debian.deb.txt) ---
log "Caddy"
if command -v caddy >/dev/null; then
  info "bereits vorhanden: $(caddy version)"
else
  if plan "caddy repo + install"; then
    apt-get install -y -qq debian-keyring debian-archive-keyring apt-transport-https >/dev/null
    install -m 0755 -d /usr/share/keyrings
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
      | gpg --batch --yes --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    chmod o+r /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
    chmod o+r /etc/apt/sources.list.d/caddy-stable.list
    apt-get update -qq
    apt-get install -y -qq caddy >/dev/null
  fi
fi
info "$(caddy version)"

# --- Verzeichnisse, Config, Binary ---
log "aiployd"
STATE_DIR=/var/lib/aiploy
if plan "binary + config"; then
  mkdir -p "$STATE_DIR" /etc/aiploy "$PKI_DIR" /var/lib/aiploy/caddy /var/lib/aiploy/work /var/lib/aiploy/keys /var/lib/aiploy/logs
  # Install the offline CA (the preflight above already validated the files
  # and computed CA_CHANGED/INTER_CHANGED/CA_SWITCHED): directory 0755
  # root:root, root.crt/intermediate.crt 0644, intermediate.key 0640
  # root:caddy (0600 root with a loud warning when the caddy group is
  # missing — the later caddy readability check will abort in that case).
  if [ "$CA_OFFLINE" = 1 ]; then
    install -d -m 0755 -o root -g root "$PKI_DIR"
    install -m 0644 -o root -g root "$CA_ROOT_CERT" "$PKI_DIR/root.crt"
    install -m 0644 -o root -g root "$CA_INTER_CERT" "$PKI_DIR/intermediate.crt"
    if getent group caddy >/dev/null 2>&1; then
      install -m 0640 -o root -g caddy "$CA_INTER_KEY" "$PKI_DIR/intermediate.key"
      info "intermediate.key installed (0640 root:caddy)"
    else
      install -m 0600 -o root -g root "$CA_INTER_KEY" "$PKI_DIR/intermediate.key"
      echo "WARNING: the group caddy does not exist (yet) — intermediate.key installed as 0600 root; Caddy will not be able to read it until the group exists" >&2
    fi
    if [ "$CA_SWITCHED" = 1 ] && [ "$PREV_CA_MODE" != offline ]; then
      echo "WARNING: switching this installation to the offline root CA — every client (agents, browsers with the old root) must fetch the new root from http://ca.<domain>/root.crt" >&2
    fi
  fi
  if [ -n "$BINARY" ]; then
    install -m 0755 "$BINARY" /usr/local/bin/aiployd
  elif [ -n "$RELEASE_URL" ]; then
    ARCH=$(dpkg --print-architecture)
    aiploy_workdir
    if [ "$AIPLOY_SIGNED" = 1 ]; then
      # Signed path: the manifest vouches for the asset (listed + checksum).
      aiploy_fetch "aiployd-$ARCH" "$AIPLOY_WORK_DIR/aiployd-$ARCH"
    else
      # Legacy path: per-file checksum from the same untrusted channel.
      curl -fsSL "$RELEASE_URL/aiployd-$ARCH" -o "$AIPLOY_WORK_DIR/aiployd-$ARCH"
      # Checksum is mandatory: nothing is installed without it.
      curl -fsSL "$RELEASE_URL/aiployd-$ARCH.sha256" -o "$AIPLOY_WORK_DIR/aiployd-$ARCH.sha256" || die "checksum missing (aiployd-$ARCH.sha256) — installation aborted"
      (cd "$AIPLOY_WORK_DIR" && sha256sum -c "aiployd-$ARCH.sha256") || die "checksum mismatch — installation aborted"
    fi
    install -m 0755 "$AIPLOY_WORK_DIR/aiployd-$ARCH" /usr/local/bin/aiployd
    rm -f "$AIPLOY_WORK_DIR/aiployd-$ARCH"
  else
    die "--binary or --release is required (phase 1: test mode with a local binary)"
  fi
  HOST_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
  DNS_ADDR=""
  if [ "$DNS_MODE" = install ]; then DNS_ADDR="${HOST_IP}"; else DNS_ADDR=$(awk '/nameserver/{print $2; exit}' /etc/resolv.conf); fi
  # --dns-addr pins the resolver for the containers (config) and the firewall
  # DNS exception (AIPLOY_DNS_ADDR in firewall.env reads it from the config):
  # without it a re-run would recompute the value from /etc/resolv.conf.
  if [ -n "$DNS_ADDR_OPT" ]; then DNS_ADDR="$DNS_ADDR_OPT"; fi
  # aiploy-config-block-begin (extracted verbatim by the hermetic tests)
  # (b) capture the previous configuration BEFORE it is overwritten.
  OLD_CFG_FILE="$AIPLOY_WORK_DIR/previous-config.yaml"
  if [ -f /etc/aiploy/config.yaml ]; then
    aiploy_workdir
    cp /etc/aiploy/config.yaml "$OLD_CFG_FILE"
  fi
  cat > /etc/aiploy/config.yaml <<EOF
domain: ${DOMAIN}
listen: 127.0.0.1:8080
state_dir: ${STATE_DIR}
caddy_admin_socket: /run/caddy/admin.sock
caddy_config_path: ${STATE_DIR}/caddy/Caddyfile
ca_mode: ${CA_MODE_CFG}
ca_dir: ${CA_DIR_CFG}
pki_dir: ${PKI_DIR}
enroll_listen: 127.0.0.1:8081
dns_addr: ${DNS_ADDR}
exposure: ${EXPOSURE}
tls_mode: ${TLS_MODE}
acme_email: ${ACME_EMAIL}
backup_repo: ${RESTIC_REPO}
backup_passphrase_file: /etc/aiploy/restic-passphrase
EOF
  # Dashboard listener (phase D, spec 07 §8): 127.0.0.1:8082 on a fresh
  # installation; an existing value (including "" — dashboard switched off)
  # survives a re-run like the other carried keys. Settings in the database
  # are never touched by the installer.
  if [ -f "$OLD_CFG_FILE" ] && grep -q '^[[:space:]]*dashboard_listen:' "$OLD_CFG_FILE"; then
    DASH_LISTEN_CFG=$(aiploy_cfg_get dashboard_listen "$OLD_CFG_FILE")
    if [ -n "$DASH_LISTEN_CFG" ]; then
      echo "preserved from the existing configuration: dashboard_listen = $DASH_LISTEN_CFG"
    else
      echo "preserved from the existing configuration: dashboard_listen = (empty, dashboard switched off)"
    fi
  else
    DASH_LISTEN_CFG="127.0.0.1:8082"
  fi
  if [ -n "$DASH_LISTEN_CFG" ]; then
    printf 'dashboard_listen: %s\n' "$DASH_LISTEN_CFG" >> /etc/aiploy/config.yaml
  else
    printf 'dashboard_listen: ""\n' >> /etc/aiploy/config.yaml
  fi
  # mTLS keys only when a mode is known: an existing installation without a
  # configured mode keeps its previous (token-only) behavior unchanged.
  if [ -n "$RESOLVED_MTLS_MODE" ]; then
    printf 'mtls_mode: %s\n' "$RESOLVED_MTLS_MODE" >> /etc/aiploy/config.yaml
  fi
  # (b) Carry over configuration keys this run does not set, from the file as
  # it existed before the rewrite (captured above); explicit options win.
  # Keys the installer does not know are NOT preserved (documented in spec 05).
  if [ -n "$MTLS_ENROLL_CIDRS" ]; then
    printf 'mtls_enroll_cidrs: %s\n' "$MTLS_ENROLL_CIDRS" >> /etc/aiploy/config.yaml
  elif [ -f "$OLD_CFG_FILE" ]; then
    v=$(aiploy_cfg_get mtls_enroll_cidrs "$OLD_CFG_FILE")
    if [ -n "$v" ]; then
      printf 'mtls_enroll_cidrs: %s\n' "$v" >> /etc/aiploy/config.yaml
      MTLS_ENROLL_CIDRS="$v"
      echo "preserved from the existing configuration: mtls_enroll_cidrs = $v"
    fi
  fi
  cfg_ttl="$MTLS_CERT_TTL_HOURS"
  if [ -z "$cfg_ttl" ] && [ -f "$OLD_CFG_FILE" ]; then
    cfg_ttl=$(aiploy_cfg_get mtls_cert_ttl_hours "$OLD_CFG_FILE")
    if [ -n "$cfg_ttl" ]; then echo "preserved from the existing configuration: mtls_cert_ttl_hours = $cfg_ttl"; fi
  fi
  if [ -n "$cfg_ttl" ] || [ -n "$RESOLVED_MTLS_MODE" ]; then
    printf 'mtls_cert_ttl_hours: %s\n' "${cfg_ttl:-168}" >> /etc/aiploy/config.yaml
  fi
  if [ -f "$OLD_CFG_FILE" ]; then
    for cfg_key in volume_default_quota volume_quota_action volume_check_interval_sec github_api_url monitor_interval_sec monitor_fail_threshold monitor_auto_rollback monitor_webhook_url backup_restic_env_file; do
      if [ "$cfg_key" = backup_restic_env_file ] && [ -n "$RESTIC_ENV_FILE" ]; then continue; fi
      v=$(aiploy_cfg_get "$cfg_key" "$OLD_CFG_FILE")
      if [ -n "$v" ]; then
        printf '%s: %s\n' "$cfg_key" "$v" >> /etc/aiploy/config.yaml
        echo "preserved from the existing configuration: $cfg_key = $v"
      fi
    done
  fi
  if [ -n "$RESTIC_ENV_FILE" ]; then
    printf 'backup_restic_env_file: /etc/aiploy/restic.env\n' >> /etc/aiploy/config.yaml
  fi
  # allow_local_repos is a runtime setting (dashboard „Einstellungen", or
  # PUT /v1/settings — the database wins over the file). A re-run must not
  # silently switch a host back to false (found live on test-03: the
  # suite's local test repositories were refused after an upgrade run):
  # an explicit AIPLOY_ALLOW_LOCAL_REPOS wins, otherwise an existing true
  # is preserved.
  ALLOW_LOCAL_CFG="${AIPLOY_ALLOW_LOCAL_REPOS:-}"
  if [ -z "$ALLOW_LOCAL_CFG" ] && [ -f "$OLD_CFG_FILE" ]; then
    v=$(aiploy_cfg_get allow_local_repos "$OLD_CFG_FILE")
    if [ "$v" = true ]; then
      ALLOW_LOCAL_CFG=true
      echo "preserved from the existing configuration: allow_local_repos = true"
    fi
  fi
  printf 'allow_local_repos: %s\n' "${ALLOW_LOCAL_CFG:-false}" >> /etc/aiploy/config.yaml
  # (c) Consistency self-check on the RESULTING file: aiployd refuses to
  # start when mtls_mode is required with exposure public and no enrollment
  # CIDRs — abort here, before any service is restarted.
  eff_mode=$(aiploy_cfg_get mtls_mode /etc/aiploy/config.yaml)
  eff_exposure=$(aiploy_cfg_get exposure /etc/aiploy/config.yaml)
  eff_cidrs=$(aiploy_cfg_get mtls_enroll_cidrs /etc/aiploy/config.yaml)
  if [ "$eff_mode" = required ] && [ "$eff_exposure" = public ] && [ -z "$eff_cidrs" ]; then
    die "the resulting configuration is invalid: mtls_mode required + exposure public without mtls_enroll_cidrs (aiployd would refuse to start) — pass --mtls-enroll-cidrs CIDRS (nothing was restarted)"
  fi
  # aiploy-config-block-end
  # Credentials of a remote restic repository: root-only, never sourced.
  if [ -n "$RESTIC_ENV_FILE" ]; then
    if [ "$RESTIC_ENV_FILE" != "/etc/aiploy/restic.env" ]; then
      install -m 0600 -o root -g root "$RESTIC_ENV_FILE" /etc/aiploy/restic.env \
        || die "cannot install the restic env file $RESTIC_ENV_FILE"
    fi
    chown root:root /etc/aiploy/restic.env
    chmod 0600 /etc/aiploy/restic.env
  fi
  # Generate the restic passphrase (if missing) and initialize the repository
  if [ ! -f /etc/aiploy/restic-passphrase ]; then
    (umask 077; openssl rand -hex 32 > /etc/aiploy/restic-passphrase)
  fi
  RESTIC_ENV_VARS=()
  if [ -n "$RESTIC_ENV_FILE" ]; then
    restic_lineno=0
    while IFS= read -r line || [ -n "$line" ]; do
      restic_lineno=$((restic_lineno + 1))
      line="${line%$'\r'}"
      if [ -z "${line//[[:space:]]/}" ]; then continue; fi
      case "$line" in '#'*) continue ;; esac
      case "$line" in
        *=*) ;;
        *) die "restic env file /etc/aiploy/restic.env line $restic_lineno: malformed entry (expected KEY=VALUE)" ;;
      esac
      # Same rules as the aiployd parser: no empty key, no whitespace in the key
      # (this also rejects an "export " prefix).
      case "${line%%=*}" in
        ''|*[[:space:]]*) die "restic env file /etc/aiploy/restic.env line $restic_lineno: malformed key" ;;
      esac
      RESTIC_ENV_VARS+=("$line")
    done < /etc/aiploy/restic.env
  fi
  # Only a local repository is a directory; a remote URL is created by restic.
  if ! is_remote_repo "$RESTIC_REPO"; then
    mkdir -p "$RESTIC_REPO"
  fi
  # restic_run runs restic with the repository, the passphrase file and the
  # credentials of the env file. The variables are exported in a subshell and
  # never passed as arguments — credentials must not appear in the process list.
  restic_run() {
    (
      for restic_kv in ${RESTIC_ENV_VARS[@]+"${RESTIC_ENV_VARS[@]}"}; do
        if ! export "$restic_kv"; then
          printf 'restic env file /etc/aiploy/restic.env: invalid variable name: %s\n' "${restic_kv%%=*}" >&2
          exit 1
        fi
      done
      export RESTIC_REPOSITORY="$RESTIC_REPO" RESTIC_PASSWORD_FILE=/etc/aiploy/restic-passphrase
      exec "$@"
    )
  }
  # restic_output prints the last lines of a restic log. Lines that contain a
  # value of the env file are dropped (restic does not print credentials, but a
  # backend error could echo one).
  restic_output() {
    local restic_log="$1"
    [ -s "$restic_log" ] || return 0
    if [ ${#RESTIC_ENV_VARS[@]} -gt 0 ]; then
      tail -n 20 "$restic_log" \
        | grep -v -F -f <(printf '%s\n' "${RESTIC_ENV_VARS[@]}" | sed 's/^[^=]*=//' | grep -v '^$') || true
    else
      tail -n 20 "$restic_log"
    fi
  }
  # A silent failure here means all backups are broken — so it must abort.
  # The restic output is kept and shown if both calls fail (wrong passphrase,
  # unreachable host, missing ssh, ...).
  RESTIC_LOG_SNAP=$(mktemp /tmp/aiploy-restic-snapshots.XXXXXX)
  RESTIC_LOG_INIT=$(mktemp /tmp/aiploy-restic-init.XXXXXX)
  if ! restic_run restic snapshots >"$RESTIC_LOG_SNAP" 2>&1; then
    if ! restic_run restic init >"$RESTIC_LOG_INIT" 2>&1; then
      echo "--- restic snapshots ---" >&2
      restic_output "$RESTIC_LOG_SNAP" >&2
      echo "--- restic init ---" >&2
      restic_output "$RESTIC_LOG_INIT" >&2
      rm -f "$RESTIC_LOG_SNAP" "$RESTIC_LOG_INIT"
      die "restic repository '$RESTIC_REPO' could not be initialized (restic snapshots and restic init both failed)"
    fi
  fi
  rm -f "$RESTIC_LOG_SNAP" "$RESTIC_LOG_INIT"
  cat > /etc/systemd/system/aiployd.service <<'UNIT'
[Unit]
Description=ai-ploy Steuerung (aiployd)
After=docker.service caddy.service network.target
Wants=docker.service caddy.service

[Service]
Type=simple
ExecStart=/usr/local/bin/aiployd --config /etc/aiploy/config.yaml
Restart=on-failure
RestartSec=3
SupplementaryGroups=docker
Environment=HOME=/var/lib/aiploy/home
ExecStartPre=/usr/bin/mkdir -p /var/lib/aiploy/home/.docker
NoNewPrivileges=true
ProtectSystem=full
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT
  mkdir -p /etc/systemd/system/caddy.service.d
  cat > /etc/systemd/system/caddy.service.d/aiploy.conf <<'DROPIN'
[Service]
RuntimeDirectory=caddy
RuntimeDirectoryMode=0755
ExecStart=
ExecStart=/usr/bin/caddy run --environ --config /var/lib/aiploy/caddy/Caddyfile
ExecReload=
ExecReload=/usr/bin/caddy reload --config /var/lib/aiploy/caddy/Caddyfile --force
DROPIN
fi

# --- Firewall (Container-Netzregeln) ---
# Files come from the repo directory or (curl|bash mode) from the release.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo .)"
FW_SH=""; FW_SERVICE=""; FW_TIMER=""
if [ -f "$SCRIPT_DIR/firewall.sh" ]; then
  FW_SH="$SCRIPT_DIR/firewall.sh"; FW_SERVICE="$SCRIPT_DIR/aiploy-firewall.service"; FW_TIMER="$SCRIPT_DIR/aiploy-firewall.timer"
elif [ -n "$RELEASE_URL" ] && [ "$AIPLOY_SIGNED" = 1 ]; then
  aiploy_workdir
  mkdir -p "$AIPLOY_WORK_DIR/fw"
  aiploy_fetch firewall.sh "$AIPLOY_WORK_DIR/fw/firewall.sh"
  aiploy_fetch aiploy-firewall.service "$AIPLOY_WORK_DIR/fw/aiploy-firewall.service"
  aiploy_fetch aiploy-firewall.timer "$AIPLOY_WORK_DIR/fw/aiploy-firewall.timer"
  FW_SH="$AIPLOY_WORK_DIR/fw/firewall.sh"
  FW_SERVICE="$AIPLOY_WORK_DIR/fw/aiploy-firewall.service"
  FW_TIMER="$AIPLOY_WORK_DIR/fw/aiploy-firewall.timer"
elif [ -n "$RELEASE_URL" ]; then
  aiploy_workdir
  mkdir -p "$AIPLOY_WORK_DIR/fw"
  curl -fsSL "$RELEASE_URL/firewall.sh" -o "$AIPLOY_WORK_DIR/fw/firewall.sh" \
    && curl -fsSL "$RELEASE_URL/aiploy-firewall.service" -o "$AIPLOY_WORK_DIR/fw/aiploy-firewall.service" \
    && curl -fsSL "$RELEASE_URL/aiploy-firewall.timer" -o "$AIPLOY_WORK_DIR/fw/aiploy-firewall.timer" \
    && { FW_SH="$AIPLOY_WORK_DIR/fw/firewall.sh"; FW_SERVICE="$AIPLOY_WORK_DIR/fw/aiploy-firewall.service"; FW_TIMER="$AIPLOY_WORK_DIR/fw/aiploy-firewall.timer"; }
fi
if [ -n "$FW_SH" ]; then
  if plan "firewall units"; then
    install -m 0755 "$FW_SH" /etc/aiploy/firewall.sh
    install -m 0644 "$FW_SERVICE" /etc/systemd/system/aiploy-firewall.service 2>/dev/null || true
    install -m 0644 "$FW_TIMER" /etc/systemd/system/aiploy-firewall.timer 2>/dev/null || true
    # Copy dns_addr into the firewall env
    DNS_NOW=$(awk -F': ' '/^dns_addr:/{print $2}' /etc/aiploy/config.yaml 2>/dev/null || true)
    [ -n "$DNS_NOW" ] && printf 'AIPLOY_DNS_ADDR=%s\n' "$DNS_NOW" > /etc/aiploy/firewall.env
    systemctl daemon-reload
    # The unit is RemainAfterExit=yes: enable --now alone would not apply a
    # changed script on a re-run, so every run restarts the service.
    systemctl enable aiploy-firewall.service aiploy-firewall.timer >/dev/null 2>&1 || true
    systemctl restart aiploy-firewall.service 2>/dev/null || true
  fi
else
  info "firewall.sh found neither next to the script nor in the release — firewall rules are skipped (catch up for production)"
fi

# --- Off-host state backup (feature A7) ---
# Only with --offhost-target; without it nothing of the state backup is
# installed or enabled and an existing configuration stays untouched.
if [ -n "$OFFHOST_TARGET" ]; then
  log "Off-host state backup"
  BK_SH=""; BK_SERVICE=""; BK_TIMER=""
  if [ -f "$SCRIPT_DIR/aiploy-state-backup.sh" ]; then
    BK_SH="$SCRIPT_DIR/aiploy-state-backup.sh"; BK_SERVICE="$SCRIPT_DIR/aiploy-state-backup.service"; BK_TIMER="$SCRIPT_DIR/aiploy-state-backup.timer"
  elif [ -n "$RELEASE_URL" ] && [ "$AIPLOY_SIGNED" = 1 ]; then
    aiploy_workdir
    mkdir -p "$AIPLOY_WORK_DIR/bk"
    aiploy_fetch aiploy-state-backup.sh "$AIPLOY_WORK_DIR/bk/aiploy-state-backup.sh"
    aiploy_fetch aiploy-state-backup.service "$AIPLOY_WORK_DIR/bk/aiploy-state-backup.service"
    aiploy_fetch aiploy-state-backup.timer "$AIPLOY_WORK_DIR/bk/aiploy-state-backup.timer"
    BK_SH="$AIPLOY_WORK_DIR/bk/aiploy-state-backup.sh"
    BK_SERVICE="$AIPLOY_WORK_DIR/bk/aiploy-state-backup.service"
    BK_TIMER="$AIPLOY_WORK_DIR/bk/aiploy-state-backup.timer"
  elif [ -n "$RELEASE_URL" ]; then
    aiploy_workdir
    mkdir -p "$AIPLOY_WORK_DIR/bk"
    curl -fsSL "$RELEASE_URL/aiploy-state-backup.sh" -o "$AIPLOY_WORK_DIR/bk/aiploy-state-backup.sh" \
      && curl -fsSL "$RELEASE_URL/aiploy-state-backup.service" -o "$AIPLOY_WORK_DIR/bk/aiploy-state-backup.service" \
      && curl -fsSL "$RELEASE_URL/aiploy-state-backup.timer" -o "$AIPLOY_WORK_DIR/bk/aiploy-state-backup.timer" \
      && { BK_SH="$AIPLOY_WORK_DIR/bk/aiploy-state-backup.sh"; BK_SERVICE="$AIPLOY_WORK_DIR/bk/aiploy-state-backup.service"; BK_TIMER="$AIPLOY_WORK_DIR/bk/aiploy-state-backup.timer"; }
  fi
  # The operator asked for off-host backups — missing files are an error.
  [ -n "$BK_SH" ] || die "aiploy-state-backup.sh found neither next to the script nor in the release — installation aborted"
  if plan "off-host state backup"; then
    apt-get install -y -qq rsync >/dev/null
    mkdir -p /etc/aiploy
    (umask 077; printf 'AIPLOY_OFFHOST_TARGET=%s\n' "$OFFHOST_TARGET" > /etc/aiploy/offhost-backup.env)
    if [ -n "$OFFHOST_SSH_KEY" ]; then
      printf 'AIPLOY_OFFHOST_SSH_KEY=%s\n' "$OFFHOST_SSH_KEY" >> /etc/aiploy/offhost-backup.env
    fi
    chmod 0600 /etc/aiploy/offhost-backup.env
    install -m 0755 "$BK_SH" /etc/aiploy/aiploy-state-backup.sh
    install -m 0644 "$BK_SERVICE" /etc/systemd/system/aiploy-state-backup.service
    install -m 0644 "$BK_TIMER" /etc/systemd/system/aiploy-state-backup.timer
    systemctl daemon-reload
    systemctl enable --now aiploy-state-backup.timer
  fi
else
  info "no --offhost-target: the state backup stays on this host"
fi

# --- DNS mode install (phase 1 basis; details in spec 05) ---
if [ "$DNS_MODE" = install ]; then
  log "dnsmasq (install mode)"
  if plan "dnsmasq"; then
    apt-get install -y -qq dnsmasq >/dev/null
    HOST_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
    UPSTREAM=$(awk '/nameserver/{print $2; exit}' /etc/resolv.conf)
    cat > /etc/dnsmasq.d/aiploy.conf <<EOF
address=/${DOMAIN}/${HOST_IP}
address=/dev.${DOMAIN}/${HOST_IP}
address=/prev.${DOMAIN}/${HOST_IP}
address=/beta.${DOMAIN}/${HOST_IP}
server=${UPSTREAM}
local-service
EOF
    # Stub-Listener auf 127.0.0.53:53 abschalten (Debian + Ubuntu), sonst Konflikt mit dnsmasq.
    mkdir -p /etc/systemd/resolved.conf.d
    printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/aiploy-no-stub.conf
    systemctl restart systemd-resolved || true
    systemctl enable dnsmasq >/dev/null 2>&1 || true
    # Restart, not enable --now: the package may already run dnsmasq with the
    # previous (empty) configuration, and --now would leave it in place.
    systemctl restart dnsmasq || true
  fi
else
  info "DNS mode external: records for the router/external DNS:"
  HOST_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
  cat <<EOF
   ca.${DOMAIN}            A ${HOST_IP}
   api.${DOMAIN}           A ${HOST_IP}
   enroll.${DOMAIN}        A ${HOST_IP}
   *.${DOMAIN}             A ${HOST_IP}
   *.dev.${DOMAIN}         A ${HOST_IP}
   *.prev.${DOMAIN}        A ${HOST_IP}
   *.beta.${DOMAIN}        A ${HOST_IP}
EOF
fi

# --- Starting services ---
log "Starting services"
if [ "$DRY" = 1 ] && [ "$CA_OFFLINE" = 1 ] && [ "$CA_CHANGED" = 1 ]; then
  handover_extra=""
  if [ "$CA_SWITCHED" = 1 ] && [ "$PREV_CA_MODE" != offline ]; then
    handover_extra=" + remove stale managed CA dir (old root key)"
  fi
  printf '[dry-run] after aiployd reload — Caddy CA handover: stop caddy -> clear leaf cache%s -> start caddy -> openssl s_client chain self-test against the installed root\n' "$handover_extra"
fi
if plan "systemd: caddy + aiployd"; then
  mkdir -p /var/lib/aiploy/caddy
  # mTLS preflight (fail-closed, before Caddy is touched): Caddy must reach
  # the state and PKI directories, and in offline mode the intermediate key.
  if [ -n "$RESOLVED_MTLS_MODE" ] && [ "$RESOLVED_MTLS_MODE" != off ]; then
    aiploy_check_traversable /var/lib/aiploy
    aiploy_check_traversable "$PKI_DIR"
    if [ "$CA_OFFLINE_EFF" = 1 ]; then
      aiploy_check_readable "$CA_DIR_CFG/intermediate.key"
    fi
  fi
  if [ "$CA_OFFLINE_EFF" = 1 ]; then
    aiploy_check_readable "$CA_DIR_CFG/root.crt"
    aiploy_check_readable "$CA_DIR_CFG/intermediate.crt"
    aiploy_check_readable "$CA_DIR_CFG/intermediate.key"
  fi
  if [ ! -f /var/lib/aiploy/caddy/Caddyfile ]; then
    # The admin address must be byte-identical to the one aiployd renders
    # ("admin unix//" + /run/caddy/admin.sock, three slashes). Caddy
    # compares the address strings: a different spelling makes it start a
    # "new" admin endpoint on the same socket file and then stop the
    # "previous" one, which unlinks that file — the admin socket is gone
    # until Caddy is restarted (found on the fresh test-04 installation,
    # phase D: managed CA, no CA handover restart).
    cat > /var/lib/aiploy/caddy/Caddyfile <<EOF
{
	admin unix///run/caddy/admin.sock
	skip_install_trust
	local_certs
	pki {
		ca local {
			name "ai-ploy Local Authority"
		}
	}
}
EOF
  fi
  # The Caddyfile must be readable by the caddy user (aiployd rewrites it later with group caddy).
  chgrp caddy /var/lib/aiploy/caddy/Caddyfile 2>/dev/null || chmod 644 /var/lib/aiploy/caddy/Caddyfile
  systemctl daemon-reload
  systemctl enable caddy >/dev/null 2>&1 || true
  # Restart, not enable --now: the Debian package starts Caddy itself with
  # /etc/caddy/Caddyfile during installation, and enable --now would leave
  # that process (no admin socket, no platform config) running. A restart
  # picks up the drop-in and our Caddyfile. The CA handover below still runs
  # after aiployd's first reload and clears any leaves issued meanwhile.
  systemctl restart caddy
  for _ in $(seq 1 75); do [ -S /run/caddy/admin.sock ] && break; sleep 0.2; done
  # No Caddy restart here on purpose: Caddy still runs the old configuration
  # at this point, so a restart (or a leaf-cache clearing alone) would make
  # it issue leaves from the old CA again, and Caddy keeps cached leaves
  # across aiployd's reload (spike S-C1-d). The handover happens below, AFTER
  # aiployd has started and loaded the new Caddyfile.
  systemctl enable aiployd
  systemctl restart aiployd
  for _ in $(seq 1 150); do curl -fsS -o /dev/null http://127.0.0.1:8080/v1/ping 2>/dev/null && break; sleep 0.2; done
  curl -fsS http://127.0.0.1:8080/v1/ping >/dev/null || die "aiployd does not answer on /v1/ping (see journalctl -u aiployd)"
  # --- Caddy CA handover (offline CA installed or intermediate changed) ---
  # aiployd has answered /v1/ping, so its first reload has loaded the new
  # Caddyfile. Only now: stop Caddy, clear the cached leaves (they chain to
  # the old CA and survive a reload), drop the stale managed CA (it holds the
  # old root key) on a managed->offline switch, and start Caddy again.
  if [ "$CA_OFFLINE" = 1 ] && [ "$CA_CHANGED" = 1 ]; then
    log "Caddy CA handover"
    systemctl stop caddy
    rm -rf /var/lib/caddy/.local/share/caddy/certificates/local
    info "cleared the Caddy leaf cache (/var/lib/caddy/.local/share/caddy/certificates/local)"
    if [ "$CA_SWITCHED" = 1 ] && [ "$PREV_CA_MODE" != offline ]; then
      rm -rf /var/lib/caddy/.local/share/caddy/pki/authorities/local
      info "removed the stale managed CA directory (it holds the old root key): /var/lib/caddy/.local/share/caddy/pki/authorities/local"
    fi
    systemctl start caddy
    # Chain self-test: what Caddy serves must verify against the installed
    # offline root AND be issued by the installed intermediate (after a
    # rotation the old intermediate chains to the same root, so "verifies"
    # alone would not prove the rotation took effect). The check uses
    # ca.<domain>: the API host requires a client certificate when mTLS is
    # enabled and would reject the probe handshake. Caddy issues a leaf
    # asynchronously on the first handshake (phase 0, pitfall 3), so the
    # probe is retried.
    CHAIN_OK=""; STALE=""; LEAF_ISSUER=""; INT_SUBJECT=$(openssl x509 -in "$PKI_DIR/intermediate.crt" -noout -subject | sed 's/^subject=//')
    for _ in $(seq 1 30); do
      # The first handshakes after the restart fail while Caddy issues the
      # leaf (TLS internal error); openssl then exits non-zero, which must
      # not abort the installer (set -e).
      OUT=$(openssl s_client -connect 127.0.0.1:443 -servername "ca.${DOMAIN}" -CAfile "$PKI_DIR/root.crt" -verify_return_error </dev/null 2>/dev/null) || OUT=""
      if printf '%s\n' "$OUT" | grep -qE 'Verification: OK|Verify return code: 0 \(ok\)'; then
        LEAF_ISSUER=$(printf '%s\n' "$OUT" | openssl x509 -noout -issuer 2>/dev/null | sed 's/^issuer=//') || LEAF_ISSUER=""
        if [ "$LEAF_ISSUER" = "$INT_SUBJECT" ]; then CHAIN_OK=1; else STALE=1; fi
        break
      fi
      sleep 1
    done
    if [ "$CHAIN_OK" != 1 ]; then
      if [ "$STALE" = 1 ]; then
        die "the served leaves are still issued by '$LEAF_ISSUER' instead of the installed intermediate '$INT_SUBJECT' — the leaf cache survived the handover. Installation aborted.
  Hand fix:
    systemctl stop caddy
    rm -rf /var/lib/caddy/.local/share/caddy/certificates/local
    systemctl start caddy
  then re-check:
    openssl s_client -connect 127.0.0.1:443 -servername ca.${DOMAIN} -CAfile $PKI_DIR/root.crt -verify_return_error </dev/null"
      fi
      die "the served certificate chain does not verify against the installed offline root ($PKI_DIR/root.crt) — installation aborted.
  Hand fix:
    systemctl stop caddy
    rm -rf /var/lib/caddy/.local/share/caddy/certificates/local
    rm -rf /var/lib/caddy/.local/share/caddy/pki/authorities/local
    systemctl start caddy
  then re-check:
    openssl s_client -connect 127.0.0.1:443 -servername ca.${DOMAIN} -CAfile $PKI_DIR/root.crt -verify_return_error </dev/null
  (see journalctl -u caddy -u aiployd when it still fails)"
    fi
    info "served chain verifies against the installed offline root and is issued by the installed intermediate (openssl s_client on ca.${DOMAIN}: Verification: OK)"
  fi
  # mTLS self-test: with required, a request without a client certificate
  # must fail at the TLS layer. It runs with --cacert <installed root>, so a
  # certificate VERIFICATION problem (curl 60) is an error, not the expected
  # client-certificate rejection (curl 35/56, TLS alert).
  if [ "$RESOLVED_MTLS_MODE" = required ]; then
    MTLS_ROOT="$CA_DIR_CFG/root.crt"
    if [ -f "$MTLS_ROOT" ]; then
      MTLS_ERR=$(curl -fsS --max-time 10 --cacert "$MTLS_ROOT" --resolve "api.${DOMAIN}:443:127.0.0.1" "https://api.${DOMAIN}/v1/ping" 2>&1 >/dev/null) && MTLS_RC=0 || MTLS_RC=$?
      if [ "$MTLS_RC" = 0 ]; then
        echo "================================================================================" >&2
        echo "WARNING: https://api.${DOMAIN}/v1/ping answered WITHOUT a client certificate although mtls_mode is required." >&2
        echo "  mtls is NOT effective. Check the Caddyfile client_auth block and whether Caddy reloaded (journalctl -u caddy -u aiployd)." >&2
        echo "================================================================================" >&2
      elif [ "$MTLS_RC" = 60 ]; then
        die "mTLS self-test: the server certificate could not be VERIFIED against the installed root (curl 60: ${MTLS_ERR}) — that is a CA problem, not the expected client-certificate rejection. Re-run the Caddy CA handover (docs/runbook.md, 'Offline root CA') and re-install."
      elif [ "$MTLS_RC" = 35 ] || [ "$MTLS_RC" = 56 ]; then
        info "mTLS self-test: a request without a client certificate is rejected at TLS (required is effective)"
      else
        echo "WARNING: mTLS self-test inconclusive (curl $MTLS_RC: ${MTLS_ERR}) — check by hand: 'curl -v --cacert $MTLS_ROOT https://api.${DOMAIN}/v1/ping' must fail with a TLS certificate-required alert, not a verification error." >&2
      fi
    else
      info "mTLS self-test skipped: root certificate not found at $MTLS_ROOT"
    fi
  fi
fi

# The admin socket must exist after aiployd's first reload: Caddy unlinks
# it when the admin address of the loaded configuration differs from the
# one it was started with (see the bootstrap Caddyfile above). Without the
# socket every later route change fails to load.
if [ "$UNINSTALL" = 0 ] && [ "$VERIFY_ONLY" = 0 ] && [ "$DRY" = 0 ]; then
  for _ in $(seq 1 50); do [ -S /run/caddy/admin.sock ] && break; sleep 0.2; done
  if [ ! -S /run/caddy/admin.sock ]; then
    die "the Caddy admin socket /run/caddy/admin.sock does not exist after aiployd's first reload — later proxy reloads would fail. Restart Caddy (systemctl restart caddy) and re-run the installer; see journalctl -u caddy -u aiployd."
  fi
fi

# --- Dashboard account (phase D, spec 07 §8/§9) ---
# The operator commands open the store like the daemon (short transactions
# under WAL), so they run while aiployd is up. The password was checked
# right after option parsing; it is never an argument value here (only the
# file path is) and appears in no output.
DASH_RESET_CODE="" DASH_RESET_EXPIRES=""
if [ -n "$OPERATOR_USER" ] || [ "$DASHBOARD_RESET" = 1 ]; then
  log "Dashboard"
  if [ -n "$OPERATOR_USER" ]; then
    if plan "dashboard account: aiployd operator set"; then
      if SET_OUT=$(/usr/local/bin/aiployd operator set --user "$OPERATOR_USER" --password-file "$OPERATOR_PASSWORD_FILE" 2>&1); then
        info "dashboard account '$OPERATOR_USER' set (all sessions revoked)"
      else
        die "aiployd operator set failed: $SET_OUT"
      fi
    fi
  fi
  if [ "$DASHBOARD_RESET" = 1 ]; then
    if plan "dashboard reset: revoke all sessions, mint a new setup code"; then
      if RESET_RS_OUT=$(/usr/local/bin/aiployd operator revoke-sessions 2>&1); then
        info "all dashboard sessions revoked"
      else
        die "aiployd operator revoke-sessions failed: $RESET_RS_OUT"
      fi
      if RESET_CODE_OUT=$(/usr/local/bin/aiployd operator setup-code 2>&1); then
        DASH_RESET_CODE=$(printf '%s\n' "$RESET_CODE_OUT" | head -n 1)
        DASH_RESET_EXPIRES=$(printf '%s\n' "$RESET_CODE_OUT" | sed -n '2s/^expires //p')
        info "a new setup code was minted (printed below)"
      else
        die "aiployd operator setup-code failed: $RESET_CODE_OUT"
      fi
    fi
  fi
fi

log "Result"
BOOTSTRAP="$STATE_DIR/bootstrap-tokens.txt"
if [ -f "$BOOTSTRAP" ]; then
  echo "Bootstrap tokens (view once, then store safely):"
  cat "$BOOTSTRAP"
fi
CA_DIR=/var/lib/caddy/.local/share/caddy/pki/authorities/local
if [ "$CA_OFFLINE_EFF" = 1 ] && [ -f "$CA_DIR_CFG/root.crt" ]; then
  # The effective offline root (installed this run or kept from the existing
  # configuration) — printed only after the chain self-test has passed.
  FP=$(openssl x509 -in "$CA_DIR_CFG/root.crt" -noout -fingerprint -sha256 | sed 's/.*=//')
  echo "CA fingerprint (SHA-256): $FP"
  echo "Root-CA: http://ca.${DOMAIN}/root.crt (PEM; offline root: $CA_DIR_CFG/root.crt, intermediate $CA_DIR_CFG/intermediate.crt)"
elif [ -f "$CA_DIR/root.crt" ]; then
  FP=$(openssl x509 -in "$CA_DIR/root.crt" -noout -fingerprint -sha256 | sed 's/.*=//')
  echo "CA fingerprint (SHA-256): $FP"
  echo "Root-CA: http://ca.${DOMAIN}/root.crt (PEM — aiploy, Agent-Installer, Anbinden)"
fi
# The same root as DER: the form iOS, iPadOS, Android and Windows install
# (a PEM file named .crt is refused there with "ungültiges Profil").
echo "Root-CA (DER, zum Installieren auf iOS/iPadOS/Android/Windows): http://ca.${DOMAIN}/root.cer"
echo "API: https://api.${DOMAIN}/v1"
echo "Agent installer:"
echo "  curl -fsSL <release>/install-agent.sh | bash -s -- --api https://api.${DOMAIN} --ca-fingerprint sha256:${FP:-} --token-file <(ausgabe oben: agent-Zeile)"
# --- Browser-Einrichtung (ohne Kommandos) ------------------------------------
# The platform issues the operator's browser certificate itself (PKCS#12
# download) and the first device enrolls over https://enroll.<domain>/ with a
# one-time token. The installer mints that token here over the loopback API
# with the bootstrap operator token; when the call fails the operator gets the
# hint to mint it on the dashboard page „Token & mTLS" instead — the
# installation never aborts for it. With mtls off/optional only steps 1 and 3
# are printed (a browser certificate is not needed there).
if [ "$DRY" = 0 ]; then
  BROWSER_TOKEN=$(awk '/^operator:/{print $2; exit}' "$BOOTSTRAP" 2>/dev/null) || true
  BROWSER_LISTEN=$(aiploy_cfg_get listen /etc/aiploy/config.yaml 2>/dev/null) || true
  BROWSER_LISTEN=${BROWSER_LISTEN:-127.0.0.1:8080}
  BROWSER_ENROLL_TOKEN="" BROWSER_ENROLL_EXPIRES=""
  case "$RESOLVED_MTLS_MODE" in
    required)
      if [ -n "$BROWSER_TOKEN" ]; then
        BROWSER_OUT=$(curl -sS --max-time 10 -X POST \
          -H "Authorization: Bearer $BROWSER_TOKEN" -H 'Content-Type: application/json' \
          -d '{"ttl_minutes": 1440}' "http://${BROWSER_LISTEN}/v1/mtls/browser-enroll-tokens" 2>/dev/null) || BROWSER_OUT=""
        if [ -n "$BROWSER_OUT" ]; then
          BROWSER_ENROLL_TOKEN=$(printf '%s' "$BROWSER_OUT" | jq -r '.token // empty' 2>/dev/null) || BROWSER_ENROLL_TOKEN=""
          BROWSER_ENROLL_EXPIRES=$(printf '%s' "$BROWSER_OUT" | jq -r '.expires_at // empty' 2>/dev/null) || BROWSER_ENROLL_EXPIRES=""
          case "$BROWSER_ENROLL_TOKEN" in enr_*) ;; *) BROWSER_ENROLL_TOKEN="" ;; esac
        fi
      fi
      ;;
  esac
  echo
  echo "Browser-Einrichtung (ohne Kommandos):"
  echo "  1. Wurzel installieren: http://ca.${DOMAIN}/root.cer (auf dem Gerät importieren; Fingerabdruck siehe oben vergleichen)"
  if [ "$RESOLVED_MTLS_MODE" = required ]; then
    echo "  2. Browser-Zertifikat: https://enroll.${DOMAIN}/"
    if [ -n "$BROWSER_ENROLL_TOKEN" ]; then
      echo "     Einrichtungs-Token (einmalig, 24 h): $BROWSER_ENROLL_TOKEN"
      if [ -n "$BROWSER_ENROLL_EXPIRES" ]; then echo "     gültig bis: $BROWSER_ENROLL_EXPIRES"; fi
    else
      echo "     Einrichtungs-Token konnte hier nicht ausgestellt werden — im Dashboard unter „Token & mTLS“ den Knopf „Einrichtungs-Token für die Ersteinrichtung ausstellen“ benutzen."
    fi
  else
    echo "  (mTLS ist ${RESOLVED_MTLS_MODE:-nicht eingerichtet}: ein Browser-Zertifikat ist nicht nötig — es lässt sich jederzeit im Dashboard unter „Token & mTLS“ ausstellen.)"
  fi
  echo "  3. Dashboard: https://ai-ploy.${DOMAIN}/ (falls unten ein Setup-Code gedruckt ist: damit anmelden)"
fi

# --- Agent machines (not the operator's browser) --------------------------------
# The browser needs no command (block above). An agent machine still needs
# its own certificate bound to its agent token: a one-time enrollment token
# (dashboard „Token & mTLS" or the loopback call below) and the agent
# installer with --enroll-token-file.
if [ "$DRY" = 0 ] && [ -n "$RESOLVED_MTLS_MODE" ] && [ "$RESOLVED_MTLS_MODE" != off ]; then
  echo
  echo "Agent-Maschinen (mTLS $RESOLVED_MTLS_MODE): Enrollment-Token auf dieser Host oder im Dashboard ausstellen, dann den Agent-Installer mit --enroll-token-file:"
  echo "  curl -sS -X POST http://${BROWSER_LISTEN:-127.0.0.1:8080}/v1/mtls/enroll-tokens -H \"Authorization: Bearer <operator token>\" -H 'Content-Type: application/json' -d '{\"token_id\":\"tok_...\",\"label\":\"<machine>\"}'"
  echo "  DNS record: enroll.${DOMAIN} A $(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
fi

# Settings the database overrides (phase D, spec 07 §9): printed read-only
# after a re-run. A failure here is reported, never an abort of the
# installation.
if [ "$DRY" = 0 ] && [ "$AIPLOY_EXISTING" = 1 ]; then
  echo
  echo "Settings the database overrides (aiployd settings show, read-only):"
  if SHOW_OUT=$(/usr/local/bin/aiployd settings show 2>&1); then
    printf '%s\n' "$SHOW_OUT"
  else
    echo "settings show failed (the installation continues): $(printf '%s' "$SHOW_OUT" | head -n 2)"
  fi
fi

# --- Dashboard and host line (phase D, spec 07 §8) --------------------------
# Printed only on a real run: the setup code and the host line are secrets.
if [ "$DRY" = 0 ]; then
  # Does a dashboard account exist? Read from GET /v1/health (spec 07
  # §4.9, field dashboard.account) with the operator bootstrap token. When
  # the answer cannot be obtained it is said so — no code is minted blindly.
  DASH_OPER_TOKEN=""
  if [ -f "$BOOTSTRAP" ]; then
    DASH_OPER_TOKEN=$(awk '/^operator:/{print $2; exit}' "$BOOTSTRAP" 2>/dev/null) || true
  fi
  DASH_LISTEN_NOW=$(aiploy_cfg_get listen /etc/aiploy/config.yaml 2>/dev/null) || true
  DASH_LISTEN_NOW=${DASH_LISTEN_NOW:-127.0.0.1:8080}
  DASH_ACCOUNT=""
  if [ -n "$DASH_OPER_TOKEN" ]; then
    DASH_HEALTH=$(curl -sS --max-time 10 -H "Authorization: Bearer $DASH_OPER_TOKEN" "http://${DASH_LISTEN_NOW}/v1/health" 2>/dev/null || true)
    if [ -n "$DASH_HEALTH" ]; then
      DASH_ACCOUNT=$(printf '%s' "$DASH_HEALTH" | jq -r '.dashboard.account | if . == null then "" else tostring end' 2>/dev/null || true)
    fi
  fi
  echo
  echo "Dashboard: https://ai-ploy.${DOMAIN}"
  if [ -n "$DASH_RESET_CODE" ]; then
    echo "Password reset: all dashboard sessions were revoked. New setup code (valid for 24 h, shown once, stored hashed only):"
    echo "  $DASH_RESET_CODE"
    if [ -n "$DASH_RESET_EXPIRES" ]; then echo "  expires: $DASH_RESET_EXPIRES (UTC)"; fi
  elif [ "$DASH_ACCOUNT" = "true" ]; then
    echo "A dashboard account exists — no setup code is printed (forgotten password: re-run with --dashboard-reset)."
  elif [ "$DASH_ACCOUNT" = "false" ]; then
    SETUP_CODE="" SETUP_EXPIRES="" SETUP_OUT=""
    if SETUP_OUT=$(/usr/local/bin/aiployd operator setup-code 2>&1); then
      SETUP_CODE=$(printf '%s\n' "$SETUP_OUT" | head -n 1)
      SETUP_EXPIRES=$(printf '%s\n' "$SETUP_OUT" | sed -n '2s/^expires //p')
    fi
    if [ -n "$SETUP_CODE" ]; then
      echo "No dashboard account exists yet — first login with this one-time setup code (valid for 24 h, shown once, stored hashed only):"
      echo "  $SETUP_CODE"
      if [ -n "$SETUP_EXPIRES" ]; then echo "  expires: $SETUP_EXPIRES (UTC)"; fi
    else
      echo "No dashboard account exists yet, but the setup code could not be minted: $(printf '%s' "$SETUP_OUT" | head -n 1)"
    fi
  else
    echo "Whether a dashboard account exists could not be determined (the health endpoint did not answer or no bootstrap tokens exist)."
    echo "When you need a login code, run on this host: aiployd operator setup-code"
  fi
  # Host line for attaching (spec 07 §8): contains the operator token of
  # this host — printed after the summary, into the operator's terminal
  # only. If the tokens were rotated (file gone) the line carries a
  # placeholder and the operator fills in the current token by hand.
  HOSTLINE_TOKEN="$DASH_OPER_TOKEN"
  HOSTLINE_NOTE=""
  if [ -z "$HOSTLINE_TOKEN" ]; then
    HOSTLINE_TOKEN="<operator token of this host>"
    HOSTLINE_NOTE="Note: $BOOTSTRAP does not exist (tokens were rotated) — replace the operator placeholder with this host's current operator token."
  fi
  HOSTLINE_ROOT=""
  if [ "$CA_OFFLINE_EFF" = 1 ] && [ -f "$CA_DIR_CFG/root.crt" ]; then
    HOSTLINE_ROOT="$CA_DIR_CFG/root.crt"
  elif [ -f "$CA_DIR/root.crt" ]; then
    HOSTLINE_ROOT="$CA_DIR/root.crt"
  fi
  HOSTLINE_FP=""
  if [ -n "$HOSTLINE_ROOT" ]; then
    HOSTLINE_FP=$(openssl x509 -in "$HOSTLINE_ROOT" -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//' | tr -d ':' | tr 'A-F' 'a-f') || true
  fi
  echo
  if [ -n "$HOSTLINE_FP" ]; then
    echo "Host line for attaching this host to a dashboard (SECRET — contains the operator token, goes only into the operator's terminal, view once):"
    echo "aiploy-host: domain=${DOMAIN} api=https://api.${DOMAIN} fingerprint=sha256:${HOSTLINE_FP} operator=${HOSTLINE_TOKEN}"
    if [ -n "$HOSTLINE_NOTE" ]; then echo "$HOSTLINE_NOTE"; fi
  else
    info "host line skipped: no root certificate was found to fingerprint (CA not created yet?)"
  fi
fi

info "Done. Logs: journalctl -u aiployd -f"
