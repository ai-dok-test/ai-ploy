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
#                   validity of issued client certificates (1-8760, default 8760)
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
#   --force           allow a re-run that changes the domain or the modes
#                   (exposure/tls_mode). Without it such a run aborts as
#                   long as /etc/aiploy/config.yaml exists (spec 05,
#                   "Idempotency, Upgrade, Uninstall"). The change is
#                   applied and announced when --force is given.
#   --upgrade         explicit upgrade run of an existing installation: the
#                   database is backed up before the new binary is
#                   installed, the migrations run when aiployd starts.
#                   The tokens and the CA are preserved. Apart from the
#                   database backup this is the normal re-run.
#   --unattended      no interaction: the automatic security updates are
#                   configured and enabled (unattended-upgrades) and the
#                   basic firewall rules for the LAN are applied (80/tcp,
#                   443/tcp, 53/udp and 53/tcp from the LAN of this host;
#                   the rules are re-applied at every boot by a oneshot
#                   unit). The rest of the installer never asks anything.
#   --dns-upstream ADDR
#                   upstream resolver: written as dns_addr (the resolver
#                   the containers get and the DNS exception of the
#                   firewall) and used as the upstream server of dnsmasq
#                   in --dns install mode. Validated like --dns-addr (a
#                   literal IPv4 or IPv6 address).
#   --backup-repo REPO
#                   restic repository (alias of --restic-repo); written as
#                   backup_repo into /etc/aiploy/config.yaml.
#   --backup-passphrase-file FILE
#                   file with the passphrase of the restic repository; it
#                   is installed as /etc/aiploy/restic-passphrase (0600
#                   root) and used for every restic call. Without the
#                   option the passphrase is generated.
#   --selfcheck-repo URL
#                   repository of the test project of the self-test (aiploy
#                   selfcheck, spec 05 §10). The platform ships no built-in
#                   test repository: without this option (or without
#                   AIPLOY_SELFCHECK_REPO or the key selfcheck_repo of the
#                   client configuration) the deployment part of the
#                   self-test is skipped — that is not an error.
set -euo pipefail

DOMAIN="" DNS_MODE="external" BINARY="${AIPLOY_BINARY:-}" RELEASE_URL="${AIPLOY_RELEASE_URL:-}" EXPOSURE="lan" DRY=0 TLS_MODE="internal" ACME_EMAIL="" ALLOW_PUBLIC_CA=0 UNINSTALL=0 PURGE=0 VERIFY_ONLY=0 ALLOW_UNSIGNED=0 RELEASE_VERSION="" CA_ROOT_CERT="" CA_INTER_CERT="" CA_INTER_KEY="" MTLS_MODE="" MTLS_ENROLL_CIDRS="" MTLS_CERT_TTL_HOURS="" DNS_ADDR_OPT="" OPERATOR_USER="" OPERATOR_PASSWORD_FILE="" DASHBOARD_RESET=0
RESTIC_REPO="/var/lib/aiploy/backups/restic" RESTIC_ENV_FILE="" OFFHOST_TARGET="" OFFHOST_SSH_KEY=""
# New in this release (spec 05, parameter table and "Idempotency, Upgrade,
# Uninstall"). The environment variables are the documented ones.
FORCE=0 UPGRADE=0 UNATTENDED=0
DNS_UPSTREAM="${AIPLOY_DNS_UPSTREAM:-}"
RESTIC_REPO_OPT="" BACKUP_REPO_OPT="${AIPLOY_BACKUP_REPO:-}"
BACKUP_PASSPHRASE_FILE=""
SELFCHECK_REPO_OPT="${AIPLOY_SELFCHECK_REPO:-}"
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
    --restic-repo) RESTIC_REPO_OPT="$2"; shift 2 ;;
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
    --force) FORCE=1; shift ;;
    --upgrade) UPGRADE=1; shift ;;
    --unattended) UNATTENDED=1; shift ;;
    --dns-upstream) DNS_UPSTREAM="$2"; shift 2 ;;
    --backup-repo) BACKUP_REPO_OPT="$2"; shift 2 ;;
    --backup-passphrase-file) BACKUP_PASSPHRASE_FILE="$2"; shift 2 ;;
    --selfcheck-repo) SELFCHECK_REPO_OPT="$2"; shift 2 ;;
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
# aiploy_addr_is_literal ADDR — 0 when ADDR is a literal IPv4 or IPv6
# address, 1 otherwise. A hostname is never accepted: the value ends up in
# an iptables rule (dns_addr) and in the resolver of the containers.
aiploy_addr_is_literal() {
  case "$1" in
    ''|*[!0-9A-Fa-f:.]*) return 1 ;;
    # contains ':' → IPv6 literal (hostnames cannot contain ':'); ip(8) parses it exactly
    *:*) ip -6 route get "$1" >/dev/null 2>&1 && return 0; return 1 ;;
    *) printf '%s' "$1" | grep -qE '^((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])$' && return 0; return 1 ;;
  esac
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
  if ! aiploy_addr_is_literal "$DNS_ADDR_OPT"; then
    echo "--dns-addr must be a literal IPv4 or IPv6 address (got: $DNS_ADDR_OPT)" >&2
    exit 2
  fi
fi
# --dns-upstream is validated exactly like --dns-addr: the value is written
# as dns_addr (the resolver of the containers, the DNS exception of the
# firewall) and as the upstream server of dnsmasq.
if [ -n "$DNS_UPSTREAM" ]; then
  if ! aiploy_addr_is_literal "$DNS_UPSTREAM"; then
    echo "--dns-upstream must be a literal IPv4 or IPv6 address (got: $DNS_UPSTREAM)" >&2
    exit 2
  fi
fi
# --dns-addr and --dns-upstream write the same key (dns_addr): two
# different values are a usage error, not a silent precedence.
if [ -n "$DNS_ADDR_OPT" ] && [ -n "$DNS_UPSTREAM" ] && [ "$DNS_ADDR_OPT" != "$DNS_UPSTREAM" ]; then
  echo "--dns-addr ('$DNS_ADDR_OPT') and --dns-upstream ('$DNS_UPSTREAM') write the same key (dns_addr) and differ — pass only one" >&2
  exit 2
fi
# --backup-repo and --restic-repo are the same setting (backup_repo in the
# configuration): two different values are a usage error.
if [ -n "$RESTIC_REPO_OPT" ] && [ -n "$BACKUP_REPO_OPT" ] && [ "$RESTIC_REPO_OPT" != "$BACKUP_REPO_OPT" ]; then
  echo "--restic-repo ('$RESTIC_REPO_OPT') and --backup-repo ('$BACKUP_REPO_OPT') write the same key (backup_repo) and differ — pass only one" >&2
  exit 2
fi
if [ -n "$RESTIC_REPO_OPT" ]; then RESTIC_REPO="$RESTIC_REPO_OPT"; fi
if [ -n "$BACKUP_REPO_OPT" ]; then RESTIC_REPO="$BACKUP_REPO_OPT"; fi
# --backup-passphrase-file: a regular, readable and non-empty file. The
# passphrase itself is never read into a variable, never an argument and
# never printed — the file is only copied (0600) to
# /etc/aiploy/restic-passphrase.
if [ -n "$BACKUP_PASSPHRASE_FILE" ]; then
  [ -f "$BACKUP_PASSPHRASE_FILE" ] || { echo "--backup-passphrase-file must be a regular file: $BACKUP_PASSPHRASE_FILE" >&2; exit 2; }
  [ -r "$BACKUP_PASSPHRASE_FILE" ] || { echo "--backup-passphrase-file: file is not readable: $BACKUP_PASSPHRASE_FILE" >&2; exit 2; }
  [ -s "$BACKUP_PASSPHRASE_FILE" ] || { echo "--backup-passphrase-file: the file is empty (a passphrase is needed)" >&2; exit 2; }
  PP_MODE=$(stat -c '%a' "$BACKUP_PASSPHRASE_FILE")
  if [ $(( 8#$PP_MODE & 8#077 )) -ne 0 ]; then
    echo "WARNING: --backup-passphrase-file is readable for group/other (mode $PP_MODE) — it is copied to /etc/aiploy/restic-passphrase (0600); remove the source file afterwards." >&2
  fi
fi
# --selfcheck-repo: the repository of the test project of the self-test.
# It ends up in the configuration of the client and in the API call — no
# whitespace, no empty value.
if [ -n "$SELFCHECK_REPO_OPT" ]; then
  case "$SELFCHECK_REPO_OPT" in
    *[[:space:]]*) echo "--selfcheck-repo must not contain whitespace (got: $SELFCHECK_REPO_OPT)" >&2; exit 2 ;;
  esac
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
  # The basic rules for the LAN (--unattended): the unit and the script
  # are removed, the rules themselves are deleted from the INPUT chain.
  systemctl disable --now aiploy-lan-firewall.service >/dev/null 2>&1 || true
  if [ -f /etc/aiploy/lan-firewall.sh ]; then
    lan_cidr=$(sed -n 's/^LAN_CIDR="\(.*\)"$/\1/p' /etc/aiploy/lan-firewall.sh | head -n 1)
    if [ -n "$lan_cidr" ]; then
      for lp in "tcp 80" "tcp 443" "udp 53" "tcp 53"; do
        lp_proto=${lp% *}; lp_port=${lp#* }
        iptables -D INPUT -s "$lan_cidr" -p "$lp_proto" --dport "$lp_port" -j ACCEPT >/dev/null 2>&1 || true
      done
    fi
  fi
  systemctl disable --now aiploy-firewall.timer >/dev/null 2>&1 || true
  systemctl disable --now aiploy-state-backup.timer >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/aiployd.service \
        /etc/systemd/system/aiploy-firewall.service \
        /etc/systemd/system/aiploy-firewall.timer \
        /etc/systemd/system/aiploy-state-backup.service \
        /etc/systemd/system/aiploy-state-backup.timer \
        /etc/systemd/system/aiploy-lan-firewall.service \
        /etc/systemd/system/caddy.service.d/aiploy.conf \
        /usr/local/bin/aiployd /usr/local/bin/aiploy \
        /etc/aiploy/config.yaml /etc/aiploy/firewall.sh /etc/aiploy/firewall.env \
        /etc/aiploy/aiploy-state-backup.sh /etc/aiploy/lan-firewall.sh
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
  aiploy_hosts_remove
}
# A temporary entry in /etc/hosts: the self-test of the installation must
# reach THIS host even when the DNS of the LAN does not know api.<domain>
# yet. The line is marked and removed at the end of the run (also when the
# run is interrupted) — only our own line is ever removed.
AIPLOY_HOSTS_MARK="# ai-ploy installer (temporary)"
aiploy_hosts_add() {
  [ -n "${1:-}" ] || return 0
  [ -f /etc/hosts ] || return 0
  grep -qF "$AIPLOY_HOSTS_MARK" /etc/hosts 2>/dev/null && return 0
  printf '127.0.0.1 %s %s\n' "$1" "$AIPLOY_HOSTS_MARK" >> /etc/hosts
}
aiploy_hosts_remove() {
  [ -f /etc/hosts ] || return 0
  grep -qF "$AIPLOY_HOSTS_MARK" /etc/hosts 2>/dev/null || return 0
  sed -i "\| $AIPLOY_HOSTS_MARK\$|d" /etc/hosts 2>/dev/null || true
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

# aiploy_install_client ARCH — installs the aiploy client (the CLI of the
# platform) from the verified release. The client runs the self-test of the
# installation (spec 05 §10), so the hosting host needs it too.
#
# A release without the client asset does NOT abort the installation: the
# self-test is then skipped and the reason is reported.
aiploy_install_client() {
  local arch="$1" asset="aiploy-$arch"
  aiploy_workdir
  if [ "$AIPLOY_SIGNED" = 1 ]; then
    if ! awk -v f="$asset" '$2 == f { found = 1 } END { exit found ? 0 : 1 }' "$AIPLOY_MANIFEST"; then
      echo "WARNING: the release does not contain the aiploy client ($asset) — the self-test of the installation is skipped" >&2
      return 0
    fi
    aiploy_fetch "$asset" "$AIPLOY_WORK_DIR/$asset"
  else
    if ! curl -fsSL "$RELEASE_URL/$asset" -o "$AIPLOY_WORK_DIR/$asset" 2>/dev/null; then
      echo "WARNING: the aiploy client ($asset) is not in the release — the self-test of the installation is skipped" >&2
      return 0
    fi
    if ! curl -fsSL "$RELEASE_URL/$asset.sha256" -o "$AIPLOY_WORK_DIR/$asset.sha256" 2>/dev/null \
       || ! (cd "$AIPLOY_WORK_DIR" && sha256sum -c "$asset.sha256" >/dev/null 2>&1); then
      echo "WARNING: the checksum of the aiploy client could not be verified — the client is not installed and the self-test is skipped" >&2
      rm -f "$AIPLOY_WORK_DIR/$asset"
      return 0
    fi
  fi
  install -m 0755 "$AIPLOY_WORK_DIR/$asset" /usr/local/bin/aiploy
  rm -f "$AIPLOY_WORK_DIR/$asset"
  info "the aiploy client is installed (/usr/local/bin/aiploy) — it runs the self-test of the installation"
  return 0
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
    for req in "aiployd-$arch" "aiploy-$arch" firewall.sh aiploy-firewall.service aiploy-firewall.timer; do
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

# --- Idempotency: the domain and the modes may not change silently -------
# (spec 05, "Idempotency, Upgrade, Uninstall": "A run with a different
# domain or different modes aborts as long as /etc/aiploy/config.yaml
# exists, unless --force is given".)
#
# The check runs BEFORE anything is changed — an abort leaves the
# installation untouched. The compared values are the ones this run would
# write: domain, exposure and tls_mode are recomputed from the options
# (or from their defaults) on every run — they are explicitly NOT carried
# over (spec 05, "Re-runs and configuration carry-over"). The operator
# therefore repeats the values of the installation (or uses --force).
#
# aiploy-config-guard-begin (extracted verbatim by test/installer-options.sh)
check_config_change() {
  cc_cfg="${AIPLOY_TEST_EXISTING_CFG:-/etc/aiploy/config.yaml}"
  [ -f "$cc_cfg" ] || return 0
  cc_domain=$(aiploy_cfg_get domain "$cc_cfg")
  cc_exposure=$(aiploy_cfg_get exposure "$cc_cfg")
  cc_tls=$(aiploy_cfg_get tls_mode "$cc_cfg")
  cc_diffs=""
  if [ -n "$cc_domain" ] && [ "$cc_domain" != "$DOMAIN" ]; then
    cc_diffs="domain: '$cc_domain' -> '$DOMAIN'"
  fi
  if [ -n "$cc_exposure" ] && [ "$cc_exposure" != "$EXPOSURE" ]; then
    cc_diffs="${cc_diffs}${cc_diffs:+, }exposure: '$cc_exposure' -> '$EXPOSURE'"
  fi
  if [ -n "$cc_tls" ] && [ "$cc_tls" != "$TLS_MODE" ]; then
    cc_diffs="${cc_diffs}${cc_diffs:+, }tls_mode: '$cc_tls' -> '$TLS_MODE'"
  fi
  [ -n "$cc_diffs" ] || return 0
  if [ "$FORCE" != 1 ]; then
    printf 'FEHLER: the existing installation differs from this run:\n' >&2
    printf '  - %s\n' "$cc_diffs" >&2
    printf 'A run with a different domain or different modes aborts as long as %s exists\n' "$cc_cfg" >&2
    printf '(spec 05, "Idempotency, Upgrade, Uninstall"). Nothing was changed.\n' >&2
    printf 'Re-run with the same values or with --force (the change is then applied).\n' >&2
    exit 1
  fi
  printf 'NOTICE: --force: the configuration of the existing installation is changed:\n' >&2
  printf '  - %s\n' "$cc_diffs" >&2
  return 0
}
check_config_change
# aiploy-config-guard-end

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

# aiploy_lan_info — the LAN address of this host and its network.
# The variables AIPLOY_LAN_IF, AIPLOY_LAN_IP and AIPLOY_LAN_CIDR are set.
# The return code is 1 when the host has no usable IPv4 address on the
# default route (a host without a LAN: the DNS service of the platform
# must not be configured then — it would answer on every interface).
#
# The paths/values are overridable for the hermetic tests
# (AIPLOY_TEST_LAN_IF / AIPLOY_TEST_LAN_IP / AIPLOY_TEST_LAN_CIDR). Not
# part of the documented interface, never set it in production.
aiploy_lan_info() {
  AIPLOY_LAN_IF="${AIPLOY_TEST_LAN_IF:-}"
  AIPLOY_LAN_IP="${AIPLOY_TEST_LAN_IP:-}"
  AIPLOY_LAN_CIDR="${AIPLOY_TEST_LAN_CIDR:-}"
  if [ -n "$AIPLOY_LAN_IF" ] && [ -n "$AIPLOY_LAN_IP" ]; then
    [ -n "$AIPLOY_LAN_CIDR" ] || AIPLOY_LAN_CIDR="$AIPLOY_LAN_IP/32"
    return 0
  fi
  local route
  route=$(ip -4 route get 1.1.1.1 2>/dev/null | head -n 1) || route=""
  [ -n "$route" ] || return 1
  AIPLOY_LAN_IF=$(printf '%s\n' "$route" | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
  AIPLOY_LAN_IP=$(printf '%s\n' "$route" | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
  [ -n "$AIPLOY_LAN_IF" ] && [ -n "$AIPLOY_LAN_IP" ] || return 1
  AIPLOY_LAN_CIDR=$(ip -4 addr show dev "$AIPLOY_LAN_IF" 2>/dev/null \
    | awk -v ip="$AIPLOY_LAN_IP" '$1=="inet"{split($2,a,"/"); if(a[1]==ip){print $2; exit}}')
  [ -n "$AIPLOY_LAN_CIDR" ] || return 1
  return 0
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
# Port 53 must be free for the DNS service of the platform (spec 05 §1:
# "ports 80 and 443 free (with --dns install also 53)"). Two occupants are
# tolerated: the stub listener of systemd-resolved (127.0.0.53 — it is
# switched off below) and an already running dnsmasq (the configuration of
# an earlier installation is replaced and the service is restarted).
# Everything else on port 53 is an abort — a DNS service that cannot bind
# would silently answer on another interface or not at all.
if [ "$DNS_MODE" = install ]; then
  p53_bad=""
  while IFS= read -r p53_line; do
    [ -n "$p53_line" ] || continue
    p53_addr=$(printf '%s\n' "$p53_line" | awk '{print $4}')
    p53_proc=$(printf '%s\n' "$p53_line" | grep -o '("[^"]*"' | head -n 1 | tr -d '("')
    case "$p53_addr" in
      127.0.0.53:*) continue ;;
    esac
    if [ "$p53_proc" = dnsmasq ]; then continue; fi
    p53_bad="${p53_bad}${p53_bad:+, }$p53_addr (${p53_proc:-unknown process})"
  done <<EOF
$(ss -ltnp "( sport = :53 )" 2>/dev/null | tail -n +2)
EOF
  if [ -n "$p53_bad" ]; then
    die "port 53 is already in use by: $p53_bad — the DNS service of the platform cannot bind it. Stop that service (or disable it) and re-run the installer; nothing was changed."
  fi
fi
FREE_GB=$(df --output=avail -BG / 2>/dev/null | tail -1 | tr -dc '0-9')
[ "${FREE_GB:-0}" -ge 15 ] || die "not enough disk space (${FREE_GB}G free, at least 15G required)"
info "disk: ${FREE_GB}G free, ports 80/443 check ok"

if plan "apt: Grundpakete"; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl gnupg jq minisign openssl git iproute2 iptables ipset ssh restic >/dev/null
fi

# --- Unattended mode (--unattended) --------------------------------------
# Interpretation (the spec is short here): the parameter table of spec 05
# says "--unattended: automatic security updates, basic firewall rules"
# and "What the Installer Does Not Do" says "No interference with existing
# firewalls, except the described container rules and, with --unattended,
# opening 80, 443 and 53 for the LAN".
# The safe minimum is therefore:
#   1. unattended-upgrades is installed, configured (the periodic APT
#      update/upgrade runs are enabled) and enabled.
#   2. The basic firewall rules for the LAN are applied: 80/tcp, 443/tcp,
#      53/udp and 53/tcp are accepted from the LAN of this host. The rules
#      are written idempotently into the INPUT chain and are re-applied at
#      every boot by a oneshot unit (the container rules of the platform
#      live in the firewall timer and are not touched here).
# The rest of the installer never asks anything — it is non-interactive
# anyway; --unattended documents that the run needs no answer at all.
if [ "$UNATTENDED" = 1 ]; then
  log "Unattended mode"
  if plan "unattended-upgrades: install, configure and enable"; then
    apt-get install -y -qq unattended-upgrades >/dev/null
    install -d -m 0755 /etc/apt/apt.conf.d
    cat > /etc/apt/apt.conf.d/20auto-upgrades <<'UPD'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
UPD
    chmod 0644 /etc/apt/apt.conf.d/20auto-upgrades
    # The origins (the security suite of the distribution) are configured
    # by the package; a missing file is written with the standard content.
    if [ ! -f /etc/apt/apt.conf.d/50unattended-upgrades ]; then
      cat > /etc/apt/apt.conf.d/50unattended-upgrades <<'UPD'
Unattended-Upgrade::Allowed-Origins {
        "${distro_id}:${distro_codename}-security";
};
UPD
      chmod 0644 /etc/apt/apt.conf.d/50unattended-upgrades
    fi
    systemctl enable unattended-upgrades.service >/dev/null 2>&1 || true
    systemctl enable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true
    info "automatic security updates configured and enabled (unattended-upgrades)"
  else
    info "[dry-run] unattended-upgrades would be installed, configured and enabled"
  fi
  if plan "firewall: basic rules for the LAN (80, 443, 53)"; then
    if aiploy_lan_info; then
      install -d -m 0755 /etc/aiploy
      cat > /etc/aiploy/lan-firewall.sh <<LANFW
#!/bin/sh
# The basic firewall rules for the LAN of ai-ploy (installed by
# install/install-host.sh with --unattended).
#
# The platform is reachable from the LAN on 80/tcp and 443/tcp, the DNS
# service on 53/udp and 53/tcp. The rules are idempotent: an existing rule
# is not written twice. The container rules of the platform itself are NOT
# touched here — they live in /etc/aiploy/firewall.sh (aiploy-firewall.timer).
set -eu
LAN_CIDR="${AIPLOY_LAN_CIDR}"
for lp in "tcp 80" "tcp 443" "udp 53" "tcp 53"; do
  lp_proto="\${lp% *}"
  lp_port="\${lp#* }"
  iptables -w -C INPUT -s "\$LAN_CIDR" -p "\$lp_proto" --dport "\$lp_port" -j ACCEPT 2>/dev/null \\
    || iptables -w -I INPUT 1 -s "\$LAN_CIDR" -p "\$lp_proto" --dport "\$lp_port" -j ACCEPT
done
exit 0
LANFW
      chmod 0755 /etc/aiploy/lan-firewall.sh
      cat > /etc/systemd/system/aiploy-lan-firewall.service <<'LANUNIT'
[Unit]
Description=ai-ploy: basic firewall rules for the LAN
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/etc/aiploy/lan-firewall.sh

[Install]
WantedBy=multi-user.target
LANUNIT
      systemctl daemon-reload
      systemctl enable aiploy-lan-firewall.service >/dev/null 2>&1 || true
      if systemctl restart aiploy-lan-firewall.service 2>/dev/null; then
        info "the basic rules for the LAN are applied (80/tcp, 443/tcp, 53/udp, 53/tcp from $AIPLOY_LAN_CIDR)"
      else
        die "the LAN firewall rules could not be applied (aiploy-lan-firewall.service) — see 'journalctl -u aiploy-lan-firewall' and fix the rules (iptables) before re-running the installer"
      fi
    else
      echo "WARNING: no usable LAN address found on this host — the basic rules for the LAN are NOT applied (the platform is then not reachable from the LAN)." >&2
    fi
  else
    info "[dry-run] the basic rules for the LAN would be applied and re-applied at every boot"
  fi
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

# --- Upgrade: the database is backed up before the new binary is installed
# (spec 05, "Idempotency, Upgrade, Uninstall": "--upgrade: back up
# database, install new binary, run migrations, restart service. Tokens and
# CA are preserved."). Apart from the backup an upgrade is the normal
# re-run: the new binary is installed, aiployd is restarted (the migrations
# run at its start) and the tokens and the CA stay untouched.
if [ "$UPGRADE" = 1 ]; then
  log "Upgrade"
  if [ -f "$STATE_DIR/aiploy.db" ]; then
    if plan "database backup before the upgrade"; then
      UP_DIR="$STATE_DIR/backups/upgrade-$(date -u +%Y%m%dT%H%M%SZ)"
      mkdir -p "$UP_DIR"
      # sqlite3 makes a consistent copy of a database in WAL mode; without
      # it the files are copied as they are (the WAL belongs to the copy).
      if ! command -v sqlite3 >/dev/null 2>&1; then
        apt-get install -y -qq sqlite3 >/dev/null || true
      fi
      if command -v sqlite3 >/dev/null 2>&1 && sqlite3 "$STATE_DIR/aiploy.db" ".backup '$UP_DIR/aiploy.db'" 2>/dev/null; then
        info "the database was backed up: $UP_DIR/aiploy.db"
      else
        cp -p "$STATE_DIR/aiploy.db" "$UP_DIR/" 2>/dev/null || true
        cp -p "$STATE_DIR/aiploy.db-wal" "$UP_DIR/" 2>/dev/null || true
        cp -p "$STATE_DIR/aiploy.db-shm" "$UP_DIR/" 2>/dev/null || true
        echo "WARNING: the database was copied as a file (no consistent snapshot without sqlite3) — restore it with: sqlite3 $UP_DIR/aiploy.db '.backup $STATE_DIR/aiploy.db'" >&2
      fi
      chmod 0700 "$UP_DIR"
      info "the tokens and the CA are preserved; the migrations run when aiployd starts"
    else
      info "[dry-run] the database would be backed up before the new binary is installed"
    fi
  else
    info "no database found — nothing to back up (this run installs the platform from scratch)"
  fi
fi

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
    # The aiploy client (the CLI of the platform) is installed next to the
    # daemon: the self-test of the installation runs with it (spec 05 §10).
    # It comes from the same signed release as the daemon. A release
    # without the client asset does NOT abort the installation — the
    # self-test is then skipped and reported.
    aiploy_install_client "$ARCH"
  else
    die "--binary or --release is required (phase 1: test mode with a local binary)"
  fi
  HOST_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
  DNS_ADDR=""
  if [ "$DNS_MODE" = install ]; then DNS_ADDR="${HOST_IP}"; else DNS_ADDR=$(awk '/nameserver/{print $2; exit}' /etc/resolv.conf); fi
  # --dns-upstream is the upstream resolver: it is written as dns_addr (the
  # resolver the containers get and the DNS exception of the firewall) and
  # it is the upstream server of dnsmasq in --dns install mode.
  # --dns-addr pins the same key and wins over the computed value (both
  # options with different values are a usage error, see above).
  if [ -n "$DNS_UPSTREAM" ]; then DNS_ADDR="$DNS_UPSTREAM"; fi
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
    printf 'mtls_cert_ttl_hours: %s\n' "${cfg_ttl:-8760}" >> /etc/aiploy/config.yaml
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
  # The passphrase of the restic repository: the file of the operator
  # (--backup-passphrase-file) or a generated one. The passphrase itself is
  # never printed and never an argument — the file is only copied (0600).
  if [ -n "$BACKUP_PASSPHRASE_FILE" ]; then
    if [ "$BACKUP_PASSPHRASE_FILE" != /etc/aiploy/restic-passphrase ]; then
      install -m 0600 -o root -g root "$BACKUP_PASSPHRASE_FILE" /etc/aiploy/restic-passphrase \
        || die "cannot install the passphrase file $BACKUP_PASSPHRASE_FILE"
    fi
    chown root:root /etc/aiploy/restic-passphrase
    chmod 0600 /etc/aiploy/restic-passphrase
    info "the passphrase of the backup repository was taken from the given file (/etc/aiploy/restic-passphrase, 0600 root)"
  elif [ ! -f /etc/aiploy/restic-passphrase ]; then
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
# WITHOUT "--environ": caddy run --environ PRINTS the whole environment of
# the process into the journal of the unit. The drop-in below feeds
# /etc/aiploy/agent-ui.env into the service — it carries OPENCODE_PASSWORD
# and AIPLOY_AGENTUI_BASIC (base64 of opencode:<password>). With --environ
# every start of Caddy wrote the agent-UI password in cleartext into the
# journal (secret leak, spec 06 T11). The variables stay in the environment
# of the process (that is what the readiness check of
# install/install-agent-ui.sh reads from /proc/<pid>/environ).
ExecStart=/usr/bin/caddy run --config /var/lib/aiploy/caddy/Caddyfile
ExecReload=
ExecReload=/usr/bin/caddy reload --config /var/lib/aiploy/caddy/Caddyfile --force
# Agent-UI (optional): the file is written by install/install-agent-ui.sh
# (OPENCODE_PASSWORD, AIPLOY_AGENTUI_BASIC). The leading "-" keeps Caddy
# starting when the agent-UI is not installed.
EnvironmentFile=-/etc/aiploy/agent-ui.env
DROPIN
fi

# --- Firewall (Container-Netzregeln) ---
# aiploy-firewall-env-begin (extracted verbatim by the hermetic tests)
# write_firewall_env — writes the environment file of the firewall unit.
#
# Only a VALIDATED IPv4 literal is written: the firewall rules are IPv4
# rules and an IPv6 resolver makes iptables reject the DNS exception — with
# it the whole rule set of the unit, i.e. the protection of the host. A
# resolver that is not an IPv4 literal (an IPv6 resolver on an
# IPv6-preferring host, a hostname) or a missing resolver therefore leaves
# the file EMPTY: a stale resolver of an earlier installation must not
# survive either.
#
# The function NEVER fails: the installer must not abort because of the
# resolver (the resolver is not the reason for the installation).
#
# The paths are overridable for the hermetic tests (AIPLOY_TEST_FIREWALL_CFG
# / AIPLOY_TEST_FIREWALL_ENV). Not part of the documented interface, never
# set it in production; it exists for test/firewall-dns-test.sh.
write_firewall_env() {
  wfe_cfg="${AIPLOY_TEST_FIREWALL_CFG:-/etc/aiploy/config.yaml}"
  wfe_env="${AIPLOY_TEST_FIREWALL_ENV:-/etc/aiploy/firewall.env}"
  wfe_addr=$(aiploy_cfg_get dns_addr "$wfe_cfg" 2>/dev/null || true)
  wfe_ok=0
  # A dotted quad with four octets 0-255 (no prefix, no leading zeros) —
  # the same shape that install/firewall.sh accepts (valid_ipv4).
  if [ -n "$wfe_addr" ] && grep -qE '^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])$' <<< "$wfe_addr"; then
    wfe_ok=1
  fi
  if [ "$wfe_ok" = 1 ]; then
    if printf 'AIPLOY_DNS_ADDR=%s\n' "$wfe_addr" > "$wfe_env" 2>/dev/null; then
      info "firewall: the DNS resolver $wfe_addr (IPv4) is allowed for the containers"
      return 0
    fi
    info "firewall: the DNS exception could not be written to $wfe_env - the firewall runs without a DNS exception"
  elif [ -n "$wfe_addr" ]; then
    info "firewall: the resolver '$wfe_addr' is not an IPv4 literal - no DNS exception is written (an IPv6 resolver is reached over IPv6 and is not affected by the IPv4 firewall rules)"
  else
    info "firewall: no resolver configured - no DNS exception is written"
  fi
  # No usable resolver: the file is emptied, so that no stale resolver
  # survives. A file that cannot be written is removed instead.
  if ! printf '' > "$wfe_env" 2>/dev/null; then
    rm -f "$wfe_env" 2>/dev/null || true
  fi
  return 0
}
# aiploy-firewall-env-end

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
    # Copy dns_addr into the firewall env (validated: only an IPv4 literal
    # may reach the IPv4 rules of the firewall).
    write_firewall_env
    systemctl daemon-reload
    # The unit is RemainAfterExit=yes: enable --now alone would not apply a
    # changed script on a re-run, so every run restarts the service.
    systemctl enable aiploy-firewall.service aiploy-firewall.timer >/dev/null 2>&1 || true
    # The restart applies the container rules. A failed unit means the
    # rules are NOT applied: the installer must not report success then
    # (the operator would believe the network is protected while it is
    # not). The reason is in the journal of the unit.
    # aiploy-firewall-restart-begin (extracted verbatim by the hermetic tests)
    if systemctl restart aiploy-firewall.service 2>/dev/null; then
      info "firewall rules applied (aiploy-firewall.service restarted)"
    else
      die "the firewall unit aiploy-firewall.service failed - the container isolation rules are NOT applied. See 'journalctl -u aiploy-firewall' for the reason, fix it and re-run the installer (or: systemctl restart aiploy-firewall.service)"
    fi
    # aiploy-firewall-restart-end
  else
    info "[dry-run] aiploy-firewall.service would be restarted and the result checked - no rules are applied in a dry run"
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
  # The path of the configuration is overridable for the hermetic tests
  # (AIPLOY_TEST_DNSMASQ_CONF). Not part of the documented interface,
  # never set it in production; it exists for test/installer-options.sh.
  DNSMASQ_CONF="${AIPLOY_TEST_DNSMASQ_CONF:-/etc/dnsmasq.d/aiploy.conf}"
  if plan "dnsmasq (LAN only)"; then
    apt-get install -y -qq dnsmasq >/dev/null
    HOST_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
    # The upstream resolver: --dns-upstream wins, otherwise the resolver of
    # the host (/etc/resolv.conf).
    UPSTREAM=$(awk '/nameserver/{print $2; exit}' /etc/resolv.conf)
    if [ -n "$DNS_UPSTREAM" ]; then UPSTREAM="$DNS_UPSTREAM"; fi
    # The DNS service answers only on the LAN address of this host (and on
    # the loopback for the host itself): port 53 is not open to the
    # internet (spec 05 §5: "open port 53 only for the LAN"). Without a
    # usable LAN address NO configuration is written — an unrestricted
    # dnsmasq would answer on every interface.
    if aiploy_lan_info; then
      # aiploy-dnsmasq-conf-begin (extracted verbatim by test/installer-options.sh)
      cat > "$DNSMASQ_CONF" <<EOF
# ai-ploy: the DNS service of the platform. It answers only on the LAN
# address of this host (and on the loopback for the host itself) — port 53
# is not open to the internet (bind-interfaces prevents the wildcard bind).
listen-address=${AIPLOY_LAN_IP}
listen-address=127.0.0.1
bind-interfaces
address=/${DOMAIN}/${HOST_IP}
address=/dev.${DOMAIN}/${HOST_IP}
address=/prev.${DOMAIN}/${HOST_IP}
address=/beta.${DOMAIN}/${HOST_IP}
server=${UPSTREAM}
local-service
EOF
      # aiploy-dnsmasq-conf-end
      info "the DNS service answers on $AIPLOY_LAN_IP (and on 127.0.0.1) — port 53 is not open to the internet"
    else
      echo "WARNING: this host has no usable LAN address — the dnsmasq configuration is NOT written." >&2
      echo "         An unrestricted dnsmasq would answer on every interface (port 53 for the whole internet)." >&2
      echo "         Fix the network of this host and re-run the installer with --dns install." >&2
      rm -f "$DNSMASQ_CONF"
    fi
    # Stub-Listener auf 127.0.0.53:53 abschalten (Debian + Ubuntu), sonst Konflikt mit dnsmasq.
    mkdir -p /etc/systemd/resolved.conf.d
    printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/aiploy-no-stub.conf
    systemctl restart systemd-resolved || true
    systemctl enable dnsmasq >/dev/null 2>&1 || true
    # Restart, not enable --now: the package may already run dnsmasq with the
    # previous (empty) configuration, and --now would leave it in place.
    # The status is CHECKED: a dnsmasq that refuses to start must not be
    # reported as a success (the DNS service of the platform would be
    # missing without a word).
    if systemctl restart dnsmasq; then
      info "dnsmasq restarted (the DNS service of the platform is available)"
    else
      die "dnsmasq did not start — the DNS service of the platform is NOT available (see: journalctl -u dnsmasq). The configuration is $DNSMASQ_CONF"
    fi
  else
    info "[dry-run] dnsmasq would be configured (LAN address only), restarted and the result checked"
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

# --- Self-test (spec 05 §10) ----------------------------------------------
# aiploy selfcheck checks the API, the identity, the health, the API over
# HTTPS against the configured CA and — with a repository — the deployment
# of a test project. The platform ships NO built-in test repository: the
# repository is configured (--selfcheck-repo, AIPLOY_SELFCHECK_REPO or the
# key selfcheck_repo of the client configuration). Without it the
# deployment part is skipped — that is NOT an error (a missing repository
# must never fail the installation).
#
# The function returns 1 when the self-test FAILED (the installer then ends
# with an error, spec 05 §10) and 0 when it was green or had to be
# skipped (no client, no token).
aiploy_selfcheck() {
  local sc_bin="" sc_repo="" sc_token="" sc_ca="" sc_api="" sc_cfg=""
  # The client binary: installed by this run or already on the host.
  for sc_cand in /usr/local/bin/aiploy "$HOME/.local/bin/aiploy"; do
    if [ -x "$sc_cand" ]; then sc_bin="$sc_cand"; break; fi
  done
  if [ -z "$sc_bin" ] && command -v aiploy >/dev/null 2>&1; then sc_bin=$(command -v aiploy); fi
  if [ -z "$sc_bin" ]; then
    info "the self-test is skipped: no aiploy client on this host (the release without the client asset)"
    return 0
  fi
  # The token: the operator token of the bootstrap file. It is gone when the
  # tokens were rotated — the self-test cannot authenticate itself then.
  sc_token=$(awk '/^operator:/{print $2; exit}' "$STATE_DIR/bootstrap-tokens.txt" 2>/dev/null) || sc_token=""
  if [ -z "$sc_token" ]; then
    info "the self-test is skipped: no operator token is available (the bootstrap tokens were rotated) — run it by hand: aiploy selfcheck"
    return 0
  fi
  # The repository of the test project (--selfcheck-repo, the environment
  # variable or the key of the client configuration).
  sc_repo="$SELFCHECK_REPO_OPT"
  if [ -z "$sc_repo" ] && [ -n "${AIPLOY_SELFCHECK_REPO:-}" ]; then sc_repo="$AIPLOY_SELFCHECK_REPO"; fi
  if [ -z "$sc_repo" ] && [ -f "$HOME/.config/aiploy/config.json" ]; then
    sc_repo=$(jq -r '.selfcheck_repo // empty' "$HOME/.config/aiploy/config.json" 2>/dev/null) || sc_repo=""
  fi
  if [ -z "$sc_repo" ]; then
    sc_repo=$(aiploy_cfg_get selfcheck_repo /etc/aiploy/config.yaml 2>/dev/null) || sc_repo=""
  fi
  # The root certificate of the platform: the HTTPS check of the self-test
  # verifies the served chain against it.
  sc_ca=""
  if [ "$CA_OFFLINE_EFF" = 1 ] && [ -f "$CA_DIR_CFG/root.crt" ]; then
    sc_ca="$CA_DIR_CFG/root.crt"
  elif [ -f /var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt ]; then
    sc_ca=/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt
  fi
  # The API URL: the public one (HTTPS, verified against the CA) — unless
  # the API host requires a client certificate (mtls required). This host
  # has no client certificate, so the handshake would be rejected; the
  # loopback API is used then and the skipped part is reported.
  if [ "$RESOLVED_MTLS_MODE" = required ]; then
    sc_api="http://127.0.0.1:8080"
    info "the self-test uses the loopback API: the API host requires a client certificate (mtls required) and this host has none — the HTTPS chain of the installation was verified with openssl s_client"
  else
    sc_api="https://api.${DOMAIN}"
    aiploy_hosts_add "api.${DOMAIN}"
  fi
  # The configuration of the client: in the private work directory (0700),
  # mode 0600. The token is in no argument and in no environment variable.
  aiploy_workdir
  sc_cfg="$AIPLOY_WORK_DIR/selfcheck.json"
  if ! jq -n --arg api "$sc_api" --arg token "$sc_token" --arg ca "$sc_ca" --arg repo "$sc_repo" \
       '{api:$api, token:$token} + (if $ca == "" then {} else {ca_file:$ca} end) + (if $repo == "" then {} else {selfcheck_repo:$repo} end)' \
       > "$sc_cfg" 2>/dev/null; then
    info "the self-test is skipped: the configuration of the client could not be written"
    return 0
  fi
  chmod 0600 "$sc_cfg"
  if [ -n "$sc_repo" ]; then
    info "the self-test deploys the test project from $sc_repo"
  else
    info "the self-test runs WITHOUT the deployment part: no test repository is configured (--selfcheck-repo, AIPLOY_SELFCHECK_REPO or selfcheck_repo in the client configuration) — the platform ships no built-in test repository"
  fi
  if AIPLOY_CONFIG="$sc_cfg" "$sc_bin" selfcheck; then
    info "the self-test of the installation is green (aiploy selfcheck)"
    return 0
  fi
  return 1
}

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
echo "  (im Dashboard unter „Token & mTLS“ mit „Agent einrichten (ein Schritt)“ Token und Enrollment-Token zusammen erstellen und die Setup-Datei speichern)"
echo "  curl -fsSL <release>/install-agent.sh | bash -s -- --api https://api.${DOMAIN} --ca-fingerprint sha256:${FP:-} --setup-file <datei>"
# --- Dashboard-Einrichtung (Passwort + TOTP, phase E) -----------------------
# Since phase E the dashboard sign-in is password + TOTP: no browser
# certificate, no PKCS#12 import. The account is created with the one-time
# setup code from the host (printed below while no account exists); the
# first login then enrolls the TOTP seed.
if [ "$DRY" = 0 ]; then
  PLATFORM_LISTEN=$(aiploy_cfg_get listen /etc/aiploy/config.yaml 2>/dev/null) || true
  PLATFORM_LISTEN=${PLATFORM_LISTEN:-127.0.0.1:8080}
  echo
  echo "Dashboard-Einrichtung:"
  echo "  1. Wurzel installieren: http://ca.${DOMAIN}/root.cer (auf dem Gerät importieren; Fingerabdruck siehe oben vergleichen)"
  echo "  2. Dashboard öffnen: https://ai-ploy.${DOMAIN}/"
  echo "     Konto mit dem unten gedruckten Einrichtungstoken anlegen (Passwort wählen), dann im Authenticator (z. B. Bitwarden) den TOTP-Schlüssel aus der Anzeige übernehmen und den ersten Code eingeben."
  echo "  Weitere Geräte: dieselbe Adresse — anmelden, kein Zertifikatsimport nötig."
fi

# --- Agent machines -----------------------------------------------------------
# An agent machine still needs its own certificate bound to its agent
# token: the dashboard's bundled agent setup (page „Token & mTLS") mints
# token and enrollment token together and shows a ready setup file for
# the agent installer (--setup-file).
if [ "$DRY" = 0 ] && [ -n "$RESOLVED_MTLS_MODE" ] && [ "$RESOLVED_MTLS_MODE" != off ]; then
  echo
  echo "Agent-Maschinen (mTLS $RESOLVED_MTLS_MODE): im Dashboard unter „Token & mTLS“ mit „Agent einrichten (ein Schritt)“ Token und Enrollment-Token zusammen erstellen, dann den Agent-Installer mit --setup-file:"
  echo "  curl -sS -X POST http://${PLATFORM_LISTEN:-127.0.0.1:8080}/v1/mtls/enroll-tokens -H \"Authorization: Bearer <operator token>\" -H 'Content-Type: application/json' -d '{\"token_id\":\"tok_...\",\"label\":\"<machine>\"}'"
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

# --- Self-test (spec 05 §10) ----------------------------------------------
# The self-test runs at the END of the installation: the platform is
# checked end to end (API, identity, health, the HTTPS URL against the
# configured CA and — with a repository — the deployment of a test
# project). A FAILED self-test ends the installation with an error and a
# pointer to the log (spec 05 §10). A self-test that could not run at all
# (no client, no token) is reported and does not fail the installation.
log "Self-test (aiploy selfcheck)"
if [ "$DRY" = 0 ]; then
  if ! aiploy_selfcheck; then
    die "the self-test of the installation failed (aiploy selfcheck) — the installation is NOT complete. See the log of the installation (/var/log/aiploy/install.log) and 'journalctl -u aiployd -f'"
  fi
else
  info "[dry-run] aiploy selfcheck would run (API, identity, health, the HTTPS URL against the configured CA and — with a repository — the deployment of a test project)"
fi

info "Done. Logs: journalctl -u aiployd -f"
