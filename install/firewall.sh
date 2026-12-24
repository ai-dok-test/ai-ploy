#!/bin/sh
# Container network rules for aiploy.
#
# Goal: containers must not reach the host, the LAN or cloud metadata.
# Internet access stays allowed. SSH and host-to-container access are untouched.
#
# Umgebungsvariablen:
#   AIPLOY_DNS_ADDR  address of the DNS resolver containers may reach (port 53).
#                    host IP with bundled dnsmasq, otherwise the external resolver.
#   AIPLOY_AGENT_UI_CONF  path of the agent-UI marker file
#                    (default /etc/aiploy/agent-ui.conf). The chain
#                    AIPLOY-AGENT exists only when the file exists and is
#                    not empty; the file may pin the source subnet with
#                    "subnet=<cidr>".
#
# Idempotent: running it repeatedly creates no duplicate rules.
set -eu

DOCKER_NETS="172.16.0.0/12"
# Docker bridge interfaces: docker0 and br-<id>. Since Docker 29 new bridge
# networks are allocated from 192.168.0.0/16 (in /20 blocks) once the
# 172.17-172.31 pools are exhausted. A source match on 172.16.0.0/12 alone
# therefore leaves those stacks without the host/LAN/metadata protection
# (measured on test-03: seven environment networks were on 192.168.x). The
# interface match covers every bridge network regardless of its subnet.
DOCKER_IFS="docker0 br-+"
# The private ranges containers must not reach: the private LAN ranges, the
# CGNAT range (RFC 6598 — LANs and carrier networks behind it) and the
# link-local metadata range. Keep in sync with protectedRanges in
# internal/egress/parse.go (the egress allowlist rejects entries overlapping
# exactly this list).
LAN_NETS="10.0.0.0/8 100.64.0.0/10 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16"
DNS_ADDR="${AIPLOY_DNS_ADDR:-}"
# Agent-UI (A2, plan section 5): the agent container runs on the hosting host
# in its own network. It reaches the host only over Caddy (TCP 443) — that is
# the single exception of the whole feature. The chain AIPLOY-AGENT exists
# only while the agent-UI is enabled: the marker file must exist and must not
# be empty. The marker file (written by install/install-agent-ui.sh) is the
# state, not the Docker state: the firewall timer re-runs this script every
# ten minutes and must not switch the exception off while the container runs.
AGENT_UI_CONF="${AIPLOY_AGENT_UI_CONF:-/etc/aiploy/agent-ui.conf}"
# Default source network of the agent container (the compose network in
# install/agent-ui/compose.yaml). The marker file may override it with
# "subnet=<cidr>" — a changed network needs no change here.
AGENT_SUBNET="10.99.0.0/24"

ipt() { iptables -w "$@"; }

# ensure_jump CHAIN TARGET MATCH... inserts the jump at the top of CHAIN when
# it does not exist yet.
ensure_jump() {
  jump_chain="$1"; jump_target="$2"; shift 2
  ipt -C "$jump_chain" "$@" -j "$jump_target" 2>/dev/null || ipt -I "$jump_chain" 1 "$@" -j "$jump_target"
}

# valid_cidr CIDR -> 0 when CIDR is a well-formed IPv4 network (four octets
# 0-255, prefix length 0-32), 1 otherwise. The plain character check of the
# marker file is not enough: "10.999.0.0/24" passes it but iptables rejects
# it ("host/network not found"), and a rejected rule aborts this script
# (set -e) before the final DROP — the host would lose its protection.
valid_cidr() {
  vc_cidr="$1"
  case "$vc_cidr" in
    */*) ;;
    *) return 1 ;;
  esac
  vc_prefix="${vc_cidr##*/}"
  vc_addr="${vc_cidr%/*}"
  case "$vc_prefix" in
    [0-9]|[12][0-9]|3[0-2]) ;;
    *) return 1 ;;
  esac
  vc_ifs="$IFS"
  set -f
  IFS='.'
  set -- $vc_addr
  IFS="$vc_ifs"
  set +f
  [ $# -eq 4 ] || return 1
  for vc_octet in "$@"; do
    case "$vc_octet" in
      0|[1-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5]) ;;
      *) return 1 ;;
    esac
  done
  return 0
}

# remove_agent_chain drops AIPLOY-AGENT completely (no rule, no jump). Both
# calls are non-fatal: a missing chain is the normal case.
remove_agent_chain() {
  ipt -F AIPLOY-AGENT 2>/dev/null || true
  ipt -X AIPLOY-AGENT 2>/dev/null || true
}

# INPUT: traffic from containers to the host. The host is reachable via the bridge gateway address
# and via its LAN address; both are dropped except for DNS.
ipt -N AIPLOY-INPUT 2>/dev/null || ipt -F AIPLOY-INPUT
ipt -A AIPLOY-INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
if [ -n "$DNS_ADDR" ]; then
  ipt -A AIPLOY-INPUT -d "$DNS_ADDR" -p udp --dport 53 -j ACCEPT
  ipt -A AIPLOY-INPUT -d "$DNS_ADDR" -p tcp --dport 53 -j ACCEPT
fi
# AIPLOY-AGENT: the one exception for the agent-UI. Exactly one rule: the
# agent network may reach the host on TCP 443 (Caddy). The chain is flushed
# and rebuilt on every run, so a second run leaves exactly one rule. The
# jump into AIPLOY-INPUT is appended after the conntrack and DNS accepts and
# before the final DROP: conntrack-ACCEPT -> DNS-ACCEPT -> AGENT-ACCEPT ->
# DROP. Without the marker file the chain is removed entirely and no jump
# is written (the agent-UI is optional).
#
# Fail-closed: neither of the two iptables calls below may abort this
# script. A rejected rule leaves the agent WITHOUT its exception (no rule,
# no jump) and the final -j DROP plus the ensure_jump calls below always
# run — the protection of the host stays intact even with a broken marker
# file. Only a chain that carries the rule is jumped into.
#
# The subnet comes from the marker file ("subnet=<cidr>", case-insensitive)
# and must be a well-formed IPv4 CIDR. An unusable value keeps the default
# 10.99.0.0/24 (the network of the agent container in
# install/agent-ui/compose.yaml) and is reported on stderr: the exception
# stays exactly the documented one and the invalid value never reaches
# iptables.
if [ -s "$AGENT_UI_CONF" ]; then
  conf_subnet=$(tr 'A-Z' 'a-z' < "$AGENT_UI_CONF" | sed -n 's/^[[:space:]]*subnet[[:space:]]*=[[:space:]]*\([^[:space:]#]*\).*/\1/p' | head -1)
  if [ -n "$conf_subnet" ]; then
    if valid_cidr "$conf_subnet"; then
      AGENT_SUBNET="$conf_subnet"
    else
      echo "aiploy-firewall: invalid subnet '$conf_subnet' in $AGENT_UI_CONF - using the default 10.99.0.0/24" >&2
      AGENT_SUBNET="10.99.0.0/24"
    fi
  fi
  ipt -N AIPLOY-AGENT 2>/dev/null || ipt -F AIPLOY-AGENT 2>/dev/null || true
  if ipt -A AIPLOY-AGENT -s "$AGENT_SUBNET" -p tcp --dport 443 -j ACCEPT 2>/dev/null; then
    ipt -A AIPLOY-INPUT -j AIPLOY-AGENT 2>/dev/null || \
      echo "aiploy-firewall: jump into AIPLOY-AGENT failed - the agent-UI exception stays off" >&2
  else
    echo "aiploy-firewall: rule for $AGENT_SUBNET rejected - the agent-UI exception stays off" >&2
    remove_agent_chain
  fi
else
  remove_agent_chain
fi
ipt -A AIPLOY-INPUT -j DROP
for ifc in $DOCKER_IFS; do
  ensure_jump INPUT AIPLOY-INPUT -i "$ifc"
done
ensure_jump INPUT AIPLOY-INPUT -s "$DOCKER_NETS"

# FORWARD (DOCKER-USER): traffic from containers into private networks and metadata.
# Docker already isolates separate bridge networks itself (DOCKER-ISOLATION); therefore
# there is no rule against other Docker networks here.
ipt -N AIPLOY-FWD 2>/dev/null || ipt -F AIPLOY-FWD
if [ -n "$DNS_ADDR" ]; then
  ipt -A AIPLOY-FWD -d "$DNS_ADDR" -p udp --dport 53 -j ACCEPT
  ipt -A AIPLOY-FWD -d "$DNS_ADDR" -p tcp --dport 53 -j ACCEPT
fi
for net in $LAN_NETS; do
  ipt -A AIPLOY-FWD -d "$net" -j DROP
done
for ifc in $DOCKER_IFS; do
  ensure_jump DOCKER-USER AIPLOY-FWD -i "$ifc"
done
ensure_jump DOCKER-USER AIPLOY-FWD -s "$DOCKER_NETS"

# AIPLOY-ENV (phase C3, egress allowlist per environment): aiployd fills this
# chain with one jump per environment subnet and owns one sub-chain
# AIPLOY-ENV-<hash> per environment (conntrack, DNS, ipset allow entries,
# DROP) plus the aiploy-egress-<hash>* ipsets. This script only creates the
# dispatch chain when it is missing and ensures its jumps — it NEVER flushes
# AIPLOY-ENV (aiployd's jumps live in it; a flush would switch every allowlist
# off until the next reconciliation, and the timer re-runs this script every
# ten minutes — measured on test-03), never flushes or deletes AIPLOY-ENV-*
# chains and never destroys aiploy-egress-* sets. The jump is inserted AFTER
# the AIPLOY-FWD jumps above, so at position 1 it is evaluated BEFORE them
# and an allowlisted environment is filtered in full.
ipt -N AIPLOY-ENV 2>/dev/null || true
for ifc in $DOCKER_IFS; do
  ensure_jump DOCKER-USER AIPLOY-ENV -i "$ifc"
done
ensure_jump DOCKER-USER AIPLOY-ENV -s "$DOCKER_NETS"

exit 0
