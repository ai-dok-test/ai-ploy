#!/bin/sh
# Container network rules for aiploy.
#
# Goal: containers must not reach the host, the LAN or cloud metadata.
# Internet access stays allowed. SSH and host-to-container access are untouched.
#
# Umgebungsvariablen:
#   AIPLOY_DNS_ADDR  address of the DNS resolver containers may reach (port 53).
#                    host IP with bundled dnsmasq, otherwise the external resolver.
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

ipt() { iptables -w "$@"; }

# ensure_jump CHAIN TARGET MATCH... inserts the jump at the top of CHAIN when
# it does not exist yet.
ensure_jump() {
  jump_chain="$1"; jump_target="$2"; shift 2
  ipt -C "$jump_chain" "$@" -j "$jump_target" 2>/dev/null || ipt -I "$jump_chain" 1 "$@" -j "$jump_target"
}

# INPUT: traffic from containers to the host. The host is reachable via the bridge gateway address
# and via its LAN address; both are dropped except for DNS.
ipt -N AIPLOY-INPUT 2>/dev/null || ipt -F AIPLOY-INPUT
ipt -A AIPLOY-INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
if [ -n "$DNS_ADDR" ]; then
  ipt -A AIPLOY-INPUT -d "$DNS_ADDR" -p udp --dport 53 -j ACCEPT
  ipt -A AIPLOY-INPUT -d "$DNS_ADDR" -p tcp --dport 53 -j ACCEPT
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
