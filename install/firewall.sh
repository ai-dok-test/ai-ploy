#!/bin/sh
# Container network rules for aiploy.
#
# Goal: containers must not reach the host, the LAN or cloud metadata.
# Internet access stays allowed. SSH and host-to-container access are untouched.
#
# Environmentsvariablen:
#   AIPLOY_DNS_ADDR  address of the DNS resolver containers may reach (port 53).
#                    host IP with bundled dnsmasq, otherwise the external resolver.
#
# Idempotent: running it repeatedly creates no duplicate rules.
set -eu

DOCKER_NETS="172.16.0.0/12"
LAN_NETS="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16"
DNS_ADDR="${AIPLOY_DNS_ADDR:-}"

ipt() { iptables -w "$@"; }

# INPUT: traffic from containers to the host. The host is reachable via the bridge gateway address
# and via its LAN address; both are dropped except for DNS.
ipt -N AIPLOY-INPUT 2>/dev/null || ipt -F AIPLOY-INPUT
ipt -A AIPLOY-INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
if [ -n "$DNS_ADDR" ]; then
  ipt -A AIPLOY-INPUT -d "$DNS_ADDR" -p udp --dport 53 -j ACCEPT
  ipt -A AIPLOY-INPUT -d "$DNS_ADDR" -p tcp --dport 53 -j ACCEPT
fi
ipt -A AIPLOY-INPUT -j DROP
ipt -C INPUT -s "$DOCKER_NETS" -j AIPLOY-INPUT 2>/dev/null || ipt -I INPUT 1 -s "$DOCKER_NETS" -j AIPLOY-INPUT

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
ipt -C DOCKER-USER -s "$DOCKER_NETS" -j AIPLOY-FWD 2>/dev/null || ipt -I DOCKER-USER 1 -s "$DOCKER_NETS" -j AIPLOY-FWD

exit 0
