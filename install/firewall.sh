#!/bin/sh
# Container-Netzregeln für aiploy.
#
# Ziel: Container erreichen weder den Host noch das LAN noch die Cloud-Metadaten.
# Internet-Zugriff bleibt erlaubt. SSH und der Zugriff vom Host auf Container bleiben unberührt.
#
# Umgebungsvariablen:
#   AIPLOY_DNS_ADDR  Adresse des DNS-Resolvers, den Container erreichen dürfen (Port 53).
#                    Host-IP bei mitinstalliertem dnsmasq, sonst der externe Resolver.
#
# Idempotent: mehrfaches Ausführen erzeugt keine doppelten Regeln.
set -eu

DOCKER_NETS="172.16.0.0/12"
LAN_NETS="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16"
DNS_ADDR="${AIPLOY_DNS_ADDR:-}"

ipt() { iptables -w "$@"; }

# INPUT: Verkehr von Containern zum Host. Der Host ist über die Bridge-Gateway-Adresse
# und über seine LAN-Adresse erreichbar; beides wird bis auf DNS verworfen.
ipt -N AIPLOY-INPUT 2>/dev/null || ipt -F AIPLOY-INPUT
ipt -A AIPLOY-INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
if [ -n "$DNS_ADDR" ]; then
  ipt -A AIPLOY-INPUT -d "$DNS_ADDR" -p udp --dport 53 -j ACCEPT
  ipt -A AIPLOY-INPUT -d "$DNS_ADDR" -p tcp --dport 53 -j ACCEPT
fi
ipt -A AIPLOY-INPUT -j DROP
ipt -C INPUT -s "$DOCKER_NETS" -j AIPLOY-INPUT 2>/dev/null || ipt -I INPUT 1 -s "$DOCKER_NETS" -j AIPLOY-INPUT

# FORWARD (DOCKER-USER): Verkehr von Containern in private Netze und Metadaten.
# Docker isoliert verschiedene Bridge-Netze bereits selbst (DOCKER-ISOLATION); deshalb
# steht hier keine Regel gegen andere Docker-Netze.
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
