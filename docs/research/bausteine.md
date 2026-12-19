# Recherche: Bausteine für den Eigenbau (Stand 2026-12-19)

Markierung: **V** = in offizieller Doku oder im Quelltext gelesen, **U** = ungeprüft oder aus dem Gedächtnis.

## 1. Docker Engine, Compose, BuildKit

- Unterstützte Debian-Versionen laut Docker-Doku: Debian 13 (trixie, stable) und Debian 12 (bookworm, oldstable) — https://docs.docker.com/engine/install/debian/ (**V**).
- Unterstützte Ubuntu-Versionen: 26.04 LTS (resolute), 24.04 LTS (noble), 22.04 LTS (jammy), 26.10 — https://docs.docker.com/engine/install/ubuntu/ (**V**).
- Aktuelle Versionen im Dezember 2026: Engine 29.10.x, Compose v5.8.x, Buildx 0.39.x (mehrere unabhängige Testberichte, **U**).
- Das Komfortskript `get.docker.com` wird von Docker ausdrücklich **nicht** für Produktion empfohlen (https://docs.docker.com/engine/install/ubuntu/, https://get.docker.com) (**V**). Der eigene Installer legt deshalb den Signierschlüssel und die Quelle im deb822-Format selbst an, wie in der Doku beschrieben (**V**).
- Docker 29 akzeptiert keine API-Versionen älter als 1.44; ältere Werkzeuge am Socket (z. B. ältere Traefik-Versionen) brechen (Drittquelle, **U**).
- Docker 29 nutzt standardmäßig den containerd-Image-Store (Drittquelle, **U**).
- Veröffentlichte Container-Ports umgehen ufw; Docker verweist dafür auf die Kette `DOCKER-USER` (https://docs.docker.com/engine/network/packet-filtering-firewalls/) (**V**). Seit Docker 28 sind auf `127.0.0.1` veröffentlichte Ports nicht mehr aus dem Netzsegment erreichbar (Drittquelle, **U**).
- Debian-Pakete `docker.io` (26.1.5) und Ubuntu-Pakete (29.1.3) hinken dem offiziellen Repository hinterher (**U**, mehrere Drittquellen).

## 2. Reverse Proxy

**Caddy** (Empfehlung)

- `tls internal` stellt Zertifikate aus einer eigenen lokalen CA aus: Root plus Intermediate, gespeichert unter `pki/authorities/local` im Datenverzeichnis. Root-Laufzeit 3600 Tage, Intermediate 7 Tage (**V**, https://caddyserver.com/docs/caddyfile/directives/tls, https://caddyserver.com/docs/automatic-https). Blattzertifikate sind kurzlebig (12 Stunden, Drittquelle, **U**) und werden automatisch erneuert.
- `caddy trust` und `caddy untrust` installieren bzw. entfernen das Root-Zertifikat in den lokalen Trust-Stores; `skip_install_trust` verhindert die automatische Installation (**V**).
- Die PKI-Optionen erlauben eine eigene Root oder ein von einer externen Root signiertes Intermediate (`root`, `intermediate`) (**V**, https://caddyserver.com/docs/caddyfile/options). Damit lässt sich der Root-Schlüssel offline halten.
- `local_certs` schaltet global auf die interne CA um (**V**).
- Caddy besitzt eine Admin-API (Standard `localhost:2019`), über die `caddy trust` das Root-Zertifikat abruft (**V**, `modules/caddypki/command.go`). Über dieselbe API lässt sich die Konfiguration zur Laufzeit ersetzen.
- `acme_server` macht Caddy selbst zur ACME-Stelle für andere Server (**V**, Doku, zitiert in einem Fachartikel).
- Aktuelle Version 2.11.x (Drittquelle, **U**).

**Traefik** — Datei-Provider für statische Zertifikate, ACME-Resolver mit `caServer` für interne ACME-Stellen, Docker- und Swarm-Provider über Labels. Keine allgemeine Admin-API für dynamische Router; Änderungen laufen über Dateien, Labels oder Key-Value-Stores (**U**). Für „Agents legen zur Laufzeit Hosts an" ist Caddy einfacher.

## 3. PKI

- Caddy `tls internal` ist für v1 ausreichend: keine zusätzliche CA-Software, Zertifikate pro Host, automatische Erneuerung.
- `step-ca` (Smallstep) ist die Alternative, wenn eine eigenständige ACME-Stelle oder eine Offline-Root mit Intermediate gebraucht wird. Caddy nutzt intern ohnehin Smallstep-Bibliotheken (**V**, Caddy-Doku).
- Für die spätere Härtung: Root offline erzeugen, dem Host nur ein Intermediate geben (Caddy-PKI-Optionen `root`/`intermediate`).

## 4. DNS

- dnsmasq aus den Debian-/Ubuntu-Quellen genügt für eine lokale Wildcard-Zone: `address=/<domain>/<ip>` und `address=/dev.<domain>/<ip>` usw. (**U**).
- CoreDNS ist die Alternative, braucht aber eine Zonendatei oder das `template`-Plugin (**U**).
- Auf Ubuntu blockiert der Stub-Listener von systemd-resolved (`127.0.0.53:53`) einen DNS-Dienst auf Port 53; Lösung: `DNSStubListener=no` oder Bindung nur an die LAN-IP (**U**).
- Rekursion muss auf das LAN beschränkt werden, sonst ist der Dienst ein offener Resolver (**U**).

## 5. TLS-Regeln für das URL-Schema

- Ein Wildcard-Zertifikat deckt genau eine Label-Ebene ab: `*.<domain>` gilt für `<project>.<domain>`, nicht für `<project>.dev.<domain>` (**U**, RFC 6125/9525). Für das Schema braucht es entweder Zertifikate pro Host oder ein SAN-Zertifikat mit mehreren Wildcards.
- Caddy `tls internal` stellt pro Host eigene Zertifikate aus; damit ist das Problem umgangen (**V**).
- HSTS-Preload: `.dev` und `.app` sind vorgeladen, `.internal`, `.home.arpa` und `.local` nicht (**V**, https://hstspreload.org/api/v2/status?domain=dev usw.). Unter einer vorgeladenen TLD erzwingen Browser HTTPS und lassen keine Zertifikatsfehler umgehen; mit eigener CA müssen Clients die CA installiert haben, sonst ist die Domain unerreichbar.
- `.local` ist für mDNS reserviert und kollidiert mit Avahi/Bonjour; `.internal` (RFC 9476) und `.home.arpa` (RFC 8375) sind für private Netze vorgesehen (**U**).

## 6. Begleitkomponenten

- **Container-Registry**: für Rollback genügt es, Images lokal mit Commit-SHA zu taggen und die letzten N Stände zu behalten. Eine Registry (registry:2, Zot) wird erst nötig, wenn der Host neu aufgebaut wird oder mehrere Hosts dieselben Images brauchen (**U**).
- **Volume-Backups**: restic (verschlüsselt, deduplizierend) mit lokalem Repository oder S3/SFTP-Ziel (**U**).
- **Ref-Polling**: `git ls-remote` liefert den HEAD einer Branch ohne API-Limit; für Tags mit Datum braucht es `git fetch --tags` plus `git for-each-ref --sort=-creatordate` oder die GitHub-API mit `published_at` (**U**).
- **GitHub Deploy Keys** sind pro Repository und standardmäßig nur lesend (**U**).

## Stolpersteine für den Einzeiler-Installer

1. Ports 80/443 müssen frei sein; ein vorhandener Webserver oder Docker-Container auf diesen Ports bricht die Installation ab.
2. systemd-resolved auf Ubuntu und Port 53 (siehe oben).
3. Debian-Pakete `docker.io`, `containerd`, `runc` müssen vor der Installation aus dem Docker-Repository entfernt werden (**V**, Docker-Doku).
4. Docker und nftables: Firewallregeln müssen über `iptables`/`DOCKER-USER` laufen, nicht über nft-Tabellen (**V**, Docker-Doku).
5. Die erste Verbindung zur eigenen CA ist ungeprüft (TOFU), solange der Client die CA noch nicht kennt. Der Installer muss den Fingerprint der Root-CA ausgeben, und der Client-Installer muss ihn prüfen.
6. Ohne `ca-certificates curl gnupg` schlägt schon der erste Schritt fehl; die Pakete müssen vorab installiert werden.
7. Auf frischen Cloud-Images läuft oft kein Firewall-Dienst; die DOCKER-USER-Regeln müssen aktiv gesetzt werden, sonst erreichen Container das LAN.
