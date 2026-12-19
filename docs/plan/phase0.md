# Phase 0 — Spikes

Bezug: `docs/plan/umsetzungsplan.md`, `docs/plan/verifikation.md`, `docs/adr/0001-plattform-basis.md`

Phase 0 prüft die riskantesten Annahmen, bevor Produktcode entsteht. Jeder Spike ist ein
eigenständiges Skript, das auf einer frischen VM als root läuft und am Ende zählt, was
bestanden und was fehlgeschlagen ist. Exit-Code 0 heißt: alle Prüfungen bestanden.

## Voraussetzungen auf der VM

- Frisches Debian 13 (trixie) oder Ubuntu 24.04, amd64 oder arm64, mindestens 20 GB Platte.
- Internet-Zugang zu den Paketquellen von Debian/Ubuntu, Docker und Caddy.
- Ports 80 und 443 sind frei. Die Skripte installieren Grundpakete, Docker und Caddy selbst.
- Kein vorhandener Docker-Container auf Port 80/443, sonst bricht der Caddy-Teil ab.

Das Repository muss auf der VM liegen (zum Beispiel per `git clone` oder per `scp`).
Die Einzeiler-Installer aus `docs/spec/05-installer.md` sind nicht Teil von Phase 0.

```bash
git clone <repo-url> ai-ploy
cd ai-ploy
```

## Reihenfolge und Befehle

### S1 — Caddy plus Compose

Prüft: `tls internal` mit eigener CA, Auslieferung der Root-CA über HTTP und HTTPS,
kein Zugriff auf den privaten Schlüssel, HTTPS-Route zu einem Compose-Stack über einen
veröffentlichten Loopback-Port, HTTP-Redirect auf 308, dynamisches Neuladen über die
Admin-API, Container-Vorgaben (`privileged`, Capabilities, `no-new-privileges`, Loopback-Bindung)
und ein Rollback ohne Build.

```bash
sudo bash spikes/s1-caddy-compose/run.sh
```

Lokal ohne Docker und ohne root (prüft den Caddy-Teil gegen einen Python-HTTP-Server):

```bash
bash spikes/s1-caddy-compose/local-caddy-smoke.sh
```

### S1b — Container-Netzregeln

Prüft mit `install/firewall.sh`: Container erreichen weder Host-API noch LAN-Host noch
Cloud-Metadaten noch einen anderen Stack noch den Docker-Socket — weder vor noch
nach einem Docker-Neustart. Der LAN-Host wird als eigener Netz-Namespace auf derselben
VM simuliert, damit keine zweite Maschine nötig ist.

```bash
sudo bash spikes/s1b-network/run.sh
```

### S2 — Policy-Validator

Prüft den Korpus aus `test/compose-corpus/` (60 böswillige, 15 gutartige Fälle) gegen die
echte Auflösung durch `docker compose config` und zusätzlich, ob der Plattform-Override
gefährliche Felder auch ohne Validator neutralisiert (`!reset`).

```bash
sudo bash spikes/s2-policy/run.sh
```

Lokal ohne Docker:

```bash
bun spikes/s2-policy/local-check.js
python3 -m unittest spikes/s2-policy/test_policycheck.py
```

## Was zurückkommen muss

Pro Spike die komplette Ausgabe (die `PASS`/`FAIL`-Zeilen und die Abschlusszeile) sowie
bei einem Fehlschlag das genannte Log:

| Spike | Log bei Fehlschlag |
|---|---|
| S1 | `/opt/aiploy-spike/up.log`, `journalctl -u caddy -n 50` |
| S1b | `/opt/aiploy-spike-s1b/probe1.txt`, `/opt/aiploy-spike-s1b/probe2.txt` |
| S2 | `/opt/aiploy-spike-s2/config.err`, `/opt/aiploy-spike-s2/neutralized.err` |

Danach entscheidet Phase 0 über ADR 0001: Bestätigen, anpassen oder auf Option B
(Dokploy plus eigene API-Schicht) wechseln.

## Ergebnisse (2026-12-19, Debian 13, LXC-Container 10.10.10.31/.32)

- **S1: 20/20 PASS** auf 10.10.10.31 — Caddy-Repo (Cloudsmith), interne CA, Root-Auslieferung über HTTP/HTTPS, HTTPS-Route zu Compose-Stack über Loopback-Port, 308-Redirect, dynamisches Neuladen, Container-Vorgaben und Rollback ohne Build. Docker Engine 29.10.2, Compose v5.8.1, Caddy 2.11.9.
- **S1b: 26/26 PASS** auf 10.10.10.32 — alle Isolations-Sonden vor und nach Docker-Neustart gesperrt (Host-Gateway, Host-LAN, LAN-Host, Metadaten, fremder Stack per IP und Name, Docker-Socket), Internet bleibt erreichbar, Firewall-Unit übersteht den Docker-Neustart.
- **S2: 76/76 PASS** auf 10.10.10.32 (60 böswillige Dateien, darunter `extends`- und `include`-Fälle, 15 gutartige Dateien, Override-Neutralisierung) plus 18 Unit-Tests ohne Skip auf der VM.
- **Rückfalloption B (Dokploy) ist nicht nötig geworden.** Die drei tragenden Annahmen (Caddy-CA zur Laufzeit, Netz-Isolation per Firewall-Regeln, Policy-Validator plus Override) halten auf Debian 13.

## Befunde aus den Spikes (in Skripte und Specs eingearbeitet)

1. **Caddy-Apt-Datei heißt `debian.deb.txt`** (eine Datei für Debian und Ubuntu, Suite `any-version`) — nicht `deb.debian.txt`. Voraussetzungen: `debian-keyring`, `debian-archive-keyring`, `apt-transport-https`.
2. **Policy vor Override prüfen.** Die Prüfung läuft gegen die Datei des Agenten allein; der Plattform-Override setzt selbst Ports, Logging und Labels, die die Policy sonst als Verstoß melden würde.
3. **Erster HTTPS-Handshake kann fehlschlagen.** Während der ersten Zertifikatsausstellung antwortet Caddy mit TLS-`internal error`; der Client muss kurz wiederholen, bis das Blattzertifikat im Cache liegt. Spätere Deployments sind nicht betroffen.
4. **veth-Namen höchstens 15 Zeichen** (IFNAMSIZ). `veth-aiploy-host` wird mit `Attribute failed policy validation` abgelehnt.
5. **Keine Default-Route im simulierten LAN-Namespace.** Pythons `http.server` hängt sonst beim Reverse-DNS für die Bind-Adresse, bevor der Socket lauscht. Antworten laufen über die verbundene Route.
6. **Compose v5 verwirft `env_file` und `mem_swappiness`** in der aufgelösten Ausgabe; `env_file` wird zur Laufzeit aber gelesen. Der Validator scannt deshalb zusätzlich die Rohdateien (inkl. `include`/`extends`).
7. **npipe-Volumes erscheinen als `bind`** mit Quelle `//./pipe/...` in der Auflösung; der Validator erkennt das Muster gesondert.
8. **`!override` ersetzt Listen, `!reset` mit Wert löscht.** Ports und `security_opt` im Plattform-Override brauchen `!override`, gelöschte Felder `!reset`.

## Bekannte Stolpersteine

Diese Punkte sind in den Skripten bereits berücksichtigt, stehen hier aber zur
Fehlerdiagnose bereit:

1. **Caddy installiert sonst seine Root-CA in den System-Trust-Store.** Ursache ist
   `skip_install_trust` in der globalen Konfiguration oder eine abweichende CA-ID.
   Der Plattform-Whitelist-Test in `local-caddy-smoke.sh` meldet eine Veränderung
   des Trust-Stores als Fehlschlag.
2. **Der Redirect muss 308 sein.** `permanent` in Caddy ist 301; 301 ist für
   POST-Anfragen nicht durchgehend sicher.
3. **Blattzertifikate hängen am Intermediate, nicht an der Root.** Die Kette wird
   deshalb mit `openssl verify` gegen die ausgelieferte Root und das mitgelieferte
   Intermediate geprüft, nicht über den Issuer-Namen.
4. **Der Admin-Endpunkt über einen Unix-Socket** braucht eine `RuntimeDirectory`-Zeile
   im systemd-Unit; S1 setzt sie als Drop-in.
5. **Docker veröffentlicht Container-Ports an allen Adressen** und umgeht ufw. Deshalb
   bindet die Plattform ausschließlich an `127.0.0.1` und filtert in `DOCKER-USER`.
6. **systemd-resolved belegt auf Ubuntu Port 53.** Für den DNS-Modus `install` muss der
   Stub-Listener abgeschaltet werden (siehe `docs/spec/05-installer.md`); Phase 0 prüft
   das noch nicht.

## Grenzen von Phase 0

- Kein mTLS, kein Egress-Filter über die beschriebenen Regeln hinaus, kein Rootless Docker.
- S3 (Rootless Docker) ist optional und braucht ein eigenes Skript.
- S4 (Dokploy-Gegenprobe) ist nur nötig, falls Option B wieder in Betracht kommt.
- Die Spikes hinterlassen Artefakte (Container, Caddy-Konfiguration, Firewall-Regeln).
  Auf einer frischen VM ist das beabsichtigt; `KEEP=1` hält die Verzeichnisse für die
  Analyse offen.
