# Spezifikation 05: Installer

Bezug: `docs/spec/01-systemarchitektur.md`, `docs/spec/02-agenten-api.md`

Zwei Einzeiler, beide ohne vorherigen Git-Clone. Jedes Skript lädt ausschließlich Artefakte eines gepinnten GitHub-Releases und prüft deren SHA-256-Prüfsumme.

## Hosting-Maschine

```
curl -fsSL https://github.com/<org>/ai-ploy/releases/download/<version>/install-host.sh \
  | sudo bash -s -- --domain example.com --dns install
```

### Parameter

| Flag | Umgebungsvariable | Standard | Bedeutung |
|---|---|---|---|
| `--domain` | `AIPLOY_DOMAIN` | – (Pflicht) | Basisdomain |
| `--ip` | `AIPLOY_IP` | erkannte primäre IPv4 | Adresse für DNS-Records |
| `--dns` | `AIPLOY_DNS` | `install` | `install` oder `external` |
| `--dns-upstream` | `AIPLOY_DNS_UPSTREAM` | Resolver des Hosts | Upstream-DNS für dnsmasq |
| `--tls` | `AIPLOY_TLS` | `internal` | `internal` oder `acme` |
| `--acme-email` | `AIPLOY_ACME_EMAIL` | – | Pflicht bei `acme` |
| `--exposure` | `AIPLOY_EXPOSURE` | `lan` | `lan` oder `public` |
| `--allow-public-internal-ca` | – | aus | erlaubt `public` mit interner CA |
| `--backup-passphrase-file` | – | wird erzeugt | Passphrase für restic |
| `--backup-repo` | `AIPLOY_BACKUP_REPO` | lokal | restic-Repository |
| `--unattended` | – | aus | automatische Sicherheitsupdates, Firewall-Grundregeln |
| `--non-interactive` | – | automatisch ohne TTY | keine Rückfragen |
| `--dry-run` | – | – | Plan ausgeben, nichts ändern |
| `--upgrade` | – | – | vorhandene Installation aktualisieren |
| `--uninstall`, `--purge` | – | – | entfernen, optional mit Daten |

Regeln: `--exposure public` verlangt `--tls acme` oder ausdrücklich `--allow-public-internal-ca`; im Modus `public` erhalten alle Umgebungen standardmäßig Zugangsschutz `token`.

### Schritte

1. **Vorprüfung.** root; Betriebssystem Debian 12/13 oder Ubuntu 22.04/24.04/26.04; Architektur amd64 oder arm64; Ports 80 und 443 frei (bei `--dns install` auch 53); mindestens 20 GB freier Plattenplatz; mindestens 2 GB RAM; erreichbare Paketquellen. Sonst Abbruch mit klarer Meldung, ohne Änderung.
2. **Grundpakete.** `ca-certificates curl gnupg git jq openssl iptables`.
3. **Docker.** Signierschlüssel nach `/etc/apt/keyrings/docker.asc`, Quelle als deb822-Datei; konkurrierende Distributionspakete nur entfernen, wenn sie installiert sind; `docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin`; `/etc/docker/daemon.json` mit Log-Rotation, `live-restore`, IPv6 aus; Dienst aktivieren. Vorhandene Docker-Installationen werden geprüft (Version, Einstellungen) und nicht blind überschrieben.
4. **Caddy.** Offizielle Paketquelle, Installation, Basiskonfiguration: Admin-API auf Unix-Socket `/run/caddy/admin.sock`, `skip_install_trust`, CA-Name `aiploy`. Die Konfiguration der Umgebungen erzeugt später aiployd.
5. **DNS.** Bei `install`: dnsmasq installieren, den Stub-Listener von systemd-resolved abschalten, `/etc/dnsmasq.d/aiploy.conf` schreiben (`address=/<domain>/<ip>`, `address=/dev.<domain>/<ip>`, `address=/prev.<domain>/<ip>`, `address=/beta.<domain>/<ip>`, `local-service`, Upstream-Server), Port 53 nur für das LAN öffnen. Bei `external`: Records ausgeben.
6. **aiployd.** Verzeichnisse anlegen, Release-Archiv und Prüfsumme laden, prüfen, nach `/usr/local/bin/aiployd` installieren, `/etc/aiploy/config.yaml` schreiben, systemd-Unit mit Härtung aktivieren.
7. **Firewall.** Regeln für `DOCKER-USER` und `INPUT` aus `/etc/aiploy/firewall.sh` anwenden; eine systemd-Unit wendet sie nach jedem Docker-Start erneut an. SSH bleibt unberührt.
8. **Initialisierung.** aiployd legt Datenbank, Master-Schlüssel, `operator`- und `agent`-Token an; Caddy erzeugt die interne CA beim ersten Start; das restic-Repository wird initialisiert.
9. **Selbsttest.** `aiploy selfcheck` deployt das eingebaute Projekt `aiploy-selfcheck`, prüft die HTTPS-URL gegen die eigene CA und zerstört es wieder. Schlägt der Test fehl, endet der Installer mit einem Fehler und einem Hinweis auf `/var/log/aiploy/install.log`.
10. **Ausgabe.** API-URL, `operator`- und `agent`-Token (einmalig), SHA-256-Fingerabdruck der Root-CA, DNS-Records für Router und Clients, der fertige Befehl für die Agent-Maschine.

### Idempotenz, Upgrade, Deinstallation

- Jeder Schritt prüft den Ist-Zustand. Ein erneuter Lauf mit derselben Konfiguration ändert nichts.
- Ein Lauf mit anderer Domain oder anderen Modi bricht ab, solange `/etc/aiploy/config.yaml` existiert, außer mit `--force`.
- `--upgrade`: Datenbank sichern, neues Binary installieren, Migrationen ausführen, Dienst neu starten. Token und CA bleiben erhalten.
- `--uninstall`: Dienste stoppen, Units, Binary, Konfiguration, Firewallregeln und dnsmasq-Konfiguration entfernen. `/var/lib/aiploy`, Docker-Volumes und die CA bleiben erhalten, außer mit `--purge`.

## Agent-Maschine

```
curl -fsSL https://github.com/<org>/ai-ploy/releases/download/<version>/install-agent.sh \
  | bash -s -- --api https://api.example.com --ca-fingerprint sha256:<hex>
```

Der Token wird nicht als Flag übergeben, sondern über die Umgebungsvariable `AIPLOY_TOKEN` oder `--token-file`, damit er nicht in der Prozessliste und der Shell-Historie landet.

### Parameter

| Flag | Bedeutung |
|---|---|
| `--api` | API-URL (Pflicht) |
| `--ca-fingerprint` | SHA-256 der Root-CA; Pflicht, außer die API nutzt ein öffentlich vertrautes Zertifikat |
| `--token-file` | Datei mit dem Agent-Token |
| `--preset` | OMOS-Preset, Standard `openai` |
| `--omos-config` | Pfad oder URL einer fertigen `oh-my-opencode-slim.json`; überspringt den OMOS-Installer |
| `--opencode-version` | Version, auf die `opencode upgrade` nach der Installation geht |
| `--no-omos`, `--no-trust` | OMOS-Installation bzw. Eintrag der CA in den System-Trust-Store überspringen |
| `--dry-run`, `--uninstall` | wie beim Host-Installer |

### Schritte

1. **Vorprüfung.** Nicht-root-Benutzer mit sudo; `curl`, `ca-certificates`; Netzwerk.
2. **OpenCode.** Offizielles Installationsskript; `opencode --version` muss mindestens 2.4.3 sein (Untergrenze von OMOS); bei `--opencode-version` anschließend `opencode upgrade <version>`.
3. **Bun.** Nur wenn weder `bunx` noch `npx` vorhanden sind; offizielles Installationsskript.
4. **OMOS.** `bunx oh-my-opencode-slim@latest install --no-tui --preset=<preset>`. Existiert bereits eine `oh-my-opencode-slim.json`, bleibt sie erhalten; der Installer meldet das, statt zu überschreiben. Bei `--omos-config` wird die Datei gesetzt und der OMOS-Installer übersprungen.
5. **aiploy-Client.** Release-Archiv und Prüfsumme laden, prüfen, nach `~/.local/bin/aiploy` installieren.
6. **CA holen.** `http://ca.<domain>/root.crt` über einfaches HTTP laden, SHA-256 gegen `--ca-fingerprint` prüfen. Bei Abweichung Abbruch mit einer Warnung, dass die Verbindung manipuliert sein könnte. Danach in den System-Trust-Store eintragen (`/usr/local/share/ca-certificates/aiploy.crt`, `update-ca-certificates`) und, falls `libnss3-tools` vorhanden ist, in die NSS-Datenbank von Firefox.
7. **Konfiguration.** `~/.config/aiploy/config.json` mit API-URL, Token, CA-Pfad und Fingerabdruck, Modus 0600.
8. **MCP.** `aiploy mcp` in der OpenCode-Konfiguration registrieren; ein zweiter Lauf überschreibt keinen fremden Eintrag.
9. **Prüfung.** `aiploy ping` und `aiploy whoami`; Ergebnis ausgeben.
10. **Ausgabe.** Nächste Schritte: Provider-Schlüssel als Umgebungsvariable setzen oder `opencode auth login` ausführen; danach kann der erste Agent starten.

## Vertrauensanker beim ersten Kontakt

Der Client kann die CA nicht prüfen, bevor er sie kennt. Der Host-Installer gibt deshalb den Fingerabdruck der Root-CA aus, und der Agent-Installer verlangt ihn als Parameter. Ein Angreifer im LAN, der die erste Abfrage über HTTP umleitet, fällt durch die Fingerabdruckprüfung auf. Der Token wird erst nach erfolgreicher Prüfung an die API gesendet.

## DNS-Records

Im Modus `--dns external` und für den Router im Modus `install`:

```
<domain>            A  <host-ip>   (optional)
ca.<domain>         A  <host-ip>
api.<domain>        A  <host-ip>
*.<domain>          A  <host-ip>
*.dev.<domain>      A  <host-ip>
*.prev.<domain>     A  <host-ip>
*.beta.<domain>     A  <host-ip>
```

Ein einzelner Wildcard `*.<domain>` reicht nicht, weil ein Wildcard nur eine Label-Ebene abdeckt.

## CA-Verteilung an Menschen

Unter `ca.<domain>` liegen die Root-CA als `root.crt` (über HTTP und HTTPS) und eine kurze Anleitung für Linux, macOS, Windows und Firefox. Der Browser-Zugriff auf preview und beta setzt voraus, dass die CA auf dem jeweiligen Gerät installiert ist.

## Was der Installer nicht tut

- Keine automatische Änderung von DHCP- oder Router-Einstellungen. Im Modus `install` müssen die Clients den DNS-Dienst des Hosts als Resolver nutzen; der Installer gibt die Adresse aus.
- Kein Eingriff in bestehende Firewalls, außer den beschriebenen Container-Regeln und, bei `--unattended`, dem Öffnen von 80, 443 und 53 für das LAN.
- Kein Import bestehender Projekte.
