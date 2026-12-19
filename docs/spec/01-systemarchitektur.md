# Spezifikation 01: Systemarchitektur

Bezug: `docs/intent/ai-ploy.md`, `docs/adr/0001-plattform-basis.md`

## Überblick

Zwei Maschinen, eine Grenze dazwischen: die HTTPS-API.

```
Agent-Maschine                          Hosting-Maschine
─────────────────                       ─────────────────
OpenCode + OMOS                         aiployd (Steuerung, root, systemd)
aiploy (MCP-Server, stdio)  ──HTTPS──▶  Caddy (systemd, :80/:443, interne CA)
Git, gh, Docker-CLI optional            Docker Engine + Compose v2 + BuildKit
                                        dnsmasq (optional, :53)
                                        SQLite, Logs, Backups unter /var/lib/aiploy
```

Kein SSH, kein Docker-Socket, kein Host-Shell-Zugriff für die Agent-Maschine. Der Hosting-Host ist die einzige Stelle, die Container startet.

## Komponenten

### aiployd — Steuerung

Ein Go-Binary als systemd-Dienst. Es ist die einzige Komponente mit Zugriff auf den Docker-Socket und den Zustand.

Aufgaben:

- Agenten-API (REST) mit Token-Authentifizierung, Rechten, Quoten, Rate-Limits und Audit-Log
- Projekte, Umgebungen, Deployments verwalten (SQLite)
- Git auschecken, Compose-Dateien prüfen, Override erzeugen, bauen, starten, Health-Check, Rollback
- Caddy-Konfiguration aus dem tatsächlichen Zustand erzeugen und über die Admin-API laden
- Reconciler für preview (`main`) und beta (Beta-Tags)
- Secrets verschlüsselt speichern und als Env-Datei injizieren
- Backups der beta-Volumes mit restic
- Aufräumen: TTL, Image- und Build-Cache-Bereinigung, Log-Aufbewahrung
- Plattform-Health und Selbsttest

### Caddy — Reverse Proxy und CA

Läuft als systemd-Dienst auf dem Host, nicht in einem Container.

- Terminiert HTTP und HTTPS auf :80 und :443.
- Stellt Zertifikate aus der internen CA aus (`tls internal`), pro Host, mit automatischer Erneuerung.
- Liefert die Root-CA unter `ca.<domain>` aus, über HTTP (ohne Redirect) und über HTTPS.
- Leitet `api.<domain>` an aiployd auf `127.0.0.1:8080` weiter.
- Leitet jede Umgebung `<project>.<env-kürzel>.<domain>` an den veröffentlichten Loopback-Port des Web-Service weiter.
- Die Konfiguration wird vollständig von aiployd als JSON erzeugt und über die Admin-API (Unix-Socket) geladen. Es gibt keine von Hand gepflegte Caddyfile für Umgebungen.

Warum auf dem Host und nicht im Container: Der CA-Schlüssel bleibt außerhalb von Docker, Caddy braucht keinen Docker-Socket, und es gibt kein gemeinsames Netz zwischen Stacks.

### Docker Engine, Compose v2, BuildKit

- Rootful Docker in v1. Jede Umgebung ist ein Compose-Projekt mit eigenem Namen `aiploy-<project>-<env>`.
- Der Web-Service wird als einziger auf `127.0.0.1::<port>` veröffentlicht. Der Agent darf in seiner Compose-Datei keine Ports veröffentlichen.
- Alle anderen Services sind nur im projekteigenen Netz erreichbar.

### dnsmasq — optionaler lokaler DNS

Nur im Modus `--dns install`. Löst `<domain>` sowie `*.dev`, `*.prev`, `*.beta` auf die Host-IP auf und rekursiert nur für das lokale Netz. Im Modus `--dns external` gibt der Installer die nötigen Records aus.

### aiploy — Client auf der Agent-Maschine

Ein Go-Binary mit zwei Aufgaben:

- `aiploy mcp`: MCP-Server über stdio, den OpenCode verwaltet. Stellt die Plattform als typisierte Werkzeuge bereit.
- `aiploy <befehl>`: CLI für Menschen und Skripte (Status, Logs, Tokens, Doctor).

Konfiguration in `~/.config/aiploy/config.json` (Modus 0600): API-URL, Token, CA-Fingerabdruck.

## Zustand auf dem Hosting-Host

| Pfad | Inhalt |
|---|---|
| `/etc/aiploy/config.yaml` | Domäne, Modi, Version, DNS- und TLS-Einstellungen |
| `/var/lib/aiploy/aiploy.db` | SQLite: Projekte, Umgebungen, Deployments, Tokens, Audit-Log, Secrets (verschlüsselt) |
| `/var/lib/aiploy/master.key` | Schlüssel für Secrets, Modus 0600, root |
| `/var/lib/aiploy/keys/<project>/` | Deploy-Key je Projekt |
| `/var/lib/aiploy/work/<project>/<env>/` | Git-Checkout für das nächste Deployment |
| `/var/lib/aiploy/logs/` | Build-Logs je Deployment |
| `/var/lib/aiploy/backups/` | restic-Repository für beta-Volumes |
| `/var/lib/caddy/…/pki/authorities/local/` | Root- und Intermediate-Schlüssel der internen CA |

Der Zustand ist klein und lässt sich mit `aiploy backup-state` vollständig sichern (Datenbank, Master-Key, CA, Deploy-Keys).

## Datenfluss eines Deployments

1. Agent ruft `deploy` auf (MCP) → `POST /v1/projects/{p}/environments/{e}/deployments`.
2. aiployd prüft Token, Recht, Quote, Namen und Ref. Bei preview und beta wird der Ref nicht vom Agenten bestimmt, sondern aus dem Soll-Zustand übernommen.
3. Fetch: `git fetch` im Checkout der Umgebung, Checkout des Refs, SHA festhalten.
4. Validierung: `docker compose config` auflösen, Policy prüfen, `aiploy.yaml` lesen.
5. Override erzeugen: Ressourcenlimits, Sicherheitsvorgaben, Image-Tags, Port, Env-Datei.
6. Build: `docker compose build`, Log in Datei, bei Fehler Abbruch mit Log-Auszug.
7. Start: `docker compose up -d --remove-orphans`.
8. Health-Check: HTTP-Proben gegen `http://127.0.0.1:<port><health.path>`.
9. Erfolg: Umgebung auf `ready`, Caddy-Konfiguration neu laden, URL zurückgeben.
10. Fehlschlag: Deployment `failed` mit Fehlercode und Log-Auszug. In preview und beta automatischer Rollback auf den letzten guten Stand; in dev bleibt der fehlerhafte Stand stehen, damit der Agent Logs lesen kann.

## Zentrale Entwurfsentscheidungen

| Entscheidung | Begründung | Alternative |
|---|---|---|
| Caddy auf dem Host | CA-Schlüssel außerhalb von Docker, kein gemeinsames Netz, kein Docker-Socket für den Proxy | Caddy im Container, an jedes Stack-Netz angehängt |
| Rootful Docker in v1 | einfach und robust; Härtung über Policy, keine veröffentlichten Ports, restriktive Container-Vorgaben, DOCKER-USER-Regeln | Rootless Docker (Spike S3) |
| Go, ein Binary | keine Laufzeitabhängigkeit, einfache Installation und Aktualisierung | TypeScript/Bun |
| SQLite | eine Datei, leicht zu sichern, ausreichend für einen Host | PostgreSQL |
| REST plus MCP-Server | REST als stabiler Vertrag, MCP für typisierte Werkzeuge im Agenten | nur CLI |
| Projekteigene Netze, nur Loopback-Ports | Isolation per Konstruktion | gemeinsames Proxy-Netz |
| Caddy-Konfiguration aus dem Ist-Zustand | nach einem Absturz oder Neustart selbstheilend | inkrementelle Routen-Änderungen |

## Fehler- und Wiederherstellungsverhalten

- **aiployd startet neu:** nicht abgeschlossene Deployments werden als `failed` markiert; aiployd liest die tatsächlich veröffentlichten Ports aus Docker und lädt die Caddy-Konfiguration neu.
- **Docker startet neu:** Container starten mit `restart: unless-stopped`; Routen bleiben gültig, weil ein Neustart desselben Containers die Portbindung behält.
- **Caddy fällt aus:** Umgebungen sind nicht erreichbar; aiployd meldet es über `/v1/health` und lädt die Konfiguration beim nächsten Start erneut.
- **Host-Neustart:** systemd startet Docker, Caddy, dnsmasq, aiployd in dieser Reihenfolge.

## Repository-Layout für die Umsetzung

```
cmd/aiployd/            Steuerung
cmd/aiploy/             Client (MCP-Server und CLI)
internal/api/           HTTP-Handler, Authentifizierung, Rechte, Rate-Limits
internal/store/         SQLite-Zugriff und Migrationen
internal/deploy/        Git, Compose-Policy, Override, Build, Start, Health, Rollback
internal/proxy/         Caddy-JSON erzeugen und laden
internal/reconcile/     Soll-Ist-Abgleich für preview und beta
internal/secrets/       Verschlüsselung und Env-Dateien
internal/backup/        restic für beta-Volumes
internal/cleanup/       TTL, Image- und Log-Bereinigung
install/                install-host.sh, install-agent.sh
test/e2e/               Ende-zu-Ende-Tests auf frischen VMs
test/security/          Isolations-, Policy- und Rechte-Tests
test/compose-corpus/    böswillige Compose-Dateien
```
