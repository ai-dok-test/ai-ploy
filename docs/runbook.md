# Runbook — ai-ploy Betrieb

Für den Betreiber (operator). Alle Befehle auf dem Hosting-Host als root, außer
wo anders angegeben.

## Installation und Upgrade

```bash
# Erstinstallation (frische Debian-13-/Ubuntu-24.04-Maschine)
curl -fsSL <release-url>/install-host.sh | bash -s -- --domain example.com --dns external
# oder mit lokalem Binary (Test/Entwicklung):
AIPLOY_BINARY=/pfad/aiployd bash install/install-host.sh --domain example.com --dns external

# Upgrade: Installer erneut mit neuem Release ausführen.
# Er ist idempotent: DB, Master-Key, Tokens und CA bleiben erhalten,
# aiployd wird neu gestartet, Migrationen laufen automatisch.
curl -fsSL <release-url>/install-host.sh | bash -s -- --domain example.com --release <release-url>
```

Agent-Maschine:

```bash
curl -fsSL <release-url>/install-agent.sh | bash -s -- \
  --api https://api.example.com \
  --ca-fingerprint sha256:<aus-host-installer> \
  --token-file /pfad/agent-token
```

## Täglicher Betrieb

| Aufgabe | Befehl / Weg |
|---|---|
| Status der Plattform | `aiploy doctor` (Client) oder `GET /v1/health` |
| Übersicht aller Projekte | `GET /v1/overview` (operator) |
| Wer hat was getan? | `GET /v1/audit` (operator), 180 Tage aufbewahrt |
| Läuft ein Deployment fest? | `journalctl -u aiployd -f`, Build-Logs unter `/deployments/{id}/logs?stream=build` |
| Deployments stoppen | Umgebung zerstören: `DELETE /v1/projects/{p}/environments/{env}` |

Automatisch läuft bereits: Reconciler (120 s), TTL-Cleanup (dev 7 d, preview 14 d
Inaktivität; täglich), Docker-Prune, tägliche beta-Backups.

## Backup und Wiederherstellung

Drei Dinge getrennt sichern:

1. **Plattform-Zustand** (Datenbank, Master-Key, Deploy-Keys, CA-Dateien):
   ```bash
   /usr/local/bin/aiployd backup-state /pfad/backup-YYYYMMDD
   chmod -R go-rwx /pfad/backup-YYYYMMDD   # enthält Schlüssel!
   ```
2. **beta-Volumes:** über die API (`POST …/environments/beta/backups`, operator)
   zusätzlich zum Tagesjob; Repository unter `/var/lib/aiploy/backups/restic`,
   Passphrase in `/etc/aiploy/restic-passphrase` (getrennt sichern!).
3. **Projektdaten** außerhalb der Plattform (Git-Repos auf GitHub): dev/preview
   lassen sich jederzeit neu deployen.

Wiederherstellung auf einem neuen Host:

1. Host-Installer mit gleicher Domain ausführen (legt frische DB/CA an).
2. Dienst stoppen: `systemctl stop aiployd`.
3. `aiploy.db` und `master.key` aus dem State-Backup nach `/var/lib/aiploy/`
   kopieren, `keys/` und `config.yaml` nach `/etc/aiploy/config.yaml` bzw.
   `/var/lib/aiploy/keys/` wiederherstellen. **Wichtig:** vorher
   `aiploy.db-wal` und `aiploy.db-shm` der frischen Installation entfernen,
   sonst überschreibt die alte WAL-Datei die restaurierte Datenbank
   (im Restore-Drill erlebt).
4. CA-Dateien nach `/var/lib/caddy/.local/share/caddy/pki/authorities/local/`
   zurückkopieren (falls die CA übernommen werden soll; sonst bleibt die neue
   CA und Clients müssen sie neu vertrauen).
5. `systemctl start aiployd caddy` — Routen werden aus der DB neu erzeugt.
6. beta-Volumes: restic-Repository und Passphrase wiederherstellen, dann per
   API `POST …/backups/{id}/restore` (operator) für jede beta-Umgebung.

## Token-Rotation

```bash
# Neues Agent-Token erzeugen (operator), altes widerrufen:
aiploy ... # Client mit operator-Token:
POST /v1/tokens {"name":"agent-2026-12","role":"agent"}
DELETE /v1/tokens/{alte-id}
```

Danach auf der Agent-Maschine `~/.config/aiploy/config.json` mit dem neuen
Token aktualisieren (oder Installer mit `--token-file` neu laufen lassen).
Bootstrap-Tokens stehen nur beim ersten Start in
`/var/lib/aiploy/bootstrap-tokens.txt` (Modus 600); nach der ersten
Einrichtung das Original sicher verwahren und die Datei löschen.

## CA-Rotation

Es gibt keine Revocation für eine private Root. Rotation heißt:

1. Neue CA erzeugen: Caddy-Datenverzeichnis der CA sichern/entfernen und
   `systemctl restart caddy` (Caddy erzeugt eine neue Root) — oder geplante
   Rotation über ein von einer Offline-Root signiertes Intermediate (spätere
   Härtungsoption, siehe `docs/spec/06-sicherheit.md`).
2. Neue Root unter `ca.<domain>/root.crt` verteilen; Fingerabdruck an die
   Agent-Installer ausgeben. Clients installieren die neue Root zusätzlich
   oder ersetzen die alte (`update-ca-certificates` nach Austausch der Datei
   `/usr/local/share/ca-certificates/aiploy.crt`).
3. Alte Root aus den Trust-Stores entfernen.

## Vorfallreaktion (Host kompromittiert)

1. Netz vom Host trennen bzw. API/Ports sperren (Firewall, Router).
2. `aiployd` und Caddy stoppen; Snapshot des Hosts für die Analyse ziehen.
3. Alle Tokens widerrufen (DB ist Teil des Backups; notfalls neu aufsetzen).
4. Deploy-Keys in GitHub für alle Projekte widerrufen/rotieren (nur lesend,
   aber missbrauchbar zum Lesen der Repos).
5. Alle Secrets aller Umgebungen rotieren (API `PUT …/secrets`).
6. CA als kompromittiert behandeln: neue CA aufsetzen (s. o.), Clients neu
   vertrauen lassen.
7. beta-Backups aus dem restic-Repository prüfen (`restic check`), Passphrase
   rotieren, falls sie auf dem Host lag.

## Bekannte Grenzen (Stand v0.1.0)

- production ist nicht Teil dieser Plattform (eigener Server, später).
- Kein Dashboard; Betrieb über API/CLI/MCP.
- preview/beta-Deployments sind kein Blue-Green (kurze Unterbrechung beim Wechsel).
- ACME-Modus (`--tls acme`) nutzt HTTP-01; für nicht öffentlich erreichbare
  Domains internen Modus verwenden.
- Ubuntu ist im Installer vorgesehen, aber abschließend nur auf Debian 13 in
  LXC-Containern verifiziert (siehe `docs/plan/verifikation.md`).
