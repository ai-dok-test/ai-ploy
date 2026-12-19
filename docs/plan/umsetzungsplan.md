# Umsetzungsplan

Bezug: `docs/intent/ai-ploy.md`, `docs/adr/0001-plattform-basis.md`, `docs/spec/*.md`

Reihenfolge nach Risiko: Die riskantesten Annahmen werden zuerst geprüft, nicht die bequemsten Funktionen gebaut.

**Status 2026-12-19: Phase 0–4 gebaut und in LXC-Containern (Debian 13) verifiziert, Phase 5 (Abschluss) im Wesentlichen erreicht.** Nachweise und offene Punkte: `docs/plan/phase1-fortschritt.md` und `docs/plan/verifikation.md`. Ubuntu/arm64-Matrix und ACME-Gegentest mit echter Domain stehen noch aus.

## Phase 0 — Spikes und Fundament

Kein Produktcode. Ziel: die Entscheidung aus ADR 0001 belastbar machen und das Testfundament legen.

| Spike | Frage | Ergebnis |
|---|---|---|
| S1 | Caddy `tls internal` plus Admin-API plus Compose-Stack ergibt auf einer frischen Debian-13-VM eine erreichbare HTTPS-URL | URL erreichbar, CA herunterladbar, Konfiguration zur Laufzeit über die API ersetzt |
| S1b | Die Container-Netzregeln (`DOCKER-USER`, `INPUT`) greifen auf der installierten Docker-Version | Container erreicht weder Host-API noch LAN noch ein zweites Stack-Netz; die Regeln überstehen einen Docker-Neustart |
| S2 | Der Policy-Validator lehnt einen Korpus böswilliger Compose-Dateien vollständig ab, und der Override neutralisiert gefährliche Felder auch ohne Validator | mindestens 30 böswillige Dateien abgelehnt, 10 gutartige Stacks akzeptiert; mit abgeschaltetem Validator bleibt ein gefährlicher Stack wirkungslos |
| S3 | Rootless Docker mit Caddy auf dem Host | Entscheidung mit gemessenem Aufwand und Nutzen (optional) |
| S4 | Nur falls Option B weiterverfolgt wird: Dokploy per API steuern, lokales Zertifikat, Isolation, Logs | Vergleich zu S1 mit Zahlen |

Zusätzlich: Repository-Gerüst (Go-Modul, Lint, Migrationen), Release-Pipeline mit Artefakten und Prüfsummen, Testumgebung mit drei VMs (Agent, Host, Client) in einem isolierten Netz.

**Exit:** S1 und S2 grün; ADR bestätigt oder angepasst; Testumgebung läuft in CI.

## Phase 1 — Der dünnste nutzbare Pfad

Ein Agent legt ein Projekt an, deployt nach dev und bekommt eine gesunde HTTPS-URL.

- **Steuerung:** SQLite-Store mit Migrationen; Token-Authentifizierung; Projekte mit Deploy-Key; Umgebung `dev`; Deployment-Pipeline (Fetch, Validierung, Override, Build, Start, Health-Check); Caddy-Konfiguration aus dem Ist-Zustand; Endpunkte für Status und Logs; minimales Audit-Log.
- **Client:** `aiploy mcp` mit `project_create`, `project_verify`, `env_deploy`, `deployment_status`, `env_logs`, `whoami`; Konfigurationsdatei; CA-Behandlung.
- **Installer:** `install-host.sh` (Docker, Caddy, aiployd, Token, Selbsttest) und `install-agent.sh` (OpenCode, Bun, OMOS, Client, CA, MCP-Eintrag).
- **Doku:** Schnellstart.

**Exit:** Auf einer frischen Debian-13-VM und einer frischen Ubuntu-24.04-VM installieren die beiden Einzeiler; ein Agent legt ein Projekt an, deployt einen Compose-Stack nach dev und erhält eine HTTPS-URL, unter der die App gesund läuft; Status und Logs sind lesbar.

## Phase 2 — Kanäle und Reconciliation

- Umgebungen `preview` und `beta`; Reconciler mit Polling; Tag-Muster für beta; Pin und automatischer Rollback; Drift-Anzeige; `reconcile`-Endpunkt.
- Rollback-Endpunkt und Aufbewahrung der letzten fünf Image-Stände.

**Exit:** Ein Commit auf `main` erscheint in preview, ein Beta-Tag in beta, jeweils spätestens im nächsten Intervall und sofort nach Anstoß. Ein fehlerhafter Commit lässt preview auf dem letzten guten Stand und meldet den Fehler. Der Agent kann den Ref in preview und beta nicht wählen.

## Phase 3 — Härtung

- Vollständiger Policy-Validator gegen den Korpus; `!reset` im Override; Netzwerk-Isolation und Firewall-Unit; Ressourcenlimits, Quoten, Plattenwächter.
- Secrets: Verschlüsselung, Env-Datei, keine Rückgabe.
- Reservierte Namen; Projekt-Scopes für Tokens; Rate-Limits; Soft-Delete mit Volumen-Aufbewahrung; Zugangsschutz `token`; vollständiges Audit-Log.

**Exit:** SEC-01 bis SEC-08 grün (siehe `docs/plan/verifikation.md`).

## Phase 4 — Betrieb

- TTL und Aufräumen (Images, Build-Cache, Logs, verwahrte Volumes).
- Backups der beta-Volumes mit restic, Wiederherstellung.
- DNS-Modi `install` und `external` einschließlich systemd-resolved; TLS-Modi `internal` und `acme`; Exposition `lan` und `public`.
- `aiploy doctor`, `--upgrade`, `--uninstall`, `aiploy backup-state`.

**Exit:** FEAS-05, FEAS-06, FEAS-07, OPS-01 bis OPS-04 grün.

## Phase 5 — Abschluss

- Vollständige Testmatrix auf Debian 12/13 und Ubuntu 22.04/24.04/26.04.
- Abgleich des Bedrohungsmodells mit der Implementierung.
- Runbook: Backup und Wiederherstellung, Token-Rotation, CA-Rotation, Vorfallreaktion.
- Release v0.1.0 mit Prüfsummen und README.

**Exit:** Alle Nachweise aus `docs/plan/verifikation.md` liegen vor; die bekannten Restrisiken sind dokumentiert.

## Abhängigkeiten

```
S1 ──▶ Phase 1 ──▶ Phase 2 ──┐
S2 ──▶ Phase 3 ──────────────┼──▶ Phase 5
            Phase 4 ──────────┘
```

Phase 3 und Phase 4 lassen sich teilweise parallel bearbeiten, sobald Phase 1 steht. Innerhalb einer Phase sind vier Spuren mit getrennten Schreibbereichen sinnvoll: Steuerung, Client, Installer, Tests.

## Was vor Phase 1 entschieden sein muss

- Name des GitHub-Kontos oder der Organisation für Releases (steht in den Einzeilern).
- Provider und Preset für die Agent-Maschine (`--preset`).
- Ob arm64 unterstützt werden muss (ändert die Release-Artefakte und die Testmatrix).
- Wie die Backup-Passphrase verwaltet wird.

## Nicht in v1

production, Dashboard für Menschen, mehrere Nutzer, Webhooks, Cluster und Skalierung, Backups für dev und preview, private Container-Registries, Blue-Green-Deployments.
