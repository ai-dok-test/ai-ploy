# Phase 1 — Fortschritt und Übergabestand

Zuletzt aktualisiert: 2026-12-19, ~19:30 UTC (20:30 Berlin). Diese Datei wird laufend
fortgeschrieben, damit bei einer neuen Session oder einem API-Fehler nahtlos
weitergemacht werden kann.

## Ausgangslage

- Phase 0 abgeschlossen und grün: S1 20/20 (.31), S1b 26/26 (.32), S2 76/76 (.32).
  Ergebnisse und Befunde: `docs/plan/phase0.md`. ADR 0001 ist bestätigt.
- Testmaschinen (LXC, Debian 13, systemd, je 20 GB / 4 GB RAM, SSH als root mit
  Schlüssel `id_ed25519_test03`):
  - `10.10.10.31`, Hostname `test-03` — Hosting-Host für die Phase-1-Tests.
  - `10.10.10.32`, Hostname `test-04` — Agent-/Client-Maschine und S1b/S2-Maschine.
- Test-Domain: `test-03.lan` (Hosting-Host). `test-03.lan`/`test-04.lan` stehen in den
  `/etc/hosts` beider Container. Subdomains (`ca.`, `api.`, `<projekt>.dev.`) werden für
  die Tests in die `/etc/hosts` beider Container eingetragen (noch zu tun, s. u.).
  Die öffentliche Wildcard `*.brof.io` zeigt auf die FritzBox und wird nicht benutzt.
- Go 1.25.5 liegt unter `/tmp/opencode/go/bin/go` (Tarball von go.dev). Neuinstallation:
  `curl -fsSL https://go.dev/dl/go1.25.5.linux-amd64.tar.gz | tar -xz -C /tmp/opencode`.
- Minimax-Subagenten sind ab ~21:00 Berlin wieder verfügbar; bis dahin wird direkt gebaut.

## Phase-1-Umfang (laut Umsetzungsplan)

Ziel (Exit-Kriterium): Beide Einzeiler installieren auf einer frischen Maschine; ein
Agent legt per MCP ein Projekt an, deployt einen Compose-Stack nach `dev` und bekommt
eine gesunde HTTPS-URL; Status und Logs lesbar.

- [x] `aiployd`: Konfiguration, SQLite-Store (modernc.org/sqlite), Token-Auth (operator/agent, Projekt-Scope), AES-GCM-Secrets, Audit-Log
- [x] API: Projekte (mit Deploy-Key), Umgebungen (`dev`; preview/beta antworten Phase-1 mit 409), Deployments, Status, Logs, Secrets, Tokens, Health
- [x] Deployment-Pipeline: Git-Fetch, Policy-Validierung (eingebettetes Python aus S2), Override (`!override`/`!reset`), Build, Start, Health-Check, Caddy-Reload
- [x] Caddy-Konfiguration wird in Go aus dem Ist-Zustand erzeugt und über Admin-Socket geladen
- [x] `aiploy`-Client: CLI + MCP-Server (stdio) mit den Werkzeugen aus Spec 02
- [x] `install-host.sh`: Docker, Caddy, aiployd, Firewall, Tokens (EXIT=0 auf .31, Domain `test-03.lan`)
- [x] `install-agent.sh`: OpenCode v2.6.4, Bun, OMOS, Client, CA-Vertrauen, MCP-Eintrag (EXIT=0 auf .32)
- [x] Ende-zu-Ende-Test: API-Deploy (shop, dep erfolgreich, HTTPS `ok`) und MCP-E2E (mcp-shop per Werkzeuge deployt, Status/Logs gelesen, HTTPS von .32 verifiziert)
- [x] Fortschrittsdokument und Spec-Abweichungen aktualisieren (laufend); Spec 04 korrigiert (`!override`, Roh-Scan)

**Phase 1 EXIT erfüllt (2026-12-19).** Gefundene und behobene Fehler: `ProtectHome` brach Docker (eigenes HOME im State-Dir), `enable --now` startet aiployd nicht neu (jetzt `restart`), Bun-Installer braucht `unzip`.

## Entscheidungen für Phase 1 (bewusste Vereinfachungen)

1. **Policy-Validator bleibt das Python-Skript aus Spike S2** und wird per `go:embed`
   in aiployd eingebettet und mit `python3` ausgeführt (Zielhost installiert
   `python3-yaml`). Die 76 Korpus-Fälle laufen damit unverändert. Portierung nach Go
   ist dokumentierte Schuld für Phase 3, kein Blocker.
2. **Nur Umgebung `dev`** in der API (preview/beta folgen in Phase 2 per Reconciler).
   Die API antwortet für `preview`/`beta` mit `501 not_implemented` bzw. legt sie an,
   deployt aber nicht — besser: `409` mit Hinweis. Zu entscheiden beim Bauen; im
   Fortschritt vermerken.
3. **Secrets** werden von Anfang an mit AES-GCM verschlüsselt (Master-Key-Datei),
   aber nur einfach per Env-Datei an Compose übergeben.
4. **Caddyfile-Generierung in Go** nach dem Muster aus `spikes/lib/caddyfile.sh`
   (globale Optionen, `ca_files`-Snippet, Routen, optional Basic-Auth).
5. **MCP-Server minimal**: JSON-RPC über stdio (`initialize`, `ping`, `tools/list`,
   `tools/call`), zeilenbasiert. Details gegen `opencode mcp`-Konvention prüfen.

## Bauen und Testen

```bash
export PATH=/tmp/opencode/go/bin:$PATH
go vet ./...
go test ./...
go build -o dist/aiployd ./cmd/aiployd
go build -o dist/aiploy ./cmd/aiploy
```

Ende-zu-Ende (Zielstand):

```bash
# auf .31: Host installieren (Testmodus mit lokalem Binary)
AIPLOY_BINARY=/root/ai-ploy/dist/aiployd bash install/install-host.sh --domain test-03.lan --dns external --non-interactive
# auf .32: Agenten-Client konfigurieren, dann per MCP/CLI deployen
```

## Offene Punkte / Risiken

- `modernc.org/sqlite` als abhängigkeitsfreier Treiber: Download und Buildzeit prüfen;
  sonst JSON-Datei-Store mit gleicher Schnittstelle (später austauschbar).
- MCP-Konfigurationsschema von OpenCode (`opencode.json` → `mcp`) beim Agenten-Installer
  gegen `opencode mcp --help` verifizieren.
- OMOS-Installer auf .32 ist schwer (Bun + `bunx oh-my-opencode-slim install --no-tui`);
  für den E2E-Test genügt zunächst der `aiploy`-Client ohne OMOS.
- Die Container .31/.32 tragen noch Spike-Artefakte (Docker, Caddy auf .31, Firewallregeln
  auf .32). Für saubere Installer-Tests ggf. neu aufsetzen oder Skripte idempotent halten.

## Änderungslog

- 2026-12-19 ~19:30 UTC: Dieses Dokument angelegt. Go 1.25.5 nach `/tmp/opencode/go` installiert.
- ~19:26 UTC: `modernc.org/sqlite`, `yaml.v3`, `x/crypto` als Dependencies geholt. `/etc/hosts`-Einträge für `ca./api./shop.dev.test-03.lan` auf .31/.32 und hier gesetzt.
- ~19:27 UTC: Kern gebaut — `go vet` sauber, `dist/aiployd` (17 MB) und `dist/aiploy` (8,6 MB) kompilieren. Lokaler Rauchtest OK: Ping, Bootstrap-Tokens, Whoami, Projektanlage mit Deploy-Key-Erzeugung.
- ~19:27 UTC: Spec 04 an Spike-Befunde angepasst (`!override`, Roh-YAML-Scan). ADR 0001 auf „bestätigt“ gesetzt.
- Nächster Schritt: `install/install-host.sh` schreiben, E2E auf .31 (Testrepo lokal), dann Agenten-Installer und MCP-Test auf .32.
- ~19:28 UTC: **Phase 1 E2E grün.** Host-Installer EXIT=0 auf .31 (Domain test-03.lan, DNS external). API-Deploy von `shop` nach zwei Fixes erfolgreich (eigenes HOME statt ProtectHome; `restart` statt `enable --now` im Installer): Deployment `succeeded`, HTTPS `https://shop.dev.test-03.lan/healthz` → `ok`. Agent-Installer EXIT=0 auf .32 (OpenCode, Bun nach `unzip`-Fix, OMOS, MCP registriert, Fingerabdruck OK). MCP-E2E auf .32: initialize/tools/list/project_create/env_create/env_deploy/status/logs komplett erfolgreich (`mcp-shop`). Go-Tests: Store + API grün (18 Unit-Tests in der VM für den Validator, Go-Tests lokal).
- Nächster Schritt: Phase 2 — Reconciler (preview=main, beta=neuester `v*-beta.*`-Tag), Auto-Rollback, Pinning, `reconcile`-Endpunkt.
- ~19:42 UTC: **Phase 2 gebaut und E2E grün (12/12, Lauf `p7shop`).** Reconciler (120 s ± Jitter, per Env `AIPLOY_RECONCILE_INTERVAL_SEC` kürzbar), preview=HEAD des Default-Branch, beta=neuester `v*-beta.*`-Tag nach Erstellungsdatum, `POST …/reconcile`, Agent-Deploy auf preview/beta stößt nur an (fremder Ref → 409), Auto-Rollback auf letzten guten Stand, Pinning beim manuellen Rollback (wird bei neuem Soll-Stand aufgehoben), Drift-Anzeige. Gefundene Bugs behoben: `resolveRef` nimmt jetzt `origin/<ref>` vor lokalem Branch; Rollback-Ausführung nutzt die gespeicherte SHA statt des aktuellen Branch-Tips. E2E-Skripte liegen unter `test/e2e/`.
- Weiter automatisch: Phase 3 (TTL/Aufräumen, Quoten), Phase 4 (beta-Backups mit restic, backup-state, DNS-/ACME-Modi), Phase 5 (Release-Paket, Runbook, Verifikationsmatrix mit Ergebnissen).
- ~19:52 UTC: **Phase 3 + 4 gebaut, E2E grün (13/13, Lauf `p9shop`).** Cleanup-Loop (TTL dev 7 d / preview 14 d, beta nie; Log-Retention 30 d, Audit 180 d, Docker-Prune), Quoten (92 % Platte, 50 Deployments/Tag), Rate-Limits auf Spec-Werte (120 lesen / 20 schreiben pro Minute), beta-Backups mit restic (anlegen/list/restore, nur operator für restore und Backup-Erstellung per API), `aiployd backup-state`, Installer: restic + Passphrase/Repo-Init, `--tls acme` mit Public-Validierung, systemd-resolved-Stub auf Debian und Ubuntu. Restore-Beweis: Volume-Marker nach Restore wieder `MARKER1`.
- ~19:55 UTC: **Phase 5 erreicht.** `scripts/build-release.sh` baut amd64/arm64-Binaries mit SHA-256; beide Installer über den Release-Download getestet (`aiployd-amd64: OK`, `aiploy-amd64: OK`, falscher CA-Fingerabdruck bricht ab). Runbook (`docs/runbook.md`), Root-`README.md`, Verifikationsergebnisse je ID (`docs/plan/verifikation.md`). Git-Init + erster Commit `07d6a06` (144 Dateien). Offen (ehrlich): Ubuntu-/arm64-Matrix nicht ausgeführt, ACME nur gegen Validierung getestet, `--uninstall/--purge` nicht gebaut, Host-Neustart-Test ausstehend.
- ~19:58 UTC: **Sicherheits-Spot-Review (Explorer-Subagent) eingearbeitet.** Public-Exposure erzwingt jetzt Token-Zugang (kein `access_mode:"lan"`-Bypass), Rollback-Ziele sind an Projekt/Umgebung gebunden (freie Ziele nur als hex-SHA), `repo_url` validiert (kein führendes `-`, keine privaten/Loopback-IP-Literale, lokale Pfade nur mit `allow_local_repos`), `compose_path` muss im Checkout bleiben (API + Pipeline), aufgelöste Config mit Secrets wird nach der Prüfung gelöscht, Log-Antworten maskieren Secret-Werte, Prüfsummen im Installer sind jetzt Pflicht. Verifiziert per Go-Tests und Live-Probe auf .31 (400 auf private IP und `../`-Compose-Pfad).
- ~04:45 UTC (20.12.): **Zweite Welle abgeschlossen.** SSH-Git-E2E über `root@test-04.lan` erfolgreich (Deploy-Key aus .31, Bare-Repo auf .32). Stress/Secret-Test 11/11 (Fork-Bombe bei 255 Prozessen gedeckelt, Marker in keiner Logausgabe, `resolved-agent.json` gelöscht). Gefundener Bug behoben: Zerstörte Umgebung ließ sich wegen `UNIQUE(project,kind)` nicht neu anlegen — `CreateEnvironment` reaktiviert jetzt mit selber ID (Secrets bleiben), Regressionstest ergänzt. Uninstall/Purge gebaut und getestet; vollständiger Restore-Drill (Purge → frische Installation → Backup zurück inkl. WAL-Entfernung, CA-Fingerabdruck identisch, alte Tokens/Projects gültig). DNS-Install-Modus auf .31 verifiziert (lokale Zone + Rekursion). Reboot-Tests .31/.32 bestanden; dabei gefunden und behoben: Caddyfile-Schreibrechte (Gruppe `caddy` statt 0640 root), Firewall-Service jetzt mit `[Install]` (Regeln ab Boot statt erst nach Timer), Backup-Schleife läuft nicht mehr sofort beim Start. Ubuntu-Live-Test in dieser Umgebung blockiert (kein KVM; verschachteltes nspawn scheitert am `/proc`-Overmount) — stattdessen Docker-Suites aller Releases per HTTP 200 verifiziert und Installer entfernt jetzt Distributions-Dockerpakete. Echter OpenCode-Lauf auf .32: MCP wird als `connected` geladen, LLM-Ausführung derzeit durch erschöpftes Free-Kontingent blockiert (kein Provider-Key vorhanden).
- Offen bleiben nur externe Schritte: GitHub-Repo + Release-Veröffentlichung (keine Credentials/Remote hier verfügbar), Provider-Key auf der Agent-Maschine, ACME-Livetest mit echter Domain, Ubuntu-Matrix auf echter Hardware/VM.
- 2026-12-20: **Betreiberentscheidung:** Öffentliche Domains (ACME live/DNS-01) und ununterbrochene Releases (Blue-Green) bleiben im Plan (`docs/plan/fehlende-features.md`, A2/B1) enthalten, werden aber vorerst nicht weiter geplant oder getestet — keine öffentliche Anbindung nötig. Beide aus der aktiven Reihenfolge genommen.
- 2026-12-20 (zweite Welle): **GitHub publiziert** (Repo `ai-dok-test/ai-ploy`, Release v0.1.0, echte Einzeiler auf .31/.32 getestet). **KI-E2E:** OpenCode-Agent (mimo-v2.6-flash-free, kostenloses Kontingent) auf .32 hat die Mini-WebApp `minishop` selbst erstellt (Repo auf .32, Deploy-Key eingetragen, per MCP deployt, URL geprüft: `https://minishop.dev.test-03.lan`, `/healthz` = ok). **Agenten-Kontext:** Installer hängt einen markierten Block an die globale `AGENTS.md` an, installiert den Skill `aiploy` und OMOS-nativ `orchestrator_append.md`; Briefing-Test danach: Orchestrator beantwortet URL-Schema, `aiploy.yaml`, dev/preview-Regeln und `policy_violation` korrekt ohne Zusatzprompt. **Volltest lokal:** `test/e2e/full-function.sh` 88/88 PASS über `test-03.lan` (Projekte, Token-Scopes, Umgebungen dev/preview/beta, Deployments/Fehlercodes, Rollback, Secrets, Backups/Restore, HTTPS/CA/DNS, Audit, Rate-Limit).
- 2026-12-20: **GitHub publiziert.** Test-Token (Org `ai-dok-test`) in `.secrets/testserver.md` gespeichert (gitignored, nicht im Repo). Öffentliches Repo `ai-dok-test/ai-ploy` angelegt, `main` gepusht, Release `v0.1.0` mit 14 Assets (Binaries amd64/arm64, `.sha256`, `SHA256SUMS`, Installer, Firewall-Dateien). Dabei gefunden und behoben: Host-Installer lädt Firewall-Dateien jetzt aus der Release-URL (nötig für `curl | bash`), Asset `install-host.sh` im Release ersetzt. Echte Einzeiler von GitHub getestet: Host auf .31 EXIT=0 mit `aiployd-amd64: OK`, Agent auf .32 EXIT=0 mit `aiploy-amd64: OK`, Fingerabdruck OK, MCP in OpenCode `connected`.
