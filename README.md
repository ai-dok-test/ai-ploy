# ai-ploy — Agenten-bedienbare Hosting-Plattform für WebApps

Selbstgehostete Plattform, über die KI-Coding-Agenten (OpenCode + oh-my-opencode-slim)
per API eigenständig Projekte und Umgebungen anlegen, docker-compose-Stacks deployen
und pro Umgebung eine funktionierende HTTPS-URL bekommen. Menschen klicken nicht mit.

Umgebungen: `dev` (Agent entscheidet), `preview` (folgt `main` per Reconciler),
`beta` (folgt dem neuesten `v*-beta.*`-Tag). Production folgt später auf einem
eigenen Server — Agents kommen nie dorthin.

## Architektur in einem Satz

Zwei Maschinen: Agent-Maschine (OpenCode/OMOS/`aiploy`-MCP-Client) und Hosting-Host
(`aiployd`-Steuerung in Go + SQLite, Docker Compose v2, Caddy mit interner CA,
optional dnsmasq). Dazwischen nur die HTTPS-API — kein SSH, kein Docker-Socket.

## Schnellstart

Hosting-Host (frische Debian-13-/Ubuntu-24.04-Maschine):

```bash
REL=https://github.com/ai-dok-test/ai-ploy/releases/download/v0.1.0
curl -fsSL "$REL/install-host.sh" | bash -s -- --domain example.com --dns external --release "$REL"
```

Agent-Maschine:

```bash
REL=https://github.com/ai-dok-test/ai-ploy/releases/download/v0.1.0
curl -fsSL "$REL/install-agent.sh" | bash -s -- \
  --api https://api.example.com \
  --ca-fingerprint sha256:<fingerabdruck-aus-host-installation> \
  --token-file <agent-token-datei> \
  --release "$REL"
```

Danach kann ein Agent z. B. sagen: »Lege Projekt shop an, deploye Branch feature/x
nach dev und gib mir die URL« — die Werkzeuge `aiploy_project_create`,
`aiploy_env_deploy`, `aiploy_deployment_status`, `aiploy_env_logs` erledigen den Rest.

Für lokale Entwicklung ohne Release:

```bash
scripts/build-release.sh        # erzeugt dist-release/ mit Binaries + Prüfsummen
AIPLOY_BINARY=dist-release/aiployd-amd64 bash install/install-host.sh --domain test-03.lan --dns external
```

## URLs

| Umgebung | URL | Quelle |
|---|---|---|
| development | `https://<projekt>.dev.<domain>` | Branch nach Wahl (Agent) |
| preview | `https://<projekt>.prev.<domain>` | HEAD von `main` (Reconciler) |
| beta | `https://<projekt>.beta.<domain>` | neuester `v*-beta.*`-Tag (Reconciler) |
| CA | `https://ca.<domain>/root.crt` | Root-CA der Plattform |
| API | `https://api.<domain>/v1` | Agenten-API |

Jede Umgebung ist ein docker-compose-Stack aus dem Repository (`compose.yaml` plus
`aiploy.yaml` für Web-Service, Port und Health-Check).

## Sicherheit in Kürze

- Policy-Validator für Compose-Dateien (60 böswillige Fälle im Korpus, plus
  Zweitlinie per Plattform-Override).
- Strikte Netzwerk-Isolation zwischen Stacks und zum Host/LAN (Firewall-Regeln,
  in der Praxis mit 26 Sonden verifiziert).
- Token-Rechte: beta nur durch operator zerstörbar; Secrets verschlüsselt,
  werden nie zurückgegeben.
- Eigene CA für lokale Domains; Fingerabdruck-Prüfung beim ersten Kontakt.
- Agents haben keinen SSH-/Docker-Zugriff auf den Hosting-Host.

Details: `docs/spec/06-sicherheit.md`.

## Dokumentation

| Dokument | Inhalt |
|---|---|
| [`docs/intent/ai-ploy.md`](docs/intent/ai-ploy.md) | Bestätigter Intent und v1-Umfang |
| [`docs/adr/0001-plattform-basis.md`](docs/adr/0001-plattform-basis.md) | Architekturentscheidung (Eigenbau statt Dokploy) |
| [`docs/spec/`](docs/spec/) | System, Agenten-API, Datenmodell, Deployments, Installer, Sicherheit |
| [`docs/plan/umsetzungsplan.md`](docs/plan/umsetzungsplan.md) | Phasenplan |
| [`docs/plan/phase0.md`](docs/plan/phase0.md) | Spike-Ergebnisse (S1/S1b/S2) |
| [`docs/plan/phase1-fortschritt.md`](docs/plan/phase1-fortschritt.md) | Baufortschritt Phase 1–5 mit Nachweisen |
| [`docs/plan/verifikation.md`](docs/plan/verifikation.md) | Verifikationsmatrix mit Ergebnissen |
| [`docs/runbook.md`](docs/runbook.md) | Betrieb: Backup, Rotation, Vorfallreaktion |
| [`docs/research/`](docs/research/) | Recherchen zu Dokploy, Alternativen, Bausteinen, Agent-Maschine |

## Entwicklung

```bash
go vet ./... && go test ./...
scripts/build-release.sh
bash spikes/s1-caddy-compose/local-caddy-smoke.sh   # ohne Docker/root
bun spikes/s2-policy/local-check.js                  # Policy-Korpus lokal
```

Ende-zu-Ende-Skripte für einen Zwei-Maschinen-Setup: `test/e2e/`.
