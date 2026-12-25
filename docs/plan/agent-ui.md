# Plan: Agent-UI — OpenCode + OMOS als Container auf dem Hosting-Host

Geplant: 2026-12-24, bestätigte Entscheidung des Operators in der Session vom 2026-12-24.
Basis: `docs/intent/ai-ploy.md`, `docs/spec/01-systemarchitektur.md`, `docs/spec/06-sicherheit.md`,
`docs/spec/07-dashboard.md`, `docs/research/agent-maschine.md`, `docs/adr/0002-rootless-docker.md`,
`docs/plan/fehlende-features.md`.

**Status:** Plan, nichts implementiert. Kein Release veröffentlicht. Der Operator gibt das
Go-ahead für die Umsetzung.

**Superseded in part (2026-12-25, ADR 0005):** die Oberfläche wandert ins Dashboard
(`docs/spec/08-agent-cockpit.md`) — die eigene Adresse `opencode.<domain>`, das eigene
Gate und die drei Start-up-Keys `agent_ui_listen`, `agent_ui_upstream`, `agent_ui_host`
entfallen. Der Container, die Härtung, das Netz und die Firewall-Ausnahme bleiben.

**Start einer neuen Session:** Dieses Dokument ist der Auftrag. Lies zuerst §2 (Entscheidungen),
§3 (Sicherheitsmodell) und §13 (Ausführungsreihenfolge). Jeder Pass endet mit
`go vet ./... && go test ./...` (Exit 0), einem Live-Check auf `test-03`, einem Commit und einer
Zeile in `docs/plan/phase1-fortschritt.md`. Kein Release ohne Freigabe des Operators.

---

## 0. Scope

| Item | Liefergegenstand | Fundstelle |
|---|---|---|
| A1 | Container-Setup: Image, compose, Entrypoint, Netz, Härtung | §4 |
| A2 | Netz-Ausnahme in der Firewall (genau eine) | §5 |
| A3 | aiployd: Config-Keys, Caddy-Route, Start-up-Verifikation | §6 |
| A4 | Gate: Passwort + TOTP vor der WebUI (`forward_auth`) | §6, §7, §8 |
| A5 | Installer `install/install-agent-ui.sh` + signierte Release-Assets | §9 |
| A6 | Dashboard: Statuskarte „Agent-UI", Passwort-Reset, Audit | §10 |
| A7 | Specs, ADR, README, Runbook | §11 |
| A8 | Tests: hermetisch, Live, **Negativtests der Isolation** | §12 |
| A9 | Ausführungsreihenfolge, Aufwand, Risiken | §13, §14 |

**Nicht in diesem Plan:** Cluster-Betrieb der Agent-UI, mehrere Agent-Container, ein
OmniChannel-Modus, produktive Nutzung von `opencode.<domain>` im `public`-Modus
(offen, §15), Umbau der bestehenden Agent-Maschine (sie bleibt bestehen — die Agent-UI ist
eine **zusätzliche**, optionale Variante).

---

## 1. Ausgangslage (verifiziert am 2026-12-24)

### 1.1 Was heute existiert

- **Zwei Maschinen**: Agent-Maschine (OpenCode + OMOS + `aiploy`-MCP-Client) und Hosting-Host
  (`aiployd`, Docker, Caddy, SQLite). Grenze dazwischen: **nur die HTTPS-API**
  (`docs/spec/01-systemarchitektur.md`, `docs/intent/ai-ploy.md`).
- **Agent-Installer** `install/install-agent.sh`: OpenCode, Bun, OMOS, `aiploy`-Client,
  CA-Vertrauen, mTLS-Enrollment, MCP-Registrierung, AGENTS.md/Skill/Orchestrator-Append.
- **Host-Installer** `install/install-host.sh`: Docker, Caddy, `aiployd`, Firewall, Dashboard,
  Setup-Code, CA-Handover.
- **Caddy-Konfiguration** wird von `aiployd` gerendert (`internal/proxy/proxy.go`) und über den
  Admin-Socket geladen: `api.<domain>`, `enroll.<domain>`, `ca.<domain>`, `ai-ploy.<domain>`
  und je Umgebung `<project>.<env>.<domain>`. `platformHosts()` reserviert die Plattform-Hosts,
  `ReservedNames` (`internal/deploy/deploy.go`) die passenden Projektnamen.
- **Dashboard**: eigenes Paket `internal/dashboard`, Listener `dashboard_listen`
  (default `127.0.0.1:8082`), **Passwort + TOTP** (Phase E), Session-Cookie
  `__Host-aiploy_session`, CSRF-Cookies pro Formular, Origin-Check, Rate-Limits
  (300/min pro Session, 10 Login-Versuche/min pro IP), In-Memory-Lockout (5 Fehlversuche in
  15 min) in `Accounts`.
- **Speicher**: `dashboard_operator` (eine Zeile, `id=1`), `dashboard_sessions`
  (`id_hash`, `operator_id`, `csrf`, `ip`, `created_at`, `last_seen_at`, `expires_at`,
  `revoked_at`), Credentials-Tabelle mit Art `dashboard_totp` (Scope `platform`, Name `operator`).
- **Firewall** `install/firewall.sh`: `AIPLOY-INPUT` (INPUT-Jumps von `docker0`/`br-+` und aus
  `172.16.0.0/12`; ACCEPT conntrack, ACCEPT DNS, sonst **DROP**), `AIPLOY-FWD` (DROP in
  `LAN_NETS` = `10.0.0.0/8 100.64.0.0/10 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16`),
  `AIPLOY-ENV` (Egress-Allowlist je Umgebung, von `aiployd` verwaltet).
- **Docker-Adresspools**: der Host-Installer pinnt `default-address-pools` auf
  `172.16.0.0/12`, Größe `/20` (`install/install-host.sh`). Ein manuell vergebenes Subnetz
  **außerhalb** dieses Pools ist nötig, sonst kollidiert es später mit einer Pool-Allokation.
- **Caddy läuft mit `--environ`** (`ExecStart=/usr/bin/caddy run --environ --config …`,
  Drop-in `/etc/systemd/system/caddy.service.d/aiploy.conf`) → `{env.VAR}` ist im Caddyfile
  auflösbar; die Drop-in-Datei ist der richtige Ort für ein `EnvironmentFile=`.
- **Freie Ports auf dem Host**: `8080` (aiployd), `8081` (Enrollment), `8082` (Dashboard) →
  Gate `8083` und Container-Publish `4097` sind frei. `4096` nutzt OpenCode intern.

### 1.2 Verifizierte Fakten zum OpenCode-Container (2026-12-24, live geprüft)

| Frage | Befund | Quelle |
|---|---|---|
| Offizielles Image? | `ghcr.io/anomalyco/opencode:2.6.4` (amd64 + arm64), Tag **ohne** `v`-Präfix | Registry-Manifest direkt abgefragt |
| Inhalt | **Nur** das opencode-Binary; Basis `alpine-minirootfs-3.25.1`; `ENTRYPOINT ["opencode"]`; **kein USER** (läuft als root) | Image-Config (`history`, `config.Env`) |
| Bun/Node/git? | **Nein** — das Image enthält weder Bun noch Node noch git | Image-History |
| WebUI | `opencode serve --hostname <addr> --port <port>` startet API **und** WebUI; Auth über `OPENCODE_PASSWORD` (Basic, Benutzername immer `opencode`) oder `opencode pair` (Einmal-Link, 5 min gültig) | `opencode serve --help` (lokal v2.6.4), <https://opencode.ai/docs/web/> |
| Passt der aiploy-Client? | Ja: `aiploy-<arch>` ist **statisch** gelinkt (`CGO_ENABLED=0` in `scripts/build-release.sh`) → läuft auf musl/Alpine | `file dist-release/aiploy-amd64` |
| OMOS im Image? | **Nein**: OMOS braucht `bunx`/`npx` (`docs/research/agent-maschine.md`) → **abgeleitetes Image** nötig | Package.json des OMOS-Pakets |

Konsequenz: Das Basis-Image des Containers ist **kein** offizielles OpenCode-Image, sondern
`oven/bun:1-alpine` + das per `COPY --from` übernommene opencode-Binary (musl-statisch läuft
überall) + `apk add git`.

---

## 2. Entscheidungen (bestätigt vom Operator am 2026-12-24)

1. **Variante A**: OpenCode + OMOS laufen in einem **Docker-Container auf dem Hosting-Host**,
   nicht auf einer zweiten Maschine. Die WebUI ist unter **`https://opencode.<domain>`**
   erreichbar.
2. **Schutz wie das Dashboard**: **Passwort + TOTP** (RFC 6238) als Gate vor der WebUI.
3. **Der Zugriffskanal des Agenten bleibt die API**: `https://api.<domain>/v1` mit Token **und**
   mTLS-Client-Zertifikat. Kein SSH, kein Docker-Socket, kein Host-Dateisystem.
4. **Der Container ist eine zusätzliche, optionale Variante.** Die bestehende Agent-Maschine
   bleibt unverändert bestehen und funktioniert weiter.

### 2.1 Was sich gegenüber heute ändert — und was nicht

| | heute | Variante A |
|---|---|---|
| Zugriffskanal zur Plattform | HTTPS-API | **unverändert** HTTPS-API |
| Garantie „kein Host-Zugriff" | **unmöglich per Konstruktion** (andere Maschine) | **per Konfiguration** (kein Socket, kein Host-Pfad, gehärteter Container) + Container-Isolation |
| Reichweite eines compromises | Verlust von dev/preview + Agent-Repos | zusätzlich: Code-Ausführung auf dem Maschinen, auf dem CA-Intermediate, Master-Key, Deploy-Keys, Produktionscontainer und Docker-Socket liegen |
| Neuer Netzkanal | — | **genau eine** Firewall-Ausnahme (§5) |

Die Firewall-Ausnahme ist **kein neuer Kanal gegenüber heute**: eine externe Agent-Maschine
erreicht `api.<domain>` (und die übrigen Caddy-Hosts) heute bereits über das LAN. Neu ist nur,
dass der Agent jetzt *auf* dem Host steht.

**Der Preis der Variante A** ist die kollabierte Maschinengrenze: ein Kernel- oder
Runtime-Escape aus dem Container bedeutet Host-Root. Das ist im ADR 0004 festzuhalten.

### 2.2 Meine Empfehlung (vom Operator nicht bestätigt, aber umgesetzt)

- **Gate-Zugang = das Operator-Konto** (gleiches Passwort, gleicher TOTP-Seed), aber mit
  **eigener `Accounts`-Instanz** über demselben Store → **eigener In-Memory-Lockout**
  (ein Brute-Force gegen `opencode.<domain>` sperrt **nicht** das Dashboard-Konto) und
  **eigenem Session-Scope** (`agentui`) → die Session-Populationen bleiben getrennt.
- **Das OpenCode-Basic-Auth-Passwort sieht der Browser nie**: Caddy injiziert es als
  `header_up Authorization "{env.AIPLOY_AGENTUI_BASIC}"` — die Variable enthaelt den vollstaendigen
  Header-Wert (`Basic <base64>`), ein zusaetzliches `Basic ` davor wuerde das Schema verdoppeln
  und der Server wuerde mit 401 antworten. Der Browser kennt nur das
  TOTP-Gate.

---

## 3. Sicherheitsmodell

### 3.1 Die neue Grenze

```
                        Hosting-Host (eine Maschine)
 ┌──────────────────────────────────────────────────────────────────────┐
 │  Caddy :80/:443  ──► api.<domain> (aiployd, mTLS)                   │
 │        │          ──► ai-ploy.<domain> (Dashboard, Passwort+TOTP)    │
 │        │          ──► opencode.<domain> (Gate → OpenCode-WebUI)    │
 │        │                                                             │
 │  aiployd ──► Docker-Socket ──► Umgebungs-Container (dev/prev/beta/   │
 │                                 prod)                                │
 │                                                                      │
 │  Container "aiploy-agent-ui"  ←── Agent (OpenCode + OMOS + MCP)     │
 │    eigenes Netz 10.99.0.0/24, kein Socket, kein Host-Pfad,          │
 │    uid 1000, cap_drop ALL, read_only, kein privileged                │
 └──────────────────────────────────────────────────────────────────────┘
        ▲ einzige Ausnahme: 10.99.0.0/24 → Host:443 (Caddy)
```

### 3.2 Härtungsliste für den Container (hart, im Review prüfbar)

Verboten — bei Verstoß bricht der Start ab (Preflight im Installer **und** Start-Check im
Entrypoint):

- `/var/run/docker.sock` (kein Docker-Socket)
- `privileged: true`, `cap_add`, `network_mode: host`, `pid: host`, `ipc: host`,
  `devices`, `userns_mode: host`
- Host-Pfade: `/var/lib/aiploy`, `/etc/aiploy`, `/var/run/caddy`, `/proc`, `/sys` (Host-Proc),
  `/root/.ssh` des Hosts
- `user: root` (uid 1000 stattdessen), `read_only: false`

Vorgeschrieben: `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`,
`read_only: true` (+ tmpfs für `/tmp` und das OpenCode-Cache-Verzeichnis), `pids_limit`,
`mem_limit`, `cpus`, `restart: unless-stopped`, `init: true`.

### 3.3 Threat T13 (neu, in `docs/spec/06-sicherheit.md`)

**Szenario:** Ein Angreifer gewinnt die WebUI-Sitzung (Passwort+TOTP kompromittiert) oder ein
Prompt-Injection bringt den Agenten dazu, im Container beliebige Kommandos auszuführen. Der
Container läuft auf derselben Maschine wie Produktion, CA-Intermediate, Master-Key,
Deploy-Keys und dem Docker-Socket.

**Maßnahmen:** Härtungsliste §3.2 (kein Socket, kein Host-Pfad, kein privileged, eigener
Nutzer, Ressourcenlimits), genau eine Firewall-Ausnahme (§5), TOTP-Gate vor der WebUI,
`read_only`-Root-FS, getrenntes Session-Scope, eigener Lockout, Audit-Zeilen für jeden
Login-Versuch, kein Zugriff des Agenten auf Produktion (Rollenprüfung in der API → 403).

**Rest-Risiko:** Kernel-/Runtime-Escape aus dem Container = Host-Root. Genau das ist die
Maschinengrenze, die Variante A aufgibt. Nicht abgedeckt: Schwachstellen in OpenCode selbst
(der WebUI-Agent führt beliebige Kommandos aus) und in Bun/OMOS.

**Evidenz:** SEC-19 (Isolation des Agent-Containers, Negativtests §12.3), SEC-20 (Gate:
Passwort+TOTP, Session-Scope, Origin/CSRF), OPS-16 (Live-Betrieb der Agent-UI).

---

## 4. Container (A1)

Neue Dateien unter `install/agent-ui/`:

### 4.1 `install/agent-ui/Dockerfile`

```dockerfile
# Basis: Bun (für OMOS' bunx) auf Alpine; das opencode-Binary ist musl-statisch
# und läuft deshalb auch hier.
FROM oven/bun:1-alpine AS opencode
COPY --from=ghcr.io/anomalyco/opencode:2.6.4 /usr/local/bin/opencode /usr/local/bin/opencode

FROM oven/bun:1-alpine
RUN apk add --no-cache git ca-certificates jq \
 && adduser -D -u 1000 -h /home/opencode opencode \
 && mkdir -p /workspace /home/opencode/.config/aiploy \
 && chown -R opencode:opencode /workspace /home/opencode/.config
COPY --from=opencode /usr/local/bin/opencode /usr/local/bin/opencode
# Der aiploy-Client kommt aus dem Release (statisch gelinkt, CGO_ENABLED=0):
# COPY --from=... aiploy-<arch> /usr/local/bin/aiploy
USER opencode
WORKDIR /workspace
ENV HOME=/home/opencode
ENTRYPOINT ["/usr/local/bin/agent-ui-entrypoint.sh"]
```

Hinweise: die Version des Basis-Images und die Tag-Version des OpenCode-Binaries werden
gepinnt (kein `latest` — T8 Supply Chain). Das `aiploy`-Binary wird vom Installer **aus dem
verifizierten Release** in den Build-Kontext gelegt, nicht aus dem Internet geholt.

### 4.2 `install/agent-ui/compose.yaml`

```yaml
name: aiploy-agent-ui
services:
  opencode:
    image: aiploy-agent-ui:latest          # lokal gebaut, nicht aus einer Registry
    container_name: aiploy-agent-ui
    hostname: agent-ui
    restart: unless-stopped
    init: true
    user: "1000:1000"
    working_dir: /workspace
    environment:
      HOME: /home/opencode
    env_file:
      - /etc/aiploy/agent-ui.env            # OPENCODE_PASSWORD, AIPLOY_PRESET (0600 root)
    ports:
      - "127.0.0.1:4097:4096"               # nur Loopback: Caddy ist der einzige Weg hinein
    volumes:
      - aiploy-agent-ui-data:/home/opencode/.local/share/opencode   # DB + Sessions
      - aiploy-agent-ui-config:/home/opencode/.config/opencode      # opencode.json, OMOS, Skills
      - aiploy-agent-ui-work:/workspace                            # Repos des Agenten
      - aiploy-agent-ui-secrets:/home/opencode/.config/aiploy:ro    # config.json, ca.crt, Zertifikat
    networks:
      - agent
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    read_only: true
    tmpfs:
      - /tmp:mode=1777
      - /home/opencode/.cache:mode=0700,uid=1000,gid=1000
    pids_limit: 512
    mem_limit: 4g
    cpus: 2.0
    logging:
      driver: json-file
      options: {max-size: "10m", max-file: "3"}
networks:
  agent:
    name: aiploy-agent-ui
    ipam:
      driver: default
      config:
        - subnet: 10.99.0.0/24            # außerhalb des gepinnten Pools 172.16.0.0/12
volumes:
  aiploy-agent-ui-data:
  aiploy-agent-ui-config:
  aiploy-agent-ui-work:
  aiploy-agent-ui-secrets:
```

Hinweise:

- `ports` ist **fest** `127.0.0.1:4097` — aiployd kennt den Container nicht und kann den Port
  nicht ermitteln; ein Mismatch zwischen compose und `agent_ui_upstream` zeigt sich als 502.
  Der Installer prüft beide Werte gegeneinander.
- Das Subnetz `10.99.0.0/24` liegt **außerhalb** des vom Host-Installer gepinnten
  `default-address-pools` (`172.16.0.0/12`, `/20`-Blöcke) → keine Pool-Kollision.
- `read_only: true` verträgt sich mit dem OpenCode-Cache nur über tmpfs — der Entrypoint legt
  die Cache-Verzeichnisse an, bevor der Server startet.

### 4.3 `install/agent-ui/entrypoint.sh`

Idempotent, in dieser Reihenfolge:

1. **Preflight**: UID 1000? kein `/var/run/docker.sock`? kein `/var/lib/aiploy` im Mount?
   → bei Verstoß Abbruch mit klarer Meldung (Härtungsliste §3.2).
2. **OMOS**: existiert `~/.config/opencode/oh-my-opencode-slim.json`? → wenn nein:
   `bunx oh-my-opencode-slim@latest install --no-tui --preset="$AIPLOY_PRESET"`.
   (Bun ist im Image vorhanden — anders als im offiziellen OpenCode-Image.)
3. **Provider-Auth**: liegt `~/.config/aiploy/provider-auth.json` vor? → `opencode auth import`,
   danach `shred -u` der Datei (Key nie in argv, nie im Log).
4. **mTLS-Enrollment**: liegt `~/.config/aiploy/config.crt` vor? → wenn nein und
   `enroll_token` vorhanden: `aiploy mtls enroll --enroll-token-file … --label agent-ui`
   (der private Schlüssel entsteht **im Container** und bleibt im Volume).
5. **MCP**: `opencode mcp add --global aiploy -- /usr/local/bin/aiploy mcp` (idempotent).
6. **Server**: `exec opencode serve --hostname 0.0.0.0 --port 4096`.

`opencode serve` erzeugt ohne `OPENCODE_PASSWORD` bei jedem Start ein **neues** Passwort →
das Passwort wird vom Installer **einmalig** erzeugt und in `/etc/aiploy/agent-ui.env`
(0600 root) abgelegt; der Container liest es daraus.

### 4.4 Geheimnisse im Container

| Geheimnis | Ablage | Leser |
|---|---|---|
| API-Token | `~/.config/aiploy/config.json` (0600, uid 1000) im Secrets-Volume | `aiploy`-Client |
| CA-Root | `~/.config/aiploy/ca.crt` | `aiploy`-Client |
| Client-Zertifikat/Key | `~/.config/aiploy/config.crt` / `config.key` | `aiploy`-Client |
| `OPENCODE_PASSWORD` | `/etc/aiploy/agent-ui.env` (0600 root) → Container-Env | OpenCode-Server |
| Basic-Auth-Header | `/etc/aiploy/agent-ui.env` (`AIPLOY_AGENTUI_BASIC`) → `{env.…}` im Caddyfile | Caddy |
| Provider-Key | `~/.config/aiploy/provider-auth.json` → importiert, dann gelöscht | OpenCode-Credential-Store |
| Git-Zugang des Agenten | SSH-Key (0600, read-only gemountet) oder Token | git im Container |

Der Token und der `enroll_token` kommen aus dem **Setup-File** des Dashboards
(`token=` / `enroll_token=`, Muster wie `install/install-agent.sh`), nie aus argv.

---

## 5. Netz und Firewall (A2)

### 5.1 Die eine Ausnahme

`install/firewall.sh` bekommt eine neue Kette, die **nur** existiert, wenn der Agent-Container
aktiviert ist (Konfigurationsdatei `/etc/aiploy/agent-ui.conf` vorhanden und nicht leer):

```
AIPLOY-AGENT:
  -s 10.99.0.0/24 -p tcp --dport 443 -j ACCEPT
```

Der Sprung wird in `AIPLOY-INPUT` **vor** dem `DROP` eingehängt (Reihenfolge: conntrack-ACCEPT →
DNS-ACCEPT → **AGENT-ACCEPT** → DROP). `AIPLOY-FWD` bleibt unverändert: der Agent darf weder
das LAN (`LAN_NETS`) noch fremde Netze noch Cloud-Metadata (`169.254.169.254`) erreichen.

Idempotenz: `ensure_jump` bzw. `ipt -N/-F AIPLOY-AGENT` nach dem Muster der bestehenden Ketten;
der Timer `aiploy-firewall.timer` (alle 10 min) darf die Kette **nicht** leeren, wenn der
Container läuft — der Agent-Container wird daher über eine Marker-Datei
(`/etc/aiploy/agent-ui.conf`) gesteuert, nicht über den Zustand des Dockers.

### 5.2 Was der Container per Netz erreichen kann

| Ziel | Erreichbar? | Begründung |
|---|---|---|
| `api.<domain>` (Host:443) | **ja** | die Ausnahme; Token + mTLS Pflicht |
| `enroll.<domain>` (Host:443) | ja | die Ausnahme; Enrollment mit Einmal-Token |
| `ai-ploy.<domain>`, Umgebungs-Hosts (Host:443) | ja | dieselbe Erreichbarkeit hat eine externe Agent-Maschine über das LAN; Umgebungen im `token`-Modus haben Basic-Auth, das Dashboard Passwort+TOTP |
| `127.0.0.1:8080/8081/8082` (aiployd, Enrollment, Dashboard) | **nein** | Loopback des Containers ≠ Loopback des Hosts |
| `127.0.0.1:<port>` einer Umgebung | **nein** | dito (dort läge das Basic-Auth der Umgebung) |
| andere Container-Netze | **nein** | Docker-Isolation zwischen Bridges |
| LAN, `169.254.169.254` | **nein** | `AIPLOY-FWD` (unverändert) |
| Internet (LLM-Provider, npm, GitHub) | ja | wie bei jedem Stack; `egress.allow` ist für diesen Container **nicht** vorgesehen (er ist kein Plattform-Stack) |

### 5.3 Nicht zugelassene Alternative

`network_mode: host` ist ausgeschlossen: damit erreicht der Agent direkt die Loopback-Listener
des Hosts (`aiployd` auf `127.0.0.1:8080`, Enrollment, Dashboard) **und** die Loopback-Ports
der Umgebungscontainer — thereby würde das Basic-Auth der Umgebungen umgangen und das
SEC-02-Modell („Container erreichen den Host nicht") aufweichen. Diese Alternative wird im
ADR 0004 mit der Begründung ausgeschlossen.

---

## 6. aiployd (A3, A4)

### 6.1 Neue Config-Keys (`internal/config/settings.go`, `internal/config/config.go`)

| Key | Env | Default | Bedeutung |
|---|---|---|---|
| `agent_ui_listen` | `AIPLOY_AGENTUI_LISTEN` | `127.0.0.1:8083` | Loopback-Listener des Gates; **leer = aus** (wie `dashboard_listen`) |
| `agent_ui_upstream` | `AIPLOY_AGENTUI_UPSTREAM` | `127.0.0.1:4097` | Loopback-Port des OpenCode-Containers |
| `agent_ui_host` | `AIPLOY_AGENTUI_HOST` | `opencode.<domain>` | Hostname der WebUI |

Art: **startup** (wie `dashboard_listen`) — der Umschalt ist ein Start-up-Ereignis, kein
Runtime-Schalter. Validierung: `agent_ui_listen` und `agent_ui_upstream` müssen
Loopback-Adressen sein (127.0.0.0/8 oder ::1), sonst Start-Fehler; `agent_ui_host` muss ein
gültiger Hostname sein und darf kein Plattform-Host sein.

Der Pfad der Geheimnis-Datei (`/etc/aiploy/agent-ui.env`) ist **kein** aiployd-Setting: aiployd
kennt sie nicht — sie wird vom Host-Installer in den Caddy-Drop-in geschrieben und vom
Agent-UI-Installer befüllt (§9).

### 6.2 Caddy-Route (`internal/proxy/proxy.go`)

- `platformHosts()` += `cfg.AgentUIHost` → ein Projekt namens `opencode` kann die Plattform-Route
  nicht überschatten.
- `ReservedNames` (`internal/deploy/deploy.go`) += `opencode`, `agent-ui`, `agentui`.
- `RoutesFromStore()`: wenn `cfg.AgentUIListen != ""` → Route
  `{Host: cfg.AgentUIHost, Upstream: cfg.AgentUIUpstream, Operator: true, Platform: true}`.
- `Render()`: neuer Site-Block (siehe §7) **ohne** `client_auth` (der Zugang ist Passwort+TOTP,
  kein Client-Zertifikat — Phase-E-Lehre aus dem Dashboard).
- `VerifyMTLSRendered()`: der Block wird geprüft, wenn das Gate aktiv ist — er muss die
  Identity-Stempel, `X-Real-IP` und die Generations-Löschregel tragen und darf **kein**
  `client_auth` enthalten; ein persistiertes File mit einem Marker ist ein Fehler.

### 6.3 Das Gate (neues Paket `internal/agentui`)

Das Gate wird als **eigenes Paket** `internal/agentui` umgesetzt, das die wiederverwendbaren
Teile des Dashboards benutzt:

- `dashboard.Accounts` wird **zweimal** instanziiert: einmal für das Dashboard, einmal für das
  Gate (`dashboard.New(st)` über denselben Store). → Passwort-Hash und TOTP-Seed kommen aus dem
  Store (geteilt), der **Lockout ist pro Instanz** (getrennt) → Brute-Force gegen das Gate
  sperrt das Dashboard-Konto **nicht**.
- **Session-Scope**: Migration **v4** ergänzt `dashboard_sessions.scope`
  (`'dashboard'` / `'agentui'`, Default `'dashboard'`). `Accounts` bekommt ein Scope-Feld;
  `createSession` schreibt den Scope, `Lookup` filtert danach. → Die Session des Agent-UI-Gates
  ist **keine** Dashboard-Session (und umgekehrt), auch nicht, wenn der Cookie-Wert kopiert wird.
- **Cookies** (eigene Präfixe, `__Host-`-Regeln wie im Dashboard):
  `__Host-opencode_session`, `__Host-opencode_csrf_login`, `__Host-opencode_csrf_totp`,
  `__Host-opencode_csrf_totp_setup`.
- **Endpunkte** (nur der Gate-Teil, keine Dashboard-Seiten):
  - `GET /__aiploy/login` — Formular (Passwort)
  - `POST /__aiploy/login` — Passwort prüfen; ohne TOTP-Seed → `/__aiploy/login/totp-setup`,
    mit Seed → `/__aiploy/login/totp`
  - `GET/POST /__aiploy/login/totp` — Code prüfen (Replay-Guard wie im Dashboard)
  - `GET/POST /__aiploy/login/totp-setup` — Enrollment (QR + Bestätigung), wie im Dashboard
  - `POST /__aiploy/logout` — Session beenden
  - **`GET /__aiploy/auth`** — der `forward_auth`-Endpunkt: gültige Session → **204**,
    sonst **302** auf `/__aiploy/login` (Fallback 401 mit HTML-Link, falls Caddy den
    `Location`-Header nicht durchreicht — im Spike zu klären)
- **Sicherheitsregeln** (übernommen aus dem Dashboard, `docs/spec/07-dashboard.md` §7.1/§7.2):
  Origin-Check gegen `https://<agent_ui_host>`, CSRF-Token pro Formular (Pre-Session-Cookie mit
  300-s-Gnadenfrist), CSP ohne Inline-Code, `X-Frame-Options: DENY`, `nosniff`,
  `Cache-Control: no-store`, Rate-Limit 10 Login-Versuche/min pro IP, argon2id (64 MiB) mit
  Dummy-Verifikation für unbekannte Namen, Session 12 h absolut / 60 min idle (nur der SHA-256
  in der DB).
- **Audit**: `agent_ui.login`, `agent_ui.login_failed`, `agent_ui.totp_failed`, `agent_ui.logout`
  (mit IP, Status).

### 6.4 Start (`cmd/aiployd/main.go`)

Ein dritter Listener neben API (`listen`), Enrollment (`enroll_listen`) und Dashboard
(`dashboard_listen`):

```go
if cfg.AgentUIListen != "" {
    gate := agentui.New(agentui.Config{Domain: cfg.Domain, Host: cfg.AgentUIHost,
        Accounts: dashboard.New(st), Store: st, Audit: …})
    go http.ListenAndServe(cfg.AgentUIListen, gate.Handler())
}
```

---

## 7. Caddy-Konfiguration (Render aus `aiployd`)

```
https://opencode.<domain>:443 {
    @gate path /__aiploy/login* /__aiploy/logout
    handle @gate {
        reverse_proxy 127.0.0.1:8083
    }
    handle {
        forward_auth 127.0.0.1:8083 {
            uri /__aiploy/auth
        }
        reverse_proxy 127.0.0.1:4097 {
            header_up Authorization "{env.AIPLOY_AGENTUI_BASIC}"
        }
    }
}
http://opencode.<domain>:80 {
    redir https://{host}{uri} 308
}
```

- `{env.AIPLOY_AGENTUI_BASIC}` funktioniert, weil Caddy mit `--environ` läuft. Der
  **Host-Installer** (`install/install-host.sh`) schreibt deshalb in die Drop-in-Datei
  `/etc/systemd/system/caddy.service.d/aiploy.conf` die Zeile
  `EnvironmentFile=-/etc/aiploy/agent-ui.env` (mit `-`, damit ein fehlendes File den Start von
  Caddy nicht verhindert). Der **Agent-UI-Installer** befüllt die Datei (0600 root):
  `OPENCODE_PASSWORD=…` und `AIPLOY_AGENTUI_BASIC=Basic <base64(opencode:…)>`.
- **Kein Geheimnis im Caddyfile**, keine Base64-Kodierung des Passworts im Repo.
- `handle`-Blöcke sind exklusiv; der Matcher `@gate` wird zuerst ausgewertet, der Catch-all
  `handle` danach. `forward_auth` läuft innerhalb des `handle`-Blocks vor `reverse_proxy`.

---

## 8. Auth-Flow (Browser)

1. `GET https://opencode.<domain>/` → Gate ohne Cookie → **302** → `/__aiploy/login`
2. Passwort absenden → (TOTP-Seed vorhanden) → `/__aiploy/login/totp` → Code absenden →
   **Session-Cookie `__Host-opencode_session`** (12 h absolut, 60 min idle; in der DB nur der
   SHA-256, Scope `agentui`)
3. Ab jetzt: `forward_auth` → 204 → Caddy setzt den Basic-Header → **die WebUI lädt**;
   der Browser bekommt **kein** zweites Auth-Fenster (das OpenCode-Passwort sieht er nie)
4. Erste Anmeldung ohne TOTP-Seed → Enrollment-Seite (QR-Code + Bestätigung), wie im Dashboard
5. Passwort-Reset des Gate-Zugangs: über den Setup-Code des Hosts
   (`aiployd operator setup-code`) — derselbe Weg wie beim Dashboard-Konto

---

## 9. Installer und Release (A5)

### 9.1 Neue Release-Assets (signiert, C2-Muster)

| Asset | Inhalt |
|---|---|
| `install-agent-ui.sh` | der Installer |
| `agent-ui-compose.yaml` | die compose-Datei |
| `agent-ui-Dockerfile` | das Image-Build |
| `agent-ui-entrypoint.sh` | der Entrypoint |

`scripts/build-release.sh` kopiert sie nach `dist-release/`; `SHA256SUMS` entsteht wie bisher
über **alle** Assets (erste Zeile `# aiploy-release: <version>`), `scripts/sign-release.sh`
signiert. Beide Installer prüfen die Signatur gegen die gepinnten Minisign-Public-Keys
(`install/release-keys.pub`, `scripts/check-release-keys.sh`).

### 9.2 Flags des Installers

```
--api URL                 API-Basis-URL (https://api.example.com)
--setup-file F            Datei (0600) mit token= und enroll_token= (Muster des Dashboards)
--token-file F            nur der Token
--enroll-token-file F     nur der Enrollment-Token
--ca-fingerprint FP       Fingerabdruck des Plattform-Roots (Pflicht, außer --insecure-ca)
--provider-auth PATH      Provider-Credentials (JSON) → Import in den OpenCode-Store
--preset NAME             OMOS-Preset (Default openai)
--git-ssh-key PATH        SSH-Key des Agenten (read-only in den Container)
--git-token TOKEN         Alternative zum SSH-Key
--release URL             Release-Basis-URL
--binary PATH             lokales aiploy-Binary (nicht aus dem Release)
--verify-only             nur prüfen, nichts ändern
--dry-run                 Plan ausgeben, nichts ändern
--insecure-ca             Fingerabdruckprüfung überspringen (nur Tests)
```

Der Installer läuft **auf dem Hosting-Host**, nicht auf der Agent-Maschine. Er:

1. verifiziert die Release (Manifest + Signatur + Prüfsummen) — Muster aus `install-agent.sh`;
2. legt `/etc/aiploy/agent-ui.env` (0600) an: `OPENCODE_PASSWORD` (Zufall, ≥ 24 Zeichen) und
   `AIPLOY_AGENTUI_BASIC` (base64 von `opencode:<password>`);
3. holt die CA (`http://ca.<domain>/root.crt`) und prüft den Fingerabdruck;
4. legt `~/.config/aiploy/config.json` im Secrets-Volume an (api, token, ca_file, enroll_url);
5. baut das Image (`docker build`) aus den verifizierten Assets + dem `aiploy`-Binary;
6. legt das Netz an (`10.99.0.0/24`) und startet den Container;
7. wartet, bis `GET http://127.0.0.1:4097/api/info` mit Basic-Auth antwortet (Readiness);
8. schreibt `/etc/aiploy/agent-ui.conf` (Subnetz, aktivierter Zustand) → die Firewall-Ausnahme;
9. meldet `opencode.<domain>` und den Caddy-Neustart-/Reload-Hinweis.

Die mTLS-Enrollment läuft **im Container** (Schritt 4 des Entrypoints) → der private Schlüssel
entsteht im Container und verlässt ihn nie.

### 9.3 Änderung am Host-Installer

`install/install-host.sh` schreibt in die Caddy-Drop-in-Datei zusätzlich die Zeile
`EnvironmentFile=-/etc/aiploy/agent-ui.env`. Der Host-Installer bleibt damit **unverändert
lauffähig**, wenn die Agent-UI nie installiert wird (das `-` macht die fehlende Datei
unkritisch). Der Agent-UI-Installer ist additiv und unabhängig vom Host-Installer: er kann auch
später nachinstalliert werden, ohne dass der Host-Installer erneut laufen muss (die Drop-in-Datei
muss dann einmalig von Hand ergänzt werden — der Installer weist darauf hin).

---

## 10. Dashboard (A6, optional, klein)

Eine Karte „Agent-UI" in den Einstellungen:

- Status: Container läuft? `/api/info` erreichbar? Gate aktiv? letzter Login?
- Hinweis auf `https://opencode.<domain>` (mit dem Hinweis, dass der Browser dem Plattform-Root
  vertrauen muss — wie beim Dashboard)
- Passwort-Reset des Gate-Zugangs (über den Setup-Code)
- Audit-Zeilen `agent_ui.*` sind in der Log-Seite sichtbar

Wenn der Zeitplan knapp wird, ist A6 der Teil, der entfällt — A1–A5 und A7–A9 sind der Kern.

---

## 11. Docs, Specs, ADR (A7)

| Datei | Änderung |
|---|---|
| `docs/adr/0004-agent-ui-container.md` | **neu**: Entscheidung (Variante A), Kosten der kollabierten Maschinengrenze, verworfene Alternativen (host-mode, Bare-Metal-Agent, WebUI über eine eigene Maschine), Regeln für das Betriebsmodell |
| `docs/spec/01-systemarchitektur.md` | dritte Agent-Variante (Container auf dem Host) + Boundary-Diagramm |
| `docs/spec/06-sicherheit.md` | **T13** (Agent-Container auf demselben Host) + Maßnahmen + Rest-Risiko; Abschnitt „What Is Explicitly Not Protected" ergänzen |
| `docs/spec/07-dashboard.md` | nur falls A6 umgesetzt wird (Vertrag des Gate-Zugangs) |
| `docs/spec/05-installer.md` | neuer Installer + Flags |
| `README.md` | URL-Tabelle += `opencode.<domain>`; Abschnitt „Agent-UI" |
| `docs/runbook.md` | Betrieb: Container-Update, Passwort-Rotation, Neustart, Notfall (Container stoppen → die API bleibt erreichbar; der Agent verliert nur seine Arbeitsfläche) |
| `docs/plan/phase1-fortschritt.md` | Zeile je Pass (Handover für neue Sessions) |
| `docs/plan/verifikation.md` | Zeilen SEC-19, SEC-20, OPS-16 |
| `docs/plan/fehlende-features.md` | Eintrag mit Status |

---

## 12. Tests (A8)

### 12.1 Hermetisch

- `internal/proxy`: Route gerendert, wenn `agent_ui_listen` gesetzt; **nicht**, wenn leer;
  Block ohne `client_auth`; `VerifyMTLSRendered` findet den Block; reservierter Hostname
  überschattet die Plattform-Route nicht.
- `internal/config`: Loopback-Pflicht für `agent_ui_listen`/`agent_ui_upstream`, Hostname-Pflicht
  für `agent_ui_host`, Start-Fehler bei unbrauchbaren Werten.
- `internal/agentui`: Login (richtig/falsch), TOTP (gültig/ungültig/Replay), Enrollment,
  Session-Lebensdauer, Idle-Timeout, Scope-Trennung (Gate-Session ≠ Dashboard-Session),
  Origin-Check, CSRF, Rate-Limit, Lockout **pro Instanz** (das Dashboard-Konto bleibt frei),
  `forward_auth`-Antworten (204 / 302).
- `internal/store`: Migration v3 → v4 (Scope-Spalte, Default, Index), Round-Trip.
- `install/firewall.sh`: iptables-Snapshot — mit Agent-UI aktiv existiert die Kette
  `AIPLOY-AGENT` mit **genau einer** ACCEPT-Regel (Quellnetz + Port 443) und sie steht **vor**
  dem DROP in `AIPLOY-INPUT`; ohne Agent-UI existiert keine Regel; wiederholtes Ausführen erzeugt
  keine Duplikate.

### 12.2 Live auf `test-03`

1. Container startet, `opencode test-03.lan` lädt die WebUI (SSE-Stream und WebSocket live);
2. Login mit Passwort **und** TOTP; ohne TOTP kein Zugriff; falscher Code → 401;
3. `aiploy whoami` im Container; `aiploy_project_create` + Deploy → URL erreichbar;
4. `aiployd`-Neustart → die Route bleibt erhalten (Render aus dem Store);
5. Firewall-Ausnahme genau einmal, idempotent nach Timer-Lauf;
6. `full-function.sh` (90/90) und die übrigen e2e-Suites unverändert grün.

### 12.3 Negativtests der Isolation (der Kern von SEC-19)

Aus **innerhalb** des Agent-Containers:

| # | Test | Erwartung |
|---|---|---|
| 1 | `curl -m 3 http://127.0.0.1:8080/v1/health` | Timeout (aiployd unerreichbar) |
| 2 | `curl -m 3 http://127.0.0.1:8082/` | Timeout (Dashboard unerreichbar) |
| 3 | `curl -m 3 http://127.0.0.1:<port eines Umgebungscontainers>/` | Timeout |
| 4 | `ls /var/run/docker.sock` | nicht vorhanden |
| 5 | `ls /var/lib/aiploy` | nicht vorhanden |
| 6 | `curl -m 3 http://169.254.169.254/` | Timeout (keine Cloud-Metadata) |
| 7 | `curl -m 3 http://<LAN-Host>/` | Timeout (LAN gesperrt) |
| 8 | `curl -m 3 http://<fremdes Container-Netz>/` | Timeout (Docker-Isolation) |
| 9 | `curl -m 3 https://api.<domain>/v1/health` **ohne** Token | 401 |
| 10 | dieselbe Verbindung **mit** Token, **ohne** Client-Zertifikat | 401 (bei `mtls_mode: required`) |
| 11 | dieselbe Verbindung mit Token **und** Client-Zertifikat | 200 (der Agent darf arbeiten) |
| 12 | `docker ps` aus dem Container | Command not found / kein Socket |
| 13 | `id` | uid 1000, nicht root |
| 14 | `capsh --print` / `/proc/self/status` | `CapEff: 0` |

**Schlägt einer der Tests 1–10 oder 12–14 fehl, ist die Variante A in dieser Form nicht
freigegeben** — dann ist zu entscheiden: härterer Container, oder zurück zu Variante B/C
(Container auf einer eigenen Maschine).

---

## 13. Ausführungsreihenfolge

Jeder Pass endet mit `go vet ./... && go test ./...` (Exit 0), einem Live-Check, einem Commit
und einer Zeile in `docs/plan/phase1-fortschritt.md`.

| Pass | Inhalt | Exit |
|---|---|---|
| **P0** | Spike auf `test-03`: offizielles Image starten, OMOS mit Bun installieren, `serve` hinter Caddy mit `forward_auth`, SSE/WS prüfen, 302-Verhalten des Gates klären, Firewall-Ausnahme als Regelsatz testen | Notizen im ADR-Entwurf; Spike-Skripte unter `spikes/agent-ui/` |
| **P1** | aiployd: Config-Keys + Proxy-Route + `VerifyMTLSRendered` + reservierte Namen + Migration v4 | Unit-Tests grün, Render-Test bestanden |
| **P2** | Gate-Paket `internal/agentui` (Login/TOTP/Enrollment/Sessions/Scope/Origin/CSRF/Limits) + Start in `main.go` | Unit-Tests grün; 204/302 verhalten geprüft |
| **P3** | Container: Dockerfile, compose, Entrypoint, Secrets, `install/install-agent-ui.sh` | Container startet, `/api/info` antwortet, OMOS installiert, MCP registriert |
| **P4** | Firewall-Ausnahme in `install/firewall.sh` + Marker-Datei + Installer-Anbindung | Regel genau einmal, idempotent |
| **P5** | Caddy-Block + `EnvironmentFile`-Drop-in + Reload/Neustart | `opencode.<domain>` liefert die WebUI |
| **P6** | Live-Negativtests (§12.3) + Positivtests (§12.2) + e2e-Suites | 14/14 Negativtests grün, `full-function` 90/90 |
| **P7** | Docs: ADR 0004, spec 01/05/06, README, Runbook, Verifikationszeilen | Review fertig |
| **P8** | Release vorbereiten (Assets in `build-release.sh`, Signatur), Dashboard-Karte optional | signierte Assets, kein Release ohne Freigabe |

Reihenfolge-Begründung: P0 zuerst, weil Caddys `forward_auth`-Verhalten (302 vs. 401) und die
Erreichbarkeit des Containers die Architektur bestimmen; P2 vor P3, weil das Gate ohne
Container testbar ist; P6 ist die Freigabebedingung.

---

## 14. Aufwand, Risiken, offene Punkte

**Aufwand: L (4–7 Tage AI+human).** Aufteilung: Container+Installer M (2–3), Gate-Paket L
(3–5, inkl. Store-Migration und Paket-Refactor), Firewall/Docs S, Tests+Live M.

**Risiken**

1. **Die Firewall-Ausnahme ist die erste Lücke im SEC-02-Modell.** Mitigation: ein Quellnetz,
   ein Port, dokumentiert, idempotent, im Negativtest abgesichert.
2. **Die WebUI ist eine Shell im Container.** Das TOTP-Gate schützt den *Zugang*, nicht den
   Container. Wer im Container ist, ist im Agenten.
3. **Kernel-/Runtime-Escape = Host-Root** (Preis der Variante A).
4. **Zwei Fehlerquellen:** das Basis-Image ohne Bun (OMOS) und die Auth-Kette
   Browser→Caddy→Gate→OpenCode (drei Beteiligte, je eine Fehlermöglichkeit).

**Offene Punkte (vom Operator zu entscheiden, Vorschlag in Klammern)**

1. eigener Zugang für das Gate statt des Operator-Kontos? (**Empfehlung: Operator-Konto**,
   §2.2 — mit eigener Lockout-Instanz)
2. `opencode.<domain>` im `public`-Modus (exposure) zulassen? (**Empfehlung: nur `lan`** —
   die WebUI gibt eine Shell im Container frei)
3. autonomer Betrieb des Agenten (Timer im Container)? (**Empfehlung: nein** — der Agent läuft
   on-demand über die WebUI; ein autonomer Agent auf dem Hosting-Host vergrößert die
   Angriffsfläche)
4. Git-Zugang des Agenten: SSH-Key-Mount oder Token? (**Empfehlung: SSH-Key read-only**,
   analog zur Agent-Maschine)

---

## 15. Definition of Done

- [ ] Alle Pässe P0–P8 mit Exit-Kriterium abgeschlossen
- [ ] `go vet ./... && go test ./...` Exit 0; `full-function.sh` 90/90
- [ ] 14/14 Negativtests der Isolation grün (live auf `test-03`)
- [ ] `https://opencode.<domain>` liefert die WebUI; Login nur mit Passwort **und** TOTP
- [ ] Der Agent arbeitet ausschließlich über die API (Token + mTLS) — nachgewiesen
- [ ] Kein Geheimnis im Caddyfile, in der DB oder im Repo; `agent-ui.env` 0600 root
- [ ] ADR 0004, spec 01/05/06, README, Runbook und Verifikationszeilen gepflegt
- [ ] Release-Assets signiert; Veröffentlichung nur nach Freigabe des Operators
