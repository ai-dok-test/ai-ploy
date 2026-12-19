# ADR 0001: Basis der Plattform — Eigenbau auf Docker Compose und Caddy

- Status: bestätigt durch die Phase-0-Spikes S1, S1b und S2 (2026-12-19, Debian 13, zwei LXC-Container)
- Ergebnisse und Korrekturen aus den Spikes: `docs/plan/phase0.md`
- Bezug: `docs/intent/ai-ploy.md`, `docs/research/*.md`

## Kontext

Der Intent verlangt eine Plattform, die Agents vollständig per API bedienen, mit HTTPS über eine eigene CA für rein lokale Domains, mit Umgebungen als docker-compose-Stacks, mit Isolation zwischen Stacks und mit Reconciliation aus Git-Refs. Production ist nicht Teil von v1 und kommt später auf einen eigenen Server. Die Agent-Maschine ist vom Hosting-Host getrennt, die API ist damit die einzige Grenze.

## Kriterien

1. Die Agenten-API ist ein stabiler Vertrag mit klaren Fehlern, Namensregeln, Quoten und Rechten.
2. HTTPS mit eigener CA funktioniert ohne öffentliche Erreichbarkeit.
3. Compose-Dateien verhalten sich so, wie Agents sie schreiben.
4. Isolation zwischen Stacks und Ressourcenlimits gelten als Standard.
5. Reconciliation aus `main` und Tags ohne Webhooks.
6. Kleiner Footprint, per Einzeiler auf frischem Debian/Ubuntu installierbar.
7. Spätere Trennung von production ohne Umbau der API.

## Optionen

**A. Dokploy allein.** Agents erhalten einen Dokploy-Benutzer mit API-Schlüssel und arbeiten direkt auf der Dokploy-API.

**B. Dokploy plus eigene API-Schicht.** Eine eigene Steuerung nimmt die Agenten-API entgegen, setzt Regeln durch und steuert Dokploy als Engine im Hintergrund.

**C. Eigenbau, dünn.** Docker Compose v2 als Engine, Caddy als Reverse Proxy mit interner CA, eine eigene Steuerung (API, Reconciler, Deployments, Secrets, Backups, Aufräumen), optional ein lokaler DNS-Dienst. Alles Übrige kommt aus bestehenden Open-Source-Bausteinen.

## Bewertung

| Kriterium | A: Dokploy | B: Dokploy + Schicht | C: Eigenbau |
|---|---|---|---|
| 1. Agenten-API | Dokploy-Modell, Schlüssel = Benutzer | eigene Schicht, aber über fremdem Datenmodell | eigener Vertrag |
| 2. Lokale CA | nur über ACME-Resolver oder Default-Zertifikat | gleicher Umweg, zusätzlich eigene CA-Route | Caddy `tls internal`, eingebaut |
| 3. Compose-Semantik | Swarm: `build`, `depends_on`, `restart`, `container_name` fehlen oder werden ignoriert | wie A | Compose v2 wie erwartet |
| 4. Isolation und Limits | Opt-in (`isolatedDeployment`), Limits über Swarm | wie A, Defaults müsste die Schicht setzen | per Konstruktion |
| 5. Reconciliation | fehlt, muss gebaut werden | fehlt, muss gebaut werden | Teil der Steuerung |
| 6. Footprint | Swarm, PostgreSQL, Redis, Dokploy, Traefik | wie A plus Schicht | Docker, Caddy, ein Binary, optional dnsmasq |
| 7. Spätere production-Trennung | zweiter Dokploy-Server | wie A | zweiter Hosting-Host, gleiche API |

## Entscheidung

**Option C.** Die Agenten-API wird in jedem Fall gebaut; bei C ist sie die Steuerung selbst, bei B eine Übersetzungsschicht über einem fremden Modell mit eigener Versionsbindung. Dazu kommen drei Punkte, die bei B auf ungeprüften Pfaden laufen: Swarm-Semantik für Compose-Dateien, eine lokale CA über einen Traefik-ACME-Resolver und Isolation als Standard statt als Opt-in.

**Rückfalloption B**, wenn in Phase 0 einer der folgenden Punkte eintritt:

- Der Compose-Policy-Validator (Spike S2) lässt sich nicht wasserdicht machen.
- Der Aufwand für Deployment, Logs, Status und Rollback wird deutlich höher als erwartet.
- Der Betreiber wünscht doch eine menschliche Oberfläche mit fertigen Backups und Vorlagen.

Die Agenten-API bleibt in beiden Fällen gleich; die Engine dahinter ist austauschbar.

## Konsequenzen

- Zu bauen: Steuerung (`aiployd`), Agenten-Client (MCP-Server, optional CLI), zwei Installer, Compose-Policy-Validator, Reconciler, Backup und Aufräumen, Tests.
- Technologie: Go für Steuerung und Client (ein Binary, keine Laufzeitabhängigkeit), SQLite für den Zustand, Caddy als systemd-Dienst auf dem Host, Docker rootful in v1 mit strikten Container-Vorgaben.
- Rootless Docker ist eine Härtungsoption für später (Spike S3), nicht für v1.
- Sicherheitskritisch sind der Policy-Validator, die Netzwerkgrenzen und die Token-Rechte. Diese drei Teile bekommen eigene Testreihen (siehe `docs/plan/verifikation.md`).

## Offene Punkte

- S1: Caddy `tls internal` plus Admin-API plus Compose-Stack ergibt auf einer frischen Debian-13-VM eine erreichbare HTTPS-URL.
- S2: Der Policy-Validator lehnt einen Korpus böswilliger Compose-Dateien vollständig ab.
- S3: Rootless Docker mit Caddy auf dem Host ist machbar und bringt welchen Gewinn?
- S4: Nur falls B weiterverfolgt wird: Dokploy per API steuern, lokales Zertifikat, Isolation, Logs.
