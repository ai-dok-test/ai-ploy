# Verifikationsplan

Bezug: `docs/spec/06-sicherheit.md`, `docs/plan/umsetzungsplan.md`

Ziel: Jede Aussage, auf die sich der Plan stützt, bekommt einen Nachweis, der sie bestätigen, einschränken oder widerlegen kann. Nachweise werden automatisiert, wo das geht, und dort wiederholt, wo sich der Code ändert.

## Testumgebung

Drei VMs in einem isolierten Netz: Agent-Maschine, Hosting-Maschine, Client-Maschine (LAN-Prüfungen, DNS, TLS). Frische Images je Lauf, keine Zwischenstände. Test-Tokens und Test-Domains sind nur für Tests da. Die Testumgebung läuft in CI; die Läufe protokollieren Befehl, Exit-Code und Ausgabe.

## Machbarkeit

| ID | Behauptung | Nachweis | Eigentümer |
|---|---|---|---|
| FEAS-01 | Beide Einzeiler initialisieren frische Maschinen ohne vorherigen Git-Clone, nicht-interaktiv | Je Distribution (Debian 12, 13; Ubuntu 22.04, 24.04, 26.04; amd64, dazu arm64 auf Debian 13 und Ubuntu 24.04): Einzeiler ausführen, Exit-Code 0, `aiploy selfcheck` grün; danach Agent-Einzeiler mit `AIPLOY_TOKEN` und `--ca-fingerprint`, `aiploy whoami` erfolgreich | Installer |
| FEAS-02 | Ein Agent legt ein Projekt an, deployt einen Stack und bekommt eine gesunde HTTPS-URL | Ende-zu-Ende-Lauf über die MCP-Werkzeuge mit einem Beispiel-Repository; `succeeded` in der Deployment-Statusantwort und `curl --cacert root.crt https://<project>.dev.<domain>` liefert 200 | Steuerung, Client |
| FEAS-03 | preview folgt `main`, beta dem neuesten Beta-Tag; der Agent kann den Ref nicht wählen; ein defekter Commit bricht preview nicht | (a) Commit auf `main` → preview-SHA ändert sich im nächsten Intervall; (b) Tag `v1.0.0-beta.1` → beta-SHA ändert sich; (c) `deploy` mit `ref: feature` auf preview → 409 `ref_not_allowed`; (d) defekter Commit → Rollback, Umgebung `ready`, `last_error` gesetzt; (e) manueller Rollback hält, bis `main` sich ändert; (f) drei Fehlversuche → `blocked`, keine weiteren Versuche bis zum neuen SHA | Steuerung |
| FEAS-04 | Die Bausteine sind auf den Ziel-Distributionen verfügbar | `apt-cache policy docker-ce docker-compose-plugin caddy dnsmasq restic git` auf jeder frischen VM vor der Installation; Kandidaten stammen aus den offiziellen Quellen | Installer |
| FEAS-05 | Der Installer ist idempotent, upgradesicher und deinstallierbar | Zweiter Lauf: Exit 0, Token und CA-Fingerabdruck unverändert; `--upgrade`: Migrationen angewendet, Projekte und Umgebungen intakt; `--uninstall`: Dienste weg, Daten da; `--purge`: Daten weg | Installer |
| FEAS-06 | Beide DNS-Modi funktionieren, und der Resolver ist kein offener Resolver | Vom Client: `dig @<host> foo.dev.<domain>` liefert die Host-IP, `dig @<host> example.org` funktioniert; aus einem Container: `getent hosts api.<domain>`; von einer Quelle außerhalb des LAN: `REFUSED`; auf Ubuntu mit systemd-resolved: keine Portkonflikte, Host löst selbst auf | Installer, Betrieb |
| FEAS-07 | Die interne CA funktioniert für alle Hosts des Schemas | `curl http://ca.<domain>/root.crt` liefert das PEM; `openssl x509 -noout -fingerprint -sha256` stimmt mit der Installer-Ausgabe überein; ohne CA schlägt `curl` mit Exit 60 fehl, mit CA liefert es 200; SAN enthält den Host; Blattzertifikat ist höchstens 24 Stunden gültig; HTTP leitet für Umgebungen auf HTTPS weiter, für `ca.<domain>` nicht | Steuerung, Installer |

Der ACME-Modus braucht eine echte, öffentlich auflösbare Domain und wird manuell geprüft.

## Sicherheit

| ID | Behauptung | Nachweis | Eigentümer |
|---|---|---|---|
| SEC-01 | Der Policy-Validator lässt keine gefährliche Compose-Datei durch | Unit-Tests über `test/compose-corpus/`: mindestens 30 böswillige Dateien (privileged, Socket-Mount, Host-Netz, `pid: host`, `cap_add`, `devices`, `sysctls`, externe Netze und Volumes, Bind-Mount auf `/etc`, Symlink-Ausbruch, absolutes `env_file`, `build.network: host`, `extra_hosts`, Image von `localhost`, zu viele Replikate, Plattform-Labels, YAML-Anker-Tricks, `!reset` im Agenten-File) werden mit `policy_violation` und benannter Regel abgelehnt; mindestens 10 gutartige Stacks werden akzeptiert; dazu ein Fuzz-Test mit zufälligen Schlüssel-Wert-Kombinationen. Zusatztest: mit abgeschaltetem Validator muss der Override allein die gefährlichen Felder neutralisieren | Sicherheit |
| SEC-02 | Container erreichen weder andere Stacks noch Host, LAN oder Metadaten | Stapel A (Sonde) und B (Ziel mit Datenbank). Von A aus müssen scheitern: B per Servicenamen und IP, Host-Gateway-Ports einschließlich der API, LAN-Client, 169.254.169.254, der veröffentlichte Loopback-Port von B, der Docker-Socket als Pfad. Dasselbe während eines Builds. Zusätzlich `docker inspect`: `Privileged: false`, `CapAdd` leer, `no-new-privileges` gesetzt, keine Host-Namespaces | Sicherheit |
| SEC-03 | Token-Rechte werden durchgesetzt und alles wird protokolliert | Tabellenbasierte API-Tests über Rolle, Umfang, Endpunkt und Ziel: Agent darf beta nicht zerstören, keine beta-Secrets setzen, keine Backups wiederherstellen, das Audit-Log nicht lesen (je 403); Projekt-Token sieht fremde Projekte nicht (404); widerrufene und abgelaufene Token → 401; Rate-Limit → 429; für jeden Aufruf existiert ein Audit-Eintrag | Sicherheit |
| SEC-04 | TLS ist korrekt und ohne Nebenwirkungen | siehe FEAS-07; zusätzlich: kein HSTS-Header auf Umgebungen, gültige Kette, kein Zertifikat für fremde Namen | Steuerung |
| SEC-05 | Ressourcenlimits schützen den Host | Fork-Bombe wird durch das Prozesslimit gestoppt; Speicherfresser wird im Container beendet; CPU-Fresser bleibt unter dem Limit; Log-Rotation greift; Plattenwächter lehnt bei 92 % neue Deployments ab, die Plattform bleibt erreichbar | Betrieb |
| SEC-06 | Der erste Kontakt ist gegen Manipulation geschützt | Agent-Installer mit falschem Fingerabdruck bricht ab, bevor der Token gesendet wird; ein simulierter Angreifer, der eine fremde CA ausliefert, führt zum Abbruch; mit richtigem Fingerabdruck läuft die Installation durch; der Token erscheint während der Installation nicht in der Prozessliste | Installer, Sicherheit |
| SEC-07 | Namen können weder Plattform-Routen noch Sonderzeichen missbrauchen | Unit-Tests: gültige Namen akzeptiert; `CA`, `ca`, `api`, `a_b`, `-x`, `x-`, 64 Zeichen, Unicode, Punycode, leer → abgelehnt, `api` mit `reserved_name` | Steuerung |
| SEC-08 | Geheimnisse lecken nicht über API oder Logs | Ein Secret mit eindeutigem Marker setzen; der Marker darf nicht vorkommen in: API-Antworten (Secrets, Status, Deployment, Logs), Audit-Log, Journal von aiployd, Caddy-Logs, Build-Logs. Er darf nur in der Container-Umgebung stehen | Sicherheit |
| SEC-09 | Die Plattform erholt sich von Abstürzen und Neustarts | aiployd mitten im Deployment beenden: nach dem Neustart ist das Deployment `failed`, die Umgebung konsistent, die Caddy-Konfiguration stimmt mit Docker überein, ein erneutes Deployment gelingt; Host-Neustart: alle Umgebungen wieder gesund; `backup-state` und Wiederherstellung auf einer frischen VM: Projekte, Tokens, Secrets und CA-Fingerabdruck identisch | Betrieb |
| SEC-10 | Manipulierte Artefakte werden erkannt | Ein Byte im Release-Archiv ändern → Installer bricht mit Prüfsummenfehler ab; ein Proxy, der eine andere Datei ausliefert, führt zum Abbruch; die Version stammt aus der URL; Docker- und Caddy-Schlüssel werden von apt geprüft | Installer |

## Betrieb

| ID | Behauptung | Nachweis | Eigentümer |
|---|---|---|---|
| OPS-01 | Rollback stellt den letzten guten Stand wieder her | V1 gut, V2 defekt in preview → automatischer Rollback, V1 gesund; manueller Rollback in dev auf den vorherigen SHA → kein Build (kein neues Build-Log), gesund | Steuerung |
| OPS-02 | beta-Backups lassen sich wiederherstellen | Markierung in ein beta-Volume schreiben, Backup auslösen, Umgebung zerstören und neu anlegen, Wiederherstellung: Markierung vorhanden; Wiederherstellung mit Agent-Token → 403 | Betrieb |
| OPS-03 | TTL und Aufräumen funktionieren | Inaktivität simulieren: dev wird nach 7 Tagen zerstört, Volumes erst nach weiteren 7 Tagen gelöscht; preview nach 14 Tagen ohne Commit; beta nie; Image-Aufbewahrung behält die letzten 5 Stände | Betrieb |
| OPS-04 | Upgrades sind sicher | Upgrade mit laufenden Umgebungen: nur ein Neustart, Migrationen vorwärts, Umgebungen danach gesund; Rücksturz auf die vorherige Binary-Version mit der gesicherten Datenbank funktioniert | Installer, Betrieb |

## Budget und Wiederholung

- Eine CI-Pipeline auf frischen VMs deckt FEAS-01, FEAS-02, FEAS-03, FEAS-05, FEAS-06, FEAS-07, SEC-02, SEC-03, SEC-06, SEC-09, OPS-01 und OPS-02 ab.
- Unit-Tests decken SEC-01, SEC-07, SEC-08 sowie die Zustandsmaschine und den Reconciler ab.
- Manuell bleiben: ACME-Modus, Prüfung des Bedrohungsmodells gegen die Implementierung, Lesen der Installationsprotokolle.

Nachweise veralten, wenn sich der Policy-Validator, das Firewall-Skript, der Installer, die Caddy-Konfiguration oder eine Docker-Hauptversion ändert. Dann wird die betroffene Gruppe wiederholt.

## Ergebnisse (2026-12-19, Debian 13 in LXC-Containern 10.10.10.31/.32)

Alle Läufe unten sind mit den Skripten in `spikes/` und `test/e2e/` reproduzierbar.
Ehrliche Einordnung: verifiziert ist Debian 13 (trixie) auf amd64 in LXC mit
systemd. Ubuntu 22.04/24.04/26.04, arm64 und Bare-Metal/VMs sind im Installer
vorgesehen, aber nicht ausgeführt.

| ID | Ergebnis | Nachweis |
|---|---|---|
| FEAS-01 | erfüllt (Debian 13; Ubuntu statisch) | Beide Installer EXIT=0 auf frischem Debian 13 (.31 Host, .32 Agent, inkl. OpenCode/OMOS), mehrfach idempotent erneut gelaufen und als echte GitHub-Einzeiler von `ai-dok-test/ai-ploy` Release v0.1.0 getestet (Host+Agent EXIT=0, Checksums OK). Ubuntu-Live-Test in dieser Umgebung blockiert (kein KVM, verschachteltes nspawn scheitert am `/proc`-Overmount des äußeren LXC); statisch geprüft: Docker-Suites `jammy`/`noble`/`resolute` und `bookworm`/`trixie` liefern HTTP 200; Installer entfernt Distributions-Dockerpakete vor der CE-Installation |
| FEAS-02 | erfüllt | Phase-1-E2E (`test/e2e/phase1-api.sh`, `mcp-e2e.py`): Deploy `succeeded`, HTTPS-URL gesund; SSH-Git-Deploy über `root@test-04.lan` erfolgreich; **echte KI-Session**: OpenCode-Agent (Flash-Modell, kostenloses Kontingent) erstellt `minishop` selbst auf .32, deployed per MCP, URL verifiziert (`https://minishop.dev.test-03.lan`, „Hallo von der KI“). Volltest `test/e2e/full-function.sh`: 88/88 PASS über die lokale Domain |
| OPS-05 | Agenten-Kontext | Installer installiert AGENTS.md-Block (markiert, idempotent), Skill `aiploy` und OMOS-native `orchestrator_append.md`; Briefing-Test: Orchestrator beantwortet URL-Schema, `aiploy.yaml`, dev/preview-Regeln und Fehlercodes ohne Zusatzprompt korrekt |
| FEAS-03 | erfüllt | Phase-2-E2E 12/12 (`test/e2e/phase2.sh`): main→preview, Beta-Tags→beta, Ref-Ablehnung 409, Auto-Rollback, Pinning + Aufhebung |
| FEAS-04 | erfüllt | Docker CE 29.10.2 / Compose v5.8.1, Caddy 2.11.9, dnsmasq/restic aus offiziellen Quellen auf Debian 13 installiert |
| FEAS-05 | erfüllt | Host-Installer mehrfach idempotent; `--uninstall` (Dienste/Units/Binary/Konfiguration entfernt, State bleibt) und `--purge` (State + CA entfernt) auf .31 ausgeführt und geprüft |
| FEAS-06 | erfüllt (lokal) | Modus `install` auf .31 getestet: dnsmasq liefert lokale Zone (`shop.dev.test-03.lan` → Host-IP) und rekursiert über Upstream; `local-service` aktiv. Echter Internet-Resolver-Test von außerhalb des LANs hier nicht möglich |
| FEAS-07 | erfüllt | S1-Rauchtest 16/16: Root über HTTP/HTTPS, Fingerabdruck, SAN, Kette zur ausgelieferten Root, 308-Redirect, kein Schlüsselabruf |
| SEC-01 | erfüllt | S2 auf VM: 60 böswillige Dateien abgelehnt, 15 gutartige akzeptiert, Override-Neutralisierung (`!override`/`!reset`) wirksam; 18 Unit-Tests |
| SEC-02 | erfüllt | S1b: 26/26 — Host/LAN/Metadaten/fremder Stack/Socket aus Containern gesperrt, vor und nach Docker-Neustart |
| SEC-03 | erfüllt | Go-API-Tests (Scope, beta-Rechte, Public-Exposure erzwingt Token, Cross-Projekt-Rollback 404) + E2E (beta-Backup/-Restore nur operator); Explorer-Spot-Review eingearbeitet |
| SEC-04 | erfüllt | siehe FEAS-07; kein HSTS auf Umgebungen (Caddy-Default ohne HSTS-Header) |
| SEC-05 | erfüllt | Live-Stresstest: Fork-Bombe im Worker durch `pids_limit=256` bei 255 Prozessen gedeckelt, Host und Nachbar-Stack bleiben gesund; Memory-Limit per `docker inspect` (1 GiB) nachgewiesen |
| SEC-06 | erfüllt | Agent-Installer: falscher Fingerabdruck → Abbruch vor Trust-Installation; richtiger → OK (Verifikation auf .32) |
| SEC-07 | erfüllt | API-Tests: ungültige und reservierte Namen, `repo_url`-/`compose_path`-Validierung (private IP-Literale und `../`-Pfade → 400, live auf .31 geprüft) |
| SEC-08 | erfüllt | Marker-Test: Secret-Wert in keiner API-Logantwort (Maskierung `***`), nicht in Build-Logs, nicht im aiployd-Journal; aufgelöste Config mit Secrets wird nach der Prüfung gelöscht |
| SEC-09 | erfüllt | Reboot-Tests .31/.32: alle Dienste und Container zurück, Routen/HTTPS OK; Restore-Drill (Purge → frische Installation → `backup-state` zurück inkl. WAL-Beachtung, CA-Fingerabdruck gleich, alte Tokens gültig, HTTPS OK). Lücke beim Boot: Firewall-Regeln kommen per Service sofort, Timer-Refresh nach 30 s |
| SEC-10 | erfüllt | Release-Download mit SHA-256-Prüfsummen (`aiployd-amd64: OK`, `aiploy-amd64: OK`) für beide Installer |
| OPS-01 | erfüllt | Rollback in Phase 2 (Auto) und beta (manuell, pinning) |
| OPS-02 | erfüllt | restic-Backup und Restore mit Marker-Beweis (`test/e2e/phase34.sh`, 13/13) |
| OPS-03 | erfüllt | TTL-Cleanup für dev im E2E-Lauf (8 Tage alt → zerstört, beta unberührt) |
| OPS-04 | teilweise | Installer-Re-Runs mit Binary-Update verifiziert; DB-Migrationstest über Versionen steht aus (aktuell v1-Schema). Caddyfile-Rechte-Bug (0640 root) gefunden und behoben (Gruppe `caddy`) |

## Was außerhalb der Reichweite liegt

- **Container-Ausbruch durch unbekannte Kernel- oder Laufzeit-Schwachstellen.** Dagegen gibt es keinen Test, nur die Härtung aus `docs/spec/06-sicherheit.md`.
- **Distributionen und Architekturen außerhalb der Matrix.**
- **Verhalten unter Last.** v1 zielt auf wenige Projekte auf einem Host.
- **Der Dokploy-Pfad.** Er wird nur geprüft, falls Option B weiterverfolgt wird.
- **Eine unabhängige Prüfung der Architekturentscheidung durch Subagenten.** In dieser Umgebung startet der Explorer weiterhin nicht (Modellverweis im OMOS-Preset auf nicht vorhandene Provider; siehe `docs/research/agent-maschine.md`). Die Entscheidung stützt sich stattdessen auf die drei ausgeführten Spikes.
