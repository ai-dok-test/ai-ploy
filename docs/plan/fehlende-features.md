# Plan: Noch fehlende Features

Stand: 2026-12-20. Grundlage: `docs/intent/ai-ploy.md` (v1 ist gebaut und verifiziert),
`docs/plan/verifikation.md` (Ergebnisse je ID), `docs/plan/phase1-fortschritt.md`.

Prioritäten: **P0** = vor Produktivnutzung mit echter Domain/Produktivdaten,
**P1** = spürbare Verbesserung im Alltag, **P2** = Härtung, **P3** = optional/später.
Aufwand in AI-Arbeitstagen (human+AI), grobe Größenordnung: S ≤ 0,5 · M 1–2 · L 3–5.

> **Betreiberentscheidungen (20.12.2026):**
> - **Öffentliche Domains (A2, ACME live/DNS-01):** Feature bleibt im Plan
>   **enthalten**, wird aber vorerst **nicht weiter geplant oder getestet**.
>   Eine öffentliche Anbindung ist derzeit nicht nötig; der Betrieb läuft
>   über die lokale Domain mit eigener CA. A2 ist daher aus der aktiven
>   Reihenfolge genommen und als „zurückgestellt“ markiert.
> - **Ununterbrochene Releases (B1, Blue-Green):** Bleiben **aktiv im Plan —
>   für den lokalen Betrieb** (lokale Domain, eigene CA). Keine öffentliche
>   Anbindung dafür nötig; Planung und Tests laufen lokal weiter.

---

## Phase A — Produktivvorbereitung (P0)

### A1. Production-Umgebung auf eigenem Server (L)

- **Ziel:** `production` als vierte Stufe der Leiter dev → preview → beta → production.
  URL `<projekt>.<domain>`, Quelle ist der neueste **stabile** Release-Tag (`v*` ohne `-beta`),
  Auslösen nur durch Menschen (operator), kein Agent-Zugriff.
- **Umfang:** Eigene Hosting-Maschine (getrennte Installation, eigene CA/DB oder gleiche
  Plattform mit getrennter Instanz), Agent-Token der Dev-Instanz wird dort nicht akzeptiert.
  In: Reconciler-Ziel „stabiler Tag“, manuelles `promote` (operator) von beta auf production,
  getrennte Secrets/Backups. Out: automatische Promotion ohne Menschen.
- **Schritte:**
  1. Separation klären: eigene aiployd-Instanz + eigene Domain-Konfiguration auf Server 3
     (kein Multi-Host in einer Instanz).
  2. Kanalsemantik: stabiler Tag = `v*` ohne Suffix `-alpha/-beta/-rc`; Soll-Stand per
     Reconciler nur nach explizitem operator-„Promote“-Signal (Pin auf Tag).
  3. Rechte: Agents erhalten auf der Prod-Instanz **keinen** Token; operator-Token nur für
     Menschen; Deploy/Status nur lesend für Agents ist nicht vorgesehen (kein Token = kein Zugriff).
  4. Backup/Restore wie auf der Dev-Instanz (State + restic, getrennt aufbewahren).
- **Abnahme:** Auf einem dritten Host (oder LXC zu Testzwecken): Agent-Token der Dev-Instanz
  wird mit 401 abgewiesen; operator promoted einen stabilen Tag; App unter
  `https://<projekt>.<domain>` gesund; alter Stand per Rollback erreichbar.
- **Abhängigkeiten:** Langt A5 (CI/Release) für reproduzierbare Installationen auf Server 3.

### A2. ACME live + DNS-01 (M) — ZURÜCKGESTELLT (siehe Hinweis oben)

- **Ziel:** Echte, öffentlich vertraute Zertifikate für `<projekt>.<domain>` (und Subdomains)
  ohne installierte eigene CA — Voraussetzung für öffentliche Domains.
- **Stand:** `tls_mode: acme` ist im Installer und in der Caddy-Renderung verdrahtet
  (HTTP-01 per Caddy-Automatik), aber nie gegen eine echte Domain getestet.
- **Schritte:**
  1. Testdomain auf die Testmaschine zeigen lassen, Ports 80/443 von außen erreichbar machen.
  2. Installer-Lauf mit `--exposure public --tls acme --acme-email …` auf einer Testinstanz;
     Zertifikatsausstellung, Erneuerung (kurze Rate-Limit-Fenster beachten) und Redirect prüfen.
  3. DNS-01-Provider anbinden (z. B. Cloudflare/Hetzner per Caddy-DNS-Modul bzw.
     `acme_dns` in Caddy-JSON), damit Wildcards (`*.<domain>`, `*.dev.<domain>` …) funktionieren.
  4. Dokumentieren: interne CA bleibt für LAN; ACME wird Standard für öffentlich erreichbare.
- **Abnahme:** `https://<projekt>.<domain>` und `https://<projekt>.prev.<domain>` mit
  öffentlich vertrautem Zertifikat von einem externen Client ohne CA-Import; Erneuerung läuft.
- **Risiko:** Rate-Limits von Let's Encrypt bei Tests — dafür Staging-CA zuerst nutzen.

### A3. Ubuntu-Matrix live (S)

- **Ziel:** Host- und Agent-Installer auf Ubuntu 22.04 / 24.04 / 26.04 (amd64, optional arm64)
  gegen echte oder emulierte Maschinen verifizieren statt nur statisch.
- **Schritte:** Pro Version eine frische VM/LXC (Proxmox-Host), beide Einzeiler ausführen,
  `aiploy doctor`, Mini-Deploy wie in `test/e2e/phase1-api.sh`. Abweichungen (Paketnamen,
  systemd-resolved-Rolle, Docker-Suite) fixen und im Installer abbilden.
- **Abnahme:** Matrix-Tabelle in `docs/plan/verifikation.md` mit Ergebnis je Version = „ausgeführt“.
- **Hinweis:** In der aktuellen Umgebung mangels KVM/nspawn nicht möglich — braucht echte VM.

### A4. Provider-Auth auf der Agent-Maschine persistent machen (S)

- **Ziel:** Unattended Agenten-Läufe ohne manuelles Env-Setzen je Session.
- **Stand:** Der OpenCode-Key wird per Session als `OPENCODE_API_KEY` übergeben;
  die v2-Auth liegt in der SQLite-DB (`opencode auth login` ist interaktiv).
- **Schritte:** Auth-Eintrag über die supported Oberfläche setzen
  (`opencode auth` non-interaktiv bzw. dokumentierter Import), alternativ ein
  systemd-User-Service der Agenten-Sessions mit fester Env-Datei (chmod 0600).
  Danach einen echten LLM-Lauf (günstiges Modell) gegen die MCP-Werkzeuge als Regressionstest.
- **Abnahme:** `opencode auth list` zeigt den Provider danach auch in frischer Shell;
  Agenten-Lauf ohne manuelles Export funktioniert.

### A5. CI/CD für dieses Repo (M)

- **Ziel:** Jeder Push baut beide Binaries (amd64/arm64), laufen Go-Tests + Shell-Syntaxchecks,
  und Tags (`v*`) erzeugen automatisch das Release mit SHA256SUMS.
- **Schritte:** GitHub-Actions-Workflow: `go vet`, `go test ./...`, `bash -n` aller Skripte,
  Policy-Korpus lokal (`bun spikes/s2-policy/local-check.js` plus Python-Unit-Tests),
  bei Tag: `scripts/build-release.sh` + `gh release` mit Assets.
- **Abnahme:** Push auf `main` ⇒ grüner Lauf; Tag `v0.1.1` ⇒ Release-Assets ohne Handarbeit.
- **Abhängigkeit:** Benötigt keine Secrets im Repo (öffentliches Release), nur Standard-Token der Action.

### A6. DB-Migrationsframework (S)

- **Ziel:** Schemaänderungen über Versionen hinweg sicher anwenden.
- **Stand:** Aktuell `CREATE TABLE IF NOT EXISTS` (v1); eine DB aus v0.1.0 würde neue
  Spalten/Tabellen nicht automatisch bekommen.
- **Schritte:** `schema_migrations`-Tabelle (Version, angewandt am), nummerierte Migrationen
  als SQL-Strings im Binary, Backup vor jeder Migration (`aiploy.db.bak-<version>`),
  Abbruch bei unbekannter höherer Version.
- **Abnahme:** Test mit v1-DB + Code, der v2 migriert: Daten bleiben, zweiter Start ist No-op.

### A7. Off-Host-Backups (S)

- **Ziel:** State-Backup und restic-Repository befinden sich nicht nur auf dem Host selbst.
- **Schritte:** `aiployd backup-state` in einen Zielpfad schreiben, der per SFTP/rsync
  auf einen Ablageort synchronisiert wird (Skript + systemd-Timer oder cron);
  restic-Repository direkt auf SFTP/S3 schreiben (`RESTIC_REPOSITORY=sftp:…`).
  Passphrase separat verwahren (bereits in `.secrets/` dokumentiert).
- **Abnahme:** Backup-Verzeichnis auf der Ablage vorhanden; Restore-Vergleichscheck
  (`restic check`, DB öffnet sich) dokumentiert.

---

## Phase B — Deployment- und Betriebsverbesserung (P1)

### B1. Blue-Green-Deployments (L) — aktiv für Lokalbetrieb (lokale Domain)

- **Ziel:** Neue Version ohne Downtime ausspielen: erst neuen Stack auf Ersatz-Port starten,
  Health-Check, dann Route im Proxy atomar umschalten, alten Stack herunterfahren.
- **Ansatz:** Pro Umgebung zwei Farb-Slots (z. B. Port-Paare), Caddy-Route zeigt auf den
  aktiven Slot; Umschalten per Reload (bereits vorhanden). Rollback = Slot zurückschalten.
- **Abnahme:** Während eines Deploys mit künstlicher Verzögerung bleibt die URL durchgehend
  mit 200 erreichbar; Umschaltzeit im Log messbar < 1 s.
- **Hinweis:** Stateful Services (DB im selben Stack) brauchen Volume-Sharing oder
  gelten als Ausnahme (nur Web-Service blue/green, Rest wird neu gestartet).

### B2. Deployment-Cancel + Queue-Semantik (M)

- **Ziel:** `POST /v1/deployments/{id}/cancel` implementieren; wartende Deployments werden
  durch neuere ersetzt (superseded), laufende an Phasengrenzen abgebrochen.
- **Abnahme:** Cancel während Build/Health ⇒ Zustand `canceled`, Stack bleibt auf letztem
  guten Stand; zweiter Deploy-Aufruf während laufendem Deployment ⇒ erstes wird superseded.

### B3. Laufzeit-Monitoring + Auto-Rollback bei Degradation (M)

- **Ziel:** Nach einem erfolgreichen Deploy erkannte Fehler zur Laufzeit
  (Health-Probe schlägt wiederholt fehl, Container stirbt im Restart-Loop)
  führen zu Alarm + optionalem Auto-Rollback (nur preview/beta).
- **Schritte:** Periodische Health-Probes aller `ready`-Umgebungen in aiployd,
  Zähler für Fehlschläge, Schwelle konfigurierbar; Ereignis ins Audit-Log;
  optional Webhook/Benachrichtigung an einen konfigurierten Endpoint.
- **Abnahme:** App wird nach Deploy „kaputt gemacht“ ⇒ nach Schwelle Rollback + Audit-Eintrag;
  gesunde App bleibt unberührt.

### B4. Per-Branch-dev-Umgebungen mit TTL (M)

- **Ziel:** `aiploy_env_create {env:"dev", branch:"feature/x"}` ⇒ eigene URL
  `https://<projekt>.dev-<branch-slug>.<domain>`, mehrere parallel existierende
  Dev-Umgebungen pro Projekt, automatisches Zerstören nach TTL (z. B. 7 Tage).
- **Voraussetzung:** Umgebungs-Constraint (project, kind) auf (project, kind, branch)
  aufweiten; Migration aus A6 nutzen.
- **Abnahme:** Zwei Branches gleichzeitig deployt und über getrennte URLs erreichbar;
  TTL-Cleanup zerstört nur abgelaufene Branch-Umgebungen.

### B5. MCP-Werkzeuge für Backups + Health (S)

- **Ziel:** `aiploy_backup_list` (alle Rollen), `aiploy_backup_create` und
  `aiploy_backup_restore` (nur operator) sowie `aiploy_health` als MCP-Werkzeuge,
  damit Agenten den vollen Zyklus ohne CLI/API-Umweg abbilden können.

### B6. Optional: Webhook-Beschleunigung (S)

- **Ziel:** GitHub-Webhook als zusätzlicher Trigger neben Polling (Latenz von ~2 min auf
  Sekunden senken), Polling bleibt Fallback für lokale/offline Setups.
- **Voraussetzung:** Öffentlich erreichbarer Endpoint oder Relay; Signaturprüfung (HMAC).
- **Abnahme:** Push auf `main` löst preview-Deploy innerhalb ~15 s aus; ohne Webhook
  funktioniert Polling unverändert.

---

## Phase C — Härtung (P2)

### C1. Offline-Root-CA mit Intermediate (M)

- Root-Schlüssel offline erzeugen (getrennt aufbewahrt), auf dem Host nur ein
  rotierbares Intermediate (Caddy-PKI-Optionen `root`/`intermediate`).
  Rotation eines kompromittierten Intermediates ohne CA-Wechsel auf allen Clients.
- **Abnahme:** Host ohne Root-Key stellt weiter Zertifikate aus; nach Intermediate-Wechsel
  akzeptieren Clients (mit alter Root) neue Blattzertifikate.

### C2. Signierte Releases (S)

- Binaries und Installer mit Minisign/Cosign signieren; Installer prüfen Signatur
  zusätzlich zur SHA-256-Prüfsumme (die bleibt Pflicht).

### C3. Egress-Filter für Container (M)

- Standardmäßig nur erlaubte Ziele (z. B. nur DNS + konfigurierte Upstreams oder
  Denylist für Metadaten/LAN ist bereits aktiv — zusätzlich Egress-Allowlist pro
  Umgebung konfigurierbar). Kompromittierte Apps können keine beliebigen Ziele exfiltrieren.

### C4. Volume- und Ressourcenquotas (M)

- XFS-Projektquoten oder Größenlimits pro benanntem Volume; Überschreitung ⇒
  Deployment-Fehler mit klarer Meldung statt voller Platte. Aktuell schützt nur der
  Plattenwächter des Hosts (ab 92 % keine neuen Deployments).

### C5. Rootless Docker evaluieren (L, optional)

- Spike S3 nachholen: Rootless mit Caddy auf dem Host (Ports 80/443 via sysctl/CAP),
  BuildKit ohne Root. Entscheidung erst nach gemessenem Aufwand/Nutzen; kein Muss.

### C6. GitHub App statt Deploy-Keys (M)

- Feingranulare Installation pro Repo statt einzelner Deploy-Keys;
  begrenzt die Rechte des Hosts und vereinfacht Rotation.

### C7. Private Registry + Build-Secrets (M)

- Registry-Credentials pro Projekt (gespeichert wie Secrets) für `pull` privater Images,
  BuildKit-Secrets für Builds, die private Quellen brauchen. Aktuell: öffentliche
  Registries und öffentliche Pakete ohne Zugangsdaten.

---

## Phase D — Optional (P3)

- **Dashboard (read-only)** für Menschen: Projektübersicht, Deployment-Status,
  Logs — rein lesend, keine Steuerung (die bleibt Agenten/operator-API vorbehalten).
- **Mehrere Nutzer / feinere Rollen** statt nur operator/agent/projekt-gescopt.
- **Metriken/Logs-Export** (Prometheus-Endpoint, Log-Shipping) statt nur Dateien.
- **Cluster-Modus** (mehrere Hosting-Hosts) — erst relevant bei >1 Host Bedarf.

---

## Empfohlene Reihenfolge

1. **A5 (CI)** + **A6 (Migrationen)** — Fundament, klein und sofort machbar.
2. **A1 (Production)** auf separater Maschine — größter verbleibender Funktionsblock.
3. **A3/A4/A7** — Matrix, Agenten-Auth, Off-Host-Backups (Betriebshygiene parallel).
4. **B2 → B1 → B3** — Cancel, **Blue-Green für den lokalen Betrieb**,
   Laufzeit-Monitoring (Alltagserlebnis der Agenten).
5. **B4/B5/B6**, danach **Phase C** nach Bedrohungsannahme.

Zurückgestellt (nach Betreiberentscheidung vom 20.12.2026 nicht in der aktiven
Reihenfolge): **A2** (ACME live/DNS-01, öffentliche Domains). Das Feature
bleibt als Konzept im Plan enthalten und wird erst auf ausdrücklichen Wunsch
wieder aufgenommen. **B1 (Blue-Green) ist davon ausgenommen und bleibt aktiv**
— geplant und getestet wird es gegen die lokale Domain mit eigener CA.
