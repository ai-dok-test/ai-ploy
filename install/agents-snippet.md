<!-- aiploy:begin -->
## ai-ploy Hop: WebApps deployen (MCP-Werkzeuge aiploy_*)

Du hast Zugriff auf die Hosting-Plattform ai-ploy über MCP-Werkzeuge (`aiploy_*`).
Damit kannst du Projekte und Umgebungen selbst anlegen, deployen, Status/Logs
lesen, Rollbacks machen und Secrets setzen. Es gibt nichts zu klicken.

### URL-Schema (fertige HTTPS-URLs)

| Umgebung | URL | Quelle | Wer entscheidet |
|---|---|---|---|
| dev | `https://<projekt>.dev.<domain>` | Branch nach Wahl | du (Agent) |
| preview | `https://<projekt>.prev.<domain>` | HEAD von `main` | Reconciler (nur anstoßen) |
| beta | `https://<projekt>.beta.<domain>` | neuester Tag `v*-beta.*` | Reconciler (nur anstoßen) |

Die Domain und die CA des Clients stehen in `~/.config/aiploy/config.json`
(CA-Datei: `ca_file`).

### Repo-Vertrag (liegt im Git-Repo des Projekts)

- `compose.yaml` — alle Services der Umgebung (keine `ports:`, kein
  `privileged`, kein `network_mode: host`, kein `cap_add`, keine Bind-Mounts
  außerhalb des Repos — die Plattform lehnt solche Dateien mit
  `policy_violation` und Begründung ab).
- `aiploy.yaml` im Repo-Root, z. B.:
  `service: web`, `port: 80`, `health: {path: /healthz, interval: 5s, timeout: 3s, retries: 12, start_period: 10s}`
  (optional `beta_tag_pattern: "v*-beta.*"`).
- Services mit `build:` brauchen ein Dockerfile im Repo.
- Secrets **nie** ins Repo committen. Setze sie mit `aiploy_secret_set`
  (pro Umgebung; Werte werden nie zurückgegeben). In der Compose-Datei per
  `${NAME}` referenzieren, z. B. `DATABASE_URL: postgres://…:${DB_PASS}@db:5432/app`.
- Die Plattform setzt pro Deployment u. a. `AIPLOY_PROJECT`, `AIPLOY_ENV`,
  `AIPLOY_URL`, `AIPLOY_COMMIT` als Umgebungsvariablen.

### Workflow (typisch)

1. Repo anlegen/lokal bauen, `compose.yaml` + `aiploy.yaml` + Code committen
   und nach GitHub (oder auf den Git-Host) pushen.
2. `aiploy_project_create {name, repo_url}` → bei privaten Repos kommt ein
   Deploy-Key (public_key) zurück: hinterlege ihn als **read-only** Deploy-Key
   im Repo (z. B. `gh repo deploy-key add <datei> -R org/repo`). Bei
   SSH-Repos auf eigenen Hosts die Zeile an `authorized_keys` des Git-Users
   anhängen.
3. `aiploy_project_verify` — muss `ok:true` liefern, sonst Deploy-Key fixen.
4. `aiploy_env_create {project, env}` (env = `dev` | `preview` | `beta`).
5. Deployen:
   - `dev`: `aiploy_env_deploy {project, env:"dev", ref:"<dein-branch>"}`.
   - `preview`/`beta`: `aiploy_env_deploy` ohne fremden `ref` (oder
     `aiploy_env_deploy`/`reconcile` stößt nur den Abgleich an). **Du darfst
     dort den Ref nicht wählen** — ein fremder Ref wird mit `409` abgelehnt.
     Der Soll-Stand ist immer `main` bzw. der neueste Beta-Tag.
6. Mit `aiploy_deployment_status` pollen, bis `succeeded`/`failed`.
   Bei Fehlern `aiploy_env_logs` lesen (stream `build`, dann `run`), Ursache
   im Repo fixen, committen, erneut deployen.
7. URL aus `aiploy_env_status` nehmen und mit
   `curl --cacert <ca_file aus config.json> <url>/healthz` prüfen.

### Regeln und Grenzen

- Projektnamen: nur `[a-z0-9-]`, RFC1123; reserviert u. a. `ca`, `api`, `www`, `admin`.
- In `beta` darfst du als Agent nichts zerstören und keine Secrets setzen —
  das ist operator-Sache (Fehler `403` ist korrekt, nicht umgehen).
- `preview`/`beta` laufen per Reconciler automatisch auf den Soll-Stand;
  ein kaputter Commit wird automatisch auf den letzten guten Stand
  zurückgerollt. Manueller Rollback pinnt die Umgebung, bis sich der
  Soll-Stand ändert (`aiploy_env_rollback`).
- `aiploy_env_status` zeigt `desired`/`drift`/`pinned` und `last_error`.
- Limits: max. 50 Deployments pro Projekt und Tag; bei `429` kurz warten.

### Fehlercodes (Kurzform)

- `repo_unreadable` → Deploy-Key fehlt/falsch oder URL falsch.
- `policy_violation` → Details in der Antwort nennen Service + Regel + Wert;
  Compose-Datei entsprechend korrigieren.
- `invalid_manifest` → `aiploy.yaml` fehlt/ungültig oder `service`/`port` falsch.
- `build_failed` / `start_failed` → Build-Log lesen (`stream=build`).
- `health_check_failed` → Health-Pfad/Startzeit in `aiploy.yaml` prüfen,
  Laufzeit-Logs lesen (`stream=run`).
- `ref_not_allowed` → in preview/beta keinen eigenen Ref schicken.

Vertiefung bei Bedarf: Lade den Skill `aiploy` bzw. lies die Toolbeschreibungen
der `aiploy_*`-Werkzeuge (sie enthalten Eingabe-Schemata und Hinweise).
<!-- aiploy:end -->
