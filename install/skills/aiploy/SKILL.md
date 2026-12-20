---
name: aiploy
description: WebApps über die ai-ploy-Plattform deployen (MCP-Werkzeuge aiploy_*). Verwenden, wenn ein Projekt angelegt, eine Umgebung (dev/preview/beta) erstellt, deployed, der Status oder Logs gelesen, ein Rollback gemacht oder Secrets gesetzt werden sollen.
---

# ai-ploy bedienen

Die Plattform wird vollständig über die MCP-Werkzeuge `aiploy_*` bedient
(kein Dashboard, kein SSH auf den Hosting-Host).

## Werkzeuge

| Werkzeug | Zweck |
|---|---|
| `aiploy_whoami` | Identität/Rechte des Tokens prüfen |
| `aiploy_project_create` | Projekt anlegen (liefert ggf. Deploy-Key) |
| `aiploy_project_verify` | Repo-Lesbarkeit prüfen |
| `aiploy_project_list` | Projekte listen |
| `aiploy_env_create` | Umgebung anlegen (`dev`/`preview`/`beta`) |
| `aiploy_env_deploy` | Deployment starten (dev: mit `ref`; preview/beta: nur Anstoß) |
| `aiploy_env_status` | URL, SHA, Drift/Pin, letzter Fehler |
| `aiploy_deployment_status` | Status eines Deployments pollen |
| `aiploy_env_logs` | Logs (`stream`: `build`/`run`, `tail`, optional `service`) |
| `aiploy_env_rollback` | Auf `previous` oder eine SHA zurückrollen (pinnt in preview/beta) |
| `aiploy_env_destroy` | Umgebung zerstören (beta: nur operator) |
| `aiploy_secret_set` | Secrets setzen/löschen (Wert `null` löscht; Werte werden nie ausgelesen) |

## URL-Schema

- dev: `https://<projekt>.dev.<domain>`
- preview: `https://<projekt>.prev.<domain>`
- beta: `https://<projekt>.beta.<domain>`

Domain + CA-Datei: `~/.config/aiploy/config.json` (`ca_file` für curl-Checks).

## Repo-Vertrag

```yaml
# aiploy.yaml
service: web
port: 80
health:
  path: /healthz
  interval: 5s
  timeout: 3s
  retries: 12
  start_period: 10s
# optional: beta_tag_pattern: "v*-beta.*"
```

- Genau ein Web-Service nimmt HTTP-Verkehr an (`service`); er muss unter
  `port` antworten. Die Plattform veröffentlicht ihn nur auf Loopback und
  legt die Route im Reverse Proxy an — keine `ports:` in der Compose-Datei.
- Verboten (Policy, `policy_violation` mit Begründung): `privileged`,
  `network_mode`, `cap_add`, `security_opt`, `devices`, `sysctls`,
  `extra_hosts`, `pid/ipc/uts: host`, `ports`, externe Volumes/Netze,
  Bind-Mounts außerhalb des Repos, Images von localhost/privaten IPs,
  Plattform-Labels (`aiploy.*`), `env_file` außerhalb des Repos.
- Erlaubt: `build:` (mit Dockerfile), `expose`, `depends_on`,
  `healthcheck`, `environment`, `read_only`, benannte Volumes,
  `tmpfs`, Labels ohne Plattform-Präfix.
- Ressourcen: Limits kommen aus `deploy.resources.limits` (gedeckelt:
  4 GB/4 CPU je Service, 6 GB/4 CPU je Stack, `pids_limit` 256).
- Secrets nur über `aiploy_secret_set`, Referenz `${NAME}` in Compose.
  Niemals ins Repo committen. Die Plattform injiziert zusätzlich
  `AIPLOY_PROJECT`, `AIPLOY_ENV`, `AIPLOY_URL`, `AIPLOY_COMMIT`.

## Ablauf

1. App bauen, `compose.yaml` + `aiploy.yaml` schreiben, committen, pushen.
2. `aiploy_project_create` → Deploy-Key (falls privat) read-only im Repo
   hinterlegen bzw. in `authorized_keys` des Git-Users anhängen.
3. `aiploy_project_verify` → `ok:true` abwarten.
4. `aiploy_env_create`.
5. Deploy:
   - dev: `ref` = Branch/Tag/SHA deiner Wahl.
   - preview: ohne Ref oder `ref` = Default-Branch; der Reconciler deployt
     den HEAD von `main` (auch automatisch alle ~2 min). Fremder Ref → `409`.
   - beta: wie preview, Soll-Stand ist der neueste Tag auf `v*-beta.*`
     (Erstellungsdatum, nicht Semver-Sortierung).
6. `aiploy_deployment_status` pollen bis `succeeded`/`failed` (alle paar
   Sekunden). Bei `failed`: `aiploy_env_logs` lesen, Ursache fixen,
   committen, neu deployen (max. ~3 Versuche, dann berichten).
7. `aiploy_env_status` → URL. Prüfen:
   `curl -fsS --cacert <ca_file> <url>/healthz`

## Verhalten der Plattform (wichtig für Entscheidungen)

- preview/beta: Ein fehlerhafter neuer Stand wird **automatisch** auf den
  letzten guten Stand zurückgerollt; die Umgebung bleibt `ready`, zeigt aber
  `last_error`. Nach 3 Fehlversuchen für dieselbe SHA stoppt der Reconciler.
- Manueller Rollback in preview/beta **pinnt**: Der Reconciler deployt
  weiter nur, wenn sich der Soll-Stand (main-HEAD bzw. neuester Beta-Tag)
  ändert. `drift: true` in `aiploy_env_status` heißt: läuft nicht auf Soll.
- dev wird nie automatisch geändert; ein Fehlerstand bleibt stehen, damit
  du Logs lesen kannst.
- beta hat Zustand (Volumes): Backups und Restore sind operator-Sache.
- Tageslimit: 50 Deployments pro Projekt; Platte ≥92 % → `quota_exceeded`.

## Fehlercodes

| Code | Bedeutung / Aktion |
|---|---|
| `repo_unreadable` | Deploy-Key/URL prüfen, `verify` erneut |
| `ref_not_found` | Ref existiert im Repo nicht |
| `invalid_manifest` | `aiploy.yaml` prüfen (service/port/health) |
| `policy_violation` | `details.violations` lesen, Compose anpassen |
| `build_failed` | Build-Log lesen (`stream=build`) |
| `start_failed` | Start-Log lesen (`stream=build` enthält up-Ausgabe) |
| `health_check_failed` | Health-Pfad/-Zeiten in `aiploy.yaml`, Run-Logs |
| `ref_not_allowed` | In preview/beta keinen eigenen Ref wählen |
| `forbidden` | Aktion ist operator vorbehalten (z. B. beta zerstören) |
| `quota_exceeded` / `rate_limited` | Warten, nicht weiter pollen |

## Direkt-API (falls MCP fehlt)

Basis: `https://api.<domain>/v1`, Header `Authorization: Bearer <token>`
(Token und CA-Datei aus `~/.config/aiploy/config.json`). Endpunkte wie die
Werkzeuge; Deployment-Antwort ist `202` und wird gepollt.
