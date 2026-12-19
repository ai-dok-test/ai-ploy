# Spezifikation 02: Agenten-API

Bezug: `docs/intent/ai-ploy.md`, `docs/spec/01-systemarchitektur.md`

Basis-URL: `https://api.<domain>/v1` · Authentifizierung: `Authorization: Bearer aip_<id>_<secret>` · Inhalt: JSON

## Grundregeln

- Umgebungsnamen in der API: `dev`, `preview`, `beta`. In URLs: `dev`, `prev`, `beta`.
- Namen folgen RFC 1123: `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`. Reserviert sind `ca`, `api`, `www`, `admin`, `auth`, `login`, `sso`, `mail`, `git`, `registry`, `docker`, `aiploy`, `aiploy-selfcheck`.
- Alle schreibenden Aufrufe sind idempotent oder liefern bei Wiederholung `409 conflict` mit dem vorhandenen Objekt.
- Jeder Aufruf wird im Audit-Log vermerkt (Token, Aktion, Ressource, Zeit, Status).

## Token und Rechte

| Rolle | Rechte |
|---|---|
| `operator` | alles, einschließlich beta zerstören, beta-Secrets, Backups erstellen und wiederherstellen, Tokens verwalten, Audit-Log lesen |
| `agent` (global) | Projekte anlegen und löschen (ohne beta), dev und preview anlegen und zerstören, dev mit beliebigem Ref deployen, preview und beta anstoßen, Status und Logs lesen, dev zurückrollen, Secrets für dev und preview setzen |
| `agent` (Projekt) | wie global, aber nur für ein Projekt; keine Projekte anlegen |

Ein Agent kann in preview und beta weder den Ref bestimmen noch beta zerstören, beta-Secrets setzen oder Backups wiederherstellen.

## Endpunkte

### Projekte

| Methode | Pfad | Zweck |
|---|---|---|
| `POST` | `/projects` | Projekt anlegen. Body: `{name, repo_url, default_branch?, compose_path?}` |
| `GET` | `/projects` | Liste |
| `GET` | `/projects/{p}` | Projekt mit Umgebungsübersicht |
| `POST` | `/projects/{p}/verify` | Prüft, ob das Repository lesbar ist |
| `DELETE` | `/projects/{p}` | Soft-Delete; nur ohne beta, sonst `operator` |

Antwort auf `POST /projects` (privates Repository):

```json
{
  "project": { "name": "shop", "repo_url": "git@github.com:me/shop.git", "default_branch": "main", "state": "pending_key" },
  "deploy_key": {
    "public_key": "ssh-ed25519 AAAA… aiploy-shop",
    "add_command": "gh repo deploy-key add <pubkey> -R me/shop --title aiploy-shop"
  }
}
```

Öffentliche Repositories brauchen keinen Schlüssel. Der Hosting-Host erhält nur lesenden Zugriff.

### Umgebungen

| Methode | Pfad | Zweck |
|---|---|---|
| `POST` | `/projects/{p}/environments/{env}` | Umgebung anlegen; löst bei preview und beta den ersten Abgleich aus |
| `GET` | `/projects/{p}/environments/{env}` | Status |
| `DELETE` | `/projects/{p}/environments/{env}` | Zerstören (beta: `operator`) |
| `POST` | `/projects/{p}/environments/{env}/reconcile` | Abgleich sofort anstoßen (nur preview und beta) |

Statusantwort:

```json
{
  "environment": {
    "project": "shop", "env": "preview", "state": "ready",
    "url": "https://shop.prev.example.com",
    "access": { "mode": "lan" },
    "current": { "deployment_id": "dep_7f3", "sha": "9c1e2ab", "ref": "main", "finished_at": "2026-12-19T18:02:11Z", "healthy": true },
    "desired": { "sha": "9c1e2ab", "ref": "main" },
    "drift": false,
    "pinned": false,
    "last_error": null
  }
}
```

### Deployments

| Methode | Pfad | Zweck |
|---|---|---|
| `POST` | `/projects/{p}/environments/{env}/deployments` | Deployment starten. Body: `{ref?}` |
| `GET` | `/deployments/{id}` | Status und Fehler |
| `GET` | `/deployments/{id}/logs` | Logs. Query: `stream=build\|run`, `tail=200`, `service=` |
| `GET` | `/projects/{p}/environments/{env}/deployments` | Liste der letzten Deployments |
| `POST` | `/projects/{p}/environments/{env}/rollback` | Body: `{to: "previous" \| "<sha>"}` |
| `POST` | `/deployments/{id}/cancel` | Laufendes oder wartendes Deployment abbrechen |

Regeln für `ref`:

- `dev`: `ref` ist Pflicht (Branch, Tag oder Commit) und muss im Repository existieren.
- `preview`: `ref` wird ignoriert oder muss `main` sein. Der Soll-Stand ist der HEAD von `main`.
- `beta`: `ref` wird ignoriert oder muss der neueste Beta-Tag sein. Der Soll-Stand ist der neueste Tag, der auf `v*-beta.*` passt.
- Ein Deployment auf einen SHA, der bereits gesund läuft, ist ein No-op und liefert das vorhandene Deployment.

Antwort auf `GET /deployments/{id}` bei Fehlschlag:

```json
{
  "deployment": {
    "id": "dep_7f4", "project": "shop", "env": "dev", "ref": "feature/cart", "sha": "41ab9c0",
    "source": "agent", "state": "failed", "phase": "building",
    "error": {
      "code": "build_failed",
      "message": "Build für Service web fehlgeschlagen",
      "hint": "Letzte Zeilen des Build-Logs prüfen; vollständiges Log unter /deployments/dep_7f4/logs?stream=build",
      "details": { "service": "web", "tail": ["ERROR: failed to solve: process \"/bin/sh -c npm ci\" did not complete successfully: exit code 1"] }
    },
    "started_at": "2026-12-19T18:10:02Z", "finished_at": "2026-12-19T18:10:41Z"
  }
}
```

Rollback: In `dev` darf der Agent auf `previous` oder einen beliebigen früheren SHA rollen. In `preview` und `beta` ist nur ein SHA erlaubt, der in dieser Umgebung schon einmal erfolgreich lief; die Umgebung bleibt dann gepinnt, bis sich der Soll-Stand ändert.

### Secrets

| Methode | Pfad | Zweck |
|---|---|---|
| `PUT` | `/projects/{p}/environments/{env}/secrets` | Body: `{"secrets": {"KEY": "value", "ALT": null}}`; `null` löscht |
| `GET` | `/projects/{p}/environments/{env}/secrets` | Nur Schlüsselnamen, keine Werte |

Schlüssel: `^[A-Z][A-Z0-9_]{0,63}$`. Gesperrt sind `AIPLOY_*`, `DOCKER_*`, `COMPOSE_*`, `PATH`, `HOME`, `USER`. Werte werden nie zurückgegeben und nie geloggt.

### Backups (beta)

| Methode | Pfad | Recht |
|---|---|---|
| `GET` | `/projects/{p}/environments/beta/backups` | `agent` |
| `POST` | `/projects/{p}/environments/beta/backups` | `operator` |
| `POST` | `/projects/{p}/environments/beta/backups/{id}/restore` | `operator` |

### Plattform

| Methode | Pfad | Recht |
|---|---|---|
| `GET` | `/ping` | ohne Token, liefert nur `{"ok": true}` |
| `GET` | `/health` | `agent`; Status von Docker, Caddy, DNS, Platte |
| `GET` | `/whoami` | `agent`; Name, Umfang, Rechte des Tokens |
| `GET` | `/overview` | `operator`; alle Projekte und Umgebungen |
| `GET` | `/audit` | `operator` |
| `POST` `GET` `DELETE` | `/tokens`, `/tokens/{id}` | `operator` |

## Fehler

Einheitliches Format:

```json
{ "error": { "code": "policy_violation", "message": "…", "hint": "…", "details": { } } }
```

| Code | HTTP | Bedeutung |
|---|---|---|
| `unauthorized` | 401 | Token fehlt, ist ungültig oder widerrufen |
| `forbidden` | 403 | Token darf diese Aktion nicht |
| `not_found` | 404 | Projekt, Umgebung oder Deployment existiert nicht |
| `invalid_name` | 400 | Name verletzt die Namensregeln |
| `reserved_name` | 409 | Name ist reserviert |
| `project_exists` | 409 | Projekt existiert bereits |
| `conflict` | 409 | Zustand erlaubt die Aktion nicht |
| `ref_not_allowed` | 409 | Ref ist in dieser Umgebung nicht wählbar |
| `repo_unreadable` | 424 | Repository nicht lesbar; meist fehlt der Deploy-Key |
| `policy_violation` | 422 | Compose-Datei verletzt die Policy; `details.violations` listet Service, Regel und Wert |
| `quota_exceeded` | 429 | Quote oder Plattenlimit erreicht |
| `rate_limited` | 429 | Rate-Limit |
| `build_failed` | 200 im Deployment-Status | Build fehlgeschlagen |
| `start_failed` | 200 | Start fehlgeschlagen |
| `health_check_failed` | 200 | Health-Check fehlgeschlagen; `details` enthält Versuche und letzte Antwort |
| `internal` | 500 | unerwarteter Fehler |

Build-, Start- und Health-Fehler sind kein HTTP-Fehler des Deployments: Der Aufruf wird mit `202` angenommen, das Ergebnis steht im Deployment-Status.

## Quoten und Rate-Limits

- Pro Token: 120 Leseaufrufe und 20 Schreibaufrufe pro Minute.
- Pro Projekt: höchstens 3 Umgebungen, 50 Deployments pro Tag.
- Pro Token: höchstens 50 Projekte.
- Pro Stack: höchstens 10 Services, 6 Replikate insgesamt.
- Platte: ab 92 % Füllstand werden neue Deployments mit `quota_exceeded` abgelehnt.

## MCP-Werkzeuge

Der MCP-Server (`aiploy mcp`, stdio) bildet die REST-Endpunkte als Werkzeuge ab:

| Werkzeug | Eingabe | Aufruf |
|---|---|---|
| `aiploy_project_create` | `name`, `repo_url`, `default_branch?` | `POST /projects` |
| `aiploy_project_verify` | `project` | `POST /projects/{p}/verify` |
| `aiploy_project_list` | – | `GET /projects` |
| `aiploy_env_create` | `project`, `env` | `POST …/environments/{env}` |
| `aiploy_env_deploy` | `project`, `env`, `ref?` | `POST …/deployments` |
| `aiploy_env_status` | `project`, `env` | `GET …/environments/{env}` |
| `aiploy_deployment_status` | `deployment_id` | `GET /deployments/{id}` |
| `aiploy_env_logs` | `project`, `env`, `stream`, `tail?`, `service?` | `GET /deployments/{id}/logs` oder letzte Deployment-Logs |
| `aiploy_env_rollback` | `project`, `env`, `to?` | `POST …/rollback` |
| `aiploy_env_destroy` | `project`, `env` | `DELETE …/environments/{env}` |
| `aiploy_secret_set` | `project`, `env`, `secrets` | `PUT …/secrets` |
| `aiploy_whoami` | – | `GET /whoami` |

Fehler werden als `isError` mit Code, Message, Hint und Details zurückgegeben, damit der Agent ohne zweiten Aufruf weiß, was zu tun ist.

## Typischer Ablauf eines Agenten

1. Repository anlegen und `compose.yaml`, `aiploy.yaml` sowie Code pushen.
2. `aiploy_project_create` → Deploy-Key und Befehl erhalten; `gh repo deploy-key add …` ausführen.
3. `aiploy_project_verify` → Repository lesbar.
4. `aiploy_env_deploy {env: "dev", ref: "<branch>"}` → Deployment-ID.
5. `aiploy_deployment_status` bis `succeeded` → HTTPS-URL.
6. Bei `failed`: `aiploy_env_logs` lesen, korrigieren, erneut deployen.
7. Nach dem Merge auf `main`: `aiploy_env_deploy {env: "preview"}` stößt den Abgleich an; ohne Anstoß holt der Reconciler den Stand spätestens im nächsten Intervall.
