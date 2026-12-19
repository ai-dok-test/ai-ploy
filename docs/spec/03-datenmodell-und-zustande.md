# Spezifikation 03: Datenmodell, Zustände und Reconciliation

Bezug: `docs/spec/01-systemarchitektur.md`, `docs/spec/02-agenten-api.md`

## Entitäten (SQLite)

| Tabelle | Wichtige Felder |
|---|---|
| `settings` | `key`, `value` — Domäne, Modi, Versionen, Intervalle |
| `tokens` | `id`, `name`, `hash`, `role` (`operator`/`agent`), `scope_project`, `created_at`, `expires_at`, `revoked_at`, `last_used_at` |
| `projects` | `id`, `name`, `repo_url`, `default_branch`, `compose_path`, `deploy_key_id`, `state`, `created_at`, `deleted_at` |
| `deploy_keys` | `id`, `project_id`, `public_key`, `private_key_path`, `created_at`, `rotated_at` |
| `environments` | `id`, `project_id`, `kind`, `state`, `desired_ref`, `desired_sha`, `current_deployment_id`, `last_good_deployment_id`, `pinned_sha`, `access_mode`, `access_secret_hash`, `last_activity_at`, `created_at`, `destroyed_at` |
| `deployments` | `id`, `environment_id`, `ref`, `sha`, `source`, `state`, `phase`, `error_code`, `error_message`, `error_details`, `build_log_path`, `image_refs`, `triggered_by`, `attempt`, `started_at`, `finished_at` |
| `secrets` | `id`, `environment_id`, `key`, `value_enc`, `created_at`, `updated_at` |
| `volumes` | `id`, `environment_id`, `name`, `state` (`active`/`retained`/`purged`), `purge_after` |
| `backups` | `id`, `environment_id`, `volume_name`, `snapshot_id`, `size_bytes`, `kind`, `created_at` |
| `reconcile_state` | `environment_id`, `last_checked_at`, `next_retry_at`, `attempts`, `blocked` |
| `audit_log` | `id`, `ts`, `token_id`, `action`, `resource`, `status`, `ip`, `detail` |

Geheimnisse werden mit XChaCha20-Poly1305 und eigenem Nonce je Wert verschlüsselt; der Schlüssel liegt in `/var/lib/aiploy/master.key` (32 Byte, Modus 0600, root). Token-Geheimnisse werden nur als SHA-256-Hash gespeichert.

Migrationen sind vorwärtsgerichtetes SQL im Binary. Vor jeder Migration wird `aiploy.db` nach `aiploy.db.bak-<version>` kopiert.

## Zustände einer Umgebung

```
absent ──create──▶ creating ──▶ deploying ──▶ ready
                                   │            │
                                   ▼            ▼
                                 failed ◀───────┘ (neues Deployment schlägt fehl, kein Rollback)
                                   │
        (preview/beta: Auto-Rollback) ──▶ ready

ready/failed ──destroy──▶ destroying ──▶ destroyed ──(Frist)──▶ purged
ready ──restore (beta)──▶ restoring ──▶ ready
```

| Zustand | Bedeutung |
|---|---|
| `creating` | Netz, Verzeichnisse und Platzhalter sind angelegt; das erste Deployment steht in der Warteschlange |
| `ready` | Ein gesundes Deployment ist aktuell |
| `deploying` | Ein Deployment läuft |
| `failed` | Das letzte Deployment ist fehlgeschlagen und nichts Gesundes läuft (nur in `dev` möglich) |
| `destroying` | Container werden entfernt |
| `destroyed` | Container sind entfernt; Volumes sind `retained` bis `purge_after` |
| `restoring` | Ein beta-Backup wird wiederhergestellt |

Zusätzlich: `pinned_sha` (Umgebung läuft bewusst auf einem älteren Stand), `last_error` (letzter Fehler, auch wenn die Umgebung wieder `ready` ist), `blocked` (Reconciler hat nach drei Fehlversuchen aufgegeben).

## Zustände eines Deployments

```
queued ──▶ fetching ──▶ validating ──▶ building ──▶ starting ──▶ health_checking ──▶ succeeded
   │           │            │            │            │               │
   └───────────┴────────────┴────────────┴────────────┴───────────────┴──▶ failed
queued/laufend ──▶ superseded (durch ein neueres Deployment) oder canceled
```

| Phase | Was passiert | Fehlercode bei Abbruch |
|---|---|---|
| `fetching` | `git fetch`, Checkout des Refs, SHA festhalten | `repo_unreadable`, `ref_not_found` |
| `validating` | Compose auflösen, Policy prüfen, `aiploy.yaml` lesen | `policy_violation`, `invalid_manifest` |
| `building` | `docker compose build`, Log in Datei | `build_failed` |
| `starting` | `docker compose up -d --remove-orphans` | `start_failed` |
| `health_checking` | HTTP-Proben gegen den veröffentlichten Port | `health_check_failed` |

`source` ist `agent`, `reconciler`, `rollback` oder `selfcheck`. `attempt` zählt Wiederholungen desselben SHA.

Regeln:

- Pro Umgebung läuft höchstens ein Deployment. Ein neuer Auftrag markiert ein laufendes als `superseded` (Abbruch an der nächsten Phasengrenze) und reiht sich selbst ein; ein wartender Auftrag wird ersetzt.
- Ein Deployment auf einen SHA, der bereits gesund läuft, endet als No-op.
- Bei Fehlschlag in `preview` oder `beta` startet aiployd automatisch ein Deployment mit `source=rollback` auf `last_good_deployment_id`, ohne Build, mit den gespeicherten Image-Referenzen. Schlägt auch das fehl, bleibt die Umgebung `failed` und der Reconciler versucht es nicht erneut, bis sich der Soll-Stand ändert.
- In `dev` bleibt der fehlerhafte Stand stehen, damit der Agent Logs lesen und den Zustand untersuchen kann.

## Reconciliation

Intervall: 120 Sekunden, mit Jitter von ±20 %. Für jede Umgebung der Art `preview` oder `beta`, die nicht zerstört ist:

1. **Soll-Stand ermitteln.**
   - `preview`: `git ls-remote <repo> refs/heads/<default_branch>` → SHA.
   - `beta`: Tags mit dem Muster `v*-beta.*` (pro Projekt einstellbar) auflisten, den neuesten nach Erstellungsdatum des Tags wählen, SHA des zugehörigen Commits nehmen.
2. **Pin prüfen.** Ist `pinned_sha` gesetzt und der Soll-SHA unverändert, bleibt die Umgebung gepinnt. Ändert sich der Soll-SHA, wird der Pin aufgehoben.
3. **Abgleichen.** Soll-SHA = aktueller SHA und Umgebung `ready` → nichts tun.
4. **Wiederholen.** Ist der Soll-SHA gleich dem zuletzt fehlgeschlagenen, wird mit Backoff wiederholt (1, 5, 15 Minuten). Nach drei Versuchen gilt die Umgebung als `blocked`, bis ein neuer Soll-SHA erscheint.
5. **Deployen.** Sonst ein Deployment mit `source=reconciler` einreihen.

`POST …/reconcile` setzt `next_retry_at` auf jetzt und löst den nächsten Durchlauf sofort aus. Der Agent stößt damit nur an; der Ref kommt immer aus Schritt 1.

`dev` wird nicht abgeglichen. Der Agent bestimmt Branch und Zeitpunkt.

## Aktivität, TTL und Aufräumen

Aktivität ist ein Deployment, eine Secret-Änderung oder ein manueller Rollback. Statusabfragen zählen nicht, sonst hält ein pollender Agent eine Umgebung unbegrenzt am Leben.

| Umgebung | Regel |
|---|---|
| `dev` | 7 Tage ohne Aktivität → zerstören; Volumes 7 Tage behalten, dann löschen |
| `preview` | 14 Tage ohne neuen Commit auf `main` → zerstören; Volumes 7 Tage behalten |
| `beta` | wird nie automatisch zerstört; Volumes bleiben bis zur ausdrücklichen Löschung |

Der Reconciler legt `preview` neu an, sobald wieder ein Commit auf `main` liegt. Ein zerstörtes `dev` wird nur durch den Agenten neu angelegt.

Tägliche Wartung:

- Images je Umgebung: die letzten 5 erfolgreichen Stände behalten, ältere entfernen; ungetaggte Images und Build-Cache älter als 7 Tage entfernen.
- Build-Logs: 30 Tage oder die letzten 50 Deployments je Umgebung.
- Audit-Log: 180 Tage.
- Platte: ab 85 % Füllstand Build-Cache leeren; ab 92 % neue Deployments ablehnen (`quota_exceeded`).

## Audit

Jeder API-Aufruf erzeugt einen Eintrag mit Token-ID, Aktion, Ressource, Status, Quell-IP und Zeit. Schreibende Aktionen enthalten zusätzlich die wichtigsten Parameter (ohne Geheimnisse). Das Audit-Log ist nur für `operator` lesbar.
