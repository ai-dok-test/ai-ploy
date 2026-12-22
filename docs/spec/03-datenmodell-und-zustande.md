# Specification 03: Data Model, States and Reconciliation

Reference: `docs/spec/01-systemarchitektur.md`, `docs/spec/02-agenten-api.md`

## Entities (SQLite)

| Table | Important fields |
|---|---|
| `settings` | `key`, `value` — domain, modes, versions, intervals |
| `tokens` | `id`, `name`, `hash`, `role` (`operator`/`agent`), `scope_project`, `created_at`, `expires_at`, `revoked_at`, `last_used_at` |
| `projects` | `id`, `name`, `repo_url`, `default_branch`, `compose_path`, `deploy_key_id`, `state`, `created_at`, `deleted_at` |
| `deploy_keys` | `id`, `project_id`, `public_key`, `private_key_path`, `created_at`, `rotated_at` |
| `environments` | `id`, `project_id`, `kind`, `branch`, `state`, `desired_ref`, `desired_sha`, `current_deployment_id`, `last_good_deployment_id`, `pinned_sha`, `port`, `active_slot`, `access_mode`, `access_secret_hash`, `last_activity_at`, `created_at`, `destroyed_at` |
| `deployments` | `id`, `environment_id`, `branch`, `ref`, `sha`, `source`, `state`, `phase`, `error_code`, `error_message`, `error_details`, `build_log_path`, `image_refs`, `triggered_by`, `attempt`, `started_at`, `finished_at` |
| `secrets` | `id`, `environment_id`, `key`, `value_enc`, `created_at`, `updated_at` |
| `volumes` | `id`, `environment_id`, `name`, `state` (`active`/`retained`/`purged`), `purge_after` |
| `backups` | `id`, `environment_id`, `volume_name`, `snapshot_id`, `size_bytes`, `kind`, `created_at` |
| `reconcile_state` | `environment_id`, `last_checked_at`, `next_retry_at`, `attempts`, `blocked` |
| `audit_log` | `id`, `ts`, `token_id`, `action`, `resource`, `status`, `ip`, `detail` |
| `settings_pending` | `id` (always 1), `generation` (random marker the switched render stamps), `changes`, `previous`, `confirm_until`, `created_at` — the pending guarded switch (spec 07 §4.1.2, v8) |
| `dashboard_operator` | `id` (always 1), `username`, `password_hash` (argon2id PHC), timestamps — the single dashboard account (v7) |
| `dashboard_sessions` | `id_hash` (only the SHA-256 of the session id), `operator_id`, `csrf`, `ip`, `created_at`, `last_seen_at`, `expires_at`, `revoked_at` (v7) |
| `dashboard_setup_codes` | `id`, `hash`, `created_at`, `expires_at`, `used_at` — one-time setup codes (v7) |
| `hosts` | `id`, `name`, `domain`, `ca_pem`, `token_enc`, `remote_token_id`, `client_cert`, `client_key_enc`, `mtls`, timestamps, `last_error` — the attached hosts (v9) |
| `metrics_samples` | `resolution`, `scope`, `key`, `ts`, CPU/memory/limits/pids/disk columns, `extra`; primary key `(resolution, scope, key, ts)` (v10) |

`environments.kind` accepts `production` as the fourth kind; the unique constraint
`(project, kind, branch)` already holds exactly one production environment per project
(no migration). The `dashboard` operator token is a normal row in `tokens` (role
`operator`, name `dashboard`); its secret is stored encrypted in `credentials` (scope
`platform`, kind `dashboard_token`).

Secrets are encrypted with XChaCha20-Poly1305 and a dedicated nonce per value; the key lives in `/var/lib/aiploy/master.key` (32 bytes, mode 0600, root). Token secrets are stored only as a SHA-256 hash.

Migrations are forward-only SQL embedded in the binary. Before every migration, `aiploy.db` is copied to `aiploy.db.bak-<version>`. Schema version 10 is the current one; Phase D appended v7 (`dashboard`), v8 (`settings` — amended before any database applied it with `generation` and `CHECK (id = 1)`), v9 (`hosts`) and v10 (`metrics_samples`); a test pins `migrations[i].Version == i+1`. `aiployd backup-state` includes the new tables (they live in the database); a restored backup keeps the dashboard account, the settings and the attached hosts.

## States of an environment

```
absent ──create──▶ creating ──▶ deploying ──▶ ready
                                   │            │
                                   ▼            ▼
                                 failed ◀───────┘ (new deployment fails, no rollback)
                                   │
        (preview/beta: auto-rollback) ──▶ ready

ready/failed ──destroy──▶ destroying ──▶ destroyed ──(grace period)──▶ purged
ready ──restore (beta)──▶ restoring ──▶ ready
```

| State | Meaning |
|---|---|
| `creating` | Network, directories and placeholder are created; the first deployment is queued |
| `ready` | A healthy deployment is current |
| `deploying` | A deployment is running |
| `failed` | The last deployment failed and nothing healthy is running (only possible in `dev`) |
| `destroying` | Containers are being removed |
| `destroyed` | Containers are removed; volumes are `retained` until `purge_after` |
| `restoring` | A beta backup is being restored |

`production` follows the same state machine, but nothing about it runs
automatically: the reconciler skips it, a destroy by TTL never happens (the
cleanup leaves production alone), the monitor alarms but never rolls back, a
cancel never queues a rollback, and only a promote or a rollback of the
operator changes what runs there (spec 07 §4.3). A production rollback goes
only to a deployment that succeeded in production and pins the environment
until the next promote; a failed promote with blue-green keeps the old slot
serving.

Additionally: `pinned_sha` (environment intentionally runs an older state), `last_error` (last error, even if the environment is `ready` again), `blocked` (reconciler gave up after three failed attempts).

`active_slot` names the blue-green slot that serves the environment: `a`, `b`
or the empty string (the environment runs in place, the containers are
replaced in the base compose project). The column was added with schema
version 2.

`branch` names the branch of a branch environment: the empty string is the
default environment of a kind and every preview and beta environment. The
constraint of the table is `UNIQUE(project, kind, branch)`: a project can
have several dev environments at the same time, one per branch. The column
was added with schema version 3 (the table was rebuilt, SQLite cannot change
a constraint).

The branch of an environment is part of its identity:

- the work directory, the compose project and the labels of a branch
  environment carry the slug of the branch (lower case, only `[a-z0-9]`,
  at most 40 characters);
- the URL of a branch environment is `https://<project>.dev-<slug>.<domain>`;
- the deployments of an environment belong to its branch: the list of the
  deployments, the rollback, the cancel and the supersede stay inside the
  branch;
- the lock of an environment contains the branch: two branch environments of
  a project deploy at the same time.

## States of a deployment

```
queued ──▶ fetching ──▶ validating ──▶ building ──▶ starting ──▶ health_checking ──▶ succeeded
   │           │            │            │            │               │
   └───────────┴────────────┴────────────┴────────────┴───────────────┴──▶ failed
queued/running ──▶ superseded (by a newer deployment) or canceled
```

| Phase | What happens | Error code on abort |
|---|---|---|
| `fetching` | `git fetch`, checkout of the ref, record SHA | `repo_unreadable`, `ref_not_found` |
| `validating` | Resolve compose, check policy, read `aiploy.yaml` | `policy_violation`, `invalid_manifest` |
| `building` | `docker compose build`, log to file | `build_failed` |
| `starting` | `docker compose up -d --no-build --remove-orphans` (in place) or the start of the web service in the blue-green slot | `start_failed` |
| `health_checking` | HTTP probes against the published port | `health_check_failed` |
| `switching` | Write the new port and slot, reload Caddy, verify the route (blue-green) | `proxy_switch_failed` |

`source` is `agent`, `reconciler`, `rollback` or `selfcheck`. `attempt` counts retries of the same SHA.

Rules:

- At most one deployment runs per environment. A new job marks a running one as `superseded` (abort at the next phase boundary) and queues itself; a waiting job is replaced.
- A deployment can be canceled with `POST /deployments/{id}/cancel` while it is `queued` or `running`. The state becomes `canceled`; a deployment that is already finished is a conflict (`409`).
- The pipeline checks before every phase (`fetching`, `validating`, `building`, `starting`), before every health check attempt and before the success whether the deployment was canceled or superseded. The state written by the canceller is kept, `finished_at` is set and the environment goes back to the state it had before the deployment. Only the columns of the pipeline are restored (`state`, deployment ids, `port`, `web_service`, last error); a desired state written by a newer job in the meantime and a destroyed environment are not touched. No attempt is counted and no automatic rollback is started.
- The build and the start are two separate steps: `docker compose … build --progress=plain` and afterwards `docker compose … up -d --no-build --remove-orphans`. A rollback starts the stack without a build (`--no-build --remove-orphans --force-recreate`). The start is never interrupted by a cancel — a cancel is honored right after the command returns.
- A blue-green deployment starts the web service in the slot that does not serve yet, switches the route after the health check and removes the old slot afterwards. A failure before the switch leaves the old slot and the route untouched: the new slot is removed, the environment stays `ready` with the error of the deployment and no rollback is started — the old slot is the last good state. A failed switch (`proxy_switch_failed`) keeps both slots running and the route points to the old slot.
- A canceled deployment that had already started the stack queues a rollback to the last good state (`source=rollback`, `triggered_by=cancel`). A superseded deployment does not: the newer job replaces the stack.
- A deployment to a SHA that is already running healthy ends as a no-op.
- On failure in `preview` or `beta`, aiployd automatically starts a deployment with `source=rollback` to `last_good_deployment_id`, without a build, using the stored image references. If that also fails, the environment remains `failed` and the reconciler does not retry until the desired state changes.
- In `dev`, the faulty state remains in place so the agent can read logs and inspect the state.

## Reconciliation

Interval: 120 seconds, with jitter of ±20%. For every environment of kind `preview` or `beta` that is not destroyed:

1. **Determine desired state.**
   - `preview`: `git ls-remote <repo> refs/heads/<default_branch>` → SHA.
   - `beta`: list tags matching `v*-beta.*` (configurable per project), choose the newest by tag creation date, take the SHA of the associated commit.
2. **Check pin.** If `pinned_sha` is set and the desired SHA is unchanged, the environment stays pinned. If the desired SHA changes, the pin is lifted.
3. **Compare.** Desired SHA = current SHA and environment `ready` → do nothing.
4. **Retry.** If the desired SHA equals the last failed one, retry with backoff (1, 5, 15 minutes). After three attempts the environment counts as `blocked` until a new desired SHA appears.
5. **Deploy.** Otherwise queue a deployment with `source=reconciler`.

`POST …/reconcile` sets `next_retry_at` to now and triggers the next run immediately. The agent only triggers this; the ref always comes from step 1.

`dev` is not reconciled. The agent determines branch and timing.

## Activity, TTL and Cleanup

Activity is a deployment, a secret change or a manual rollback. Status queries do not count, otherwise a polling agent would keep an environment alive indefinitely.

| Environment | Rule |
|---|---|
| `dev` | 7 days without activity → destroy; keep volumes 7 days, then delete |
| `preview` | 14 days without a new commit on `main` → destroy; keep volumes 7 days |
| `beta` | never destroyed automatically; volumes remain until explicit deletion |
| `production` | never cleaned up; no TTL; the cleanup sweep leaves it alone; backups daily and before every promote |

The reconciler re-creates `preview` as soon as a commit on `main` appears again. A destroyed `dev` is re-created only by the agent.

Daily maintenance:

- Images per environment: keep the last 5 successful states, remove older ones; remove untagged images and build cache older than 7 days.
- Build logs: 30 days or the last 50 deployments per environment.
- Audit log: 180 days.
- Disk: from 85% usage clear build cache; from 92% reject new deployments (`quota_exceeded`).

## Audit

Every API call creates an entry with token ID, action, resource, status, source IP and time. Write actions additionally include the most important parameters (without secrets). The audit log is readable only by `operator`.
