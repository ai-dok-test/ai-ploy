---
name: aiploy
description: Deploy web apps via the ai-ploy platform (MCP tools aiploy_*). Use when a project should be created, an environment (dev/preview/beta) created, deployed, status or logs read, a rollback performed, or secrets set.
---

# Operating ai-ploy

The platform is operated entirely via the MCP tools `aiploy_*`
(no dashboard, no SSH to the hosting machine). The operator panel
(`https://ai-ploy.<domain>`) is for the human operator only — agents work
over MCP/CLI/API.

## Tools

| Tool | Purpose |
|---|---|
| `aiploy_whoami` | Check identity/rights of the token |
| `aiploy_project_create` | Create a project (returns deploy key if private) |
| `aiploy_project_verify` | Check repo readability |
| `aiploy_project_list` | List projects |
| `aiploy_env_create` | Create an environment (`dev`/`preview`/`beta`); `dev` with a `branch` creates a branch environment with its own URL |
| `aiploy_env_deploy` | Start a deployment (dev: with `ref`; preview/beta: trigger only) |
| `aiploy_env_status` | URL, SHA, drift/pin, last error |
| `aiploy_deployment_status` | Poll a deployment |
| `aiploy_deployment_cancel` | Cancel a queued or running deployment |
| `aiploy_env_logs` | Logs (`stream`: `build`/`run`, `tail`, optional `service`) |
| `aiploy_env_rollback` | Roll back to `previous` or a SHA (pins in preview/beta) |
| `aiploy_env_destroy` | Destroy an environment (beta: operator only) |
| `aiploy_secret_set` | Set/delete secrets (value `null` deletes; values are never read back) |
| `aiploy_health` | Platform health (Docker, Caddy, disk) |
| `aiploy_backup_list` | List the volume backups of an environment (beta only) |
| `aiploy_backup_create` | Create a volume backup (operator only, beta only) |
| `aiploy_backup_restore` | Restore a volume backup (operator only, beta only); redeploys the environment |

## URL scheme

- dev: `https://<project>.dev.<domain>`
- dev of a branch: `https://<project>.dev-<slug>.<domain>`
- preview: `https://<project>.prev.<domain>`
- beta: `https://<project>.beta.<domain>`

## Branch environments

A project can have several dev environments at the same time, one per
branch. `aiploy_env_create {project, env: "dev", branch: "feature/x"}` creates
the environment of that branch; it answers with `branch`, `slug` and the URL
of the branch. The other tools address it with `env: "dev-<slug>"`.

- A branch environment deploys its branch when no `ref` is given.
- The slug is the branch in lower case (`feature/x` → `feature-x`); it is the
  name of the environment in the URL.
- A branch environment is destroyed like every other environment; it is also
  destroyed automatically after 7 days without activity (the TTL of dev).
- `400 invalid_branch`: the branch violates the naming rules.
  `400 branch_not_allowed`: a branch with preview or beta.
  `409 branch_conflict`: the slug is already used by another branch.

Domain + CA file: `~/.config/aiploy/config.json` (`ca_file` for curl checks).

## Repo contract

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

- Exactly one web service takes HTTP traffic (`service`); it must answer
  on `port`. The platform publishes it on loopback only and creates the
  route in the reverse proxy — no `ports:` in the compose file.
- Forbidden (policy, `policy_violation` with reason): `privileged`,
  `network_mode`, `cap_add`, `security_opt`, `devices`, `sysctls`,
  `extra_hosts`, `pid/ipc/uts: host`, `ports`, external volumes/networks,
  bind mounts outside the repo, images from localhost/private IPs,
  platform labels (`aiploy.*`), `env_file` outside the repo.
- Allowed: `build:` (with Dockerfile), `expose`, `depends_on`,
  `healthcheck`, `environment`, `read_only`, named volumes,
  `tmpfs`, labels without the platform prefix.
- Resources: limits come from `deploy.resources.limits` (capped:
  4 GB/4 CPU per service, 6 GB/4 CPU per stack, `pids_limit` 256).
- Secrets only via `aiploy_secret_set`, referenced as `${NAME}` in
  Compose. Never commit them. The platform also injects
  `AIPLOY_PROJECT`, `AIPLOY_ENV`, `AIPLOY_URL`, `AIPLOY_COMMIT`.

## Workflow

1. Build the app, write `compose.yaml` + `aiploy.yaml`, commit, push.
2. `aiploy_project_create` → register the deploy key (if private) as
   read-only in the repo, or append it to the git user's `authorized_keys`.
3. `aiploy_project_verify` → wait for `ok:true`.
4. `aiploy_env_create` (with `branch` for an own branch environment).
5. Deploy:
   - dev: `ref` = branch/tag/SHA of your choice.
   - dev of a branch: without `ref` the branch of the environment is deployed.
   - preview: without ref, or `ref` = default branch; the reconciler
     deploys the HEAD of `main` (also automatically about every 2 min).
     Foreign ref → `409`.
   - beta: same as preview, target state is the newest tag matching
     `v*-beta.*` (by creation date, not semver sorting).
6. Poll `aiploy_deployment_status` until `succeeded`/`failed` (every few
   seconds). On `failed`: read `aiploy_env_logs`, fix the cause, commit,
   redeploy (max. ~3 attempts, then report).
7. `aiploy_env_status` → URL. Verify:
   `curl -fsS --cacert <ca_file> <url>/healthz`

## Platform behaviour (important for decisions)

- preview/beta: a broken new state is **automatically** rolled back to
  the last good state; the environment stays `ready` but shows
  `last_error`. After 3 failed attempts for the same SHA the reconciler
  stops.
- **production is operator only.** Agents get `403 forbidden` on every
  production route and production is invisible to them (omitted from
  lists and status). Do not try to create, deploy or inspect it; rollouts
  there happen through stable tags (`v` + numbers only) promoted by the
  operator from the dashboard. Nothing changes for dev, preview and beta.
- A manual rollback in preview/beta **pins**: the reconciler only
  deploys again once the target state (main HEAD or newest beta tag)
  changes. `drift: true` in `aiploy_env_status` means: not running on
  target state.
- dev is never changed automatically; a failed state stays put so you
  can read logs.
- beta has state (volumes): backups and restore are operator matters.
- Daily limit: 50 deployments per project; disk ≥92% → `quota_exceeded`.

## Error codes

| Code | Meaning / action |
|---|---|
| `repo_unreadable` | Check deploy key/URL, run `verify` again |
| `ref_not_found` | Ref does not exist in the repo |
| `invalid_manifest` | Check `aiploy.yaml` (service/port/health) |
| `policy_violation` | Read `details.violations`, fix Compose |
| `build_failed` | Read build log (`stream=build`) |
| `start_failed` | Read startup output (`stream=build` contains up output) |
| `health_check_failed` | Health path/timing in `aiploy.yaml`, run logs |
| `ref_not_allowed` | Do not choose your own ref in preview/beta |
| `forbidden` | Action is operator-only (e.g. destroy beta; always production) |
| `quota_exceeded` / `rate_limited` | Wait, do not keep polling |

## Direct API (if MCP is missing)

Base: `https://api.<domain>/v1`, header `Authorization: Bearer <token>`
(token and CA file from `~/.config/aiploy/config.json`). Endpoints mirror
the tools; deployment responses are `202` and are polled.
