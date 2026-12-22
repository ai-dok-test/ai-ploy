<!-- aiploy:begin -->
## ai-ploy hub: deploy web apps (MCP tools aiploy_*)

You have access to the ai-ploy hosting platform via MCP tools (`aiploy_*`).
Use them to create projects and environments yourself, deploy, read status
and logs, roll back, and set secrets. There is nothing to click.

### URL scheme (finished HTTPS URLs)

| Environment | URL | Source | Who decides |
|---|---|---|---|
| dev | `https://<project>.dev.<domain>` | branch of your choice | you (the agent) |
| preview | `https://<project>.prev.<domain>` | HEAD of `main` | reconciler (you only trigger) |
| beta | `https://<project>.beta.<domain>` | newest tag `v*-beta.*` | reconciler (you only trigger) |

Domain and CA of the client are in `~/.config/aiploy/config.json`
(CA file: `ca_file`).

### Repo contract (inside the project's git repo)

- `compose.yaml` — all services of the environment (no `ports:`, no
  `privileged`, no `network_mode: host`, no `cap_add`, no bind mounts
  outside the repo — the platform rejects such files with
  `policy_violation` and a reason).
- `aiploy.yaml` in the repo root, e.g.:
  `service: web`, `port: 80`, `health: {path: /healthz, interval: 5s, timeout: 3s, retries: 12, start_period: 10s}`
  (optional `beta_tag_pattern: "v*-beta.*"`).
- Services with `build:` need a Dockerfile in the repo.
- Never commit secrets to the repo. Set them with `aiploy_secret_set`
  (per environment; values are never returned). Reference them in Compose
  via `${NAME}`, e.g. `DATABASE_URL: postgres://…:${DB_PASS}@db:5432/app`.
- Per deployment the platform sets `AIPLOY_PROJECT`, `AIPLOY_ENV`,
  `AIPLOY_URL`, `AIPLOY_COMMIT` environment variables, among others.

### Workflow (typical)

1. Create the repo/build the app locally, commit `compose.yaml` +
   `aiploy.yaml` + code and push to GitHub (or your git host).
2. `aiploy_project_create {name, repo_url}` → for private repos you get a
   deploy key (public_key) back: register it as a **read-only** deploy key
   in the repo (e.g. `gh repo deploy-key add <file> -R org/repo`). For SSH
   repos on your own hosts, append the line to the git user's
   `authorized_keys`.
3. `aiploy_project_verify` — must return `ok:true`, otherwise fix the key.
4. `aiploy_env_create {project, env}` (env = `dev` | `preview` | `beta`).
5. Deploy:
   - `dev`: `aiploy_env_deploy {project, env:"dev", ref:"<your-branch>"}`.
   - `preview`/`beta`: `aiploy_env_deploy` without a foreign `ref` (or
     trigger via `reconcile` only). **You must not choose the ref there** —
     a foreign ref is rejected with `409`. The target state is always
     `main` or the newest beta tag.
6. Poll `aiploy_deployment_status` until `succeeded`/`failed`. On failure
   read `aiploy_env_logs` (stream `build`, then `run`), fix the cause in
   the repo, commit, deploy again.
7. Take the URL from `aiploy_env_status` and verify with
   `curl --cacert <ca_file from config.json> <url>/healthz`.

### Rules and limits

- Project names: `[a-z0-9-]` only, RFC1123; reserved includes `ca`, `api`,
  `www`, `admin`.
- In `beta` you as an agent must not destroy anything and must not set
  secrets — that is operator territory (a `403` is correct, do not work
  around it).
- `production` is operator only: every production route answers `403`
  and production does not appear in any list. Do not create, deploy or
  inspect it (rollouts happen from the operator's dashboard over stable
  tags); nothing changes for dev, preview and beta.
- `preview`/`beta` run towards the target state via the reconciler
  automatically; a broken commit is automatically rolled back to the last
  good state. A manual rollback pins the environment until the target
  state changes (`aiploy_env_rollback`).
- `aiploy_env_status` shows `desired`/`drift`/`pinned` and `last_error`.
- Limits: max. 50 deployments per project and day; on `429` wait briefly.

### Error codes (short form)

- `repo_unreadable` → deploy key missing/wrong or URL wrong.
- `policy_violation` → details in the response name service + rule +
  value; fix the compose file accordingly.
- `invalid_manifest` → `aiploy.yaml` missing/invalid or `service`/`port` wrong.
- `build_failed` / `start_failed` → read the build log (`stream=build`).
- `health_check_failed` → check health path/timing in `aiploy.yaml`,
  read runtime logs (`stream=run`).
- `ref_not_allowed` → do not send your own ref in preview/beta.

For details, load the `aiploy` skill or read the tool descriptions of the
`aiploy_*` tools (they contain input schemas and hints).
<!-- aiploy:end -->
