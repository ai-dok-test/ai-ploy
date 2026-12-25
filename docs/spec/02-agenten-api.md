# Specification 02: Agent API

Reference: `docs/intent/ai-ploy.md`, `docs/spec/01-systemarchitektur.md`

Base URL: `https://api.<domain>/v1` · Authentication: `Authorization: Bearer aip_<id>_<secret>` · Content: JSON

## Basic rules

- Environment names in the API: `dev`, `preview`, `beta` or `dev-<slug>` (a branch environment). In URLs: `dev`, `prev`, `beta` and `dev-<slug>` for a branch.
- A branch environment belongs to one branch of the repository. It is created through `POST /projects/{p}/environments/dev` with the body `{"branch": "feature/x"}` and has its own URL: `https://<project>.dev-<slug>.<domain>`. The slug is the branch in lower case, every run of characters outside `[a-z0-9]` becomes a dash, at most 40 characters.
- Names follow RFC 1123: `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`. Reserved are `ca`, `api`, `www`, `admin`, `auth`, `login`, `sso`, `mail`, `git`, `registry`, `docker`, `aiploy`, `aiploy-selfcheck`.
- All mutating calls are idempotent or return `409 conflict` with the existing object on repetition.
- Every call is recorded in the audit log (token, action, resource, time, status).
  The write actions keep their own names (`project.create`, `deployment.rollback`, …);
  the read actions carry the prefix `read.` (`read.project.list`, `read.env.get`, …),
  so the two can be filtered apart. `GET /v1/audit` is not audited — it would feed
  itself. The read events are volume-guarded (the dashboard and the metrics poll
  every few seconds); a dropped event is counted in the journal, never silently.
- The dashboard and its API extensions (settings with the guarded switch, production,
  attached hosts, platform logs, metrics) are specified in `docs/spec/07-dashboard.md`
  — implemented on 2026-12-22 (Phase D).
- The agent cockpit (the agent interface embedded in the dashboard, the repository state
  and the write credential for the agent) is specified in `docs/spec/08-agent-cockpit.md`
  — a confirmed decision of 2026-12-25, **implemented on 2026-12-25**. It adds the
  endpoints of §Agent cockpit below and changes nothing of the existing ones.
- **Production is operator only.** Agents (global and project-scoped) have no access to
  a production environment: every route answers `403 forbidden` and production is
  omitted from every list. Nothing else changes for dev, preview and beta.

## Token and permissions

| Role | Permissions |
|---|---|
| `operator` | everything, including destroying beta and production, their secrets, creating and restoring backups, managing tokens, reading the audit log, settings and metrics |
| `agent` (global) | create and delete projects (without beta and production), create and destroy dev and preview, deploy dev with any ref, trigger preview and beta, read status and logs, roll back dev, set secrets for dev and preview, `PATCH` of a project and of a dev/preview environment, read the stable tags of a project, check the GitHub connection |
| `agent` (project) | like global, but only for one project; cannot create projects |

An agent in preview and beta can neither determine the ref nor destroy beta, set beta secrets, or restore backups. An agent never sees or reaches production: every production route answers `403 forbidden` and production is omitted from `project.environments`, `/overview` and the verification response (spec 07, §4.3).

## Endpoints

### Projects

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/projects` | Create project. Body: `{name, repo_url, default_branch?, compose_path?}` |
| `PATCH` | `/projects/{p}` | Change `repo_url`, `default_branch`, `compose_path` (permission as on create; the name cannot change). A new `repo_url` puts the project back to `pending_key` unless a GitHub installation covers it. Audit: `project.update` |
| `GET` | `/projects/{p}/releases` | Stable tags (`^v[0-9]+(\.[0-9]+)*$`), newest first: `{"releases": [{"tag", "sha", "created_at"}]}`; `?limit=20` (at most 100). Readable for agents |
| `GET` | `/projects` | List |
| `GET` | `/projects/{p}` | Project with environment overview |
| `POST` | `/projects/{p}/verify` | Checks whether the repository is readable |
| `DELETE` | `/projects/{p}` | Soft delete; only without beta or production, otherwise `operator` |

Production is the fourth kind and has its own routes (`POST
/projects/{p}/environments/production`, `/promote`, `/rollback`, `/backups`) —
operator only, agents get `403 forbidden` everywhere and production is
invisible to them. The full production contract is in spec 07, §4.2 and §4.3.

Response to `POST /projects` (private repository):

```json
{
  "project": { "name": "shop", "repo_url": "git@github.com:me/shop.git", "default_branch": "main", "state": "pending_key" },
  "deploy_key": {
    "public_key": "ssh-ed25519 AAAA… aiploy-shop",
    "add_command": "gh repo deploy-key add <pubkey> -R me/shop --title aiploy-shop"
  }
}
```

Public repositories need no key. The hosting host receives read-only access.

### Environments

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/projects/{p}/environments/{env}` | Create environment; triggers the first reconciliation for preview and beta. Body: `{branch?, access_mode?, access_password?}` — `branch` is only allowed for `dev`; `{env}` must not be `production` (own route) |
| `GET` | `/projects/{p}/environments/{env}` | Status |
| `PATCH` | `/projects/{p}/environments/{env}` | Change `access_mode` and/or `access_password` (as on create; beta and production: operator only). Audit: `env.update` |
| `DELETE` | `/projects/{p}/environments/{env}` | Destroy (beta and production: `operator`) |
| `POST` | `/projects/{p}/environments/{env}/reconcile` | Trigger reconciliation immediately (preview and beta only) |

`access_mode` is `lan`, `token` or `public` (no access protection) — `public` is
allowed only for a production environment, only set by the operator and only on an
instance with `exposure: public` (otherwise `400 invalid_request`; spec 07 §4.2).

`{env}` is `dev`, `preview`, `beta` or `dev-<slug>` (the slug of a branch).
An unknown name is a `404 not_found`. A branch environment is created through
`dev` with the branch: `POST …/environments/dev` with `{"branch": "feature/x"}`.
`POST …/environments/dev-<slug>` is a `400` with the hint to create it
through `dev`. A branch that violates the naming rules (empty, more than 200
characters, whitespace, control characters, a leading `-`, `..`, `~`, `^`,
`:`, `?`, `*`, `[`, `\`, `@{`, a trailing `/`, `.` or `.lock`) is a
`400 invalid_branch`; a branch with `preview` or `beta` is a
`400 branch_not_allowed`; a slug that another branch of the project already
uses is a `409 branch_conflict`; the same branch again is a `409 conflict`.

The status of a branch environment carries the branch and the slug:

```json
{
  "environment": {
    "project": "shop", "env": "dev", "branch": "feature/x", "slug": "feature-x",
    "state": "ready", "url": "https://shop.dev-feature-x.example.com"
  }
}
```

Status response:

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

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/projects/{p}/environments/{env}/deployments` | Start deployment. Body: `{ref?}` — without a ref a branch environment deploys its branch. Production: `409 ref_not_allowed` for everyone (roll out with `promote`, spec 07 §4.3) |
| `GET` | `/deployments/{id}` | Status and errors |
| `GET` | `/deployments/{id}/logs` | Logs. Query: `stream=build\|run`, `tail=200`, `service=`; `download=1` for a file download (spec 07 §4.4) |
| `GET` | `/projects/{p}/environments/{env}/deployments` | List of recent deployments |
| `POST` | `/projects/{p}/environments/{env}/rollback` | Body: `{to: "previous" \| "<sha>"}` |
| `POST` | `/deployments/{id}/cancel` | Cancel running or waiting deployment |

Cancel: `POST /deployments/{id}/cancel` (body `{}`) stops a deployment that is
`queued` or `running`. The state becomes `canceled`, the pipeline stops at the
next phase boundary and the environment goes back to the state before the
deployment. A deployment that is already finished is a `409 conflict`, an
unknown deployment is a `404`. The answer is `202` with the deployment.

Rules for `ref`:

- `dev`: `ref` is a branch, tag, or commit and must exist in the repository. A branch environment without a `ref` deploys its own branch.
- The deployments of a branch environment belong to the branch: the list of the deployments, the rollback and the cancel stay inside the branch.
- `preview`: `ref` is ignored or must be `main`. The desired state is the HEAD of `main`.
- `beta`: `ref` is ignored or must be the newest beta tag. The desired state is the newest tag matching `v*-beta.*`.
- A deployment to a SHA that is already running healthily is a no-op and returns the existing deployment.

Response to `GET /deployments/{id}` on failure:

```json
{
  "deployment": {
    "id": "dep_7f4", "project": "shop", "env": "dev", "ref": "feature/cart", "sha": "41ab9c0",
    "source": "agent", "state": "failed", "phase": "building",
    "error": {
      "code": "build_failed",
      "message": "Build for service web failed",
      "hint": "Check the last lines of the build log; full log at /deployments/dep_7f4/logs?stream=build",
      "details": { "service": "web", "tail": ["ERROR: failed to solve: process \"/bin/sh -c npm ci\" did not complete successfully: exit code 1"] }
    },
    "started_at": "2026-12-19T18:10:02Z", "finished_at": "2026-12-19T18:10:41Z"
  }
}
```

Rollback: In `dev`, the agent may roll back to `previous` or any earlier SHA. In `preview` and `beta`, only a SHA that has already run successfully in that environment is allowed; the environment then remains pinned until the desired state changes.

### Secrets

| Method | Path | Purpose |
|---|---|---|
| `PUT` | `/projects/{p}/environments/{env}/secrets` | Body: `{"secrets": {"KEY": "value", "ALT": null}}`; `null` deletes |
| `GET` | `/projects/{p}/environments/{env}/secrets` | Key names only, no values |

Keys: `^[A-Z][A-Z0-9_]{0,63}$`. Blocked are `AIPLOY_*`, `DOCKER_*`, `COMPOSE_*`, `PATH`, `HOME`, `USER`. Values are never returned and never logged.

### Registry credentials and build secrets (per project, phase C7)

| Method | Path | Purpose |
|---|---|---|
| `PUT` | `/projects/{p}/registry` | Body: `{"host": "registry.example.com:5000", "username": "…", "password": "…"}`; upsert per host |
| `GET` | `/projects/{p}/registry` | `[{"host": …, "username": …}]` — never the passwords |
| `DELETE` | `/projects/{p}/registry/{host}` | Removes the credentials of one host (idempotent) |
| `PUT` | `/projects/{p}/build-secrets` | Body is the map itself: `{"NPM_TOKEN": "…"}`; upsert per name |
| `GET` | `/projects/{p}/build-secrets` | Names only, no values |
| `DELETE` | `/projects/{p}/build-secrets/{name}` | Removes one secret (idempotent) |

Operator only (agent: `403 forbidden`). Hosts: hostname with optional port, no scheme, no path, no whitespace. Secret names: `^[A-Za-z_][A-Za-z0-9_.]{0,63}$`, values ≤ 64 KiB, at most 20 per project. Values are stored encrypted and never returned. Audit: `registry.set`, `registry.delete`, `build_secret.set`, `build_secret.delete`. Unknown or deleted project: `404`. Deleting a project deletes its credentials.

### Client certificates (mTLS, phase C2)

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/mtls/enroll-tokens` | Operator only. Body: `{"token_id": "tok_…", "label": "…", "ttl_minutes": 60}`; the secret `enr_…` is returned **once** (the dashboard's bundled agent setup mints token and enrollment token together and shows a ready `--setup-file` for the agent installer) |
| `POST` | `/mtls/enroll` | Separate listener (`enroll.<domain>`). Body: `{"enroll_token": "enr_…", "csr": "-----BEGIN CERTIFICATE REQUEST-----…", "label": "…"}` → certificate, client CA, serial, expiry |
| `POST` | `/mtls/renew` | Certificate **and** token required. Body: `{"csr": …, "label": …}` → new certificate |
| `GET` | `/mtls/certs` | Operator only. Newest 100: serial, token id, label, fingerprint, issued_at, not_after, revoked_at |
| `DELETE` | `/mtls/certs/{serial}` | Operator only. Immediate effect at the API layer (404 unknown, idempotent 200) |
(Phase E: the former browser-certificate endpoints `/mtls/browser-certs` and
`/mtls/browser-enroll-tokens` are gone — the dashboard sign-in is password +
TOTP; the enroll host serves only `POST /mtls/enroll` for agent machines.)

The platform root is served in two forms: `http://ca.<domain>/root.crt` (PEM — agent
installer, attach, `aiploy`) and `http://ca.<domain>/root.cer` (DER — the form iOS,
iPadOS, Android and Windows install as a trusted root). `POST /projects/{p}/github/check`
is operator only like `PUT`/`DELETE` of the same resource; agents get the automatic
resolution at creation, verify and deployment.

The certificate is bound to the token of its enrollment credential; with `mtls_mode: required` a request without a valid bound certificate is rejected (`401 client_certificate_required` / `client_certificate_invalid`). With `mtls_mode: off` all five endpoints answer `409 mtls_disabled`. An in-process dispatch of the dashboard is exempt from the certificate binding (phase E: the sign-in is password + TOTP and the dispatch marker cannot be set over HTTP); external callers stay bound. Audit: `mtls.enroll_token.create`, `mtls.enroll`, `mtls.renew`, `mtls.revoke`, `mtls.evict`.

### GitHub App (phase C6)

| Method | Path | Permission | Purpose |
|---|---|---|---|
| `PUT` | `/github-app` | `operator` | Body `{"app_id": "123", "private_key": "<PEM>"}`; `app_id` numeric, key RSA (PEM, PKCS#1/PKCS#8). Stored encrypted. |
| `GET` | `/github-app` | `operator` | `{"github_app": {"app_id": "123", "key_set": true, "key_fingerprint": "SHA256:…"}}` — never the key |
| `DELETE` | `/github-app` | `operator` | Removes the App credentials (projects fall back to the deploy key) |
| `PUT` | `/projects/{p}/github` | `operator` | Body `{"installation_id": 456}`; without it the installation is resolved via the App JWT (github.com URLs only, App required) |
| `GET` | `/projects/{p}/github` | `operator`; `agent` for its own project | `{"installation_id": 456|null, "app_configured": bool}` |
| `DELETE` | `/projects/{p}/github` | `operator` | Removes the installation |
| `POST` | `/projects/{p}/github/check` | `operator` | Resolves a missing installation on demand (audit `github_installation.auto` when it resolves) and reports `{"installed", "installation_id", "repo_url_is_github", "app_configured", "error"}` — never credentials |

**Automatic resolution.** For `https://github.com/…` URLs the installation is resolved
automatically at project creation and again when a verification or a deployment finds
no stored installation (audit `github_installation.auto`; a failed resolution is not
fatal — the project stays on the deploy-key path).

Audit: `github_app.set/delete`, `github_installation.set/delete`. New error codes: `github_app_missing` (409), `github_unavailable` (502). `GET /projects/{p}` gains `github_installation` (number or null). Projects with an installation fetch through an installation token (RS256 App JWT → `POST /app/installations/{id}/access_tokens`, `contents: read`, cached and refreshed five minutes before expiry); git receives it only through `GIT_CONFIG_COUNT/KEY/VALUE` with `http.<origin>/.extraheader` (`Authorization: Basic base64(x-access-token:…)`) — no token in argv, files or logs. SSH and non-GitHub remotes keep the deploy key. `github_api_url` (default `https://api.github.com`, env `AIPLOY_GITHUB_API_URL`) points at the API; plain http is accepted only for loopback hosts.

### Agent cockpit (phase F)

| Method | Path | Permission | Purpose |
|---|---|---|---|
| `GET` | `/projects/{p}/github/repo` | `agent` for its own project; `operator` | The state of the repository (branches, tags, commits, open pull requests), computed by the platform with its own installation token |
| `POST` | `/projects/{p}/github/credential` | `operator`; the agent token of the project itself | Mints the write credential: an installation token with `contents: write`, limited to the one repository of the project |
| `POST` | `/projects/{p}/agent-token` | `operator` | Creates (or reuses) the project-scoped token of the agent and writes the configuration of the directory into the container |
| `GET` | `/projects/{p}/agent` | `operator` | The state of the agent interface: the sessions, the directory, the token state, the GitHub connection |
| `POST` | `/projects/{p}/agent/session` | `operator` | Starts a session in the directory of the project (the directory is bound in the body) |

The contract is in `docs/spec/08-agent-cockpit.md` (§4). The write credential is never persisted: it lives in the memory of the platform until it expires and reaches the git process of the agent through the credential helper of the container. The answer of `POST /projects/{p}/agent-token` carries the secret of the token in the field `token` **only in the moment of the creation** — a reused token is not shown again (the field is then absent); the dashboard shows only the id of the token, the secret never reaches a page. Audit: `read.github_repo.get`, `github_credential.mint`, `agent_token.create` / `agent_token.reuse`, `read.agent_state.get`, `agent_session.create`. New error codes: `github_repo_not_supported` (404), `github_write_scope_missing` (409), `agent_not_configured` (409), `agent_ui_unavailable` (502).

### Backups (beta)

| Method | Path | Permission |
|---|---|---|
| `GET` | `/projects/{p}/environments/beta/backups` | `agent` |
| `POST` | `/projects/{p}/environments/beta/backups` | `operator` |
| `POST` | `/projects/{p}/environments/beta/backups/{id}/restore` | `operator` |

### Platform

| Method | Path | Permission |
|---|---|---|
| `GET` | `/ping` | without token, returns only `{"ok": true}` |
| `GET` | `/health` | `agent`; status of Docker, Caddy, DNS, disk, `ca`, `mtls` and `dashboard` (`{enabled, account}`) |
| `GET` | `/whoami` | `agent`; name, scope, permissions of the token |
| `GET` | `/overview` | `operator`; all projects and environments |
| `GET` | `/audit` | `operator` |
| `POST` `GET` `DELETE` | `/tokens`, `/tokens/{id}` | `operator` |

## Errors

Uniform format:

```json
{ "error": { "code": "policy_violation", "message": "…", "hint": "…", "details": { } } }
```

| Code | HTTP | Meaning |
|---|---|---|
| `unauthorized` | 401 | Token missing, invalid, or revoked |
| `forbidden` | 403 | Token is not allowed to perform this action |
| `not_found` | 404 | Project, environment, or deployment does not exist |
| `invalid_name` | 400 | Name violates the naming rules |
| `reserved_name` | 409 | Name is reserved |
| `project_exists` | 409 | Project already exists |
| `conflict` | 409 | State does not allow the action |
| `invalid_branch` | 400 | The branch violates the naming rules |
| `branch_not_allowed` | 400 | A branch is only allowed for a dev environment |
| `branch_conflict` | 409 | The slug of the branch is already used by another branch of the project |
| `ref_not_allowed` | 409 | Ref is not selectable in this environment |
| `repo_unreadable` | 424 | Repository not readable; usually the deploy key is missing |
| `policy_violation` | 422 | Compose file violates the policy; `details.violations` lists service, rule, and value |
| `quota_exceeded` | 429 | Quota or disk limit reached |
| `rate_limited` | 429 | Rate limit |
| `build_failed` | 200 in deployment status | Build failed |
| `start_failed` | 200 | Start failed |
| `health_check_failed` | 200 | Health check failed; `details` contains attempts and last response |
| `internal` | 500 | unexpected error |

Build, start, and health errors are not HTTP errors of the deployment: the call is accepted with `202`, the result appears in the deployment status.

## Quotas and rate limits

- Per token: 120 read calls and 20 write calls per minute.
- Per project: at most 3 environments of a kind without a branch, 50 deployments per day. The branch environments are counted separately.
- Per token: at most 50 projects.
- Per stack: at most 10 services, 6 replicas total.
- Disk: from 92% fill level, new deployments are rejected with `quota_exceeded`.

## MCP tools

The MCP server (`aiploy mcp`, stdio) maps the REST endpoints as tools:

| Tool | Input | Call |
|---|---|---|
| `aiploy_project_create` | `name`, `repo_url`, `default_branch?` | `POST /projects` |
| `aiploy_project_verify` | `project` | `POST /projects/{p}/verify` |
| `aiploy_project_list` | – | `GET /projects` |
| `aiploy_env_create` | `project`, `env`, `branch?` | `POST …/environments/{env}` (a branch environment: `env` is `dev` and `branch` is set) |
| `aiploy_env_deploy` | `project`, `env`, `ref?` | `POST …/deployments` |
| `aiploy_env_status` | `project`, `env` | `GET …/environments/{env}` (`env` may be `dev-<slug>`) |
| `aiploy_deployment_status` | `deployment_id` | `GET /deployments/{id}` |
| `aiploy_deployment_cancel` | `deployment_id` | `POST /deployments/{id}/cancel` |
| `aiploy_env_logs` | `project`, `env`, `stream`, `tail?`, `service?` | `GET /deployments/{id}/logs` or last deployment logs |
| `aiploy_env_rollback` | `project`, `env`, `to?` | `POST …/rollback` |
| `aiploy_env_destroy` | `project`, `env` | `DELETE …/environments/{env}` |
| `aiploy_secret_set` | `project`, `env`, `secrets` | `PUT …/secrets` |
| `aiploy_whoami` | – | `GET /whoami` |
| `aiploy_health` | – | `GET /health` |
| `aiploy_backup_list` | `project`, `env` | `GET …/backups` |
| `aiploy_backup_create` | `project`, `env` | `POST …/backups` |
| `aiploy_backup_restore` | `project`, `env`, `backup_id` | `POST …/backups/{id}/restore` |

Errors are returned as `isError` with code, message, hint, and details, so the agent knows what to do without a second call.

Phase D adds no MCP tool and no CLI command: the dashboard, production, settings,
metrics, platform logs and attached hosts are operator surfaces (dashboard and REST
API, spec 07). The MCP tool list above is unchanged.

## Typical flow of an agent

1. Create repository and push `compose.yaml`, `aiploy.yaml`, and code.
2. `aiploy_project_create` → receive deploy key and command; run `gh repo deploy-key add …`.
3. `aiploy_project_verify` → repository readable.
4. `aiploy_env_deploy {env: "dev", ref: "<branch>"}` → deployment ID.
5. `aiploy_deployment_status` until `succeeded` → HTTPS URL.
6. On `failed`: read `aiploy_env_logs`, fix, deploy again.
7. After the merge to `main`: `aiploy_env_deploy {env: "preview"}` triggers the reconciliation; without a trigger, the reconciler picks up the state at the latest in the next interval.
