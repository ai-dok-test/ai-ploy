# Specification 08: Agent-Cockpit — the agent in the dashboard

Reference: `docs/intent/agent-cockpit.md` (confirmed intent), `docs/adr/0005-agent-cockpit-dashboard.md`
(the decision), `docs/spec/02-agenten-api.md` (API), `docs/spec/07-dashboard.md` (dashboard),
`docs/spec/06-sicherheit.md` (security), `docs/adr/0004-agent-ui-container.md` (the container)

Status: **implemented on 2026-12-25.** Where this specification extends the REST API, it
uses the base URL, the authentication, the error format and the audit log of spec 02.
The dashboard is reachable at `https://ai-ploy.<domain>`.

The behaviour of the platform that is **not** touched by this specification: the environment
ladder (dev → preview → beta → production) stays ref-driven and is resolved by the
reconciler on the host; the platform still creates **no** tags; preview and beta keep their
automatic rollback; production stays operator-only. This specification changes **where the
agent is steered from** and **how the GitHub information reaches the agent** — nothing else.

## State of the implementation (2026-12-25)

**What exists now.**

- The endpoints of §4: `GET /v1/projects/{p}/github/repo` (audit `read.github_repo.get`),
  `POST /v1/projects/{p}/github/credential` (audit `github_credential.mint`),
  `POST /v1/projects/{p}/agent-token` (audit `agent_token.create` / `agent_token.reuse`),
  `GET /v1/projects/{p}/agent` (audit `read.agent_state.get`) and
  `POST /v1/projects/{p}/agent/session` (audit `agent_session.create`). The new error
  codes of §8 answer.
- The page of the project: `/hosts/{id}/projects/{p}/agent` — the embedded interface in an
  iframe beside the server-rendered sidebar. The page polls its own JSON endpoint
  `/hosts/{id}/json/projects/{p}/agent`.
- The route `/agent/` on the dashboard host (`handle_path` — the prefix is stripped
  before the request reaches the container); the access is enforced by a `forward_auth` to
  the dashboard (`/__aiploy/agent-auth`), the Basic header of the OpenCode server is
  injected by Caddy from its environment, and the session cookie of the operator never
  reaches the container.
- The configuration keys `agent_ui_container` (default `aiploy-agent-ui` — the name of
  the container) and `agent_ui_env_file` (default `/etc/aiploy/agent-ui.env` — the file
  with the Basic header). The upstream `127.0.0.1:4097` is a constant of the render.
- The tests: `internal/agentcockpit` (the manager, the configuration of the project, the
  credential helper, the enrollment of the client certificate), `internal/api` (the
  permissions, the idempotence of the token, the minting of the credential),
  `internal/dashboard` (the page, the polling, the actions), `internal/proxy` (the route,
  the absence of the gate) and `internal/config` (the two keys, the absence of the three
  old ones).

**What was verified live (2026-12-25).**

- A local drill on the drill host: the platform (aiployd from the source), the real Caddy
  2.11.9 with the Caddyfile **rendered by the platform**, the real OpenCode 2.6.4 (the binary
  of the container image), a local GitHub mock (the real protocol) and a local stand-in for
  the container (the docker commands of the platform run locally). 55/55 checks in the shell
  suite and 6/6 in a real browser (Chrome 161: 67 requests under `/agent/`, all of them 2xx,
  no console errors). The drill found two real defects, both fixed: the path check refused the
  directory of the git configuration (the root itself) — the credential helper was never
  written — and the platform did not create the directories it writes into (it relied on the
  entrypoint of the container).

**What was verified on the real host (2026-12-25, test-03).**

- The platform and the agent-UI container of the host run the new version: the Caddyfile of
  the host carries the route `/agent/` with the `forward_auth`, the site
  `opencode.test-03.lan` is gone. `test/e2e/agent-ui.sh` **33/33** (the isolation from
  inside the container, the cockpit in the dashboard, the agent over the API, the firewall
  exception exactly once, the route across a restart of `aiployd`), no regression in the
  four other suites (90/90, 69/69, 61/61, 38/38).
- Against the **real GitHub**: the facts of the repository, the write credential refused with
  `409 github_write_scope_missing` (the App of the host has `contents: read` only), the
  project token new and scoped, the two configuration files in the directory of the project
  inside the container, the **client certificate enrolled inside the container** (the private
  key never leaves it), the session in the directory of the project and the MCP server of the
  project connected with `AIPLOY_CONFIG=/workspace/<project>/aiploy.json` — and **no** MCP
  server at all without a project directory.
- The drill found four real defects, all fixed: the path check refused the directory of the
  git configuration (the root itself), the platform did not create the directories it writes
  into, the global MCP registration survived in the persistent config volume, and the limit
  of 64 KiB cut the answer of the real GitHub (the list of the commits) into invalid JSON.

**What is still open.**

- **The write credential against a real repository**: the App of the host is installed with
  `contents: read` only. The platform refuses with `409 github_write_scope_missing` and the
  dashboard says so — the App has to be reinstalled with `contents: write` (the operator's
  step, once).

## 1. Basic rules

- **One operator, one account.** The dashboard keeps exactly one account (username and
  password + TOTP, spec 07 §2). The embedded agent interface hangs on this session; there is
  no second sign-in and no second account.
- **The agent keeps its access channel: the API.** Token and mTLS client certificate, no
  SSH, no Docker socket, no host filesystem (ADR 0004). The embedding changes the surface
  for the operator, not the access channel of the agent.
- **One container, one directory per project.** The container of ADR 0004 stays as it is.
  Every project gets the directory `/workspace/<project>/` with its own `opencode.json`,
  its own `aiploy` MCP server and its own **project-scoped token**. The project boundary is
  enforced by the API (`scopeOK` → 404), not by the container.
- **Every action runs over the REST API.** The dashboard remains a client of spec 02 and of
  the extensions below; the embedded interface is a client of the OpenCode server, which is
  reached through the loopback of the host.
- **The agent interface is embedded, not rebuilt.** The dashboard serves the OpenCode
  interface under `/agent/` and puts it in an iframe. OpenCode's own interface keeps its
  fidelity: several sessions at once, the tool calls, the spawned subagents, the diffs.
- **The OpenCode password never reaches the browser.** It stays in the environment of Caddy
  and is injected as a request header (as today, ADR 0004).
- **Never returned.** The write credential, the installation token, the private key of the
  App and the tokens are shown at most once and are never rendered, logged or exported.

## 2. Projects, directories and the agent interface

### 2.1 The project directory

Every project that has an agent interface gets one directory in the workspace volume of the
container: `/workspace/<project>/`.

| Item | Value |
|---|---|
| Directory | `/workspace/<project>` (the project name, RFC 1123, as everywhere) |
| Contents | the working copy of the repository (cloned by the agent), the `opencode.json`, the project-scoped client configuration |
| Owner | uid 1000 of the container (the agent) |
| Lifetime | with the container volume; not deleted by the platform |

The platform does **not** clone into the directory — the agent does, with the credential it
receives. The platform only writes the two configuration files and keeps the directory
present.

### 2.2 The project-scoped configuration

Each directory carries an `opencode.json` that defines the `aiploy` MCP server **with its
own environment**:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "aiploy": {
        "type": "local",
        "command": ["aiploy", "mcp"],
        "environment": {
          "AIPLOY_CONFIG": "/workspace/<project>/aiploy.json"
        }
      }
    }
  }
}
```

The file `aiploy.json` next to it carries the **project-scoped token** of the project
(`{"api": "https://api.<domain>", "token": "<token>", "ca_file": "…"}`, mode 0600, uid 1000)
and the client certificate paths, exactly like the configuration of the agent machine
(`~/.config/aiploy/config.json`).

**Amendment of 2026-12-25 (implemented).** The client certificate of the project is
enrolled **inside the container** when mTLS is on: the private key is created there and
never leaves it. The platform writes the paths of the pair (`aiploy.crt`, `aiploy.key`
next to the `aiploy.json`) into the configuration of the project. The reason: the key
never travels — the enrollment token travels through stdin into the tmpfs of the
container, is consumed by the enrollment and is deleted afterwards (it is valid for ten
minutes). With mTLS off the configuration carries no certificate paths.

**Why this separates the projects.** OpenCode runs a local MCP server **once per
directory** (`pool: false` is the default). Two directories whose MCP definitions differ in
their environment therefore get **two separate server processes with two separate
tokens** — the separation is a property of the process, not of a convention. Verified on
2026-12-25 with OpenCode v2.6.4: a project-local `opencode.json` produced an MCP server
that existed only in that directory, and the `environment` value was visible in the
environment of the spawned process.

**Rules.**

- The global MCP registration of the container (the `aiploy` server without a project
  scope) is **removed**: a session without a project scope must not have a token.
- A directory without a project-scoped configuration has **no** `aiploy` MCP server; the
  agent in it cannot call the platform.
- The token of a project is created by the platform (`POST /v1/tokens` with
  `scope_project`, spec 02) and is bound to that project. The agent can neither read nor
  change it.
- After writing or changing a configuration the platform calls
  `POST /api/location/reload` on the OpenCode server so that the change takes effect
  without a restart of the container.

### 2.3 The page of the project

| Path under `/hosts/{id}` | Content | Actions |
|---|---|---|
| `/projects/{p}/agent` | The embedded agent interface (iframe under `/agent/`), beside it a sidebar: the state of the project, the URL, the running deployment, the stable tags with the one to promote, the sessions of this project, the GitHub connection (installation, write credential state, repository state) | Start a session, send a message, promote a stable tag, trigger a reconciliation, read the logs, disconnect GitHub |

- The sidebar is rendered by the dashboard (server-side, like every other page); the chat
  is the OpenCode interface.
- The session list of the sidebar is filtered by the directory of the project; the
  interface itself shows the sessions of the whole container. The interface is a client,
  not a trust boundary (§7.2).
- A session is started by the dashboard: `POST /api/session` on the OpenCode server with
  the body `{"location": {"directory": "/workspace/<project>"}}`. **The directory is bound
  in the body** — the query parameter `location[directory]` and the header
  `x-opencode-directory` are ignored by the session creation (verified 2026-12-25).
- The dashboard links into a running session with `?session=ses_…` (or the path form
  `/session/ses_…`); the interface resolves both.
- Every page polls the state over the JSON endpoints of the dashboard, like every other
  page of spec 07; no page reloads itself.
- Technology: as in spec 07 §3 — Go templates, hand-written CSS, one script file, no
  framework, no build step. The iframe is the only element that brings in a foreign
  document.

**Amendment of 2026-12-25 (implemented).** The actions of the page are five: **start a
session**, **set the agent up** (the project-scoped token and the configuration of the
directory), **trigger a reconciliation** (preview and beta), **promote a stable tag** and
**disconnect GitHub**. The promotion stays a click of the operator — the agent tags, the
operator promotes. The page polls its own JSON endpoint
(`/hosts/{id}/json/projects/{p}/agent`); no page reloads itself. The frame carries the
session of the page as its source (`/agent/?session=ses_…`).

## 3. The embedded interface

### 3.1 The route

Caddy serves the OpenCode server under `/agent/` on the dashboard host:

```caddyfile
handle_path /agent/* {
    reverse_proxy 127.0.0.1:4097 {
        header_up Authorization "{env.AIPLOY_AGENTUI_BASIC}"
        header_up X-Real-IP {remote_host}
    }
}
```

- **`handle_path`, not `handle`** — the prefix is stripped before the request reaches the
  container. Without the strip the assets of the interface fall back to the HTML of the
  single-page application and the interface does not boot (verified: `/agent/app.js`
  answers `text/javascript` with the strip and `text/html` without it).
- The interface resolves its own mount path from `import.meta.url` and its API calls follow
  the prefix (`/agent/api/…`); the container answers them after the strip. Verified on
  2026-12-25 with OpenCode v2.6.4: **117 requests in a Chrome run, all of them 2xx, no
  errors**.
- The Basic header is injected by Caddy from its environment (ADR 0004); the browser never
  sees the password and never has to authenticate against the OpenCode server.
- The route is bound to the **dashboard host** (`ai-ploy.<domain>`), not to a name of its
  own: `opencode.<domain>` disappears (ADR 0005).
- The gate of ADR 0004 disappears with it. The embedded interface inherits the session of
  the dashboard (§7.1).

**Amendment of 2026-12-25 (implemented).** The access to the interface is enforced by
**Caddy**, not by the OpenCode server: the route carries a `forward_auth` to the
dashboard, and the dashboard answers at `/__aiploy/agent-auth` with **204** when the
session of the operator is valid and with a **redirect to the sign-in** otherwise.
Without a session the interface is not reachable — that is the replacement of the own
gate of the agent-UI (ADR 0005). The rendered block:

```caddyfile
handle_path /agent/* {
    forward_auth 127.0.0.1:8082 {
        uri /__aiploy/agent-auth
        header_up X-Real-IP {remote_host}
    }
    reverse_proxy 127.0.0.1:4097 {
        header_up Authorization "{env.AIPLOY_AGENTUI_BASIC}"
        header_up X-Real-IP {remote_host}
        header_up Cookie "__Host-aiploy_session=[^;\s]*" ""
    }
}
```

- **The session cookie never reaches the container.** The cookie of the dashboard is the
  credential of the operator, and the container is a third-party process: Caddy removes
  the cookie from the request (`header_up Cookie … ""`). The interface authenticates
  itself with the **Basic header** that Caddy injects.

### 3.2 The CSP of the dashboard

The header of spec 07 §7.1 gains `frame-src 'self'`:

```
default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:;
frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://github.com;
connect-src 'self'; frame-src 'self'
```

- `frame-src 'self'` is **required**: with `default-src 'none'` the browser blocks the
  iframe.
- `frame-ancestors 'none'` **stays**: the dashboard is not embedded anywhere.
- The CSP of the OpenCode interface is the one of the OpenCode server
  (`default-src 'self'; …`) and applies to the document in the frame — it is not weakened.

### 3.3 What the interface may not do

- It is embedded in the origin of the dashboard; it inherits the session cookie of the
  operator. A request of the interface that carries the session of the dashboard is
  therefore **a request of the operator** — the interface can do everything the operator
  can do, and nothing more than the API already allows it.
- The interface reaches the OpenCode server over the loopback of the host. It has no
  access to the databases of the platform, no access to the Docker socket and no host path
  (ADR 0004).
- The **session cookie of the dashboard does not reach the container**: Caddy removes it
  from the request that goes to the OpenCode server (`header_up Cookie
  "__Host-aiploy_session=…" ""`, §3.1). The cookie is the credential of the operator and
  the container is a third-party process; the interface authenticates itself with the
  Basic header that Caddy injects.

## 4. API additions

All paths under `/v1` like spec 02. The read endpoints are readable for an agent of the
project (`agent` with `scope_project` = the project, or `operator`); the write endpoint is
operator-only.

**Amendment of 2026-12-25 (implemented).** The write endpoint is not operator-only any
more: besides the operator, the **agent token of the project itself** may mint the write
credential (§4.2). The other write endpoints (`agent-token`, `agent/session`) stay
operator-only.

### 4.1 The repository state (read-only)

| Method | Path | Permission | Purpose |
|---|---|---|---|
| `GET` | `/v1/projects/{p}/github/repo` | `agent` for its own project; `operator` | The state of the repository, computed by the platform with its own installation token |

Answer:

```json
{
  "repository": {
    "owner": "ai-dok-test",
    "name": "ai-ploy",
    "default_branch": "main",
    "branches": [{"name": "main", "sha": "…", "date": "2026-12-25T10:00:00Z"}],
    "tags": [{"name": "v0.6.0", "sha": "…", "date": "2026-12-20T08:00:00Z", "beta": false}],
    "commits": [{"sha": "…", "message": "…", "author": "…", "date": "…"}],
    "pull_requests": [{"number": 12, "title": "…", "state": "open", "head": "feature/x", "base": "main"}]
  },
  "installation_id": 456,
  "app_configured": true,
  "fetched_at": "2026-12-25T10:00:00Z"
}
```

- **The platform computes it**, not the agent: it holds the App credentials and the
  installation of the project. The answer is therefore **valid independently of the
  write credential** — it is the source of truth that remains when the write credential has
  expired.
- Only `https://github.com/<owner>/<repo>` URLs are resolved through the App (the same
  rule as `internal/api/github.go`). For every other remote the endpoint answers
  `404 not_found` with the hint that the repository is not a GitHub repository — the
  deploy-key path is untouched.
- `branches` and `tags` are limited to 100 entries each, `commits` to 50 and
  `pull_requests` to 50; the answer carries `"truncated": true` when a list is cut.
- The read-only token of the App (`contents: read`) is sufficient for this endpoint. It
  uses the **same** token as the deployment path — no new credential, no new permission.
- Audit: `read.github_repo.get`.

### 4.2 The write credential

| Method | Path | Permission | Purpose |
|---|---|---|---|
| `POST` | `/v1/projects/{p}/github/credential` | `operator`; the agent token of the project itself (amendment of 2026-12-25) | Mints a short-lived installation token with `contents: write` for the repository of the project |

Answer:

```json
{
  "credential": {
    "token": "ghs_…",
    "scopes": ["contents:write"],
    "expires_at": "2026-12-25T11:00:00Z"
  },
  "repository": {"owner": "ai-dok-test", "name": "ai-ploy", "clone_url": "https://github.com/ai-dok-test/ai-ploy.git"}
}
```

- **Short-lived and scoped to one repository.** The token is an installation token of the
  App with the permission `contents: write`; it expires with the GitHub installation token
  (about an hour). It reaches **no** other repository of the installation.
- **It is never persisted.** The platform holds it in memory only; it is not written to
  the database, not to a file and not to a log. The answer is the only place where it
  appears.
- **It reaches the agent through the environment of the git process**, not through the
  browser: the platform writes it into the project configuration of the container (§2.2)
  as a credential helper or as `GIT_CONFIG_*` with an `http.<origin>/.extraheader` — the
  same mechanism the deployment path uses (`internal/deploy/gitauth.go`). The value never
  stands in an argument list, in a file that the agent can read as a plain text and never
  in a log line.
- **The platform does not push for the agent.** The agent commits, pushes and tags
  itself. The platform only provides the credential.
- **Precondition:** the App must be installed with `contents: write` on the repository.
  Without it the endpoint answers `409 github_write_scope_missing` with the hint that the
  App has to be reinstalled with the write permission — the project then stays on the
  read-only path (the facts endpoint of §4.1 keeps working).
- **The token exchange must be able to request the write scope.** Today it asks for
  `contents: read` unconditionally (`internal/github/github.go`); the permission becomes a
  parameter of the exchange. The **deployment path keeps `contents: read`** — a deploy does
  not write.
- Audit: `github_credential.mint` (with the project, the scopes and the expiry; never the
  token).

**Amendment of 2026-12-25 (implemented).**

- **Besides the operator, the agent token of the project itself may mint the credential.**
  The reason: the credential helper inside the container asks the platform for it when
  git needs one — the agent has to be able to push and to tag, otherwise the ladder
  breaks (ADR 0005, the intent of the cockpit). The credential reaches no other
  repository: the installation token is limited to the one repository of the project.
- **The credential reaches the git process through the credential helper**, not through
  `GIT_CONFIG_*` in the environment of the MCP server. The reason: OpenCode v2.6.4 has
  no per-project environment for the processes of the agent's tools — the helper is the
  only way that reaches the git process of the agent. The helper is registered
  **globally** in the container (git reads `$HOME/.config/git/config` — a volume of the
  container, `aiploy-agent-ui-git:/home/opencode/.config/git`) and asks the platform for
  a short-lived credential on demand. The credential itself never stands in an argument
  list, never in a file and never in a log line — it lives in the memory of the git
  process.

### 4.3 The token of a project

| Method | Path | Permission | Purpose |
|---|---|---|---|
| `POST` | `/v1/projects/{p}/agent-token` | `operator` | Creates the project-scoped token that the agent of the project uses, and writes the configuration of the directory |

- The token is a normal token of spec 02 with `role: agent` and `scope_project: <p>`; it
  is stored encrypted like every other token. The endpoint returns it **once** (the
  operator sees it only in the moment of the creation; the platform keeps it in the
  configuration of the container).
- The write of the configuration writes two files into the directory of the project (§2.2)
  and calls `POST /api/location/reload` on the OpenCode server.
- The endpoint is **idempotent**: an existing valid token for the project is reused and
  not minted again (the answer carries `"created": false`).
- Audit: `agent_token.create` / `agent_token.reuse`.

**Amendment of 2026-12-25 (implemented).** The answer carries the secret of the token in
the field `token` **only in the moment of the creation**; a reused token is not shown
again — the field is then absent and the answer carries `"created": false` with the id of
the token. The dashboard shows only the id: the secret never reaches a page.

```
{"agent_token": {"id": "tok_…", "created": true, "role": "agent", "scope_project": "shop"},
 "token": "<the secret — only in the moment of the creation>",
 "directory": "/workspace/shop",
 "client_certificate": "enrolled"}
```

### 4.4 The state of the agent interface

| Method | Path | Permission | Purpose |
|---|---|---|---|
| `GET` | `/v1/projects/{p}/agent` | `operator` | The state of the agent interface of the project: the sessions (id, title, updated), the directory, the token state, the GitHub connection |

The answer is what the sidebar of the dashboard shows; the chat itself is the embedded
interface.

- Audit: `read.agent_state.get`.

### 4.5 The session of a project

| Method | Path | Permission | Purpose |
|---|---|---|---|
| `POST` | `/v1/projects/{p}/agent/session` | `operator` | Starts a session in the directory of the project |

- The directory is **bound in the body** — the OpenCode server ignores the query
  parameter `location[directory]` and the header `x-opencode-directory` at the creation
  (verified 2026-12-25). The platform sends `{"location": {"directory": "/workspace/<p>"}}`.
- The answer carries the session and the link into it:
  `{"session": {"id": "ses_…", "title": "…", "url": "/agent/?session=ses_…"}}`.
- The session is created on the OpenCode server of the container; without a container
  the endpoint answers `502 agent_ui_unavailable`.
- Audit: `agent_session.create`.

## 5. The lifecycle of the credential

| Phase | Where | How long |
|---|---|---|
| Minting | the platform, on demand (§4.2) | a few seconds |
| Use | the environment of the git process in the container (through the credential helper, see the amendment of §4.2) | until the expiry |
| Refresh | the platform mints a new one when the old one is about to expire (margin five minutes, as the installation token of the deployment path) | automatic |
| Expiry | GitHub invalidates the token; the platform stops using it | about an hour |
| Revocation | revoking the App installation on GitHub revokes every token at once | by the operator on GitHub |

- **The operator rotates nothing.** The App private key is rotated in the dashboard (§4.8
  of spec 07); the installation token is derived from it and expires by itself.
- **A rotated App key** invalidates the cached installation tokens; the platform notices
  the failure of the exchange and mints a new one with the new key.
- **The write credential is never written to the database.** Only the project-scoped
  *token* of the API is stored (encrypted) — it is a token of the platform, not a GitHub
  credential.

## 6. Data model (SQLite)

**No new migration is required.** Everything this specification stores already exists:

- The project-scoped token is a row in `tokens` (`role: agent`, `scope_project: <p>`),
  its secret encrypted in `credentials` like every other token.
- The installation id of a project is a credential of the project
  (`internal/store/github.go`, kind `github_installation`).
- The App credentials are credentials of the platform (kind `github_app`).
- The GitHub write credential is **not** stored (§4.2).

The configuration of the project in the container lives in the **workspace volume**, not in
the database: `/workspace/<project>/opencode.json` and `/workspace/<project>/aiploy.json`.
A backup of the platform state (`aiployd backup-state`) therefore does **not** contain it;
it is recreated from the database when the container is rebuilt. The sessions of the agent
live in the database of the container (the volume `aiploy-agent-ui-data`) and are lost with
that volume — as they are today.

## 7. Security

### 7.1 The authentication of the embedded interface

The gate of ADR 0004 (`internal/agentui`) is removed with the address `opencode.<domain>`.
The embedded interface hangs on the **session of the dashboard**:

| Measure | Where |
|---|---|
| Password + TOTP, argon2id, lockout | spec 07 §2, §7.1 |
| Session cookie `HttpOnly`, `Secure`, `SameSite=Lax`, `__Host-` prefix, only the SHA-256 in the database | spec 07 §2 |
| CSRF token per session and `Origin` check for every state-changing request of the dashboard | spec 07 §7.1 |
| `frame-ancestors 'none'` on the dashboard | spec 07 §7.1 |
| `frame-src 'self'` for the embedded interface | §3.2 |
| The OpenCode password only in the environment of Caddy | ADR 0004, §3.1 |
| The `forward_auth` of the route `/agent/` to the dashboard (`/__aiploy/agent-auth`): 204 with a valid session of the operator, a redirect to the sign-in otherwise | §3.1 |
| The session cookie is removed from the request that goes to the container (`header_up Cookie … ""`) | §3.1, §3.3 |

**Accepted loss:** the separate session scope `agentui` and the own in-memory lockout of
the gate are gone. A brute-force attack against the interface now counts against the
lockout of the operator account, and a session of the dashboard is a session of the
interface. ADR 0005 names this price.

**Amendment of 2026-12-25 (implemented).** The platform reads the Basic header of the
OpenCode server from the **same environment file of Caddy** (`/etc/aiploy/agent-ui.env`,
0600, root) for its own loopback calls — the session list, the creation of a session and
the reload of the locations. The reason: the file stays the single source of truth; the
password never reaches the browser and never reaches a log line.

**Amendment of 2026-12-25 (implemented).** The gate of ADR 0004 is replaced by the
`forward_auth` of Caddy to the dashboard: the endpoint `/__aiploy/agent-auth` answers 204
with a valid session of the operator and redirects to the sign-in otherwise. Without a
session the interface is not reachable (§3.1). The session cookie is the credential of
the operator and never reaches the container (§3.3).

### 7.2 The project boundary

- The **API** enforces it: `scopeOK` (`internal/api/api.go`) answers `404 not_found` for a
  project-scoped token on a foreign project. The browser interface is a client and not a
  trust boundary — an operator who is signed in sees the sessions of all projects, and
  that is the intended behaviour of a cockpit (the operator is the one who owns them).
- The **write credential** is additionally scoped to one repository by GitHub itself: a
  token of the App for installation *X* reaches no other repository.
- The **agent** is bound to its project twice: the project-scoped token of the API and the
  directory of the session.

### 7.3 The agent and GitHub

- The App needs `contents: write` for the agent path. This is a **larger permission than
  before** (the deployment path asks for `contents: read` and keeps it). The App is
  installed by the operator on GitHub; the platform cannot widen it.
- The platform resolves the installation of a project itself (spec 02, automatic
  resolution); a project without a resolvable installation stays on the deploy-key path.
- A failure to mint the write credential is **not fatal**: the project keeps the facts
  endpoint (§4.1) and the deploy-key path. The dashboard shows the reason.

### 7.4 The container

Unchanged from ADR 0004 and spec 06 T13: one container, no Docker socket, no host path,
`uid 1000`, `cap_drop: [ALL]`, `read_only: true`, published on the loopback only, exactly
one firewall exception. The embedding adds no container and no channel. A runtime escape
remains host root — the price of ADR 0004, unchanged.

## 8. New error codes

| Code | HTTP | Meaning |
|---|---|---|
| `github_write_scope_missing` | 409 | The App is not installed with `contents: write` on the repository |
| `github_repo_not_supported` | 404 | The repository is not a `https://github.com/<owner>/<repo>` URL and therefore cannot be resolved through the App |
| `agent_not_configured` | 409 | The project has no directory or no project-scoped token; the agent interface is not available for it |
| `agent_ui_unavailable` | 502 | The OpenCode server does not answer (the container is down or the route is missing) |

Existing codes keep their meaning: `github_app_missing` (409) for a missing App,
`github_unavailable` (502) for a failing GitHub API, `not_found` (404) for an unknown
project or a foreign project.

## 9. The installer

- The agent-UI installer stays as it is (it installs the container); the flags
  `--git-ssh-key` and `--git-token` **lose their meaning**: the GitHub access of the agent
  comes from the App now. The installer warns about them and offers no replacement flag —
  the App is configured in the dashboard (§4.8 of spec 07).
- The route `opencode.<domain>` disappears from the rendered Caddy configuration; the
  route `/agent/` on the dashboard host appears instead. `aiployd` verifies the rendered
  configuration at start-up (as today for the agent-UI block) and refuses the start when
  the block is missing.
- The configuration keys `agent_ui_listen`, `agent_ui_upstream` and `agent_ui_host` are
  removed. `agent_ui_upstream` moves into the render of the dashboard block.
- The firewall exception stays exactly one and unchanged (`AIPLOY-AGENT`).
- **Existing installations (v0.6.0):** the address `opencode.<domain>` disappears — a
  surface is lost, no data. The sessions and the workspaces stay in the volumes of the
  container. The reserved project names `opencode`, `agent-ui` and `agentui` are freed
  (or kept as a precaution — a decision of the implementation).

**Amendment of 2026-12-25 (implemented).**

- The installer writes **no start-up key** any more: the three old ones are gone and the
  two new ones carry their defaults. `agent_ui_container` (default `aiploy-agent-ui` —
  the name of the container) and `agent_ui_env_file` (default
  `/etc/aiploy/agent-ui.env` — the file with the Basic header of the OpenCode server).
  The upstream `127.0.0.1:4097` is a **constant of the render**, not a setting.
- The global MCP registration of the container (`opencode mcp add --global aiploy`) is
  **gone**: a session without a project scope must not have a token. The MCP server comes
  from the directory of the project (§2.2). The config volume of the container is
  persistent — the entrypoint therefore **removes** an old registration instead of only
  not creating one (the CLI of OpenCode knows no `mcp remove`; the file is cleaned up
  directly). Without that, a session without a project scope would start the MCP server
  of the container anyway.
- The container has a **new volume for the git configuration**
  (`aiploy-agent-ui-git:/home/opencode/.config/git`): the credential helper of the agent
  path is registered there (the amendment of §4.2).
- The route `/agent/` appears in the rendered configuration of the dashboard host, and
  `aiployd` refuses the start when it is missing (`proxy.VerifyAgentRouteRendered`).
- The reserved project names `opencode`, `agent-ui` and `agentui` **stay reserved** — the
  decision of the implementation. The address is gone, the names are not.

## 10. Limits and retention

| Limit | Value |
|---|---|
| Sessions per project | unbounded (the limit of the OpenCode server) |
| Directories per container | one per project, at most the number of projects |
| Write credential lifetime | the lifetime of the installation token (about an hour), refreshed with a margin of five minutes |
| Facts endpoint | 100 branches, 100 tags, 50 commits, 50 pull requests per answer |
| Rate limit | as spec 02 (120 reads and 20 writes per minute per token) |

## 11. Known limitations

- **The interface shows the sessions of all projects.** It is filtered in the sidebar, not
  in the interface itself. The boundary that counts is the API (§7.2).
- **The write credential needs `contents: write` on the App.** An App that is installed
  with `contents: read` only cannot push; the dashboard says so explicitly.
- **The facts endpoint knows only GitHub.** A repository on another host stays on the
  deploy-key path, and the agent has no state endpoint for it.
- **No pull requests from the agent.** The agent can read them (§4.1), not create them.
- **The agent works in the container, not on the agent machine.** The interface of the
  agent machine stays as it is; the cockpit describes the container.
- **The OpenCode version is pinned** (`2.6.4` in the image). The behaviour of the
  interface under a prefix was verified for this version; a newer version needs the same
  drill again (§12 of this specification is the acceptance list for the implementation).

## 12. Acceptance list

The list the implementation is measured against. Every line names the evidence — the
hermetic part is green on 2026-12-25, the live part on the host is **pending**.

| # | Claim | Evidence |
|---|---|---|
| A1 | The page of the project shows the embedded interface and the sidebar of the project | Hermetic: `internal/dashboard/pages_agent_test.go` (the frame, the sessions, the state of the GitHub connection, the polling endpoint, the actions) |
| A2 | A session lands in the directory of its project | Hermetic: `internal/agentcockpit` (the directory is bound in the body of the creation; the query parameter and the header are ignored) |
| A3 | The agent of one project cannot reach another project over the API (404, not 403) | Hermetic: `internal/api/agent_test.go` (the facts endpoint, the write credential, the token of the project) |
| A4 | The agent pushes and tags with the minted credential | Hermetic: the credential helper of the container asks the platform for a short-lived credential and answers the credential protocol of git (`internal/agentcockpit/agentcockpit_test.go`); the exchange asks for `contents:write` and limits the token to the one repository (`internal/github/repo_test.go`). **Live:** the push and the tag against a real repository — pending |
| A5 | The repository state is served read-only by the platform | Hermetic: `internal/github/repo_test.go` (the facts with the read-only token of the deployment path, the limits, the beta tag) |
| A6 | The promotion into production happens only by a click of the operator | Hermetic: the cockpit page carries the promote action, the platform endpoint is operator only; the agent has no route to it |
| A7 | The interface is reachable only with the session of the operator | Hermetic: `internal/dashboard/pages_agent_test.go` (the forward_auth endpoint answers 204 with the session and redirects without one), `internal/proxy/agentcockpit_test.go` (the route carries the forward_auth and removes the session cookie). **Live:** the drill of the embedded interface under the prefix — pending |
| A8 | The hardening of the container is unchanged | Hermetic: `test/firewall-agent-ui.sh` (the exception exists exactly once and is idempotent). **Live:** the negative isolation probes from inside the container (`test/e2e/agent-ui.sh`, part A) — pending |
