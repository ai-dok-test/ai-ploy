# Specification 07: Dashboard and Operator API

Reference: `docs/intent/dashboard.md` (confirmed intent), `docs/plan/phaseD.md` (plan),
`docs/spec/02-agenten-api.md` (API), `docs/spec/06-sicherheit.md` (security)

Status: **implemented on 2026-12-22 (Phase D, `docs/plan/phaseD.md`; results per
verification id in `docs/plan/verifikation.md`).** Open: the GitHub App
registration over the manifest flow (§4.8) waits on the spike S-D1 — the form
for app id and private key works (`PUT /v1/github-app`). Where this
specification extends the REST API, it uses the base URL, authentication, error format
and audit log of spec 02. The dashboard itself is reachable at `https://ai-ploy.<domain>`.

**Amendment of 2026-12-25 (implemented):** the agent interface moves into this
dashboard — the page `/projects/{p}/agent` embeds it, and the address `opencode.<domain>`
with its own gate disappears. See `docs/spec/08-agent-cockpit.md` and
`docs/adr/0005-agent-cockpit-dashboard.md`. This specification keeps its force for
everything else; the CSP of §7.1 gains `frame-src 'self'` (spec 08 §3.2).

## 1. Basic rules

- **One operator, one account.** The dashboard has exactly one account (username and
  password). There are no further users or roles. Agents keep working over MCP, CLI and
  API and never use the dashboard; no MCP tool is added in this phase.
- **Every action runs over the REST API.** The dashboard is a client of spec 02 and of
  the extensions in §4. For the local host the calls are dispatched in-process on the
  same request multiplexer as `api.<domain>` (same `auth()`, role checks and audit); for
  attached hosts (§4.7) they are HTTPS requests to that host's `api.<domain>`. The
  dashboard holds no privileges of its own.
- **The dashboard acts through an API token.** At setup it creates an operator token
  named `dashboard` (spec 02, `POST /tokens`) and stores it encrypted. Every action
  appears in the audit log under this token; revoking it (spec 02, `DELETE /tokens/{id}`)
  stops every dashboard action until a new setup is made with an operator token.
- **Hosts are part of every page.** Paths carry the host: `/hosts/{id}/…`, where `local`
  is this installation and every other id is an attached host (§4.7).
- **Reachability.** The dashboard listens on `dashboard_listen` (default
  `127.0.0.1:8082`, loopback only; empty switches it off) and is served by Caddy as
  `https://ai-ploy.<domain>`. `ai-ploy`, `dashboard` and `console` become reserved
  project names. With `exposure: public` the site requires a client certificate like
  `api.<domain>` (§7.2); with `exposure: lan` the password is the protection.
- **Never returned.** Secret values, registry passwords, build secrets, the GitHub
  private key, API tokens and the password are shown at most once (setup code, generated
  access passwords) and are never rendered, logged or exported afterwards.
- **What the dashboard does not edit:** everything that shapes a deployment (service,
  port, health, limits, egress, volume quotas) stays in `aiploy.yaml` in the repository.

## 2. Setup, login, sessions

### 2.1 First setup and password reset

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/setup` | Form: setup code, username, password. Shown by itself when no account exists; with an existing account it resets the password. |
| `POST` | `/setup` | Body: `code`, `username`, `password`. Creates the account, creates the `dashboard` token, logs in. |

- The **setup code** is a one-time credential `dsc_<12hex>_<48hex>` (the format of the
  enrollment tokens: stored as SHA-256, compared in constant time), single use, TTL 24 h.
  It is minted on the host with `aiployd operator setup-code [--ttl 24h]` and printed
  by the host installer (§8). An open first-run page without a code does not exist: on
  a LAN host name any device in the LAN could set the password first.
- Non-interactive installations create the account without a code:
  `aiployd operator set --user NAME --password-file FILE` (file mode 0600 or stricter;
  the password never appears in an argument). The installer flags `--operator-user` and
  `--operator-password-file` call it (§8).
- Password: 12–256 characters, stored as argon2id hash (PHC string; 64 MiB, 2 passes,
  parallelism 1 — the parameters are part of the hash and can be raised later).
  Username: 3–64 characters from `[A-Za-z0-9_.@-]`.
- A reset (code and new password on `/setup`) keeps the account, changes the password
  and revokes every session.
- Errors shown in the form: `401 setup_code_invalid` (unknown, used or expired),
  `400 invalid_request` (policy), `429 rate_limited`.

### 2.2 Login, logout, password

| Method | Path | Purpose |
|---|---|---|
| `GET` `POST` | `/login` | Body: `username`, `password` |
| `POST` | `/logout` | Ends the session |
| `GET` `POST` | `/account` | Changes the password (old, new); ends all other sessions |

- **Lockout:** 5 failed logins per username within 15 minutes lock the account for
  15 minutes; at most 10 login attempts per source IP per minute. In memory, like the
  rate limits of the API (resets with the daemon). Logins are audited
  (`dashboard.login`, `dashboard.login_failed`).
- **Session:** cookie `__Host-aiploy_session` (32 random bytes, base64url; the database
  holds only its SHA-256) with `Path=/; Secure; HttpOnly; SameSite=Lax`. Absolute
  lifetime 12 h, idle timeout 60 min. `Lax` instead of `Strict`, so that the return
  navigation from GitHub (§4.8) still carries the session.
- **CSRF:** every state-changing request carries the CSRF token of its session (hidden
  form field `_csrf` or header `X-CSRF-Token`) and must have `Origin` equal to
  `https://ai-ploy.<domain>`; otherwise `403`. Login and setup carry a token of a
  pre-session cookie in the same way.
- **Own rate limit:** 300 requests per minute and session. The per-token limits of spec
  02 (120 read, 20 write per minute) do not apply to the in-process calls: the dispatch
  is marked in the request context, not in a header a client could send.
- Source address: the in-process calls carry the browser's address (`X-Real-IP`, stamped
  by Caddy), so audit entries of dashboard actions show the operator's address.

## 3. Pages

Every page exists per host (`/hosts/{id}/…`). The last column marks pages that exist
for the local host only.

| Path under `/hosts/{id}` | Content | Actions | Local only |
|---|---|---|---|
| `/` | Projects with their environments: state, URL, current ref and SHA, drift, last error; for production an *update available* badge | Create project; per environment deploy (dev, with ref), trigger (preview, beta), rollback, cancel, destroy | |
| `/projects/{p}` | Project form (repository, default branch, compose path), deploy key, GitHub connection, registry credentials, build secrets | Save (§4.2), verify repository, connect and disconnect GitHub, maintain credentials, delete project | |
| `/projects/{p}/environments/{env}` | Status, deployments, logs, secrets, access protection, backups (beta, production) | Create environment, deploy, cancel, rollback, trigger, destroy, set secrets, access mode, create and restore backup, download logs | |
| `/projects/{p}/production` | Current release, newest stable tag, list of stable tags, backups | Create production, **promote** a tag, rollback, backups (§4.3) | |
| `/projects/{p}/agent` | The embedded interface of the agent (the OpenCode interface in an iframe under `/agent/`), beside it a server-rendered sidebar: the state of the project, the URL, the running deployment, the stable tags with the one to promote, the sessions of the project, the GitHub connection | Start a session, set the agent up (the token and the configuration of the directory), trigger a reconciliation (preview, beta), promote a stable tag, disconnect GitHub (spec 08) | |
| `/tokens`, `/mtls` | API tokens, enrollment tokens, client certificates; bundled agent setup (token + enrollment token in one step) | Create, revoke, mint (as spec 02); bundled setup shows both secrets once with a ready installer setup file | |
| `/github-app` | Status of the GitHub App, registration, installation hint | Register (§4.8), enter app id and key, remove | yes |
| `/settings` | Platform settings, grouped: runtime, reachability (TLS, exposure, mTLS), read-only startup settings | Save runtime settings (§4.1), start a guarded switch, confirm or revert on `/settings/pending` | yes |
| `/logs` | Platform logs (aiployd, Caddy, firewall) | Tail, download (§4.4) | |
| `/audit` | Audit log with filters | Filter, download (§4.5) | |
| `/metrics` | Usage per environment and per host, deployment history | Time range, resolution, export as CSV or JSON (§4.6) | |
| `/hosts` (no host in the path) | Hosts with reachability; attach form | Attach, check, detach (§4.7) | yes |

- Destructive actions (destroy beta or production, delete project, restore backup,
  revoke the `dashboard` token, detach a host, revert a switch) ask for confirmation;
  destroying beta or production and deleting a project require typing the name.
- Pages poll status (deployments, pending switch) every 2–5 s over JSON endpoints of the
  dashboard; no page reloads by itself.
- The page of the agent polls its own JSON endpoint (`/hosts/{id}/json/projects/{p}/agent`);
  the frame carries the session of the page as its source (`/agent/?session=ses_…`).
  The promotion of a stable tag stays a click of the operator — the agent tags, the
  operator promotes (spec 08 §2.3).
- Language of the surface: German (the only user); identifiers, codes and API names stay
  as in the API.
- Technology: server-rendered HTML from Go (`html/template`, assets embedded in the
  binary) and a small amount of vanilla JavaScript; no external assets, no CDN, no build
  step, no framework, no `npm` in the repository, in CI or in the signed release (§7,
  ADR 0003).
- Colour scheme: the operator switches between light, dark and the system setting. The
  choice is the cookie `__Host-aiploy_theme` (`Secure`, `HttpOnly`, `SameSite=Lax`,
  `Path=/`, one year), set by `POST /theme` (CSRF token and Origin check like every
  action, 303 back to the page of origin). The pages render it as `data-theme` on
  `<html>`; without a cookie the stylesheet follows `prefers-color-scheme`. Every colour
  is a token — one light and one dark block in `static.css`, nowhere else a literal.
- Structure of the pages: skip link to the content, landmarks with names, the current
  navigation entry as `aria-current="page"`, every table with caption, `<thead>` and
  `<th scope="col">` inside a wrapper that scrolls sideways; on narrow viewports the
  navigation collapses behind a menu button (without JavaScript it stays open).
- Narrow viewports (below 48rem): the action tables stack as labelled cards, fields
  and buttons grow to finger-sized targets (44px) at 1rem font size, and long content
  wraps instead of scrolling the page; from tablet width up the header is sticky.

### 3.1 Design system

The surface is one design system in the shadcn language, hand-written in CSS
(ADR 0003, `docs/plan/dashboard-redesign.md`). It is pinned by the token discipline of
`internal/dashboard/theme_test.go` and by the structure tests of
`internal/dashboard/layout_test.go`.

- **Tokens.** Every colour is a token; a colour literal stands only in a token
  declaration. The semantic tokens of the platform (`--bg`, `--surface`, `--surface-2`,
  `--surface-3`, `--border`, `--border-strong`, `--text`, `--text-muted`, `--accent`,
  `--accent-hover`, `--accent-fg`, `--focus-ring`, the status pairs, `--pre-bg/fg`, the
  `--chart-*` series, `--qr-bg/fg`) are declared three times: the light block, the
  explicit dark block and the dark block of the system setting. The two dark blocks are
  identical and complete with respect to the light one. The sidebar tokens
  (`--sidebar-bg`, `--sidebar-fg`, `--sidebar-muted`, `--sidebar-border`,
  `--sidebar-active-bg`, `--sidebar-active-fg`), the radii (`--radius-sm`, `--radius-md`,
  `--radius-lg`), the shadow tint (`--shadow-color`) and the focus ring (`--ring`) belong
  to the same layer. The accent is indigo/violet. The contrast pairs reach WCAG AA:
  4.5:1 for text, 3:1 for borders and chart lines — in the light block and in the dark
  one.
- **Shell.** The pages are a grid: a dark sidebar (in the light theme and in the dark
  one) with the brand, the host switcher, the navigation, the theme switch and the
  logout, and a content column with the breadcrumb, the menu button, the page and the
  footer. From 64rem the sidebar is fixed; below it is a drawer opened by the menu button
  (the same `aria-controls`, without JavaScript the navigation stays open and reachable).
- **Components.** `components.css` carries the reusable parts: card (with header, body,
  footer), button variants (primary, outline, ghost, danger), badge, stat, field, table,
  section title, empty state, key/value list, grid, dropdown, dialog, tabs, toast,
  terminal. The pages are built from them; the legacy page stylesheets of the old layout
  are gone.
- **Interactions.** Four patterns, each with a working path without JavaScript:

  | Interaction | With JavaScript | Without JavaScript |
  |---|---|---|
  | Row actions | `<details>` menu with `aria-expanded`, Escape, click outside, arrow keys, focus return | the `<details>` opens natively |
  | Confirmation | native `<dialog>` with `showModal()` (focus trap, Escape, focus return) | a `<noscript>` block renders the same form |
  | Tabs | ARIA `tablist`/`tab`/`tabpanel` with roving tabindex and arrow keys; the active tab comes from `?tab=` (server side); an unknown value falls back to the first tab | all panels are visible, the content is complete |
  | Messages | the flash box is lifted into a toast layer (`role="status"`, `aria-live="polite"`, auto-dismiss, close button) | the flash box stays in place |

- **Semantics.** The redesign changes markup and the interaction shell only. The form
  field names, the labels, the `_csrf` field, the typed name confirmation and the action
  URLs are taken over unchanged; the destructive actions keep `class="danger"`, the
  header cells keep `scope="col"`, the focusable scroll regions keep `tabindex="0"` and
  `role="region"`.
- **State of the implementation (2026-12-23).** The redesign is delivered in five
  commits (C1 design system and shell, C2 project and environment, C3 production, hosts,
  logs, metrics and audit, C4 setup pages, C5 account, authentication and cleanup), each
  revertible on its own. The two stylesheets of the old layout (`pages-a.css`,
  `pages-b.css`) are gone; their classes live in `static.css` and `components.css`. The
  `?tab=` parameter is read by the layout (`PageData.Tab`) and validated by the page
  against its own tab names.
- After a refused action the non-secret inputs are preserved on the server (shown
  once on the redirect target) so a correction does not start from an empty form;
  passwords and tokens are never preserved. The layout shows a breadcrumb trail, the
  polled status is announced as a live region, and long instructions sit in a
  collapsible `<details>` block.

## 4. API additions

All new endpoints are `operator` only unless stated otherwise. Paths are relative to
`https://api.<domain>/v1` of the respective host.

### 4.1 Settings (platform configuration)

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/settings` | Every setting: `key`, `value`, `default`, `source` (`default`, `file`, `database`, `environment`), `writable`, `group` |
| `PUT` | `/settings` | Body: `{"settings": {"monitor_interval_sec": 30}}` — runtime settings only (§4.1.1) |
| `PUT` | `/settings/proxy` | Body: `{"settings": {"tls_mode": "acme"}, "confirm_seconds": 180}` — starts a guarded switch (§4.1.2) |
| `GET` | `/settings/pending` | The pending switch, or `{"pending": null}` |
| `POST` | `/settings/pending/confirm` | Keeps the switched configuration |
| `POST` | `/settings/pending/revert` | Restores the previous configuration immediately |

**Precedence:** `AIPLOY_*` environment variable > database (set here) > config file >
default. A setting that an environment variable overrides is shown with
`source: "environment"` and cannot be changed here (`409 setting_overridden`). The
installer keeps writing only the config file; after a run it prints the settings the
database overrides (`aiployd settings show`, §9).

The loops (monitor, quotas, egress, reconciler, port refresh) and every proxy render
read the effective configuration once per pass from a shared, atomically swapped
snapshot. Today they hold a copy of the configuration from startup; this refactor is a
condition for everything in this section.

#### 4.1.1 Runtime settings (effective without restart)

| Group | Keys | Effect |
|---|---|---|
| Monitoring | `monitor_interval_sec`, `monitor_fail_threshold`, `monitor_auto_rollback`, `monitor_webhook_url` | Next pass of the runtime monitor |
| Volumes | `volume_default_quota`, `volume_quota_action`, `volume_check_interval_sec` | Next pass of the quota check |
| Egress | `egress_allow_private` | Next deployment and egress pass (audited, as today) |
| GitHub | `github_api_url` | Next call |
| Repositories | `allow_local_repos` | Next project create or change |
| mTLS | `mtls_cert_ttl_hours` | Next issued certificate |
| Intervals | `reconcile_interval_sec` (new; today only the environment variable `AIPLOY_RECONCILE_INTERVAL_SEC`), `port_refresh_interval_sec` (new; today only `AIPLOY_PORT_REFRESH_INTERVAL_SEC`), `metrics_interval_sec` (new, default 60) | Next loop iteration |
| Backup | `backup_repo`, `backup_passphrase_file`, `backup_restic_env_file` | Next backup |

Validation is the one of `config.Validate` (ranges, enumerations). An invalid value is
`400 invalid_setting` and changes nothing. Audit: `settings.set` with the changed keys.

#### 4.1.2 Reachability: the guarded switch

`tls_mode` (`internal` | `acme`), `exposure` (`lan` | `public`), `acme_email`,
`mtls_mode` (`off` | `optional` | `required`) and `mtls_enroll_cidrs` change the Caddy
configuration of **every** site. A wrong switch cuts the operator off from the platform,
and the switch is untested against a real domain. It therefore runs like this:

1. **Preconditions** on the resulting combination (otherwise `400 invalid_setting` with
   the reason): `exposure: public` requires `tls_mode: acme`, `mtls_mode: required` and
   `mtls_enroll_cidrs`; `tls_mode: acme` requires `acme_email`. `public` additionally
   requires at least one active client certificate (`409 client_certificate_missing`,
   hint: enroll one and install it in the browser first, §7.2) — otherwise the switch
   would lock the browser out and undo itself.
2. **Pending, not persisted.** The daemon stores the changes, the previous values and a
   deadline (`confirm_seconds`, default 180, range 30–600) in `settings_pending`,
   renders the Caddyfile from the resulting configuration and **loads** it into Caddy
   without writing the file. A rejected load reverts immediately (`502
   proxy_reload_failed`); only one switch can be pending (`409 pending_settings`). From
   now on the pending values are the effective configuration for every render, so a
   route refresh in between cannot undo the switch. Audit: `settings.proxy_pending`.
3. **Confirmation through the new configuration.** The dashboard page polls
   `GET /settings/pending` and offers confirm and revert. A confirmation only counts if
   the browser reaches the daemon under the new configuration — that is the proof that
   the platform is still reachable. Technically the switched render stamps a random
   `generation` (`settings_pending.generation`) as the header
   `X-Aiploy-Proxy-Generation` on **both** operator sites (`ai-ploy.<domain>` and
   `api.<domain>`); confirm compares exactly this header. A confirm without the marker
   (for example after a Caddy restart, which loses the marker) is `409 pending_settings`
   with audit `settings.pending_reloaded`: the pending configuration is loaded again and
   the operator confirms again. The persisted Caddyfile never carries a marker.
4. **Automatic revert.** A timer in the daemon reverts at the deadline when no
   confirmation arrived: previous values restored, previous configuration loaded again,
   audit `settings.reverted`. At daemon start a leftover pending switch is reverted
   first. Because the file is only written on confirmation, a Caddy restart in between
   returns on its own to the previous configuration.
5. **Confirmed:** the Caddyfile is written, the values move into `settings`, audit
   `settings.confirmed`.

Shown on the page: switching to ACME needs a public domain and ports 80/443 reachable
from the internet, otherwise the revert fires; switching from ACME to the internal CA
needs the platform root in the browser, otherwise the revert fires. Until there is a
real domain the switch is exercised only in the drill of OPS-11 (a switch that must
fail).

**Not changeable here:** `domain` and the startup settings `listen`, `enroll_listen`,
`dashboard_listen`, `state_dir`, `caddy_admin_socket`, `caddy_config_path`, `ca_dir`,
`ca_mode`, `pki_dir`, `dns_addr`. They stay with the installer (`403 setting_readonly`)
and are displayed read-only.

### 4.2 Projects and environments (extensions)

| Method | Path | Permission | Purpose |
|---|---|---|---|
| `PATCH` | `/projects/{p}` | as create | Body: any of `repo_url`, `default_branch`, `compose_path`, validated as on create. A new `repo_url` puts the project back to `pending_key` unless a GitHub installation covers it. The name cannot change. Audit: `project.update` |
| `PATCH` | `/projects/{p}/environments/{env}` | operator for beta and production, otherwise as create | Body: any of `access_mode`, `access_password`, as on create. Audit: `env.update` |
| `GET` | `/projects/{p}/releases` | `agent`, operator | Stable tags, newest first: `{"releases": [{"tag", "sha", "created_at"}]}`; `?limit=20` |

- `access_mode` gains the value `public` (no access protection): allowed **only** for a
  production environment, only when set by the operator and only with
  `exposure: public` (otherwise `400 invalid_request`). With `exposure: lan` the modes
  stay `lan` and `token`.
- **Stable tag:** matches `^v[0-9]+(\.[0-9]+)*$` (a `v` and numbers, no pre-release
  suffix such as `-beta.1` or `-rc1`). "Newest" is the newest tag creation date, as for
  beta tags. The list comes from the tag resolution the beta reconciler uses
  (`git for-each-ref` over the fetched tags of the project's checkout, annotated tags
  peeled to the commit).

### 4.3 Production

**Environment kind `production`**: the fourth rung, URL `https://<project>.<domain>`,
created by the operator only with `POST /projects/{p}/environments/production`
(`{access_mode?, access_password?}`).

**Rights.** Agents (global and project-scoped) have **no** access to production:

- `GET` on the environment, its deployments, logs, secrets and backups → `403 forbidden`;
- `POST` deployments, rollback, cancel, reconcile and `DELETE` of the environment →
  `403 forbidden`;
- production is omitted from `project.environments` and from `/overview` for agents;
- deleting a project with an active production environment is operator only (as for
  beta);
- production secrets are set by the operator only.

**Source of truth: stable tags, rolled out by the operator.**

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/projects/{p}/environments/production/promote` | Body: `{"tag": "v1.2.3", "backup": true}`. Rolls the stable tag out (below) |
| `POST` | `/projects/{p}/environments/production/rollback` | As spec 02 (`to: "previous"` or a SHA); operator only |
| `GET` | `/projects/{p}/environments/production/backups` | Operator only (beta: `agent` as today) |
| `POST` | `/projects/{p}/environments/production/backups` | Operator only |
| `POST` | `/projects/{p}/environments/production/backups/{id}/restore` | Operator only |

`POST …/deployments` and `POST …/reconcile` on production answer `409 ref_not_allowed`
for everyone, with the hint to use `promote`.

**Promote:**

1. The tag must be among the stable tags (§4.2), otherwise `400 invalid_request`.
2. If the environment has named volumes and `backup` is not `false`, a backup runs
   first; a failed backup refuses the promote (`409 backup_failed`).
3. A deployment with `source: "promote"`, `ref` = tag and its SHA is created (older
   active deployments of the environment are superseded); `desired_ref`, `desired_sha`
   and `pinned_sha` are set to the tag. Audit: `production.promote`. The answer is
   `202` with the deployment; already running at that SHA → `200` with the existing
   deployment.

**Behaviour of the environment:**

- **Never automatic.** The reconciler skips production; nothing is deployed without a
  promote or a rollback of the operator. The dashboard shows *update available* when
  the newest stable tag differs from the running one.
- **Rollback** only to a SHA that has run successfully in production; the environment
  stays there until the next promote.
- **Never rolled back automatically.** A failed promote keeps the previous release
  serving: blue-green keeps the old slot, and the in-place path starts no rollback for
  production. The runtime monitor alarms for production (`monitor.degraded`, webhook,
  `last_error_code runtime_unhealthy`) but never rolls back.
- **Backups** daily and before every promote, contents as for beta (named volumes).
- **Never cleaned up:** no TTL; the cleanup sweep leaves production alone.
- Blue-green, quotas, egress, secrets, port refresh and monitoring apply as for the
  other kinds.

### 4.4 Logs and export

| Method | Path | Permission | Purpose |
|---|---|---|---|
| `GET` | `/projects/{p}/environments/{env}/logs` | as deployment logs; production: operator | Container output of the environment: `service?`, `tail=500`, `download=1` |
| `GET` | `/deployments/{id}/logs` | as today | Gains `download=1` |
| `GET` | `/platform/logs` | operator | `source=aiployd` \| `caddy` \| `aiploy-firewall`, `since` (a duration such as `24h` or an RFC 3339 time), `tail=500`, `download=1` |

- Response: `{"source", "tail", "truncated", "logs"}`; `logs` is text, `truncated` is
  set when the size cap cut the output.
- Limits: at most 5000 lines and 2 MiB per call. Container logs come from the existing
  `docker compose logs` call of the pipeline (base project or the active slot).
- **Masking:** environment logs mask the values of the environment's secrets as today
  (values of at least 4 characters become `***`); platform logs mask the secret values
  of all environments. The `journalctl` arguments are fixed unit names; only the
  validated `since` and `tail` values are interpolated.
- Downloads carry `Content-Disposition: attachment` and a file name
  (`<project>-<env>-logs-<timestamp>.txt`, `aiploy-<source>-<timestamp>.log`). Every
  download is audited as `log.export` with the source.

### 4.5 Audit (extensions of `GET /audit`)

Query: `action` and `resource` (prefix match), `from` and `to` (RFC 3339), `limit`
(default 200, at most 1000), `after` (continue after this id), `download=csv|json`.
Without parameters the behaviour of today (newest 100) is unchanged. Every entry gains
its `id`. Downloads are audited as `audit.export`.

### 4.6 Metrics

**Collection** (new loop, `metrics_interval_sec`, default 60 s, minimum 30):

- **Per environment:** one `docker stats --no-stream` call for the containers of all
  environments, assigned over the compose project label (`aiploy-<project>-<kind>`,
  branch and blue-green slot projects included): sum of CPU percent (100 % = one core),
  memory bytes and memory limit, process count. Disk is the measured size of the
  environment's named volumes (quota pass) plus its work directory, measured in the
  quota pass and carried until the next one.
- **Per host:** every pass `df` of the state directory and of the Docker root, load
  average and memory from `/proc`; every 5 minutes `docker system df` (images,
  containers, volumes, build cache).

**Storage** (`metrics_samples`, §5): resolution `1m` for 7 days, rolled up to `1h` for
90 days (average and maximum). Rows of destroyed environments stay until the retention
removes them.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/metrics/now` | Current values of the host and of every environment |
| `GET` | `/metrics/series?scope=env&project=&env=&from=&to=&resolution=1m\|1h` | `{"resolution", "series": [{"ts", "cpu_percent", "mem_bytes", "mem_limit_bytes", "pids", "disk_bytes"}]}` |
| `GET` | `/metrics/series?scope=host&from=&to=&resolution=` | `{"resolution", "series": [{"ts", "disk_bytes", "disk_limit_bytes", "mem_bytes", "mem_limit_bytes", "load1", "images_bytes", "build_cache_bytes"}]}` |
| `GET` | `/metrics/deployments?from=&to=&project?=&env=` | From the deployments table: `total`, `by_state`, durations (`p50_seconds`, `p95_seconds`), `failures` (error code and count), `per_day`, `per_environment` |
| `GET` | `/metrics/export?format=csv\|json&kind=series\|deployments&…` | Same parameters as `series` and `deployments`; file download |

Limits: a range of at most 90 days; resolution `1m` is refused beyond 7 days with a hint
(`400 invalid_request`). Exports are audited as `metrics.export`. For an attached host
the dashboard requests these endpoints there and shows the result under the host's
pages; an export streams that host's file through.

### 4.7 Attached hosts

Every further host is a complete, independent installation (own one-liner, CA, database,
domain). The dashboard attaches it and shows its projects on the same pages. Not a
cluster: no common domain across hosts, no load balancing, no project spanning hosts.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/hosts` | `{"hosts": [{"id", "name", "domain", "api_url", "ca_fingerprint", "mtls", "created_at", "last_check_at", "reachable", "error"}]}`; the local host is not a row, it is the id `local` |
| `POST` | `/hosts` | Attach. Body: `{"name", "domain", "ca_fingerprint", "operator_token", "enroll_token?"}` or `{"line": "<host line of the installer>"}` (§8) |
| `POST` | `/hosts/{id}/enroll` | Body: `{"enroll_token"}` — enrolls a client certificate for the case `mtls_mode: required` on that host |
| `POST` | `/hosts/{id}/check` | Reachability and health now |
| `DELETE` | `/hosts/{id}` | Detach: revokes the dashboard's dedicated token on that host if it is reachable, forgets all stored credentials |

**Attach** (one transaction; nothing is stored on failure):

1. Name like a project name (RFC 1123); `local` is reserved (`409 reserved_name`).
2. The platform root of that host is fetched over `http://ca.<domain>/root.crt`; its
   SHA-256 must equal `ca_fingerprint` (`sha256:<hex>`, from the installer output),
   otherwise `502 ca_fingerprint_mismatch`. The root is the trust anchor for every later
   call, as for the agent installer.
3. `GET /whoami` with the operator token over `https://api.<domain>`: not reachable →
   `502 host_unreachable`; not `operator` → `401 unauthorized`; the host requires a
   client certificate → `401 client_certificate_required` with the hint to pass
   `enroll_token` (enrollment as for agent machines: spec 02, `/mtls/enroll` on
   `enroll.<domain>`; key and certificate are stored encrypted with the host).
4. The dashboard creates a **dedicated operator token** on that host, named
   `dashboard@<domain of this host>`, stores it encrypted and uses only this token from
   now on. The pasted operator token is not kept; the page asks to revoke it on the
   host after the attach.
5. Audit: `host.attach` with name and domain.

**Operation:**

- Every 60 s `GET /health` per attached host (cached); a failure only marks the host
  (`reachable: false`, `error`), it never removes it.
- The dashboard calls an attached host only on the paths of spec 02 and this
  specification (allowlist of method and path pattern); no address from the browser is
  ever a target. Requests: timeout 30 s, responses capped at 64 MiB.
- Renewal of the client certificate runs as in the agent client (before a request when
  less than a third of the lifetime remains).
- Settings of attached hosts are **read-only** here: the guarded switch needs the
  browser to confirm under the new configuration of that host. The GitHub registration
  and the operator account exist only on the local host.
- Detach asks for confirmation; `local` cannot be detached.

Shown on the attach page: from then on this host holds an operator token for every
attached host. A compromise of this host is a compromise of all attached hosts.

### 4.8 GitHub App: registration from the dashboard

Goal: configure GitHub **once** for all repositories of an account or organization;
after that a new project needs no step on GitHub (the installation is resolved per
repository, spec 02, "GitHub App").

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/github-app/manifest` | `{"manifest": {…}, "action": "<form target, see below>", "state": "<random>"}` — the manifest for GitHub's flow to create an App from a manifest: name, `redirect_url` `https://ai-ploy.<domain>/hosts/local/github-app/done`, `setup_url` (the dashboard), permissions `contents: read` and `metadata: read`, `public: false`. The `state` is stored (hashed, 15 min) for the session that requested it |
| `POST` | `/github-app/register` | Body: `{"code", "state"}`. Exchanges the code (`POST /app-manifests/{code}/conversions` at `github_api_url`), stores app id and private key exactly as `PUT /github-app`, answers `{"app_id", "slug", "install_url": "https://github.com/apps/<slug>/installations/new"}`. Audit: `github_app.register` |

The form target is `https://github.com/settings/apps/new` for a user account and
`https://github.com/organizations/<org>/settings/apps/new` for an organization; the page
offers both (`?org=<name>` on the manifest request selects the organization). The spike
S-D1 verifies both targets.

Flow in the dashboard: "GitHub-App registrieren" → choose account or organization on
GitHub → GitHub returns the browser to
`/hosts/local/github-app/done?code=…&state=…` → the dashboard completes the
registration and shows the install link with the instruction to choose **All
repositories**.

**Automatic resolution (new).** Today a project uses the App only after
`PUT /projects/{p}/github` was called for it (`internal/api/github.go`); a project
without a stored installation stays on the deploy key. For the goal "configure once"
the platform resolves the installation itself: when a project is created, and again
when a verification or a deployment finds no stored installation, it resolves the
repository through the App — provided the App is configured and `repo_url` is an
`https://github.com/…` URL — and stores it (audit `github_installation.auto`). A failed
resolution is not fatal: the project stays on the deploy-key path with today's
`repo_unreadable` hint. `PUT /projects/{p}/github` stays for an explicit installation
id, and the project page gets a "check GitHub connection" action that resolves on
demand.

**Unverified; the spike S-D1 decides (plan §1):** whether GitHub follows a
`redirect_url` that is only reachable in the LAN with a private CA. The redirect is
followed by the operator's browser, which trusts the platform root — not by GitHub. If
GitHub refuses the URL or the flow fails, the registration falls back to the existing
form (app id and private key), which stays available in any case. An unknown or expired
`state` is `400 invalid_request`; a failed exchange is `502 github_unavailable`.

A personal access token is not supported as a platform credential (a read-only token
for private repositories always expires — decision of the intent).

### 4.9 Health

`GET /health` gains `"dashboard": {"enabled": true|false, "account": true|false}`:
whether the dashboard is switched on and whether the operator account exists (the
installer prints a setup code only while it does not).

## 5. Data model (SQLite)

Appended migrations, one per feature; schema version 10 is the current one.

| Version | Name | Tables |
|---|---|---|
| v7 | `dashboard` | `dashboard_operator(id INTEGER PRIMARY KEY CHECK (id = 1), username TEXT UNIQUE, password_hash TEXT, created_at, updated_at)`; `dashboard_sessions(id_hash TEXT PRIMARY KEY, operator_id INTEGER, csrf TEXT, ip TEXT, created_at, last_seen_at, expires_at, revoked_at TEXT DEFAULT '')`; `dashboard_setup_codes(id TEXT PRIMARY KEY, hash TEXT, created_at, expires_at, used_at TEXT DEFAULT '')` |
| v8 | `settings` | `settings(key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`; `settings_pending(id INTEGER PRIMARY KEY CHECK (id = 1), generation TEXT NOT NULL, changes TEXT NOT NULL, previous TEXT NOT NULL, confirm_until TEXT NOT NULL, created_at TEXT NOT NULL)` — `generation` is the random value the switched configuration stamps (design review, `docs/plan/phaseD.md` §2) |
| v9 | `hosts` | `hosts(id TEXT PRIMARY KEY, name TEXT UNIQUE, domain TEXT, ca_pem TEXT, token_enc BLOB, remote_token_id TEXT, client_cert TEXT DEFAULT '', client_key_enc BLOB, mtls INTEGER DEFAULT 0, created_at TEXT, last_check_at TEXT DEFAULT '', last_error TEXT DEFAULT '')` |
| v10 | `metrics` | `metrics_samples(resolution TEXT, scope TEXT, key TEXT, ts TEXT, cpu_avg REAL, cpu_max REAL, mem_avg INTEGER, mem_max INTEGER, mem_limit INTEGER, pids INTEGER, disk INTEGER, disk_limit INTEGER, extra TEXT, PRIMARY KEY(resolution, scope, key, ts))` |

Changes without a migration:

- `environments.kind` accepts `production`; the unique constraint
  `(project, kind, branch)` already holds one production environment per project.
- The `dashboard` token is a row in `tokens` like every other token (role `operator`,
  name `dashboard`); its secret is stored encrypted in `credentials` (scope `platform`,
  kind `dashboard_token`).
- Secrets, tokens and keys are encrypted with the master key as today (AES-GCM,
  `master.key` 0600). Session ids, setup codes and the `state` are stored as SHA-256
  only.
- `aiployd backup-state` includes the new tables, because they live in the database; a
  restored backup keeps the account.

## 6. New error codes

| Code | HTTP | Meaning |
|---|---|---|
| `invalid_setting` | 400 | Unknown key, invalid value, or a combination that fails the validation |
| `setting_readonly` | 403 | Key is not changeable over the API (`domain`, startup settings) |
| `setting_overridden` | 409 | An `AIPLOY_*` environment variable overrides this setting |
| `pending_settings` | 409 | A guarded switch is already pending |
| `proxy_reload_failed` | 502 | Caddy rejected the rendered configuration (nothing changed) |
| `client_certificate_missing` | 409 | `exposure: public` without an active client certificate |
| `setup_code_invalid` | 401 | Setup code unknown, used or expired |
| `host_unreachable` | 502 | An attached host does not answer |
| `ca_fingerprint_mismatch` | 502 | The served root does not match the fingerprint |
| `invalid_request` | 400 | Existing code; also for an unknown stable tag, an invalid time range and an invalid `state` |

Lockout and the dashboard's own rate limit answer `429 rate_limited`.

## 7. Security of the dashboard

### 7.1 Measures

| Threat | Measure |
|---|---|
| Session theft | `HttpOnly`, `Secure`, `SameSite=Lax`, `__Host-` prefix; only the SHA-256 of the session id is stored; idle and absolute timeout; "log out everywhere" |
| CSRF | Token per session for every state-changing request plus `Origin` check (`Origin: null` is a foreign Origin); a `Referer` of exactly this origin is accepted when a browser sends no `Origin` at all; `Referrer-Policy: same-origin` — never `no-referrer`: by the Fetch Standard a browser then sends `Origin: null` on every form POST, which locked real browsers out of the login (operator report of 2026-12-23) |
| XSS through logs or names | `html/template` auto-escaping everywhere; log output only in `<pre>`; `Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://github.com; connect-src 'self'; frame-src 'self'`; no inline script or style. `frame-src 'self'` is required by the embedded agent interface — with `default-src 'none'` the browser blocks the frame (spec 08 §3.2) |
| Clickjacking | `frame-ancestors 'none'` and `X-Frame-Options: DENY` |
| Brute force | argon2id, account lockout, per-IP limit on `/login` and `/setup` |
| Claiming the first run | Setup only with a one-time code from the host; no code is valid twice |
| Direct access to the listener | `dashboard_listen` is loopback only (like `listen` and `enroll_listen`); Caddy is the only way in |
| Privilege bypass | The dashboard acts only through the API (`auth()`, role checks, audit); the in-process dispatch is marked in the request context, not in a header |
| Misuse through attached hosts | Fixed targets (stored host, pinned root), path allowlist, size and time caps; the dedicated token on the attached host can be revoked there at any time |
| Data exfiltration | Downloads are audited (`log.export`, `metrics.export`, `audit.export`); secrets are masked in every log output |
| Flooding | Request bodies at most 1 MiB; 300 requests per minute and session |

The threat model of spec 06 has a section T12 "Dashboard" with these measures and the
residual risks below.

### 7.2 TOTP sign-in and public reachability (phase E)

The dashboard site carries **no** `client_auth` block — in neither LAN nor public
operation the daemon refuses to start when the persisted Caddyfile demands a browser
certificate there. The operator signs in with password plus a TOTP code (RFC 6238,
HMAC-SHA1, 6 digits, 30 s, ±1 step; secret shown once as base32 text, as `otpauth://`
URI and as a QR code (server-rendered SVG, no script and no external resource), stored
encrypted at rest with a replay guard on the last accepted step). Enrollment happens at the first login after a setup-code reset and can be
re-done on the account page with the current password; losing the authenticator is
recovered with a new setup code from the host, which clears the seed. TOTP failures
count towards the account lockout and the per-address login limit. The API site
(β`api.<domain>`) keeps its `client_auth` block in every mode: agents and attached
hosts keep machine mTLS unchanged, and a request dispatched in-process by the
dashboard is exempt from the certificate binding (the dispatch marker lives in the
request context and cannot be set over HTTP). Public operation (`exposure: public`,
ACME) is unchanged apart from this: the dashboard is then a password+TOTP login on
the public internet, protected by the lockout and rate limits above.

### 7.3 Residual risks (accepted)

- On a LAN host the password plus TOTP protect the platform; a compromised
  operator machine is not mitigated, and if both factors live in the same
  password manager they stand and fall together (accepted).
- This host holds operator tokens for every attached host (§4.7).
- Lockout counters are in memory and reset with the daemon.
- The generation marker of a pending switch can be forged by a local process that holds an
  operator token and talks to the loopback listener; through Caddy the marker is always
  overwritten, and such a process can start a switch anyway.
- `POST /v1/projects/{p}/github/check` is operator only (new endpoints are operator only
  unless stated); agents get the automatic resolution at creation, verify and deployment.
- ACME and public operation are untested until there is a real domain; the guarded
  switch limits the damage of a wrong switch to the time until the revert.

## 8. Installer (host one-liner)

New flags of `install/install-host.sh`:

| Flag | Behaviour |
|---|---|
| `--operator-user NAME` | Together with `--operator-password-file`: creates or updates the dashboard account non-interactively (`aiployd operator set`); no setup code is printed |
| `--operator-password-file FILE` | Password file with mode 0600 or stricter; the password appears in no argument and in no output |
| `--dashboard-reset` | Mints a new setup code and revokes all dashboard sessions (forgotten password); prints the code |

Without these flags the installer prints a **setup code** at the end while no account
exists — on a fresh installation and on every re-run until the setup is done — together
with the URL `https://ai-ploy.<domain>`. Like the bootstrap tokens the code is shown
once and stored hashed. `dashboard_listen` is written as `127.0.0.1:8082` and carried
over on re-runs; settings in the database are not touched by the installer.
`--uninstall` keeps the account with the state, `--purge` removes it.

For attaching a host the installer additionally prints a **host line**. It contains the
operator token and therefore goes only into the operator's terminal:

```
aiploy-host: domain=<domain> api=https://api.<domain> fingerprint=sha256:<hex> operator=<operator token>
```

The one-liner stays the only way to install a host and to create the root CA; the
dashboard does not replace it.

## 9. Command line (new)

| Command | Purpose |
|---|---|
| `aiployd operator setup-code [--ttl 24h]` | Prints a one-time setup code for the dashboard (stored hashed) |
| `aiployd operator set --user NAME --password-file FILE` | Creates or updates the account; an update revokes all sessions |
| `aiployd operator revoke-sessions` | Ends all dashboard sessions |
| `aiployd settings show` | Settings with their source (default, file, database, environment); the installer prints this after a re-run |

The commands open the database like the daemon (short transactions under WAL), so they
run while the daemon is up. The `aiploy` client on the agent machine is unchanged; its
code for pinned roots, enrollment and renewal moves from `cmd/aiploy` into
`internal/client`, so that the dashboard uses it for attached hosts.

## 10. Limits and retention

| What | Value |
|---|---|
| Session | 12 h absolute, 60 min idle |
| Setup code | single use, 24 h |
| Browser enrollment token | single use; 24 h via the installer, 60 min default via the dashboard (at most 24 h) |
| Browser certificate | one year; revocable; bound to the dedicated operator token `browser` (not rotated by a password reset) |
| GitHub `state` | 15 min, single use |
| Guarded switch | 30–600 s to confirm (default 180); one at a time |
| Login | 5 failures per account and 15 min; 10 attempts per IP and minute |
| Dashboard requests | 300 per minute and session |
| Request body | 1 MiB |
| Log output | 5000 lines and 2 MiB per call |
| Metrics | 60 s resolution (minimum 30); `1m` 7 days, `1h` 90 days; ranges up to 90 days |
| Attached hosts | health check every 60 s; timeout 30 s; responses up to 64 MiB |
| Audit | filters; `limit` up to 1000 |

## 11. Known limitations (planned)

- ACME is HTTP-01 only (no DNS-01, no wildcards) and untested against a real domain.
- A lost authenticator is recovered with a setup code from the host (the secret
  cannot be read back).
- Metrics are a measurement over Docker's accounting; disk per environment covers named
  volumes and the work directory, not image layers.
- Logs are tailed, not streamed.
- One operator account: the audit shows "dashboard" plus the source address, not a person.
- Settings of attached hosts are read-only here; GitHub registration and account exist
  only on the local host.
- No MCP tool and no CLI command of `aiploy` is added; agents do not get production,
  metrics or platform logs.
