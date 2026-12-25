# Plan: Still Missing Features

As of: 2026-12-20. Basis: `docs/intent/ai-ploy.md` (v1 is built and verified),
`docs/plan/verifikation.md` (results per ID), `docs/plan/phase1-fortschritt.md`.

Priorities: **P0** = before productive use with real domain/productive data,
**P1** = noticeable improvement in everyday use, **P2** = hardening, **P3** = optional/later.
Effort in AI working days (human+AI), rough magnitude: S ≤ 0.5 · M 1–2 · L 3–5.

> **Operator decisions (20.12.2026):**
> - **Public domains (A2, ACME live/DNS-01):** Feature remains **included** in the plan
>   but is for now **not planned or tested further**.
>   A public connection is currently not needed; operation runs
>   over the local domain with its own CA. A2 is therefore removed from the active
>   order and marked as "deferred".
> - **Uninterrupted releases (B1, blue-green):** Remain **active in the plan —
>   for local operation** (local domain, own CA). No public
>   connection is needed for this; planning and tests continue locally.
> - **A1, A2 and A3:** deferred for now (operator decision of 20.12.2026) — no third
>   host, no public domain and no Ubuntu VMs are available. Phase A is implemented
>   with **A4, A5, A6 and A7**.

> **Operator decisions (22.12.2026)** — confirmed intent: `docs/intent/dashboard.md`;
> plan `docs/plan/phaseD.md`, contract `docs/spec/07-dashboard.md`.
> - **A1 (production) and A2 (ACME) are active again**, in changed form: production as
>   the fourth environment in the **same instance**, protected by roles (agents have no
>   rights there); source is the newest stable tag `v*` without suffix, rolled out by
>   the operator from the dashboard, with rollback. ACME and LAN/public reachability
>   become a **switch in the dashboard** (untested live; confirmation plus automatic
>   revert).
> - **Phase D:** the dashboard is built as an **operable operator panel** (no longer
>   read-only) under `ai-ploy.<domain>`; metrics and logs are built as display and file
>   export in the dashboard. Further hosts are **attached** to the dashboard as
>   independent installations (not a cluster). Prometheus endpoint, multiple users and
>   cluster mode stay out.
> - Still deferred: **A3** (Ubuntu matrix live) and **B6** (webhook acceleration).

**Status 2026-12-20: A4, A5, A6 and A7 are implemented** (evidence under the items).
A1–A3 are deferred.

**Status 2026-12-21: B5, B2, B3, B1 and B4 are implemented** (evidence under the items).
Hermetic tests plus a live smoke run on test-03/test-04 (2026-12-21, evidence under the
items) — including the full-function regression suite (88/88). A1–A3 and B6 remain deferred.

**Status 2026-12-21 (afternoon): Phase C is implemented** — C1–C4, C6, C7, the
validator in Go and mTLS are done and verified live on test-03/test-04; C5 is
decided (not now, ADR 0002), C6 is verified live against a real GitHub App.
Open operator step: the signing key for the first signed release. Not yet released;
nothing of Phase C is pushed.

**Status 2026-12-23: Phase D is implemented** (spikes, design review, Passes 1–5,
final gate repaired, command-free browser setup OPS-14, installer, docs; live verified on
test-03, test-04 attached) — the dashboard as an
operable operator panel, production (A1) as the operator-only fourth environment, the
ACME/reachability switch (A2) as the guarded switch, settings with live precedence,
logs/audit/metrics, attached hosts, the installer flags. Open: the GitHub App
registration over the manifest flow (D7) waits on the spike S-D1 (operator's browser);
the form for app id and key works. Results per id: `docs/plan/verifikation.md`.

---

## Audit 2026-12-24 — Fehler und fehlende Funktionen (geschlossen)

A read-only audit of the whole repository (control plane, dashboard, CLI/MCP, installers,
test suites) against the specs found defects that the existing suites did not cover. All
of them are fixed; the evidence is in `docs/plan/verifikation.md` (the rows AUD-01 to
AUD-14) and the progress line in `docs/plan/phase1-fortschritt.md`.

**The four P0 findings (closed):**

1. **The daemon refused to start with a quoted value in the configuration file** — the
   form `dashboard_listen: ""` that the installer itself writes. The parser strips now
   quotes and trailing comments (spec 05).
2. **An agent-controlled manifest killed the whole daemon** — `health.path` without a
   leading `/` → a nil-pointer panic in the deployment goroutine, without a `recover()`
   in the package.
3. **The access password of an environment could be wiped** — a stale full-row write
   from the reconciler → a `token` environment was published without a password.
4. **The firewall could end up fail-open** — an unusable resolver (an IPv6 literal)
   aborted the script after the chains had been flushed and before the final DROP.

**The P1 findings (closed):** the rollback to a free SHA in preview/beta, `DELETE
/v1/projects/{p}` (404 and the destruction of the environments), the partial write
behind a 400 in `PUT …/secrets`, the two quotas of spec 02 (50 projects per token with
the migration v12 `projects.created_by`; the environment quota applies to the branch
environments — the without-branch case is unique in the database), the project-scoped
agent and its own project, the auditing of the read calls (prefix `read.`, `GET
/v1/audit` excluded), the rollback with the image digest (and `pull_policy: never` only
in the rollback), the `recover()` in every daemon loop, the redaction of an opaque
restic URL, `caddy run --environ` (the agent-UI password landed in the journal), the
key/certificate pair of the client, the documented installer options and `aiploy
selfcheck` at the end of the installation, the missing dashboard functions (the TOTP
page, the project actions, the polling of the overview), `aiploy selfcheck` and `aiploy
token` in the CLI, the `details` of the MCP errors, and the false passes of the test
suites (a check that never ran must not look green).

**Still open from the audit:** the live counterpart on test-03 (the E2E suites with the
new discipline, the installer with the new options, `aiploy selfcheck` after the
installation) and the limit for the branch environments of one project — that limit is a
product decision and is not in any spec (the environment quota of spec 02 counts the
branch environments of a kind, but the number three is meant for the without-branch
case, which the database already makes unique).

---

## Phase A — Production Preparation (P0)

### A1. Production Environment on Own Server (L) — DEFERRED (20.12.2026), REACTIVATED 22.12.2026 IN CHANGED FORM — IMPLEMENTED (Phase D, 22.12.2026)

- **Change (22.12.2026):** production is built in the **same instance** as the fourth
  environment of a project, protected by roles (agents have no rights there); further
  hosts can later be attached to the dashboard, so a separate host stays possible
  without changing the dashboard. The stable tag remains the source; the operator rolls
  out from the dashboard, with rollback. Plan: `docs/plan/phaseD.md`.
- **Goal:** `production` as the fourth rung of the ladder dev → preview → beta → production.
  URL `<project>.<domain>`, source is the newest **stable** release tag (`v*` without `-beta`),
  triggered only by humans (operator), no agent access.
- **Scope:** Own hosting machine (separate installation, own CA/DB or same
  platform with a separate instance), agent token of the dev instance is not accepted there.
  In: reconciler target "stable tag", manual `promote` (operator) from beta to production,
  separate secrets/backups. Out: automatic promotion without humans.
- **Steps:**
  1. Clarify separation: own aiployd instance + own domain configuration on server 3
     (no multi-host in one instance).
  2. Channel semantics: stable tag = `v*` without suffix `-alpha/-beta/-rc`; desired state via
     reconciler only after explicit operator "promote" signal (pin to tag).
  3. Rights: agents receive **no** token on the prod instance; operator token only for
     humans; deploy/status read-only for agents is not intended (no token = no access).
  4. Backup/restore as on the dev instance (state + restic, store separately).
- **Acceptance:** On a third host (or LXC for testing): agent token of the dev instance
  is rejected with 401; operator promotes a stable tag; app healthy under
  `https://<project>.<domain>`; previous state reachable via rollback.
- **Dependencies:** Needs A5 (CI/release) for reproducible installations on server 3.

### A2. ACME Live + DNS-01 (M) — DEFERRED (20.12.2026), REACTIVATED 22.12.2026 IN CHANGED FORM — the switch is IMPLEMENTED (Phase D), the live ACME test stays open

- **Change (22.12.2026):** ACME (`tls_mode`) and the reachability (`exposure`) become a
  switch in the dashboard with confirmation and automatic revert. It stays untested
  against a real domain until there is one (HTTP-01 only; DNS-01 stays out). Plan:
  `docs/plan/phaseD.md`.
- **Goal:** Real, publicly trusted certificates for `<project>.<domain>` (and subdomains)
  without an installed own CA — prerequisite for public domains.
- **Status:** `tls_mode: acme` is wired into the installer and the Caddy rendering
  (HTTP-01 via Caddy automation), but never tested against a real domain.
- **Steps:**
  1. Point test domain to the test machine, make ports 80/443 reachable from outside.
  2. Installer run with `--exposure public --tls acme --acme-email …` on a test instance;
     check certificate issuance, renewal (mind short rate-limit windows) and redirect.
  3. Connect DNS-01 provider (e.g. Cloudflare/Hetzner via Caddy DNS module or
     `acme_dns` in Caddy JSON) so that wildcards (`*.<domain>`, `*.dev.<domain>` …) work.
  4. Document: internal CA remains for LAN; ACME becomes standard for publicly reachable ones.
- **Acceptance:** `https://<project>.<domain>` and `https://<project>.prev.<domain>` with
  publicly trusted certificate from an external client without CA import; renewal runs.
- **Risk:** Rate limits of Let's Encrypt during tests — use staging CA first for this.

### A3. Ubuntu Matrix Live (S) — DEFERRED (operator decision)

- **Goal:** Verify host and agent installers on Ubuntu 22.04 / 24.04 / 26.04 (amd64, optional arm64)
  against real or emulated machines instead of only statically.
- **Steps:** Per version a fresh VM/LXC (Proxmox host), run both one-liners,
  `aiploy doctor`, mini deploy as in `test/e2e/phase1-api.sh`. Fix deviations (package names,
  systemd-resolved role, Docker suite) and reflect in the installer.
- **Acceptance:** Matrix table in `docs/plan/verifikation.md` with result per version = "executed".
- **Note:** Not possible in the current environment for lack of KVM/nspawn — needs a real VM.

### A4. Make Provider Auth on the Agent Machine Persistent (S) — DONE

- **Goal:** Unattended agent runs without manual env setting per session.
- **Status (before the implementation):** The OpenCode key was passed per session as
  `OPENCODE_API_KEY`; v2 auth is in the SQLite DB (`opencode auth login` is interactive).
- **Steps:** Set the auth entry via the supported surface
  (`opencode auth` non-interactively or documented import), alternatively a
  systemd user service of the agent sessions with a fixed env file (chmod 0600).
  Then a real LLM run (cheap model) against the MCP tools as a regression test.
- **Acceptance:** `opencode auth list` shows the provider afterwards also in a fresh shell;
  agent run without manual export works.
- **Implemented (2026-12-20):** `install-agent.sh --provider-auth <file|->` imports the credential with `opencode auth import` (format of `opencode auth export`, file mode 600 or stricter, key never in an argument or in the output). Verified on test-04: malformed JSON, open permissions and `--skip-opencode` abort without import; after the import `opencode auth list` shows `OpenCode aiploy stored` in a fresh login shell; a second run is a no-op; an LLM run (mimo-v2.6-flash-free) without `OPENCODE_API_KEY` calls `aiploy_whoami` successfully.

### A5. CI/CD for This Repo (M) — DONE

- **Goal:** Every push builds both binaries (amd64/arm64), runs Go tests + shell syntax checks,
  and tags (`v*`) automatically create the release with SHA256SUMS.
- **Steps:** GitHub Actions workflow: `go vet`, `go test ./...`, `bash -n` of all scripts,
  policy corpus locally (`bun spikes/s2-policy/local-check.js` plus Python unit tests),
  on tag: `scripts/build-release.sh` + `gh release` with assets.
- **Acceptance:** Push to `main` ⇒ green run; tag `v0.1.1` ⇒ release assets without manual work.
- **Implemented (2026-12-20):** `.github/workflows/ci.yml` (go vet, go test, shell syntax, policy corpus with Bun and Python, release build for amd64 and arm64) and `.github/workflows/release.yml` (tag `v*` → CI checks via the reusable workflow → build → `gh release create` with `SHA256SUMS`; only the standard `GITHUB_TOKEN`). actionlint is clean and every step was executed locally with the same commands. Verified on GitHub: push to `main` → CI green; tag `v0.1.1` → Release workflow green, release with 20 assets (checksums verified).
- **Dependency:** Needs no secrets in the repo (public release), only standard token of the action.

### A6. DB Migration Framework (S) — DONE

- **Goal:** Apply schema changes safely across versions.
- **Status (before the implementation):** `CREATE TABLE IF NOT EXISTS` (v1) only; a DB
  from v0.1.0 did not automatically get new columns/tables.
- **Steps:** `schema_migrations` table (version, applied at), numbered migrations
  as SQL strings in the binary, backup before each migration (`aiploy.db.bak-<version>`),
  abort on unknown higher version.
- **Acceptance:** Test with v1 DB + code that migrates to v2: data remains, second start is a no-op.
- **Implemented (2026-12-20):** `internal/store/migrations.go` with `schema_migrations`, numbered migrations in the binary, backup `aiploy.db.bak-<version>` (the version the backup contains) before each migration, abort on a newer schema. Tests: v1→v2 keeps data, second start is a no-op, newer schema is refused, a failed migration rolls back, concurrent starts. Verified against a copy of the live database of test-03: stamped as version 1, data intact, no backup, second start without writes.

### A7. Off-Host Backups (S) — DONE

- **Goal:** State backup and restic repository are not only on the host itself.
- **Steps:** Write `aiployd backup-state` to a target path that is synchronized
  via SFTP/rsync to a storage location (script + systemd timer or cron);
  write restic repository directly to SFTP/S3 (`RESTIC_REPOSITORY=sftp:…`).
  Store passphrase separately (already documented in `.secrets/`).
- **Acceptance:** Backup directory present on the storage; restore comparison check
  (`restic check`, DB opens) documented.
- **Implemented (2026-12-20):** `install/aiploy-state-backup.sh` with systemd timer (`--offhost-target`, `--offhost-ssh-key`) mirrors the state backup to `<target>/current` and `<target>/previous` and verifies the copy against a SHA-256 manifest; the restic passphrase stays on the host. `--restic-repo` accepts restic URLs (no local directory, `restic init`), `--restic-env-file` passes credentials to restic as environment. Verified live from test-01 to test-04: two runs, manifests verify, no passphrase in the target, remote repository initialized through aiployd, `restic check` without errors. The S3 credential path is covered by unit tests only (no S3 endpoint available); SFTP uses root's SSH configuration, because restic 0.18 has no `RESTIC_SFTP_COMMAND`. Runbook: `docs/runbook.md`, section "Off-Host Backups".

---

## Phase B — Deployment and Operations Improvement (P1)

### B1. Blue-Green Deployments (L) — DONE

- **Goal:** Roll out a new version without downtime: first start new stack on replacement port,
  health check, then switch route in the proxy atomically, shut down old stack.
- **Approach:** Two color slots per environment (e.g. port pairs), Caddy route points to the
  active slot; switching via reload (already present). Rollback = switch slot back.
- **Acceptance:** During a deploy with artificial delay the URL remains reachable
  with 200 throughout; switch time measurable in log < 1 s.
- **Note:** Stateful services (DB in the same stack) need volume sharing or
  count as an exception (only web service blue/green, rest is restarted).
- **Implemented (2026-12-21):** Only the web service runs in two color slots (`a`/`b`; new
  column `environments.active_slot`, migration v2). All other services stay in the base
  compose project and are no longer recreated when their configuration is unchanged (the
  override carries no per-deploy values for them), so an image-based database keeps running;
  a non-web service with a `build:` section is still recreated on every deployment.
  Pipeline: build → base `up` for the other services (no `--remove-orphans`) → web service
  in the inactive slot (`--no-deps`) → health check → route switch (port and slot, Caddy
  reload, verification through Caddy, switch time in the log) → drain (`AIPLOY_BG_DRAIN_SEC`,
  default 3 s) → old slot removed by label. Eligible: web service without volumes, only the
  default network, one replica, no other service depends on it; otherwise the previous
  in-place path (`AIPLOY_BLUE_GREEN=false` forces it everywhere). Failure, cancel and
  supersede remove only the new slot: old slot and route stay untouched, no rollback job is
  queued; a failed switch (`proxy_switch_failed`) reverts the route and keeps both slots.
  16 tests in `internal/deploy/bluegreen_test.go` plus the migration test; `go vet ./...`
  and `go test ./...` exit 0.
- **Live smoke (2026-12-21, test-03):** against a stack with an image-only cache service:
  the URL answered 200 with the health body in all 50 probes during a deployment, the
  switch took 16 ms (proxy reload 11 ms, in the journal), the cache container was not
  recreated, the old slot was torn down after the drain. Three defects found and fixed by
  the live run: the switch verification raced Caddy's asynchronous certificate issuance
  (now retried); it resolved the host name through the public DNS instead of dialing
  Caddy on loopback (now direct loopback dial, TLS ServerName unchanged); and the slot
  override stripped top-level volumes, which made Compose refuse the slot project when a
  non-web service mounts a volume (volumes and networks are now declared external).

### B2. Deployment Cancel + Queue Semantics (M) — DONE

- **Goal:** Implement `POST /v1/deployments/{id}/cancel`; waiting deployments are
  replaced by newer ones (superseded), running ones aborted at phase boundaries.
- **Acceptance:** Cancel during build/health ⇒ state `canceled`, stack remains at last
  good state; second deploy call during running deployment ⇒ first is superseded.
- **Implemented (2026-12-21):** `POST /v1/deployments/{id}/cancel` (404 unknown/foreign
  scope, 409 not cancelable, 202 otherwise, audit `deployment.cancel`), MCP tool
  `aiploy_deployment_cancel`, CLI `aiploy deployment cancel <id>`. Build and start are
  two separate compose steps, so a cancel during the build stops before the stack is
  touched; after the start a cancel queues a rollback to the last good state. A newer
  job marks queued and running deployments `superseded` and stops their commands
  (`SupersedeOlder`, used by agent deploy, rollback, reconciler and backup restore).
  All terminal writes are conditional, so a cancel that arrives at the last moment
  wins; the environment is restored column-scoped and only while it is still the
  deployment's own (`RestoreEnvironmentIfDeploying`), so a newer desired state or a
  destroy in the meantime wins. The pipeline reaches external commands only through
  one injectable runner (`internal/deploy/exec.go`), which made the abort paths
  testable without Docker: 17 tests in `internal/deploy/pipeline_test.go` and
  `internal/deploy/cancel_test.go`, plus `TestCancelDeployment` in the API tests;
  `go vet ./...` and `go test ./...` exit 0.
- **Live smoke (2026-12-21, test-03):** cancel during a running deployment → `canceled`,
  environment `ready` again, URL 200 throughout; two back-to-back deployments → the older
  one `superseded`, the newer one `succeeded`; unknown ID → 404, finished deployment → 409.
  A related defect found live runs in `DestroyEnvironment` is now also fixed: the destroy
  takes the environment lock, and on startup aiployd marks still-`running` deployments of
  a previous process as `failed` (`interrupted`) and restarts queued ones.

### B3. Runtime Monitoring + Auto-Rollback on Degradation (M)

- **Goal:** Errors detected at runtime after a successful deploy
  (health probe fails repeatedly, container dies in restart loop)
  lead to alarm + optional auto rollback (preview/beta only).
- **Steps:** Periodic health probes of all `ready` environments in aiployd,
  counter for failures, threshold configurable; event into audit log;
  optional webhook/notification to a configured endpoint.
- **Acceptance:** App is "broken" after deploy ⇒ after threshold rollback + audit entry;
  healthy app remains untouched.
- **Implemented (2026-12-21):** `internal/deploy/monitor.go` probes every `ready`
  environment (interval `monitor_interval_sec`/30 s, threshold
  `monitor_fail_threshold`/3, both also as `AIPLOY_MONITOR_*`), refreshes the published
  port first, skips environments with a queued or running deployment and environments
  whose lock is held. On the threshold: audit `monitor.degraded`, `last_error_code`
  `runtime_unhealthy` (column-scoped write), optional webhook
  (`monitor_webhook_url`). Auto-rollback (`monitor_auto_rollback`, default on) only for
  preview and beta and only when the last good deployment differs from the current one;
  all rollbacks share one code path (`startRollbackToLastGood`). 12 tests in
  `internal/deploy/monitor_test.go`, 9 in `internal/config/config_test.go`;
  `go test ./...` exit 0.
- **Live smoke (2026-12-21, test-03, temporary drop-in with 5 s / threshold 2):** healthy
  environment untouched; stopped web container → after two failed probes audit
  `monitor.degraded`, `last_error_code=runtime_unhealthy`, webhook POST received, no
  rollback in dev; in preview (seeded older last-good deployment) the monitor rollback
  ran to the old SHA. The live run also showed the rollback must pin the environment —
  every rollback to the last good state now does, like a manual rollback — otherwise the
  reconciler supersedes it.

### B4. Per-Branch Dev Environments with TTL (M) — DONE

- **Goal:** `aiploy_env_create {env:"dev", branch:"feature/x"}` ⇒ own URL
  `https://<project>.dev-<branch-slug>.<domain>`, multiple simultaneously existing
  dev environments per project, automatic destruction after TTL (e.g. 7 days).
- **Prerequisite:** Widen environment constraint (project, kind) to (project, kind, branch);
  use migration from A6.
- **Acceptance:** Two branches deployed simultaneously and reachable via separate URLs;
  TTL cleanup destroys only expired branch environments.
- **Implemented (2026-12-21):** `environments.branch` and `deployments.branch` (migration v3:
  `environments` rebuilt with `UNIQUE(project, kind, branch)`).
  `aiploy_env_create {env:"dev", branch:"feature/x"}` creates an environment with its own
  URL `https://<project>.dev-<slug>.<domain>` (slug = branch in lower case, runs of
  characters outside `[a-z0-9]` become `-`, at most 40 characters), its own work directory
  `work/<project>/dev/<slug>`, compose project `aiploy-<project>-dev-br-<slug>` and label
  `aiploy.branch`; the other tools address it with `env: "dev-<slug>"`. A branch environment
  deploys its branch when no `ref` is given. Deployments, rollback, cancel, supersede,
  secrets, port refresh, monitor and blue-green slots stay inside the branch; two branches of
  a project deploy at the same time (own environment lock). New errors: `invalid_branch`,
  `branch_not_allowed`, `branch_conflict`. TTL: the existing dev rule (7 days without
  activity) applies per environment row. Behavior change: `GET …/environments/{env}/deployments`
  and `POST …/reconcile` answer 404 for an unknown environment name (before: empty list, and
  409 for dev). Tests: `internal/store/envname_test.go`, `TestMigrationV2ToV3AddsBranch`,
  `TestBranchEnvironmentCreate`/`TestBranchEnvironmentHandlers`, 7 tests in
  `internal/deploy/branch_test.go`, `TestMCPEnvCreateWithBranch`; `go vet ./...` and
  `go test ./...` exit 0.
- **Live smoke (2026-12-21, test-03):** `feature/x` and `feature/y` created, deployed
  without a ref, both `ready` at the same time with their own URLs, contents and
  `aiploy.branch` labels; error codes verified (`invalid_branch`, `branch_not_allowed`,
  `branch_conflict`, duplicate 409). TTL: with `last_activity_at` set back 8 days and an
  aiployd restart, only the expired branch environment was destroyed, the others stayed
  `ready`.

### B5. MCP Tools for Backups + Health (S) — DONE

- **Goal:** `aiploy_backup_list` (all roles), `aiploy_backup_create` and
  `aiploy_backup_restore` (operator only) as well as `aiploy_health` as MCP tools,
  so agents can map the full cycle without CLI/API detour.
- **Implemented (2026-12-21):** `aiploy_health`, `aiploy_backup_list`,
  `aiploy_backup_create` and `aiploy_backup_restore` in `cmd/aiploy/mcp.go`, mapped
  1:1 onto the existing endpoints; role and beta checks stay in the API and surface as
  tool errors. 4 tests in `cmd/aiploy/mcp_test.go` (schemas, every listed tool is
  dispatchable, method/path/body, unknown tool); `go vet ./cmd/aiploy` and
  `go test ./cmd/aiploy` exit 0. Skill, orchestrator snippet and the MCP table of
  spec 02 list the tools.
- **Live smoke (2026-12-21, test-04):** MCP `tools/list` shows all 17 tools;
  `aiploy_health` returns the platform checks; `aiploy_backup_list` works on beta;
  create/restore as agent return the operator-only error; a beta backup cycle against a
  stack with a named volume (operator create → marker change → restore) brought the
  marker back and left beta `ready`.

### B6. Optional: Webhook Acceleration (S)

- **Goal:** GitHub webhook as additional trigger alongside polling (reduce latency from ~2 min to
  seconds), polling remains fallback for local/offline setups.
- **Prerequisite:** Publicly reachable endpoint or relay; signature verification (HMAC).
- **Acceptance:** Push to `main` triggers preview deploy within ~15 s; without webhook
  polling works unchanged.

---

## Phase C — Hardening (P2)

Plan, spikes and decisions: `docs/plan/phaseC.md`; results per id:
`docs/plan/verifikation.md`. Live on test-03/test-04 unless noted.

### C1. Offline Root CA with Intermediate (M) — DONE

- **Implemented (2026-12-21):** `aiploy ca init-root / issue-intermediate /
  verify / fingerprint`; the host installer takes `--ca-root-cert`,
  `--ca-intermediate-cert`, `--ca-intermediate-key`, verifies them with
  openssl before copying, installs them into `/var/lib/aiploy/pki`
  (`intermediate.key` 0640 root:caddy) and keeps the CA id `local` (a custom
  id makes Caddy provision its default CA and install it into the trust
  store). `ca_dir` is served by `ca.<domain>` with the exact `/root.crt`
  matcher. Rotation = new intermediate of the same root, installer re-run;
  the Caddy handover runs **after aiployd's first reload** (leaf cache
  cleared, stale managed CA removed) and a self-test verifies the served
  chain and its issuer. `backup-state` keeps modes and ownership and includes
  the Caddyfile.
- **Verified (SEC-11):** host without root key issues certificates; rotation
  measured three times (Intermediate 1→2→3→4), the agent that trusts only the
  root kept working.

### C2. Signed Releases (S) — DONE (operator key pending)

- **Implemented (2026-12-21):** Minisign over a versioned `SHA256SUMS` that
  covers every asset; both installers verify the signature against a pinned
  key list, compare the version with the requested tag, refuse assets that
  are not listed and check every download (side assets included). Legacy
  releases need `--allow-unsigned --release-version`; `--verify-only`; the
  release workflow signs and fails without the secret. Drill: 30 cases.
- **Open (operator):** create the key pair, pin the public key
  (`install/release-keys.pub` and the installers), store the secret in the
  repository; the first signed release has not been published.

### C3. Egress Filter for Containers (M) — DONE

- **Implemented (2026-12-21):** opt-in `egress.allow` in `aiploy.yaml`
  (IPv4 CIDR, hostname, optional TCP port); aiployd owns `AIPLOY-ENV` with
  one chain per environment (conntrack, DNS, ipsets refreshed every 60 s,
  DROP), reconciled at startup, after deployments, on destroy and in a loop;
  `firewall.sh` never flushes it. `AIPLOY_EGRESS=false` is the kill switch.
- **Verified (SEC-14)** including two live findings (flush in the firewall
  script, resolver of hostname entries). Limitations: DNS tunneling, build
  phase unfiltered, CDN hostnames need CIDR entries.

### C4. Volume and Resource Quotas (M) — DONE (measurement-based)

- **Implemented (2026-12-21):** `volumes.<key>.size` in `aiploy.yaml` or
  `volume_default_quota`; `du` before every build and every
  `volume_check_interval_sec`; over quota → `volume_quota_exceeded`,
  `last_error`, audit `volume.quota_exceeded`, webhook, optional
  `volume_quota_action: stop`; recovery → `volume.quota_ok`.
- **Verified (OPS-08).** No XFS project quotas (test host ZFS/overlayfs);
  the measurement is allocated disk usage, not a cap.

### C5. Evaluate Rootless Docker (L, optional) — DECIDED: NOT NOW

- `docs/adr/0002-rootless-docker.md` with measurements from test-03: the
  daemon does not start in an unprivileged LXC (no `/dev/net/tun`, subuid
  window), the only mode without it has no networking and breaks
  `docker build`, and where it runs its traffic bypasses the host chains that
  SEC-02 verifies. Reproducible via `spikes/s3-rootless/`.

### C6. GitHub App Instead of Deploy Keys (M) — DONE

- **Implemented (2026-12-21):** `PUT /v1/github-app`, `PUT /v1/projects/{p}/github`;
  RS256 App JWT, installation tokens (contents: read, cached, refreshed),
  git receives the token only through `GIT_CONFIG_*` with an
  `http.<origin>/.extraheader`; deploy keys stay for SSH and other hosts.
- **Verified (FEAS-10) hermetically** against a mock, including a real
  `git clone` that requires the token, **and live 2026-12-21** with a real
  App (private test repository, deploy and both reconcilers over the
  installation token, no leak). Finding fixed live: a fetch racing a running
  clone of the same checkout failed with `mismatched algorithms` — git now
  serializes per checkout.

### C7. Private Registry + Build Secrets (M) — DONE

- **Implemented (2026-12-21):** operator-only, encrypted registry
  credentials and build secrets per project; `docker login --password-stdin`
  into a transient `DOCKER_CONFIG` before build and up; build secrets as
  0600 files through a top-level `secrets:` block of the override
  (`build_secret_missing` for unknown names; the policy check sees a
  name-only stub). Values never reach env file, resolved config, logs, image
  or API.
- **Verified (SEC-15)** live against a local authenticated registry and with
  a `RUN --mount=type=secret` build.

### V. Policy Validator in Go — DONE

- **Implemented (2026-12-21):** pure Go port with identical rule ids, order
  and value semantics; `test/policy-parity.sh` feeds the real resolver output
  of all 75 corpus files to both implementations. The host installer no
  longer needs python3-yaml.
- **Verified (SEC-16):** 75 cases, 0 differences.

### M. mTLS Between Agent Machine and Host — DONE

- **Implemented (2026-12-21):** a second factor, not a second copy of the
  token: one-time enrollment credential minted by the operator, certificate
  bound to exactly one token and enforced through the serial Caddy stamps,
  renewal with certificate and token, immediate revocation at the API layer,
  separate `enroll.<domain>` listener with one route, start-up verification
  that the persisted Caddyfile enforces `client_auth`.
- **Verified (SEC-12)** live on test-03/test-04; `full-function.sh` 88/88
  with mTLS `required`.

---

## Phase D — Dashboard (implemented 22.–23.12.2026; open: the spike S-D1)

Plan: `docs/plan/phaseD.md`; intent: `docs/intent/dashboard.md`;
contract: `docs/spec/07-dashboard.md`.

**Status 2026-12-22: implemented** — D1–D8 are done and live verified (test-03,
test-04 attached); the verification rows OPS-09, OPS-11 to OPS-13, SEC-17, SEC-18
and FEAS-11 are in `docs/plan/verifikation.md`. Open: the registration of the
GitHub App over the manifest flow (item 1 below) waits on the spike S-D1 — the
form for app id and private key works (`PUT /v1/github-app`), and the automatic
resolution of the installation at project creation, verify and deployment is
implemented.

1. **Dashboard** — **implemented** as an **operable operator panel** (no longer
   read-only) under `ai-ploy.<domain>`: projects and environments, values and secrets,
   GitHub connection, production over stable tags, attached hosts, logs and metrics,
   settings with the guarded switch. Open sub-item: the manifest-flow registration
   (S-D1, operator's browser). It also carried the reactivated A1 (production) and
   A2 (the ACME switch).
2. **Multiple users / finer roles** instead of only operator/agent/project-scoped —
   stays optional; the dashboard has exactly one operator account.
3. **Metrics/log export** — display and file export (CSV/JSON) in the dashboard are
   implemented (`/v1/metrics/*`, log and audit downloads); a Prometheus endpoint and
   log shipping stay optional.
4. **Cluster mode** (multiple hosting hosts) — not built; further hosts are attached to
   the dashboard as independent installations instead (implemented, at most 32).

---

## Phase E — Agent-UI (implemented 24.12.2026; the live check is open)

Plan: `docs/plan/agent-ui.md`; decision: `docs/adr/0004-agent-ui-container.md`;
results per id: `docs/plan/verifikation.md` (SEC-19, SEC-20, OPS-17).

**Status 2026-12-24: implemented** — the Go side (the start-up keys, the gate
`internal/agentui`, the rendered Caddy route with `forward_auth`, the start-up
verification), the firewall exception and the tests are done; the container
assets and the installer belong to the same change set. The **live check on
test-03 is still open** (the negative isolation probes, the sign-in, the route
across a restart, the firewall exception exactly once) — the evidence rows are
marked "live pending" until then.

### E1. Agent-UI: OpenCode + OMOS as a container on the hosting host (L) — IMPLEMENTED AND VERIFIED LIVE

- **Goal:** the web UI of the agent is operated from the browser under `https://opencode.<domain>`, behind a gate with password + TOTP. The access of the agent itself stays the API (token **and** mTLS client certificate) — no SSH, no Docker socket, no host filesystem.
- **Scope:** variant A of the plan — the agent runs as a container on the **hosting host**, not on a second machine. In: the gate with its own session scope, own cookies and own lockout; the Caddy route with `forward_auth` and the Basic header from the environment of Caddy (the browser never sees the password); the container with its own network `10.99.0.0/24`, uid 1000, read-only root filesystem, `cap_drop: [ALL]`, no Docker socket, no host path; the firewall exception with exactly one rule; the installer `install/install-agent-ui.sh` with the signed release assets; the hermetic firewall drill and the E2E suite. Out: the dashboard card (plan §10 — see below), the autonomous operation of the agent (no timers in the container), the `public` exposure.
- **Acceptance:** `https://opencode.<domain>` delivers the web UI; the sign-in works only with password **and** TOTP; from inside the container the loopback of the host, the LAN, the cloud metadata and foreign container networks are unreachable; the API answers only with token **and** client certificate; the firewall exception exists exactly once and stays idempotent over repeated runs.
- **Implemented (2026-12-24):** config keys `agent_ui_listen` (empty by default — the installer writes the value; `127.0.0.1:8083` when the agent-UI is installed, empty = off), `agent_ui_upstream` (default `127.0.0.1:4097`) and `agent_ui_host` (default `opencode.<domain>`) as start-up settings, both listeners loopback-only (**all three keys removed on 2026-12-25 — see the supersession below**); the gate `internal/agentui` (password + TOTP, session scope `agentui` with the store migration v11, own lockout, own cookies, CSRF and origin check, rate limit, argon2id with the dummy verification, 12 h absolute / 60 min idle); the Caddy block with the matcher `@gate path /__aiploy/*`, the `forward_auth` and the injected Basic header — without `client_auth`, verified at the start (`proxy.VerifyAgentUIRendered`); the reserved project names `opencode`, `agent-ui` and `agentui`; the firewall chain `AIPLOY-AGENT` with exactly one rule, controlled by the marker file `/etc/aiploy/agent-ui.conf`; the Caddy drop-in with `EnvironmentFile=-/etc/aiploy/agent-ui.env`; the release assets `install-agent-ui.sh`, `agent-ui-compose.yaml`, `agent-ui-Dockerfile`, `agent-ui-entrypoint.sh` (added in the same change set; covered by the signed checksum manifest like every other asset); the hermetic drill `test/firewall-agent-ui.sh` and the E2E suite `test/e2e/agent-ui.sh`. The price of the variant is documented in ADR 0004: the machine boundary between the agent and the host collapses — "no host access" becomes a matter of configuration, and a kernel or runtime escape from the container is root on the hosting host.
- **Live check (2026-12-24, test-03):** `test/e2e/agent-ui.sh` **32/32** — the isolation from inside the container (the loopback listeners of the host, the LAN, the cloud metadata and a foreign container network are unreachable, no Docker socket, no host path, uid 1000, no capabilities), the gate (302 without a session, 401 for a wrong password, the sign-in with password + TOTP including the enrollment, the web UI behind it), the agent over the API (`aiploy whoami` and `aiploy project create` with token **and** client certificate) and the firewall exception exactly once. `full-function.sh` 90/90 and `dashboard.sh` 69/69 — no regression. The rows SEC-19, SEC-20 and OPS-17 in `docs/plan/verifikation.md` are green. The **dashboard card of the plan §10 stayed open** — the status of the container, the hint to the URL and the password reset of the gate access were still operator commands; a possible later step (superseded by Phase F, see below). The gate shares the operator account of the dashboard: a reset over the setup code (`aiployd operator setup-code`) resets the password of both and clears the TOTP seed.
- **Superseded on 2026-12-25 (Phase F):** the own gate of the agent-UI and the address of the site are gone — the interface hangs under `/agent/` on the dashboard host (ADR 0005, `docs/spec/08-agent-cockpit.md` §9). The three start-up keys of the agent-UI are replaced by `agent_ui_container` and `agent_ui_env_file`; the reserved project names `opencode`, `agent-ui` and `agentui` stay reserved. The entry above records the state of 2026-12-24.

---

## Phase F — Agent-Cockpit (implemented 2026-12-25; the live check is open)

Intent: `docs/intent/agent-cockpit.md`; decision: `docs/adr/0005-agent-cockpit-dashboard.md`;
contract: `docs/spec/08-agent-cockpit.md`.

**Status 2026-12-25: implemented** — the Go side (the endpoints of the cockpit, the
page of the project, the route `/agent/`, the two start-up keys, the credential helper of
the agent path) and the tests are done. The **live check on the host is still open**
(the drill of the embedded interface under the prefix, the session binding per directory,
the project scope of the token, the write credential against a real repository) — the
evidence rows stay "live pending" until then.

### F1. The agent interface in the dashboard (L) — IMPLEMENTED

- **Goal:** the operator starts an agent session per project in the dashboard; the agent works the ladder itself (commit, push, dev, beta tag, preview, stable tag) and reports live; the promotion into production stays a click. The platform hands the agent a short-lived, repository-scoped GitHub write credential instead of the operator staging one by hand.
- **Scope:** the OpenCode interface embedded under `/agent/` on the dashboard host (Caddy `handle_path` strips the prefix); one directory per project with its own `opencode.json` and its own project-scoped `aiploy` MCP token; the read-only endpoint for the repository state; the write credential (`contents: write`, one repository, minted on demand); the sidebar with the project state, the promotion and the session list; the removal of the address `opencode.<domain>` and of the gate `internal/agentui`. The container, its hardening, its network and the single firewall exception stay as they are (ADR 0004).
- **Acceptance:** the project page shows the embedded interface; a session lands in the directory of its project; the agent of one project cannot reach another project over the API (404); the agent pushes and tags with the minted credential; the repository state is served read-only by the platform; the promotion into production happens only by a click.
- **Verified in the preparation (2026-12-25):** the OpenCode interface boots under the prefix — 117 requests in a Chrome run, all of them 2xx, no errors; the session is bound to its directory through the body field `location.directory` (the query parameter and the header are ignored at the creation); a project-local `opencode.json` produces an MCP server that exists only in that directory, and its `environment` is visible in the process; the interface may be embedded (no `X-Frame-Options`, no `frame-ancestors`).
- **Implemented (2026-12-25):** the five endpoints of the cockpit — `GET /v1/projects/{p}/github/repo` (audit `read.github_repo.get`), `POST /v1/projects/{p}/github/credential` (audit `github_credential.mint`), `POST /v1/projects/{p}/agent-token` (audit `agent_token.create` / `agent_token.reuse`), `GET /v1/projects/{p}/agent` (audit `read.agent_state.get`) and `POST /v1/projects/{p}/agent/session` (audit `agent_session.create`) — with the new error codes `github_repo_not_supported`, `github_write_scope_missing`, `agent_not_configured` and `agent_ui_unavailable`; the page `/hosts/{id}/projects/{p}/agent` with the OpenCode interface in an iframe under `/agent/` beside a server-rendered sidebar (the state of the project, the URL, the running deployment, the stable tags with the one to promote, the sessions of the project, the GitHub connection), polling its own JSON endpoint; the route `/agent/` on the dashboard host (`handle_path` strips the prefix — `aiployd` refuses the start when the route is missing from the rendered configuration); the CSP of the dashboard with `frame-src 'self'`; the address `opencode.<domain>` and the gate `internal/agentui` are gone — the interface hangs on the session of the dashboard (password + TOTP, one operator account); the platform hands the agent a short-lived, repository-scoped GitHub credential (`contents: write`, one repository, minted on demand) — it reaches the git process of the agent through the credential helper of the container and lives in the memory of the git process; the two start-up keys `agent_ui_container` and `agent_ui_env_file` replace the three old ones; the reserved project names `opencode`, `agent-ui` and `agentui` stay reserved; the tests of the manager of the cockpit, of the API, of the dashboard, of the proxy and of the configuration.
- **Open:** the live check on the host (the drill of the embedded interface under the prefix, the session binding per directory, the project scope of the token, the write credential against a real repository) and the release of the new version.

---

## Recommended Order

**Done (2026-12-20):** A4, A5, A6, A7 (released as v0.1.1). **Deferred:** A1, A2, A3.
**Done (2026-12-21):** B5, B2, B3, B1, B4 (hermetic tests + live smoke on test-03/test-04, full-function 88/88; released as v0.2.0).

1. **A5 (CI)** + **A6 (migrations)** — foundation, small and immediately doable.
2. **A1 (Production)** on a separate machine — largest remaining feature block.
3. **A3/A4/A7** — matrix, agent auth, off-host backups (operations hygiene in parallel).
4. **B2 → B1 → B3** — cancel, **blue-green for local operation**,
   runtime monitoring (everyday experience of the agents).
5. **B4/B5/B6**, then **Phase C** according to threat assumptions.

**Phase C (2026-12-21):** C1 → M (design review turned mTLS into a second factor) → V → C2 → C3 → C4 → C6 → C7; C5 evaluated and decided.

Deferred (not in the active order per operator decision of 20.12.2026): **A2**
(ACME live/DNS-01, public domains). The feature remains in the plan as a concept
and will only be taken up again on explicit request. **B1 (blue-green) is exempt
from this and remains active** — it is planned and tested against the local domain with its own CA.

**Implemented (22.–23.12.2026):** the dashboard of Phase D with production (A1) and the
ACME switch (A2) in changed form — intent `docs/intent/dashboard.md`, order and lanes
in `docs/plan/phaseD.md`, contract in `docs/spec/07-dashboard.md`; live verified on
test-03 (suites: full-function 90/90, guarded switch 38/38, production 61/61,
dashboard 69/69, browser certificate 30/30), test-04 attached. Since 23.12.: the
browser setup needs no command on the operator's machine (the platform issues the
browser certificate as PKCS#12, OPS-14). Open: the manifest registration of the GitHub
App (spike S-D1) and the release decision.

**Implemented (24.12.2026):** the agent-UI as an optional container on the hosting host
(E1) — an add-on, not a migration: the agent machine stays and keeps working. The Go
side, the container assets, the installer, the firewall exception and the tests are
done; the live check on test-03 is green (2026-12-24, `test/e2e/agent-ui.sh` 32/32 —
ADR 0004, `docs/plan/verifikation.md` SEC-19, SEC-20, OPS-17). Open: the dashboard
card of the plan §10.
