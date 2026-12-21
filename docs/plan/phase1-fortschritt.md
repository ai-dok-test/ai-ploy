# Phase 1 — Progress and Handover State

Last updated: 2026-12-19, ~19:30 UTC (20:30 Berlin). This file is continuously
updated so that work can continue seamlessly on a new session or an API error.

## Starting Point

- Phase 0 completed and green: S1 20/20 (.31), S1b 26/26 (.32), S2 76/76 (.32).
  Results and findings: `docs/plan/phase0.md`. ADR 0001 is confirmed.
- Test machines (LXC, Debian 13, systemd, 20 GB / 4 GB RAM each, SSH as root with
  key `id_ed25519_test03`):
  - `10.10.10.31`, hostname `test-03` — hosting host for the Phase 1 tests.
  - `10.10.10.32`, hostname `test-04` — agent/client machine and S1b/S2 machine.
- Test domain: `test-03.lan` (hosting host). `test-03.lan`/`test-04.lan` are in the
  `/etc/hosts` of both containers. Subdomains (`ca.`, `api.`, `<project>.dev.`) are entered
  for the tests in the `/etc/hosts` of both containers (still to do, see below).
  The public wildcard `*.brof.io` points to the FritzBox and is not used.
- Go 1.25.5 is under `/tmp/opencode/go/bin/go` (tarball from go.dev). Fresh installation:
  `curl -fsSL https://go.dev/dl/go1.25.5.linux-amd64.tar.gz | tar -xz -C /tmp/opencode`.
- Minimax subagents are available again from ~21:00 Berlin; until then building is done directly.

## Phase 1 Scope (according to implementation plan)

Goal (exit criterion): Both one-liners install on a fresh machine; an
agent creates a project via MCP, deploys a Compose stack to `dev` and gets
a healthy HTTPS URL; status and logs readable.

- [x] `aiployd`: configuration, SQLite store (modernc.org/sqlite), token auth (operator/agent, project scope), AES-GCM secrets, audit log
- [x] API: projects (with deploy key), environments (`dev`; preview/beta respond in Phase 1 with 409), deployments, status, logs, secrets, tokens, health
- [x] Deployment pipeline: Git fetch, policy validation (embedded Python from S2), override (`!override`/`!reset`), build, start, health check, Caddy reload
- [x] Caddy configuration is generated in Go from the actual state and loaded via admin socket
- [x] `aiploy` client: CLI + MCP server (stdio) with the tools from Spec 02
- [x] `install-host.sh`: Docker, Caddy, aiployd, firewall, tokens (EXIT=0 on .31, domain `test-03.lan`)
- [x] `install-agent.sh`: OpenCode v2.6.4, Bun, OMOS, client, CA trust, MCP entry (EXIT=0 on .32)
- [x] End-to-end test: API deploy (shop, dep successful, HTTPS `ok`) and MCP E2E (mcp-shop deployed via tools, status/logs read, HTTPS verified from .32)
- [x] Update progress document and spec deviations (ongoing); Spec 04 corrected (`!override`, raw scan)

**Phase 1 EXIT met (2026-12-19).** Bugs found and fixed: `ProtectHome` broke Docker (own HOME in state dir), `enable --now` does not restart aiployd (now `restart`), Bun installer needs `unzip`.

## Decisions for Phase 1 (Deliberate Simplifications)

1. **Policy validator remains the Python script from spike S2** and is embedded into aiployd via `go:embed` and executed with `python3` (target host installs
   `python3-yaml`). The 76 corpus cases thus run unchanged. Porting to Go
   is documented debt for Phase 3, not a blocker.
2. **Only environment `dev`** in the API (preview/beta follow in Phase 2 via reconciler).
   The API responds for `preview`/`beta` with `501 not_implemented` or creates them,
   but does not deploy — better: `409` with a hint. To be decided during building; note in
   the progress file.
3. **Secrets** are encrypted from the start with AES-GCM (master key file),
   but passed to Compose only simply via env file.
4. **Caddyfile generation in Go** following the pattern from `spikes/lib/caddyfile.sh`
   (global options, `ca_files` snippet, routes, optional basic auth).
5. **MCP server minimal**: JSON-RPC over stdio (`initialize`, `ping`, `tools/list`,
   `tools/call`), line-based. Check details against the `opencode mcp` convention.

## Building and Testing

```bash
export PATH=/tmp/opencode/go/bin:$PATH
go vet ./...
go test ./...
go build -o dist/aiployd ./cmd/aiployd
go build -o dist/aiploy ./cmd/aiploy
```

End-to-end (target state):

```bash
# on .31: install host (test mode with local binary)
AIPLOY_BINARY=/root/ai-ploy/dist/aiployd bash install/install-host.sh --domain test-03.lan --dns external --non-interactive
# on .32: configure agent client, then deploy via MCP/CLI
```

## Open Items / Risks

- `modernc.org/sqlite` as a dependency-free driver: check download and build time;
  otherwise JSON file store with the same interface (replaceable later).
- Verify OpenCode MCP configuration schema (`opencode.json` → `mcp`) in the agent installer
  against `opencode mcp --help`.
- OMOS installer on .32 is heavy (Bun + `bunx oh-my-opencode-slim install --no-tui`);
  for the E2E test the `aiploy` client without OMOS suffices initially.
- Containers .31/.32 still carry spike artifacts (Docker, Caddy on .31, firewall rules
  on .32). For clean installer tests, set up anew if necessary or keep scripts idempotent.

## Change Log

- 2026-12-19 ~19:30 UTC: This document created. Go 1.25.5 installed to `/tmp/opencode/go`.
- ~19:26 UTC: `modernc.org/sqlite`, `yaml.v3`, `x/crypto` fetched as dependencies. `/etc/hosts` entries for `ca./api./shop.dev.test-03.lan` on .31/.32 and here set.
- ~19:27 UTC: Core built — `go vet` clean, `dist/aiployd` (17 MB) and `dist/aiploy` (8.6 MB) compile. Local smoke test OK: ping, bootstrap tokens, whoami, project creation with deploy key generation.
- ~19:27 UTC: Spec 04 adapted to spike findings (`!override`, raw YAML scan). ADR 0001 set to "confirmed".
- Next step: write `install/install-host.sh`, E2E on .31 (test repo local), then agent installer and MCP test on .32.
- ~19:28 UTC: **Phase 1 E2E green.** Host installer EXIT=0 on .31 (domain test-03.lan, DNS external). API deploy of `shop` successful after two fixes (own HOME instead of ProtectHome; `restart` instead of `enable --now` in installer): deployment `succeeded`, HTTPS `https://shop.dev.test-03.lan/healthz` → `ok`. Agent installer EXIT=0 on .32 (OpenCode, Bun after `unzip` fix, OMOS, MCP registered, fingerprint OK). MCP E2E on .32: initialize/tools/list/project_create/env_create/env_deploy/status/logs completely successful (`mcp-shop`). Go tests: store + API green (18 unit tests in the VM for the validator, Go tests locally).
- Next step: Phase 2 — reconciler (preview=main, beta=newest `v*-beta.*` tag), auto rollback, pinning, `reconcile` endpoint.
- ~19:42 UTC: **Phase 2 built and E2E green (12/12, run `p7shop`).** Reconciler (120 s ± jitter, shorten via env `AIPLOY_RECONCILE_INTERVAL_SEC`), preview=HEAD of default branch, beta=newest `v*-beta.*` tag by creation date, `POST …/reconcile`, agent deploy to preview/beta only triggers (foreign ref → 409), auto rollback to last good state, pinning on manual rollback (lifted on new desired state), drift display. Bugs found and fixed: `resolveRef` now takes `origin/<ref>` before local branch; rollback execution uses the stored SHA instead of the current branch tip. E2E scripts are under `test/e2e/`.
- Continue automatically: Phase 3 (TTL/cleanup, quotas), Phase 4 (beta backups with restic, backup-state, DNS/ACME modes), Phase 5 (release package, runbook, verification matrix with results).
- ~19:52 UTC: **Phase 3 + 4 built, E2E green (13/13, run `p9shop`).** Cleanup loop (TTL dev 7 d / preview 14 d, beta never; log retention 30 d, audit 180 d, Docker prune), quotas (92 % disk, 50 deployments/day), rate limits to spec values (120 read / 20 write per minute), beta backups with restic (create/list/restore, operator only for restore and backup creation via API), `aiployd backup-state`, installer: restic + passphrase/repo init, `--tls acme` with public validation, systemd-resolved stub on Debian and Ubuntu. Restore proof: volume marker `MARKER1` again after restore.
- ~19:55 UTC: **Phase 5 reached.** `scripts/build-release.sh` builds amd64/arm64 binaries with SHA-256; both installers tested via the release download (`aiployd-amd64: OK`, `aiploy-amd64: OK`, wrong CA fingerprint aborts). Runbook (`docs/runbook.md`), root `README.md`, verification results per ID (`docs/plan/verifikation.md`). Git init + first commit `07d6a06` (144 files). Open (honest): Ubuntu/arm64 matrix not executed, ACME only tested against validation, `--uninstall/--purge` not built, host restart test pending.
- ~19:58 UTC: **Security spot review (Explorer subagent) incorporated.** Public exposure now enforces token access (no `access_mode:"lan"` bypass), rollback targets are bound to project/environment (free targets only as hex SHA), `repo_url` validated (no leading `-`, no private/loopback IP literals, local paths only with `allow_local_repos`), `compose_path` must stay in the checkout (API + pipeline), resolved config with secrets is deleted after the check, log responses mask secret values, checksums in the installer are now mandatory. Verified via Go tests and live probe on .31 (400 on private IP and `../` compose path).
- ~04:45 UTC (20.12.): **Second wave completed.** SSH Git E2E via `root@test-04.lan` successful (deploy key from .31, bare repo on .32). Stress/secret test 11/11 (fork bomb capped at 255 processes, marker in no log output, `resolved-agent.json` deleted). Bug found and fixed: destroyed environment could not be recreated due to `UNIQUE(project,kind)` — `CreateEnvironment` now reactivates with the same ID (secrets remain), regression test added. Uninstall/purge built and tested; complete restore drill (purge → fresh installation → backup back incl. WAL removal, CA fingerprint identical, old tokens/projects valid). DNS install mode verified on .31 (local zone + recursion). Reboot tests .31/.32 passed; found and fixed: Caddyfile write permissions (group `caddy` instead of 0640 root), firewall service now with `[Install]` (rules from boot instead of only after timer), backup loop no longer runs immediately at start. Ubuntu live test blocked in this environment (no KVM; nested nspawn fails on the `/proc` overmount) — instead Docker suites of all releases verified via HTTP 200 and installer now removes distribution Docker packages. Real OpenCode run on .32: MCP loads as `connected`, LLM execution currently blocked by exhausted free quota (no provider key present).
- Only external steps remain open: GitHub repo + release publication (no credentials/remote available here), provider key on the agent machine, ACME live test with real domain, Ubuntu matrix on real hardware/VM.
- 2026-12-20: **Operator decision:** Public domains (ACME live/DNS-01, A2) remain included in the plan but are for now not planned or tested further — no public connection needed. Uninterrupted releases (blue-green, B1), by contrast, remain active for local operation in the plan and in the order.
- 2026-12-20 (second wave): **GitHub published** (repo `ai-dok-test/ai-ploy`, release v0.1.0, real one-liners tested on .31/.32). **AI E2E:** OpenCode agent (mimo-v2.6-flash-free, free quota) on .32 created the mini web app `minishop` itself (repo on .32, deploy key entered, deployed via MCP, URL checked: `https://minishop.dev.test-03.lan`, `/healthz` = ok). **Agent context:** Installer appends a marked block to the global `AGENTS.md`, installs the skill `aiploy` and OMOS-native `orchestrator_append.md`; briefing test afterwards: orchestrator answers URL schema, `aiploy.yaml`, dev/preview rules and `policy_violation` correctly without an additional prompt. **Full test locally:** `test/e2e/full-function.sh` 88/88 PASS over `test-03.lan` (projects, token scopes, environments dev/preview/beta, deployments/error codes, rollback, secrets, backups/restore, HTTPS/CA/DNS, audit, rate limit).
- 2026-12-20: **GitHub published.** Test token (org `ai-dok-test`) stored in `.secrets/testserver.md` (gitignored, not in repo). Public repo `ai-dok-test/ai-ploy` created, `main` pushed, release `v0.1.0` with 14 assets (binaries amd64/arm64, `.sha256`, `SHA256SUMS`, installer, firewall files). Found and fixed during this: host installer now downloads firewall files from the release URL (needed for `curl | bash`), asset `install-host.sh` in the release replaced. Real one-liners from GitHub tested: host on .31 EXIT=0 with `aiployd-amd64: OK`, agent on .32 EXIT=0 with `aiploy-amd64: OK`, fingerprint OK, MCP in OpenCode `connected`.
- 2026-12-20 (third wave): **Phase A implemented with A4, A5, A6, A7; A1–A3 deferred by the operator.** A4: `install-agent.sh --provider-auth` imports the provider credential with `opencode auth import`; verified on .32 including an LLM run without `OPENCODE_API_KEY` (calls `aiploy_whoami`). A5: `.github/workflows/ci.yml` and `release.yml` (actionlint clean, every step executed locally; push to GitHub still open). A6: migration framework in `internal/store/migrations.go` (`schema_migrations`, backup `aiploy.db.bak-<version>` before each migration, abort on a newer schema; 11 store tests green; a copy of the live DB from .31 is stamped as version 1, data intact, second start without writes). A7: off-host state backup (script + systemd timer, `--offhost-target`, `--offhost-ssh-key`, SHA-256 verification, the restic passphrase stays on the host) and remote restic repositories (`--restic-repo`, `--restic-env-file`); verified live from test-01 to .32 (two runs, manifests verify, no passphrase in the target, `restic check` without errors). Docs: README, runbook (Schema Migrations, Provider Auth, Off-Host Backups), spec 05 and `fehlende-features.md` updated.
- 2026-12-20 (after the third wave): **Phase A published as v0.1.1.** Commits `555bfa1` (implementation) and `5836d11` (README quick start → v0.1.1, status lines of A4/A6 marked as historical) pushed to `main`, CI green on both pushes; tag `v0.1.1` → Release workflow green, release with 20 assets (binaries amd64/arm64 with `.sha256`, `SHA256SUMS`, both installers, firewall and state-backup units). The published installers are byte-identical to the tagged sources.
- 2026-12-20 (fourth wave): **v0.1.1 installed on test-03/test-04 with the real one-liners; stale ports after restarts fixed (v0.1.2).** v0.1.1: host one-liner on .31 EXIT=0 (binary identical to the release asset, live DB stamped as schema version 1, 17 projects intact), agent one-liner on .32 EXIT=0 with `--provider-auth`, `mcp-e2e.py` OK, LLM run without environment key OK, `full-function.sh` 87/88 — the one failure was a stale route (see below). Finding: Docker assigns a new host port on every container start (empty host port in the publish definition), so after the reboot of 20.12. 15 of 29 environments had a stale port in the DB and dead routes; the reboot claim of SEC-09 was wrong in this point. Fix: `RefreshPorts` in `internal/deploy/ports.go`, at start and every 60 s (`AIPLOY_PORT_REFRESH_INTERVAL_SEC`), port read from the container via compose labels (no checkout needed). Verified on .31: 15 routes corrected at the first start, a single container restart corrected after at most 60 s, `full-function.sh` 88/88. Second finding: one Docker network per environment exhausts Docker's default address pools at roughly 30 environments (runbook, Known Limits).
- 2026-12-20 (after the fourth wave): **v0.1.2 published.** Commit `d955ae3` pushed, CI green; tag `v0.1.2` → Release workflow green, release with 20 assets, checksums verified against `SHA256SUMS`. The v0.1.2 one-liner was run on test-03 afterwards (Exit 0, installed binary identical to the release asset).
- 2026-12-21: **Phase B implemented (not yet released): B5, B2, B3, B1, B4.** Hermetic tests first (`go vet ./...` and `go test ./...` exit 0), then live smoke tests on test-03/test-04 with the new binary (below); the full-function regression suite passes 88/88 against the new binary.
  - **B5:** MCP tools `aiploy_health`, `aiploy_backup_list`, `aiploy_backup_create`, `aiploy_backup_restore` (5 tests in `cmd/aiploy/mcp_test.go`).
  - **B2:** `POST /v1/deployments/{id}/cancel`, MCP tool and CLI; build and start as separate steps; supersede of queued and running deployments; conditional terminal writes; column-scoped environment restore on abort (20 tests in `pipeline_test.go`/`cancel_test.go`, API tests). The pipeline reaches external commands only through one injectable runner.
  - **B3:** runtime monitor (`internal/deploy/monitor.go`): probes of all `ready` environments, port refresh first, threshold, audit `monitor.degraded`, `last_error`, optional webhook, auto-rollback for preview/beta through the shared rollback path (11 + 9 tests).
  - **B1:** blue-green for the web service (`internal/deploy/bluegreen.go`, migration v2 `environments.active_slot`): two slots, stable override for the other services, switch with verification through Caddy, drain, teardown by label; in-place fallback by eligibility and kill switch (16 tests + migration test). An architecture review of the first design found two defects before implementation (`--remove-orphans` would have killed the serving container; per-deploy values in the override recreated the database on every deployment); both are fixed. Open: Compose semantics and switch time need the live smoke test.
  - **B4:** per-branch dev environments (migration v3 `UNIQUE(project, kind, branch)`, `internal/store/envname.go`, branch-aware names in `internal/deploy/names.go`): `aiploy_env_create {env:"dev", branch:"feature/x"}` → `https://<project>.dev-<slug>.<domain>`, addressed as `dev-<slug>`; deployments, rollback, cancel, supersede, monitor, port refresh and blue-green stay inside the branch; two branches deploy at the same time; TTL per environment row (4 store tests, 2 API tests, 7 deploy tests, 1 MCP test). Behavior change: unknown environment name → 404 for the deployment list and for reconcile. Live: both branches ready at the same time with own URLs/contents, TTL destroyed only the expired branch.

- 2026-12-21 (live smoke tests): **New binary deployed on test-03/test-04** (state backup `/root/state-backup-pre-phaseB-20261221033559` before the upgrade; migrations v2 and v3 applied at startup with `aiploy.db.bak-1`/`bak-2`, all 27 environments intact). Verified live: B1 (URL 200 in all 50 probes during a deployment, switch 16 ms in the journal, cache container not recreated, old slot torn down), B2 (cancel → `canceled` with the URL up, back-to-back → older `superseded`, 404/409), B3 (temporary 5 s/threshold-2 drop-in: alarm with audit + `runtime_unhealthy` + webhook after 2 failed probes, no rollback in dev, preview rollback to a seeded last-good SHA), B4 (two branches ready simultaneously, TTL destroys only the expired branch), B5 (17 MCP tools on test-04; beta backup cycle with a named volume: create → marker change → restore → marker back, beta `ready`), and the full-function regression suite (88/88 on the third run). Four defects came out of the live run and are fixed in `5ecd228` and the follow-up commit: switch verification raced Caddy's certificate issuance (now retried) and resolved host names via public DNS (now dials Caddy on loopback); the slot override stripped top-level volumes (now external references, which Compose requires to load the slot project); `DestroyEnvironment` did not take the environment lock; and rollbacks did not pin preview/beta, so the reconciler superseded the monitor's rollback. Also fixed: startup recovery marks orphaned `running` deployments `failed` (`interrupted`) and restarts queued ones (previously they blocked their environment forever), and `LastGoodDeployment` breaks `finished_at` ties by rowid. The Docker network pool of test-03 (~30 environments) was exhausted twice during the smoke tests; old test environments (p2–p9 previews/betas, fulltest, fulltest2) were destroyed to free networks. The bootstrap tokens of test-03 were rotated afterwards (they had been printed in a terminal during the cleanup).
- 2026-12-21 (after the live smoke tests): **v0.2.0 published.** Commits `5ecd228`, `3e767c4` (live-smoke fixes) and `1c456eb` (README → v0.2.0) pushed; CI green (run 50753763994). The first tag push failed in the reusable CI checks: `TestBlueGreenVerifyDialUsesLoopback` raced its accept goroutine (fixed in `952f7cc`, wait with timeout instead of a non-blocking check). The tag was moved to `952f7cc` before anything was published (no release existed yet), then pushed again: Release workflow green (run 50754422116), release with 20 assets; `SHA256SUMS` verified against the downloaded assets, and the published installers are byte-identical to the tagged sources. Note: `origin/main` already carried `cfa65ac` (Phase B commits) from an earlier push, so only the fix and docs commits were new.
- 2026-12-21 (Phase C): **Hardening implemented and verified live** — plan in `docs/plan/phaseC.md`, results in `docs/plan/verifikation.md`. **Pass 1:** policy validator in Go (75 corpus cases, 0 differences against the Python reference), offline root CA core (`aiploy ca …`, CA id stays `local`, Caddyfile persisted only after a successful load), mTLS as a second factor (one-time enrollment credential, certificate bound to one token, separate enroll listener; two design reviews turned the first draft — "token enrolls a certificate" — into a real factor and found three blockers before the live run), signed releases (Minisign over a versioned manifest covering all assets, 30 drill cases), rootless Docker evaluated and decided against (ADR 0002). **Live findings fixed:** Docker 29 allocates networks from 192.168.0.0/16 once the 172.17–172.31 pools are exhausted and `firewall.sh` matched only 172.16.0.0/12 — seven of 24 networks on test-03 were unprotected; the firewall now also matches the bridge interfaces. **Pass 2:** installers (offline CA with openssl preflight, `--mtls`, `--dns-addr`, enrollment, trust store only with `--trust-system`); test-03 migrated to an offline root with Intermediate 1–4 and mTLS `required`, test-04 enrolled; `full-function.sh` 88/88. Live findings fixed: the Caddy handover ran before aiployd's first reload (old-CA leaves survived), the chain self-test probed the API host without a client certificate, `update-ca-certificates --refresh` left the old root trusted. **Pass 3:** egress allowlists and volume quotas, verified live; findings fixed: the monitor reloaded Caddy at the first port change of a pass (dead routes after a Docker restart), `firewall.sh` flushed the egress dispatch chain every ten minutes, hostname entries resolved through the wrong resolver, quota rows survived a destroy. Docker address pools pinned to 172.16.0.0/12 with live-restore. **Pass 4:** GitHub App installation tokens (mock-verified incl. a real `git clone` drill) and registry credentials + build secrets (verified live against a local authenticated registry). **Open operator steps:** signing key and first signed release, the GitHub App for the live C6 check, pushing/publishing.
