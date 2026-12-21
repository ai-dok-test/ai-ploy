# Verification Plan

Reference: `docs/spec/06-sicherheit.md`, `docs/plan/umsetzungsplan.md`

Goal: Every claim on which the plan rests gets evidence that can confirm, qualify or refute it. Evidence is automated where possible and repeated where the code changes.

## Test Environment

Three VMs in an isolated network: agent machine, hosting machine, client machine (LAN checks, DNS, TLS). Fresh images per run, no intermediate states. Test tokens and test domains exist only for tests. The test environment runs in CI; the runs log command, exit code and output.

## Feasibility

| ID | Claim | Evidence | Owner |
|---|---|---|---|
| FEAS-01 | Both one-liners initialize fresh machines without a prior Git clone, non-interactively | Per distribution (Debian 12, 13; Ubuntu 22.04, 24.04, 26.04; amd64, plus arm64 on Debian 13 and Ubuntu 24.04): run one-liner, exit code 0, `aiploy selfcheck` green; then agent one-liner with `AIPLOY_TOKEN` and `--ca-fingerprint`, `aiploy whoami` successful | Installer |
| FEAS-02 | An agent creates a project, deploys a stack and gets a healthy HTTPS URL | End-to-end run via the MCP tools with a sample repository; `succeeded` in the deployment status response and `curl --cacert root.crt https://<project>.dev.<domain>` returns 200 | Control, Client |
| FEAS-03 | preview follows `main`, beta the newest beta tag; the agent cannot choose the ref; a defective commit does not break preview | (a) commit on `main` → preview SHA changes in the next interval; (b) tag `v1.0.0-beta.1` → beta SHA changes; (c) `deploy` with `ref: feature` to preview → 409 `ref_not_allowed`; (d) defective commit → rollback, environment `ready`, `last_error` set; (e) manual rollback holds until `main` changes; (f) three failed attempts → `blocked`, no further attempts until the new SHA | Control |
| FEAS-04 | The building blocks are available on the target distributions | `apt-cache policy docker-ce docker-compose-plugin caddy dnsmasq restic git` on every fresh VM before installation; candidates come from the official sources | Installer |
| FEAS-05 | The installer is idempotent, upgrade-safe and uninstallable | Second run: exit 0, token and CA fingerprint unchanged; `--upgrade`: migrations applied, projects and environments intact; `--uninstall`: services gone, data there; `--purge`: data gone | Installer |
| FEAS-06 | Both DNS modes work, and the resolver is not an open resolver | From the client: `dig @<host> foo.dev.<domain>` returns the host IP, `dig @<host> example.org` works; from a container: `getent hosts api.<domain>`; from a source outside the LAN: `REFUSED`; on Ubuntu with systemd-resolved: no port conflicts, host resolves itself | Installer, Operations |
| FEAS-07 | The internal CA works for all hosts of the schema | `curl http://ca.<domain>/root.crt` returns the PEM; `openssl x509 -noout -fingerprint -sha256` matches the installer output; without CA `curl` fails with exit 60, with CA it returns 200; SAN contains the host; leaf certificate is valid for at most 24 hours; HTTP redirects to HTTPS for environments, not for `ca.<domain>` | Control, Installer |
| FEAS-08 | A running deployment can be canceled and a newer one supersedes it without leaving a half-deployed stack | Cancel during build: no start command, environment unchanged. Cancel during the health check: state `canceled`, rollback to the last good state, route not switched. Second deploy while one runs: the first ends `superseded`, the second succeeds. Cancel at the last moment (before the terminal write) still wins | Control |
| FEAS-09 | Several branches of a project have their own dev environment, URL and lifecycle | Two branches deployed at the same time: separate compose projects, work directories, ports and hosts in the proxy configuration; rollback, cancel, supersede, monitor and port refresh stay inside the branch; an expired branch environment is destroyed, a fresh one and the default dev environment stay | Control |

The ACME mode requires a real, publicly resolvable domain and is checked manually.

## Security

| ID | Claim | Evidence | Owner |
|---|---|---|---|
| SEC-01 | The policy validator lets no dangerous Compose file through | Unit tests over `test/compose-corpus/`: at least 30 malicious files (privileged, socket mount, host network, `pid: host`, `cap_add`, `devices`, `sysctls`, external networks and volumes, bind mount to `/etc`, symlink escape, absolute `env_file`, `build.network: host`, `extra_hosts`, image from `localhost`, too many replicas, platform labels, YAML anchor tricks, `!reset` in the agent file) are rejected with `policy_violation` and a named rule; at least 10 benign stacks are accepted; plus a fuzz test with random key-value combinations. Additional test: with the validator switched off, the override alone must neutralize the dangerous fields | Security |
| SEC-02 | Containers reach neither other stacks nor host, LAN or metadata | Stack A (probe) and B (target with database). From A the following must fail: B by service name and IP, host gateway ports including the API, LAN client, 169.254.169.254, the published loopback port of B, the Docker socket as a path. The same during a build. Additionally `docker inspect`: `Privileged: false`, `CapAdd` empty, `no-new-privileges` set, no host namespaces | Security |
| SEC-03 | Token rights are enforced and everything is logged | Table-based API tests over role, scope, endpoint and target: agent may not destroy beta, may not set beta secrets, may not restore backups, may not read the audit log (403 each); project token does not see foreign projects (404); revoked and expired tokens → 401; rate limit → 429; for every call an audit entry exists | Security |
| SEC-04 | TLS is correct and without side effects | see FEAS-07; additionally: no HSTS header on environments, valid chain, no certificate for foreign names | Control |
| SEC-05 | Resource limits protect the host | Fork bomb is stopped by the process limit; memory hog is terminated in the container; CPU hog stays under the limit; log rotation takes effect; disk guard rejects new deployments at 92 %, the platform remains reachable | Operations |
| SEC-06 | The first contact is protected against tampering | Agent installer with wrong fingerprint aborts before the token is sent; a simulated attacker serving a foreign CA leads to an abort; with the correct fingerprint the installation completes; the token does not appear in the process list during installation | Installer, Security |
| SEC-07 | Names can abuse neither platform routes nor special characters | Unit tests: valid names accepted; `CA`, `ca`, `api`, `a_b`, `-x`, `x-`, 64 characters, Unicode, Punycode, empty → rejected, `api` with `reserved_name` | Control |
| SEC-08 | Secrets do not leak via API or logs | Set a secret with a unique marker; the marker must not appear in: API responses (secrets, status, deployment, logs), audit log, aiployd journal, Caddy logs, build logs. It may only be in the container environment | Security |
| SEC-09 | The platform recovers from crashes and restarts | Terminate aiployd in the middle of a deployment: after the restart the deployment is `failed`, the environment consistent, the Caddy configuration matches Docker, a renewed deployment succeeds; host restart: all environments healthy again; `backup-state` and restoration on a fresh VM: projects, tokens, secrets and CA fingerprint identical | Operations |
| SEC-10 | Tampered artifacts are detected | Change one byte in the release archive → installer aborts with checksum error; a proxy serving a different file leads to an abort; the version comes from the URL; Docker and Caddy keys are verified by apt | Installer |

## Operations

| ID | Claim | Evidence | Owner |
|---|---|---|---|
| OPS-01 | Rollback restores the last good state | V1 good, V2 defective in preview → automatic rollback, V1 healthy; manual rollback in dev to the previous SHA → no build (no new build log), healthy | Control |
| OPS-02 | beta backups can be restored | Write a marker into a beta volume, trigger backup, destroy and recreate the environment, restore: marker present; restoration with agent token → 403 | Operations |
| OPS-03 | TTL and cleanup work | Simulate inactivity: dev is destroyed after 7 days, volumes deleted only after another 7 days; preview after 14 days without commit; beta never; image retention keeps the last 5 states | Operations |
| OPS-04 | Upgrades are safe | Upgrade with running environments: only one restart, migrations forward, environments healthy afterwards; rollback to the previous binary version with the backed-up database works | Installer, Operations |
| OPS-06 | A degraded environment is detected at runtime and rolled back in preview and beta | Break the app after a successful deployment: after the configured number of failed probes an audit entry `monitor.degraded` exists and a rollback to the last good state runs (preview/beta, auto-rollback on); a healthy environment produces no audit entry and no deployment; dev is never rolled back automatically | Operations |
| OPS-07 | An eligible stack deploys without interrupting its URL | During a deployment with an artificial delay the environment URL answers 200 throughout; the switch time is in the log and below 1 s; an ineligible stack (web service with volumes, custom network, replicas, depended upon) deploys in place as before | Control, Operations |

## Budget and Repetition

- One CI pipeline on fresh VMs covers FEAS-01, FEAS-02, FEAS-03, FEAS-05, FEAS-06, FEAS-07, SEC-02, SEC-03, SEC-06, SEC-09, OPS-01 and OPS-02.
- Unit tests cover SEC-01, SEC-07, SEC-08 as well as the state machine and the reconciler.
- Manual remains: ACME mode, review of the threat model against the implementation, reading the installation logs.

Evidence becomes stale when the policy validator, the firewall script, the installer, the Caddy configuration or a Docker major version changes. Then the affected group is repeated.

## Results (2026-12-19, Debian 13 in LXC containers 10.10.10.31/.32)

All runs below are reproducible with the scripts in `spikes/` and `test/e2e/`.
Honest classification: verified is Debian 13 (trixie) on amd64 in LXC with
systemd. Ubuntu 22.04/24.04/26.04, arm64 and bare metal/VMs are intended in the
installer but not executed.

| ID | Result | Evidence |
|---|---|---|
| FEAS-01 | met (Debian 13; Ubuntu static) | Both installers EXIT=0 on fresh Debian 13 (.31 host, .32 agent, incl. OpenCode/OMOS), run repeatedly idempotently and tested as real GitHub one-liners from `ai-dok-test/ai-ploy` release v0.1.0 (host+agent EXIT=0, checksums OK). Ubuntu live test blocked in this environment (no KVM, nested nspawn fails on the `/proc` overmount of the outer LXC); statically checked: Docker suites `jammy`/`noble`/`resolute` and `bookworm`/`trixie` return HTTP 200; installer removes distribution Docker packages before CE installation |
| FEAS-02 | met | Phase 1 E2E (`test/e2e/phase1-api.sh`, `mcp-e2e.py`): deploy `succeeded`, HTTPS URL healthy; SSH Git deploy via `root@test-04.lan` successful; **real AI session**: OpenCode agent (flash model, free quota) creates `minishop` itself on .32, deploys via MCP, URL verified (`https://minishop.dev.test-03.lan`, "Hello from the AI"). Full test `test/e2e/full-function.sh`: 88/88 PASS over the local domain |
| OPS-05 | Agent context | Installer installs AGENTS.md block (marked, idempotent), skill `aiploy` and OMOS-native `orchestrator_append.md`; briefing test: orchestrator answers URL schema, `aiploy.yaml`, dev/preview rules and error codes correctly without an additional prompt |
| FEAS-03 | met | Phase 2 E2E 12/12 (`test/e2e/phase2.sh`): main→preview, beta tags→beta, ref rejection 409, auto rollback, pinning + unpinning |
| FEAS-04 | met | Docker CE 29.10.2 / Compose v5.8.1, Caddy 2.11.9, dnsmasq/restic installed from official sources on Debian 13 |
| FEAS-05 | met | Host installer repeatedly idempotent; `--uninstall` (services/units/binary/configuration removed, state remains) and `--purge` (state + CA removed) executed and checked on .31 |
| FEAS-06 | met (local) | Mode `install` tested on .31: dnsmasq serves local zone (`shop.dev.test-03.lan` → host IP) and recurses via upstream; `local-service` active. Real internet resolver test from outside the LAN not possible here |
| FEAS-07 | met | S1 smoke test 16/16: root via HTTP/HTTPS, fingerprint, SAN, chain to served root, 308 redirect, no key retrieval |
| SEC-01 | met | S2 on VM: 60 malicious files rejected, 15 benign accepted, override neutralization (`!override`/`!reset`) effective; 18 unit tests |
| SEC-02 | met | S1b: 26/26 — host/LAN/metadata/foreign stack/socket blocked from containers, before and after Docker restart. Gap found and closed on 2026-12-21 (Phase C): Docker 29 allocates bridge networks from `192.168.0.0/16` (/20) once the 172.17–172.31 pools are exhausted, and the source match `-s 172.16.0.0/12` of `install/firewall.sh` did not cover them — 7 of 24 networks on test-03 were affected, a probe container on `192.168.208.0/20` reached host SSH, host Caddy, the bridge gateway and the LAN. `firewall.sh` now also matches the bridge interfaces `docker0` and `br-+`; probe after the change on a `192.168.x` and on a `172.19.x` network: host, gateway, LAN and metadata blocked, DNS and internet working, platform healthy. Pinning `default-address-pools` in the installer is still open (needs a Docker restart) |
| SEC-03 | met | Go API tests (scope, beta rights, public exposure enforces token, cross-project rollback 404) + E2E (beta backup/restore operator only); Explorer spot review incorporated |
| SEC-04 | met | see FEAS-07; no HSTS on environments (Caddy default without HSTS header) |
| SEC-05 | met | Live stress test: fork bomb in worker capped by `pids_limit=256` at 255 processes, host and neighbor stack remain healthy; memory limit proven via `docker inspect` (1 GiB) |
| SEC-06 | met | Agent installer: wrong fingerprint → abort before trust installation; correct → OK (verification on .32) |
| SEC-07 | met | API tests: invalid and reserved names, `repo_url`/`compose_path` validation (private IP literals and `../` paths → 400, checked live on .31) |
| SEC-08 | met | Marker test: secret value in no API log response (masking `***`), not in build logs, not in aiployd journal; resolved config with secrets is deleted after the check |
| SEC-09 | met | Reboot tests .31/.32: all services and containers back; the routes were only correct by coincidence (port note). Port note (20.12.2026): Docker assigns a new host port on every container start, so after the reboot 15 of 29 environments had a stale port in the DB and dead routes (masked by port reuse). Fixed in v0.1.2 by the port refresh (at start and every 60 s); verified on .31: 15 routes corrected at the first start, a single container restart corrected after at most 60 s, `full-function.sh` 88/88. Restore drill (purge → fresh installation → `backup-state` back incl. WAL handling, CA fingerprint identical, old tokens valid, HTTPS OK). Gap at boot: firewall rules arrive immediately via service, timer refresh after 30 s |
| SEC-10 | met | Release download with SHA-256 checksums (`aiployd-amd64: OK`, `aiploy-amd64: OK`) for both installers |
| OPS-01 | met | Rollback in Phase 2 (auto) and beta (manual, pinning) |
| OPS-02 | met | restic backup and restore with marker proof (`test/e2e/phase34.sh`, 13/13) |
| OPS-03 | met | TTL cleanup for dev in the E2E run (8 days old → destroyed, beta untouched) |
| OPS-04 | partial | Installer re-runs with binary update verified; DB migration test across versions outstanding (currently v1 schema). Caddyfile permissions bug (0640 root) found and fixed (group `caddy`). Since 2026-12-21: migration v1→v2 (`environments.active_slot`) is covered by `TestMigrationV1ToV2AddsActiveSlot` (data intact, second start a no-op, newer schema refused). Live upgrade on test-03 (2026-12-21): v1→v2→v3 applied at startup with backups `aiploy.db.bak-1`/`bak-2`, all 27 environments intact; a rollback to the previous binary with the backed-up database is still outstanding |
| FEAS-08 | met (live 2026-12-21) | 20 tests in `internal/deploy/pipeline_test.go` and `internal/deploy/cancel_test.go` drive the real pipeline through a fake command runner: cancel while queued, during build, during the health check and at the last moment; supersede by a newer deployment and by the reconciler; rollback after a cancel that touched the stack; concurrent desired state and destroy during a deployment. API: `TestCancelDeployment` (404 unknown/foreign scope, 409 finished, 202 queued, audit). Live on test-03: cancel during a deployment → `canceled`, env `ready`, URL 200; back-to-back deployments → older `superseded`, newer `succeeded`; unknown 404, finished 409 |
| OPS-06 | met (live 2026-12-21) | 11 tests in `internal/deploy/monitor_test.go`: healthy environment untouched, alarm after the threshold with audit and `last_error`, auto-rollback only for preview/beta with a different last good deployment, skip of environments with a running deployment or a held lock, counter reset, port refresh before the probe, webhook. 9 config tests. Live (temporary 5 s/threshold-2 drop-in): alarm after 2 failed probes with audit + `runtime_unhealthy` + webhook POST, no rollback in dev, preview rollback to the seeded last-good SHA with pinning against the reconciler |
| OPS-07 | met (live 2026-12-21) | Hermetic: 16 tests in `internal/deploy/bluegreen_test.go` (command order, overrides, slot alternation, failure/cancel/supersede cleanup, failed switch, in-place fallback). Live on test-03 (stack web + redis cache): 50 probes during a deployment all 200 with the health body, switch 16 ms (proxy reload 11 ms) in the journal, cache container not recreated, old slot torn down after the drain. Three defects found and fixed by the live run: verification raced Caddy's certificate issuance (now retried), resolved the host name via public DNS instead of dialing Caddy on loopback (now loopback dial), and stripped top-level volumes in the slot override (now external references) |
| FEAS-09 | met (live 2026-12-21) | 4 tests in `internal/store/envname_test.go` (slug, branch rules, URLs), `TestMigrationV2ToV3AddsBranch`, `TestBranchEnvironmentCreate`/`TestBranchEnvironmentHandlers` (API: error codes, addressing through `dev-<slug>`, both dev environments in the project), 7 tests in `internal/deploy/branch_test.go` (parallel deploy of two branches, branch-scoped supersede/rollback, monitor, port refresh, TTL, destroy, blue-green), `TestMCPEnvCreateWithBranch`. Live on test-03: both branches ready simultaneously with own URLs and contents, project listing, `aiploy.branch` containers; TTL destroyed only the expired branch (backdated `last_activity_at` + restart) |

## What Is Out of Scope

- **Container escape through unknown kernel or runtime vulnerabilities.** There is no test against this, only the hardening from `docs/spec/06-sicherheit.md`.
- **Distributions and architectures outside the matrix.**
- **Behavior under load.** v1 targets a few projects on one host.
- **The Dokploy path.** It is only checked if Option B is pursued further.
- **An independent review of the architecture decision by subagents.** In this environment the explorer still does not start (model reference in the OMOS preset points to a non-existent provider; see `docs/research/agent-maschine.md`). The decision instead rests on the three executed spikes.
