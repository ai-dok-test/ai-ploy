# Implementation Plan

Reference: `docs/intent/ai-ploy.md`, `docs/adr/0001-plattform-basis.md`, `docs/spec/*.md`

Order by risk: the riskiest assumptions are tested first, not the most convenient features built.

**Status 2026-12-19: Phases 0–4 built and verified in LXC containers (Debian 13), Phase 5 (completion) essentially reached.** Evidence and open items: `docs/plan/phase1-fortschritt.md` and `docs/plan/verifikation.md`. The Ubuntu/arm64 matrix and an ACME counter-test with a real domain are still outstanding.

**Implemented 22.–23.12.2026:** Phase D — dashboard, production, settings and attached hosts (live verified; open: the spike S-D1 and the release decision) (`docs/plan/phaseD.md`, intent `docs/intent/dashboard.md`). The ACME part is taken up again there as a switch in the dashboard; the Ubuntu/arm64 matrix (A3) stays deferred.

## Phase 0 — Spikes and Foundation

No product code. Goal: make the decision from ADR 0001 robust and lay the test foundation.

| Spike | Question | Result |
|---|---|---|
| S1 | Caddy `tls internal` plus Admin API plus Compose stack yields a reachable HTTPS URL on a fresh Debian 13 VM | URL reachable, CA downloadable, configuration replaced at runtime via the API |
| S1b | The container network rules (`DOCKER-USER`, `INPUT`) take effect on the installed Docker version | Container reaches neither host API nor LAN nor a second stack network; the rules survive a Docker restart |
| S2 | The policy validator rejects a corpus of malicious Compose files completely, and the override neutralizes dangerous fields even without the validator | at least 30 malicious files rejected, 10 benign stacks accepted; with the validator switched off a dangerous stack remains ineffective |
| S3 | Rootless Docker with Caddy on the host | Decision with measured effort and benefit (optional) |
| S4 | Only if Option B is pursued further: control Dokploy via API, local certificate, isolation, logs | Comparison to S1 with numbers |

Additionally: repository scaffolding (Go module, lint, migrations), release pipeline with artifacts and checksums, test environment with three VMs (agent, host, client) in an isolated network.

**Exit:** S1 and S2 green; ADR confirmed or adjusted; test environment running in CI.

## Phase 1 — The Thinnest Usable Path

An agent creates a project, deploys to dev and gets a healthy HTTPS URL.

- **Control:** SQLite store with migrations; token authentication; projects with deploy key; environment `dev`; deployment pipeline (fetch, validation, override, build, start, health check); Caddy configuration from the actual state; endpoints for status and logs; minimal audit log.
- **Client:** `aiploy mcp` with `project_create`, `project_verify`, `env_deploy`, `deployment_status`, `env_logs`, `whoami`; configuration file; CA handling.
- **Installer:** `install-host.sh` (Docker, Caddy, aiployd, token, self-test) and `install-agent.sh` (OpenCode, Bun, OMOS, client, CA, MCP entry).
- **Docs:** quick start.

**Exit:** On a fresh Debian 13 VM and a fresh Ubuntu 24.04 VM the two one-liners install; an agent creates a project, deploys a Compose stack to dev and receives an HTTPS URL under which the app runs healthy; status and logs are readable.

## Phase 2 — Channels and Reconciliation

- Environments `preview` and `beta`; reconciler with polling; tag pattern for beta; pin and automatic rollback; drift display; `reconcile` endpoint.
- Rollback endpoint and retention of the last five image states.

**Exit:** A commit on `main` appears in preview, a beta tag in beta, in each case at the latest in the next interval and immediately after a trigger. A faulty commit leaves preview at the last good state and reports the error. The agent cannot choose the ref in preview and beta.

## Phase 3 — Hardening

- Complete policy validator against the corpus; `!reset` in the override; network isolation and firewall unit; resource limits, quotas, disk guard.
- Secrets: encryption, env file, no return.
- Reserved names; project scopes for tokens; rate limits; soft delete with volume retention; access protection `token`; complete audit log.

**Exit:** SEC-01 to SEC-08 green (see `docs/plan/verifikation.md`).

## Phase 4 — Operations

- TTL and cleanup (images, build cache, logs, retained volumes).
- Backups of the beta volumes with restic, restoration.
- DNS modes `install` and `external` including systemd-resolved; TLS modes `internal` and `acme`; exposure `lan` and `public`.
- `aiploy doctor`, `--upgrade`, `--uninstall`, `aiploy backup-state`.

**Exit:** FEAS-05, FEAS-06, FEAS-07, OPS-01 to OPS-04 green.

## Phase 5 — Completion

- Complete test matrix on Debian 12/13 and Ubuntu 22.04/24.04/26.04.
- Reconciliation of the threat model with the implementation.
- Runbook: backup and restoration, token rotation, CA rotation, incident response.
- Release v0.1.0 with checksums and README.

**Exit:** All evidence from `docs/plan/verifikation.md` is available; the known residual risks are documented.

## Dependencies

```
S1 ──▶ Phase 1 ──▶ Phase 2 ──┐
S2 ──▶ Phase 3 ──────────────┼──▶ Phase 5
            Phase 4 ──────────┘
```

Phase 3 and Phase 4 can partly be worked on in parallel as soon as Phase 1 is in place. Within a phase, four tracks with separate write areas make sense: control, client, installer, tests.

## What Must Be Decided Before Phase 1

- Name of the GitHub account or organization for releases (appears in the one-liners).
- Provider and preset for the agent machine (`--preset`).
- Whether arm64 needs to be supported (changes the release artifacts and the test matrix).
- How the backup passphrase is managed.

## Not in v1

production, dashboard for humans, multiple users, webhooks, cluster and scaling, backups for dev and preview, private container registries, blue-green deployments.
