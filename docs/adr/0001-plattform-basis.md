# ADR 0001: Platform basis — custom build on Docker Compose and Caddy

- Status: confirmed by the phase-0 spikes S1, S1b, and S2 (2026-12-19, Debian 13, two LXC containers)
- Results and corrections from the spikes: `docs/plan/phase0.md`
- Reference: `docs/intent/ai-ploy.md`, `docs/research/*.md`

## Context

The intent requires a platform that agents operate fully via API, with HTTPS via an own CA for purely local domains, with environments as docker-compose stacks, with isolation between stacks, and with reconciliation from Git refs. Production is not part of v1 and comes later on its own server. The agent machine is separated from the hosting host, so the API is the only boundary.

## Criteria

1. The agent API is a stable contract with clear errors, naming rules, quotas, and permissions.
2. HTTPS with an own CA works without public reachability.
3. Compose files behave as agents write them.
4. Isolation between stacks and resource limits apply as the default.
5. Reconciliation from `main` and tags without webhooks.
6. Small footprint, installable via one-liner on fresh Debian/Ubuntu.
7. Later separation of production without reworking the API.

## Options

**A. Dokploy alone.** Agents receive a Dokploy user with an API key and work directly on the Dokploy API.

**B. Dokploy plus own API layer.** An own control plane accepts the agent API, enforces rules, and drives Dokploy as an engine in the background.

**C. Custom build, thin.** Docker Compose v2 as engine, Caddy as reverse proxy with internal CA, an own control plane (API, reconciler, deployments, secrets, backups, cleanup), optionally a local DNS service. Everything else comes from existing open-source building blocks.

## Assessment

| Criterion | A: Dokploy | B: Dokploy + layer | C: Custom build |
|---|---|---|---|
| 1. Agent API | Dokploy model, key = user | own layer, but over a foreign data model | own contract |
| 2. Local CA | only via ACME resolver or default certificate | same detour, plus own CA route | Caddy `tls internal`, built in |
| 3. Compose semantics | Swarm: `build`, `depends_on`, `restart`, `container_name` missing or ignored | like A | Compose v2 as expected |
| 4. Isolation and limits | opt-in (`isolatedDeployment`), limits via Swarm | like A, the layer would have to set defaults | by construction |
| 5. Reconciliation | missing, must be built | missing, must be built | part of the control plane |
| 6. Footprint | Swarm, PostgreSQL, Redis, Dokploy, Traefik | like A plus layer | Docker, Caddy, one binary, optionally dnsmasq |
| 7. Later production separation | second Dokploy server | like A | second hosting host, same API |

## Decision

**Option C.** The agent API is built in any case; with C it is the control plane itself, with B a translation layer over a foreign model with its own version binding. Add to that three points that run on unverified paths with B: Swarm semantics for Compose files, a local CA via a Traefik ACME resolver, and isolation as the default instead of opt-in.

**Fallback option B**, if in phase 0 one of the following points occurs:

- The Compose policy validator (spike S2) cannot be made watertight.
- The effort for deployment, logs, status, and rollback turns out significantly higher than expected.
- The operator after all wants a human interface with ready-made backups and templates.

The agent API remains the same in both cases; the engine behind it is interchangeable.

## Consequences

- To build: control plane (`aiployd`), agent client (MCP server, optional CLI), two installers, Compose policy validator, reconciler, backup and cleanup, tests.
- Technology: Go for control plane and client (one binary, no runtime dependency), SQLite for state, Caddy as a systemd service on the host, Docker rootful in v1 with strict container requirements.
- Rootless Docker is a hardening option for later (spike S3), not for v1.
- Security-critical are the policy validator, the network boundaries, and the token permissions. These three parts get their own test suites (see `docs/plan/verifikation.md`).

## Open points

- S1: Caddy `tls internal` plus admin API plus Compose stack yields a reachable HTTPS URL on a fresh Debian 13 VM.
- S2: The policy validator rejects a corpus of malicious Compose files completely.
- S3: Rootless Docker with Caddy on the host is feasible and what is the benefit?
- S4: Only if B is pursued further: drive Dokploy via API, local certificate, isolation, logs.
