# Research: Dokploy as a basis (as of 2026-12-19)

Source situation: install script and server source were read directly (GitHub `Dokploy/dokploy`, branch `canary`), the API docs at docs.dokploy.com. Marking: **V** = read in official docs or in source, **U** = unverified or only from third-party sources.

## Project status

- One-liner per README: `curl -sSL https://dokploy.com/install.sh | bash` (**V**, https://github.com/Dokploy/dokploy/blob/canary/README.md).
- License, release cadence 2026 and security advisories were **not** checked in this round (**U**).

## Installation

- Script: https://dokploy.com/install.sh, 853 lines of POSIX sh, runs as `curl … | sh` (**V**).
- No interactive `read` prompts found; the script runs through without questions (**V**).
- Requires free ports 80, 443 and 3000 and otherwise aborts with an error message (**V**, lines ~447–457).
- **Enforces Docker Swarm**: `docker swarm leave --force`, then `docker swarm init --advertise-addr …`; can be influenced via `DOCKER_SWARM_INIT_ARGS` and `ENDPOINT_MODE=dnsrr` (**V**, lines ~494–590).
- Creates the overlay network `dokploy-network` (attachable) (**V**, line ~601).
- Starts PostgreSQL 16 as a Swarm service with Docker secret, the Dokploy service (published port 3000) and Traefik v3.8.0 as a container with `/etc/dokploy/traefik/traefik.yml` and `dynamic/` (**V**, lines ~618–722).
- A systemd timer unit restarts Traefik if Docker did not start it at boot (**V**, lines ~382–417).
- The script does not contain an explicit list of supported Debian/Ubuntu versions; it follows the distribution codename. A comment refers to Ubuntu 26.04 with Docker 29.x (**V**).

## Architecture

- Model: project → environment → service (application, compose, databases). Environments can be created and deleted via API (`environment.create`, `environment.remove`) (**V**, UI code `advanced-environment-selector.tsx`).
- Compose stacks are rolled out as Swarm stacks (`docker stack deploy --with-registry-auth`) (**V**, test file `build-compose-command.test.ts`). Thus Swarm semantics apply: no `build:`, no `depends_on` health conditions, no `container_name`, `restart` is ignored.
- Networks: by default Dokploy attaches every service to the shared `dokploy-network`. With `isolatedDeployment: true` (default `false`) the stack gets its own network (`suffix` or `appName`) (**V**, `packages/server/src/utils/docker/domain.ts`, `packages/server/src/db/schema/compose.ts`).
- Certificates per domain: `certificateType` is `letsencrypt | none | custom`; `custom` requires a `customCertResolver` (**V**, `handle-domain.tsx`, `db/validations/domain.ts`). Traefik only knows ACME as certificate resolver; a "custom" resolver is therefore an ACME resolver, e.g. against an internal ACME authority. That is a workaround, not native support for an own local CA.
- Traefik environment is editable in the UI; as an example `TRAEFIK_CERTIFICATESRESOLVERS_LETSENCRYPT_ACME_*` including DNS challenge provider is included (**V**, `edit-traefik-env.tsx`).
- Domains support middlewares (`middlewares` array), per UI schema among others for basic auth (**V**, schema; concrete middleware types **U**).

## API and authentication

- REST endpoints under `https://<domain>/api/<router>.<procedure>`, authentication via the `x-api-key` header (**V**, https://docs.dokploy.com/docs/api).
- The docs name `project.all` as an example. The scope of the remaining procedures (create compose, deploy, logs, status) was not fully checked (**U**).
- API keys are bound to a user: `validateRequest` in `packages/server/src/lib/auth.ts` checks the key via the better-auth plugin `@better-auth/api-key`, loads the key record together with the user, rejects disabled users and builds a session from it with `userId`, `apiKeyId` and `ownerId` (**V**, lines ~1016–1114).
- There is a permission system per user. In the UI appear among others `service.read`, `domain.read`, `deployment.read`, `backup.read`, `volumeBackup.read`, `environment.create`, `environment.delete`, `member.create` (**V**, `overview.tsx`, `users.tsx`, `advanced-environment-selector.tsx`).
- **Not proven**: whether permissions refer to individual environment instances (e.g. "may not deploy to `production`") and whether API key requests pass through the same permissions as sessions (**U**). The definition was not found server-side.
- The docs describe that administrators must first grant users API access (**V**).

## Alignment with the intent (v1)

| Requirement | Status | Evidence |
|---|---|---|
| Create projects and environments via API | met | `project.*`, `environment.create` (UI) |
| Deploy compose stack | met, but as Swarm stack | `docker stack deploy` |
| Status and logs via API | probably met, scope unchecked | **U** |
| HTTPS with own local CA | not native; only via ACME resolver or default certificate | `certificateType` |
| Reconciliation of `main` and tags without webhooks | not present, would have to be built | **U** (auto-deploy is webhook-based, from memory) |
| Network isolation between stacks | only by opt-in (`isolatedDeployment`) | `domain.ts` |
| Resource limits per stack | via Swarm `deploy.resources`, defaults would have to be set by a gateway | **U** |
| Access protection for URLs | via middlewares | schema |
| Reserved names, TTL, soft delete | not present | – |
| Volume backups | present (`volumeBackup.read`) | UI |
| Health check, rollback | present, details unchecked | **U** |
| Agents without access to production | conceivable via user rights, granularity unclear | **U** |

## What is missing for agent operation

1. An own CA for local domains without public reachability.
2. A reconciler that polls `main` and beta tags and triggers deployments.
3. A stable, agent-friendly API layer with fixed error messages, naming rules and quotas.
4. Isolation and resource limits by default instead of opt-in.
5. An installer that initializes the agent machine and the hosting host together.

## Operational risks

- Swarm is mandatory; thus compose rules unfamiliar to agents apply, and many compose keys are ignored or rejected.
- Additional services (PostgreSQL, Redis, Dokploy, Traefik) increase memory demand, attack surface and update effort.
- The behavior of the own API layer depends on Dokploy versions.
