# Research: PaaS alternatives (as of 2026-12-19)

Marking: **V** = read in official docs or in source, **U** = unverified or from memory. Only what matters for the decision was checked: one-liner, Swarm/root compulsion, API and token scope, certificates for local domains.

## Comparison

| Criterion | Dokploy | Coolify | CapRover | Portainer CE | Dokku | Kamal 2 | In-house build (Compose + Caddy) |
|---|---|---|---|---|---|---|---|
| One-liner | yes, without prompts (**V**) | yes (**V**) | `docker run` (**V**) | `docker run` (**U**) | bootstrap script (**V**) | no, Ruby gem + SSH (**U**) | own installer |
| Swarm/K8s required | Swarm (**V**) | no (**U**) | no (**U**) | no (**U**) | no (**U**) | no (**U**) | no |
| Project → environment model | yes (**V**) | yes (**U**) | no, apps (**U**) | environments = Docker endpoints (**U**) | no (**U**) | no | yes, freely definable |
| API | REST + `x-api-key` (**V**) | REST + Sanctum (**V**) | REST, token (**U**) | REST + JWT (**U**) | none, SSH/CLI (**U**) | none, SSH (**U**) | own REST API |
| Token limitable to dev/preview | user rights, granularity open (**U**) | `abilities` default `['*']` (**V**) | no (**U**) | CE: roles, no stack level (**U**) | no | no | yes, by design |
| Local CA / own certificates | only ACME resolver (**V**) | Let's Encrypt (**U**) | Let's Encrypt (**U**) | no (**U**) | Let's Encrypt, own certificates possible (**U**) | Let's Encrypt (**U**) | Caddy `tls internal` (**V**) |
| Isolation between stacks | opt-in (**V**) | unclear (**U**) | unclear (**U**) | no (**U**) | no (**U**) | no (**U**) | per compose project |

## Individual assessment

**Coolify** — `curl -fsSL https://cdn.coollabs.io/coolify/install.sh | bash` (**V**, README). API tokens are Sanctum tokens with `abilities`, default `['*']` on creation, bound to a team (**V**, `app/Models/User.php`). A read-only flag was not found in the token model. Heavy stack (Laravel, PostgreSQL, Redis, Soketi, Traefik), no local CA. For the intent: suitable without agent scoping, unsuitable for local domains.

**CapRover** — starts as a single container with mounted Docker socket: `docker run -p 80:80 -p 443:443 -p 3000:3000 -v /var/run/docker.sock:/var/run/docker.sock -v /captain:/captain caprover/caprover` (**V**, `caprover-cli`). No environment model, no token restriction, no local CA. For the intent: unsuitable.

**Portainer CE** — runs as a container with Docker socket. Roles (admin, standard) and teams, but no per-stack permissions in the community edition; the business edition is commercial. For the intent: unsuitable.

**Dokku** — `wget -NP . https://dokku.com/install/v0.38.31/bootstrap.sh && sudo DOKKU_TAG=v0.38.31 bash bootstrap.sh`, unattended installation documented (**V**, README). Operation via SSH and CLI, no API, no environment model. Agents would need SSH access to the host. For the intent: unsuitable.

**Kamal 2** — deploys directly via SSH to hosts with Docker, no central service, no API. For the intent: unsuitable.

**In-house build** — Compose v2 as engine, Caddy as reverse proxy with internal CA, own control. All requirements from the intent are satisfiable by design; for that, deployment, logs, status, health checks, rollback, secrets, backups and cleanup must be built in-house.

## Conclusion

None of the existing platforms meets the two core requirements together: an API reliable and tightly scoped for agents, and HTTPS with an own CA for purely local domains. The decision lies between Dokploy with an own API layer and the in-house build; all other candidates drop out.
