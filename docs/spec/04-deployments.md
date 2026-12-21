# Specification 04: Deployments

Reference: `docs/spec/01-systemarchitektur.md`, `docs/spec/03-datenmodell-und-zustande.md`

## Contract between Repository and Platform

The project repository contains:

- `compose.yaml` (or the path from `compose_path`) with all services of the environment.
- `aiploy.yaml` in the root directory with the details the platform cannot derive from the compose file.
- Dockerfiles for services with `build:`.

`aiploy.yaml`:

```yaml
version: 1
service: web              # Service that accepts HTTP traffic
port: 8080                # Container port of this service
health:
  path: /healthz          # Default: /
  interval: 5s
  timeout: 3s
  retries: 12
  start_period: 20s
beta_tag_pattern: "v*-beta.*"   # optional, default as shown
environments:             # optional overrides per environment
  beta:
    health:
      start_period: 60s
```

Rules: `service` must exist in the resolved compose file, `port` is between 1 and 65535, `path` starts with `/`. If the file is missing or invalid, the deployment ends with `invalid_manifest`.

## Flow of a Deployment

1. **Fetch.** In the environment's checkout directory, `git fetch` with the project's deploy key, checkout of the ref, record SHA. Before every deployment the checkout is brought to the state of the ref; changes by the agent on the host are not intended.
2. **Resolve.** `docker compose -f <compose> config --format json` with the environment's env file. The result is the truth about services, images, volumes, networks and keys — YAML anchors, `extends`, `include` and interpolation are already resolved in it.
3. **Check.** The policy validator runs against the resolved result (rules below). On violation: abort with `policy_violation` and a list of service, rule and value.
4. **Generate override.** See below.
5. **Build.** `docker compose … build --progress=plain`; the log goes to `/var/lib/aiploy/logs/<deployment>.build.log`. Failure → `build_failed` with the last 50 lines. A rollback builds nothing (it uses the stored image references).
6. **Start.** `docker compose … up -d --no-build --remove-orphans`; a rollback starts the stack with `--no-build --remove-orphans --force-recreate`. Failure → `start_failed`.
7. **Read port.** `docker compose … port <service> <port>` returns the published loopback port.
8. **Health check.** HTTP probes against `http://127.0.0.1:<port><health.path>` with `Host: <environment-host>`. Status below 400 counts as healthy. Start after `start_period`, then `retries` attempts at `interval`, at most 5 minutes total.
9. **Finish.** On success: environment `ready`, reload Caddy configuration, return URL. On failure: `health_check_failed` with number of attempts, last status, truncated response body and the last 50 runtime log lines.

Abort points: the pipeline checks before every phase (fetch, resolve, build, start), before every health check attempt and before the success whether the deployment was canceled (`POST /deployments/{id}/cancel`) or superseded by a newer job. The state written by the canceller is kept, `finished_at` is set, the environment goes back to the state before the deployment (only the columns of the pipeline: `state`, deployment ids, `port`, `web_service`, last error — a desired state written by a newer job in the meantime and a destroyed environment win) and no attempt is counted. The build and the health check stop immediately; the start is never interrupted — a cancel is honored right after the command returns, so that no half-started stack is left behind. A canceled deployment that had already started the stack queues a rollback to the last good state; a superseded deployment does not, the newer job replaces the stack. A deployment that was canceled while the health check was running keeps the environment of the last good stack: the port of the unverified stack is not stored and the proxy is not reloaded onto it.

## Runtime Monitoring

The health check of the pipeline checks a deployment while it starts. After the deployment, aiployd probes the running application of every `ready` environment in a fixed interval (`monitor_interval_sec`, default 30 s).

The probe is the same as in the flow above: HTTP against the published port with `Host: <environment-host>`, the path from `health.path` of the manifest; a status below 400 counts as healthy. Environments with a queued or running deployment are not probed.

The number of consecutive failures is counted per environment. When it reaches `monitor_fail_threshold` (default 3), the environment raises an alarm: an audit entry `monitor.degraded` (status 503), `last_error_code` `runtime_unhealthy` with a short message (the state stays `ready`) and a POST to `monitor_webhook_url` (`event: env.degraded`). A healthy probe resets the counter.

In `preview` and `beta` the alarm additionally starts a rollback to the last good deployment (`source=rollback`, `triggered_by=monitor`, audit entry `monitor.rollback`) — only if the automatic rollback is enabled (`monitor_auto_rollback`, default true) and the last good deployment differs from the current one. `dev` is never rolled back automatically.

## Policy Validator

The validator checks the resolved compose result. It is the most important security boundary between agent and host: a compose file requesting `privileged` or a socket mount would otherwise grant root access to the host.

| Rule | Decision | Reason |
|---|---|---|
| `privileged: true` | reject | root on the host |
| `network_mode` (any value) | reject | `host` bypasses isolation, `container:`/`service:` is unnecessary |
| `pid`, `ipc`, `userns_mode`, `cgroup` with value `host` | reject | escape from the container |
| `devices`, `device_cgroup_rules`, `volumes_from` | reject | access to host devices and foreign containers |
| `cap_add` (any value) | reject | additional Linux capabilities |
| `security_opt` (any value) | reject | could disable seccomp or AppArmor |
| `sysctls`, `extra_hosts`, `links` | reject | kernel and naming manipulation |
| `ulimits` other than `nofile` | reject | otherwise process limits can be bypassed |
| `ports` | reject | the platform publishes exactly one port |
| `oom_kill_disable`, `oom_score_adj`, `mem_swappiness` | reject | protection of the host against memory exhaustion |
| Volumes of type `bind` | relative only, within the checkout after resolution | no access to host paths |
| Volumes with `external: true` or `driver_opts` | reject | access to foreign stacks or host devices |
| Networks with `external: true`, `driver_opts`, custom `subnet` | reject | connection to foreign stacks, predictable addresses |
| `build.network: host`, `build.extra_hosts` | reject | host access during the build |
| `build.context` outside the repository | reject | no access to host paths |
| `env_file`, `configs` outside the repository | reject | no access to host files |
| Image from `localhost`, `127.0.0.1`, `host.docker.internal` or a private IP | reject | no access to host services |
| Labels with prefix `aiploy.` or `com.docker.compose.` | reject | belong to the platform |
| `deploy.replicas` above 3 per service, above 6 per stack | reject | resource limit |
| `deploy.placement`, `deploy.mode: global` | reject | single-host operation |
| `shm_size` above 256 MB | reject | resource limit |
| more than 10 services, compose file above 1 MB | reject | resource limit |
| `expose`, `depends_on`, `healthcheck`, `command`, `entrypoint`, `environment`, `read_only`, `user`, `working_dir`, `init`, `tmpfs`, `cap_drop` | allow | harmless |

In addition to validation, the override hard-resets dangerous fields: `privileged`, `network_mode`, `sysctls` via `!reset null`, `devices`, `cap_add`, `extra_hosts` via `!reset []`, the fields with valid replacement values (`ports`, `security_opt`) via `!override`. The validator is the first line of defense, the override the second. (Finding from spike S2: `!reset` with a value deletes the key instead of replacing it; `!override` replaces lists instead of merging them.)

In addition to the resolved result, the validator scans the agent's raw files (including files pulled in via `include`/`extends`) for keys that `docker compose config` discards: `env_file` outside the repository and `mem_swappiness`. Compose v5 drops both from the output but still reads `env_file` from disk at runtime — without the raw scan this would be a gap.

The validator runs with a time limit (30 seconds) and without network access. Violations are reported in plain text so the agent can fix the file itself.

## Override

The platform generates a second compose file per deployment that the agent never sees:

```yaml
name: aiploy-shop-preview
services:
  web:
    image: aiploy-shop-preview-web:9c1e2ab
    ports: ["127.0.0.1::8080"]
    labels:
      aiploy.project: shop
      aiploy.env: preview
      aiploy.deployment: dep_7f3
    restart: unless-stopped
    security_opt: ["no-new-privileges:true"]
    cap_drop: ["NET_RAW"]
    mem_limit: 1g
    cpus: 1.0
    pids_limit: 256
    logging: { driver: json-file, options: { max-size: "10m", max-file: "3" } }
    dns: ["10.0.0.10"]
    environment:
      AIPLOY_PROJECT: shop
      AIPLOY_ENV: preview
      AIPLOY_URL: https://shop.prev.example.com
      AIPLOY_COMMIT: 9c1e2ab
      AIPLOY_DEPLOYMENT_ID: dep_7f3
  db:
    image: postgres@sha256:…
    restart: unless-stopped
    security_opt: ["no-new-privileges:true"]
    cap_drop: ["NET_RAW"]
    mem_limit: 1g
    cpus: 1.0
    pids_limit: 256
    logging: { driver: json-file, options: { max-size: "10m", max-file: "3" } }
    dns: ["10.0.0.10"]
```

Rules:

- **Image references.** Services with `build:` receive `image: aiploy-<project>-<env>-<service>:<sha>`. Services without `build:` are resolved to their digest on the first deployment and pinned; the reference is stored. This way a rollback needs no build and no re-pull.
- **Resource limits.** Per service: `mem_limit` = minimum of the agent's request (`deploy.resources.limits.memory`) and 4 GB, default 1 GB; `cpus` = minimum of request and 4, default 1; `pids_limit` default 256, at most 1024. The sum per stack must not exceed 6 GB and 4 CPUs, otherwise `policy_violation`.
- **Security.** `no-new-privileges`, `cap_drop: [NET_RAW]`, plus the Docker default profiles for seccomp and AppArmor.
- **Logging.** `json-file` with 10 MB × 3 files per container.
- **DNS.** The platform's resolver (host IP if dnsmasq is installed, otherwise the external DNS server), so apps can resolve local domains.
- **Ports.** Only the web service, only on `127.0.0.1`, random host port.

## Secrets

Secrets are provided as env file `/var/lib/aiploy/work/<project>/<env>/.aiploy.env` (mode 0600) and passed to compose with `--env-file`. The agent references them in its compose file with `${NAME}`:

```yaml
services:
  db:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
  web:
    build: .
    environment:
      DATABASE_URL: postgres://app:${POSTGRES_PASSWORD}@db:5432/app
```

After `up`, the file is deleted. The values remain in the container configuration and are visible to anyone with Docker socket access — on the host that is only root and aiployd.

Platform secrets are available in v1 only at runtime, not in the build. Secrets in `build.args` are an agent error; the platform warns when a `build.args` key matches the name of a secret.

## Network

- Each environment has its own compose network `aiploy-<project>-<env>_default`. There is no shared network between environments.
- The web service is published on `127.0.0.1`; Caddy forwards to it. Other services are not reachable from outside.
- **Host firewall** (set by the installer, in `DOCKER-USER` and `INPUT`):
  - Containers may not reach the host (drop `INPUT` from Docker subnets), except DNS on port 53 to the platform's resolver.
  - Containers may not reach the LAN (`DOCKER-USER`: drop destination 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16).
  - Containers may not reach other Docker networks.
  - Internet access remains allowed so apps can use external services.
- IPv6 is disabled for Docker as long as no dedicated rules exist for it.

## Rollback

Every successful deployment stores its image references. A rollback creates a new deployment with `source=rollback`:

- Override with the stored references and `pull_policy: never`.
- `docker compose up -d --no-build --remove-orphans --force-recreate` without a build.
- Health check as usual.

The last 5 successful image states per service and environment are kept. In `preview` and `beta`, a failed deployment automatically triggers a rollback; in `dev`, the agent decides.

## Logs

- **Build:** file per deployment, 30 days or the last 50 deployments per environment.
- **Runtime:** `docker compose logs --no-color --timestamps --tail N [service]`, default 200 lines, at most 5000.
- The API truncates long output and reports `truncated: true`.

## Backups of beta Volumes

- Schedule: daily at 03:00, additionally manual by `operator`.
- Per named volume of the beta environment: `docker run --rm -v <volume>:/data:ro <alpine> tar -czf - -C /data .` piped into `restic backup --stdin`.
- Repository: local `/var/lib/aiploy/backups`, optionally S3 or SFTP; passphrase from the installer.
- Retention: 7 daily and 4 weekly snapshots.
- Restore: environment `restoring`, stop stack, extract snapshot into the volume, start stack, health check. Only `operator`.

## Known Limitations in v1

- No blue-green: a deployment replaces the containers in place, with a brief interruption.
- No build secrets from the platform.
- No automatic restart on runtime health check crash; `restart: unless-stopped` and the reconciler cover the most common cases.
- Private container registries with credentials are not supported.
