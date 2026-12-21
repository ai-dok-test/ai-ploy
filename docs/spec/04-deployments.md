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
egress:                   # optional (phase C3): outgoing traffic of the whole stack
  allow:
    - "1.1.1.1/32"        # IPv4 CIDR or bare IP, any port
    - "10.20.0.0/16:5432" # CIDR restricted to TCP 5432
    - "github.com"        # fully qualified hostname, any port
    - "api.example.com:443"
volumes:                  # optional (phase C4): size quotas for named volumes
  db:
    size: 1G              # per compose volume key; plain bytes need quoting
```

Rules: `service` must exist in the resolved compose file, `port` is between 1 and 65535, `path` starts with `/`. If the file is missing or invalid, the deployment ends with `invalid_manifest`.

**`egress.allow`** (absent or empty = unchanged behavior: internet allowed, host/LAN/metadata blocked by the platform firewall). Entries are an IPv4 CIDR or bare IP (any port) or a fully qualified hostname (at least one dot) with an optional TCP port; IPv6, URLs, port 0 or 65536 and duplicates are rejected with `invalid_egress_rule`.

**Protected ranges.** An entry whose network overlaps `10.0.0.0/8`, `100.64.0.0/10`, `172.16.0.0/12`, `192.168.0.0/16` or `169.254.0.0/16` (the list the platform firewall carries in `LAN_NETS`) is rejected with `egress_rule_protected`, naming entry and range: `AIPLOY-ENV` is evaluated before `AIPLOY-FWD` and before Docker's isolation, so an `ACCEPT` there would re-open the LAN, the cloud metadata endpoint and foreign stacks. CIDRs and bare IPs are checked at deploy time; for hostnames the **resolved addresses** are checked at every reconciliation and dropped from the set with a log line. IPv4-mapped IPv6 forms are decided by their masked network: `::ffff:0:0/80` is rejected as IPv6, `::ffff:10.0.0.0/104` as a protected range, `::ffff:203.0.113.0/120` becomes `203.0.113.0/24`. Platform-side opt-in `egress_allow_private: true` (env `AIPLOY_EGRESS_ALLOW_PRIVATE`) accepts such entries; the first use per environment and entry is audited (`egress.private_allowed`).

**Error codes:** `invalid_egress_rule` and `egress_rule_protected` fail the deployment before the build; `egress_unavailable` is reserved for tooling (iptables or ipset missing).

**Timing.** The rules follow the **incoming deployment already before the health check**: they are applied right after the `up` commands, computed from the deployment's SHA, so the first deployment of an allowlisted stack is not unfiltered while it serves. In a blue-green deployment the pre-health reconcile applies the **union** of the incoming and the current allowlist, so the serving slot is never narrowed before the switch; when the deployment fails, the slot teardown restores the last good deployment's rules immediately (residual window: a failure **after** the route switch, where both slots keep running by design — extra entries of the failed version linger for at most one interval). After the success the reconcile runs again, after the teardown of the old slot. The loop reconciles the commit whose `up` last started (remembered per environment, in memory), so a failed in-place deployment keeps the rules of the stack that actually runs; after a restart the last good deployment applies. If the manifest cannot be read (git error, corrupted file, no current deployment), the installed rules stay in place and their ipset members are refreshed on every pass — the allowlist is never silently dropped and never degrades by timeout; an audit row `egress.rules_unknown` (503, at most one per environment and ten minutes) is written. When the opt-in `egress_allow_private` is turned off and the current manifest contains a protected entry, the rules of that environment are removed and audited (`egress.rules_protected`, 403): the stack runs under the platform default until a deployment with a compliant allowlist succeeds.

**Kill switch.** `AIPLOY_EGRESS=false` turns the enforcement off and **removes the environment rules** (chains, jumps, sets) on the next reconciliation, once — the platform default applies afterwards. Deployments skip the egress validation while it is set.

Limitations: DNS tunneling through the platform resolver remains possible, the build phase is not filtered, hostname entries follow DNS (CDN answers can differ between resolves — use CIDR entries for such destinations), port entries are TCP only.

**`volumes.<key>.size`** (absent = platform default `volume_default_quota`, 0/empty = unlimited). A manifest quota may only lower the platform default: the effective quota is the smaller of the manifest value and `volume_default_quota` when the default is set. Before every build and every `volume_check_interval_sec` (default 300) the platform measures the named volumes of the environment (base stack and both slots, allocated disk usage via `du -sB1`). A volume over its quota fails the deployment with `volume_quota_exceeded` before the stack is touched; the loop marks the environment (`last_error`), writes the audit entry `volume.quota_exceeded`, calls the monitor webhook and, with `volume_quota_action: stop`, stops the stack with the same compose arguments as a destroy (base project and both slots; it is not restarted automatically). Back under the quota the error is cleared (`volume.quota_ok`). The measurement is not a filesystem cap: a volume can exceed its quota by what it writes between two checks, and compressed or sparse files count less than their apparent size.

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

Abort points: the pipeline checks before every phase (fetch, resolve, build, start), before every health check attempt and before the success whether the deployment was canceled (`POST /deployments/{id}/cancel`) or superseded by a newer job. The state written by the canceller is kept, `finished_at` is set, the environment goes back to the state before the deployment (only the columns of the pipeline: `state`, deployment ids, `port`, `web_service`, `active_slot`, last error — a desired state written by a newer job in the meantime and a destroyed environment win) and no attempt is counted. The build and the health check stop immediately; the start is never interrupted — a cancel is honored right after the command returns, so that no half-started stack is left behind. A canceled deployment that had already started the stack queues a rollback to the last good state; a superseded deployment does not, the newer job replaces the stack. A deployment that was canceled while the health check was running keeps the environment of the last good stack: the port of the unverified stack is not stored and the proxy is not reloaded onto it.

## Blue-Green Deployment

The web service of an environment runs in one of two slots. A new version
starts in the slot that does not serve the traffic yet, is checked there, the
route is switched and the old slot is removed afterwards. The URL stays
reachable during the whole deployment; the duration of the switch is in the
log of the deployment.

A deployment runs blue-green only when all of the following hold (the
decision is made on the resolved compose configuration, the reason is in the
log):

- the web service mounts no volume (neither a named volume nor a bind mount);
- the web service uses only the `default` network;
- the web service runs with one replica;
- no other service depends on the web service;
- the default network of the stack carries the implicit name of the base
  project (`aiploy-<project>-<env>_default`) or has no name of its own;
- no service name starts with a dash;
- the kill switch `AIPLOY_BLUE_GREEN` is not set to `false`.

Otherwise the deployment replaces the containers in place, like before
(`active_slot` stays empty).

The flow of a blue-green deployment:

1. **Build.** `docker compose -p aiploy-<project>-<env> … build --progress=plain` — the images of all services, the override pins the tags.
2. **Other services.** `docker compose -p aiploy-<project>-<env> … up -d --no-build <other services>` — without `--remove-orphans` (it would take the container that serves the traffic away) and without `--pull never` (an image only service must still be pulled when it is missing). The dependencies are kept: a service that waits for a healthy database (`depends_on: {db: {condition: service_healthy}}`) must not start too early. Their configuration does not change between the deployments, so Compose leaves their containers alone: an image based database keeps running. A service with a `build:` section is recreated with every deployment — the accepted exception of the plan.
3. **New version.** `docker compose -p aiploy-<project>-<env>-<slot> … up -d --no-build --no-deps <web>` — the slot joins the default network of the base stack as an external network (or uses its own network when the web service is the only service of the stack).
4. **Health check.** As usual, against the published port of the slot.
5. **Switch.** The port and the slot of the environment are written, Caddy is reloaded, the route is verified (`GET https://<environment host><health.path>` with a client that trusts the platform CA) and the duration of the switch and of the reload are logged.
6. **Drain and teardown.** The old slot serves the requests that were proxied to it for `AIPLOY_BG_DRAIN_SEC` (default 3 s), then its containers are removed. The web container of the base stack of an environment that ran in place before is removed as well.

A failure before the switch leaves the old slot and the route untouched: the
new slot is removed, the environment stays `ready` with the error of the
deployment and no rollback is started — the old slot is the last good state.
A failed switch (`proxy_switch_failed`) keeps both slots running and the route
points to the old slot. A cancel or a supersede after the start removes the
new slot, switches the route back if that happened already and restores the
environment; it queues no rollback.

## Runtime Monitoring

The health check of the pipeline checks a deployment while it starts. After the deployment, aiployd probes the running application of every `ready` environment in a fixed interval (`monitor_interval_sec`, default 30 s).

The probe is the same as in the flow above: HTTP against the published port with `Host: <environment-host>`, the path from `health.path` of the manifest; a status below 400 counts as healthy. Environments with a queued or running deployment are not probed.

The number of consecutive failures is counted per environment. When it reaches `monitor_fail_threshold` (default 3), the environment raises an alarm: an audit entry `monitor.degraded` (status 503), `last_error_code` `runtime_unhealthy` with a short message (the state stays `ready`) and a POST to `monitor_webhook_url` (`event: env.degraded`). A healthy probe resets the counter.

In `preview` and `beta` the alarm additionally starts a rollback to the last good deployment (`source=rollback`, `triggered_by=monitor`, audit entry `monitor.rollback`) — only if the automatic rollback is enabled (`monitor_auto_rollback`, default true) and the last good deployment differs from the current one. `dev` is never rolled back automatically. Every rollback to the last good state pins the environment to that state (like a manual rollback), so the reconciler does not immediately redeploy the desired state over it; the pin is lifted when the desired state changes.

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
- **Per-deploy values.** Only the web service carries the deployment label and `AIPLOY_COMMIT`. The other services keep the same configuration over the deployments, so Compose leaves their containers alone.

### The override of a blue-green slot

A blue-green deployment writes a second override for the slot
(`override.<slot>.generated.yaml`). It contains the web service only — the
other services stay in the base stack — and it joins the default network of
the base stack:

```yaml
name: aiploy-shop-preview-a
services:
  web:
    image: aiploy-shop-preview-web:9c1e2ab
    ports: !override ["127.0.0.1::8080"]
    labels:
      aiploy.project: shop
      aiploy.env: preview
      aiploy.slot: a
      aiploy.deployment: dep_7f3
    restart: unless-stopped
    security_opt: !override ["no-new-privileges:true"]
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
networks: !override {default: {name: aiploy-shop-preview_default, external: true}}
volumes: !override {}
```

When the web service is the only service of the stack, the base stack is
never started and the slot has its own network
(`networks: !override {default: {name: aiploy-shop-preview-a_default}}`).

## Branch Environments

A dev environment can belong to a branch. The branch is part of the identity
of the environment: its work directory, its compose project, its labels and
its URL carry the slug of the branch.

| | Default environment | Branch environment (slug `feature-x`) |
|---|---|---|
| Work directory | `/var/lib/aiploy/work/<project>/dev` | `/var/lib/aiploy/work/<project>/dev/feature-x` |
| Checkout | `…/dev/repo` | `…/dev/feature-x/repo` |
| Compose project | `aiploy-<project>-dev` | `aiploy-<project>-dev-br-feature-x` |
| Blue-green slot | `aiploy-<project>-dev-a` | `aiploy-<project>-dev-br-feature-x-a` |
| Network | `aiploy-<project>-dev_default` | `aiploy-<project>-dev_default` (the base stack) |
| URL | `https://<project>.dev.<domain>` | `https://<project>.dev-feature-x.<domain>` |

The marker `br-` keeps the branch projects and the slot projects apart: the
branch `a` must not collide with the slot `a`. Both override files carry the
label `aiploy.branch: <slug>` in addition to the labels of the platform, so
the containers of the branches can be found and removed separately.

Only the web service of the branch environment is started in the slot; the
other services stay in the base stack of the branch.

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

### Build secrets and private registries (phase C7)

The operator stores build secrets per project (`PUT /v1/projects/{p}/build-secrets`). The agent's compose file references them in the `build` section — short or long form:

```yaml
services:
  web:
    build:
      context: .
      secrets:
        - npm_token                      # short form
        - source: npm_token              # long form
          target: /run/secrets/npm_token
          uid: "0"
          gid: "0"
          mode: 384
```

The platform injects a top-level `secrets:` block into the generated override, mapping every stored name onto a 0600 file; BuildKit mounts the content via `RUN --mount=type=secret,id=npm_token`. A reference to a name that is not stored fails the deployment before the build with `build_secret_missing` (the secret is named). The values never reach the env file, the resolved configuration, the build log or the API; the files are removed when the deployment ends. The policy check runs against a name-only stub (`external: true`) and never sees paths or values.

Registry credentials (`PUT /v1/projects/{p}/registry`) are used for every `docker compose build` and `up` of the project: aiployd logs in with `docker login <host> --username … --password-stdin` into a transient `DOCKER_CONFIG` directory (0700) and passes it in the environment of those commands. A failed login fails the deployment with `registry_login_failed` before the build. Without stored credentials the deployment is unchanged.

## Network

- Each environment has its own compose network `aiploy-<project>-<env>_default`. There is no shared network between environments. A branch environment uses the network of its base stack.
- The blue-green slot of an environment joins that network as an external network (the slot is a second compose project of the same environment). When the web service is the only service of the stack, the slot has its own network `aiploy-<project>-<env>-<slot>_default`.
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

A rollback of a blue-green environment starts the old version in the other
slot and switches the route like every other blue-green deployment.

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

- Build secrets are mounted with `RUN --mount=type=secret` only; there are no `build.args` secrets (agent error).
- No automatic restart on runtime health check crash; `restart: unless-stopped` and the reconciler cover the most common cases.
- Volume quotas are measurement-based (`du`), not a filesystem cap.
- The blue-green deployment covers the web service only: a service with a `build:` section is recreated with every deployment, and a service that depends on the web service makes the deployment run in place.
