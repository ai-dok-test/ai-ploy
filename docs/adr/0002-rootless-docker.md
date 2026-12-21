# ADR 0002: Rootless Docker — evaluated, not adopted (decision: not now)

- Status: decided by spike S3 on test-03 (2026-12-21, Docker 29.10.2 / Compose v5.8.1,
  Debian 13 LXC, 4 GB RAM, ZFS, live aiploy platform with ~41 containers)
- Evidence: `spikes/s3-rootless/` (run.sh, cleanup.sh, results-test-03.md), raw logs on
  test-03 under `/opt/aiploy-spike-s3/`
- Reference: `docs/adr/0001-plattform-basis.md` (rootful Docker for v1, rootless as later
  hardening), `docs/plan/phaseC.md` §2.6, `docs/spec/06-sicherheit.md` (SEC-02), spike S1b
  (network isolation, 26/26 PASS)

## Context

ADR 0001 chose rootful Docker for v1 and left rootless Docker as a hardening option
("if spike S3 permits"). The idea: the engine daemon runs as an unprivileged user, so a
compromise of dockerd no longer means root on the host — an attractive upgrade for the
biggest asset in spec 06 (host of the hosting machine: root, Docker socket).

Phase C item C5 is an **evaluation**, not a shipped mode. The platform's security model
verifies with SEC-02 that containers cannot reach the host API, the LAN, cloud metadata
or foreign stacks — enforced by host iptables (`DOCKER-USER`, `AIPLOY-FWD`,
`AIPLOY-INPUT` from `install/firewall.sh`). Rootless Docker replaces the whole networking
path (rootlesskit + slirp4netns/pasta instead of host bridges), so the decision hinges on
measured feasibility **and** on what happens to that isolation model. The typical target
machine for the platform is a Debian 13 **LXC container on Proxmox** (the hosting hosts in
this project are LXCs), so the LXC case is not an edge case — it is the primary case.

## Criteria

1. The daemon starts unprivileged on the platform's target machines (Debian 13 VM *and*
   Debian 13 LXC) without changes outside the platform's own install scope.
2. The platform's port model keeps working: Caddy (host, rootful) owns 80/443, stacks
   publish exactly one loopback high port for Caddy to route to.
3. Isolation is at least as strong as SEC-02 requires: no host-API access, no LAN access,
   no metadata access, no cross-stack access, egress filterable (C3).
4. Resource limits and quotas still work (spec 06 T9: memory/CPU/pids per service; C4:
   volume size quotas via `du` on volume paths).
5. Volume semantics remain compatible with restic backups of beta volumes and
   `docker exec`-based marker tests.
6. Footprint and performance stay acceptable on a 4 GB host.
7. aiployd can keep its control model: drive `docker compose` and `docker inspect` through
   the socket, refresh ports via compose labels, manage blue-green slots.

## Options

**A. Status quo — rootful Docker with host firewall.** Current platform.

**B. Rootless mode of the whole platform** (aiployd + stacks under an unprivileged user).

**C. Rootless only later, on dedicated machines** (evaluation recorded, prerequisites
documented; LXC hosts stay rootful).

## Assessment — measured results

(Numbers: `spikes/s3-rootless/results-test-03.md`; all runs additive-only, throwaway user
`rootless-eval`, rootful daemon untouched, sysctl restored after the measurement.)

### 1. Can the rootless daemon start on the target environment?

**On the LXC (test-03): no — with exact error text captured at every link of the chain.**

| Step | Result |
|---|---|
| Unprivileged user-ns clone (`unshare -Urn`) | works (`user.max_user_namespaces=2147483647`, AppArmor profile `unconfined`) |
| Mount inside user ns (tmpfs) | works — no AppArmor/seccomp denial |
| Debian's default subuid allocation (`100000:65536`) | **fails**: `newuidmap … [0 1000 1 1 100000 65536] failed: newuidmap: write to uid_map failed: Operation not permitted` — the LXC itself owns only container-uids 0..65535 (root uid_map `0 100000 65536`), so a range starting at 100000 targets nonexistent uids. Even root writing the map directly gets EPERM; a single-range write succeeds. |
| Reduced subuid range `20000:45535` (fits inside 0..65535) | works — rootlesskit accepted the mapping |
| slirp4netns tap setup | **fails**: `open: No such file or directory` + `[rootlesskit:parent] error: failed to setup network …: setting up tap tap0 … exit status 1` — `/dev/net/tun` does not exist and container root cannot create it (`mknod: Operation not permitted`, normal for an unprivileged LXC). The tun driver *is* loaded on the shared kernel (`/proc/misc: 200 tun`); only the device node is missing, and it can only come from the Proxmox container config. |
| wrapper script network drivers | `DOCKERD_ROOTLESS_ROOTLESSKIT_NET=host` is refused: `Unsupported RootlessKit network driver: host` (supported: slirp4netns, vpnkit, pasta, gvisor-tap-vsock, lxc-user-nic — all need a TAP device). There is no supported rootless mode without `/dev/net/tun`. |
| Degraded fallback (direct `rootlesskit --net=host --port-driver=none`, replicating the wrapper's steps minus networking) | daemon **starts** (server 29.10.2, storage driver **overlayfs** — overlayfs-in-userns works over the ZFS data-root, no `/dev/fuse` needed), but three additional requirements surfaced, each with exact error text: (1) the wrapper's child step `rm -f /run/docker /run/containerd /run/xtables.lock` is mandatory, otherwise `failed to mkdir /run/docker/plugins: permission denied` (copy-up symlinks the host's rootful `/run/docker` into the namespace); (2) containers only start when the daemon runs inside the **systemd user session** (`systemd-run --user`): via `runuser` the daemon asks the system bus and gets `unable to start unit "docker-<id>.scope" … Permission denied`, without a user slice at all `open /sys/fs/cgroup/user.slice/user-1000.slice/cgroup.controllers: no such file or directory`; (3) `docker version` panics in this mode (`fillRootlessVersion`, daemon/info_unix.go:255 — nil dereference without netns state), and buildx/compose build therefore fail with `Get "…/v1.56/version": EOF`. |

**On a plain Debian 13 VM: untested on a live machine in this phase.** The two LXC
blockers (subuid window, `/dev/net/tun`) do not exist there; the standard
`dockerd-rootless-setuptool.sh install` path (user unit, session bus, linger) is exactly
the setup the degraded fallback had to emulate manually. This evaluation did not spend a
live VM on it because the decisive criteria (2–5) fail or change independently of the
daemon starting — see below and §Decision.

### 2. Can rootless containers publish 80/443?

Measured at OS level (daemon-independent, exact):
- Unprivileged bind on 80/443: `Can't grab 0.0.0.0:80 with bind : Permission denied` (EACCES,
  `ip_unprivileged_port_start=1024`).
- With `net.ipv4.ip_unprivileged_port_start=80` (temporarily set, then **restored to 1024**):
  an unprivileged process **can** bind 80 — the kernel capability exists.
- On test-03 the port is nonetheless owned by Caddy (`*:80`), so the real bind ends in
  EADDRINUSE — rootless cannot take 80/443 while the platform's Caddy runs, by design.
- High loopback ports (18080+) bind unprivileged without any sysctl change.

Approaches for a platform that "must own 80/443": **the platform does not need containers
to own 80/443 at all** — the policy is one loopback *high* port per stack, and Caddy keeps
80/443 on the host. Alternatives to publish low ports rootless (`ip_unprivileged_port_start=80`
host-wide weakening, setcap on the rootlesskit port driver, root-owned socket-activation
forwarder) each reintroduce a privileged or host-weakened component and are unnecessary
here.

### 3. Build/up wall time (same s1-shaped stack: nginx build + redis)

Rootless on the LXC: `docker pull nginx:alpine` into the fresh data-root took **3.93 s**
(daemon-side fetch works); a `docker build` is **impossible** in the degraded mode (buildx
calls `/version`, which panics — see §1), and a networked `compose up` needs rootless
networking. Rootful contrast on the same host: `compose build` 0.79 s (warm layer cache;
3.12 s as a first build of a fresh project), `compose up -d --wait` 1.21 s with
up-to-first-200 in 0.01 s. The rootful path shares the live platform's image cache, so a
cold-vs-cold comparison would require a VM where the rootless daemon runs fully; the
expected rootless tax (userns overlayfs extraction, fuse-overlayfs where overlayfs is
unavailable, rootlesskit port driver) remains unmeasured.

### 4. Volume semantics (measured, containers running in degraded mode)

- Mountpoint moves to `/home/<user>/.local/share/aiploy-s3-docker/volumes/<name>/_data`
  (under the user's home, instead of `/var/lib/docker/volumes`).
- A file written by container root appears on the host as `uid=1000 gid=1000` (the daemon
  user) while the container sees uid 0 — measured directly (`marker.txt`: host
  `uid=1000 gid=1000 mode=644`, container `-rw-r--r-- 1 0 0`).
- `docker exec` into a rootless container works unchanged (uid inside 0).
- Resource limits **work** once the daemon runs in the user session: `--memory 64m`
  yielded `memory.max=67108864` inside the container (`user@.service` has `Delegate=yes`).
  Without the session bus the same run fails (§1), so the limit path depends on the
  systemd user-session plumbing.
- Consequences for the platform: restic backups of beta volumes must follow the new paths
  under `/home/<user>/.local/share/...`, and restored files carry the mapped uid instead
  of 0 — restores need a matching subuid allocation and a chown step. C4's `du` loop still
  works for root but on the new paths and per-user layouts.

### 5. Isolation model — the decisive measurement

**Unmeasurable on test-03** (no rootless networking starts), but the architectural facts
are fixed and partially captured from the invocation line:
- `dockerd-rootless.sh` always passes `--disable-host-loopback` to rootlesskit — rootless
  containers cannot reach host *loopback* services via the slirp gateway 10.0.2.2. That
  would have protected the loopback-only aiployd API (127.0.0.1:8080).
- slirp4netns/pasta run as the unprivileged user **in the host network namespace**: every
  rootless-container connection to a LAN target leaves the host as an OUTPUT socket of
  that user. `DOCKER-USER` is a FORWARD-chain hook and `AIPLOY-INPUT` matches source
  172.16.0.0/12 — neither rule ever matches slirp traffic. **The LAN egress rule (SEC-02)
  and the C3 egress allowlist would need a full rebuild inside the rootless netns**, and
  cloud-metadata drops would have to be reimplemented there as well.
- Measured contrast (rootful, dedicated network `s3-contrast` with gateway
  172.16.254.1 — inside AIPLOY's 172.16.0.0/12 match, outside Docker's default pools,
  which the live platform already occupies in 172.17–172.31): a rootful container cannot
  reach the host API via its bridge gateway, cannot reach the LAN (`10.10.10.31:443` →
  CLOSED), and cannot reach other stacks via the gateway — the host rules do apply to
  rootful traffic. This is the isolation that rootless would take away and have to
  re-provide.
- Measured artifact worth keeping, and a live gap: a Docker network in
  `192.168.16.0/24` (Docker's newer default address pools) is **outside** the
  `172.16.0.0/12` source match of `install/firewall.sh`. On 2026-12-21 seven of the 24
  networks on test-03 were on `192.168.x` (`aiploy-p8shop-beta`, `aiploy-p9shop-beta`,
  `aiploy-sshshop-dev`, `aiploy-minishop-dev`, `aiploy-fulltest3-{dev,preview,beta}`), and
  a newly created default network got `192.168.16.0/20`. The platform does **not** force
  networks into `172.16/12`; Docker 29 moves to `192.168.0.0/16` (/20 blocks) once the
  172.17–172.31 pools are exhausted. `install/firewall.sh` therefore matches the Docker
  bridge interfaces (`docker0`, `br-+`) in addition to the source network, and the
  installers pin `default-address-pools` (Phase C, `docs/plan/phaseC.md` §2.4).
- Metadata (169.254.169.254:80): unreachable from any container on this LAN (nothing
  listens there), so the practical risk is equal; the *rule* backing it exists only in the
  rootful path.
- Cross-stack: rootful stacks are already isolated per bridge (DOCKER-ISOLATION +
  loopback-only publishes); rootless keeps bridge isolation inside its own netns but adds
  a new exposure class: **all rootless stacks share one user, one daemon, one slirp
  gateway** — the DOCKER-USER boundary between "agent stacks" and "host" moves from
  host-controlled iptables into daemon-controlled, user-owned rules.

### 6. Overhead (measured, rootless daemon tree with one nginx container, degraded mode)

Rootless tree RSS: dockerd 94.9 MB + containerd 41.7 MB + rootlesskit 19.9 MB +
docker-init 19.1 MB + containerd-shim 9.9 MB + systemd user manager/dbus/sd-pam 17.7 MB ≈
**198 MB** (slirp4netns + port driver would add ~10–15 MB in full mode). Rootful contrast
on the same host (uid-root processes only): dockerd 120.3 MB + containerd 55.5 MB ≈
176 MB. The daemon-side memory delta is therefore modest (~+20–25 MB) — the rootful
daemon is already large because it serves the live platform. HTTP latency through the
published loopback port: rootful mean 0.6 ms / p50 0.4 ms / p95 1.4 ms over 200 sequential
requests; the rootless path could not be measured (no rootless networking) — and it is
precisely the path (rootlesskit builtin port driver, userspace proxying) that would carry
the per-request tax. The real overhead of rootless mode on this platform is not memory:
it is the re-architecture of §5 and the systemd user-session plumbing measured in §1.

### 7. What aiployd would have to change (recorded, not implemented)

- Socket: `/var/run/docker.sock` (group `docker`, unit uses `SupplementaryGroups=docker`)
  → `/run/user/<uid>/docker.sock`, owned by the daemon user only. SupplementaryGroups
  **cannot** grant access; aiployd would have to run as the daemon user (`User=` in the
  unit) or talk through a privileged relay — either way the "aiployd is root-ish, agents
  are not" boundary is restructured.
- `HOME`: the unit sets `HOME=/var/lib/aiploy/home`; docker/compose CLI state
  (`~/.docker`: context, config.json, buildx) must be the daemon user's home.
- Unit hardening: `ProtectSystem=full`/`PrivateTmp` stay compatible with a non-root
  aiployd, but it must then read `/etc/aiploy/config.yaml`, the restic passphrase
  (0600 root) and the intermediate key (0640 root:caddy) — permission/ownership changes
  with their own security review.
- Port refresh via compose labels: mechanism unchanged; ports are bound by the rootlesskit
  port driver in the host netns (loopback high ports only — exactly the platform policy).
- Blue-green slots: per-slot networks still work; slot isolation enforcement moves into
  the rootless netns.
- `install/firewall.sh`: its chains are dead code for rootless traffic — the install
  script's firewall step would become conditional, and an equivalent would have to run
  inside the rootless netns (owned by the unprivileged daemon, no ipset, no host-level
  state).

## Decision

**Option C — not now.** Rootless Docker cannot start on the platform's primary target
environment (unprivileged Proxmox LXC) at all: the subuid window blocks standard
allocation (workable), but the missing `/dev/net/tun` device node is a host-side
configuration that no platform installer can create, and the only daemon mode without it
(`--net=host`) has no container networking, breaks `docker build` entirely (dockerd
panics on the `/version` endpoint buildx requires), and offers no isolation. Where it
does start, the platform's isolation model — verified by SEC-02 against host iptables —
does not apply: slirp/pasta traffic bypasses `DOCKER-USER`/`AIPLOY-*` as host OUTPUT, so
LAN egress, metadata drops and the C3 allowlist would have to be rebuilt inside a netns
owned by the very user whose privileges rootless mode is supposed to constrain. Add the
systemd user-session plumbing the daemon needs for its cgroup scopes, the restructured
aiployd socket/permissions story, and changed volume ownership for restic — and the
measured effort is a re-architecture of the security model for a benefit (no root
dockerd) that matters most on machines where it currently cannot run. The evaluation is
recorded with the exact prerequisites so a later attempt on dedicated plain VMs is a
re-run of this spike, not a new investigation.

## Consequences

- **SEC-02** stays exactly where it is: the runtime probes keep verifying the rootful
  iptables model; no evidence is invalidated. A rootless attempt would restart SEC-02
  evidence from zero (all probes re-implemented against slirp semantics).
- **C3 (egress)**: `AIPLOY-ENV` chains in `DOCKER-USER` are the only egress mechanism; a
  rootless platform would need allowlist enforcement inside the rootless netns (or accept
  unfiltered LAN egress — not acceptable).
- **C4 (quotas)**: measurement paths move into `/home/<user>/.local/share/...` and
  restored files carry mapped uids; the quota loop itself survives, the installers' paths
  and the restore runbook would change.
- **Installers**: would gain a rootless path (packages `uidmap slirp4netns
  docker-ce-rootless-extras` are additive and already known-good), a throwaway daemon
  user with subuid/subgid, linger/user-slice setup, `/dev/net/tun` preflight on LXC hosts
  (fail with a clear error), and conditional firewall bootstrap. None of this is shipped
  now.
- Rootful stays the shipped engine (ADR 0001 unchanged in practice); the rootless option
  remains open for dedicated VMs after the prerequisites below.

## What a later attempt would require

1. Target machines where rootless is viable: plain VMs (kernel with tun available to the
   guest) or LXCs with `lxc.cgroup2.devices.allow = c 10:200 rwm` plus a mounted
   `/dev/net/tun` node — a Proxmox host-side change the platform cannot make itself.
2. A fixed subuid/subgid allocation policy that respects the LXC uid window (e.g.
   `20000:45535`) — Debian's default allocation does not fit.
3. The daemon must run inside the systemd user session (user unit via
   `dockerd-rootless-setuptool.sh` or `systemd-run --user`): cgroup scope creation is
   denied on the system bus for a uid-1000 daemon (`unable to start unit
   "docker-…scope" … Permission denied`), while the session bus works and then
   `--memory` limits apply (`user@.service` has `Delegate=yes`).
4. A rebuilt isolation layer inside the rootless netns: LAN/metadata drops, per-stack
   isolation, and an egress allowlist replacement for C3 — plus a new SEC-02 probe suite
   executed from rootless containers.
5. aiployd unit rework: run as the daemon user (or socket relay), `HOME`, secrets/PKI
   read access, volume/backup path and ownership mapping.
6. Re-run `spikes/s3-rootless/run.sh` on a plain VM: the script auto-selects full mode
   when the daemon starts with slirp4netns networking and then measures everything
   (build/up timings, isolation probes, latency) that this evaluation had to skip.

## Open points

- Rootless build/up performance and latency on a VM where the daemon runs fully
  (measurement gap in this evaluation, filled only if option C is ever pursued).
- Behavior of Caddy → published-port routing under the rootlesskit port driver under load
  (not measurable here).
