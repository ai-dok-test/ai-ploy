# Results — spike S3 on test-03 (2026-12-21)

Run: `bash run.sh` on test-03 (Debian 13 LXC, kernel 7.0.14-28-pve, Docker 29.10.2 +
Compose v5.8.1, 4 GB RAM / 4 cores, ZFS root, live aiploy platform with 41 containers /
24 networks, aiployd on 127.0.0.1:8080, Caddy on *:80/443). Final summary of the last run:
**27 passed, 3 failed, 3 skipped** — the failures are measured findings, not script errors.
Raw output of the final run is reproduced below the tables; earlier runs (1–6) discovered
the failure chain step by step.

Baseline: `net.ipv4.ip_unprivileged_port_start=1024`, root uid_map `0 100000 65536`
(**unprivileged LXC** — the container owns only host-uids 100000–165535), `/dev/fuse`
absent, `/dev/net/tun` absent, tun driver loaded on the shared kernel (`/proc/misc: 200
tun`), `user.max_user_namespaces=2147483647`, cgroup v2, AppArmor profile of the
container processes: `unconfined`.

## 1. Can the rootless daemon start in this LXC?

| Step | Command | Result (exit / exact text) |
|---|---|---|
| userns clone as unprivileged user | `runuser -u rootless-eval -- unshare -Urn sh -c 'id -u; cat /proc/self/uid_map'` | rc=0 → `uid=0`, map `0 1000 1` — userns/netns work, no AppArmor denial |
| mount inside userns | `unshare -Urnm sh -c 'mount -t tmpfs none /tmp'` | rc=0 — `mount-in-userns-ok` |
| Debian's default subuid line (`useradd` pre-allocates `100000:65536`) | `dockerd-rootless.sh` (rootlesskit → `newuidmap`) | **fail**: `newuidmap 1665926 [0 1000 1 1 100000 65536] failed: newuidmap: write to uid_map failed: Operation not permitted` — uids ≥ 100000 do not exist *inside* the LXC (its own map is only 0..65535 wide); verified independently: even root writing `/proc/<pid>/uid_map` with a second range gets EPERM, a single-range write succeeds |
| reduced subuid range `rootless-eval:20000:45535` (fits the container's uid window) | same | **works** — rootlesskit accepted the mapping |
| slirp4netns tap setup | `dockerd-rootless.sh --data-root …` | **fail**: `open: No such file or directory` + `[rootlesskit:parent] error: failed to setup network …: setting up tap tap0: executing [[nsenter … ip tuntap add name tap0 mode tap] …]: exit status 1` |
| why | `ls -l /dev/net/tun` / `mknod /dev/net/tun c 10 200` | `/dev/net/tun` absent; `mknod: /dev/net/tun: Operation not permitted` (unprivileged LXC — device nodes come from the Proxmox host config, e.g. `lxc.cgroup2.devices.allow = c 10:200 rwm` + a mount entry) |
| wrapper script network drivers | `dockerd-rootless.sh` with `DOCKERD_ROOTLESS_ROOTLESSKIT_NET=host` | **fail**: `Unsupported RootlessKit network driver: host` (supported: slirp4netns, vpnkit, pasta, gvisor-tap-vsock, lxc-user-nic — all need a TAP device) |
| degraded fallback, direct rootlesskit | `rootlesskit --net=host --port-driver=none --copy-up=/etc --copy-up=/run sh -c 'rm -f /run/docker /run/containerd /run/xtables.lock; exec dockerd --iptables=false --ip6tables=false --bridge=none …'` | daemon **starts**: server 29.10.2, storage driver **overlayfs** (overlayfs-in-userns over ZFS works; `/dev/fuse` unnecessary; containerd skips its zfs/btrfs/devmapper/erofs snapshotters), cgroup driver systemd/2 |
| `--copy-up` pitfall | without the `rm -f /run/docker …` child step | `failed to start daemon: couldn't create plugin manager: failed to mkdir /run/docker/plugins: permission denied` — rootlesskit's copy-up symlinks the *host's* rootful `/run/docker` into the namespace |
| container start, daemon via `runuser` (no session) | `docker run --rm --network none nginx:alpine true` | **fail**: `open /sys/fs/cgroup/user.slice/user-1000.slice/cgroup.controllers: no such file or directory` (no user slice) |
| container start, slice active but daemon on the **system** bus | same | **fail**: `unable to start unit "docker-<id>.scope" (properties […Slice:"user.slice"…]): Permission denied` — systemd denies scope creation in `user.slice` for uid 1000 |
| container start, daemon as **user-manager unit** | `systemd-run --user --unit=s3-dockerd rootlesskit … dockerd …` | **works** (`user@.service` has `Delegate=yes`; the daemon uses the session bus) |
| `docker version` API in `--net=host` mode | `docker version` | **panic**: `http: panic serving @: runtime error: invalid memory address or nil pointer dereference` in `daemon.(*Daemon).fillRootlessVersion` (daemon/info_unix.go:255) — no netns state exists in this mode. Side effect: **buildx/compose build fail** with `error during connect: Get "http://%2Frun%2Fuser%2F1000%2Fdocker.sock/v1.56/version": EOF` (they call `/version`). `docker info`, `pull`, `run`, `exec`, `volume` all work. |

**Verdict (measurement 1):** rootless Docker does **not** start on the platform's primary
target environment. The subuid blocker is fixable inside the container; the missing
`/dev/net/tun` is a host-side (Proxmox) configuration change no platform installer can
perform, and every supported rootless network driver needs it.

## 2. Ports 80/443 (unprivileged bind capability + docker publish)

| Probe | Command | Result |
|---|---|---|
| bind 80 as unprivileged user (default sysctl) | `nc -l -p 80` as `rootless-eval` | fail: `Can't grab 0.0.0.0:80 with bind : Permission denied` |
| bind 443 | same | fail: `Can't grab 0.0.0.0:443 with bind : Permission denied` |
| bind 18080 | same | success (held until probe timeout) |
| sysctl `net.ipv4.ip_unprivileged_port_start=80` (temporarily set, restored to 1024 after, verified) | `nc -l -p 80` | **bind succeeds** — the kernel allows the unprivileged bind; on test-03 the port is owned by Caddy (`*:80`), so a real listener would end in EADDRINUSE, not in taking the port |
| rootless docker publish of 80/443 | `docker run -p 80:80 …` (needs a running daemon) | **skipped on this host** (no rootless networking; rootlesskit's port driver also binds host-side as the unprivileged user → same EACCES by construction) |

**Verdict (measurement 2):** the platform does not need rootless containers on 80/443 —
its policy is one loopback *high* port per stack and Caddy keeps 80/443 host-side. All
routes that would give rootless containers 80/443 (`ip_unprivileged_port_start=80`
host-wide, setcap on the port driver, root-owned forwarder) weaken the host or
reintroduce a privileged component and are unnecessary for this platform.

## 3. Build/up wall time (s1-shaped stack: nginx build + redis)

| Measurement | Value |
|---|---|
| rootless `docker pull nginx:alpine` (fresh data-root, daemon-side) | **3.93 s** (rc=0) |
| rootless `docker build` (buildx) | **not possible** in degraded mode — buildx calls `/version`, which panics (see §1); exact: `ERROR: failed to build: error during connect: Get "http://%2Frun%2Fuser%2F1000%2Fdocker.sock/v1.56/version": EOF` |
| rootless `compose up` (networked stack) | impossible — bridge/iptables networking cannot be created unprivileged in degraded mode; on a VM with slirp networking this would run (script auto-selects full mode) |
| rootful `compose build` (project `s3-rootful-eval`) | 0.79 s warm layer cache / 3.12 s first build of the project (run 4) |
| rootful `compose up -d --wait` | 1.21 s, healthy, up-to-first-200 total 0.01 s |

Caveat: the rootful daemon shares its image/layer cache with the live platform, so the
rootful numbers are warm; the rootless pull was cold. A cold-vs-cold build comparison
requires a VM where the rootless daemon runs fully.

## 4. Volume semantics (measured in degraded mode, containers running)

| Property | Rootless | Rootful (contrast, read-only `ls` of the live dir) |
|---|---|---|
| volume mountpoint | `/home/rootless-eval/.local/share/aiploy-s3-docker/volumes/s3-rootless-eval-vol/_data` | `/var/lib/docker/volumes` |
| volume dir on host | `owner=rootless-eval uid=1000 gid=1000 mode=755` | owner-uid 0 |
| file written by container root | host: `uid=1000 gid=1000 mode=644`; container: `-rw-r--r-- 1 0 0` | host: uid 0 = container uid 0 (no mapping) |
| `docker exec` | works, uid inside 0 (rc=0) | unchanged |
| `--memory 64m` | **works** with the session-bus daemon: container reads `memory.max=67108864` | works (systemd driver, root slice) |

Consequences: restic backups of beta volumes must follow the new paths under
`/home/<user>/.local/share/...`, and restored files carry the mapped uid (1000, or a
subuid on wider ranges) instead of 0 — restores need a matching subuid allocation and a
`chown` step in the runbook. Quota `du` (C4) still works for root but on the new paths.

## 5. Isolation model

Rootless probes (host API, LAN, metadata, foreign stacks from rootless containers) are
**unmeasurable on this host** — no rootless networking starts. Recorded instead (from the
captured `dockerd-rootless.sh` invocation line + architecture):

- `dockerd-rootless.sh` **always** passes `--disable-host-loopback` → rootless containers
  cannot reach host loopback services (aiployd 127.0.0.1:8080) via the slirp gateway
  10.0.2.2. Positive finding.
- slirp4netns/pasta run as the unprivileged user in the **host** netns: every connection
  to a LAN target leaves as that user's OUTPUT socket. `DOCKER-USER` (FORWARD hook) and
  `AIPLOY-INPUT` (source 172.16.0.0/12) **never match** this traffic — LAN egress,
  metadata drops and the C3 egress allowlist would need a full rebuild inside the rootless
  netns, which the unprivileged user itself owns.
- `install/firewall.sh` chains would be dead code for all rootless stack traffic.

Rootful contrast (dedicated network `s3-contrast`, gateway 172.16.254.1 — inside AIPLOY's
172.16.0.0/12 match, outside Docker's default pools, which the live platform already
occupies in 172.17–172.31):

| Probe | Result |
|---|---|
| container → `172.16.254.1:8080` (host API) | cannot connect (aiployd is loopback-only; AIPLOY-INPUT drops 172.16/12 sources) |
| container → `10.10.10.31:443` (LAN) | **CLOSED** — AIPLOY-FWD drop applies |
| container → `172.16.254.1:18081` (other stack via gateway) | cannot connect (loopback-only publish) |

Measured artifact worth keeping: a contrast network in `192.168.16.0/24` (Docker's newer
default pool) is **outside** the platform's `172.16.0.0/12` match — LAN was reachable
from there in an earlier run. The platform's own networks all live in `172.16/12` via the
policy validator/override; any future Docker default-pool change would silently weaken
the firewall match and must be watched in the installer.

## 6. Overhead (rootless daemon tree with one nginx container, degraded mode)

| Process | RSS |
|---|---|
| dockerd | 94.9 MB |
| containerd | 41.7 MB |
| rootlesskit | 19.9 MB |
| docker-init (`exe`) | 19.1 MB |
| containerd-shim | 9.9 MB |
| systemd user manager + dbus + sd-pam | 17.7 MB |
| **rootless tree total** | **≈ 198 MB** (slirp4netns + port driver would add ~10–15 MB in full mode) |
| rootful contrast (uid-root processes only) | dockerd 120.3 MB + containerd 55.5 MB ≈ 176 MB |
| HTTP via published loopback port (200 sequential requests, new connection each) | rootful: mean 0.6 ms, p50 0.4 ms, p95 1.4 ms, max 3.9 ms; **rootless unmeasured** (no rootless networking) |

## 7. aiployd implications (recorded, no changes made)

See the `NOTE` lines in the raw output below — socket ownership (`SupplementaryGroups=docker`
cannot grant access to a user-owned socket; aiployd would need `User=` or a privileged
relay), `HOME`/`~/.docker`, `ProtectSystem=full`/`PrivateTmp` + read access to root-only
secrets and the intermediate key, port refresh via compose labels (unchanged mechanism),
blue-green slots (unchanged mechanism, enforcement moves into the rootless netns),
`install/firewall.sh` (dead code for rootless traffic).

## What was changed on test-03 and how it was restored

| Change | Restoration | Final state (verified) |
|---|---|---|
| `apt-get install uidmap slirp4netns` (`docker-ce-rootless-extras` was already installed) | left installed (additive, needed for any future attempt) | 3/3 packages installed |
| user `rootless-eval` + subuid/subgid `20000:45535` | `userdel -r`, subuid/subgid lines removed by cleanup.sh | user absent, 0 lines |
| `/run/user/1000`, `/home/rootless-eval` (incl. data-root) | removed by cleanup.sh (umount + retry loop) | both absent |
| linger + `user@1000.service` + unit `s3-dockerd.service` | user-unit stopped, linger disabled by cleanup.sh | 0 linger entries, 0 rootless processes |
| `net.ipv4.ip_unprivileged_port_start=80` for one probe (~2 s) | restored from `$ART_DIR/sysctl.orig` immediately after, verified in the same run | 1024 (== original) |
| rootful comparison project `s3-rootful-eval` (own project name, ports 127.0.0.1:18081, own network/volume) | `compose down -v` + project image rmi; base images kept | 0 containers, image gone, network count 24 (== baseline), container count 41 (== baseline) |
| rootful network `s3-contrast` (172.16.254.0/24, transient) | removed right after the probes | absent |
| `/dev/net/tun` | never created (mknod denied — measured) | still absent |
| aiployd/Caddy units, `/etc/aiploy/*`, `/etc/docker/daemon.json`, firewall rules | untouched | aiployd `/v1/ping` → 200; 14 AIPLOY rules intact; counters moved only through the contrast probes |

Artifacts kept on test-03: `/opt/aiploy-spike-s3/` (results.txt, dockerd logs incl. the
panic trace, iptables snapshots, sysctl.orig, stack/).

## Not measurable on this host (and why)

- Rootless networking isolation probes (host API / LAN / metadata / foreign stacks from
  rootless containers): no supported rootless network driver can start without
  `/dev/net/tun` — needs a Proxmox-side device entry or a plain VM.
- Rootless build and compose up timings: buildx requires `/version`, which panics in the
  degraded `--net=host` mode; compose up needs bridge networking.
- Rootless HTTP latency through a published port: needs a served rootless stack.
- All three are covered by the script's full mode and would run on a plain VM or an LXC
  with the tun device.

## Raw output of the final run

Run 7 (the final run; earlier runs 1-6 are summarized in the tables above):

```text

== 0. Preflight — record baseline (read-only)
   host: 7.0.14-28-pve, Debian GNU/Linux 13 (trixie)
   docker: Docker version 29.10.2, build 57d3ebd, Docker Compose version v5.8.1
   rootful driver/cgroup:  Storage Driver: overlayfs; Cgroup Driver: systemd; Cgroup Version: 2;
   rootful containers running: 41
   rootful networks: 24
   mem: total=4096 used=599 available=3496
   net.ipv4.ip_unprivileged_port_start = 1024 (baseline, saved to /opt/aiploy-spike-s3/sysctl.orig)
   user.max_user_namespaces = 2147483647
   root uid_map (LXC type):  0 100000 65536
   cgroup.controllers (container root): cpuset cpu io memory hugetlb pids rdma misc dmem
   /dev/fuse: absent
   /dev/net/tun: ABSENT (tun driver in /proc/misc: 1)
   MEM available: 3495 MB

== 1. Packages (additive only)
   dockerd-rootless.sh: /usr/bin/dockerd-rootless.sh
   rootlesskit: /usr/bin/rootlesskit
   slirp4netns: /usr/bin/slirp4netns
   newuidmap: /usr/bin/newuidmap
   rootlesskit rootlesskit version 3.4.0+dev; slirp4netns slirp4netns version 1.2.1
PASS  docker-ce-rootless-extras installed

== 2. Throwaway user + subuid/subgid (measurement 1, part a)
PASS  user rootless-eval created
   subuid line: rootless-eval:20000:45535

== 3. Capability checks as the unprivileged user (measurement 1, part b)
PASS  user namespace clone + network namespace works unprivileged
   uid=0          0       1000          1 
PASS  mount inside a user namespace works (no AppArmor/seccomp denial)
   mount-in-userns-ok
FAIL  /dev/net/tun absent and cannot be created inside the container (mknod: mknod: /dev/net/tun: Operation not permitted) — slirp4netns tap setup cannot work; needs a host-side LXC device entry
NOTE  no systemd user session (no lingering) — daemon runs without cgroup delegation; memory limits tested later
   MEM available: 3508 MB

== 4. Start rootless daemon (measurement 1, part c)
started
--- normal-mode failure: exact error text from dockerd-rootless.log ---
open: No such file or directory
[rootlesskit:parent] error: failed to setup network &{logWriter:0x37250ba41610 binary:slirp4netns mtu:65520 ipnet:<nil> disableHostLoopback:true apiSocketPath: enableSandbox:false enableSeccomp:true enableIPv6:false ifname:tap0 infoMu:{w:{_:{} mu:{state:0 sema:0}} writerSem:0 readerSem:0 readerCount:{_:{} v:0} readerWait:{_:{} v:0}} info:<nil>}: setting up tap tap0: executing [[nsenter -t 1705421 -n/proc/1705421/root/run/user/1000/dockerd-rootless/netns -m -U --preserve-credentials ip tuntap add name tap0 mode tap] [nsenter -t 1705421 -n/proc/1705421/root/run/user/1000/dockerd-rootless/netns -m -U --preserve-credentials ip link set tap0 up]]: exit status 1
FAIL  rootless daemon with slirp4netns networking did not start (see error above)
NOTE  systemd user slice active (linger enabled; reversible — removed by cleanup)
NOTE  DEGRADED MODE: daemon runs with ROOTLESSKIT_NET=host (no rootless networking; slirp/tap impossible) — networking measurements are skipped, daemon/volume/exec/driver measurements proceed
PASS  rootless daemon (degraded mode) answers on unix:///run/user/1000/docker.sock (server 29.10.2)
   startup warnings/errors from the daemon log:
time="2026-12-21T10:44:15.773618340Z" level=warning msg="Running in rootless mode. This mode has feature limitations."
time="2026-12-21T10:44:15Z" level=warning msg="Configuration migrated from version 2, use `containerd config migrate` to avoid migration" t="17.394µs"
time="2026-12-21T10:44:15.789533781Z" level=warning msg="failed check for fsverity support" error="enable fsverity failed: inappropriate ioctl for device" path=/home/rootless-eval/.local/share/aiploy-s3-docker/containerd/daemon/io.containerd.content.v1.content
time="2026-12-21T10:44:15.789611023Z" level=info msg="loading plugin" id=io.containerd.warning.v1.deprecations type=io.containerd.warning.v1
time="2026-12-21T10:44:15.789751118Z" level=info msg="skip loading plugin" error="no scratch file generator: skip plugin" id=io.containerd.snapshotter.v1.blockfile type=io.containerd.snapshotter.v1
time="2026-12-21T10:44:15.790880196Z" level=info msg="skip loading plugin" error="path /home/rootless-eval/.local/share/aiploy-s3-docker/containerd/daemon/io.containerd.snapshotter.v1.btrfs (zfs) must be a btrfs filesystem to be used with the btrfs snapshotter: skip plugin" id=io.containerd.snapshotter.v1.btrfs type=io.containerd.snapshotter.v1
time="2026-12-21T10:44:15.790914213Z" level=info msg="skip loading plugin" error="devmapper not configured: skip plugin" id=io.containerd.snapshotter.v1.devmapper type=io.containerd.snapshotter.v1
time="2026-12-21T10:44:15.791317074Z" level=info msg="skip loading plugin" error="lstat /home/rootless-eval/.local/share/aiploy-s3-docker/containerd/daemon/io.containerd.snapshotter.v1.zfs: no such file or directory: skip plugin" id=io.containerd.snapshotter.v1.zfs type=io.containerd.snapshotter.v1
time="2026-12-21T10:44:15.791332975Z" level=info msg="loading plugin" id=io.containerd.monitor.task.v1.cgroups type=io.containerd.monitor.task.v1
time="2026-12-21T10:44:15.791715998Z" level=info msg="skip loading plugin" error="EROFS unsupported, please `modprobe erofs`: skip plugin" id=io.containerd.snapshotter.v1.erofs type=io.containerd.snapshotter.v1
time="2026-12-21T10:44:15.815561044Z" level=info msg="skip loading plugin" error="skip plugin" id=io.containerd.server.v1.metrics type=io.containerd.server.v1
time="2026-12-21T10:44:15.815601203Z" level=info msg="skip loading plugin" error="skip plugin: tracing endpoint not configured" id=io.containerd.tracing.processor.v1.otlp type=io.containerd.tracing.processor.v1
time="2026-12-21T10:44:15.815625210Z" level=info msg="skip loading plugin" error="skip plugin: tracing endpoint not configured" id=io.containerd.internal.v1.tracing type=io.containerd.internal.v1
time="2026-12-21T10:44:15.815830083Z" level=info msg="skip loading plugin" error="failed to check mkfs.erofs availability: failed to run mkfs.erofs --help: exec: \"mkfs.erofs\": executable file not found in $PATH: skip plugin" id=io.containerd.differ.v1.erofs type=io.containerd.differ.v1
time="2026-12-21T10:44:15.820132543Z" level=info msg="skip loading plugin" error="skip plugin" id=io.containerd.server.v1.grpc-tcp type=io.containerd.server.v1
   rootlesskit invocation (from the normal-mode attempt log — shows the --disable-host-loopback default): exec rootlesskit --state-dir=/run/user/1000/dockerd-rootless --net=slirp4netns --mtu=65520 --slirp4netns-sandbox=auto --slirp4netns-seccomp=auto --disable-host-loopback --port-driver=builtin --copy-up=/etc --copy-up=/run --propagation=rslave --detach-netns /usr/bin/dockerd-rootless.sh --data-root /home/rootless-eval/.local/share/aiploy-s3-docker
   storage driver (rootless): overlayfs
   cgroup (rootless): driver=systemd version=2
   MEM available: 3437 MB

== 5. Port publishing 80/443 vs high ports (measurement 2)
PASS  unprivileged bind on host port 80 refused: ERR: Can't grab 0.0.0.0:80 with bind : Permission denied
PASS  unprivileged bind on host port 443 refused: ERR: Can't grab 0.0.0.0:443 with bind : Permission denied
PASS  unprivileged bind on high port 18080 works
NOTE  sysctl net.ipv4.ip_unprivileged_port_start temporarily set to 80 (original: 1024) — restored below
PASS  with ip_unprivileged_port_start=80 an unprivileged process CAN bind 80 (kernel capability exists; held <1s by this probe)
PASS  sysctl restored to 1024
SKIP  rootless docker-level publish experiments (no rootless networking in degraded mode) — OS-level capability measured above
   MEM available: 3439 MB

== 6. Sample stack: build/up timing (measurement 3)
alpine: Pulling from library/nginx
881fc932939e: Pulling fs layer
efd59dbee6cb: Pulling fs layer
d72716520005: Pulling fs layer
f4ebd0cf1851: Pulling fs layer
1dbf173d44d8: Pulling fs layer
2059805b74b5: Pulling fs layer
430378e043df: Pulling fs layer
a9c6fa43bf1a: Pulling fs layer
f4ebd0cf1851: Download complete
efd59dbee6cb: Download complete
881fc932939e: Download complete
2059805b74b5: Download complete
430378e043df: Download complete
d72716520005: Download complete
1dbf173d44d8: Download complete
a9c6fa43bf1a: Download complete
881fc932939e: Pull complete
4778aed48e94: Download complete
176c7c726bc3: Download complete
430378e043df: Pull complete
a9c6fa43bf1a: Pull complete
f4ebd0cf1851: Pull complete
d72716520005: Pull complete
efd59dbee6cb: Pull complete
1dbf173d44d8: Pull complete
2059805b74b5: Pull complete
Digest: sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8
Status: Downloaded newer image for nginx:alpine
docker.io/library/nginx:alpine
MEASURE  rootless docker pull nginx:alpine (cold data-root, daemon-side fetch via host netns) wall=3.93s rc=0
PASS  rootless pull succeeded
PASS  container start works
FAIL  rootless build FAILED in degraded mode
   exact error: ERROR: failed to build: error during connect: Get "http://%2Frun%2Fuser%2F1000%2Fdocker.sock/v1.56/version": EOF: driver not connecting 
SKIP  rootless compose up timing (bridge networking impossible unprivileged — the stack has no network)
   rootful nginx/redis images present (shared cache of live platform): nginx:alpine redis:7-alpine 
 Image s3-rootful-eval-web Building 
#1 [internal] load local bake definitions
#1 reading from stdin 508B done
#1 DONE 0.0s

#2 [internal] load build definition from Dockerfile
#2 transferring dockerfile: 154B done
#2 DONE 0.0s

#3 [internal] load metadata for docker.io/library/nginx:alpine
#3 DONE 0.1s

#4 [internal] load .dockerignore
#4 transferring context: 2B done
#4 DONE 0.0s

#5 [1/3] FROM docker.io/library/nginx:alpine@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8
#5 resolve docker.io/library/nginx:alpine@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8 0.0s done
#5 DONE 0.0s

#6 [internal] load build context
#6 transferring context: 122B done
#6 DONE 0.0s

#7 [2/3] COPY index.html /usr/share/nginx/html/index.html
#7 CACHED

#8 [3/3] RUN printf 'ok\n' > /usr/share/nginx/html/healthz
#8 CACHED

#9 exporting to image
#9 exporting layers done
#9 exporting manifest sha256:450ab4d24d5ddd0db1c78be825d868abc795fbec5166c2ba3fa64c2e1a328298 0.0s done
#9 exporting config sha256:659a7db2bcad2d0c294e112e7420a71821be9fad11a01209525da23eaab8162e 0.0s done
#9 exporting attestation manifest sha256:7b3435e6634fce6095b6398ba657fc8366d042ccd561e07e576ac81396e54230 0.0s done
#9 exporting manifest list sha256:96905227543ffe19048101a178d428cec86f2ee1ce7fa2425bef7319052ed528 0.0s done
#9 naming to docker.io/library/s3-rootful-eval-web:latest
#9 naming to docker.io/library/s3-rootful-eval-web:latest done
#9 unpacking to docker.io/library/s3-rootful-eval-web:latest 0.1s done
#9 DONE 0.2s

#10 resolving provenance for metadata file
#10 DONE 0.0s
 Image s3-rootful-eval-web Built 
MEASURE  rootful compose build (first build in this project) wall=0.79s rc=0
PASS  rootful build succeeded
 Network s3-rootful-eval_default Creating 
 Network s3-rootful-eval_default Created 
 Container s3-rootful-eval-web-1 Creating 
 Container s3-rootful-eval-cache-1 Creating 
 Container s3-rootful-eval-web-1 Created 
 Container s3-rootful-eval-cache-1 Created 
 Container s3-rootful-eval-web-1 Starting 
 Container s3-rootful-eval-cache-1 Starting 
 Container s3-rootful-eval-web-1 Started 
 Container s3-rootful-eval-cache-1 Started 
 Container s3-rootful-eval-web-1 Waiting 
 Container s3-rootful-eval-cache-1 Waiting 
 Container s3-rootful-eval-web-1 Healthy 
 Container s3-rootful-eval-cache-1 Healthy 
MEASURE  rootful compose up -d --wait wall=1.21s rc=0
PASS  rootful up succeeded
MEASURE  rootful up-to-first-200 total=0.01s
 Image s3-rootful-eval-web Building 
#1 [internal] load local bake definitions
#1 reading from stdin 508B done
#1 DONE 0.0s

#2 [internal] load build definition from Dockerfile
#2 transferring dockerfile: 154B done
#2 DONE 0.0s

#3 [internal] load metadata for docker.io/library/nginx:alpine
#3 DONE 0.0s

#4 [internal] load .dockerignore
#4 transferring context: 2B done
#4 DONE 0.0s

#5 [1/3] FROM docker.io/library/nginx:alpine@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8
#5 resolve docker.io/library/nginx:alpine@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8 0.0s done
#5 DONE 0.0s

#6 [internal] load build context
#6 transferring context: 75B done
#6 DONE 0.0s

#7 [2/3] COPY index.html /usr/share/nginx/html/index.html
#7 CACHED

#8 [3/3] RUN printf 'ok\n' > /usr/share/nginx/html/healthz
#8 CACHED

#9 exporting to image
#9 exporting layers done
#9 exporting manifest sha256:a22a00027e2d078135b0f888ae3d46585d3362ffb09f213257bf00653e81fa6a 0.0s done
#9 exporting config sha256:1651a911b066335ddd7ad86bc3cbf8a2cc1c94dac91dc9fecd67b49eeeefc985 0.0s done
#9 exporting attestation manifest sha256:edc76f8baf6683535e3125f48f9989500242f2c6c29480f4e898a50773bd726e 0.0s done
#9 exporting manifest list sha256:48659a81edbb9dfb8efbd794ebb1af6b0c36955b2efcbe2f3855d4317b319df8 0.0s done
#9 naming to docker.io/library/s3-rootful-eval-web:latest
#9 naming to docker.io/library/s3-rootful-eval-web:latest done
#9 unpacking to docker.io/library/s3-rootful-eval-web:latest 0.1s done
#9 DONE 0.2s

#10 resolving provenance for metadata file
#10 DONE 0.0s
 Image s3-rootful-eval-web Built 
MEASURE  rootful warm compose build wall=0.81s rc=0
PASS  rootful warm build succeeded

== 7. Volume semantics (measurement 4)
MEASURE  rootless volume mountpoint: /home/rootless-eval/.local/share/aiploy-s3-docker/volumes/s3-rootless-eval-vol/_data
MEASURE  rootless volume dir on host: owner=rootless-eval uid=1000 gid=1000 mode=755
MEASURE  rootless volume marker.txt on host: owner=rootless-eval uid=1000 gid=1000 mode=644
MEASURE  rootless volume as seen inside the container: -rw-r--r--    1 0        0                7 Dec 21 10:44 /data/marker.txt
   rootful contrast (read-only ls of the live platform volume dir):
   rootful volumes dir owner-uid=0 gid=0 path=/var/lib/docker/volumes
   rootful volume example uid=3
PASS  docker exec into a rootless container works (uid inside: 0)
PASS  memory limits apply in rootless mode (container sees memory.max=67108864)
   MEM available: 3365 MB

== 8. Isolation model (measurement 5)
NOTE  rootless networking probes UNMEASURABLE on this host (mode: degraded). Architectural facts recorded instead of measurements:
NOTE    - dockerd-rootless.sh ALWAYS passes --disable-host-loopback to rootlesskit (verified in the captured invocation line): rootless containers cannot reach host loopback services via the slirp gateway 10.0.2.2 — this would have protected the loopback-only aiployd API
NOTE    - slirp4netns/pasta run as the unprivileged user IN THE HOST netns: every rootless-container connection to LAN targets leaves as an OUTPUT socket of that user; DOCKER-USER (a FORWARD-chain hook) and AIPLOY-INPUT (source 172.16/12) never match this traffic — the LAN egress rule would need a full rebuild
NOTE    - the host's firewall script chains would remain dead code for all rootless stack traffic
   contrast network: s3-contrast (gateway 172.16.254.1) — inside AIPLOY's 172.16.0.0/12 match, outside Docker's default pools (the live platform's networks occupy 172.17–172.31)
PASS  rootful contrast (172.16/12 network): container cannot reach host API via gateway 172.16.254.1:8080 (aiployd is loopback-only; AIPLOY-INPUT drops 172.16/12 sources)
PASS  rootful contrast (172.16/12 network): container cannot reach LAN 10.10.10.31:443 (AIPLOY-FWD drop applies)
PASS  rootful contrast: container cannot reach other stacks via gateway + loopback-only publish
   no AIPLOY-*/DOCKER-USER counter movement outside the rootful contrast probes
   MEM available: 3365 MB

== 9. Overhead: memory + HTTP latency (measurement 6)
MEASURE  rootless daemon-tree processes (RSS KB by name): (sd-pam)=3492 dockerd=94924 containerd=41676 exe=19136 rootlesskit=19952 containerd-shim=9944 systemd=10884 dbus-daemon=3340 
MEASURE  rootless daemon tree total RSS = 203348 KB (198 MB, degraded mode: without slirp4netns/rootless-net components); container app processes excluded = 3852 KB
MEASURE  rootful contrast (uid root only): dockerd=120308 KB containerd=55488 KB
MEASURE  rootful HTTP via published loopback port, sequential new-connection requests: mean=0.0006 p50=0.0004 p95=0.0014 max=0.0039 n=200
SKIP  rootless HTTP latency comparison (needs a served rootless stack; impossible in degraded mode)
   MEM available: 3365 MB

== 10. Observations for aiployd (measurement 7 — recorded, no changes made)
NOTE  socket: rootful=/var/run/docker.sock (group docker; aiployd unit uses SupplementaryGroups=docker). rootless=/run/user/<uid>/docker.sock — owned by the daemon user only; SupplementaryGroups CANNOT grant access, so aiployd would have to run as that user (User= in the unit) or behind a privileged socket relay
NOTE  HOME: aiployd unit sets HOME=/var/lib/aiploy/home; docker/compose CLI state (context, config.json, buildx) lives in $HOME/.docker — under rootless it must be the daemon user's home
NOTE  unit hardening: ProtectSystem=full + PrivateTmp are compatible with a non-root aiployd writing /var/lib/aiploy, but aiployd must then read /etc/aiploy/config.yaml, restic-passphrase (0600 root) and the intermediate key (0640 root:caddy) — ownership/permission changes required
NOTE  port refresh via compose labels: works identically; published ports are bound by the rootlesskit port driver in the host netns as the daemon user (loopback high ports only — which is the platform's policy; 80/443 stay with Caddy)
NOTE  blue-green slots: per-slot networks work as in rootful; slot isolation would be enforced by the rootless daemon's own bridge rules inside its netns, not by host iptables
NOTE  firewall.sh: DOCKER-USER/AIPLOY-FWD/AIPLOY-INPUT are dead code for rootless traffic — the isolation model SEC-02 verifies (LAN drops, metadata drop, host-API protection) would have to be rebuilt inside the rootless netns or accepted as weaker (LAN egress unfiltered)

== 11. Teardown
== S3 cleanup
   rootless containers/networks/volumes removed
   rootless daemon stopped
   sysctl net.ipv4.ip_unprivileged_port_start already at original value (1024)
   user rootless-eval removed
   rootful comparison project 's3-rootful-eval' removed (base images kept)
== Final state
   user rootless-eval: absent
   socket /run/user/1000/docker.sock: absent
   data-root: absent
   sysctl net.ipv4.ip_unprivileged_port_start: 1024
   rootless processes: 0
   subuid lines: 0
   test ports 18080/18081/18082: none listening
   aiployd /v1/ping: HTTP 200
   mem available: 3504 MB
PASS  user rootless-eval removed
PASS  rootless daemon socket gone
PASS  no processes left for rootless-eval
PASS  sysctl verified restored (1024)
PASS  rootful container count unchanged (41)
PASS  rootful network count unchanged (24)
PASS  no test ports listening
   aiployd /v1/ping after run: HTTP 200
   mem after teardown: available 3504 MB

S3: 27 passed, 3 failed, 3 skipped
```
