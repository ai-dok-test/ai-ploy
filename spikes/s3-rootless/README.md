# Spike S3 — Rootless Docker evaluation (phase C, C5)

Evaluation only — **not** a shipped platform mode. `docs/plan/phaseC.md` §2.6: the
deliverable is a measured evaluation on `test-03` plus `docs/adr/0002-rootless-docker.md`.

## What it measures

| # | Question |
|---|---|
| 1 | Can `dockerd-rootless` start in this LXC at all (user namespaces, AppArmor, `newuidmap`, cgroup v2 delegation)? Exact error text on failure. |
| 2 | Can a rootless container publish host ports 80/443, and what would it take (`ip_unprivileged_port_start`, CAP_NET_BIND_SERVICE, port forwarding)? |
| 3 | `docker compose build` / `up` wall time of the s1-shaped sample stack, rootless vs rootful (rootful under a separate project name, cleaned up). |
| 4 | Named-volume ownership/permissions and location in rootless mode; consequences for restic backups and `docker exec` marker tests. |
| 5 | Isolation model: from a rootless container — host loopback API, LAN, 169.254.169.254, another stack's network; do `DOCKER-USER`/`AIPLOY-FWD`/`AIPLOY-INPUT` see rootless traffic at all? |
| 6 | Overhead: RSS of `dockerd-rootless`+`rootlesskit`+`slirp4netns` (+shims) with one small stack; HTTP latency through the published loopback port vs rootful. |
| 7 | What aiployd would have to change (socket, unit user/group, `HOME`, port refresh, slots, firewall script) — recorded, not implemented. |

## Files

- `s3-common.sh` — shared constants (user name, ports, paths).
- `run.sh` — the full evaluation with a memory guard (stops below 800 MB available) and
  teardown at the end. `--keep` leaves the daemon running for inspection; `--teardown-only`
  only cleans up.
- `cleanup.sh` — idempotent teardown, also usable after a crash. Restores the sysctl from
  `$ART_DIR/sysctl.orig` and verifies the final state.

## Run

On the target host (Debian 13 / Ubuntu 24.04, rootful Docker, LXC or VM), as root:

```bash
scp -r spikes/s3-rootless target:/tmp/s3-rootless
ssh target 'bash /tmp/s3-rootless/run.sh'
```

For test-03 specifically (Lane E, 2026-12-21):

```bash
scp -r spikes/s3-rootless test-03:/tmp/s3-rootless
ssh test-03 'bash /tmp/s3-rootless/run.sh 2>&1 | tee /tmp/s3-rootless/run.out'
```

Results are printed to stdout (`PASS`/`FAIL`/`MEASURE`/`NOTE` lines) and stored with raw
logs under `/opt/aiploy-spike-s3/` on the host (`rootless-dockerd.log` holds the exact
daemon error text if startup fails, `iptables-*.txt` hold the counter snapshots).

## Guardrails honored (see Lane E task)

- Additive only: `apt-get install uidmap slirp4netns docker-ce-rootless-extras`, a
  throwaway user `rootless-eval` (subuid/subgid `165536:65536`), daemon socket
  `/run/user/<uid>/docker.sock`, data-root `/home/rootless-eval/.local/share/aiploy-s3-docker`.
- The rootful daemon is never restarted/pruned; `/etc/docker/daemon.json`, the aiployd and
  caddy units and `/etc/aiploy/*` are untouched. The only rootful change is the comparison
  compose project `s3-rootful-eval` (removed afterwards, base images kept).
- `net.ipv4.ip_unprivileged_port_start` is set to 80 for one measurement (~seconds) and
  restored from the saved original; the restore is verified in the output.
- 80/443 are only "published" in probes that fail against the running Caddy (EACCES /
  EADDRINUSE) — the port is never held.
- Memory guard: the run stops and tears down if `free -m` available drops below 800 MB.

## Results

See `results-test-03.md` (evidence from the run on test-03) and
`docs/adr/0002-rootless-docker.md` (decision).
