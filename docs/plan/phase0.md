# Phase 0 — Spikes

Reference: `docs/plan/umsetzungsplan.md`, `docs/plan/verifikation.md`, `docs/adr/0001-plattform-basis.md`

Phase 0 tests the riskiest assumptions before product code exists. Each spike is a
standalone script that runs on a fresh VM as root and at the end counts what
passed and what failed. Exit code 0 means: all checks passed.

## Prerequisites on the VM

- Fresh Debian 13 (trixie) or Ubuntu 24.04, amd64 or arm64, at least 20 GB disk.
- Internet access to the package sources of Debian/Ubuntu, Docker and Caddy.
- Ports 80 and 443 are free. The scripts install base packages, Docker and Caddy themselves.
- No existing Docker container on port 80/443, otherwise the Caddy part aborts.

The repository must be on the VM (for example via `git clone` or via `scp`).
The one-liner installers from `docs/spec/05-installer.md` are not part of Phase 0.

```bash
git clone <repo-url> ai-ploy
cd ai-ploy
```

## Order and Commands

### S1 — Caddy plus Compose

Checks: `tls internal` with own CA, serving the root CA over HTTP and HTTPS,
no access to the private key, HTTPS route to a Compose stack via a
published loopback port, HTTP redirect to 308, dynamic reload via the
Admin API, container defaults (`privileged`, capabilities, `no-new-privileges`, loopback binding)
and a rollback without build.

```bash
sudo bash spikes/s1-caddy-compose/run.sh
```

Locally without Docker and without root (checks the Caddy part against a Python HTTP server):

```bash
bash spikes/s1-caddy-compose/local-caddy-smoke.sh
```

### S1b — Container Network Rules

Checks with `install/firewall.sh`: containers reach neither the host API nor the LAN host nor
cloud metadata nor another stack nor the Docker socket — neither before nor
after a Docker restart. The LAN host is simulated as its own network namespace on the same
VM so that no second machine is needed.

```bash
sudo bash spikes/s1b-network/run.sh
```

### S2 — Policy Validator

Checks the corpus from `test/compose-corpus/` (60 malicious, 15 benign cases) against the
real resolution by `docker compose config` and additionally whether the platform override
neutralizes dangerous fields even without the validator (`!reset`).

```bash
sudo bash spikes/s2-policy/run.sh
```

Locally without Docker:

```bash
bun spikes/s2-policy/local-check.js
python3 -m unittest spikes/s2-policy/test_policycheck.py
```

## What Must Be Returned

Per spike the complete output (the `PASS`/`FAIL` lines and the closing line) as well as
in case of a failure the named log:

| Spike | Log on failure |
|---|---|
| S1 | `/opt/aiploy-spike/up.log`, `journalctl -u caddy -n 50` |
| S1b | `/opt/aiploy-spike-s1b/probe1.txt`, `/opt/aiploy-spike-s1b/probe2.txt` |
| S2 | `/opt/aiploy-spike-s2/config.err`, `/opt/aiploy-spike-s2/neutralized.err` |

After that Phase 0 decides on ADR 0001: confirm, adjust or switch to Option B
(Dokploy plus own API layer).

## Results (2026-12-19, Debian 13, LXC container 10.10.10.31/.32)

- **S1: 20/20 PASS** on 10.10.10.31 — Caddy repo (Cloudsmith), internal CA, root delivery via HTTP/HTTPS, HTTPS route to Compose stack via loopback port, 308 redirect, dynamic reload, container defaults and rollback without build. Docker Engine 29.10.2, Compose v5.8.1, Caddy 2.11.9.
- **S1b: 26/26 PASS** on 10.10.10.32 — all isolation probes blocked before and after Docker restart (host gateway, host LAN, LAN host, metadata, foreign stack by IP and name, Docker socket), internet remains reachable, firewall unit survives the Docker restart.
- **S2: 76/76 PASS** on 10.10.10.32 (60 malicious files, including `extends` and `include` cases, 15 benign files, override neutralization) plus 18 unit tests without skip on the VM.
- **Fallback Option B (Dokploy) was not needed.** The three load-bearing assumptions (Caddy CA at runtime, network isolation via firewall rules, policy validator plus override) hold on Debian 13.

## Findings from the Spikes (incorporated into scripts and specs)

1. **Caddy apt file is named `debian.deb.txt`** (one file for Debian and Ubuntu, suite `any-version`) — not `deb.debian.txt`. Prerequisites: `debian-keyring`, `debian-archive-keyring`, `apt-transport-https`.
2. **Check policy before override.** The check runs against the agent's file alone; the platform override itself sets ports, logging and labels that the policy would otherwise report as a violation.
3. **First HTTPS handshake can fail.** During the first certificate issuance Caddy responds with TLS `internal error`; the client must retry briefly until the leaf certificate is in the cache. Later deployments are not affected.
4. **veth names at most 15 characters** (IFNAMSIZ). `veth-aiploy-host` is rejected with `Attribute failed policy validation`.
5. **No default route in the simulated LAN namespace.** Otherwise Python's `http.server` hangs on reverse DNS for the bind address before the socket listens. Responses go via the connected route.
6. **Compose v5 discards `env_file` and `mem_swappiness`** in the resolved output; `env_file` is read at runtime, however. The validator therefore additionally scans the raw files (incl. `include`/`extends`).
7. **npipe volumes appear as `bind`** with source `//./pipe/...` in the resolution; the validator detects the pattern separately.
8. **`!override` replaces lists, `!reset` with value deletes.** Ports and `security_opt` in the platform override need `!override`, deleted fields `!reset`.

## Known Pitfalls

These points are already accounted for in the scripts but are kept here for
error diagnosis:

1. **Otherwise Caddy installs its root CA into the system trust store.** Cause is
   `skip_install_trust` in the global configuration or a different CA ID.
   The platform whitelist test in `local-caddy-smoke.sh` reports a change
   of the trust store as a failure.
2. **The redirect must be 308.** `permanent` in Caddy is 301; 301 is not consistently safe
   for POST requests.
3. **Leaf certificates hang off the intermediate, not the root.** The chain is
   therefore checked with `openssl verify` against the served root and the supplied
   intermediate, not via the issuer name.
4. **The admin endpoint over a Unix socket** needs a `RuntimeDirectory` line
   in the systemd unit; S1 sets it as a drop-in.
5. **Docker publishes container ports on all addresses** and bypasses ufw. Therefore
   the platform binds exclusively to `127.0.0.1` and filters in `DOCKER-USER`.
6. **systemd-resolved occupies port 53 on Ubuntu.** For DNS mode `install` the
   stub listener must be disabled (see `docs/spec/05-installer.md`); Phase 0 does not
   check this yet.

## Limits of Phase 0

- No mTLS, no egress filter beyond the described rules, no rootless Docker.
- S3 (rootless Docker) is optional and needs its own script.
- S4 (Dokploy counter-check) is only needed if Option B is considered again.
- The spikes leave artifacts (containers, Caddy configuration, firewall rules).
  On a fresh VM this is intentional; `KEEP=1` keeps the directories open for
  analysis.
