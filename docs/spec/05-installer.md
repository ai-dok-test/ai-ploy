# Specification 05: Installer

Reference: `docs/spec/01-systemarchitektur.md`, `docs/spec/02-agenten-api.md`

Two one-liners, both without a prior Git clone. Each script downloads only artifacts of a pinned GitHub release and verifies their SHA-256 checksum.

## Hosting Machine

```
curl -fsSL https://github.com/<org>/ai-ploy/releases/download/<version>/install-host.sh \
  | sudo bash -s -- --domain example.com --dns install
```

### Parameters

| Flag | Environment variable | Default | Meaning |
|---|---|---|---|
| `--domain` | `AIPLOY_DOMAIN` | – (required) | Base domain |
| `--ip` | `AIPLOY_IP` | detected primary IPv4 | Address for DNS records |
| `--dns` | `AIPLOY_DNS` | `install` | `install` or `external` |
| `--dns-upstream` | `AIPLOY_DNS_UPSTREAM` | host's resolver | Upstream DNS for dnsmasq |
| `--tls` | `AIPLOY_TLS` | `internal` | `internal` or `acme` |
| `--acme-email` | `AIPLOY_ACME_EMAIL` | – | Required with `acme` |
| `--exposure` | `AIPLOY_EXPOSURE` | `lan` | `lan` or `public` |
| `--allow-public-internal-ca` | – | off | allows `public` with internal CA |
| `--backup-passphrase-file` | – | generated | Passphrase for restic |
| `--backup-repo` | `AIPLOY_BACKUP_REPO` | local | restic repository |
| `--restic-repo` | – | `/var/lib/aiploy/backups/restic` | restic repository: local path or restic URL (`sftp:…`, `s3:…`, `rest:…`); a remote URL is initialized with `restic init` and never created as a local directory |
| `--restic-env-file` | – | – | root-only `KEY=VALUE` file with the credentials of a remote restic repository (e.g. `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`); installed as `/etc/aiploy/restic.env` (0600), parsed and passed to restic as environment, never as arguments |
| `--offhost-target` | – | – | `[user@]host:/path` (rsync over SSH) or a local path for the state backup; enables the `aiploy-state-backup.timer` |
| `--offhost-ssh-key` | – | – | identity file for the off-host SSH transport |
| `--dns-addr` | – | recomputed per run | literal IPv4/IPv6 for `dns_addr` (resolver of the containers and firewall DNS exception). Without the option the installer recomputes it on every run: host IP in `--dns install` mode, the host's resolver (`/etc/resolv.conf`) in `external` mode — pass the option to keep a deviating value (e.g. `10.10.10.31`) stable |
| `--ca-root-cert`, `--ca-intermediate-cert`, `--ca-intermediate-key` | – | – | offline root CA (phase C1): **all three or none** (otherwise usage error). The host receives only `root.crt`, `intermediate.crt` and `intermediate.key`; the root key is never accepted and never leaves the operator's machine. Preflight (openssl) runs before anything is copied |
| `--mtls` | – | `required` on a fresh install (no `aiploy.db`), otherwise unchanged | `off`, `optional` (`verify_if_given`, migration mode) or `required` (`require_and_verify`) — the mTLS second factor of phase C2 |
| `--mtls-enroll-cidrs` | – | – | comma-separated CIDRs that may reach `enroll.<domain>`; mandatory with `--exposure public` and mtls `required` (refused otherwise) |
| `--mtls-cert-ttl-hours` | – | `8760` | validity of issued client certificates (1–8760) |
| `--unattended` | – | off | automatic security updates, basic firewall rules |
| `--operator-user NAME` | – | – | together with `--operator-password-file` (both or none, otherwise usage error): creates or updates the dashboard account non-interactively with `aiployd operator set` (revokes all sessions); no setup code is printed |
| `--operator-password-file FILE` | – | – | password file for `--operator-user`; must be a regular readable file with mode 0600 or stricter (the password appears in no argument and in no output) |
| `--dashboard-reset` | – | off | forgotten password: revokes all dashboard sessions (`aiployd operator revoke-sessions`) and mints a new setup code, printed in the output |
| `--non-interactive` | – | automatic without TTY | no prompts |
| `--dry-run` | – | – | print plan, change nothing |
| `--upgrade` | – | – | update existing installation |
| `--uninstall`, `--purge` | – | – | remove, optionally with data |

Rules: `--exposure public` requires `--tls acme` or explicitly `--allow-public-internal-ca`; in `public` mode all environments get `token` access protection by default.

### Offline Root CA and mTLS (Phase C)

**Offline root CA (`--ca-*-cert` / `--ca-*-key`).** The operator generates the
root offline with the client binary (`aiploy ca init-root`, `aiploy ca
issue-intermediate`, `aiploy ca verify`) and passes the three files to the
installer. Preflight, before anything is copied: chain (`openssl verify`),
intermediate key ↔ certificate match (`-pubkey` vs `-pubout`), root is a CA
(`CA:TRUE`), validity (abort on expiry, warning below 30 days). Installation:
`/var/lib/aiploy/pki/` (0755 root:root) with `root.crt` 0644,
`intermediate.crt` 0644, `intermediate.key` 0640 root:caddy (0600 root with a
loud warning when the `caddy` group is missing). The config receives
`ca_mode: offline`, `ca_dir: /var/lib/aiploy/pki`, `pki_dir:
/var/lib/aiploy/pki`. Before Caddy is touched, the installer verifies that the
`caddy` user can read the three files and traverse the directories
(`setpriv`/`runuser`, stat fallback); on failure it aborts before restarting
Caddy. **CA handover ordering** (found in the test-03 migration): aiployd is
restarted first and must answer `/v1/ping` (its first reload has then loaded
the new Caddyfile); only afterwards — on a fresh offline install, a
managed→offline switch or a changed intermediate — the installer stops Caddy,
clears the leaf cache `/var/lib/caddy/.local/share/caddy/certificates/local`
(Caddy keeps cached leaves across a reload, spike S-C1-d), removes the stale
managed CA directory `/var/lib/caddy/.local/share/caddy/pki/authorities/local`
(on a switch; it holds the old root key) and starts Caddy again. The served
chain is then verified against the installed root on `ca.<domain>` — the API
host requires a client certificate when mTLS is enabled and rejects the probe
(`openssl s_client -connect 127.0.0.1:443 -servername ca.<domain>
-CAfile /var/lib/aiploy/pki/root.crt -verify_return_error` must report
`Verification: OK`, and the issuer of the served leaf must be the installed
intermediate); the CA fingerprint is printed only after this check
passed. Switching an existing managed installation to offline is allowed and
prints a warning that all clients must fetch the new root.

**Re-runs and configuration carry-over.** The installer rewrites
`/etc/aiploy/config.yaml` on every run, but it never silently downgrades the
CA: a re-run without `--ca-*` options on an offline host keeps `ca_mode:
offline` and the existing `ca_dir` (no CA handover is run), and aborts when
`root.crt`/`intermediate.crt`/`intermediate.key` are missing from that
directory — falling back to the managed CA would put a root key back on the
host and break every client that trusts only the offline root. The existing
config is read with a YAML-tolerant parser (indentation, surrounding quotes
and trailing ` # comments` are stripped): `ca_mode` and `mtls_mode` values
that are present but not exactly `managed|offline` / `off|optional|required`
abort the run with the offending line — never an implicit fallback — and the
same chain/key-match/expiry preflight runs on a **kept** offline CA. Keys the
run's options do not set are carried over from the previous file, each
announced with `preserved from the existing configuration: …`:
`mtls_enroll_cidrs`, `mtls_cert_ttl_hours`, `volume_default_quota`,
`volume_quota_action`, `volume_check_interval_sec`, `github_api_url`,
`monitor_interval_sec`, `monitor_fail_threshold`, `monitor_auto_rollback`,
`monitor_webhook_url`, `backup_restic_env_file` — explicit options win over
carried values. **Not carried** (recomputed from the options or defaults on
every run): `domain`, `exposure`, `tls_mode`, `acme_email`, `backup_repo`. A
carried key can be changed but not cleared through the installer — to remove
one, delete its line in `/etc/aiploy/config.yaml` by hand. After writing, the
installer refuses to restart any service when the resulting file is invalid
(`mtls_mode: required` together with `exposure: public` without
`mtls_enroll_cidrs`; a carried CIDR list satisfies this). **Keys the installer
does not know are not preserved** — before an upgrade, move custom keys into a
supported key or re-add them to `/etc/aiploy/config.yaml` after the run.
`daemon.json` policy: the platform sets `default-address-pools` only when the
key is absent (an operator-defined pool list is kept — pools outside
`172.16.0.0/12` are not covered by the firewall's destination drops; the
interface match still protects host and LAN, and `100.64.0.0/10` is part of
the protected ranges), `live-restore: true` **and `ipv6: false`** are always
enforced (an operator's `ipv6: true` is overridden with a notice — the egress
chains and the firewall rules are IPv4-only, spec 06), and `log-opts` are
merged key by key (operator values win); every other existing key is kept.

**mTLS (`--mtls*`).** The installer writes `mtls_mode`, `mtls_enroll_cidrs`,
`mtls_cert_ttl_hours`, `enroll_listen` and `pki_dir` into the config. With
`required`, the self-test after the CA handover runs with
`--cacert <installed root>` and must observe a **TLS-layer** rejection (curl
35/56, "alert certificate required") for a request without a client
certificate — a certificate **verification** failure (curl 60) is reported as
an error, not as success; if the API answers at all, the installer prints a
prominent warning (it does not abort). The enrollment recipe (mint a
one-time token on the loopback API) and the `enroll.<domain>` DNS record are
printed. Before enabling mTLS the installer checks that `/var/lib/aiploy` and
`/var/lib/aiploy/pki` are traversable for `caddy` (≥ 0755, or 0750 root:caddy)
and that `intermediate.key` is group `caddy` in offline mode.

**Firewall.** `aiploy-firewall.service` is `RemainAfterExit=yes`, so the
installer **restarts** the unit on every run — only that re-applies a changed
script; `enable --now` alone would not.

**Base packages.** `python3`/`python3-yaml` are no longer installed on the
host: the policy validator is Go since phase V.

**Upgrade note.** The former `ca_public_dir` config key and the
`AIPLOY_CA_PUBLIC_DIR` environment variable are ignored (aiployd copies
`root.crt` from `ca_dir` itself; the `ca.<domain>` site serves exactly
`/root.crt` and nothing else).

**Other keys of phase C** in `/etc/aiploy/config.yaml` (each with an
`AIPLOY_*` environment override for the aiployd unit):

| Key | Default | Meaning |
|---|---|---|
| `volume_default_quota` | empty (unlimited) | Quota for every named volume without its own `volumes.<key>.size` |
| `volume_quota_action` | `block` | `block`: refuse new deployments of an environment over quota; `stop`: additionally stop the stack |
| `volume_check_interval_sec` | `300` (minimum 30) | Interval of the usage measurement |
| `github_api_url` | `https://api.github.com` | GitHub API for installation tokens (plain http only for loopback hosts, tests) |
| `egress_allow_private` | `false` | Accepts `egress.allow` entries that overlap the protected ranges (audited); operator opt-in |

`AIPLOY_EGRESS=false` on the aiployd unit disables the enforcement of
egress allowlists (kill switch: the environment rules are removed once, the
platform default applies). The Docker daemon
configuration is managed on every run: `default-address-pools` in
`172.16.0.0/12` (/20) and `live-restore` are merged into
`/etc/docker/daemon.json`; a change needs `systemctl restart docker`, which
the installer announces (with live-restore already active the containers
keep running). `ipset` belongs to the base packages (hostname entries of
egress allowlists).

### Steps

1. **Precheck.** root; operating system Debian 12/13 or Ubuntu 22.04/24.04/26.04; architecture amd64 or arm64; ports 80 and 443 free (with `--dns install` also 53); at least 20 GB free disk space; at least 2 GB RAM; reachable package sources. Otherwise abort with a clear message, without changes.
2. **Base packages.** `ca-certificates curl gnupg git jq openssl iptables`.
3. **Docker.** Signing key to `/etc/apt/keyrings/docker.asc`, source as deb822 file; remove competing distribution packages only if installed; `docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin`; `/etc/docker/daemon.json` with log rotation, `live-restore`, IPv6 off; enable service. Existing Docker installations are checked (version, settings) and not overwritten blindly.
4. **Caddy.** Official package source, installation, base configuration: admin API on Unix socket `/run/caddy/admin.sock`, `skip_install_trust`, CA name `aiploy`. The bootstrap Caddyfile writes the admin address **exactly** as aiployd renders it (`admin unix///run/caddy/admin.sock`, three slashes) — a deviating spelling makes Caddy start a second admin address on the same socket file and then stop the old one, which unlinks the file: every later proxy reload fails until Caddy is restarted (found on a fresh installation, 2026-12-22). After aiployd's first reload the installer checks that the socket exists and aborts with a hand remedy when it does not. The environment configuration is generated later by aiployd.
5. **DNS.** With `install`: install dnsmasq, disable the systemd-resolved stub listener, write `/etc/dnsmasq.d/aiploy.conf` (`address=/<domain>/<ip>`, `address=/dev.<domain>/<ip>`, `address=/prev.<domain>/<ip>`, `address=/beta.<domain>/<ip>`, `local-service`, upstream servers), open port 53 only for the LAN. With `external`: output records.
6. **aiployd.** Create directories, download release archive and checksum, verify, install to `/usr/local/bin/aiployd`, write `/etc/aiploy/config.yaml`, enable systemd unit with hardening.
7. **Firewall.** Apply rules for `DOCKER-USER` and `INPUT` from `/etc/aiploy/firewall.sh`; a systemd unit applies them again after every Docker start. SSH remains untouched.
8. **Initialization.** aiployd creates database, master key, `operator` and `agent` tokens; Caddy generates the internal CA on first start; the restic repository is opened or initialized (a local directory is created, a remote URL is initialized with `restic init`). If the repository can neither be opened nor initialized, the installer aborts — a silent failure would mean that all backups are broken.
9. **Off-host state backup (optional).** Only with `--offhost-target`: install `rsync`, write `/etc/aiploy/offhost-backup.env` (0600), install `aiploy-state-backup.sh` and its systemd units, enable the timer. The script runs `aiployd backup-state`, moves the restic passphrase out of the backup (it stays on the host), writes a SHA-256 manifest, keeps `current` and `previous` locally and on the target, mirrors both with `rsync -a --delete` and verifies the copy against the manifest. Without `--offhost-target` nothing of it is installed or enabled.
10. **Self-test.** `aiploy selfcheck` checks the API, the identity, the health and the API
    over HTTPS against its own CA; with a repository it deploys the test project
    `aiploy-selfcheck-probe` (the name `aiploy-selfcheck` is reserved by the platform),
    checks the HTTPS URL against its own CA and destroys it again. The installer calls it
    at the end of the installation; the repository comes from `--selfcheck-repo`,
    `AIPLOY_SELFCHECK_REPO` or the key `selfcheck_repo` of the client configuration —
    without a repository the deployment part is skipped and named in the output (the
    platform ships no built-in test repository). If the test fails, the installer ends
    with an error and a pointer to `/var/log/aiploy/install.log`.
11. **Output.** API URL, `operator` and `agent` tokens (one-time), SHA-256 fingerprint of the root CA, DNS records for router and clients, the finished command for the agent machine. Phase D adds (only on a real run): the dashboard URL `https://ai-ploy.<domain>`; a **setup code** while no dashboard account exists (fresh installation and every re-run until the setup is done — single use, 24 h, shown once, stored hashed); after a re-run the settings the database overrides, read-only (`aiployd settings show`); and the **host line** for attaching this host from another dashboard (it contains the operator token and goes only into the operator's terminal):

```
aiploy-host: domain=<domain> api=https://api.<domain> fingerprint=sha256:<hex> operator=<operator token>
```

Whether a setup code is printed is decided with the bootstrap operator token over `GET /v1/health` (field `dashboard.account`). When the bootstrap tokens were rotated, the installer cannot learn it, mints no code blindly and says so — a code is then minted by hand on the host (`aiployd operator setup-code`). With `--operator-user`/`--operator-password-file` the account is set without a code; `--dashboard-reset` always prints a fresh code. The installer never touches settings that the database overrides.

The output also names the root as **DER** (`http://ca.<domain>/root.cer` — the form iOS, iPadOS, Android and Windows install; a PEM file named `.crt` is refused there) and the block **„Dashboard-Einrichtung“** (1. install the DER root, 2. open `https://ai-ploy.<domain>/`, create the account with the one-time setup code and enroll TOTP at the first login — phase E; no browser certificate) and, separated from it, the recipe for agent machines (the dashboard's bundled agent setup mints token and enrollment token together; the agent installer takes them via `--setup-file`, `--enroll-token-file` or `AIPLOY_ENROLL_TOKEN`).

### Idempotency, Upgrade, Uninstall

- Every step checks the current state. A repeated run with the same configuration changes nothing.
- A run with a different domain or different modes aborts as long as `/etc/aiploy/config.yaml` exists, unless `--force` is given.
- `--upgrade`: back up database, install new binary, run migrations, restart service. Tokens and CA are preserved.
- A re-run preserves `allow_local_repos: true` from the existing configuration unless `AIPLOY_ALLOW_LOCAL_REPOS` is set explicitly (found live on 2026-12-23: the re-run reset it to `false` and the local test repositories were refused). Runtime settings belong in the database (dashboard „Einstellungen" or `PUT /v1/settings`), which a re-run never touches.
- `--uninstall`: stop services, remove units, binary, configuration, firewall rules and dnsmasq configuration. `/var/lib/aiploy`, Docker volumes and the CA are preserved, unless `--purge` is given. The off-host state backup units and script are removed as well; `/etc/aiploy/offhost-backup.env` and `/etc/aiploy/restic.env` are kept as configuration and credentials (removed with `--purge`).

## Agent Machine

```
curl -fsSL https://github.com/<org>/ai-ploy/releases/download/<version>/install-agent.sh \
  | bash -s -- --api https://api.example.com --ca-fingerprint sha256:<hex>
```

The token is not passed as a flag, but via the environment variable `AIPLOY_TOKEN` or `--token-file`, so it does not end up in the process list and shell history.

### Parameters

| Flag | Meaning |
|---|---|
| `--api` | API URL (required) |
| `--ca-fingerprint` | SHA-256 of the root CA; required unless the API uses a publicly trusted certificate |
| `--token-file` | File with the agent token |
| `--enroll-token-file` | one-time mTLS enrollment secret (phase C2): after the CA trust step the installer runs `aiploy mtls enroll` and writes `client_cert`, `client_key` and `enroll_url` into `~/.config/aiploy/config.json` (0600). Without it an existing valid `client.crt` is kept as-is (idempotent re-run) and the client stays token-only. The default enrollment URL is the API URL with `api.` replaced by `enroll.`; a deviating API host needs `enroll_url` in the config or `AIPLOY_ENROLL_URL` |
| `--trust-system` | install the platform root into the system trust store (**opt-in**). Without it a previously installed `/usr/local/share/ca-certificates/aiploy.crt` is removed and the bundle **rebuilt** with `update-ca-certificates --fresh` (`--refresh` is not an option of `update-ca-certificates`); the outcome is verified afterwards — after removal `/etc/ssl/certs/aiploy.pem` must be gone and the bundle must **no longer** verify the old root, with `--trust-system` it must verify it; a failed check aborts with a hand remedy. `~/.config/aiploy/ca.crt` stays (`ca_file`) |
| `--preset` | OMOS preset, default `openai` |
| `--provider-auth` | File with provider credentials in the format of `opencode auth export` (mode 600); imported with `opencode auth import`, so that agent runs need no exported key. `-` reads from stdin (only when the script runs from a file, not via `curl \| bash`). Cannot be combined with `--skip-opencode` |
| `--omos-config` | Path or URL of a ready-made `oh-my-opencode-slim.json`; skips the OMOS installer |
| `--opencode-version` | Version that `opencode upgrade` moves to after installation |
| `--no-omos`, `--no-trust` | skip OMOS installation or entry of the CA in the system trust store |
| `--dry-run`, `--uninstall` | as with the host installer |

### Steps

1. **Precheck.** Non-root user with sudo; `curl`, `ca-certificates`; network.
2. **OpenCode.** Official installation script; `opencode --version` must be at least 2.4.3 (lower bound of OMOS); with `--opencode-version`, run `opencode upgrade <version>` afterwards.
3. **Provider auth (optional).** With `--provider-auth`, the file is checked (regular file, no group/other permissions) and imported with `opencode auth import`; the key is never printed and never passed as an argument or environment variable. Afterwards `opencode auth list` is output. A second run with the same credential `id` skips the import. The file is not deleted; the installer points to `shred -u`.
4. **Bun.** Only if neither `bunx` nor `npx` is present; official installation script.
5. **OMOS.** `bunx oh-my-opencode-slim@latest install --no-tui --preset=<preset>`. If an `oh-my-opencode-slim.json` already exists, it is preserved; the installer reports this instead of overwriting. With `--omos-config`, the file is set and the OMOS installer is skipped.
6. **aiploy client.** Download release archive and checksum, verify, install to `~/.local/bin/aiploy`.
7. **Fetch CA.** Download `http://ca.<domain>/root.crt` over plain HTTP, verify SHA-256 against `--ca-fingerprint`. On mismatch, abort with a warning that the connection could be tampered with. The system trust store is **opt-in** (`--trust-system`): with it, the root is installed to `/usr/local/share/ca-certificates/aiploy.crt`, the bundle is rebuilt with `update-ca-certificates --fresh` and the outcome is verified (the bundle must verify the root). Without it, a previously installed `/usr/local/share/ca-certificates/aiploy.crt` is removed, the bundle is rebuilt with `--fresh`, and the outcome is verified (`/etc/ssl/certs/aiploy.pem` gone, the bundle must no longer trust the old root) — a failed check aborts with a hand remedy. `~/.config/aiploy/ca.crt` stays; the client uses it via `ca_file`.
8. **Configuration.** `~/.config/aiploy/config.json` with API URL, token, CA path and fingerprint, mode 0600.
9. **MCP.** Register `aiploy mcp` in the OpenCode configuration; a second run does not overwrite a foreign entry.
10. **Check.** `aiploy ping` and `aiploy whoami`; output result.
11. **Output.** Next steps: without `--provider-auth`, set the provider key as environment variable or run `opencode auth login`; then the first agent can start.

## Agent-UI Container on the Hosting Host (optional)

```
curl -fsSL https://github.com/<org>/ai-ploy/releases/download/<version>/install-agent-ui.sh \
  | sudo bash -s -- --api https://api.example.com --setup-file /root/agent.setup \
      --ca-fingerprint sha256:<hex> --release <release-url>
```

The installer runs **on the hosting host**, not on the agent machine. It is
additive and independent of the host installer: the agent-UI can be installed
later without running `install-host.sh` again. The one line the Caddy drop-in
needs (`EnvironmentFile=-/etc/aiploy/agent-ui.env`) is written by the host
installer; when the agent-UI is installed afterwards, the installer points out
that the line has to be added to
`/etc/systemd/system/caddy.service.d/aiploy.conf` by hand.

Plan: `docs/plan/agent-ui.md` §9; decision: `docs/adr/0004-agent-ui-container.md`.

### Parameters

| Flag | Meaning |
|---|---|
| `--api URL` | API base URL (e.g. `https://api.example.com`) |
| `--setup-file F` | File (mode 0600) with `token=` and `enroll_token=` — the pattern of the dashboard setup file |
| `--token-file F` | only the token |
| `--enroll-token-file F` | only the enrollment token |
| `--ca-fingerprint FP` | SHA-256 of the platform root; mandatory unless `--insecure-ca` |
| `--provider-auth PATH` | Provider credentials (JSON, `opencode auth export` format) → imported into the OpenCode credential store inside the container; the key never appears in an argument or in the output |
| `--preset NAME` | OMOS preset (default `openai`) |
| `--git-ssh-key PATH` | SSH key of the agent, mounted read-only into the container |
| `--git-token TOKEN` | alternative to the SSH key |
| `--release URL` | Release base URL |
| `--binary PATH` | local `aiploy` binary (not taken from the release channel) |
| `--verify-only` | verify only, change nothing (exit 0/1) |
| `--dry-run` | print the plan, change nothing |
| `--insecure-ca` | skip the fingerprint check (tests only) |
| `--rotate-password` | rotate the OpenCode password; a re-run without it keeps the existing one |

### Steps

1. **Release verification.** Manifest + Minisign signature + checksums of every asset, against the pinned public keys (`install/release-keys.pub`) — the pattern of `install-agent.sh`. The installer refuses a release without a valid signature (there is no unsigned fallback); `--verify-only` stops here and installs nothing.
2. **CA and fingerprint.** Fetch `http://ca.<domain>/root.crt` over plain HTTP and compare its SHA-256 with `--ca-fingerprint`; on a mismatch the run aborts with the warning that the connection could have been tampered with. `--insecure-ca` skips the comparison (tests only).
3. **Secrets file.** `/etc/aiploy/agent-ui.env` (0600 root) with `OPENCODE_PASSWORD` (random, at least 24 characters), `AIPLOY_AGENTUI_BASIC=Basic <base64(opencode:password)>` and `AIPLOY_PRESET`. The password appears in no argument and in no output; a re-run keeps the existing password unless `--rotate-password` is given. Caddy reads the file through `EnvironmentFile=-/etc/aiploy/agent-ui.env` in the systemd drop-in; the browser never sees it.
4. **Client configuration.** `/var/lib/aiploy/agent-ui/secrets/` (0600, uid 1000) with `config.json` (API URL, token, CA file, enrollment URL), `ca.crt` and, when they are given, the enrollment token and the provider credentials. The directory is mounted read-only as the secrets volume of the container. The mTLS enrollment runs **inside** the container: the private client key is created there and never leaves it.
5. **Compose file.** The signed release asset `agent-ui-compose.yaml` is written to `/etc/aiploy/agent-ui/compose.yaml`, and the installer checks it against the hardening list of the plan (§3.2): no Docker socket, no host path, `read_only`, `cap_drop: [ALL]` — a violation aborts the run.
6. **Image build.** `docker build` from the verified assets (Dockerfile, entrypoint) and the statically linked `aiploy` binary of the verified release. The base image is `oven/bun:1-alpine` (OMOS needs `bunx`), the OpenCode binary is copied from the pinned `ghcr.io/anomalyco/opencode:2.6.4`.
7. **Network and start.** `docker compose up -d`: the own bridge network `aiploy-agent-ui` with the subnet `10.99.0.0/24` — outside the pinned pool `172.16.0.0/12`, so it cannot collide with a later pool allocation. The service runs with `user: "1000:1000"`, `read_only: true`, `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, `init: true`, limits for processes (512), memory (4g) and CPU (2.0), json-file logging (10m/3) and four named volumes (data, config, work, secrets — the secrets volume read-only). Published on `127.0.0.1:4097` only.
8. **Readiness probe.** `GET http://127.0.0.1:4097/api/info` with the Basic auth must answer (at most 60 s). The published port must match the upstream of the render (`127.0.0.1:4097`) — a mismatch shows up as 502 in the browser.
9. **Marker file.** `/etc/aiploy/agent-ui.conf` (0600 root) with `subnet=10.99.0.0/24` and `enabled=1`. It is the state the firewall reads: the chain `AIPLOY-AGENT` with its single rule (`-s 10.99.0.0/24 -p tcp --dport 443 -j ACCEPT`) exists only while this file exists and is not empty.
10. **Caddy.** The interface hangs in the dashboard (`https://ai-ploy.<domain>/agent/` — the address `opencode.<domain>` is gone, ADR 0005). The installer checks the drop-in `/etc/systemd/system/caddy.service.d/aiploy.conf`: if the line `EnvironmentFile=-/etc/aiploy/agent-ui.env` is missing, it prints it and asks for a reload of Caddy (`systemctl restart caddy`). `aiployd` renders the route of the dashboard host and verifies it at the next start (`proxy.VerifyAgentRouteRendered`); the installer checks the persisted configuration for `handle_path /agent/*`.

### Trust anchors of the agent-UI

| Anchor | Where | What it protects |
|---|---|---|
| Minisign public key (`install/release-keys.pub`) | in the installer | the installer and the container assets against a tampered release |
| Platform root CA (`root.crt`) | in the secrets volume of the container | the connection to `api.<domain>` — the fingerprint is the first-contact check |
| Client certificate (mTLS) | in the container; the private key never leaves it | the second factor of the API: the agent needs token **and** certificate |
| `OPENCODE_PASSWORD`, `AIPLOY_AGENTUI_BASIC` | `/etc/aiploy/agent-ui.env` (0600 root) | the OpenCode server itself; the browser sees only the gate |
| Operator account and TOTP seed | the platform database | the access to the web UI — the same seed as the dashboard, but own lockout and own session scope |

### What the Agent-UI Installer Does Not Do

- It does not touch the platform: no project, no environment and no platform token is created or changed. The agent-UI is a client of the platform like the agent machine.
- It does not change the exposure: the web UI is served under `lan` only.
- It does not replace the agent machine — the existing agent setup stays and keeps working.

## Trust Anchor on First Contact

The client cannot verify the CA before it knows it. The host installer therefore outputs the root CA fingerprint, and the agent installer requires it as a parameter. An attacker in the LAN who redirects the first query over HTTP is caught by the fingerprint check. The token is sent to the API only after successful verification.

## DNS Records

In `--dns external` mode and for the router in `install` mode:

```
<domain>            A  <host-ip>   (optional)
ca.<domain>         A  <host-ip>
api.<domain>        A  <host-ip>
enroll.<domain>     A  <host-ip>   (mTLS enrollment, phase C2)
*.<domain>          A  <host-ip>
*.dev.<domain>      A  <host-ip>
*.prev.<domain>     A  <host-ip>
*.beta.<domain>     A  <host-ip>
```

A single wildcard `*.<domain>` is not enough because a wildcard covers only one label level. The dashboard is served as `https://ai-ploy.<domain>` and is covered by `*.<domain>`.

## CA Distribution to Humans

Under `ca.<domain>` are the root CA as `root.crt` (over HTTP and HTTPS) and short instructions for Linux, macOS, Windows and Firefox. Browser access to preview and beta requires the CA to be installed on the respective device.

## What the Installer Does Not Do

- No automatic change of DHCP or router settings. In `install` mode, clients must use the host's DNS service as resolver; the installer outputs the address.
- No interference with existing firewalls, except the described container rules and, with `--unattended`, opening 80, 443 and 53 for the LAN.
- No import of existing projects.
