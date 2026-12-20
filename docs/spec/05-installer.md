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
| `--unattended` | – | off | automatic security updates, basic firewall rules |
| `--non-interactive` | – | automatic without TTY | no prompts |
| `--dry-run` | – | – | print plan, change nothing |
| `--upgrade` | – | – | update existing installation |
| `--uninstall`, `--purge` | – | – | remove, optionally with data |

Rules: `--exposure public` requires `--tls acme` or explicitly `--allow-public-internal-ca`; in `public` mode all environments get `token` access protection by default.

### Steps

1. **Precheck.** root; operating system Debian 12/13 or Ubuntu 22.04/24.04/26.04; architecture amd64 or arm64; ports 80 and 443 free (with `--dns install` also 53); at least 20 GB free disk space; at least 2 GB RAM; reachable package sources. Otherwise abort with a clear message, without changes.
2. **Base packages.** `ca-certificates curl gnupg git jq openssl iptables`.
3. **Docker.** Signing key to `/etc/apt/keyrings/docker.asc`, source as deb822 file; remove competing distribution packages only if installed; `docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin`; `/etc/docker/daemon.json` with log rotation, `live-restore`, IPv6 off; enable service. Existing Docker installations are checked (version, settings) and not overwritten blindly.
4. **Caddy.** Official package source, installation, base configuration: admin API on Unix socket `/run/caddy/admin.sock`, `skip_install_trust`, CA name `aiploy`. The environment configuration is generated later by aiployd.
5. **DNS.** With `install`: install dnsmasq, disable the systemd-resolved stub listener, write `/etc/dnsmasq.d/aiploy.conf` (`address=/<domain>/<ip>`, `address=/dev.<domain>/<ip>`, `address=/prev.<domain>/<ip>`, `address=/beta.<domain>/<ip>`, `local-service`, upstream servers), open port 53 only for the LAN. With `external`: output records.
6. **aiployd.** Create directories, download release archive and checksum, verify, install to `/usr/local/bin/aiployd`, write `/etc/aiploy/config.yaml`, enable systemd unit with hardening.
7. **Firewall.** Apply rules for `DOCKER-USER` and `INPUT` from `/etc/aiploy/firewall.sh`; a systemd unit applies them again after every Docker start. SSH remains untouched.
8. **Initialization.** aiployd creates database, master key, `operator` and `agent` tokens; Caddy generates the internal CA on first start; the restic repository is opened or initialized (a local directory is created, a remote URL is initialized with `restic init`). If the repository can neither be opened nor initialized, the installer aborts — a silent failure would mean that all backups are broken.
9. **Off-host state backup (optional).** Only with `--offhost-target`: install `rsync`, write `/etc/aiploy/offhost-backup.env` (0600), install `aiploy-state-backup.sh` and its systemd units, enable the timer. The script runs `aiployd backup-state`, moves the restic passphrase out of the backup (it stays on the host), writes a SHA-256 manifest, keeps `current` and `previous` locally and on the target, mirrors both with `rsync -a --delete` and verifies the copy against the manifest. Without `--offhost-target` nothing of it is installed or enabled.
10. **Self-test.** `aiploy selfcheck` deploys the built-in project `aiploy-selfcheck`, checks the HTTPS URL against its own CA and destroys it again. If the test fails, the installer ends with an error and a pointer to `/var/log/aiploy/install.log`.
11. **Output.** API URL, `operator` and `agent` tokens (one-time), SHA-256 fingerprint of the root CA, DNS records for router and clients, the finished command for the agent machine.

### Idempotency, Upgrade, Uninstall

- Every step checks the current state. A repeated run with the same configuration changes nothing.
- A run with a different domain or different modes aborts as long as `/etc/aiploy/config.yaml` exists, unless `--force` is given.
- `--upgrade`: back up database, install new binary, run migrations, restart service. Tokens and CA are preserved.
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
7. **Fetch CA.** Download `http://ca.<domain>/root.crt` over plain HTTP, verify SHA-256 against `--ca-fingerprint`. On mismatch, abort with a warning that the connection could be tampered with. Then add to the system trust store (`/usr/local/share/ca-certificates/aiploy.crt`, `update-ca-certificates`) and, if `libnss3-tools` is present, to the Firefox NSS database.
8. **Configuration.** `~/.config/aiploy/config.json` with API URL, token, CA path and fingerprint, mode 0600.
9. **MCP.** Register `aiploy mcp` in the OpenCode configuration; a second run does not overwrite a foreign entry.
10. **Check.** `aiploy ping` and `aiploy whoami`; output result.
11. **Output.** Next steps: without `--provider-auth`, set the provider key as environment variable or run `opencode auth login`; then the first agent can start.

## Trust Anchor on First Contact

The client cannot verify the CA before it knows it. The host installer therefore outputs the root CA fingerprint, and the agent installer requires it as a parameter. An attacker in the LAN who redirects the first query over HTTP is caught by the fingerprint check. The token is sent to the API only after successful verification.

## DNS Records

In `--dns external` mode and for the router in `install` mode:

```
<domain>            A  <host-ip>   (optional)
ca.<domain>         A  <host-ip>
api.<domain>        A  <host-ip>
*.<domain>          A  <host-ip>
*.dev.<domain>      A  <host-ip>
*.prev.<domain>     A  <host-ip>
*.beta.<domain>     A  <host-ip>
```

A single wildcard `*.<domain>` is not enough because a wildcard covers only one label level.

## CA Distribution to Humans

Under `ca.<domain>` are the root CA as `root.crt` (over HTTP and HTTPS) and short instructions for Linux, macOS, Windows and Firefox. Browser access to preview and beta requires the CA to be installed on the respective device.

## What the Installer Does Not Do

- No automatic change of DHCP or router settings. In `install` mode, clients must use the host's DNS service as resolver; the installer outputs the address.
- No interference with existing firewalls, except the described container rules and, with `--unattended`, opening 80, 443 and 53 for the LAN.
- No import of existing projects.
