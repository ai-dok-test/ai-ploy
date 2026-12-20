# Runbook — ai-ploy Operations

For the operator. All commands on the hosting host as root, except
where noted otherwise.

## Installation and Upgrade

```bash
# Initial installation (fresh Debian 13 / Ubuntu 24.04 machine)
curl -fsSL <release-url>/install-host.sh | bash -s -- --domain example.com --dns external
# or with local binary (test/development):
AIPLOY_BINARY=/path/aiployd bash install/install-host.sh --domain example.com --dns external

# Upgrade: run installer again with new release.
# It is idempotent: DB, master key, tokens and CA remain,
# aiployd is restarted, migrations run automatically.
curl -fsSL <release-url>/install-host.sh | bash -s -- --domain example.com --release <release-url>
```

Agent machine:

```bash
curl -fsSL <release-url>/install-agent.sh | bash -s -- \
  --api https://api.example.com \
  --ca-fingerprint sha256:<from-host-installer> \
  --token-file /path/agent-token
```

## Daily Operations

| Task | Command / Path |
|---|---|
| Platform status | `aiploy doctor` (client) or `GET /v1/health` |
| Overview of all projects | `GET /v1/overview` (operator) |
| Who did what? | `GET /v1/audit` (operator), retained for 180 days |
| Is a deployment stuck? | `journalctl -u aiployd -f`, build logs under `/deployments/{id}/logs?stream=build` |
| Stop deployments | Destroy environment: `DELETE /v1/projects/{p}/environments/{env}` |

Already running automatically: reconciler (120 s), TTL cleanup (dev 7 d, preview 14 d
inactivity; daily), Docker prune, daily beta backups.

## Backup and Restoration

Back up three things separately:

1. **Platform state** (database, master key, deploy keys, CA files):
   ```bash
   /usr/local/bin/aiployd backup-state /path/backup-YYYYMMDD
   chmod -R go-rwx /path/backup-YYYYMMDD   # contains keys!
   ```
2. **beta volumes:** via the API (`POST …/environments/beta/backups`, operator)
   in addition to the daily job; repository under `/var/lib/aiploy/backups/restic`,
   passphrase in `/etc/aiploy/restic-passphrase` (back up separately!).
3. **Project data** outside the platform (Git repos on GitHub): dev/preview
   can be redeployed at any time.

Restoration on a new host:

1. Run host installer with the same domain (creates fresh DB/CA).
2. Stop service: `systemctl stop aiployd`.
3. Copy `aiploy.db` and `master.key` from the state backup to `/var/lib/aiploy/`,
   restore `keys/` and `config.yaml` to `/etc/aiploy/config.yaml` or
   `/var/lib/aiploy/keys/`. **Important:** beforehand remove
   `aiploy.db-wal` and `aiploy.db-shm` of the fresh installation,
   otherwise the old WAL file overwrites the restored database
   (experienced in the restore drill).
4. Copy CA files back to `/var/lib/caddy/.local/share/caddy/pki/authorities/local/`
   (if the CA is to be taken over; otherwise the new
   CA remains and clients must trust it anew).
5. `systemctl start aiployd caddy` — routes are regenerated from the DB.
6. beta volumes: restore restic repository and passphrase, then via
   API `POST …/backups/{id}/restore` (operator) for each beta environment.

## Token Rotation

```bash
# Create new agent token (operator), revoke old one:
aiploy ... # client with operator token:
POST /v1/tokens {"name":"agent-2026-12","role":"agent"}
DELETE /v1/tokens/{old-id}
```

Afterwards update `~/.config/aiploy/config.json` on the agent machine with the new
token (or run the installer again with `--token-file`).
Bootstrap tokens are only present at first start in
`/var/lib/aiploy/bootstrap-tokens.txt` (mode 600); after the first
setup, store the original securely and delete the file.

## CA Rotation

There is no revocation for a private root. Rotation means:

1. Create a new CA: back up/remove the Caddy data directory of the CA and
   `systemctl restart caddy` (Caddy creates a new root) — or planned
   rotation via an intermediate signed by an offline root (later
   hardening option, see `docs/spec/06-sicherheit.md`).
2. Distribute new root under `ca.<domain>/root.crt`; output fingerprint to the
   agent installers. Clients install the new root additionally
   or replace the old one (`update-ca-certificates` after replacing the file
   `/usr/local/share/ca-certificates/aiploy.crt`).
3. Remove old root from the trust stores.

## Incident Response (Host Compromised)

1. Disconnect network from the host or block API/ports (firewall, router).
2. Stop `aiployd` and Caddy; take a snapshot of the host for analysis.
3. Revoke all tokens (DB is part of the backup; set up anew if necessary).
4. Revoke/rotate deploy keys in GitHub for all projects (read-only,
   but abusable for reading the repos).
5. Rotate all secrets of all environments (API `PUT …/secrets`).
6. Treat CA as compromised: set up new CA (see above), have clients
   trust it anew.
7. Check beta backups from the restic repository (`restic check`), rotate
   passphrase if it was on the host.

## Known Limits (as of v0.1.0)

- production is not part of this platform (own server, later).
- No dashboard; operations via API/CLI/MCP.
- preview/beta deployments are not blue-green (brief interruption on switch).
- ACME mode (`--tls acme`) uses HTTP-01; for domains not publicly reachable
  use internal mode.
- Ubuntu is provided for in the installer, but conclusively verified only on Debian 13 in
  LXC containers (see `docs/plan/verifikation.md`).
