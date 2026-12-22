# Phase C — Hardening (P2), Validator Port and mTLS

Planned: 2026-12-21, revised after the Pass 1 design review (oracle) and the S-M-e spike.
Basis: `docs/plan/fehlende-features.md` (C1–C7), `docs/plan/phase1-fortschritt.md`
(validator port as documented debt), `docs/spec/06-sicherheit.md` ("Hardening Options for
Later", incl. mTLS).

Live systems: `test-03` (hosting host, `test-03.lan`), `test-04` (agent machine).
Everything in this phase is verified hermetically first and then live on these two
machines. No release is published without the operator's go-ahead.

**Status 2026-12-21: implemented and verified live** — every item below is done.
The GitHub App live check ran the same day (app `ai-ploy-test`, installation on
the private test repository `Nai-Rolf/ai-ploy-test`). The signed-release
path was rehearsed end to end (build, sign, workflow verify steps, both
installers `--verify-only` and a signed upgrade on test-03 against a local
release server); what remains is setting the `MINISIGN_SECRET_KEY` secret
and pushing the tag. Results per
verification id are in `docs/plan/verifikation.md`; the live findings that
changed the design are marked "live finding" in §2 and listed in §6.

## 0. Scope

| Item | Deliverable |
|---|---|
| C1 | Offline root CA: the host holds only a rotatable intermediate; the root key never touches it |
| C2 | Signed releases: installers verify a Minisign signature over a checksum manifest in addition to SHA-256 |
| C3 | Per-environment egress allowlist (iptables + ipset), opt-in per stack |
| C4 | Per-named-volume size quotas: exceeding blocks new deployments with a clear error and raises an alarm |
| C5 | Rootless Docker: **evaluation with measurements and a decision** (ADR 0002), not a shipped mode — see §2.6 |
| C6 | GitHub App installation tokens instead of per-project deploy keys (platform side; the App itself is an operator step) |
| C7 | Private registry credentials per project and BuildKit build secrets |
| V | Policy validator ported from Python to Go, rule for rule, verified against the corpus |
| M | mTLS between agent machine and host as a **second factor** next to the token |

## 1. Design spikes (2026-12-21, test-03, Caddy 2.11.9, Docker 29.10.2)

Throwaway Caddy instances on ports 9443–9445, run as the `caddy` user with a private
`XDG_DATA_HOME`; all artifacts removed afterwards.

| # | Question | Result |
|---|---|---|
| S-C1-a | Does `pki.ca.local` accept `root { cert }` **without** a key plus `intermediate { cert key }`? | Yes. Leaf issued, chain `leaf → intermediate → root`, a client that trusts only the root verifies (`200`). The root key was absent on the host. |
| S-C1-b | Does a custom CA id (`ca aiploy`) work with `local_certs`? | No — Caddy additionally provisions the default `local` CA and **installs its root into the system trust store** even with `skip_install_trust`. The platform therefore keeps the CA id `local`. |
| S-C1-c | Trust store side effects | None when run as `caddy` with `skip_install_trust` (hash of `ca-certificates.crt` unchanged). Running as root with a fresh data dir pollutes `/usr/local/share/ca-certificates` — cleaned up in the same session. |
| S-C1-d | Does a config reload pick up a swapped intermediate? | No: the served leaf still chained to the old intermediate. Rotation therefore restarts Caddy (and clears the cached leaves). |
| S-M-a | `client_auth { mode require_and_verify; trust_pool file <client-ca.crt> }` | No client cert → TLS failure; cert from the client CA → `200`; cert from a foreign CA → TLS failure. |
| S-M-b | `verifier leaf { folder … }` as revocation allowlist | Works at startup, but the folder is **not** re-read on a config reload: a removed certificate stays accepted. Not used for revocation. |
| S-M-c | `verifier leaf { pem … }` inline | Rejected by the Caddyfile parser in the attempted form; not pursued. |
| S-M-d | SNI | With client auth Caddy enforces strict SNI-Host; requests to an IP literal get `421`. The API host must be addressed by name (as today). |
| S-M-e | Can aiployd learn the client certificate identity, and can a client spoof it? | Yes. In the `reverse_proxy` block, `header_up X-Aiploy-Client-Serial {http.request.tls.client.serial}` **overwrites** a client-supplied header of the same name (spoofed `DEADBEEF` became `<nil>`), the fingerprint placeholder yields the SHA-256 of the presented certificate (SHA-256 of the empty string when none is presented), the subject yields `CN=…`, and `header_up X-Real-IP {remote_host}` replaces a spoofed `X-Real-IP`. The serial is the **decimal** serial number; aiployd converts it to hex. `remote_ip` matchers work for the enrollment allowlist (non-matching source → `403`). |

## 2. Decisions

### 2.1 C1 — Offline root CA with intermediate

- The operator generates the root **offline** with the client binary:
  `aiploy ca init-root --out DIR [--cn …] [--days 3650]` and
  `aiploy ca issue-intermediate --root-cert … --root-key … --out DIR [--cn …] [--days 1825]`.
  The root key stays on the operator's machine and never reaches a host.
  `aiploy ca verify --root-cert … --intermediate-cert … --intermediate-key …` checks the
  chain, the key/certificate match and the remaining lifetime (warning below 30 days);
  `aiploy ca fingerprint --cert FILE` prints `sha256:<hex>` in the format the installers use.
- The host installer accepts `--ca-root-cert`, `--ca-intermediate-cert`, `--ca-intermediate-key`
  (all three or none), runs the same verification with `openssl` **before** copying anything,
  installs into `/var/lib/aiploy/pki/` (`root.crt` 0644, `intermediate.crt` 0644,
  `intermediate.key` 0640 root:caddy, directory 0755) and checks that the `caddy` user can
  read the three files before Caddy is touched. `ca_mode: offline`, `ca_dir: /var/lib/aiploy/pki`.
- `proxy.Render` emits `pki { ca local { name …; root { cert … }; intermediate { cert …; key … } } }`
  in offline mode and the current block in `managed` mode (default, unchanged).
- `ca_dir` also holds key material (offline mode: the intermediate key). The `ca.<domain>`
  site keeps the exact matcher `path /root.crt` and answers 404 for everything else, so it
  serves `ca_dir` directly; a separate public copy was dropped because it left a 404 window
  on a fresh host before the first reload.
- `proxy.Reload` loads first and persists the Caddyfile **only after** HTTP 2xx, so a
  rejected configuration can never become the file Caddy starts from after a restart.
- Rotation: re-run the installer with a new intermediate of the same root → files replaced →
  `systemctl restart caddy` → clear `/var/lib/caddy/.local/share/caddy/certificates/local`.
  Clients that trust the root need no change. The remaining lifetime of the intermediate is
  part of `GET /v1/health`.
- `backup-state` opens the store **without** migrating, so a backup is a rollback point for
  the previous binary; it copies `ca_dir` and `pki_dir` with the modes and ownership Caddy
  needs (certificates 0644, `intermediate.key` 0640 root:caddy, `client-ca.key` 0600 root)
  and includes the Caddyfile. The runbook names the consequence: the backup carries CA keys,
  and a restore must restore ownership and modes before Caddy starts. aiployd refuses to
  start when certificates exist in the database but the client CA files are missing (instead
  of silently creating a new CA), and persists the rendered Caddyfile when Caddy is not
  running at all, so a restored host can come up.
- `--purge` removes the state directory; the message states that the offline root is
  unaffected, the intermediate is re-issuable and every agent must enroll again.
- Acceptance: host issues certificates without the root key; after an intermediate change a
  client holding only the old root accepts new leaves.

### 2.2 M — mTLS as a second factor

The design review showed that "token enrolls a certificate" adds nothing against token
theft. mTLS is therefore built as a real second factor: a distinct one-time enrollment
credential, a certificate bound to exactly one token, and renewal that needs both factors.

- **Client CA**: self-signed, `/var/lib/aiploy/pki/client-ca.crt` (0644) and
  `client-ca.key` (0600 root), created atomically before the first proxy reload and
  idempotent under concurrent starts. It is not chained to the server CA, so a client
  certificate can never be used as a server certificate.
- **Modes**: `mtls_mode: off | optional | required` (enum, validated; a typo fails the
  start). `required` = `require_and_verify`, `optional` = `verify_if_given` and is a
  migration mode only. Default: `required` on a fresh installation, unchanged on an upgrade
  without `--mtls`.
- **API host** `api.<domain>`: `client_auth { mode …; trust_pool file <client-ca.crt> }` and a
  `reverse_proxy` block that stamps `X-Aiploy-Client-Serial`, `X-Aiploy-Client-Fingerprint`
  and `X-Real-IP` (overwrites client headers, S-M-e). `X-Aiploy-Client-Serial: <nil>` means
  "no certificate presented".
- **Enrollment host** `enroll.<domain>` proxies to a **second listener**
  (`enroll_listen`, default `127.0.0.1:8081`) whose mux registers exactly one route,
  `POST /v1/mtls/enroll`. `mtls_enroll_cidrs` is enforced in the Caddyfile
  (`@blocked not remote_ip …` → 403) and is mandatory when `mtls_mode: required` together
  with `exposure: public`. `enroll` and `mtls` are reserved project names.
- **Enrollment credential**: the operator mints a one-time enrollment token with
  `POST /v1/mtls/enroll-tokens {token_id, label, ttl_minutes}` (operator only; default TTL
  60 minutes, single use, stored hashed, shown once). `POST /v1/mtls/enroll
  {enroll_token, csr, label}` needs no API token — the enrollment record carries the token
  id — and returns the certificate, the client CA certificate, the serial and the expiry.
- **Renewal**: `POST /v1/mtls/renew {csr, label?}` on `api.<domain>` with the current
  certificate **and** the API token; the client generates a fresh key per renewal. The old
  serial stays valid (a long-running MCP process and a CLI call may hold different
  certificates); the cap evicts the oldest active certificate. An expired certificate needs
  a new enrollment token from the operator.
- **Binding**: `auth()` converts the stamped decimal serial to hex, looks it up in
  `client_certs` and requires: not revoked, not expired, `token_id` equal to the presented
  token. Otherwise `401 client_certificate_invalid`. In `optional` mode a request without a
  certificate is allowed and audited as `mtls.absent`.
- **Certificate rules**: CSR signature verified (proof of possession); ECDSA P-256/P-384 or
  RSA ≥ 2048; the CSR subject, SANs and extensions are ignored; issued with `CA:FALSE`,
  `KeyUsage digitalSignature`, `EKU clientAuth` only; CN `aiploy-<token id>`; TTL
  `mtls_cert_ttl_hours` (default 168, range 1–8760).
- **State**: migration v4 with `client_certs(serial PK, token_id, label, fingerprint,
  issued_at, not_after, revoked_at)` (index on `token_id`) and
  `mtls_enroll_tokens(id PK, token_id, label, hash, created_at, expires_at, used_at)`.
  At most ten active certificates per token; when the cap evicts the oldest one, the
  eviction is audited (`mtls.evict` with the serials). Expired rows are pruned daily.
- **Hardening of the enrollment path**: request bodies are limited to 16 KiB, the enroll
  listener has a per-IP rate limit, `listen` must be a loopback address when mTLS is not
  `off`, `enroll_listen` must always be loopback, and all mTLS endpoints answer
  `409 mtls_disabled` while the mode is `off`.
- **Start-up verification**: with mTLS enabled, aiployd fails to start when the first proxy
  reload fails or the persisted Caddyfile lacks the `client_auth` mode and the serial
  stamping — a rejected configuration must never leave the API open on a bearer token.
- **Revocation**: `DELETE /v1/mtls/certs/{serial}` (operator) takes effect immediately at
  the application layer through the binding check; the TLS handshake itself still succeeds
  until the certificate expires or Caddy is restarted. Revoking a token revokes its
  certificates and invalidates its unused enrollment tokens in one transaction, and an
  enrollment token is only redeemed while its API token is still active. Every issue,
  renewal, revocation, eviction and enrollment-token creation is audited, failures included.
- **Client**: `~/.config/aiploy/config.json` gains `client_cert`, `client_key`, `enroll_url`;
  the key is generated locally and never leaves the machine; renewal runs before a request
  when less than a third of the lifetime remains (also inside the long-running MCP
  process), serialized with a lock file so two processes cannot leave a mismatched pair;
  key and certificate are written atomically at 0600/0644; a rejected or unknown
  certificate, an unreachable enrollment host and a missing `enroll_url` produce clear
  errors instead of a silent fallback to token-only. The fingerprint that Caddy stamps is
  bare lowercase hex; the API normalizes both sides.
- **Agent installer**: `--enroll-token-file` for the one-time secret; the system trust store
  is **not** modified by default any more (`--trust-system` opts in, otherwise a previously
  installed `aiploy.crt` is removed) — with a long-lived operator root a host compromise
  would otherwise become a MITM capability for all HTTPS on the agent machine.
- The loopback API (`127.0.0.1:8080`) stays unchanged for operator recovery.

### 2.3 C2 — Signed releases

- Minisign (Debian/Ubuntu package `minisign`, added to both installers).
- The release carries `SHA256SUMS` over **all** assets except itself and its signature, with
  a first line `# aiploy-release: <version>`, plus `SHA256SUMS.minisig`. The installers
  additionally find `install-host.sh.minisig` / `install-agent.sh.minisig` so the script
  itself can be verified manually before `curl | bash`.
- Installers: download manifest + signature → verify the signature against a **list** of
  pinned public keys (any one may match, so a key rotation does not invalidate old
  installers) → compare the manifest version with the tag in `--release` (a URL without a
  `v…` segment needs `--release-version`) → every downloaded file must be **listed** in the
  manifest and match its checksum. This also closes the current gap that side assets
  (`firewall.sh`, units, state-backup script, snippets, skill) are fetched without any
  integrity check.
- `--verify-only` downloads and verifies everything and changes nothing.
- Legacy releases: `--allow-unsigned` **together with** `--release-version <tag>` keeps the
  per-file `.sha256` path and prints that those files come from the same untrusted channel.
  `--binary` (local file) stays unsigned by definition. The pinned keys are constants in
  both installers; a test-only override is possible through `AIPLOY_TEST_MINISIGN_PUBKEY`
  and is not part of the README.
- Release workflow: signs the manifest and both installers with the `MINISIGN_SECRET_KEY`
  secret and fails if it is missing. **Operator step:** create the key pair and store the
  secret in the repository.
- SEC-13 wording: the signature protects against transport/CDN tampering and tampered
  uploads — not against a compromised repository or workflow, because the signing key lives
  there. Signing outside CI is the stronger option and is named in the runbook.

### 2.4 C3 — Egress allowlist per environment

- Opt-in per stack in `aiploy.yaml`: `egress: { allow: ["1.1.1.1/32", "github.com:443"] }`
  (CIDR, or hostname with optional port). Without the key the behavior is unchanged.
- **Base match (live gap, closed on 2026-12-21):** Docker 29 allocates new bridge networks
  from `192.168.0.0/16` (/20) once the 172.17–172.31 pools are exhausted. Seven of the 24
  networks on test-03 were on `192.168.x`, and the source match `-s 172.16.0.0/12` of
  `firewall.sh` did not cover them: a container on such a network could reach the host
  (SSH, Caddy), the LAN and in principle the metadata endpoint (measured). `firewall.sh`
  now also matches the Docker bridge interfaces (`docker0`, `br-+`); measured before/after
  on test-03: host, gateway, LAN and metadata blocked, DNS and internet still working,
  unchanged for a 172.x network.
- The host installer pins `default-address-pools` to `172.16.0.0/12` with size 20 (256
  networks), so new networks stay inside the documented range and the ~30-network limit
  disappears. Applying it needs a Docker daemon restart (Pass 3).
- `aiploy-firewall.service` is `RemainAfterExit=yes`: an upgrade must `systemctl restart`
  it (or run the script); `enable --now` alone leaves the previous rules in place.
- Enforcement: aiployd owns the chain `AIPLOY-ENV` (jumped from `DOCKER-USER` **before**
  `AIPLOY-FWD`) and one sub-chain per environment, matched by the subnets of all networks
  with label `com.docker.compose.project=<base project>`. Sub-chain: conntrack accept, DNS to
  `dns_addr`, allow entries (hostnames via `ipset` with timeout), then `DROP`.
- `install/firewall.sh` only bootstraps the base chains and the `AIPLOY-ENV` jump and never
  flushes `AIPLOY-ENV*`; `ipset` is added to the host installer. The uninstall path removes
  the interface jumps as well.
- Reconciliation: at startup, after every deployment, on destroy, and in the 60 s loop.
  Missing `ipset` with hostname entries fails the deployment closed (`egress_unavailable`).
- **Protected ranges (final gate):** `AIPLOY-ENV` is evaluated before
  `AIPLOY-FWD`, so an `ACCEPT` in an environment chain would re-open the LAN,
  cloud metadata and foreign stacks. Entries overlapping `10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16` are rejected with
  `egress_rule_protected`; hostname resolutions into these ranges are dropped
  from the sets. Operator opt-in `egress_allow_private` (default off, audited).
- **Fail closed on the unknown:** a manifest that cannot be read keeps the
  current rules and audits `egress.rules_unknown`; the kill switch
  `AIPLOY_EGRESS=false` removes the rules (the platform default applies).
- **Timing:** the rules of the incoming deployment are applied right after
  `up`, before the health check.
- Limitations (documented): DNS tunneling through the platform resolver remains possible,
  the build phase is not filtered, hostname entries follow DNS with up to 60 s delay.

### 2.5 C4 — Volume quotas

- `aiploy.yaml`: `volumes: { <compose key>: { size: 1G } }`; platform default
  `volume_default_quota` (0 = unlimited).
- Measurement-based: `du -sB1` on the mountpoints of the environment's named volumes, in a
  loop (`volume_check_interval_sec`, default 300) and before every build.
- On exceed: audit `volume.quota_exceeded`, environment `last_error_code`, webhook through
  the monitor webhook, and new deployments fail before touching the stack with
  `volume_quota_exceeded`. `volume_quota_action: stop` additionally stops the stack
  (default `block`).
- A manifest quota may only lower the platform default (clamped); `stop` uses
  the compose arguments of a destroy for the base project and both slots.
- No XFS project-quota path: the test host is ZFS with the overlayfs driver, so a hard
  filesystem cap could not be verified; it stays a documented option.

### 2.6 C5 — Rootless Docker: evaluation only

The plan marks C5 as optional with a decision after measured effort and benefit. Shipping a
rootless mode would replace the isolation model that SEC-02 verifies (DOCKER-USER rules do
not exist in rootless; networking goes through slirp4netns/pasta), change volume ownership
and the way aiployd reaches the Docker socket. The deliverable is therefore a measured
evaluation on `test-03` (throwaway user, no change to the rootful daemon) and
`docs/adr/0002-rootless-docker.md` with the decision and its prerequisites.

### 2.7 C6 — GitHub App instead of deploy keys

- Platform-level App credentials (app id, private key, encrypted) via
  `PUT /v1/github-app` (operator); per project `PUT /v1/projects/{p}/github {installation_id}`
  or automatic resolution of the installation for the repository.
- `internal/github`: RS256 JWT, `POST /app/installations/{id}/access_tokens` (contents: read),
  in-memory cache with refresh five minutes before expiry.
- Git access through `GIT_CONFIG_COUNT/KEY/VALUE` with an `http.https://github.com/.extraheader`
  authorization header — no token in argv, on disk or in logs. Deploy keys stay for SSH and
  non-GitHub remotes.
- `github_api_url` (default `https://api.github.com`) allows tests against a mock.
- **Operator step:** create the GitHub App and install it; live verification against real
  GitHub is deferred until then (mock-based tests and a local HTTP git drill cover the code).

### 2.8 C7 — Private registry and build secrets

- Registry credentials per project (operator only, encrypted, never returned):
  `PUT/GET/DELETE /v1/projects/{p}/registry {host, username, password}`.
- Use: transient `DOCKER_CONFIG` directory (0700) per deployment,
  `docker login <host> --username … --password-stdin` before build and `up`, removed afterwards.
- Build secrets per project (operator only, encrypted):
  `PUT/GET/DELETE /v1/projects/{p}/build-secrets {name: value}`; written as 0600 files and
  injected through the base override as top-level `secrets: { <name>: { file: … } }` for
  `build.secrets` references in the agent's compose file; removed after the build. Values never
  reach the env file, the resolved configuration or any log.

### 2.9 V — Validator port to Go

- Pure Go replacement of `internal/policy/policycheck.py` with identical rule ids, service
  names and value fields; `gopkg.in/yaml.v3` for the raw scan (include/extends, `env_file`,
  `mem_swappiness`); fail closed on anything unparsable.
- Parity evidence: for every corpus file the resolved JSON from
  `docker compose config --format json` on `test-03` is fed to both implementations; the
  violation lists must be identical. The Python unit tests are ported to Go tests.
- Afterwards `python3-yaml` (and `python3`) leave the host installer; the Python script stays
  in `spikes/s2-policy/` as the reference.

## 3. Passes and lanes

Each pass ends with the full `go vet ./...` + `go test ./...`, a live check where the pass
touches the platform, an oracle gate and a commit.

### Pass 1 — foundation (hermetic, no live change)

| Lane | Scope (write) | Content | Acceptance |
|---|---|---|---|
| A | `internal/policy/**`, `cmd/policycheck/**`, `test/policy-parity.sh`, `go.mod`/`go.sum` (yaml.v3) | Validator port + parity harness + Go tests | `go test ./internal/policy` green; parity run over the full corpus on test-03 shows zero differences; rule ids unchanged |
| B | `scripts/**`, `.github/**`, `install/install-host.sh`, `install/install-agent.sh`, `test/release-verify-drill.sh`, `docs/runbook.md`, `README.md` | Signed manifest, installer verification, release workflow, local signing drill | Drill: signed release verifies, tampered asset / missing signature / unlisted asset / version mismatch refused, legacy path only with both flags; `bash -n` clean |
| C1 | `internal/pki/**` (new), `internal/proxy/**`, `internal/config/**`, `internal/store/store.go` (no-migrate open), `cmd/aiploy/**`, `cmd/aiployd/**`, `internal/store/migrations_test.go` | `aiploy ca` tooling, offline-CA rendering and validation, public CA dir, load-then-persist reload, backup without migration | `go vet`/`go test` green; render tests for both `ca_mode`s; reload test proves a failed load leaves the Caddyfile untouched; pki verify tests (chain, key mismatch, expiry) |
| C2 | same files plus `internal/api/**`, `internal/store/migrations.go` (v4) | Client CA, enrollment tokens, enroll/renew/list/revoke, second listener, binding in `auth()`, client certificate support and renewal | `go vet`/`go test` green; binding tests (wrong token, revoked, expired, absent in optional mode); CSR rule tests; client renewal tests incl. MCP path |

C1 and C2 are separate commits; C2 follows C1 in the same specialist session.
Orchestrator hooks before the lanes: `enroll`/`mtls` in `ReservedNames` (done).

### Pass 2 — installer integration, live PKI and mTLS, C5 evaluation

| Lane | Scope (write) | Content | Acceptance |
|---|---|---|---|
| D | `install/**`, `test/e2e/**`, `docs/spec/05-installer.md`, `docs/runbook.md` | Host installer options (offline CA with preflight, `--mtls`, PKI dir, purge/backup), agent installer enrollment and trust-store opt-in, e2e scripts with client certificates, removal of `python3-yaml`, `systemctl restart aiploy-firewall.service` on upgrade | Fresh-state and upgrade runs of both installers on test-03/test-04; `full-function.sh` 88/88 with mTLS required |
| E | `spikes/s3-rootless/**`, `docs/adr/0002-rootless-docker.md` | Rootless evaluation with measurements | Decision recorded with evidence |
| live (orchestrator) | test-03, test-04 | Backup state; migrate to offline CA; enable mTLS required; re-provision agent; intermediate rotation; rollback drill | Host without root key issues certificates; agent works with certificate only; rotation accepted by a client holding the old root; rollback restores the previous CA |

### Pass 3 — host resources: C3 and C4

| Lane | Scope (write) | Content | Acceptance |
|---|---|---|---|
| F | `internal/egress/**` (new), `internal/deploy/egress.go` (new), `install/firewall.sh`, `install/aiploy-firewall.*`, `install/install-host.sh` (ipset, address pools, uninstall of the interface jumps) | Allowlist parsing, chain/ipset reconciliation, firewall ownership, pinned Docker address pools | Live: environment with allowlist reaches allowed destinations and cannot reach others; without allowlist unchanged; firewall timer run keeps env chains; probe on a `192.168.x` network stays isolated |
| G | `internal/deploy/quota.go` (new), `internal/store/quota.go` (new), `internal/config/**` | Quota table (migration v5), measurement loop, deployment gate, alarm | Live: volume over quota → deployment fails with `volume_quota_exceeded`, audit entry, alarm; under quota unaffected |

### Pass 4 — credentials: C6 and C7

| Lane | Scope (write) | Content | Acceptance |
|---|---|---|---|
| H | `internal/github/**` (new), `internal/deploy/gitauth.go` (new), `internal/api/github.go` (new), `internal/store/credentials.go` (new) | App credentials, token provider, git header injection, endpoints | Mock API tests (JWT, cache, refresh, redaction); local HTTP git drill; no token in argv, files or logs |
| I | `internal/deploy/registry.go` (new), `internal/api/registry.go` (new), override renderers | Registry login, build secrets injection | Live on test-03: private image pulled from a local authenticated registry; BuildKit secret present in the build, absent from logs and image |

Shared files (`deploy.go`, `api.go`, `migrations.go`, `config.go`) get their hook points and
migrations from the orchestrator before the lanes of a pass start, so that lanes never write
the same file.

### Pass 5 — documentation, verification matrix, release preparation

Spec 02/03/04/05/06, runbook, `verifikation.md` (new ids and results), `fehlende-features.md`
status, README, change log in `phase1-fortschritt.md`; final full-function run and oracle gate.
Publishing a release is an operator decision.

## 4. Verification ids

| ID | Claim |
|---|---|
| SEC-11 | The host issues certificates without the root key; an intermediate rotation is accepted by clients holding the old root |
| SEC-12 | With mTLS required the API rejects clients without a valid certificate; a certificate works only with the token it is bound to; a revoked certificate is rejected immediately; renewal needs certificate and token |
| SEC-13 | Tampered, unlisted or unsigned release assets are refused by both installers; a signed manifest with the matching version is accepted (transport tampering, not repository compromise) |
| SEC-14 | An environment with an egress allowlist reaches only the allowed destinations |
| SEC-15 | Registry credentials and build secrets never appear in API responses, logs, the resolved configuration or images |
| SEC-16 | The Go validator produces the same violations as the Python reference on the whole corpus |
| OPS-08 | A volume over its quota blocks new deployments with a clear error and raises an alarm |
| FEAS-10 | A project can be fetched through a GitHub App installation token without a deploy key |

## 5. External steps (operator)

1. Create the Minisign key pair, store the private key offline and as `MINISIGN_SECRET_KEY`
   in the repository secrets; publish the public key with the release notes.
2. Create a GitHub App (contents: read), install it on the repositories and hand the app id,
   private key and installation id to the platform.
3. Mint an enrollment token per agent machine (`POST /v1/mtls/enroll-tokens`) and hand it to
   the agent installer; a certificate that expires needs a new one.
4. Decide on the release: tag and publish only after the signed-release path is verified.

## 6. Known limitations

Live findings of this phase (all fixed, kept here because they shaped the design):

- Docker 29 allocates bridge networks from `192.168.0.0/16` once the
  172.17–172.31 pools are exhausted; a source match on `172.16.0.0/12` alone
  leaves those stacks unprotected (seven of 24 networks on test-03). The
  firewall matches the bridge interfaces as well; the pools are pinned.
- A Caddy reload keeps cached leaves: a CA change needs the handover after
  aiployd's first reload (leaf cache cleared, Caddy restarted), and the chain
  self-test must probe `ca.<domain>` — the API host rejects the probe
  without a client certificate.
- The runtime monitor reloaded Caddy at the first port change of a pass;
  after a Docker restart the routes of the other environments stayed dead
  until aiployd was restarted. One reload after the pass now.
- `firewall.sh` must never flush `AIPLOY-ENV` (the timer runs it every ten
  minutes); hostname entries must resolve through `dns_addr`.
- Quota rows are pruned when an environment is destroyed; quota measurements
  are allocated disk usage (compression makes zero-filled files nearly free).
- `update-ca-certificates --refresh` is not an option; the agent installer
  uses `--fresh` and verifies the bundle.
- Final gate: an agent-authored `egress.allow` could re-open the protected
  ranges (rejected now); an installer re-run without `--ca-*` reverted an
  offline host to the managed CA and dropped Phase-C config keys (the
  installer keeps `ca_mode: offline` and carries the keys over, and aborts
  when the PKI files are missing); the egress kill switch froze the rules
  until the ipsets expired (removes them now); `volume_quota_action: stop`
  ran `docker compose stop` without a compose file; a manifest quota could
  raise the platform default; an unreadable manifest removed the chains.
  Second gate residuals: v4-mapped CIDRs with a prefix below 96 slipped past
  the IPv6 check (masked network decides now); YAML-valid spellings of
  `ca_mode`/`mtls_mode` made the installer fall back silently (strict,
  YAML-tolerant read with abort); the pre-health reconcile narrowed the
  serving slot of a failing blue-green deployment (union + restore at the
  teardown); the unknown branch let the ipset members expire (refreshed
  now); the daily sweep could hit a running deployment (skips in-flight
  directories).

- mTLS: a revoked certificate can still complete a TLS handshake until it expires (≤
  `mtls_cert_ttl_hours`) or Caddy is restarted; the API rejects it immediately through the
  binding. `optional` mode provides no protection and exists for migration only.
- Client CA rotation is not automated: after a purge, restore or suspected compromise every
  agent must enroll again; the runbook describes rotating the pool (old + new CA in the
  trust pool file, then drop the old one).
- Egress: DNS tunneling through the platform resolver, no filtering during the build phase,
  hostname entries follow DNS with up to 60 s delay.
- Quotas: measurement-based, not a hard filesystem cap; a volume can exceed its quota by what
  it writes between two checks.
- Docker address pools: the source-range match of the firewall is supplemented by the bridge
  interface match (live since 2026-12-21); pinning `default-address-pools` in the installer
  still needs a Docker daemon restart on existing hosts.
- GitHub App: verified live 2026-12-21 against a real App (`contents: read`); a
  clone/fetch race in a fresh checkout (parallel reconciler + manual reconcile)
  failed with `mismatched algorithms` and is fixed by per-checkout git locks.
- C5: decision only, no rootless mode.

## 7. Out of scope

Public domains/ACME (A2), production rung (A1), Ubuntu live matrix (A3), webhook trigger (B6),
dashboard, multi-user, cluster mode (Phase D).
