# Phase E — TOTP im Dashboard, Browser-Zertifikate entfallen, Agent-Einrichtung in einem Schritt

Planned: 2026-12-23 on the operator's decision (`docs/intent/totp-dashboard.md`).
Basis: `docs/spec/06-sicherheit.md` (T5, T7, T12), `docs/spec/07-dashboard.md`,
`docs/spec/02-agenten-api.md` (Client certificates), `docs/spec/05-installer.md`,
`docs/plan/phaseC.md` (mTLS), `docs/plan/phaseD.md` (Dashboard).

Live systems: `test-03` (`test-03.lan`, 10.10.10.31) is the hosting host with the dashboard
(`mtls_mode: required`, `mtls_cert_ttl_hours: 168`, operator account `admin`).
`test-04` (`test-04.lan`) is the agent machine and an attached host; it is remote
(public dynamic address) and is **not** touched in this phase — the agent path is verified
against `test-03` itself (enrollment over `enroll.<domain>` with a locally generated key).

## 0. Scope

| Item | Deliverable |
|---|---|
| E1 | TOTP (RFC 6238) as a mandatory second factor in the dashboard login; enrollment in setup and on the account page; recovery through a new setup code from the host |
| E2 | The dashboard site carries no `client_auth`; API, agents and server↔server keep mTLS unchanged |
| E3 | The browser PKCS#12 path disappears: API endpoints, enroll page, `export-p12`, PKCS#12 builder, dashboard forms and the cert page |
| E4 | Hebel 1: one dashboard action mints the agent token **and** its enrollment token and prints a ready installer line (`--setup-file`) |
| E5 | Hebel 2: default client-certificate lifetime 168 h → 8760 h |
| E6 | Tests: unit tests, adapted e2e suites, live verification on `test-03` |

Out of scope: public operation itself (ACME), passkeys, several operator accounts, a QR
code for the `otpauth://` URI, a release.

## 1. Contracts

**TOTP.** HMAC-SHA1, 6 digits, 30 s period, ±1 step tolerance, secret = 20 random bytes as
RFC 4648 base32 (no padding). `otpauth://totp/aiploy:<username>?secret=…&issuer=aiploy&
algorithm=SHA1&digits=6&period=30`. The secret is shown **once** (as text, no QR) and stored
encrypted at rest with the existing store helpers (AES-GCM under `<state_dir>/master.key`,
`credentials` table, platform scope, new kind) — no new key management. Replay protection:
the last accepted step is persisted and a code for a step ≤ the last accepted one is
refused; the check-and-update must not be racy inside the daemon. TOTP failures count
towards the existing lockout (5 failures / 15 min) and the per-address login limit
(10 / min). The seed never appears in a log, an audit row or a response other than the
one-time display.

**Login flow (pending state, no session before TOTP).**

1. `POST /login` (username, password, `_csrf`) → password verified. No `dashboard_sessions`
   row is created yet.
2. TOTP enrolled → `303 /login/totp`; no TOTP yet (existing account, or after a reset) →
   `303 /login/totp-setup`.
3. The pending state is server-side, in memory, single use, 5 minutes, bound to the source
   address, referenced by a random id in a `__Host-` cookie (Secure, HttpOnly, SameSite=Lax,
   Max-Age 300).
4. `POST /login/totp` (code) → verified → session created → `303 /hosts/local`.
5. `GET /login/totp-setup` shows secret and URI once; `POST /login/totp-setup` (code)
   activates the seed and creates the session.
6. Failure anywhere: the existing generic message, HTTP 200 with the form re-rendered, CSRF
   rotated; audit `dashboard.login_failed` / `dashboard.totp_failed`; success audit
   `dashboard.login` after TOTP.

**Setup and recovery.** `/setup` with a one-time code sets the password **and clears the
TOTP seed**, so the next login runs through enrollment — that is the documented recovery
when the seed is lost. `aiployd operator set` clears the seed as well. The account page
allows re-enrollment with the current password plus a valid code.

**Dashboard site.** Rendered without a `client_auth` block in every mode; identity stamps,
`X-Real-IP` and the generation marker stay. `VerifyMTLSRendered` requires `client_auth`
(mode, trust pool) on the API block only and **fails** when the dashboard block carries
one. The in-process dispatch of the local host no longer needs a client certificate:
`mtlsBindingOK` treats a dispatched request as authenticated by the dashboard session
(the dispatch marker lives in the request context and cannot be set over HTTP). External
API callers are unchanged: `mtls_mode: required` still rejects a request without a bound
certificate.

**Bundled agent setup.** One dashboard action: `POST /v1/tokens` (name, role, scope) then
`POST /v1/mtls/enroll-tokens` (`token_id` = the new token's id, label, TTL ≤ 10080 min).
If the second call fails, the new token is revoked again (`DELETE /v1/tokens/{id}`). With
`mtls_mode: off` only the token is created, with a hint. Both secrets are shown once in a
single one-shot block together with a ready installer line; the one-shot store therefore
carries several labelled lines per item.

**Installer.** `install-agent.sh` accepts `--setup-file F` (mode 0600 or stricter; lines
`token=<value>` and `enroll_token=<value>`, unknown keys are an error) and
`AIPLOY_ENROLL_TOKEN` next to the existing `AIPLOY_TOKEN`; explicit flags win over the
file, the file wins over the environment. `aiploy mtls enroll` reads
`AIPLOY_ENROLL_TOKEN` when `--enroll-token-file` is absent. No secret in argv, in a log or
in the output.

**Lifetime.** `config.Defaults().MTLSCertTTLHours` 168 → 8760, the installer fallback and
its help text follow. Hosts with a persisted value keep it; only newly issued certificates
are affected.

## 2. Passes

| Pass | Lanes | Content |
|---|---|---|
| 1 | A ‖ B | **A:** E1 in `internal/dashboard`, `internal/store` (dashboard/credentials), `cmd/aiployd`. **B:** E2 rendering and verification in `internal/proxy`, E5 in `internal/config` and `install/install-host.sh`, installer flags in `install/install-agent.sh`, hint texts in `internal/settings` |
| 2 | C | E3 end to end (API, enroll page, store, PKCS#12, CLI, dashboard routes/templates/cert page) plus E4 and the dispatch exemption |
| 3 | D ‖ E | **D:** e2e suites (`browser-cert.sh` → `totp.sh`, `dashboard.sh`, `guarded-switch.sh`, `full-function.sh`). **E:** docs (README, specs 02/05/06/07, runbook) |
| 4 | — | Build, state backup, deploy to `test-03`, live verification, rollback if needed |

Every pass ends with `go build ./...`, `go vet ./...` and `go test ./...` exit 0 (lanes run
scoped checks only; the full suite runs once, after reconciliation), a commit and a line in
`docs/plan/phase1-fortschritt.md`.

## 3. Verification

Unit: TOTP vectors (RFC 6238 test vectors), replay, drift, pending-state expiry and
single use, lockout and rate limit on TOTP failures, seed never rendered twice, setup code
clears the seed, dispatch without a certificate succeeds while an external request without
a certificate is rejected, dashboard block without `client_auth` in every mode, startup
verification fails on a dashboard block with `client_auth`, bundled action with rollback,
setup-file parsing (mode, unknown keys, precedence).

Live on `test-03` (after a state backup): dashboard answers **without** a client
certificate; login requires password **and** code; a wrong code, a replayed code and a code
from the wrong step are refused; the secret is shown once; a lost seed is recovered with
`aiployd operator setup-code`; `https://api.test-03.lan` still rejects a request without a
certificate; an existing agent certificate still works; the bundled action produces a token
and an enrollment token that enroll a certificate and authorize an API call; a newly issued
certificate carries the raised lifetime; the adapted e2e suites pass.

## 4. Risks and rollback

- **Dispatch exemption** is the one change that weakens a check: it must be limited to
  requests marked as in-process dispatched, never to a header an HTTP client could send.
- **Startup verification** must not reject a persisted Caddyfile that the new binary has
  just re-rendered; the verification runs after `ReloadProxy`.
- **Guarded switch**: the `client_certificate_missing` precondition stays (it now protects
  agents, not the browser); its hint texts lose the browser wording.
- **Leftovers**: the `browser` operator token and its certificates stay in the database.
  They are not revoked automatically; the runbook gets a manual cleanup step
  (`aiploy mtls revoke <serial>`, `DELETE /v1/tokens/<id>`).
- **Rollback**: state backup (database, PKI, config) before the deploy; restore the previous
  binaries and the backup to return to the p12 path.
