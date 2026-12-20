# Research: Building blocks for the in-house build (as of 2026-12-19)

Marking: **V** = read in official docs or in source, **U** = unverified or from memory.

## 1. Docker Engine, Compose, BuildKit

- Supported Debian versions per Docker docs: Debian 13 (trixie, stable) and Debian 12 (bookworm, oldstable) — https://docs.docker.com/engine/install/debian/ (**V**).
- Supported Ubuntu versions: 26.04 LTS (resolute), 24.04 LTS (noble), 22.04 LTS (jammy), 26.10 — https://docs.docker.com/engine/install/ubuntu/ (**V**).
- Current versions in December 2026: Engine 29.10.x, Compose v5.8.x, Buildx 0.39.x (several independent test reports, **U**).
- The convenience script `get.docker.com` is explicitly **not** recommended for production by Docker (https://docs.docker.com/engine/install/ubuntu/, https://get.docker.com) (**V**). The own installer therefore creates the signing key and the source in deb822 format itself, as described in the docs (**V**).
- Docker 29 accepts no API versions older than 1.44; older tools on the socket (e.g. older Traefik versions) break (third-party source, **U**).
- Docker 29 uses the containerd image store by default (third-party source, **U**).
- Published container ports bypass ufw; Docker refers for this to the `DOCKER-USER` chain (https://docs.docker.com/engine/network/packet-filtering-firewalls/) (**V**). Since Docker 28, ports published on `127.0.0.1` are no longer reachable from the network segment (third-party source, **U**).
- Debian packages `docker.io` (26.1.5) and Ubuntu packages (29.1.3) lag behind the official repository (**U**, several third-party sources).

## 2. Reverse Proxy

**Caddy** (recommendation)

- `tls internal` issues certificates from an own local CA: root plus intermediate, stored under `pki/authorities/local` in the data directory. Root lifetime 3600 days, intermediate 7 days (**V**, https://caddyserver.com/docs/caddyfile/directives/tls, https://caddyserver.com/docs/automatic-https). Leaf certificates are short-lived (12 hours, third-party source, **U**) and are renewed automatically.
- `caddy trust` and `caddy untrust` install or remove the root certificate in the local trust stores; `skip_install_trust` prevents the automatic installation (**V**).
- The PKI options allow an own root or an intermediate signed by an external root (`root`, `intermediate`) (**V**, https://caddyserver.com/docs/caddyfile/options). This allows keeping the root key offline.
- `local_certs` switches globally to the internal CA (**V**).
- Caddy has an admin API (default `localhost:2019`) through which `caddy trust` fetches the root certificate (**V**, `modules/caddypki/command.go`). Through the same API the configuration can be replaced at runtime.
- `acme_server` makes Caddy itself an ACME authority for other servers (**V**, docs, quoted in a technical article).
- Current version 2.11.x (third-party source, **U**).

**Traefik** — file provider for static certificates, ACME resolver with `caServer` for internal ACME authorities, Docker and Swarm provider via labels. No general admin API for dynamic routers; changes go through files, labels or key-value stores (**U**). For "agents create hosts at runtime", Caddy is simpler.

## 3. PKI

- Caddy `tls internal` is sufficient for v1: no additional CA software, certificates per host, automatic renewal.
- `step-ca` (Smallstep) is the alternative when a standalone ACME authority or an offline root with intermediate is needed. Caddy uses Smallstep libraries internally anyway (**V**, Caddy docs).
- For later hardening: create root offline, give the host only an intermediate (Caddy PKI options `root`/`intermediate`).

## 4. DNS

- dnsmasq from the Debian/Ubuntu sources suffices for a local wildcard zone: `address=/<domain>/<ip>` and `address=/dev.<domain>/<ip>` etc. (**U**).
- CoreDNS is the alternative, but needs a zone file or the `template` plugin (**U**).
- On Ubuntu the stub listener of systemd-resolved (`127.0.0.53:53`) blocks a DNS service on port 53; solution: `DNSStubListener=no` or binding only to the LAN IP (**U**).
- Recursion must be restricted to the LAN, otherwise the service is an open resolver (**U**).

## 5. TLS rules for the URL scheme

- A wildcard certificate covers exactly one label level: `*.<domain>` applies to `<project>.<domain>`, not to `<project>.dev.<domain>` (**U**, RFC 6125/9525). For the scheme, either per-host certificates or a SAN certificate with multiple wildcards are needed.
- Caddy `tls internal` issues its own certificates per host; thus the problem is avoided (**V**).
- HSTS preload: `.dev` and `.app` are preloaded, `.internal`, `.home.arpa` and `.local` are not (**V**, https://hstspreload.org/api/v2/status?domain=dev etc.). Under a preloaded TLD browsers enforce HTTPS and do not allow bypassing certificate errors; with an own CA, clients must have the CA installed, otherwise the domain is unreachable.
- `.local` is reserved for mDNS and collides with Avahi/Bonjour; `.internal` (RFC 9476) and `.home.arpa` (RFC 8375) are intended for private networks (**U**).

## 6. Accompanying components

- **Container registry**: for rollback it suffices to tag images locally with commit SHA and keep the last N states. A registry (registry:2, Zot) becomes necessary only when the host is rebuilt or multiple hosts need the same images (**U**).
- **Volume backups**: restic (encrypted, deduplicating) with local repository or S3/SFTP target (**U**).
- **Ref polling**: `git ls-remote` delivers the HEAD of a branch without API limit; for dated tags, `git fetch --tags` plus `git for-each-ref --sort=-creatordate` or the GitHub API with `published_at` are needed (**U**).
- **GitHub deploy keys** are per repository and read-only by default (**U**).

## Pitfalls for the one-liner installer

1. Ports 80/443 must be free; an existing web server or Docker container on these ports aborts the installation.
2. systemd-resolved on Ubuntu and port 53 (see above).
3. Debian packages `docker.io`, `containerd`, `runc` must be removed before installation from the Docker repository (**V**, Docker docs).
4. Docker and nftables: firewall rules must run via `iptables`/`DOCKER-USER`, not via nft tables (**V**, Docker docs).
5. The first connection to the own CA is unverified (TOFU) as long as the client does not yet know the CA. The installer must output the fingerprint of the root CA, and the client installer must verify it.
6. Without `ca-certificates curl gnupg` the first step already fails; the packages must be installed in advance.
7. On fresh cloud images often no firewall service runs; the DOCKER-USER rules must be actively set, otherwise containers reach the LAN.
