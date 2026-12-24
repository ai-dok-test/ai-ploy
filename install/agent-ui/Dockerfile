# Agent-UI: OpenCode + OMOS als Container auf dem Hosting-Host
# (Plan docs/plan/agent-ui.md §4.1).
#
# Basis: Bun auf Alpine — das offizielle OpenCode-Image
# (ghcr.io/anomalyco/opencode) enthaelt weder Bun noch Node noch git,
# OMOS braucht aber bunx. Das opencode-Binary ist musl-statisch und
# laeuft deshalb auch hier. Beide Tags sind gepinnt (kein 'latest'):
# Supply-Chain-Haertung (T8).

FROM ghcr.io/anomalyco/opencode:2.6.4 AS opencode

FROM oven/bun:1-alpine

# Architektur des aiploy-Clients im Build-Kontext (amd64|arm64).
# Der Installer legt die Datei aiploy-<arch> in den Build-Kontext.
ARG AIPLOY_ARCH=amd64

# Das Basis-Image bringt den Benutzer 'bun' mit uid 1000 mit; uid 1000
# gehoert dem Agenten (Haeertungsliste §3.2), also wird 'bun' entfernt.
# git: der Agent arbeitet mit Git, jq: Werkzeug im Container.
RUN apk add --no-cache git ca-certificates jq \
 && (deluser bun 2>/dev/null || true) \
 && (delgroup bun 2>/dev/null || true) \
 && adduser -D -u 1000 -h /home/opencode opencode \
 && mkdir -p /workspace /home/opencode/.config/aiploy \
 && chown -R opencode:opencode /workspace /home/opencode/.config

COPY --from=opencode /usr/local/bin/opencode /usr/local/bin/opencode

# Der aiploy-Client kommt aus dem verifizierten Release (statisch gelinkt,
# CGO_ENABLED=0) und wird vom Installer in den Build-Kontext gelegt —
# nicht aus dem Internet geholt.
COPY aiploy-${AIPLOY_ARCH} /usr/local/bin/aiploy

COPY entrypoint.sh /usr/local/bin/agent-ui-entrypoint.sh
RUN chmod 0755 /usr/local/bin/agent-ui-entrypoint.sh /usr/local/bin/aiploy

USER opencode
WORKDIR /workspace
ENV HOME=/home/opencode
ENTRYPOINT ["/usr/local/bin/agent-ui-entrypoint.sh"]
