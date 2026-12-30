# syntax=docker/dockerfile:1.7
# The engine image of coraza-backend: apifwctl and the rule sets the engines run.
# Use the tag that is deployed, so a policy is checked against the same rules:
#   --build-arg ENGINE_IMAGE=registry.robi.com.bd/coraza/coraza-engine:<tag>
ARG ENGINE_IMAGE=

# ---- Stage 1: build the React app ----
FROM node:22-bookworm-slim AS build
# Robi proxy CA (optional): when robi-proxy-ca.crt is in the build context, trust
# the corporate TLS proxy for `pnpm install`. Append it to the system bundle (and
# Node reads it via NODE_EXTRA_CA_CERTS below). The [t] makes the source a
# wildcard, so a missing cert is skipped and non-proxy builds are unaffected.
COPY robi-proxy-ca.cr[t] /usr/local/share/ca-certificates/
# pnpm (Node) trusts it via NODE_EXTRA_CA_CERTS below; also append to the system
# bundle for any non-Node install step. node:22-slim ships no ca-certificates,
# so make the dir and only run update-ca-certificates if it exists.
RUN if [ -e /usr/local/share/ca-certificates/robi-proxy-ca.crt ]; then \
      mkdir -p /etc/ssl/certs; \
      cat /usr/local/share/ca-certificates/robi-proxy-ca.crt >> /etc/ssl/certs/ca-certificates.crt; \
      command -v update-ca-certificates >/dev/null && update-ca-certificates 2>/dev/null || true; \
    fi
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0 \
    HUSKY=0
WORKDIR /src
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
# Point Node (pnpm, corepack) at the proxy CA when it is present.
RUN corepack enable pnpm \
 && if [ -e /usr/local/share/ca-certificates/robi-proxy-ca.crt ]; then \
      export NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/robi-proxy-ca.crt; \
    fi \
 && pnpm install --frozen-lockfile
COPY . .
# Commit SHA shown in the UI; pass with --build-arg GIT_SHA=$CI_COMMIT_SHA
ARG GIT_SHA=unknown
ENV VITE_GIT_SHA=$GIT_SHA
RUN pnpm run build && test -f dist/index.html

# ---- The policy checker, from the engine image ----
FROM ${ENGINE_IMAGE} AS engine

# ---- Stage 2: console server (sign-in + Admin API gateway + static UI) ----
# Plain Node.js, no npm dependencies at runtime. Runs as the unprivileged
# "node" user on port 8080, like the nginx image it replaces; the code
# stays owned by root, so the process cannot modify it.
FROM node:22-alpine
# Remove the npm CLI and corepack -- the console only ever runs
# `node server/index.mjs` and ships no runtime npm dependencies, so npm/npx/
# corepack are dead weight that only drag in CVEs (cross-spawn, tar,
# brace-expansion, sigstore, ...). The Alpine package upgrade is done lower down,
# AFTER the proxy CA is installed: behind the TLS proxy apk cannot reach the
# mirror until it trusts that CA.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
           /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
ENV NODE_ENV=production PORT=8080
WORKDIR /app
# Explicit modes: the CI checkout can be owner-only (0600, root), which uid
# 1000 cannot read. 0555 = readable by all, writable by no one.
COPY --chmod=0555 server/*.mjs ./server/
COPY --from=build --chmod=0555 /src/dist/ ./dist/
# Static binary and data; the console runs it to compile a policy before saving.
# 0555: readable by uid 1000 whatever modes the engine image was built with.
# Without it, an engine image whose rule files only root can read gives
# "CRS pack ... has no rules/*.conf files" on every policy save.
COPY --from=engine --chmod=0555 /usr/local/bin/apifwctl /usr/local/bin/apifwctl
COPY --from=engine --chmod=0555 /opt/apifw/crs /opt/apifw/crs
# the CRS signing key, for CRS_SYNC_ENABLED (verified when the engine image was built)
COPY --from=engine --chmod=0444 /opt/apifw/crs-key.asc /opt/apifw/crs-key.asc
ENV APIFWCTL_PATH=/usr/local/bin/apifwctl APIFW_CRS_DIR=/opt/apifw/crs
# Robi proxy CA (optional): the console runs apifwctl (Go) at runtime to check
# and fetch the latest CRS release over HTTPS (the "Console (policy checker)"
# schedule), so its trust store must include the corporate TLS-proxy CA. Append
# to the bundle Go reads; must be root, so before USER. [t] -> no-op without a cert.
COPY robi-proxy-ca.cr[t] /usr/local/share/ca-certificates/
RUN [ -e /usr/local/share/ca-certificates/robi-proxy-ca.crt ] \
      && cat /usr/local/share/ca-certificates/robi-proxy-ca.crt >> /etc/ssl/certs/ca-certificates.crt || true; \
    apk --no-cache upgrade || true
# numeric uid of the image's "node" user, so Kubernetes runAsNonRoot can verify it
USER 1000:1000
# The policy checker must work as the user the console runs as: compile a
# policy against every rule set here, so a broken image fails its build.
RUN set -e; for dir in /opt/apifw/crs/*/; do \
      v="$(basename "$dir")"; \
      printf 'format: 1\nid: image-selftest\nname: Image self-test\nmode: monitor\nwaf:\n  crs_version: "%s"\n  blocking_paranoia: 4\n  inbound_threshold: 5\n  outbound_threshold: 4\n  request_body_limit: 131072\n  allowed_methods: [GET]\n' "$v" > /tmp/selftest.yaml; \
      apifwctl policy validate -crs-dir /opt/apifw/crs /tmp/selftest.yaml; \
    done; rm -f /tmp/selftest.yaml
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/ui/auth/health || exit 1
# --disable-sigusr1: the signal SIGUSR1 must not open Node's debugger, which
# can run any code in the console and read the gateway's admin key.
CMD ["node", "--disable-sigusr1", "server/index.mjs"]
