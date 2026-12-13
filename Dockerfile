# syntax=docker/dockerfile:1.7
# The engine image of coraza-backend: apifwctl and the rule sets the engines run.
# Use the tag that is deployed, so a policy is checked against the same rules:
#   --build-arg ENGINE_IMAGE=registry.robi.com.bd/coraza/coraza-engine:<tag>
ARG ENGINE_IMAGE=registry.robi.com.bd/coraza/coraza-engine:dev

# ---- Stage 1: build the React app ----
FROM node:22-bookworm-slim AS build
# [CA] Uncomment both lines if the build needs the Robi proxy CA
# COPY robi.crt /usr/local/share/ca-certificates/robi.crt
# ENV NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/robi.crt
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0 \
    HUSKY=0
WORKDIR /src
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN corepack enable pnpm && pnpm install --frozen-lockfile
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
ENV NODE_ENV=production PORT=8080
WORKDIR /app
# Explicit modes: the CI checkout can be owner-only (0600, root), which uid
# 1000 cannot read. 0555 = readable by all, writable by no one.
COPY --chmod=0555 server/*.mjs ./server/
COPY --from=build --chmod=0555 /src/dist/ ./dist/
# Static binary and data; the console runs it to compile a policy before saving
COPY --from=engine /usr/local/bin/apifwctl /usr/local/bin/apifwctl
COPY --from=engine /opt/apifw/crs /opt/apifw/crs
ENV APIFWCTL_PATH=/usr/local/bin/apifwctl APIFW_CRS_DIR=/opt/apifw/crs
# numeric uid of the image's "node" user, so Kubernetes runAsNonRoot can verify it
USER 1000:1000
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/ui/auth/health || exit 1
CMD ["node", "server/index.mjs"]
