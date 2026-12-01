# syntax=docker/dockerfile:1.7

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
RUN pnpm run build && test -f dist/index.html

# ---- Stage 2: serve with nginx (non-root, port 8080) ----
FROM nginxinc/nginx-unprivileged:1.27-alpine
COPY --from=build /src/dist/ /usr/share/nginx/html/ui/
EXPOSE 8080
