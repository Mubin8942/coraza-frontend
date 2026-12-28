<div align="center">

# API Firewall Console

**The web console for the Robi API Firewall — a Coraza + AI Shield WAF for APIs.**

Manage firewall policies, read security events, and tune the two inspection
engines (Coraza and AI Shield) across one cluster or a whole fleet.

</div>

![Dashboard](docs/screenshots/dashboard.png)

---

## What it is

The API Firewall Console is a React + Node single application that drives the
Robi API Firewall. It is a read/write front end over three things:

- **the firewall gateway's Control API** — policies, bindings, the cluster-wide
  switch, engine health;
- **OpenSearch** — the security events the firewall and AI Shield write;
- **the AI Shield bridge** — the status of the second inspection engine in each
  gateway pod.

It runs in two modes:

| Mode | What it shows |
|---|---|
| **Edge** | one cluster: its policies, events, engines and AI Shield settings |
| **Central** | a fleet: every cluster side by side, with its events and AI Shield aggregated, through the relay |

An administrator chooses the mode in the console; no redeploy is needed.

## Screenshots

| Firewall events | AI Shield events | AI Shield tuning |
|---|---|---|
| ![Firewall events](docs/screenshots/firewall-events.png) | ![AI Shield events](docs/screenshots/ai-shield-events.png) | ![Tuning](docs/screenshots/tuning.png) |

## Features

- **Firewall Overview** — traffic, blocks, top threats, and the health of every
  Coraza engine, over 1 h / 24 h / 7 d.
- **Policies** — a visual editor for WAF policies, add-on policies, rule
  exclusions, rate limits and access lists, with a live policy check.
- **Events** — every request the firewall and AI Shield saw, with a
  plain-language reason for each decision, time-to-serve breakdown, per-rule
  scoring, filters, live refresh and downloadable reports (PDF / Word / Excel).
- **AI Shield** — the second engine (open-appsec): its Overview, its own Events
  page, and a **Tuning** page to set its mode and threshold, add exceptions by
  hand or from a finding, mark trusted sources, and never-inspect routes.
- **Central (fleet)** — a Dashboard, Firewall Overview and AI Shield Overview
  that sum every cluster, plus events merged across clusters.
- **Admin Area** — users, roles, local or Microsoft sign-in, the cluster
  registry (Central), the Coraza and AI Shield engine pages, and an audit trail.

## Architecture

```mermaid
flowchart LR
  user([Operator]) --> console

  subgraph pod[Console pod]
    console["API Firewall Console<br/>(React + Node)"]
  end

  console -->|Control API| gw["Firewall gateway<br/>(apifw plugins)"]
  console -->|events| os[(OpenSearch)]
  console -->|AI Shield status| bridge["AI Shield bridge"]
  console -->|settings & users| etcd[(etcd)]

  subgraph gwpod[Gateway pod]
    gw --> coraza["Coraza engine"]
    gw --> bridge --> agent["AI Shield agent<br/>(open-appsec)"]
  end
```

- **Edge** talks to its own cluster's gateway, OpenSearch and AI Shield bridge.
- **Central** holds no gateway of its own: it reaches each cluster's console
  through the **relay**, with that cluster's token, and merges the results in
  the browser.
- The console server ships **no runtime npm dependencies** — it is plain Node
  (`server/*.mjs`) plus the built assets (`dist/`); reports are generated with
  Node built-ins only.

## Getting started

Prerequisites: **Node 20+** and **pnpm**.

```bash
pnpm install
pnpm dev          # Vite dev server + the console API
```

Build and run the production server:

```bash
pnpm build        # -> dist/
node server/app.mjs
```

### Configuration

The server reads its configuration from the environment. The essentials:

| Variable | Meaning |
|---|---|
| `ETCD_URL` | where console users and settings are stored |
| `SESSION_SECRET` | signs session cookies (≥ 32 chars) |
| `LOCAL_LOGIN` | `true` for local accounts, `false` for Microsoft sign-in only |
| *(edge)* `APISIX_ADMIN_URL`, `ENGINE_STATUS_URL`, `OPENSEARCH_URL` | the cluster's gateway Control API, Coraza engine status and events store |

In **Central** mode the per-cluster wiring is dropped — clusters are reached
through the relay instead. The Helm chart sets these for each mode.

## Project layout

```
src/            the console (React, Mantine, TanStack Router)
  components/   firewall, ai (AI Shield), fleet (Central), events, charts, admin
  config/       typed API clients and models
  locales/      en, de, es, tr, zh
server/         the console API (plain Node, no runtime deps)
docs/           screenshots and notes
```

## Testing

```bash
pnpm test        # Vitest (components, config)
pnpm lint
pnpm tsc         # type check
node --test server/test   # the console API
```

---

Part of the Robi API Firewall. The gateway, Coraza engine and AI Shield bridge
live in the `coraza-backend` repository.
