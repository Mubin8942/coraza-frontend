/**
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
// Client for the console server's firewall endpoints (server/firewall.mjs).
import { APP_BASE, clusterBase } from './cluster';
import { CONSOLE_REQUEST_HEADER } from './constant';

export type Mode = 'monitor' | 'staging' | 'blocking';
export type EffectiveMode = Mode | 'off';
export type SwitchMode = 'none' | 'monitor' | 'off';
export const MODES: Mode[] = ['monitor', 'staging', 'blocking'];

export type Scope = { path?: string; path_prefix?: string; methods?: string[]; sources?: string[] };
export type Exclusion = {
  id: string;
  description?: string;
  rules?: number[];
  tags?: string[];
  targets?: string[];
  scope?: Scope;
  expires?: string;
};
export type RateLimit = {
  id: string;
  description?: string;
  mode?: 'enforce' | 'monitor';
  scope?: Scope;
  key: string[];
  limit: number;
  window: string;
  burst?: number;
  sliding?: boolean;
  on_store_error?: 'local' | 'allow' | 'deny';
};
export type AccessLists = {
  mode?: 'enforce' | 'monitor';
  trusted_sources?: string[];
  ip?: { allow?: string[]; deny?: string[] };
  geo?: { allow?: string[]; deny?: string[]; on_unknown?: 'allow' | 'deny' };
};
/** A policy document, format 1 (docs/operations/policy-reference.md in coraza-backend). */
export type PolicyKind = 'base' | 'addon';
export type Policy = {
  format: 1;
  id: string;
  /** absent means base; an add-on is merged into base policies (internal/policy/compose.go) */
  kind?: PolicyKind;
  name?: string;
  description?: string;
  /** absent on an add-on: it follows the base policy it is merged into */
  mode?: Mode;
  waf: {
    disabled?: boolean;
    mode?: Mode;
    crs_version?: string;
    blocking_paranoia?: number;
    detection_paranoia?: number;
    inbound_threshold?: number;
    outbound_threshold?: number;
    request_body_limit?: number;
    arguments_limit?: number;
    allowed_methods?: string[];
    allowed_content_types?: string[];
    disabled_rules?: number[];
    staged_rules?: number[];
    enforce_only?: number[];
    exclusions?: Exclusion[];
    rules_before?: string;
    rules_after?: string;
  };
  access?: AccessLists;
  rate_limits?: RateLimit[];
};

export type PolicyUser = { kind: 'default' | 'route' | 'service' | 'plugin_config'; id: string; name: string };
export type PolicyItem = { id: string; rev: string; updated?: number; project: string | null; policy: Policy; usedBy: PolicyUser[] };
export const isAddon = (p?: Pick<Policy, 'kind'> | null) => p?.kind === 'addon';
/** what an add-on may hold besides its name: the rest belongs to the base policy */
export const toAddon = (p: Policy): Policy => ({
  format: 1,
  id: p.id,
  kind: 'addon',
  name: p.name,
  description: p.description,
  waf: {
    staged_rules: p.waf.staged_rules,
    disabled_rules: p.waf.disabled_rules,
    exclusions: p.waf.exclusions,
    rules_before: p.waf.rules_before,
    rules_after: p.waf.rules_after,
  },
  access: p.access,
  rate_limits: p.rate_limits,
});
export type SwitchState = { mode: SwitchMode; reason?: string; by?: string; at?: string };
export type Engine = {
  address: string;
  reachable: boolean;
  ready: boolean;
  error?: string;
  version?: string;
  coraza?: string;
  crs?: string[];
  rejected?: Record<string, string>;
  geoip?: boolean;
  crsSync?: CrsSync;
};
/** One engine as the Overview watches it: GET /engines/monitor. Rates are per second since the last reading. */
export type EngineLive = {
  address: string;
  reachable: boolean;
  ready: boolean;
  error?: string;
  version?: string;
  coraza?: string;
  crs?: string[];
  geoip?: boolean;
  firewallApplied?: boolean | null;
  capacity?: { concurrent: number | null; large: number | null; queueWaitMs: number | null };
  metrics?: boolean;
  uptimeSec?: number | null;
  cpuCores?: number | null;
  rssBytes?: number | null;
  heapBytes?: number | null;
  goroutines?: number | null;
  openFds?: number | null;
  inflight?: number | null;
  inflightLarge?: number | null;
  connections?: number | null;
  inspections?: number;
  failed?: number;
  perSec?: number | null;
  failedPerSec?: number | null;
  queueWaitMs?: number | null;
  policies?: number | null;
  rejected?: number | null;
  syncAgeSec?: number | null;
  bodyOverLimit?: number | null;
};
/** The Overview's own windows, from half an hour to sixty days. */
export const MONITOR_RANGES = ['30m', '1h', '6h', '24h', '7d', '30d', '60d'] as const;
export type MonitorRange = (typeof MONITOR_RANGES)[number];
/** How the time axis names a monitor window: by the time of day, or by the day. */
export const axisRange = (r: MonitorRange): ChartRange => (r === '24h' ? '24h' : r === '7d' || r === '30d' || r === '60d' ? '7d' : '1h');
export type EngineMonitor = {
  window: { range: MonitorRange; step: number; start: number; end: number };
  engines: { configured: boolean; error?: string; list: EngineLive[] };
  events:
    | null
    | { error: string }
    | {
        dispositions: Counts;
        previous: Counts;
        status: Record<string, number>;
        p50: number | null;
        p95: number | null;
        p99: number | null;
        firewallMs: number | null;
        timeline: { t: number; d: Counts; ok: number; failed: number; p50: number | null; p95: number | null; p99: number | null; firewall: number | null }[];
      };
};

/** The scheduled Core Rule Set sync, of one engine or of the console's checker. */
export type CrsSync = {
  enabled: boolean;
  at?: string;
  next?: string | null;
  running?: boolean;
  last?: { started?: string; finished?: string; latest?: string; added?: string[]; errors?: string[] } | null;
  error?: string;
};

// the rule sets of an image when no engine says what it has
const IMAGE_CRS = ['4.31.0', '4.25.2'];
const semverDesc = (a: string, b: string) => {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pb[i] ?? 0) - (pa[i] ?? 0);
  return 0;
};
/**
 * The rule sets a policy can name: those every engine that answered has, so a
 * policy is never pinned to a version one engine lacks (that engine would
 * refuse it). The policy's own version stays in the list whatever happens.
 */
export const crsChoices = (engines: Engine[] | undefined, current?: string) => {
  const lists = (engines ?? []).filter((e) => e.reachable && e.crs?.length).map((e) => e.crs as string[]);
  const common = lists.length ? lists.reduce((acc, l) => acc.filter((v) => l.includes(v))) : IMAGE_CRS;
  return [...new Set([...common, ...(current ? [current] : [])])].sort(semverDesc);
};
export type FwStatus = {
  installed: boolean;
  disabled: boolean;
  defaultPolicy: string;
  settings: { onError: 'pass' | 'reject'; onTimeout: 'pass' | 'reject'; bodyLimit: number; limitsStore: string; events: boolean } | null;
  switch: SwitchState;
  access: (AccessLists & { reason?: string; by?: string; at?: string }) | null;
  engines: { configured: boolean; error?: string; list: Engine[] };
  checker: boolean;
  checkerSync?: CrsSync;
  events: boolean;
  policies: number;
};
export type RouteBinding = {
  id: string;
  name: string;
  uris: string[];
  disabled: boolean;
  project: string | null;
  policy: string;
  /** add-on policies merged into it, from where the policy is bound */
  addons: string[];
  via: 'route' | 'plugin_config' | 'service' | 'default';
  missing: boolean;
  mode: EffectiveMode | null;
};
export type Bindings = {
  installed: boolean;
  defaultPolicy: string;
  routes: RouteBinding[];
  services: { id: string; name: string; project: string | null; policy: string | null; addons: string[] }[];
  policies: { id: string; mode?: Mode; kind: PolicyKind; project: string | null }[];
};
export type Disposition = 'clean' | 'bypassed' | 'flagged' | 'staged' | 'monitored' | 'uninspected' | 'blocked' | 'rejected';
export const DISPOSITIONS: Disposition[] = ['blocked', 'monitored', 'rejected', 'uninspected', 'flagged', 'staged', 'bypassed', 'clean'];
export type Finding = {
  control: string;
  rule_id?: number;
  name?: string;
  message?: string;
  severity?: string;
  category?: string;
  /** the paranoia level the rule belongs to */
  paranoia?: number;
  data?: string;
  /** found, not enforced (a staged rule, a monitored limit or list) */
  staged?: boolean;
  blocking?: boolean;
  targets?: { variable: string; key?: string; value?: string }[];
};
/** One plugin's handler and how long it took (apifw.timing.plugins). */
export type PluginTime = { name: string; phase?: string; ms: number };
/** Where the time to serve a request went (apifw.timing, template revision 10). */
export type FwTiming = {
  total_ms?: number;
  upstream_ms?: number;
  gateway_ms?: number;
  plugins_ms?: number;
  firewall_ms?: number;
  engine_ms?: number;
  plugins?: PluginTime[];
  dropped?: number;
};
/** The fields the Events page reads (docs/architecture/event-schema.md in coraza-backend). */
export type FwEvent = {
  '@timestamp': string;
  event_id: string;
  event?: { duration_ms?: number };
  apifw: {
    disposition: Disposition;
    reason?: string;
    would_reject?: string;
    incident_id?: string;
    mode?: string;
    /** the emergency switch, not the policy, chose the mode */
    mode_forced?: boolean;
    rule_ids?: number[];
    exclusions?: string[];
    limits?: string[];
    access?: string[];
    findings?: Finding[];
    policy?: { id: string; rev?: string };
    waf?: { inbound_score?: number; inbound_threshold?: number; block_rule?: number };
    engine?: { status: string; latency_ms?: number };
    timing?: FwTiming;
  };
  source?: { ip?: string; geo?: { country_iso_code?: string } };
  http?: { request?: { method?: string }; response?: { status_code?: number } };
  url?: { domain?: string; path?: string };
  route?: { id?: string; name?: string };
  consumer?: { name?: string };
  upstream?: { address?: string; status_code?: number };
  user_agent?: { original?: string };
};

export class FwRequestError extends Error {
  constructor(
    public status: number,
    public code: string,
    public detail?: string
  ) {
    super(code);
  }
}

const call = async <T>(path: string, init?: { method: string; body?: unknown }, base = APP_BASE): Promise<T> => {
  const res = await fetch(`${base}/fw${path}`, {
    credentials: 'same-origin',
    method: init?.method,
    body: init?.body === undefined ? undefined : JSON.stringify(init.body),
    headers: {
      [CONSOLE_REQUEST_HEADER]: '1',
      ...(init?.body === undefined ? {} : { 'content-type': 'application/json' }),
    },
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new FwRequestError(res.status, body?.error || 'generic', body?.detail);
  return body as T;
};

export type SaveResult = { id: string; rev: string; compiled: boolean; message: string };

export const fwApi = {
  status: () => call<FwStatus>('/status'),
  // an add-on stored without a waf section reads as an empty one
  policies: () =>
    call<{ defaultPolicy: string; policies: PolicyItem[] }>('/policies').then((d) => ({
      ...d,
      policies: d.policies.map((p) => ({ ...p, policy: { ...p.policy, waf: p.policy.waf ?? {} } })),
    })),
  check: (policy: Policy) => call<{ ok: boolean; compiled: boolean; message: string }>('/policies/check', { method: 'POST', body: { policy } }),
  /** rev: the revision that was edited, null for a new policy */
  save: (policy: Policy, rev: string | null, project?: string | null) =>
    call<SaveResult>(`/policies/${encodeURIComponent(policy.id)}`, { method: 'PUT', body: { policy, rev, project } }),
  remove: (id: string) => call<object>(`/policies/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  bindings: () => call<Bindings>('/bindings'),
  /** add: the add-on policies merged into it; omitted keeps none */
  bind: (kind: 'route' | 'service', id: string, policy: string | null, add: string[] = []) =>
    call<object>('/bindings', { method: 'PUT', body: { kind, id, policy, add } }),
  checkCombination: (policy: string, add: string[]) =>
    call<{ ok: boolean; compiled: boolean; message: string }>('/bindings/check', { method: 'POST', body: { policy, add } }),
  setSwitch: (mode: SwitchMode, reason: string) => call<{ switch: SwitchState }>('/switch', { method: 'PUT', body: { mode, reason } }),
  saveAccess: (access: AccessLists, reason: string) => call<object>('/access', { method: 'PUT', body: { access, reason } }),
  testAccess: (ip: string) =>
    call<{ ip: string; country: string | null; refused: string | null; trusted: boolean; enforced: boolean }>(`/access/test?ip=${encodeURIComponent(ip)}`),
  events: (q: URLSearchParams) => call<{ total: number; pageSize: number; events: FwEvent[] }>(`/events?${q}`),
  summary: () => call<{ dispositions: Partial<Record<Disposition, number>> }>('/events/summary'),
  overview: (range: ChartRange) => call<EventsOverview>(`/events/overview?range=${range}`),
  eventsHealth: () => call<EventsHealth>('/events/health'),
  monitor: (range: MonitorRange) => call<EngineMonitor>(`/engines/monitor?range=${range}`),
  projects: (range: ChartRange) => call<{ window: EventWindow; projects: ProjectInfo[] }>(`/projects?range=${range}`),
  createProject: (name: string, description: string) => call<object>('/projects', { method: 'POST', body: { name, description } }),
  renameProject: (name: string, to: string) =>
    call<{ name: string; moved: Record<string, number> }>(`/projects/${encodeURIComponent(name)}`, { method: 'PATCH', body: { name: to } }),
  deleteProject: (name: string) => call<object>(`/projects/${encodeURIComponent(name)}`, { method: 'DELETE' }),
};

/** What Central's own pages read from one cluster, whichever page is open. */
export const fwAt = (cluster: string) => {
  const get = <T>(path: string) => call<T>(path, undefined, clusterBase(cluster));
  return {
    status: () => get<FwStatus>('/status'),
    bindings: () => get<Bindings>('/bindings'),
    events: (q: URLSearchParams) => get<{ total: number; events: FwEvent[] }>(`/events?${q}`),
    overview: (range: ChartRange) => get<EventsOverview>(`/events/overview?range=${range}`),
  };
};

/** The periods the Dashboard and Projects pages chart. */
export type ChartRange = '1h' | '24h' | '7d';
export const CHART_RANGES: ChartRange[] = ['1h', '24h', '7d'];
/** Times in milliseconds: steps of `step` from `start`, the last one still running at `end`. */
export type EventWindow = { range: ChartRange; step: number; start: number; end: number };
export type Counts = Partial<Record<Disposition, number>>;
export type Ranked<K = string> = { key: K; n: number };

/** What the Dashboard charts (server/firewall.mjs, GET events/overview): counts only. */
export type EventsOverview = {
  window: EventWindow;
  dispositions: Counts;
  /** the period of the same length before the window */
  previous: Counts;
  timeline: { t: number; d: Counts }[];
  /** among threats: rules matched, stopped, or would have been */
  categories: Ranked[];
  rules: Ranked<number>[];
  countries: Ranked[];
  routes: { id: string; name: string; n: number; d: Counts }[];
  /** why requests were stopped (apifw.reason) */
  reasons: Ranked[];
  /** the round trip to the engine, added to each inspected request; null without inspected requests */
  inspection: { n: number; p50: number | null; p95: number | null; p99: number | null };
};

/** A project: what holds its label, and the events of its routes in the window (null: not known). */
export type ProjectInfo = {
  name: string;
  description: string;
  /** made on the Projects page (and so deletable there), not only named by labels */
  saved?: boolean;
  routes: number;
  services: number;
  policies: number;
  events: number | null;
  activity: { dispositions: Counts; timeline: { t: number; n: number; threats: number }[]; categories: Ranked[] } | null;
};

/** Each hop an event takes from the gateway to this console. */
export type EventsHealth = {
  gateway: { installed: boolean; sends: boolean };
  store: { configured: boolean; reachable?: boolean; error?: string };
  stream: { exists: boolean; total?: number; latest?: string | null } | null;
};

export const newPolicy = (): Policy => ({
  format: 1,
  id: '',
  mode: 'monitor',
  waf: {
    crs_version: '4.31.0',
    blocking_paranoia: 1,
    inbound_threshold: 5,
    outbound_threshold: 4,
    request_body_limit: 131072,
    allowed_methods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  },
});

/** The exclusion the Events page suggests for one finding: this rule, this field, this path and method. */
export const exclusionFrom = (p: { rule?: number; target?: string; path?: string; method?: string }): Exclusion | null => {
  if (!p.rule) return null;
  return {
    id: `rule-${p.rule}`,
    rules: [p.rule],
    ...(p.target ? { targets: [p.target] } : {}),
    scope: { ...(p.path ? { path: p.path } : {}), ...(p.method ? { methods: [p.method] } : {}) },
  };
};

/**
 * Adds an exclusion to a policy's list, merging into one that already has the
 * same id instead of appending a duplicate (which the engine rejects as "the
 * id is used twice"). Excluding the same rule again then just adds its target
 * to the existing exclusion, keeping that exclusion's scope.
 */
export const mergeExclusion = (list: Exclusion[], add: Exclusion): Exclusion[] => {
  const idx = list.findIndex((x) => x.id === add.id);
  if (idx < 0) return [...list, add];
  const uniq = <T,>(a?: T[], b?: T[]): T[] | undefined => {
    const merged = Array.from(new Set([...(a ?? []), ...(b ?? [])]));
    return merged.length ? merged : undefined;
  };
  const ex = list[idx];
  const merged: Exclusion = { ...ex, rules: uniq(ex.rules, add.rules), tags: uniq(ex.tags, add.tags), targets: uniq(ex.targets, add.targets) };
  return list.map((x, i) => (i === idx ? merged : x));
};

// what an exclusion can name; a rule that matched anywhere else cannot be narrowed to a field
const COLLECTIONS = ['ARGS', 'ARGS_GET', 'ARGS_POST', 'ARGS_NAMES', 'REQUEST_COOKIES', 'REQUEST_HEADERS'];
export const targetOf = (f: Finding): string | undefined => {
  const hit = f.targets?.find((x) => COLLECTIONS.includes(x.variable) && x.key && /^[A-Za-z0-9_.[\]-]{1,128}$/.test(x.key));
  return hit ? `${hit.variable}:${hit.key}` : undefined;
};
