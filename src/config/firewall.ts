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
import { BASE_PATH, CONSOLE_REQUEST_HEADER } from './constant';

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
  data?: string;
  targets?: { variable: string; key?: string; value?: string }[];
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
    rule_ids?: number[];
    exclusions?: string[];
    limits?: string[];
    access?: string[];
    findings?: Finding[];
    policy?: { id: string; rev?: string };
    waf?: { inbound_score?: number; inbound_threshold?: number };
    engine?: { status: string; latency_ms?: number };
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

const call = async <T>(path: string, init?: { method: string; body?: unknown }): Promise<T> => {
  const res = await fetch(`${BASE_PATH}/fw${path}`, {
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
  projects: (range: ChartRange) => call<{ window: EventWindow; projects: ProjectInfo[] }>(`/projects?range=${range}`),
  createProject: (name: string, description: string) => call<object>('/projects', { method: 'POST', body: { name, description } }),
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

// what an exclusion can name; a rule that matched anywhere else cannot be narrowed to a field
const COLLECTIONS = ['ARGS', 'ARGS_GET', 'ARGS_POST', 'ARGS_NAMES', 'REQUEST_COOKIES', 'REQUEST_HEADERS'];
export const targetOf = (f: Finding): string | undefined => {
  const hit = f.targets?.find((x) => COLLECTIONS.includes(x.variable) && x.key && /^[A-Za-z0-9_.[\]-]{1,128}$/.test(x.key));
  return hit ? `${hit.variable}:${hit.key}` : undefined;
};
