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
// Client for AI Shield's endpoints in the console server (server/appsec.mjs):
// the second inspection engine, open-appsec behind its bridge.
import { APP_BASE, clusterBase } from './cluster';
import { CONSOLE_REQUEST_HEADER } from './constant';
import { type ChartRange, type EventWindow, FwRequestError, type Ranked, type SwitchState } from './firewall';

export type AiMode = 'off' | 'monitor' | 'blocking';
export const AI_MODES: AiMode[] = ['off', 'monitor', 'blocking'];
/** The threshold: findings below it are recorded and never blocked. */
export type Threshold = 'medium' | 'high' | 'critical';
export const THRESHOLDS: Threshold[] = ['medium', 'high', 'critical'];
/** How sure the agent was of a finding. */
export type Confidence = 'low' | 'medium' | 'high' | 'very_high';
export const CONFIDENCES: Confidence[] = ['low', 'medium', 'high', 'very_high'];
export type ExceptionAction = 'accept' | 'skip' | 'suppress_log' | 'drop';
export const EXCEPTION_ACTIONS: ExceptionAction[] = ['skip', 'accept', 'suppress_log', 'drop'];
export type Finding = 'blocked' | 'would_block' | 'detected' | 'passed_late';
export const FINDINGS: Finding[] = ['blocked', 'would_block', 'detected', 'passed_late'];
/** What became of a request; the last two are no findings. */
export type Decision = Finding | 'clean' | 'not_inspected';
export const DECISIONS: Decision[] = [...FINDINGS, 'clean', 'not_inspected'];
export type Kind = 'block' | 'detection' | 'late' | 'access';

export type ExceptionMatch = {
  url?: string[];
  param_name?: string[];
  param_value?: string[];
  source_ip?: string[];
  country?: string[];
};
export type AiException = {
  id: string;
  action: ExceptionAction;
  match: ExceptionMatch;
  /** the policies it applies to; all when absent */
  policies?: string[];
  expires?: string;
  comment?: string;
  by?: string;
  at?: string;
};
export type AiSettings = {
  enabled: boolean;
  mode?: AiMode;
  confidence?: Threshold;
  policies?: Record<string, { mode?: AiMode; confidence?: Threshold }>;
  exceptions?: AiException[];
  trusted_sources?: string[];
  bypass?: { routes?: string[]; paths?: string[]; sources?: string[] };
};
export type AiNote = { reason?: string; by?: string; at?: string };
export type AiSettingsAnswer = { settings: AiSettings | null; revision: string; note: AiNote | null };

/** One bridge, as its admin port reports it. */
export type Bridge = {
  address: string;
  reachable: boolean;
  ready: boolean;
  error?: string;
  state?: string;
  since?: string | null;
  version?: string;
  agent?: {
    running: boolean;
    restarts: number;
    emulated: boolean;
    policyRevision: string;
    policyPending: string;
    policyError: string;
    policyAppliedAt: string | null;
  };
  settings?: { revision: string; error: string; lastSync: string | null };
  workers?: { blocking: number; observe: number; queue_depth: number; queue_capacity: number } | null;
  window?: {
    window_s: number;
    inspected: number;
    blocking: number;
    observed: number;
    drops: number;
    overloaded: number;
    unavailable: number;
    queue_full: number;
    errors: number;
    late: number;
    agent_p50_ms: number;
    agent_p95_ms: number;
    agent_p99_ms: number;
    queue_max: number;
  } | null;
  eventsPending?: number | null;
};
export type AiStatus = AiSettingsAnswer & {
  switch: SwitchState;
  bridges: { configured: boolean; error?: string; list: Bridge[] };
  events: boolean;
};

/** An event of AI Shield's (docs/architecture/appsec-event-schema.md in coraza-backend). */
export type AiEvent = {
  _id?: string;
  '@timestamp': string;
  event_id: string;
  kind: Kind;
  ai: {
    decision: Decision;
    would?: 'block' | 'pass' | 'unknown';
    mode: 'monitor' | 'blocking';
    late_reason?: 'timeout' | 'overloaded' | 'unavailable';
    action?: string;
    incident_type?: string;
    incident_types?: string[];
    confidence?: Confidence;
    location?: string;
    parameter?: string;
    sample?: string;
    indicators?: string[];
    scores?: { final: number; reputation?: number; false_positive?: number; keywords?: number; threat_level?: number };
    practice?: string;
    override?: string;
    incident?: string;
    agent_us?: number;
    wait_ms?: number;
    details: 'complete' | 'unavailable';
    correlated: boolean;
  };
  request?: { id: string; incident_id?: string; method?: string; host?: string; path?: string; query?: string; user_agent?: string; content_type?: string };
  source?: { ip?: string; port?: number };
  route?: { id: string };
  service?: { id: string };
  policy?: { id: string };
  http?: { status_code?: number };
  coraza?: { disposition?: string; score?: number; threshold?: number; rules?: string[] };
  observer?: { pod?: string; bridge_version?: string; agent_version?: string };
};

export type AiOverview = {
  window: EventWindow;
  decisions: Partial<Record<Decision, number>>;
  timeline: { t: number; d: Partial<Record<Decision, number>> }[];
  types: Ranked[];
  confidence: Partial<Record<Confidence, number>>;
  routes: { id: string; n: number; d: Partial<Record<Decision, number>> }[];
  sources: Ranked[];
  /** what AI Shield caught, and what Coraza made of the same requests */
  coverage: { caught: number; coraza: Record<string, number>; both: number; aiOnly: number };
  late: { n: number; would: Record<string, number> };
  totals: {
    inspected: number;
    blocking: number;
    observed: number;
    drops: number;
    late: number;
    overloaded: number;
    unavailable: number;
    agentP50: number | null;
    agentP95: number | null;
  };
  activity: { t: number; inspected: number; drops: number }[];
};
export type AiHistoryEntry = { reason: string; by: string; at: string; revision: string; summary: string };
export type Preview = { days: number; examined: number; total: number; matched: number; unsupported: string[] };

const call = async <T>(path: string, init?: { method: string; body?: unknown }, base = APP_BASE): Promise<T> => {
  const res = await fetch(`${base}/fw/ai${path}`, {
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

export const aiApi = {
  status: () => call<AiStatus>('/status'),
  settings: () => call<AiSettingsAnswer>('/settings'),
  save: (settings: AiSettings, revision: string, reason: string) =>
    call<AiSettingsAnswer>('/settings', { method: 'PUT', body: { settings, revision, reason } }),
  addException: (exception: Omit<AiException, 'id'> & { id?: string }, reason: string) =>
    call<{ exception: AiException; revision: string }>('/exceptions', { method: 'POST', body: { exception, reason } }),
  removeException: (id: string, reason: string) =>
    call<{ revision: string }>(`/exceptions/${encodeURIComponent(id)}`, { method: 'DELETE', body: { reason } }),
  preview: (match: ExceptionMatch, policies?: string[]) =>
    call<Preview>('/exceptions/preview', { method: 'POST', body: { match, policies } }),
  events: (q: URLSearchParams) => call<{ total: number; events: AiEvent[] }>(`/events?${q}`),
  event: (id: string) => call<{ event: AiEvent }>(`/events/${encodeURIComponent(id)}`),
  overview: (range: ChartRange) => call<AiOverview>(`/overview?range=${range}`),
  history: () => call<{ list: AiHistoryEntry[] }>('/history'),
};

/** What Central's own pages read from one cluster, whichever page is open. */
export const aiAt = (cluster: string) => {
  const get = <T>(path: string) => call<T>(path, undefined, clusterBase(cluster));
  return {
    status: () => get<AiStatus>('/status'),
    events: (q: URLSearchParams) => get<{ total: number; events: AiEvent[] }>(`/events?${q}`),
    overview: (range: ChartRange) => get<AiOverview>(`/overview?range=${range}`),
  };
};

/** The mode a cluster really inspects in, with its emergency switch applied; null where AI Shield is not installed. */
export const aiModeOf = (s: Pick<AiStatus, 'settings' | 'switch' | 'bridges'>): AiMode | null => {
  if (!s.bridges.configured) return null;
  if (!s.settings?.enabled || s.switch.mode === 'off') return 'off';
  const mode = s.settings.mode ?? 'monitor';
  return s.switch.mode === 'monitor' && mode === 'blocking' ? 'monitor' : mode;
};
