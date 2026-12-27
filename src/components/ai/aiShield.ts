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
// What AI Shield's pages compute: the exception a click makes from an event,
// and the query its events page asks for.
import type { AiEvent, AiException, Confidence, Decision, ExceptionMatch, Kind } from '@/config/ai';

/** A regular expression that matches s exactly. */
export const exactly = (s: string) => `^${s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`;

/** AI Shield's settings for a request are its base policy's: "base+addon" is base's. */
export const basePolicy = (id?: string) => (id ? id.split('+')[0] : undefined);

/** What a one-click exception does, in the words of the drawer. */
export type Suppress = 'param' | 'url' | 'source' | 'quiet';
export const SUPPRESS: Suppress[] = ['param', 'url', 'source', 'quiet'];
export type Scope = 'policy' | 'all';

/** Which of the one-click exceptions an event allows: it needs what each names. */
export const suppressible = (e: AiEvent): Suppress[] =>
  SUPPRESS.filter((s) => {
    if (s === 'param') return !!e.ai.parameter && !!e.request?.path;
    if (s === 'source') return !!e.source?.ip;
    return !!e.request?.path;
  });

/**
 * The exception that a click on an event's finding makes:
 *   param   do not inspect this parameter on this path (skip)
 *   url     let this path through, whatever is in it (accept)
 *   source  let this client through (accept)
 *   quiet   keep inspecting, stop recording what this path triggers (suppress_log)
 * scope narrows it to the request's policy; days, when given, is how long it
 * lasts.
 */
export const suppressFrom = (e: AiEvent, what: Suppress, scope: Scope, days: number, nowMs: number): Omit<AiException, 'id'> => {
  const path = e.request?.path ?? '';
  const match: ExceptionMatch =
    what === 'param'
      ? { url: [exactly(path)], param_name: [exactly(e.ai.parameter ?? '')] }
      : what === 'source'
        ? { source_ip: [e.source?.ip ?? ''] }
        : { url: [exactly(path)] };
  const action = what === 'param' ? 'skip' : what === 'quiet' ? 'suppress_log' : 'accept';
  const policy = basePolicy(e.policy?.id);
  const finding = [e.ai.incident_type, e.ai.parameter && `in ${e.ai.parameter}`, path && `on ${path}`].filter(Boolean).join(' ');
  return {
    action,
    match,
    ...(scope === 'policy' && policy ? { policies: [policy] } : {}),
    ...(days > 0 ? { expires: new Date(nowMs + days * 86_400_000).toISOString() } : {}),
    comment: `From ${e.event_id}: ${finding}`.slice(0, 500),
  };
};

/** The events page's filters. */
export type Filters = {
  range: '1h' | '24h' | '7d';
  decision: Decision[];
  kind: Kind[];
  confidence: Confidence[];
  method: string;
  path: string;
  type: string;
  route: string;
  policy: string;
  ip: string;
};
export const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'] as const;
export const EMPTY: Filters = { range: '24h', decision: [], kind: [], confidence: [], method: '', path: '', type: '', route: '', policy: '', ip: '' };
const HOURS: Record<Filters['range'], number> = { '1h': 1, '24h': 24, '7d': 168 };
export const RANGES = Object.keys(HOURS) as Filters['range'][];

/** The query string for the server's GET /ai/events; the window ends at now. */
const filterParams = (f: Filters, nowMs: number) => {
  const q = new URLSearchParams({ from: new Date(nowMs - HOURS[f.range] * 3_600_000).toISOString(), to: new Date(nowMs).toISOString() });
  for (const d of f.decision) q.append('decision', d);
  for (const k of f.kind) q.append('kind', k);
  for (const c of f.confidence) q.append('confidence', c);
  if (f.method) q.set('method', f.method);
  for (const k of ['path', 'type', 'route', 'policy', 'ip'] as const) {
    const v = f[k].trim();
    if (v) q.set(k, v);
  }
  return q;
};

export const toQuery = (f: Filters, page: number, nowMs: number) => {
  const q = filterParams(f, nowMs);
  if (page > 1) q.set('page', String(page));
  return q.toString();
};

/** The same filters, no page: the report gathers every matching event with these. */
export const filterQuery = (f: Filters, nowMs: number) => filterParams(f, nowMs).toString();

/** The colour a decision is shown in: what was stopped, what would have been, what was only noted. */
export const decisionColor = (d?: Decision) =>
  d === 'blocked' ? 'red' : d === 'would_block' ? 'orange' : d === 'passed_late' ? 'grape' : 'gray';
