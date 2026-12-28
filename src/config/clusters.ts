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
// Client for the clusters of a Central console (server/clusters.mjs), and for
// choosing what this console is. A saved token is never sent here.
import type { Role } from './auth';
import { BASE_PATH, CONSOLE_REQUEST_HEADER } from './constant';

export type ClusterProbe = {
  ok: boolean;
  ms: number;
  error?: string;
  /** the address the Edge saw us come from, when it does not allow it */
  detail?: string;
  status?: number;
};
export type EdgeInfo = { version: string; cluster: { name: string; environment: string }; role: Role; expiresAt?: string | null };
export type ClusterTest = ClusterProbe & { edge?: EdgeInfo };
export type ClusterStatus = ClusterProbe & { role?: Role; gatewayUrl?: string; version?: string; environment?: string; tokenRole?: Role; tokenExpiresAt?: string | null };
export type ManagedCluster = {
  id: string;
  name: string;
  environment: string;
  version: string;
  appsec: boolean;
  gatewayUrl: string;
  /** what this person may do there */
  role: Role | null;
  seenAt: string | null;
  /** the rest for administrators only */
  url?: string;
  ca?: string;
  tokenRole?: Role | null;
  /** null: never; missing: that Edge does not say */
  tokenExpiresAt?: string | null;
  revision?: number;
};
export type ClusterForm = { name: string; url: string; token: string; ca: string };

export class ClusterError extends Error {
  constructor(
    readonly code: string,
    readonly detail?: string | ClusterTest
  ) {
    super(code);
  }
}

const call = async <T>(path: string, method = 'GET', body?: unknown): Promise<T> => {
  const res = await fetch(`${BASE_PATH}/auth${path}`, {
    method,
    credentials: 'same-origin',
    headers: { [CONSOLE_REQUEST_HEADER]: '1', ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ClusterError(data?.error || 'generic', data?.detail);
  return data as T;
};

export const clustersApi = {
  list: () => call<{ clusters: ManagedCluster[]; canSave: boolean }>('/clusters'),
  status: () => call<{ status: Record<string, ClusterStatus> }>('/clusters/status'),
  test: (form: Omit<ClusterForm, 'name'>, id?: string) => call<ClusterTest>('/clusters/test', 'POST', { ...form, id }),
  add: (form: ClusterForm) => call<{ cluster: ManagedCluster }>('/clusters', 'POST', form),
  change: (id: string, revision: number, form: ClusterForm) => call<{ cluster: ManagedCluster }>(`/clusters/${id}`, 'PUT', { ...form, revision }),
  remove: (id: string) => call<{ removed: string }>(`/clusters/${id}`, 'DELETE', {}),
};
/** The whole page is loaded again: menu, pages and what they ask for all depend on it. */
export const openAs = (mode: 'edge' | 'central') => window.location.assign(`${BASE_PATH}${mode === 'central' ? '/admin/clusters' : '/admin/engine'}`);
export const setConsoleMode = (mode: 'edge' | 'central') => call<{ mode: string }>('/settings/console', 'PUT', { mode });

const STEP_OF = {
  dns: 0, refused: 0, timeout: 0, tls: 0, forbidden_address: 0, failed: 0,
  not_edge: 1, http: 1,
  token_invalid: 2, token_revoked: 2, token_expired: 2, source_not_allowed: 2, unreadable: 2,
} as const;
export type ProbeError = keyof typeof STEP_OF;
export const probeError = (error?: string): ProbeError => ((Object.keys(STEP_OF) as ProbeError[]).find((k) => k === error) ?? 'failed');
/** The three things a test finds out, in order: it answers, it is an Edge, it accepts the token. */
export const probeSteps = (r: ClusterProbe): ('ok' | 'failed' | 'unknown')[] => {
  const at = r.ok ? 3 : STEP_OF[probeError(r.error)];
  return [0, 1, 2].map((i) => (i < at ? 'ok' : i === at ? 'failed' : 'unknown'));
};
