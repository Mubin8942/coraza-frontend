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
// Client for the connections an administrator enters in the Admin Area
// (server/connections.mjs). A saved key or password is never sent here: the
// server only says that there is one.
import { BASE_PATH, CONSOLE_REQUEST_HEADER } from './constant';

export type ConnectionKind = 'gateway' | 'events' | 'engine' | 'appsec';
export type Connection = {
  url: string;
  hasSecret?: boolean;
  user?: string;
  verify?: boolean;
  ca?: string;
  /** its saved secret cannot be read any more */
  unreadable?: boolean;
  /** copied from the deployment's settings, not entered here */
  imported: boolean;
  by: string;
  at: string | null;
};
export type Cluster = { name: string; environment: string };
export type Connections = {
  items: Partial<Record<ConnectionKind, Connection>>;
  cluster: Cluster;
  revision: number;
  canSave: boolean;
};
export type ConnectionTest = {
  ok: boolean;
  ms: number;
  error?: string;
  status?: number;
  routes?: number;
  version?: string;
  engines?: number;
  ready?: number;
  addresses?: string[];
  crs?: string[];
};
export type ConnectionForm = { url: string; key?: string; user?: string; password?: string; verify?: boolean; ca?: string };

export class ConnectionError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly detail?: string | ConnectionTest
  ) {
    super(code);
  }
}

const call = async <T>(path: string, method = 'GET', body?: unknown): Promise<T> => {
  const res = await fetch(`${BASE_PATH}/auth/connections${path}`, {
    method,
    credentials: 'same-origin',
    headers: { [CONSOLE_REQUEST_HEADER]: '1', ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ConnectionError(res.status, data?.error || 'generic', data?.detail);
  return data as T;
};

export const connectionsApi = {
  get: () => call<Connections>(''),
  status: () => call<{ status: Partial<Record<ConnectionKind, ConnectionTest>> }>('/status'),
  test: (kind: ConnectionKind, form: ConnectionForm) => call<ConnectionTest>('/test', 'POST', { ...form, kind }),
  save: (kind: ConnectionKind, form: ConnectionForm, revision: number) => call<Connections & { test: ConnectionTest }>(`/${kind}`, 'PUT', { ...form, revision }),
  remove: (kind: ConnectionKind, revision: number) => call<Connections>(`/${kind}`, 'DELETE', { revision }),
  saveCluster: (cluster: Cluster, revision: number) => call<Connections>('/cluster', 'PUT', { ...cluster, revision }),
};

/** What to send: the fields of this kind, a secret only when one was typed. */
export const formOf = (kind: ConnectionKind, f: ConnectionForm): ConnectionForm => ({
  url: f.url.trim(),
  ...(kind === 'gateway' && f.key ? { key: f.key.trim() } : {}),
  ...(kind === 'events' ? { user: f.user?.trim() ?? '', verify: f.verify !== false, ca: f.ca ?? '', ...(f.password ? { password: f.password } : {}) } : {}),
});

const originOf = (url: string) => {
  try {
    return new URL(url.trim()).origin;
  } catch {
    return '';
  }
};
/** Whether the saved secret may be left as it is: the server only reuses it for the same address and user. */
export const keepsSecret = (kind: ConnectionKind, saved: Connection | undefined, f: ConnectionForm) =>
  !!saved?.hasSecret &&
  originOf(saved.url) === originOf(f.url) &&
  (kind !== 'events' || ((saved.user ?? '') === (f.user ?? '').trim() && !(saved.verify !== false && f.verify === false)));

const ERRORS = ['dns', 'refused', 'timeout', 'tls', 'http', 'bad_key', 'bad_login', 'wrong_service', 'forbidden_address'] as const;
/** The message key for why a test failed. */
export const testErrorKey = (r: Pick<ConnectionTest, 'error'>) => ERRORS.find((e) => e === r.error) ?? 'failed';
