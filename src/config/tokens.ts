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
// Client for the tokens Central consoles use to reach this one (server/tokens.mjs).
import type { Role } from './auth';
import { ConnectionError } from './connections';
import { BASE_PATH, CONSOLE_REQUEST_HEADER } from './constant';

export type CentralToken = {
  id: string;
  name: string;
  /** the most Central may do here */
  role: Role;
  /** null: never */
  expiresAt: string | null;
  sources: string[];
  createdAt: string;
  createdBy: string;
  state: 'active' | 'expired' | 'revoked';
  revokedAt: string | null;
  lastUsedAt: string | null;
  lastUsedFrom: string;
};
export type TokenForm = { name: string; role: Role; expiresAt: string | null; sources: string[] };

const call = async <T>(path = '', method = 'GET', body?: unknown): Promise<T> => {
  const res = await fetch(`${BASE_PATH}/auth/tokens${path}`, {
    method,
    credentials: 'same-origin',
    headers: { [CONSOLE_REQUEST_HEADER]: '1', ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ConnectionError(res.status, data?.error || 'generic', data?.detail);
  return data as T;
};

export const tokensApi = {
  list: () => call<{ tokens: CentralToken[] }>(),
  create: (form: TokenForm) => call<{ item: CentralToken; token: string }>('', 'POST', form),
  change: (id: string, form: TokenForm) => call<{ item: CentralToken }>(`/${id}`, 'PATCH', form),
  revoke: (id: string) => call<{ item: CentralToken }>(`/${id}`, 'DELETE'),
};

export const EXPIRY_DAYS = [30, 90, 180, 365] as const;
const DAY = 86_400_000;
export const inDays = (days: number, now = Date.now()) => new Date(now + days * DAY).toISOString();
/** Whole days left, rounded up; 0 once it has expired, endless when it never does. */
export const daysLeft = (expiresAt: string | null, now = Date.now()) =>
  expiresAt === null ? Infinity : Math.max(0, Math.ceil((Date.parse(expiresAt) - now) / DAY));
