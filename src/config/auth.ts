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
// Client for the console server's sign-in endpoints (server/app.mjs).
// When the dashboard is served without that server (vite dev, e2e against
// a plain static host) /auth/config is not JSON and the dashboard keeps the
// original admin-key behaviour ("legacy" mode).
import { BASE_PATH, CONSOLE_REQUEST_HEADER } from './constant';

export const AUTH_BASE = `${BASE_PATH}/auth`;

export type AuthConfig = {
  mode: 'session';
  local: boolean;
  azure: boolean;
  /** APP_VERSION of the deployment, shown on the sign-in page */
  version?: string;
};
export type SessionUser = {
  name: string;
  source: 'local' | 'azure';
  mustChangePassword: boolean;
};

export class AuthRequestError extends Error {
  constructor(
    public status: number,
    public code: string,
    public retryAfter?: number
  ) {
    super(code);
  }
}

const call = async <T>(path: string, init?: RequestInit): Promise<T> => {
  const res = await fetch(`${AUTH_BASE}${path}`, {
    credentials: 'same-origin',
    ...init,
    headers: {
      [CONSOLE_REQUEST_HEADER]: '1',
      ...(init?.body ? { 'content-type': 'application/json' } : {}),
      ...init?.headers,
    },
  });
  if (res.status === 204) return undefined as T;
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new AuthRequestError(res.status, body?.error || 'unknown', body?.retryAfter);
  }
  return body as T;
};

/** null means legacy (admin key) mode. */
export const fetchAuthConfig = async (): Promise<AuthConfig | null> => {
  try {
    const res = await fetch(`${AUTH_BASE}/config`, { credentials: 'same-origin' });
    if (!res.ok || !res.headers.get('content-type')?.includes('application/json')) return null;
    const body = await res.json();
    return body?.mode === 'session' ? (body as AuthConfig) : null;
  } catch {
    return null;
  }
};

export const fetchMe = async (): Promise<SessionUser | null> => {
  try {
    return (await call<{ user: SessionUser }>('/me')).user;
  } catch (e) {
    if (e instanceof AuthRequestError && e.status === 401) return null;
    throw e;
  }
};

export const loginLocal = (username: string, password: string) =>
  call<{ user: SessionUser }>('/login', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  }).then((r) => r.user);

export const changePassword = (currentPassword: string, newPassword: string) =>
  call<{ user: SessionUser }>('/change-password', {
    method: 'POST',
    body: JSON.stringify({ currentPassword, newPassword }),
  }).then((r) => r.user);

export const logout = () => call<void>('/logout', { method: 'POST' });

export const AZURE_LOGIN_URL = `${AUTH_BASE}/azure/login`;

/** Only same-app paths are allowed as a post-login destination. */
export const safeRedirect = (target: unknown): string => {
  if (
    typeof target !== 'string' ||
    target.length > 512 ||
    !target.startsWith('/') ||
    target.startsWith('//') ||
    target.includes('\\') ||
    // browsers drop tabs/newlines in URLs, so "/\t/evil" would become "//evil"
    // eslint-disable-next-line no-control-regex
    /[\u0000-\u0020\u007f]/.test(target)
  ) {
    return '/';
  }
  return target === '/login' || target.startsWith('/login?') ? '/' : target;
};
