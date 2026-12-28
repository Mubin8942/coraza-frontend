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
// The cluster this page works in. On a Central console every page of one
// cluster lives below /ui/c/<cluster>, and so do the requests it makes: two
// tabs can work in two clusters, and a bookmark opens the right one.
import { atom } from 'jotai';

import type { Role } from './auth';
import { API_PREFIX, BASE_PATH } from './constant';

/** The cluster an address belongs to, or null. */
export const clusterOf = (pathname: string) => new RegExp(`^${BASE_PATH}/c/([0-9a-f]{12})(?=/|$)`).exec(pathname)?.[1] ?? null;

export const CLUSTER_ID = clusterOf(typeof window === 'undefined' ? '' : window.location.pathname);
export const clusterBase = (id: string) => `${BASE_PATH}/c/${id}`;
/** what pages and requests of the gateway and the firewall start with */
export const APP_BASE = CLUSTER_ID ? clusterBase(CLUSTER_ID) : BASE_PATH;
export const ADMIN_API = CLUSTER_ID ? `${APP_BASE}${API_PREFIX}` : API_PREFIX;

/** The path of a page, without what comes before it. */
export const pagePath = (pathname: string) => (pathname === APP_BASE ? '/' : pathname.startsWith(`${APP_BASE}/`) ? pathname.slice(APP_BASE.length) : pathname);

/** The same page in another cluster: its list, as an object of this one may not exist there. */
export const samePage = (path: string) => {
  const m = /^\/(firewall\/(?:policies|bindings|events|access|switch)|ai-shield\/(?:events|tuning)|[a-z_-]+)(?=\/|$)/.exec(path)?.[1];
  return m && !['login', 'settings', 'admin', 'clusters'].includes(m) ? `/${m}` : '/';
};

/** Central's own page of the same kind, for all clusters together. */
export const allClustersPage = (path: string) => /^\/(firewall(?:\/events)?|ai-shield(?:\/(?:events|engine))?)\/?$/.exec(path)?.[0].replace(/\/$/, '') ?? '/dashboard';

export type CurrentCluster = { id: string; name: string; role: Role; gatewayUrl: string };
/** null on an Edge, and on Central's own pages */
export const currentClusterAtom = atom<CurrentCluster | null>(null);
