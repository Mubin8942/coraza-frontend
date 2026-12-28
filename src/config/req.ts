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

import { notifications } from '@mantine/notifications';
import axios, { AxiosError, type AxiosResponse, HttpStatusCode } from 'axios';
import { getDefaultStore } from 'jotai';
import { stringify } from 'qs';

import { ADMIN_API } from '@/config/cluster';
import {
  API_HEADER_KEY,
  API_TIMEOUT_MS,
  CONSOLE_REQUEST_HEADER,
  SKIP_INTERCEPTOR_HEADER,
} from '@/config/constant';
import { adminKeyAtom, authAtom, isSettingsOpenAtom } from '@/stores/global';
import { isNotFoundError } from '@/utils/error';

export const req = axios.create({ timeout: API_TIMEOUT_MS });

/**
 * Resolves once the dashboard knows whether a console server is present
 * (session mode) or not (legacy admin-key mode). Requests wait for it, so
 * pages that prefetch on load are authenticated the right way.
 */
const waitForAuth = () =>
  new Promise<void>((resolve) => {
    const store = getDefaultStore();
    if (store.get(authAtom).status !== 'loading') return resolve();
    const unsub = store.sub(authAtom, () => {
      if (store.get(authAtom).status !== 'loading') {
        unsub();
        resolve();
      }
    });
  });

req.interceptors.request.use(async (conf) => {
  await waitForAuth();
  conf.paramsSerializer = (p) => {
    // from { filter: { service_id: 1 } }
    // to `filter=service_id%3D1`
    if (p.filter) {
      p.filter = stringify(p.filter);
    }
    return stringify(p, {
      arrayFormat: 'repeat',
    });
  };
  conf.baseURL = ADMIN_API;
  const store = getDefaultStore();
  // With the console server the session cookie authenticates the request
  // and the server adds the admin key; the browser only sends the key in
  // legacy mode (no console server).
  if (store.get(authAtom).status === 'legacy') {
    conf.headers.set(API_HEADER_KEY, store.get(adminKeyAtom));
  }
  conf.headers.set(CONSOLE_REQUEST_HEADER, '1');
  return conf;
});

export type APISIXRespErr = {
  error_msg?: string;
  message?: string;
};

/**
 * use request header `[SKIP_INTERCEPTOR_HEADER]: ['404', ...]` to skip interceptor for specific status code.
 */
const matchSkipInterceptor = (err: AxiosError) => {
  const interceptors = err.config?.headers?.[SKIP_INTERCEPTOR_HEADER] || [];
  const status = err.response?.status;
  return interceptors.some((v: string) => v === String(status));
};

req.interceptors.response.use(
  (res) => {
    // it's a apisix design
    // when list is empty, it will be a object
    // but we need a array
    if (
      res.data?.list &&
      !Array.isArray(res.data.list) &&
      Object.keys(res.data.list).length === 0
    ) {
      res.data.list = [];
    }
    return res;
  },
  (err) => {
    if (err.response) {
      if (matchSkipInterceptor(err)) return Promise.reject(err);
      const res = err.response as AxiosResponse<APISIXRespErr>;
      const store = getDefaultStore();
      const auth = store.get(authAtom);
      // Session expired or ended elsewhere: go back to the sign-in page
      // (the auth gate redirects) instead of showing the raw error.
      if (
        res.status === HttpStatusCode.Unauthorized &&
        (auth.status === 'authenticated' || auth.status === 'anonymous')
      ) {
        store.set(authAtom, { status: 'anonymous', config: auth.config });
        return Promise.reject(err);
      }
      // Pages may prefetch while the forced password change is pending;
      // the sign-in page already explains it, so no toast.
      if (
        res.status === HttpStatusCode.Forbidden &&
        auth.status === 'authenticated' &&
        auth.user.mustChangePassword
      ) {
        return Promise.reject(err);
      }
      const d = res.data;
      const message = d?.error_msg || d?.message || `Error status: ${res.status}`;
      // A 404 on a read is data — "this does not exist" — which the page
      // itself now renders; the gateway's raw wording ("Key not found") as
      // a red toast is noise. A 404 from a write is a real surprise the
      // user must hear about, so only reads are quiet.
      const isMissingOnRead =
        isNotFoundError(err) && err.config?.method?.toUpperCase() === 'GET';
      if (!isMissingOnRead) {
        notifications.show({
          id: message,
          message,
          color: 'red',
        });
      }
      // Requires to enter admin key at 401.
      // Note: do NOT resolve with fabricated data here — callers must take
      // their normal error path. Resolving `{ data: {} }` made a 401'd
      // DELETE/PUT show success toasts and fed `{}` into `onSuccess`
      // handlers and suspense queries, crashing detail/add pages.
      if (res.status === HttpStatusCode.Unauthorized) {
        store.set(isSettingsOpenAtom, true);
      }
    } else if (!axios.isCancel(err)) {
      // Network-level failure: no response at all (backend down/unreachable,
      // timeout, DNS error, CORS preflight failure). Toast here — the single
      // choke point every request flows through — so raw calls (e.g.
      // DeleteResourceBtn) and react-query paths all surface feedback.
      // `matchSkipInterceptor` can't apply: there is no status code to match.
      // `id` dedupes retries and concurrent failures into one notification.
      const message = err.message || 'Network Error';
      notifications.show({
        id: message,
        message,
        color: 'red',
      });
    }
    return Promise.reject(err);
  }
);
