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
import { createFileRoute, redirect } from '@tanstack/react-router';
import { getDefaultStore } from 'jotai';

import { START_PAGES } from '@/config/auth';
import { CLUSTER_ID } from '@/config/cluster';
import { navRoutes } from '@/config/navRoutes';
import { readLocalPrefs } from '@/hooks/usePrefs';
import { authAtom } from '@/stores/global';

/** Resolves once the sign-in state is known (it loads with the page). */
const authReady = () =>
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

/** The start page from Settings, or the dashboard. */
const startPage = () => {
  const auth = getDefaultStore().get(authAtom);
  if ('config' in auth && auth.config.console === 'central' && !CLUSTER_ID) return '/dashboard';
  const p = auth.status === 'authenticated' ? auth.user.prefs?.startPage : auth.status === 'legacy' ? readLocalPrefs().startPage : undefined;
  return p && START_PAGES.includes(p) ? p : navRoutes[0].to;
};

export const Route = createFileRoute('/')({
  beforeLoad: async () => {
    await authReady();
    throw redirect({ to: startPage() });
  },
});
