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
// The signed-in user's preferences (Settings page). Changes apply at once
// and are saved on the console server, so they follow the user to any
// browser. Without the console server (legacy mode) they stay in this browser.
import { useAtom } from 'jotai';
import { useCallback } from 'react';

import { DEFAULT_PREFS, type Prefs, savePrefs } from '@/config/auth';
import { authAtom } from '@/stores/global';

const LOCAL_KEY = 'console:prefs';

export const readLocalPrefs = (): Prefs => {
  try {
    return { ...DEFAULT_PREFS, ...JSON.parse(localStorage.getItem(LOCAL_KEY) || '{}') };
  } catch {
    return DEFAULT_PREFS;
  }
};

export const usePrefs = () => {
  const [auth, setAuth] = useAtom(authAtom);
  const prefs: Prefs = auth.status === 'authenticated' ? { ...DEFAULT_PREFS, ...auth.user.prefs } : readLocalPrefs();

  const update = useCallback(
    async (change: Partial<Prefs>) => {
      if (auth.status !== 'authenticated') {
        localStorage.setItem(LOCAL_KEY, JSON.stringify({ ...readLocalPrefs(), ...change }));
        // legacy mode has no server copy; the atom change re-renders users
        setAuth({ ...auth });
        return;
      }
      const before = auth.user.prefs;
      // optimistic: the theme switches as soon as it is picked
      setAuth({ ...auth, user: { ...auth.user, prefs: { ...before, ...change } } });
      try {
        const saved = await savePrefs(change);
        setAuth((cur) => (cur.status === 'authenticated' ? { ...cur, user: { ...cur.user, prefs: saved } } : cur));
      } catch (e) {
        setAuth((cur) => (cur.status === 'authenticated' ? { ...cur, user: { ...cur.user, prefs: before } } : cur));
        throw e;
      }
    },
    [auth, setAuth]
  );

  return { prefs, update };
};
