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

import { getDefaultStore } from 'jotai';

import { fetchAuthConfig, fetchMe } from '@/config/auth';
import { authAtom } from '@/stores/global';

/**
 * Detects the sign-in mode and the current session. Started once from
 * main.tsx before the first render: route loaders fetch data before any
 * component mounts, and their requests wait for this (see config/req.ts).
 */
export const initAuth = async () => {
  const store = getDefaultStore();
  const config = await fetchAuthConfig();
  if (!config) return store.set(authAtom, { status: 'legacy' });
  const user = await fetchMe().catch(() => null);
  store.set(authAtom, user ? { status: 'authenticated', config, user } : { status: 'anonymous', config });
};
