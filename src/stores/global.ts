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
import { atom } from 'jotai';
import { atomWithStorage } from 'jotai/utils';

import type { AuthConfig, SessionUser } from '@/config/auth';

// Admin key with persistent storage
export const adminKeyAtom = atomWithStorage<string>(
  'settings:adminKey',
  '',
  undefined,
  {
    getOnInit: true,
  }
);

// Settings modal visibility state
export const isSettingsOpenAtom = atom<boolean>(false);

// Sign-in state. 'legacy': no console server, the admin key is used
// directly (original behaviour). 'anonymous'/'authenticated': the console
// server holds the admin key and the browser has a session cookie.
export type AuthState =
  | { status: 'loading' }
  | { status: 'legacy' }
  | { status: 'anonymous'; config: AuthConfig }
  | { status: 'authenticated'; config: AuthConfig; user: SessionUser };

export const authAtom = atom<AuthState>({ status: 'loading' });

export const isSessionModeAtom = atom(
  (get) => get(authAtom).status !== 'legacy'
);
