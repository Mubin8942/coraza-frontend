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
import { describe, expect, it } from 'vitest';

import { type AuthConfig, DEFAULT_PREFS, type SessionUser } from '@/config/auth';

import { accessOf } from './access';

const config: AuthConfig = { mode: 'session', local: true, azure: true };
const user = (over: Partial<SessionUser>): SessionUser => ({
  name: 'u',
  source: 'local',
  mustChangePassword: false,
  role: 'viewer',
  active: true,
  displayName: '',
  prefs: DEFAULT_PREFS,
  ...over,
});
const as = (over: Partial<SessionUser>) => accessOf({ status: 'authenticated', config, user: user(over) });

describe('accessOf', () => {
  it('admin may do everything', () => {
    expect(as({ role: 'admin' })).toMatchObject({ view: true, add: true, edit: true, delete: true, manageUsers: true, blocked: null });
  });
  it('editor may add and edit, not delete or manage users', () => {
    expect(as({ role: 'editor' })).toMatchObject({ add: true, edit: true, delete: false, manageUsers: false });
  });
  it('viewer may view and test only', () => {
    expect(as({ role: 'viewer' })).toMatchObject({ view: true, test: true, add: false, edit: false, delete: false });
  });
  it('an inactive or role-less account is blocked', () => {
    expect(as({ active: false, role: 'admin' })).toMatchObject({ blocked: 'inactive', view: false, delete: false });
    expect(as({ role: null })).toMatchObject({ blocked: 'noRole', view: false });
    expect(as({ role: 'root' as never })).toMatchObject({ blocked: 'noRole', manageUsers: false });
  });
  it('legacy admin-key mode keeps full access; signed-out has none', () => {
    expect(accessOf({ status: 'legacy' }).delete).toBe(true);
    expect(accessOf({ status: 'anonymous', config }).view).toBe(false);
  });
});
