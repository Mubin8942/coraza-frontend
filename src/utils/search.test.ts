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

import { ALL_PROJECTS, NO_PROJECT } from '@/stores/project';

import { adminListParams, hasProjects, matchesSearch, nameFilter } from './search';

describe('search', () => {
  it('searches any of the values, ignoring case and surrounding spaces', () => {
    expect(matchesSearch('', 'x')).toBe(true);
    expect(matchesSearch('  AUTH ', 'demo-auth', null)).toBe(true);
    expect(matchesSearch('auth', 'demo', '/api/v1/login', undefined)).toBe(false);
  });

  it('asks the Admin API for names as plain text, whatever the case', () => {
    expect(nameFilter('demo-auth')).toBe('(?i)demo-auth');
    expect(nameFilter(' a.b*(c) ')).toBe('(?i)a\\.b\\*\\(c\\)');
    expect(nameFilter('  ')).toBeUndefined();
    expect(adminListParams({ page: 2, name: 'x' })).toEqual({ page: 2, name: '(?i)x' });
    expect('name' in adminListParams({ page: 2, name: '' })).toBe(false);
    expect(adminListParams<{ page: number; name?: string }>({ page: 1 })).toEqual({ page: 1 });
  });

  it('asks for the picked project by its label value, where objects carry labels', () => {
    expect(adminListParams<{ page: number; label?: string }>({ page: 1 }, 'demo', true)).toEqual({ page: 1, label: 'project:demo' });
    expect(adminListParams<{ page: number; label?: string }>({ page: 1 }, 'demo', false)).toEqual({ page: 1 });
    expect(adminListParams<{ page: number; label?: string }>({ page: 1 }, ALL_PROJECTS, true)).toEqual({ page: 1 });
    expect(adminListParams<{ page: number; label?: string }>({ page: 1 }, NO_PROJECT, true)).toEqual({ page: 1 });
    expect(adminListParams<{ page: number; label?: string }>({ page: 1, label: 'team' }, 'demo', true).label).toBe('team');
    expect([hasProjects('/routes/'), hasProjects('/services/'), hasProjects('/upstreams/')]).toEqual([true, true, true]);
    expect([hasProjects('/global_rules/'), hasProjects('/protos/'), hasProjects('/secrets/'), hasProjects('/services/detail/$id/routes/')]).toEqual([false, false, false, false]);
  });
});
