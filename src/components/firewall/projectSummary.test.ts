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

import type { Bindings } from '@/config/firewall';
import { NO_PROJECT } from '@/stores/project';

import { summarize } from './projectSummary';

const route = (id: string, project: string | null, mode: 'blocking' | 'monitor' = 'blocking') => ({
  id, name: '', uris: [], disabled: false, project, policy: 'p', addons: [], via: 'route' as const, missing: false, mode,
});

describe('summarize', () => {
  it('counts each project\'s routes, services and policies, unassigned last', () => {
    const b: Bindings = {
      installed: true,
      defaultPolicy: 'default',
      routes: [route('a', 'selfcare'), route('b', 'demo', 'monitor'), route('c', null), route('d', 'demo')],
      services: [{ id: 's', name: '', project: 'demo', policy: null, addons: [] }],
      policies: [
        { id: 'p', kind: 'base', project: 'demo' },
        { id: 'shared', kind: 'addon', project: null },
      ],
    };
    expect(summarize(b)).toEqual([
      { name: 'demo', routes: 2, services: 1, policies: 1, blocking: 1 },
      { name: 'selfcare', routes: 1, services: 0, policies: 0, blocking: 1 },
      { name: NO_PROJECT, routes: 1, services: 0, policies: 0, blocking: 1 },
    ]);
  });
});
