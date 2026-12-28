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

import type { AiEvent } from '@/config/ai';

import { basePolicy, EMPTY, exactly, filterQuery, suppressFrom, suppressible, toQuery } from './aiShield';

const event = (over: Partial<AiEvent> = {}): AiEvent => ({
  '@timestamp': '2026-12-27T10:00:00Z',
  event_id: 'bee9c1a2-0811-4bc5-8db7-46365ce5812c',
  kind: 'detection',
  ai: { decision: 'would_block', mode: 'monitor', incident_type: 'Cross Site Scripting', parameter: 'q', details: 'complete', correlated: true },
  request: { id: '6683eba2909cf332fe9ecd19fbb26cee', path: '/api/v1/search' },
  source: { ip: '203.0.113.7' },
  policy: { id: 'selfcare+partner-limits' },
  ...over,
});

const NOW = Date.parse('2026-12-27T10:00:00Z');

describe('one-click exceptions', () => {
  it('skips the parameter on this path, for this policy, for a week', () => {
    expect(suppressFrom(event(), 'param', 'policy', 7, NOW)).toEqual({
      action: 'skip',
      match: { url: ['^/api/v1/search$'], param_name: ['^q$'] },
      policies: ['selfcare'],
      expires: '2027-01-03T10:00:00.000Z',
      comment: 'From bee9c1a2-0811-4bc5-8db7-46365ce5812c: Cross Site Scripting in q on /api/v1/search',
    });
  });

  it('lets a path or a client through, or stops recording, for every policy and for good', () => {
    expect(suppressFrom(event(), 'url', 'all', 0, NOW)).toMatchObject({ action: 'accept', match: { url: ['^/api/v1/search$'] } });
    expect(suppressFrom(event(), 'url', 'all', 0, NOW)).not.toHaveProperty('policies');
    expect(suppressFrom(event(), 'url', 'all', 0, NOW)).not.toHaveProperty('expires');
    expect(suppressFrom(event(), 'source', 'all', 0, NOW)).toMatchObject({ action: 'accept', match: { source_ip: ['203.0.113.7'] } });
    expect(suppressFrom(event(), 'quiet', 'all', 0, NOW)).toMatchObject({ action: 'suppress_log', match: { url: ['^/api/v1/search$'] } });
  });

  it('matches a path exactly, whatever characters it has', () => {
    expect(exactly('/a.b/c+d?(x)')).toBe('^/a\\.b/c\\+d\\?\\(x\\)$');
    expect(new RegExp(exactly('/a.b')).test('/aXb')).toBe(false);
  });

  it('offers what an event allows', () => {
    expect(suppressible(event())).toEqual(['param', 'url', 'source', 'quiet']);
    expect(suppressible(event({ ai: { ...event().ai, parameter: undefined }, source: undefined }))).toEqual(['url', 'quiet']);
  });

  it('takes the base of a policy with add-ons', () => {
    expect(basePolicy('selfcare+partner')).toBe('selfcare');
    expect(basePolicy('selfcare')).toBe('selfcare');
    expect(basePolicy(undefined)).toBeUndefined();
  });
});

describe('the events page query', () => {
  it('asks for the window ending now, with the filters set', () => {
    const q = new URLSearchParams(toQuery({ ...EMPTY, range: '1h', decision: ['blocked', 'passed_late'], ip: ' 10.0.0.0/8 ', path: '/pay' }, 3, NOW));
    expect(q.get('from')).toBe('2026-12-27T09:00:00.000Z');
    expect(q.get('to')).toBe('2026-12-27T10:00:00.000Z');
    expect(q.getAll('decision')).toEqual(['blocked', 'passed_late']);
    expect(q.get('ip')).toBe('10.0.0.0/8');
    expect(q.get('path')).toBe('/pay');
    expect(q.get('page')).toBe('3');
    expect(new URLSearchParams(toQuery(EMPTY, 1, NOW)).has('page')).toBe(false);
  });

  it('includes the method and the path, and the report query drops the page', () => {
    const paged = new URLSearchParams(toQuery({ ...EMPTY, method: 'GET', path: '/pay' }, 2, NOW));
    expect([paged.get('method'), paged.get('path'), paged.get('page')]).toEqual(['GET', '/pay', '2']);
    const report = new URLSearchParams(filterQuery({ ...EMPTY, method: 'GET', path: '/pay' }, NOW));
    expect([report.get('method'), report.get('path'), report.has('page')]).toEqual(['GET', '/pay', false]);
  });
});
