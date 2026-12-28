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

import { fallbackRoutes, pathsOnlyServedBy } from './routeFallback';

const wg = { id: 'webgoat', uris: ['/WebGoat/*', '/WebGoat'], status: 1 as const };

describe('fallbackRoutes', () => {
  it('finds a catch-all that would take the traffic', () => {
    const all = [wg, { id: 'catchall', uri: '/*' }];
    expect(fallbackRoutes(wg, all).map((r) => r.id)).toEqual(['catchall']);
  });

  it('finds a wider prefix, not a narrower one or an unrelated one', () => {
    const all = [wg, { id: 'wider', uri: '/Web*' }, { id: 'narrower', uri: '/WebGoat/login' }, { id: 'api', uri: '/api/*' }];
    expect(fallbackRoutes(wg, all).map((r) => r.id)).toEqual(['wider']);
  });

  it('ignores the route itself and disabled routes', () => {
    const all = [wg, { id: 'off', uri: '/*', status: 0 as const }];
    expect(fallbackRoutes(wg, all)).toEqual([]);
  });

  it('matches exact paths only exactly', () => {
    const t = { id: 't', uri: '/health' };
    expect(fallbackRoutes(t, [{ id: 'a', uri: '/health' }, { id: 'b', uri: '/healthz' }]).map((r) => r.id)).toEqual(['a']);
  });

  it('keeps routes for other hosts out', () => {
    const t = { id: 't', uri: '/x/*', hosts: ['dev-rbs.robi.com.bd'] };
    const all = [
      { id: 'other-host', uri: '/*', host: 'staging-scs.robi.com.bd' },
      { id: 'wildcard', uri: '/*', hosts: ['*.robi.com.bd'] },
      { id: 'any-host', uri: '/*' },
    ];
    expect(fallbackRoutes(t, all).map((r) => r.id)).toEqual(['wildcard', 'any-host']);
  });

  it('a route without hosts can fall to a host-bound route', () => {
    expect(fallbackRoutes({ id: 't', uri: '/x' }, [{ id: 'h', uri: '/*', host: 'a.test' }]).map((r) => r.id)).toEqual(['h']);
  });

  it('returns nothing for a route without paths', () => {
    expect(fallbackRoutes({ id: 't' }, [{ id: 'c', uri: '/*' }])).toEqual([]);
  });
});

describe('pathsOnlyServedBy', () => {
  const catchall = { id: 'catchall', uri: '/*' };

  it('names /WebGoat when only the catch-all answers it', () => {
    const all = [catchall, { id: 'wg', uris: ['/WebGoat/*'] }, { id: 'ww', uri: '/WebWolf/*' }];
    expect(pathsOnlyServedBy(catchall, all)).toEqual(['/WebGoat', '/WebWolf']);
  });

  it('is empty when the route also lists the bare path', () => {
    const all = [catchall, { id: 'wg', uris: ['/WebGoat/*', '/WebGoat'] }];
    expect(pathsOnlyServedBy(catchall, all)).toEqual([]);
  });

  it('is empty when another route serves the bare path', () => {
    const all = [catchall, { id: 'wg', uri: '/WebGoat/*' }, { id: 'bare', uri: '/WebGoat' }];
    expect(pathsOnlyServedBy(catchall, all)).toEqual([]);
  });

  it('ignores disabled routes on both sides', () => {
    const all = [catchall, { id: 'wg', uri: '/WebGoat/*', status: 0 as const }];
    expect(pathsOnlyServedBy(catchall, all)).toEqual([]);
    const all2 = [catchall, { id: 'wg', uri: '/WebGoat/*' }, { id: 'bare', uri: '/WebGoat', status: 0 as const }];
    expect(pathsOnlyServedBy(catchall, all2)).toEqual(['/WebGoat']);
  });

  it('only counts paths the target itself covers', () => {
    const t = { id: 't', uri: '/api/*' };
    expect(pathsOnlyServedBy(t, [t, { id: 'wg', uri: '/WebGoat/*' }])).toEqual([]);
  });

  it('a plain route serves nothing extra', () => {
    const t = { id: 't', uri: '/health' };
    expect(pathsOnlyServedBy(t, [t, { id: 'wg', uri: '/WebGoat/*' }])).toEqual([]);
  });
});
