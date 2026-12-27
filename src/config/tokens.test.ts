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
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ConnectionError } from './connections';
import { daysLeft, inDays, tokensApi } from './tokens';

describe('expiry', () => {
  const now = Date.parse('2026-12-27T00:00:00Z');
  it('counts days up, and never below none', () => {
    expect(inDays(90, now)).toBe('2027-03-27T00:00:00.000Z');
    expect(daysLeft(inDays(90, now), now)).toBe(90);
    expect(daysLeft('2026-12-27T01:00:00Z', now)).toBe(1);
    expect(daysLeft('2026-12-26T00:00:00Z', now)).toBe(0);
    expect(daysLeft(null, now)).toBe(Infinity);
  });
});

describe('tokensApi', () => {
  afterEach(() => vi.unstubAllGlobals());
  it('sends the console header and names the refused field', async () => {
    const f = vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: 'invalid_request', detail: 'sources' }), { status: 400 }));
    vi.stubGlobal('fetch', f);
    const e = await tokensApi.change('abc', { name: 'a', role: 'viewer', expiresAt: 'x', sources: ['x'] }).catch((x) => x);
    expect(e).toBeInstanceOf(ConnectionError);
    expect(e).toMatchObject({ code: 'invalid_request', detail: 'sources' });
    const [url, init] = f.mock.calls[0];
    expect([url, init.method, init.headers['X-Console-Request']]).toEqual(['/ui/auth/tokens/abc', 'PATCH', '1']);
  });
});
