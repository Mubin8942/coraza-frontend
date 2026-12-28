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

import { ClusterError, clustersApi, probeError, probeSteps } from './clusters';

describe('probeSteps', () => {
  it('says how far a test came', () => {
    expect(probeSteps({ ok: true, ms: 1 })).toEqual(['ok', 'ok', 'ok']);
    expect(probeSteps({ ok: false, ms: 1, error: 'tls' })).toEqual(['failed', 'unknown', 'unknown']);
    expect(probeSteps({ ok: false, ms: 1, error: 'not_edge' })).toEqual(['ok', 'failed', 'unknown']);
    expect(probeSteps({ ok: false, ms: 1, error: 'token_expired' })).toEqual(['ok', 'ok', 'failed']);
  });
  it('takes an error it does not know for a failed connection', () => {
    for (const e of [undefined, 'x', 'constructor', '__proto__']) expect(probeError(e)).toBe('failed');
  });
});

describe('clustersApi', () => {
  afterEach(() => vi.unstubAllGlobals());
  it('hands on why a cluster was not saved', async () => {
    const f = vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: 'test_failed', detail: { ok: false, ms: 3, error: 'dns' } }), { status: 422 }));
    vi.stubGlobal('fetch', f);
    const e = await clustersApi.add({ name: 'a', url: 'https://a', token: 't', ca: '' }).catch((x) => x);
    expect(e).toBeInstanceOf(ClusterError);
    expect(e).toMatchObject({ code: 'test_failed', detail: { error: 'dns' } });
    expect(f.mock.calls[0][0]).toBe('/ui/auth/clusters');
    expect(f.mock.calls[0][1].headers['X-Console-Request']).toBe('1');
  });
});
