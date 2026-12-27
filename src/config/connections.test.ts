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

import { type Connection, ConnectionError, connectionsApi, formOf, keepsSecret, testErrorKey } from './connections';

const events: Connection = { url: 'https://os:9200', hasSecret: true, user: 'admin', verify: true, ca: '', imported: false, by: 'a', at: null };

describe('formOf', () => {
  it('sends only the fields of the kind, and a secret only when typed', () => {
    const f = { url: ' http://x ', key: '', user: 'u ', password: '', verify: false, ca: '' };
    expect(formOf('engine', f)).toEqual({ url: 'http://x' });
    expect(formOf('gateway', f)).toEqual({ url: 'http://x' });
    expect(formOf('gateway', { ...f, key: ' k ' })).toEqual({ url: 'http://x', key: 'k' });
    expect(formOf('events', f)).toEqual({ url: 'http://x', user: 'u', verify: false, ca: '' });
    // a password may begin or end with a space
    expect(formOf('events', { ...f, password: ' p ' }).password).toBe(' p ');
  });
});

describe('keepsSecret: the same rule as the server', () => {
  it('for the same address and user', () => {
    expect(keepsSecret('events', events, { url: 'https://os:9200/', user: 'admin', verify: true })).toBe(true);
    expect(keepsSecret('gateway', { ...events, url: 'http://gw:9180' }, { url: 'http://gw:9180' })).toBe(true);
  });
  it('not for another address, user, scheme or an unchecked certificate', () => {
    expect(keepsSecret('events', events, { url: 'https://other:9200', user: 'admin' })).toBe(false);
    expect(keepsSecret('events', events, { url: 'http://os:9200', user: 'admin' })).toBe(false);
    expect(keepsSecret('events', events, { url: 'https://os:9200', user: 'root' })).toBe(false);
    expect(keepsSecret('events', events, { url: 'https://os:9200', user: 'admin', verify: false })).toBe(false);
    expect(keepsSecret('events', undefined, { url: 'https://os:9200' })).toBe(false);
    expect(keepsSecret('events', { ...events, hasSecret: false }, { url: 'https://os:9200', user: 'admin' })).toBe(false);
  });
});

describe('testErrorKey', () => {
  it('names what it knows and falls back otherwise', () => {
    expect(testErrorKey({ error: 'bad_key' })).toBe('bad_key');
    expect(testErrorKey({ error: 'constructor' })).toBe('failed');
    expect(testErrorKey({})).toBe('failed');
  });
});

describe('connectionsApi', () => {
  afterEach(() => vi.unstubAllGlobals());
  it('sends the console header and the revision, and keeps why a test failed', async () => {
    const f = vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: 'test_failed', detail: { ok: false, ms: 3, error: 'dns' } }), { status: 422 }));
    vi.stubGlobal('fetch', f);
    const e = await connectionsApi.save('engine', { url: 'http://x' }, 4).catch((x) => x);
    expect(e).toBeInstanceOf(ConnectionError);
    expect(e).toMatchObject({ status: 422, code: 'test_failed', detail: { error: 'dns' } });
    const [url, init] = f.mock.calls[0];
    expect(url).toBe('/ui/auth/connections/engine');
    expect(init.headers['X-Console-Request']).toBe('1');
    expect(JSON.parse(init.body)).toEqual({ url: 'http://x', revision: 4 });
  });
});
