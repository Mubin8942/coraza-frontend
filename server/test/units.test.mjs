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
import assert from 'node:assert/strict';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';

import { AzureOidc } from '../oidc.mjs';
import { checkPasswordPolicy, hashPassword, verifyPassword } from '../password.mjs';
import { FailureLimiter } from '../ratelimit.mjs';
import { deriveKey, parseCookies, serializeCookie, signToken, verifyToken } from '../session.mjs';
import { EtcdStore, ensureBootstrapUser, FileStore, isValidUsername, MemoryStore } from '../store.mjs';
import { listen } from './helpers.mjs';

describe('session tokens', () => {
  const key = deriveKey('a'.repeat(40), 'session');
  const now = 1_700_000_000;

  it('round-trips a valid token', () => {
    const t = signToken({ sub: 'admin', exp: now + 60 }, key);
    assert.equal(verifyToken(t, key, now).sub, 'admin');
  });
  it('rejects a modified payload', () => {
    const t = signToken({ sub: 'admin', exp: now + 60 }, key);
    const [, mac] = t.split('.');
    const forged = `${Buffer.from(JSON.stringify({ sub: 'root', exp: now + 60 })).toString('base64url')}.${mac}`;
    assert.equal(verifyToken(forged, key, now), null);
  });
  it('rejects a modified signature, wrong key, expiry and garbage', () => {
    const t = signToken({ sub: 'admin', exp: now + 60 }, key);
    assert.equal(verifyToken(`${t.slice(0, -2)}AA`, key, now), null);
    assert.equal(verifyToken(t, deriveKey('b'.repeat(40), 'session'), now), null);
    assert.equal(verifyToken(t, key, now + 61), null);
    for (const bad of ['', 'x', 'a.b.c', '.', 'a.', null, undefined, 'x'.repeat(5000)]) assert.equal(verifyToken(bad, key, now), null);
  });
  it('keys for different purposes are independent', () => {
    const t = signToken({ sub: 'admin', exp: now + 60 }, deriveKey('a'.repeat(40), 'oidc-state'));
    assert.equal(verifyToken(t, key, now), null);
  });
  it('parses and serialises cookies safely', () => {
    const c = parseCookies('a=1; b=2; a=3; =x; junk');
    assert.equal(c.a, '1');
    assert.equal(c.b, '2');
    assert.equal(Object.getPrototypeOf(parseCookies('__proto__=1')), null);
    const s = serializeCookie('n', 'v', { maxAge: 10, secure: true, sameSite: 'Lax' });
    assert.match(s, /HttpOnly/);
    assert.match(s, /Secure/);
    assert.match(s, /SameSite=Lax/);
    assert.match(s, /Max-Age=10/);
  });
});

describe('passwords', () => {
  it('hashes with a unique salt and verifies', async () => {
    const a = await hashPassword('Correct-Horse-9');
    const b = await hashPassword('Correct-Horse-9');
    assert.notEqual(a, b);
    assert.ok(a.startsWith('scrypt$'));
    assert.equal(await verifyPassword('Correct-Horse-9', a), true);
    assert.equal(await verifyPassword('correct-horse-9', a), false);
  });
  it('never verifies against a missing user', async () => {
    assert.equal(await verifyPassword('anything', null), false);
    assert.equal(await verifyPassword('anything', 'garbage'), false);
  });
  it('enforces the policy', () => {
    const p = (pw, o) => checkPasswordPolicy(pw, { username: 'admin', current: 'admin', ...o });
    assert.equal(p('short1A!'), 'too_short');
    assert.equal(p('alllowercaseletters'), 'too_simple');
    assert.equal(p('xAdmin-Password-1'), 'contains_username');
    assert.equal(p('x'.repeat(129)), 'too_long');
    assert.equal(p('Same-As-Current-1', { current: 'Same-As-Current-1' }), 'same_as_current');
    assert.equal(p('Gateway-Secure-2026'), null);
  });
});

describe('user stores', () => {
  const rec = { username: 'admin', hash: 'h', mustChange: true, version: 1 };

  it('validates usernames', () => {
    for (const u of ['admin', 'jane.doe@robi', 'a-b_c']) assert.ok(isValidUsername(u));
    for (const u of ['', '__proto__', 'constructor', 'a b', 'a/b', '../x', 'x'.repeat(65), null]) assert.equal(isValidUsername(u), false);
  });
  it('memory and file stores honour ifAbsent', async () => {
    const file = join(await mkdtemp(join(tmpdir(), 'users-')), 'users.json');
    for (const s of [new MemoryStore(), new FileStore(file)]) {
      assert.equal(await s.getUser('admin'), null);
      assert.equal(await s.putUser(rec, { ifAbsent: true }), true);
      assert.equal(await s.putUser({ ...rec, version: 9 }, { ifAbsent: true }), false);
      assert.equal((await s.getUser('admin')).version, 1);
      await s.putUser({ ...rec, version: 2 });
      assert.equal((await s.getUser('admin')).version, 2);
    }
  });
  it('etcd store uses the v3 JSON API with a create-only transaction', async () => {
    const kv = new Map();
    const calls = [];
    const { server, url } = await listen((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString());
        calls.push(req.url);
        let out = {};
        if (req.url === '/v3/kv/range') out = kv.has(body.key) ? { kvs: [{ key: body.key, value: kv.get(body.key) }] } : {};
        if (req.url === '/v3/kv/put') kv.set(body.key, body.value);
        if (req.url === '/v3/kv/txn') {
          const k = body.compare[0].key;
          out = { succeeded: !kv.has(k) };
          if (!kv.has(k)) kv.set(k, body.success[0].request_put.value);
        }
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(out));
      });
    });
    const s = new EtcdStore(url);
    assert.equal(await ensureBootstrapUser(s), true);
    assert.equal(await ensureBootstrapUser(s), false);
    const admin = await s.getUser('admin');
    assert.equal(admin.mustChange, true);
    assert.equal(await verifyPassword('admin', admin.hash), true);
    assert.ok([...kv.keys()].every((k) => Buffer.from(k, 'base64').toString().startsWith('/coraza-console/users/')));
    assert.ok(calls.includes('/v3/kv/txn'));
    server.close();
    server.closeAllConnections();
  });
  it('etcd store reports an unreachable etcd', async () => {
    const s = new EtcdStore('http://127.0.0.1:1');
    await assert.rejects(s.getUser('admin'), { name: 'Error' });
  });
});

describe('failure limiter', () => {
  it('locks after max failures and unlocks after lockMs', () => {
    let t = 0;
    const l = new FailureLimiter({ max: 3, windowMs: 1000, lockMs: 5000, now: () => t });
    l.fail('k');
    l.fail('k');
    assert.equal(l.lockedFor('k'), 0);
    l.fail('k');
    assert.equal(l.lockedFor('k'), 5000);
    t = 5001;
    assert.equal(l.lockedFor('k'), 0);
  });
  it('forgets failures outside the window and stays bounded', () => {
    let t = 0;
    const l = new FailureLimiter({ max: 2, windowMs: 1000, lockMs: 5000, maxKeys: 10, now: () => t });
    l.fail('k');
    t = 2000;
    l.fail('k');
    assert.equal(l.lockedFor('k'), 0);
    for (let i = 0; i < 100; i++) l.fail(`x${i}`);
  });
});

describe('Microsoft Entra ID settings', () => {
  it('uses the Microsoft endpoint when no authority is configured', async () => {
    const urls = [];
    const fetchImpl = async (url) => {
      urls.push(url);
      return new Response(JSON.stringify({ issuer: 'x', authorization_endpoint: 'https://login.microsoftonline.com/t/oauth2/v2.0/authorize', token_endpoint: 'x', jwks_uri: 'x' }), { headers: { 'content-type': 'application/json' } });
    };
    // index.mjs passes `authority: undefined` and `allowedGroups: []` when unset
    const az = new AzureOidc({ tenantId: 'tenant-1', clientId: 'c', clientSecret: 's', redirectUri: 'https://x/ui/auth/callback', authority: undefined, allowedGroups: undefined }, { fetchImpl });
    const loc = await az.authorizationUrl({ state: 's', nonce: 'n', verifier: 'v'.repeat(43) });
    assert.equal(urls[0], 'https://login.microsoftonline.com/tenant-1/v2.0/.well-known/openid-configuration');
    assert.ok(loc.startsWith('https://login.microsoftonline.com/t/oauth2/v2.0/authorize?'));
  });
});
