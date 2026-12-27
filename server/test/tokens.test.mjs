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
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';

import { hashPassword } from '../password.mjs';
import { lowerRole } from '../roles.mjs';
import { FileStore, MemoryStore } from '../store.mjs';
import { createTokens, fromAllowed } from '../tokens.mjs';
import { ADMIN_KEY, H, login, startApp } from './helpers.mjs';

const PASSWORD = 'Correct-Horse-9-battery';
const DAY = 86_400_000;
const open = [];
after(() => Promise.all(open.map((a) => a.close())));

const setup = async (store = new MemoryStore()) => {
  for (const [username, role] of [['root', 'admin'], ['ed', 'editor'], ['vi', 'viewer']]) {
    await store.putUser({ username, hash: await hashPassword(PASSWORD), mustChange: false, version: 1, role, active: true });
  }
  const app = await startApp({ appVersion: 'v9' }, { store });
  open.push(app);
  const cookie = (await login(app.url, 'root', PASSWORD)).cookie;
  const call = async (method, path, { body, headers = {}, as = cookie } = {}) => {
    const res = await fetch(`${app.url}${path}`, { method, headers: { ...H, ...(as ? { cookie: as } : {}), ...headers }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, body: await res.json().catch(() => null) };
  };
  const expiresAt = (days = 90) => new Date(app.clock.t + days * DAY).toISOString();
  const create = async (over = {}) => (await call('POST', '/ui/auth/tokens', { body: { name: `t${Math.random().toString(36).slice(2, 8)}`, role: 'admin', expiresAt: expiresAt(), sources: [], ...over } })).body;
  /** as a Central console: the token, no cookie */
  const central = (method, path, token, { user, role, body, headers = {}, as = null } = {}) =>
    call(method, path, { body, as, headers: { authorization: `Bearer ${token}`, ...(user ? { 'x-central-user': encodeURIComponent(user), 'x-central-role': role } : {}), ...headers } });
  return { ...app, store, call, create, central, expiresAt, cookie };
};
const ROUTES = '/apisix/admin/routes';

test('lowerRole and fromAllowed', () => {
  assert.equal(lowerRole('admin', 'viewer'), 'viewer');
  assert.equal(lowerRole('editor', 'admin'), 'editor');
  assert.equal(lowerRole('editor', 'editor'), 'editor');
  assert.ok(fromAllowed('1.2.3.4', []));
  assert.ok(fromAllowed('10.20.4.11', ['10.20.0.0/16']));
  assert.ok(fromAllowed('::ffff:10.20.4.11', ['10.20.4.11']));
  assert.ok(!fromAllowed('10.21.0.1', ['10.20.0.0/16', '10.21.0.2']));
  assert.ok(fromAllowed('fd12::5', ['fd12::/64']));
  assert.ok(!fromAllowed('unknown', ['0.0.0.0/0']));
});

test('a token is shown once, kept as a hash, and opens the gateway and firewall', async () => {
  const x = await setup();
  const { item, token } = await x.create({ name: 'central', role: 'editor' });
  assert.match(token, /^edge_[0-9a-f]{12}_[A-Za-z0-9_-]{43}$/);
  assert.equal(item.state, 'active');
  const secret = token.slice(18);
  const listed = await x.call('GET', '/ui/auth/tokens');
  assert.equal(listed.body.tokens[0].name, 'central');
  assert.ok(!JSON.stringify([listed.body, x.logs, await x.store.list('token')]).includes(secret));
  assert.ok(!JSON.stringify(listed.body).includes('hash'));

  assert.equal((await x.central('GET', ROUTES, token)).status, 200);
  const up = x.admin.seen.at(-1);
  assert.equal(up.headers['x-api-key'], ADMIN_KEY);
  for (const h of ['authorization', 'x-central-user', 'x-central-role', 'cookie']) assert.equal(up.headers[h], undefined, h);

  const e = await x.central('GET', '/ui/auth/edge', token, { user: 'mohaimenul', role: 'admin' });
  assert.deepEqual(e.body, { mode: 'edge', api: 1, version: 'v9', cluster: { name: '', environment: '' }, gatewayUrl: '', role: 'editor', appsec: false, token: { name: 'central', expiresAt: item.expiresAt } });
  assert.equal((await x.call('GET', '/ui/auth/edge')).status, 401);
  assert.equal((await x.call('GET', '/ui/auth/tokens')).body.tokens[0].lastUsedFrom, '127.0.0.1');
});

test('the lower of the two roles decides, on every kind of request', async () => {
  const x = await setup();
  const put = { body: { uri: '/a' } };
  const allowed = { admin: [200, 200, 200], editor: [200, 200, 403], viewer: [200, 403, 403] };
  for (const tokenRole of ['admin', 'editor', 'viewer']) {
    const { token } = await x.create({ role: tokenRole });
    for (const role of ['admin', 'editor', 'viewer', null]) {
      const who = role ? { user: 'someone', role } : {};
      const want = allowed[role ? lowerRole(role, tokenRole) : tokenRole];
      const got = [(await x.central('GET', ROUTES, token, who)).status, (await x.central('PUT', `${ROUTES}/1`, token, { ...who, ...put })).status, (await x.central('DELETE', `${ROUTES}/1`, token, who)).status];
      assert.deepEqual(got, want, `token ${tokenRole}, person ${role}`);
    }
  }
});

test('even an Admin token never reaches users, settings, connections, tokens or a session', async () => {
  const x = await setup();
  const { token, item } = await x.create({ role: 'admin' });
  for (const [m, p, body] of [
    ['GET', '/users'], ['POST', '/users', { username: 'evil', role: 'admin' }], ['PATCH', '/users/local/vi', { role: 'admin' }], ['DELETE', '/users/local/vi'], ['POST', '/users/local/vi/reset-password', {}],
    ['GET', '/settings'], ['PUT', '/settings/general', { sessionHours: 24 }], ['GET', '/connections'], ['GET', '/connections/status'], ['POST', '/connections/test', { kind: 'engine', url: 'http://x' }], ['PUT', '/connections/gateway', { url: 'http://x', revision: 0 }],
    ['GET', '/tokens'], ['POST', '/tokens', { name: 'more', role: 'admin', expiresAt: x.expiresAt() }], ['PATCH', `/tokens/${item.id}`, { expiresAt: x.expiresAt(300) }], ['DELETE', `/tokens/${item.id}`],
    ['GET', '/me'], ['PUT', '/preferences', { theme: 'dark' }], ['POST', '/change-password', { currentPassword: 'a', newPassword: 'b' }],
  ]) {
    assert.equal((await x.central(m, `/ui/auth${p}`, token, { body, user: 'root', role: 'admin' })).status, 401, `${m} ${p}`);
  }
});

test('only an administrator signed in here manages tokens, and nothing cross-site', async () => {
  const x = await setup();
  const body = { name: 'n', role: 'viewer', expiresAt: x.expiresAt() };
  for (const name of ['ed', 'vi']) {
    const as = (await login(x.url, name, PASSWORD)).cookie;
    assert.equal((await x.call('GET', '/ui/auth/tokens', { as })).status, 403);
    assert.equal((await x.call('POST', '/ui/auth/tokens', { as, body })).status, 403);
  }
  assert.equal((await x.call('POST', '/ui/auth/tokens', { body, headers: { origin: 'https://evil.example' } })).status, 403);
  assert.equal((await x.call('POST', '/ui/auth/tokens', { body, headers: { 'x-console-request': '0' } })).status, 403);
  assert.equal((await x.call('GET', '/ui/auth/tokens')).body.tokens.length, 0);
});

test('a wrong token is refused, and neither a cookie nor an API key beside it helps', async () => {
  const x = await setup();
  const { token } = await x.create();
  const last = token.at(-1) === 'A' ? 'B' : 'A';
  const swapped = `edge_${'0'.repeat(12)}_${token.slice(18)}`;
  const n = x.admin.seen.length;
  for (const bad of [`${token.slice(0, -1)}${last}`, swapped, 'edge_', 'edge_x_y', `${token}x`, `${token} ${token}`, 'edge___proto___']) {
    const r = await x.central('GET', ROUTES, bad, { as: x.cookie, headers: { 'x-api-key': ADMIN_KEY } });
    assert.deepEqual([r.status, r.body.error], [401, 'token_invalid'], bad);
  }
  assert.equal(x.admin.seen.length, n, 'nothing reached the gateway');
  // a cookie does not raise a viewer token either
  const viewer = await x.create({ role: 'viewer' });
  assert.equal((await x.central('DELETE', `${ROUTES}/1`, viewer.token, { as: x.cookie })).status, 403);
  // other Authorization headers are none of our business
  assert.equal((await x.call('GET', ROUTES, { headers: { authorization: 'Basic abc' } })).status, 200);
});

test('who uses Central: named in the log; unreadable names and roles are refused', async () => {
  const x = await setup();
  const { token } = await x.create({ name: 'central', role: 'viewer' });
  await x.central('DELETE', `${ROUTES}/1`, token, { user: 'মোহাইমেনুল', role: 'admin' });
  const line = x.logs.find((l) => l.event === 'admin_api_denied');
  assert.equal(line.user, 'মোহাইমেনুল (Central: central)');
  assert.equal(line.role, 'viewer');
  for (const headers of [
    { 'x-central-user': 'a', 'x-central-role': 'root' }, { 'x-central-user': 'a' }, { 'x-central-role': 'viewer' }, { 'x-central-user': '%', 'x-central-role': 'viewer' },
    { 'x-central-user': 'a%0Ab', 'x-central-role': 'viewer' }, { 'x-central-user': 'a'.repeat(81), 'x-central-role': 'viewer' }, { 'x-central-user': '', 'x-central-role': 'viewer' },
  ]) {
    assert.equal((await x.central('GET', ROUTES, token, { headers })).status, 400, JSON.stringify(headers));
  }
});

test('expiry, sources and revoking', async () => {
  const x = await setup();
  const { token, item } = await x.create({ expiresAt: x.expiresAt(30), sources: ['10.20.0.0/16'] });
  const from = (ip) => x.central('GET', ROUTES, token, { headers: { 'x-forwarded-for': ip } });
  assert.equal((await from('10.20.4.11')).status, 200);
  const no = await from('10.20.4.11, 203.0.113.9');
  assert.deepEqual([no.status, no.body.error, no.body.detail], [403, 'source_not_allowed', '203.0.113.9']);

  x.clock.t += 31 * DAY;
  assert.equal((await from('10.20.4.11')).body.error, 'token_expired');
  const as = (await login(x.url, 'root', PASSWORD)).cookie;
  assert.equal((await x.call('GET', '/ui/auth/tokens', { as })).body.tokens[0].state, 'expired');
  // renewed with a later date: works again, the same token
  assert.equal((await x.call('PATCH', `/ui/auth/tokens/${item.id}`, { as, body: { expiresAt: x.expiresAt(30), role: 'viewer' } })).status, 200);
  assert.equal((await from('10.20.4.11')).status, 200);
  assert.equal((await x.central('DELETE', `${ROUTES}/1`, token, { headers: { 'x-forwarded-for': '10.20.4.11' } })).status, 403, 'the lower permission counts at once');

  assert.equal((await x.call('DELETE', `/ui/auth/tokens/${item.id}`, { as })).body.item.state, 'revoked');
  assert.equal((await from('10.20.4.11')).body.error, 'token_revoked');
  assert.equal((await x.call('PATCH', `/ui/auth/tokens/${item.id}`, { as, body: { expiresAt: x.expiresAt(30) } })).status, 409);
});

test('a token that never expires, only when that is chosen', async () => {
  const x = await setup();
  const { token, item } = await x.create({ expiresAt: null });
  assert.deepEqual([item.expiresAt, item.state], [null, 'active']);
  x.clock.t += 3650 * DAY;
  assert.equal((await x.central('GET', ROUTES, token)).status, 200);
  const as = (await login(x.url, 'root', PASSWORD)).cookie;
  const change = (body) => x.call('PATCH', `/ui/auth/tokens/${item.id}`, { as, body });
  // a change that says nothing about the expiry keeps it
  assert.equal((await change({ role: 'viewer' })).body.item.expiresAt, null);
  assert.equal((await change({ expiresAt: x.expiresAt(30) })).body.item.state, 'active');
  x.clock.t += 31 * DAY;
  assert.equal((await x.central('GET', ROUTES, token)).body.error, 'token_expired');
  // a record whose date is missing or unreadable is not taken for never
  const rec = await x.store.get('token', item.id);
  for (const expiresAt of [undefined, 'x']) {
    await x.store.put('token', { ...rec, expiresAt });
    x.clock.t += 6000;
    assert.equal((await x.central('GET', ROUTES, token)).body.error, 'token_expired');
  }
  // never still ends when revoked
  const n = await x.call('POST', '/ui/auth/tokens', { as: (await login(x.url, 'root', PASSWORD)).cookie, body: { name: 'n', role: 'viewer', expiresAt: null } });
  await x.call('DELETE', `/ui/auth/tokens/${n.body.item.id}`, { as: (await login(x.url, 'root', PASSWORD)).cookie });
  assert.equal((await x.central('GET', ROUTES, n.body.token)).body.error, 'token_revoked');
});

test('a change written while a token is being revoked cannot bring it back', async () => {
  const x = await setup();
  const { token, item } = await x.create();
  const before = await x.store.get('token', item.id);
  await x.call('DELETE', `/ui/auth/tokens/${item.id}`);
  // another pod, which read the token before the revocation, writes its change after it
  await x.store.put('token', { ...before, role: 'admin' });
  x.clock.t += 6000;
  assert.equal((await x.central('GET', ROUTES, token)).body.error, 'token_revoked');
});

test('another pod stops accepting a revoked token within seconds', async () => {
  const store = new MemoryStore();
  const [a, b] = [await setup(store), await setup(store)];
  const { token, item } = await a.create();
  assert.equal((await b.central('GET', ROUTES, token)).status, 200);
  await a.call('DELETE', `/ui/auth/tokens/${item.id}`);
  b.clock.t += 5001;
  assert.equal((await b.central('GET', ROUTES, token)).status, 401);
});

test('what cannot be chosen', async () => {
  const x = await setup();
  const good = { name: 'ok', role: 'viewer', expiresAt: x.expiresAt(), sources: [] };
  for (const [field, values] of Object.entries({
    name: ['', ' ', '<b>', '-a', 'x'.repeat(41), 5, 'a\nb'], role: ['root', null, undefined, '__proto__'],
    expiresAt: [undefined, '', 0, false, 'never', 'soon', x.expiresAt(-1), x.expiresAt(400), 5], sources: ['10.0.0.0/8', ['x'], ['10.0.0.0/33'], [null], Array(21).fill('10.0.0.1')],
  })) {
    for (const v of values) {
      const r = await x.call('POST', '/ui/auth/tokens', { body: { ...good, [field]: v } });
      assert.deepEqual([r.status, r.body.detail], [400, field], `${field}: ${String(v)}`);
    }
  }
  assert.ok((await x.create({ name: 'central' })).token);
  assert.equal((await x.call('POST', '/ui/auth/tokens', { body: { ...good, name: 'Central' } })).body.error, 'exists');
  for (const id of ['nope', '0'.repeat(12), '../users', `${'0'.repeat(12)}.revoked`]) assert.equal((await x.call('DELETE', `/ui/auth/tokens/${encodeURIComponent(id)}`)).status, 404, id);
  for (let i = 0; i < 19; i++) assert.ok((await x.create({ name: `n${i}` })).token);
  assert.equal((await x.call('POST', '/ui/auth/tokens', { body: { ...good, name: 'one-more' } })).body.error, 'too_many');
});

test('tokens revoked over 30 days ago leave the list', async () => {
  const store = new MemoryStore();
  const clock = { t: Date.now() };
  const tk = createTokens({ store, now: () => clock.t });
  const ctx = { s: { name: 'root' }, audit: () => {}, readJson: async () => ({ name: `n${clock.t}`, role: 'viewer', expiresAt: new Date(clock.t + DAY).toISOString() }) };
  const { item } = await tk.handle({ ...ctx, method: 'POST', sub: '' });
  await tk.handle({ ...ctx, method: 'DELETE', sub: `/${item.id}` });
  clock.t += 31 * DAY;
  await tk.handle({ ...ctx, method: 'POST', sub: '' });
  assert.equal((await tk.handle({ ...ctx, method: 'GET', sub: '' })).tokens.length, 1);
  assert.equal((await store.list('token')).length, 1);
});

test('a users file from before tokens keeps everything', async () => {
  const file = join(await mkdtemp(join(tmpdir(), 'tk-')), 'u.json');
  const s = new FileStore(file);
  await s.putUser({ username: 'a', hash: 'h' });
  assert.deepEqual(await s.list('token'), []);
  await s.put('token', { username: '0'.repeat(12), name: 'n' });
  const all = JSON.parse(await readFile(file, 'utf8'));
  assert.ok(all.local.a && all.token['0'.repeat(12)]);
});
