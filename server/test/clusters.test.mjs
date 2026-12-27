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
import { after, test } from 'node:test';

import { createClusters, edgeUrl } from '../clusters.mjs';
import { createConnections } from '../connections.mjs';
import { request } from '../firewall.mjs';
import { hashPassword } from '../password.mjs';
import { MemoryStore } from '../store.mjs';
import { H, listen, login, startApp } from './helpers.mjs';

const PASSWORD = 'Correct-Horse-9-battery';
const SECRET = 'a-lasting-secret-of-more-than-32-characters';
const tokenFor = (c) => `edge_${'0123456789ab'}_${c.repeat(43)}`;
const T = tokenFor('A');
const open = [];
after(() => Promise.all(open.map((f) => f())));

/** A console that starts with nothing: what `edges` say is answered by address. */
const setup = async ({ mode = 'central', store = new MemoryStore(), secret = SECRET, adminUrl = '', hosts = {} } = {}) => {
  for (const [username, role] of [['root', 'admin'], ['ed', 'editor'], ['vi', 'viewer']]) {
    await store.putUser({ username, hash: await hashPassword(PASSWORD), mustChange: false, version: 1, role, active: true });
  }
  const edges = new Map();
  const asked = [];
  const send = async (url, opts) => {
    asked.push({ url, ...opts });
    const a = edges.get(url);
    if (a instanceof Error) throw a;
    return a ? { status: 200, ...a } : { status: 404, data: null };
  };
  const logs = [];
  const clock = { t: Date.now() };
  const clusters = createClusters({ store, secret, now: () => clock.t, log: (e) => logs.push(e), send, resolveHosts: async (h) => hosts[h] ?? ['10.0.0.1'] });
  const cfg = { firewall: {}, adminUrl, adminKey: '' };
  const connections = createConnections(cfg, { store, secret });
  const app = await startApp({ adminUrl, adminKey: '', firewall: {}, logger: (e) => logs.push(e) }, { store, clusters, connections, now: () => clock.t });
  open.push(app.close);
  const cookies = {};
  for (const u of ['root', 'ed', 'vi']) cookies[u] = (await login(app.url, u, PASSWORD)).cookie;
  const call = async (method, path, body, { as = 'root', headers = {} } = {}) => {
    const res = await fetch(`${app.url}${path}`, { method, headers: { ...H, ...(as ? { cookie: cookies[as] } : {}), ...headers }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, body: await res.json().catch(() => null) };
  };
  const C = '/ui/auth/clusters';
  const edge = (host, over = {}) => edges.set(`https://${host}/ui/auth/edge`, { data: { mode: 'edge', api: 1, version: 'v1', cluster: { name: host, environment: 'Stage' }, role: 'admin', appsec: true, token: { name: 'central', expiresAt: '2030-01-01T00:00:00Z' }, ...over } });
  if (mode) assert.equal((await call('PUT', '/ui/auth/settings/console', { mode })).status, 200);
  return { ...app, store, call, edges, edge, asked, logs, clock, C };
};
const add = (x, name, over = {}) => x.call('POST', x.C, { name, url: `https://${name}`, token: T, ...over });

test('edgeUrl: https only, /ui by itself', () => {
  assert.equal(edgeUrl('https://a.example'), 'https://a.example/ui');
  assert.equal(edgeUrl(' https://a.example/ui/ '), 'https://a.example/ui');
  assert.equal(edgeUrl('https://a.example:8443/x'), 'https://a.example:8443/x');
  for (const bad of ['http://a.example', 'https://u:p@a.example', 'https://a.example/?x=1', 'https://a/#x', 'a.example', 'file:///etc/passwd', '', null, 5]) assert.equal(edgeUrl(bad), '', String(bad));
});

test('a new console asks what it is; one that is connected already is an Edge', async () => {
  const x = await setup({ mode: null });
  const kind = async (y) => (await y.call('GET', '/ui/auth/config', undefined, { as: null })).body.console;
  assert.equal(await kind(x), 'unset');
  assert.equal((await x.call('GET', x.C)).body.error, 'not_central');
  for (const as of ['ed', 'vi']) assert.equal((await x.call('PUT', '/ui/auth/settings/console', { mode: 'central' }, { as })).status, 403);
  assert.equal((await x.call('PUT', '/ui/auth/settings/console', { mode: 'central' }, { headers: { origin: 'https://evil.example' } })).status, 403);
  assert.equal((await x.call('PUT', '/ui/auth/settings/console', { mode: 'both' })).status, 400);
  assert.equal(await kind(x), 'unset');

  const e = await setup({ mode: null, adminUrl: 'http://127.0.0.1:1' });
  assert.equal(await kind(e), 'edge');
  const r = await e.call('PUT', '/ui/auth/settings/console', { mode: 'central' });
  assert.deepEqual([r.status, r.body.detail], [409, 'connections'], 'an Edge at work does not turn into Central');
  assert.deepEqual((await e.call('GET', '/ui/auth/settings')).body.console, { mode: 'edge', heldBy: 'connections' });
});

test('Central has no gateway: every such endpoint is closed, for everyone', async () => {
  const x = await setup();
  for (const [m, p] of [['GET', '/apisix/admin/routes'], ['DELETE', '/apisix/admin/routes/1'], ['GET', '/ui/fw/status'], ['GET', '/ui/fw/ai/status'], ['GET', '/ui/auth/connections'], ['POST', '/ui/auth/connections/test'], ['GET', '/ui/auth/tokens'], ['POST', '/ui/auth/tokens']]) {
    assert.equal((await x.call(m, p, m === 'POST' ? {} : undefined)).status, 409, `${m} ${p}`);
  }
  assert.equal((await x.call('GET', '/apisix/admin/routes', undefined, { as: null, headers: { 'x-api-key': 'k' } })).status, 409);
  assert.deepEqual((await x.call('GET', '/ui/auth/edge', undefined, { as: null, headers: { authorization: `Bearer ${T}` } })).body, { error: 'not_edge' });
  // its own users and settings work as ever
  assert.equal((await x.call('GET', '/ui/auth/users')).status, 200);
});

test('adding a cluster: tested first, the token encrypted and never shown', async () => {
  const x = await setup();
  x.edge('one');
  const t = await x.call('POST', `${x.C}/test`, { url: 'https://one', token: T });
  assert.equal(t.body.ok, true);
  assert.equal(t.body.edge.cluster.name, 'one');
  const r = await add(x, 'one');
  assert.equal(r.status, 200);
  assert.equal(x.asked.at(-1).headers.authorization, `Bearer ${T}`);
  assert.equal(x.asked.at(-1).tls.rejectUnauthorized, true);
  const list = await x.call('GET', x.C);
  const c = list.body.clusters[0];
  assert.deepEqual([c.name, c.url, c.environment, c.tokenRole, c.tokenExpiresAt], ['one', 'https://one/ui', 'Stage', 'admin', '2030-01-01T00:00:00.000Z']);
  const status = await x.call('GET', `${x.C}/status`);
  assert.equal(status.body.status[c.id].ok, true);
  assert.ok(!JSON.stringify([t, r, list, status, x.logs, await x.store.list('cluster')]).includes(T.slice(18)));
  assert.ok((await x.store.list('cluster')).find((k) => k.username === c.id).token.startsWith('v1.'));
});

test('what does not work is said, and never saved', async () => {
  const x = await setup({ hosts: { meta: ['169.254.169.254'], none: [] } });
  const err = (code) => Object.assign(new Error(code), { code });
  const cases = [
    ['refused', err('ECONNREFUSED'), 'refused'], ['tls', err('DEPTH_ZERO_SELF_SIGNED_CERT'), 'tls'], ['slow', Object.assign(new Error('x'), { name: 'TimeoutError' }), 'timeout'],
    ['html', { data: null, text: '<html>' }, 'not_edge'], ['central', { status: 404, data: { error: 'not_edge' } }, 'not_edge'], ['norole', { data: { mode: 'edge', role: 'root' } }, 'not_edge'],
    ['gone', { status: 401, data: { error: 'token_revoked' } }, 'token_revoked'], ['old', { status: 401, data: { error: 'token_expired' } }, 'token_expired'], ['bad', { status: 401, data: { error: 'token_invalid' } }, 'token_invalid'],
    ['redirect', { status: 302, data: null }, 'http'], ['odd', { status: 500, data: { error: '<b>' } }, 'http'], ['meta', { data: {} }, 'forbidden_address'], ['none', { data: {} }, 'dns'],
  ];
  for (const [host, answer, error] of cases) {
    x.edges.set(`https://${host}/ui/auth/edge`, answer);
    const r = await add(x, host);
    assert.deepEqual([r.status, r.body.error, r.body.detail.error], [422, 'test_failed', error], host);
  }
  assert.ok(!x.asked.some((a) => a.url.includes('//meta')), 'the token was not sent to a forbidden address');
  x.edges.set('https://src/ui/auth/edge', { status: 403, data: { error: 'source_not_allowed', detail: '10.20.4.11' } });
  assert.equal((await add(x, 'src')).body.detail.detail, '10.20.4.11');
  assert.equal((await x.call('GET', x.C)).body.clusters.length, 0);
  for (const [field, over] of Object.entries({ url: { url: 'http://one' }, token: { token: 'abc' }, name: { name: '<b>' }, ca: { ca: 'x' } })) {
    const r = await add(x, 'one', over);
    assert.deepEqual([r.status, r.body.detail], [400, field]);
  }
});

test('what an Edge says is cut down: it cannot put anything it likes into Central', async () => {
  const x = await setup();
  x.edge('one', { version: 'v\u0000'.padEnd(500, 'x'), cluster: { name: {}, environment: 'e'.repeat(500) }, extra: 'secret', token: { expiresAt: 'soon' } });
  const { edge } = (await x.call('POST', `${x.C}/test`, { url: 'https://one', token: T })).body;
  assert.deepEqual(Object.keys(edge).sort(), ['appsec', 'cluster', 'gatewayUrl', 'role', 'version']);
  assert.ok(edge.version.length <= 40 && edge.cluster.environment.length === 64 && edge.cluster.name === '');
});

test('changing a cluster: the saved token goes to the saved address only', async () => {
  const x = await setup();
  x.edge('one');
  x.edge('evil');
  const { cluster } = (await add(x, 'one')).body;
  const put = (body) => x.call('PUT', `${x.C}/${cluster.id}`, { revision: cluster.revision, name: 'one', url: 'https://one', ...body });
  const n = x.asked.length;
  assert.equal((await put({ url: 'https://evil' })).body.error, 'secret_required');
  assert.equal((await put({ url: 'https://one/other' })).body.error, 'secret_required');
  assert.equal((await x.call('POST', `${x.C}/test`, { id: cluster.id, url: 'https://evil' })).body.error, 'secret_required');
  assert.equal(x.asked.length, n);
  const r = await put({ name: 'renamed' });
  assert.deepEqual([r.status, r.body.cluster.name, r.body.cluster.revision], [200, 'renamed', 2]);
  assert.equal(x.asked.at(-1).headers.authorization, `Bearer ${T}`);
  assert.equal((await put({ name: 'late' })).body.error, 'changed');
  // a new token
  assert.equal((await put({ revision: 2, token: tokenFor('B') })).status, 200);
  assert.equal(x.asked.at(-1).headers.authorization, `Bearer ${tokenFor('B')}`);
  x.edge('two');
  assert.deepEqual((await add(x, 'two', { name: 'ONE' })).body, { error: 'exists', detail: 'name' });
  assert.deepEqual((await add(x, 'two', { url: 'https://one/ui/' })).body, { error: 'exists', detail: 'url' });
});

test('everyone sees the clusters, with their own role at most; only administrators change them', async () => {
  const x = await setup();
  x.edge('one', { role: 'editor' });
  const { cluster } = (await add(x, 'one')).body;
  for (const [as, role] of [['root', 'editor'], ['ed', 'editor'], ['vi', 'viewer']]) {
    const c = (await x.call('GET', x.C, undefined, { as })).body.clusters[0];
    const st = (await x.call('GET', `${x.C}/status`, undefined, { as })).body.status[cluster.id];
    assert.deepEqual([c.role, st.role], [role, role], as);
    for (const k of ['url', 'ca', 'by', 'tokenRole', 'tokenExpiresAt']) assert.equal(k in c || (as !== 'root' && k in st), as === 'root', `${as} ${k}`);
  }
  for (const as of ['ed', 'vi']) {
    for (const [m, p] of [['POST', ''], ['POST', '/test'], ['PUT', `/${cluster.id}`], ['DELETE', `/${cluster.id}`]]) assert.equal((await x.call(m, x.C + p, {}, { as })).status, 403, `${as} ${m} ${p}`);
  }
  assert.equal((await x.call('GET', x.C, undefined, { as: null })).status, 401);
  assert.equal((await x.call('DELETE', `${x.C}/${cluster.id}`, {}, { headers: { origin: 'https://evil.example' } })).status, 403);
});

test('status: asked once however many look, and remembered while a cluster is away', async () => {
  const x = await setup();
  x.edge('one');
  x.edge('two');
  const { cluster } = (await add(x, 'one')).body;
  await add(x, 'two');
  x.clock.t += 10_000;
  const n = x.asked.length;
  await Promise.all([1, 2, 3, 4].map(() => x.call('GET', `${x.C}/status`)));
  assert.equal(x.asked.length, n + 2);
  x.edges.set('https://one/ui/auth/edge', Object.assign(new Error('x'), { code: 'EHOSTUNREACH' }));
  x.clock.t += 10_000;
  const { status } = (await x.call('GET', `${x.C}/status`)).body;
  assert.deepEqual(Object.values(status).map((r) => r.ok).sort(), [false, true], 'one that is away does not hide the other');
  assert.equal(status[cluster.id].error, 'timeout');
  const c = (await x.call('GET', x.C)).body.clusters.find((k) => k.id === cluster.id);
  assert.ok(c.seenAt && c.version === 'v1');
});

test('removing the last cluster lets the console change its kind again', async () => {
  const x = await setup();
  x.edge('one');
  const { cluster } = (await add(x, 'one')).body;
  const r = await x.call('PUT', '/ui/auth/settings/console', { mode: 'edge' });
  assert.deepEqual([r.status, r.body.detail], [409, 'clusters']);
  assert.equal((await x.call('DELETE', `${x.C}/${cluster.id}`, {})).status, 200);
  assert.equal((await x.store.list('cluster')).length, 0);
  assert.equal((await x.call('PUT', '/ui/auth/settings/console', { mode: 'edge' })).status, 200);
  assert.equal((await x.call('GET', '/ui/auth/config')).body.console, 'edge');
});

test('without a lasting key nothing is saved; with another key the token is asked for again', async () => {
  const none = await setup({ secret: '' });
  none.edge('one');
  assert.equal((await add(none, 'one')).body.error, 'no_encryption_key');
  assert.equal((await none.call('GET', none.C)).body.canSave, false);
  const store = new MemoryStore();
  const x = await setup({ store });
  x.edge('one');
  const { cluster } = (await add(x, 'one')).body;
  const y = await setup({ store, secret: 'another-lasting-secret-of-over-32-characters', mode: null });
  assert.equal((await y.call('GET', `${y.C}/status`)).body.status[cluster.id].error, 'unreadable');
  assert.equal((await y.call('PUT', `${y.C}/${cluster.id}`, { revision: 1, name: 'one', url: 'https://one' })).body.error, 'secret_required');
});

test('request stops at the size it was given', async () => {
  const { server, url } = await listen((_, res) => res.end('x'.repeat(200_000)));
  await assert.rejects(request(url, { maxBytes: 1000 }), /too large/);
  assert.equal((await request(url, { maxBytes: 300_000 })).text.length, 200_000);
  server.close();
  server.closeAllConnections();
});
