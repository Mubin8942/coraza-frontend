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
// A real Central in front of a real Edge, in front of a fake gateway. Only
// the TLS between the two is left out: its options are checked instead.
import assert from 'node:assert/strict';
import http from 'node:http';
import { after, test } from 'node:test';
import { brotliCompressSync, gzipSync } from 'node:zlib';

import { createClusters } from '../clusters.mjs';
import { request } from '../firewall.mjs';
import { hashPassword } from '../password.mjs';
import { createEdgeRelay, edgePath, safeLookup } from '../relay.mjs';
import { MemoryStore } from '../store.mjs';
import { ADMIN_KEY, H, listen, login, startApp } from './helpers.mjs';

const PASSWORD = 'Correct-Horse-9-battery';
const SECRET = 'a-lasting-secret-of-more-than-32-characters';
const open = [];
after(() => Promise.all(open.map((f) => f())));
const plain = (u) => u.replace('https:', 'http:');

const users = async (store, list) => {
  for (const [username, role] of list) await store.putUser({ username, hash: await hashPassword(PASSWORD), mustChange: false, version: 1, role, active: true });
};

/** Central with one cluster: an Edge console with a token of `role`, or whatever `edgeUrl` answers. */
const setup = async ({ role = 'admin', edgeUrl = null, timeoutMs = 5000 } = {}) => {
  const edgeStore = new MemoryStore();
  await users(edgeStore, [['root', 'admin']]);
  const edge = await startApp({ firewall: {} }, { store: edgeStore });
  open.push(edge.close);
  const edgeCookie = (await login(edge.url, 'root', PASSWORD)).cookie;
  const made = await (await fetch(`${edge.url}/ui/auth/tokens`, { method: 'POST', headers: { ...H, cookie: edgeCookie }, body: JSON.stringify({ name: 'central', role, expiresAt: null, sources: [] }) })).json();

  const store = new MemoryStore();
  await users(store, [['root', 'admin'], ['ed', 'editor'], ['vi', 'viewer']]);
  const asked = [];
  const client = { Agent: http.Agent, request: (url, o, cb) => (asked.push({ url, ...o }), http.request(plain(url), o, cb)) };
  const clusters = createClusters({ store, secret: SECRET, send: (url, o) => request(plain(url), o) });
  const relay = createEdgeRelay({ client, timeoutMs });
  const app = await startApp({ adminUrl: '', adminKey: '', firewall: {} }, { store, clusters, relay });
  open.push(app.close);
  const cookies = {};
  for (const u of ['root', 'ed', 'vi']) cookies[u] = (await login(app.url, u, PASSWORD)).cookie;
  const call = async (method, path, body, { as = 'root', headers = {} } = {}) => {
    const res = await fetch(`${app.url}${path}`, { method, redirect: 'manual', headers: { ...H, ...(as ? { cookie: cookies[as] } : {}), ...headers }, body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body) });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* not JSON */ }
    return { status: res.status, body: json, text, headers: res.headers };
  };
  await call('PUT', '/ui/auth/settings/console', { mode: 'central' });
  const secure = edge.url.replace('http:', 'https:');
  const added = await call('POST', '/ui/auth/clusters', { name: 'one', url: secure, token: made.token });
  assert.equal(added.status, 200, added.text);
  const id = added.body.cluster.id;
  // from here on something else may answer at the address
  if (edgeUrl) await store.put('cluster', { ...(await store.get('cluster', id)), url: `${edgeUrl.replace('http:', 'https:')}/ui` });
  const edgeCall = (method, path, body) => fetch(`${edge.url}${path}`, { method, headers: { ...H, cookie: edgeCookie }, body: body && JSON.stringify(body) });
  return { ...app, edge, edgeCall, token: made.token, id, store, call, asked, C: `/ui/c/${id}`, A: `/ui/c/${id}/apisix/admin` };
};
/** something other than an Edge, at its address */
const answering = async (handler) => {
  const { server, url } = await listen(handler);
  open.push(() => new Promise((r) => { server.close(r); server.closeAllConnections(); }));
  return url;
};

test('edgePath: the gateway and the firewall, nothing else', () => {
  assert.equal(edgePath('https://e/ui', '/fw/status'), 'https://e/ui/fw/status');
  assert.equal(edgePath('https://e/ui', '/apisix/admin/routes'), 'https://e/apisix/admin/routes');
  assert.equal(edgePath('https://e/x/ui', '/apisix/admin'), 'https://e/x/apisix/admin');
  for (const p of ['/auth/users', '/apisix/administrator', '/apisix/x', '/fw/', '/', '']) assert.equal(edgePath('https://e/ui', p), null, p);
});

test('a request reaches the gateway of the cluster, with nothing of the browser but the question', async () => {
  const x = await setup();
  const r = await x.call('GET', `${x.A}/routes?page=1&page_size=10`, undefined, { headers: { 'x-api-key': 'mine', 'x-central-role': 'admin', 'x-forwarded-for': '9.9.9.9', authorization: 'Bearer mine', 'x-other': '1' } });
  assert.deepEqual([r.status, r.body.total], [200, 0]);
  assert.equal(x.edge.admin.seen.at(-1).url, '/apisix/admin/routes?page=1&page_size=10');
  assert.equal(x.edge.admin.seen.at(-1).headers['x-api-key'], ADMIN_KEY, 'the key of the Edge, which Central never sees');
  const sent = x.asked.at(-1);
  assert.deepEqual(Object.keys(sent.headers).filter((k) => !k.startsWith('accept') && k !== 'content-type').sort(), ['authorization', 'x-central-role', 'x-central-user', 'x-console-request']);
  assert.equal(sent.headers.authorization, `Bearer ${x.token}`);
  assert.equal(sent.rejectUnauthorized, true);
  assert.equal(r.headers.get('set-cookie'), null);
  // under the person's name, on both sides
  assert.ok(x.edge.logs.some((l) => l.event === 'http' && l.user === 'root (Central: central)'));
  assert.ok(x.logs.some((l) => l.event === 'http' && l.user === 'root' && l.path === `${x.A}/routes`));
  const body = { name: 'ü', uri: '/a', plugins: { x: 'y'.repeat(200_000) } };
  assert.equal((await x.call('PUT', `${x.A}/routes/1`, body)).status, 200);
  assert.deepEqual(JSON.parse(x.edge.admin.seen.at(-1).body), body);
  assert.equal((await x.call('GET', `${x.C}/fw/nothing`)).status, 404);
});

test('nobody can do more than their own role, nor more than the token', async () => {
  const full = await setup({ role: 'admin' });
  const some = await setup({ role: 'editor' });
  const none = await setup({ role: 'viewer' });
  const route = { name: 'a', uri: '/a' };
  for (const [x, as, change, remove] of [[full, 'root', 200, 200], [full, 'ed', 200, 403], [full, 'vi', 403, 403], [some, 'root', 200, 403], [some, 'vi', 403, 403], [none, 'root', 403, 403], [none, 'ed', 403, 403]]) {
    assert.equal((await x.call('PUT', `${x.A}/routes/1`, route, { as })).status, change, `${as} changes`);
    assert.equal((await x.call('DELETE', `${x.A}/routes/1`, undefined, { as })).status, remove, `${as} deletes`);
    assert.equal((await x.call('GET', `${x.A}/routes`, undefined, { as })).status, 200, `${as} reads`);
  }
});

test('only someone signed in to Central, from its own pages', async () => {
  const x = await setup();
  const n = x.asked.length;
  assert.equal((await x.call('GET', `${x.A}/routes`, undefined, { as: null })).status, 401);
  assert.equal((await x.call('GET', `${x.A}/routes`, undefined, { as: null, headers: { 'x-api-key': ADMIN_KEY } })).status, 401);
  assert.equal((await x.call('GET', `${x.A}/routes`, undefined, { as: null, headers: { authorization: `Bearer ${x.token}` } })).status, 401);
  assert.equal((await x.call('DELETE', `${x.A}/routes/1`, undefined, { headers: { origin: 'https://evil.example' } })).status, 403);
  assert.equal((await x.call('DELETE', `${x.A}/routes/1`, undefined, { headers: { 'x-console-request': '0' } })).status, 403);
  await x.store.putUser({ ...(await x.store.getUser('ed')), active: false });
  x.clock.t += 60_000;
  assert.equal((await x.call('GET', `${x.A}/routes`, undefined, { as: 'ed' })).status, 403);
  assert.equal(x.asked.length, n, 'none of these left Central');
});

test('users, connections and tokens of a cluster stay out of reach', async () => {
  const x = await setup();
  const n = x.asked.length;
  for (const p of [`${x.C}/fw/../auth/tokens`, `${x.C}/fw/%2e%2e/auth/users`, `${x.C}/apisix/../auth/users`, `${x.C}/auth/users`]) {
    const r = await x.call('GET', p);
    assert.ok(!r.body?.users && !r.body?.tokens, p);
  }
  assert.equal(x.asked.length, n);
  // a slash that is hidden goes to the Edge, which does not know it either
  assert.equal((await x.call('GET', `${x.C}/fw/..%2fauth%2fusers`)).status, 404);
  assert.equal((await x.call('GET', '/ui/c/0123456789ab/fw/status')).body.error, 'cluster_gone');
  assert.match((await x.call('GET', `${x.C}/routes`)).text, /<div id="root">/, 'a page of the cluster is the console itself');
  const y = await startApp();
  open.push(y.close);
  assert.equal((await fetch(`${y.url}${x.C}/fw/status`)).status, 401);
});

test('a token that no longer works does not sign the person out of Central', async () => {
  const x = await setup();
  const list = await (await x.edgeCall('GET', '/ui/auth/tokens')).json();
  assert.equal((await x.edgeCall('DELETE', `/ui/auth/tokens/${list.tokens[0].id}`, {})).status, 200);
  for (const p of [`${x.A}/routes`, `${x.C}/fw/status`]) {
    const r = await x.call('GET', p);
    assert.deepEqual([r.status, r.body.error, r.body.detail], [502, 'cluster_unavailable', 'token_revoked']);
  }
  assert.equal((await x.call('GET', '/ui/auth/me')).status, 200);
});

test('what answers instead of an Edge cannot act as a page of Central', async () => {
  let reply;
  const url = await answering((req, res) => reply(req, res));
  const x = await setup({ edgeUrl: url });
  const get = () => x.call('GET', `${x.C}/fw/status`);
  reply = (_, res) => res.writeHead(200, { 'content-type': 'text/html', 'set-cookie': 'console_session=x', 'access-control-allow-origin': '*', 'clear-site-data': '"*"' }).end('<script>1</script>');
  let r = await get();
  assert.match(r.headers.get('content-type'), /^application\/json/);
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  for (const h of ['set-cookie', 'access-control-allow-origin', 'clear-site-data']) assert.equal(r.headers.get(h), null, h);
  reply = (_, res) => res.writeHead(302, { location: 'https://evil.example/' }).end();
  r = await get();
  assert.deepEqual([r.status, r.headers.get('location'), r.body.detail], [502, null, 'http']);
  reply = (_, res) => res.writeHead(403, { 'content-type': 'text/html' }).end('<b>no</b>');
  r = await get();
  assert.deepEqual([r.status, r.text], [403, '{}']);
  for (const [name, zip] of [['gzip', gzipSync], ['br', brotliCompressSync]]) {
    reply = (_, res) => res.writeHead(401, { 'content-encoding': name }).end(zip('{"error":"token_expired"}'));
    assert.equal((await get()).body.detail, 'token_expired', name);
    reply = (_, res) => res.writeHead(200, { 'content-encoding': name }).end(zip('{"ok":1}'));
    assert.deepEqual((await get()).body, { ok: 1 }, name);
  }
});

test('a cluster that is away: said at once or after a while, and Central lives on', async () => {
  let gone = false;
  const used = new Set();
  const url = await answering((req, res) => {
    if (req.url.includes('slow')) return undefined;
    if (req.url.includes('cut')) return res.writeHead(200, { 'content-length': 100 }).write('{"a"', () => req.socket.destroy());
    if (gone || (req.url.includes('once') && used.has(req.socket))) return req.socket.destroy();
    used.add(req.socket);
    gone = req.url.includes('last');
    return res.end('{"ok":1}');
  });
  const x = await setup({ edgeUrl: url, timeoutMs: 400 });
  let r = await x.call('GET', `${x.C}/fw/slow`);
  assert.deepEqual([r.status, r.body.detail], [504, 'timeout']);
  await assert.rejects(x.call('GET', `${x.C}/fw/cut`), 'half an answer is not passed off as a whole one');
  // the first request on a connection that was closed meanwhile is asked again
  assert.equal((await x.call('GET', `${x.C}/fw/once`)).status, 200);
  assert.equal((await x.call('GET', `${x.C}/fw/once`)).status, 200);
  assert.equal((await x.call('GET', `${x.C}/fw/last`)).status, 200);
  r = await x.call('GET', `${x.C}/fw/status`);
  assert.deepEqual([r.status, r.body.error], [502, 'cluster_unavailable']);
  r = await x.call('PUT', `${x.C}/fw/status`, { a: 1 });
  assert.equal(r.status, 502);
  assert.equal((await x.call('GET', '/ui/auth/me')).status, 200);
});

test('too much is refused; a removed cluster is closed at once', async () => {
  const x = await setup();
  const r = await x.call('PUT', `${x.A}/routes/1`, 'x'.repeat(10 * 1024 * 1024 + 10)).catch(() => ({ status: 413 }));
  assert.equal(r.status, 413);
  assert.equal((await x.call('GET', `${x.C}/fw/bindings`)).status, 200);
  assert.equal((await x.call('DELETE', `/ui/auth/clusters/${x.id}`, {})).status, 200);
  assert.deepEqual((await x.call('GET', `${x.C}/fw/bindings`)).body.error, 'cluster_gone');
});

test('a name that comes to mean a forbidden address is refused when it is used', () => {
  const ask = (answer) => new Promise((r) => safeLookup('e', {}, (e, a) => r(e?.code || a), (h, o, cb) => cb(null, ...answer)));
  return Promise.all([
    ask([[{ address: '10.0.0.1', family: 4 }]]).then((a) => assert.equal(a[0].address, '10.0.0.1')),
    ask(['169.254.169.254', 4]).then((a) => assert.equal(a, 'forbidden_address')),
    ask([[{ address: '10.0.0.1' }, { address: '169.254.169.254' }]]).then((a) => assert.equal(a, 'forbidden_address')),
  ]);
});
