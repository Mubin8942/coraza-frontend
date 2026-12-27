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

import { CONNECTIONS_KEY, createConnections, createVault, fromEnv, isForbiddenAddress, readConnection } from '../connections.mjs';
import { hashPassword } from '../password.mjs';
import { ensureBootstrapUser, MemoryStore } from '../store.mjs';
import { ADMIN_KEY, H, listen, login, post, SECRET, startApp } from './helpers.mjs';

const servers = [];
const serve = async (handler) => {
  const seen = [];
  const s = await listen((req, res) => {
    seen.push({ url: req.url, headers: req.headers });
    const [status, body] = handler(req);
    res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
  });
  servers.push(s.server);
  return { ...s, seen };
};
after(() => servers.forEach((s) => { s.closeAllConnections(); s.close(); }));

const gatewayAt = (key) => serve((req) => (req.headers['x-api-key'] === key ? [200, { total: 7, list: [] }] : [401, { error_msg: 'failed to check token' }]));
const eventsAt = (user, password) => serve((req) => (req.headers.authorization === `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}` ? [200, { version: { number: '3.1.0' } }] : [401, {}]));
const engineAt = (over = {}) => serve(() => [200, { ready: true, version: 'b1', coraza: 'v3.8.1', crs: ['4.32.0'], ...over }]);
const appsecAt = () => serve(() => [200, { ready: true, version: 'b1', agent: { running: true } }]);

const PASSWORD = 'Correct-Horse-9-battery';
const setup = async ({ env = {}, store = new MemoryStore(), secret = SECRET, resolveHosts } = {}) => {
  if (!(await store.getUser('root'))) {
    for (const [username, role] of [['root', 'admin'], ['ed', 'editor'], ['vi', 'viewer']]) {
      await store.putUser({ username, hash: await hashPassword(PASSWORD), mustChange: false, version: 1, role, active: true });
    }
  }
  const logs = [];
  const cfg = { adminUrl: env.adminUrl || '', adminKey: env.adminKey || '', firewall: { ...env.firewall } };
  const connections = createConnections(cfg, { store, secret, log: (e) => logs.push(e), resolveHosts });
  await connections.start();
  connections.stop();
  const app = await startApp({}, { store, connections });
  servers.push({ closeAllConnections() {}, close: () => app.close() });
  const as = async (name) => (await login(app.url, name, PASSWORD)).cookie;
  const call = async (method, path, body, cookie, headers = {}) => {
    const res = await fetch(`${app.url}/ui/auth/connections${path}`, { method, headers: { ...H, cookie, ...headers }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, body: await res.json() };
  };
  return { app, cfg, connections, store, logs, as, call, root: await as('root') };
};

test('vault: what it seals opens only with the same key, for the same field, unchanged', () => {
  const v = createVault(SECRET);
  const s = v.seal('the-admin-key', 'gateway.key');
  assert.ok(!s.includes('the-admin-key'));
  assert.notEqual(s, v.seal('the-admin-key', 'gateway.key'), 'a fresh nonce each time');
  assert.equal(v.open(s, 'gateway.key'), 'the-admin-key');
  assert.equal(v.open(s, 'events.password'), null);
  assert.equal(createVault(`${SECRET}x`).open(s, 'gateway.key'), null);
  const b = Buffer.from(s.slice(3), 'base64url');
  b[b.length - 1] ^= 1;
  assert.equal(v.open(`v1.${b.toString('base64url')}`, 'gateway.key'), null);
  for (const bad of ['', 'v1.', 'v2.AAAA', null, undefined, 'x']) assert.equal(v.open(bad, 'gateway.key'), null);
});

test('addresses where clouds keep credentials are refused', () => {
  for (const a of ['169.254.169.254', '169.254.0.1', '::ffff:169.254.169.254', '::ffff:a9fe:a9fe', 'fe80::1', '[fe80::1]', 'fd00:ec2::254', '0.0.0.0', '::']) assert.ok(isForbiddenAddress(a), a);
  for (const a of ['10.0.1.5', '192.168.98.132', '127.0.0.1', '172.16.0.1', 'fd12::1', '2001:db8::1']) assert.ok(!isForbiddenAddress(a), a);
});

test('readConnection: only plain http(s) addresses, header-safe keys, real certificates', () => {
  for (const url of ['', 'ftp://x', 'file:///etc/passwd', 'http://u:p@x', 'http://x?a=1', 'http://x#a', 'javascript:alert(1)', `http://${'a'.repeat(300)}`, 5, null, 'http://x\n/']) {
    assert.equal(readConnection('engine', { url }).error, 'url', String(url));
  }
  assert.equal(readConnection('engine', { url: ' http://coraza-engine:9465// ' }).value.url, 'http://coraza-engine:9465');
  assert.equal(readConnection('gateway', { url: 'http://x', key: 'a\r\nx: y' }).error, 'key');
  assert.equal(readConnection('gateway', { url: 'http://x', key: 'two words' }).error, 'key');
  assert.equal(readConnection('events', { url: 'http://x', user: 'a:b' }).error, 'user');
  assert.equal(readConnection('events', { url: 'http://x', ca: 'not a certificate' }).error, 'ca');
  assert.equal(readConnection('events', { url: 'http://x', verify: 'no' }).error, 'verify');
  assert.equal(readConnection('events', { url: 'http://x' }).value.verify, true, 'certificates are checked unless turned off');
});

test('the environment is copied in, encrypted, and followed until an administrator changes it', async () => {
  const gw = await gatewayAt('key-two');
  const env = { adminUrl: `${gw.url}/`, adminKey: 'key-one', firewall: { engineUrl: 'http://coraza-engine:9465', opensearch: { url: 'https://os:9200', user: 'admin', password: 'os-pass-1', ca: '', insecure: true } } };
  const store = new MemoryStore();
  const a = await setup({ env, store });
  const rec = await store.get('meta', CONNECTIONS_KEY);
  const raw = JSON.stringify(rec);
  assert.ok(!raw.includes('key-one') && !raw.includes('os-pass-1'));
  assert.deepEqual(a.logs.find((l) => l.event === 'connections_imported').connections, ['gateway', 'events', 'engine']);
  assert.equal(a.cfg.adminUrl, gw.url);
  assert.equal(a.cfg.adminKey, 'key-one');
  assert.deepEqual(a.cfg.firewall.opensearch, { url: 'https://os:9200', user: 'admin', password: 'os-pass-1', ca: '', insecure: true });

  // the same values again change nothing
  await setup({ env, store });
  assert.equal((await store.get('meta', CONNECTIONS_KEY)).revision, rec.revision);

  // a key rotated by Helm is followed
  const b = await setup({ env: { ...env, adminKey: 'key-two' }, store });
  assert.equal(b.cfg.adminKey, 'key-two');

  // the environment can be emptied: the copy stays
  const c = await setup({ store });
  assert.equal(c.cfg.adminKey, 'key-two');
  assert.equal(c.cfg.firewall.engineUrl, 'http://coraza-engine:9465');

  // saved by an administrator: the environment no longer counts
  const { body: v } = await c.call('GET', '', undefined, c.root);
  assert.equal(v.items.gateway.imported, true);
  const saved = await c.call('PUT', '/gateway', { url: gw.url, key: 'key-two', revision: v.revision }, c.root);
  assert.equal(saved.status, 200);
  assert.equal(saved.body.items.gateway.imported, false);
  assert.equal(saved.body.items.gateway.by, 'root');
  const d = await setup({ env: { ...env, adminKey: 'key-three' }, store });
  assert.equal(d.cfg.adminKey, 'key-two');
});

test('nobody but an administrator, and nothing cross-site', async () => {
  const x = await setup({ env: { firewall: { engineUrl: 'http://e:1' } } });
  for (const name of ['ed', 'vi']) {
    const cookie = await x.as(name);
    for (const [m, p, b] of [['GET', ''], ['GET', '/status'], ['POST', '/test', { kind: 'engine', url: 'http://e:1' }], ['PUT', '/engine', { url: 'http://e:1', revision: 1 }], ['PUT', '/cluster', { name: 'x', revision: 1 }], ['DELETE', '/engine', { revision: 1 }]]) {
      assert.equal((await x.call(m, p, b, cookie)).status, 403, `${name} ${m} ${p}`);
    }
  }
  assert.equal((await x.call('GET', '', undefined, '')).status, 401);
  assert.equal((await x.call('PUT', '/engine', { url: 'http://e:1', revision: 1 }, x.root, { 'x-console-request': '0' })).status, 403);
  assert.equal((await x.call('PUT', '/engine', { url: 'http://e:1', revision: 1 }, x.root, { origin: 'https://evil.example' })).status, 403);
  assert.equal((await x.call('PATCH', '/engine', { revision: 1 }, x.root)).status, 405);
  assert.equal((await x.call('PUT', '/nothing', { revision: 1 }, x.root)).status, 404);
});

test('a first administrator who must still change the password gets nothing', async () => {
  const store = new MemoryStore();
  await ensureBootstrapUser(store);
  const x = await setup({ store });
  const { cookie } = await login(x.app.url);
  assert.equal((await x.call('GET', '', undefined, cookie)).status, 403);
});

test('an empty console: connect everything, each tested before it is saved, in use at once', async () => {
  const [gw, os, eng, ai] = await Promise.all([gatewayAt('gw-secret-key'), eventsAt('admin', 'pa ss:word'), engineAt(), appsecAt()]);
  const x = await setup();
  // nothing connected: said plainly, not a crash
  const res = await fetch(`${x.app.url}/ui/auth/connections`, { headers: { ...H, cookie: x.root } });
  let v = await res.json();
  assert.deepEqual(v.items, {});
  assert.equal(v.canSave, true);

  const put = async (kind, body, status = 200) => {
    const r = await x.call('PUT', `/${kind}`, { ...body, revision: v.revision }, x.root);
    assert.equal(r.status, status, JSON.stringify(r.body));
    if (status === 200) v = r.body;
    return r.body;
  };
  assert.equal((await put('gateway', { url: gw.url }, 400)).error, 'secret_required');
  assert.equal((await put('gateway', { url: gw.url, key: 'wrong' }, 422)).detail.error, 'bad_key');
  assert.equal((await put('gateway', { url: gw.url, key: 'gw-secret-key' })).test.routes, 7);
  assert.equal((await put('events', { url: os.url, user: 'admin', password: 'nope' }, 422)).detail.error, 'bad_login');
  assert.equal((await put('events', { url: os.url, user: 'admin', password: 'pa ss:word' })).test.version, '3.1.0');
  // the two engines are not taken for each other
  assert.equal((await put('engine', { url: ai.url }, 422)).detail.error, 'wrong_service');
  assert.equal((await put('appsec', { url: eng.url }, 422)).detail.error, 'wrong_service');
  const e = await put('engine', { url: eng.url });
  assert.deepEqual([e.test.engines, e.test.ready, e.test.addresses, e.test.version, e.test.crs], [1, 1, ['127.0.0.1'], 'v3.8.1', ['4.32.0']]);
  await put('appsec', { url: ai.url });

  assert.equal(x.cfg.adminUrl, gw.url);
  assert.equal(x.cfg.adminKey, 'gw-secret-key');
  assert.equal(x.cfg.firewall.opensearch.password, 'pa ss:word');
  assert.equal(x.cfg.firewall.engineUrl, eng.url);
  assert.equal(x.cfg.firewall.appsecUrl, ai.url);

  const all = JSON.stringify([v, x.logs, x.app.logs, await x.store.get('meta', CONNECTIONS_KEY)]);
  assert.ok(!all.includes('gw-secret-key') && !all.includes('pa ss:word'), 'no secret in an answer, a log line or the store');
  assert.equal(v.items.gateway.hasSecret, true);

  const { body: st } = await x.call('GET', '/status', undefined, x.root);
  assert.deepEqual(Object.entries(st.status).map(([k, r]) => [k, r.ok]), [['gateway', true], ['events', true], ['engine', true], ['appsec', true]]);
  assert.ok(x.app.logs.some((l) => l.event === 'connection_saved' && l.connection === 'gateway' && l.by === 'root'));
});

test('the saved secret is never sent to another address, user or an unchecked certificate', async () => {
  const [gw, thief, os] = await Promise.all([gatewayAt('gw-secret-key'), gatewayAt('x'), eventsAt('admin', 'pw')]);
  const x = await setup({ env: { adminUrl: gw.url, adminKey: 'gw-secret-key', firewall: { opensearch: { url: os.url, user: 'admin', password: 'pw' } } } });
  const { body: v } = await x.call('GET', '', undefined, x.root);
  // same address: the saved key is used
  assert.equal((await x.call('POST', '/test', { kind: 'gateway', url: gw.url }, x.root)).body.ok, true);
  for (const [m, p] of [['POST', '/test'], ['PUT', '/gateway']]) {
    const r = await x.call(m, p, { kind: 'gateway', url: thief.url, revision: v.revision }, x.root);
    assert.deepEqual([r.status, r.body.error], [400, 'secret_required']);
  }
  assert.equal(thief.seen.length, 0);
  assert.equal((await x.call('POST', '/test', { kind: 'events', url: os.url, user: 'other' }, x.root)).body.error, 'secret_required');
  assert.equal((await x.call('POST', '/test', { kind: 'events', url: os.url, user: 'admin', verify: false }, x.root)).body.error, 'secret_required');
  assert.equal((await x.call('POST', '/test', { kind: 'events', url: os.url, user: 'admin' }, x.root)).body.ok, true);
});

test('a name that leads to a link-local address is not called', async () => {
  const x = await setup({ resolveHosts: async (h) => (h === 'nowhere' ? Promise.reject(Object.assign(new Error('x'), { code: 'ENOTFOUND' })) : ['169.254.169.254']) });
  for (const url of ['http://metadata.example', 'http://169.254.169.254', 'http://[::ffff:169.254.169.254]', 'http://[fe80::1]']) {
    for (const kind of ['engine', 'appsec']) assert.equal((await x.call('POST', '/test', { kind, url }, x.root)).body.error, 'forbidden_address', url);
    assert.equal((await x.call('POST', '/test', { kind: 'gateway', url, key: 'k' }, x.root)).body.error, 'forbidden_address');
  }
  assert.equal((await x.call('POST', '/test', { kind: 'engine', url: 'http://nowhere' }, x.root)).body.error, 'dns');
  assert.equal((await x.call('POST', '/test', { kind: 'engine', url: 'http://127.0.0.1:1' }, x.root)).status, 200);
});

test('one engine down of two: found, counted, still saved', async () => {
  const eng = await engineAt();
  const x = await setup({ resolveHosts: async () => ['127.0.0.1', '127.0.0.77'] });
  const port = new URL(eng.url).port;
  // 127.0.0.77 has nothing listening: the server is bound to 127.0.0.1 only
  const r = await x.call('POST', '/test', { kind: 'engine', url: `http://coraza-engine:${port}` }, x.root);
  assert.deepEqual([r.body.ok, r.body.engines, r.body.ready], [true, 2, 1]);
});

test('two administrators at once: the second is told, nothing is lost', async () => {
  const eng = await engineAt();
  const x = await setup();
  assert.equal((await x.call('PUT', '/engine', { url: eng.url, revision: 0 }, x.root)).status, 200);
  const late = await x.call('PUT', '/cluster', { name: 'dev-rbs', revision: 0 }, x.root);
  assert.deepEqual([late.status, late.body.error], [409, 'changed']);
  const ok = await x.call('PUT', '/cluster', { name: 'dev-rbs', environment: 'Development', revision: 1 }, x.root);
  assert.deepEqual(ok.body.cluster, { name: 'dev-rbs', environment: 'Development' });
  assert.equal(ok.body.items.engine.url, eng.url);
  for (const name of ['<script>', '-x', 'a\nb', 'x'.repeat(65)]) assert.equal((await x.call('PUT', '/cluster', { name, revision: 2 }, x.root)).status, 400, name);
});

test('AI Shield can be removed and stays removed; the gateway cannot', async () => {
  const env = { adminUrl: 'http://gw:9180', adminKey: 'k', firewall: { appsecUrl: 'http://coraza-appsec:9467' } };
  const store = new MemoryStore();
  const x = await setup({ env, store });
  const { body: v } = await x.call('GET', '', undefined, x.root);
  assert.equal((await x.call('DELETE', '/gateway', { revision: v.revision }, x.root)).status, 400);
  const r = await x.call('DELETE', '/appsec', { revision: v.revision }, x.root);
  assert.equal(r.body.items.appsec, undefined);
  assert.equal(x.cfg.firewall.appsecUrl, '');
  // a restart with the Helm value still there
  const y = await setup({ env, store });
  assert.equal(y.cfg.firewall.appsecUrl, '');
  assert.equal(y.cfg.adminUrl, 'http://gw:9180');
});

test('another pod sees a change at its next refresh', async () => {
  const eng = await engineAt();
  const store = new MemoryStore();
  const [a, b] = [await setup({ store }), await setup({ store })];
  await a.call('PUT', '/engine', { url: eng.url, revision: 0 }, a.root);
  assert.equal(b.cfg.firewall.engineUrl, '');
  await b.connections.refresh();
  assert.equal(b.cfg.firewall.engineUrl, eng.url);
});

test('the encryption key changed: said, not guessed, and the environment helps when it can', async () => {
  const gw = await gatewayAt('gw-secret-key');
  const store = new MemoryStore();
  const a = await setup({ store });
  await a.call('PUT', '/gateway', { url: gw.url, key: 'gw-secret-key', revision: 0 }, a.root);
  const b = await setup({ store, secret: `${SECRET}-rotated` });
  assert.equal(b.cfg.adminKey, '');
  assert.equal(b.connections.view().items.gateway.unreadable, true);
  assert.ok(b.logs.some((l) => l.event === 'warning' && /gateway/.test(l.msg)));
  const c = await setup({ store, secret: `${SECRET}-rotated`, env: { adminUrl: gw.url, adminKey: 'gw-secret-key' } });
  assert.equal(c.cfg.adminKey, 'gw-secret-key');
});

test('without a lasting secret nothing is saved; the environment is used', async () => {
  const x = await setup({ secret: '', env: { adminUrl: 'http://gw:9180', adminKey: 'k' } });
  assert.equal(x.cfg.adminUrl, 'http://gw:9180');
  assert.equal(await x.store.get('meta', CONNECTIONS_KEY), null);
  const r = await x.call('PUT', '/cluster', { name: 'a', revision: 0 }, x.root);
  assert.deepEqual([r.status, r.body.error], [409, 'no_encryption_key']);
});

test('no gateway yet: the pages say so', async () => {
  const app = await startApp({ adminUrl: '', adminKey: '' });
  servers.push({ closeAllConnections() {}, close: () => app.close() });
  const { cookie } = await login(app.url);
  await post(`${app.url}/ui/auth/change-password`, { currentPassword: 'admin', newPassword: PASSWORD }, { cookie });
  const { cookie: c2 } = await login(app.url, 'admin', PASSWORD);
  assert.equal((await fetch(`${app.url}/apisix/admin/routes`, { headers: { cookie: c2 } })).status, 503);
  assert.equal((await fetch(`${app.url}/apisix/admin/routes`, { headers: { 'x-api-key': ADMIN_KEY } })).status, 503);
  const r = await fetch(`${app.url}/ui/fw/status`, { headers: { cookie: c2 } });
  assert.deepEqual([r.status, (await r.json()).error], [503, 'gateway_not_configured']);
});

test('fromEnv: nothing set, nothing made up', () => {
  assert.deepEqual(fromEnv({ adminUrl: '', firewall: { opensearch: null } }), {});
});
