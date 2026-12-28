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
// Role-based access: what each role can do on the Admin API, who can
// manage users, and the abuse cases around both.
import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';

import { checkPasswordPolicy } from '../password.mjs';
import { roleAllows, temporaryPassword, withAccess } from '../roles.mjs';
import { domainAllowed } from '../settings.mjs';
import { EtcdStore, ensureBootstrapUser, FileStore, MemoryStore } from '../store.mjs';
import { H, login, post, startApp } from './helpers.mjs';

const NEW_PW = 'Gateway-Secure-2026';
const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
const EXPECT = {
  admin: { GET: 200, POST: 200, PUT: 200, PATCH: 200, DELETE: 200 },
  editor: { GET: 200, POST: 200, PUT: 200, PATCH: 200, DELETE: 403 },
  viewer: { GET: 200, POST: 403, PUT: 403, PATCH: 403, DELETE: 403 },
};

const call = (a, path, { method = 'GET', cookie, body, headers = {} } = {}) =>
  fetch(`${a.url}${path}`, {
    method,
    headers: { ...H, ...(cookie ? { cookie } : {}), ...headers },
    body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
    redirect: 'manual',
  });

/** Signs in and replaces the one-time password; returns the session cookie. */
const signIn = async (a, user, password) => {
  const first = await login(a.url, user, password);
  assert.equal(first.res.status, 200, `${user} sign-in`);
  if (!first.body.user.mustChangePassword) return first.cookie;
  const r = await post(`${a.url}/ui/auth/change-password`, { currentPassword: password, newPassword: NEW_PW }, { cookie: first.cookie });
  assert.equal(r.status, 200, `${user} password change`);
  return r.headers.getSetCookie()[0].split(';')[0];
};

const createUser = async (a, adminCookie, username, role) => {
  const r = await call(a, '/ui/auth/users', { method: 'POST', cookie: adminCookie, body: { username, role } });
  assert.equal(r.status, 201, `create ${username}`);
  return (await r.json()).temporaryPassword;
};

describe('roles on the Admin API', () => {
  let a;
  const cookies = {};
  before(async () => {
    a = await startApp();
    cookies.admin = await signIn(a, 'admin', 'admin');
    for (const role of ['editor', 'viewer']) cookies[role] = await signIn(a, role, await createUser(a, cookies.admin, role, role));
    cookies.norole = await signIn(a, 'norole', await createUser(a, cookies.admin, 'norole', null));
  });
  after(() => a.close());

  for (const role of ['admin', 'editor', 'viewer']) {
    it(`${role}: ${METHODS.map((m) => `${m} ${EXPECT[role][m]}`).join(', ')}`, async () => {
      for (const method of METHODS) {
        const before = a.admin.seen.length;
        const body = method === 'GET' || method === 'DELETE' ? undefined : { uri: '/x' };
        const r = await call(a, '/apisix/admin/routes/r1', { method, cookie: cookies[role], body });
        assert.equal(r.status, EXPECT[role][method], `${role} ${method}`);
        // a refused call never reaches the gateway
        assert.equal(a.admin.seen.length - before, r.status === 200 ? 1 : 0, `${role} ${method} forwarded`);
      }
    });
  }

  it('turning a route off and on: editors and admins may, viewers may not, and only the status is sent', async () => {
    for (const [role, want] of [['admin', 200], ['editor', 200], ['viewer', 403], ['norole', 403]]) {
      for (const status of [0, 1]) {
        const before = a.admin.seen.length;
        const r = await call(a, '/apisix/admin/routes/webgoat-all-routes', { method: 'PATCH', cookie: cookies[role], body: { status } });
        assert.equal(r.status, want, `${role} status ${status}`);
        assert.equal(a.admin.seen.length - before, want === 200 ? 1 : 0, `${role} forwarded`);
        if (want === 200) {
          const sent = a.admin.seen.at(-1);
          assert.equal(sent.method, 'PATCH');
          assert.match(sent.url, /\/apisix\/admin\/routes\/webgoat-all-routes$/);
          assert.deepEqual(JSON.parse(sent.body || '{}'), { status });
        }
      }
    }
    // the switch cannot be used to slip code in beside the status
    const r = await call(a, '/apisix/admin/routes/r1', { method: 'PATCH', cookie: cookies.editor, body: { status: 0, plugins: { 'serverless-pre-function': { functions: ['return'] } } } });
    assert.equal(r.status, 403);
    // nor without the same-origin header
    const x = await fetch(`${a.url}/apisix/admin/routes/r1`, { method: 'PATCH', headers: { cookie: cookies.editor, 'content-type': 'application/json' }, body: '{"status":0}' });
    assert.equal(x.status, 403);
  });

  it('an editor cannot delete through any resource or encoding', async () => {
    for (const path of ['/apisix/admin/routes/1', '/apisix/admin/plugin_sources/x?force=true', '/apisix/admin/consumers/a/credentials/c', '/apisix/admin/ssls/1']) {
      assert.equal((await call(a, path, { method: 'DELETE', cookie: cookies.editor })).status, 403, path);
    }
    // method override headers are not honoured
    const r = await call(a, '/apisix/admin/routes/1', { method: 'POST', cookie: cookies.viewer, headers: { 'x-http-method-override': 'GET' }, body: {} });
    assert.equal(r.status, 403);
  });

  it('an active user without a role sees nothing', async () => {
    const r = await call(a, '/apisix/admin/routes', { cookie: cookies.norole });
    assert.equal(r.status, 403);
    assert.match((await r.json()).error_msg, /no role/);
    const me = await (await call(a, '/ui/auth/me', { cookie: cookies.norole })).json();
    assert.equal(me.user.role, null);
    assert.equal(me.user.active, true);
  });

  it('logs refused Admin API calls with the user and role', () => {
    const e = a.logs.find((l) => l.event === 'admin_api_denied' && l.user === 'editor');
    assert.ok(e);
    assert.equal(e.method, 'DELETE');
  });

  it('a role change applies within seconds, without signing in again', async () => {
    const r = await call(a, '/ui/auth/users/local/editor', { method: 'PATCH', cookie: cookies.admin, body: { role: 'viewer' } });
    assert.equal(r.status, 200);
    a.clock.t += 6000;
    assert.equal((await call(a, '/apisix/admin/routes/1', { method: 'PUT', cookie: cookies.editor, body: {} })).status, 403);
    await call(a, '/ui/auth/users/local/editor', { method: 'PATCH', cookie: cookies.admin, body: { role: 'editor' } });
    a.clock.t += 6000;
    assert.equal((await call(a, '/apisix/admin/routes/1', { method: 'PUT', cookie: cookies.editor, body: {} })).status, 200);
  });

  it('deactivating a user blocks them at once on this pod', async () => {
    await call(a, '/ui/auth/users/local/viewer', { method: 'PATCH', cookie: cookies.admin, body: { active: false } });
    const r = await call(a, '/apisix/admin/routes', { cookie: cookies.viewer });
    assert.equal(r.status, 403);
    assert.match((await r.json()).error_msg, /not active/);
    const me = await (await call(a, '/ui/auth/me', { cookie: cookies.viewer })).json();
    assert.equal(me.user.active, false);
    assert.equal(me.user.role, null);
    await call(a, '/ui/auth/users/local/viewer', { method: 'PATCH', cookie: cookies.admin, body: { active: true } });
    assert.equal((await call(a, '/apisix/admin/routes', { cookie: cookies.viewer })).status, 200);
  });

  it('the raw admin key still works for scripts (full access, as before)', async () => {
    const r = await fetch(`${a.url}/apisix/admin/routes/1`, { method: 'DELETE', headers: { 'x-api-key': 'k' } });
    assert.equal(r.status, 200);
  });
});

describe('user management endpoints', () => {
  let a;
  const c = {};
  let tmp;
  before(async () => {
    a = await startApp();
    c.admin = await signIn(a, 'admin', 'admin');
    for (const role of ['editor', 'viewer']) c[role] = await signIn(a, role, await createUser(a, c.admin, role, role));
    tmp = await createUser(a, c.admin, 'temp', 'viewer');
  });
  after(() => a.close());

  it('only an active administrator may list, change or delete users', async () => {
    const reqs = [
      ['GET', '/ui/auth/users'],
      ['GET', '/ui/auth/settings'],
      ['POST', '/ui/auth/users', { username: 'x1', role: 'admin' }],
      ['PATCH', '/ui/auth/users/local/viewer', { role: 'admin' }],
      ['DELETE', '/ui/auth/users/local/viewer'],
      ['POST', '/ui/auth/users/local/viewer/reset-password'],
    ];
    for (const [method, path, body] of reqs) {
      assert.equal((await call(a, path, { method, body })).status, 401, `anonymous ${method} ${path}`);
      for (const who of ['editor', 'viewer']) {
        assert.equal((await call(a, path, { method, body, cookie: c[who] })).status, 403, `${who} ${method} ${path}`);
      }
    }
    // nobody escalated
    const list = await (await call(a, '/ui/auth/users', { cookie: c.admin })).json();
    assert.equal(list.users.find((u) => u.id === 'viewer').role, 'viewer');
    assert.ok(!list.users.some((u) => u.id === 'x1'));
  });

  it('an administrator whose password must change cannot manage users yet', async () => {
    const pw = await createUser(a, c.admin, 'admin2', 'admin');
    const first = await login(a.url, 'admin2', pw);
    assert.equal((await call(a, '/ui/auth/users', { cookie: first.cookie })).status, 403);
    await call(a, '/ui/auth/users/local/admin2', { method: 'DELETE', cookie: c.admin });
  });

  it('lists users without any password data', async () => {
    const r = await call(a, '/ui/auth/users', { cookie: c.admin });
    assert.equal(r.status, 200);
    const text = await r.text();
    for (const bad of ['hash', 'scrypt', 'version', 'oid']) assert.ok(!text.includes(`"${bad}"`), bad);
    const body = JSON.parse(text);
    assert.deepEqual(body.roles, ['admin', 'editor', 'viewer']);
    assert.deepEqual(Object.keys(body.users[0]).sort(), ['active', 'createdAt', 'displayName', 'id', 'lastLoginAt', 'mustChangePassword', 'role', 'source']);
  });

  it('requires the same-origin header and origin for every change', async () => {
    const tries = [
      { headers: { 'x-console-request': '' } },
      { headers: { 'sec-fetch-site': 'cross-site' } },
      { headers: { origin: 'https://evil.example' } },
    ];
    for (const t of tries) {
      const r = await call(a, '/ui/auth/users/local/viewer', { method: 'PATCH', cookie: c.admin, body: { role: 'admin' }, ...t });
      assert.equal(r.status, 403, JSON.stringify(t));
    }
  });

  it('validates input and ignores fields it does not own (no mass assignment)', async () => {
    const bad = [
      { role: 'superadmin' },
      { role: 1 },
      { active: 'yes' },
      {},
      'not json',
    ];
    for (const body of bad) {
      assert.equal((await call(a, '/ui/auth/users/local/viewer', { method: 'PATCH', cookie: c.admin, body })).status, 400, JSON.stringify(body));
    }
    const before = await a.store.get('local', 'viewer');
    const r = await call(a, '/ui/auth/users/local/viewer', { method: 'PATCH', cookie: c.admin, body: { role: 'viewer', hash: 'x', version: 99, username: 'evil', mustChange: false } });
    assert.equal(r.status, 200);
    const afterRec = await a.store.get('local', 'viewer');
    assert.equal(afterRec.hash, before.hash);
    assert.equal(afterRec.version, before.version);
    assert.equal(afterRec.username, 'viewer');
    assert.equal(await a.store.get('local', 'evil'), null);
  });

  it('rejects bad user ids and path tricks', async () => {
    for (const path of ['/ui/auth/users/local/..%2Fadmin', '/ui/auth/users/local/a%00b', '/ui/auth/users/local/%E0%A4%A', '/ui/auth/users/ldap/x', '/ui/auth/users/local/', '/ui/auth/users/local/a/b']) {
      const r = await call(a, path, { method: 'PATCH', cookie: c.admin, body: { role: 'admin' } });
      assert.ok([400, 404].includes(r.status), `${path} -> ${r.status}`);
    }
    assert.equal((await call(a, '/ui/auth/users/local/nobody', { method: 'PATCH', cookie: c.admin, body: { role: 'viewer' } })).status, 404);
    assert.equal((await call(a, '/ui/auth/users', { method: 'POST', cookie: c.admin, body: { username: 'bad name', role: 'viewer' } })).status, 400);
    assert.equal((await call(a, '/ui/auth/users', { method: 'POST', cookie: c.admin, body: { username: '__proto__', role: 'viewer' } })).status, 400);
    assert.equal((await call(a, '/ui/auth/users', { method: 'POST', cookie: c.admin, body: { username: 'ok1', role: 'root' } })).status, 400);
  });

  it('does not overwrite an existing account when creating one', async () => {
    const before = await a.store.get('local', 'viewer');
    const r = await call(a, '/ui/auth/users', { method: 'POST', cookie: c.admin, body: { username: 'viewer', role: 'admin' } });
    assert.equal(r.status, 409);
    assert.deepEqual(await a.store.get('local', 'viewer'), before);
  });

  it('creates local users with a strong one-time password', async () => {
    assert.equal(checkPasswordPolicy(tmp), null);
    const first = await login(a.url, 'temp', tmp);
    assert.equal(first.body.user.mustChangePassword, true);
    assert.equal((await call(a, '/apisix/admin/routes', { cookie: first.cookie })).status, 403);
  });

  it('an administrator cannot lock themselves out', async () => {
    for (const body of [{ role: 'viewer' }, { active: false }, { role: null }]) {
      const r = await call(a, '/ui/auth/users/local/admin', { method: 'PATCH', cookie: c.admin, body });
      assert.equal(r.status, 400, JSON.stringify(body));
      assert.equal((await r.json()).error, 'self');
    }
    assert.equal((await call(a, '/ui/auth/users/local/admin', { method: 'DELETE', cookie: c.admin })).status, 400);
    assert.equal((await call(a, '/ui/auth/users/local/admin/reset-password', { method: 'POST', cookie: c.admin })).status, 400);
  });

  it('always keeps one active administrator', async () => {
    // a second admin cannot remove the only other one either
    const pw = await createUser(a, c.admin, 'boss', 'admin');
    const boss = await signIn(a, 'boss', pw);
    assert.equal((await call(a, '/ui/auth/users/local/admin', { method: 'PATCH', cookie: boss, body: { role: 'editor' } })).status, 200);
    a.clock.t += 6000;
    // now boss is the last admin: admin (an editor now) cannot manage users
    assert.equal((await call(a, '/ui/auth/users/local/boss', { method: 'PATCH', cookie: c.admin, body: { role: 'viewer' } })).status, 403);
    const r = await call(a, '/ui/auth/users/local/boss', { method: 'PATCH', cookie: boss, body: { role: 'viewer' } });
    assert.equal(r.status, 400);
    // restore
    assert.equal((await call(a, '/ui/auth/users/local/admin', { method: 'PATCH', cookie: boss, body: { role: 'admin' } })).status, 200);
    a.clock.t += 6000;
    assert.equal((await call(a, '/ui/auth/users/local/boss', { method: 'DELETE', cookie: c.admin })).status, 204);
    // an administrator that was deactivated can be removed by the active one
    const solo = await startApp();
    const sc = await signIn(solo, 'admin', 'admin');
    const ed = await createUser(solo, sc, 'ed', 'admin');
    const edc = await signIn(solo, 'ed', ed);
    await call(solo, '/ui/auth/users/local/admin', { method: 'PATCH', cookie: edc, body: { active: false } });
    solo.clock.t += 6000;
    assert.equal((await call(solo, '/ui/auth/users/local/admin', { method: 'DELETE', cookie: edc })).status, 204);
    await solo.close();
  });

  it('resetting a password ends that user\'s sessions', async () => {
    const r = await call(a, '/ui/auth/users/local/viewer/reset-password', { method: 'POST', cookie: c.admin });
    assert.equal(r.status, 200);
    const { temporaryPassword: pw } = await r.json();
    assert.equal(checkPasswordPolicy(pw), null);
    assert.equal((await call(a, '/ui/auth/me', { cookie: c.viewer })).status, 401);
    const again = await login(a.url, 'viewer', pw);
    assert.equal(again.body.user.mustChangePassword, true);
    c.viewer = await signIn(a, 'viewer', pw);
  });

  it('deleting a user ends their session', async () => {
    const pw = await createUser(a, c.admin, 'gone', 'editor');
    const gc = await signIn(a, 'gone', pw);
    assert.equal((await call(a, '/ui/auth/users/local/gone', { method: 'DELETE', cookie: c.admin })).status, 204);
    assert.equal((await call(a, '/ui/auth/me', { cookie: gc })).status, 401);
    assert.equal((await call(a, '/apisix/admin/routes', { cookie: gc })).status, 401);
  });

  it('records who changed what', () => {
    const e = a.logs.filter((l) => ['user_created', 'user_updated', 'user_deleted', 'password_reset'].includes(l.event));
    assert.ok(e.length >= 5);
    assert.ok(e.every((x) => typeof x.by === 'string' && x.by));
    assert.ok(!JSON.stringify(a.logs).includes(tmp), 'one-time passwords are never logged');
  });

  it('reports settings and role permissions to administrators', async () => {
    const s = await (await call(a, '/ui/auth/settings', { cookie: c.admin })).json();
    assert.equal(s.security.permissions.editor.delete, false);
    assert.equal(s.security.permissions.viewer.edit, false);
    assert.deepEqual(s.general, { gatewayUrl: '', requireApproval: true, defaultRole: null, allowedDomains: [], sessionHours: 8 });
    assert.ok(!JSON.stringify(s).includes('server-side-admin-key'));
  });

  it('limits the request body size', async () => {
    const r = await call(a, '/ui/auth/users/local/viewer', { method: 'PATCH', cookie: c.admin, body: JSON.stringify({ role: 'viewer', pad: 'x'.repeat(20000) }) });
    assert.equal(r.status, 400);
  });
});

describe('general settings', () => {
  let a;
  const c = {};
  before(async () => {
    a = await startApp();
    c.admin = await signIn(a, 'admin', 'admin');
    c.editor = await signIn(a, 'editor', await createUser(a, c.admin, 'editor', 'editor'));
  });
  after(() => a.close());
  const save = (body, cookie = c.admin, headers) => call(a, '/ui/auth/settings/general', { method: 'PUT', cookie, body, headers });

  it('only an administrator may change them, same-origin only', async () => {
    assert.equal((await save({ sessionHours: 2 }, null)).status, 401);
    assert.equal((await save({ sessionHours: 2 }, c.editor)).status, 403);
    assert.equal((await save({ sessionHours: 2 }, c.admin, { 'sec-fetch-site': 'cross-site' })).status, 403);
    assert.equal((await call(a, '/ui/auth/settings/general', { method: 'POST', cookie: c.admin, body: {} })).status, 405);
  });

  it('saves, applies to /config and is logged with who changed it', async () => {
    const r = await save({ gatewayUrl: 'https://dev-rbs.robi.com.bd/', allowedDomains: ['Robi.com.bd', '@robi.com.bd'], sessionHours: 4 });
    assert.equal(r.status, 200);
    const g = (await r.json()).general;
    assert.equal(g.gatewayUrl, 'https://dev-rbs.robi.com.bd');
    assert.deepEqual(g.allowedDomains, ['robi.com.bd']);
    const cfg = await (await fetch(`${a.url}/ui/auth/config`)).json();
    assert.equal('envName' in cfg, false);
    assert.equal(cfg.gatewayUrl, 'https://dev-rbs.robi.com.bd');
    assert.ok(a.logs.some((l) => l.event === 'settings_updated' && l.by === 'admin'));
  });

  it('new sessions use the saved session length', async () => {
    const r = await login(a.url, 'editor', NEW_PW);
    assert.match(r.res.headers.getSetCookie()[0], /Max-Age=14400/);
  });

  it('rejects bad values and keeps the old ones', async () => {
    const bad = [
      { gatewayUrl: 'javascript:alert(1)' },
      { gatewayUrl: 'https://user:pw@gw.example' },
      { gatewayUrl: 'ftp://gw.example' },
      { gatewayUrl: 'https://gw.example/?a=1' },
      { requireApproval: 'no' },
      { defaultRole: 'admin' },
      { allowedDomains: ['not a domain'] },
      { allowedDomains: 'robi.com.bd' },
      { allowedDomains: Array.from({ length: 21 }, (_, i) => `d${i}.com`) },
      { sessionHours: 0 },
      { sessionHours: 25 },
      { sessionHours: 1.5 },
      { requireApproval: false, defaultRole: null },
    ];
    for (const body of bad) {
      const r = await save(body);
      assert.equal(r.status, 400, JSON.stringify(body));
    }
    const s = await (await call(a, '/ui/auth/settings', { cookie: c.admin })).json();
    assert.equal(s.general.gatewayUrl, 'https://dev-rbs.robi.com.bd');
    assert.equal(s.general.sessionHours, 4);
  });
});

describe('personal preferences', () => {
  let a;
  const c = {};
  before(async () => {
    a = await startApp();
    c.admin = await signIn(a, 'admin', 'admin');
    c.viewer = await signIn(a, 'viewer', await createUser(a, c.admin, 'viewer', 'viewer'));
  });
  after(() => a.close());
  const put = (body, cookie, headers) => call(a, '/ui/auth/preferences', { method: 'PUT', cookie, body, headers });

  it('every signed-in user keeps their own, returned by /me', async () => {
    const r = await put({ theme: 'dark', startPage: '/routes', pageSize: 50, gatewayUrl: 'https://dev-rbs.robi.com.bd/' }, c.viewer);
    assert.equal(r.status, 200);
    assert.deepEqual((await r.json()).prefs, { theme: 'dark', startPage: '/routes', pageSize: 50, gatewayUrl: 'https://dev-rbs.robi.com.bd' });
    a.clock.t += 6000;
    const me = await (await call(a, '/ui/auth/me', { cookie: c.viewer })).json();
    assert.equal(me.user.prefs.theme, 'dark');
    // the admin's own are untouched
    const adm = await (await call(a, '/ui/auth/me', { cookie: c.admin })).json();
    assert.equal(adm.user.prefs.theme, 'system');
  });

  it('changing them keeps the password, role and session', async () => {
    const before = await a.store.get('local', 'viewer');
    await put({ theme: 'light' }, c.viewer);
    const after = await a.store.get('local', 'viewer');
    assert.equal(after.hash, before.hash);
    assert.equal(after.version, before.version);
    assert.equal(after.role, 'viewer');
    assert.equal((await call(a, '/ui/auth/me', { cookie: c.viewer })).status, 200);
  });

  it('needs a session and the same-origin checks', async () => {
    assert.equal((await put({ theme: 'dark' }, null)).status, 401);
    assert.equal((await put({ theme: 'dark' }, c.viewer, { 'sec-fetch-site': 'cross-site' })).status, 403);
    assert.equal((await call(a, '/ui/auth/preferences', { method: 'POST', cookie: c.viewer, body: {} })).status, 405);
  });

  it('rejects bad values and fields it does not own', async () => {
    for (const body of [{ theme: 'neon' }, { startPage: '/admin/user-management' }, { startPage: 'https://evil.example' }, { pageSize: 7 }, { gatewayUrl: 'javascript:alert(1)' }, 'x']) {
      assert.equal((await put(body, c.viewer)).status, 400, JSON.stringify(body));
    }
    const r = await put({ theme: 'dark', role: 'admin', active: true }, c.viewer);
    assert.equal(r.status, 200);
    a.clock.t += 6000;
    const me = await (await call(a, '/ui/auth/me', { cookie: c.viewer })).json();
    assert.equal(me.user.role, 'viewer');
  });
});

describe('Microsoft accounts waiting for activation', () => {
  let a;
  before(async () => {
    a = await startApp();
  });
  after(() => a.close());
  it('an administrator activates a pending account and picks its role', async () => {
    const adminC = await signIn(a, 'admin', 'admin');
    await a.store.put('azure', { username: 'jane@robi.example', source: 'azure', role: null, active: false, displayName: 'Jane Doe' });
    const list = await (await call(a, '/ui/auth/users', { cookie: adminC })).json();
    const jane = list.users.find((u) => u.id === 'jane@robi.example');
    assert.deepEqual([jane.source, jane.active, jane.role, jane.displayName], ['azure', false, null, 'Jane Doe']);
    // pending accounts are listed first
    assert.equal(list.users[0].id, 'jane@robi.example');
    const r = await call(a, `/ui/auth/users/azure/${encodeURIComponent('jane@robi.example')}`, { method: 'PATCH', cookie: adminC, body: { active: true, role: 'editor' } });
    assert.equal(r.status, 200);
    assert.deepEqual((await r.json()).user.role, 'editor');
    // Microsoft accounts have no password to reset
    assert.equal((await call(a, `/ui/auth/users/azure/${encodeURIComponent('jane@robi.example')}/reset-password`, { method: 'POST', cookie: adminC })).status, 400);
  });
});

describe('roles: units', () => {
  it('roleAllows', () => {
    assert.equal(roleAllows('admin', 'DELETE'), true);
    assert.equal(roleAllows('editor', 'DELETE'), false);
    assert.equal(roleAllows('editor', 'PATCH'), true);
    assert.equal(roleAllows('viewer', 'GET'), true);
    assert.equal(roleAllows('viewer', 'POST'), false);
    for (const r of [null, undefined, '', 'root', '__proto__']) assert.equal(roleAllows(r, 'GET'), false);
  });
  it('withAccess keeps old local accounts as administrators and new Microsoft ones pending', () => {
    assert.deepEqual(withAccess({ username: 'old', hash: 'h' }), { username: 'old', hash: 'h', source: 'local', role: 'admin', active: true });
    assert.deepEqual(withAccess({ username: 'j', source: 'azure' }), { username: 'j', source: 'azure', role: null, active: false });
    assert.equal(withAccess({ username: 'x', role: 'god', active: 'yes' }).role, null);
    assert.equal(withAccess({ username: 'x', role: 'viewer', active: 'yes' }).active, false);
  });
  it('temporary passwords meet the policy and differ', () => {
    const seen = new Set();
    for (let i = 0; i < 200; i++) {
      const p = temporaryPassword();
      assert.equal(checkPasswordPolicy(p), null);
      seen.add(p);
    }
    assert.equal(seen.size, 200);
  });
  it('domainAllowed', () => {
    assert.equal(domainAllowed('a@robi.com.bd', []), true);
    assert.equal(domainAllowed('a@robi.com.bd', ['robi.com.bd']), true);
    assert.equal(domainAllowed('a@ROBI.com.bd', ['robi.com.bd']), true);
    assert.equal(domainAllowed('a@evil.com', ['robi.com.bd']), false);
    assert.equal(domainAllowed('a@robi.com.bd.evil.com', ['robi.com.bd']), false);
    assert.equal(domainAllowed('no-at-sign', ['robi.com.bd']), false);
  });
  it('bootstrap admin/admin is not recreated while another active administrator exists', async () => {
    const s = new MemoryStore();
    await s.put('azure', { username: 'boss@x', source: 'azure', role: 'admin', active: true });
    assert.equal(await ensureBootstrapUser(s), false);
    assert.equal(await s.getUser('admin'), null);
    const empty = new MemoryStore();
    assert.equal(await ensureBootstrapUser(empty), true);
    assert.equal((await empty.getUser('admin')).role, 'admin');
  });
  it('FileStore reads an old flat file and writes the new layout', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'users-'));
    const f = join(dir, 'u.json');
    await writeFile(f, JSON.stringify({ admin: { username: 'admin', hash: 'h', version: 2 } }));
    const s = new FileStore(f);
    assert.equal((await s.getUser('admin')).hash, 'h');
    await s.put('azure', { username: 'j@x', source: 'azure', active: false });
    const raw = JSON.parse(await readFile(f, 'utf8'));
    assert.equal(raw._format, 2);
    assert.equal(raw.local.admin.hash, 'h');
    assert.equal(raw.azure['j@x'].active, false);
    assert.equal((await s.listAll()).length, 2);
    assert.equal(await s.remove('azure', 'j@x'), true);
    assert.equal(await s.remove('azure', 'j@x'), false);
  });
  it('EtcdStore keeps Microsoft accounts under their own prefix, URL-encoded', async () => {
    const calls = [];
    const kv = new Map();
    const fetchImpl = async (url, init) => {
      const path = new URL(url).pathname;
      const body = JSON.parse(init.body);
      calls.push({ path, body });
      const key = Buffer.from(body.key, 'base64').toString();
      let out = {};
      if (path === '/v3/kv/put') kv.set(key, body.value);
      if (path === '/v3/kv/range') {
        const end = body.range_end ? Buffer.from(body.range_end, 'base64').toString() : null;
        const keys = end ? [...kv.keys()].filter((k) => k >= key && k < end) : kv.has(key) ? [key] : [];
        out = { kvs: keys.map((k) => ({ key: Buffer.from(k).toString('base64'), value: kv.get(k) })) };
      }
      if (path === '/v3/kv/deleterange') out = { deleted: kv.delete(key) ? '1' : '0' };
      return { ok: true, json: async () => out };
    };
    const s = new EtcdStore('http://etcd:2379', { fetchImpl });
    await s.putUser({ username: 'admin', hash: 'h' });
    await s.put('azure', { username: 'a#EXT#@t', source: 'azure' });
    assert.ok(kv.has('/coraza-console/users/admin'));
    assert.ok(kv.has('/coraza-console/azure_users/a%23EXT%23%40t'));
    assert.equal((await s.list('local')).length, 1);
    assert.equal((await s.list('azure'))[0].username, 'a#EXT#@t');
    assert.equal(await s.remove('azure', 'a#EXT#@t'), true);
    assert.equal((await s.list('azure')).length, 0);
  });
});
