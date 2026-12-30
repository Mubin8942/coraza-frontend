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
import { request as httpRequest } from 'node:http';
import { after, before, describe, it } from 'node:test';

import { AzureOidc } from '../oidc.mjs';
import { StoreUnavailableError } from '../store.mjs';
import { ADMIN_KEY, cookieOf, fakeIdp, H, login, post, startApp } from './helpers.mjs';

const NEW_PW = 'Gateway-Secure-2026';

/** Raw request, so paths are sent exactly as written (fetch would normalise them). */
const raw = (url, path, { method = 'GET', headers = {} } = {}) =>
  new Promise((resolve, reject) => {
    const u = new URL(url);
    const r = httpRequest({ host: u.hostname, port: u.port, path, method, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() }));
    });
    r.on('error', reject);
    r.end();
  });

const changePassword = (url, cookie, currentPassword, newPassword) =>
  post(`${url}/ui/auth/change-password`, { currentPassword, newPassword }, { cookie });

describe('static files and headers', () => {
  let a;
  before(async () => (a = await startApp()));
  after(() => a.close());

  it('redirects / and /ui to /ui/ with relative locations', async () => {
    for (const p of ['/', '/ui']) {
      const r = await raw(a.url, p);
      assert.equal(r.status, 302);
      assert.equal(r.headers.location, '/ui/');
    }
  });
  it('serves the SPA with security headers and no caching of index.html', async () => {
    const r = await raw(a.url, '/ui/');
    assert.equal(r.status, 200);
    assert.match(r.body, /<div id="root">/);
    assert.match(r.headers['content-security-policy'], /default-src 'self'/);
    assert.match(r.headers['content-security-policy'], /frame-ancestors 'none'/);
    assert.equal(r.headers['x-frame-options'], 'DENY');
    assert.equal(r.headers['x-content-type-options'], 'nosniff');
    assert.equal(r.headers['cache-control'], 'no-store');
    assert.ok(r.headers['strict-transport-security']);
  });
  it('falls back to index.html for client routes, 404 for missing assets', async () => {
    assert.match((await raw(a.url, '/ui/routes/detail/1')).body, /<div id="root">/);
    assert.match((await raw(a.url, '/ui/login')).body, /<div id="root">/);
    assert.equal((await raw(a.url, '/ui/assets/missing.js')).status, 404);
  });
  it('serves hashed assets compressed and immutable', async () => {
    const r = await raw(a.url, '/ui/assets/app-abc.js', { headers: { 'accept-encoding': 'br, gzip' } });
    assert.equal(r.status, 200);
    assert.equal(r.headers['content-encoding'], 'br');
    assert.match(r.headers['cache-control'], /immutable/);
    const r2 = await raw(a.url, '/ui/assets/app-abc.js', { headers: { 'if-none-match': r.headers.etag } });
    assert.equal(r2.status, 304);
  });
  it('blocks path traversal in every encoding', async () => {
    for (const p of [
      '/ui/../server/app.mjs', '/ui/%2e%2e/package.json', '/ui/assets/..%2f..%2fpackage.json',
      '/ui/assets/%2e%2e%2f%2e%2e%2fetc%2fpasswd', '/ui/..%5c..%5cpackage.json', '/ui/%00index.html',
      '/ui/assets/%E0%A4%A', '/ui//etc/passwd',
    ]) {
      const r = await raw(a.url, p);
      assert.ok([200, 302, 400, 404].includes(r.status), `${p} -> ${r.status}`);
      assert.doesNotMatch(r.body, /createApp|"name": "apisix-dashboard"|root:x:/, p);
    }
  });
  it('rejects methods other than GET/HEAD on static files', async () => {
    assert.equal((await raw(a.url, '/ui/', { method: 'POST' })).status, 405);
  });
});

describe('local sign-in', () => {
  let a;
  before(async () => (a = await startApp()));
  after(() => a.close());

  it('reports the sign-in methods', async () => {
    const r = await fetch(`${a.url}/ui/auth/config`);
    assert.deepEqual(await r.json(), { mode: 'session', console: 'edge', local: true, azure: false, version: '', gatewayUrl: '' });
  });
  it('requires the same-origin header and origin', async () => {
    const body = JSON.stringify({ username: 'admin', password: 'admin' });
    const url = `${a.url}/ui/auth/login`;
    const noHeader = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body });
    assert.equal(noHeader.status, 403);
    const evilOrigin = await fetch(url, { method: 'POST', headers: { ...H, origin: 'https://evil.example' }, body });
    assert.equal(evilOrigin.status, 403);
    const crossSite = await fetch(url, { method: 'POST', headers: { ...H, 'sec-fetch-site': 'cross-site' }, body });
    assert.equal(crossSite.status, 403);
  });
  it('rejects malformed input', async () => {
    assert.equal((await post(`${a.url}/ui/auth/login`, 'not json')).status, 400);
    assert.equal((await post(`${a.url}/ui/auth/login`, { username: '__proto__', password: 'x' })).status, 400);
    assert.equal((await post(`${a.url}/ui/auth/login`, { username: 'admin', password: 'x'.repeat(200) })).status, 400);
    assert.equal((await post(`${a.url}/ui/auth/login`, { username: 'admin', password: 'x' }, { 'content-type': 'text/plain' })).status, 400);
    assert.equal((await post(`${a.url}/ui/auth/login`, JSON.stringify({ username: 'admin', password: 'a'.repeat(9000) }))).status, 400);
  });
  it('gives the same answer for an unknown user and a wrong password', async () => {
    const u = await login(a.url, 'nobody', 'whatever');
    const p = await login(a.url, 'admin', 'wrong');
    assert.equal(u.res.status, 401);
    assert.equal(p.res.status, 401);
    assert.deepEqual(u.body, p.body);
    assert.equal(u.cookie, null);
  });
  it('signs in with the bootstrap admin/admin and forces a password change', async () => {
    const { res, cookie, body } = await login(a.url);
    assert.equal(res.status, 200);
    assert.deepEqual(body.user, { name: 'admin', source: 'local', mustChangePassword: true, role: 'admin', active: true, displayName: '', prefs: { theme: 'system', startPage: '/dashboard', pageSize: 10, gatewayUrl: '' } });
    const set = res.headers.getSetCookie()[0];
    for (const f of ['HttpOnly', 'Secure', 'SameSite=Lax', 'Path=/']) assert.ok(set.includes(f), f);
    // the admin key is never handed to the browser
    assert.ok(!JSON.stringify(body).includes(ADMIN_KEY));
    // no Admin API access until the password is changed
    const blocked = await fetch(`${a.url}/apisix/admin/routes`, { headers: { cookie } });
    assert.equal(blocked.status, 403);
    assert.equal(a.admin.seen.length, 0);
  });
  it('enforces the password policy and the current password', async () => {
    const { cookie } = await login(a.url);
    const check = async (cur, next, code) => {
      const r = await changePassword(a.url, cookie, cur, next);
      assert.equal(r.status, 400);
      assert.equal((await r.json()).error, code);
    };
    await check('wrong-current', NEW_PW, 'wrong_current_password');
    await check('admin', 'Short-1', 'too_short');
    await check('admin', 'onlylowercaseletters', 'too_simple');
    await check('admin', 'My-admin-Password-1', 'contains_username');
    const noCsrf = await fetch(`${a.url}/ui/auth/change-password`, {
      method: 'POST', headers: { 'content-type': 'application/json', cookie }, body: JSON.stringify({ currentPassword: 'admin', newPassword: NEW_PW }),
    });
    assert.equal(noCsrf.status, 403);
  });
  it('changes the password, ends older sessions and unlocks the Admin API', async () => {
    const first = await login(a.url);
    const r = await changePassword(a.url, first.cookie, 'admin', NEW_PW);
    assert.equal(r.status, 200);
    assert.equal((await r.json()).user.mustChangePassword, false);
    const fresh = cookieOf(r);
    // the session from before the change is no longer valid
    assert.equal((await fetch(`${a.url}/ui/auth/me`, { headers: { cookie: first.cookie } })).status, 401);
    const me = await fetch(`${a.url}/ui/auth/me`, { headers: { cookie: fresh } });
    assert.equal((await me.json()).user.name, 'admin');
    // the old password stops working, the new one works
    assert.equal((await login(a.url, 'admin', 'admin')).res.status, 401);
    assert.equal((await login(a.url, 'admin', NEW_PW)).res.status, 200);
    // stored as a salted scrypt hash, not plain text
    const rec = await a.store.getUser('admin');
    assert.ok(rec.hash.startsWith('scrypt$') && !rec.hash.includes(NEW_PW));
    assert.equal(rec.mustChange, false);
  });
  it('proxies the Admin API with the server key and strips browser credentials', async () => {
    const { cookie } = await login(a.url, 'admin', NEW_PW);
    a.admin.seen.length = 0;
    const r = await fetch(`${a.url}/apisix/admin/routes?page=1&page_size=10`, {
      headers: { cookie, 'x-api-key': 'browser-supplied', 'x-forwarded-for': '6.6.6.6' },
    });
    assert.equal(r.status, 200);
    assert.deepEqual(await r.json(), { list: [], total: 0 });
    const seen = a.admin.seen[0];
    assert.equal(seen.url, '/apisix/admin/routes?page=1&page_size=10');
    assert.equal(seen.headers['x-api-key'], ADMIN_KEY);
    assert.equal(seen.headers.cookie, undefined);
    // upstream CORS headers and cookies are not passed to the browser
    assert.equal(r.headers.get('access-control-allow-origin'), null);
    assert.equal(r.headers.get('set-cookie'), null);
    assert.equal(r.headers.get('x-api-version'), 'v3');
  });
  it('requires the same-origin header for Admin API writes', async () => {
    const { cookie } = await login(a.url, 'admin', NEW_PW);
    const body = JSON.stringify({ uri: '/x' });
    const bad = await fetch(`${a.url}/apisix/admin/routes/1`, { method: 'PUT', headers: { cookie, 'content-type': 'application/json' }, body });
    assert.equal(bad.status, 403);
    const ok = await fetch(`${a.url}/apisix/admin/routes/1`, { method: 'PUT', headers: { cookie, ...H }, body });
    assert.equal(ok.status, 200);
    assert.equal(a.admin.seen.at(-1).body, body);
  });
  it('rejects tampered, foreign and expired sessions', async () => {
    const { cookie } = await login(a.url, 'admin', NEW_PW);
    const [name, token] = cookie.split('=');
    const [body, mac] = token.split('.');
    const forged = Buffer.from(JSON.stringify({ sub: 'admin', src: 'local', ver: 99, exp: 9e9 })).toString('base64url');
    for (const c of [`${name}=${forged}.${mac}`, `${name}=${body}.${mac.slice(0, -2)}AA`, `${name}=garbage`]) {
      assert.equal((await fetch(`${a.url}/ui/auth/me`, { headers: { cookie: c } })).status, 401);
      assert.equal((await fetch(`${a.url}/apisix/admin/routes`, { headers: { cookie: c } })).status, 401);
    }
    a.clock.t += 9 * 3600 * 1000;
    assert.equal((await fetch(`${a.url}/ui/auth/me`, { headers: { cookie } })).status, 401);
    a.clock.t -= 9 * 3600 * 1000;
  });
  it('blocks Admin API path escapes', async () => {
    const before = a.admin.seen.length;
    const { cookie } = await login(a.url, 'admin', NEW_PW);
    for (const p of ['/apisix/admin/../../etc/passwd', '/apisix/admin/%2e%2e/%2e%2e/x', '/apisix/adminx']) {
      const r = await raw(a.url, p, { headers: { cookie } });
      assert.notEqual(r.status, 200, p);
    }
    assert.equal(a.admin.seen.length, before);
  });
  it('limits request body size', async () => {
    const { cookie } = await login(a.url, 'admin', NEW_PW);
    const r = await fetch(`${a.url}/apisix/admin/protos/1`, {
      method: 'PUT', headers: { cookie, ...H }, body: 'x'.repeat(11 * 1024 * 1024),
    });
    assert.equal(r.status, 413);
  });
  it('signs out', async () => {
    const { cookie } = await login(a.url, 'admin', NEW_PW);
    const r = await post(`${a.url}/ui/auth/logout`, {}, { cookie });
    assert.equal(r.status, 204);
    assert.match(r.headers.getSetCookie()[0], /console_session=;.*Max-Age=0/);
  });
  it('logs sign-in events without passwords', () => {
    const events = a.logs.map((e) => e.event);
    for (const e of ['login', 'login_failed', 'password_changed', 'logout']) assert.ok(events.includes(e), e);
    assert.ok(!JSON.stringify(a.logs).includes(NEW_PW));
    assert.ok(!JSON.stringify(a.logs).includes(ADMIN_KEY));
  });
});

describe('lockout', () => {
  let a;
  before(async () => (a = await startApp()));
  after(() => a.close());

  it('locks an account after 5 failures, even for the right password', async () => {
    for (let i = 0; i < 5; i++) assert.equal((await login(a.url, 'admin', `wrong-${i}`)).res.status, 401);
    const locked = await login(a.url, 'admin', 'admin');
    assert.equal(locked.res.status, 429);
    assert.ok(Number(locked.res.headers.get('retry-after')) > 0);
    assert.equal(locked.cookie, null);
    a.clock.t += 16 * 60 * 1000;
    assert.equal((await login(a.url, 'admin', 'admin')).res.status, 200);
  });
  it('locks a client address after 30 failures across usernames', async () => {
    for (let i = 0; i < 30; i++) await login(a.url, `user${i}`, 'x');
    assert.equal((await login(a.url, 'admin', 'admin')).res.status, 429);
  });
});

describe('API key callers and settings', () => {
  it('passes an X-API-KEY through when there is no session (default)', async () => {
    const a = await startApp();
    const r = await fetch(`${a.url}/apisix/admin/routes`, { headers: { 'x-api-key': 'script-key' } });
    assert.equal(r.status, 200);
    assert.equal(a.admin.seen[0].headers['x-api-key'], 'script-key');
    assert.equal((await fetch(`${a.url}/apisix/admin/routes`)).status, 401);
    await a.close();
  });
  it('rejects X-API-KEY callers when passthrough is off', async () => {
    const a = await startApp({ allowApiKeyPassthrough: false });
    const r = await fetch(`${a.url}/apisix/admin/routes`, { headers: { 'x-api-key': 'script-key' } });
    assert.equal(r.status, 401);
    assert.equal(a.admin.seen.length, 0);
    await a.close();
  });
  it('turns local sign-in off completely', async () => {
    const a = await startApp();
    const { cookie } = await login(a.url);
    await a.close();
    const b = await startApp({ localLogin: false });
    assert.deepEqual(await (await fetch(`${b.url}/ui/auth/config`)).json(), { mode: 'session', console: 'edge', local: false, azure: false, version: '', gatewayUrl: '' });
    assert.equal((await login(b.url)).res.status, 404);
    assert.equal((await fetch(`${b.url}/ui/auth/me`, { headers: { cookie } })).status, 401);
    await b.close();
  });
  it('reports the app version and explains an unconfigured Microsoft button', async () => {
    const a = await startApp({ appVersion: 'v0.0.1' });
    assert.equal((await (await fetch(`${a.url}/ui/auth/config`)).json()).version, 'v0.0.1');
    for (const p of ['/ui/auth/azure/login', '/ui/auth/callback?code=x&state=y']) {
      const r = await fetch(`${a.url}${p}`, { redirect: 'manual' });
      assert.equal(r.status, 302);
      assert.equal(r.headers.get('location'), '/ui/login?error=azure_unavailable');
    }
    await a.close();
  });
  it('answers 503 when the user store is down', async () => {
    const fail = async () => {
      throw new StoreUnavailableError('down');
    };
    const down = { getUser: fail, putUser: fail, get: fail, put: fail, list: fail, listAll: fail, remove: fail };
    const a = await startApp({}, { store: down });
    assert.equal((await login(a.url)).res.status, 503);
    await a.close();
  });
});

describe('Microsoft Entra ID sign-in', () => {
  let a;
  let idp;
  const redirectUri = 'https://console.example/ui/auth/callback';
  before(async () => {
    idp = await fakeIdp();
    const azure = new AzureOidc({ tenantId: idp.tenantId, clientId: idp.clientId, clientSecret: 'shh', redirectUri, authority: `${idp.url}/tenant-1/v2.0` });
    a = await startApp({}, { azure });
  });
  after(async () => {
    await a.close();
    idp.server.close();
    idp.server.closeAllConnections();
  });

  const begin = async () => {
    const r = await fetch(`${a.url}/ui/auth/azure/login`, { redirect: 'manual' });
    assert.equal(r.status, 302);
    const loc = new URL(r.headers.get('location'));
    const stateCookie = r.headers.getSetCookie().find((c) => c.startsWith('console_oidc='));
    return { loc, stateCookie, cookie: stateCookie.split(';')[0] };
  };
  const callback = (cookie, qs) => fetch(`${a.url}/ui/auth/callback?${qs}`, { headers: cookie ? { cookie } : {}, redirect: 'manual' });

  it('advertises Microsoft sign-in', async () => {
    assert.equal((await (await fetch(`${a.url}/ui/auth/config`)).json()).azure, true);
  });
  it('starts the code flow with PKCE, state and nonce', async () => {
    const { loc, stateCookie } = await begin();
    assert.equal(loc.origin + loc.pathname, `${idp.url}/authorize`);
    const q = loc.searchParams;
    assert.equal(q.get('client_id'), idp.clientId);
    assert.equal(q.get('redirect_uri'), redirectUri);
    assert.equal(q.get('response_type'), 'code');
    assert.equal(q.get('code_challenge_method'), 'S256');
    for (const k of ['state', 'nonce', 'code_challenge']) assert.ok(q.get(k)?.length >= 32, k);
    assert.match(stateCookie, /Path=\/ui\/auth\//);
    assert.match(stateCookie, /HttpOnly/);
  });
  it('signs in after a valid callback', async () => {
    const { loc, cookie } = await begin();
    idp.state.nextClaims = idp.claims(loc.searchParams.get('nonce'));
    const r = await callback(cookie, `code=good-code&state=${loc.searchParams.get('state')}`);
    assert.equal(r.status, 302);
    assert.equal(r.headers.get('location'), '/ui/');
    const session = cookieOf(r);
    const me = await (await fetch(`${a.url}/ui/auth/me`, { headers: { cookie: session } })).json();
    // first Microsoft sign-in: the account exists but waits for an administrator
    assert.deepEqual(me.user, { name: 'jane@robi.example', source: 'azure', mustChangePassword: false, role: null, active: false, displayName: '', prefs: { theme: 'system', startPage: '/dashboard', pageSize: 10, gatewayUrl: '' } });
    // the verifier went to the token endpoint, the client secret was used
    const tr = idp.state.tokenRequests.at(-1);
    assert.equal(tr.client_secret, 'shh');
    assert.ok(tr.code_verifier.length >= 43);
    assert.equal((await fetch(`${a.url}/apisix/admin/routes`, { headers: { cookie: session } })).status, 403);
    // activated with a role by an administrator: access follows at once
    await a.store.put('azure', { ...(await a.store.get('azure', 'jane@robi.example')), active: true, role: 'viewer' });
    a.clock.t += 6000;
    assert.equal((await fetch(`${a.url}/apisix/admin/routes`, { headers: { cookie: session } })).status, 200);
  });
  const expectFail = async (mutate, code = 'azure_failed') => {
    const { loc, cookie } = await begin();
    const nonce = loc.searchParams.get('nonce');
    let state = loc.searchParams.get('state');
    let c = cookie;
    const ctx = { nonce, set: (claims) => (idp.state.nextClaims = claims), setState: (s) => (state = s), dropCookie: () => (c = null) };
    idp.state.nextKey = undefined;
    idp.state.nextHeader = { alg: 'RS256', kid: 'k1', typ: 'JWT' };
    idp.state.nextClaims = idp.claims(nonce);
    await mutate(ctx);
    const r = await callback(c, `code=good-code&state=${state}`);
    assert.equal(r.status, 302);
    assert.equal(r.headers.get('location'), `/ui/login?error=${code}`);
    assert.equal(cookieOf(r), null);
  };
  it('follows the General settings for new Microsoft accounts', async () => {
    const signInAs = async (upn) => {
      const { loc, cookie } = await begin();
      idp.state.nextClaims = idp.claims(loc.searchParams.get('nonce'), { preferred_username: upn, oid: `oid-${upn}` });
      return callback(cookie, `code=good-code&state=${loc.searchParams.get('state')}`);
    };
    await a.store.put('meta', { username: 'general', allowedDomains: ['robi.example'], requireApproval: false, defaultRole: 'viewer' });
    a.clock.t += 6000;
    // another domain is refused before any account is created
    const r1 = await signInAs('mallory@evil.example');
    assert.equal(r1.headers.get('location'), '/ui/login?error=azure_forbidden');
    assert.equal(await a.store.get('azure', 'mallory@evil.example'), null);
    // approval off: active at once with the default role
    const r2 = await signInAs('sam@robi.example');
    const me = await (await fetch(`${a.url}/ui/auth/me`, { headers: { cookie: cookieOf(r2) } })).json();
    assert.equal(me.user.active, true);
    assert.equal(me.user.role, 'viewer');
    await a.store.remove('meta', 'general');
    a.clock.t += 6000;
  });
  it('rejects a missing or mismatched state', async () => {
    await expectFail((c) => c.dropCookie(), 'azure_state');
    await expectFail((c) => c.setState('attacker-state'), 'azure_state');
  });
  it('rejects bad ID tokens', async () => {
    const { generateKeyPairSync } = await import('node:crypto');
    const other = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
    await expectFail((c) => c.set(idp.claims('other-nonce')));
    await expectFail((c) => c.set(idp.claims(c.nonce, { aud: 'someone-else' })));
    await expectFail((c) => c.set(idp.claims(c.nonce, { iss: 'https://evil.example/v2.0' })));
    await expectFail((c) => c.set(idp.claims(c.nonce, { tid: 'other-tenant' })));
    await expectFail((c) => c.set(idp.claims(c.nonce, { exp: Math.floor(Date.now() / 1000) - 3600 })));
    await expectFail(() => (idp.state.nextKey = other));
    await expectFail(() => (idp.state.nextHeader = { alg: 'none', kid: 'k1' }));
    await expectFail(() => (idp.state.nextHeader = { alg: 'HS256', kid: 'k1' }));
    idp.state.nextKey = undefined;
    idp.state.nextHeader = { alg: 'RS256', kid: 'k1', typ: 'JWT' };
  });
  it('reports a denied consent', async () => {
    const { cookie } = await begin();
    const r = await callback(cookie, 'error=access_denied&state=x');
    assert.equal(r.headers.get('location'), '/ui/login?error=azure_denied');
  });
  it('restricts sign-in to allowed groups', async () => {
    const azure = new AzureOidc({ tenantId: idp.tenantId, clientId: idp.clientId, clientSecret: 'shh', redirectUri, authority: `${idp.url}/tenant-1/v2.0`, allowedGroups: ['g-admins'] });
    const b = await startApp({}, { azure });
    const run = async (groups) => {
      const r0 = await fetch(`${b.url}/ui/auth/azure/login`, { redirect: 'manual' });
      const loc = new URL(r0.headers.get('location'));
      idp.state.nextClaims = idp.claims(loc.searchParams.get('nonce'), { groups });
      const cookie = r0.headers.getSetCookie()[0].split(';')[0];
      const r = await fetch(`${b.url}/ui/auth/callback?code=good-code&state=${loc.searchParams.get('state')}`, { headers: { cookie }, redirect: 'manual' });
      return r.headers.get('location');
    };
    assert.equal(await run(['g-other']), '/ui/login?error=azure_forbidden');
    assert.equal(await run(['g-other', 'g-admins']), '/ui/');
    await b.close();
  });
});

describe('security hardening', () => {
  it('invalidates the session server-side on logout (F7)', async () => {
    const a = await startApp();
    try {
      const { cookie } = await login(a.url);
      assert.equal((await fetch(`${a.url}/ui/auth/me`, { headers: { cookie } })).status, 200);
      assert.equal((await post(`${a.url}/ui/auth/logout`, '', { cookie })).status, 204);
      // the cookie is unchanged on the client, but the server no longer accepts it
      assert.equal((await fetch(`${a.url}/ui/auth/me`, { headers: { cookie } })).status, 401);
    } finally {
      await a.close();
    }
  });

  it('rejects an X-API-KEY caller without a session unless passthrough is enabled (F3)', async () => {
    const off = await startApp({ allowApiKeyPassthrough: false });
    try {
      assert.equal((await fetch(`${off.url}/apisix/admin/routes`, { headers: { 'x-api-key': ADMIN_KEY } })).status, 401);
    } finally {
      await off.close();
    }
    const on = await startApp({ allowApiKeyPassthrough: true });
    try {
      const r = await fetch(`${on.url}/apisix/admin/routes`, { headers: { 'x-api-key': ADMIN_KEY } });
      assert.equal(r.status, 200);
      assert.ok(on.logs.some((e) => e.event === 'api_key_passthrough'), 'the passthrough is audited');
    } finally {
      await on.close();
    }
  });

  it('ignores a spoofed X-Forwarded-For unless a proxy hop is trusted (F2)', async () => {
    const none = await startApp({ trustProxyHops: 0 });
    try {
      await post(`${none.url}/ui/auth/login`, { username: 'admin', password: 'admin' }, { 'x-forwarded-for': '6.6.6.6' });
      const ev = none.logs.find((e) => e.event === 'login');
      assert.ok(ev && ev.ip !== '6.6.6.6', `spoofed XFF must be ignored, got ${ev?.ip}`);
    } finally {
      await none.close();
    }
    const one = await startApp({ trustProxyHops: 1 });
    try {
      await post(`${one.url}/ui/auth/login`, { username: 'admin', password: 'admin' }, { 'x-forwarded-for': '6.6.6.6' });
      assert.equal(one.logs.find((e) => e.event === 'login')?.ip, '6.6.6.6');
    } finally {
      await one.close();
    }
  });
});
