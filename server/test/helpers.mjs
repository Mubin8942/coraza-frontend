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
import { createSign, generateKeyPairSync } from 'node:crypto';
import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { createApp } from '../app.mjs';
import { loadStatic } from '../static.mjs';
import { ensureBootstrapUser, MemoryStore } from '../store.mjs';

export const ADMIN_KEY = 'server-side-admin-key-0123456789';
export const SECRET = 'test-session-secret-0123456789-abcdefghij';

export const listen = (handler) =>
  new Promise((resolve) => {
    const s = http.createServer(handler);
    s.listen(0, '127.0.0.1', () => resolve({ server: s, url: `http://127.0.0.1:${s.address().port}` }));
  });

/** Fake APISIX Admin API that records what it received. */
export const fakeAdmin = async () => {
  const seen = [];
  const { server, url } = await listen((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString() });
      res.writeHead(200, {
        'content-type': 'application/json',
        'access-control-allow-origin': '*',
        'set-cookie': 'upstream=1',
        'x-api-version': 'v3',
      });
      res.end(JSON.stringify({ list: [], total: 0 }));
    });
  });
  return { server, url, seen };
};

export const makeDist = async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dist-'));
  await mkdir(join(dir, 'assets'));
  await writeFile(join(dir, 'index.html'), '<!doctype html><title>console</title><div id="root"></div>');
  await writeFile(join(dir, 'assets', 'app-abc.js'), `console.log(${JSON.stringify('x'.repeat(4000))});`);
  return dir;
};

/** Starts the console app with a fake Admin API; returns helpers. */
export const startApp = async (over = {}, depsOver = {}) => {
  const admin = await fakeAdmin();
  const store = depsOver.store || new MemoryStore();
  if (!depsOver.store) await ensureBootstrapUser(store);
  const clock = { t: Date.now() };
  const logs = [];
  const cfg = {
    basePath: '/ui',
    adminUrl: admin.url,
    adminKey: ADMIN_KEY,
    allowApiKeyPassthrough: true,
    sessionSecret: SECRET,
    sessionTtlSec: 8 * 3600,
    cookieSecure: true,
    localLogin: true,
    trustProxyHops: 1,
    logger: (e) => logs.push(e),
    ...over,
  };
  const files = await loadStatic(await makeDist());
  const app = createApp(cfg, { store, files, azure: null, now: () => clock.t, ...depsOver });
  const { server, url } = await listen(app);
  const shut = (srv) => new Promise((r) => {
    srv.close(r);
    srv.closeAllConnections();
  });
  const close = () => Promise.all([shut(server), shut(admin.server)]);
  return { url, admin, store, clock, logs, close };
};

export const H = { 'content-type': 'application/json', 'x-console-request': '1' };

export const post = (url, body, headers = {}) =>
  fetch(url, { method: 'POST', headers: { ...H, ...headers }, body: typeof body === 'string' ? body : JSON.stringify(body), redirect: 'manual' });

export const cookieOf = (res) => {
  const c = res.headers.getSetCookie().find((x) => x.startsWith('console_session='));
  return c ? c.split(';')[0] : null;
};

export const login = async (url, username = 'admin', password = 'admin') => {
  const res = await post(`${url}/ui/auth/login`, { username, password });
  return { res, cookie: cookieOf(res), body: await res.json() };
};

// ---------- fake Microsoft Entra ID ----------
export const fakeIdp = async ({ tenantId = 'tenant-1', clientId = 'client-1' } = {}) => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', use: 'sig', alg: 'RS256' };
  const state = { nextClaims: null, nextKey: privateKey, nextHeader: { alg: 'RS256', kid: 'k1', typ: 'JWT' }, tokenRequests: [] };
  const sign = (claims, key = privateKey, header = { alg: 'RS256', kid: 'k1', typ: 'JWT' }) => {
    const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const data = `${enc(header)}.${enc(claims)}`;
    return `${data}.${createSign('RSA-SHA256').update(data).sign(key).toString('base64url')}`;
  };
  const srv = await listen((req, res) => {
    const u = new URL(req.url, 'http://x');
    const send = (code, obj) => res.writeHead(code, { 'content-type': 'application/json' }).end(JSON.stringify(obj));
    if (u.pathname.endsWith('/.well-known/openid-configuration')) {
      return send(200, {
        issuer: `https://login.example/${tenantId}/v2.0`,
        authorization_endpoint: `${srv.url}/authorize`,
        token_endpoint: `${srv.url}/token`,
        jwks_uri: `${srv.url}/keys`,
      });
    }
    if (u.pathname === '/keys') return send(200, { keys: [jwk] });
    if (u.pathname === '/token') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const form = new URLSearchParams(Buffer.concat(chunks).toString());
        state.tokenRequests.push(Object.fromEntries(form));
        if (form.get('code') !== 'good-code') return send(400, { error: 'invalid_grant' });
        send(200, { id_token: sign(state.nextClaims, state.nextKey, state.nextHeader), token_type: 'Bearer' });
      });
      return;
    }
    send(404, {});
  });
  const claims = (nonce, extra = {}) => ({
    iss: `https://login.example/${tenantId}/v2.0`,
    aud: clientId,
    tid: tenantId,
    oid: 'oid-1',
    preferred_username: 'jane@robi.example',
    nonce,
    iat: Math.floor(Date.now() / 1000),
    nbf: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 3600,
    ...extra,
  });
  return { ...srv, state, sign, claims, tenantId, clientId };
};
