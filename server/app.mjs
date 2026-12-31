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
// The console server: dashboard files, sign-in (local accounts and
// Microsoft Entra ID) and the Admin API gateway. The browser never sees
// the APISIX admin key: a signed-in session is turned into the key here.
import { randomBytes } from 'node:crypto';
import { adminSegments, editorRefusal, FIREWALL_RULE, redactFirewall, REFUSALS } from './admin-guard.mjs';
import { createAppsec } from './appsec.mjs';
import { createFirewall, FwError } from './firewall.mjs';
import { createReports, ReportError } from './reports.mjs';
import { createLogger } from './logger.mjs';
import { checkPasswordPolicy, hashPassword, MAX_PASSWORD_LENGTH, verifyPassword } from './password.mjs';
import { proxyAdmin, readBody } from './proxy.mjs';
import { FailureLimiter } from './ratelimit.mjs';
import { deriveKey, parseCookies, serializeCookie, signToken, verifyToken } from './session.mjs';
import { createEdgeRelay, edgePath } from './relay.mjs';
import { serveStatic } from './static.mjs';
import { isRole, PERMISSIONS, roleAllows, ROLES, temporaryPassword, withAccess } from './roles.mjs';
import { defaultSettings, domainAllowed, readPrefs, SETTINGS_KEY, validatePrefs, validateSettings } from './settings.mjs';
import { isValidId, isValidUsername, StoreUnavailableError } from './store.mjs';
import { OidcError, randomToken } from './oidc.mjs';
import { bearsToken, createTokens } from './tokens.mjs';

const ADMIN_PREFIX = '/apisix/admin';
const SESSION_COOKIE = 'console_session';
const OIDC_COOKIE = 'console_oidc';
const CSRF_HEADER = 'x-console-request';
const MAX_JSON = 8 * 1024;
/** /c/<cluster>/fw/... and /c/<cluster>/apisix/admin/...; anything else below /c/ is a page */
const CLUSTER_API = /^\/c\/([0-9a-f]{12})(\/(?:fw|apisix)\/.*)$/;
/** record of kind 'meta' that says what this console is */
const CONSOLE_KEY = 'console';
const USER_CACHE_MS = 5000;
const MAX_USERS_LISTED = 5000;
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

// style-src carries a per-request nonce (no 'unsafe-inline' for <style> elements,
// which is what scanners flag) so Mantine's and antd's injected <style> are
// allowed only with the matching nonce. style-src-attr keeps 'unsafe-inline' for
// React/Mantine/antd inline style= attributes, which nonces cannot cover and
// which pose no script-execution risk.
const cspWith = (nonce) => [
  "default-src 'self'",
  "script-src 'self'",
  `style-src 'self' 'nonce-${nonce}'`,
  "style-src-attr 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "connect-src 'self'",
  "worker-src 'self' blob:",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "object-src 'none'",
].join('; ');

/**
 * cfg: {
 *   basePath, adminUrl, adminKey, allowApiKeyPassthrough, sessionSecret,
 *   sessionTtlSec, cookieSecure, localLogin, trustProxyHops, logger, appVersion,
 *   firewall (see firewall.mjs)
 * }
 * deps: { store, files, azure (AzureOidc|null), now, connections (connections.mjs, which keeps adminUrl, adminKey and firewall up to date), clusters (clusters.mjs) }
 */
export const createApp = (cfg, deps) => {
  const base = cfg.basePath;
  const authBase = `${base}/auth`;
  const fwBase = `${base}/fw`;
  const reportsBase = `${base}/reports`;
  const now = deps.now || (() => Date.now());
  const nowSec = () => Math.floor(now() / 1000);
  const sessionKey = deriveKey(cfg.sessionSecret, 'session');
  const oidcKey = deriveKey(cfg.sessionSecret, 'oidc-state');
  const log = cfg.logger || createLogger();
  const userLimiter = new FailureLimiter({ max: 5, windowMs: 15 * 60_000, lockMs: 15 * 60_000, now });
  const ipLimiter = new FailureLimiter({ max: 30, windowMs: 15 * 60_000, lockMs: 15 * 60_000, now });
  const userCache = new Map();
  const firewall = createFirewall(cfg, { now, store: deps.store, ...deps.firewall });
  const appsec = createAppsec(cfg, { now, store: deps.store, admin: firewall.admin, events: firewall.events, ...deps.appsec });
  const reports = deps.reports || createReports();

  const tokens = createTokens({ store: deps.store, now, log });

  // ---------- helpers ----------
  const securityHeaders = (res, nonce) => {
    res.setHeader('content-security-policy', cspWith(nonce));
    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('x-frame-options', 'DENY');
    res.setHeader('referrer-policy', 'same-origin');
    res.setHeader('permissions-policy', 'camera=(), microphone=(), geolocation=(), payment=()');
    res.setHeader('cross-origin-opener-policy', 'same-origin');
    if (cfg.cookieSecure) res.setHeader('strict-transport-security', 'max-age=31536000');
  };
  const json = (res, status, obj, extra = {}) => {
    const b = JSON.stringify(obj);
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra });
    res.end(b);
  };
  const redirect = (res, location, cookies = []) => {
    const h = { location, 'cache-control': 'no-store' };
    if (cookies.length) h['set-cookie'] = cookies;
    res.writeHead(302, h).end();
  };
  const clientIp = (req) => {
    const hops = cfg.trustProxyHops | 0;
    if (hops > 0) {
      // Trust only `hops` appended proxies: the hop-th entry from the right is
      // the address the nearest trusted proxy saw. A client that pre-fills
      // X-Forwarded-For only pushes its spoofed values further left, where they
      // are never read. With no trusted proxy (hops 0) the socket peer is used.
      const xff = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
      if (xff.length >= hops) return xff[xff.length - hops];
    }
    return req.socket.remoteAddress || 'unknown';
  };
  const readJson = (req, max = MAX_JSON) =>
    new Promise((resolve) => {
      const type = String(req.headers['content-type'] || '');
      if (!type.startsWith('application/json')) return resolve(null);
      let size = 0;
      const chunks = [];
      req.on('data', (c) => {
        size += c.length;
        if (size > max) {
          // stop buffering, let the rest drain, and answer normally
          req.removeAllListeners('data');
          req.resume();
          return resolve(null);
        }
        chunks.push(c);
      });
      req.on('end', () => {
        try {
          const v = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          resolve(v && typeof v === 'object' && !Array.isArray(v) ? v : null);
        } catch {
          resolve(null);
        }
      });
      req.on('error', () => resolve(null));
    });

  // Same-origin check for anything that changes state. A cross-site page
  // cannot add a custom header without a CORS preflight, which we never
  // grant, and browsers report the real origin.
  const sameOrigin = (req) => {
    if (req.headers[CSRF_HEADER] !== '1') return false;
    const site = req.headers['sec-fetch-site'];
    if (site && site !== 'same-origin' && site !== 'none') return false;
    const origin = req.headers.origin;
    if (origin) {
      let host;
      try {
        host = new URL(origin).host;
      } catch {
        return false;
      }
      const fwdHost = cfg.trustProxyHops > 0 ? String(req.headers['x-forwarded-host'] || '').split(',')[0].trim() : '';
      if (host !== req.headers.host && host !== fwdHost) return false;
    }
    return true;
  };

  // records are re-read at most every few seconds, so a role change or a
  // deactivation reaches every pod quickly without a store read per request
  const getRecord = async (kind, id, { fresh = false } = {}) => {
    const ck = `${kind}:${id}`;
    const c = userCache.get(ck);
    if (!fresh && c && now() - c.at < USER_CACHE_MS) return c.rec;
    const rec = withAccess(await deps.store.get(kind, id));
    userCache.set(ck, { rec, at: now() });
    if (userCache.size > 1000) userCache.delete(userCache.keys().next().value);
    return rec;
  };
  const getUser = (username, opts) => getRecord('local', username, opts);
  const forget = (kind, id) => userCache.delete(`${kind}:${id}`);

  // Admin Area > General, re-read at most every few seconds
  let settingsCache = null;
  const getSettings = async ({ fresh = false } = {}) => {
    if (!fresh && settingsCache && now() - settingsCache.at < USER_CACHE_MS) return settingsCache.value;
    const stored = await deps.store.get('meta', SETTINGS_KEY);
    const { username: _k, updatedAt: _u, updatedBy: _b, ...saved } = stored || {};
    const value = { ...defaultSettings(cfg.sessionTtlSec / 3600), ...saved };
    settingsCache = { value, at: now() };
    return value;
  };

  /**
   * What this console is: 'edge' runs one cluster, 'central' manages many
   * through their Edge consoles. An administrator chooses at the first start.
   * 'unset' until then; one that is connected already is an Edge.
   */
  let consoleCache = null;
  const getConsole = async ({ fresh = false } = {}) => {
    if (!fresh && consoleCache && now() - consoleCache.at < USER_CACHE_MS) return consoleCache.value;
    try {
      const saved = (await deps.store.get('meta', CONSOLE_KEY))?.mode;
      const value = saved === 'edge' || saved === 'central' ? saved : cfg.adminUrl || (await deps.connections?.inUse()) ? 'edge' : 'unset';
      consoleCache = { value, at: now() };
      return value;
    } catch (e) {
      // it hardly ever changes: what was read last holds while the store is away
      if (consoleCache && !fresh) return consoleCache.value;
      throw e;
    }
  };
  /** Why the console cannot become the other kind now, or null. */
  const modeHeldBy = async (mode) => {
    if (mode === 'central') return (await deps.clusters?.count()) ? 'clusters' : null;
    return cfg.adminUrl || (await deps.connections?.inUse()) ? 'connections' : null;
  };

  const sessionCookie = async (claims) => {
    const ttl = Math.round((await getSettings()).sessionHours * 3600);
    const exp = nowSec() + ttl;
    const token = signToken({ ...claims, iat: nowSec(), exp }, sessionKey);
    return serializeCookie(SESSION_COOKIE, token, { maxAge: ttl, secure: cfg.cookieSecure, sameSite: 'Lax' });
  };
  const clearCookie = (name, path = '/') => serializeCookie(name, '', { maxAge: 0, path, secure: cfg.cookieSecure });

  /** Returns { name, source, mustChangePassword, role, active, displayName } or null. */
  const getSession = async (req) => {
    const s = await readSession(req);
    // named in the request's log line
    if (s) req.consoleUser = s.name;
    return s;
  };
  /**
   * Who is calling an endpoint that a Central console may use as well: the
   * holder of a token, or the person signed in here. A request that bears a
   * token is judged by the token alone, whatever cookie comes with it.
   */
  const getCaller = async (req) => {
    if (!bearsToken(req)) return getSession(req);
    const s = await tokens.authenticate(req, clientIp(req));
    req.consoleUser = s.name;
    return s;
  };
  const readSession = async (req) => {
    const token = parseCookies(req.headers.cookie)[SESSION_COOKIE];
    if (!token) return null;
    const p = verifyToken(token, sessionKey, nowSec());
    if (!p || typeof p.sub !== 'string') return null;
    if (p.src === 'azure') {
      if (!deps.azure || !isValidId('azure', p.sub)) return null;
      // removed by an administrator: back to "waiting for activation"
      const rec = await getRecord('azure', p.sub);
      // signed out (or otherwise invalidated) since this session was issued
      if ((rec?.version || 1) !== (p.ver || 1)) return null;
      return {
        name: p.sub,
        source: 'azure',
        mustChangePassword: false,
        role: rec?.active ? rec.role : null,
        active: !!rec?.active,
        displayName: rec?.displayName || '',
        prefs: readPrefs(rec?.prefs),
      };
    }
    if (p.src !== 'local' || !cfg.localLogin) return null;
    const rec = await getUser(p.sub);
    // password changed (or account removed) since this session was issued
    if (!rec || rec.version !== p.ver) return null;
    return {
      name: rec.username,
      source: 'local',
      mustChangePassword: !!rec.mustChange,
      role: rec.active ? rec.role : null,
      active: rec.active,
      displayName: '',
      prefs: readPrefs(rec.prefs),
    };
  };

  const publicUser = (s) => ({
    name: s.name,
    source: s.source,
    mustChangePassword: s.mustChangePassword,
    role: s.role,
    active: s.active,
    displayName: s.displayName,
    prefs: s.prefs || readPrefs(),
  });

  // First Microsoft sign-in creates the account inactive and without a role:
  // an administrator activates it and picks the role.
  const recordAzureSignIn = async (id, who) => {
    const at = new Date(now()).toISOString();
    const displayName = String(who.displayName || '').slice(0, 128);
    const s = await getSettings();
    // with approval on, the role is only pre-selected; the account stays inactive
    const fresh = { username: id, source: 'azure', role: s.defaultRole, active: !s.requireApproval, displayName, oid: who.oid || '', version: 1, createdAt: at, updatedAt: at, lastLoginAt: at };
    if (await deps.store.put('azure', fresh, { ifAbsent: true })) {
      log({ event: 'user_registered', source: 'azure', user: id });
      forget('azure', id);
      return withAccess(fresh);
    }
    const rec = await deps.store.get('azure', id);
    const next = { ...rec, lastLoginAt: at, ...(displayName ? { displayName } : {}) };
    await deps.store.put('azure', next);
    forget('azure', id);
    return withAccess(next);
  };

  // Invalidate the signed session server-side by raising the user's version, so
  // the stateless cookie no longer verifies (readSession checks ver). Used on
  // sign-out; this ends every session that user has, on every device.
  const bumpVersion = async (s) => {
    const kind = s.source === 'azure' ? 'azure' : 'local';
    const rec = await getRecord(kind, s.name, { fresh: true });
    if (!rec) return;
    const next = { ...rec, version: (rec.version || 1) + 1 };
    if (kind === 'local') await deps.store.putUser(next);
    else await deps.store.put('azure', next);
    forget(kind, s.name);
  };

  // ---------- user management (administrators only) ----------
  const userView = (u) => ({
    id: u.username,
    source: u.source,
    displayName: u.displayName || '',
    role: u.role,
    active: u.active,
    mustChangePassword: u.source === 'local' ? !!u.mustChange : false,
    createdAt: u.createdAt || null,
    lastLoginAt: u.lastLoginAt || null,
  });
  const isSelf = (s, kind, id) => s.source === kind && s.name === id;
  const activeAdmins = (all) => all.filter((u) => u.active && u.role === 'admin');

  const handleUsers = async (req, res, rest, s) => {
    const ip = clientIp(req);
    if (rest === '' && req.method === 'GET') {
      const all = (await deps.store.listAll()).slice(0, MAX_USERS_LISTED);
      all.sort((a, b) => Number(a.active) - Number(b.active) || a.username.localeCompare(b.username));
      return json(res, 200, { users: all.map(userView), roles: ROLES });
    }
    if (!sameOrigin(req)) return json(res, 403, { error: 'forbidden' });

    if (rest === '' && req.method === 'POST') {
      if (!cfg.localLogin) return json(res, 400, { error: 'local_disabled' });
      const body = await readJson(req);
      const username = typeof body?.username === 'string' ? body.username.trim() : '';
      const role = body?.role ?? null;
      if (!isValidUsername(username) || (role !== null && !isRole(role))) return json(res, 400, { error: 'invalid_request' });
      const password = temporaryPassword();
      const at = new Date(now()).toISOString();
      const rec = { username, source: 'local', hash: await hashPassword(password), mustChange: true, version: 1, role, active: true, createdAt: at, updatedAt: at };
      if (!(await deps.store.put('local', rec, { ifAbsent: true }))) return json(res, 409, { error: 'exists' });
      log({ event: 'user_created', by: s.name, user: username, role, ip });
      // shown once; the user must replace it at first sign-in
      return json(res, 201, { user: userView(withAccess(rec)), temporaryPassword: password });
    }

    const m = /^\/(local|azure)\/([^/]+)(\/reset-password)?$/.exec(rest);
    if (!m) return json(res, 404, { error: 'not_found' });
    const kind = m[1];
    let id;
    try {
      id = decodeURIComponent(m[2]);
    } catch {
      return json(res, 400, { error: 'invalid_request' });
    }
    if (!isValidId(kind, id)) return json(res, 400, { error: 'invalid_request' });
    const target = withAccess(await deps.store.get(kind, id));
    if (!target) return json(res, 404, { error: 'not_found' });

    if (m[3]) {
      if (req.method !== 'POST') return json(res, 405, { error: 'method_not_allowed' });
      if (kind !== 'local') return json(res, 400, { error: 'not_local' });
      if (isSelf(s, kind, id)) return json(res, 400, { error: 'self' });
      const password = temporaryPassword();
      const raw = await deps.store.get('local', id);
      // a new version ends the user's current sessions
      await deps.store.put('local', { ...raw, hash: await hashPassword(password), mustChange: true, version: (raw.version || 0) + 1, updatedAt: new Date(now()).toISOString() });
      forget(kind, id);
      log({ event: 'password_reset', by: s.name, user: id, ip });
      return json(res, 200, { temporaryPassword: password });
    }

    if (req.method === 'PATCH') {
      const body = await readJson(req);
      if (!body) return json(res, 400, { error: 'invalid_request' });
      const change = {};
      if ('role' in body) {
        if (body.role !== null && !isRole(body.role)) return json(res, 400, { error: 'invalid_request' });
        change.role = body.role;
      }
      if ('active' in body) {
        if (typeof body.active !== 'boolean') return json(res, 400, { error: 'invalid_request' });
        change.active = body.active;
      }
      if (!Object.keys(change).length) return json(res, 400, { error: 'invalid_request' });
      if (isSelf(s, kind, id)) return json(res, 400, { error: 'self' });
      const after = { ...target, ...change };
      if (target.active && target.role === 'admin' && !(after.active && after.role === 'admin')) {
        if (activeAdmins(await deps.store.listAll()).length <= 1) return json(res, 400, { error: 'last_admin' });
      }
      const raw = await deps.store.get(kind, id);
      const next = { ...raw, ...change, updatedAt: new Date(now()).toISOString() };
      await deps.store.put(kind, next);
      forget(kind, id);
      log({ event: 'user_updated', by: s.name, user: id, source: kind, ...change, ip });
      return json(res, 200, { user: userView(withAccess(next)) });
    }

    if (req.method === 'DELETE') {
      if (isSelf(s, kind, id)) return json(res, 400, { error: 'self' });
      if (target.active && target.role === 'admin' && activeAdmins(await deps.store.listAll()).length <= 1) {
        return json(res, 400, { error: 'last_admin' });
      }
      await deps.store.remove(kind, id);
      forget(kind, id);
      log({ event: 'user_deleted', by: s.name, user: id, source: kind, ip });
      res.writeHead(204, { 'cache-control': 'no-store' }).end();
      return;
    }
    return json(res, 405, { error: 'method_not_allowed' });
  };

  const settingsView = async () => {
    const general = await getSettings({ fresh: true });
    const mode = await getConsole({ fresh: true });
    return {
      general,
      console: { mode, heldBy: await modeHeldBy(mode) },
      microsoftSignIn: !!deps.azure,
      security: { permissions: PERMISSIONS },
    };
  };

  // ---------- auth endpoints ----------
  const handleAuth = async (req, res, sub, url) => {
    if (sub === '/health') return json(res, 200, { status: 'ok' });

    if (sub === '/config' && req.method === 'GET') {
      // the gateway URL for route tests is public, like the gateway itself
      const s = await getSettings().catch(() => defaultSettings());
      return json(res, 200, {
        mode: 'session',
        local: cfg.localLogin,
        azure: !!deps.azure,
        console: await getConsole().catch(() => 'edge'),
        version: cfg.appVersion || '',
        gatewayUrl: s.gatewayUrl,
      });
    }

    if (sub === '/me' && req.method === 'GET') {
      const s = await getSession(req);
      return s ? json(res, 200, { user: publicUser(s) }) : json(res, 401, { error: 'unauthenticated' });
    }

    if (sub === '/login' && req.method === 'POST') {
      if (!cfg.localLogin) return json(res, 404, { error: 'disabled' });
      if (!sameOrigin(req)) return json(res, 403, { error: 'forbidden' });
      const ip = clientIp(req);
      const body = await readJson(req);
      const username = typeof body?.username === 'string' ? body.username.trim() : '';
      const password = body?.password;
      if (!body || !isValidUsername(username) || typeof password !== 'string' || !password || password.length > MAX_PASSWORD_LENGTH) {
        return json(res, 400, { error: 'invalid_request' });
      }
      const userKey = `u:${username.toLowerCase()}`;
      const ipKey = `ip:${ip}`;
      const locked = Math.max(userLimiter.lockedFor(userKey), ipLimiter.lockedFor(ipKey));
      if (locked) {
        log({ event: 'login_locked', user: username, ip });
        return json(res, 429, { error: 'locked', retryAfter: Math.ceil(locked / 1000) }, { 'retry-after': String(Math.ceil(locked / 1000)) });
      }
      const rec = await getUser(username, { fresh: true });
      const ok = await verifyPassword(password, rec?.hash);
      if (!ok) {
        userLimiter.fail(userKey);
        ipLimiter.fail(ipKey);
        log({ event: 'login_failed', user: username, ip });
        return json(res, 401, { error: 'invalid_credentials' });
      }
      userLimiter.reset(userKey);
      log({ event: 'login', source: 'local', user: rec.username, ip });
      await deps.store.putUser({ ...rec, lastLoginAt: new Date(now()).toISOString() }).catch(() => {});
      forget('local', rec.username);
      const s = { name: rec.username, source: 'local', mustChangePassword: !!rec.mustChange, role: rec.active ? rec.role : null, active: rec.active, displayName: '', prefs: readPrefs(rec.prefs) };
      return json(res, 200, { user: publicUser(s) }, { 'set-cookie': await sessionCookie({ sub: rec.username, src: 'local', ver: rec.version }) });
    }

    if (sub === '/change-password' && req.method === 'POST') {
      if (!sameOrigin(req)) return json(res, 403, { error: 'forbidden' });
      const s = await getSession(req);
      if (!s) return json(res, 401, { error: 'unauthenticated' });
      if (s.source !== 'local') return json(res, 400, { error: 'not_local' });
      const body = await readJson(req);
      const current = body?.currentPassword;
      const next = body?.newPassword;
      if (typeof current !== 'string' || typeof next !== 'string') return json(res, 400, { error: 'invalid_request' });
      const ip = clientIp(req);
      const userKey = `u:${s.name.toLowerCase()}`;
      const locked = userLimiter.lockedFor(userKey);
      if (locked) return json(res, 429, { error: 'locked', retryAfter: Math.ceil(locked / 1000) });
      const rec = await getUser(s.name, { fresh: true });
      if (!rec || !(await verifyPassword(current, rec.hash))) {
        userLimiter.fail(userKey);
        log({ event: 'password_change_failed', user: s.name, ip });
        return json(res, 400, { error: 'wrong_current_password' });
      }
      const policy = checkPasswordPolicy(next, { username: rec.username, current });
      if (policy) return json(res, 400, { error: policy });
      if (await verifyPassword(next, rec.hash)) return json(res, 400, { error: 'same_as_current' });
      const updated = { ...rec, hash: await hashPassword(next), mustChange: false, version: rec.version + 1, updatedAt: new Date(now()).toISOString() };
      await deps.store.putUser(updated);
      forget('local', rec.username);
      userLimiter.reset(userKey);
      log({ event: 'password_changed', user: rec.username, ip });
      return json(
        res,
        200,
        { user: publicUser({ name: rec.username, source: 'local', mustChangePassword: false, role: rec.active ? rec.role : null, active: rec.active, displayName: '', prefs: readPrefs(rec.prefs) }) },
        { 'set-cookie': await sessionCookie({ sub: rec.username, src: 'local', ver: updated.version }) }
      );
    }

    // the signed-in user's own preferences (Settings page); any account may
    // keep them, even one still waiting for activation
    if (sub === '/preferences') {
      if (req.method !== 'PUT') return json(res, 405, { error: 'method_not_allowed' });
      if (!sameOrigin(req)) return json(res, 403, { error: 'forbidden' });
      const s = await getSession(req);
      if (!s) return json(res, 401, { error: 'unauthenticated' });
      const kind = s.source;
      const raw = await deps.store.get(kind, s.name);
      if (!raw) return json(res, 404, { error: 'not_found' });
      const { value, error } = validatePrefs(await readJson(req), readPrefs(raw.prefs));
      if (error) return json(res, 400, { error: 'invalid_request', field: error });
      // re-read just before writing so a concurrent role or password change is kept
      const latest = await deps.store.get(kind, s.name);
      await deps.store.put(kind, { ...latest, prefs: value });
      forget(kind, s.name);
      return json(res, 200, { prefs: value });
    }

    if (sub === '/logout' && req.method === 'POST') {
      if (!sameOrigin(req)) return json(res, 403, { error: 'forbidden' });
      const s = await getSession(req).catch(() => null);
      if (s) {
        await bumpVersion(s).catch(() => {}); // invalidate the token server-side
        log({ event: 'logout', user: s.name, ip: clientIp(req) });
      }
      res.writeHead(204, { 'set-cookie': clearCookie(SESSION_COOKIE), 'cache-control': 'no-store' }).end();
      return;
    }

    if (sub === '/azure/login' && req.method === 'GET') {
      // the button is always shown; until Azure is configured it explains why it cannot sign in
      if (!deps.azure) return redirect(res, `${base}/login?error=azure_unavailable`);
      const st = { state: randomToken(), nonce: randomToken(), verifier: randomToken(48), exp: nowSec() + 600 };
      let location;
      try {
        location = await deps.azure.authorizationUrl(st);
      } catch (e) {
        log({ event: 'azure_error', stage: 'authorize', error: e.message });
        return redirect(res, `${base}/login?error=azure_unavailable`);
      }
      const cookie = serializeCookie(OIDC_COOKIE, signToken(st, oidcKey), {
        maxAge: 600, path: `${authBase}/`, secure: cfg.cookieSecure, sameSite: 'Lax',
      });
      return redirect(res, location, [cookie]);
    }

    if (sub === '/callback' && req.method === 'GET') {
      if (!deps.azure) return redirect(res, `${base}/login?error=azure_unavailable`);
      const clear = clearCookie(OIDC_COOKIE, `${authBase}/`);
      const fail = (code, detail) => {
        log({ event: 'azure_login_failed', code, detail, ip: clientIp(req) });
        return redirect(res, `${base}/login?error=${code}`, [clear]);
      };
      const st = verifyToken(parseCookies(req.headers.cookie)[OIDC_COOKIE], oidcKey, nowSec());
      const q = url.searchParams;
      if (q.get('error')) return fail('azure_denied', q.get('error'));
      const state = q.get('state');
      if (!st || typeof state !== 'string' || state !== st.state) return fail('azure_state', 'state mismatch');
      try {
        const idToken = await deps.azure.exchangeCode(q.get('code'), st.verifier);
        const who = await deps.azure.verifyIdToken(idToken, st.nonce);
        const id = String(who.name).toLowerCase();
        if (!isValidId('azure', id)) return fail('azure_failed', 'unusable sign-in name');
        if (!domainAllowed(id, (await getSettings()).allowedDomains)) return fail('azure_forbidden', 'e-mail domain not allowed');
        const rec = await recordAzureSignIn(id, who);
        log({ event: 'login', source: 'azure', user: id, active: rec.active, role: rec.role, ip: clientIp(req) });
        return redirect(res, `${base}/`, [clear, await sessionCookie({ sub: id, src: 'azure', ver: rec.version || 1 })]);
      } catch (e) {
        if (e instanceof OidcError) return fail(e.code === 'forbidden' ? 'azure_forbidden' : 'azure_failed', e.message);
        throw e;
      }
    }

    // what a Central console asks first: which cluster this is, and what its token may do here
    if (sub === '/edge') {
      if (req.method !== 'GET') return json(res, 405, { error: 'method_not_allowed' });
      if ((await getConsole()) === 'central') return json(res, 404, { error: 'not_edge' });
      if (!bearsToken(req)) return json(res, 401, { error: 'token_invalid' });
      const s = await getCaller(req);
      return json(res, 200, { mode: 'edge', api: 1, version: cfg.appVersion || '', cluster: deps.connections?.view().cluster || { name: '', environment: '' }, gatewayUrl: (await getSettings()).gatewayUrl, role: s.role, appsec: !!cfg.firewall?.appsecUrl, token: s.token });
    }

    const clusters = /^\/clusters(\/|$)/.test(sub);
    if (clusters) {
      const s = await getSession(req);
      if (!s) return json(res, 401, { error: 'unauthenticated' });
      if (s.mustChangePassword) return json(res, 403, { error: 'password_change_required' });
      // everyone with a role sees them; only administrators change them
      if (!s.active || !s.role || (req.method !== 'GET' && s.role !== 'admin')) return json(res, 403, { error: 'forbidden' });
      if (!SAFE_METHODS.has(req.method) && !sameOrigin(req)) return json(res, 403, { error: 'forbidden' });
      if (!deps.clusters || (await getConsole()) !== 'central') return json(res, 409, { error: 'not_central' });
      try {
        const audit = (e) => log({ ...e, by: s.name, ip: clientIp(req) });
        return json(res, 200, await deps.clusters.handle({ method: req.method, sub: sub.slice('/clusters'.length), s, readJson: (max) => readJson(req, max), audit }));
      } catch (e) {
        if (!(e instanceof FwError)) throw e;
        return json(res, e.status, { error: e.code, detail: e.detail });
      }
    }

    const connections = /^\/connections(\/|$)/.test(sub);
    const tokenAdmin = /^\/tokens(\/|$)/.test(sub);
    if (connections || tokenAdmin || sub === '/users' || sub.startsWith('/users/') || sub === '/settings' || sub === '/settings/general' || sub === '/settings/console') {
      const s = await getSession(req);
      if (!s) return json(res, 401, { error: 'unauthenticated' });
      if (s.mustChangePassword) return json(res, 403, { error: 'password_change_required' });
      if (!s.active || s.role !== 'admin') return json(res, 403, { error: 'forbidden' });
      if (connections || tokenAdmin) {
        if ((await getConsole()) === 'central') return json(res, 409, { error: 'central' });
        if (connections && !deps.connections) return json(res, 404, { error: 'not_found' });
        if (!SAFE_METHODS.has(req.method) && !sameOrigin(req)) return json(res, 403, { error: 'forbidden' });
        try {
          const audit = (e) => log({ ...e, by: s.name, ip: clientIp(req) });
          const ctx = { method: req.method, s, readJson: (max) => readJson(req, max), audit };
          const body = connections
            ? await deps.connections.handle({ ...ctx, sub: sub.slice('/connections'.length) })
            : await tokens.handle({ ...ctx, sub: sub.slice('/tokens'.length) });
          return json(res, 200, body);
        } catch (e) {
          if (!(e instanceof FwError)) throw e;
          return json(res, e.status, { error: e.code, detail: e.detail });
        }
      }
      if (sub === '/settings') {
        if (req.method !== 'GET') return json(res, 405, { error: 'method_not_allowed' });
        return json(res, 200, await settingsView());
      }
      if (sub === '/settings/console') {
        if (req.method !== 'PUT') return json(res, 405, { error: 'method_not_allowed' });
        if (!sameOrigin(req)) return json(res, 403, { error: 'forbidden' });
        const mode = (await readJson(req))?.mode;
        if (mode !== 'edge' && mode !== 'central') return json(res, 400, { error: 'invalid_request', field: 'mode' });
        const cur = await getConsole({ fresh: true });
        if (cur !== mode && cur !== 'unset') {
          const held = await modeHeldBy(cur);
          if (held) return json(res, 409, { error: 'in_use', detail: held });
        }
        await deps.store.put('meta', { username: CONSOLE_KEY, mode, updatedAt: new Date(now()).toISOString(), updatedBy: s.name });
        consoleCache = null;
        log({ event: 'console_mode', mode, by: s.name, ip: clientIp(req) });
        return json(res, 200, { mode });
      }
      if (sub === '/settings/general') {
        if (req.method !== 'PUT') return json(res, 405, { error: 'method_not_allowed' });
        if (!sameOrigin(req)) return json(res, 403, { error: 'forbidden' });
        const body = await readJson(req);
        const { value, error } = validateSettings(body, await getSettings({ fresh: true }));
        if (error) return json(res, 400, { error: 'invalid_request', field: error });
        await deps.store.put('meta', { username: SETTINGS_KEY, ...value, updatedAt: new Date(now()).toISOString(), updatedBy: s.name });
        settingsCache = null;
        log({ event: 'settings_updated', by: s.name, ip: clientIp(req), ...value });
        return json(res, 200, { general: value });
      }
      return handleUsers(req, res, sub.slice('/users'.length), s);
    }

    return json(res, 404, { error: 'not_found' });
  };

  // ---------- Admin API gateway ----------
  const handleAdmin = async (req, res, pathname, search) => {
    if ((await getConsole()) === 'central') return json(res, 409, { error: 'central', error_msg: 'this console is Central: it has no gateway of its own' });
    const s = await getCaller(req);
    const noGateway = () => json(res, 503, { error: 'no_gateway', error_msg: 'this console is not connected to a gateway yet: an administrator adds it under Admin Area > Coraza Engine' });
    if (s) {
      if (s.mustChangePassword) return json(res, 403, { error_msg: 'password change required' });
      if (!SAFE_METHODS.has(req.method) && !sameOrigin(req)) return json(res, 403, { error_msg: 'forbidden' });
      if (!s.active) return json(res, 403, { error_msg: 'your account is not active yet' });
      if (!s.role) return json(res, 403, { error_msg: 'no role assigned to your account' });
      if (!roleAllows(s.role, req.method)) {
        log({ event: 'admin_api_denied', user: s.name, role: s.role, method: req.method, path: pathname, ip: clientIp(req) });
        return json(res, 403, { error_msg: `your role (${s.role}) cannot ${req.method === 'DELETE' ? 'delete' : 'change'} anything` });
      }
      if (!cfg.adminUrl) return noGateway();
      const segs = adminSegments(pathname);
      if (!segs) return json(res, 400, { error_msg: 'bad path' });
      const opts = { target: cfg.adminUrl, pathAndQuery: pathname + search, apiKey: cfg.adminKey, clientIp: clientIp(req) };
      const refuse = (status, reason, error_msg) => {
        log({ event: 'admin_api_denied', user: s.name, role: s.role, method: req.method, path: pathname, reason, ip: clientIp(req) });
        return json(res, status, { error_msg });
      };
      const [resource, id] = segs;
      const isPolicy = async () => resource === 'plugin_configs' && !!id && !!(await firewall.getPolicy(encodeURIComponent(id))).policy;

      if (req.method === 'DELETE') {
        // without its rule every gateway pod reports itself not ready
        if (resource === 'global_rules' && id === FIREWALL_RULE) {
          return refuse(409, 'firewall', 'the API firewall runs from this rule; to stop it, use Firewall > Emergency switch');
        }
        if (await isPolicy()) return refuse(409, 'firewall', 'this is a firewall policy; delete it under Firewall > Policies');
      }
      if (s.role === 'admin') return proxyAdmin(req, res, opts);
      if (SAFE_METHODS.has(req.method)) return proxyAdmin(req, res, req.method === 'GET' ? { ...opts, transform: redactFirewall } : opts);

      const raw = await readBody(req);
      if (raw === null) return json(res, 413, { error_msg: 'request body too large' });
      let body = {};
      try {
        if (raw.trim()) body = JSON.parse(raw);
      } catch {
        return json(res, 400, { error_msg: 'the request body is not valid JSON' });
      }
      const why = editorRefusal(segs, body) || ((await isPolicy()) ? 'firewall' : null);
      if (why) return refuse(403, why, REFUSALS[why]);
      // what was checked is what is sent, not the original bytes
      return proxyAdmin(req, res, { ...opts, body: raw.trim() ? JSON.stringify(body) : '' });
    }
    const key = req.headers['x-api-key'];
    if (cfg.allowApiKeyPassthrough && typeof key === 'string' && key) {
      if (!cfg.adminUrl) return noGateway();
      // Opt-in (API_KEY_PASSTHROUGH): scripts that already hold the admin key
      // keep working and APISIX checks it, but the console's RBAC does not apply
      // -- so record the call for audit. Off by default.
      log({ event: 'api_key_passthrough', method: req.method, path: pathname, ip: clientIp(req) });
      return proxyAdmin(req, res, { target: cfg.adminUrl, pathAndQuery: pathname + search, apiKey: key, clientIp: clientIp(req) });
    }
    return json(res, 401, { error_msg: 'sign-in required' });
  };

  // ---------- API firewall ----------
  const handleFirewall = async (req, res, sub, url) => {
    if ((await getConsole()) === 'central') return json(res, 409, { error: 'central' });
    const s = await getCaller(req);
    if (!s) return json(res, 401, { error: 'unauthenticated' });
    if (s.mustChangePassword) return json(res, 403, { error: 'password_change_required' });
    if (!s.active || !s.role) return json(res, 403, { error: 'forbidden' });
    if (!SAFE_METHODS.has(req.method) && !sameOrigin(req)) return json(res, 403, { error: 'forbidden' });
    try {
      const ctx = {
        method: req.method,
        query: url.searchParams,
        s,
        readJson: (max) => readJson(req, max),
        audit: (e) => log({ ...e, by: s.name, ip: clientIp(req) }),
      };
      // AI Shield's own endpoints, under the same checks
      const ai = /^\/ai(\/|$)/.test(sub);
      const body = ai ? await appsec.handle({ ...ctx, sub: sub.slice(3) }) : await firewall.handle({ ...ctx, sub });
      return json(res, 200, body);
    } catch (e) {
      if (!(e instanceof FwError)) throw e;
      if (e.status === 403) log({ event: 'fw_denied', user: s.name, role: s.role, method: req.method, path: sub, ip: clientIp(req) });
      return json(res, e.status, { error: e.code, detail: e.detail });
    }
  };

  // ---------- reports (events on view, as a file) ----------
  // Works in both modes: it only formats events the caller sends, which they
  // already fetched (their own on Edge, every cluster's merged on Central).
  const handleReports = async (req, res, sub) => {
    const s = await getSession(req);
    if (!s) return json(res, 401, { error: 'unauthenticated' });
    if (s.mustChangePassword) return json(res, 403, { error: 'password_change_required' });
    if (!s.active || !s.role) return json(res, 403, { error: 'forbidden' });
    if (!SAFE_METHODS.has(req.method) && !sameOrigin(req)) return json(res, 403, { error: 'forbidden' });
    try {
      const out = await reports.handle({ method: req.method, sub, s, readJson: (max) => readJson(req, max) });
      if (out && out._download) {
        const { data, filename, contentType } = out._download;
        res.writeHead(200, {
          'content-type': contentType,
          'content-disposition': `attachment; filename="${filename}"`,
          'content-length': data.length,
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
        });
        return res.end(data);
      }
      return json(res, 200, out);
    } catch (e) {
      if (e instanceof ReportError) return json(res, e.status, { error: e.code });
      throw e;
    }
  };

  // ---------- one cluster of a Central console ----------
  const relay = deps.relay || createEdgeRelay();
  const handleCluster = async (req, res, id, rest, search) => {
    const refuse = (status, error, error_msg) => json(res, status, { error, error_msg });
    const s = await getSession(req);
    if (!s) return refuse(401, 'unauthenticated', 'sign-in required');
    if (s.mustChangePassword) return refuse(403, 'password_change_required', 'password change required');
    if (!s.active || !s.role) return refuse(403, 'forbidden', 'your account has no access yet');
    if (!SAFE_METHODS.has(req.method) && !sameOrigin(req)) return refuse(403, 'forbidden', 'forbidden');
    if (!deps.clusters || (await getConsole()) !== 'central') return refuse(409, 'not_central', 'this console is not Central');
    const target = await deps.clusters.open(id);
    if (!target) return refuse(404, 'cluster_gone', 'this cluster was removed');
    if (!target.token) return json(res, 502, { error: 'cluster_unavailable', detail: 'unreadable', error_msg: 'the saved token of this cluster cannot be read' });
    const path = edgePath(target.url, rest);
    if (!path) return refuse(404, 'not_found', 'not found');
    return relay(req, res, { target, path: path + search, person: s });
  };

  // ---------- router ----------
  return async (req, res) => {
    // Per-request CSP nonce: set on the header here and stamped into index.html
    // (serveStatic) so inline <style> from Mantine/antd validate against it.
    const nonce = randomBytes(16).toString('base64');
    securityHeaders(res, nonce);
    let url;
    try {
      url = new URL(req.url, 'http://console.local');
    } catch {
      return json(res, 400, { error: 'bad_request' });
    }
    // WHATWG URL parsing already resolved dot segments (also %2e forms)
    const p = url.pathname;
    // one line per API call: what was asked, by whom, the answer and how long it took.
    // Pages and assets are left out, and so is the health probe.
    if (cfg.httpLog !== false && (p.startsWith(ADMIN_PREFIX) || (p.startsWith(`${base}/`) && /^(\/c\/[0-9a-f]{12})?\/(auth|fw|apisix)\//.test(p.slice(base.length)))) && p !== `${authBase}/health`) {
      const started = process.hrtime.bigint();
      res.on('finish', () =>
        log({
          event: 'http',
          method: req.method,
          path: p,
          status: res.statusCode,
          ms: Math.round(Number(process.hrtime.bigint() - started) / 1e4) / 100,
          user: req.consoleUser,
          ip: clientIp(req),
        })
      );
    }
    try {
      if (p === '/' || p === base) return redirect(res, `${base}/`);
      if (p === ADMIN_PREFIX || p.startsWith(`${ADMIN_PREFIX}/`)) return await handleAdmin(req, res, p, url.search);
      if (p.startsWith(`${authBase}/`)) return await handleAuth(req, res, p.slice(authBase.length), url);
      const inCluster = CLUSTER_API.exec(p.startsWith(`${base}/`) ? p.slice(base.length) : '');
      if (inCluster) return await handleCluster(req, res, inCluster[1], inCluster[2], url.search);
      if (p === reportsBase || p.startsWith(`${reportsBase}/`)) return await handleReports(req, res, p.slice(reportsBase.length));
      if (p.startsWith(`${fwBase}/`)) return await handleFirewall(req, res, p.slice(fwBase.length), url);
      if (p.startsWith(`${base}/`)) {
        let rel;
        try {
          rel = decodeURIComponent(p.slice(base.length + 1));
        } catch {
          return json(res, 400, { error: 'bad_request' });
        }
        if (rel.includes('\0') || rel.split('/').includes('..')) return json(res, 400, { error: 'bad_request' });
        return serveStatic(deps.files, req, res, rel, nonce);
      }
      return json(res, 404, { error: 'not_found' });
    } catch (e) {
      // a token that is not accepted, or the guard could not ask the gateway whether an object is a policy
      if (e instanceof FwError) return json(res, e.status, { error: e.code, detail: bearsToken(req) ? e.detail : undefined, error_msg: /^(token|source)_/.test(e.code) ? 'this token is not accepted' : 'admin API unavailable' });
      if (e instanceof StoreUnavailableError) {
        log({ event: 'store_error', error: e.message });
        if (!res.headersSent) return json(res, 503, { error: 'store_unavailable', error_msg: 'user store unavailable' });
        return res.destroy();
      }
      log({ event: 'error', error: e.stack || String(e) });
      if (!res.headersSent) return json(res, 500, { error: 'internal' });
      res.destroy();
    }
  };
};
