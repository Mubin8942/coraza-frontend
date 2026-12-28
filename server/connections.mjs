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
// Where this console finds its cluster: the gateway's Admin API, the event
// store, the Coraza engines and the AI Shield engines. Administrators enter
// them in the Admin Area; they are kept with the users (kind 'meta', key
// 'connections'), the key and the password encrypted, so every pod uses the
// same ones.
//
// Values set in the environment (the Helm chart's) are copied in when a
// connection has never been saved, and followed until an administrator
// changes that connection here. After that the environment no longer counts.
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';

import { FwError, request } from './firewall.mjs';
import { isUrl } from './settings.mjs';

export const CONNECTIONS_KEY = 'connections';
export const CONNECTION_KINDS = ['gateway', 'events', 'engine', 'appsec'];
// the gateway cannot be removed: without it there is nothing to manage
const REMOVABLE = new Set(['events', 'engine', 'appsec']);
/** the field of a connection that is stored encrypted and never sent to a browser */
const SECRET = { gateway: 'key', events: 'password' };
const REFRESH_MS = 5000;
const TEST_TIMEOUT_MS = 5000;
const MAX_HOSTS = 50;

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const origin = (url) => {
  try {
    return new URL(url).origin;
  } catch {
    return '';
  }
};

// ---------- encryption ----------
/** AES-256-GCM; the connection's name is authenticated, so a value cannot be moved to another field. */
export const createVault = (secret) => {
  const key = Buffer.from(hkdfSync('sha256', secret, 'coraza-console', 'connections-v1', 32));
  return {
    seal: (text, name) => {
      const iv = randomBytes(12);
      const c = createCipheriv('aes-256-gcm', key, iv);
      c.setAAD(Buffer.from(name));
      const body = Buffer.concat([c.update(text, 'utf8'), c.final()]);
      return `v1.${Buffer.concat([iv, c.getAuthTag(), body]).toString('base64url')}`;
    },
    /** The text, or null when it was sealed with another key or changed. */
    open: (sealed, name) => {
      try {
        const [v, data] = String(sealed).split('.');
        const b = Buffer.from(data, 'base64url');
        if (v !== 'v1' || b.length < 28) return null;
        const d = createDecipheriv('aes-256-gcm', key, b.subarray(0, 12));
        d.setAAD(Buffer.from(name));
        d.setAuthTag(b.subarray(12, 28));
        return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8');
      } catch {
        return null;
      }
    },
  };
};

// ---------- checking what an administrator typed ----------
export const text = (v, max) => (typeof v === 'string' && v.length <= max && !/[\u0000-\u001f\u007f]/.test(v) ? v.trim() : null);

/** A certificate authority as PEM, '' for none, null when it is not one. */
export const readCa = (v) => {
  const ca = typeof (v ?? '') === 'string' ? (v ?? '').trim() : null;
  return ca === null || ca.length > 32 * 1024 || (ca && !/^-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----$/.test(ca)) ? null : ca;
};

/** Returns { value } or { error: field }. A secret that is not sent is left out. */
export const readConnection = (kind, body) => {
  if (!isObject(body)) return { error: 'url' };
  const url = text(body.url, 256)?.replace(/\/+$/, '');
  if (!url || !isUrl(url)) return { error: 'url' };
  const value = { url };
  if (kind === 'gateway' && body.key !== undefined && body.key !== '') {
    const key = text(body.key, 512);
    // it is sent as a header
    if (!key || !/^[\x21-\x7e]+$/.test(key)) return { error: 'key' };
    value.key = key;
  }
  if (kind === 'events') {
    const user = text(body.user ?? '', 128);
    if (user === null || user.includes(':')) return { error: 'user' };
    value.user = user;
    if (body.password !== undefined && body.password !== '') {
      if (typeof body.password !== 'string' || body.password.length > 512) return { error: 'password' };
      value.password = body.password;
    }
    if (body.verify !== undefined && typeof body.verify !== 'boolean') return { error: 'verify' };
    value.verify = body.verify !== false;
    const ca = readCa(body.ca);
    if (ca === null) return { error: 'ca' };
    value.ca = ca;
  }
  return { value };
};

/** Addresses no connection may point at: link-local ones, where clouds keep their credentials. */
export const isForbiddenAddress = (address) => {
  const a = String(address).toLowerCase().replace(/^\[|\]$/g, '');
  const v4 = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(a)?.[1] || a;
  if (isIP(v4) === 4) return v4.startsWith('169.254.') || v4 === '0.0.0.0';
  // ::ffff:a9fe:xxxx is 169.254.x.x written in hexadecimal
  return /^fe[89ab]/.test(a) || a.startsWith('::ffff:a9fe:') || a === '::' || a === 'fd00:ec2::254';
};

// ---------- testing ----------
export const errorCode = (e) => {
  const c = e?.code || '';
  if (['ENOTFOUND', 'EAI_AGAIN', 'ENODATA'].includes(c)) return 'dns';
  if (c === 'ECONNREFUSED') return 'refused';
  if (e?.message === 'timeout' || e?.name === 'TimeoutError' || e?.cause?.name === 'TimeoutError' || ['ETIMEDOUT', 'EHOSTUNREACH', 'ENETUNREACH'].includes(c)) return 'timeout';
  if (/CERT|TLS|SSL|SIGNATURE|ALTNAME/i.test(c) || c === 'EPROTO') return 'tls';
  return 'failed';
};
const str = (v, n = 60) => (typeof v === 'string' ? v.slice(0, n) : '');

/** Tries a connection. Always resolves: { ok, ms, error?, ...what was found }. Never holds what was answered as such. */
export const testConnection = async (kind, c, { resolveHosts, now = () => Date.now() }) => {
  const started = now();
  const done = (r) => ({ ...r, ms: Math.max(0, now() - started) });
  const u = new URL(c.url);
  let hosts;
  try {
    const name = u.hostname.replace(/^\[|\]$/g, '');
    hosts = isIP(name) ? [name] : await resolveHosts(name);
  } catch (e) {
    return done({ ok: false, error: errorCode(e) });
  }
  if (!hosts.length) return done({ ok: false, error: 'dns' });
  if (hosts.some(isForbiddenAddress)) return done({ ok: false, error: 'forbidden_address' });

  try {
    if (kind === 'gateway') {
      const r = await request(`${c.url}/apisix/admin/routes?page=1&page_size=10`, { headers: { 'x-api-key': c.key || '' }, timeoutMs: TEST_TIMEOUT_MS });
      if (r.status === 401 || r.status === 403) return done({ ok: false, error: 'bad_key' });
      if (r.status !== 200) return done({ ok: false, error: 'http', status: r.status });
      if (!isObject(r.data) || !('total' in r.data)) return done({ ok: false, error: 'wrong_service' });
      return done({ ok: true, routes: Number(r.data.total) || 0 });
    }
    if (kind === 'events') {
      const r = await request(`${c.url}/`, {
        headers: c.user ? { authorization: `Basic ${Buffer.from(`${c.user}:${c.password || ''}`).toString('base64')}` } : {},
        timeoutMs: TEST_TIMEOUT_MS,
        tls: { ca: c.ca || undefined, rejectUnauthorized: c.verify !== false },
      });
      if (r.status === 401 || r.status === 403) return done({ ok: false, error: 'bad_login' });
      if (r.status !== 200) return done({ ok: false, error: 'http', status: r.status });
      if (!isObject(r.data?.version)) return done({ ok: false, error: 'wrong_service' });
      return done({ ok: true, version: str(r.data.version.number, 20) });
    }
  } catch (e) {
    return done({ ok: false, error: errorCode(e) });
  }

  // engines: one name, an address per engine
  const list = await Promise.all(
    hosts.slice(0, MAX_HOSTS).map(async (address) => {
      try {
        const r = await request(`${u.protocol}//${isIP(address) === 6 ? `[${address}]` : address}:${u.port || (u.protocol === 'https:' ? 443 : 80)}/status`, { timeoutMs: TEST_TIMEOUT_MS });
        if (r.status !== 200) return { address, error: 'http', status: r.status };
        // the two engines answer alike: only AI Shield has an agent
        if (!isObject(r.data) || (kind === 'appsec') !== isObject(r.data.agent)) return { address, error: 'wrong_service' };
        return { address, ready: !!r.data.ready, data: r.data };
      } catch (e) {
        return { address, error: errorCode(e) };
      }
    })
  );
  const answered = list.filter((e) => e.data);
  if (!answered.length) return done({ ok: false, error: list[0].error, ...(list[0].status ? { status: list[0].status } : {}) });
  const d = answered[0].data;
  return done({
    ok: true,
    engines: list.length,
    ready: answered.filter((e) => e.ready).length,
    addresses: list.map((e) => e.address),
    version: str(kind === 'engine' ? d.coraza : d.version),
    ...(kind === 'engine' ? { crs: (Array.isArray(d.crs) ? d.crs : []).filter((x) => typeof x === 'string').slice(0, 20).map((x) => x.slice(0, 20)) } : {}),
  });
};

// ---------- the connections of this console ----------
/** The environment's values, as connections. */
export const fromEnv = ({ adminUrl, adminKey, firewall = {} }) => {
  const os = firewall.opensearch;
  const trim = (u) => u.replace(/\/+$/, '');
  return {
    ...(adminUrl ? { gateway: { url: trim(adminUrl), key: adminKey || '' } } : {}),
    ...(os?.url ? { events: { url: trim(os.url), user: os.user || '', password: os.password || '', verify: !os.insecure, ca: os.ca || '' } } : {}),
    ...(firewall.engineUrl ? { engine: { url: trim(firewall.engineUrl) } } : {}),
    ...(firewall.appsecUrl ? { appsec: { url: trim(firewall.appsecUrl) } } : {}),
  };
};

/**
 * cfg: the server's configuration. adminUrl, adminKey and firewall are read
 *      from it as the environment's values, then kept up to date in place:
 *      every other module reads them at the time of each request.
 * secret: what the encryption key is derived from; empty when nothing lasting
 *      is configured, and then nothing is saved.
 */
export const createConnections = (cfg, { store, secret, log = () => {}, now = () => Date.now(), resolveHosts } = {}) => {
  cfg.firewall ||= {};
  const env = fromEnv(cfg);
  const vault = secret ? createVault(secret) : null;
  const hostsOf = resolveHosts || (async (host) => (await lookup(host, { all: true })).map((a) => a.address));
  /** what is in use, secrets in the clear: { gateway, events, engine, appsec } */
  let live = {};
  let doc = null;
  let warned = '';

  const seal = (kind, c) => {
    const f = SECRET[kind];
    if (!f || !c[f]) return c;
    return { ...c, [f]: vault.seal(c[f], `${kind}.${f}`) };
  };
  const unseal = (kind, c) => {
    const f = SECRET[kind];
    if (!f || !c[f]) return c;
    const clear = vault ? vault.open(c[f], `${kind}.${f}`) : null;
    if (clear !== null) return { ...c, [f]: clear };
    // the encryption key changed: the environment may still hold the secret
    const e = env[kind];
    if (e && e.url === c.url && (kind !== 'events' || e.user === c.user)) return { ...c, [f]: e[f] };
    return { ...c, [f]: '', unreadable: true };
  };

  const apply = (next) => {
    live = next;
    const { gateway, events, engine, appsec } = next;
    cfg.adminUrl = gateway?.url || '';
    cfg.adminKey = gateway?.key || '';
    cfg.firewall.engineUrl = engine?.url || '';
    cfg.firewall.appsecUrl = appsec?.url || '';
    cfg.firewall.opensearch = events ? { url: events.url, user: events.user, password: events.password || '', ca: events.ca || '', insecure: events.verify === false } : null;
  };

  /** Reads the store and puts what it says into use. */
  const refresh = async () => {
    if (!vault) return apply(env);
    doc = await store.get('meta', CONNECTIONS_KEY);
    const next = {};
    for (const kind of CONNECTION_KINDS) {
      const saved = doc?.items?.[kind];
      // null: removed by an administrator; missing: never saved
      if (saved) next[kind] = unseal(kind, saved);
      else if (saved === undefined && env[kind]) next[kind] = env[kind];
    }
    const unreadable = CONNECTION_KINDS.filter((k) => next[k]?.unreadable).join(', ');
    if (unreadable && unreadable !== warned) log({ event: 'warning', msg: `the saved secret of these connections cannot be read, the encryption key has changed: ${unreadable}; enter it again in the Admin Area` });
    warned = unreadable;
    apply(next);
  };

  /** Copies the environment's values in: those never saved, and those no administrator has changed. */
  const importEnv = async () => {
    if (!vault) return;
    const cur = await store.get('meta', CONNECTIONS_KEY);
    const items = { ...cur?.items };
    const same = (kind, a, b) => ['url', 'user', 'verify', 'ca', SECRET[kind]].every((f) => !f || (a[f] ?? '') === (b[f] ?? ''));
    const changed = CONNECTION_KINDS.filter((kind) => {
      const saved = items[kind];
      if (!env[kind] || saved === null || (saved && !saved.imported)) return false;
      const clear = saved && SECRET[kind] && saved[SECRET[kind]] ? { ...saved, [SECRET[kind]]: vault.open(saved[SECRET[kind]], `${kind}.${SECRET[kind]}`) } : saved;
      return !clear || !same(kind, clear, env[kind]);
    });
    if (!changed.length) return;
    const at = new Date(now()).toISOString();
    for (const kind of changed) items[kind] = { ...seal(kind, env[kind]), imported: true, at };
    const rec = { username: CONNECTIONS_KEY, cluster: { name: '', environment: '' }, ...cur, revision: (cur?.revision || 0) + 1, items };
    // two pods starting together: the first one's copy stands, both hold the same values
    await store.put('meta', rec, { ifAbsent: !cur });
    log({ event: 'connections_imported', connections: changed });
  };

  let timer = null;
  const start = async () => {
    await importEnv();
    await refresh();
    timer = setInterval(() => refresh().catch((e) => log({ event: 'store_error', error: e.message })), REFRESH_MS);
    timer.unref();
  };
  const stop = () => clearInterval(timer);

  // ---------- what the Admin Area sees and does ----------
  const view = () => {
    const items = {};
    for (const kind of CONNECTION_KINDS) {
      const c = live[kind];
      if (!c) continue;
      const meta = doc?.items?.[kind];
      items[kind] = {
        url: c.url,
        ...(kind === 'gateway' ? { hasSecret: !!c.key } : {}),
        ...(kind === 'events' ? { hasSecret: !!c.password, user: c.user || '', verify: c.verify !== false, ca: c.ca || '' } : {}),
        ...(c.unreadable ? { unreadable: true } : {}),
        imported: !meta || !!meta.imported,
        by: meta?.by || '',
        at: meta?.at || null,
      };
    }
    return { items, cluster: { name: doc?.cluster?.name || '', environment: doc?.cluster?.environment || '' }, revision: doc?.revision || 0, canSave: !!vault };
  };

  /**
   * What a request asks for, with the saved secret filled in when it leaves it
   * out. Only for the same address and user: otherwise a new address could be
   * used to have the saved secret sent somewhere else.
   */
  const complete = (kind, body) => {
    const { value, error } = readConnection(kind, body);
    if (error) throw new FwError(400, 'invalid_request', error);
    const f = SECRET[kind];
    if (!f || value[f]) return value;
    const cur = live[kind];
    if (!cur?.[f]) {
      if (kind === 'gateway' || value.user) throw new FwError(400, 'secret_required', f);
      return value;
    }
    if (kind === 'events' && !value.user) return value;
    const relaxed = kind === 'events' && cur.verify !== false && !value.verify;
    if (origin(cur.url) !== origin(value.url) || (cur.user || '') !== (value.user || '') || relaxed) throw new FwError(400, 'secret_required', f);
    return { ...value, [f]: cur[f] };
  };

  const test = (kind, c) => testConnection(kind, c, { resolveHosts: hostsOf, now });

  const write = async (s, revision, change) => {
    if (!vault) throw new FwError(409, 'no_encryption_key');
    const cur = await store.get('meta', CONNECTIONS_KEY);
    if ((cur?.revision || 0) !== revision) throw new FwError(409, 'changed');
    const base = { username: CONNECTIONS_KEY, cluster: { name: '', environment: '' }, items: {}, ...cur };
    await store.put('meta', { ...base, ...change(base, { by: s.name.slice(0, 120), at: new Date(now()).toISOString() }), revision: revision + 1 });
    await refresh();
    return view();
  };

  /** Answers /ui/auth/connections/<sub>, for administrators only: the caller has checked. */
  const handle = async ({ method, sub, s, readJson, audit }) => {
    const path = sub.replace(/^\//, '');
    if (path === '' && method === 'GET') {
      await refresh();
      return view();
    }
    if (path === 'status' && method === 'GET') {
      const list = await Promise.all(CONNECTION_KINDS.filter((k) => live[k]).map(async (k) => [k, await test(k, live[k])]));
      return { status: Object.fromEntries(list) };
    }
    if (method === 'GET') throw new FwError(404, 'not_found');
    const body = (await readJson(64 * 1024)) || {};
    if (path === 'test' && method === 'POST') {
      if (!CONNECTION_KINDS.includes(body.kind)) throw new FwError(400, 'invalid_request', 'kind');
      const c = complete(body.kind, body);
      const result = await test(body.kind, c);
      audit({ event: 'connection_tested', connection: body.kind, url: c.url, ok: result.ok, error: result.error });
      return result;
    }
    if (!Number.isInteger(body.revision)) throw new FwError(400, 'invalid_request', 'revision');
    if (path === 'cluster' && method === 'PUT') {
      const name = text(body.name ?? '', 64);
      const environment = text(body.environment ?? '', 64);
      if (name === null || (name && !/^[A-Za-z0-9][A-Za-z0-9._ -]*$/.test(name))) throw new FwError(400, 'invalid_request', 'name');
      if (environment === null) throw new FwError(400, 'invalid_request', 'environment');
      const r = await write(s, body.revision, () => ({ cluster: { name, environment } }));
      audit({ event: 'cluster_named', name, environment });
      return r;
    }
    if (!CONNECTION_KINDS.includes(path)) throw new FwError(404, 'not_found');
    if (method === 'PUT') {
      const c = complete(path, body);
      // never save what does not work: a wrong gateway address would leave the console with nothing to show
      const result = await test(path, c);
      if (!result.ok) throw new FwError(422, 'test_failed', result);
      const r = await write(s, body.revision, (base, stamp) => ({ items: { ...base.items, [path]: { ...seal(path, c), ...stamp } } }));
      audit({ event: 'connection_saved', connection: path, url: c.url });
      return { ...r, test: result };
    }
    if (method === 'DELETE') {
      if (!REMOVABLE.has(path)) throw new FwError(400, 'invalid_request', 'kind');
      const r = await write(s, body.revision, (base) => ({ items: { ...base.items, [path]: null } }));
      audit({ event: 'connection_removed', connection: path });
      return r;
    }
    throw new FwError(405, 'method_not_allowed');
  };

  /** Whether this console is connected to anything, as the store says now. */
  const inUse = async () => {
    await refresh();
    return Object.keys(live).length > 0;
  };

  return { start, stop, refresh, importEnv, handle, view, inUse };
};
