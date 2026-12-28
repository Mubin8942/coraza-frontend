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
// The clusters of a Central console. Central has no gateway, etcd of a
// cluster or event store of its own: it reaches each cluster only through
// that cluster's Edge console, over HTTPS, with a token created there
// (tokens.mjs). An administrator adds them in the Admin Area.
//
// Kept in the store as kind 'cluster', two records per cluster:
//   <id>       its name, address, certificate authority and the token, encrypted
//   <id>.seen  what its Edge last said, and when: shown while it cannot be reached
import { createHash, randomBytes } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';

import { createVault, errorCode, isForbiddenAddress, readCa, text } from './connections.mjs';
import { FwError, request } from './firewall.mjs';
import { isRole, lowerRole } from './roles.mjs';
import { isUrl } from './settings.mjs';

const TOKEN_RE = /^edge_[0-9a-f]{12}_[A-Za-z0-9_-]{43}$/;
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$/;
const ID_RE = /^[0-9a-f]{12}$/;
const MAX_CLUSTERS = 50;
const TIMEOUT_MS = 8000;
const MAX_ANSWER = 64 * 1024;
const STATUS_MS = 5000;
const CACHE_MS = 5000;
const SEEN_EVERY_MS = 60_000;
/** what an Edge says about a token it does not accept (tokens.mjs) */
const TOKEN_ERRORS = ['token_invalid', 'token_revoked', 'token_expired', 'source_not_allowed'];

const str = (v, n) => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, n) : '');

/** https://host, https://host/ and https://host/ui/ all mean https://host/ui; '' when it is not an https address. */
export const edgeUrl = (v) => {
  const t = text(v, 256);
  if (!t || !isUrl(t)) return '';
  const u = new URL(t);
  // the token is sent there
  if (u.protocol !== 'https:') return '';
  const path = u.pathname.replace(/\/+$/, '');
  return `${u.origin}${path || '/ui'}`;
};

/** What an Edge said about itself, cut to what Central shows; null when that is no Edge. */
const readEdge = (d) => {
  if (d?.mode !== 'edge' || !isRole(d.role)) return null;
  const exp = d.token?.expiresAt;
  return {
    version: str(d.version, 40),
    cluster: { name: str(d.cluster?.name, 64), environment: str(d.cluster?.environment, 64) },
    appsec: d.appsec === true,
    /** where its gateway answers clients: the route Test panel sends there */
    gatewayUrl: typeof d.gatewayUrl === 'string' && d.gatewayUrl.length <= 256 && isUrl(d.gatewayUrl) ? d.gatewayUrl : '',
    role: d.role,
    // null: never; undefined: an Edge that does not say
    expiresAt: exp === null ? null : Number.isNaN(Date.parse(exp)) ? undefined : new Date(exp).toISOString(),
  };
};

/**
 * secret: what the encryption key is derived from; empty when nothing lasting
 * is configured, and then no cluster can be added.
 */
export const createClusters = ({ store, secret, now = () => Date.now(), log = () => {}, resolveHosts, send = request }) => {
  const vault = secret ? createVault(secret) : null;
  const hostsOf = resolveHosts || (async (host) => (await lookup(host, { all: true })).map((a) => a.address));
  const field = (id) => `cluster.${id}.token`;
  const lastSeen = new Map();
  /** answers of the last seconds, by cluster and what it was asked with */
  const probes = new Map();

  const load = async () => {
    const recs = new Map((await store.list('cluster')).map((r) => [r.username, r]));
    return [...recs.values()]
      .filter((r) => ID_RE.test(r.username))
      .map((r) => ({ ...r, seen: recs.get(`${r.username}.seen`) || null }))
      .sort((a, b) => a.name.localeCompare(b.name));
  };
  const count = async () => (await load()).length;
  /** one cluster as pages use it, for every request they make: { url, token, ca }, or null */
  const opened = new Map();
  const open = async (id) => {
    if (!ID_RE.test(id)) return null;
    const hit = opened.get(id);
    if (hit && now() - hit.at < CACHE_MS) return hit.value;
    const c = await store.get('cluster', id);
    const token = c && tokenOf(c);
    const value = c ? { name: c.name, url: c.url, ca: c.ca, token } : null;
    // names that are not in the store are not remembered: anyone could fill this
    if (value) opened.set(id, { at: now(), value });
    else opened.delete(id);
    return value;
  };
  const tokenOf = (c) => (vault ? vault.open(c.token, field(c.username)) : null);

  /** Asks an Edge who it is. Always resolves: { ok, ms, edge } or { ok: false, ms, error, detail?, status? }. */
  const probe = async ({ url, token, ca }) => {
    const started = now();
    const done = (r) => ({ ...r, ms: Math.max(0, now() - started) });
    try {
      const name = new URL(url).hostname.replace(/^\[|\]$/g, '');
      const hosts = isIP(name) ? [name] : await hostsOf(name);
      if (!hosts.length) return done({ ok: false, error: 'dns' });
      if (hosts.some(isForbiddenAddress)) return done({ ok: false, error: 'forbidden_address' });
      const r = await send(`${url}/auth/edge`, {
        headers: { authorization: `Bearer ${token}`, accept: 'application/json' },
        timeoutMs: TIMEOUT_MS,
        signal: AbortSignal.timeout(TIMEOUT_MS),
        maxBytes: MAX_ANSWER,
        tls: { ca: ca || undefined, rejectUnauthorized: true },
      });
      if (r.status === 200) {
        const edge = readEdge(r.data);
        return done(edge ? { ok: true, edge } : { ok: false, error: 'not_edge' });
      }
      const code = r.data?.error;
      if (TOKEN_ERRORS.includes(code)) return done({ ok: false, error: code, ...(code === 'source_not_allowed' && isIP(str(r.data.detail, 45)) ? { detail: r.data.detail } : {}) });
      if (r.status === 404) return done({ ok: false, error: 'not_edge' });
      return done({ ok: false, error: 'http', status: r.status });
    } catch (e) {
      return done({ ok: false, error: errorCode(e) });
    }
  };

  /** The state of one saved cluster; asked at most every few seconds, however many people look. */
  const check = (c) => {
    const key = createHash('sha256').update(`${c.username}\n${c.revision}\n${c.url}\n${c.token}`).digest('hex');
    const hit = probes.get(c.username);
    if (hit && hit.key === key && now() - hit.at < STATUS_MS) return hit.result;
    const token = tokenOf(c);
    const result = token === null ? Promise.resolve({ ok: false, ms: 0, error: 'unreadable' }) : probe({ url: c.url, token, ca: c.ca });
    probes.set(c.username, { key, at: now(), result });
    result.then((r) => {
      if (!r.ok || now() - (lastSeen.get(c.username) ?? -Infinity) < SEEN_EVERY_MS) return;
      lastSeen.set(c.username, now());
      // only for the list: nothing waits for it
      return store.put('cluster', { username: `${c.username}.seen`, at: new Date(now()).toISOString(), edge: r.edge });
    }).catch(() => {});
    return result;
  };

  /** What someone signed in to Central sees: an administrator everything but the token, others what they can use. */
  const view = (c, s) => {
    const admin = s.role === 'admin';
    const e = c.seen?.edge;
    return {
      id: c.username,
      name: c.name,
      environment: e?.cluster?.environment || '',
      version: e?.version || '',
      appsec: !!e?.appsec,
      gatewayUrl: e?.gatewayUrl || '',
      /** what this person may do there: the lower of their role and the token's */
      role: e ? lowerRole(s.role, e.role) : null,
      seenAt: c.seen?.at || null,
      ...(admin ? { url: c.url, ca: c.ca || '', tokenRole: e?.role || null, tokenExpiresAt: e?.expiresAt, revision: c.revision, by: c.by, at: c.at } : {}),
    };
  };

  /** Reads what an administrator typed; the saved token is reused only for the address it was saved for. */
  const read = (body, cur, { named }) => {
    const bad = (f) => new FwError(400, 'invalid_request', f);
    const url = edgeUrl(body.url);
    if (!url) throw bad('url');
    const ca = readCa(body.ca);
    if (ca === null) throw bad('ca');
    const name = typeof body.name === 'string' ? body.name.trim() : '';
    if (named && !NAME_RE.test(name)) throw bad('name');
    let token = text(body.token ?? '', 128);
    if (token) {
      if (!TOKEN_RE.test(token)) throw bad('token');
    } else {
      token = cur && cur.url === url ? tokenOf(cur) : null;
      if (!token) throw new FwError(400, 'secret_required', 'token');
    }
    return { name, url, ca, token };
  };

  /** Answers /ui/auth/clusters/<sub>. Reading is for everyone with a role, the rest for administrators: the caller has checked. */
  const handle = async ({ method, sub, s, readJson, audit }) => {
    const path = sub.replace(/^\//, '');
    const list = await load();
    if (method === 'GET' && path === '') return { clusters: list.map((c) => view(c, s)), canSave: !!vault };
    if (method === 'GET' && path === 'status') {
      const status = await Promise.all(
        list.map(async (c) => {
          const r = await check(c);
          const { edge, detail, ...rest } = r;
          return [c.username, { ...rest, ...(detail && s.role === 'admin' ? { detail } : {}), ...(edge ? { role: lowerRole(s.role, edge.role), version: edge.version, environment: edge.cluster.environment, appsec: edge.appsec, gatewayUrl: edge.gatewayUrl, ...(s.role === 'admin' ? { tokenRole: edge.role, tokenExpiresAt: edge.expiresAt } : {}) } : {}) }];
        })
      );
      return { status: Object.fromEntries(status) };
    }
    if (method === 'GET') throw new FwError(404, 'not_found');
    if (!vault) throw new FwError(409, 'no_encryption_key');
    const body = (await readJson(64 * 1024)) || {};

    if (path === 'test' && method === 'POST') {
      const c = read(body, list.find((x) => x.username === body.id), { named: false });
      const r = await probe(c);
      audit({ event: 'cluster_tested', url: c.url, ok: r.ok, error: r.error });
      return r;
    }

    const cur = path === '' ? null : list.find((c) => c.username === path);
    if (path !== '' && !cur) throw new FwError(404, 'not_found');
    if ((path === '' && method === 'POST') || (cur && method === 'PUT')) {
      if (!cur && list.length >= MAX_CLUSTERS) throw new FwError(409, 'too_many');
      if (cur && body.revision !== cur.revision) throw new FwError(409, 'changed');
      const c = read(body, cur, { named: true });
      const others = list.filter((x) => x !== cur);
      if (others.some((x) => x.name.toLowerCase() === c.name.toLowerCase())) throw new FwError(409, 'exists', 'name');
      if (others.some((x) => x.url === c.url)) throw new FwError(409, 'exists', 'url');
      // never save what does not work
      const r = await probe(c);
      if (!r.ok) throw new FwError(422, 'test_failed', r);
      const id = cur?.username || randomBytes(6).toString('hex');
      const at = new Date(now()).toISOString();
      const rec = { username: id, name: c.name, url: c.url, ca: c.ca, token: vault.seal(c.token, field(id)), revision: (cur?.revision || 0) + 1, by: s.name.slice(0, 120), at };
      const seen = { username: `${id}.seen`, at, edge: r.edge };
      if (!(await store.put('cluster', rec, { ifAbsent: !cur })) && !cur) throw new FwError(409, 'changed');
      await store.put('cluster', seen);
      lastSeen.set(id, now());
      opened.delete(id);
      audit({ event: cur ? 'cluster_changed' : 'cluster_added', cluster: c.name, url: c.url, role: r.edge.role });
      return { cluster: view({ ...rec, seen }, s), test: r };
    }
    if (cur && method === 'DELETE') {
      await store.remove('cluster', cur.username);
      await store.remove('cluster', `${cur.username}.seen`);
      probes.delete(cur.username);
      opened.delete(cur.username);
      audit({ event: 'cluster_removed', cluster: cur.name, url: cur.url });
      return { removed: cur.username };
    }
    throw new FwError(405, 'method_not_allowed');
  };

  return { handle, count, open };
};
