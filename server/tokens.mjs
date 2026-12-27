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
// Central access: tokens a Central console uses to reach this one. A token
// carries the most Central may do here; whoever uses Central gets the lower
// of their own role and the token's. Tokens open the gateway and firewall
// endpoints only, never this console's users, settings, connections or
// tokens (app.mjs decides that by asking for a token nowhere else).
//
// Kept in the store as kind 'token', three records per token at most:
//   <id>          what it is, with a hash of its secret
//   <id>.revoked  it is revoked. Its own record, so that a change to the
//                 token written at the same moment cannot undo it
//   <id>.used     when and from where it was last used
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { BlockList, isIP } from 'node:net';

import { sourceOk } from './appsec.mjs';
import { FwError } from './firewall.mjs';
import { isRole } from './roles.mjs';

const TOKEN_RE = /^edge_([0-9a-f]{12})_([A-Za-z0-9_-]{43})$/;
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._ -]{0,39}$/;
const CACHE_MS = 5000;
const USED_EVERY_MS = 60_000;
const DAY = 86_400_000;
const MAX_DAYS = 366;
const MAX_TOKENS = 20;
const MAX_SOURCES = 20;
/** how long a revoked token stays in the list */
const KEEP_REVOKED_MS = 30 * DAY;
const RANK = { viewer: 1, editor: 2, admin: 3 };

export const lowerRole = (a, b) => (RANK[a] <= RANK[b] ? a : b);
/** Whether a request carries one of our tokens: it is then judged by that alone. */
export const bearsToken = (req) => /^Bearer edge_/i.test(req.headers.authorization || '');
const hashOf = (secret) => createHash('sha256').update(secret).digest('hex');
const plainIp = (ip) => String(ip || '').replace(/^::ffff:(?=\d+\.)/i, '');

export const fromAllowed = (ip, sources) => {
  if (!sources?.length) return true;
  const v = isIP(plainIp(ip));
  if (!v) return false;
  const list = new BlockList();
  for (const s of sources) {
    const [addr, mask] = s.split('/');
    const type = isIP(addr) === 6 ? 'ipv6' : 'ipv4';
    if (mask === undefined) list.addAddress(addr, type);
    else list.addSubnet(addr, Number(mask), type);
  }
  return list.check(plainIp(ip), v === 6 ? 'ipv6' : 'ipv4');
};

/** Reads what an administrator chose; fields that are not sent keep their value from `cur`. */
const readToken = (body, cur, now) => {
  const bad = (field) => new FwError(400, 'invalid_request', field);
  const next = { ...cur };
  if (!cur || 'name' in body) {
    const name = typeof body.name === 'string' ? body.name.trim() : '';
    if (!NAME_RE.test(name)) throw bad('name');
    next.name = name;
  }
  if (!cur || 'role' in body) {
    if (!isRole(body.role)) throw bad('role');
    next.role = body.role;
  }
  if (body.expiresAt === null) {
    // never: an administrator's explicit choice, a date left out is refused
    next.expiresAt = null;
  } else if (!cur || 'expiresAt' in body) {
    const t = typeof body.expiresAt === 'string' ? Date.parse(body.expiresAt) : NaN;
    if (!(t > now && t <= now + MAX_DAYS * DAY)) throw bad('expiresAt');
    next.expiresAt = new Date(t).toISOString();
  }
  if (!cur || 'sources' in body) {
    const s = body.sources ?? [];
    if (!Array.isArray(s) || s.length > MAX_SOURCES || !s.every(sourceOk)) throw bad('sources');
    next.sources = [...new Set(s)];
  }
  return next;
};

/** Who the person using Central is: { user, role }, null when it says nothing, or undefined when it cannot be read. */
const personOf = (req) => {
  const user = req.headers['x-central-user'];
  const role = req.headers['x-central-role'];
  if (user === undefined && role === undefined) return null;
  let name;
  try {
    name = decodeURIComponent(user);
  } catch {
    return undefined;
  }
  if (typeof user !== 'string' || !name || name.length > 80 || /[\u0000-\u001f\u007f]/.test(name) || !isRole(role)) return undefined;
  return { user: name, role };
};

/** null is a token that never expires; anything unreadable has expired. */
const expired = (expiresAt, now) => expiresAt !== null && !(Date.parse(expiresAt) > now);

export const createTokens = ({ store, now = () => Date.now(), log = () => {} }) => {
  let cache = null;
  const lastWrite = new Map();

  const load = async ({ fresh = false } = {}) => {
    if (!fresh && cache && now() - cache.at < CACHE_MS) return cache.tokens;
    const recs = new Map((await store.list('token')).map((r) => [r.username, r]));
    const tokens = new Map();
    for (const [id, r] of recs) {
      if (id.includes('.')) continue;
      tokens.set(id, { ...r, revoked: recs.get(`${id}.revoked`) || null, used: recs.get(`${id}.used`) || null });
    }
    cache = { at: now(), tokens };
    return tokens;
  };

  /**
   * The session of a request that bears a token. Throws what is wrong with
   * it; what kind of wrong is only said to someone who holds the secret.
   */
  const authenticate = async (req, ip) => {
    const m = TOKEN_RE.exec(String(req.headers.authorization).slice('Bearer '.length));
    const tk = m && (await load()).get(m[1]);
    if (!tk || !timingSafeEqual(Buffer.from(hashOf(m[2]), 'hex'), Buffer.from(tk.hash, 'hex'))) throw new FwError(401, 'token_invalid');
    if (tk.revoked) throw new FwError(401, 'token_revoked');
    if (expired(tk.expiresAt, now())) throw new FwError(401, 'token_expired');
    if (!fromAllowed(ip, tk.sources)) {
      log({ event: 'token_refused', token: tk.name, reason: 'source', ip });
      throw new FwError(403, 'source_not_allowed', plainIp(ip).slice(0, 45));
    }
    const person = personOf(req);
    if (person === undefined) throw new FwError(400, 'invalid_request', 'x-central-user');
    if (now() - (lastWrite.get(m[1]) ?? -Infinity) >= USED_EVERY_MS) {
      lastWrite.set(m[1], now());
      // only for the list: a request must not fail or wait for it
      store.put('token', { username: `${m[1]}.used`, at: new Date(now()).toISOString(), ip: plainIp(ip).slice(0, 45) }).catch(() => {});
    }
    return {
      name: person ? `${person.user} (Central: ${tk.name})` : `Central: ${tk.name}`,
      source: 'token',
      mustChangePassword: false,
      role: person ? lowerRole(person.role, tk.role) : tk.role,
      active: true,
      displayName: '',
    };
  };

  const view = (tk) => ({
    id: tk.username,
    name: tk.name,
    role: tk.role,
    expiresAt: tk.expiresAt,
    sources: tk.sources,
    createdAt: tk.createdAt,
    createdBy: tk.createdBy,
    state: tk.revoked ? 'revoked' : expired(tk.expiresAt, now()) ? 'expired' : 'active',
    revokedAt: tk.revoked?.at || null,
    lastUsedAt: tk.used?.at || null,
    lastUsedFrom: tk.used?.ip || '',
  });

  /** Removes tokens revoked long ago, so the list stays readable. */
  const tidy = async (tokens) => {
    for (const [id, tk] of tokens) {
      if (!tk.revoked || now() - Date.parse(tk.revoked.at) < KEEP_REVOKED_MS) continue;
      // the revocation goes last
      for (const k of [id, `${id}.used`, `${id}.revoked`]) await store.remove('token', k);
    }
  };

  /** Answers /ui/auth/tokens/<sub>, for administrators signed in here: the caller has checked. */
  const handle = async ({ method, sub, s, readJson, audit }) => {
    const id = sub.replace(/^\//, '');
    const tokens = await load({ fresh: true });
    if (id === '' && method === 'GET') {
      const list = [...tokens.values()].map(view);
      list.sort((a, b) => Number(a.state === 'revoked') - Number(b.state === 'revoked') || b.createdAt.localeCompare(a.createdAt));
      return { tokens: list };
    }
    if (id === '' && method === 'POST') {
      await tidy(tokens);
      const live = [...tokens.values()].filter((t) => !t.revoked);
      if (live.length >= MAX_TOKENS) throw new FwError(409, 'too_many');
      const next = readToken((await readJson()) || {}, null, now());
      if (live.some((t) => t.name.toLowerCase() === next.name.toLowerCase())) throw new FwError(409, 'exists');
      const newId = randomBytes(6).toString('hex');
      const secret = randomBytes(32).toString('base64url');
      const rec = { username: newId, ...next, hash: hashOf(secret), createdAt: new Date(now()).toISOString(), createdBy: s.name.slice(0, 120) };
      if (!(await store.put('token', rec, { ifAbsent: true }))) throw new FwError(409, 'exists');
      cache = null;
      audit({ event: 'token_created', token: next.name, role: next.role, expiresAt: next.expiresAt, sources: next.sources });
      // shown once: only its hash is kept
      return { item: view(rec), token: `edge_${newId}_${secret}` };
    }
    const tk = /^[0-9a-f]{12}$/.test(id) ? tokens.get(id) : null;
    if (!tk) throw new FwError(404, 'not_found');
    if (method === 'PATCH') {
      if (tk.revoked) throw new FwError(409, 'token_revoked');
      const { revoked: _r, used, ...rec } = tk;
      const next = readToken((await readJson()) || {}, rec, now());
      if ([...tokens.values()].some((t) => t !== tk && !t.revoked && t.name.toLowerCase() === next.name.toLowerCase())) throw new FwError(409, 'exists');
      await store.put('token', next);
      cache = null;
      audit({ event: 'token_changed', token: next.name, role: next.role, expiresAt: next.expiresAt, sources: next.sources });
      return { item: view({ ...next, used }) };
    }
    if (method === 'DELETE') {
      if (!tk.revoked) {
        const revoked = { username: `${id}.revoked`, at: new Date(now()).toISOString(), by: s.name.slice(0, 120) };
        await store.put('token', revoked);
        cache = null;
        audit({ event: 'token_revoked', token: tk.name });
        return { item: view({ ...tk, revoked }) };
      }
      return { item: view(tk) };
    }
    throw new FwError(405, 'method_not_allowed');
  };

  return { authenticate, handle };
};
