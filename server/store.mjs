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
// User directory: local accounts and Microsoft (Entra ID) accounts.
//   local: { username, source:'local', hash, mustChange, version, role, active, ... }
//   azure: { username, source:'azure', role, active, displayName, ... }
// `username` of a Microsoft account is its lower-cased sign-in name.
//  - EtcdStore: the gateway's own etcd (v3 JSON API), shared by every pod
//  - FileStore: a JSON file, for single-instance or local development
//  - MemoryStore: tests
// getUser/putUser keep working for local accounts (kind 'local').
// Kind 'meta' holds console settings ({ username: 'general', ... }), kind
// 'token' the tokens of Central consoles (tokens.mjs), kind 'cluster' the
// clusters of a Central console (clusters.mjs).
import { readFile, rename, writeFile } from 'node:fs/promises';

import { hashPassword } from './password.mjs';
import { withAccess } from './roles.mjs';

export const USERNAME_RE = /^[A-Za-z0-9._@-]{1,64}$/;
const RESERVED = new Set(['__proto__', 'constructor', 'prototype']);
export const isValidUsername = (u) =>
  typeof u === 'string' && USERNAME_RE.test(u) && !RESERVED.has(u);
// Microsoft sign-in names can hold more than local usernames (guest
// accounts look like "jane_x.com#EXT#@tenant.onmicrosoft.com").
 
const AZURE_ID_RE = /^[^\u0000-\u0020\u007f/\\]{1,128}$/;
export const isValidAzureId = (u) => typeof u === 'string' && AZURE_ID_RE.test(u) && !RESERVED.has(u);
export const KINDS = Object.freeze(['local', 'azure']);
export const isValidId = (kind, id) =>
  kind === 'local' ? isValidUsername(id) : kind === 'azure' ? isValidAzureId(id) : false;

export const BOOTSTRAP_USER = 'admin';
export const BOOTSTRAP_PASSWORD = 'admin';

export class StoreUnavailableError extends Error {}

const kindOf = (rec) => (rec.source === 'azure' ? 'azure' : 'local');

// Base: getUser/putUser for local accounts on top of get/put/list/remove.
class UserStore {
  async getUser(username) {
    return this.get('local', username);
  }
  async putUser(rec, opts) {
    return this.put('local', { source: 'local', ...rec }, opts);
  }
  /** Every user of both kinds, with role/active filled in. */
  async listAll() {
    const [local, azure] = await Promise.all(KINDS.map((k) => this.list(k)));
    return [...local, ...azure].map(withAccess);
  }
}

export class MemoryStore extends UserStore {
  #users = { local: new Map(), azure: new Map(), meta: new Map(), token: new Map(), cluster: new Map() };
  async get(kind, id) {
    const u = this.#users[kind].get(id);
    return u ? structuredClone(u) : null;
  }
  async put(kind, rec, { ifAbsent = false } = {}) {
    if (ifAbsent && this.#users[kind].has(rec.username)) return false;
    this.#users[kind].set(rec.username, structuredClone(rec));
    return true;
  }
  async list(kind) {
    return [...this.#users[kind].values()].map((u) => structuredClone(u));
  }
  async remove(kind, id) {
    return this.#users[kind].delete(id);
  }
}

// File layout: { "_format": 2, "local": { name: rec }, "azure": { id: rec }, "meta": { key: rec }, "token": { key: rec }, "cluster": { key: rec } }.
// A file from before Microsoft accounts were stored (a flat map of local
// accounts) is read as-is and rewritten in the new layout on the next write.
export class FileStore extends UserStore {
  #file;
  #lock = Promise.resolve();
  constructor(file) {
    super();
    this.#file = file;
  }
  async #read() {
    let all;
    try {
      all = JSON.parse(await readFile(this.#file, 'utf8'));
    } catch (e) {
      if (e.code === 'ENOENT') return { local: {}, azure: {}, meta: {}, token: {}, cluster: {} };
      throw new StoreUnavailableError(`cannot read user file: ${e.message}`);
    }
    if (all && all._format === 2) return { local: all.local || {}, azure: all.azure || {}, meta: all.meta || {}, token: all.token || {}, cluster: all.cluster || {} };
    return { local: all || {}, azure: {}, meta: {}, token: {}, cluster: {} };
  }
  #write(fn) {
    const run = this.#lock.then(async () => {
      const all = await this.#read();
      const result = fn(all);
      if (result === false) return false;
      const tmp = `${this.#file}.${process.pid}.tmp`;
      await writeFile(tmp, JSON.stringify({ _format: 2, ...all }, null, 2), { mode: 0o600 });
      await rename(tmp, this.#file);
      return result ?? true;
    });
    this.#lock = run.catch(() => {});
    return run;
  }
  async get(kind, id) {
    const all = (await this.#read())[kind];
    return Object.hasOwn(all, id) ? all[id] : null;
  }
  put(kind, rec, { ifAbsent = false } = {}) {
    return this.#write((all) => {
      if (ifAbsent && Object.hasOwn(all[kind], rec.username)) return false;
      all[kind][rec.username] = rec;
      return true;
    });
  }
  async list(kind) {
    return Object.values((await this.#read())[kind]);
  }
  remove(kind, id) {
    return this.#write((all) => {
      if (!Object.hasOwn(all[kind], id)) return false;
      delete all[kind][id];
      return true;
    });
  }
}

const b64 = (s) => Buffer.from(s).toString('base64');
// etcd range_end for "every key with this prefix": the prefix with its last byte + 1
const prefixEnd = (p) => {
  const b = Buffer.from(p);
  b[b.length - 1] += 1;
  return b.toString('base64');
};

export class EtcdStore extends UserStore {
  #base;
  #prefix;
  #fetch;
  constructor(baseUrl, { prefix = '/coraza-console', fetchImpl = fetch } = {}) {
    super();
    this.#base = baseUrl.replace(/\/+$/, '');
    this.#prefix = prefix.replace(/\/+$/, '');
    this.#fetch = fetchImpl;
  }
  // local accounts stay where they always were
  #dir(kind) {
    const dir = { azure: 'azure_users', meta: 'meta', token: 'tokens', cluster: 'clusters' }[kind] || 'users';
    return `${this.#prefix}/${dir}/`;
  }
  #key(kind, id) {
    return this.#dir(kind) + (kind === 'azure' ? encodeURIComponent(id) : id);
  }
  async #call(path, body) {
    let res;
    try {
      res = await this.#fetch(`${this.#base}${path}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(5000),
      });
    } catch (e) {
      throw new StoreUnavailableError(`etcd unreachable: ${e.message}`);
    }
    if (!res.ok) throw new StoreUnavailableError(`etcd ${path} returned ${res.status}`);
    return res.json();
  }
  #parse(kv) {
    try {
      return JSON.parse(Buffer.from(kv.value, 'base64').toString('utf8'));
    } catch {
      throw new StoreUnavailableError('corrupt user record in etcd');
    }
  }
  async get(kind, id) {
    const r = await this.#call('/v3/kv/range', { key: b64(this.#key(kind, id)) });
    const kv = r.kvs?.[0];
    return kv?.value ? this.#parse(kv) : null;
  }
  async put(kind, rec, { ifAbsent = false } = {}) {
    const key = b64(this.#key(kind, rec.username));
    const value = b64(JSON.stringify(rec));
    if (!ifAbsent) {
      await this.#call('/v3/kv/put', { key, value });
      return true;
    }
    // create only if the key has never been written (no race between pods)
    const r = await this.#call('/v3/kv/txn', {
      compare: [{ key, target: 'CREATE', result: 'EQUAL', create_revision: '0' }],
      success: [{ request_put: { key, value } }],
    });
    return r.succeeded === true;
  }
  async list(kind) {
    const dir = this.#dir(kind);
    const r = await this.#call('/v3/kv/range', { key: b64(dir), range_end: prefixEnd(dir), limit: 10000 });
    return (r.kvs || []).filter((kv) => kv.value).map((kv) => this.#parse(kv));
  }
  async remove(kind, id) {
    const r = await this.#call('/v3/kv/deleterange', { key: b64(this.#key(kind, id)) });
    return Number(r.deleted || 0) > 0;
  }
}

export { kindOf };

/**
 * Creates admin/admin (must be changed at first sign-in) when nobody could
 * administer the console otherwise: no "admin" account and no active
 * administrator of either kind.
 */
export const ensureBootstrapUser = async (store) => {
  if (await store.getUser(BOOTSTRAP_USER)) return false;
  const users = await store.listAll();
  if (users.some((u) => u.active && u.role === 'admin')) return false;
  const at = new Date().toISOString();
  return store.putUser(
    {
      username: BOOTSTRAP_USER,
      source: 'local',
      hash: await hashPassword(BOOTSTRAP_PASSWORD),
      mustChange: true,
      version: 1,
      role: 'admin',
      active: true,
      createdAt: at,
      updatedAt: at,
    },
    { ifAbsent: true }
  );
};
