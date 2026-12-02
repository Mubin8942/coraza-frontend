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
// Local user accounts. Records: { username, hash, mustChange, version, updatedAt }.
//  - EtcdStore: the gateway's own etcd (v3 JSON API), shared by every pod
//  - FileStore: a JSON file, for single-instance or local development
//  - MemoryStore: tests
import { readFile, rename, writeFile } from 'node:fs/promises';

import { hashPassword } from './password.mjs';

export const USERNAME_RE = /^[A-Za-z0-9._@-]{1,64}$/;
const RESERVED = new Set(['__proto__', 'constructor', 'prototype']);
export const isValidUsername = (u) =>
  typeof u === 'string' && USERNAME_RE.test(u) && !RESERVED.has(u);
export const BOOTSTRAP_USER = 'admin';
export const BOOTSTRAP_PASSWORD = 'admin';

export class StoreUnavailableError extends Error {}

export class MemoryStore {
  #users = new Map();
  async getUser(username) {
    const u = this.#users.get(username);
    return u ? structuredClone(u) : null;
  }
  async putUser(rec, { ifAbsent = false } = {}) {
    if (ifAbsent && this.#users.has(rec.username)) return false;
    this.#users.set(rec.username, structuredClone(rec));
    return true;
  }
}

export class FileStore {
  #file;
  #lock = Promise.resolve();
  constructor(file) {
    this.#file = file;
  }
  async #read() {
    try {
      return JSON.parse(await readFile(this.#file, 'utf8'));
    } catch (e) {
      if (e.code === 'ENOENT') return {};
      throw new StoreUnavailableError(`cannot read user file: ${e.message}`);
    }
  }
  async getUser(username) {
    const all = await this.#read();
    return Object.hasOwn(all, username) ? all[username] : null;
  }
  putUser(rec, { ifAbsent = false } = {}) {
    const run = this.#lock.then(async () => {
      const all = await this.#read();
      if (ifAbsent && Object.hasOwn(all, rec.username)) return false;
      all[rec.username] = rec;
      const tmp = `${this.#file}.${process.pid}.tmp`;
      await writeFile(tmp, JSON.stringify(all, null, 2), { mode: 0o600 });
      await rename(tmp, this.#file);
      return true;
    });
    this.#lock = run.catch(() => {});
    return run;
  }
}

const b64 = (s) => Buffer.from(s).toString('base64');

export class EtcdStore {
  #base;
  #prefix;
  #fetch;
  constructor(baseUrl, { prefix = '/coraza-console', fetchImpl = fetch } = {}) {
    this.#base = baseUrl.replace(/\/+$/, '');
    this.#prefix = prefix.replace(/\/+$/, '');
    this.#fetch = fetchImpl;
  }
  #key(username) {
    return `${this.#prefix}/users/${username}`;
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
  async getUser(username) {
    const r = await this.#call('/v3/kv/range', { key: b64(this.#key(username)) });
    const kv = r.kvs?.[0];
    if (!kv?.value) return null;
    try {
      return JSON.parse(Buffer.from(kv.value, 'base64').toString('utf8'));
    } catch {
      throw new StoreUnavailableError('corrupt user record in etcd');
    }
  }
  async putUser(rec, { ifAbsent = false } = {}) {
    const key = b64(this.#key(rec.username));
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
}

/** Creates admin/admin (must be changed at first sign-in) if no admin account exists yet. */
export const ensureBootstrapUser = async (store) => {
  if (await store.getUser(BOOTSTRAP_USER)) return false;
  return store.putUser(
    {
      username: BOOTSTRAP_USER,
      hash: await hashPassword(BOOTSTRAP_PASSWORD),
      mustChange: true,
      version: 1,
      updatedAt: new Date().toISOString(),
    },
    { ifAbsent: true }
  );
};
