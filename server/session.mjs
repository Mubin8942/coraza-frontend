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
// Signed, stateless tokens (HMAC-SHA256) and cookie helpers.
// A token is `base64url(json).base64url(mac)`; nothing secret is stored in
// it, it is only tamper-proof. Each use gets its own key derived from the
// one secret, so a state cookie can never be replayed as a session.
import { createHmac, hkdfSync, timingSafeEqual } from 'node:crypto';

const MAX_TOKEN_LEN = 4096;

export const deriveKey = (secret, purpose) =>
  Buffer.from(hkdfSync('sha256', secret, 'coraza-console', purpose, 32));

const mac = (key, data) => createHmac('sha256', key).update(data).digest();

export const signToken = (payload, key) => {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${body}.${mac(key, body).toString('base64url')}`;
};

/** Returns the payload, or null if the token is malformed, forged or expired. */
export const verifyToken = (token, key, nowSec = Math.floor(Date.now() / 1000)) => {
  if (typeof token !== 'string' || token.length > MAX_TOKEN_LEN) return null;
  const dot = token.indexOf('.');
  if (dot <= 0 || dot !== token.lastIndexOf('.')) return null;
  const body = token.slice(0, dot);
  let given;
  try {
    given = Buffer.from(token.slice(dot + 1), 'base64url');
  } catch {
    return null;
  }
  const expected = mac(key, body);
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null;
  let payload;
  try {
    payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (!payload || typeof payload !== 'object' || typeof payload.exp !== 'number') return null;
  if (payload.exp <= nowSec) return null;
  return payload;
};

export const parseCookies = (header) => {
  const out = Object.create(null);
  if (typeof header !== 'string' || header.length > 8192) return out;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i <= 0) continue;
    const name = part.slice(0, i).trim();
    if (!name || name in out) continue;
    out[name] = part.slice(i + 1).trim();
  }
  return out;
};

export const serializeCookie = (name, value, opts = {}) => {
  const parts = [`${name}=${value}`, `Path=${opts.path ?? '/'}`];
  if (opts.maxAge !== undefined) parts.push(`Max-Age=${Math.max(0, Math.floor(opts.maxAge))}`);
  if (opts.httpOnly !== false) parts.push('HttpOnly');
  if (opts.secure) parts.push('Secure');
  parts.push(`SameSite=${opts.sameSite ?? 'Lax'}`);
  return parts.join('; ');
};
