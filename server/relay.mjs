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
// Central's way into one cluster: hands a signed-in person's request to that
// cluster's Edge console, with the cluster's token and the person's name and
// role. The Edge decides what is allowed (the lower of both roles) and writes
// its own audit log; Central never talks to a gateway or an event store.
import { lookup as dnsLookup } from 'node:dns';
import https from 'node:https';
import { createBrotliDecompress, createGunzip } from 'node:zlib';

import { errorCode, isForbiddenAddress } from './connections.mjs';

const TIMEOUT_MS = 60_000;
const MAX_BODY = 10 * 1024 * 1024;
const MAX_REFUSAL = 64 * 1024;
/** all that an Edge needs to know of the browser's request; never a cookie, a key or an address */
const PASS = ['accept', 'accept-encoding', 'content-type', 'content-length'];
/** a 401 or one of these is about Central's token, not about the person */
const TOKEN_ERRORS = ['token_invalid', 'token_revoked', 'token_expired', 'source_not_allowed'];

/** What may be asked of a cluster: its gateway and its firewall. Never its users, connections or tokens. */
export const edgePath = (url, rest) => {
  if (/^\/fw\/./.test(rest)) return `${url}${rest}`;
  // the console answers for the gateway beside its own pages, not below them
  if (/^\/apisix\/admin(\/|$)/.test(rest)) return `${url.replace(/\/ui$/, '')}${rest}`;
  return null;
};

/** Resolves a name, refusing addresses that no cluster has: checked on every connection, whatever the name meant before. */
export const safeLookup = (host, options, cb, resolve = dnsLookup) =>
  resolve(host, options, (e, address, family) => {
    if (e) return cb(e);
    const all = Array.isArray(address) ? address.map((a) => a.address) : [address];
    if (all.some(isForbiddenAddress)) return cb(Object.assign(new Error('forbidden address'), { code: 'forbidden_address' }));
    return cb(null, address, family);
  });

export const createEdgeRelay = ({ client = https, lookup = safeLookup, timeoutMs = TIMEOUT_MS } = {}) => {
  // a TLS handshake with a far cluster for every request would be felt
  const agent = new client.Agent({ keepAlive: true, maxSockets: 100, maxFreeSockets: 10, lookup });

  /** target: { url, token, ca } of the cluster; person: { name, role } */
  return (req, res, { target, path, person }) => {
    const send = (status, error, detail) => {
      if (res.headersSent) return res.destroy();
      const b = JSON.stringify({ error, detail, error_msg: status === 413 ? detail : `Central cannot use this cluster now (${detail})` });
      res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(b) }).end(b);
    };
    if (Number(req.headers['content-length'] || 0) > MAX_BODY) return send(413, 'too_large', 'request body too large');

    const headers = {};
    for (const k of PASS) if (req.headers[k] !== undefined) headers[k] = req.headers[k];
    headers.authorization = `Bearer ${target.token}`;
    headers['x-central-user'] = encodeURIComponent([...person.name].slice(0, 80).join(''));
    headers['x-central-role'] = person.role;
    headers['x-console-request'] = '1';

    const answer = (up) => {
      const status = up.statusCode || 502;
      // an Edge never sends its caller elsewhere
      if (status >= 300 && status < 400 && status !== 304) {
        up.resume();
        return send(502, 'cluster_unavailable', 'http');
      }
      if (status === 401 || status === 403) {
        const chunks = [];
        let size = 0;
        // a proxy on the way may have compressed it
        const text = { gzip: createGunzip, br: createBrotliDecompress }[up.headers['content-encoding']]?.();
        const from = text ? up.pipe(text) : up;
        from.on('data', (c) => (size += c.length) <= MAX_REFUSAL && chunks.push(c));
        from.on('error', () => send(502, 'cluster_unavailable', 'failed'));
        from.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let body = {};
          try {
            body = JSON.parse(raw) || {};
          } catch {
            // not from the console: something in front of it refused
          }
          // passed on as it is, a 401 would sign the person out of Central
          if (status === 401 || TOKEN_ERRORS.includes(body.error)) return send(502, 'cluster_unavailable', TOKEN_ERRORS.includes(body.error) ? body.error : 'token_invalid');
          const b = JSON.stringify(body);
          res.writeHead(403, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(b) }).end(b);
        });
        return undefined;
      }
      // whatever a cluster sends, a browser must never take it for a page of Central
      const out = { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' };
      for (const k of ['content-encoding', 'content-length']) if (up.headers[k]) out[k] = up.headers[k];
      res.writeHead(status, out);
      up.on('error', () => res.destroy());
      up.on('aborted', () => res.destroy());
      return up.pipe(res);
    };

    const hasBody = !['GET', 'HEAD'].includes(req.method);
    if (hasBody) {
      if (headers['content-length'] === undefined) headers['transfer-encoding'] = 'chunked';
    } else {
      delete headers['content-length'];
    }

    let current;
    const ask = (again) => {
      const r = client.request(path, { method: req.method, headers, agent, timeout: timeoutMs, ca: target.ca || undefined, rejectUnauthorized: true }, answer);
      current = r;
      r.on('timeout', () => r.destroy(new Error('timeout')));
      r.on('error', (e) => {
        if (res.destroyed || res.writableEnded) return undefined;
        // the Edge closed an idle connection just as it was used again
        if (!hasBody && !again && r.reusedSocket && !res.headersSent && ['ECONNRESET', 'EPIPE'].includes(e.code)) return ask(true).end();
        return send(e.message === 'timeout' ? 504 : 502, 'cluster_unavailable', e.code === 'forbidden_address' ? e.code : errorCode(e));
      });
      return r;
    };
    const r = ask(false);
    // the person left the page
    res.on('close', () => res.writableEnded || current.destroy());
    if (!hasBody) return r.end();
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        req.pause();
        send(413, 'too_large', 'request body too large');
        return r.destroy();
      }
      if (!r.write(c)) req.pause();
      return undefined;
    });
    r.on('drain', () => req.resume());
    req.on('end', () => r.end());
    req.on('aborted', () => r.destroy());
    return undefined;
  };
};
