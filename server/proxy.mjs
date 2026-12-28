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
// Forwards a request to the APISIX Admin API, streaming both directions.
import http from 'node:http';
import https from 'node:https';

const HOP_BY_HOP = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te',
  'trailer', 'transfer-encoding', 'upgrade', 'host', 'cookie', 'x-api-key',
  'x-central-user', 'x-central-role', 'x-console-request', 'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip',
]);
const MAX_BODY = 10 * 1024 * 1024;
const TIMEOUT_MS = 60_000;

const sendJson = (res, status, obj) => {
  if (res.headersSent) return res.destroy();
  const b = JSON.stringify(obj);
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(b) }).end(b);
};

/**
 * target: base URL of the Admin API (e.g. http://coraza-backend:9180)
 * pathAndQuery: already normalised, must start with /apisix/admin
 * apiKey: key to send upstream
 * body: the request body when the caller has already read it (a string)
 * transform: changes the JSON of a successful answer before it is sent on
 */
export const proxyAdmin = (req, res, { target, pathAndQuery, apiKey, clientIp, body, transform }) => {
  const declared = Number(req.headers['content-length'] || 0);
  if (declared > MAX_BODY) return sendJson(res, 413, { error_msg: 'request body too large' });

  const base = new URL(target);
  const lib = base.protocol === 'https:' ? https : http;
  const headers = {};
  for (const [k, v] of Object.entries(req.headers)) if (!HOP_BY_HOP.has(k)) headers[k] = v;
  headers['x-api-key'] = apiKey;
  // a Central console's token is for this console, not for the gateway
  if (/^Bearer edge_/i.test(headers.authorization || '')) delete headers.authorization;
  if (clientIp) headers['x-forwarded-for'] = clientIp;
  if (body !== undefined) headers['content-length'] = Buffer.byteLength(body);
  // a compressed answer could not be read here
  if (transform) delete headers['accept-encoding'];

  const upstream = lib.request(
    {
      protocol: base.protocol,
      hostname: base.hostname,
      port: base.port,
      method: req.method,
      path: `${base.pathname.replace(/\/+$/, '')}${pathAndQuery}`,
      headers,
      timeout: TIMEOUT_MS,
    },
    (up) => {
      const out = {};
      for (const [k, v] of Object.entries(up.headers)) {
        if (!HOP_BY_HOP.has(k) && k !== 'set-cookie' && !k.startsWith('access-control-')) out[k] = v;
      }
      if (!transform) {
        res.writeHead(up.statusCode || 502, out);
        up.pipe(res);
        return;
      }
      const chunks = [];
      up.on('data', (c) => chunks.push(c));
      up.on('error', () => sendJson(res, 502, { error_msg: 'admin API unavailable' }));
      up.on('end', () => {
        let data;
        try {
          data = JSON.stringify(transform(JSON.parse(Buffer.concat(chunks).toString('utf8'))));
        } catch {
          // never pass on an answer that could not be checked
          return sendJson(res, 502, { error_msg: 'unexpected answer from the admin API' });
        }
        delete out['content-encoding'];
        out['content-length'] = Buffer.byteLength(data);
        res.writeHead(up.statusCode || 502, out);
        res.end(data);
      });
    }
  );
  upstream.on('timeout', () => upstream.destroy(new Error('timeout')));
  upstream.on('error', (e) => sendJson(res, e.message === 'timeout' ? 504 : 502, { error_msg: 'admin API unavailable' }));

  if (body !== undefined) {
    upstream.end(body);
    return;
  }

  let size = 0;
  req.on('data', (chunk) => {
    size += chunk.length;
    if (size > MAX_BODY) {
      upstream.destroy();
      req.pause();
      sendJson(res, 413, { error_msg: 'request body too large' });
      return;
    }
    if (!upstream.write(chunk)) req.pause();
  });
  upstream.on('drain', () => req.resume());
  req.on('end', () => upstream.end());
  req.on('aborted', () => upstream.destroy());
};

/** Reads a whole request body; null when it is larger than the proxy accepts. */
export const readBody = (req, max = MAX_BODY) =>
  new Promise((resolve) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > max) {
        req.removeAllListeners('data');
        req.resume();
        return resolve(null);
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', () => resolve(null));
    req.on('aborted', () => resolve(null));
  });
