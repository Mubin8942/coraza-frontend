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
  'x-console-request', 'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip',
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
 */
export const proxyAdmin = (req, res, { target, pathAndQuery, apiKey, clientIp }) => {
  const declared = Number(req.headers['content-length'] || 0);
  if (declared > MAX_BODY) return sendJson(res, 413, { error_msg: 'request body too large' });

  const base = new URL(target);
  const lib = base.protocol === 'https:' ? https : http;
  const headers = {};
  for (const [k, v] of Object.entries(req.headers)) if (!HOP_BY_HOP.has(k)) headers[k] = v;
  headers['x-api-key'] = apiKey;
  if (clientIp) headers['x-forwarded-for'] = clientIp;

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
      res.writeHead(up.statusCode || 502, out);
      up.pipe(res);
    }
  );
  upstream.on('timeout', () => upstream.destroy(new Error('timeout')));
  upstream.on('error', (e) => sendJson(res, e.message === 'timeout' ? 504 : 502, { error_msg: 'admin API unavailable' }));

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
