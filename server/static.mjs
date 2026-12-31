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
// Serves the built dashboard from memory. Every file is read (and
// compressed) once at startup; requests are answered from a lookup table,
// so a request path can never reach the filesystem.
import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { extname, join, relative, sep } from 'node:path';
import { brotliCompressSync, constants, gzipSync } from 'node:zlib';

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.txt': 'text/plain; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
  '.wasm': 'application/wasm',
};
const COMPRESSIBLE = new Set(['.html', '.js', '.mjs', '.css', '.json', '.svg', '.txt', '.map', '.ttf']);

const walk = async (dir) => {
  const out = [];
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...(await walk(p)));
    else if (e.isFile()) out.push(p);
  }
  return out;
};

export const loadStatic = async (distDir) => {
  const files = new Map();
  for (const abs of await walk(distDir)) {
    const rel = relative(distDir, abs).split(sep).join('/');
    const buf = await readFile(abs);
    const ext = extname(rel).toLowerCase();
    const entry = {
      buf,
      type: TYPES[ext] || 'application/octet-stream',
      etag: `"${createHash('sha1').update(buf).digest('base64url').slice(0, 20)}"`,
      immutable: rel.startsWith('assets/'),
    };
    if (COMPRESSIBLE.has(ext) && buf.length > 1024) {
      entry.br = brotliCompressSync(buf, { params: { [constants.BROTLI_PARAM_QUALITY]: 9 } });
      entry.gz = gzipSync(buf, { level: 9 });
    }
    files.set(rel, entry);
  }
  if (!files.has('index.html')) throw new Error(`index.html not found in ${distDir}`);
  return files;
};

const pickEncoding = (accept = '') => {
  const a = String(accept).toLowerCase();
  if (/\bbr\b/.test(a)) return 'br';
  if (/\bgzip\b/.test(a)) return 'gz';
  return null;
};

/** rel: path below the base path, without leading slash ('' for index). */
export const serveStatic = (files, req, res, rel, nonce) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { allow: 'GET, HEAD' }).end();
    return;
  }
  let entry = rel ? files.get(rel) : undefined;
  let isIndex = !rel || rel === 'index.html';
  if (!entry) {
    // client-side routes fall back to the SPA; missing assets are real 404s
    if (rel && (rel.startsWith('assets/') || extname(rel))) {
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' }).end('Not found');
      return;
    }
    entry = files.get('index.html');
    isIndex = true;
  }
  const headers = {
    'content-type': entry.type,
    etag: entry.etag,
    'cache-control': entry.immutable ? 'public, max-age=31536000, immutable' : 'no-cache',
    vary: 'Accept-Encoding',
  };
  if (isIndex) headers['cache-control'] = 'no-store';
  // index.html carries a per-request CSP nonce: patch the placeholder and send
  // it uncompressed (the body now varies per request, so the cached br/gz
  // bodies and the etag no longer apply). Everything else is served as built.
  if (isIndex && nonce) {
    const buf = Buffer.from(entry.buf.toString('utf8').replaceAll('__CSP_NONCE__', nonce), 'utf8');
    delete headers.etag;
    headers['content-length'] = buf.length;
    res.writeHead(200, headers);
    res.end(req.method === 'HEAD' ? undefined : buf);
    return;
  }
  if (req.headers['if-none-match'] === entry.etag && !isIndex) {
    res.writeHead(304, headers).end();
    return;
  }
  const enc = entry.br ? pickEncoding(req.headers['accept-encoding']) : null;
  const body = enc === 'br' ? entry.br : enc === 'gz' ? entry.gz : entry.buf;
  if (enc) headers['content-encoding'] = enc === 'br' ? 'br' : 'gzip';
  headers['content-length'] = body.length;
  res.writeHead(200, headers);
  res.end(req.method === 'HEAD' ? undefined : body);
};
