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
// Entry point. All settings come from environment variables:
//
// The connections marked (*) are entered by an administrator in the Admin
// Area. When set here they are copied in at the first start, and followed
// until an administrator changes them there (connections.mjs).
//
//   APISIX_ADMIN_URL      (*) Admin API base URL, e.g. http://coraza-backend:9180
//   APISIX_ADMIN_KEY      (*) Admin API key, never sent to browsers
//   SESSION_SECRET        (*) >= 32 chars, same on every replica (required)
//   CONSOLE_ENCRYPTION_KEY  >= 32 chars, encrypts the saved connections' secrets, same on every
//                         replica (default: derived from SESSION_SECRET). When it changes, the
//                         Admin API key and the event store's password must be entered again
//   ETCD_URL              etcd for local accounts and settings, e.g. http://etcd:2379
//   USERS_FILE            JSON file for local accounts (if ETCD_URL is not set)
//   LOCAL_LOGIN           "false" turns username/password sign-in off (default: on)
//   AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET / AZURE_REDIRECT_URI
//                         all four turn Microsoft sign-in on
//   AZURE_ALLOWED_GROUPS  comma-separated group object IDs (optional)
//   SESSION_TTL_HOURS     default 8
//   COOKIE_SECURE         "false" only for plain-http local testing (default: true)
//   TRUST_PROXY_HOPS      reverse-proxy hops to trust for the client IP; 0 = none, use the
//                         socket peer (default). Behind a proxy that appends the client
//                         (e.g. Traefik), set 1. A spoofable X-Forwarded-For is ignored.
//   API_KEY_PASSTHROUGH   "true" lets X-API-KEY callers reach the gateway without a session,
//                         skipping the console's RBAC and audit (default: false)
//   ENGINE_STATUS_URL     (*) status port of the Coraza engines, e.g. http://coraza-engine:9465 (headless service)
//   APPSEC_STATUS_URL     (*) admin port of AI Shield's bridges, e.g. http://coraza-appsec:9467 (headless service)
//   APPSEC_STATUS_TOKEN   bearer token for the bridge's /status, if the bridge requires one (optional)
//   OPENSEARCH_URL        (*) security events, e.g. https://coraza-opensearch:9200 (optional)
//   OPENSEARCH_USER / OPENSEARCH_PASSWORD
//   OPENSEARCH_CA_FILE    PEM file to verify OpenSearch with
//   OPENSEARCH_TLS_VERIFY "false" accepts any certificate (test clusters only)
//   APIFWCTL_PATH         checks firewall policies before they are saved (set in the image)
//   APIFW_CRS_DIR         rule sets apifwctl compiles against (set in the image)
//   CRS_SYNC_ENABLED      "true" fetches new Core Rule Set releases 30 s after start and daily,
//                         so policies can name what the engines' own sync added (default: off);
//                         a failed run is tried again after 5, 15 and 60 minutes, then hourly
//   CRS_SYNC_TIME         HH:MM in TZ (default 03:30)
//   CRS_SYNC_DIR          writable directory for them (default: a directory under the temp dir)
//   CRS_SYNC_VERSIONS     comma-separated versions to keep present
//   CRS_SYNC_LATEST       "false": only CRS_SYNC_VERSIONS, not the newest release
//   APP_VERSION           shown on the sign-in page (e.g. v0.0.1)
//   PORT                  default 8080
//   LOG_FILE              also write every log line to this file (a volume)
//   LOG_HTTP              "false" leaves out the line logged for each API call (default: on)
//   TZ                    time zone of the log's times, e.g. Asia/Dhaka
import { readFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { createApp } from './app.mjs';
import { createClusters } from './clusters.mjs';
import { createConnections } from './connections.mjs';
import { createCrsSync, crsSyncConfig } from './crssync.mjs';
import { createLogger } from './logger.mjs';
import { AzureOidc } from './oidc.mjs';
import { loadStatic } from './static.mjs';
import { EtcdStore, ensureBootstrapUser, FileStore, MemoryStore } from './store.mjs';

const env = process.env;
const flag = (v, dflt) => (v === undefined || v === '' ? dflt : !/^(false|0|no|off)$/i.test(v));
// LOG_FILE: also write every line here (a volume), e.g. /var/log/coraza/console.log
const log = createLogger({ file: env.LOG_FILE || '' });
const die = (msg) => {
  log({ event: 'fatal', error: msg });
  process.exit(1);
};

const encryptionKey = env.CONSOLE_ENCRYPTION_KEY || env.SESSION_SECRET || '';
if (env.CONSOLE_ENCRYPTION_KEY && env.CONSOLE_ENCRYPTION_KEY.length < 32) die('CONSOLE_ENCRYPTION_KEY must be at least 32 characters');
// Required in every environment: without it sessions could be forged or would
// silently reset on restart and never work across replicas. No random fallback.
const sessionSecret = env.SESSION_SECRET;
if (!sessionSecret) die('SESSION_SECRET is required (at least 32 characters, the same on every replica)');
if (sessionSecret.length < 32) die('SESSION_SECRET must be at least 32 characters');

const localLogin = flag(env.LOCAL_LOGIN, true);
const azureVars = ['AZURE_TENANT_ID', 'AZURE_CLIENT_ID', 'AZURE_CLIENT_SECRET', 'AZURE_REDIRECT_URI'];
const azureSet = azureVars.filter((k) => env[k]);
const azureComplete = azureSet.length === azureVars.length;
if (azureSet.length && !azureComplete) {
  // a half-filled config should not take the whole console down: keep
  // local sign-in running and say exactly what is missing
  log({ event: 'warning', msg: `Microsoft sign-in disabled: missing ${azureVars.filter((k) => !env[k]).join(', ')}` });
}
const azure = azureComplete
  ? new AzureOidc({
      tenantId: env.AZURE_TENANT_ID,
      clientId: env.AZURE_CLIENT_ID,
      clientSecret: env.AZURE_CLIENT_SECRET,
      redirectUri: env.AZURE_REDIRECT_URI,
      authority: env.AZURE_AUTHORITY || undefined,
      allowedGroups: (env.AZURE_ALLOWED_GROUPS || '').split(',').map((s) => s.trim()).filter(Boolean),
    })
  : null;
if (!localLogin && !azure) die('no sign-in method: enable LOCAL_LOGIN or configure Microsoft sign-in');

let store;
if (env.ETCD_URL) store = new EtcdStore(env.ETCD_URL, { prefix: env.ETCD_PREFIX || '/coraza-console' });
else if (env.USERS_FILE) store = new FileStore(env.USERS_FILE);
else {
  store = new MemoryStore();
  log({ event: 'warning', msg: 'no ETCD_URL or USERS_FILE: local accounts live in memory and reset on restart' });
}

const firewall = {
  engineUrl: env.ENGINE_STATUS_URL || '',
  appsecUrl: env.APPSEC_STATUS_URL || '',
  // sent as a bearer token to the bridge's /status when it requires one
  // (APIFW_APPSEC_ADMIN_TOKEN on the bridge); empty when the bridge is open
  appsecToken: env.APPSEC_STATUS_TOKEN || '',
  apifwctl: env.APIFWCTL_PATH || '',
  crsDir: env.APIFW_CRS_DIR || '',
  opensearch: env.OPENSEARCH_URL
    ? {
        url: env.OPENSEARCH_URL,
        user: env.OPENSEARCH_USER || '',
        password: env.OPENSEARCH_PASSWORD || '',
        ca: env.OPENSEARCH_CA_FILE ? readFileSync(env.OPENSEARCH_CA_FILE, 'utf8') : '',
        insecure: !flag(env.OPENSEARCH_TLS_VERIFY, true),
      }
    : null,
};
if (!firewall.apifwctl) log({ event: 'warning', msg: 'APIFWCTL_PATH not set: firewall policies are saved without compiling their rules first' });

let crsSync = null;
try {
  const c = crsSyncConfig(env, { dir: join(tmpdir(), 'crs-sync') });
  if (c && !firewall.apifwctl) log({ event: 'warning', msg: 'CRS_SYNC_ENABLED is set, but APIFWCTL_PATH is not: no rule-set sync' });
  else if (c) {
    crsSync = createCrsSync({ ...c, apifwctl: firewall.apifwctl, crsDir: firewall.crsDir }, { log });
    firewall.crsDir = crsSync.crsDir;
  }
} catch (e) {
  die(e.message);
}

const distDir = env.DIST_DIR || join(dirname(fileURLToPath(import.meta.url)), '..', 'dist');
const files = await loadStatic(distDir);

// etcd may come up after us; keep trying rather than crash-looping
const untilStored = async (fn) => {
  for (let attempt = 1; ; attempt++) {
    try {
      return await fn();
    } catch (e) {
      if (attempt >= 30) die(`user store unavailable: ${e.message}`);
      log({ event: 'warning', msg: `user store unavailable, retrying: ${e.message}` });
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
};
if (localLogin && (await untilStored(() => ensureBootstrapUser(store)))) {
  log({ event: 'bootstrap', msg: 'created local account "admin" (password must be changed at first sign-in)' });
}

// Reverse-proxy hops to trust for the client IP. Default 0: trust nothing, use
// the socket peer, so a client-supplied X-Forwarded-For cannot spoof the source
// (which the Central token's source allow-list depends on). Behind a proxy that
// appends the client (e.g. Traefik), set TRUST_PROXY_HOPS=1.
const trustProxyHops = env.TRUST_PROXY_HOPS != null && env.TRUST_PROXY_HOPS !== ''
  ? Math.max(0, Math.trunc(Number(env.TRUST_PROXY_HOPS)) || 0)
  : (flag(env.TRUST_PROXY, false) ? 1 : 0);

const cfg = {
  basePath: '/ui',
  adminUrl: env.APISIX_ADMIN_URL || '',
  adminKey: env.APISIX_ADMIN_KEY || '',
  allowApiKeyPassthrough: flag(env.API_KEY_PASSTHROUGH, false),
  sessionSecret,
  sessionTtlSec: Math.round(Number(env.SESSION_TTL_HOURS || 8) * 3600),
  cookieSecure: flag(env.COOKIE_SECURE, true),
  localLogin,
  trustProxyHops,
  logger: log,
  httpLog: flag(env.LOG_HTTP, true),
  appVersion: (env.APP_VERSION || '').slice(0, 40),
  firewall,
};
const connections = createConnections(cfg, { store, secret: encryptionKey, log });
if (!encryptionKey) log({ event: 'warning', msg: 'neither SESSION_SECRET nor CONSOLE_ENCRYPTION_KEY is set: connections cannot be saved in the Admin Area, only the environment\'s are used' });
await untilStored(() => connections.start());
const clusters = createClusters({ store, secret: encryptionKey, log });
const app = createApp(cfg, { store, files, azure, connections, clusters, firewall: { crsSync } });
crsSync?.start();

const server = http.createServer(app);
server.headersTimeout = 20_000;
server.requestTimeout = 120_000;
server.keepAliveTimeout = 65_000;
const port = Number(env.PORT || 8080);
server.listen(port, () => log({ event: 'listening', port, localLogin, azure: !!azure }));

const stop = () => server.close(() => process.exit(0));
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
