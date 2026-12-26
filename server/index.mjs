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
//   APISIX_ADMIN_URL      Admin API base URL            (required) e.g. http://coraza-backend:9180
//   APISIX_ADMIN_KEY      Admin API key, never sent to browsers (required)
//   SESSION_SECRET        >= 32 chars, same on every replica (required in production)
//   ETCD_URL              etcd for local accounts, e.g. http://etcd:2379
//   USERS_FILE            JSON file for local accounts (if ETCD_URL is not set)
//   LOCAL_LOGIN           "false" turns username/password sign-in off (default: on)
//   AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET / AZURE_REDIRECT_URI
//                         all four turn Microsoft sign-in on
//   AZURE_ALLOWED_GROUPS  comma-separated group object IDs (optional)
//   SESSION_TTL_HOURS     default 8
//   COOKIE_SECURE         "false" only for plain-http local testing (default: true)
//   API_KEY_PASSTHROUGH   "false" rejects X-API-KEY callers without a session (default: true)
//   ENGINE_STATUS_URL     status port of the Coraza engines, e.g. http://coraza-engine:9465 (headless service)
//   APPSEC_STATUS_URL     admin port of AI Shield's bridges, e.g. http://coraza-appsec:9467 (headless service)
//   OPENSEARCH_URL        security events, e.g. https://coraza-opensearch:9200 (optional)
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
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { createApp } from './app.mjs';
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

const adminUrl = env.APISIX_ADMIN_URL || die('APISIX_ADMIN_URL is required');
const adminKey = env.APISIX_ADMIN_KEY || die('APISIX_ADMIN_KEY is required');
let sessionSecret = env.SESSION_SECRET;
if (!sessionSecret) {
  sessionSecret = randomBytes(32).toString('hex');
  log({ event: 'warning', msg: 'SESSION_SECRET not set: using a random one; sessions end on restart and do not work across replicas' });
} else if (sessionSecret.length < 32) die('SESSION_SECRET must be at least 32 characters');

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

if (localLogin) {
  // etcd may come up after us; keep trying rather than crash-looping
  for (let attempt = 1; ; attempt++) {
    try {
      if (await ensureBootstrapUser(store)) log({ event: 'bootstrap', msg: 'created local account "admin" (password must be changed at first sign-in)' });
      break;
    } catch (e) {
      if (attempt >= 30) die(`user store unavailable: ${e.message}`);
      log({ event: 'warning', msg: `user store unavailable, retrying: ${e.message}` });
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
}

const app = createApp(
  {
    basePath: '/ui',
    adminUrl,
    adminKey,
    allowApiKeyPassthrough: flag(env.API_KEY_PASSTHROUGH, true),
    sessionSecret,
    sessionTtlSec: Math.round(Number(env.SESSION_TTL_HOURS || 8) * 3600),
    cookieSecure: flag(env.COOKIE_SECURE, true),
    localLogin,
    trustProxy: flag(env.TRUST_PROXY, true),
    logger: log,
    httpLog: flag(env.LOG_HTTP, true),
    appVersion: (env.APP_VERSION || '').slice(0, 40),
    firewall,
  },
  { store, files, azure, firewall: { crsSync } }
);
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
