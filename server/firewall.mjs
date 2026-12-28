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
// The API firewall as the console sees it: /ui/fw/*.
//
// Everything the firewall is configured with lives in the gateway (etcd),
// written through the APISIX Admin API, exactly where apifwctl puts it:
//
//   global_rules/apifw              the plugin's settings
//   plugin_configs/<id>             one policy, as the apifw-policy plugin
//   routes|services  apifw-bind     which policy a route or service uses
//   plugin_metadata/apifw           the emergency switch
//   plugin_metadata/apifw-access    the cluster's access lists
//
// Policies are compiled with apifwctl before they are saved. The Admin API
// takes a policy with broken rules without complaint; only the engines would
// refuse it, and the old one would silently stay in force.
import { execFile } from 'node:child_process';
import { lookup } from 'node:dns/promises';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import https from 'node:https';
import { BlockList, isIP } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { FIREWALL_RULE } from './admin-guard.mjs';

const POLICY = 'apifw-policy';
const BIND = 'apifw-bind';
const ACCESS = 'apifw-access';
const DEFAULT_POLICY = 'default';
const ID_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const MODES = ['monitor', 'staging', 'blocking'];
const MAX_POLICY = 1024 * 1024;
// the most add-on policies one route may name (internal/policy/compose.go)
const MAX_ADDONS = 16;
const PAGE = 500;
// the data stream the log shipper writes the gateway's events to
const EVENTS = 'apifw-events';

export class FwError extends Error {
  constructor(status, code, detail) {
    super(code);
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

/**
 * Drops empty objects and lists. The gateway's JSON decoder cannot tell []
 * from {}, so an empty list would come back as an object and be refused.
 */
export const prune = (v) => {
  if (Array.isArray(v)) return v.map(prune).filter((x) => x !== undefined);
  if (!isObject(v)) return v === null ? undefined : v;
  const out = {};
  for (const [k, x] of Object.entries(v)) {
    const p = prune(x);
    if (p === undefined || (typeof p === 'object' && Object.keys(p).length === 0)) continue;
    out[k] = p;
  }
  return out;
};

const policyOf = (item) => {
  const doc = item?.value?.plugins?.[POLICY];
  if (!isObject(doc)) return null;
  const { _meta, ...rest } = doc;
  return prune(rest);
};

/**
 * What a policy enforces by its own choice of modes. An editor may tune a
 * policy but not decide whether it blocks, so this has to stay the same.
 */
export const enforcement = (doc) => {
  if (doc?.kind === 'addon') {
    // an add-on has no mode: what it enforces is its lists and limits, under the base's mode
    const out = ['kind=addon'];
    if (isObject(doc.access)) out.push(`access=${doc.access.mode || 'follows'}`);
    for (const l of Array.isArray(doc.rate_limits) ? doc.rate_limits : []) {
      if (l?.mode !== 'monitor') out.push(`limit=${l?.id}`);
    }
    return out.sort().join(' ');
  }
  const waf = isObject(doc?.waf) ? doc.waf : {};
  const out = [`mode=${doc?.mode}`, `waf=${waf.disabled ? 'off' : waf.mode || doc?.mode}`];
  if (doc?.access?.mode) out.push(`access=${doc.access.mode}`);
  for (const l of Array.isArray(doc?.rate_limits) ? doc.rate_limits : []) {
    if (l?.mode === 'enforce') out.push(`limit=${l.id}`);
  }
  return out.sort().join(' ');
};
const onlyMonitors = (doc) =>
  ['mode=monitor waf=monitor', 'access=monitor mode=monitor waf=monitor', 'kind=addon', 'access=monitor kind=addon'].includes(enforcement(doc));
const isAddon = (doc) => doc?.kind === 'addon';

// ---------- access lists ----------
const parseNet = (s) => {
  if (typeof s !== 'string') return null;
  const [addr, bits, extra] = s.split('/');
  const fam = isIP(addr);
  if (!fam || extra !== undefined || addr.includes('%')) return null;
  const max = fam === 4 ? 32 : 128;
  if (bits === undefined) return { addr, bits: max, fam };
  if (!/^\d{1,3}$/.test(bits) || Number(bits) > max) return null;
  return { addr, bits: Number(bits), fam };
};
const inNets = (list, ip) => {
  const bl = new BlockList();
  for (const s of list || []) {
    const n = parseNet(s);
    if (n) bl.addSubnet(n.addr, n.bits, n.fam === 4 ? 'ipv4' : 'ipv6');
  }
  return bl.check(ip, isIP(ip) === 4 ? 'ipv4' : 'ipv6');
};
const COUNTRY_RE = /^[A-Z]{2}$/;

/** Returns { value } or { error: the first bad field }. */
export const validateAccess = (b) => {
  if (!isObject(b)) return { error: 'body' };
  const nets = (v, max) => v === undefined || (Array.isArray(v) && v.length <= max && v.every(parseNet));
  const countries = (v) => v === undefined || (Array.isArray(v) && v.length <= 250 && v.every((c) => COUNTRY_RE.test(c)));
  if (b.mode !== undefined && !['enforce', 'monitor'].includes(b.mode)) return { error: 'mode' };
  if (!nets(b.trusted_sources, 200)) return { error: 'trusted_sources' };
  const ip = b.ip ?? {};
  const geo = b.geo ?? {};
  if (!isObject(ip) || !isObject(geo)) return { error: 'body' };
  if (!nets(ip.allow, 5000)) return { error: 'ip.allow' };
  if (!nets(ip.deny, 5000)) return { error: 'ip.deny' };
  if (!countries(geo.allow)) return { error: 'geo.allow' };
  if (!countries(geo.deny) || geo.deny?.some((c) => geo.allow?.includes(c))) return { error: 'geo.deny' };
  if (geo.on_unknown !== undefined && !['allow', 'deny'].includes(geo.on_unknown)) return { error: 'geo.on_unknown' };
  const hasGeo = (geo.allow?.length || 0) + (geo.deny?.length || 0) > 0;
  return {
    value: prune({
      mode: b.mode,
      trusted_sources: b.trusted_sources,
      ip: { allow: ip.allow, deny: ip.deny },
      geo: hasGeo ? { allow: geo.allow, deny: geo.deny, on_unknown: geo.on_unknown } : undefined,
      // an answer set with apifwctl is kept
      response: isObject(b.response) ? b.response : undefined,
    }),
  };
};

/** What the lists do with a client, in the gateway's order. `refused` is the list that refuses, or null. */
export const decideAccess = (lists, ip, country) => {
  const a = lists || {};
  if (inNets(a.trusted_sources, ip)) return { refused: null, trusted: true };
  if (inNets(a.ip?.deny, ip)) return { refused: 'ip.deny' };
  if (a.ip?.allow?.length && !inNets(a.ip.allow, ip)) return { refused: 'ip.allow' };
  const allow = a.geo?.allow || [];
  const deny = a.geo?.deny || [];
  if (allow.length + deny.length > 0) {
    if (!country) return { refused: a.geo.on_unknown === 'deny' ? 'geo.unknown' : null };
    if (deny.includes(country)) return { refused: 'geo.deny' };
    if (allow.length && !allow.includes(country)) return { refused: 'geo.allow' };
  }
  return { refused: null };
};

// ---------- events ----------
const DISPOSITIONS = ['clean', 'bypassed', 'flagged', 'staged', 'monitored', 'uninspected', 'blocked', 'rejected'];
const TEXT_RE = /^[\w.:/@-]{1,256}$/;
// Filters shared by the Events page and the report: a method and a path prefix.
export const REPORT_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];
const PATH_RE = /^[\x21-\x7e]{1,512}$/;
// The most events a single report holds; a report asks for this many at once.
export const REPORT_MAX = 2000;

/** Turns the page's filters into an OpenSearch query. Nothing from the browser is passed on as it is. */
export const eventQuery = (q) => {
  const filter = [];
  const to = q.get('to') ? Date.parse(q.get('to')) : NaN;
  const from = q.get('from') ? Date.parse(q.get('from')) : NaN;
  if ((q.get('to') && Number.isNaN(to)) || (q.get('from') && Number.isNaN(from))) return { error: 'time' };
  const range = { gte: Number.isNaN(from) ? 'now-24h' : new Date(from).toISOString() };
  if (!Number.isNaN(to)) range.lte = new Date(to).toISOString();
  filter.push({ range: { '@timestamp': range } });
  const term = (param, field, ok) => {
    const v = q.get(param)?.trim();
    if (!v) return true;
    if (!ok(v)) return false;
    filter.push({ term: { [field]: v } });
    return true;
  };
  if (!term('incident', 'apifw.incident_id', (v) => /^AFW-[0-9A-F]{16}$/.test(v))) return { error: 'incident' };
  if (!term('ip', 'source.ip', (v) => !!parseNet(v))) return { error: 'ip' };
  if (!term('route', 'route.id', (v) => TEXT_RE.test(v))) return { error: 'route' };
  if (!term('policy', 'apifw.policy.id', (v) => ID_RE.test(v))) return { error: 'policy' };
  if (!term('rule', 'apifw.rule_ids', (v) => /^\d{1,9}$/.test(v))) return { error: 'rule' };
  const method = q.get('method')?.trim();
  if (method) {
    if (!REPORT_METHODS.includes(method.toUpperCase())) return { error: 'method' };
    filter.push({ term: { 'http.request.method': method.toUpperCase() } });
  }
  const path = q.get('path')?.trim();
  if (path) {
    if (!PATH_RE.test(path)) return { error: 'path' };
    filter.push({ prefix: { 'url.path': path } });
  }
  const status = q.get('status')?.trim();
  if (status) {
    const n = Number(status);
    if (!Number.isInteger(n) || n < 100 || n > 599) return { error: 'status' };
    filter.push({ term: { 'http.response.status_code': n } });
  }
  const disp = q.getAll('disposition').filter(Boolean);
  if (disp.some((d) => !DISPOSITIONS.includes(d))) return { error: 'disposition' };
  if (disp.length) filter.push({ terms: { 'apifw.disposition': disp } });
  // A report fetches many at once with limit; the page view asks a page at a time.
  const lim = q.get('limit');
  if (lim !== null) {
    const n = Math.trunc(Number(lim));
    if (!(n >= 1 && n <= REPORT_MAX)) return { error: 'limit' };
    return { query: { bool: { filter } }, from: 0, size: n };
  }
  const size = 50;
  const page = Math.trunc(Number(q.get('page') || 1));
  // OpenSearch serves the first 10,000 hits of a search
  if (!(page >= 1 && page * size <= 10_000)) return { error: 'page' };
  return { query: { bool: { filter } }, from: (page - 1) * size, size };
};

// The periods the Dashboard and Projects pages chart, in steps of one bucket each.
const WINDOWS = {
  '1h': { span: 3_600_000, step: 300_000, interval: '5m' },
  '24h': { span: 86_400_000, step: 3_600_000, interval: '1h' },
  '7d': { span: 7 * 86_400_000, step: 21_600_000, interval: '6h' },
};
// what the charts call a threat: rules matched, and what was or would have been stopped for it
export const THREATS = ['blocked', 'monitored', 'staged', 'flagged'];

/**
 * The period a chart covers: whole steps ending with the one now running,
 * and the period before it to compare with. Null for a range not offered.
 */
export const eventWindow = (range, nowMs) => {
  const name = range || '24h';
  const w = Object.hasOwn(WINDOWS, name) ? WINDOWS[name] : null;
  if (!w) return null;
  const end = Math.ceil((nowMs + 1) / w.step) * w.step;
  return { range: name, step: w.step, interval: w.interval, start: end - w.span, end, previous: end - 2 * w.span };
};

// ---------- engine monitoring ----------
// finer steps than the Dashboard's: the Overview watches the engines closely
const MONITOR_WINDOWS = {
  '30m': { span: 1_800_000, step: 60_000, interval: '1m' },
  '1h': { span: 3_600_000, step: 60_000, interval: '1m' },
  '6h': { span: 21_600_000, step: 300_000, interval: '5m' },
  '24h': { span: 86_400_000, step: 900_000, interval: '15m' },
  '7d': { span: 7 * 86_400_000, step: 7_200_000, interval: '2h' },
  '30d': { span: 30 * 86_400_000, step: 43_200_000, interval: '12h' },
  '60d': { span: 60 * 86_400_000, step: 86_400_000, interval: '1d' },
};
export const monitorWindow = (range, nowMs) => {
  const name = range || '24h';
  const w = Object.hasOwn(MONITOR_WINDOWS, name) ? MONITOR_WINDOWS[name] : null;
  if (!w) return null;
  const end = Math.ceil((nowMs + 1) / w.step) * w.step;
  return { range: name, step: w.step, interval: w.interval, start: end - w.span, end, previous: end - 2 * w.span };
};

const PROM_LINE = /^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+(\S+)/;
const PROM_LABEL = /([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"/g;
/** The samples of a Prometheus text exposition: [{ name, labels, value }]. */
export const parseMetrics = (text) => {
  const out = [];
  for (const line of String(text).split('\n', 5000)) {
    if (!line || line[0] === '#') continue;
    const m = PROM_LINE.exec(line);
    if (!m) continue;
    const value = Number(m[3]);
    if (!Number.isFinite(value)) continue;
    const labels = {};
    for (const [, k, v] of (m[2] || '').matchAll(PROM_LABEL)) labels[k] = v;
    out.push({ name: m[1], labels, value });
  }
  return out;
};

/** What the Overview shows of one engine's metrics, with rates against the previous reading. */
export const engineFigures = (samples, prev, at) => {
  const one = (name) => samples.find((x) => x.name === name)?.value ?? null;
  const sum = (name, ok = () => true) => samples.filter((x) => x.name === name && ok(x.labels)).reduce((a, x) => a + x.value, 0);
  const isInspect = (l) => String(l.op || '').startsWith('inspect');
  const counters = {
    cpu: one('process_cpu_seconds_total'),
    inspections: sum('apifw_engine_requests_total', isInspect),
    failed: sum('apifw_engine_requests_total', (l) => isInspect(l) && l.status !== 'ok'),
    queueSum: one('apifw_engine_queue_wait_seconds_sum'),
    queueCount: one('apifw_engine_queue_wait_seconds_count'),
  };
  const dt = prev ? (at - prev.at) / 1000 : 0;
  const rate = (k) => (dt >= 1 && counters[k] !== null && prev[k] !== null && counters[k] >= prev[k] ? (counters[k] - prev[k]) / dt : null);
  const dq = prev && counters.queueCount !== null && prev.queueCount !== null ? counters.queueCount - prev.queueCount : 0;
  const started = one('process_start_time_seconds');
  const synced = one('apifw_engine_policy_sync_last_success_timestamp_seconds');
  return {
    counters: { at, ...counters },
    figures: {
      uptimeSec: started ? Math.max(0, Math.round(at / 1000 - started)) : null,
      cpuCores: rate('cpu'),
      rssBytes: one('process_resident_memory_bytes'),
      heapBytes: one('go_memstats_heap_inuse_bytes'),
      goroutines: one('go_goroutines'),
      openFds: one('process_open_fds'),
      inflight: one('apifw_engine_inflight_inspections'),
      inflightLarge: one('apifw_engine_inflight_large_inspections'),
      connections: one('apifw_engine_connections'),
      inspections: counters.inspections,
      failed: counters.failed,
      perSec: rate('inspections'),
      failedPerSec: rate('failed'),
      queueWaitMs: dq > 0 ? ((counters.queueSum - prev.queueSum) / dq) * 1000 : null,
      policies: one('apifw_engine_policies'),
      rejected: one('apifw_engine_policies_rejected'),
      syncAgeSec: synced ? Math.max(0, Math.round(at / 1000 - synced)) : null,
      bodyOverLimit: one('apifw_engine_body_over_policy_limit_total'),
    },
  };
};

export const iso = (t) => new Date(t).toISOString();
const byDisposition = { terms: { field: 'apifw.disposition', size: 10 } };
export const counts = (agg) => Object.fromEntries((agg?.buckets || []).map((b) => [b.key, b.doc_count]));
export const ranked = (agg) => (agg?.buckets || []).map((b) => ({ key: b.key, n: b.doc_count }));
export const histogram = (w, aggs) => ({
  date_histogram: { field: '@timestamp', fixed_interval: w.interval, min_doc_count: 0, extended_bounds: { min: w.start, max: w.end - 1 } },
  aggs,
});
/** One entry per step of the window, empty steps included. */
export const timelineOf = (agg, w, pick) => {
  const at = new Map((agg?.buckets || []).map((b) => [Number(b.key), b]));
  const out = [];
  for (let t = w.start; t < w.end; t += w.step) out.push({ t, ...pick(at.get(t)) });
  return out;
};
export const ms = (v) => (typeof v === 'number' && Number.isFinite(v) ? Math.round(v * 100) / 100 : null);

export const request = (url, { method = 'GET', headers = {}, body, timeoutMs = 10_000, tls = {}, signal, maxBytes = Infinity } = {}) =>
  new Promise((resolve, reject) => {
    const u = new URL(url);
    const secure = u.protocol === 'https:';
    const r = (secure ? https : http).request(u, { method, headers, timeout: timeoutMs, signal, ...(secure ? tls : {}) }, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (c) => {
        size += c.length;
        if (size > maxBytes) r.destroy(new Error('the answer is too large'));
        else chunks.push(c);
      });
      res.on('error', reject);
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let data = null;
        try {
          data = text ? JSON.parse(text) : null;
        } catch {
          // not JSON; the status still says enough
        }
        // the text as well when it is not JSON (an engine's metrics)
        resolve({ status: res.statusCode || 0, data, ...(data === null ? { text } : {}) });
      });
    });
    r.on('timeout', () => r.destroy(new Error('timeout')));
    r.on('error', reject);
    r.end(body);
  });

/**
 * Compiles policies with apifwctl against the rule sets of the engine image.
 * The function checks one policy; its `compose` checks a base policy with
 * add-ons merged into it, as a route that names them gets it.
 */
export const apifwctlChecker = ({ path, crsDir }) => {
  let running = 0;
  const run = async (docs, extra) => {
    // each compile takes a core for a moment
    if (running >= 2) throw new FwError(503, 'checker_busy');
    running++;
    let dir;
    try {
      dir = await mkdtemp(join(tmpdir(), 'policy-'));
      const files = [];
      for (const [i, doc] of docs.entries()) {
        const file = join(dir, `${i}-${doc.id}.json`);
        await writeFile(file, JSON.stringify(doc), { mode: 0o600 });
        files.push(file);
      }
      return await new Promise((resolve, reject) => {
        execFile(
          path,
          ['policy', 'validate', ...(crsDir ? ['-crs-dir', crsDir] : []), ...extra, ...files],
          { timeout: 30_000, maxBuffer: 1024 * 1024, env: {} },
          (err, stdout, stderr) => {
            const clean = (s) => {
              let out = s;
              for (const [i, f] of files.entries()) out = out.replaceAll(`${f}: `, '').replaceAll(f, docs[i].id);
              return out.trim();
            };
            if (!err) return resolve({ ok: true, message: clean(stdout).replace(/^ok\s+/, '') });
            // 1 with FAIL is apifwctl refusing the policy; anything else means it did not do its job
            if (err.code === 1 && /^FAIL/m.test(stderr)) return resolve({ ok: false, message: clean(stderr).replace(/^FAIL\s+/gm, '') });
            reject(new FwError(503, 'checker_failed', clean(stderr) || err.message));
          }
        );
      });
    } finally {
      running--;
      if (dir) await rm(dir, { recursive: true, force: true });
    }
  };
  const check = (doc) => run([doc], []);
  check.compose = (base, addons) => run([base, ...addons], ['-compose']);
  return check;
};

// An engine's crs_sync, reduced to what the console shows: an engine is
// trusted with its own status, but not with the size of what it sends.
const crsSyncOf = (s) => {
  if (!isObject(s)) return { enabled: false };
  const str = (v, n = 200) => (typeof v === 'string' ? v.slice(0, n) : '');
  const list = (v, n) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string').slice(0, n).map((x) => x.slice(0, 500)) : []);
  const last = isObject(s.last)
    ? { started: str(s.last.started, 40), finished: str(s.last.finished, 40), latest: str(s.last.latest, 20), added: list(s.last.added, 20), errors: list(s.last.errors, 10) }
    : null;
  return { enabled: !!s.enabled, at: str(s.at, 5), next: str(s.next, 40), running: !!s.running, last, error: str(s.error, 1000) };
};

// where the Projects page keeps project names and descriptions (store kind 'meta')
const PROJECTS_KEY = 'projects';
// every kind of gateway object that can carry the label project=<name>
const PROJECT_KINDS = ['routes', 'services', 'upstreams', 'consumers', 'consumer_groups', 'plugin_configs', 'ssls', 'stream_routes', 'global_rules', 'protos'];

// A project is an APISIX label value: what the gateway accepts as one.
// the kinds the Admin API cannot PATCH
const NO_PATCH_KINDS = new Set(['consumers', 'protos', 'stream_routes']);

export const PROJECT_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const readProject = (v) => {
  if (v === null || v === '') return null;
  if (typeof v !== 'string' || !PROJECT_RE.test(v)) throw new FwError(400, 'invalid_request', 'project');
  return v;
};

/** Reads { policy, add } from a request: a base policy (or null) and its add-ons, in order. */
const readCombination = (b) => {
  if (b?.policy !== null && (typeof b?.policy !== 'string' || !ID_RE.test(b.policy))) throw new FwError(400, 'invalid_request', 'policy');
  const add = b.add ?? [];
  if (!Array.isArray(add) || add.length > MAX_ADDONS || add.some((a) => typeof a !== 'string' || !ID_RE.test(a))) {
    throw new FwError(400, 'invalid_request', 'add');
  }
  if (new Set(add).size !== add.length || add.includes(b.policy)) throw new FwError(400, 'invalid_request', 'add');
  if (b.policy === null && add.length) throw new FwError(400, 'invalid_request', 'add');
  return { policy: b.policy, add };
};

/**
 * cfg: { adminUrl, adminKey, firewall: { engineUrl, opensearch: { url, user, password, ca, insecure }, apifwctl, crsDir } }
 * deps: { store (the console's own: project names and descriptions), checkPolicy, checkCompose, resolveHosts, now,
 *         crsSync (the console's own rule-set sync, crssync.mjs) }
 */
export const createFirewall = (cfg, deps = {}) => {
  const fw = cfg.firewall || {};
  const now = deps.now || (() => Date.now());
  const check = deps.checkPolicy || (fw.apifwctl ? apifwctlChecker({ path: fw.apifwctl, crsDir: fw.crsDir }) : null);
  const compose = deps.checkCompose || check?.compose || null;
  // the last reading of each engine's counters, for rates
  const lastReading = new Map();
  const resolveHosts = deps.resolveHosts || (async (host) => (await lookup(host, { all: true })).map((a) => a.address));

  // ---------- Admin API ----------
  const admin = async (method, path, body) => {
    if (!cfg.adminUrl) throw new FwError(503, 'gateway_not_configured');
    let r;
    try {
      r = await request(`${cfg.adminUrl.replace(/\/+$/, '')}/apisix/admin${path}`, {
        method,
        headers: { 'x-api-key': cfg.adminKey, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
        body: body === undefined ? undefined : JSON.stringify(body),
        timeoutMs: 30_000,
      });
    } catch (e) {
      throw new FwError(502, 'admin_api_unavailable', e.message);
    }
    if (r.status === 404 && method === 'GET') return null;
    if (r.status >= 300 || r.status < 200) {
      throw new FwError(r.status === 400 ? 400 : 502, 'admin_api_refused', r.data?.error_msg || r.data?.message || `HTTP ${r.status}`);
    }
    return r.data;
  };
  const list = async (resource) => {
    const out = [];
    for (let page = 1; page <= 20; page++) {
      const d = await admin('GET', `/${resource}?page=${page}&page_size=${PAGE}`);
      const items = Array.isArray(d?.list) ? d.list : [];
      out.push(...items);
      if (items.length < PAGE) break;
    }
    return out;
  };
  // the objects of one kind that may carry a project label; with stream mode
  // off the gateway refuses to list stream routes, and then there are none
  const labelled = async (kind) => {
    try {
      return await list(kind);
    } catch (e) {
      if (kind === 'stream_routes' && e instanceof FwError && /stream mode is disabled/i.test(e.detail || '')) return [];
      throw e;
    }
  };
  const meta = async (name) => {
    const v = (await admin('GET', `/plugin_metadata/${name}`))?.value;
    if (!isObject(v)) return null;
    const { id: _i, create_time: _c, update_time: _u, ...rest } = v;
    return prune(rest);
  };

  // ---------- projects ----------
  const savedProjects = async () => {
    const rec = deps.store ? await deps.store.get('meta', PROJECTS_KEY) : null;
    return Array.isArray(rec?.list) ? rec.list.filter((p) => p && typeof p.name === 'string') : [];
  };

  // ---------- reading ----------
  const getPolicy = async (id) => {
    const item = await admin('GET', `/plugin_configs/${id}`);
    const policy = policyOf(item);
    return { exists: !!item?.value, policy, rev: policy ? String(item.modifiedIndex ?? '') : null, project: item?.value?.labels?.project || null };
  };

  const snapshot = async () => {
    const [rule, configs, routes, services] = await Promise.all([
      admin('GET', `/global_rules/${FIREWALL_RULE}`),
      list('plugin_configs'),
      list('routes'),
      list('services'),
    ]);
    const settings = rule?.value?.plugins?.[FIREWALL_RULE];
    const defaultPolicy = settings?.default_policy || DEFAULT_POLICY;
    const policies = configs
      .map((i) => ({
        id: String(i.value?.id),
        rev: String(i.modifiedIndex ?? ''),
        updated: i.value?.update_time,
        project: i.value?.labels?.project || null,
        policy: policyOf(i),
      }))
      .filter((p) => p.policy);
    const bound = (o) => o?.value?.plugins?.[BIND]?.policy || null;
    const addonsOf = (o) => {
      const add = o?.value?.plugins?.[BIND]?.add;
      return Array.isArray(add) ? add.map(String) : [];
    };
    const byId = (items) => new Map(items.map((i) => [String(i.value?.id), i]));
    const svc = byId(services);
    const cfgs = byId(configs);
    const modes = new Map(
      policies.filter((p) => !isAddon(p.policy)).map((p) => [p.id, p.policy.waf?.disabled ? 'off' : p.policy.waf?.mode || p.policy.mode])
    );
    const routeRows = routes.map((r) => {
      const v = r.value || {};
      // the gateway's order: the route, its plugin config, its service, the default
      const sources = [
        ['route', r],
        ['plugin_config', v.plugin_config_id === undefined ? null : cfgs.get(String(v.plugin_config_id))],
        ['service', v.service_id === undefined ? null : svc.get(String(v.service_id))],
      ];
      const [via, from] = sources.find(([, o]) => bound(o)) || ['default', null];
      const policy = from ? bound(from) : defaultPolicy;
      const missing = !modes.has(policy);
      return {
        id: String(v.id),
        name: v.name || '',
        uris: v.uris || (v.uri ? [v.uri] : []),
        disabled: v.status === 0,
        project: v.labels?.project || null,
        policy,
        addons: from ? addonsOf(from) : [],
        via,
        missing,
        // a missing policy falls back to the default one
        mode: modes.get(missing ? defaultPolicy : policy) || null,
      };
    });
    const serviceRows = services.map((x) => ({
      id: String(x.value?.id),
      name: x.value?.name || '',
      project: x.value?.labels?.project || null,
      policy: bound(x),
      addons: addonsOf(x),
    }));
    return { settings, defaultPolicy, policies, routes: routeRows, services: serviceRows, configs, routeItems: routes };
  };

  const usersOf = (snap, id) => {
    const names = (o) => o?.value?.plugins?.[BIND]?.policy === id || (o?.value?.plugins?.[BIND]?.add || []).includes(id);
    return [
      ...(snap.defaultPolicy === id && snap.settings ? [{ kind: 'default', id: FIREWALL_RULE, name: '' }] : []),
      ...snap.routeItems.filter(names).map((r) => ({ kind: 'route', id: String(r.value.id), name: r.value.name || '' })),
      ...snap.services.filter((x) => x.policy === id || x.addons.includes(id)).map((x) => ({ kind: 'service', id: x.id, name: x.name })),
      ...snap.configs.filter(names).map((c) => ({ kind: 'plugin_config', id: String(c.value.id), name: c.value.name || '' })),
    ];
  };

  /** Every base policy with add-ons that a route, a service or a plugin config names, once. */
  const combinationsOf = (snap) => {
    const seen = new Map();
    for (const o of [...snap.routeItems, ...snap.configs]) {
      const b = o?.value?.plugins?.[BIND];
      if (b?.policy && Array.isArray(b.add) && b.add.length) seen.set([b.policy, ...b.add].join('+'), { policy: b.policy, add: b.add.map(String) });
    }
    for (const x of snap.services) if (x.policy && x.addons.length) seen.set([x.policy, ...x.addons].join('+'), { policy: x.policy, add: x.addons });
    return [...seen.values()];
  };

  /** Checks a base policy with add-ons as a route would get them; docs may replace stored ones (a policy being saved). */
  const checkCombination = async (policyId, add, docs = {}) => {
    const load = async (id) => {
      if (docs[id]) return docs[id];
      const p = await getPolicy(id);
      if (!p.policy) throw new FwError(404, 'policy_not_found', id);
      return p.policy;
    };
    const base = await load(policyId);
    const addons = [];
    for (const id of add) addons.push(await load(id));
    if (isAddon(base)) return { ok: false, compiled: false, message: `${policyId} is an add-on; a route's first policy must be a base policy` };
    const notAddon = addons.find((d) => !isAddon(d));
    if (notAddon) return { ok: false, compiled: false, message: `${notAddon.id} is a base policy, not an add-on; a route has one base policy` };
    if (!compose) return { ok: true, compiled: false, message: '' };
    return { compiled: true, ...(await compose(base, addons)) };
  };

  const engineBase = (address) => {
    const u = new URL(fw.engineUrl);
    return `${u.protocol}//${isIP(address) === 6 ? `[${address}]` : address}:${u.port || (u.protocol === 'https:' ? 443 : 80)}`;
  };
  /** One entry per engine: the Service is headless, so its name resolves to every pod. */
  const engines = async () => {
    if (!fw.engineUrl) return { configured: false, list: [] };
    let hosts;
    try {
      hosts = await resolveHosts(new URL(fw.engineUrl).hostname);
    } catch (e) {
      return { configured: true, error: e.code || e.message, list: [] };
    }
    const one = async (address) => {
      try {
        const r = await request(`${engineBase(address)}/status`, { timeoutMs: 3000 });
        if (r.status !== 200 || !isObject(r.data)) throw new Error(`HTTP ${r.status}`);
        const d = r.data;
        return {
          address,
          reachable: true,
          ready: !!d.ready,
          version: d.version || '',
          coraza: d.coraza || '',
          crs: d.crs || [],
          policies: d.policies || [],
          rejected: d.sync?.rejected || {},
          firewallApplied: d.sync?.firewall_applied ?? null,
          syncError: d.sync?.last_error || '',
          geoip: !!d.geoip?.loaded,
          crsSync: crsSyncOf(d.crs_sync),
        };
      } catch (e) {
        return { address, reachable: false, ready: false, error: e.code || e.message };
      }
    };
    return { configured: true, list: await Promise.all(hosts.slice(0, 50).map(one)) };
  };

  /** A request to the event store; throws events_unavailable when it cannot be reached. */
  const store = async (method, path, body) => {
    const os = fw.opensearch;
    if (!os?.url) throw new FwError(503, 'events_not_configured');
    try {
      return await request(`${os.url.replace(/\/+$/, '')}${path}`, {
        method,
        headers: {
          ...(body === undefined ? {} : { 'content-type': 'application/json' }),
          ...(os.user ? { authorization: `Basic ${Buffer.from(`${os.user}:${os.password || ''}`).toString('base64')}` } : {}),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        timeoutMs: 20_000,
        tls: { ca: os.ca || undefined, rejectUnauthorized: !os.insecure },
      });
    } catch (e) {
      throw new FwError(502, 'events_unavailable', e.code || e.message);
    }
  };

  const search = async (body) => {
    const r = await store('POST', `/${EVENTS}/_search`, body);
    // no event has been stored yet
    if (r.status === 404) return { hits: { total: { value: 0 }, hits: [] }, aggregations: {} };
    if (r.status !== 200) throw new FwError(502, 'events_unavailable', `HTTP ${r.status}`);
    return r.data;
  };

  // ---------- writing ----------
  const readPolicyDoc = (id, body) => {
    const doc = prune(body?.policy);
    if (!isObject(doc) || typeof doc.id !== 'string' || !ID_RE.test(doc.id) || (id && doc.id !== id)) {
      throw new FwError(400, 'invalid_policy', 'id');
    }
    if (doc.kind !== undefined && !['base', 'addon'].includes(doc.kind)) throw new FwError(400, 'invalid_policy', 'kind');
    if (isAddon(doc)) {
      // an add-on follows the mode of the base policy it is merged into
      if (doc.mode !== undefined) throw new FwError(400, 'invalid_policy', 'mode');
    } else {
      if (!MODES.includes(doc.mode)) throw new FwError(400, 'invalid_policy', 'mode');
      if (!isObject(doc.waf)) throw new FwError(400, 'invalid_policy', 'waf');
    }
    if (JSON.stringify(doc).length > MAX_POLICY) throw new FwError(413, 'policy_too_large');
    return doc;
  };
  const checkDoc = async (doc) => (check ? { compiled: true, ...(await check(doc)) } : { ok: true, compiled: false, message: '' });

  const need = (s, ...roles) => {
    if (!roles.includes(s.role)) throw new FwError(403, 'forbidden');
  };
  const stamp = (s, reason) => ({ reason, by: s.name.slice(0, 120), at: new Date(now()).toISOString() });

  const routes = {
    'GET status': async () => {
      const [snap, force, access, eng] = await Promise.all([snapshot(), meta('apifw'), meta(ACCESS), engines()]);
      const st = snap.settings;
      return {
        installed: !!st,
        disabled: !!st?._meta?.disable,
        defaultPolicy: snap.defaultPolicy,
        settings: st
          ? {
              onError: st.engine?.on_error || 'pass',
              onTimeout: st.engine?.on_timeout || 'reject',
              bodyLimit: st.body?.limit ?? 131072,
              limitsStore: st.limits?.store || 'local',
              events: !!st.events?.uri,
            }
          : null,
        switch: force?.force || { mode: 'none' },
        access: access || null,
        engines: eng,
        checker: !!check,
        checkerSync: deps.crsSync ? deps.crsSync.status() : { enabled: false },
        events: !!fw.opensearch?.url,
        policies: snap.policies.length,
      };
    },

    'GET policies': async () => {
      const snap = await snapshot();
      return {
        defaultPolicy: snap.defaultPolicy,
        policies: snap.policies.map((p) => ({ ...p, usedBy: usersOf(snap, p.id) })),
      };
    },
    'POST policies/check': async ({ s, readJson }) => {
      need(s, 'admin', 'editor');
      return checkDoc(readPolicyDoc(null, await readJson(MAX_POLICY * 2)));
    },
    'GET policies/:id': async ({ id }) => {
      const p = await getPolicy(id);
      if (!p.policy) throw new FwError(404, 'not_found');
      return { id, rev: p.rev, project: p.project, policy: p.policy };
    },
    'PUT policies/:id': async ({ id, s, readJson, audit }) => {
      need(s, 'admin', 'editor');
      const body = await readJson(MAX_POLICY * 2);
      const doc = readPolicyDoc(id, body);
      const before = await getPolicy(id);
      if (before.exists && !before.policy) throw new FwError(409, 'id_taken');
      // the page says which revision it edited; null means a new policy
      if ((body.rev ?? null) !== before.rev) throw new FwError(409, before.rev === null ? 'gone' : body.rev ? 'changed' : 'exists');
      if (s.role !== 'admin' && (before.policy ? enforcement(before.policy) !== enforcement(doc) : !onlyMonitors(doc))) {
        throw new FwError(403, 'mode_admin_only');
      }
      const result = await checkDoc(doc);
      if (!result.ok) throw new FwError(422, 'policy_refused', result.message);
      if (before.policy && isAddon(before.policy) !== isAddon(doc)) throw new FwError(409, 'kind_changed');
      // every combination a route names with this policy must still hold
      const snap = await snapshot();
      for (const c of combinationsOf(snap).filter((x) => x.policy === id || x.add.includes(id))) {
        const r = await checkCombination(c.policy, c.add, { [id]: doc });
        if (!r.ok) throw new FwError(422, 'policy_refused', `${[c.policy, ...c.add].join(' + ')}: ${r.message}`);
      }
      // the project the policy belongs to: kept unless the page names another, or none (null)
      const project = body.project === undefined ? before.project : readProject(body.project);
      await admin('PUT', `/plugin_configs/${id}`, {
        desc: doc.name || `API Firewall policy ${id}`,
        labels: { 'apifw-kind': 'policy', ...(project ? { project } : {}) },
        plugins: { [POLICY]: doc },
      });
      audit({ event: 'fw_policy_saved', policy: id, mode: doc.mode, kind: isAddon(doc) ? 'addon' : 'base', created: !before.policy });
      return { id, rev: (await getPolicy(id)).rev, compiled: result.compiled, message: result.message };
    },
    'DELETE policies/:id': async ({ id, s, audit }) => {
      need(s, 'admin');
      const snap = await snapshot();
      if (!snap.policies.some((p) => p.id === id)) throw new FwError(404, 'not_found');
      const usedBy = usersOf(snap, id);
      if (usedBy.length) throw new FwError(409, 'in_use', usedBy.map((u) => `${u.kind} ${u.name || u.id}`).join(', '));
      await admin('DELETE', `/plugin_configs/${id}`);
      audit({ event: 'fw_policy_deleted', policy: id });
      return {};
    },

    'GET bindings': async () => {
      const snap = await snapshot();
      return {
        installed: !!snap.settings,
        defaultPolicy: snap.defaultPolicy,
        routes: snap.routes,
        services: snap.services,
        policies: snap.policies.map((p) => ({ id: p.id, mode: p.policy.mode, kind: p.policy.kind === 'addon' ? 'addon' : 'base', project: p.project })),
      };
    },
    // What a route would get with these add-ons, before anything is written.
    'POST bindings/check': async ({ s, readJson }) => {
      need(s, 'admin', 'editor');
      const b = await readJson();
      const { policy, add } = readCombination(b);
      if (!policy) throw new FwError(400, 'invalid_request', 'policy');
      return checkCombination(policy, add);
    },
    'PUT bindings': async ({ s, readJson, audit }) => {
      need(s, 'admin', 'editor');
      const b = await readJson();
      if (!['route', 'service'].includes(b?.kind) || typeof b.id !== 'string' || !/^[\w.-]{1,64}$/.test(b.id) || b.id === '.' || b.id === '..') {
        throw new FwError(400, 'invalid_request', 'id');
      }
      const { policy, add } = readCombination(b);
      if (policy !== null && !(await getPolicy(policy)).policy) throw new FwError(404, 'policy_not_found');
      const path = `/${b.kind}s/${b.id}`;
      const cur = await admin('GET', path);
      if (!cur?.value) throw new FwError(404, 'not_found');
      const plugins = isObject(cur.value.plugins) ? { ...cur.value.plugins } : {};
      const before = Array.isArray(plugins[BIND]?.add) ? plugins[BIND].add : [];
      // add-ons bring access lists, rate limits and exclusions: only an admin decides which a route gets
      if (before.join('+') !== add.join('+')) need(s, 'admin');
      if (policy === null) delete plugins[BIND];
      else plugins[BIND] = add.length ? { policy, add } : { policy };
      if (policy !== null && add.length) {
        const result = await checkCombination(policy, add);
        if (!result.ok) throw new FwError(422, 'policy_refused', result.message);
      }
      // merge-patch cannot remove the last plugin, so the whole set is written
      await admin('PATCH', `${path}/plugins`, plugins);
      audit({ event: 'fw_bound', kind: b.kind, id: b.id, policy, ...(add.length || before.length ? { add } : {}) });
      return {};
    },

    'PUT switch': async ({ s, readJson, audit }) => {
      need(s, 'admin');
      const b = await readJson();
      const reason = typeof b?.reason === 'string' ? b.reason.trim() : '';
      if (!['none', 'monitor', 'off'].includes(b?.mode)) throw new FwError(400, 'invalid_request', 'mode');
      if (reason.length > 500 || (b.mode !== 'none' && !reason)) throw new FwError(400, 'invalid_request', 'reason');
      const force = prune({ mode: b.mode, ...stamp(s, reason || undefined) });
      await admin('PUT', '/plugin_metadata/apifw', { force });
      audit({ event: 'fw_switch', mode: b.mode, reason });
      return { switch: force };
    },

    'PUT access': async ({ s, readJson, audit }) => {
      need(s, 'admin');
      const b = await readJson(512 * 1024);
      const reason = typeof b?.reason === 'string' ? b.reason.trim() : '';
      if (!reason || reason.length > 500) throw new FwError(400, 'invalid_request', 'reason');
      const { value, error } = validateAccess(b.access);
      if (error) throw new FwError(400, 'invalid_request', error);
      const access = { ...value, ...stamp(s, reason) };
      await admin('PUT', `/plugin_metadata/${ACCESS}`, access);
      audit({ event: 'fw_access_saved', reason });
      return { access };
    },
    'GET access/test': async ({ query }) => {
      const ip = query.get('ip')?.trim() || '';
      if (!isIP(ip) || ip.includes('%')) throw new FwError(400, 'invalid_request', 'ip');
      const [lists, eng] = await Promise.all([meta(ACCESS), engines()]);
      const up = eng.list.find((e) => e.reachable);
      const found = up
        ? await request(`${engineBase(up.address)}/lookup?ip=${encodeURIComponent(ip)}`, { timeoutMs: 3000 }).catch(() => null)
        : null;
      const country = found?.data?.country || null;
      const d = decideAccess(lists, ip, country);
      return { ip, country, refused: d.refused, trusted: !!d.trusted, enforced: lists?.mode !== 'monitor' };
    },

    'GET events': async ({ s, query }) => {
      need(s, 'admin', 'editor');
      const q = eventQuery(query);
      if (q.error) throw new FwError(400, 'invalid_request', q.error);
      const d = await search({ query: q.query, from: q.from, size: q.size, sort: [{ '@timestamp': 'desc' }], track_total_hits: 10_000 });
      return { total: d.hits?.total?.value ?? 0, pageSize: q.size, events: (d.hits?.hits || []).map((h) => h._source) };
    },
    // Each hop an event takes, for a page that has none to show: does the
    // gateway send events, can the store be reached, has anything arrived.
    'GET events/health': async ({ s }) => {
      need(s, 'admin', 'editor');
      const rule = await admin('GET', `/global_rules/${FIREWALL_RULE}`).catch(() => null);
      const settings = rule?.value?.plugins?.[FIREWALL_RULE];
      const gateway = { installed: !!settings, sends: !!settings?.events?.uri };
      if (!fw.opensearch?.url) return { gateway, store: { configured: false }, stream: null };
      const r = await store('GET', `/_data_stream/${EVENTS}`).catch((e) => ({ error: e.detail || e.code }));
      if (r.error || (r.status !== 200 && r.status !== 404)) {
        // 401 and 403: the console's OpenSearch login is wrong or lacks rights
        return { gateway, store: { configured: true, reachable: !r.error, error: r.error || `HTTP ${r.status}` }, stream: null };
      }
      if (r.status === 404) return { gateway, store: { configured: true, reachable: true }, stream: { exists: false } };
      const d = await search({ size: 1, sort: [{ '@timestamp': 'desc' }], _source: ['@timestamp'], track_total_hits: true });
      return {
        gateway,
        store: { configured: true, reachable: true },
        stream: { exists: true, total: d.hits?.total?.value ?? 0, latest: d.hits?.hits?.[0]?._source?.['@timestamp'] || null },
      };
    },
    // Each project, by the label project=<name> on its objects, and what it
    // holds. Names and descriptions made on the Projects page are kept in the
    // console's store; a project named only by labels is listed all the same.
    'GET projects': async ({ query }) => {
      const w = eventWindow(query.get('range'), now());
      if (!w) throw new FwError(400, 'invalid_request', 'range');
      const [snap, saved] = await Promise.all([snapshot(), savedProjects()]);
      const by = new Map();
      const get = (name) => {
        if (!by.has(name)) by.set(name, { name, description: '', saved: false, routes: 0, services: 0, policies: 0, routeIds: [] });
        return by.get(name);
      };
      for (const p of saved) Object.assign(get(p.name), { description: p.description || '', saved: true });
      for (const r of snap.routes) if (r.project) {
        const x = get(r.project);
        x.routes++;
        x.routeIds.push(r.id);
      }
      for (const x of snap.services) if (x.project) get(x.project).services++;
      for (const p of snap.policies) if (p.project) get(p.project).policies++;
      const list = [...by.values()].sort((a, b) => a.name.localeCompare(b.name));
      // events of the window, by the routes each project holds; unknown without an event store
      let buckets = null;
      const withRoutes = list.filter((p) => p.routeIds.length);
      if (fw.opensearch?.url && withRoutes.length) {
        try {
          const d = await search({
            size: 0,
            track_total_hits: false,
            query: { bool: { filter: [{ range: { '@timestamp': { gte: iso(w.start), lt: iso(w.end) } } }] } },
            aggs: {
              projects: {
                filters: { filters: Object.fromEntries(withRoutes.map((p) => [p.name, { terms: { 'route.id': p.routeIds } }])) },
                aggs: {
                  dispositions: byDisposition,
                  timeline: histogram(w, { threats: { filter: { terms: { 'apifw.disposition': THREATS } } } }),
                  threats: { filter: { terms: { 'apifw.disposition': THREATS } }, aggs: { categories: { terms: { field: 'apifw.categories', size: 3 } } } },
                },
              },
            },
          });
          buckets = d.aggregations?.projects?.buckets || {};
        } catch {
          buckets = null;
        }
      }
      const known = buckets !== null || (!!fw.opensearch?.url && !withRoutes.length);
      const activityOf = (b) => ({
        dispositions: counts(b?.dispositions),
        timeline: timelineOf(b?.timeline, w, (x) => ({ n: x?.doc_count ?? 0, threats: x?.threats?.doc_count ?? 0 })),
        categories: ranked(b?.threats?.categories),
      });
      return {
        window: { range: w.range, step: w.step, start: w.start, end: w.end },
        projects: list.map(({ routeIds: _ids, ...p }) => ({
          ...p,
          events: known ? (buckets?.[p.name]?.doc_count ?? 0) : null,
          activity: known ? activityOf(buckets?.[p.name]) : null,
        })),
      };
    },
    'POST projects': async ({ s, readJson, audit }) => {
      need(s, 'admin');
      if (!deps.store) throw new FwError(503, 'store_unavailable');
      const b = await readJson();
      const name = readProject(typeof b?.name === 'string' ? b.name.trim() : b?.name);
      if (!name) throw new FwError(400, 'invalid_request', 'name');
      const description = typeof b.description === 'string' ? b.description.trim() : '';
      if (description.length > 200) throw new FwError(400, 'invalid_request', 'description');
      const saved = await savedProjects();
      if (saved.some((p) => p.name === name)) throw new FwError(409, 'project_exists');
      const next = [...saved, { name, description, createdAt: new Date(now()).toISOString(), createdBy: s.name.slice(0, 120) }];
      await deps.store.put('meta', { username: PROJECTS_KEY, list: next });
      audit({ event: 'project_created', project: name });
      return { name, description };
    },
    // A rename moves the label: every object of every kind that carries
    // project=<old> gets project=<new>, and a saved project keeps its
    // description. Kinds that take a PATCH change only labels.project, so
    // nothing else on them is written (and nothing secret read back and
    // re-sent); the three that do not are re-saved as they were read, which
    // the Admin API returns decrypted. If any write fails, the ones already
    // made are put back, so a project is never left split between names.
    'PATCH projects/:name': async ({ name, s, readJson, audit }) => {
      need(s, 'admin');
      const b = await readJson();
      const to = readProject(typeof b?.name === 'string' ? b.name.trim() : b?.name);
      if (!to) throw new FwError(400, 'invalid_request', 'name');
      if (to === name) throw new FwError(400, 'invalid_request', 'same_name');
      const saved = await savedProjects();
      const holders = [];
      let taken = saved.some((p) => p.name === to);
      for (const kind of PROJECT_KINDS) {
        for (const i of await labelled(kind)) {
          const p = i?.value?.labels?.project;
          if (p === name) holders.push({ kind, value: i.value });
          else if (p === to) taken = true;
        }
      }
      if (taken) throw new FwError(409, 'project_exists', to);
      const isSaved = saved.some((p) => p.name === name);
      if (!isSaved && !holders.length) throw new FwError(404, 'not_found');
      if (isSaved && !deps.store) throw new FwError(503, 'store_unavailable');

      const relabel = ({ kind, value }, project) => {
        const id = kind === 'consumers' ? value.username : value.id;
        const path = `/${kind}/${encodeURIComponent(String(id))}`;
        if (!NO_PATCH_KINDS.has(kind)) return admin('PATCH', `${path}/labels/project`, project);
        const { create_time: _c, update_time: _u, ...rest } = value;
        return admin('PUT', path, { ...rest, labels: { ...value.labels, project } });
      };
      const done = [];
      try {
        for (const h of holders) {
          await relabel(h, to);
          done.push(h);
        }
      } catch (e) {
        const left = [];
        for (const h of done.reverse()) {
          try {
            await relabel(h, name);
          } catch {
            left.push(`${h.kind}/${h.kind === 'consumers' ? h.value.username : h.value.id}`);
          }
        }
        audit({ event: 'project_rename_failed', project: name, to, reverted: done.length - left.length, ...(left.length ? { left } : {}) });
        throw new FwError(502, 'rename_failed', left.length ? `${e.detail || e.message}; still labelled ${to}: ${left.join(', ')}` : e.detail || e.message);
      }
      if (isSaved) {
        // read again: another admin may have changed the list meanwhile
        const latest = await savedProjects();
        await deps.store.put('meta', { username: PROJECTS_KEY, list: latest.map((p) => (p.name === name ? { ...p, name: to } : p)) });
      }
      const moved = {};
      for (const h of holders) moved[h.kind] = (moved[h.kind] || 0) + 1;
      audit({ event: 'project_renamed', project: name, to, moved });
      return { name: to, moved };
    },
    // A project made on the Projects page goes only when nothing carries its
    // label: every kind of gateway object that can have labels is read (not
    // filtered by the Admin API, which not every kind supports), so "empty"
    // means empty. A project known only from labels has nothing to delete.
    'DELETE projects/:name': async ({ name, s, audit }) => {
      need(s, 'admin');
      if (!deps.store) throw new FwError(503, 'store_unavailable');
      const saved = await savedProjects();
      if (!saved.some((p) => p.name === name)) throw new FwError(404, 'not_found');
      const users = [];
      for (const kind of PROJECT_KINDS) {
        const n = (await labelled(kind)).filter((i) => i?.value?.labels?.project === name).length;
        if (n) users.push(`${n} ${kind}`);
      }
      if (users.length) throw new FwError(409, 'project_in_use', users.join(', '));
      // read again: another admin may have changed the list meanwhile
      const latest = await savedProjects();
      await deps.store.put('meta', { username: PROJECTS_KEY, list: latest.filter((p) => p.name !== name) });
      audit({ event: 'project_deleted', project: name });
      return {};
    },
    // The engines, watched: live figures from each engine's metrics, and
    // inspections and their time from the event store. Counts and times
    // only, so every role may see them.
    'GET engines/monitor': async ({ query }) => {
      const w = monitorWindow(query.get('range'), now());
      if (!w) throw new FwError(400, 'invalid_request', 'range');
      const live = async () => {
        if (!fw.engineUrl) return { configured: false, list: [] };
        let hosts;
        try {
          hosts = (await resolveHosts(new URL(fw.engineUrl).hostname)).slice(0, 50);
        } catch (e) {
          return { configured: true, error: e.code || e.message, list: [] };
        }
        const one = async (address) => {
          try {
            const [st, mx] = await Promise.all([
              request(`${engineBase(address)}/status`, { timeoutMs: 3000 }),
              request(`${engineBase(address)}/metrics`, { timeoutMs: 3000 }),
            ]);
            if (st.status !== 200 || !isObject(st.data)) throw new Error(`HTTP ${st.status}`);
            const at = now();
            const text = mx.text || '';
            const { counters, figures } = engineFigures(mx.status === 200 ? parseMetrics(text.slice(0, 2_000_000)) : [], lastReading.get(address), at);
            lastReading.set(address, counters);
            const d = st.data;
            const cap = isObject(d.capacity) ? d.capacity : {};
            return {
              address,
              reachable: true,
              ready: !!d.ready,
              version: String(d.version || '').slice(0, 40),
              coraza: String(d.coraza || '').slice(0, 40),
              crs: Array.isArray(d.crs) ? d.crs.filter((x) => typeof x === 'string').slice(0, 20) : [],
              geoip: !!d.geoip?.loaded,
              firewallApplied: d.sync?.firewall_applied ?? null,
              capacity: { concurrent: Number(cap.max_concurrent) || null, large: Number(cap.max_concurrent_large) || null, queueWaitMs: Number(cap.queue_wait_ms) || null },
              metrics: mx.status === 200,
              ...figures,
            };
          } catch (e) {
            return { address, reachable: false, ready: false, error: e.code || e.message };
          }
        };
        const list = await Promise.all(hosts.map(one));
        // forget engines that are gone, so the map stays as small as the cluster
        for (const a of lastReading.keys()) if (!hosts.includes(a)) lastReading.delete(a);
        return { configured: true, list };
      };
      const history = async () => {
        if (!fw.opensearch?.url) return null;
        const engineAggs = {
          status: { terms: { field: 'apifw.engine.status', size: 10 } },
          ms: { percentiles: { field: 'apifw.engine.latency_ms', percents: [50, 95, 99] } },
          firewall: { avg: { field: 'apifw.timing.firewall_ms' } },
        };
        const inspected = { filter: { exists: { field: 'apifw.engine.status' } }, aggs: engineAggs };
        try {
          const d = await search({
            size: 0,
            track_total_hits: false,
            query: { bool: { filter: [{ range: { '@timestamp': { gte: iso(w.previous), lt: iso(w.end) } } }] } },
            aggs: {
              previous: { filter: { range: { '@timestamp': { lt: iso(w.start) } } }, aggs: { dispositions: byDisposition } },
              current: {
                filter: { range: { '@timestamp': { gte: iso(w.start) } } },
                aggs: { dispositions: byDisposition, engine: inspected, timeline: histogram(w, { dispositions: byDisposition, engine: inspected }) },
              },
            },
          });
          const cur = d.aggregations?.current || {};
          const p = cur.engine?.ms?.values || {};
          return {
            dispositions: counts(cur.dispositions),
            previous: counts(d.aggregations?.previous?.dispositions),
            status: counts(cur.engine?.status),
            p50: ms(p['50.0']),
            p95: ms(p['95.0']),
            p99: ms(p['99.0']),
            firewallMs: ms(cur.engine?.firewall?.value),
            timeline: timelineOf(cur.timeline, w, (b) => {
              const st = counts(b?.engine?.status);
              const v = b?.engine?.ms?.values || {};
              return {
                d: counts(b?.dispositions),
                ok: st.ok || 0,
                failed: Object.entries(st).reduce((n, [k, c]) => n + (k === 'ok' ? 0 : c), 0),
                p50: ms(v['50.0']),
                p95: ms(v['95.0']),
                p99: ms(v['99.0']),
                firewall: ms(b?.engine?.firewall?.value),
              };
            }),
          };
        } catch (e) {
          return { error: e.code || e.message };
        }
      };
      const [engines, events] = await Promise.all([live(), history()]);
      return { window: { range: w.range, step: w.step, start: w.start, end: w.end }, engines, events };
    },
    // counts only, no client addresses, so every role may see them
    'GET events/summary': async () => {
      const d = await search({
        size: 0,
        query: { bool: { filter: [{ range: { '@timestamp': { gte: 'now-24h' } } }] } },
        aggs: { dispositions: { terms: { field: 'apifw.disposition', size: 10 } } },
      });
      return { dispositions: Object.fromEntries((d.aggregations?.dispositions?.buckets || []).map((x) => [x.key, x.doc_count])) };
    },
    // What the Dashboard charts: events by time and disposition, and the
    // threats among them by attack type, rule, country and route, against
    // the period before. Counts only: no client address, path or matched
    // value leaves the event store, so every role may see them.
    'GET events/overview': async ({ query }) => {
      const w = eventWindow(query.get('range'), now());
      if (!w) throw new FwError(400, 'invalid_request', 'range');
      const d = await search({
        size: 0,
        track_total_hits: false,
        query: { bool: { filter: [{ range: { '@timestamp': { gte: iso(w.previous), lt: iso(w.end) } } }] } },
        aggs: {
          previous: { filter: { range: { '@timestamp': { lt: iso(w.start) } } }, aggs: { dispositions: byDisposition } },
          current: {
            filter: { range: { '@timestamp': { gte: iso(w.start) } } },
            aggs: {
              dispositions: byDisposition,
              timeline: histogram(w, { dispositions: byDisposition }),
              threats: {
                filter: { terms: { 'apifw.disposition': THREATS } },
                aggs: {
                  categories: { terms: { field: 'apifw.categories', size: 8 } },
                  rules: { terms: { field: 'apifw.rule_ids', size: 8 } },
                  countries: { terms: { field: 'source.geo.country_iso_code', size: 8 } },
                  routes: { terms: { field: 'route.id', size: 8 }, aggs: { name: { terms: { field: 'route.name', size: 1 } }, dispositions: byDisposition } },
                },
              },
              stopped: { filter: { terms: { 'apifw.disposition': ['blocked', 'rejected'] } }, aggs: { reasons: { terms: { field: 'apifw.reason', size: 10 } } } },
              inspection: { filter: { term: { 'apifw.engine.status': 'ok' } }, aggs: { ms: { percentiles: { field: 'apifw.engine.latency_ms', percents: [50, 95, 99] } } } },
            },
          },
        },
      });
      const cur = d.aggregations?.current;
      const threats = cur?.threats;
      const pct = cur?.inspection?.ms?.values || {};
      return {
        window: { range: w.range, step: w.step, start: w.start, end: w.end },
        dispositions: counts(cur?.dispositions),
        previous: counts(d.aggregations?.previous?.dispositions),
        timeline: timelineOf(cur?.timeline, w, (b) => ({ d: counts(b?.dispositions) })),
        categories: ranked(threats?.categories),
        rules: ranked(threats?.rules),
        countries: ranked(threats?.countries),
        routes: (threats?.routes?.buckets || []).map((b) => ({ id: b.key, name: b.name?.buckets?.[0]?.key || '', n: b.doc_count, d: counts(b.dispositions) })),
        reasons: ranked(cur?.stopped?.reasons),
        inspection: { n: cur?.inspection?.doc_count ?? 0, p50: ms(pct['50.0']), p95: ms(pct['95.0']), p99: ms(pct['99.0']) },
      };
    },
  };

  /** Answers /ui/fw/<sub> for an active session; returns the JSON body or throws FwError. */
  const handle = async ({ method, sub, ...ctx }) => {
    need(ctx.s, 'admin', 'editor', 'viewer');
    const path = sub.split('/').filter(Boolean).join('/');
    if (routes[`${method} ${path}`]) return routes[`${method} ${path}`](ctx);
    const m = /^policies\/([^/]+)$/.exec(path);
    if (m && routes[`${method} policies/:id`]) {
      if (!ID_RE.test(m[1])) throw new FwError(400, 'invalid_policy', 'id');
      return routes[`${method} policies/:id`]({ ...ctx, id: m[1] });
    }
    const pm = /^projects\/([^/]+)$/.exec(path);
    if (pm && routes[`${method} projects/:name`]) {
      if (!PROJECT_RE.test(pm[1])) throw new FwError(400, 'invalid_request', 'name');
      return routes[`${method} projects/:name`]({ ...ctx, name: pm[1] });
    }
    throw new FwError(404, 'not_found');
  };

  // AI Shield's module reads the same stores (appsec.mjs)
  return { handle, getPolicy, admin, events: store };
};
