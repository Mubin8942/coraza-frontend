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
  const waf = isObject(doc?.waf) ? doc.waf : {};
  const out = [`mode=${doc?.mode}`, `waf=${waf.disabled ? 'off' : waf.mode || doc?.mode}`];
  if (doc?.access?.mode) out.push(`access=${doc.access.mode}`);
  for (const l of Array.isArray(doc?.rate_limits) ? doc.rate_limits : []) {
    if (l?.mode === 'enforce') out.push(`limit=${l.id}`);
  }
  return out.sort().join(' ');
};
const onlyMonitors = (doc) =>
  ['mode=monitor waf=monitor', 'access=monitor mode=monitor waf=monitor'].includes(enforcement(doc));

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
  const disp = q.getAll('disposition').filter(Boolean);
  if (disp.some((d) => !DISPOSITIONS.includes(d))) return { error: 'disposition' };
  if (disp.length) filter.push({ terms: { 'apifw.disposition': disp } });
  const size = 50;
  const page = Math.trunc(Number(q.get('page') || 1));
  // OpenSearch serves the first 10,000 hits of a search
  if (!(page >= 1 && page * size <= 10_000)) return { error: 'page' };
  return { query: { bool: { filter } }, from: (page - 1) * size, size };
};

const request = (url, { method = 'GET', headers = {}, body, timeoutMs = 10_000, tls = {} } = {}) =>
  new Promise((resolve, reject) => {
    const u = new URL(url);
    const secure = u.protocol === 'https:';
    const r = (secure ? https : http).request(u, { method, headers, timeout: timeoutMs, ...(secure ? tls : {}) }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('error', reject);
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let data = null;
        try {
          data = text ? JSON.parse(text) : null;
        } catch {
          // not JSON; the status still says enough
        }
        resolve({ status: res.statusCode || 0, data });
      });
    });
    r.on('timeout', () => r.destroy(new Error('timeout')));
    r.on('error', reject);
    r.end(body);
  });

/** Compiles a policy with apifwctl against the rule sets of the engine image. */
export const apifwctlChecker = ({ path, crsDir }) => {
  let running = 0;
  return async (doc) => {
    // each compile takes a core for a moment
    if (running >= 2) throw new FwError(503, 'checker_busy');
    running++;
    let dir;
    try {
      dir = await mkdtemp(join(tmpdir(), 'policy-'));
      const file = join(dir, 'policy.json');
      await writeFile(file, JSON.stringify(doc), { mode: 0o600 });
      return await new Promise((resolve, reject) => {
        execFile(
          path,
          ['policy', 'validate', ...(crsDir ? ['-crs-dir', crsDir] : []), file],
          { timeout: 30_000, maxBuffer: 1024 * 1024, env: {} },
          (err, stdout, stderr) => {
            const clean = (s) => s.replaceAll(`${file}: `, '').replaceAll(file, 'policy').trim();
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
};

/**
 * cfg: { adminUrl, adminKey, firewall: { engineUrl, opensearch: { url, user, password, ca, insecure }, apifwctl, crsDir } }
 * deps: { checkPolicy, resolveHosts, now } (tests)
 */
export const createFirewall = (cfg, deps = {}) => {
  const fw = cfg.firewall || {};
  const now = deps.now || (() => Date.now());
  const check = deps.checkPolicy || (fw.apifwctl ? apifwctlChecker({ path: fw.apifwctl, crsDir: fw.crsDir }) : null);
  const resolveHosts = deps.resolveHosts || (async (host) => (await lookup(host, { all: true })).map((a) => a.address));

  // ---------- Admin API ----------
  const admin = async (method, path, body) => {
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
  const meta = async (name) => {
    const v = (await admin('GET', `/plugin_metadata/${name}`))?.value;
    if (!isObject(v)) return null;
    const { id: _i, create_time: _c, update_time: _u, ...rest } = v;
    return prune(rest);
  };

  // ---------- reading ----------
  const getPolicy = async (id) => {
    const item = await admin('GET', `/plugin_configs/${id}`);
    const policy = policyOf(item);
    return { exists: !!item?.value, policy, rev: policy ? String(item.modifiedIndex ?? '') : null };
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
      .map((i) => ({ id: String(i.value?.id), rev: String(i.modifiedIndex ?? ''), updated: i.value?.update_time, policy: policyOf(i) }))
      .filter((p) => p.policy);
    const bound = (o) => o?.value?.plugins?.[BIND]?.policy || null;
    const byId = (items) => new Map(items.map((i) => [String(i.value?.id), i]));
    const svc = byId(services);
    const cfgs = byId(configs);
    const modes = new Map(policies.map((p) => [p.id, p.policy.waf?.disabled ? 'off' : p.policy.waf?.mode || p.policy.mode]));
    const routeRows = routes.map((r) => {
      const v = r.value || {};
      // the gateway's order: the route, its plugin config, its service, the default
      const [via, policy] = [
        ['route', bound(r)],
        ['plugin_config', v.plugin_config_id === undefined ? null : bound(cfgs.get(String(v.plugin_config_id)))],
        ['service', v.service_id === undefined ? null : bound(svc.get(String(v.service_id)))],
        ['default', defaultPolicy],
      ].find(([, p]) => p);
      const missing = !modes.has(policy);
      return {
        id: String(v.id),
        name: v.name || '',
        uris: v.uris || (v.uri ? [v.uri] : []),
        disabled: v.status === 0,
        policy,
        via,
        missing,
        // a missing policy falls back to the default one
        mode: modes.get(missing ? defaultPolicy : policy) || null,
      };
    });
    const serviceRows = services.map((x) => ({ id: String(x.value?.id), name: x.value?.name || '', policy: bound(x) }));
    return { settings, defaultPolicy, policies, routes: routeRows, services: serviceRows, configs };
  };

  const usersOf = (snap, id) => [
    ...(snap.defaultPolicy === id && snap.settings ? [{ kind: 'default', id: FIREWALL_RULE, name: '' }] : []),
    ...snap.routes.filter((r) => r.via === 'route' && r.policy === id).map((r) => ({ kind: 'route', id: r.id, name: r.name })),
    ...snap.services.filter((x) => x.policy === id).map((x) => ({ kind: 'service', id: x.id, name: x.name })),
    ...snap.configs
      .filter((c) => c.value?.plugins?.[BIND]?.policy === id)
      .map((c) => ({ kind: 'plugin_config', id: String(c.value.id), name: c.value.name || '' })),
  ];

  const engineBase = (address) => {
    const u = new URL(fw.engineUrl);
    return `${u.protocol}//${isIP(address) === 6 ? `[${address}]` : address}:${u.port || 80}`;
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
    if (!MODES.includes(doc.mode)) throw new FwError(400, 'invalid_policy', 'mode');
    if (!isObject(doc.waf)) throw new FwError(400, 'invalid_policy', 'waf');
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
      return { id, rev: p.rev, policy: p.policy };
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
      await admin('PUT', `/plugin_configs/${id}`, {
        desc: doc.name || `API Firewall policy ${id}`,
        labels: { 'apifw-kind': 'policy' },
        plugins: { [POLICY]: doc },
      });
      audit({ event: 'fw_policy_saved', policy: id, mode: doc.mode, created: !before.policy });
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
        policies: snap.policies.map((p) => ({ id: p.id, mode: p.policy.mode })),
      };
    },
    'PUT bindings': async ({ s, readJson, audit }) => {
      need(s, 'admin', 'editor');
      const b = await readJson();
      if (!['route', 'service'].includes(b?.kind) || typeof b.id !== 'string' || !/^[\w.-]{1,64}$/.test(b.id) || b.id === '.' || b.id === '..') {
        throw new FwError(400, 'invalid_request', 'id');
      }
      if (b.policy !== null && (typeof b.policy !== 'string' || !ID_RE.test(b.policy))) throw new FwError(400, 'invalid_request', 'policy');
      if (b.policy !== null && !(await getPolicy(b.policy)).policy) throw new FwError(404, 'policy_not_found');
      const path = `/${b.kind}s/${b.id}`;
      const cur = await admin('GET', path);
      if (!cur?.value) throw new FwError(404, 'not_found');
      const plugins = isObject(cur.value.plugins) ? { ...cur.value.plugins } : {};
      if (b.policy === null) delete plugins[BIND];
      else plugins[BIND] = { policy: b.policy };
      // merge-patch cannot remove the last plugin, so the whole set is written
      await admin('PATCH', `${path}/plugins`, plugins);
      audit({ event: 'fw_bound', kind: b.kind, id: b.id, policy: b.policy });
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
    // counts only, no client addresses, so every role may see them
    'GET events/summary': async () => {
      const d = await search({
        size: 0,
        query: { bool: { filter: [{ range: { '@timestamp': { gte: 'now-24h' } } }] } },
        aggs: { dispositions: { terms: { field: 'apifw.disposition', size: 10 } } },
      });
      return { dispositions: Object.fromEntries((d.aggregations?.dispositions?.buckets || []).map((x) => [x.key, x.doc_count])) };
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
    throw new FwError(404, 'not_found');
  };

  return { handle, getPolicy };
};
