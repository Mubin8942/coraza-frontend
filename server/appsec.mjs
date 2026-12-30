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
/**
 * AI Shield in the console: the second inspection engine, open-appsec
 * behind its bridge. Its settings are the metadata of the apifw-appsec
 * plugin; its events are the data stream apifw-appsec-events, which the
 * bridge alone writes; its bridges report their state on a headless
 * Service. Answered under /ui/fw/ai, inside the firewall's handler, so that
 * the session, role and same-origin checks are the firewall's (app.mjs).
 *
 * Who may change what:
 *   editor  thresholds, exceptions and trusted sources: what AI Shield
 *           blocks for
 *   admin   that as well, and whether it inspects at all, in which mode,
 *           and what it never sees (the bypass list)
 * Everyone signed in may read the settings and the counts. The events
 * themselves, which name paths, clients and what was sent, need the events
 * permission (admin and editor), as the firewall's do.
 */
import { randomBytes } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';

import { counts, eventWindow, FwError, histogram, iso, ms, prune, ranked, request, timelineOf } from './firewall.mjs';

const METADATA = 'apifw-appsec';
const EVENTS = 'apifw-appsec-events';
const HISTORY_KEY = 'appsec-history';
const HISTORY_MAX = 200;
export const MODES = ['off', 'monitor', 'blocking'];
export const CONFIDENCES = ['medium', 'high', 'critical'];
export const ACTIONS = ['accept', 'skip', 'suppress_log', 'drop'];
/** Findings: what the Overview counts and an exception is tried on. */
export const KINDS = ['block', 'detection', 'late'];
/** The Events page shows every request, those without a finding too. */
export const EVENT_KINDS = [...KINDS, 'access'];
export const DECISIONS = ['blocked', 'would_block', 'detected', 'passed_late', 'clean', 'not_inspected'];
export const AGENT_CONFIDENCES = ['low', 'medium', 'high', 'very_high'];
const POLICY_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const EXCEPTION_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const COUNTRY_RE = /^[A-Z]{2}$/;
const TEXT_RE = /^[\w .:/@+-]{1,128}$/;
const REPORT_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];
const APPSEC_PATH_RE = /^[\x21-\x7e]{1,512}$/;
const REPORT_MAX = 2000;
const MAX_EXCEPTIONS = 500;
const MAX_LIST = 100;
const MAX_PATTERN = 512;
const MAX_VALUE = 2048; // longest event value a pattern is tested against
// how far back an exception's preview looks, and how many events it reads
const PREVIEW_DAYS = 7;
const PREVIEW_SIZE = 5000;

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const bad = (field) => {
  throw new FwError(400, 'invalid_settings', field);
};

/** An address, or a network in CIDR form. */
export const sourceOk = (s) => {
  if (typeof s !== 'string') return false;
  const [addr, mask, extra] = s.split('/');
  const v = isIP(addr);
  if (!v || extra !== undefined) return false;
  if (mask === undefined) return true;
  return /^\d{1,3}$/.test(mask) && Number(mask) <= (v === 4 ? 32 : 128);
};

// Length of an open-ended quantifier (* + {n,}) at s[i], or 0 if there is none
// there. {n} and {n,m} are bounded and do not count.
const unboundedAt = (s, i) => {
  const c = s[i];
  if (c === '*' || c === '+') return 1;
  const m = c === '{' ? /^\{\d*,\}/.exec(s.slice(i)) : null;
  return m ? m[0].length : 0;
};

/**
 * Rejects a pattern whose backtracking can blow up: an open-ended quantifier
 * applied to a group that itself holds an open-ended quantifier, e.g. (a+)+ or
 * (.*)* . The bridge runs patterns with RE2 (linear time); the console compiles
 * them with the backtracking RegExp, so a crafted tuning pattern could freeze
 * it (ReDoS). Character classes and escapes are skipped so [a-z]+ stays legal.
 */
const safePattern = (s) => {
  const stack = []; // whether each open group's body holds an open-ended quantifier
  let body = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '\\') { i += 1; continue; }
    if (c === '[') { // skip a character class
      i += 1; if (s[i] === '^') i += 1; if (s[i] === ']') i += 1;
      while (i < s.length && s[i] !== ']') { if (s[i] === '\\') i += 1; i += 1; }
      continue;
    }
    if (c === '(') { stack.push(body); body = false; continue; }
    if (c === ')') {
      const inner = body;
      const q = unboundedAt(s, i + 1);
      body = stack.pop() || false;
      if (q) { if (inner) return false; body = true; i += q; } // group is itself an open-ended repeat
      continue;
    }
    const q = unboundedAt(s, i);
    if (q) { body = true; i += q - 1; }
  }
  return true;
};

/**
 * A pattern the bridge and the agent will take: a regular expression without
 * lookaround or backreferences (which the bridge's RE2 refuses) and without a
 * catastrophic-backtracking shape (which would hang the console's RegExp).
 */
export const patternOk = (s) => {
  if (typeof s !== 'string' || !s || s.length > MAX_PATTERN) return false;
  if (/\(\?<?[=!]|\\[1-9]/.test(s)) return false;
  if (!safePattern(s)) return false;
  try {
    new RegExp(s);
    return true;
  } catch {
    return false;
  }
};

const strings = (v, field, ok) => {
  if (v === undefined) return undefined;
  if (!Array.isArray(v) || v.length > MAX_LIST || v.some((x) => typeof x !== 'string' || !x || (ok && !ok(x)))) bad(field);
  return v.length ? [...new Set(v)] : undefined;
};

/** One exception, as the bridge will render it into the agent's policy. */
export const validateException = (e, field = 'exception', seen = new Set()) => {
  if (!isObject(e)) bad(field);
  if (typeof e.id !== 'string' || !EXCEPTION_RE.test(e.id) || seen.has(e.id)) bad(`${field}.id`);
  seen.add(e.id);
  if (!ACTIONS.includes(e.action)) bad(`${field}.action`);
  if (!isObject(e.match)) bad(`${field}.match`);
  const match = prune({
    url: strings(e.match.url, `${field}.match.url`, patternOk),
    param_name: strings(e.match.param_name, `${field}.match.param_name`, patternOk),
    param_value: strings(e.match.param_value, `${field}.match.param_value`, patternOk),
    source_ip: strings(e.match.source_ip, `${field}.match.source_ip`, sourceOk),
    country: strings(e.match.country, `${field}.match.country`, (c) => COUNTRY_RE.test(c)),
  });
  if (!Object.keys(match).length) bad(`${field}.match`);
  // what is skipped is a parameter: the bridge refuses a skip that names none
  if (e.action === 'skip' && !match.param_name && !match.param_value) bad(`${field}.match`);
  const out = { id: e.id, action: e.action, match };
  out.policies = strings(e.policies, `${field}.policies`, (p) => POLICY_RE.test(p));
  if (e.expires !== undefined && e.expires !== null && e.expires !== '') {
    if (typeof e.expires !== 'string' || Number.isNaN(Date.parse(e.expires))) bad(`${field}.expires`);
    out.expires = new Date(e.expires).toISOString();
  }
  for (const [k, max] of [['comment', 500], ['by', 120], ['at', 40]]) {
    if (e[k] === undefined) continue;
    if (typeof e[k] !== 'string' || e[k].length > max) bad(`${field}.${k}`);
    out[k] = e[k];
  }
  return prune(out);
};

/** AI Shield's settings, as the gateway and the bridge read them. */
export const validateSettings = (v) => {
  if (!isObject(v)) bad('settings');
  if (v.enabled !== undefined && typeof v.enabled !== 'boolean') bad('enabled');
  const out = { enabled: v.enabled === true };
  if (v.mode !== undefined) {
    if (!MODES.includes(v.mode)) bad('mode');
    out.mode = v.mode;
  }
  if (v.confidence !== undefined) {
    if (!CONFIDENCES.includes(v.confidence)) bad('confidence');
    out.confidence = v.confidence;
  }
  if (v.policies !== undefined) {
    if (!isObject(v.policies) || Object.keys(v.policies).length > MAX_EXCEPTIONS) bad('policies');
    out.policies = {};
    for (const [id, p] of Object.entries(v.policies)) {
      if (!POLICY_RE.test(id) || !isObject(p)) bad(`policies.${id}`);
      if (p.mode !== undefined && !MODES.includes(p.mode)) bad(`policies.${id}.mode`);
      if (p.confidence !== undefined && !CONFIDENCES.includes(p.confidence)) bad(`policies.${id}.confidence`);
      out.policies[id] = { mode: p.mode, confidence: p.confidence };
    }
  }
  if (v.exceptions !== undefined) {
    if (!Array.isArray(v.exceptions) || v.exceptions.length > MAX_EXCEPTIONS) bad('exceptions');
    const seen = new Set();
    out.exceptions = v.exceptions.map((e, i) => validateException(e, `exceptions.${i}`, seen));
  }
  out.trusted_sources = strings(v.trusted_sources, 'trusted_sources', sourceOk);
  if (v.bypass !== undefined) {
    if (!isObject(v.bypass)) bad('bypass');
    out.bypass = {
      routes: strings(v.bypass.routes, 'bypass.routes', (r) => TEXT_RE.test(r)),
      paths: strings(v.bypass.paths, 'bypass.paths', (p) => p.startsWith('/') && p.length <= 512),
      sources: strings(v.bypass.sources, 'bypass.sources', sourceOk),
    };
  }
  return prune(out);
};

/**
 * What only an administrator may change: whether AI Shield inspects, in
 * which mode, and what it never sees.
 */
const adminPart = (s) =>
  JSON.stringify({
    enabled: !!s?.enabled,
    mode: s?.mode || 'monitor',
    modes: Object.entries(s?.policies || {})
      .filter(([, p]) => p?.mode)
      .map(([id, p]) => [id, p.mode])
      .sort(),
    bypass: s?.bypass || null,
  });

/** In a few words, what settings do, for the history. */
export const describeSettings = (s) => {
  if (!s?.enabled) return 'off';
  const parts = [s.mode || 'monitor'];
  if (s.confidence) parts.push(`from ${s.confidence} confidence`);
  const own = Object.keys(s.policies || {}).length;
  if (own) parts.push(`${own} ${own === 1 ? 'policy' : 'policies'} with settings of their own`);
  const n = (s.exceptions || []).length;
  if (n) parts.push(`${n} ${n === 1 ? 'exception' : 'exceptions'}`);
  return parts.join(', ');
};

/** The filters of the events page as an OpenSearch query; { error } when one is not well formed. */
export const aiEventQuery = (q) => {
  const filter = [{ terms: { kind: EVENT_KINDS } }];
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
  const terms = (param, field, allowed) => {
    const vs = q.getAll(param).filter(Boolean);
    if (vs.some((v) => !allowed.includes(v))) return false;
    if (vs.length) filter.push({ terms: { [field]: vs } });
    return true;
  };
  if (!terms('kind', 'kind', EVENT_KINDS)) return { error: 'kind' };
  if (!terms('decision', 'ai.decision', DECISIONS)) return { error: 'decision' };
  if (!terms('confidence', 'ai.confidence', AGENT_CONFIDENCES)) return { error: 'confidence' };
  if (!term('type', 'ai.incident_types', (v) => TEXT_RE.test(v))) return { error: 'type' };
  if (!term('ip', 'source.ip', sourceOk)) return { error: 'ip' };
  if (!term('route', 'route.id', (v) => TEXT_RE.test(v))) return { error: 'route' };
  if (!term('policy', 'policy.id', (v) => POLICY_RE.test(v))) return { error: 'policy' };
  if (!term('incident', 'request.incident_id', (v) => /^AFW-[0-9A-F]{16}$/.test(v))) return { error: 'incident' };
  const method = q.get('method')?.trim();
  if (method) {
    if (!REPORT_METHODS.includes(method.toUpperCase())) return { error: 'method' };
    filter.push({ term: { 'request.method': method.toUpperCase() } });
  }
  const path = q.get('path')?.trim();
  if (path) {
    if (!APPSEC_PATH_RE.test(path)) return { error: 'path' };
    filter.push({ prefix: { 'request.path': path } });
  }
  const text = q.get('q')?.trim();
  const must = [];
  if (text) {
    if (text.length > 200) return { error: 'q' };
    must.push({
      simple_query_string: {
        query: text,
        fields: ['request.path', 'request.id', 'ai.incident', 'ai.parameter', 'ai.sample', 'ai.incident_type'],
        default_operator: 'and',
      },
    });
  }
  const lim = q.get('limit');
  if (lim !== null) {
    const n = Math.trunc(Number(lim));
    if (!(n >= 1 && n <= REPORT_MAX)) return { error: 'limit' };
    return { query: { bool: { filter, must } }, from: 0, size: n };
  }
  const size = 50;
  const page = Math.trunc(Number(q.get('page') || 1));
  if (!(page >= 1 && page * size <= 10_000)) return { error: 'page' };
  return { query: { bool: { filter, must } }, from: (page - 1) * size, size };
};

/** Whether an exception would have matched an event, by what the event keeps of the request. */
export const exceptionMatches = (match, policies, ev) => {
  if (policies?.length && !policies.includes(String(ev?.policy?.id || '').split('+')[0])) return false;
  // Cap the tested value: patterns are already validated (patternOk) against
  // catastrophic backtracking, and a bounded input keeps even a linear match cheap.
  const any = (patterns, value) => !patterns || (value !== undefined && patterns.some((p) => new RegExp(p).test(String(value).slice(0, MAX_VALUE))));
  if (!any(match.url, ev?.request?.path)) return false;
  if (!any(match.param_name, ev?.ai?.parameter)) return false;
  if (!any(match.param_value, ev?.ai?.sample)) return false;
  if (match.source_ip) {
    const ip = ev?.source?.ip;
    const v = isIP(ip || '');
    if (!v) return false;
    const list = new BlockList();
    for (const s of match.source_ip) {
      const [addr, mask] = s.split('/');
      const type = isIP(addr) === 6 ? 'ipv6' : 'ipv4';
      if (mask === undefined) list.addAddress(addr, type);
      else list.addSubnet(addr, Number(mask), type);
    }
    if (!list.check(ip, v === 6 ? 'ipv6' : 'ipv4')) return false;
  }
  return true;
};

/** What an event shows of AI Shield's finding, for the list and the drawer. */
const eventOf = (hit) => {
  const e = hit?._source || {};
  return { ...e, _id: hit?._id };
};

/**
 * cfg: { firewall: { appsecUrl, opensearch } }
 * deps: { admin, events, store, now, resolveHosts }: admin and events are the
 * firewall module's clients of the Admin API and the event store; store is
 * the console's own, which keeps the history of changes.
 */
export const createAppsec = (cfg, deps) => {
  const fw = cfg.firewall || {};
  const now = deps.now || (() => Date.now());
  const admin = deps.admin;
  const resolveHosts = deps.resolveHosts || (async (host) => (await lookup(host, { all: true })).map((a) => a.address));

  const need = (s, ...roles) => {
    if (!roles.includes(s.role)) throw new FwError(403, 'forbidden');
  };
  const reasonOf = (b) => {
    const r = typeof b?.reason === 'string' ? b.reason.trim() : '';
    if (!r) throw new FwError(400, 'reason_required');
    if (r.length > 500) throw new FwError(400, 'invalid_request', 'reason');
    return r;
  };

  // ---------- settings ----------
  const current = async () => {
    const item = await admin('GET', `/plugin_metadata/${METADATA}`);
    const v = item?.value;
    if (!isObject(v)) return { settings: null, revision: '', note: null };
    const { id: _i, create_time: _c, update_time: _u, reason, by, at, ...rest } = v;
    return { settings: prune(rest), revision: String(item.modifiedIndex ?? ''), note: prune({ reason, by, at }) || null };
  };

  const history = async () => {
    const rec = deps.store ? await deps.store.get('meta', HISTORY_KEY) : null;
    return Array.isArray(rec?.list) ? rec.list : [];
  };

  /** Writes settings and returns them with the revision the gateway now holds them at. */
  const write = async (next, s, reason) => {
    const stamp = { reason, by: s.name.slice(0, 120), at: new Date(now()).toISOString() };
    await admin('PUT', `/plugin_metadata/${METADATA}`, { ...next, ...stamp });
    const after = await current();
    if (deps.store) {
      const list = [{ ...stamp, revision: after.revision, summary: describeSettings(next) }, ...(await history())].slice(0, HISTORY_MAX);
      await deps.store.put('meta', { username: HISTORY_KEY, list });
    }
    return after;
  };

  // ---------- bridges ----------
  const bridgeBase = (address) => {
    const u = new URL(fw.appsecUrl);
    return `${u.protocol}//${isIP(address) === 6 ? `[${address}]` : address}:${u.port || (u.protocol === 'https:' ? 443 : 80)}`;
  };
  /** One entry per bridge: the Service is headless, so its name resolves to every pod. */
  const bridges = async () => {
    if (!fw.appsecUrl) return { configured: false, list: [] };
    let hosts;
    try {
      hosts = await resolveHosts(new URL(fw.appsecUrl).hostname);
    } catch (e) {
      return { configured: true, error: e.code || e.message, list: [] };
    }
    const one = async (address) => {
      try {
        const r = await request(`${bridgeBase(address)}/status`, { timeoutMs: 3000, headers: fw.appsecToken ? { authorization: `Bearer ${fw.appsecToken}` } : {} });
        if (r.status !== 200 || !isObject(r.data)) throw new Error(`HTTP ${r.status}`);
        const d = r.data;
        return {
          address,
          reachable: true,
          ready: !!d.ready,
          state: d.state || '',
          since: d.since || null,
          version: d.version || '',
          agent: {
            running: !!d.agent?.running,
            restarts: d.agent?.restarts ?? 0,
            emulated: !!d.agent?.emulated,
            policyRevision: d.agent?.policy_revision || '',
            policyPending: d.agent?.policy_pending || '',
            policyError: d.agent?.policy_error || '',
            policyAppliedAt: d.agent?.policy_applied_at || null,
          },
          settings: { revision: d.settings?.revision || '', error: d.settings?.error || '', lastSync: d.settings?.last_sync || null },
          workers: d.workers || null,
          window: d.last_window || null,
          eventsPending: d.events_pending ?? null,
        };
      } catch (e) {
        return { address, reachable: false, ready: false, error: e.code || e.message };
      }
    };
    return { configured: true, list: await Promise.all(hosts.slice(0, 50).map(one)) };
  };

  // ---------- events ----------
  const search = async (body) => {
    const r = await deps.events('POST', `/${EVENTS}/_search`, body);
    if (r.status === 404) return { hits: { total: { value: 0 }, hits: [] }, aggregations: {} };
    if (r.status !== 200) throw new FwError(502, 'events_unavailable', `HTTP ${r.status}`);
    return r.data;
  };

  const exceptionsOf = (settings) => (Array.isArray(settings?.exceptions) ? settings.exceptions : []);

  const routes = {
    'GET status': async () => {
      const [cur, force, list] = await Promise.all([current(), admin('GET', '/plugin_metadata/apifw'), bridges()]);
      return {
        settings: cur.settings,
        revision: cur.revision,
        note: cur.note,
        switch: force?.value?.force || { mode: 'none' },
        bridges: list,
        events: !!fw.opensearch?.url,
      };
    },

    'GET settings': async () => current(),

    'PUT settings': async ({ s, readJson, audit }) => {
      need(s, 'admin', 'editor');
      const b = await readJson(512 * 1024);
      const reason = reasonOf(b);
      const next = validateSettings(b?.settings);
      const cur = await current();
      if (String(b?.revision ?? '') !== cur.revision) throw new FwError(409, 'conflict', cur.revision);
      if (adminPart(cur.settings) !== adminPart(next)) need(s, 'admin');
      const after = await write(next, s, reason);
      audit({ event: 'appsec_settings', revision: after.revision, summary: describeSettings(next), reason });
      return after;
    },

    // One-click suppress: an exception added from an event.
    'POST exceptions': async ({ s, readJson, audit }) => {
      need(s, 'admin', 'editor');
      const b = await readJson(64 * 1024);
      const reason = reasonOf(b);
      const cur = await current();
      if (b?.revision !== undefined && String(b.revision) !== cur.revision) throw new FwError(409, 'conflict', cur.revision);
      const list = exceptionsOf(cur.settings);
      // An exception that already does the same thing (same action, match and
      // policies) is not added again: the existing one is returned, so adding
      // the same suppression twice does not pile up duplicates.
      const normMatch = (m) =>
        JSON.stringify(Object.entries(m || {}).sort().map(([k, v]) => [k, [...(Array.isArray(v) ? v : [v])].sort()]));
      const normPol = (p) => JSON.stringify([...(p || [])].sort());
      const want = b?.exception || {};
      const same = list.find(
        (e) => e.action === want.action && normMatch(e.match) === normMatch(want.match) && normPol(e.policies) === normPol(want.policies),
      );
      if (same) return { exception: same, revision: cur.revision };
      const id = b?.exception?.id || `x-${randomBytes(4).toString('hex')}`;
      const exception = validateException(
        { ...b?.exception, id, by: s.name.slice(0, 120), at: new Date(now()).toISOString() },
        'exception',
        new Set(list.map((e) => e.id))
      );
      if (list.length >= MAX_EXCEPTIONS) throw new FwError(400, 'invalid_settings', 'exceptions');
      const next = validateSettings({ ...(cur.settings || { enabled: false }), exceptions: [...list, exception] });
      const after = await write(next, s, reason);
      audit({ event: 'appsec_exception_added', id, action: exception.action, revision: after.revision, reason });
      return { exception, revision: after.revision };
    },

    'POST exceptions/preview': async ({ s, readJson }) => {
      need(s, 'admin', 'editor');
      const b = await readJson(64 * 1024);
      const probe = validateException({ id: 'preview', action: b?.action || 'accept', match: b?.match, policies: b?.policies });
      const d = await search({
        size: PREVIEW_SIZE,
        track_total_hits: true,
        sort: [{ '@timestamp': 'desc' }],
        _source: ['request.path', 'ai.parameter', 'ai.sample', 'source.ip', 'policy.id'],
        query: { bool: { filter: [{ terms: { kind: KINDS } }, { range: { '@timestamp': { gte: iso(now() - PREVIEW_DAYS * 86_400_000) } } }] } },
      });
      const hits = d.hits?.hits || [];
      return {
        days: PREVIEW_DAYS,
        examined: hits.length,
        total: d.hits?.total?.value ?? hits.length,
        matched: hits.filter((h) => exceptionMatches(probe.match, probe.policies, h._source)).length,
        // what the events do not record cannot be previewed
        unsupported: probe.match.country ? ['country'] : [],
      };
    },

    'GET events': async ({ s, query }) => {
      need(s, 'admin', 'editor');
      const q = aiEventQuery(query);
      if (q.error) throw new FwError(400, 'invalid_request', q.error);
      const d = await search({ ...q, sort: [{ '@timestamp': 'desc' }], track_total_hits: true });
      return { total: d.hits?.total?.value ?? 0, events: (d.hits?.hits || []).map(eventOf) };
    },

    'GET overview': async ({ query }) => {
      const w = eventWindow(query.get('range'), now());
      if (!w) throw new FwError(400, 'invalid_request', 'range');
      const inWindow = { range: { '@timestamp': { gte: iso(w.start), lt: iso(w.end) } } };
      const byDecision = { terms: { field: 'ai.decision', size: 10 } };
      const d = await search({
        size: 0,
        track_total_hits: false,
        query: { bool: { filter: [inWindow] } },
        aggs: {
          findings: {
            filter: { terms: { kind: KINDS } },
            aggs: {
              decisions: byDecision,
              timeline: histogram(w, { decisions: byDecision }),
              types: { terms: { field: 'ai.incident_type', size: 8 } },
              confidence: { terms: { field: 'ai.confidence', size: 5 } },
              routes: { terms: { field: 'route.id', size: 8 }, aggs: { decisions: byDecision } },
              sources: { terms: { field: 'source.ip', size: 8 } },
              // what AI Shield caught, and what Coraza made of the same requests
              coverage: {
                filter: { terms: { 'ai.decision': ['blocked', 'would_block'] } },
                aggs: { coraza: { terms: { field: 'coraza.disposition', size: 10 } } },
              },
              late: { filter: { term: { kind: 'late' } }, aggs: { would: { terms: { field: 'ai.would', size: 3 } } } },
            },
          },
          stats: {
            filter: { term: { kind: 'stats' } },
            aggs: {
              inspected: { sum: { field: 'stats.inspected' } },
              blocking: { sum: { field: 'stats.blocking' } },
              observed: { sum: { field: 'stats.observed' } },
              drops: { sum: { field: 'stats.drops' } },
              late: { sum: { field: 'stats.late' } },
              overloaded: { sum: { field: 'stats.overloaded' } },
              unavailable: { sum: { field: 'stats.unavailable' } },
              // each minute's median, weighted by what it inspected: a minute
              // that inspected nothing has none, and must not count as 0 ms
              p50: { weighted_avg: { value: { field: 'stats.agent_p50_ms' }, weight: { field: 'stats.inspected' } } },
              p95: { max: { field: 'stats.agent_p95_ms' } },
              timeline: histogram(w, { inspected: { sum: { field: 'stats.inspected' } }, drops: { sum: { field: 'stats.drops' } } }),
            },
          },
        },
      });
      const f = d.aggregations?.findings;
      const st = d.aggregations?.stats;
      const n = (agg) => Math.round(agg?.value ?? 0);
      const coraza = counts(f?.coverage?.coraza);
      const caughtByBoth = (coraza.blocked || 0) + (coraza.monitored || 0) + (coraza.staged || 0);
      return {
        window: { range: w.range, step: w.step, start: w.start, end: w.end },
        decisions: counts(f?.decisions),
        timeline: timelineOf(f?.timeline, w, (b) => ({ d: counts(b?.decisions) })),
        types: ranked(f?.types),
        confidence: counts(f?.confidence),
        routes: (f?.routes?.buckets || []).map((b) => ({ id: b.key, n: b.doc_count, d: counts(b.decisions) })),
        sources: ranked(f?.sources),
        coverage: { caught: f?.coverage?.doc_count ?? 0, coraza, both: caughtByBoth, aiOnly: (f?.coverage?.doc_count ?? 0) - caughtByBoth },
        late: { n: f?.late?.doc_count ?? 0, would: counts(f?.late?.would) },
        totals: {
          inspected: n(st?.inspected),
          blocking: n(st?.blocking),
          observed: n(st?.observed),
          drops: n(st?.drops),
          late: n(st?.late),
          overloaded: n(st?.overloaded),
          unavailable: n(st?.unavailable),
          agentP50: ms(st?.p50?.value),
          agentP95: ms(st?.p95?.value),
        },
        activity: timelineOf(st?.timeline, w, (b) => ({ inspected: n(b?.inspected), drops: n(b?.drops) })),
      };
    },

    'GET history': async () => ({ list: await history() }),
  };

  /** Answers /ui/fw/ai/<sub>; returns the JSON body or throws FwError. */
  const handle = async ({ method, sub, ...ctx }) => {
    need(ctx.s, 'admin', 'editor', 'viewer');
    const path = sub.split('/').filter(Boolean).join('/');
    if (routes[`${method} ${path}`]) return routes[`${method} ${path}`](ctx);
    const ev = /^events\/([^/]+)$/.exec(path);
    if (ev && method === 'GET') {
      need(ctx.s, 'admin', 'editor');
      if (!/^[\w:.-]{1,200}$/.test(ev[1])) throw new FwError(400, 'invalid_request', 'id');
      const d = await search({ size: 1, query: { bool: { filter: [{ term: { event_id: ev[1] } }] } } });
      const hit = d.hits?.hits?.[0];
      if (!hit) throw new FwError(404, 'not_found');
      return { event: eventOf(hit) };
    }
    const ex = /^exceptions\/([^/]+)$/.exec(path);
    if (ex && method === 'DELETE') {
      need(ctx.s, 'admin', 'editor');
      if (!EXCEPTION_RE.test(ex[1])) throw new FwError(400, 'invalid_request', 'id');
      const b = await ctx.readJson(16 * 1024);
      const reason = reasonOf(b);
      const cur = await current();
      const list = exceptionsOf(cur.settings);
      if (!list.some((e) => e.id === ex[1])) throw new FwError(404, 'not_found');
      const after = await write(validateSettings({ ...cur.settings, exceptions: list.filter((e) => e.id !== ex[1]) }), ctx.s, reason);
      ctx.audit({ event: 'appsec_exception_removed', id: ex[1], revision: after.revision, reason });
      return { revision: after.revision };
    }
    throw new FwError(404, 'not_found');
  };

  return { handle };
};
