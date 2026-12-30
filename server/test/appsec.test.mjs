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
// AI Shield in the console: its settings, who may change which, its events,
// and its bridges, under /ui/fw/ai.
import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, it } from 'node:test';

import { editorRefusal } from '../admin-guard.mjs';
import { aiEventQuery, exceptionMatches, patternOk, sourceOk, validateException, validateSettings } from '../appsec.mjs';
import { H, listen, login, post, startApp } from './helpers.mjs';

const NEW_PW = 'Gateway-Secure-2026';

describe('AI Shield settings', () => {
  it('takes settings as the gateway and the bridge read them, and leaves out what is empty', () => {
    const s = validateSettings({
      enabled: true,
      mode: 'blocking',
      confidence: 'high',
      policies: { selfcare: { mode: 'monitor' }, partner: {} },
      exceptions: [
        { id: 'search-box', action: 'skip', match: { url: ['^/api/v1/search$'], param_name: ['^q$'] }, expires: '2027-01-31', comment: 'markup' },
      ],
      trusted_sources: [],
      bypass: { routes: ['health'], paths: [], sources: ['10.0.0.0/8', '2001:db8::/32'] },
    });
    assert.deepEqual(s, {
      enabled: true,
      mode: 'blocking',
      confidence: 'high',
      policies: { selfcare: { mode: 'monitor' } },
      exceptions: [{ id: 'search-box', action: 'skip', match: { url: ['^/api/v1/search$'], param_name: ['^q$'] }, expires: '2027-01-31T00:00:00.000Z', comment: 'markup' }],
      bypass: { routes: ['health'], sources: ['10.0.0.0/8', '2001:db8::/32'] },
    });
    assert.deepEqual(validateSettings({}), { enabled: false });
  });

  it('refuses what the bridge would refuse, naming the field', () => {
    const cases = [
      [{ enabled: 'yes' }, 'enabled'],
      [{ mode: 'block' }, 'mode'],
      [{ confidence: 'very_high' }, 'confidence'],
      [{ policies: { 'Self Care': {} } }, 'policies.Self Care'],
      [{ policies: { p: { mode: 'always' } } }, 'policies.p.mode'],
      [{ exceptions: [{ id: 'x', action: 'ignore', match: { url: ['/x'] } }] }, 'exceptions.0.action'],
      [{ exceptions: [{ id: 'x', action: 'accept', match: {} }] }, 'exceptions.0.match'],
      [{ exceptions: [{ id: 'x', action: 'skip', match: { url: ['/x'] } }] }, 'exceptions.0.match'],
      [{ exceptions: [{ id: 'x', action: 'accept', match: { url: ['(?=x)'] } }] }, 'exceptions.0.match.url'],
      [{ exceptions: [{ id: 'x', action: 'accept', match: { url: ['['] } }] }, 'exceptions.0.match.url'],
      [{ exceptions: [{ id: 'x', action: 'accept', match: { source_ip: ['10.0.0.0/33'] } }] }, 'exceptions.0.match.source_ip'],
      [{ exceptions: [{ id: 'x', action: 'accept', match: { country: ['bd'] } }] }, 'exceptions.0.match.country'],
      [{ exceptions: [{ id: 'x', action: 'accept', match: { url: ['/a'] } }, { id: 'x', action: 'accept', match: { url: ['/b'] } }] }, 'exceptions.1.id'],
      [{ exceptions: [{ id: 'x', action: 'accept', match: { url: ['/a'] }, comment: 'c'.repeat(501) }] }, 'exceptions.0.comment'],
      [{ exceptions: [{ id: 'x', action: 'accept', match: { url: ['/a'] }, expires: 'soon' }] }, 'exceptions.0.expires'],
      [{ bypass: { paths: ['internal'] } }, 'bypass.paths'],
      [{ trusted_sources: ['not an address'] }, 'trusted_sources'],
      ['settings', 'settings'],
    ];
    for (const [v, field] of cases) {
      assert.throws(() => validateSettings(v), (e) => e.code === 'invalid_settings' && e.detail === field, JSON.stringify(v));
    }
  });

  it('knows addresses, networks and the patterns RE2 takes', () => {
    for (const s of ['10.1.2.3', '10.0.0.0/8', '::1', '2001:db8::/32']) assert.equal(sourceOk(s), true, s);
    for (const s of ['10.0.0.0/33', '10.0.0.0/8/1', 'example.org', '', '2001:db8::/129']) assert.equal(sourceOk(s), false, s);
    for (const p of ['^/api$', 'q', '[a-z]+']) assert.equal(patternOk(p), true, p);
    for (const p of ['(?=a)', '(?<!a)b', '(a)\\1', '', 'x'.repeat(513)]) assert.equal(patternOk(p), false, p);
  });

  it('refuses a catastrophic-backtracking (ReDoS) pattern but keeps safe repeats', () => {
    // nested open-ended quantifiers would freeze the console's RegExp
    for (const p of ['(a+)+', '(a*)*', '(.*)*', '(a+)*', '([a-z]+)+$', '(a{1,}){2,}']) assert.equal(patternOk(p), false, p);
    // a single open-ended quantifier, incl. over a group or class, is linear and allowed
    for (const p of ['(a|b)*', '(ab)+', '[a-z]+', 'a+b+', '^/api/v1/.*$', '(ab){2,4}']) assert.equal(patternOk(p), true, p);
  });

  it('matches an exception against what an event keeps of the request', () => {
    const ev = { request: { path: '/api/v1/search' }, ai: { parameter: 'q', sample: '<script>' }, source: { ip: '10.1.2.3' }, policy: { id: 'selfcare+partner' } };
    const ex = (match, policies) => exceptionMatches(validateException({ id: 'p', action: 'accept', match }).match, policies, ev);
    assert.equal(ex({ url: ['^/api/v1/search$'], param_name: ['^q$'] }), true);
    assert.equal(ex({ url: ['^/api/v1/other'] }), false);
    assert.equal(ex({ param_value: ['script'] }), true);
    assert.equal(ex({ source_ip: ['10.0.0.0/8'] }), true);
    assert.equal(ex({ source_ip: ['192.168.0.0/16', '2001:db8::/32'] }), false);
    assert.equal(ex({ url: ['/api'] }, ['selfcare']), true, 'the base policy of a request with add-ons');
    assert.equal(ex({ url: ['/api'] }, ['partner']), false);
  });

  it('turns the events page filters into a query, and refuses ill-formed ones', () => {
    const q = aiEventQuery(new URLSearchParams('decision=blocked&decision=would_block&confidence=very_high&ip=10.0.0.0/8&policy=selfcare&q=union&page=2'));
    assert.deepEqual(q.query.bool.filter.slice(2), [
      { terms: { 'ai.decision': ['blocked', 'would_block'] } },
      { terms: { 'ai.confidence': ['very_high'] } },
      { term: { 'source.ip': '10.0.0.0/8' } },
      { term: { 'policy.id': 'selfcare' } },
    ]);
    assert.deepEqual(q.query.bool.filter[0], { terms: { kind: ['block', 'detection', 'late', 'access'] } }, 'every request, never the per-minute figures');
    assert.equal(q.query.bool.must[0].simple_query_string.query, 'union');
    assert.deepEqual([q.from, q.size], [50, 50]);
    for (const [s, error] of [['decision=all', 'decision'], ['ip=nowhere', 'ip'], ['page=300', 'page'], ['from=yesterday', 'time'], ['incident=AFW-1', 'incident']]) {
      assert.equal(aiEventQuery(new URLSearchParams(s)).error, error, s);
    }
  });
});

/** An Admin API that stores what it is given, as APISIX does. */
const gateway = async () => {
  const db = new Map();
  const seen = [];
  let rev = 200;
  const put = (path, value) => db.set(path, { key: `/apisix${path}`, value: { ...value, id: path.split('/')[2] }, modifiedIndex: ++rev });
  const { server, url } = await listen((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const path = decodeURIComponent(new URL(req.url, 'http://x').pathname).replace('/apisix/admin', '');
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks)) : undefined;
      seen.push({ method: req.method, path, body });
      const send = (status, v) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(v));
      const segs = path.split('/').filter(Boolean);
      if (req.method === 'GET' && segs.length === 1) return send(200, { total: 0, list: [] });
      const key = `/${segs.slice(0, 2).join('/')}`;
      if (req.method === 'GET') return db.has(key) ? send(200, db.get(key)) : send(404, { message: 'Key not found' });
      if (req.method === 'PUT') put(key, body);
      if (req.method === 'DELETE') db.delete(key);
      return send(200, db.get(key) || {});
    });
  });
  return { db, seen, put, url, close: () => new Promise((r) => { server.close(r); server.closeAllConnections(); }) };
};

describe('AI Shield endpoints', () => {
  let a, gw, os, bridge;
  const cookies = {};
  const searches = [];
  let hits = [];
  const call = async (path, { role = 'admin', method = 'GET', body, headers = H } = {}) =>
    fetch(`${a.url}${path}`, { method, headers: { ...headers, cookie: cookies[role] }, body: body === undefined ? undefined : JSON.stringify(body) });

  before(async () => {
    gw = await gateway();
    os = await listen((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        searches.push({ path: req.url, body: JSON.parse(Buffer.concat(chunks).toString() || '{}') });
        res.writeHead(200, { 'content-type': 'application/json' }).end(
          JSON.stringify({ hits: { total: { value: hits.length }, hits }, aggregations: {} })
        );
      });
    });
    bridge = await listen((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' }).end(
        JSON.stringify({
          version: 'b1', pod: 'coraza-backend-0', ready: true, state: 'ready',
          agent: { running: true, restarts: 1, emulated: false, policy_revision: '203', policy_pending: '204' },
          settings: { revision: '204', last_sync: '2026-12-27T10:00:00Z' },
          workers: { blocking: 2, observe: 1, queue_depth: 0, queue_capacity: 2000 },
          last_window: { window_s: 60, inspected: 900, drops: 3 },
        })
      );
    });
    a = await startApp(
      { adminUrl: gw.url, firewall: { appsecUrl: `http://coraza-appsec:${new URL(bridge.url).port}`, opensearch: { url: os.url } } },
      { appsec: { resolveHosts: async () => ['127.0.0.1'] } }
    );
    const signIn = async (user, pw) => {
      const first = await login(a.url, user, pw);
      const r = await post(`${a.url}/ui/auth/change-password`, { currentPassword: pw, newPassword: NEW_PW }, { cookie: first.cookie });
      return r.headers.getSetCookie()[0].split(';')[0];
    };
    cookies.admin = await signIn('admin', 'admin');
    for (const role of ['editor', 'viewer']) {
      const r = await call('/ui/auth/users', { method: 'POST', body: { username: role, role } });
      cookies[role] = await signIn(role, (await r.json()).temporaryPassword);
    }
  });
  after(async () => {
    await a.close();
    await gw.close();
    for (const x of [os, bridge]) await new Promise((r) => { x.server.close(r); x.server.closeAllConnections(); });
  });
  beforeEach(() => {
    gw.db.clear();
    searches.length = 0;
    hits = [];
  });

  const settingsNow = async () => (await (await call('/ui/fw/ai/settings')).json());

  it('lets an administrator turn AI Shield on, and keeps who did it and why', async () => {
    const r = await call('/ui/fw/ai/settings', { method: 'PUT', body: { revision: '', reason: 'CHG-77', settings: { enabled: true, mode: 'blocking' } } });
    assert.equal(r.status, 200);
    const cur = await settingsNow();
    assert.deepEqual(cur.settings, { enabled: true, mode: 'blocking' });
    assert.equal(cur.note.reason, 'CHG-77');
    assert.equal(cur.note.by, 'admin');
    const { list } = await (await call('/ui/fw/ai/history', { role: 'viewer' })).json();
    assert.equal(list[0].summary, 'blocking');
    assert.equal(list[0].revision, cur.revision);
  });

  it('needs a reason, and refuses settings written over somebody else’s', async () => {
    assert.equal((await call('/ui/fw/ai/settings', { method: 'PUT', body: { revision: '', settings: { enabled: true } } })).status, 400);
    await call('/ui/fw/ai/settings', { method: 'PUT', body: { revision: '', reason: 'first', settings: { enabled: true } } });
    const stale = await call('/ui/fw/ai/settings', { method: 'PUT', body: { revision: '', reason: 'second', settings: { enabled: false } } });
    assert.equal(stale.status, 409);
    assert.equal((await stale.json()).error, 'conflict');
  });

  it('lets an editor tune what AI Shield blocks for, and not whether or how it inspects', async () => {
    gw.put('/plugin_metadata/apifw-appsec', { enabled: true, mode: 'monitor' });
    const { revision } = await settingsNow();
    const tuned = await call('/ui/fw/ai/settings', {
      role: 'editor', method: 'PUT',
      body: { revision, reason: 'fewer false positives', settings: { enabled: true, mode: 'monitor', confidence: 'critical' } },
    });
    assert.equal(tuned.status, 200);
    const now = await settingsNow();
    for (const settings of [
      { enabled: true, mode: 'blocking', confidence: 'critical' },
      { enabled: false, mode: 'monitor', confidence: 'critical' },
      { enabled: true, mode: 'monitor', confidence: 'critical', bypass: { routes: ['health'] } },
      { enabled: true, mode: 'monitor', confidence: 'critical', policies: { selfcare: { mode: 'off' } } },
    ]) {
      const r = await call('/ui/fw/ai/settings', { role: 'editor', method: 'PUT', body: { revision: now.revision, reason: 'x', settings } });
      assert.equal(r.status, 403, JSON.stringify(settings));
    }
    assert.equal((await call('/ui/fw/ai/settings', { role: 'viewer', method: 'PUT', body: { revision: now.revision, reason: 'x', settings: now.settings } })).status, 403);
  });

  it('adds an exception from an event in one call, and takes it away again', async () => {
    gw.put('/plugin_metadata/apifw-appsec', { enabled: true, mode: 'blocking' });
    const r = await call('/ui/fw/ai/exceptions', {
      role: 'editor', method: 'POST',
      body: { reason: 'the search box takes markup', exception: { action: 'skip', match: { url: ['^/api/v1/search$'], param_name: ['^q$'] }, policies: ['selfcare'] } },
    });
    assert.equal(r.status, 200);
    const { exception } = await r.json();
    assert.match(exception.id, /^x-[0-9a-f]{8}$/);
    assert.equal(exception.by, 'editor');
    const cur = await settingsNow();
    assert.deepEqual(cur.settings.exceptions.map((e) => e.id), [exception.id]);
    assert.equal(cur.settings.mode, 'blocking', 'the rest of the settings is kept');
    assert.equal((await call('/ui/fw/ai/exceptions', { role: 'viewer', method: 'POST', body: { reason: 'x', exception } })).status, 403);

    assert.equal((await call(`/ui/fw/ai/exceptions/${exception.id}`, { role: 'editor', method: 'DELETE', body: {} })).status, 400, 'a reason is needed');
    assert.equal((await call(`/ui/fw/ai/exceptions/${exception.id}`, { role: 'editor', method: 'DELETE', body: { reason: 'fixed' } })).status, 200);
    assert.equal((await settingsNow()).settings.exceptions, undefined);
    assert.equal((await call('/ui/fw/ai/exceptions/nope', { method: 'DELETE', body: { reason: 'x' } })).status, 404);
  });

  it('says how many of the last week’s events an exception would have covered', async () => {
    hits = [
      { _source: { request: { path: '/api/v1/search' }, ai: { parameter: 'q' }, source: { ip: '10.1.2.3' } } },
      { _source: { request: { path: '/api/v1/search' }, ai: { parameter: 'id' } } },
      { _source: { request: { path: '/api/v1/order' }, ai: { parameter: 'q' } } },
    ];
    const r = await call('/ui/fw/ai/exceptions/preview', { role: 'editor', method: 'POST', body: { match: { url: ['^/api/v1/search$'], param_name: ['^q$'] } } });
    assert.deepEqual(await r.json(), { days: 7, examined: 3, total: 3, matched: 1, unsupported: [] });
    assert.equal(searches[0].path, '/apifw-appsec-events/_search');
    assert.deepEqual(searches[0].body.query.bool.filter[0], { terms: { kind: ['block', 'detection', 'late'] } });
  });

  it('reads AI Shield’s own events, never the firewall’s', async () => {
    hits = [{ _id: 'u-1', _source: { event_id: 'u-1', kind: 'block', ai: { decision: 'blocked' } } }];
    const list = await (await call('/ui/fw/ai/events?decision=blocked', { role: 'editor' })).json();
    assert.deepEqual([list.total, list.events[0].kind], [1, 'block']);
    const one = await (await call('/ui/fw/ai/events/u-1', { role: 'editor' })).json();
    assert.equal(one.event.event_id, 'u-1');
    assert.equal((await call('/ui/fw/ai/events?decision=all')).status, 400);
    // a viewer sees the counts, not the requests
    for (const path of ['/ui/fw/ai/events', '/ui/fw/ai/events/u-1']) assert.equal((await call(path, { role: 'viewer' })).status, 403, path);
    assert.equal((await call('/ui/fw/ai/exceptions/preview', { role: 'viewer', method: 'POST', body: { match: { url: ['/x'] } } })).status, 403);
    assert.ok(searches.every((s) => s.path === '/apifw-appsec-events/_search'));
    const ov = await (await call('/ui/fw/ai/overview?range=24h', { role: 'viewer' })).json();
    assert.deepEqual(Object.keys(ov).sort(), ['activity', 'confidence', 'coverage', 'decisions', 'late', 'routes', 'sources', 'timeline', 'totals', 'types', 'window']);
    // requests without a finding are on the Events page only: never counted as findings, nor what an exception is tried on
    assert.deepEqual(searches.at(-1).body.aggs.findings.filter, { terms: { kind: ['block', 'detection', 'late'] } });
    // a minute that inspected nothing has no median, and must not count as 0 ms
    assert.deepEqual(searches.at(-1).body.aggs.stats.aggs.p50, { weighted_avg: { value: { field: 'stats.agent_p50_ms' }, weight: { field: 'stats.inspected' } } });
    assert.equal((await call('/ui/fw/ai/overview?range=3y')).status, 400);
  });

  it('reports each bridge, as its admin port says', async () => {
    const st = await (await call('/ui/fw/ai/status', { role: 'viewer' })).json();
    const b = st.bridges.list[0];
    assert.deepEqual([st.bridges.configured, b.reachable, b.state, b.agent.policyRevision, b.agent.policyPending, b.window.inspected], [true, true, 'ready', '203', '204', 900]);
    assert.deepEqual(st.switch, { mode: 'none' });
  });

  it('keeps an editor from writing AI Shield’s settings past the console', async () => {
    assert.equal(editorRefusal(['plugin_metadata', 'apifw-appsec'], { enabled: true }), 'firewall');
    assert.equal(editorRefusal(['routes', '1'], { plugins: { 'apifw-appsec': {} } }), 'firewall');
    const raw = await call('/apisix/admin/plugin_metadata/apifw-appsec', { role: 'editor', method: 'PUT', body: { enabled: true, mode: 'blocking' } });
    assert.equal(raw.status, 403);
    // and the console's own endpoints keep the same-origin check
    const forged = await call('/ui/fw/ai/settings', { method: 'PUT', headers: { 'content-type': 'application/json' }, body: { revision: '', reason: 'x', settings: { enabled: true } } });
    assert.equal(forged.status, 403);
  });
});
