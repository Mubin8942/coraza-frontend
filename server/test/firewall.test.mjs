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
// The API firewall in the console: who may change what, the ways around it,
// and the endpoints under /ui/fw.
import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, it } from 'node:test';

import { adminSegments, editorRefusal } from '../admin-guard.mjs';
import { createFirewall, decideAccess, engineFigures, enforcement, eventQuery, eventWindow, monitorWindow, parseMetrics, prune, validateAccess } from '../firewall.mjs';
import { H, listen, login, post, startApp } from './helpers.mjs';

const NEW_PW = 'Gateway-Secure-2026';
const policy = (id, over = {}) => ({
  format: 1,
  id,
  mode: 'monitor',
  waf: { crs_version: '4.31.0', blocking_paranoia: 1, inbound_threshold: 5, outbound_threshold: 4, request_body_limit: 131072 },
  ...over,
});

/** An Admin API that stores what it is given, like APISIX does. */
const gateway = async () => {
  const db = new Map();
  const seen = [];
  // (method, path) => true makes that call fail, to test what happens then
  const fail = [];
  let rev = 100;
  const put = (path, value) => db.set(path, { key: `/apisix${path}`, value: { ...value, id: path.split('/')[2] }, modifiedIndex: ++rev });
  const { server, url } = await listen((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const u = new URL(req.url, 'http://x');
      const path = decodeURIComponent(u.pathname).replace('/apisix/admin', '');
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks)) : undefined;
      seen.push({ method: req.method, path, body, key: req.headers['x-api-key'] });
      const send = (status, v) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(v));
      const segs = path.split('/').filter(Boolean);
      if (fail.some((f) => f(req.method, path))) {
        return path === '/stream_routes' ? send(400, { error_msg: 'stream mode is disabled, can not add stream routes' }) : send(500, { error_msg: 'etcd went away' });
      }
      if (req.method === 'GET' && segs.length === 1) {
        const list = [...db].filter(([k]) => k.startsWith(`/${segs[0]}/`)).map(([, v]) => v);
        return send(200, { total: list.length, list: list.length ? list : {} });
      }
      const key = `/${segs.slice(0, 2).join('/')}`;
      if (req.method === 'GET') return db.has(key) ? send(200, db.get(key)) : send(404, { message: 'Key not found' });
      if (req.method === 'PUT') put(key, body);
      if (req.method === 'DELETE') db.delete(key);
      if (req.method === 'PATCH') {
        // a sub path sets one value, as deep as it goes: /routes/1/labels/project
        const v = structuredClone(db.get(key)?.value || {});
        if (segs.length > 2) {
          let o = v;
          for (const k of segs.slice(2, -1)) o = o[k] = o[k] && typeof o[k] === 'object' ? o[k] : {};
          o[segs.at(-1)] = body;
        } else Object.assign(v, body);
        put(key, v);
      }
      return send(200, db.get(key) || {});
    });
  });
  return { db, seen, put, fail, url, close: () => new Promise((r) => { server.close(r); server.closeAllConnections(); }) };
};

const ruleOf = (over = {}) => ({
  plugins: {
    apifw: {
      default_policy: 'default',
      limits: { store: 'redis', key_secret: 'K-SECRET-VALUE-123', redis: { host: 'r', password: 'R-SECRET' } },
      events: { uri: 'http://f', auth_header: 'E-SECRET' },
      ...over,
    },
    'real-ip': {},
  },
});

describe('the Admin API guard', () => {
  it('reads a path the way the gateway does', () => {
    assert.deepEqual(adminSegments('/apisix/admin/routes/1'), ['routes', '1']);
    assert.deepEqual(adminSegments('/apisix/admin//%70lugin_sources///x'), ['plugin_sources', 'x']);
    for (const p of ['/apisix/admin/a/%2e%2e/b', '/apisix/admin/%zz', '/apisix/admin/a%00', '/apisix/admin/a%5cb', '/apisix/other/x']) {
      assert.equal(adminSegments(p), null, p);
    }
  });

  const refused = [
    ['plugin source', ['plugin_sources', 'x'], { code: 'x' }, 'custom_code'],
    ['serverless in a route', ['routes', '1'], { plugins: { 'serverless-pre-function': {} } }, 'custom_code'],
    ['serverless post', ['services', '1'], { plugins: { 'serverless-post-function': {} } }, 'custom_code'],
    ['serverless by sub-path', ['routes', '1', 'plugins', 'serverless-pre-function'], { functions: [] }, 'custom_code'],
    ['serverless inside multi-auth', ['routes', '1'], { plugins: { 'multi-auth': { auth_plugins: [{ 'serverless-pre-function': {} }] } } }, 'custom_code'],
    ['body-transformer template', ['plugin_configs', '1'], { plugins: { 'body-transformer': {} } }, 'custom_code'],
    ['exit-transformer', ['routes', '1'], { plugins: { 'exit-transformer': {} } }, 'custom_code'],
    ['_meta.pre_function', ['routes', '1'], { plugins: { cors: { _meta: { pre_function: 'x' } } } }, 'custom_code'],
    ['pre_function by sub-path', ['routes', '1', 'plugins', 'cors', '_meta', 'pre_function'], 'x', 'custom_code'],
    ['filter_func', ['routes', '1'], { filter_func: 'function() end' }, 'custom_code'],
    ['filter_func by sub-path', ['routes', '1', 'filter_func'], 'function() end', 'custom_code'],
    ['script', ['services', '1'], { script: 'x' }, 'custom_code'],
    ['the switch', ['plugin_metadata', 'apifw'], { force: { mode: 'off' } }, 'firewall'],
    ['the access lists', ['plugin_metadata', 'apifw-access'], {}, 'firewall'],
    ['the global rule', ['global_rules', 'apifw'], { plugins: {} }, 'firewall'],
    ['a second rule that switches it off', ['global_rules', 'other'], { plugins: { apifw: {} } }, 'firewall'],
    ['a second rule that drops real-ip', ['global_rules', 'other'], { plugins: { 'real-ip': {} } }, 'firewall'],
    ['a policy written raw', ['plugin_configs', 'p'], { plugins: { 'apifw-policy': policy('p') } }, 'firewall'],
    ['a resource nobody listed', ['something_new', '1'], {}, 'admin_only'],
  ];
  for (const [name, segs, body, why] of refused) it(`an editor cannot save: ${name}`, () => assert.equal(editorRefusal(segs, body), why));

  it('an editor can still save ordinary objects', () => {
    assert.equal(editorRefusal(['routes', '1'], { uri: '/a', plugins: { 'limit-count': {}, 'apifw-bind': { policy: 'p' } } }), null);
    assert.equal(editorRefusal(['routes', '1'], { labels: { script: 'nightly' } }), null);
    assert.equal(editorRefusal(['global_rules', 'x'], { plugins: { cors: {} } }), null);
    assert.equal(editorRefusal(['plugin_metadata', 'http-logger'], {}), null);
  });
});

describe('policies and lists', () => {
  it('drops what the gateway cannot give back', () => {
    assert.deepEqual(prune({ a: [], b: {}, c: { d: [] }, e: false, f: 0, g: null, h: [1] }), { e: false, f: 0, h: [1] });
  });
  it('sees every way a policy can start or stop enforcing', () => {
    const base = enforcement(policy('p'));
    for (const over of [
      { mode: 'blocking' },
      { waf: { mode: 'blocking' } },
      { waf: { disabled: true } },
      { access: { mode: 'enforce' } },
      { rate_limits: [{ id: 'a', mode: 'enforce' }] },
    ]) {
      assert.notEqual(enforcement(policy('p', over)), base, JSON.stringify(over));
    }
    assert.equal(enforcement(policy('p', { rate_limits: [{ id: 'a' }] })), base);
  });
  it('checks access lists', () => {
    assert.deepEqual(validateAccess({ ip: { deny: ['10.0.0.0/8', '2001:db8::/32'], allow: [] }, geo: { deny: ['KP'] } }).value, { ip: { deny: ['10.0.0.0/8', '2001:db8::/32'] }, geo: { deny: ['KP'] } });
    assert.equal(validateAccess({ ip: { deny: ['10.0.0.0/33'] } }).error, 'ip.deny');
    assert.equal(validateAccess({ ip: { deny: ['nope'] } }).error, 'ip.deny');
    assert.equal(validateAccess({ geo: { deny: ['kp'] } }).error, 'geo.deny');
    assert.equal(validateAccess({ geo: { deny: ['KP'], allow: ['KP'] } }).error, 'geo.deny');
  });
  it('decides like the gateway', () => {
    const lists = { trusted_sources: ['203.0.113.7'], ip: { deny: ['203.0.113.0/24'] }, geo: { deny: ['KP'], on_unknown: 'deny' } };
    assert.deepEqual(decideAccess(lists, '203.0.113.7', 'KP'), { refused: null, trusted: true });
    assert.equal(decideAccess(lists, '203.0.113.8', 'BD').refused, 'ip.deny');
    assert.equal(decideAccess(lists, '192.0.2.1', 'KP').refused, 'geo.deny');
    assert.equal(decideAccess(lists, '192.0.2.1', null).refused, 'geo.unknown');
    assert.equal(decideAccess(lists, '192.0.2.1', 'BD').refused, null);
    assert.equal(decideAccess({ ip: { allow: ['10.0.0.0/8'] } }, '2001:db8::1', null).refused, 'ip.allow');
  });
  it('builds event queries from known filters only', () => {
    const q = (s) => eventQuery(new URLSearchParams(s));
    assert.equal(q('incident=AFW-F1DC48D265F35066&disposition=blocked&page=2').from, 50);
    for (const [s, e] of [['incident=x', 'incident'], ['ip=x', 'ip'], ['rule=1 or 1', 'rule'], ['disposition=nope', 'disposition'], ['page=999', 'page'], ['page=x', 'page'], ['from=yesterday', 'time'], ['route=*{}', 'route']]) {
      assert.equal(q(s).error, e, s);
    }
  });
  it('charts whole steps of a window offered, ending with the step now running', () => {
    const at = Date.UTC(2026, 11, 20, 10, 17, 5);
    const day = eventWindow('24h', at);
    assert.equal(day.end, Date.UTC(2026, 11, 20, 11));
    assert.equal((day.end - day.start) / day.step, 24);
    assert.equal(day.previous, day.start - 86_400_000);
    const hour = eventWindow('1h', at);
    assert.deepEqual([hour.end, (hour.end - hour.start) / hour.step, hour.interval], [Date.UTC(2026, 11, 20, 10, 20), 12, '5m']);
    const week = eventWindow('7d', at);
    assert.deepEqual([week.end, (week.end - week.start) / week.step], [Date.UTC(2026, 11, 20, 12), 28]);
    // on a step's first millisecond, that step is the one running
    assert.equal(eventWindow('24h', Date.UTC(2026, 11, 20, 10)).end, Date.UTC(2026, 11, 20, 11));
    assert.equal(eventWindow(null, at).range, '24h');
    for (const r of ['2d', '__proto__', 'constructor', '24H']) assert.equal(eventWindow(r, at), null, r);
  });
});

describe('/ui/fw', () => {
  let a;
  let gw;
  let os;
  let engine;
  const cookies = {};
  const searches = [];
  let verdict;
  let composeVerdict;
  const composed = [];
  // what the fake event store answers for its data stream and for a search
  let osStream;
  let osSearch;
  // builds the body of a search's answer from the search, when a test sets it
  let osAnswer;
  const call = (path, { role = 'admin', method = 'GET', body, headers = {} } = {}) =>
    fetch(`${a.url}${path}`, {
      method,
      headers: { ...H, ...(cookies[role] ? { cookie: cookies[role] } : {}), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });

  before(async () => {
    gw = await gateway();
    os = await listen((req, res) => {
      let b = '';
      req.on('data', (c) => (b += c));
      req.on('end', () => {
        if (req.url.startsWith('/_data_stream/')) {
          searches.push({ auth: req.headers.authorization, path: req.url });
          return res.writeHead(osStream, { 'content-type': 'application/json' }).end('{}');
        }
        searches.push({ auth: req.headers.authorization, body: JSON.parse(b) });
        if (osSearch !== 200) return res.writeHead(osSearch, { 'content-type': 'application/json' }).end('{}');
        if (osAnswer) return res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(osAnswer(JSON.parse(b))));
        res.writeHead(200, { 'content-type': 'application/json' }).end(
          JSON.stringify({ hits: { total: { value: 1 }, hits: [{ _source: { event_id: 'e1', source: { ip: '192.0.2.1' } } }] }, aggregations: { dispositions: { buckets: [{ key: 'blocked', doc_count: 3 }] } } })
        );
      });
    });
    engine = await listen((req, res) => {
      if (req.url === '/metrics') {
        return res.writeHead(200, { 'content-type': 'text/plain' }).end(
          [
            '# HELP apifw_engine_requests_total Frames.',
            'apifw_engine_requests_total{op="inspect_request",status="ok"} 90',
            'apifw_engine_requests_total{op="inspect_request",status="timeout"} 10',
            'apifw_engine_requests_total{op="ping",status="ok"} 500',
            'apifw_engine_inflight_inspections 3',
            'process_resident_memory_bytes 1.5e+08',
            'go_goroutines 21',
            'apifw_engine_policies 4',
          ].join('\n')
        );
      }
      const ip = new URL(req.url, 'http://x').searchParams.get('ip');
      res.writeHead(200, { 'content-type': 'application/json' }).end(
        JSON.stringify(ip ? { country: 'KP' } : { ready: true, version: 'dev', coraza: 'v3.8.1', crs: ['4.31.0'], capacity: { max_concurrent: 4 }, policies: [], sync: { firewall_applied: true, rejected: { p: 'bad rule' } }, crs_sync: { enabled: true, at: '03:30', next: '2026-12-21T03:30:00Z', last: { finished: '2026-12-20T03:30:05Z', latest: '4.31.0', added: ['4.31.0', 7], errors: ['x'.repeat(5000)] }, extra: 'dropped' } })
      );
    });
    const port = new URL(engine.url).port;
    a = await startApp(
      { adminUrl: gw.url, firewall: { engineUrl: `http://coraza-engine:${port}`, opensearch: { url: os.url, user: 'u', password: 'p' } } },
      {
        firewall: {
          checkPolicy: async () => verdict,
          checkCompose: async (base, addons) => {
            composed.push([base.id, ...addons.map((a) => a.id)]);
            return composeVerdict;
          },
          resolveHosts: async () => ['127.0.0.1', '127.0.0.2'],
          crsSync: { status: () => ({ enabled: true, at: '04:00', running: false, last: null, error: '', next: null }) },
        },
      }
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
    for (const x of [os, engine]) await new Promise((r) => { x.server.close(r); x.server.closeAllConnections(); });
  });
  beforeEach(() => {
    gw.db.clear();
    gw.seen.length = 0;
    verdict = { ok: true, message: 'compiled' };
    composeVerdict = { ok: true, message: 'combination compiled' };
    composed.length = 0;
    osStream = 200;
    osSearch = 200;
    osAnswer = null;
    searches.length = 0;
    gw.put('/global_rules/apifw', ruleOf());
    gw.put('/plugin_configs/default', { plugins: { 'apifw-policy': { ...policy('default'), _meta: {} } } });
    gw.put('/plugin_configs/strict', { plugins: { 'apifw-policy': policy('strict', { mode: 'blocking' }) } });
    gw.put('/plugin_configs/bundle', { plugins: { cors: {}, 'apifw-bind': { policy: 'strict' } } });
    gw.put('/services/s1', { plugins: { 'apifw-bind': { policy: 'strict' } } });
    gw.put('/routes/own', { uri: '/own', plugins: { 'apifw-bind': { policy: 'gone' } } });
    gw.put('/routes/cfg', { uri: '/cfg', plugin_config_id: 'bundle' });
    gw.put('/routes/svc', { uri: '/svc', service_id: 's1' });
    gw.put('/routes/plain', { uri: '/plain', plugins: { cors: {} } });
  });

  it('needs a session, and the same-origin header for changes', async () => {
    assert.equal((await fetch(`${a.url}/ui/fw/status`)).status, 401);
    const r = await fetch(`${a.url}/ui/fw/switch`, { method: 'PUT', headers: { 'content-type': 'application/json', cookie: cookies.admin }, body: '{"mode":"off","reason":"x"}' });
    assert.equal(r.status, 403);
  });

  it('what each role may do', async () => {
    const want = [
      ['GET', '/status', undefined, 200, 200, 200],
      ['GET', '/policies', undefined, 200, 200, 200],
      ['GET', '/bindings', undefined, 200, 200, 200],
      ['GET', '/events', undefined, 200, 200, 403],
      ['GET', '/events/summary', undefined, 200, 200, 200],
      ['GET', '/events/overview', undefined, 200, 200, 200],
      ['GET', '/projects', undefined, 200, 200, 200],
      ['GET', '/events/health', undefined, 200, 200, 403],
      ['POST', '/policies/check', { policy: policy('x') }, 200, 200, 403],
      ['PUT', '/bindings', { kind: 'route', id: 'plain', policy: 'strict' }, 200, 200, 403],
      ['PUT', '/switch', { mode: 'monitor', reason: 'INC-1' }, 200, 403, 403],
      ['PUT', '/access', { access: { ip: { deny: ['192.0.2.1'] } }, reason: 'INC-1' }, 200, 403, 403],
      ['DELETE', '/policies/unused', undefined, 404, 403, 403],
      ['DELETE', '/projects/nope', undefined, 404, 403, 403],
    ];
    for (const [method, path, body, ...codes] of want) {
      for (const [i, role] of ['admin', 'editor', 'viewer'].entries()) {
        assert.equal((await call(`/ui/fw${path}`, { role, method, body })).status, codes[i], `${role} ${method} ${path}`);
      }
    }
  });

  describe('events/health: each hop an event takes', () => {
    const health = async () => (await call('/ui/fw/events/health')).json();

    it('all hops working', async () => {
      const h = await health();
      assert.deepEqual(h.gateway, { installed: true, sends: true });
      assert.deepEqual(h.store, { configured: true, reachable: true });
      assert.equal(h.stream.exists, true);
      assert.equal(h.stream.total, 1);
      // the store is asked with the console's login, and only for the newest event's time
      assert.ok(searches.every((x) => x.auth === `Basic ${Buffer.from('u:p').toString('base64')}`));
      const q = searches.find((x) => x.body).body;
      assert.equal(q.size, 1);
      assert.deepEqual(q._source, ['@timestamp']);
    });

    it('the gateway without the firewall, or without an events address', async () => {
      gw.put('/global_rules/apifw', ruleOf({ events: undefined }));
      assert.deepEqual((await health()).gateway, { installed: true, sends: false });
      gw.db.delete('/global_rules/apifw');
      assert.deepEqual((await health()).gateway, { installed: false, sends: false });
    });

    it('nothing ever stored: no data stream yet', async () => {
      osStream = 404;
      const h = await health();
      assert.deepEqual(h.stream, { exists: false });
      assert.equal(h.store.reachable, true);
      assert.ok(!searches.some((x) => x.body), 'no search without a data stream');
    });

    it('a store that refuses the console\'s login says so, and no more', async () => {
      osStream = 401;
      const text = await (await call('/ui/fw/events/health')).text();
      const h = JSON.parse(text);
      assert.deepEqual(h.store, { configured: true, reachable: true, error: 'HTTP 401' });
      assert.equal(h.stream, null);
      assert.doesNotMatch(text, /SECRET|Basic /);
    });

    it('a store that cannot be reached, and a console with none', async () => {
      const ask = (opensearch) =>
        createFirewall({ adminUrl: gw.url, adminKey: 'k', firewall: { opensearch } }).handle({
          method: 'GET',
          sub: 'events/health',
          s: { role: 'admin', name: 'a' },
        });
      const closed = await listen(() => {});
      const port = new URL(closed.url).port;
      await new Promise((r) => { closed.server.close(r); closed.server.closeAllConnections(); });
      const down = await ask({ url: `http://127.0.0.1:${port}` });
      assert.deepEqual(down.store, { configured: true, reachable: false, error: 'ECONNREFUSED' });
      assert.equal(down.stream, null);
      const none = await ask(undefined);
      assert.deepEqual(none.store, { configured: false });
      assert.equal(none.stream, null);
    });

    it('the events page names the store\'s answer when it fails', async () => {
      osSearch = 401;
      const r = await call('/ui/fw/events');
      assert.equal(r.status, 502);
      assert.deepEqual(await r.json(), { error: 'events_unavailable', detail: 'HTTP 401' });
    });
  });

  describe('events/overview: what the Dashboard charts', () => {
    const buckets = (o) => Object.entries(o).map(([key, doc_count]) => ({ key, doc_count }));

    it('asks for counts only, over the window and the one before it', async () => {
      const r = await call('/ui/fw/events/overview?range=1h', { role: 'viewer' });
      assert.equal(r.status, 200);
      const q = searches.find((x) => x.body?.aggs?.current).body;
      const { gte, lt } = q.query.bool.filter[0].range['@timestamp'];
      assert.equal(Date.parse(lt) - Date.parse(gte), 2 * 3_600_000);
      assert.equal(q.size, 0);
      assert.equal(q.aggs.current.aggs.timeline.date_histogram.fixed_interval, '5m');
      // nothing that names a client or what it sent
      assert.doesNotMatch(JSON.stringify(q), /source\.ip|url\.path|user_agent|findings|query_keys/);
      assert.equal((await call('/ui/fw/events/overview?range=2d')).status, 400);
    });

    it('fills every step, and shapes what the store found', async () => {
      osAnswer = (q) => {
        const start = q.aggs.current.aggs.timeline.date_histogram.extended_bounds.min;
        return {
          aggregations: {
            previous: { doc_count: 9, dispositions: { buckets: buckets({ clean: 8, blocked: 1 }) } },
            current: {
              doc_count: 14,
              dispositions: { buckets: buckets({ clean: 10, blocked: 3, monitored: 1 }) },
              // the store leaves out steps with nothing in them at either end
              timeline: { buckets: [{ key: start + 300_000, doc_count: 4, dispositions: { buckets: buckets({ clean: 3, blocked: 1 }) } }] },
              threats: {
                doc_count: 4,
                categories: { buckets: buckets({ sqli: 3, xss: 1 }) },
                rules: { buckets: [{ key: 942100, doc_count: 3 }] },
                countries: { buckets: buckets({ BD: 2 }) },
                routes: { buckets: [{ key: 'own', doc_count: 4, name: { buckets: buckets({ orders: 4 }) }, dispositions: { buckets: buckets({ blocked: 3, monitored: 1 }) } }] },
              },
              stopped: { doc_count: 3, reasons: { buckets: buckets({ waf: 2, rate_limit: 1 }) } },
              inspection: { doc_count: 13, ms: { values: { '50.0': 0.8123, '95.0': 2.456, '99.0': null } } },
            },
          },
        };
      };
      const o = await (await call('/ui/fw/events/overview?range=1h')).json();
      assert.equal(o.window.range, '1h');
      assert.equal(o.timeline.length, 12);
      assert.deepEqual(o.timeline[1], { t: o.window.start + 300_000, d: { clean: 3, blocked: 1 } });
      assert.deepEqual(o.timeline[0], { t: o.window.start, d: {} });
      assert.deepEqual([o.dispositions, o.previous], [{ clean: 10, blocked: 3, monitored: 1 }, { clean: 8, blocked: 1 }]);
      assert.deepEqual(o.rules, [{ key: 942100, n: 3 }]);
      assert.deepEqual(o.routes, [{ id: 'own', name: 'orders', n: 4, d: { blocked: 3, monitored: 1 } }]);
      assert.deepEqual(o.reasons, [{ key: 'waf', n: 2 }, { key: 'rate_limit', n: 1 }]);
      assert.deepEqual(o.inspection, { n: 13, p50: 0.81, p95: 2.46, p99: null });
    });

    it('an empty store charts zeros', async () => {
      osAnswer = () => ({ aggregations: {} });
      const o = await (await call('/ui/fw/events/overview')).json();
      assert.equal(o.timeline.length, 24);
      assert.ok(o.timeline.every((x) => Object.keys(x.d).length === 0));
      assert.deepEqual([o.categories, o.routes, o.inspection], [[], [], { n: 0, p50: null, p95: null, p99: null }]);
    });
  });

  describe('add-on policies', () => {
    const addon = (id, over = {}) => ({ format: 1, id, kind: 'addon', ...over });
    beforeEach(() => {
      gw.put('/plugin_configs/geo', { labels: { project: 'shared' }, plugins: { 'apifw-policy': addon('geo', { access: { geo: { deny: ['KP'] } } }) } });
      gw.put('/plugin_configs/limits', { plugins: { 'apifw-policy': addon('limits') } });
    });
    const bind = (body, role = 'admin') => call('/ui/fw/bindings', { role, method: 'PUT', body });

    it('lists each route\'s add-ons, and which policies are add-ons', async () => {
      gw.put('/routes/own', { uri: '/own', labels: { project: 'demo' }, plugins: { 'apifw-bind': { policy: 'strict', add: ['geo', 'limits'] } } });
      const d = await (await call('/ui/fw/bindings')).json();
      const own = d.routes.find((r) => r.id === 'own');
      assert.deepEqual([own.policy, own.addons, own.project, own.mode], ['strict', ['geo', 'limits'], 'demo', 'blocking']);
      assert.deepEqual(d.routes.find((r) => r.id === 'plain').addons, []);
      const kinds = Object.fromEntries(d.policies.map((p) => [p.id, [p.kind, p.project]]));
      assert.deepEqual([kinds.geo, kinds.strict], [['addon', 'shared'], ['base', null]]);
    });

    it('checks a combination before anything is written', async () => {
      const r = await call('/ui/fw/bindings/check', { method: 'POST', body: { policy: 'strict', add: ['geo', 'limits'] } });
      assert.deepEqual(await r.json(), { compiled: true, ok: true, message: 'combination compiled' });
      assert.deepEqual(composed, [['strict', 'geo', 'limits']]);
      const asBase = await (await call('/ui/fw/bindings/check', { method: 'POST', body: { policy: 'geo', add: ['limits'] } })).json();
      assert.match(asBase.message, /geo is an add-on/);
      const asAddon = await (await call('/ui/fw/bindings/check', { method: 'POST', body: { policy: 'strict', add: ['default'] } })).json();
      assert.match(asAddon.message, /default is a base policy, not an add-on/);
      assert.equal(composed.length, 1, 'kinds are refused before compiling');
      assert.equal((await call('/ui/fw/bindings/check', { method: 'POST', body: { policy: 'strict', add: ['nope'] } })).status, 404);
      assert.equal((await call('/ui/fw/bindings/check', { role: 'viewer', method: 'POST', body: { policy: 'strict', add: [] } })).status, 403);
      for (const add of [['geo', 'geo'], ['strict'], ['Bad'], 'geo', Array.from({ length: 17 }, (_, i) => `a${i}`)]) {
        assert.equal((await call('/ui/fw/bindings/check', { method: 'POST', body: { policy: 'strict', add } })).status, 400, JSON.stringify(add));
      }
    });

    it('binds add-ons, only for an admin, and never a combination the checker refuses', async () => {
      assert.equal((await bind({ kind: 'route', id: 'plain', policy: 'strict', add: ['geo'] }, 'editor')).status, 403);
      assert.equal((await bind({ kind: 'route', id: 'plain', policy: 'strict', add: ['geo', 'limits'] })).status, 200);
      assert.deepEqual(gw.db.get('/routes/plain').value.plugins['apifw-bind'], { policy: 'strict', add: ['geo', 'limits'] });
      assert.ok(a.logs.some((l) => l.event === 'fw_bound' && l.add?.join() === 'geo,limits'));
      // an editor may still change the base when the add-ons stay as they are
      assert.equal((await bind({ kind: 'route', id: 'plain', policy: 'default', add: ['geo', 'limits'] }, 'editor')).status, 200);

      composeVerdict = { ok: false, message: 'rule 10002 is declared by both geo and limits' };
      const r = await bind({ kind: 'route', id: 'plain', policy: 'strict', add: ['limits'] });
      assert.equal(r.status, 422);
      assert.match((await r.json()).detail, /rule 10002/);
      assert.deepEqual(gw.db.get('/routes/plain').value.plugins['apifw-bind'].add, ['geo', 'limits'], 'nothing was written');

      // removing the add-ons, and the binding
      assert.equal((await bind({ kind: 'route', id: 'plain', policy: 'strict', add: [] })).status, 200);
      assert.deepEqual(gw.db.get('/routes/plain').value.plugins['apifw-bind'], { policy: 'strict' });
      assert.equal((await bind({ kind: 'route', id: 'plain', policy: null, add: ['geo'] })).status, 400);
    });

    it('does not delete an add-on a route uses', async () => {
      gw.put('/routes/own', { uri: '/own', plugins: { 'apifw-bind': { policy: 'strict', add: ['geo'] } } });
      const r = await call('/ui/fw/policies/geo', { method: 'DELETE' });
      assert.equal(r.status, 409);
      assert.match((await r.json()).detail, /route own/);
      const list = await (await call('/ui/fw/policies')).json();
      assert.deepEqual(list.policies.find((p) => p.id === 'geo').usedBy, [{ kind: 'route', id: 'own', name: '' }]);
    });

    it('saves add-ons: an editor only one that enforces nothing', async () => {
      const save = (doc, role = 'admin', extra = {}) => call(`/ui/fw/policies/${doc.id}`, { role, method: 'PUT', body: { rev: null, policy: doc, ...extra } });
      assert.equal((await save(addon('ex', { waf: { staged_rules: [942100] } }), 'editor')).status, 200);
      assert.equal((await save(addon('deny', { access: { geo: { deny: ['KP'] } } }), 'editor')).status, 403);
      assert.equal((await save(addon('mon', { access: { mode: 'monitor', geo: { deny: ['KP'] } } }), 'editor')).status, 200);
      assert.equal((await save(addon('lim', { rate_limits: [{ id: 'x', key: ['client_ip'], limit: 1, window: '1m' }] }), 'editor')).status, 403);
      assert.equal((await save(addon('moded', { mode: 'blocking' }))).status, 400);
      // a policy keeps its kind
      const geo = await (await call('/ui/fw/policies/geo')).json();
      const turned = await call('/ui/fw/policies/geo', { method: 'PUT', body: { rev: geo.rev, policy: { ...policy('geo') } } });
      assert.deepEqual([turned.status, (await turned.json()).error], [409, 'kind_changed']);
      // the project label is kept, replaced or taken off
      assert.equal(geo.project, 'shared');
      assert.equal((await save(addon('p1'), 'admin', { project: 'demo' })).status, 200);
      assert.deepEqual(gw.db.get('/plugin_configs/p1').value.labels, { 'apifw-kind': 'policy', project: 'demo' });
      const p1 = await (await call('/ui/fw/policies/p1')).json();
      await call('/ui/fw/policies/p1', { method: 'PUT', body: { rev: p1.rev, policy: addon('p1', { description: 'x' }) } });
      assert.equal(gw.db.get('/plugin_configs/p1').value.labels.project, 'demo', 'kept when not named');
      const again = await (await call('/ui/fw/policies/p1')).json();
      await call('/ui/fw/policies/p1', { method: 'PUT', body: { rev: again.rev, policy: addon('p1'), project: null } });
      assert.deepEqual(gw.db.get('/plugin_configs/p1').value.labels, { 'apifw-kind': 'policy' });
      assert.equal((await save(addon('p2'), 'admin', { project: 'not ok!' })).status, 400);
    });

    it('does not save a change that breaks a combination a route names', async () => {
      gw.put('/routes/own', { uri: '/own', plugins: { 'apifw-bind': { policy: 'strict', add: ['geo'] } } });
      const geo = await (await call('/ui/fw/policies/geo')).json();
      composeVerdict = { ok: false, message: 'access lists contradict each other' };
      const r = await call('/ui/fw/policies/geo', { method: 'PUT', body: { rev: geo.rev, policy: addon('geo', { access: { geo: { allow: ['BD'] } } }) } });
      assert.equal(r.status, 422);
      assert.match((await r.json()).detail, /^strict \+ geo: access lists contradict/);
      assert.deepEqual(composed.at(-1), ['strict', 'geo']);
      assert.deepEqual(gw.db.get('/plugin_configs/geo').value.plugins['apifw-policy'].access, { geo: { deny: ['KP'] } });
    });
  });

  describe('projects', () => {
    it('lists each project with what holds its label, and keeps what the page creates', async () => {
      gw.put('/routes/own', { uri: '/own', labels: { project: 'demo' }, plugins: { 'apifw-bind': { policy: 'strict' } } });
      gw.put('/routes/plain', { uri: '/plain', labels: { project: 'demo' } });
      gw.put('/services/s1', { labels: { project: 'demo' }, plugins: { 'apifw-bind': { policy: 'strict' } } });
      gw.put('/plugin_configs/p', { labels: { project: 'selfcare' }, plugins: { 'apifw-policy': policy('p') } });

      assert.equal((await call('/ui/fw/projects', { role: 'editor', method: 'POST', body: { name: 'billing' } })).status, 403);
      assert.equal((await call('/ui/fw/projects', { method: 'POST', body: { name: 'bad name!' } })).status, 400);
      assert.equal((await call('/ui/fw/projects', { method: 'POST', body: { name: 'billing', description: 'x'.repeat(201) } })).status, 400);
      assert.equal((await call('/ui/fw/projects', { method: 'POST', body: { name: 'billing', description: 'Invoices' } })).status, 200);
      const dup = await call('/ui/fw/projects', { method: 'POST', body: { name: 'billing' } });
      assert.deepEqual([dup.status, (await dup.json()).error], [409, 'project_exists']);
      assert.ok(a.logs.some((l) => l.event === 'project_created' && l.project === 'billing'));

      const { projects } = await (await call('/ui/fw/projects', { role: 'viewer' })).json();
      const by = Object.fromEntries(projects.map((p) => [p.name, p]));
      assert.deepEqual(projects.map((p) => p.name), ['billing', 'demo', 'selfcare']);
      const { activity, ...billing } = by.billing;
      assert.deepEqual(billing, { name: 'billing', description: 'Invoices', saved: true, routes: 0, services: 0, policies: 0, events: 0 });
      assert.equal(by.demo.saved, false);
      assert.equal(activity.timeline.length, 24);
      assert.ok(activity.timeline.every((x) => x.n === 0 && x.threats === 0));
      assert.deepEqual([by.demo.routes, by.demo.services, by.demo.policies], [2, 1, 0]);
      assert.equal(by.selfcare.policies, 1);
      // events are counted by the project's routes, in one search
      const q = searches.find((x) => x.body?.aggs?.projects);
      assert.deepEqual(Object.keys(q.body.aggs.projects.filters.filters), ['demo']);
      assert.deepEqual(q.body.aggs.projects.filters.filters.demo, { terms: { 'route.id': ['own', 'plain'] } });
    });

    it('charts each project\'s requests and threats over the window', async () => {
      gw.put('/routes/own', { uri: '/own', labels: { project: 'demo' } });
      osAnswer = (q) => {
        const start = q.aggs.projects.aggs.timeline.date_histogram.extended_bounds.min;
        return {
          aggregations: {
            projects: {
              buckets: {
                demo: {
                  doc_count: 7,
                  dispositions: { buckets: [{ key: 'clean', doc_count: 5 }, { key: 'blocked', doc_count: 2 }] },
                  timeline: { buckets: [{ key: start + 6 * 21_600_000, doc_count: 7, threats: { doc_count: 2 } }] },
                  threats: { doc_count: 2, categories: { buckets: [{ key: 'xss', doc_count: 2 }] } },
                },
              },
            },
          },
        };
      };
      const r = await (await call('/ui/fw/projects?range=7d')).json();
      assert.equal(r.window.range, '7d');
      // billing, made by the test before, is kept by the console
      const demo = r.projects.find((p) => p.name === 'demo');
      assert.equal(demo.events, 7);
      assert.deepEqual(demo.activity.dispositions, { clean: 5, blocked: 2 });
      assert.deepEqual(demo.activity.categories, [{ key: 'xss', n: 2 }]);
      assert.equal(demo.activity.timeline.length, 28);
      assert.deepEqual(demo.activity.timeline[6], { t: r.window.start + 6 * 21_600_000, n: 7, threats: 2 });
      assert.equal((await call('/ui/fw/projects?range=forever')).status, 400);
    });

    it('deletes a project only when it is empty, and only for an administrator', async () => {
      for (const name of ['tmp-empty', 'tmp-busy']) {
        assert.equal((await call('/ui/fw/projects', { method: 'POST', body: { name } })).status, 200);
      }
      // labels on kinds the project list does not count must still keep it
      gw.put('/upstreams/u-busy', { nodes: { 'a:1': 1 }, labels: { project: 'tmp-busy' } });
      gw.put('/consumer_groups/g-busy', { plugins: {}, labels: { project: 'tmp-busy' } });
      gw.put('/upstreams/u-other', { nodes: { 'a:1': 1 }, labels: { project: 'tmp-busy-not' } });

      for (const role of ['editor', 'viewer']) {
        assert.equal((await call('/ui/fw/projects/tmp-empty', { role, method: 'DELETE' })).status, 403, role);
      }
      const busy = await call('/ui/fw/projects/tmp-busy', { method: 'DELETE' });
      const why = await busy.json();
      assert.deepEqual([busy.status, why.error], [409, 'project_in_use']);
      assert.match(why.detail, /1 upstreams/);
      assert.match(why.detail, /1 consumer_groups/);
      assert.ok(!gw.seen.some((x) => x.method === 'DELETE'));

      assert.equal((await call('/ui/fw/projects/tmp-empty', { method: 'DELETE' })).status, 200);
      assert.ok(a.logs.some((l) => l.event === 'project_deleted' && l.project === 'tmp-empty'));
      const { projects } = await (await call('/ui/fw/projects')).json();
      assert.ok(!projects.some((p) => p.name === 'tmp-empty'));
      assert.ok(projects.some((p) => p.name === 'tmp-busy' && p.saved));

      assert.equal((await call('/ui/fw/projects/tmp-empty', { method: 'DELETE' })).status, 404);
      // a project known only from labels is not the page's to delete
      gw.put('/routes/lbl', { uri: '/lbl', labels: { project: 'only-labels' } });
      assert.equal((await call('/ui/fw/projects/only-labels', { method: 'DELETE' })).status, 404);
      assert.equal((await call('/ui/fw/projects/bad%20name', { method: 'DELETE' })).status, 400);
      assert.equal((await call('/ui/fw/projects/..%2F..', { method: 'DELETE' })).status, 400);
    });

    it('renames a project: every labelled object moves, nothing else changes, admins only', async () => {
      assert.equal((await call('/ui/fw/projects', { method: 'POST', body: { name: 'old-name', description: 'Keep me' } })).status, 200);
      gw.put('/routes/rn-r', { uri: '/rn', plugins: { 'limit-count': { count: 1 } }, labels: { project: 'old-name', team: 'a' } });
      gw.put('/services/rn-s', { upstream_id: 'x', labels: { project: 'old-name' } });
      gw.put('/plugin_configs/rn-p', { plugins: {}, labels: { 'apifw-kind': 'policy', project: 'old-name' } });
      gw.put('/ssls/rn-ssl', { cert: 'CERT', key: 'ENCRYPTED', labels: { project: 'old-name' } });
      gw.db.set('/consumers/rn-c', { value: { username: 'rn-c', plugins: { 'key-auth': { key: 'k' } }, labels: { project: 'old-name' }, create_time: 1, update_time: 2 }, modifiedIndex: 1 });
      gw.put('/protos/rn-proto', { content: 'syntax = "proto3";', labels: { project: 'old-name' } });
      gw.put('/routes/rn-other', { uri: '/o', labels: { project: 'old-names' } });

      for (const role of ['editor', 'viewer']) {
        assert.equal((await call('/ui/fw/projects/old-name', { role, method: 'PATCH', body: { name: 'new-name' } })).status, 403, role);
      }
      // without the same-origin header nothing happens
      const csrf = await fetch(`${a.url}/ui/fw/projects/old-name`, { method: 'PATCH', headers: { cookie: cookies.admin, 'content-type': 'application/json' }, body: '{"name":"new-name"}' });
      assert.equal(csrf.status, 403);
      for (const [body, err] of [
        [{ name: 'bad name!' }, 'invalid_request'],
        [{ name: '' }, 'invalid_request'],
        [{ name: 'x'.repeat(65) }, 'invalid_request'],
        [{ name: '../routes' }, 'invalid_request'],
        [{ name: ['new-name'] }, 'invalid_request'],
        [{}, 'invalid_request'],
        [{ name: 'old-name' }, 'invalid_request'],
        [{ name: 'old-names' }, 'project_exists'],
        [{ name: 'tmp-busy' }, 'project_exists'],
      ]) {
        const r = await call('/ui/fw/projects/old-name', { method: 'PATCH', body });
        assert.equal((await r.json()).error, err, JSON.stringify(body));
      }
      assert.equal((await call('/ui/fw/projects/no-such', { method: 'PATCH', body: { name: 'x1' } })).status, 404);
      assert.equal((await call('/ui/fw/projects/bad%20name', { method: 'PATCH', body: { name: 'x1' } })).status, 400);
      assert.ok(!gw.seen.some((x) => ['PUT', 'PATCH'].includes(x.method)), 'refused renames write nothing');

      const r = await call('/ui/fw/projects/old-name', { method: 'PATCH', body: { name: ' new-name ' } });
      const out = await r.json();
      assert.equal(r.status, 200, JSON.stringify(out));
      assert.deepEqual(out, { name: 'new-name', moved: { routes: 1, services: 1, plugin_configs: 1, ssls: 1, consumers: 1, protos: 1 } });
      const v = (k) => gw.db.get(k).value;
      assert.deepEqual(v('/routes/rn-r').labels, { project: 'new-name', team: 'a' });
      assert.deepEqual(v('/routes/rn-r').plugins, { 'limit-count': { count: 1 } });
      assert.deepEqual(v('/plugin_configs/rn-p').labels, { 'apifw-kind': 'policy', project: 'new-name' });
      assert.equal(v('/routes/rn-other').labels.project, 'old-names');
      // patchable kinds get only the label written; the ssl's key is never sent back
      const writes = gw.seen.filter((x) => ['PUT', 'PATCH'].includes(x.method));
      assert.ok(writes.some((x) => x.method === 'PATCH' && x.path === '/ssls/rn-ssl/labels/project' && x.body === 'new-name'));
      assert.ok(!writes.some((x) => JSON.stringify(x.body).includes('ENCRYPTED')));
      // the kinds without PATCH are saved whole, without the gateway's timestamps
      const c = writes.find((x) => x.path === '/consumers/rn-c');
      assert.deepEqual(c.body, { username: 'rn-c', plugins: { 'key-auth': { key: 'k' } }, labels: { project: 'new-name' } });
      assert.equal(writes.length, 6);

      const { projects } = await (await call('/ui/fw/projects')).json();
      const p = projects.find((x) => x.name === 'new-name');
      assert.deepEqual([p.saved, p.description, p.routes, p.services], [true, 'Keep me', 1, 1]);
      assert.ok(!projects.some((x) => x.name === 'old-name'));
      assert.ok(a.logs.some((l) => l.event === 'project_renamed' && l.project === 'old-name' && l.to === 'new-name'));

      // a project known only from labels can be renamed too
      gw.put('/routes/lo', { uri: '/lo', labels: { project: 'label-only' } });
      assert.equal((await call('/ui/fw/projects/label-only', { method: 'PATCH', body: { name: 'label-only-2' } })).status, 200);
      assert.equal(v('/routes/lo').labels.project, 'label-only-2');
      // an empty saved project is renamed in the store alone
      assert.equal((await call('/ui/fw/projects', { method: 'POST', body: { name: 'empty-one' } })).status, 200);
      assert.equal((await call('/ui/fw/projects/empty-one', { method: 'PATCH', body: { name: 'empty-two' } })).status, 200);
      const names = (await (await call('/ui/fw/projects')).json()).projects.map((x) => x.name);
      assert.ok(names.includes('empty-two') && !names.includes('empty-one'));
    });

    it('with stream mode off, delete and rename still work', async () => {
      gw.fail.push((m, p) => m === 'GET' && p === '/stream_routes');
      assert.equal((await call('/ui/fw/projects', { method: 'POST', body: { name: 'no-stream' } })).status, 200);
      gw.put('/routes/ns', { uri: '/ns', labels: { project: 'no-stream' } });
      assert.equal((await call('/ui/fw/projects/no-stream', { method: 'PATCH', body: { name: 'no-stream-2' } })).status, 200);
      gw.db.delete('/routes/ns');
      assert.equal((await call('/ui/fw/projects/no-stream-2', { method: 'DELETE' })).status, 200);
      gw.fail.length = 0;
    });

    it('a rename that fails half way puts back what it changed', async () => {
      assert.equal((await call('/ui/fw/projects', { method: 'POST', body: { name: 'half' } })).status, 200);
      gw.put('/routes/h1', { uri: '/h1', labels: { project: 'half' } });
      gw.put('/routes/h2', { uri: '/h2', labels: { project: 'half' } });
      gw.put('/upstreams/h3', { nodes: {}, labels: { project: 'half' } });
      gw.fail.push((m, p) => m === 'PATCH' && p === '/upstreams/h3/labels/project');
      const r = await call('/ui/fw/projects/half', { method: 'PATCH', body: { name: 'whole' } });
      const out = await r.json();
      gw.fail.length = 0;
      assert.deepEqual([r.status, out.error], [502, 'rename_failed']);
      for (const k of ['/routes/h1', '/routes/h2', '/upstreams/h3']) assert.equal(gw.db.get(k).value.labels.project, 'half', k);
      const names = (await (await call('/ui/fw/projects')).json()).projects.map((x) => x.name);
      assert.ok(names.includes('half') && !names.includes('whole'));
      assert.ok(a.logs.some((l) => l.event === 'project_rename_failed' && l.reverted === 2));
    });

    it('without an event store, activity is not known', async () => {
      gw.put('/routes/own', { uri: '/own', labels: { project: 'demo' } });
      osSearch = 503;
      const { projects } = await (await call('/ui/fw/projects')).json();
      const demo = projects.find((p) => p.name === 'demo');
      assert.deepEqual([demo.events, demo.activity], [null, null]);
    });
  });

  it('status never carries a credential and asks every engine', async () => {
    const text = await (await call('/ui/fw/status')).text();
    assert.doesNotMatch(text, /SECRET/);
    const s = JSON.parse(text);
    assert.equal(s.installed, true);
    assert.equal(s.engines.list.length, 2);
    assert.equal(s.engines.list[0].rejected.p, 'bad rule');
    // the rule-set sync of each engine, cut to what the page shows, and the console's own
    const sync = s.engines.list[0].crsSync;
    assert.deepEqual([sync.enabled, sync.at, sync.last.added, sync.extra], [true, '03:30', ['4.31.0'], undefined]);
    assert.equal(sync.last.errors[0].length, 500);
    assert.deepEqual([s.checkerSync.enabled, s.checkerSync.at], [true, '04:00']);
  });

  it('watches the engines: their metrics, and inspections from the event store', async () => {
    osAnswer = (q) => {
      // the window and the one before it, for the change
      assert.ok(q.aggs.previous && q.aggs.current.aggs.timeline.date_histogram.fixed_interval === '15m');
      return {
        aggregations: {
          previous: { dispositions: { buckets: [{ key: 'clean', doc_count: 50 }] } },
          current: {
            dispositions: { buckets: [{ key: 'clean', doc_count: 80 }, { key: 'blocked', doc_count: 5 }] },
            engine: { status: { buckets: [{ key: 'ok', doc_count: 84 }, { key: 'timeout', doc_count: 1 }] }, ms: { values: { '50.0': 1.234, '95.0': 3.456, '99.0': 7 } }, firewall: { value: 2.5 } },
            timeline: { buckets: [] },
          },
        },
      };
    };
    const r = await call('/ui/fw/engines/monitor');
    osAnswer = undefined;
    assert.equal(r.status, 200);
    const m = await r.json();
    assert.equal(m.window.range, '24h');
    assert.equal(m.engines.list.length, 2);
    const e = m.engines.list[0];
    // only inspections count, not pings; no rate before a second reading
    assert.deepEqual([e.inspections, e.failed, e.inflight, e.goroutines, e.capacity.concurrent, e.perSec], [100, 10, 3, 21, 4, null]);
    assert.deepEqual([m.events.dispositions, m.events.previous, m.events.status.timeout, m.events.p95, m.events.firewallMs], [{ clean: 80, blocked: 5 }, { clean: 50 }, 1, 3.46, 2.5]);
    assert.equal(m.events.timeline.length, 96);
    for (const role of ['editor', 'viewer']) assert.equal((await call('/ui/fw/engines/monitor', { role })).status, 200, role);
    assert.equal((await call('/ui/fw/engines/monitor?range=90d')).status, 400);
    // an event store that does not answer leaves the engines' figures
    osSearch = 503;
    const down = await (await call('/ui/fw/engines/monitor?range=30m')).json();
    osSearch = 200;
    assert.ok(down.events.error);
    assert.equal(down.engines.list[0].reachable, true);
  });

  it('works out each route\'s policy in the gateway\'s order', async () => {
    const { routes } = await (await call('/ui/fw/bindings')).json();
    const by = Object.fromEntries(routes.map((r) => [r.id, [r.via, r.policy, r.mode, r.missing]]));
    assert.deepEqual(by, {
      own: ['route', 'gone', 'monitor', true],
      cfg: ['plugin_config', 'strict', 'blocking', false],
      svc: ['service', 'strict', 'blocking', false],
      plain: ['default', 'default', 'monitor', false],
    });
  });

  it('saves a checked policy the way apifwctl does', async () => {
    const r = await call('/ui/fw/policies/api', { method: 'PUT', body: { rev: null, policy: policy('api', { name: 'API', rate_limits: [] }) } });
    assert.equal(r.status, 200);
    const put = gw.seen.find((x) => x.method === 'PUT');
    assert.deepEqual(put.body.labels, { 'apifw-kind': 'policy' });
    assert.equal(put.body.plugins['apifw-policy'].rate_limits, undefined);
    assert.ok(a.logs.some((l) => l.event === 'fw_policy_saved' && l.by === 'admin'));
  });

  it('never saves a policy the checker refuses', async () => {
    verdict = { ok: false, message: 'rule 1 does not exist' };
    const r = await call('/ui/fw/policies/api', { method: 'PUT', body: { rev: null, policy: policy('api') } });
    assert.equal(r.status, 422);
    assert.match((await r.json()).detail, /does not exist/);
    assert.ok(!gw.seen.some((x) => x.method === 'PUT'));
  });

  it('does not overwrite someone else\'s change, or an object that is not a policy', async () => {
    const put = (id, rev) => call(`/ui/fw/policies/${id}`, { method: 'PUT', body: { rev, policy: policy(id) } });
    assert.equal((await (await put('default', null)).json()).error, 'exists');
    assert.equal((await (await put('default', '1')).json()).error, 'changed');
    assert.equal((await (await put('nothere', '1')).json()).error, 'gone');
    assert.equal((await (await put('bundle', null)).json()).error, 'id_taken');
  });

  it('an editor tunes a policy but does not decide whether it blocks', async () => {
    const save = async (id, over) => {
      const cur = gw.db.get(`/plugin_configs/${id}`);
      const r = await call(`/ui/fw/policies/${id}`, { role: 'editor', method: 'PUT', body: { rev: cur ? String(cur.modifiedIndex) : null, policy: policy(id, over) } });
      return r.status;
    };
    assert.equal(await save('new', {}), 200);
    assert.equal(await save('new2', { mode: 'blocking' }), 403);
    assert.equal(await save('new3', { mode: 'staging' }), 403);
    assert.equal(await save('strict', { mode: 'blocking', name: 'tuned' }), 200);
    assert.equal(await save('strict', { mode: 'monitor' }), 403);
    assert.equal(await save('strict', { mode: 'blocking', waf: { disabled: true } }), 403);
  });

  it('does not delete a policy in use, and says who uses it', async () => {
    const r = await call('/ui/fw/policies/strict', { method: 'DELETE' });
    assert.equal(r.status, 409);
    assert.match((await r.json()).detail, /service s1.*plugin_config bundle/);
    gw.put('/plugin_configs/unused', { plugins: { 'apifw-policy': policy('unused') } });
    assert.equal((await call('/ui/fw/policies/unused', { method: 'DELETE' })).status, 200);
    assert.ok(!gw.db.has('/plugin_configs/unused'));
  });

  it('binds and unbinds without touching the other plugins', async () => {
    await call('/ui/fw/bindings', { method: 'PUT', body: { kind: 'route', id: 'plain', policy: 'strict' } });
    assert.deepEqual(gw.db.get('/routes/plain').value.plugins, { cors: {}, 'apifw-bind': { policy: 'strict' } });
    await call('/ui/fw/bindings', { method: 'PUT', body: { kind: 'route', id: 'plain', policy: null } });
    assert.deepEqual(gw.db.get('/routes/plain').value.plugins, { cors: {} });
    for (const [body, status] of [
      [{ kind: 'route', id: 'plain', policy: 'nope' }, 404],
      [{ kind: 'route', id: 'nope', policy: 'strict' }, 404],
      [{ kind: 'route', id: '../global_rules/apifw', policy: 'strict' }, 400],
      [{ kind: 'consumer', id: 'plain', policy: 'strict' }, 400],
    ]) {
      assert.equal((await call('/ui/fw/bindings', { method: 'PUT', body })).status, status, JSON.stringify(body));
    }
  });

  it('the switch records who and why, whatever the browser says', async () => {
    assert.equal((await call('/ui/fw/switch', { method: 'PUT', body: { mode: 'off' } })).status, 400);
    const r = await call('/ui/fw/switch', { method: 'PUT', body: { mode: 'monitor', reason: 'INC-1', by: 'someone else' } });
    assert.equal(r.status, 200);
    const { force } = gw.db.get('/plugin_metadata/apifw').value;
    assert.deepEqual([force.mode, force.reason, force.by], ['monitor', 'INC-1', 'admin']);
  });

  it('tries an address against the lists with the engine\'s country', async () => {
    gw.put('/plugin_metadata/apifw-access', { geo: { deny: ['KP'] } });
    const d = await (await call('/ui/fw/access/test?ip=192.0.2.9')).json();
    assert.deepEqual([d.country, d.refused, d.enforced], ['KP', 'geo.deny', true]);
    assert.equal((await call('/ui/fw/access/test?ip=x')).status, 400);
  });

  it('signs in to OpenSearch itself', async () => {
    const d = await (await call('/ui/fw/events?disposition=blocked')).json();
    assert.equal(d.total, 1);
    assert.equal(searches.at(-1).auth, `Basic ${Buffer.from('u:p').toString('base64')}`);
    assert.equal((await call('/ui/fw/events?ip=bad')).status, 400);
  });

  it('through the Admin API: an editor cannot get around it', async () => {
    const tries = [
      ['PUT', '/apisix/admin/plugin_metadata/apifw', { force: { mode: 'off' } }],
      ['PUT', '/apisix/admin//plugin_metadata/%61pifw', { force: { mode: 'off' } }],
      ['PUT', '/apisix/admin/global_rules/2', { plugins: { apifw: {} } }],
      ['PUT', '/apisix/admin/plugin_sources/x', { code: 'x' }],
      ['PUT', '/apisix/admin/plugin_configs/strict', { plugins: { cors: {} } }],
      ['PATCH', '/apisix/admin/plugin_configs/strict', { desc: 'x' }],
      ['PATCH', '/apisix/admin/routes/plain/filter_func', 'function() end'],
    ];
    for (const [method, path, body] of tries) {
      assert.equal((await call(path, { role: 'editor', method, body })).status, 403, `${method} ${path}`);
    }
    assert.ok(!gw.seen.some((x) => ['PUT', 'PATCH'].includes(x.method)));
    const bad = await fetch(`${a.url}/apisix/admin/routes/1`, { method: 'PUT', headers: { ...H, cookie: cookies.editor }, body: '{"uri":' });
    assert.equal(bad.status, 400);
    const ok = await call('/apisix/admin/routes/new', { role: 'editor', method: 'PUT', body: { uri: '/new' } });
    assert.equal(ok.status, 200);
    assert.equal(gw.db.get('/routes/new').value.uri, '/new');
  });

  it('credentials in the global rule are for administrators', async () => {
    for (const path of ['/apisix/admin/global_rules', '/apisix/admin/global_rules/apifw']) {
      for (const role of ['editor', 'viewer']) {
        const r = await call(path, { role });
        assert.equal(r.status, 200);
        assert.doesNotMatch(await r.text(), /SECRET/, `${role} ${path}`);
      }
      assert.match(await (await call(path)).text(), /R-SECRET/);
    }
  });

  it('nobody deletes the firewall\'s rule or a policy through the Admin API', async () => {
    assert.equal((await call('/apisix/admin/global_rules/apifw', { method: 'DELETE' })).status, 409);
    assert.equal((await call('/apisix/admin/plugin_configs/strict', { method: 'DELETE' })).status, 409);
    assert.equal((await call('/apisix/admin/plugin_configs/bundle', { method: 'DELETE' })).status, 200);
    assert.ok(gw.db.has('/global_rules/apifw') && gw.db.has('/plugin_configs/strict'));
  });
});

describe('engine metrics', () => {
  const text = [
    '# TYPE x counter',
    'apifw_engine_requests_total{op="inspect_request",status="ok"} 100',
    'apifw_engine_requests_total{op="inspect_response",status="error"} 4',
    'apifw_engine_requests_total{op="client_info",status="ok"} 9',
    'apifw_engine_queue_wait_seconds_sum 0.5',
    'apifw_engine_queue_wait_seconds_count 100',
    'process_cpu_seconds_total 10',
    'process_start_time_seconds 1000',
    'apifw_engine_policy_sync_last_success_timestamp_seconds 1990',
    'weird{a="x\\"y"} 1',
    'broken line',
    'nan_value NaN',
  ].join('\n');

  it('reads the text format, labels with escaped quotes included, and skips what is not a sample', () => {
    const s = parseMetrics(text);
    assert.equal(s.length, 9);
    assert.deepEqual(s.find((x) => x.name === 'weird').labels, { a: 'x\\"y' });
    assert.ok(!s.some((x) => x.name === 'nan_value' || x.name === 'broken'));
    assert.deepEqual(parseMetrics(''), []);
  });

  it('turns counters into rates against the previous reading, and never a negative one', () => {
    const first = engineFigures(parseMetrics(text), undefined, 2_000_000);
    assert.deepEqual([first.figures.inspections, first.figures.failed, first.figures.perSec, first.figures.uptimeSec, first.figures.syncAgeSec], [104, 4, null, 1000, 10]);
    const later = text.replace(' 100\n', ' 150\n').replace('seconds_total 10', 'seconds_total 12').replace('sum 0.5', 'sum 1.5').replace('count 100', 'count 150');
    const second = engineFigures(parseMetrics(later), first.counters, 2_010_000);
    assert.deepEqual([second.figures.perSec, second.figures.cpuCores, second.figures.queueWaitMs], [5, 0.2, 20]);
    // a restarted engine starts its counters again: no rate, not a negative one
    const restarted = engineFigures(parseMetrics(text.replace(' 100\n', ' 1\n')), second.counters, 2_020_000);
    assert.equal(restarted.figures.perSec, null);
    // too soon after the last reading to say
    assert.equal(engineFigures(parseMetrics(later), first.counters, 2_000_500).figures.perSec, null);
  });

  it('has windows from 30 minutes to 60 days, 24 hours unless asked', () => {
    assert.equal(monitorWindow(undefined, 0).range, '24h');
    for (const [r, n] of [['30m', 30], ['1h', 60], ['6h', 72], ['24h', 96], ['7d', 84], ['30d', 60], ['60d', 60]]) {
      const w = monitorWindow(r, 1_797_000_000_000);
      assert.equal((w.end - w.start) / w.step, n, r);
      assert.equal(w.end - w.start, w.start - w.previous, r);
    }
    for (const bad of ['90d', 'toString', '__proto__', '']) assert.equal(bad === '' ? monitorWindow(bad, 0).range : monitorWindow(bad, 0), bad === '' ? '24h' : null);
  });
});
