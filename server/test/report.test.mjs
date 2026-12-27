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
import assert from 'node:assert/strict';
import { inflateRawSync } from 'node:zlib';
import { describe, it } from 'node:test';

import { aiEventQuery } from '../appsec.mjs';
import { eventQuery } from '../firewall.mjs';
import { buildReport, pdf, xlsx, zip } from '../report.mjs';
import { createReports, ReportError } from '../reports.mjs';
import { H, login, post, startApp } from './helpers.mjs';

const fwEvents = [
  { '@timestamp': '2026-12-27T10:00:00Z', event_id: 'c-1', apifw: { disposition: 'blocked', incident_id: 'AFW-6721F65AA623F4BD', policy: { id: 'selfcare-waf' }, rule_ids: [942100, 942190], waf: { inbound_score: 15, inbound_threshold: 5 }, engine: { status: 'ok' }, timing: { firewall_ms: 4.4, total_ms: 6 } }, http: { request: { method: 'POST' }, response: { status_code: 403 } }, url: { path: '/api/v1/auth/login' }, source: { ip: '203.0.113.9', geo: { country_iso_code: 'BD' } } },
  { '@timestamp': '2026-12-27T09:59:00Z', event_id: 'c-2', apifw: { disposition: 'clean', policy: { id: 'selfcare-waf' } }, http: { request: { method: 'GET' }, response: { status_code: 200 } }, url: { path: '/api/v1/packages' }, source: { ip: '203.0.113.9' } },
];
const aiEvents = [
  { '@timestamp': '2026-12-27T10:00:00Z', event_id: 'ai-1', kind: 'detection', ai: { decision: 'would_block', mode: 'monitor', incident_type: 'SQL Injection', confidence: 'very_high', location: 'query', parameter: 'q', details: 'complete' }, request: { method: 'POST', path: '/api/v1/auth/login' }, source: { ip: '203.0.113.9' }, policy: { id: 'selfcare-waf' }, coraza: { disposition: 'blocked' } },
];

const unzip = (buf) => {
  // enough of a ZIP reader to pull one entry out for the tests
  const out = {};
  let i = 0;
  while (buf.readUInt32LE(i) === 0x04034b50) {
    const method = buf.readUInt16LE(i + 8);
    const comp = buf.readUInt32LE(i + 18);
    const nameLen = buf.readUInt16LE(i + 26);
    const extraLen = buf.readUInt16LE(i + 28);
    const name = buf.slice(i + 30, i + 30 + nameLen).toString();
    const start = i + 30 + nameLen + extraLen;
    const body = buf.slice(start, start + comp);
    out[name] = method === 8 ? inflateRawSync(body).toString() : body.toString();
    i = start + comp;
  }
  return out;
};

describe('report files', () => {
  it('writes a valid ZIP that round-trips', () => {
    const z = zip([{ name: 'a.txt', data: 'hello world '.repeat(20) }, { name: 'b/c.txt', data: 'x' }]);
    assert.equal(z.slice(0, 2).toString(), 'PK');
    const files = unzip(z);
    assert.equal(files['a.txt'], 'hello world '.repeat(20));
    assert.equal(files['b/c.txt'], 'x');
  });

  it('builds an xlsx with the header, the rows and a reason', () => {
    const buf = xlsx('Coraza Events', [{ header: 'Time', width: 100 }, { header: 'Result', width: 60 }], [['2026-12-27', 'Blocked']], ['Blocked by the firewall.']);
    assert.equal(buf.slice(0, 2).toString(), 'PK');
    const f = unzip(buf);
    assert.ok(f['xl/worksheets/sheet1.xml'].includes('Result'));
    assert.ok(f['xl/worksheets/sheet1.xml'].includes('Reason'));
    assert.ok(f['xl/worksheets/sheet1.xml'].includes('Blocked by the firewall.'));
    assert.ok(f['[Content_Types].xml'].includes('spreadsheetml.sheet.main'));
  });

  it('builds a PDF with the title and a working xref', () => {
    const buf = pdf('Coraza Events', 'Last 24 hours', [{ header: 'Time', width: 100 }], [['2026-12-27']], ['a reason']);
    const s = buf.toString('latin1');
    assert.ok(s.startsWith('%PDF-1.'));
    assert.ok(s.includes('Coraza Events'));
    assert.ok(s.trimEnd().endsWith('%%EOF'));
    // startxref points at the xref table
    const at = Number(/startxref\s+(\d+)/.exec(s)[1]);
    assert.equal(s.slice(at, at + 4), 'xref');
  });

  it('buildReport names the file by kind, format and day', () => {
    for (const kind of ['firewall', 'ai']) {
      for (const format of ['xlsx', 'docx', 'pdf']) {
        const events = kind === 'firewall' ? fwEvents : aiEvents;
        const r = buildReport(kind, format, events, 'test');
        assert.ok(r.filename.endsWith(`.${format}`), r.filename);
        assert.ok(r.filename.startsWith(kind === 'firewall' ? 'coraza-events' : 'ai-shield-events'));
        assert.ok(Buffer.isBuffer(r.data) && r.data.length > 0);
        assert.equal(r.data.slice(0, format === 'pdf' ? 4 : 2).toString(), format === 'pdf' ? '%PDF' : 'PK');
      }
    }
  });

  it('refuses an unknown kind or format', () => {
    assert.throws(() => buildReport('nope', 'pdf', [], ''));
    assert.throws(() => buildReport('firewall', 'txt', [], ''));
  });

  it('adds a Cluster column when the events come from several clusters', () => {
    const tagged = fwEvents.map((e, i) => ({ ...e, _cluster: i ? 'smartpay' : 'dev-rbs' }));
    const f = unzip(buildReport('firewall', 'xlsx', tagged, 'all clusters').data);
    const sheet = f['xl/worksheets/sheet1.xml'];
    assert.ok(sheet.includes('Cluster'));
    assert.ok(sheet.includes('dev-rbs') && sheet.includes('smartpay'));
    // an edge report (no _cluster) has no such column
    assert.ok(!unzip(buildReport('firewall', 'xlsx', fwEvents, '').data)['xl/worksheets/sheet1.xml'].includes('>Cluster<'));
  });
});

describe('report query filters', () => {
  it('firewall: method, path prefix and a report limit', () => {
    const q = eventQuery(new URLSearchParams('method=post&path=/api/v1&limit=500'));
    assert.deepEqual(q.query.bool.filter.find((f) => f.term?.['http.request.method']), { term: { 'http.request.method': 'POST' } });
    assert.deepEqual(q.query.bool.filter.find((f) => f.prefix), { prefix: { 'url.path': '/api/v1' } });
    assert.deepEqual([q.from, q.size], [0, 500]);
  });
  it('AI Shield: method, path prefix and a report limit', () => {
    const q = aiEventQuery(new URLSearchParams('method=GET&path=/pay&limit=10'));
    assert.deepEqual(q.query.bool.filter.find((f) => f.term?.['request.method']), { term: { 'request.method': 'GET' } });
    assert.deepEqual(q.query.bool.filter.find((f) => f.prefix), { prefix: { 'request.path': '/pay' } });
    assert.deepEqual([q.from, q.size], [0, 10]);
  });
  it('firewall: a status code', () => {
    const q = eventQuery(new URLSearchParams('status=403'));
    assert.deepEqual(q.query.bool.filter.find((f) => f.term?.['http.response.status_code']), { term: { 'http.response.status_code': 403 } });
  });
  it('rejects a bad method, path, status or limit', () => {
    assert.equal(eventQuery(new URLSearchParams('method=TRACE')).error, 'method');
    assert.equal(eventQuery(new URLSearchParams('path=' + encodeURIComponent('a b'))).error, 'path');
    assert.equal(eventQuery(new URLSearchParams('status=42')).error, 'status');
    assert.equal(eventQuery(new URLSearchParams('status=abc')).error, 'status');
    assert.equal(eventQuery(new URLSearchParams('limit=5000')).error, 'limit');
    assert.equal(aiEventQuery(new URLSearchParams('limit=0')).error, 'limit');
  });
});

describe('reports endpoint', () => {
  const reports = createReports();
  const run = (s, body) => reports.handle({ method: 'POST', sub: '/events', s, readJson: async () => body });

  it('formats events a signed-in editor sends', async () => {
    const out = await run({ role: 'editor' }, { kind: 'firewall', format: 'pdf', subtitle: 's', events: fwEvents });
    assert.equal(out._download.contentType, 'application/pdf');
    assert.ok(out._download.filename.endsWith('.pdf'));
    assert.equal(out._download.data.slice(0, 4).toString(), '%PDF');
  });
  it('lets a viewer see events but not export them', async () => {
    await assert.rejects(run({ role: 'viewer' }, { kind: 'firewall', format: 'pdf', events: [] }), (e) => e instanceof ReportError && e.status === 403);
  });
  it('checks the kind, the format and the events', async () => {
    await assert.rejects(run({ role: 'admin' }, { kind: 'nope', format: 'pdf', events: [] }), (e) => e.code === 'kind');
    await assert.rejects(run({ role: 'admin' }, { kind: 'ai', format: 'txt', events: [] }), (e) => e.code === 'format');
    await assert.rejects(run({ role: 'admin' }, { kind: 'ai', format: 'pdf', events: 'no' }), (e) => e.code === 'events');
    await assert.rejects(run({ role: 'admin' }, { kind: 'ai', format: 'pdf', events: new Array(2001).fill({}) }), (e) => e.status === 413);
  });
  it('serves only POST /events', async () => {
    await assert.rejects(reports.handle({ method: 'GET', sub: '/events', s: { role: 'admin' }, readJson: async () => ({}) }), (e) => e.status === 404);
    await assert.rejects(reports.handle({ method: 'POST', sub: '/other', s: { role: 'admin' }, readJson: async () => ({}) }), (e) => e.status === 404);
  });
});

describe('reports over HTTP, on an edge or a central console', () => {
  it('needs a session, then returns the file', async () => {
    const a = await startApp();
    try {
      assert.equal((await post(`${a.url}/ui/reports/events`, { kind: 'firewall', format: 'xlsx', events: fwEvents })).status, 401);
      const { cookie, body } = await login(a.url);
      // first sign-in forces a password change; do it, then sign in again
      await post(`${a.url}/ui/auth/change-password`, { currentPassword: 'admin', newPassword: 'Report-Passw0rd-9' }, { cookie });
      const c2 = (await login(a.url, 'admin', 'Report-Passw0rd-9')).cookie;
      assert.ok(body);
      const res = await fetch(`${a.url}/ui/reports/events`, { method: 'POST', headers: { ...H, cookie: c2 }, body: JSON.stringify({ kind: 'ai', format: 'docx', subtitle: 'all clusters', events: aiEvents }) });
      assert.equal(res.status, 200);
      assert.match(res.headers.get('content-type'), /wordprocessingml\.document/);
      assert.match(res.headers.get('content-disposition'), /attachment; filename="ai-shield-events-.*\.docx"/);
      assert.equal(Buffer.from(await res.arrayBuffer()).slice(0, 2).toString(), 'PK');
    } finally {
      await a.close();
    }
  });
});
