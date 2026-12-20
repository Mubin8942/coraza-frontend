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
import { describe, expect, it } from 'vitest';

import en from '@/locales/en/common.json';

import { explainEvent } from './eventReason';
import type { FwEvent } from './firewall';

const SQLI = {
  control: 'waf',
  rule_id: 942100,
  message: 'SQL Injection Attack Detected via libinjection',
  targets: [{ variable: 'ARGS', key: 'id', value: "1' OR '1'='1" }],
};

const ev = (apifw: Partial<FwEvent['apifw']>, extra: Partial<FwEvent> = {}): FwEvent => ({
  '@timestamp': '2026-12-20T09:39:35Z',
  event_id: 'e1',
  apifw: { disposition: 'clean', policy: { id: 'demo-waf' }, ...apifw } as FwEvent['apifw'],
  source: { ip: '203.0.113.9' },
  http: { response: { status_code: apifw.disposition === 'blocked' || apifw.disposition === 'rejected' ? 403 : 200 } },
  ...extra,
});

const keys = (e: FwEvent) => explainEvent(e).lines.map((l) => l.key);

/** Every key the function can return exists in the English strings. */
const lookup = (key: string) => key.split('.').reduce<unknown>((n, k) => (n as Record<string, unknown> | undefined)?.[k], en.firewall.why);

describe('explainEvent', () => {
  it('explains a WAF block with the score, the threshold, the policy and the rules', () => {
    const w = explainEvent(ev({ disposition: 'blocked', reason: 'waf', waf: { inbound_score: 5, inbound_threshold: 5 }, findings: [SQLI] }));
    expect(w.tone).toBe('bad');
    expect(w.title).toBe('title.blocked');
    expect(w.lines[0]).toEqual({ key: 'waf.score', values: { score: 5, threshold: 5, policy: 'demo-waf', status: 403 } });
    expect(w.lines[1].values?.rules).toBe('942100 SQL Injection Attack Detected via libinjection (ARGS:id)');
  });

  it('explains a block by an own rule that refuses by itself, with its status', () => {
    const own = { control: 'waf', rule_id: 1101, message: 'Internal endpoint is not public', targets: [{ variable: 'REQUEST_URI' }] };
    const w = explainEvent(ev({ disposition: 'blocked', reason: 'waf', waf: { block_rule: 1101 }, findings: [own] }, { http: { response: { status_code: 404 } } }));
    expect(w.lines).toEqual([{ key: 'waf.own', values: { rule: '1101 Internal endpoint is not public (REQUEST_URI)', status: 404 } }]);
  });

  it('falls back when the score is not reported', () => {
    expect(keys(ev({ disposition: 'blocked', reason: 'waf', findings: [SQLI] }))).toEqual(['waf.plain', 'rules']);
  });

  it('shortens a long list of rules', () => {
    const many = [1, 2, 3, 4, 5].map((i) => ({ control: 'waf', rule_id: 942100 + i }));
    const w = explainEvent(ev({ disposition: 'blocked', reason: 'waf', findings: many }));
    expect(w.lines[1].values?.rules).toBe('942101; 942102; 942103; +2');
  });

  it('explains a rate limit with the limit and its rate', () => {
    const w = explainEvent(
      ev(
        { disposition: 'blocked', reason: 'rate_limit', limits: ['login-per-ip'], findings: [{ control: 'rate_limit', name: 'login-per-ip', data: '5 requests in 60 s' }] },
        { http: { response: { status_code: 429 } } }
      )
    );
    expect(w.lines).toEqual([{ key: 'rate_limit', values: { limit: 'login-per-ip', rate: '5 requests in 60 s', status: 429 } }]);
  });

  it('explains each access list, at both levels', () => {
    const one = (list: string, data?: string) =>
      explainEvent(ev({ disposition: 'blocked', reason: list.includes('geo') ? 'geo_denied' : 'ip_denied', findings: [{ control: 'access', name: list, data }] })).lines[0];
    expect(one('cluster:ip.deny')).toEqual({ key: 'list.ip.deny', values: { ip: '203.0.113.9', country: '?', level: 'cluster', list: 'ip.deny' } });
    expect(one('policy:ip.allow').key).toBe('list.ip.allow');
    expect(one('policy:geo.deny', 'country KP').values?.country).toBe('KP');
    expect(one('cluster:geo.allow').key).toBe('list.geo.allow');
    expect(one('cluster:geo.unknown').key).toBe('list.geo.unknown');
    expect(one('policy:something-new').key).toBe('list.other');
  });

  it('prefers the event country to the finding', () => {
    const w = explainEvent(ev({ disposition: 'blocked', reason: 'geo_denied', findings: [{ control: 'access', name: 'policy:geo.deny', data: 'country IR' }] }, { source: { ip: '1.2.3.4', geo: { country_iso_code: 'KP' } } }));
    expect(w.lines[0].values?.country).toBe('KP');
  });

  it('explains every refusal for what the request is', () => {
    for (const reason of ['body_too_large', 'body_encoding_unsupported', 'body_undecodable', 'engine_unavailable', 'rate_limit_unavailable']) {
      expect(keys(ev({ disposition: 'rejected', reason }))).toEqual([`rejected.${reason}`]);
    }
    expect(keys(ev({ disposition: 'rejected', reason: 'from_the_future' }))).toEqual(['rejected.other']);
    expect(keys(ev({ disposition: 'rejected' }))).toEqual(['rejected.other']);
  });

  it('says why a request that would be blocked went on', () => {
    expect(keys(ev({ disposition: 'monitored', mode: 'monitor', waf: { inbound_score: 5, inbound_threshold: 5 }, findings: [SQLI] }))).toEqual(['monitored.mode', 'monitored.waf', 'rules']);
    expect(keys(ev({ disposition: 'monitored', mode: 'monitor', mode_forced: true }))).toEqual(['monitored.switch']);
    expect(keys(ev({ disposition: 'monitored', would_reject: 'body_too_large' }))).toEqual(['monitored.body']);
    expect(keys(ev({ disposition: 'monitored', findings: [{ control: 'rate_limit', name: 'l', data: '3 requests in 60 s' }] }))).toEqual(['monitored.limit']);
    expect(keys(ev({ disposition: 'monitored', findings: [{ control: 'access', name: 'policy:geo.deny' }] }))).toEqual(['monitored.list', 'list.geo.deny']);
    expect(keys(ev({ disposition: 'monitored' }))).toEqual(['monitored.other']);
  });

  it('does not call a score below the threshold a would-be block', () => {
    expect(keys(ev({ disposition: 'monitored', mode: 'monitor', waf: { inbound_score: 3, inbound_threshold: 5 }, findings: [SQLI] }))).toEqual(['monitored.mode']);
  });

  it('names the staged rules, or every rule when none is marked', () => {
    const staged = explainEvent(ev({ disposition: 'staged', findings: [{ ...SQLI, staged: true }, { control: 'waf', rule_id: 1 }] }));
    expect(staged.lines[0].values?.rules).toBe('942100 SQL Injection Attack Detected via libinjection (ARGS:id)');
    expect(explainEvent(ev({ disposition: 'staged', findings: [{ control: 'waf', rule_id: 1102 }] })).lines[0].values?.rules).toBe('1102');
  });

  it('explains flagged, uninspected, bypassed and clean requests', () => {
    expect(keys(ev({ disposition: 'flagged', waf: { inbound_score: 3, inbound_threshold: 5 }, findings: [SQLI] }))).toEqual(['flagged.score', 'rules']);
    expect(keys(ev({ disposition: 'flagged', findings: [SQLI] }))).toEqual(['flagged.plain', 'rules']);
    expect(keys(ev({ disposition: 'uninspected', engine: { status: 'timeout' } }))).toEqual(['uninspected.engine']);
    expect(keys(ev({ disposition: 'uninspected', engine: { status: 'not_run' } }))).toEqual(['uninspected.not_run']);
    expect(keys(ev({ disposition: 'uninspected' }))).toEqual(['uninspected.engine']);
    expect(keys(ev({ disposition: 'bypassed' }))).toEqual(['bypassed']);
    expect(keys(ev({ disposition: 'clean' }))).toEqual(['clean']);
    expect(keys(ev({ disposition: 'clean', exclusions: ['delivery-note'] }))).toEqual(['clean', 'exclusions']);
  });

  it('copes with an event that lacks the policy, the client and the status', () => {
    const w = explainEvent({ '@timestamp': 'x', event_id: 'e', apifw: { disposition: 'blocked', reason: 'ip_denied' } });
    expect(w.lines[0]).toEqual({ key: 'list.other', values: { ip: '?', country: '?', level: 'policy', list: '' } });
    expect(w.lines[1]).toEqual({ key: 'list.status', values: { status: 403 } });
  });

  it('says who refused a request the firewall let through', () => {
    const bola = ev(
      { disposition: 'clean', timing: { total_ms: 3, plugins: [{ name: 'apifw', phase: 'rewrite', ms: 1.7 }, { name: 'jwt-auth', phase: 'rewrite', ms: 0.1 }, { name: 'bola-guard', phase: 'access', ms: 1.2 }] } },
      { http: { response: { status_code: 403 } } }
    );
    const w = explainEvent(bola);
    expect(w.tone).toBe('bad');
    expect(w.title).toBe('title.refusedLater');
    expect(w.lines.map((l) => l.key)).toEqual(['clean', 'answered.plugin']);
    expect(w.lines[1].values).toEqual({ plugin: 'bola-guard', status: 403 });
  });

  it('does not blame the firewall\'s own plugins, and says when only the gateway answered', () => {
    const own = ev({ disposition: 'flagged', findings: [SQLI], timing: { plugins: [{ name: 'apifw', phase: 'access', ms: 0.1 }] } }, { http: { response: { status_code: 404 } } });
    expect(keys(own)).toEqual(['flagged.plain', 'rules', 'answered.gateway']);
    const none = ev({ disposition: 'clean' }, { http: { response: { status_code: 404 } } });
    expect(explainEvent(none).title).toBe('title.refusedLater');
  });

  it('says the backend answered an error, without calling it a refusal', () => {
    const w = explainEvent(ev({ disposition: 'clean', timing: { upstream_ms: 4 } }, { http: { response: { status_code: 502 } } }));
    expect(w.tone).toBe('ok');
    expect(w.lines.map((l) => l.key)).toEqual(['clean', 'answered.upstream']);
    const byAddress = explainEvent(ev({ disposition: 'clean' }, { http: { response: { status_code: 500 } }, upstream: { address: '10.0.0.5:8080' } }));
    expect(byAddress.lines[1].key).toBe('answered.upstream');
  });

  it('adds nothing for a success, or for what the firewall refused itself', () => {
    expect(keys(ev({ disposition: 'clean' }))).toEqual(['clean']);
    expect(keys(ev({ disposition: 'blocked', reason: 'waf', findings: [SQLI] }))).toEqual(['waf.plain', 'rules']);
    expect(keys(ev({ disposition: 'rejected', reason: 'body_too_large' }, { http: { response: { status_code: 413 } } }))).toEqual(['rejected.body_too_large']);
  });

  it('has a title for every result and every key in English', () => {
    const samples: FwEvent[] = [
      ev({ disposition: 'blocked', reason: 'waf', waf: { inbound_score: 5, inbound_threshold: 5 }, findings: [SQLI] }),
      ev({ disposition: 'blocked', reason: 'rate_limit' }),
      ev({ disposition: 'blocked', reason: 'geo_denied', findings: [{ control: 'access', name: 'policy:geo.unknown' }] }),
      ev({ disposition: 'rejected', reason: 'engine_unavailable' }),
      ev({ disposition: 'monitored', mode: 'monitor', mode_forced: true, would_reject: 'x' }),
      ev({ disposition: 'staged', findings: [SQLI] }),
      ev({ disposition: 'flagged', findings: [SQLI] }),
      ev({ disposition: 'uninspected', engine: { status: 'not_run' } }),
      ev({ disposition: 'bypassed' }),
      ev({ disposition: 'clean', exclusions: ['x'] }),
      ev({ disposition: 'clean', timing: { plugins: [{ name: 'key-auth', ms: 0.1 }] } }, { http: { response: { status_code: 401 } } }),
      ev({ disposition: 'clean' }, { http: { response: { status_code: 404 } } }),
      ev({ disposition: 'clean', timing: { upstream_ms: 1 } }, { http: { response: { status_code: 500 } } }),
    ];
    for (const e of samples) {
      const w = explainEvent(e);
      expect(typeof lookup(w.title), w.title).toBe('string');
      for (const l of w.lines) expect(typeof lookup(l.key), l.key).toBe('string');
    }
  });
});
