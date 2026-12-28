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
// Why an event ended as it did, in words: for the Events page.
//
// Every value comes from the event the gateway wrote
// (docs/architecture/event-schema.md in coraza-backend); nothing is guessed.
// The result is a list of i18n keys under firewall.why with their values,
// so the page shows the same reasons in every language.
import type { Finding,FwEvent } from './firewall';

export type WhyTone = 'bad' | 'warn' | 'info' | 'ok';
export type WhyLine = { key: string; values?: Record<string, string | number> };
export type Why = { tone: WhyTone; title: string; lines: WhyLine[] };

const MAX_RULES = 3;

/** "942100 SQL Injection Attack Detected via libinjection (ARGS:id)" */
const describeRule = (f: Finding) => {
  const where = f.targets?.find((x) => x.variable)?.variable;
  const key = f.targets?.find((x) => x.key)?.key;
  const field = where ? (key ? `${where}:${key}` : where) : '';
  return [f.rule_id ?? f.name, f.message, field && `(${field})`].filter(Boolean).join(' ');
};

const wafFindings = (e: FwEvent) => (e.apifw.findings ?? []).filter((f) => f.control === 'waf');

const ruleList = (fs: Finding[]) => {
  const shown = fs.slice(0, MAX_RULES).map(describeRule).join('; ');
  return fs.length > MAX_RULES ? `${shown}; +${fs.length - MAX_RULES}` : shown;
};

/** "cluster:ip.deny" → {level: "cluster", list: "ip.deny"} */
const splitList = (name?: string) => {
  const i = name?.indexOf(':') ?? -1;
  return i > 0 ? { level: name!.slice(0, i), list: name!.slice(i + 1) } : { level: 'policy', list: name ?? '' };
};

const listLine = (e: FwEvent, f: Finding | undefined, fallbackList?: string): WhyLine => {
  const { level, list } = splitList(f?.name ?? fallbackList);
  const country = e.source?.geo?.country_iso_code ?? (f?.data?.startsWith('country ') ? f.data.slice(8) : undefined);
  const known = ['ip.deny', 'ip.allow', 'geo.deny', 'geo.allow', 'geo.unknown'].includes(list) ? list : 'other';
  return {
    key: `list.${known}`,
    values: { ip: e.source?.ip ?? '?', country: country ?? '?', level, list },
  };
};

const policyName = (e: FwEvent) => e.apifw.policy?.id ?? '?';

/**
 * Who answered an error the firewall did not cause. A request that reached no
 * upstream was answered by the gateway: by the last plugin that ran, which is
 * the one that stopped it (plugins run in order and the first that answers
 * ends the request), or, when no plugin was timed, by the gateway itself.
 */
const answeredLater = (e: FwEvent): WhyLine | null => {
  const status = e.http?.response?.status_code;
  if (!status || status < 400) return null;
  if (e.apifw.timing?.upstream_ms !== undefined || e.upstream?.address) return { key: 'answered.upstream', values: { status } };
  const plugins = e.apifw.timing?.plugins ?? [];
  const last = plugins[plugins.length - 1]?.name;
  if (last && !last.startsWith('apifw')) return { key: 'answered.plugin', values: { plugin: last, status } };
  return { key: 'answered.gateway', values: { status } };
};

/** Adds who answered, when it was not the firewall; refused by the gateway reads as refused. */
const withAnswer = (why: Why, e: FwEvent): Why => {
  const line = answeredLater(e);
  if (!line) return why;
  if (line.key === 'answered.upstream') return { ...why, lines: [...why.lines, line] };
  return { tone: 'bad', title: 'title.refusedLater', lines: [...why.lines, line] };
};

/** Why the event ended as it did. */
export const explainEvent = (e: FwEvent): Why => {
  const why = explainFirewall(e);
  // blocked and rejected requests were answered by the firewall itself
  return e.apifw.disposition === 'blocked' || e.apifw.disposition === 'rejected' ? why : withAnswer(why, e);
};

/** What the firewall did with the request. */
const explainFirewall = (e: FwEvent): Why => {
  const a = e.apifw;
  const waf = wafFindings(e);
  const score = a.waf?.inbound_score;
  const threshold = a.waf?.inbound_threshold;
  const findings = a.findings ?? [];
  const limit = findings.find((f) => f.control === 'rate_limit');
  const list = findings.find((f) => f.control === 'access');
  const status = e.http?.response?.status_code;

  switch (a.disposition) {
    case 'blocked': {
      if (a.reason === 'rate_limit') {
        return {
          tone: 'bad',
          title: 'title.blocked',
          lines: [{ key: 'rate_limit', values: { limit: limit?.name ?? a.limits?.[0] ?? '?', rate: limit?.data ?? '', status: status ?? 429 } }],
        };
      }
      if (a.reason === 'ip_denied' || a.reason === 'geo_denied') {
        return { tone: 'bad', title: 'title.blocked', lines: [listLine(e, list, a.access?.[0]), { key: 'list.status', values: { status: status ?? 403 } }] };
      }
      // the WAF: one rule that refuses by itself, or the anomaly score
      const own = a.waf?.block_rule ? waf.find((f) => f.rule_id === a.waf?.block_rule) : undefined;
      const lines: WhyLine[] = own
        ? [{ key: 'waf.own', values: { rule: describeRule(own), status: status ?? 403 } }]
        : [
            {
              key: score !== undefined && threshold !== undefined ? 'waf.score' : 'waf.plain',
              values: { score: score ?? '', threshold: threshold ?? '', policy: policyName(e), status: status ?? 403 },
            },
          ];
      if (!own && waf.length) lines.push({ key: 'rules', values: { rules: ruleList(waf) } });
      return { tone: 'bad', title: 'title.blocked', lines };
    }
    case 'rejected': {
      const known = ['body_too_large', 'body_encoding_unsupported', 'body_undecodable', 'engine_unavailable', 'rate_limit_unavailable'];
      const key = known.includes(a.reason ?? '') ? `rejected.${a.reason}` : 'rejected.other';
      return {
        tone: 'bad',
        title: 'title.rejected',
        lines: [{ key, values: { reason: a.reason ?? '?', status: status ?? '?', engine: a.engine?.status ?? '?' } }],
      };
    }
    case 'monitored': {
      const lines: WhyLine[] = [];
      if (a.mode_forced) lines.push({ key: 'monitored.switch' });
      else if (a.mode === 'monitor') lines.push({ key: 'monitored.mode', values: { policy: policyName(e) } });
      if (a.would_reject) lines.push({ key: 'monitored.body', values: { reason: a.would_reject } });
      if (limit) lines.push({ key: 'monitored.limit', values: { limit: limit.name ?? '?', rate: limit.data ?? '' } });
      if (list) lines.push({ key: 'monitored.list' }, listLine(e, list));
      if (waf.length && score !== undefined && threshold !== undefined && score >= threshold) {
        lines.push({ key: 'monitored.waf', values: { score, threshold } }, { key: 'rules', values: { rules: ruleList(waf) } });
      }
      if (lines.length === 0) lines.push({ key: 'monitored.other' });
      return { tone: 'warn', title: 'title.monitored', lines };
    }
    case 'staged': {
      const staged = waf.filter((f) => f.staged);
      return {
        tone: 'warn',
        title: 'title.staged',
        lines: [{ key: 'staged', values: { rules: ruleList(staged.length ? staged : waf) } }],
      };
    }
    case 'flagged':
      return {
        tone: 'info',
        title: 'title.flagged',
        lines: [
          score !== undefined && threshold !== undefined
            ? { key: 'flagged.score', values: { score, threshold } }
            : { key: 'flagged.plain' },
          { key: 'rules', values: { rules: ruleList(waf) } },
        ],
      };
    case 'uninspected': {
      const s = a.engine?.status ?? '';
      const key = s === 'not_run' ? 'uninspected.not_run' : 'uninspected.engine';
      return { tone: 'warn', title: 'title.uninspected', lines: [{ key, values: { status: s || '?' } }] };
    }
    case 'bypassed':
      return { tone: 'warn', title: 'title.bypassed', lines: [{ key: 'bypassed' }] };
    case 'clean':
    default: {
      const lines: WhyLine[] = [{ key: 'clean', values: { policy: policyName(e) } }];
      if (a.exclusions?.length) lines.push({ key: 'exclusions', values: { exclusions: a.exclusions.join(', ') } });
      return { tone: 'ok', title: 'title.clean', lines };
    }
  }
};
