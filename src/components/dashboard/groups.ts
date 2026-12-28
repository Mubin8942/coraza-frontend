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
// How the Dashboard and Projects pages group what the firewall did, from the
// dispositions of docs/architecture/event-schema.md (coraza-backend).
import type { Counts, EffectiveMode, RouteBinding, SwitchMode } from '@/config/firewall';

/** Threats, from the bottom of a stack up: stopped, let through although they would have been stopped, rules matched below the threshold. */
export const THREAT_KEYS = ['blocked', 'allowed', 'flagged'] as const;
export type ThreatKey = (typeof THREAT_KEYS)[number];
export const THREAT_COLOR: Record<ThreatKey, string> = {
  blocked: 'var(--viz-blocked)',
  allowed: 'var(--viz-allowed)',
  flagged: 'var(--viz-flagged)',
};

export const threatsOf = (d: Counts): Record<ThreatKey, number> => ({
  blocked: d.blocked ?? 0,
  allowed: d.monitored ?? 0,
  flagged: (d.flagged ?? 0) + (d.staged ?? 0),
});
export const sumOf = (d: Partial<Record<string, number>>) => Object.values(d).reduce<number>((a, b) => a + (b ?? 0), 0);

/** Routes by the mode they are inspected in: the best protected first. */
export const POSTURE_KEYS = ['blocking', 'staging', 'monitor', 'off', 'unknown'] as const;
export type PostureKey = (typeof POSTURE_KEYS)[number];
export const POSTURE_COLOR: Record<PostureKey, string> = {
  blocking: 'var(--viz-blocking)',
  staging: 'var(--viz-staging)',
  monitor: 'var(--viz-monitor)',
  off: 'var(--viz-off)',
  unknown: 'var(--viz-unknown)',
};

/** The mode a route's requests are really inspected in, with the cluster-wide switch applied. */
export const modeOf = (r: Pick<RouteBinding, 'mode'>, installed: boolean, sw?: SwitchMode): PostureKey => {
  if (!installed || sw === 'off') return 'off';
  const m: EffectiveMode | null = r.mode;
  if (!m) return 'unknown';
  return sw === 'monitor' && m !== 'off' ? 'monitor' : m;
};

/** Counts the routes that serve traffic (not disabled) by mode. */
export const postureOf = (routes: Pick<RouteBinding, 'mode' | 'disabled'>[], installed: boolean, sw?: SwitchMode) => {
  const out = Object.fromEntries(POSTURE_KEYS.map((k) => [k, 0])) as Record<PostureKey, number>;
  for (const r of routes) if (!r.disabled) out[modeOf(r, installed, sw)]++;
  return out;
};

/** apifw.categories, and the categories of rate-limit and access-list findings. */
export const CATEGORY_KEYS = [
  'sqli', 'xss', 'rce', 'lfi', 'rfi', 'ssrf', 'xxe', 'php-injection', 'java-injection', 'generic-injection', 'ldap-injection',
  'session-fixation', 'multipart', 'protocol', 'scanner', 'generic', 'data-leakage', 'rate_limit', 'access',
] as const;
export type CategoryKey = (typeof CATEGORY_KEYS)[number];
export const isCategory = (k: string): k is CategoryKey => (CATEGORY_KEYS as readonly string[]).includes(k);

export const REASON_KEYS = [
  'waf', 'ip_denied', 'geo_denied', 'rate_limit', 'rate_limit_unavailable', 'body_too_large', 'body_encoding_unsupported', 'body_undecodable',
  'engine_unavailable',
] as const;
export type ReasonKey = (typeof REASON_KEYS)[number];
export const isReason = (k: string): k is ReasonKey => (REASON_KEYS as readonly string[]).includes(k);

// OWASP CRS numbers its rules by family: 942xxx are SQL injection, and so on
const RULE_FAMILY: Record<number, CategoryKey> = {
  911: 'protocol', 913: 'scanner', 920: 'protocol', 921: 'protocol', 922: 'multipart', 930: 'lfi', 931: 'rfi', 932: 'rce',
  933: 'php-injection', 934: 'generic-injection', 941: 'xss', 942: 'sqli', 943: 'session-fixation', 944: 'java-injection',
  950: 'data-leakage', 951: 'data-leakage', 952: 'data-leakage', 953: 'data-leakage', 954: 'data-leakage', 955: 'data-leakage',
};
/** The attack family of a CRS rule, by its number; null for the policy's own rules and the rest. */
export const ruleFamily = (id: number): CategoryKey | null => RULE_FAMILY[Math.floor(id / 1000)] ?? null;

const regions = (() => {
  try {
    return new Intl.DisplayNames(['en'], { type: 'region' });
  } catch {
    return null;
  }
})();
/** "Bangladesh" for BD; the code itself for one the browser does not know. */
export const countryName = (code: string) => {
  try {
    return regions?.of(code) ?? code;
  } catch {
    return code;
  }
};
