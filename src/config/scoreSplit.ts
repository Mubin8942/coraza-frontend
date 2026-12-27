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
// How an event's anomaly score came together, finding by finding.
//
// A Core Rule Set rule adds the points of its severity once for every field
// it matched. An event holds the total and the fields, not the points, so
// they are worked out here and checked against the recorded total: when the
// two disagree the split is marked as not exact, never presented as fact.
import type { Finding, FwEvent } from './firewall';

const POINTS: Record<string, number> = { critical: 5, error: 4, warning: 3, notice: 2 };

/** Why a finding added nothing to the score that decides. */
export type NoPoints = 'detection' | 'staged' | 'own_rule' | 'not_scored';
export type FindingScore = { points: number; each: number; fields: number; none?: NoPoints };
export type ScoreSplit = {
  /** in the order of the event's findings */
  findings: FindingScore[];
  /** points by category, most first */
  categories: { key: string; points: number }[];
  total: number;
  threshold?: number;
  /** the findings add up to the recorded total */
  exact: boolean;
};

// only the Core Rule Set's own rules add to the score
const isCrs = (f: Finding) => f.control === 'waf' && !!f.rule_id && f.rule_id >= 900_000 && f.rule_id < 1_000_000;

/**
 * The fields a rule scored for. A chained rule lists what each of its links
 * matched but scores for the last link only: MATCHED_VARS names those fields
 * itself, and TX values are notes the rule kept about a field.
 */
const scoredFields = (f: Finding) => {
  const vars = (f.targets ?? []).map((x) => x.variable);
  const matched = vars.filter((v) => v.startsWith('MATCHED_VAR')).length;
  if (matched) return matched;
  if (vars.includes('REQUEST_METHOD') || vars.includes('REQUEST_PROTOCOL')) return 1;
  const notes = vars.filter((v) => v === 'TX').length;
  const fields = vars.length - notes;
  if (notes) return fields ? Math.min(notes, fields) : notes;
  return Math.max(1, fields);
};

const sum = (list: number[]) => list.reduce((a, b) => a + b, 0);

/** Null when the event has no score to split. */
export const splitScore = (e: FwEvent): ScoreSplit | null => {
  const { waf, findings } = e.apifw;
  const total = waf?.inbound_score;
  if (typeof total !== 'number' || !findings?.some((f) => f.control === 'waf')) return null;

  const raw = findings.map((f): FindingScore & { level: number } => {
    const each = isCrs(f) ? (POINTS[f.severity?.toLowerCase() ?? ''] ?? 0) : 0;
    const fields = each ? scoredFields(f) : 0;
    const none = f.staged ? 'staged' : each ? undefined : f.control === 'waf' && !isCrs(f) ? 'own_rule' : 'not_scored';
    return { each, fields, points: none ? 0 : each * fields, none, level: f.paranoia ?? 1 };
  });
  // Rules above the policy's blocking paranoia level are reported but add
  // nothing to the score that decides. The event does not name that level;
  // it is the one at which the points add up to the recorded score.
  const upTo = (level: number) => sum(raw.map((r) => (r.level <= level ? r.points : 0)));
  const level = [4, 3, 2, 1].find((l) => upTo(l) === total);
  const scores = raw.map(({ level: own, ...r }): FindingScore =>
    level && own > level && r.points ? { ...r, points: 0, none: 'detection' } : r
  );
  const by = new Map<string, number>();
  scores.forEach((s, i) => {
    const key = findings[i].category || 'other';
    if (s.points) by.set(key, (by.get(key) ?? 0) + s.points);
  });
  return {
    findings: scores,
    categories: [...by].map(([key, points]) => ({ key, points })).sort((a, b) => b.points - a.points),
    total,
    threshold: waf?.inbound_threshold,
    exact: level !== undefined,
  };
};
