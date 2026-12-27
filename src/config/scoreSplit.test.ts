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

import type { Finding, FwEvent } from './firewall';
import { splitScore } from './scoreSplit';
import fixture from './scoreSplit.fixture.json';

const f = (rule_id: number, severity: string, vars: string[], more: Partial<Finding> = {}): Finding => ({
  control: 'waf', rule_id, severity, category: 'sqli', paranoia: 1, targets: vars.map((variable) => ({ variable })), ...more,
});
const ev = (inbound_score: number | undefined, findings?: Finding[]) =>
  ({ apifw: { waf: { inbound_score, inbound_threshold: 5 }, findings } }) as unknown as FwEvent;

describe('splitScore', () => {
  // requests the real engine scored (paranoia 1 to 4, CRS 4.31.0)
  it.each(fixture.map((x, i) => [i, x] as const))('adds up to what the engine recorded: request %i', (_, x) => {
    const s = splitScore(ev(x.score, x.findings.map((y) => f(y.rule_id, y.severity, y.vars, { paranoia: y.paranoia, category: y.category }))))!;
    expect(s.exact).toBe(true);
    expect(s.findings.reduce((n, y) => n + y.points, 0)).toBe(x.score);
    expect(s.categories.reduce((n, y) => n + y.points, 0)).toBe(x.score);
  });

  it('counts a rule once for each field it matched', () => {
    const s = splitScore(ev(13, [f(942100, 'CRITICAL', ['ARGS', 'ARGS']), f(942432, 'warning', ['ARGS'])]))!;
    expect(s.findings.map((x) => [x.points, x.fields])).toEqual([[10, 2], [3, 1]]);
  });

  it('gives no points to rules above the blocking paranoia level, staged rules and own rules', () => {
    const s = splitScore(ev(5, [
      f(942100, 'critical', ['ARGS']),
      f(942432, 'warning', ['ARGS'], { paranoia: 4 }),
      f(942200, 'critical', ['ARGS'], { staged: true }),
      f(10201, 'critical', ['ARGS'], { blocking: true }),
      { control: 'rate_limit', name: 'login' } as unknown as Finding,
    ]))!;
    expect(s.exact).toBe(true);
    expect(s.findings.map((x) => [x.points, x.none])).toEqual([[5, undefined], [0, 'detection'], [0, 'staged'], [0, 'own_rule'], [0, 'not_scored']]);
  });

  it('says so when the points do not add up', () => {
    const s = splitScore(ev(17, [f(942100, 'critical', ['ARGS'])]))!;
    expect([s.exact, s.total, s.findings[0].points]).toEqual([false, 17, 5]);
  });

  it('has nothing to split without a score or without firewall findings', () => {
    expect(splitScore(ev(undefined, [f(942100, 'critical', [])]))).toBeNull();
    expect(splitScore(ev(0))).toBeNull();
    expect(splitScore({ apifw: {} } as FwEvent)).toBeNull();
  });
});
