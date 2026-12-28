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

import { toChartRange } from '@/stores/chartRange';

import { change, compact, heatLevel, niceMax, percent, tickIndexes } from './scale';

describe('chart scales', () => {
  it('tops an axis with a round number that halves into whole ones', () => {
    expect([0, 1, 3, 7, 12, 45, 150, 1234, 8001].map(niceMax)).toEqual([2, 2, 4, 8, 20, 60, 200, 2000, 10000]);
    expect(niceMax(Number.NaN)).toBe(2);
  });

  it('writes counts and shares short', () => {
    expect([950, 1234, 12_345, 3_400_000].map(compact)).toEqual(['950', '1.2K', '12.3K', '3.4M']);
    expect([percent(1, 3), percent(1, 30), percent(0, 0), percent(1, 5000)]).toEqual(['33%', '3.3%', '0%', '<0.1%']);
  });

  it('shades a heatmap cell by its share of the busiest, never a count as none', () => {
    expect([0, 1, 4, 5, 36, 37, 100].map((n) => heatLevel(n, 100))).toEqual([0, 1, 1, 2, 3, 4, 5]);
    expect(heatLevel(3, 0)).toBe(0);
  });

  it('a change against nothing is not a percentage', () => {
    expect(change(15, 10)).toBe(0.5);
    expect(change(0, 0)).toBe(0);
    expect(change(4, 0)).toBeNull();
  });

  it('names whole hours on the axis, or every k-th step when the zone has none', () => {
    const hour = 3_600_000;
    const start = new Date(2026, 11, 20, 0, 0).getTime();
    const day = Array.from({ length: 24 }, (_, i) => start + i * hour);
    expect(tickIndexes(day, '24h')).toEqual([0, 4, 8, 12, 16, 20]);
    const offset = day.map((t) => t + 30 * 60_000);
    expect(tickIndexes(offset, '24h')).toEqual([0, 4, 8, 12, 16, 20]);
  });

  it('reads a stored range it does not know as the default', () => {
    expect([toChartRange('7d'), toChartRange('30d'), toChartRange(null)]).toEqual(['7d', '24h', '24h']);
  });
});
