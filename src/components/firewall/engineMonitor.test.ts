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

import { tickIndexes } from '@/components/charts/scale';
import { axisRange, type EngineLive, type EngineMonitor, MONITOR_RANGES } from '@/config/firewall';

import { changeOf, EMPTY_HISTORY, fmtBytes, fmtDuration, fmtMs, fmtRate, historyOf, RESULT_COLOR, RESULT_ORDER, sumLive } from './engineMonitor';

const eng = (o: Partial<EngineLive>): EngineLive => ({ address: 'a', reachable: true, ready: true, ...o });

describe('engine monitor', () => {
  it('adds the engines up, leaving out the ones that do not answer', () => {
    const live = sumLive([
      eng({ perSec: 2, inflight: 1, capacity: { concurrent: 4, large: 2, queueWaitMs: 100 }, cpuCores: 0.5, rssBytes: 100 }),
      eng({ perSec: 3.5, inflight: 2, capacity: { concurrent: 4, large: 2, queueWaitMs: 100 }, cpuCores: 0.25, rssBytes: 50 }),
      eng({ reachable: false, ready: false, perSec: 99, inflight: 9 }),
    ]);
    expect(live).toEqual({ ready: 2, perSec: 5.5, inflight: 3, capacity: 8, cpu: 0.75, rss: 150 });
    // no rate yet anywhere: unknown, not zero
    expect(sumLive([eng({ perSec: null })]).perSec).toBeNull();
    expect(sumLive([])).toMatchObject({ ready: 0, perSec: null, capacity: 0 });
  });

  it('reads the event store part, and an unreachable store as empty', () => {
    const base: Omit<EngineMonitor, 'events'> = { window: { range: '24h', step: 1, start: 0, end: 1 }, engines: { configured: true, list: [] } };
    expect(historyOf({ ...base, events: null } as EngineMonitor)).toBe(EMPTY_HISTORY);
    expect(historyOf({ ...base, events: { error: 'down' } } as EngineMonitor)).toBe(EMPTY_HISTORY);
    const h = historyOf({
      ...base,
      events: { dispositions: { clean: 9 }, previous: {}, status: { ok: 8, timeout: 1, error: 1 }, p50: 1, p95: 2, p99: 3, firewallMs: 1.5, timeline: [] },
    } as EngineMonitor);
    expect([h.total, h.failed, h.dispositions.clean]).toEqual([10, 2, 9]);
  });

  it('compares with the period before only when there was one', () => {
    expect(changeOf(15, 10)).toBe(0.5);
    expect(changeOf(5, 10)).toBe(-0.5);
    expect(changeOf(5, 0)).toBeNull();
  });

  it('has a colour for every result', () => {
    expect(RESULT_ORDER).toHaveLength(8);
    for (const k of RESULT_ORDER) expect(RESULT_COLOR[k]).toBeTruthy();
  });

  it('formats figures for people', () => {
    expect([fmtMs(null), fmtMs(1.234), fmtMs(12.34)]).toEqual(['–', '1.23 ms', '12.3 ms']);
    expect([fmtRate(undefined), fmtRate(0), fmtRate(11.25)]).toEqual(['–', '0.00/s', '11.3/s']);
    expect([fmtBytes(null), fmtBytes(2048), fmtBytes(150 * 2 ** 20), fmtBytes(3 * 2 ** 30)]).toEqual(['–', '2 KiB', '150 MiB', '3.00 GiB']);
    expect([fmtDuration(null), fmtDuration(42), fmtDuration(423), fmtDuration(5 * 3600 + 720), fmtDuration(3 * 86400 + 4 * 3600)]).toEqual(['–', '42s', '7m 3s', '5h 12m', '3d 4h']);
  });

  it('names the axis by the time of day or by the day', () => {
    expect(MONITOR_RANGES.map(axisRange)).toEqual(['1h', '1h', '1h', '24h', '7d', '7d', '7d']);
  });

  it('names at most a handful of days on a long window', () => {
    const day = 86_400_000;
    const midnight = new Date(2026, 0, 1).getTime();
    const sixty = Array.from({ length: 60 }, (_, i) => midnight + i * day);
    expect(tickIndexes(sixty, '7d').length).toBeLessThanOrEqual(8);
    const week = Array.from({ length: 7 }, (_, i) => midnight + i * day);
    expect(tickIndexes(week, '7d')).toHaveLength(7);
  });
});
