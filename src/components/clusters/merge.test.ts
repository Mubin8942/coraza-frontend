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

import { type Cursor, mergeEvents, PAGE } from './merge';

const T = Date.parse('2026-12-27T10:00:00.000Z');
const ev = (id: string, ms: number) => ({ event_id: id, '@timestamp': new Date(T - ms).toISOString() });
type Ev = ReturnType<typeof ev>;
/** a cluster's answer to a page: its newest events up to `to` */
const ask = (id: string, events: Ev[], from?: Cursor) => {
  const hits = events.filter((e) => !from || Date.parse(e['@timestamp']) <= from.to).sort((a, b) => Date.parse(b['@timestamp']) - Date.parse(a['@timestamp']));
  return { c: { id }, total: hits.length, events: hits.slice(0, PAGE) };
};

describe('mergeEvents', () => {
  it('puts the newest first, whichever cluster they are from', () => {
    const m = mergeEvents([ask('a', [ev('1', 0), ev('2', 20)]), ask('b', [ev('1', 10)])]);
    expect(m.rows.map((r) => r.c.id + r.e.event_id)).toEqual(['a1', 'b1', 'a2']);
    expect(m).toMatchObject({ total: 3, atLeast: false, next: null });
  });

  it('pages through everything once, also where many share one time', () => {
    const a = Array.from({ length: 130 }, (_, i) => ev(`a${i}`, i * 3));
    // 30 of the same moment, across the end of the first page
    const b = Array.from({ length: 90 }, (_, i) => ev(`b${i}`, i < 30 ? 100 : 100 + i));
    const seen: string[] = [];
    let from: Cursor | undefined;
    for (let page = 0; page < 10; page++) {
      const m = mergeEvents([ask('a', a, from), ask('b', b, from)], from);
      expect(m.total).toBe(220);
      expect(from?.before ?? 0).toBe(seen.length);
      seen.push(...m.rows.map((r) => r.e.event_id));
      if (!m.next) break;
      from = m.next;
    }
    expect(seen).toHaveLength(220);
    expect(new Set(seen).size).toBe(220);
  });

  it('says when a cluster has more than it counts, and shows nothing for nothing', () => {
    expect(mergeEvents([{ c: { id: 'a' }, total: 10_000, events: [ev('1', 0)] }]).atLeast).toBe(true);
    expect(mergeEvents([])).toEqual({ rows: [], total: 0, atLeast: false, next: null });
  });
});
