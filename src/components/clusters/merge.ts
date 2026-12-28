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
// The events of several clusters as one list, newest first. Each cluster is
// asked for its newest events up to a moment; the first page of all of them
// together is then right whatever each one holds. The next page is asked from
// the time of the last row on.
type Event = { event_id: string; '@timestamp': string };
export type Row<C, E> = { c: C; e: E };
/** Where a page starts: up to this time, without the rows of that very time already shown. */
export type Cursor = { to: number; shown: string[]; before: number };

export const PAGE = 50;
/** a cluster counts no further than this */
export const COUNTED = 10_000;

const at = (e: Event) => Date.parse(e['@timestamp']);
export const rowKey = (r: Row<{ id: string }, Event>) => `${r.c.id}/${r.e.event_id}`;

export const mergeEvents = <C extends { id: string }, E extends Event>(parts: { c: C; total: number; events: E[] }[], from?: Cursor) => {
  const all = parts.flatMap(({ c, events }) => events.map((e) => ({ c, e })));
  const fresh = from ? all.filter((r) => !from.shown.includes(rowKey(r))) : all;
  const rows = fresh.sort((a, b) => at(b.e) - at(a.e)).slice(0, PAGE);
  const before = from?.before ?? 0;
  const total = before + parts.reduce((n, p) => n + p.total, 0) - (all.length - fresh.length);
  const last = rows.at(-1);
  let next: Cursor | null = null;
  if (last && total > before + rows.length) {
    const to = at(last.e);
    const same = rows.filter((r) => at(r.e) === to).map(rowKey);
    next = { to, shown: from?.to === to ? [...from.shown, ...same] : same, before: before + rows.length };
  }
  return { rows, total, atLeast: parts.some((p) => p.total >= COUNTED), next };
};
