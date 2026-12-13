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
// The filters of the Events page and the query they become.
export const HOURS = { h1: 1, h24: 24, d7: 168, d30: 720 } as const;
export type Range = keyof typeof HOURS;
export const TEXT = ['incident', 'ip', 'route', 'rule', 'policy'] as const;
export type Filters = { range: Range; disposition: string[] } & Record<(typeof TEXT)[number], string>;
export const EMPTY: Filters = { range: 'h24', disposition: [], incident: '', ip: '', route: '', rule: '', policy: '' };

/** The start is fixed when Search is pressed, so paging does not shift under the reader. */
export const toQuery = (f: Filters, page: number, now: number) => {
  const q = new URLSearchParams({ from: new Date(now - HOURS[f.range] * 3600_000).toISOString(), to: new Date(now).toISOString(), page: String(page) });
  for (const d of f.disposition) q.append('disposition', d);
  for (const k of TEXT) if (f[k].trim()) q.set(k, k === 'incident' ? f[k].trim().toUpperCase() : f[k].trim());
  return q.toString();
};
