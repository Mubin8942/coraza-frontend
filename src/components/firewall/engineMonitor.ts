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
// Figures and formats for the engine monitoring page.
import type { Counts, Disposition, EngineLive, EngineMonitor } from '@/config/firewall';

/** The cluster now: engines ready, inspections a second, in flight against capacity, CPU and memory. */
export const sumLive = (list: EngineLive[]) => {
  const up = list.filter((e) => e.reachable);
  const rates = up.map((e) => e.perSec).filter((x): x is number => typeof x === 'number');
  return {
    ready: list.filter((e) => e.ready).length,
    perSec: rates.length ? rates.reduce((a, b) => a + b, 0) : null,
    inflight: up.reduce((a, e) => a + (e.inflight ?? 0), 0),
    capacity: up.reduce((a, e) => a + (e.capacity?.concurrent ?? 0), 0),
    cpu: up.reduce((a, e) => a + (e.cpuCores ?? 0), 0),
    rss: up.reduce((a, e) => a + (e.rssBytes ?? 0), 0),
  };
};

type History = {
  total: number;
  failed: number;
  p50: number | null;
  p95: number | null;
  p99: number | null;
  firewallMs: number | null;
  dispositions: Counts;
  previous: Counts;
  timeline: Extract<EngineMonitor['events'], { timeline: unknown }>['timeline'];
};
export const EMPTY_HISTORY: History = { total: 0, failed: 0, p50: null, p95: null, p99: null, firewallMs: null, dispositions: {}, previous: {}, timeline: [] };

/** The window from the event store; an unreachable store reads as empty. */
export const historyOf = (m: EngineMonitor): History => {
  const ev = m.events;
  if (!ev || 'error' in ev) return EMPTY_HISTORY;
  const total = Object.values(ev.status).reduce((a, b) => a + b, 0);
  return { total, failed: total - (ev.status.ok ?? 0), p50: ev.p50, p95: ev.p95, p99: ev.p99, firewallMs: ev.firewallMs, dispositions: ev.dispositions, previous: ev.previous, timeline: ev.timeline };
};

/** The results, in the order the Overview shows them: what was served first, then what was stopped. */
export const RESULT_ORDER: Disposition[] = ['clean', 'flagged', 'staged', 'monitored', 'blocked', 'rejected', 'uninspected', 'bypassed'];
export const RESULT_COLOR: Record<Disposition, string> = {
  clean: 'rgb(47 179 107)',
  flagged: 'var(--viz-flagged)',
  staged: 'var(--viz-staging)',
  monitored: 'var(--viz-allowed)',
  blocked: 'var(--viz-blocked)',
  rejected: 'var(--c-red)',
  uninspected: 'var(--viz-unknown)',
  bypassed: 'var(--viz-off)',
};

/** Change against the period before: null when there is nothing to compare with. */
export const changeOf = (cur: number, prev: number) => (prev > 0 ? (cur - prev) / prev : null);

export const fmtMs = (v: number | null | undefined) => (v == null ? '–' : `${v < 10 ? v.toFixed(2) : v.toFixed(1)} ms`);
export const fmtRate = (v: number | null | undefined) => (v == null ? '–' : `${v < 10 ? v.toFixed(2) : v.toFixed(1)}/s`);

export const fmtBytes = (v: number | null | undefined) => {
  if (v == null) return '–';
  if (v >= 1 << 30) return `${(v / (1 << 30)).toFixed(2)} GiB`;
  if (v >= 1 << 20) return `${(v / (1 << 20)).toFixed(0)} MiB`;
  return `${Math.round(v / 1024)} KiB`;
};

/** 42s, 7m 3s, 5h 12m, 3d 4h */
export const fmtDuration = (sec: number | null | undefined) => {
  if (sec == null) return '–';
  const s = Math.max(0, Math.round(sec));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
};
