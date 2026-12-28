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
// Numbers and times for the charts: axes, ticks, labels and changes.
import type { ChartRange } from '@/config/firewall';

/** The top of a count axis: a round number at or above max that halves into whole numbers. */
export const niceMax = (max: number) => {
  if (!(max > 0)) return 2;
  const p = 10 ** Math.floor(Math.log10(max));
  const m = [1, 2, 4, 6, 8, 10].find((x) => x * p >= max) ?? 10;
  return Math.max(2, m * p);
};

const compactFmt = new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 });
const fullFmt = new Intl.NumberFormat('en');
/** 950, 1.2K, 12K, 3.4M */
export const compact = (n: number) => compactFmt.format(n);
export const full = (n: number) => fullFmt.format(n);
/** A share as a percentage, with a decimal below 10 %. */
export const percent = (part: number, whole: number) => {
  if (!whole) return '0%';
  const p = (part / whole) * 100;
  if (p > 0 && p < 0.1) return '<0.1%';
  return `${p < 10 ? Math.round(p * 10) / 10 : Math.round(p)}%`;
};

export const HEAT_LEVELS = 5;
/**
 * A heatmap cell's shade: 0 for none, else 1 to 5 by the square root of its
 * share of the busiest cell, so one burst does not wash out every other step.
 */
export const heatLevel = (n: number, max: number) => (n <= 0 || max <= 0 ? 0 : Math.max(1, Math.ceil(Math.sqrt(n / max) * HEAT_LEVELS)));

/** How much cur changed against prev, as a fraction; null when there was nothing before. */
export const change = (cur: number, prev: number) => {
  if (prev === 0) return cur === 0 ? 0 : null;
  return (cur - prev) / prev;
};

const hm = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', hour12: false });
const day = new Intl.DateTimeFormat('en-GB', { weekday: 'short', day: 'numeric' });
const dayHm = new Intl.DateTimeFormat('en-GB', { weekday: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });

/** Is t a time the axis names: every quarter hour, every fourth hour, every midnight. */
const isTick = (t: number, range: ChartRange) => {
  const d = new Date(t);
  if (range === '1h') return d.getMinutes() % 15 === 0;
  if (range === '24h') return d.getMinutes() === 0 && d.getHours() % 4 === 0;
  return d.getHours() === 0 && d.getMinutes() === 0;
};

/**
 * The steps the time axis names, in the browser's time zone. A zone whose
 * offset is not whole hours has none of those times; every k-th step then.
 */
const MAX_TICKS = 8;
export const tickIndexes = (times: number[], range: ChartRange) => {
  const at = times.flatMap((t, i) => (isTick(t, range) ? [i] : []));
  // a long window (30 or 60 days) has too many midnights to name: every k-th
  if (at.length > MAX_TICKS) {
    const k = Math.ceil(at.length / MAX_TICKS);
    return at.filter((_, i) => i % k === 0);
  }
  if (at.length >= 2) return at;
  const k = Math.max(1, Math.ceil(times.length / 6));
  return times.flatMap((_, i) => (i % k === 0 ? [i] : []));
};

export const tickLabel = (t: number, range: ChartRange) => (range === '7d' ? day.format(t) : hm.format(t));

/** The time a step covers, for a tooltip: "14:00–15:00", "Mon 14, 06:00–12:00". */
export const stepLabel = (t: number, step: number, range: ChartRange) =>
  `${range === '7d' ? dayHm.format(t) : hm.format(t)}–${hm.format(t + step)}`;
