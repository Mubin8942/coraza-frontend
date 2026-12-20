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
// Series over the window as small multiples on one time axis: each panel has
// its own scale (never two on one plot), and one hover reads every series at
// that step. Arrow keys move the reading when the chart has focus.
import { clsx } from 'clsx';
import { type KeyboardEvent, type PointerEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMeasure } from 'react-use';

import type { ChartRange } from '@/config/firewall';

import classes from './Charts.module.css';
import { compact, full, niceMax, stepLabel, tickIndexes, tickLabel } from './scale';

export type Series = { key: string; label: string; color: string };
/** area: one series, its line and a wash under it. stack: columns, the first series at the bottom. */
export type Panel = { label: string; kind: 'area' | 'stack'; height: number; series: Series[] };

const LEFT = 40;
const RIGHT = 6;
const HEAD = 20;
const GAP = 18;
const AXIS = 22;
const SEGMENT_GAP = 2;

/** A column with a 4px rounded top and a square foot on the baseline. */
const column = (x: number, y: number, w: number, h: number, round: boolean) => {
  const r = round ? Math.min(4, w / 2, h) : 0;
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
};

// the last step of a window is still running: drawn faint, so a part-filled step does not read as a drop
const RUNNING = 0.4;

/** A line and the wash under it, the running step's segment faint. */
const Area = ({ xs, ys, base, color }: { xs: number[]; ys: number[]; base: number; color: string }) => {
  if (!xs.length) return null;
  const done = Math.max(1, xs.length - 1);
  const path = (from: number, to: number) => `M${xs.slice(from, to).map((x, i) => `${x},${ys[from + i]}`).join('L')}`;
  const line = path(0, done);
  return (
    <>
      <path d={`${line}L${xs[done - 1]},${base}L${xs[0]},${base}Z`} fill={color} fillOpacity={0.1} />
      <path d={line} fill="none" stroke={color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
      {xs.length > 1 && <path d={path(done - 1, xs.length)} fill="none" stroke={color} strokeOpacity={RUNNING} strokeWidth={2} strokeLinecap="round" />}
    </>
  );
};

type Props = {
  times: number[];
  /** one record per step: series key -> value */
  values: Record<string, number>[];
  step: number;
  range: ChartRange;
  panels: Panel[];
  /** what the chart shows, for screen readers */
  label: string;
  empty: string;
  fetching?: boolean;
};

export const TimeChart = ({ times, values, step, range, panels, label, empty, fetching }: Props) => {
  const { t } = useTranslation();
  const [ref, { width }] = useMeasure<HTMLDivElement>();
  const [at, setAt] = useState<number | null>(null);
  const n = times.length;
  const plotW = Math.max(0, width - LEFT - RIGHT);
  const bw = n ? plotW / n : 0;
  const xc = (i: number) => LEFT + bw * (i + 0.5);
  const colW = Math.max(2, Math.min(24, bw * 0.62));
  const val = (i: number, k: string) => values[i]?.[k] ?? 0;

  let top = 0;
  const layout = panels.map((p) => {
    const y = top + HEAD;
    top = y + p.height + GAP;
    const peak = Math.max(0, ...times.map((_, i) => (p.kind === 'area' ? val(i, p.series[0].key) : p.series.reduce((s, x) => s + val(i, x.key), 0))));
    return { p, y, max: niceMax(peak), peak };
  });
  const bottom = top - GAP;
  const height = bottom + AXIS;
  const allZero = layout.every((l) => l.peak === 0);
  const ticks = tickIndexes(times, range);

  const pick = (e: PointerEvent<SVGRectElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    setAt(Math.min(n - 1, Math.max(0, Math.floor((e.clientX - box.left) / (box.width / n)))));
  };
  const keys = (e: KeyboardEvent) => {
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
    e.preventDefault();
    setAt((i) => Math.min(n - 1, Math.max(0, (i ?? n) + (e.key === 'ArrowLeft' ? -1 : 1))));
  };
  const tipLeft = at === null ? 0 : xc(at) + bw / 2 + 10;
  const flip = at !== null && tipLeft + 190 > width;

  return (
    <div
      ref={ref}
      className={clsx(classes.time, fetching && classes.fetching)}
      tabIndex={n ? 0 : -1}
      role="group"
      aria-label={label}
      onKeyDown={keys}
      onBlur={() => setAt(null)}
    >
      {width > 0 && (
        <svg width={width} height={height} aria-hidden>
          {at !== null && <rect className={classes.band} x={LEFT + bw * at} y={HEAD - 4} width={bw} height={bottom - HEAD + 4} rx={3} />}
          {layout.map(({ p, y, max }) => {
            const ys = (v: number) => y + p.height - (v / max) * p.height;
            const base = y + p.height;
            return (
              <g key={p.label}>
                <text className={classes.panelLabel} x={LEFT} y={y - 8}>
                  {p.label}
                </text>
                {[max / 2, max].map((v) => (
                  <g key={v}>
                    <line className={classes.grid} x1={LEFT} x2={LEFT + plotW} y1={ys(v) + 0.5} y2={ys(v) + 0.5} />
                    <text className={classes.axis} x={LEFT - 8} y={ys(v) + 3.5} textAnchor="end">
                      {compact(v)}
                    </text>
                  </g>
                ))}
                <text className={classes.axis} x={LEFT - 8} y={base + 3.5} textAnchor="end">
                  0
                </text>
                {p.kind === 'area' ? (
                  <>
                    <Area xs={times.map((_, i) => xc(i))} ys={times.map((_, i) => ys(val(i, p.series[0].key)))} base={base} color={p.series[0].color} />
                    {at !== null && <circle cx={xc(at)} cy={ys(val(at, p.series[0].key))} r={4} fill={p.series[0].color} stroke="var(--c-paper)" strokeWidth={2} />}
                  </>
                ) : (
                  times.map((_, i) => {
                    let yb = base;
                    const drawn = p.series.filter((s) => val(i, s.key) > 0);
                    return drawn.map((s, j) => {
                      if (j > 0) yb -= SEGMENT_GAP;
                      const h = Math.max(2, (val(i, s.key) / max) * p.height);
                      yb -= h;
                      return <path key={s.key + i} d={column(xc(i) - colW / 2, yb, colW, h, j === drawn.length - 1)} fill={s.color} fillOpacity={i === n - 1 ? RUNNING : 1} />;
                    });
                  })
                )}
                <line className={classes.baseline} x1={LEFT} x2={LEFT + plotW} y1={base + 0.5} y2={base + 0.5} />
              </g>
            );
          })}
          {ticks.map((i) => (
            <text key={i} className={classes.axis} x={xc(i)} y={bottom + 16} textAnchor={xc(i) + 22 > width ? 'end' : 'middle'}>
              {tickLabel(times[i], range)}
            </text>
          ))}
          {allZero && (
            <text className={classes.emptyText} x={LEFT + plotW / 2} y={HEAD + (bottom - HEAD) / 2} textAnchor="middle">
              {empty}
            </text>
          )}
          {n > 0 && (
            <rect
              x={LEFT}
              y={0}
              width={plotW}
              height={bottom}
              fill="transparent"
              onPointerMove={pick}
              onPointerDown={pick}
              onPointerLeave={() => setAt(null)}
            />
          )}
        </svg>
      )}
      {at !== null && (
        <div className={classes.tip} style={flip ? { right: width - (xc(at) - bw / 2 - 10), top: 0 } : { left: tipLeft, top: 0 }}>
          <div className={classes.tipHead}>
            {stepLabel(times[at], step, range)}
            {at === n - 1 && ` · ${t('charts.soFar')}`}
          </div>
          {layout.map(({ p }, j) => (
            <div key={p.label}>
              {j > 0 && <div className={classes.tipDivider} />}
              {[...p.series].reverse().map((s) => (
                <div key={s.key} className={classes.tipRow}>
                  <span className={classes.tipKey} style={{ background: s.color }} />
                  <span className={classes.tipValue}>{full(val(at, s.key))}</span>
                  <span className={classes.tipLabel}>{s.label}</span>
                </div>
              ))}
            </div>
          ))}
        </div>
      )}
      <table className={classes.srOnly}>
        <caption>{label}</caption>
        <thead>
          <tr>
            <th>{t('charts.time')}</th>
            {panels.flatMap((p) => p.series).map((s) => (
              <th key={s.key}>{s.label}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {times.map((time, i) => (
            <tr key={time}>
              <td>{stepLabel(time, step, range)}</td>
              {panels.flatMap((p) => p.series).map((s) => (
                <td key={s.key}>{val(i, s.key)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
};
