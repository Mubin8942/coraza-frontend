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
// Rows against time steps, each cell one hue from pale (few) to full (many),
// on one scale for the whole grid. Row totals carry the values in text.
import { clsx } from 'clsx';
import { type ReactNode, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';

import type { ChartRange } from '@/config/firewall';

import classes from './Charts.module.css';
import { full, HEAT_LEVELS, heatLevel, stepLabel, tickIndexes, tickLabel } from './scale';

const fill = (level: number, color: string) => (level === 0 ? 'var(--viz-empty)' : `color-mix(in oklab, ${color} ${10 + level * 18}%, var(--c-paper))`);

export type HeatRow = { key: string; label: string; cells: number[]; total: ReactNode; context?: number[] };

type Props = {
  rows: HeatRow[];
  times: number[];
  step: number;
  range: ChartRange;
  color?: string;
  /** what a cell counts, and what context[] counts, for the tooltip */
  unit: (n: number) => string;
  contextUnit?: (n: number) => string;
  fetching?: boolean;
};

export const HeatScale = ({ color = 'var(--viz-blocked)' }: { color?: string }) => {
  const { t } = useTranslation();
  return (
    <span className={classes.scale} aria-hidden>
      {t('charts.fewer')}
      {Array.from({ length: HEAT_LEVELS + 1 }, (_, l) => (
        <i key={l} style={{ background: fill(l, color) }} />
      ))}
      {t('charts.more')}
    </span>
  );
};

export const Heatmap = ({ rows, times, step, range, color = 'var(--viz-blocked)', unit, contextUnit, fetching }: Props) => {
  const { t } = useTranslation();
  const host = useRef<HTMLDivElement>(null);
  const [tip, setTip] = useState<{ r: number; c: number; x: number; y: number; flip: boolean } | null>(null);
  const max = Math.max(0, ...rows.flatMap((r) => r.cells));
  const ticks = new Set(tickIndexes(times, range));
  const template = `minmax(90px, 170px) repeat(${times.length}, minmax(0, 1fr)) auto`;
  return (
    <div ref={host} className={clsx(fetching && classes.fetching)} style={{ position: 'relative' }} onPointerLeave={() => setTip(null)}>
      <div className={classes.heat} style={{ gridTemplateColumns: template }}>
        {rows.map((row, r) => (
          <div key={row.key} style={{ display: 'contents' }}>
            <span className={classes.heatName} title={row.label}>
              {row.label}
            </span>
            {row.cells.map((n, c) => (
              <span
                key={c}
                className={classes.heatCell}
                style={{ background: fill(heatLevel(n, max), color) }}
                onPointerEnter={(e) => {
                  const box = e.currentTarget.getBoundingClientRect();
                  const at = host.current?.getBoundingClientRect();
                  if (!at) return;
                  const flip = box.right - at.left + 200 > at.width;
                  setTip({ r, c, x: flip ? at.right - box.left + 8 : box.right - at.left + 8, y: box.top - at.top, flip });
                }}
              />
            ))}
            <span className={classes.heatTotal}>{row.total}</span>
          </div>
        ))}
        <span />
        {times.map((time, i) => (
          <span key={time} className={classes.heatTick}>
            {ticks.has(i) && <span>{tickLabel(time, range)}</span>}
          </span>
        ))}
        <span />
      </div>
      {tip && (
        <div className={classes.tip} style={{ top: tip.y, ...(tip.flip ? { right: tip.x } : { left: tip.x }) }}>
          <div className={classes.tipHead}>
            {rows[tip.r].label} · {stepLabel(times[tip.c], step, range)}
            {tip.c === times.length - 1 && ` · ${t('charts.soFar')}`}
          </div>
          <div className={classes.tipRow}>
            <span className={classes.tipKey} style={{ background: color }} />
            <span className={classes.tipValue}>{full(rows[tip.r].cells[tip.c])}</span>
            <span className={classes.tipLabel}>{unit(rows[tip.r].cells[tip.c])}</span>
          </div>
          {rows[tip.r].context && contextUnit && (
            <div className={classes.tipRow}>
              <span className={classes.tipKey} style={{ background: 'var(--viz-traffic)' }} />
              <span className={classes.tipValue}>{full(rows[tip.r].context![tip.c])}</span>
              <span className={classes.tipLabel}>{contextUnit(rows[tip.r].context![tip.c])}</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
