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
// Small charts: sparklines, part-to-whole bars, ranked bars, legends, stat
// tiles and the range picker the Dashboard and Projects pages share.
import { SegmentedControl } from '@mantine/core';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

import { CHART_RANGES, type ChartRange } from '@/config/firewall';
import { toChartRange } from '@/stores/chartRange';

import classes from './Charts.module.css';
import { full } from './scale';

const W = 100;
// the last value is the step still running: drawn faint, so a part-filled step does not read as a drop
const RUNNING = 0.4;

/** A trend without axes: a line and a wash under it, scaled to its own peak. */
export const Sparkline = ({ values, color = 'var(--viz-traffic)', height = 32 }: { values: number[]; color?: string; height?: number }) => {
  if (!values.length) return null;
  const max = Math.max(1, ...values);
  const x = (i: number) => (values.length > 1 ? (i / (values.length - 1)) * W : W / 2);
  const y = (v: number) => height - 1.5 - (v / max) * (height - 4);
  const done = Math.max(1, values.length - 1);
  const path = (from: number, to: number) => `M${values.slice(from, to).map((v, i) => `${x(from + i)},${y(v)}`).join('L')}`;
  const line = path(0, done);
  const stroke = { fill: 'none', stroke: color, strokeWidth: 1.75, strokeLinejoin: 'round', strokeLinecap: 'round', vectorEffect: 'non-scaling-stroke' } as const;
  return (
    <svg viewBox={`0 0 ${W} ${height}`} preserveAspectRatio="none" width="100%" height={height} aria-hidden style={{ display: 'block' }}>
      <path d={`${line}L${x(done - 1)},${height}L${x(0)},${height}Z`} fill={color} fillOpacity={0.12} />
      <path d={line} {...stroke} />
      {values.length > 1 && <path d={path(done - 1, values.length)} {...stroke} strokeOpacity={RUNNING} />}
    </svg>
  );
};

/** Counts per step as thin columns on a baseline, scaled to their own peak. */
export const Columns = ({ values, color, height = 18 }: { values: number[]; color: string; height?: number }) => {
  const max = Math.max(1, ...values);
  const slot = W / Math.max(1, values.length);
  return (
    <svg viewBox={`0 0 ${W} ${height}`} preserveAspectRatio="none" width="100%" height={height} aria-hidden style={{ display: 'block' }}>
      <line x1={0} x2={W} y1={height - 0.5} y2={height - 0.5} stroke="var(--viz-grid)" strokeWidth={1} vectorEffect="non-scaling-stroke" />
      {values.map((v, i) =>
        v > 0 ? <rect key={i} x={i * slot + slot * 0.18} width={slot * 0.64} y={height - Math.max(2, (v / max) * height)} height={Math.max(2, (v / max) * height)} fill={color} fillOpacity={i === values.length - 1 ? RUNNING : 1} rx={0.6} /> : null
      )}
    </svg>
  );
};

export type Part = { key: string; label: string; color: string; value: number };

/** Parts of a whole side by side, a 2px gap between them. */
export const SegmentBar = ({ parts, height = 10, label }: { parts: Part[]; height?: number; label: string }) => {
  const shown = parts.filter((p) => p.value > 0);
  if (!shown.length) return <div className={classes.segEmpty} style={{ height }} role="img" aria-label={label} />;
  return (
    <div className={classes.seg} style={{ height }} role="img" aria-label={label}>
      {shown.map((p) => (
        <span key={p.key} style={{ flexGrow: p.value, background: p.color }} title={`${p.label}: ${full(p.value)}`} />
      ))}
    </div>
  );
};

export const Legend = ({ items }: { items: (Omit<Part, 'value'> & { value?: ReactNode; hint?: string })[] }) => (
  <ul className={classes.legend}>
    {items.map((i) => (
      <li key={i.key} title={i.hint}>
        <span className={classes.swatch} style={{ background: i.color }} />
        <span>{i.label}</span>
        {i.value !== undefined && <span className={classes.legendValue}>{i.value}</span>}
      </li>
    ))}
  </ul>
);

export type BarRow = { key: string; label: ReactNode; sub?: ReactNode; value: number; parts?: Part[]; title?: string };

/** Ranked rows: name and value over a thin bar scaled to the largest. */
export const BarList = ({ rows, color = 'var(--viz-blocked)' }: { rows: BarRow[]; color?: string }) => {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <ul className={classes.bars}>
      {rows.map((r) => (
        <li key={r.key} title={r.title}>
          <div className={classes.barHead}>
            <span className={classes.barLabel}>{r.label}</span>
            {r.sub && <span className={classes.barSub}>{r.sub}</span>}
            <span className={classes.barValue}>{full(r.value)}</span>
          </div>
          <div className={classes.barTrack}>
            <div className={classes.barFill} style={{ width: `${(r.value / max) * 100}%` }}>
              {(r.parts ?? [{ key: 'all', label: '', color, value: 1 }])
                .filter((p) => p.value > 0)
                .map((p) => (
                  <span key={p.key} style={{ flexGrow: p.value, background: p.color }} title={p.label && `${p.label}: ${full(p.value)}`} />
                ))}
            </div>
          </div>
        </li>
      ))}
    </ul>
  );
};

type Tone = 'good' | 'bad' | 'neutral';
/** A change against the period before: up or down, coloured by whether that is good news. */
export const Delta = ({ value, upIsGood, period }: { value: number | null; upIsGood: boolean | null; period: string }) => {
  const { t } = useTranslation();
  if (value === null) return <span className={classes.delta}>{t('charts.delta.new', { period })}</span>;
  if (Math.abs(value) < 0.005) return <span className={classes.delta}>{t('charts.delta.same', { period })}</span>;
  const up = value > 0;
  const tone: Tone = upIsGood === null ? 'neutral' : up === upIsGood ? 'good' : 'bad';
  // past double, a multiple says more than a percentage
  const pct = value >= 1 ? `${(1 + value).toFixed(value >= 9 ? 0 : 1)}×` : `${Math.round(Math.abs(value) * 100)}%`;
  return (
    <span className={classes.delta} data-tone={tone}>
      {up ? '▲' : '▼'} {pct} <span style={{ fontWeight: 400 }}>{t('charts.delta.vs', { period })}</span>
    </span>
  );
};

/** A headline number: label, value, a line under it, and a trend or a change. */
export const StatTile = ({ label, value, unit, sub, dot, foot }: { label: string; value: ReactNode; unit?: string; sub?: ReactNode; dot?: string; foot?: ReactNode }) => (
  <section className={classes.stat}>
    <span className={classes.statLabel}>
      {dot && <span className={classes.dot} style={{ background: dot }} />}
      {label}
    </span>
    <span className={classes.statValue}>
      {value}
      {unit && <span className={classes.statUnit}>{unit}</span>}
    </span>
    <span className={classes.statSub}>{sub}</span>
    {foot && <div className={classes.statFoot}>{foot}</div>}
  </section>
);

export const RangePicker = ({ value, onChange }: { value: ChartRange; onChange: (r: ChartRange) => void }) => {
  const { t } = useTranslation();
  return (
    <SegmentedControl
      size="xs"
      radius="md"
      value={value}
      onChange={(v) => onChange(toChartRange(v))}
      data={CHART_RANGES.map((r) => ({ value: r, label: t(`charts.range.${r}`) }))}
      aria-label={t('charts.range.label')}
    />
  );
};
