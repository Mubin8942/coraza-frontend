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
// Firewall > Overview: the inspection engines, watched. Live figures come
// from each engine's metrics every 10 s; inspections and their time over the
// window come from the event store.
import { SegmentedControl } from '@mantine/core';
import { type ReactNode, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Columns, Delta, StatTile } from '@/components/charts/parts';
import { full, percent } from '@/components/charts/scale';
import { TimeChart } from '@/components/charts/TimeChart';
import PageHeader from '@/components/page/PageHeader';
import { axisRange, type EngineLive, type EngineMonitor as Monitor, MONITOR_RANGES, type MonitorRange } from '@/config/firewall';

import { changeOf, EMPTY_HISTORY, fmtBytes, fmtDuration, fmtMs, fmtRate, historyOf, RESULT_COLOR, RESULT_ORDER, sumLive } from './engineMonitor';
import classes from './EngineMonitor.module.css';
import { DispositionBadge, FwErrorBox } from './parts';
import { useEngineMonitor } from './useFirewall';

// the green of a healthy engine (the palette's --viz-allowed is the brand's amber)
const OK_COLOR = 'rgb(47 179 107)';

const Meter = ({ label, value, max, text, tone }: { label: string; value: number; max: number | null; text: ReactNode; tone?: 'ok' | 'warn' | 'bad' }) => {
  const pct = max && max > 0 ? Math.min(100, (value / max) * 100) : null;
  return (
    <div className={classes.meter}>
      <div className={classes.meterHead}>
        <span>{label}</span>
        <span className={classes.meterValue}>{text}</span>
      </div>
      {pct !== null && (
        <div className={classes.meterTrack} role="meter" aria-label={label} aria-valuenow={value} aria-valuemin={0} aria-valuemax={max ?? undefined}>
          <div className={classes.meterFill} data-tone={tone ?? (pct >= 90 ? 'bad' : pct >= 70 ? 'warn' : 'ok')} style={{ width: `${pct}%` }} />
        </div>
      )}
    </div>
  );
};

const Row = ({ label, children, tone }: { label: string; children: ReactNode; tone?: 'bad' | 'warn' }) => (
  <div className={classes.row}>
    <dt>{label}</dt>
    <dd data-tone={tone}>{children}</dd>
  </div>
);

type EngineKey = 'inflight' | 'cpu' | 'memory' | 'rate' | 'failedRate' | 'queue' | 'total' | 'policies' | 'sync' | 'firewall' | 'crs' | 'geo' | 'runtime' | 'noMetrics';

const EngineCard = ({ e }: { e: EngineLive }) => {
  const { t } = useTranslation();
  const state = !e.reachable ? 'unreachable' : e.ready ? 'ready' : 'notReady';
  const k = (key: EngineKey) => t(`firewall.monitor.engine.${key}`);
  return (
    <section className={classes.engine} data-state={state}>
      <header className={classes.engineHead}>
        <span className={classes.engineDot} data-state={state} />
        <span className={classes.engineName}>{e.address}</span>
        <span className={classes.badge} data-tone={state === 'ready' ? 'ok' : 'bad'}>
          {t(`firewall.overview.engine.${state}`)}
        </span>
      </header>
      {!e.reachable ? (
        <p className={classes.engineError}>{t('firewall.monitor.engine.noAnswer', { why: e.error || '' })}</p>
      ) : (
        <>
          <div className={classes.engineSub}>
            {t('firewall.monitor.engine.sub', { time: fmtDuration(e.uptimeSec), coraza: e.coraza ?? '', version: e.version ?? '' })}
          </div>
          <div className={classes.meters}>
            <Meter label={k('inflight')} value={e.inflight ?? 0} max={e.capacity?.concurrent ?? null} text={`${e.inflight ?? 0} / ${e.capacity?.concurrent ?? '–'}`} />
            <Meter label={k('cpu')} value={e.cpuCores ?? 0} max={null} text={e.cpuCores == null ? '–' : t('firewall.monitor.engine.cores', { n: e.cpuCores.toFixed(2) })} />
            <Meter label={k('memory')} value={e.rssBytes ?? 0} max={null} text={fmtBytes(e.rssBytes)} />
          </div>
          <dl className={classes.rows}>
            <Row label={k('rate')}>{fmtRate(e.perSec)}</Row>
            <Row label={k('failedRate')} tone={(e.failedPerSec ?? 0) > 0 ? 'bad' : undefined}>
              {fmtRate(e.failedPerSec)}
            </Row>
            <Row label={k('queue')}>{fmtMs(e.queueWaitMs)}</Row>
            <Row label={k('total')}>
              {full(e.inspections ?? 0)} · {t('firewall.monitor.engine.failedTotal', { n: full(e.failed ?? 0) })}
            </Row>
            <Row label={k('policies')} tone={(e.rejected ?? 0) > 0 ? 'bad' : undefined}>
              {t('firewall.monitor.engine.policiesValue', { n: e.policies ?? 0, rejected: e.rejected ?? 0 })}
            </Row>
            <Row label={k('sync')} tone={(e.syncAgeSec ?? 0) > 120 ? 'warn' : undefined}>
              {e.syncAgeSec == null ? '–' : t('firewall.monitor.engine.ago', { time: fmtDuration(e.syncAgeSec) })}
            </Row>
            <Row label={k('firewall')} tone={e.firewallApplied === false ? 'bad' : undefined}>
              {t(e.firewallApplied === false ? 'firewall.monitor.engine.notApplied' : 'firewall.monitor.engine.applied')}
            </Row>
            <Row label={k('crs')}>{e.crs?.join(', ') || '–'}</Row>
            <Row label={k('geo')}>{t(e.geoip ? 'firewall.overview.engine.yes' : 'firewall.overview.engine.no')}</Row>
            <Row label={k('runtime')}>
              {t('firewall.monitor.engine.runtimeValue', { goroutines: e.goroutines ?? '–', heap: fmtBytes(e.heapBytes), conns: e.connections ?? 0 })}
            </Row>
          </dl>
          {!e.metrics && <p className={classes.engineError}>{k('noMetrics')}</p>}
        </>
      )}
    </section>
  );
};

/** What the firewall did with the requests of the window, against the window before. */
const Results = ({ hist, range, step, fetching, noEvents }: { hist: ReturnType<typeof historyOf>; range: MonitorRange; step: number; fetching: boolean; noEvents: boolean }) => {
  const { t } = useTranslation();
  const total = RESULT_ORDER.reduce((n, k) => n + (hist.dispositions[k] ?? 0), 0);
  const period = t(`firewall.monitor.range.prev.${range}`);
  const stopped = (hist.dispositions.blocked ?? 0) + (hist.dispositions.rejected ?? 0);
  return (
    <section className={classes.card}>
      <div className={classes.cardTop}>
        <h2 className={classes.cardHead}>{t('firewall.monitor.results.title', { range: t(`firewall.monitor.range.${range}`) })}</h2>
        <span className={classes.muted}>{t('firewall.monitor.results.summary', { total: full(total), stopped: full(stopped), pct: percent(stopped, total) })}</span>
      </div>
      {noEvents ? (
        <p className={classes.muted}>{t('firewall.monitor.chart.noEvents')}</p>
      ) : (
        <>
          <div className={classes.results}>
            {RESULT_ORDER.map((k) => {
              const n = hist.dispositions[k] ?? 0;
              // more served is good, more stopped or skipped is worth a look
              const upIsGood = k === 'clean' ? true : k === 'staged' || k === 'flagged' ? null : false;
              return (
                <div key={k} className={classes.result} style={{ borderTopColor: RESULT_COLOR[k] }}>
                  <DispositionBadge value={k} />
                  <span className={classes.resultValue}>{full(n)}</span>
                  <span className={classes.resultSub}>{t('firewall.monitor.results.share', { pct: percent(n, total) })}</span>
                  <Delta value={changeOf(n, hist.previous[k] ?? 0)} upIsGood={upIsGood} period={period} />
                  <Columns values={hist.timeline.map((x) => x.d[k] ?? 0)} color={RESULT_COLOR[k]} height={22} />
                </div>
              );
            })}
          </div>
          <TimeChart
            times={hist.timeline.map((x) => x.t)}
            values={hist.timeline.map((x) => ({ ...x.d }) as Record<string, number>)}
            step={step}
            range={axisRange(range)}
            fetching={fetching}
            label={t('firewall.monitor.results.chart')}
            empty={t('firewall.monitor.chart.empty')}
            panels={[{ label: t('firewall.monitor.results.chart'), kind: 'stack', height: 150, series: RESULT_ORDER.map((k) => ({ key: k, label: t(`firewall.disposition.${k}`), color: RESULT_COLOR[k] })) }]}
          />
        </>
      )}
    </section>
  );
};

export const EngineMonitor = () => {
  const { t } = useTranslation();
  // its own range: half an hour to sixty days, a day to start with
  const [range, setRange] = useState<MonitorRange>('24h');
  const { data, error, isFetching, dataUpdatedAt } = useEngineMonitor(range);
  const list = data?.engines.list ?? [];
  const live = sumLive(list);
  const hist = data ? historyOf(data as Monitor) : EMPTY_HISTORY;
  const failedPct = hist.total ? (hist.failed / hist.total) * 100 : 0;
  return (
    <>
      <PageHeader eyebrow={t('firewall.navGroup')} title={t('firewall.monitor.title')} desc={t('firewall.monitor.lede')} />
      <div className={classes.bar}>
        <SegmentedControl
          size="xs"
          radius="md"
          value={range}
          onChange={(v) => setRange((MONITOR_RANGES as readonly string[]).includes(v) ? (v as MonitorRange) : '24h')}
          data={MONITOR_RANGES.map((r) => ({ value: r, label: t(`firewall.monitor.range.${r}`) }))}
          aria-label={t('firewall.monitor.range.label')}
        />
        {dataUpdatedAt > 0 && (
          <span className={classes.updated}>
            <span className={classes.liveDot} />
            {t('firewall.monitor.updated', { time: new Date(dataUpdatedAt).toLocaleTimeString() })}
          </span>
        )}
      </div>
      {error && <FwErrorBox error={error} fallback={t('firewall.errors.load')} />}
      {data && (
        <div className={classes.stack}>
          <div className={classes.tiles}>
            <StatTile
              label={t('firewall.monitor.kpi.engines')}
              value={`${live.ready} / ${list.length}`}
              sub={live.ready === list.length && list.length ? t('firewall.monitor.kpi.allReady') : t('firewall.monitor.kpi.someDown', { n: list.length - live.ready })}
              dot={live.ready === list.length && list.length ? OK_COLOR : 'var(--viz-blocked)'}
            />
            <StatTile label={t('firewall.monitor.kpi.rate')} value={live.perSec == null ? '–' : live.perSec.toFixed(1)} unit="/s" sub={t('firewall.monitor.kpi.now')} />
            <StatTile label={t('firewall.monitor.kpi.p95')} value={hist.p95 == null ? '–' : hist.p95.toFixed(1)} unit="ms" sub={t('firewall.monitor.kpi.p50p99', { p50: fmtMs(hist.p50), p99: fmtMs(hist.p99) })} />
            <StatTile label={t('firewall.monitor.kpi.added')} value={hist.firewallMs == null ? '–' : hist.firewallMs.toFixed(1)} unit="ms" sub={t('firewall.monitor.kpi.addedSub')} />
            <StatTile
              label={t('firewall.monitor.kpi.failed')}
              value={full(hist.failed)}
              sub={t('firewall.monitor.kpi.failedSub', { pct: failedPct.toFixed(failedPct < 1 ? 2 : 1), total: full(hist.total) })}
              dot={hist.failed ? 'var(--viz-blocked)' : undefined}
            />
            <StatTile label={t('firewall.monitor.kpi.inflight')} value={`${live.inflight} / ${live.capacity || '–'}`} sub={t('firewall.monitor.kpi.inflightSub', { cpu: live.cpu.toFixed(2), mem: fmtBytes(live.rss) })} />
          </div>

          <Results hist={hist} range={range} step={data.window.step} fetching={isFetching} noEvents={!data.events || 'error' in data.events} />

          <section className={classes.card}>
            <h2 className={classes.cardHead}>{t('firewall.monitor.chart.title')}</h2>
            {'error' in (data.events ?? {}) || !data.events ? (
              <p className={classes.muted}>{t('firewall.monitor.chart.noEvents')}</p>
            ) : (
              <TimeChart
                times={hist.timeline.map((x) => x.t)}
                values={hist.timeline.map((x) => ({ ok: x.ok, failed: x.failed, p95: x.p95 ?? 0, p50: x.p50 ?? 0, firewall: x.firewall ?? 0 }))}
                step={data.window.step}
                range={axisRange(range)}
                fetching={isFetching}
                label={t('firewall.monitor.chart.title')}
                empty={t('firewall.monitor.chart.empty')}
                panels={[
                  {
                    label: t('firewall.monitor.chart.inspections'),
                    kind: 'stack',
                    height: 96,
                    series: [
                      { key: 'ok', label: t('firewall.monitor.chart.ok'), color: 'var(--viz-traffic)' },
                      { key: 'failed', label: t('firewall.monitor.chart.failed'), color: 'var(--viz-blocked)' },
                    ],
                  },
                  { label: t('firewall.monitor.chart.p95'), kind: 'area', height: 72, series: [{ key: 'p95', label: t('firewall.monitor.chart.p95'), color: 'var(--viz-monitor)' }] },
                  { label: t('firewall.monitor.chart.p50'), kind: 'area', height: 72, series: [{ key: 'p50', label: t('firewall.monitor.chart.p50'), color: 'var(--viz-allowed)' }] },
                  { label: t('firewall.monitor.chart.firewall'), kind: 'area', height: 72, series: [{ key: 'firewall', label: t('firewall.monitor.chart.firewall'), color: 'var(--viz-staging)' }] },
                ]}
              />
            )}
          </section>

          <section>
            <h2 className={classes.sectionHead}>{t('firewall.monitor.engines', { n: list.length })}</h2>
            {!data.engines.configured && <p className={classes.muted}>{t('firewall.overview.enginesOff')}</p>}
            {data.engines.error && (
              <p className={classes.engineError}>
                {t('firewall.overview.noEngines')} {data.engines.error}
              </p>
            )}
            <div className={classes.engines}>
              {list.map((e) => (
                <EngineCard key={e.address} e={e} />
              ))}
            </div>
          </section>
        </div>
      )}
    </>
  );
};
