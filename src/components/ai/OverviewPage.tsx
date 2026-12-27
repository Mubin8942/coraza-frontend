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
// AI Shield's Overview: what it inspected, caught and let through late, over
// a period, and what it caught that Coraza did not.
import { clsx } from 'clsx';
import { type ReactNode, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { BarList, Legend, RangePicker, StatTile } from '@/components/charts/parts';
import { full, percent } from '@/components/charts/scale';
import { TimeChart } from '@/components/charts/TimeChart';
import board from '@/components/dashboard/Overview.module.css';
import PageHeader from '@/components/page/PageHeader';
import { CONFIDENCES, type Decision, DECISIONS } from '@/config/ai';
import type { ChartRange } from '@/config/firewall';

import ai from './AiShield.module.css';
import { AiBanner, AiErrorBox, AiModeBadge } from './parts';
import { useAiOverview, useAiStatus } from './useAiShield';

const DECISION_COLOR: Record<Decision, string> = {
  blocked: 'var(--viz-blocked)',
  would_block: 'var(--viz-allowed)',
  passed_late: 'var(--viz-flagged)',
  detected: 'var(--viz-unknown)',
};

const Card = ({ title, aside, children, className }: { title: string; aside?: ReactNode; children: ReactNode; className?: string }) => (
  <section className={clsx(board.card, className)}>
    <header className={board.cardHead}>
      <h2>{title}</h2>
      {aside}
    </header>
    {children}
  </section>
);

const ms = (v: number | null) => (v === null ? '-' : v.toFixed(2));

export const OverviewPage = () => {
  const { t } = useTranslation();
  const [range, setRange] = useState<ChartRange>('24h');
  const { data, error, isFetching } = useAiOverview(range);
  const status = useAiStatus().data;
  const mode = status?.settings?.enabled ? (status.settings.mode ?? 'monitor') : 'off';

  return (
    <>
      <PageHeader eyebrow={t('ai.navGroup')} title={t('ai.nav.overview')} desc={t('ai.overview.lede')} />
      <AiBanner />
      <div className={board.legendRow}>
        <span>
          {t('ai.overview.mode')} <AiModeBadge mode={mode} />
        </span>
        <RangePicker value={range} onChange={setRange} />
      </div>
      {error && <AiErrorBox error={error} />}
      {data && (
        <>
          <div className={board.kpis}>
            <StatTile label={t('ai.overview.kpi.inspected')} value={full(data.totals.inspected)} sub={t('ai.overview.kpi.inspectedSub', { blocking: full(data.totals.blocking), observed: full(data.totals.observed) })} />
            <StatTile label={t('ai.overview.kpi.blocked')} value={full(data.decisions.blocked ?? 0)} dot={DECISION_COLOR.blocked} />
            <StatTile label={t('ai.overview.kpi.wouldBlock')} value={full(data.decisions.would_block ?? 0)} dot={DECISION_COLOR.would_block} />
            <StatTile label={t('ai.overview.kpi.detected')} value={full(data.decisions.detected ?? 0)} sub={t('ai.overview.kpi.detectedSub')} />
            <StatTile
              label={t('ai.overview.kpi.late')}
              value={full(data.late.n)}
              dot={DECISION_COLOR.passed_late}
              sub={t('ai.overview.kpi.lateSub', { n: full(data.late.would.block ?? 0) })}
            />
            <StatTile label={t('ai.overview.kpi.agent')} value={ms(data.totals.agentP50)} unit="ms" sub={t('ai.overview.kpi.agentSub', { p95: ms(data.totals.agentP95) })} />
          </div>
          <div className={board.grid}>
            <Card title={t('ai.overview.timeline')} className={board.wide}>
              <TimeChart
                times={data.timeline.map((x) => x.t)}
                values={data.timeline.map((x) => ({ ...x.d }) as Record<string, number>)}
                step={data.window.step}
                range={range}
                fetching={isFetching}
                label={t('ai.overview.timeline')}
                empty={t('ai.overview.empty')}
                panels={[{ label: t('ai.overview.timeline'), kind: 'stack', height: 150, series: DECISIONS.map((k) => ({ key: k, label: t(`ai.decision.${k}`), color: DECISION_COLOR[k] })) }]}
              />
              <Legend items={DECISIONS.map((k) => ({ key: k, label: t(`ai.decision.${k}`), color: DECISION_COLOR[k], value: full(data.decisions[k] ?? 0) }))} />
            </Card>
            <Card title={t('ai.overview.coverage')} className={board.half}>
              <div className={ai.pair}>
                <StatTile label={t('ai.overview.aiOnly')} value={full(data.coverage.aiOnly)} sub={t('ai.overview.aiOnlySub', { pct: percent(data.coverage.aiOnly, data.coverage.caught) })} />
                <StatTile label={t('ai.overview.both')} value={full(data.coverage.both)} sub={t('ai.overview.bothSub')} />
              </div>
            </Card>
            <Card title={t('ai.overview.types')} className={board.half}>
              {data.types.length ? <BarList rows={data.types.map((r) => ({ key: r.key, label: r.key, value: r.n }))} /> : <p className={board.empty}>{t('ai.overview.none')}</p>}
            </Card>
            <Card title={t('ai.overview.confidence')} className={board.half}>
              <BarList color="var(--viz-flagged)" rows={CONFIDENCES.map((c) => ({ key: c, label: t(`ai.confidence.${c}`), value: data.confidence[c] ?? 0 }))} />
            </Card>
            <Card title={t('ai.overview.routes')} className={board.half}>
              {data.routes.length ? <BarList rows={data.routes.map((r) => ({ key: r.id, label: r.id, value: r.n }))} /> : <p className={board.empty}>{t('ai.overview.none')}</p>}
            </Card>
            <Card title={t('ai.overview.sources')} className={board.half}>
              {data.sources.length ? <BarList rows={data.sources.map((r) => ({ key: r.key, label: r.key, value: r.n }))} /> : <p className={board.empty}>{t('ai.overview.none')}</p>}
            </Card>
            <Card title={t('ai.overview.health')} className={board.half}>
              <div className={ai.pair}>
                <StatTile label={t('ai.overview.overloaded')} value={full(data.totals.overloaded)} />
                <StatTile label={t('ai.overview.unavailable')} value={full(data.totals.unavailable)} />
              </div>
            </Card>
          </div>
        </>
      )}
    </>
  );
};
