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
// The Dashboard's security section: what the firewall saw and did in the
// chosen period, from the gateway's events (counts only), and how well each
// route is protected, from the bindings.
import { Link } from '@tanstack/react-router';
import { clsx } from 'clsx';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

import { BarList, Columns, Delta, Legend, SegmentBar, Sparkline, StatTile } from '@/components/charts/parts';
import { change, compact, full, percent } from '@/components/charts/scale';
import { TimeChart } from '@/components/charts/TimeChart';
import { FwErrorBox, ModeBadge } from '@/components/firewall/parts';
import { useFwBindings, useFwOverview, useFwStatus } from '@/components/firewall/useFirewall';
import type { Bindings, ChartRange, EventsOverview, FwStatus } from '@/config/firewall';
import { useAccess } from '@/hooks/useAccess';
import IconShield from '~icons/tabler/shield-check';

import {
  countryName,
  isCategory,
  isReason,
  POSTURE_COLOR,
  POSTURE_KEYS,
  postureOf,
  ruleFamily,
  sumOf,
  THREAT_COLOR,
  THREAT_KEYS,
  threatsOf,
} from './groups';
import classes from './Overview.module.css';

const Card = ({ title, aside, children, className }: { title: string; aside?: ReactNode; children: ReactNode; className?: string }) => (
  <section className={clsx(classes.card, className)}>
    <header className={classes.cardHead}>
      <h2>{title}</h2>
      {aside}
    </header>
    {children}
  </section>
);
const Empty = ({ children }: { children: ReactNode }) => <p className={classes.empty}>{children}</p>;

const Kpis = ({ o, range }: { o: EventsOverview | undefined; range: ChartRange }) => {
  const { t } = useTranslation();
  const period = t(`charts.period.${range}`);
  if (!o) {
    return (
      <div className={classes.kpis} aria-busy>
        {(['requests', 'blocked', 'allowed', 'inspection', 'gaps'] as const).map((k) => (
          <StatTile key={k} label={t(`overview.security.kpi.${k}`)} value="·" />
        ))}
      </div>
    );
  }
  const total = sumOf(o.dispositions);
  const before = sumOf(o.previous);
  const now = threatsOf(o.dispositions);
  const prev = threatsOf(o.previous);
  const series = (pick: (d: EventsOverview['timeline'][number]['d']) => number) => o.timeline.map((x) => pick(x.d));
  const gaps = o.dispositions.uninspected ?? 0;
  const { p50, p95, n } = o.inspection;
  return (
    <div className={classes.kpis}>
      <StatTile
        label={t('overview.security.kpi.requests')}
        value={compact(total)}
        sub={<Delta value={change(total, before)} upIsGood={null} period={period} />}
        foot={<Sparkline values={series(sumOf)} />}
      />
      <StatTile
        label={t('overview.security.kpi.blocked')}
        dot={THREAT_COLOR.blocked}
        value={compact(now.blocked)}
        sub={t('overview.security.kpi.blockedSub', { pct: percent(now.blocked, total) })}
        foot={
          <>
            <Columns values={series((d) => threatsOf(d).blocked)} color={THREAT_COLOR.blocked} />
            <Delta value={change(now.blocked, prev.blocked)} upIsGood={false} period={period} />
          </>
        }
      />
      <StatTile
        label={t('overview.security.kpi.allowed')}
        dot={THREAT_COLOR.allowed}
        value={compact(now.allowed)}
        sub={now.allowed ? t('overview.security.kpi.allowedSub') : t('overview.security.kpi.allowedNone')}
        foot={
          <>
            <Columns values={series((d) => threatsOf(d).allowed)} color={THREAT_COLOR.allowed} />
            <Delta value={change(now.allowed, prev.allowed)} upIsGood={false} period={period} />
          </>
        }
      />
      <StatTile
        label={t('overview.security.kpi.inspection')}
        value={p95 === null ? '–' : p95.toFixed(p95 < 10 ? 1 : 0)}
        unit={p95 === null ? undefined : 'ms'}
        sub={p95 === null || p50 === null ? t('overview.security.kpi.inspectionNone') : t('overview.security.kpi.inspectionSub', { p50: p50.toFixed(1) })}
        foot={<span className={classes.footText}>{t(n === 1 ? 'overview.security.kpi.inspected_one' : 'overview.security.kpi.inspected_other', { n: full(n) })}</span>}
      />
      <StatTile
        label={t('overview.security.kpi.gaps')}
        dot={gaps ? 'var(--viz-blocked)' : 'var(--viz-blocking)'}
        value={compact(gaps)}
        sub={gaps ? t('overview.security.kpi.gapsBad') : t('overview.security.kpi.gapsOk')}
        foot={<Columns values={series((d) => d.uninspected ?? 0)} color="var(--viz-blocked)" />}
      />
    </div>
  );
};

const Traffic = ({ o, range, fetching }: { o: EventsOverview; range: ChartRange; fetching: boolean }) => {
  const { t } = useTranslation();
  const total = sumOf(o.dispositions);
  const threats = threatsOf(o.dispositions);
  const threatTotal = sumOf(threats);
  const threatSeries = THREAT_KEYS.map((k) => ({ key: k, label: t(`overview.security.threat.${k}`), color: THREAT_COLOR[k] }));
  return (
    <Card
      className={classes.wide}
      title={t('overview.security.timeline.title')}
      aside={<span className={classes.asideText}>{t('overview.security.timeline.aside', { n: full(threatTotal), pct: percent(threatTotal, total) })}</span>}
    >
      <TimeChart
        times={o.timeline.map((x) => x.t)}
        values={o.timeline.map((x) => ({ requests: sumOf(x.d), ...threatsOf(x.d) }))}
        step={o.window.step}
        range={range}
        label={t('overview.security.timeline.label')}
        empty={t('overview.security.timeline.empty')}
        fetching={fetching}
        panels={[
          {
            label: t('overview.security.timeline.requests'),
            kind: 'area',
            height: 84,
            series: [{ key: 'requests', label: t('overview.security.timeline.requests'), color: 'var(--viz-traffic)' }],
          },
          { label: t('overview.security.timeline.threats'), kind: 'stack', height: 124, series: threatSeries },
        ]}
      />
      <div className={classes.legendRow}>
        <Legend items={threatSeries.map((s) => ({ ...s, value: full(threats[s.key]), hint: t(`overview.security.threatHint.${s.key}`) }))} />
      </div>
    </Card>
  );
};

const Protection = ({ status, bindings, o }: { status: FwStatus | undefined; bindings: Bindings | undefined; o: EventsOverview | undefined }) => {
  const { t } = useTranslation();
  if (!bindings) {
    return (
      <Card title={t('overview.security.posture.title')} aside={<IconShield className={classes.cardIcon} aria-hidden />}>
        <Empty>·</Empty>
      </Card>
    );
  }
  const sw = status?.switch.mode;
  const posture = postureOf(bindings.routes, bindings.installed, sw);
  const total = sumOf(posture);
  const byId = new Map(bindings.routes.map((r) => [r.id, r]));
  const exposed = (o?.routes ?? []).filter((r) => (r.d.monitored ?? 0) > 0).slice(0, 4);
  const parts = POSTURE_KEYS.map((k) => ({ key: k, label: k === 'unknown' ? t('overview.security.posture.unknown') : t(`firewall.mode.${k}`), color: POSTURE_COLOR[k], value: posture[k] }));
  return (
    <Card title={t('overview.security.posture.title')} aside={<IconShield className={classes.cardIcon} aria-hidden />}>
      {total === 0 ? (
        <Empty>{t('overview.security.posture.none')}</Empty>
      ) : (
        <>
          <div className={classes.wafStat}>
            <span className={classes.wafPct}>{posture.blocking}</span>
            <span className={classes.wafText}>{t('overview.security.posture.figure', { total })}</span>
          </div>
          <div className={classes.postureBar}>
            <SegmentBar parts={parts} height={12} label={t('overview.security.posture.label')} />
          </div>
          <Legend items={parts.filter((p) => p.value > 0 || p.key !== 'unknown').map((p) => ({ ...p, value: p.value }))} />
          {sw && sw !== 'none' && <p className={classes.note}>{t('overview.security.posture.switched', { mode: t(`firewall.mode.${sw}`) })}</p>}
        </>
      )}
      {o && total > 0 && (
        <>
          <div className={classes.subhead}>{t('overview.security.posture.exposed')}</div>
          {exposed.length === 0 ? (
            <p className={classes.good}>{t('overview.security.posture.exposedNone')}</p>
          ) : (
            <ul className={classes.list}>
              {exposed.map((r) => {
                const b = byId.get(r.id);
                return (
                  <li key={r.id} className={classes.row}>
                    <span className={classes.rowName}>{b?.name || r.name || r.id}</span>
                    <span className={classes.when}>{t('overview.security.posture.letThrough', { n: full(r.d.monitored ?? 0) })}</span>
                    {b?.mode && bindings.installed && <ModeBadge mode={sw === 'monitor' || sw === 'off' ? sw : b.mode} />}
                  </li>
                );
              })}
            </ul>
          )}
        </>
      )}
      <p className={classes.note}>
        <Link to="/firewall/bindings">{t('overview.security.posture.manage')}</Link>
      </p>
    </Card>
  );
};

const Lists = ({ o, bindings }: { o: EventsOverview; bindings: Bindings | undefined }) => {
  const { t } = useTranslation();
  const byId = new Map((bindings?.routes ?? []).map((r) => [r.id, r]));
  return (
    <>
      <Card title={t('overview.security.categories.title')}>
        {o.categories.length === 0 ? (
          <Empty>{t('overview.security.categories.empty')}</Empty>
        ) : (
          <BarList
            color="var(--viz-traffic)"
            rows={o.categories.map((c) => ({ key: c.key, label: isCategory(c.key) ? t(`overview.security.category.${c.key}`) : c.key, value: c.n }))}
          />
        )}
      </Card>
      <Card title={t('overview.security.reasons.title')}>
        {o.reasons.length === 0 ? (
          <Empty>{t('overview.security.reasons.empty')}</Empty>
        ) : (
          <BarList rows={o.reasons.map((r) => ({ key: r.key, label: isReason(r.key) ? t(`overview.security.reason.${r.key}`) : r.key, value: r.n }))} />
        )}
      </Card>
      <Card title={t('overview.security.countries.title')}>
        {o.countries.length === 0 ? (
          <Empty>{t('overview.security.countries.empty')}</Empty>
        ) : (
          <BarList
            color="var(--viz-traffic)"
            rows={o.countries.map((c) => ({ key: c.key, label: countryName(c.key), sub: c.key, value: c.n, title: t('overview.security.countries.hint') }))}
          />
        )}
      </Card>
      <Card title={t('overview.security.routes.title')} className={classes.wide}>
        {o.routes.length === 0 ? (
          <Empty>{t('overview.security.routes.empty')}</Empty>
        ) : (
          <BarList
            rows={o.routes.map((r) => {
              const b = byId.get(r.id);
              const threats = threatsOf(r.d);
              return {
                key: r.id,
                label: b?.name || r.name || r.id,
                sub: [b?.project ?? t('overview.security.routes.noProject'), b?.uris[0]].filter(Boolean).join(' · '),
                value: r.n,
                parts: THREAT_KEYS.map((k) => ({ key: k, label: t(`overview.security.threat.${k}`), color: THREAT_COLOR[k], value: threats[k] })),
              };
            })}
          />
        )}
      </Card>
      <Card title={t('overview.security.rules.title')}>
        {o.rules.length === 0 ? (
          <Empty>{t('overview.security.rules.empty')}</Empty>
        ) : (
          <BarList
            color="var(--viz-traffic)"
            rows={o.rules.map((r) => {
              const family = ruleFamily(r.key);
              return { key: String(r.key), label: <span className={classes.mono}>{r.key}</span>, sub: family ? t(`overview.security.category.${family}`) : t('overview.security.rules.own'), value: r.n };
            })}
          />
        )}
      </Card>
    </>
  );
};

const NotConnected = () => {
  const { t } = useTranslation();
  const access = useAccess();
  return (
    <Card className={classes.wide} title={t('overview.security.off.title')}>
      <p className={classes.note}>{t('overview.security.off.text')}</p>
      {access.events && (
        <p className={classes.note}>
          <Link to="/firewall/events">{t('overview.security.off.link')}</Link>
        </p>
      )}
    </Card>
  );
};

export const SecuritySection = ({ range }: { range: ChartRange }) => {
  const { data: status } = useFwStatus();
  const { data: bindings } = useFwBindings();
  const events = !!status?.events;
  const { data: o, error, isFetching, isPlaceholderData } = useFwOverview(range, events);
  const fetching = isFetching && (isPlaceholderData || !o);
  return (
    <>
      {events && (error ? <FwErrorBox error={error} /> : <Kpis o={o} range={range} />)}
      <div className={classes.grid}>
        {status && !events && <NotConnected />}
        {o && <Traffic o={o} range={range} fetching={fetching} />}
        <Protection status={status} bindings={bindings} o={o} />
        {o && <Lists o={o} bindings={bindings} />}
      </div>
    </>
  );
};
