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
// The Dashboard of a Central console: every cluster side by side.
import { Button } from '@mantine/core';
import { useTranslation } from 'react-i18next';

import { BarList, Columns, Delta, Legend, RangePicker, Sparkline, StatTile } from '@/components/charts/parts';
import { change, compact, full, percent } from '@/components/charts/scale';
import { TimeChart } from '@/components/charts/TimeChart';
import cluster from '@/components/clusters/Clusters.module.css';
import { useClusterStatus } from '@/components/clusters/useClusters';
import { useClusterWhy } from '@/components/clusters/useClusterWhy';
import { type Part, useEveryCluster } from '@/components/clusters/useEveryCluster';
import { countryName, isCategory, isReason, postureOf, sumOf, THREAT_COLOR, THREAT_KEYS, threatsOf } from '@/components/dashboard/groups';
import PageHeader from '@/components/page/PageHeader';
import { aiAt, aiModeOf, type AiOverview, type AiStatus } from '@/config/ai';
import type { ClusterStatus } from '@/config/clusters';
import { type Bindings, type Counts, type EventsOverview, fwAt, type FwStatus, type Ranked } from '@/config/firewall';
import { daysLeft } from '@/config/tokens';
import { useChartRange } from '@/stores/chartRange';
import { timeAgo } from '@/utils/relativeTime';

import classes from './Fleet.module.css';
import { ClusterLink, WithClusters } from './parts';
import { useWhyNot } from './useWhyNot';

/** from here on, a token that runs out is pointed out */
const SOON_DAYS = 14;
const NONE = '–';
const stoppedOf = (o: EventsOverview) => (o.dispositions.blocked ?? 0) + (o.dispositions.rejected ?? 0);
const engines = (s?: FwStatus) => (s?.engines.configured ? { up: s.engines.list.filter((e) => e.reachable && e.ready).length, all: s.engines.list.length } : null);
/** add one cluster's counts into a running fleet total */
const addCounts = (a: Counts, b: Counts): Counts => {
  const out: Counts = { ...a };
  for (const k of Object.keys(b) as (keyof Counts)[]) out[k] = (out[k] ?? 0) + (b[k] ?? 0);
  return out;
};
/** merge each cluster's ranked list into one, summed by key, biggest first */
const mergeRanked = (lists: Ranked[][]): Ranked[] => {
  const m: Record<string, number> = {};
  for (const l of lists) for (const r of l) m[r.key] = (m[r.key] ?? 0) + r.n;
  return Object.entries(m)
    .map(([key, n]) => ({ key, n }))
    .sort((x, y) => y.n - x.n);
};

type CardProps = { events: Part<EventsOverview>; fw: Part<FwStatus>; routes: Part<Bindings>; ai: Part<AiStatus>; found: Part<AiOverview>; st?: ClusterStatus; again: () => void };
const ClusterCard = ({ events, fw, routes, ai, found, st, again }: CardProps) => {
  const { t } = useTranslation();
  const why = useClusterWhy();
  const whyNot = useWhyNot();
  const { c, data: o } = events;
  const away = st && !st.ok;
  const e = engines(fw.data);
  const live = routes.data?.routes.filter((r) => !r.disabled);
  const posture = live && fw.data && postureOf(live, fw.data.installed, fw.data.switch.mode);
  const mode = ai.data && aiModeOf(ai.data);
  const wouldBlock = found.data?.decisions.would_block ?? 0;
  const aiBlocked = found.data?.decisions.blocked ?? 0;
  const left = st?.ok && typeof st.tokenExpiresAt === 'string' ? daysLeft(st.tokenExpiresAt) : null;
  const top = o?.categories.slice(0, 2).map((x) => `${isCategory(x.key) ? t(`overview.security.category.${x.key}`) : x.key} ${full(x.n)}`);
  const figures = [
    ['requests', o && compact(sumOf(o.dispositions))],
    ['blocked', o && full(stoppedOf(o))],
    ['engines', e && `${e.up}/${e.all}`],
    ['routes', live && full(live.length)],
  ] as const;
  // the cluster answers, but not everything: without a gateway, that comes first
  const partly = !away && [fw, events].find((p) => p.error);
  return (
    <article className={classes.card} aria-label={c.name}>
      <div className={classes.top}>
        <h2 className={classes.name}>
          <span className={cluster.state} data-tone={st ? (st.ok ? 'ok' : 'bad') : undefined}>
            {c.name}
          </span>
        </h2>
        <span className={classes.quiet}>
          {away
            ? t('admin.connections.state.failed')
            : left !== null && left <= SOON_DAYS
              ? t('clusters.every.tokenSoon', { n: left })
              : st && t('ai.engine.ms', { n: st.ms })}
        </span>
      </div>
      <span className={classes.quiet}>{st?.environment ?? c.environment}</span>
      <dl className={classes.figures}>
        {figures.map(([k, v]) => (
          <div key={k}>
            <dt>{t(`clusters.every.${k}`)}</dt>
            <dd>{away || !v ? NONE : v}</dd>
          </div>
        ))}
      </dl>
      {away ? (
        <span className={classes.quiet} data-tone="bad">
          {why(st)} {c.seenAt && t('clusters.lastSeen', { when: timeAgo(Date.parse(c.seenAt) / 1000) })}
        </span>
      ) : (
        <>
          {partly && (
            <span className={classes.quiet} data-tone="bad">
              {whyNot(partly.error)}
            </span>
          )}
          {!!top?.length && (
            <span className={classes.quiet}>
              {t('clusters.every.top')}: {top.join(' · ')}
            </span>
          )}
          {!!posture && posture.monitor > 0 && <span className={classes.quiet}>{t('clusters.every.monitorOnly', { n: posture.monitor })}</span>}
          {mode !== undefined && (
            <span className={classes.quiet}>
              {t('ai.navGroup')}: {mode ? t(`ai.mode.${mode}`) : t('clusters.every.notInstalled')}
              {mode === 'monitor' && found.data && ` · ${t('ai.overview.kpi.wouldBlock')} ${full(wouldBlock)}`}
              {mode === 'blocking' && found.data && ` · ${t('ai.overview.kpi.blocked')} ${full(aiBlocked)}`}
            </span>
          )}
        </>
      )}
      <div className={classes.foot}>
        <ClusterLink c={c}>{t('clusters.every.open')}</ClusterLink>
        {(away || partly) && (
          <Button size="compact-sm" variant="default" onClick={again} loading={events.fetching || fw.fetching} aria-label={`${t('error.retry')}: ${c.name}`}>
            {t('error.retry')}
          </Button>
        )}
      </div>
    </article>
  );
};

const Cards = () => {
  const { t } = useTranslation();
  const [range, setRange] = useChartRange();
  const status = useClusterStatus();
  const events = useEveryCluster(['overview', range], (id) => fwAt(id).overview(range));
  const fw = useEveryCluster(['status'], (id) => fwAt(id).status());
  const routes = useEveryCluster(['bindings'], (id) => fwAt(id).bindings());
  const ai = useEveryCluster(['ai-status'], (id) => aiAt(id).status());
  const found = useEveryCluster(['ai-overview', range], (id) => aiAt(id).overview(range));
  const live = status.data?.status;
  const ok = live && events.filter((p) => live[p.c.id]?.ok).length;
  const counted = events.filter((p) => p.data);
  const requests = counted.reduce((n, p) => n + sumOf(p.data!.dispositions), 0);
  const known = fw.map((p) => engines(p.data)).filter((e) => e !== null);
  const some = counted.length > 0;
  const period = t(`charts.period.${range}`);
  // everything the fleet saw, summed across the clusters that answered
  const disp = counted.reduce<Counts>((a, p) => addCounts(a, p.data!.dispositions), {});
  const prev = counted.reduce<Counts>((a, p) => addCounts(a, p.data!.previous), {});
  const before = sumOf(prev);
  const now = threatsOf(disp);
  const monitored = disp.monitored ?? 0;
  // AI Shield across the fleet, and the attack types / sources seen everywhere
  const aiCounted = found.filter((p) => p.data);
  const aiWould = aiCounted.reduce((n, p) => n + (p.data!.decisions.would_block ?? 0) + (p.data!.decisions.blocked ?? 0), 0);
  const topCats = mergeRanked(counted.map((p) => p.data!.categories)).slice(0, 6);
  const topCountries = mergeRanked(counted.map((p) => p.data!.countries)).slice(0, 6);
  const topReasons = mergeRanked(counted.map((p) => p.data!.reasons)).slice(0, 6);
  // one shared timeline: the clusters share the range, so align their last buckets
  const tls = counted.map((p) => p.data!.timeline);
  const len = tls.length ? Math.min(...tls.map((x) => x.length)) : 0;
  const step = counted[0]?.data!.window.step ?? 0;
  const tail = <T,>(a: T[]) => a.slice(a.length - len);
  const times = len ? tail(tls[0]).map((x) => x.t) : [];
  const series = Array.from({ length: len }, (_, i) => {
    const th = { blocked: 0, allowed: 0, flagged: 0 };
    let requestsAt = 0;
    for (const tl of tls) {
      const d = tail(tl)[i]?.d;
      if (!d) continue;
      requestsAt += sumOf(d);
      const x = threatsOf(d);
      th.blocked += x.blocked;
      th.allowed += x.allowed;
      th.flagged += x.flagged;
    }
    return { requests: requestsAt, ...th };
  });
  const threatSeries = THREAT_KEYS.map((k) => ({ key: k, label: t(`overview.security.threat.${k}`), color: THREAT_COLOR[k] }));
  const fetching = events.some((p) => p.fetching);
  return (
    <>
      <div className={classes.bar}>
        <RangePicker value={range} onChange={setRange} />
      </div>
      <div className={classes.kpis}>
        <StatTile label={t('clusters.title')} value={ok === undefined ? '·' : `${ok} / ${events.length}`} sub={t('clusters.every.answering')} />
        <StatTile
          label={t('clusters.every.requests')}
          value={some ? compact(requests) : NONE}
          sub={some ? <Delta value={change(requests, before)} upIsGood={null} period={period} /> : t('clusters.every.counted', { n: counted.length, total: events.length })}
          foot={some && <Sparkline values={series.map((x) => x.requests)} />}
        />
        <StatTile
          label={t('clusters.every.blocked')}
          value={some ? full(now.blocked) : NONE}
          dot="var(--viz-blocked)"
          sub={some && t('overview.security.kpi.blockedSub', { pct: percent(now.blocked, requests) })}
          foot={some && <Columns values={series.map((x) => x.blocked)} color="var(--viz-blocked)" />}
        />
        <StatTile label={t('clusters.every.monitored')} value={some ? full(monitored) : NONE} dot="var(--viz-flagged)" sub={t('clusters.every.monitoredSub')} />
        <StatTile label={t('ai.navGroup')} value={aiCounted.length ? full(aiWould) : NONE} dot="var(--viz-allowed)" sub={t('ai.overview.kpi.wouldBlock')} />
        <StatTile label={t('clusters.every.engines')} value={known.length ? `${known.reduce((n, e) => n + e.up, 0)} / ${known.reduce((n, e) => n + e.all, 0)}` : NONE} sub={t('clusters.every.enginesSub')} />
      </div>
      {some && (
        <section className={classes.panel}>
          <h2 className={classes.panelHead}>{t('clusters.every.traffic')}</h2>
          <TimeChart
            times={times}
            values={series}
            step={step}
            range={range}
            label={t('overview.security.timeline.label')}
            empty={t('overview.security.timeline.empty')}
            fetching={fetching}
            panels={[
              { label: t('overview.security.timeline.requests'), kind: 'area', height: 84, series: [{ key: 'requests', label: t('overview.security.timeline.requests'), color: 'var(--viz-traffic)' }] },
              { label: t('overview.security.timeline.threats'), kind: 'stack', height: 120, series: threatSeries },
            ]}
          />
          <div className={classes.legendRow}>
            <Legend items={threatSeries.map((s) => ({ ...s, value: full(now[s.key]) }))} />
          </div>
        </section>
      )}
      {some && (
        <div className={classes.insights}>
          <section className={classes.panel}>
            <h2 className={classes.panelHead}>{t('clusters.every.topThreats')}</h2>
            {topCats.length ? (
              <BarList rows={topCats.map((x) => ({ key: x.key, label: isCategory(x.key) ? t(`overview.security.category.${x.key}`) : x.key, value: x.n }))} />
            ) : (
              <p className={classes.quiet}>{t('clusters.every.noThreats')}</p>
            )}
          </section>
          <section className={classes.panel}>
            <h2 className={classes.panelHead}>{t('clusters.every.topReasons')}</h2>
            {topReasons.length ? (
              <BarList rows={topReasons.map((x) => ({ key: x.key, label: isReason(x.key) ? t(`overview.security.reason.${x.key}`) : x.key, value: x.n }))} color="var(--viz-flagged)" />
            ) : (
              <p className={classes.quiet}>{t('clusters.every.noThreats')}</p>
            )}
          </section>
          <section className={classes.panel}>
            <h2 className={classes.panelHead}>{t('clusters.every.topCountries')}</h2>
            {topCountries.length ? (
              <BarList rows={topCountries.map((x) => ({ key: x.key, label: countryName(x.key), value: x.n }))} color="var(--viz-traffic)" />
            ) : (
              <p className={classes.quiet}>{t('clusters.every.noThreats')}</p>
            )}
          </section>
        </div>
      )}
      <div className={classes.cards}>
        {events.map((p, i) => (
          <ClusterCard
            key={p.c.id}
            events={p}
            fw={fw[i]}
            routes={routes[i]}
            ai={ai[i]}
            found={found[i]}
            st={live?.[p.c.id]}
            again={() => {
              void status.refetch();
              for (const q of [events, fw, routes, ai, found]) q[i].retry();
            }}
          />
        ))}
      </div>
    </>
  );
};

export const FleetPage = () => {
  const { t } = useTranslation();
  return (
    <>
      <PageHeader eyebrow={t('auth.mode.central')} title={t('clusters.every.title')} desc={t('clusters.every.lede')} />
      <WithClusters>
        <Cards />
      </WithClusters>
    </>
  );
};
