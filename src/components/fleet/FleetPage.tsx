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

import { RangePicker, StatTile } from '@/components/charts/parts';
import { compact, full, percent } from '@/components/charts/scale';
import cluster from '@/components/clusters/Clusters.module.css';
import { useClusterStatus } from '@/components/clusters/useClusters';
import { useClusterWhy } from '@/components/clusters/useClusterWhy';
import { type Part, useEveryCluster } from '@/components/clusters/useEveryCluster';
import { isCategory, postureOf, sumOf } from '@/components/dashboard/groups';
import PageHeader from '@/components/page/PageHeader';
import { aiAt, aiModeOf, type AiOverview, type AiStatus } from '@/config/ai';
import type { ClusterStatus } from '@/config/clusters';
import { type Bindings, type EventsOverview, fwAt, type FwStatus } from '@/config/firewall';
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
  const stopped = counted.reduce((n, p) => n + stoppedOf(p.data!), 0);
  const known = fw.map((p) => engines(p.data)).filter((e) => e !== null);
  const some = counted.length > 0;
  return (
    <>
      <div className={classes.bar}>
        <RangePicker value={range} onChange={setRange} />
      </div>
      <div className={classes.kpis}>
        <StatTile label={t('clusters.title')} value={ok === undefined ? '·' : `${ok} / ${events.length}`} sub={t('clusters.every.answering')} />
        <StatTile label={t('clusters.every.requests')} value={some ? compact(requests) : NONE} sub={t('clusters.every.counted', { n: counted.length, total: events.length })} />
        <StatTile label={t('clusters.every.blocked')} value={some ? full(stopped) : NONE} dot="var(--viz-blocked)" sub={some && t('overview.security.kpi.blockedSub', { pct: percent(stopped, requests) })} />
        <StatTile label={t('clusters.every.engines')} value={known.length ? `${known.reduce((n, e) => n + e.up, 0)} / ${known.reduce((n, e) => n + e.all, 0)}` : NONE} sub={t('clusters.every.enginesSub')} />
      </div>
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
