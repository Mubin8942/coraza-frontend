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
// The firewall across every cluster of a Central console: one Overview, the
// same shape as AI Shield's — totals on top, then a line per cluster.
import { useTranslation } from 'react-i18next';

import { RangePicker, StatTile } from '@/components/charts/parts';
import { compact, full, percent } from '@/components/charts/scale';
import cluster from '@/components/clusters/Clusters.module.css';
import { useEveryCluster } from '@/components/clusters/useEveryCluster';
import { isCategory, sumOf } from '@/components/dashboard/groups';
import PageHeader from '@/components/page/PageHeader';
import table from '@/components/plugins/PluginManagement.module.css';
import { type EventsOverview, fwAt, type FwStatus } from '@/config/firewall';
import { useChartRange } from '@/stores/chartRange';

import classes from './Fleet.module.css';
import { ClusterLink, NotShown, WithClusters } from './parts';

const NONE = '–';
const blockedOf = (o: EventsOverview) => (o.dispositions.blocked ?? 0) + (o.dispositions.rejected ?? 0);
const monitoredOf = (o: EventsOverview) => o.dispositions.monitored ?? 0;
const engines = (s?: FwStatus) => (s?.engines.configured ? { up: s.engines.list.filter((e) => e.reachable && e.ready).length, all: s.engines.list.length } : null);

const Table = () => {
  const { t } = useTranslation();
  const [range, setRange] = useChartRange();
  const over = useEveryCluster<EventsOverview>(['overview', range], (id) => fwAt(id).overview(range));
  const fw = useEveryCluster<FwStatus>(['status'], (id) => fwAt(id).status());
  const counted = over.filter((p) => p.data);
  const requests = counted.reduce((n, p) => n + sumOf(p.data!.dispositions), 0);
  const blocked = counted.reduce((n, p) => n + blockedOf(p.data!), 0);
  const monitored = counted.reduce((n, p) => n + monitoredOf(p.data!), 0);
  const known = fw.map((p) => engines(p.data)).filter((e) => e !== null);
  const some = counted.length > 0;
  const top = (o: EventsOverview) =>
    o.categories
      .slice(0, 2)
      .map((x) => `${isCategory(x.key) ? t(`overview.security.category.${x.key}`) : x.key} ${full(x.n)}`)
      .join(' · ');
  return (
    <>
      <div className={classes.bar}>
        <RangePicker value={range} onChange={setRange} />
      </div>
      <div className={classes.kpis}>
        <StatTile label={t('clusters.every.requests')} value={some ? compact(requests) : NONE} sub={t('clusters.every.counted', { n: counted.length, total: over.length })} />
        <StatTile label={t('clusters.every.blocked')} value={some ? full(blocked) : NONE} dot="var(--viz-blocked)" sub={some && t('overview.security.kpi.blockedSub', { pct: percent(blocked, requests) })} />
        <StatTile label={t('clusters.every.monitored')} value={some ? full(monitored) : NONE} dot="var(--viz-flagged)" sub={t('clusters.every.monitoredSub')} />
        <StatTile label={t('clusters.every.engines')} value={known.length ? `${known.reduce((n, e) => n + e.up, 0)} / ${known.reduce((n, e) => n + e.all, 0)}` : NONE} sub={t('clusters.every.enginesSub')} />
      </div>
      <NotShown parts={over} />
      <div className={table.scroll}>
        <table className={table.table}>
          <thead>
            <tr>
              <th>{t('clusters.cluster')}</th>
              <th>{t('clusters.every.requests')}</th>
              <th>{t('clusters.every.blocked')}</th>
              <th>{t('clusters.every.monitored')}</th>
              <th>{t('clusters.every.topThreats')}</th>
              <th>{t('clusters.every.engines')}</th>
            </tr>
          </thead>
          <tbody>
            {over.map((p, i) => {
              const o = p.data;
              const e = engines(fw[i]?.data);
              return (
                <tr key={p.c.id}>
                  <td>
                    <ClusterLink c={p.c} page="/firewall" />
                    <div className={cluster.sub}>{p.c.environment}</div>
                  </td>
                  <td className={table.mono}>{o ? full(sumOf(o.dispositions)) : NONE}</td>
                  <td className={table.mono}>{o ? full(blockedOf(o)) : NONE}</td>
                  <td className={table.mono}>{o ? full(monitoredOf(o)) : NONE}</td>
                  <td>{o && o.categories.length ? top(o) : o ? t('clusters.every.noThreats') : NONE}</td>
                  <td className={table.mono}>{e ? `${e.up} / ${e.all}` : NONE}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </>
  );
};

export const AllFirewallOverviewPage = () => {
  const { t } = useTranslation();
  return (
    <>
      <PageHeader eyebrow={t('firewall.navGroup')} title={t('firewall.nav.overview')} desc={t('clusters.every.fwLede')} />
      <WithClusters>
        <Table />
      </WithClusters>
    </>
  );
};
