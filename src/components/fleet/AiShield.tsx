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
// AI Shield in every cluster of a Central console: its Overview and its engines.
import { useTranslation } from 'react-i18next';

import { AiEngineTables } from '@/components/ai/EngineDetails';
import { AiModeBadge } from '@/components/ai/parts';
import { RangePicker, StatTile } from '@/components/charts/parts';
import { compact, full } from '@/components/charts/scale';
import cluster from '@/components/clusters/Clusters.module.css';
import { useEveryCluster } from '@/components/clusters/useEveryCluster';
import fw from '@/components/firewall/Firewall.module.css';
import PageHeader from '@/components/page/PageHeader';
import table from '@/components/plugins/PluginManagement.module.css';
import { aiAt, aiModeOf, type AiOverview, type AiStatus } from '@/config/ai';
import { useChartRange } from '@/stores/chartRange';

import classes from './Fleet.module.css';
import { ClusterLink, ClusterTag, NotShown, WithClusters } from './parts';

const NONE = '–';
const FIGURES = [
  ['inspected', (o: AiOverview) => o.totals.inspected],
  ['blocked', (o: AiOverview) => o.decisions.blocked ?? 0],
  ['wouldBlock', (o: AiOverview) => o.decisions.would_block ?? 0],
  ['late', (o: AiOverview) => o.late.n],
] as const;

const useAiStatusOfAll = () => useEveryCluster<AiStatus>(['ai-status'], (id) => aiAt(id).status(), { every: 15_000 });

const Agents = ({ s }: { s: AiStatus }) => {
  const { t } = useTranslation();
  const { list } = s.bridges;
  const ready = list.filter((b) => b.reachable && b.ready).length;
  return (
    <span className={cluster.state} data-tone={list.length > 0 && ready === list.length ? 'ok' : 'bad'}>
      {t('clusters.every.ready', { n: ready, total: list.length })}
    </span>
  );
};

const AiTable = () => {
  const { t } = useTranslation();
  const [range, setRange] = useChartRange();
  const status = useAiStatusOfAll();
  const found = useEveryCluster<AiOverview>(['ai-overview', range], (id) => aiAt(id).overview(range));
  // what a cluster without AI Shield, or without a word on it, says about events counts for nothing
  const rows = status.map((s, i) => ({ ...s, mode: s.data && aiModeOf(s.data), o: s.data && aiModeOf(s.data) ? found[i].data : undefined }));
  const counted = rows.filter((r) => r.o);
  return (
    <>
      <div className={classes.bar}>
        <RangePicker value={range} onChange={setRange} />
      </div>
      <div className={classes.kpis}>
        {FIGURES.map(([k, of]) => {
          const n = counted.reduce((sum, r) => sum + of(r.o!), 0);
          return (
            <StatTile
              key={k}
              label={t(`ai.overview.kpi.${k}`)}
              value={counted.length ? (k === 'inspected' ? compact(n) : full(n)) : NONE}
              sub={t('clusters.every.counted', { n: counted.length, total: rows.length })}
            />
          );
        })}
      </div>
      {/* a cluster without AI Shield has nothing to be missing */}
      <NotShown parts={status.map((s, i) => (s.error || !rows[i].mode ? s : found[i]))} />
      <div className={table.scroll}>
        <table className={table.table}>
          <thead>
            <tr>
              <th>{t('clusters.cluster')}</th>
              <th>{t('ai.engine.mode')}</th>
              {FIGURES.map(([k]) => (
                <th key={k}>{t(`ai.overview.kpi.${k}`)}</th>
              ))}
              <th>{t('ai.engine.engines')}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(({ c, data, error, mode, o }) => (
              <tr key={c.id}>
                <td>
                  <ClusterLink c={c} page="/ai-shield" />
                  <div className={cluster.sub}>{c.environment}</div>
                </td>
                <td>
                  {mode ? (
                    <AiModeBadge mode={mode} />
                  ) : (
                    <span className={fw.badge} data-tone={error ? 'bad' : 'info'}>
                      {error ? t('clusters.every.noAnswer') : mode === null ? t('clusters.every.notInstalled') : '·'}
                    </span>
                  )}
                </td>
                {FIGURES.map(([k, of]) => (
                  <td key={k} className={table.mono}>
                    {o ? full(of(o)) : NONE}
                  </td>
                ))}
                <td>{data && mode ? <Agents s={data} /> : NONE}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
};

export const AllAiOverviewPage = () => {
  const { t } = useTranslation();
  return (
    <>
      <PageHeader eyebrow={t('ai.navGroup')} title={t('ai.nav.overview')} desc={t('clusters.every.aiLede')} />
      <WithClusters>
        <AiTable />
      </WithClusters>
    </>
  );
};

const Engines = () => {
  const { t } = useTranslation();
  const status = useAiStatusOfAll();
  const without = status.filter((s) => s.data && !s.data.bridges.configured).map((s) => s.c.name);
  return (
    <>
      <NotShown parts={status} />
      <div className={fw.stack}>
      <AiEngineTables
        lead={t('clusters.cluster')}
        rows={status.flatMap(({ c, data }) => (data?.bridges.list ?? []).map((b) => ({ key: `${c.id}/${b.address}`, lead: <ClusterTag c={c} />, b, revision: data!.revision })))}
        problems={status.flatMap(({ c, data }) => (data?.bridges.error ? [`${c.name}: ${data.bridges.error}`] : []))}
      />
      </div>
      {without.length > 0 && (
        <p className={fw.text}>
          {t('clusters.every.notInstalled')}: {without.join(', ')}
        </p>
      )}
    </>
  );
};

export const AllAiEnginesPage = () => {
  const { t } = useTranslation();
  return (
    <>
      <PageHeader eyebrow={t('ai.navGroup')} title={t('clusters.every.engine')} desc={t('clusters.every.engineLede')} />
      <WithClusters>
        <Engines />
      </WithClusters>
    </>
  );
};
