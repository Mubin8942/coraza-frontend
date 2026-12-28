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
// Working in one cluster of a Central console: the way in, the switcher in
// the header and the line that says when it cannot be used.
import { Button, Menu, UnstyledButton } from '@mantine/core';
import { useRouterState } from '@tanstack/react-router';
import { useAtom, useAtomValue } from 'jotai';
import { type ReactNode, useEffect } from 'react';
import { useTranslation } from 'react-i18next';

import noAccess from '@/components/access/NoAccess.module.css';
import { PagePending } from '@/components/page/PageError';
import { allClustersPage, CLUSTER_ID, clusterBase, currentClusterAtom, pagePath, samePage } from '@/config/cluster';
import type { ClusterStatus } from '@/config/clusters';
import { BASE_PATH } from '@/config/constant';
import { useAccess } from '@/hooks/useAccess';
import { useConsoleMode } from '@/hooks/useConsoleMode';
import IconChevron from '~icons/tabler/chevron-down';
import IconOff from '~icons/tabler/plug-connected-x';

import classes from './Clusters.module.css';
import { useClusterList, useClusterStatus } from './useClusters';
import { useClusterWhy } from './useClusterWhy';

const tone = (st?: ClusterStatus) => (!st ? undefined : st.ok ? 'ok' : 'bad');

/** Opens the pages of a cluster once it is known, or says why that is not possible. */
export const ClusterGate = ({ children }: { children: ReactNode }) => {
  const { t } = useTranslation();
  const why = useClusterWhy();
  const [current, setCurrent] = useAtom(currentClusterAtom);
  const { data, error, refetch } = useClusterList();
  const { data: live, refetch: ask, isFetching } = useClusterStatus();
  const c = data?.clusters.find((x) => x.id === CLUSTER_ID);
  const st = CLUSTER_ID ? live?.status[CLUSTER_ID] : undefined;
  // while it is away, what it last said holds
  const role = st?.role ?? c?.role;
  const gatewayUrl = st?.gatewayUrl ?? c?.gatewayUrl ?? '';
  useEffect(() => {
    if (c && role) setCurrent((was) => (was?.name === c.name && was.role === role && was.gatewayUrl === gatewayUrl ? was : { id: c.id, name: c.name, role, gatewayUrl }));
  }, [c, role, gatewayUrl, setCurrent]);

  const gone = !!data && !c;
  // pages that are open stay open: a short break must not lose what was typed
  if (!gone && current) return children;
  if (!error && !gone && (!live || (st?.ok && c))) {
    return <PagePending />;
  }
  return (
    <section className={noAccess.wrap} aria-labelledby="cluster-away">
      <div className={noAccess.card}>
      <span className={noAccess.icon} aria-hidden>
        <IconOff />
      </span>
      <p className={noAccess.eyebrow}>{c?.name ?? t('auth.mode.central')}</p>
      <h1 id="cluster-away" className={noAccess.title}>
        {t(gone ? 'clusters.open.goneTitle' : 'clusters.open.awayTitle')}
      </h1>
      <p className={noAccess.text}>{gone ? t('clusters.open.goneText') : st ? why(st) : t('clusters.errors.load')}</p>
      <div className={noAccess.actions}>
        {!gone && (
          <Button variant="gradient" loading={isFetching} onClick={() => Promise.all([refetch(), ask()])}>
            {t('access.checkAgain')}
          </Button>
        )}
        <Button variant="outline" color="dark" component="a" href={`${BASE_PATH}/clusters`}>
          {t('clusters.open.all')}
        </Button>
      </div>
      </div>
    </section>
  );
};

/** In the header of Central: the cluster one works in, and the way to another. */
export const ClusterSwitcher = () => {
  const { t } = useTranslation();
  const { blocked } = useAccess();
  const on = useConsoleMode() === 'central' && !blocked;
  const { data } = useClusterList(on);
  const { data: live } = useClusterStatus(on && !!data?.clusters.length);
  const path = useRouterState({ select: (s) => pagePath(s.location.pathname) });
  const page = samePage(path);
  if (!on || !data?.clusters.length) return null;
  const cur = data.clusters.find((c) => c.id === CLUSTER_ID);
  return (
    <Menu shadow="lg" width={300} position="bottom-end" offset={10} radius="md">
      <Menu.Target>
        <UnstyledButton className={classes.switcher} aria-label={`${t('clusters.open.choose')}: ${cur?.name ?? t('clusters.open.all')}`}>
          <span className={classes.switcherLabel}>{t('clusters.cluster')}</span>
          <span className={classes.state} data-tone={cur && tone(live?.status[cur.id])}>
            <span className={classes.switcherName}>{cur?.name ?? t('clusters.open.all')}</span>
          </span>
          <IconChevron aria-hidden focusable="false" />
        </UnstyledButton>
      </Menu.Target>
      <Menu.Dropdown>
        <Menu.Label>{t('clusters.open.choose')}</Menu.Label>
        {/* a full page load: nothing of one cluster may be left in the next */}
        <Menu.Item component="a" href={`${BASE_PATH}${allClustersPage(path)}`} data-current={!cur || undefined} className={classes.option}>
          <span className={classes.state}>{t('clusters.open.all')}</span>
        </Menu.Item>
        {data.clusters.map((c) => {
          const st = live?.status[c.id];
          const role = st?.role ?? c.role;
          return (
            <Menu.Item
              key={c.id}
              component="a"
              href={`${clusterBase(c.id)}${page}`}
              data-current={c === cur || undefined}
              className={classes.option}
              rightSection={<span className={classes.sub}>{st && !st.ok ? t('admin.connections.state.failed') : role && t(`auth.role.${role}`)}</span>}
            >
              <span className={classes.state} data-tone={tone(st)}>
                {c.name}
              </span>
            </Menu.Item>
          );
        })}
      </Menu.Dropdown>
    </Menu>
  );
};

/** Above the pages of a cluster, only while it cannot be used: why. */
export const ClusterAway = () => {
  const { t } = useTranslation();
  const why = useClusterWhy();
  const cur = useAtomValue(currentClusterAtom);
  const { data: live } = useClusterStatus(!!cur);
  const st = cur ? live?.status[cur.id] : undefined;
  if (!st || st.ok) return null;
  return (
    <div className={classes.away} role="alert">
      {t('clusters.open.awayTitle')} {why(st)}
    </div>
  );
};
