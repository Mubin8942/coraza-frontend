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
// What the pages about all clusters share.
import { Button } from '@mantine/core';
import { Link } from '@tanstack/react-router';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

import { useClusterList } from '@/components/clusters/useClusters';
import type { Part } from '@/components/clusters/useEveryCluster';
import table from '@/components/plugins/PluginManagement.module.css';
import { clusterBase } from '@/config/cluster';
import type { ManagedCluster } from '@/config/clusters';
import { useAccess } from '@/hooks/useAccess';

import classes from './Fleet.module.css';
import { useWhyNot } from './useWhyNot';

/** The page, once it is known which clusters there are; without any, how they get here. */
export const WithClusters = ({ children }: { children: ReactNode }) => {
  const { t } = useTranslation();
  const access = useAccess();
  const { data, error } = useClusterList();
  if (error && !data) {
    return (
      <div className={table.error} role="alert">
        {t('clusters.errors.load')}
      </div>
    );
  }
  if (!data) return null;
  if (data.clusters.length > 0) return children;
  return (
    <div className={table.card}>
      <p className={table.empty}>{t(access.manageUsers ? 'clusters.empty' : 'clusters.emptyOther')}</p>
      {access.manageUsers && (
        <Button component={Link} to="/admin/clusters" variant="gradient">
          {t('clusters.add')}
        </Button>
      )}
    </div>
  );
};

/** Which clusters are not in what is shown, and why. */
export const NotShown = ({ parts }: { parts: Part<unknown>[] }) => {
  const { t } = useTranslation();
  const why = useWhyNot();
  const gone = parts.filter((p) => p.error);
  if (!gone.length) return null;
  return (
    <div className={classes.notShown} role="alert">
      {gone.map((p) => (
        <div key={p.c.id}>
          <strong>{p.c.name}</strong> {t('clusters.every.notShown')} {why(p.error)}
        </div>
      ))}
    </div>
  );
};

/** The name of a cluster, and the way into it: a full page load, as everything there is another cluster's. */
export const ClusterLink = ({ c, page = '/', children }: { c: ManagedCluster; page?: string; children?: ReactNode }) => (
  <a className={table.name} href={`${clusterBase(c.id)}${page}`}>
    {children ?? c.name}
  </a>
);

export const ClusterTag = ({ c }: { c: ManagedCluster }) => (
  <span className={classes.tag} title={c.environment || undefined}>
    {c.name}
  </span>
);
