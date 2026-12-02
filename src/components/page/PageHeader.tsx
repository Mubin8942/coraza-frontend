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
// One heading style for every page, matching the sign-in page and the
// dashboard: a mono label (section or trail), a large title ending in the
// brand's red dot, and an optional short description.
import { Group } from '@mantine/core';
import { useRouterState } from '@tanstack/react-router';
import { type FC, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

import { BASE_PATH } from '@/config/constant';

import classes from './PageHeader.module.css';

type PageHeaderProps = {
  title: string;
  desc?: string;
  extra?: ReactNode;
  /** overrides the automatic label above the title */
  eyebrow?: string;
};

// first path segment -> [section, resource label]
const SECTIONS: Record<string, ['traffic' | 'access' | 'security' | 'plugins', string]> = {
  services: ['traffic', 'sources.services'],
  routes: ['traffic', 'sources.routes'],
  stream_routes: ['traffic', 'sources.streamRoutes'],
  upstreams: ['traffic', 'sources.upstreams'],
  protos: ['traffic', 'sources.protos'],
  consumers: ['access', 'sources.consumers'],
  consumer_groups: ['access', 'sources.consumerGroups'],
  secrets: ['access', 'sources.secrets'],
  ssls: ['security', 'sources.ssls'],
  global_rules: ['security', 'sources.globalRules'],
  plugin_configs: ['plugins', 'sources.pluginManagement'],
  plugin_metadata: ['plugins', 'sources.pluginManagement'],
  custom_plugins: ['plugins', 'sources.pluginManagement'],
};

const useEyebrow = () => {
  const { t } = useTranslation();
  const path = useRouterState({ select: (s) => s.location.pathname });
  const rel = path.startsWith(`${BASE_PATH}/`) ? path.slice(BASE_PATH.length) : path;
  const segs = rel.split('/').filter(Boolean);
  const sec = SECTIONS[segs[0]];
  if (!sec) return '';
  const [group, label] = sec;
  if (segs.includes('add')) return `${t(label as never)} / ${t('pageHeader.new')}`;
  if (segs.includes('detail')) return `${t(label as never)} / ${t('pageHeader.detail')}`;
  return t(`pageHeader.sections.${group}`);
};

const PageHeader: FC<PageHeaderProps> = (props) => {
  const { title, desc, extra, eyebrow } = props;
  const auto = useEyebrow();
  const label = eyebrow ?? auto;
  return (
    <header className={classes.root}>
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="md">
        <div className={classes.text}>
          {label && <div className={classes.eyebrow}>{label}</div>}
          <h1 className={classes.title}>
            {title}
            <span className={classes.dot} aria-hidden>
              .
            </span>
          </h1>
          {desc && <p className={classes.lede}>{desc}</p>}
        </div>
        {extra}
      </Group>
    </header>
  );
};

export default PageHeader;
