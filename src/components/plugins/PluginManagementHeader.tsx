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
// Header of the Plugin Management page: one title, three tabs. Each tab is
// its own route (/plugin_configs, /plugin_metadata, /custom_plugins), so
// links, pagination and browser history keep working as before.
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';

import PageHeader from '@/components/page/PageHeader';

import { usePluginInventory } from './customPlugin';
import classes from './PluginManagement.module.css';

export type PluginTab = 'configs' | 'metadata' | 'custom';

const TABS: { key: PluginTab; to: string }[] = [
  { key: 'configs', to: '/plugin_configs' },
  { key: 'metadata', to: '/plugin_metadata' },
  { key: 'custom', to: '/custom_plugins' },
];

export const PluginManagementHeader = ({ active }: { active: PluginTab }) => {
  const { t } = useTranslation();
  const { data } = usePluginInventory();
  const count: Partial<Record<PluginTab, number>> = data
    ? { configs: data.totalConfigs, custom: data.custom.length }
    : {};
  const label: Record<PluginTab, string> = {
    configs: t('pluginManagement.tabs.configs'),
    metadata: t('pluginManagement.tabs.metadata'),
    custom: t('pluginManagement.tabs.custom'),
  };
  const hint: Record<PluginTab, string> = {
    configs: t('pluginManagement.hints.configs'),
    metadata: t('pluginManagement.hints.metadata'),
    custom: t('pluginManagement.hints.custom'),
  };
  return (
    <>
      <PageHeader title={t('pluginManagement.title')} desc={t('pluginManagement.lede')} />
      <nav className={classes.tabs} aria-label={t('pluginManagement.title')}>
        {TABS.map((tab) => (
          <Link
            key={tab.key}
            to={tab.to as never}
            className={classes.tab}
            data-active={tab.key === active || undefined}
            aria-current={tab.key === active ? 'page' : undefined}
          >
            {label[tab.key]}
            {count[tab.key] !== undefined && <span className={classes.count}>{count[tab.key]}</span>}
          </Link>
        ))}
      </nav>
      <p className={classes.hint}>{hint[active]}</p>
    </>
  );
};
