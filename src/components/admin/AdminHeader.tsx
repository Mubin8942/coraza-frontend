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
// Header of the Admin Area: one title and its tabs, like Plugin Management.
// Each tab is its own route, so links and browser history work.
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';

import PageHeader from '@/components/page/PageHeader';
import tabs from '@/components/plugins/PluginManagement.module.css';
import { useConsoleMode } from '@/hooks/useConsoleMode';

import { useConsoleUsers } from './useConsoleUsers';

export type AdminTab = 'general' | 'security' | 'users' | 'engine' | 'aiEngine' | 'central' | 'clusters';

const TABS: { key: AdminTab; to: '/admin/general' | '/admin/security' | '/admin/user-management' | '/admin/engine' | '/admin/ai-shield-engine' | '/admin/central' | '/admin/clusters'; only?: 'edge' | 'central' }[] = [
  { key: 'general', to: '/admin/general' },
  { key: 'security', to: '/admin/security' },
  { key: 'users', to: '/admin/user-management' },
  { key: 'engine', to: '/admin/engine', only: 'edge' },
  { key: 'aiEngine', to: '/admin/ai-shield-engine', only: 'edge' },
  { key: 'central', to: '/admin/central', only: 'edge' },
  { key: 'clusters', to: '/admin/clusters', only: 'central' },
];

export const AdminHeader = ({ active }: { active: AdminTab }) => {
  const { t } = useTranslation();
  const mode = useConsoleMode();
  const { data } = useConsoleUsers();
  const pending = data?.users.filter((u) => !u.active).length ?? 0;
  return (
    <>
      <PageHeader eyebrow={t('admin.navGroup')} title={t('admin.title')} desc={t('admin.lede')} />
      <nav className={tabs.tabs} aria-label={t('admin.title')}>
        {TABS.filter((tab) => !tab.only || tab.only === mode).map((tab) => (
          <Link
            key={tab.key}
            to={tab.to}
            className={tabs.tab}
            data-active={tab.key === active || undefined}
            aria-current={tab.key === active ? 'page' : undefined}
          >
            {t(`admin.tabs.${tab.key}`)}
            {tab.key === 'users' && pending > 0 && (
              <span className={tabs.count} title={t(pending === 1 ? 'admin.pendingBadge_one' : 'admin.pendingBadge_other', { count: pending })}>
                {pending}
              </span>
            )}
          </Link>
        ))}
      </nav>
      <p className={tabs.hint}>{t(`admin.hints.${active}`)}</p>
    </>
  );
};
