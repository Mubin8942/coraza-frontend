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
import { useTranslation } from 'react-i18next';

import { RouteLinkBtn } from '@/components/Btn';
import PageHeader from '@/components/page/PageHeader';
import { ToAddPageBtn } from '@/components/page/ToAddPageBtn';
import table from '@/components/plugins/PluginManagement.module.css';
import { timeAgo } from '@/utils/relativeTime';

import classes from './Firewall.module.css';
import { FwErrorBox, ModeBadge } from './parts';
import { useFwPolicies } from './useFirewall';

const COLUMNS = ['policy', 'mode', 'crs', 'paranoia', 'limits', 'exclusions', 'usedBy', 'updated', 'actions'] as const;

export const PolicyList = () => {
  const { t } = useTranslation();
  const { data, error, isLoading } = useFwPolicies();
  return (
    <>
      <PageHeader eyebrow={t('firewall.navGroup')} title={t('firewall.nav.policies')} desc={t('firewall.policies.lede')} />
      <div className={table.toolbar}>
        <ToAddPageBtn to="/firewall/policies/add" label={t('firewall.policies.add')} />
      </div>
      {error && <FwErrorBox error={error} fallback={t('firewall.errors.load')} />}
      <div className={table.scroll}>
        <table className={table.table}>
          <thead>
            <tr>
              {COLUMNS.map((c) => (
                <th key={c}>{t(`firewall.policies.table.${c}`)}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {data?.policies.map(({ id, policy: p, usedBy, updated }) => (
              <tr key={id}>
                <td>
                  <div className={table.name}>
                    {p.name || id} {id === data.defaultPolicy && <span className={classes.badge}>{t('firewall.policies.isDefault')}</span>}
                  </div>
                  <div className={table.desc}>{id}</div>
                </td>
                <td>
                  <ModeBadge mode={p.waf.disabled ? 'off' : (p.waf.mode ?? p.mode)} />
                </td>
                <td className={table.mono}>{p.waf.crs_version ?? ''}</td>
                <td>{p.waf.blocking_paranoia ?? ''}</td>
                <td>{p.rate_limits?.length ?? 0}</td>
                <td>{p.waf.exclusions?.length ?? 0}</td>
                <td title={usedBy.map((u) => u.name || u.id).join(', ')}>
                  {t(usedBy.length === 1 ? 'firewall.policies.usedBy_one' : 'firewall.policies.usedBy_other', { count: usedBy.length })}
                </td>
                <td className={table.mono}>{updated ? timeAgo(updated) : ''}</td>
                <td>
                  <RouteLinkBtn size="compact-xs" variant="light" to="/firewall/policies/detail/$id" params={{ id }}>
                    {t('form.btn.view')}
                  </RouteLinkBtn>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!isLoading && !error && !data?.policies.length && <p className={table.empty}>{t('firewall.policies.empty')}</p>}
      </div>
    </>
  );
};
