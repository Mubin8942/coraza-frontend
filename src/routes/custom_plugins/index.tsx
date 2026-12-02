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
import { createFileRoute } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';

import { DeleteResourceBtn } from '@/components/page/DeleteResourceBtn';
import { ToAddPageBtn, ToDetailPageBtn } from '@/components/page/ToAddPageBtn';
import { customPluginsQueryKey, usePluginInventory } from '@/components/plugins/customPlugin';
import classes from '@/components/plugins/PluginManagement.module.css';
import { PluginManagementHeader } from '@/components/plugins/PluginManagementHeader';
import { API_PLUGIN_CONFIGS } from '@/config/constant';
import { queryClient } from '@/config/global';
import { timeAgo } from '@/utils/relativeTime';

const CustomPluginList = () => {
  const { t } = useTranslation();
  const { data, isLoading } = usePluginInventory();
  const refresh = () => queryClient.invalidateQueries({ queryKey: customPluginsQueryKey });
  const plugins = data?.custom ?? [];

  return (
    <>
      <div className={classes.toolbar}>
        <ToAddPageBtn to="/custom_plugins/add" label={t('customPlugins.add')} />
      </div>
      <div className={classes.scroll}>
        <table className={classes.table}>
          <thead>
            <tr>
              <th>{t('customPlugins.table.name')}</th>
              <th>{t('customPlugins.table.runsAt')}</th>
              <th>{t('customPlugins.table.usedBy')}</th>
              <th>{t('customPlugins.table.status')}</th>
              <th>{t('customPlugins.table.updated')}</th>
              <th>{t('customPlugins.table.actions')}</th>
            </tr>
          </thead>
          <tbody>
            {plugins.map((p) => {
              const used = data?.usedBy.get(p.id) ?? 0;
              return (
                <tr key={p.id}>
                  <td>
                    <div className={classes.name}>{p.name}</div>
                    {p.desc && <div className={classes.desc}>{p.desc}</div>}
                  </td>
                  <td>
                    <span className={classes.phase} data-phase={p.phase}>
                      {p.phase}
                    </span>
                  </td>
                  <td className={classes.mono}>
                    {used === 0
                      ? t('customPlugins.notUsed')
                      : t(used === 1 ? 'customPlugins.usedBy_one' : 'customPlugins.usedBy_other', { count: used })}
                  </td>
                  <td>
                    <span className={classes.live}>{t('customPlugins.live')}</span>
                  </td>
                  <td className={classes.mono}>{p.updateTime ? timeAgo(p.updateTime) : '–'}</td>
                  <td>
                    <div className={classes.actions}>
                      <ToDetailPageBtn to="/custom_plugins/detail/$id" params={{ id: p.id }} />
                      <DeleteResourceBtn
                        name={t('customPlugins.singular')}
                        target={p.name}
                        api={`${API_PLUGIN_CONFIGS}/${p.id}`}
                        onSuccess={refresh}
                      />
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {!isLoading && plugins.length === 0 && <p className={classes.empty}>{t('customPlugins.empty')}</p>}
      </div>
      <div className={classes.note}>{t('customPlugins.note')}</div>
    </>
  );
};

function RouteComponent() {
  return (
    <>
      <PluginManagementHeader active="custom" />
      <CustomPluginList />
    </>
  );
}

export const Route = createFileRoute('/custom_plugins/')({
  component: RouteComponent,
});
