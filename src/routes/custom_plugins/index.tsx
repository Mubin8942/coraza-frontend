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

import { RouteLinkBtn } from '@/components/Btn';
import { DeleteResourceBtn } from '@/components/page/DeleteResourceBtn';
import { ToAddPageBtn } from '@/components/page/ToAddPageBtn';
import {
  customPluginApi,
  customPluginsQueryKey,
  describeModule,
  usageKey,
  usePluginInventory,
} from '@/components/plugins/customPlugin';
import classes from '@/components/plugins/PluginManagement.module.css';
import { PluginManagementHeader } from '@/components/plugins/PluginManagementHeader';
import { queryClient } from '@/config/global';
import { useAccess } from '@/hooks/useAccess';
import { timeAgo } from '@/utils/relativeTime';

const CustomPluginList = () => {
  const { t } = useTranslation();
  const access = useAccess();
  const { data, isLoading } = usePluginInventory();
  const refresh = () => queryClient.invalidateQueries({ queryKey: customPluginsQueryKey });
  const plugins = data?.custom ?? [];

  return (
    <>
      <div className={classes.toolbar}>
        {access.code && <ToAddPageBtn to="/custom_plugins/add" label={t('customPlugins.add')} />}
      </div>
      <div className={classes.scroll}>
        <table className={classes.table}>
          <thead>
            <tr>
              <th>{t('customPlugins.table.name')}</th>
              <th>{t('customPlugins.table.type')}</th>
              <th>{t('customPlugins.table.runsAt')}</th>
              <th>{t('customPlugins.table.usedBy')}</th>
              <th>{t('customPlugins.table.status')}</th>
              <th>{t('customPlugins.table.updated')}</th>
              <th>{t('customPlugins.table.actions')}</th>
            </tr>
          </thead>
          <tbody>
            {plugins.map((p) => {
              const used = data?.usedBy.get(usageKey(p)) ?? 0;
              const mod = p.kind === 'module' ? describeModule(p.code) : null;
              return (
                <tr key={usageKey(p)}>
                  <td>
                    <div className={classes.name}>{p.name}</div>
                    {p.desc && <div className={classes.desc}>{p.desc}</div>}
                  </td>
                  <td>
                    <span className={classes.kind} data-kind={p.kind}>
                      {t(p.kind === 'module' ? 'customPlugins.kind.module' : 'customPlugins.kind.snippet')}
                    </span>
                  </td>
                  <td>
                    {mod ? (
                      <div className={classes.phases}>
                        {mod.phases.map((ph) => (
                          <span key={ph} className={classes.phase} data-phase={ph}>
                            {ph}
                          </span>
                        ))}
                        {mod.priority !== undefined && (
                          <span className={classes.prio}>{t('customPlugins.priority', { value: mod.priority })}</span>
                        )}
                      </div>
                    ) : (
                      <span className={classes.phase} data-phase={p.phase}>
                        {p.phase}
                      </span>
                    )}
                  </td>
                  <td className={classes.mono}>
                    {used === 0
                      ? t('customPlugins.notUsed')
                      : p.kind === 'module'
                        ? t(used === 1 ? 'customPlugins.usedByPlaces_one' : 'customPlugins.usedByPlaces_other', {
                            count: used,
                          })
                        : t(used === 1 ? 'customPlugins.usedBy_one' : 'customPlugins.usedBy_other', { count: used })}
                  </td>
                  <td>
                    <span className={classes.live}>{t('customPlugins.live')}</span>
                  </td>
                  <td className={classes.mono}>{p.updateTime ? timeAgo(p.updateTime) : '–'}</td>
                  <td>
                    <div className={classes.actions}>
                      <RouteLinkBtn
                        size="compact-xs"
                        variant="light"
                        to="/custom_plugins/detail/$id"
                        params={{ id: p.id }}
                        search={{ kind: p.kind }}
                      >
                        {t('form.btn.view')}
                      </RouteLinkBtn>
                      <DeleteResourceBtn
                        name={t('customPlugins.singular')}
                        target={p.name}
                        api={customPluginApi(p)}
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
