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
import type { ProColumns } from '@ant-design/pro-components';
import { ProTable } from '@ant-design/pro-components';
import { createFileRoute } from '@tanstack/react-router';
import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';

import { getPluginConfigListQueryOptions, usePluginConfigList } from '@/apis/hooks';
import { RouteLinkBtn } from '@/components/Btn';
import { CopyableId } from '@/components/page/CopyableId';
import { DeleteResourceBtn } from '@/components/page/DeleteResourceBtn';
import { ListEmptyState } from '@/components/page/ListEmptyState';
import { ToAddPageBtn, ToDetailPageBtn } from '@/components/page/ToAddPageBtn';
import { PluginManagementHeader } from '@/components/plugins/PluginManagementHeader';
import { AntdConfigProvider } from '@/config/antdConfigProvider';
import { API_PLUGIN_CONFIGS } from '@/config/constant';
import { queryClient } from '@/config/global';
import type { APISIXType } from '@/types/schema/apisix';
import { pageSearchSchema } from '@/types/schema/pageSearch';
import { loaderListParams } from '@/utils/search';

const isFirewallPolicy = (v: { labels?: Record<string, string> }) => v.labels?.['apifw-kind'] === 'policy';

function PluginConfigsList() {
  const { t } = useTranslation();
  const { data, isLoading, refetch, pagination } = usePluginConfigList();

  const columns = useMemo<
    ProColumns<APISIXType['RespPluginConfigItem']>[]
  >(() => {
    return [
      {
        dataIndex: ['value', 'id'],
        title: 'ID',
        key: 'id',
        valueType: 'text',
        render: (_, record) => <CopyableId value={record.value.id} />,
      },
      {
        dataIndex: ['value', 'name'],
        title: t('form.basic.name'),
        key: 'name',
        valueType: 'text',
      },
      {
        dataIndex: ['value', 'desc'],
        title: t('form.basic.desc'),
        key: 'desc',
        valueType: 'text',
      },
      {
        dataIndex: ['value', 'update_time'],
        title: t('form.info.update_time'),
        key: 'update_time',
        valueType: 'dateTime',
        sorter: true,
        renderText: (text) => {
          if (!text) return '-';
          return new Date(Number(text) * 1000).toISOString();
        },
      },
      {
        title: t('table.actions'),
        valueType: 'option',
        key: 'option',
        width: 120,
        // firewall policies are stored as plugin configs; they have their own page
        render: (_, record) => isFirewallPolicy(record.value) ? [
          <RouteLinkBtn key="policy" size="compact-xs" variant="light" to="/firewall/policies/detail/$id" params={{ id: record.value.id }}>
            {t('firewall.policySingular')}
          </RouteLinkBtn>,
        ] : [
          <ToDetailPageBtn
            key="detail"
            to="/plugin_configs/detail/$id"
            params={{ id: record.value.id }}
          />,
          <DeleteResourceBtn
            key="delete"
            name={t('pluginConfigs.singular')}
            target={record.value.id}
            api={`${API_PLUGIN_CONFIGS}/${record.value.id}`}
            onSuccess={refetch}
          />,
        ],
      },
    ];
  }, [refetch, t]);

  return (
    <AntdConfigProvider>
      <ProTable
        locale={{
          emptyText: <ListEmptyState resource="pluginConfigs" />,
        }}
        columns={columns}
        dataSource={data.list}
        rowKey="id"
        loading={isLoading}
        search={false}
        options={false}
        pagination={pagination}
        cardProps={{ bodyStyle: { padding: 0 } }}
        toolbar={{
          menu: {
            type: 'inline',
            items: [
              {
                key: 'add',
                label: (
                  <ToAddPageBtn
                    key="add"
                    to="/plugin_configs/add"
                    label={t('info.add.title', {
                      name: t('pluginConfigs.singular'),
                    })}
                  />
                ),
              },
            ],
          },
        }}
      />
    </AntdConfigProvider>
  );
}

function RouteComponent() {
  return (
    <>
      <PluginManagementHeader active="configs" />
      <PluginConfigsList />
    </>
  );
}

export const Route = createFileRoute('/plugin_configs/')({
  component: RouteComponent,
  validateSearch: pageSearchSchema,
  loaderDeps: ({ search }) => search,
  loader: ({ deps }) =>
    queryClient.ensureQueryData(getPluginConfigListQueryOptions(loaderListParams(deps, '/plugin_configs/'))),
});
