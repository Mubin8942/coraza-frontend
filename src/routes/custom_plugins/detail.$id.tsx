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
import { Skeleton } from '@mantine/core';
import { useQuery } from '@tanstack/react-query';
import { createFileRoute, useParams } from '@tanstack/react-router';
import { isAxiosError } from 'axios';
import { useTranslation } from 'react-i18next';

import PageHeader from '@/components/page/PageHeader';
import { fromPluginConfig, isCustom } from '@/components/plugins/customPlugin';
import { CustomPluginForm } from '@/components/plugins/CustomPluginForm';
import classes from '@/components/plugins/PluginManagement.module.css';
import { API_PLUGIN_CONFIGS, SKIP_INTERCEPTOR_HEADER } from '@/config/constant';
import { req } from '@/config/req';

function RouteComponent() {
  const { t } = useTranslation();
  const { id } = useParams({ from: '/custom_plugins/detail/$id' });
  const { data, isLoading } = useQuery({
    queryKey: ['custom-plugin', id],
    queryFn: async () => {
      try {
        const res = await req.get(`${API_PLUGIN_CONFIGS}/${encodeURIComponent(id)}`, {
          headers: { [SKIP_INTERCEPTOR_HEADER]: ['404'] },
        });
        const v = res.data?.value;
        return v && isCustom(v) ? fromPluginConfig(v) : null;
      } catch (err) {
        if (isAxiosError(err) && err.response?.status === 404) return null;
        throw err;
      }
    },
  });

  return (
    <>
      <PageHeader title={t('customPlugins.edit')} />
      {isLoading ? (
        <Skeleton height={420} />
      ) : data ? (
        <CustomPluginForm mode="edit" initial={data} />
      ) : (
        <p className={classes.empty}>{t('customPlugins.errors.notFound')}</p>
      )}
    </>
  );
}

export const Route = createFileRoute('/custom_plugins/detail/$id')({
  component: RouteComponent,
});
