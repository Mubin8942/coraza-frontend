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
import { List, Switch, Text } from '@mantine/core';
import { modals } from '@mantine/modals';
import { notifications } from '@mantine/notifications';
import { isAxiosError } from 'axios';
import { useState } from 'react';
import { Trans, useTranslation } from 'react-i18next';

import { getRouteListReq, patchRouteStatusReq } from '@/apis/routes';
import { PAGE_SIZE_MAX } from '@/config/constant';
import { queryClient } from '@/config/global';
import { req } from '@/config/req';
import { useAccess } from '@/hooks/useAccess';
import type { APISIXType } from '@/types/schema/apisix';
import { fallbackRoutes, pathsOnlyServedBy } from '@/utils/routeFallback';

// a catch-all can leave many bare paths behind; the first few make the point
const MAX_LISTED = 8;

type Props = { route: APISIXType['Route']; onChanged?: () => void };

/** Turns a route off and on without touching the rest of its setup. */
export const RouteStatusSwitch = ({ route, onChanged }: Props) => {
  const { t } = useTranslation();
  const access = useAccess();
  const [busy, setBusy] = useState(false);
  const enabled = route.status !== 0;
  const id = String(route.id);
  const label = route.name || id;

  const apply = async (status: 0 | 1) => {
    setBusy(true);
    try {
      await patchRouteStatusReq(req, id, status);
      notifications.show({
        color: 'green',
        message: t(status ? 'routes.status.enabled' : 'routes.status.disabled', { name: label }),
      });
      onChanged?.();
      queryClient.invalidateQueries();
    } catch (e) {
      // the axios interceptor shows the error
      if (!isAxiosError(e)) throw e;
    } finally {
      setBusy(false);
    }
  };

  const confirmDisable = async () => {
    setBusy(true);
    let fallback: APISIXType['Route'][] = [];
    let orphaned: string[] = [];
    try {
      const all = (await getRouteListReq(req, { page: 1, page_size: PAGE_SIZE_MAX })).list.map((r) => r.value);
      fallback = fallbackRoutes(route, all);
      orphaned = pathsOnlyServedBy(route, all);
    } catch (e) {
      if (!isAxiosError(e)) throw e;
    } finally {
      setBusy(false);
    }
    modals.openConfirmModal({
      centered: true,
      title: t('routes.status.confirmTitle', { name: label }),
      confirmProps: { color: 'orange' },
      labels: { confirm: t('routes.status.disable'), cancel: t('form.btn.cancel') },
      children: (
        <>
          <Text size="sm">
            <Trans i18nKey="routes.status.confirmBody" values={{ name: label }} components={[<b key="b" />]} />
          </Text>
          {fallback.length > 0 && (
            <Text size="sm" mt="sm" c="orange.8" data-testid="route-fallback-warning">
              {t('routes.status.fallback')}
            </Text>
          )}
          {fallback.length > 0 && (
            <List size="sm" mt={4}>
              {fallback.map((r) => (
                <List.Item key={String(r.id)}>
                  <b>{r.name || String(r.id)}</b> ({r.uris?.join(', ') || r.uri})
                </List.Item>
              ))}
            </List>
          )}
          {orphaned.length > 0 && (
            <Text size="sm" mt="sm" c="orange.8" data-testid="route-orphaned-warning">
              {t('routes.status.orphaned')}
            </Text>
          )}
          {orphaned.length > 0 && (
            <List size="sm" mt={4} ff="monospace">
              {orphaned.slice(0, MAX_LISTED).map((p) => (
                <List.Item key={p}>{p}</List.Item>
              ))}
              {orphaned.length > MAX_LISTED && (
                <List.Item>{t('routes.status.more', { count: orphaned.length - MAX_LISTED })}</List.Item>
              )}
            </List>
          )}
        </>
      ),
      onConfirm: () => apply(0),
    });
  };

  return (
    <Switch
      size="sm"
      color="green"
      checked={enabled}
      // viewers see the state but cannot change it; the server refuses it too
      disabled={busy || !access.edit}
      title={t(`form.basic.statusOption.${enabled ? 1 : 0}`)}
      aria-label={t('routes.status.toggle', { name: label })}
      onChange={() => {
        if (busy || !access.edit) return;
        if (enabled) void confirmDisable();
        else void apply(1);
      }}
    />
  );
};
