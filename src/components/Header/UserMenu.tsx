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
import { Menu, Text, UnstyledButton } from '@mantine/core';
import { useNavigate, useRouterState } from '@tanstack/react-router';
import { useAtom } from 'jotai';
import { useTranslation } from 'react-i18next';

import { logout } from '@/config/auth';
import { BASE_PATH } from '@/config/constant';
import { queryClient } from '@/config/global';
import { authAtom } from '@/stores/global';
import IconKey from '~icons/tabler/key';
import IconLogout from '~icons/tabler/logout';

import classes from './Header.module.css';

export const UserMenu = () => {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [auth, setAuth] = useAtom(authAtom);
  const here = useRouterState({
    select: (s) => {
      const p = s.location.pathname;
      return (p.startsWith(`${BASE_PATH}/`) ? p.slice(BASE_PATH.length) : p) + s.location.searchStr;
    },
  });
  if (auth.status !== 'authenticated') return null;
  const { user } = auth;

  const signOut = async () => {
    await logout().catch(() => undefined);
    queryClient.clear();
    setAuth({ status: 'anonymous', config: auth.config });
  };

  return (
    <Menu shadow="md" width={240} position="bottom-end">
      <Menu.Target>
        <UnstyledButton className={classes.user} aria-label={`${t('auth.user.menu')}: ${user.name}`}>
          <span className={classes.avatar} aria-hidden>
            {user.name.slice(0, 1).toUpperCase()}
          </span>
          <span className={classes.userName}>{user.name}</span>
        </UnstyledButton>
      </Menu.Target>
      <Menu.Dropdown>
        <Menu.Label>
          <Text size="sm" fw={600} c="var(--c-ink)" truncate>
            {user.name}
          </Text>
          <Text size="xs" c="dimmed">
            {user.source === 'azure' ? t('auth.user.viaMicrosoft') : t('auth.user.localAccount')}
          </Text>
        </Menu.Label>
        <Menu.Divider />
        {user.source === 'local' && (
          <Menu.Item
            leftSection={<IconKey aria-hidden />}
            onClick={() => navigate({ to: '/login', search: { step: 'change', redirect: here } })}
          >
            {t('auth.user.changePassword')}
          </Menu.Item>
        )}
        <Menu.Item leftSection={<IconLogout aria-hidden />} color="crimson" onClick={signOut}>
          {t('auth.user.signOut')}
        </Menu.Item>
      </Menu.Dropdown>
    </Menu>
  );
};
