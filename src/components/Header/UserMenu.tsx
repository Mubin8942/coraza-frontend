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

import { Menu, UnstyledButton } from '@mantine/core';
import { useNavigate, useRouterState } from '@tanstack/react-router';
import { useAtom } from 'jotai';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { logout } from '@/config/auth';
import { BASE_PATH } from '@/config/constant';
import { queryClient } from '@/config/global';
import { authAtom } from '@/stores/global';
import IconChevron from '~icons/tabler/chevron-down';
import IconKey from '~icons/tabler/key';
import IconLogout from '~icons/tabler/logout';

import classes from './Header.module.css';

/** "jane.doe@robi.com.bd" -> "JD", "admin" -> "AD" */
const initials = (name: string) => {
  const local = name.split('@')[0];
  const parts = local.split(/[._\s-]+/).filter(Boolean);
  const letters = parts.length > 1 ? parts[0][0] + parts[1][0] : local.slice(0, 2);
  return letters.toUpperCase();
};

export const UserMenu = () => {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [auth, setAuth] = useAtom(authAtom);
  const [opened, setOpened] = useState(false);
  const here = useRouterState({
    select: (s) => {
      const p = s.location.pathname;
      return (p.startsWith(`${BASE_PATH}/`) ? p.slice(BASE_PATH.length) : p) + s.location.searchStr;
    },
  });
  if (auth.status !== 'authenticated') return null;
  const { user } = auth;
  const sourceLabel = user.source === 'azure' ? t('auth.user.viaMicrosoft') : t('auth.user.localAccount');
  // the button shows what the user may do, not how they signed in
  const roleKey = !user.active ? 'pending' : (user.role ?? 'none');
  const roleLabel = t(`auth.role.${roleKey}`);

  const signOut = async () => {
    await logout().catch(() => undefined);
    queryClient.clear();
    setAuth({ status: 'anonymous', config: auth.config });
  };

  return (
    <Menu shadow="lg" width={280} position="bottom-end" offset={10} opened={opened} onChange={setOpened} radius="md">
      <Menu.Target>
        <UnstyledButton
          className={classes.user}
          data-open={opened || undefined}
          aria-label={`${t('auth.user.menu')}: ${user.name}`}
        >
          <span className={classes.avatar} aria-hidden>
            {initials(user.name)}
          </span>
          <span className={classes.who}>
            <span className={classes.userName}>{user.name}</span>
            <span className={classes.userSource} data-role={roleKey}>
              {roleLabel}
            </span>
          </span>
          <IconChevron className={classes.chevron} aria-hidden focusable="false" />
        </UnstyledButton>
      </Menu.Target>
      <Menu.Dropdown className={classes.dropdown}>
        <div className={classes.card}>
          <span className={`${classes.avatar} ${classes.avatarLg}`} aria-hidden>
            {initials(user.name)}
          </span>
          <div className={classes.cardText}>
            {user.displayName && <div className={classes.cardName}>{user.displayName}</div>}
            <div className={user.displayName ? classes.cardSub : classes.cardName}>{user.name}</div>
            <div className={classes.cardMeta}>
              <span className={classes.badge} data-role={roleKey}>
                {roleLabel}
              </span>
              <span className={classes.cardSource}>{sourceLabel}</span>
            </div>
          </div>
        </div>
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
