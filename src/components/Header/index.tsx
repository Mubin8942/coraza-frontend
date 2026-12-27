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

import { AppShell, Burger, Group, Image, Text } from '@mantine/core';
import type { FC } from 'react';
import { useTranslation } from 'react-i18next';

import robiLogo from '@/assets/robi-logo.svg';
import { ClusterSwitcher } from '@/components/clusters/CurrentCluster';
import { CLUSTER_ID } from '@/config/cluster';
import { useConsoleMode } from '@/hooks/useConsoleMode';

import classes from './Header.module.css';
import { SettingModalBtn } from './SettingModalBtn';
import { UserMenu } from './UserMenu';

const Logo = () => {
  const { t } = useTranslation();
  return (
    <Image src={robiLogo} alt={t('auth.robiLogo')} w={37} h={30} fit="contain" />
  );
};

type HeaderProps = {
  opened: boolean;
  toggle: () => void;
};
export const Header: FC<HeaderProps> = (props) => {
  const { opened, toggle } = props;
  const { t } = useTranslation();
  const mode = useConsoleMode();
  return (
    <AppShell.Header>
      <Group h="100%" px="md" justify="space-between" wrap="nowrap">
        <Group h="100%" gap="sm" wrap="nowrap">
          <Burger
            opened={opened}
            onClick={toggle}
            hiddenFrom="sm"
            size="sm"
            aria-label={t('a11y.toggleNavigation')}
          />
          <Logo />
          <span className={classes.divider} aria-hidden />
          <Text visibleFrom="sm" className={classes.product}>
            {t('auth.console')}
          </Text>
          {mode !== 'unset' && (
            <span className={classes.mode} data-mode={mode} data-in-cluster={CLUSTER_ID !== null || undefined}>
              {t(`auth.mode.${mode}`)}
            </span>
          )}
        </Group>
        <Group h="100%" gap="xs" wrap="nowrap">
          <ClusterSwitcher />
          <SettingModalBtn />
          <UserMenu />
        </Group>
      </Group>
    </AppShell.Header>
  );
};
