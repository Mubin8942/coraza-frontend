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
import { AppShellNavbar, NavLink, type NavLinkProps } from '@mantine/core';
import { createLink, useRouterState } from '@tanstack/react-router';
import type { FC } from 'react';
import * as React from 'react';
import { useTranslation } from 'react-i18next';

import { BASE_PATH } from '@/config/constant';
import { navRoutes } from '@/config/navRoutes';

import classes from './Navbar.module.css';

const MantineLinkComponent = React.forwardRef<HTMLAnchorElement, NavLinkProps>(
  (props, ref) => {
    return <NavLink ref={ref} {...props} />;
  }
);
MantineLinkComponent.displayName = 'MantineLinkComponent';

const CreatedLinkComponent = createLink(MantineLinkComponent);

interface NavbarLinkProps extends NavLinkProps {
  to: string;
}

export const NavbarLink: FC<NavbarLinkProps> = (props) => {
  return <CreatedLinkComponent key={props.to} href={props.to} {...props} />;
};

const stripBase = (p: string) =>
  p.startsWith(`${BASE_PATH}/`) ? p.slice(BASE_PATH.length) : p;

export const Navbar = () => {
  const { t } = useTranslation();
  const path = useRouterState({ select: (st) => stripBase(st.location.pathname) });
  const isUnder = (prefix: string) => path === prefix || path.startsWith(`${prefix}/`);
  return (
    <AppShellNavbar>
      {navRoutes.map(({ icon: Icon, activePaths, ...route }) => (
        <NavbarLink
          {...route}
          key={route.to}
          active={(activePaths ?? [route.to]).some(isUnder)}
          label={t(`sources.${route.label}`)}
          classNames={{
            root: classes.link,
            label: classes.label,
            section: classes.section,
          }}
          // decorative: the link's accessible name must stay the label alone
          leftSection={<Icon aria-hidden focusable="false" />}
        />
      ))}
    </AppShellNavbar>
  );
};
