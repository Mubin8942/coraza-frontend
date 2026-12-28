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

import { useConsoleUsers } from '@/components/admin/useConsoleUsers';
import { useFwStatus, useHasFirewall } from '@/components/firewall/useFirewall';
import { CLUSTER_ID, pagePath } from '@/config/cluster';
import { BASE_PATH } from '@/config/constant';
import { type NavIcon, navRoutes } from '@/config/navRoutes';
import { useAccess } from '@/hooks/useAccess';
import { useAllClusters } from '@/hooks/useConsoleMode';
import IconTuning from '~icons/tabler/adjustments';
import IconAiShield from '~icons/tabler/brain';
import IconDashboard from '~icons/tabler/layout-dashboard';
import IconEvents from '~icons/tabler/list-search';
import IconAccess from '~icons/tabler/map-pin-off';
import IconSwitch from '~icons/tabler/power';
import IconBindings from '~icons/tabler/route-alt-left';
import IconPolicies from '~icons/tabler/shield-cog';
import IconAdmin from '~icons/tabler/shield-lock';
import IconClusters from '~icons/tabler/topology-star-3';
import IconFirewall from '~icons/tabler/wall';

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
  activeOptions?: { exact?: boolean };
}

export const NavbarLink: FC<NavbarLinkProps> = (props) => {
  return <CreatedLinkComponent key={props.to} href={props.to} {...props} />;
};

const linkClasses = {
  root: classes.link,
  label: classes.label,
  section: classes.section,
};

/** The Admin Area is Central's own: from a cluster, the way there leaves the cluster. */
const AdminLink: FC<NavLinkProps> = (props) =>
  CLUSTER_ID ? <NavLink component="a" href={`${BASE_PATH}/admin/general`} {...props} /> : <NavbarLink to="/admin/general" {...props} />;

/** Bottom of the sidebar, administrators only. */
const AdminAreaLink = ({ active }: { active: boolean }) => {
  const { t } = useTranslation();
  const { data } = useConsoleUsers();
  const pending = data?.users.filter((u) => !u.active).length ?? 0;
  return (
    <div className={classes.admin}>
      <p className={classes.group}>{t('admin.navGroup')}</p>
      <AdminLink
        active={active}
        label={t('admin.title')}
        classNames={linkClasses}
        leftSection={<IconAdmin aria-hidden focusable="false" />}
        rightSection={
          pending > 0 ? (
            <span className={classes.badge} title={t(pending === 1 ? 'admin.pendingBadge_one' : 'admin.pendingBadge_other', { count: pending })}>
              {pending}
            </span>
          ) : undefined
        }
      />
    </div>
  );
};

const ALERT = '!';
const FIREWALL = [
  { key: 'overview', to: '/firewall', icon: IconFirewall },
  { key: 'policies', to: '/firewall/policies', icon: IconPolicies },
  { key: 'bindings', to: '/firewall/bindings', icon: IconBindings },
  { key: 'events', to: '/firewall/events', icon: IconEvents },
  { key: 'access', to: '/firewall/access', icon: IconAccess },
  { key: 'switch', to: '/firewall/switch', icon: IconSwitch },
] as const;

const FirewallLinks = ({ path, events }: { path: string; events: boolean }) => {
  const { t } = useTranslation();
  const thrown = useFwStatus().data?.switch.mode;
  return (
    <div className={classes.firewall}>
      <p className={classes.group}>{t('firewall.navGroup')}</p>
      {FIREWALL.filter((f) => f.key !== 'events' || events).map(({ key, to, icon: Icon }) => (
        <NavbarLink
          key={key}
          to={to}
          // the router marks a link active for every page below it
          activeOptions={{ exact: to === '/firewall' }}
          active={to === '/firewall' ? path === to || path === `${to}/` : path === to || path.startsWith(`${to}/`)}
          label={t(`firewall.nav.${key}`)}
          classNames={linkClasses}
          leftSection={<Icon aria-hidden focusable="false" />}
          rightSection={
            key === 'switch' && (thrown === 'monitor' || thrown === 'off') ? (
              <span className={classes.badge} title={t(`firewall.banner.${thrown}`)}>{ALERT}</span>
            ) : undefined
          }
        />
      ))}
    </div>
  );
};

const AI_SHIELD = [
  { key: 'overview', to: '/ai-shield', icon: IconAiShield },
  { key: 'events', to: '/ai-shield/events', icon: IconEvents },
  { key: 'tuning', to: '/ai-shield/tuning', icon: IconTuning },
] as const;

/** AI Shield, the second engine: a group of its own, below the firewall's. */
const AiShieldLinks = ({ path, events }: { path: string; events: boolean }) => {
  const { t } = useTranslation();
  return (
    <div className={classes.firewall}>
      <p className={classes.group}>{t('ai.navGroup')}</p>
      {AI_SHIELD.filter((f) => f.key !== 'events' || events).map(({ key, to, icon: Icon }) => (
        <NavbarLink
          key={key}
          to={to}
          activeOptions={{ exact: to === '/ai-shield' }}
          active={to === '/ai-shield' ? path === to || path === `${to}/` : path === to || path.startsWith(`${to}/`)}
          label={t(`ai.nav.${key}`)}
          classNames={linkClasses}
          leftSection={<Icon aria-hidden focusable="false" />}
        />
      ))}
    </div>
  );
};

/** Central's own pages of one kind, about all clusters. */
const LinkGroup = ({ title, path, links }: { title: string; path: string; links: { to: string; label: string; icon: NavIcon }[] }) => (
  <div className={classes.firewall}>
    <p className={classes.group}>{title}</p>
    {links.map(({ to, label, icon: Icon }) => (
      <NavbarLink key={to} to={to} activeOptions={{ exact: true }} active={path.replace(/\/$/, '') === to} label={label} classNames={linkClasses} leftSection={<Icon aria-hidden focusable="false" />} />
    ))}
  </div>
);

export const Navbar = () => {
  const { t } = useTranslation();
  const path = useRouterState({ select: (st) => pagePath(st.location.pathname) });
  const isUnder = (prefix: string) => path === prefix || path.startsWith(`${prefix}/`);
  const access = useAccess();
  const hasFirewall = useHasFirewall();
  const central = useAllClusters();
  return (
    <AppShellNavbar style={{ overflowY: 'auto' }}>
      {central && (
        <>
          <NavbarLink to="/dashboard" active={isUnder('/dashboard')} label={t('sources.dashboard')} classNames={linkClasses} leftSection={<IconDashboard aria-hidden focusable="false" />} />
          <NavbarLink to="/clusters" active={isUnder('/clusters')} label={t('clusters.title')} classNames={linkClasses} leftSection={<IconClusters aria-hidden focusable="false" />} />
          <LinkGroup
            title={t('firewall.navGroup')}
            path={path}
            links={[
              { to: '/firewall', label: t('firewall.nav.overview'), icon: IconFirewall },
              ...(access.events ? [{ to: '/firewall/events', label: t('firewall.nav.events'), icon: IconEvents }] : []),
            ]}
          />
          <LinkGroup
            title={t('ai.navGroup')}
            path={path}
            links={[
              { to: '/ai-shield', label: t('ai.nav.overview'), icon: IconAiShield },
              ...(access.events ? [{ to: '/ai-shield/events', label: t('ai.nav.events'), icon: IconEvents }] : []),
            ]}
          />
        </>
      )}
      {!central && navRoutes
        .filter((r) => !r.needsConsole || hasFirewall)
        .map(({ icon: Icon, activePaths, to, label }) => (
        <NavbarLink
          to={to}
          key={to}
          active={(activePaths ?? [to]).some(isUnder)}
          label={t(`sources.${label}`)}
          classNames={linkClasses}
          // decorative: the link's accessible name must stay the label alone
          leftSection={<Icon aria-hidden focusable="false" />}
        />
      ))}
      {hasFirewall && <FirewallLinks path={path} events={access.events} />}
      {hasFirewall && <AiShieldLinks path={path} events={access.events} />}
      {access.manageUsers && <AdminAreaLink active={isUnder('/admin')} />}
    </AppShellNavbar>
  );
};
