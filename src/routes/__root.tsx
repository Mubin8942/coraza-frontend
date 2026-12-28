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
import { AppShell, useMantineColorScheme } from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { ReactQueryDevtools } from '@tanstack/react-query-devtools';
import {
  createRootRoute,
  type ErrorComponentProps,
  HeadContent,
  Navigate,
  Outlet,
  useRouterState,
} from '@tanstack/react-router';
import { TanStackRouterDevtools } from '@tanstack/react-router-devtools';
import { useAtomValue } from 'jotai';
import { useEffect } from 'react';
import { I18nextProvider } from 'react-i18next';

import { NoAccess } from '@/components/access/NoAccess';
import { AuthGate } from '@/components/auth/AuthGate';
import { ClusterAway, ClusterGate } from '@/components/clusters/CurrentCluster';
import { SetupPage } from '@/components/clusters/SetupPage';
import { SwitchBanner } from '@/components/firewall/parts';
import { Header } from '@/components/Header';
import { Navbar } from '@/components/Navbar';
import { PageError } from '@/components/page/PageError';
import { SettingsModal } from '@/components/page/SettingsModal';
import { CLUSTER_ID, currentClusterAtom, pagePath } from '@/config/cluster';
import {
  APPSHELL_HEADER_HEIGHT,
  APPSHELL_NAVBAR_WIDTH,
  BASE_PATH,
} from '@/config/constant';
import i18n from '@/config/i18n';
import { useAccess } from '@/hooks/useAccess';
import { useConsoleMode } from '@/hooks/useConsoleMode';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { usePrefs } from '@/hooks/usePrefs';
import { authAtom } from '@/stores/global';

/** What a Central console has pages for; the rest needs a gateway. */
const CENTRAL_PAGES = /^\/(dashboard|clusters|settings|firewall(\/events)?|ai-shield(\/(events|engine))?|admin(\/(general|security|user-management|clusters))?)?\/?$/;

const LeaveCluster = ({ to }: { to: string }) => {
  useEffect(() => window.location.replace(`${BASE_PATH}${to}`), [to]);
  return null;
};

/**
 * The page, or why this user cannot see it. The console server refuses the
 * same things; this only spares the user a page of failing requests.
 */
const Page = ({ path }: { path: string }) => {
  const access = useAccess();
  const mode = useConsoleMode();
  if (access.blocked) return <NoAccess reason={access.blocked} />;
  if (mode === 'unset') return access.manageUsers ? <SetupPage /> : <NoAccess reason="setup" />;
  if (CLUSTER_ID) {
    // this console is no Central (any more), or the page is Central's own
    if (mode !== 'central') return <LeaveCluster to="/" />;
    if (/^\/(admin|clusters)(\/|$)/.test(path)) return <LeaveCluster to={path} />;
  } else if (mode === 'central' ? !CENTRAL_PAGES.test(path) : /^(\/admin)?\/clusters(\/|$)/.test(path)) return <Navigate to="/" replace />;
  // add pages are for roles that may add (opened by URL or a bookmark)
  if (/\/add$/.test(path) && !access.add) return <NoAccess reason="readOnly" />;
  if ((path === '/admin' || path.startsWith('/admin/')) && !access.manageUsers) {
    return <NoAccess reason="adminOnly" />;
  }
  if (path.startsWith('/firewall/events') && !access.events) return <NoAccess reason="firewallEvents" />;
  if (path.startsWith('/ai-shield/engine') && !access.manageUsers) return <NoAccess reason="adminOnly" />;
  if (path.startsWith('/custom_plugins/add') && !access.code) return <NoAccess reason="adminOnly" />;
  return <Outlet />;
};

const RootShell = () => {
  const [opened, { toggle }] = useDisclosure(false);
  const access = useAccess();
  const path = useRouterState({ select: (s) => pagePath(s.location.pathname) });
  useDocumentTitle();
  // an account without access gets no navigation, only the explanation
  const mode = useConsoleMode();
  const inCluster = CLUSTER_ID !== null && mode === 'central' && !access.blocked;
  // the menu of a cluster asks that cluster: only once it is known
  const known = useAtomValue(currentClusterAtom) !== null;
  const navbar = !access.blocked && mode !== 'unset' && (!inCluster || known);
  return (
    <>
      <HeadContent />
      <AppShell
        header={{ height: APPSHELL_HEADER_HEIGHT }}
        navbar={{
          width: APPSHELL_NAVBAR_WIDTH,
          breakpoint: 'sm',
          collapsed: { mobile: !opened, desktop: !navbar },
        }}
        padding="md"
      >
        <Header opened={opened} toggle={toggle} />

        {navbar && <Navbar />}

        <AppShell.Main>
          {inCluster ? (
            <ClusterGate>
              <ClusterAway />
              <SwitchBanner />
              <Page path={path} />
            </ClusterGate>
          ) : (
            <>
              {navbar && <SwitchBanner />}
              <Page path={path} />
            </>
          )}
        </AppShell.Main>
      </AppShell>
      {import.meta.env.MODE !== 'test' && (
        <>
          <TanStackRouterDevtools />
          <ReactQueryDevtools initialIsOpen={false} />
        </>
      )}
      <SettingsModal />
    </>
  );
};

/**
 * Applies the theme from Settings. The sign-in page keeps its light design;
 * the console follows the signed-in user's choice (or the system).
 */
const ThemeSync = ({ onLogin }: { onLogin: boolean }) => {
  const { setColorScheme } = useMantineColorScheme();
  const auth = useAtomValue(authAtom);
  const { prefs } = usePrefs();
  const known = auth.status === 'authenticated' || auth.status === 'legacy';
  useEffect(() => {
    if (onLogin) setColorScheme('light');
    else if (known) setColorScheme(prefs.theme === 'system' ? 'auto' : prefs.theme);
  }, [onLogin, known, prefs.theme, setColorScheme]);
  return null;
};

const Root = () => {
  const isLogin = useRouterState({
    select: (s) => s.matches.some((m) => m.routeId === '/login'),
  });
  // on the way to the sign-in page the address changes first: the shell would
  // take it for a page that is not there, and lead away from it again
  const toLogin = useRouterState({ select: (s) => pagePath(s.location.pathname) === '/login' });
  return (
    <I18nextProvider i18n={i18n}>
      <ThemeSync onLogin={isLogin} />
      <AuthGate>{isLogin ? <Outlet /> : toLogin ? null : <RootShell />}</AuthGate>
    </I18nextProvider>
  );
};

/**
 * Loader/render failures land here when no child route handles them.
 * The settings modal must stay mounted: on a fresh install every request
 * 401s until the admin key is entered, and the modal is the only way in.
 */
const RootError = (props: ErrorComponentProps) => (
  <I18nextProvider i18n={i18n}>
    <PageError {...props} />
    <SettingsModal />
  </I18nextProvider>
);

export const Route = createRootRoute({
  component: Root,
  errorComponent: RootError,
});
