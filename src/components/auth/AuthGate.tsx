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
// Decides, once per page load, whether the console server is present and
// whether the browser is signed in, then keeps the user on the sign-in
// page until it is.
import { Center, Loader } from '@mantine/core';
import { useNavigate, useRouterState } from '@tanstack/react-router';
import { useAtomValue } from 'jotai';
import { type ReactNode, useEffect } from 'react';
import { useTranslation } from 'react-i18next';

import { BASE_PATH } from '@/config/constant';
import { queryClient } from '@/config/global';
import { authAtom } from '@/stores/global';

const stripBase = (p: string) =>
  p === BASE_PATH ? '/' : p.startsWith(`${BASE_PATH}/`) ? p.slice(BASE_PATH.length) : p;

export const AuthGate = ({ children }: { children: ReactNode }) => {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const auth = useAtomValue(authAtom);
  const { pathname, search } = useRouterState({
    select: (s) => ({ pathname: stripBase(s.location.pathname), search: s.location.searchStr }),
  });
  const onLogin = pathname === '/login';

  useEffect(() => {
    if (onLogin) return;
    const needsLogin =
      auth.status === 'anonymous' ||
      (auth.status === 'authenticated' && auth.user.mustChangePassword);
    if (needsLogin) {
      // drop cached data from the previous session before anyone else sees it
      queryClient.clear();
      navigate({ to: '/login', search: { redirect: `${pathname}${search}` }, replace: true });
    }
  }, [auth, onLogin, pathname, search, navigate]);

  if (auth.status === 'loading') {
    return (
      <Center h="100vh" aria-busy="true" aria-label={t('auth.loading')}>
        <Loader color="crimson" size="sm" />
      </Center>
    );
  }
  if (!onLogin && auth.status !== 'legacy' && auth.status !== 'authenticated') return null;
  if (!onLogin && auth.status === 'authenticated' && auth.user.mustChangePassword) return null;
  return <>{children}</>;
};
