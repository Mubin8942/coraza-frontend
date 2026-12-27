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
// Full-page explanations for a signed-in user who cannot use a page: their
// account waits for activation, has no role yet, or their role does not
// allow this page.
import { Button } from '@mantine/core';
import { useAtom } from 'jotai';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { RouteLinkBtn } from '@/components/Btn';
import { fetchMe, logout } from '@/config/auth';
import { queryClient } from '@/config/global';
import { authAtom } from '@/stores/global';
import IconHourglass from '~icons/tabler/hourglass-high';
import IconLock from '~icons/tabler/lock';
import IconUserQuestion from '~icons/tabler/user-question';

import classes from './NoAccess.module.css';

export type NoAccessReason = 'inactive' | 'noRole' | 'readOnly' | 'adminOnly' | 'firewallEvents' | 'setup';

const ICONS = { inactive: IconHourglass, noRole: IconUserQuestion, readOnly: IconLock, adminOnly: IconLock, firewallEvents: IconLock, setup: IconHourglass };

export const NoAccess = ({ reason }: { reason: NoAccessReason }) => {
  const { t } = useTranslation();
  const [auth, setAuth] = useAtom(authAtom);
  const [checking, setChecking] = useState(false);
  const Icon = ICONS[reason];
  const account = reason === 'inactive' || reason === 'noRole';
  const user = auth.status === 'authenticated' ? auth.user : null;

  // an administrator may have activated the account in the meantime
  const checkAgain = async () => {
    setChecking(true);
    try {
      const me = await fetchMe();
      if (me && auth.status === 'authenticated') setAuth({ ...auth, user: me });
      else if (!me && auth.status === 'authenticated') setAuth({ status: 'anonymous', config: auth.config });
    } finally {
      setChecking(false);
    }
  };
  const signOut = async () => {
    await logout().catch(() => undefined);
    queryClient.clear();
    if (auth.status === 'authenticated') setAuth({ status: 'anonymous', config: auth.config });
  };

  return (
    <section className={classes.wrap} aria-labelledby="no-access-title" data-reason={reason}>
      <div className={classes.card}>
        <span className={classes.icon} aria-hidden>
          <Icon />
        </span>
        <p className={classes.eyebrow}>{t(`access.${reason}.eyebrow`)}</p>
        <h1 id="no-access-title" className={classes.title}>
          {t(`access.${reason}.title`)}
          <span className={classes.dot} aria-hidden>
            .
          </span>
        </h1>
        <p className={classes.text}>{t(`access.${reason}.text`)}</p>
        {account && user && (
          <dl className={classes.who}>
            <dt>{t('access.signedInAs')}</dt>
            <dd>{user.displayName ? `${user.displayName} · ${user.name}` : user.name}</dd>
          </dl>
        )}
        <div className={classes.actions}>
          {account ? (
            <>
              <Button variant="gradient" onClick={checkAgain} loading={checking}>
                {t('access.checkAgain')}
              </Button>
              <Button variant="outline" color="dark" onClick={signOut}>
                {t('auth.user.signOut')}
              </Button>
            </>
          ) : reason === 'setup' ? (
            <Button variant="gradient" onClick={() => window.location.reload()}>
              {t('access.checkAgain')}
            </Button>
          ) : (
            <RouteLinkBtn variant="gradient" to={'/dashboard' as never}>
              {t('access.toDashboard')}
            </RouteLinkBtn>
          )}
        </div>
      </div>
    </section>
  );
};
