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
// Settings: every user's own preferences (theme, start page, rows per
// page, test gateway), their account, and what this console is. Changes
// save on their own; there is no Save button.
import { Button, Select, TextInput } from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { useNavigate } from '@tanstack/react-router';
import { useAtom } from 'jotai';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import PageHeader from '@/components/page/PageHeader';
import { AdminKey } from '@/components/page/SettingsModal';
import { logout, PAGE_SIZES, type Prefs, START_PAGES, type ThemePref } from '@/config/auth';
import { queryClient } from '@/config/global';
import { useConsoleMode } from '@/hooks/useConsoleMode';
import { usePrefs } from '@/hooks/usePrefs';
import { authAtom } from '@/stores/global';
import IconDeviceDesktop from '~icons/tabler/device-desktop';
import IconMoon from '~icons/tabler/moon';
import IconSun from '~icons/tabler/sun';

import classes from './SettingsPage.module.css';

const THEMES: { value: ThemePref; Icon: typeof IconSun }[] = [
  { value: 'light', Icon: IconSun },
  { value: 'dark', Icon: IconMoon },
  { value: 'system', Icon: IconDeviceDesktop },
];
const sha = import.meta.env.VITE_GIT_SHA;
const URL_RE = /^https?:\/\/[^\s/?#@]+(\/[^\s?#]*)?$/;

const Row = ({ label, hint, children }: { label: string; hint: string; children: React.ReactNode }) => (
  <div className={classes.row}>
    <div>
      <div className={classes.label}>{label}</div>
      <p className={classes.hint}>{hint}</p>
    </div>
    <div className={classes.control}>{children}</div>
  </div>
);

export const SettingsPage = () => {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [auth, setAuth] = useAtom(authAtom);
  const { prefs, update } = usePrefs();
  // start page, table size and gateway are about the pages of one cluster
  const mode = useConsoleMode();
  const [url, setUrl] = useState(prefs.gatewayUrl);
  const [urlError, setUrlError] = useState<string | null>(null);
  const user = auth.status === 'authenticated' ? auth.user : null;
  const config = auth.status === 'authenticated' ? auth.config : null;

  const save = async (change: Partial<Prefs>) => {
    try {
      await update(change);
      notifications.show({ id: 'prefs', message: t('prefs.saved'), color: 'green', autoClose: 1800 });
    } catch {
      notifications.show({ id: 'prefs', message: t('prefs.saveFailed'), color: 'red' });
    }
  };
  const saveUrl = () => {
    const v = url.trim().replace(/\/+$/, '');
    if (v === prefs.gatewayUrl) return;
    if (v && !URL_RE.test(v)) return setUrlError(t('prefs.gatewayUrlError'));
    setUrlError(null);
    setUrl(v);
    void save({ gatewayUrl: v });
  };
  const signOut = async () => {
    await logout().catch(() => undefined);
    queryClient.clear();
    if (auth.status === 'authenticated') setAuth({ status: 'anonymous', config: auth.config });
  };
  const roleKey = user ? (!user.active ? 'pending' : (user.role ?? 'none')) : 'admin';

  return (
    <>
      <PageHeader eyebrow={t('prefs.eyebrow')} title={t('prefs.title')} desc={t('prefs.lede')} />
      <div className={classes.stack}>
        <section className={classes.card} aria-labelledby="prefs-appearance">
          <h2 id="prefs-appearance" className={classes.head}>
            {t('prefs.appearance')}
          </h2>
          <div className={classes.label}>{t('prefs.theme')}</div>
          <p className={classes.hint}>{t('prefs.themeHint')}</p>
          <div className={classes.themes} role="radiogroup" aria-label={t('prefs.theme')}>
            {THEMES.map(({ value, Icon }) => (
              <button
                key={value}
                type="button"
                role="radio"
                aria-checked={prefs.theme === value}
                className={classes.theme}
                data-active={prefs.theme === value || undefined}
                onClick={() => prefs.theme !== value && save({ theme: value })}
              >
                <span className={classes.preview} data-preview={value} aria-hidden>
                  <span className={classes.pBar} />
                  <span className={classes.pSide} />
                  <span className={classes.pLine} />
                  <span className={classes.pLine} data-short />
                </span>
                <span className={classes.themeName}>
                  <Icon aria-hidden />
                  {t(`prefs.themes.${value}`)}
                </span>
              </button>
            ))}
          </div>
        </section>

        {mode !== 'central' && <section className={classes.card} aria-labelledby="prefs-work">
          <h2 id="prefs-work" className={classes.head}>
            {t('prefs.preferences')}
          </h2>
          <Row label={t('prefs.startPage')} hint={t('prefs.startPageHint')}>
            <Select
              value={prefs.startPage}
              onChange={(v) => v && v !== prefs.startPage && save({ startPage: v as Prefs['startPage'] })}
              data={START_PAGES.map((p) => ({ value: p, label: t(`prefs.pages.${p.slice(1) as 'dashboard'}`) }))}
              allowDeselect={false}
              aria-label={t('prefs.startPage')}
            />
          </Row>
          <Row label={t('prefs.pageSize')} hint={t('prefs.pageSizeHint')}>
            <Select
              value={String(prefs.pageSize)}
              onChange={(v) => v && Number(v) !== prefs.pageSize && save({ pageSize: Number(v) as Prefs['pageSize'] })}
              data={PAGE_SIZES.map((n) => ({ value: String(n), label: t('prefs.rows', { count: n }) }))}
              allowDeselect={false}
              aria-label={t('prefs.pageSize')}
            />
          </Row>
          <Row label={t('prefs.gatewayUrl')} hint={t('prefs.gatewayUrlHint')}>
            <TextInput
              value={url}
              onChange={(e) => {
                setUrl(e.currentTarget.value);
                setUrlError(null);
              }}
              onBlur={saveUrl}
              onKeyDown={(e) => e.key === 'Enter' && saveUrl()}
              placeholder={config?.gatewayUrl || 'https://dev-rbs.robi.com.bd'}
              description={config?.gatewayUrl && !url ? t('prefs.gatewayUrlDefault', { url: config.gatewayUrl }) : undefined}
              error={urlError}
              maxLength={256}
              spellCheck={false}
              aria-label={t('prefs.gatewayUrl')}
            />
          </Row>
        </section>}

        {user && (
          <section className={classes.card} aria-labelledby="prefs-account">
            <h2 id="prefs-account" className={classes.head}>
              {t('prefs.account')}
            </h2>
            <dl className={classes.facts}>
              {user.displayName && (
                <>
                  <dt>{t('prefs.name')}</dt>
                  <dd>{user.displayName}</dd>
                </>
              )}
              <dt>{t('prefs.signedInAs')}</dt>
              <dd>{user.name}</dd>
              <dt>{t('prefs.role')}</dt>
              <dd>
                <span className={classes.role} data-role={roleKey}>
                  {t(`auth.role.${roleKey}`)}
                </span>
              </dd>
              <dt>{t('prefs.signInMethod')}</dt>
              <dd>{user.source === 'azure' ? t('auth.user.viaMicrosoft') : t('auth.user.localAccount')}</dd>
            </dl>
            <div className={classes.actions}>
              {user.source === 'local' && (
                <Button
                  variant="outline"
                  color="dark"
                  onClick={() => navigate({ to: '/login', search: { step: 'change', redirect: '/settings' } })}
                >
                  {t('auth.user.changePassword')}
                </Button>
              )}
              <Button variant="light" color="crimson" onClick={signOut}>
                {t('auth.user.signOut')}
              </Button>
            </div>
          </section>
        )}

        {auth.status === 'legacy' && (
          <section className={classes.card}>
            <h2 className={classes.head}>{t('prefs.connection')}</h2>
            <AdminKey />
          </section>
        )}

        <section className={classes.card} aria-labelledby="prefs-about">
          <h2 id="prefs-about" className={classes.head}>
            {t('prefs.about')}
          </h2>
          <dl className={classes.facts}>
            <dt>{t('prefs.version')}</dt>
            <dd>{config?.version || '–'}</dd>
            <dt>{t('settings.ui-commit-sha')}</dt>
            <dd className={classes.mono}>{sha || t('prefs.unknown')}</dd>
          </dl>
        </section>
      </div>
    </>
  );
};
