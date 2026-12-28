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
import { Button, Radio, Stack, Textarea, TextInput } from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { type FormEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';

import PageHeader from '@/components/page/PageHeader';
import table from '@/components/plugins/PluginManagement.module.css';
import { fwApi, type SwitchMode } from '@/config/firewall';
import { useAccess } from '@/hooks/useAccess';
import { timeAgo } from '@/utils/relativeTime';

import classes from './Firewall.module.css';
import { FwErrorBox, ModeBadge } from './parts';
import { refreshFirewall, useFwStatus } from './useFirewall';

const OPTIONS: SwitchMode[] = ['none', 'monitor', 'off'];

export const SwitchPage = () => {
  const { t } = useTranslation();
  const access = useAccess();
  const { data, error } = useFwStatus();
  const [mode, setMode] = useState<SwitchMode | null>(null);
  const [reason, setReason] = useState('');
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<unknown>(null);

  const now = data?.switch;
  const next = mode ?? now?.mode ?? 'none';
  // stopping protection is typed out; returning to normal is not
  const ready = !!now && next !== now.mode && (next === 'none' || (reason.trim() !== '' && typed.trim().toLowerCase() === next));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ready || busy) return;
    setBusy(true);
    setFailed(null);
    try {
      await fwApi.setSwitch(next, reason.trim());
      await refreshFirewall();
      setMode(null);
      setReason('');
      setTyped('');
      notifications.show({ message: t('firewall.switch.saved'), color: 'green' });
    } catch (err) {
      setFailed(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader eyebrow={t('firewall.navGroup')} title={t('firewall.nav.switch')} desc={t('firewall.switch.lede')} />
      {error && <FwErrorBox error={error} fallback={t('firewall.errors.load')} />}
      {now && (
        <form className={`${classes.stack} ${classes.narrow}`} onSubmit={submit}>
          <section className={table.card}>
            <h2 className={table.cardHead}>{t('firewall.switch.now')}</h2>
            <p className={classes.text}>
              <ModeBadge mode={now.mode} /> {now.reason}{' '}
              {now.by && now.at && t('firewall.by', { name: now.by, when: timeAgo(Date.parse(now.at) / 1000) })}
            </p>
          </section>
          {access.firewall ? (
            <section className={table.card}>
              <Radio.Group value={next} onChange={(v) => setMode(v as SwitchMode)} aria-label={t('firewall.nav.switch')}>
                <Stack gap="sm">
                  {OPTIONS.map((o) => (
                    <Radio key={o} value={o} color="crimson" label={t(`firewall.switch.options.${o}`)} />
                  ))}
                </Stack>
              </Radio.Group>
              {next !== now.mode && (
                <>
                  <Textarea mt="md" label={t('firewall.reason')} description={t('firewall.reasonHint')} value={reason} maxLength={500} required={next !== 'none'} onChange={(e) => setReason(e.currentTarget.value)} />
                  {next !== 'none' && (
                    <TextInput mt="md" label={t('firewall.switch.confirm', { word: next })} value={typed} autoComplete="off" onChange={(e) => setTyped(e.currentTarget.value)} />
                  )}
                </>
              )}
              {failed ? <FwErrorBox error={failed} /> : null}
              <div className={table.foot}>
                <Button type="submit" variant="gradient" disabled={!ready} loading={busy}>
                  {t('firewall.switch.apply')}
                </Button>
              </div>
            </section>
          ) : (
            <p className={classes.text}>{t('firewall.switch.adminOnly')}</p>
          )}
        </form>
      )}
    </>
  );
};
