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
import { Anchor, Button, TextInput } from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { type FormEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';

import PageHeader from '@/components/page/PageHeader';
import table from '@/components/plugins/PluginManagement.module.css';
import { type AccessLists, fwApi,type FwStatus } from '@/config/firewall';
import { useAccess } from '@/hooks/useAccess';
import { timeAgo } from '@/utils/relativeTime';

import { AccessFields } from './AccessFields';
import classes from './Firewall.module.css';
import { FwErrorBox } from './parts';
import { refreshFirewall, useFwStatus } from './useFirewall';

const TryAddress = () => {
  const { t } = useTranslation();
  const [ip, setIp] = useState('');
  const [result, setResult] = useState<Awaited<ReturnType<typeof fwApi.testAccess>> | null>(null);
  const [error, setError] = useState<unknown>(null);
  const test = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setResult(null);
    try {
      setResult(await fwApi.testAccess(ip.trim()));
    } catch (err) {
      setError(err);
    }
  };
  return (
    <form className={table.card} onSubmit={test}>
      <h2 className={table.cardHead}>{t('firewall.access.test')}</h2>
      <div className={classes.pager} style={{ justifyContent: 'flex-start' }}>
        <TextInput aria-label={t('firewall.access.test')} placeholder="203.0.113.9" value={ip} onChange={(e) => setIp(e.currentTarget.value)} />
        <Button type="submit" variant="outline" disabled={!ip.trim()}>
          {t('firewall.access.testBtn')}
        </Button>
      </div>
      {error ? <FwErrorBox error={error} /> : null}
      {result && (
        <div className={classes.ok} role="status">
          {result.trusted
            ? t('firewall.access.trustedResult')
            : !result.refused
              ? t('firewall.access.passes')
              : t(result.enforced ? 'firewall.access.refused' : 'firewall.access.wouldRefuse', { list: result.refused })}{' '}
          {result.country ? t('firewall.access.country', { code: result.country }) : t('firewall.access.noCountry')}
        </div>
      )}
      <p className={classes.text}>
        <Anchor href="https://db-ip.com" target="_blank" rel="noreferrer" size="sm">
          {t('firewall.access.credit')}
        </Anchor>
      </p>
    </form>
  );
};

const Lists = ({ saved }: { saved: FwStatus['access'] }) => {
  const { t } = useTranslation();
  const access = useAccess();
  // the note on who changed the lists is written by the server
  const [lists, setLists] = useState<AccessLists>(() => ({ ...saved, reason: undefined, by: undefined, at: undefined }) as AccessLists);
  const [dirty, setDirty] = useState(false);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await fwApi.saveAccess(lists, reason.trim());
      setDirty(false);
      setReason('');
      await refreshFirewall();
      notifications.show({ message: t('firewall.access.saved'), color: 'green' });
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className={`${table.card} ${classes.stack}`} onSubmit={save}>
      {saved?.by && saved.at && (
        <p className={classes.text}>
          {saved.reason} {t('firewall.by', { name: saved.by, when: timeAgo(Date.parse(saved.at) / 1000) })}
        </p>
      )}
      <AccessFields
        cluster
        readOnly={!access.firewall}
        value={lists}
        onChange={(v) => {
          setLists(v);
          setDirty(true);
          setError(null);
        }}
      />
      {!!(lists.ip?.allow?.length || lists.geo?.allow?.length) && lists.mode !== 'monitor' && <div className={table.warn}>{t('firewall.access.lockout')}</div>}
      {access.firewall && (
        <>
          <TextInput label={t('firewall.reason')} description={t('firewall.reasonHint')} value={reason} maxLength={500} required onChange={(e) => setReason(e.currentTarget.value)} />
          {error ? <FwErrorBox error={error} /> : null}
          <div>
            <Button type="submit" variant="gradient" loading={busy} disabled={!dirty || !reason.trim()}>
              {t('firewall.save')}
            </Button>
          </div>
        </>
      )}
    </form>
  );
};

export const AccessPage = () => {
  const { t } = useTranslation();
  const { data, error } = useFwStatus();
  return (
    <>
      <PageHeader eyebrow={t('firewall.navGroup')} title={t('firewall.nav.access')} desc={t('firewall.access.lede')} />
      {error && <FwErrorBox error={error} fallback={t('firewall.errors.load')} />}
      {data && (
        <div className={`${classes.stack} ${classes.narrow}`}>
          <TryAddress />
          <Lists key={data.access?.at ?? 'none'} saved={data.access} />
        </div>
      )}
    </>
  );
};
