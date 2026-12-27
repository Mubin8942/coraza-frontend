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
// General: console settings an administrator can change. Saved on the
// console server for every user and every pod; the server checks them again.
import { Button, NumberInput, Select, Switch, TagsInput, TextInput } from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { useMutation } from '@tanstack/react-query';
import { useAtom } from 'jotai';
import { type FormEvent, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { AuthRequestError, type ConsoleSettings, type GeneralSettings, usersApi } from '@/config/auth';
import { openAs, setConsoleMode } from '@/config/clusters';
import { queryClient } from '@/config/global';
import { authAtom } from '@/stores/global';

import classes from './Admin.module.css';
import { consoleSettingsKey, useConsoleSettings } from './useConsoleUsers';

type Field = keyof GeneralSettings;
const FIELDS: Field[] = ['gatewayUrl', 'requireApproval', 'defaultRole', 'allowedDomains', 'sessionHours'];
const same = (a: GeneralSettings, b: GeneralSettings) => JSON.stringify(a) === JSON.stringify(b);

const Row = ({ label, hint, children }: { label: string; hint: string; children: React.ReactNode }) => (
  <div className={classes.setting}>
    <div className={classes.settingText}>
      <div className={classes.settingLabel}>{label}</div>
      <p className={classes.settingHint}>{hint}</p>
    </div>
    <div className={classes.settingControl}>{children}</div>
  </div>
);

/** What this console is, and the way to the other kind while nothing depends on it. */
const ModeRow = ({ mode, heldBy }: ConsoleSettings['console']) => {
  const { t } = useTranslation();
  const other = mode === 'central' ? 'edge' : 'central';
  const change = useMutation({
    mutationFn: () => setConsoleMode(other),
    onSuccess: () => openAs(other),
    onError: () => notifications.show({ message: t('clusters.errors.generic'), color: 'red' }),
  });
  return (
    <Row label={t(`clusters.setup.${mode === 'central' ? 'central' : 'edge'}.title`)} hint={t(heldBy ? `clusters.heldBy.${heldBy}` : 'clusters.heldBy.none')}>
      <Button variant="outline" color="dark" disabled={!!heldBy} loading={change.isPending || change.isSuccess} onClick={() => change.mutate()}>
        {t(`clusters.change.${other}`)}
      </Button>
    </Row>
  );
};

export const AdminGeneral = () => {
  const { t } = useTranslation();
  const [auth, setAuth] = useAtom(authAtom);
  const { data, error } = useConsoleSettings();
  const [form, setForm] = useState<GeneralSettings | null>(null);
  const [bad, setBad] = useState<Field | null>(null);

  useEffect(() => {
    if (data && !form) setForm(data.general);
  }, [data, form]);

  const save = useMutation({
    mutationFn: (g: GeneralSettings) => usersApi.saveGeneral(g),
    onSuccess: async (r) => {
      setForm(r.general);
      setBad(null);
      await queryClient.invalidateQueries({ queryKey: consoleSettingsKey });
      // the route Test panel uses the new gateway at once
      if (auth.status === 'authenticated') {
        setAuth({ ...auth, config: { ...auth.config, gatewayUrl: r.general.gatewayUrl } });
      }
      notifications.show({ message: t('admin.general.saved'), color: 'green' });
    },
    onError: (e) => {
      const field = e instanceof AuthRequestError ? (e.field as Field) : undefined;
      setBad(field && FIELDS.includes(field) ? field : null);
      notifications.show({ message: t('admin.general.saveFailed'), color: 'red' });
    },
  });

  if (error) return <p className={classes.empty}>{t('admin.users.errors.load')}</p>;
  if (!data || !form) return null;
  const set = <K extends Field>(k: K, v: GeneralSettings[K]) => {
    setForm({ ...form, [k]: v });
    if (bad === k) setBad(null);
  };
  const dirty = !same(form, data.general);
  const err = (k: Field) => (bad === k ? t(`admin.general.errors.${k}`) : undefined);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate(form);
  };
  // without approval a new account needs a role, or it would see nothing
  const roleRequired = !form.requireApproval;

  return (
    <form className={classes.stack} onSubmit={submit} aria-label={t('admin.tabs.general')}>
      <section className={classes.card}>
        <h2 className={classes.cardHead}>{t('admin.general.consoleTitle')}</h2>
        <ModeRow {...data.console} />
        {data.console.mode !== 'central' && <Row label={t('admin.general.gatewayUrl')} hint={t('admin.general.gatewayUrlHint')}>
          <TextInput
            value={form.gatewayUrl}
            onChange={(e) => set('gatewayUrl', e.currentTarget.value)}
            placeholder="https://dev-rbs.robi.com.bd"
            maxLength={256}
            error={err('gatewayUrl')}
            aria-label={t('admin.general.gatewayUrl')}
            spellCheck={false}
          />
        </Row>}
      </section>

      <section className={classes.card}>
        <h2 className={classes.cardHead}>{t('admin.general.microsoftTitle')}</h2>
        {!data.microsoftSignIn && <p className={classes.cardText}>{t('admin.general.microsoftOff')}</p>}
        <Row label={t('admin.general.requireApproval')} hint={t('admin.general.requireApprovalHint')}>
          <Switch
            checked={form.requireApproval}
            onChange={(e) => set('requireApproval', e.currentTarget.checked)}
            color="crimson"
            label={form.requireApproval ? t('admin.security.on') : t('admin.security.off')}
            aria-label={t('admin.general.requireApproval')}
          />
        </Row>
        <Row
          label={t('admin.general.defaultRole')}
          hint={t(form.requireApproval ? 'admin.general.defaultRoleHintApproval' : 'admin.general.defaultRoleHintAuto')}
        >
          <Select
            value={form.defaultRole ?? 'none'}
            onChange={(v) => set('defaultRole', v === 'viewer' || v === 'editor' ? v : null)}
            data={[
              ...(roleRequired ? [] : [{ value: 'none', label: t('auth.role.none') }]),
              { value: 'viewer', label: t('auth.role.viewer') },
              { value: 'editor', label: t('auth.role.editor') },
            ]}
            allowDeselect={false}
            error={err('defaultRole') ?? (roleRequired && !form.defaultRole ? t('admin.general.errors.defaultRole') : undefined)}
            aria-label={t('admin.general.defaultRole')}
          />
        </Row>
        <Row label={t('admin.general.allowedDomains')} hint={t('admin.general.allowedDomainsHint')}>
          <TagsInput
            value={form.allowedDomains}
            onChange={(v) => set('allowedDomains', v.map((d) => d.trim().toLowerCase().replace(/^@/, '')).filter(Boolean))}
            placeholder={form.allowedDomains.length ? '' : t('admin.general.allowedDomainsPlaceholder')}
            maxTags={20}
            splitChars={[',', ' ', ';']}
            clearable
            error={err('allowedDomains')}
            aria-label={t('admin.general.allowedDomains')}
          />
        </Row>
      </section>

      <section className={classes.card}>
        <h2 className={classes.cardHead}>{t('admin.general.sessionsTitle')}</h2>
        <Row label={t('admin.general.sessionHours')} hint={t('admin.general.sessionHoursHint')}>
          <NumberInput
            value={form.sessionHours}
            onChange={(v) => set('sessionHours', typeof v === 'number' ? v : Number(v) || 0)}
            min={1}
            max={24}
            step={1}
            allowDecimal={false}
            suffix={` ${t('admin.general.hours')}`}
            error={err('sessionHours')}
            aria-label={t('admin.general.sessionHours')}
          />
        </Row>
      </section>

      <div className={classes.saveBar}>
        <Button type="submit" variant="gradient" loading={save.isPending} disabled={!dirty || (roleRequired && !form.defaultRole)}>
          {t('admin.general.save')}
        </Button>
        <Button variant="outline" color="dark" disabled={!dirty || save.isPending} onClick={() => setForm(data.general)}>
          {t('admin.general.discard')}
        </Button>
        {dirty && <span className={classes.unsaved}>{t('admin.general.unsaved')}</span>}
      </div>
    </form>
  );
};
