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
// Admin Area > Coraza Engine and AI Shield Engine: where this console finds
// the gateway, the event store and the engines. Each connection is tested by
// the server before it is saved.
import { Button, Checkbox, PasswordInput, Textarea, TextInput } from '@mantine/core';
import { modals } from '@mantine/modals';
import { notifications } from '@mantine/notifications';
import { useMutation, useQuery } from '@tanstack/react-query';
import { type FormEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';

import fw from '@/components/firewall/Firewall.module.css';
import table from '@/components/plugins/PluginManagement.module.css';
import {
  type Connection,
  ConnectionError,
  type ConnectionForm,
  type ConnectionKind,
  type Connections,
  connectionsApi,
  type ConnectionTest,
  formOf,
  keepsSecret,
  testErrorKey,
} from '@/config/connections';
import { queryClient } from '@/config/global';
import { useAccess } from '@/hooks/useAccess';

import classes from './Connections.module.css';

const KEY = ['connections'] as const;
const STATUS_KEY = ['connections', 'status'] as const;
const FIELDS = ['url', 'key', 'user', 'password', 'ca', 'name', 'environment'] as const;
const PLACEHOLDER: Record<ConnectionKind, string> = {
  gateway: 'http://coraza-backend-admin:9180',
  events: 'https://coraza-opensearch:9200',
  engine: 'http://coraza-engine:9465',
  appsec: 'http://coraza-appsec:9467',
};

const useConnections = () => {
  const { manageUsers } = useAccess();
  return useQuery({ queryKey: KEY, queryFn: connectionsApi.get, enabled: manageUsers, retry: false });
};
const useConnectionStatus = (enabled: boolean) => useQuery({ queryKey: STATUS_KEY, queryFn: connectionsApi.status, enabled, refetchInterval: 60_000, retry: false });

/** After a change, every page reads from somewhere else. */
const changed = async (next: Connections) => {
  queryClient.setQueryData(KEY, next);
  await queryClient.invalidateQueries({ predicate: (q) => q.queryKey[0] !== KEY[0] || q.queryKey[1] === 'status' });
};

const useErrorText = () => {
  const { t } = useTranslation();
  return (e: unknown): { field?: string; message: string } => {
    if (!(e instanceof ConnectionError)) return { message: t('admin.connections.errors.generic') };
    const detail = e.detail;
    if (e.code === 'test_failed' && typeof detail === 'object') return { message: t(`admin.connections.test.${testErrorKey(detail)}`, { status: detail.status }) };
    const field = typeof detail === 'string' ? detail : undefined;
    if (e.code === 'secret_required') return { field, message: t(`admin.connections.errors.secret_${field === 'key' ? 'key' : 'password'}`) };
    const invalid = e.code === 'invalid_request' && FIELDS.find((k) => k === field);
    if (invalid) return { field, message: t(`admin.connections.errors.${invalid}`) };
    if (e.code === 'changed') queryClient.invalidateQueries({ queryKey: KEY });
    const known = (['changed', 'no_encryption_key'] as const).find((k) => k === e.code);
    return { message: t(`admin.connections.errors.${known ?? 'generic'}`) };
  };
};

const StateBadge = ({ kind, c, r }: { kind: ConnectionKind; c?: Connection; r?: ConnectionTest }) => {
  const { t } = useTranslation();
  if (!c) return <span className={fw.badge} data-tone="info">{t('admin.connections.state.none')}</span>;
  if (c.unreadable) return <span className={fw.badge} data-tone="bad">{t('admin.connections.state.unreadable')}</span>;
  if (!r) return <span className={fw.badge} data-tone="info">{t('admin.connections.state.checking')}</span>;
  if (!r.ok) return <span className={fw.badge} data-tone="bad">{t('admin.connections.state.failed')}</span>;
  if (kind === 'engine' || kind === 'appsec') {
    return (
      <span className={fw.badge} data-tone={r.ready === r.engines ? 'ok' : 'warn'}>
        {t('admin.connections.state.ready', { ready: r.ready, total: r.engines })}
      </span>
    );
  }
  return <span className={fw.badge} data-tone="ok">{t('admin.connections.state.ok')}</span>;
};

/** What a test found, line by line. */
const TestResult = ({ kind, r }: { kind: ConnectionKind; r: ConnectionTest }) => {
  const { t } = useTranslation();
  if (!r.ok) {
    return (
      <div className={table.error} role="alert">
        {t(`admin.connections.test.${testErrorKey(r)}`, { status: r.status })}
      </div>
    );
  }
  const lines = [t('admin.connections.test.reached', { ms: r.ms })];
  if (kind === 'gateway') lines.push(t('admin.connections.test.routes', { n: r.routes }));
  if (kind === 'events') lines.push(t('admin.connections.test.version', { version: r.version }));
  if (r.addresses) lines.push(t(r.engines === 1 ? 'admin.connections.test.engines_one' : 'admin.connections.test.engines_other', { count: r.engines, list: r.addresses.join(', ') }));
  if (kind === 'engine') lines.push(t('admin.connections.test.coraza', { version: r.version, crs: r.crs?.join(', ') }));
  if (r.engines !== undefined && r.ready !== r.engines) lines.push(t('admin.connections.test.notReady', { ready: r.ready, total: r.engines }));
  return (
    <ul className={classes.result} role="status">
      {lines.map((l) => (
        <li key={l}>{l}</li>
      ))}
    </ul>
  );
};

const ConnectionEditor = ({ kind, data, onClose }: { kind: ConnectionKind; data: Connections; onClose: () => void }) => {
  const { t } = useTranslation();
  const errorText = useErrorText();
  const saved = data.items[kind];
  const [form, setForm] = useState<ConnectionForm>({ url: saved?.url ?? '', user: saved?.user ?? '', verify: saved?.verify ?? true, ca: saved?.ca ?? '', key: '', password: '' });
  const [tested, setTested] = useState<ConnectionTest | null>(null);
  const [problem, setProblem] = useState<{ field?: string; message: string } | null>(null);
  const set = (change: Partial<ConnectionForm>) => {
    setForm({ ...form, ...change });
    setTested(null);
    setProblem(null);
  };
  const onError = (e: unknown) => {
    setTested(null);
    setProblem(errorText(e));
  };
  const test = useMutation({ mutationFn: () => connectionsApi.test(kind, formOf(kind, form)), onSuccess: (r) => (setProblem(null), setTested(r)), onError });
  const save = useMutation({
    mutationFn: () => connectionsApi.save(kind, formOf(kind, form), data.revision),
    onSuccess: async ({ items, cluster, revision, canSave }) => {
      onClose();
      notifications.show({ message: t('admin.connections.saved'), color: 'green' });
      await changed({ items, cluster, revision, canSave });
    },
    onError,
  });
  const err = (field: string) => (problem?.field === field ? problem.message : undefined);
  const keep = keepsSecret(kind, saved, form);
  const busy = test.isPending || save.isPending;
  const secretHint = keep ? t('admin.connections.keep') : saved?.hasSecret ? t('admin.connections.again') : undefined;
  return (
    <form
      className={table.card}
      aria-label={t(`admin.connections.${saved ? 'editTitle' : 'addTitle'}`, { name: t(`admin.connections.kind.${kind}`) })}
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <h2 className={table.cardHead}>{t(`admin.connections.${saved ? 'editTitle' : 'addTitle'}`, { name: t(`admin.connections.kind.${kind}`) })}</h2>
      <p className={fw.text}>{t(`admin.connections.hint.${kind}`)}</p>
      <div className={classes.fields}>
        <TextInput
          label={t('admin.connections.address')}
          value={form.url}
          onChange={(e) => set({ url: e.currentTarget.value })}
          placeholder={PLACEHOLDER[kind]}
          maxLength={256}
          error={err('url')}
          spellCheck={false}
          autoFocus
        />
        {kind === 'gateway' && (
          <PasswordInput label={t('admin.connections.key')} description={secretHint} value={form.key} onChange={(e) => set({ key: e.currentTarget.value })} maxLength={512} error={err('key')} autoComplete="off" />
        )}
        {kind === 'events' && (
          <>
            <div className={classes.pair}>
              <TextInput label={t('admin.connections.user')} value={form.user} onChange={(e) => set({ user: e.currentTarget.value })} maxLength={128} error={err('user')} autoComplete="off" spellCheck={false} />
              <PasswordInput label={t('admin.connections.password')} description={secretHint} value={form.password} onChange={(e) => set({ password: e.currentTarget.value })} maxLength={512} error={err('password')} autoComplete="new-password" />
            </div>
            {form.url.trim().startsWith('https:') && (
              <>
                <Checkbox label={t('admin.connections.verify')} description={t('admin.connections.verifyHint')} checked={form.verify !== false} onChange={(e) => set({ verify: e.currentTarget.checked })} color="crimson" />
                {form.verify !== false && (
                  <Textarea label={t('admin.connections.ca')} description={t('admin.connections.caHint')} value={form.ca} onChange={(e) => set({ ca: e.currentTarget.value })} placeholder="-----BEGIN CERTIFICATE-----" autosize minRows={2} maxRows={8} error={err('ca')} spellCheck={false} />
                )}
              </>
            )}
          </>
        )}
      </div>
      {tested && <TestResult kind={kind} r={tested} />}
      {problem && !problem.field && (
        <div className={table.error} role="alert">
          {problem.message}
        </div>
      )}
      <div className={classes.actions}>
        <Button type="submit" variant="gradient" loading={save.isPending} disabled={!form.url.trim() || busy}>
          {t('admin.connections.save')}
        </Button>
        <Button variant="outline" loading={test.isPending} disabled={!form.url.trim() || busy} onClick={() => test.mutate()}>
          {t('admin.connections.testButton')}
        </Button>
        <Button variant="subtle" color="dark" disabled={busy} onClick={onClose}>
          {t('admin.connections.cancel')}
        </Button>
      </div>
    </form>
  );
};

const ClusterEditor = ({ data }: { data: Connections }) => {
  const { t } = useTranslation();
  const errorText = useErrorText();
  const [form, setForm] = useState(data.cluster);
  const save = useMutation({
    mutationFn: () => connectionsApi.saveCluster(form, data.revision),
    onSuccess: (next) => {
      queryClient.setQueryData(KEY, next);
      setForm(next.cluster);
      notifications.show({ message: t('admin.connections.saved'), color: 'green' });
    },
  });
  const problem = save.error ? errorText(save.error) : null;
  const dirty = form.name !== data.cluster.name || form.environment !== data.cluster.environment;
  return (
    <form
      className={table.card}
      aria-label={t('admin.connections.cluster.title')}
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <h2 className={table.cardHead}>{t('admin.connections.cluster.title')}</h2>
      <div className={classes.cluster}>
        <TextInput label={t('admin.connections.cluster.name')} value={form.name} onChange={(e) => setForm({ ...form, name: e.currentTarget.value })} placeholder="dev-rbs" maxLength={64} error={problem?.field === 'name' && problem.message} disabled={!data.canSave} />
        <TextInput label={t('admin.connections.cluster.environment')} value={form.environment} onChange={(e) => setForm({ ...form, environment: e.currentTarget.value })} placeholder={t('admin.connections.cluster.environmentExample')} maxLength={64} disabled={!data.canSave} />
        <Button type="submit" variant="outline" loading={save.isPending} disabled={!dirty}>
          {t('admin.connections.save')}
        </Button>
      </div>
      {problem && problem.field !== 'name' && (
        <div className={table.error} role="alert">
          {problem.message}
        </div>
      )}
    </form>
  );
};

/** The connections of one Admin Area tab, with the form to add or change one below them. */
export const ConnectionsCard = ({ kinds, cluster = false }: { kinds: ConnectionKind[]; cluster?: boolean }) => {
  const { t } = useTranslation();
  const { data, error } = useConnections();
  const any = !!data && kinds.some((k) => data.items[k]);
  const status = useConnectionStatus(any);
  const [editing, setEditing] = useState<ConnectionKind | null>(null);
  const errorText = useErrorText();
  const remove = useMutation({
    mutationFn: (kind: ConnectionKind) => connectionsApi.remove(kind, data?.revision ?? 0),
    onSuccess: changed,
    onError: (e) => notifications.show({ message: errorText(e).message, color: 'red' }),
  });
  if (error) {
    return (
      <div className={table.error} role="alert">
        {t('admin.connections.errors.load')}
      </div>
    );
  }
  if (!data) return null;
  const askRemove = (kind: ConnectionKind) =>
    modals.openConfirmModal({
      centered: true,
      title: t('admin.connections.removeTitle', { name: t(`admin.connections.kind.${kind}`) }),
      children: <p className={fw.text}>{t(`admin.connections.removeText.${kind as Exclude<ConnectionKind, 'gateway'>}`)}</p>,
      labels: { confirm: t('admin.connections.remove'), cancel: t('admin.connections.cancel') },
      confirmProps: { color: 'red' },
      onConfirm: () => remove.mutate(kind),
    });
  return (
    <>
      <section className={table.card}>
        <h2 className={table.cardHead}>{t('admin.connections.title')}</h2>
        <p className={fw.text}>{t('admin.connections.lede')}</p>
        {!data.canSave && <div className={table.warn}>{t('admin.connections.errors.no_encryption_key')}</div>}
        <div className={table.scroll} style={{ marginTop: 12 }}>
          <table className={table.table}>
            <thead>
              <tr>
                <th>{t('admin.connections.connection')}</th>
                <th>{t('admin.connections.address')}</th>
                <th>{t('admin.connections.stateHead')}</th>
                <th aria-label={t('admin.connections.actions')} />
              </tr>
            </thead>
            <tbody>
              {kinds.map((kind) => {
                const c = data.items[kind];
                const r = status.data?.status[kind];
                const name = t(`admin.connections.kind.${kind}`);
                return (
                  <tr key={kind}>
                    <td className={table.name}>{name}</td>
                    <td>
                      <span className={table.mono}>{c?.url ?? '–'}</span>
                      {c && (
                        <div className={classes.origin}>
                          {c.imported ? t('admin.connections.imported') : t('admin.connections.savedBy', { by: c.by, at: c.at ? new Date(c.at).toLocaleString() : '' })}
                        </div>
                      )}
                      {r && !r.ok && <div className={classes.why}>{t(`admin.connections.test.${testErrorKey(r)}`, { status: r.status })}</div>}
                    </td>
                    <td>
                      <StateBadge kind={kind} c={c} r={r} />
                    </td>
                    <td>
                      <div className={classes.rowActions}>
                        <Button size="compact-sm" variant={c ? 'subtle' : 'outline'} disabled={!data.canSave} onClick={() => setEditing(kind)} aria-label={t(c ? 'admin.connections.editTitle' : 'admin.connections.addTitle', { name })}>
                          {t(c ? 'admin.connections.edit' : 'admin.connections.add')}
                        </Button>
                        {c && kind !== 'gateway' && (
                          <Button size="compact-sm" variant="subtle" color="dark" disabled={!data.canSave || remove.isPending} onClick={() => askRemove(kind)} aria-label={t('admin.connections.removeTitle', { name })}>
                            {t('admin.connections.remove')}
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
      {editing && <ConnectionEditor key={editing} kind={editing} data={data} onClose={() => setEditing(null)} />}
      {cluster && <ClusterEditor data={data} />}
    </>
  );
};
