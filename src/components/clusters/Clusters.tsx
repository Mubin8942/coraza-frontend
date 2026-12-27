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
// The clusters of a Central console. Administrators add, change and remove
// them (Admin Area > Clusters); everyone else sees their state.
import { Button, Modal, PasswordInput, Textarea, TextInput } from '@mantine/core';
import { modals } from '@mantine/modals';
import { notifications } from '@mantine/notifications';
import { useMutation, useQuery } from '@tanstack/react-query';
import { type FormEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';

import conn from '@/components/admin/Connections.module.css';
import fw from '@/components/firewall/Firewall.module.css';
import table from '@/components/plugins/PluginManagement.module.css';
import { ClusterError, type ClusterForm, clustersApi, type ClusterStatus, type ClusterTest, type ManagedCluster, probeError, probeSteps } from '@/config/clusters';
import { queryClient } from '@/config/global';
import { daysLeft } from '@/config/tokens';
import { timeAgo } from '@/utils/relativeTime';

import classes from './Clusters.module.css';

const KEY = ['clusters'] as const;
const FIELDS = ['name', 'url', 'token', 'ca'] as const;
const CODES = ['changed', 'too_many', 'no_encryption_key', 'not_found'] as const;
/** from here on, an expiry is pointed out */
const SOON_DAYS = 14;
const refresh = () => queryClient.invalidateQueries({ queryKey: KEY });
const date = (iso: string) => new Date(iso).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });

const useWhy = () => {
  const { t } = useTranslation();
  return (r: { error?: string; status?: number; detail?: string }) => {
    if (r.error === 'source_not_allowed' && r.detail) return t('clusters.probe.source_from', { ip: r.detail });
    // the address is right, what is behind it is not running
    if (r.error === 'http' && (r.status ?? 0) >= 500) return t('clusters.probe.down', { status: r.status });
    return t(`clusters.probe.${probeError(r.error)}`, { status: r.status });
  };
};

type Problem = { field?: (typeof FIELDS)[number]; message: string; test?: ClusterTest };
const useProblem = () => {
  const { t } = useTranslation();
  return (e: unknown): Problem => {
    if (!(e instanceof ClusterError)) return { message: t('clusters.errors.generic') };
    if (typeof e.detail === 'object') return { message: '', test: e.detail };
    if (e.code === 'secret_required') return { field: 'token', message: t('clusters.errors.token_again') };
    const field = FIELDS.find((f) => f === e.detail);
    if (e.code === 'exists' && field) return { field, message: t(`clusters.errors.exists_${field === 'url' ? 'url' : 'name'}`) };
    if (e.code === 'invalid_request' && field) return { field, message: t(`clusters.errors.${field}`) };
    return { message: t(`clusters.errors.${CODES.find((c) => c === e.code) ?? 'generic'}`) };
  };
};

/** What a test found: it answers, it is an Edge, it accepts the token. */
const Steps = ({ r }: { r: ClusterTest }) => {
  const { t } = useTranslation();
  const why = useWhy();
  const e = r.edge;
  const found = [
    t('clusters.step.reachableOk', { ms: r.ms }),
    e ? [e.cluster.name, e.version].filter(Boolean).join(' · ') : '',
    e ? t(e.expiresAt === null ? 'clusters.step.tokenNever' : e.expiresAt ? 'clusters.step.tokenUntil' : 'clusters.step.tokenRole', { role: t(`auth.role.${e.role}`), date: e.expiresAt ? date(e.expiresAt) : '' }) : '',
  ];
  return (
    <ul className={classes.steps} role="status">
      {probeSteps(r).map((s, i) => (
        <li key={i} data-state={s}>
          <strong>{t(`clusters.step.${(['reachable', 'edge', 'token'] as const)[i]}`)}</strong> {s === 'ok' ? found[i] : s === 'failed' ? why(r) : ''}
        </li>
      ))}
    </ul>
  );
};

const Editor = ({ cur, onClose }: { cur?: ManagedCluster; onClose: () => void }) => {
  const { t } = useTranslation();
  const problemOf = useProblem();
  const [form, setForm] = useState<ClusterForm>({ name: cur?.name ?? '', url: cur?.url ?? '', token: '', ca: cur?.ca ?? '' });
  const [problem, setProblem] = useState<Problem | null>(null);
  const [tested, setTested] = useState<ClusterTest | null>(null);
  const clean = { ...form, name: form.name.trim(), url: form.url.trim(), token: form.token.trim() };
  const set = (k: keyof ClusterForm) => (e: { currentTarget: { value: string } }) => {
    const v = e.currentTarget.value;
    setForm((f) => ({ ...f, [k]: v }));
    // a result no longer holds once what was tested has changed
    if (k !== 'name') setTested(null);
    setProblem(null);
  };
  const failed = (e: unknown) => {
    const p = problemOf(e);
    setTested(p.test ?? null);
    setProblem(p.test ? null : p);
  };
  const test = useMutation({
    mutationFn: () => clustersApi.test({ url: clean.url, token: clean.token, ca: clean.ca }, cur?.id),
    onSuccess: (r) => {
      setProblem(null);
      setTested(r);
      // the name it was given at its own Edge
      if (r.edge?.cluster.name) setForm((f) => (f.name.trim() ? f : { ...f, name: r.edge?.cluster.name ?? '' }));
    },
    onError: failed,
  });
  const save = useMutation({
    mutationFn: () => (cur ? clustersApi.change(cur.id, cur.revision ?? 0, clean) : clustersApi.add(clean)),
    onSuccess: ({ cluster }) => {
      refresh();
      onClose();
      notifications.show({ message: t(cur ? 'clusters.changedDone' : 'clusters.addedDone', { name: cluster.name }), color: 'green' });
    },
    onError: (e) => {
      if (e instanceof ClusterError && e.code === 'changed') refresh();
      failed(e);
    },
  });
  const err = (f: Problem['field']) => (problem?.field === f ? problem?.message : undefined);
  const busy = test.isPending || save.isPending;
  const ready = !!clean.url && (!!clean.token || !!cur);
  return (
    <Modal opened onClose={onClose} title={cur ? t('clusters.editTitle', { name: cur.name }) : t('clusters.add')} centered size="lg">
      <form
        className={classes.stack}
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <TextInput label={t('clusters.name')} value={form.name} onChange={set('name')} placeholder="dev-rbs" maxLength={64} error={err('name')} autoComplete="off" data-autofocus />
        <TextInput label={t('clusters.address')} value={form.url} onChange={set('url')} placeholder="https://dev-rbs.robi.com.bd/ui" maxLength={256} error={err('url')} autoComplete="off" spellCheck={false} />
        <PasswordInput
          label={t('clusters.token')}
          description={t(cur ? 'clusters.tokenKeep' : 'clusters.tokenHint')}
          inputWrapperOrder={['label', 'input', 'description', 'error']}
          value={form.token}
          onChange={set('token')}
          placeholder={cur ? '••••••••' : 'edge_…'}
          maxLength={128}
          error={err('token')}
          autoComplete="new-password"
        />
        <Textarea label={t('clusters.ca')} value={form.ca} onChange={set('ca')} placeholder="-----BEGIN CERTIFICATE-----" autosize minRows={2} maxRows={6} error={err('ca')} spellCheck={false} />
        {tested && <Steps r={tested} />}
        {problem && !problem.field && (
          <div className={table.error} role="alert">
            {problem.message}
          </div>
        )}
        <div className={classes.buttons}>
          <Button variant="outline" color="dark" onClick={() => test.mutate()} loading={test.isPending} disabled={!ready || busy}>
            {t(tested ? 'clusters.testAgain' : 'clusters.test')}
          </Button>
          <Button type="submit" variant="gradient" loading={save.isPending} disabled={!ready || !clean.name || busy}>
            {t(cur ? 'admin.connections.save' : 'clusters.add')}
          </Button>
        </div>
      </form>
    </Modal>
  );
};

const State = ({ c, st }: { c: ManagedCluster; st?: ClusterStatus }) => {
  const { t } = useTranslation();
  const why = useWhy();
  if (!st) return <span className={classes.state}>{t('admin.connections.state.checking')}</span>;
  if (st.ok) {
    return (
      <span className={classes.state} data-tone="ok">
        {t('clusters.connected', { ms: st.ms })}
      </span>
    );
  }
  return (
    <>
      <span className={classes.state} data-tone="bad">
        {t('admin.connections.state.failed')}
      </span>
      <div className={classes.why}>{why(st)}</div>
      {c.seenAt && <div className={classes.sub}>{t('clusters.lastSeen', { when: timeAgo(Date.parse(c.seenAt) / 1000) })}</div>}
    </>
  );
};

const Expiry = ({ at }: { at: string | null | undefined }) => {
  const { t } = useTranslation();
  if (at === undefined) return null;
  const left = daysLeft(at);
  const soon = left <= SOON_DAYS;
  return (
    <div className={soon ? classes.why : classes.sub}>
      {at === null
        ? t('clusters.neverExpires')
        : left === 0
          ? t('admin.central.expired', { date: date(at) })
          : soon
            ? t(left === 1 ? 'admin.central.left_one' : 'admin.central.left_other', { count: left })
            : t('clusters.expires', { date: date(at) })}
    </div>
  );
};

export const Clusters = ({ manage = false }: { manage?: boolean }) => {
  const { t } = useTranslation();
  const problemOf = useProblem();
  const { data, error } = useQuery({ queryKey: [...KEY, 'list'], queryFn: clustersApi.list, refetchInterval: 60_000, retry: false });
  const { data: live } = useQuery({ queryKey: [...KEY, 'status'], queryFn: clustersApi.status, enabled: !!data?.clusters.length, refetchInterval: 30_000, retry: false });
  const [editing, setEditing] = useState<ManagedCluster | 'new' | null>(null);
  const remove = useMutation({
    mutationFn: (c: ManagedCluster) => clustersApi.remove(c.id),
    onSuccess: (_, c) => {
      refresh();
      notifications.show({ message: t('clusters.removedDone', { name: c.name }), color: 'green' });
    },
    onError: (e) => notifications.show({ message: problemOf(e).message, color: 'red' }),
  });
  const ask = (c: ManagedCluster) =>
    modals.openConfirmModal({
      centered: true,
      title: t('clusters.removeTitle', { name: c.name }),
      children: <p className={fw.text}>{t('clusters.removeText')}</p>,
      labels: { confirm: t('admin.connections.remove'), cancel: t('admin.connections.cancel') },
      confirmProps: { color: 'red' },
      onConfirm: () => remove.mutate(c),
    });
  if (error) {
    return (
      <div className={table.error} role="alert">
        {t('clusters.errors.load')}
      </div>
    );
  }
  if (!data) return null;
  return (
    <section className={table.card}>
      <div className={classes.head}>
        <h2 className={table.cardHead}>{t('clusters.title')}</h2>
        {manage && (
          <Button variant="gradient" onClick={() => setEditing('new')} disabled={!data.canSave}>
            {t('clusters.add')}
          </Button>
        )}
      </div>
      <p className={fw.text}>{t('clusters.lede')}</p>
      {manage && !data.canSave && <div className={table.note}>{t('clusters.errors.no_encryption_key')}</div>}
      {data.clusters.length === 0 ? (
        <p className={table.empty}>{t(manage ? 'clusters.empty' : 'clusters.emptyOther')}</p>
      ) : (
        <div className={table.scroll} style={{ marginTop: 12 }}>
          <table className={table.table}>
            <thead>
              <tr>
                <th>{t('clusters.cluster')}</th>
                {manage && <th>{t('clusters.address')}</th>}
                <th>{t('admin.connections.stateHead')}</th>
                <th>{t(manage ? 'admin.central.token' : 'clusters.yourRole')}</th>
                <th>{t('clusters.version')}</th>
                {manage && <th aria-label={t('admin.connections.actions')} />}
              </tr>
            </thead>
            <tbody>
              {data.clusters.map((c) => {
                const st = live?.status[c.id];
                const role = manage ? (st?.tokenRole ?? c.tokenRole) : (st?.role ?? c.role);
                return (
                  <tr key={c.id}>
                    <td>
                      <span className={table.name}>{c.name}</span>
                      <div className={classes.sub}>{st?.environment ?? c.environment}</div>
                    </td>
                    {manage && <td className={classes.url}>{c.url}</td>}
                    <td>
                      <State c={c} st={st} />
                    </td>
                    <td>
                      {role && (
                        <span className={fw.badge} data-tone="info">
                          {t(`auth.role.${role}`)}
                        </span>
                      )}
                      {manage && <Expiry at={st?.ok ? st.tokenExpiresAt : c.tokenExpiresAt} />}
                    </td>
                    <td>{(st?.version ?? c.version) || '—'}</td>
                    {manage && (
                      <td>
                        <div className={conn.rowActions}>
                          <Button size="compact-sm" variant="subtle" onClick={() => setEditing(c)} aria-label={t('clusters.editTitle', { name: c.name })}>
                            {t('admin.connections.edit')}
                          </Button>
                          <Button size="compact-sm" variant="subtle" color="dark" onClick={() => ask(c)} aria-label={t('clusters.removeTitle', { name: c.name })}>
                            {t('admin.connections.remove')}
                          </Button>
                        </div>
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {editing && <Editor cur={editing === 'new' ? undefined : editing} onClose={() => setEditing(null)} />}
    </section>
  );
};
