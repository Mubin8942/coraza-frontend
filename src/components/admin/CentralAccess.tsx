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
// Admin Area > Central access: the tokens a Central console uses to reach
// this cluster, and the most each one allows.
import { Button, Modal, Radio, Select, TagsInput, TextInput } from '@mantine/core';
import { modals } from '@mantine/modals';
import { notifications } from '@mantine/notifications';
import { useMutation, useQuery } from '@tanstack/react-query';
import { type FormEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';

import fw from '@/components/firewall/Firewall.module.css';
import table from '@/components/plugins/PluginManagement.module.css';
import type { Role } from '@/config/auth';
import { ConnectionError } from '@/config/connections';
import { BASE_PATH } from '@/config/constant';
import { queryClient } from '@/config/global';
import { type CentralToken, daysLeft, EXPIRY_DAYS, inDays, tokensApi } from '@/config/tokens';
import { useAccess } from '@/hooks/useAccess';
import { timeAgo } from '@/utils/relativeTime';
import IconCheck from '~icons/tabler/check';
import IconCopy from '~icons/tabler/copy';

import admin from './Admin.module.css';
import classes from './CentralAccess.module.css';

const KEY = ['central-tokens'] as const;
const ROLES: Role[] = ['viewer', 'editor', 'admin'];
const FIELDS = ['name', 'expiresAt', 'sources'] as const;
const CODES = ['exists', 'too_many', 'token_revoked', 'not_found'] as const;
const refresh = () => queryClient.invalidateQueries({ queryKey: KEY });
const date = (iso: string) => new Date(iso).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });

const useProblem = () => {
  const { t } = useTranslation();
  return (e: unknown): { field?: string; message: string } => {
    const code = e instanceof ConnectionError ? e.code : '';
    const field = e instanceof ConnectionError && code === 'invalid_request' && FIELDS.find((f) => f === e.detail);
    if (field) return { field, message: t(`admin.central.errors.${field}`) };
    const known = CODES.find((c) => c === code);
    return { field: known === 'exists' ? 'name' : undefined, message: t(`admin.central.errors.${known ?? 'generic'}`) };
  };
};

const Copy = ({ value, label }: { value: string; label: string }) => {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);
  return (
    <div>
      <div className={classes.label}>{label}</div>
      <div className={admin.secret}>
        <code className={classes.code}>{value}</code>
        <Button
          size="compact-sm"
          variant="light"
          leftSection={copied ? <IconCheck /> : <IconCopy />}
          aria-label={`${t('admin.users.tempPassword.copy')}: ${label}`}
          onClick={() =>
            navigator.clipboard?.writeText(value).then(
              () => setCopied(true),
              () => undefined
            )
          }
        >
          {copied ? t('admin.users.tempPassword.copied') : t('admin.users.tempPassword.copy')}
        </Button>
      </div>
    </div>
  );
};

const Created = ({ item, token, onClose }: { item: CentralToken; token: string; onClose: () => void }) => {
  const { t } = useTranslation();
  return (
    <div className={classes.stack}>
      <p className={admin.modalText}>{t('admin.central.created.text')}</p>
      <Copy label={item.expiresAt === null ? t('admin.central.created.tokenNever', { name: item.name, role: t(`auth.role.${item.role}`) }) : t('admin.central.created.token', { name: item.name, role: t(`auth.role.${item.role}`), date: date(item.expiresAt) })} value={token} />
      <Copy label={t('admin.central.created.address')} value={`${window.location.origin}${BASE_PATH}`} />
      <div className={classes.buttons}>
        <Button variant="gradient" onClick={onClose}>
          {t('admin.central.created.done')}
        </Button>
      </div>
    </div>
  );
};

/** Creates a token, or changes one: its secret stays the same. */
const TokenEditor = ({ cur, onClose }: { cur?: CentralToken; onClose: () => void }) => {
  const { t } = useTranslation();
  const problemOf = useProblem();
  const [name, setName] = useState(cur?.name ?? '');
  const [role, setRole] = useState<Role>(cur?.role ?? 'viewer');
  const [days, setDays] = useState(cur ? (cur.expiresAt === null ? 'never' : 'keep') : '90');
  const [sources, setSources] = useState(cur?.sources ?? []);
  const [problem, setProblem] = useState<{ field?: string; message: string } | null>(null);
  const [made, setMade] = useState<{ item: CentralToken; token: string } | null>(null);
  const save = useMutation({
    mutationFn: async () => {
      const form = { name: name.trim(), role, expiresAt: days === 'never' ? null : days === 'keep' && cur ? cur.expiresAt : inDays(Number(days)), sources };
      return cur ? { ...(await tokensApi.change(cur.id, form)), token: '' } : tokensApi.create(form);
    },
    onSuccess: (r) => {
      refresh();
      if (r.token) return setMade(r);
      onClose();
      notifications.show({ message: t('admin.central.changed', { name: r.item.name }), color: 'green' });
    },
    onError: (e) => setProblem(problemOf(e)),
  });
  const err = (f: string) => (problem?.field === f ? problem.message : undefined);
  // an expired token needs a new date to be of use
  const keep = cur?.state === 'active' && cur.expiresAt;
  return (
    <Modal
      opened
      onClose={onClose}
      title={made ? t('admin.central.created.title') : cur ? t('admin.central.editTitle', { name: cur.name }) : t('admin.central.create')}
      centered
      size="lg"
      // the token is shown only once: a click beside the window must not lose it
      closeOnClickOutside={!made}
      closeOnEscape={!made}
    >
      {made ? (
        <Created {...made} onClose={onClose} />
      ) : (
        <form
          className={classes.stack}
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            setProblem(null);
            save.mutate();
          }}
        >
          <TextInput label={t('admin.central.name')} value={name} onChange={(e) => setName(e.currentTarget.value)} placeholder="central" maxLength={40} error={err('name')} autoComplete="off" data-autofocus />
          <Radio.Group label={t('admin.central.permission')} value={role} onChange={(v) => setRole(v as Role)}>
            <div className={classes.roles}>
              {ROLES.map((r) => (
                <Radio.Card key={r} value={r} className={classes.role} data-checked={r === role || undefined}>
                  <Radio.Indicator color="crimson" />
                  <span>
                    <strong>{t(`auth.role.${r}`)}</strong>
                    <small>{t(`admin.central.roleHint.${r}`)}</small>
                  </span>
                </Radio.Card>
              ))}
            </div>
          </Radio.Group>
          <div className={classes.pair}>
            <Select
              label={t('admin.central.expires')}
              value={!keep && days === 'keep' ? null : days}
              onChange={(v) => v && setDays(v)}
              data={[...(keep ? [{ value: 'keep', label: date(keep) }] : []), ...EXPIRY_DAYS.map((d) => ({ value: String(d), label: t('admin.central.inDays', { count: d }) })), { value: 'never', label: t('admin.central.neverExpires') }]}
              allowDeselect={false}
              description={days === 'never' ? t('admin.central.neverHint') : undefined}
              inputWrapperOrder={['label', 'input', 'description', 'error']}
              error={err('expiresAt')}
            />
            <TagsInput inputWrapperOrder={['label', 'input', 'description', 'error']} label={t('admin.central.sources')} description={t('admin.central.sourcesHint')} value={sources} onChange={setSources} placeholder={sources.length ? '' : '192.0.2.0/24'} maxTags={20} splitChars={[',', ' ', ';']} error={err('sources')} />
          </div>
          <div className={table.note} style={{ marginTop: 0 }}>
            {t('admin.central.never')}
          </div>
          {problem && !problem.field && (
            <div className={table.error} role="alert">
              {problem.message}
            </div>
          )}
          <div className={classes.buttons}>
            <Button variant="outline" color="dark" onClick={onClose}>
              {t('admin.connections.cancel')}
            </Button>
            <Button type="submit" variant="gradient" loading={save.isPending} disabled={!name.trim() || (!keep && days === 'keep')}>
              {t(cur ? 'admin.connections.save' : 'admin.central.create')}
            </Button>
          </div>
        </form>
      )}
    </Modal>
  );
};

const TokenRow = ({ tk, onEdit, onRevoke }: { tk: CentralToken; onEdit: () => void; onRevoke: () => void }) => {
  const { t } = useTranslation();
  const left = daysLeft(tk.expiresAt);
  return (
    <tr data-revoked={tk.state === 'revoked' || undefined} className={classes.row}>
      <td>
        <span className={table.name}>{tk.name}</span>
        {tk.sources.length > 0 && <div className={classes.sub}>{t('admin.central.from', { list: tk.sources.join(', ') })}</div>}
      </td>
      <td>
        <span className={fw.badge} data-tone="info">
          {t(`auth.role.${tk.role}`)}
        </span>
      </td>
      <td>
        {date(tk.createdAt)}
        <div className={classes.sub}>{tk.createdBy}</div>
      </td>
      <td>
        {tk.state === 'active' ? (
          <>
            {tk.expiresAt === null ? t('admin.central.neverExpires') : date(tk.expiresAt)}
            {left <= 14 && <div className={classes.soon}>{t(left === 1 ? 'admin.central.left_one' : 'admin.central.left_other', { count: left })}</div>}
          </>
        ) : (
          <span className={fw.badge} data-tone="bad">
            {t(`admin.central.${tk.state}`, { date: date(tk.revokedAt ?? tk.expiresAt ?? '') })}
          </span>
        )}
      </td>
      <td>
        {tk.lastUsedAt ? timeAgo(Date.parse(tk.lastUsedAt) / 1000) : t('admin.users.never')}
        {tk.lastUsedFrom && <div className={classes.sub}>{tk.lastUsedFrom}</div>}
      </td>
      <td>
        {tk.state !== 'revoked' && (
          <div className={classes.rowActions}>
            <Button size="compact-sm" variant="subtle" onClick={onEdit} aria-label={t('admin.central.editTitle', { name: tk.name })}>
              {t('admin.connections.edit')}
            </Button>
            <Button size="compact-sm" variant="subtle" color="dark" onClick={onRevoke} aria-label={t('admin.central.revokeTitle', { name: tk.name })}>
              {t('admin.central.revoke')}
            </Button>
          </div>
        )}
      </td>
    </tr>
  );
};

export const CentralAccess = () => {
  const { t } = useTranslation();
  const { manageUsers } = useAccess();
  const problemOf = useProblem();
  const { data, error } = useQuery({ queryKey: KEY, queryFn: tokensApi.list, enabled: manageUsers, refetchInterval: 60_000, retry: false });
  const [editing, setEditing] = useState<CentralToken | 'new' | null>(null);
  const revoke = useMutation({
    mutationFn: (id: string) => tokensApi.revoke(id),
    onSuccess: ({ item }) => {
      refresh();
      notifications.show({ message: t('admin.central.revokedDone', { name: item.name }), color: 'green' });
    },
    onError: (e) => notifications.show({ message: problemOf(e).message, color: 'red' }),
  });
  const ask = (tk: CentralToken) =>
    modals.openConfirmModal({
      centered: true,
      title: t('admin.central.revokeTitle', { name: tk.name }),
      children: <p className={fw.text}>{t('admin.central.revokeText')}</p>,
      labels: { confirm: t('admin.central.revoke'), cancel: t('admin.connections.cancel') },
      confirmProps: { color: 'red' },
      onConfirm: () => revoke.mutate(tk.id),
    });
  if (error) {
    return (
      <div className={table.error} role="alert">
        {t('admin.central.errors.load')}
      </div>
    );
  }
  if (!data) return null;
  return (
    <section className={table.card}>
      <div className={classes.head}>
        <h2 className={table.cardHead}>{t('admin.central.title')}</h2>
        <Button variant="gradient" onClick={() => setEditing('new')}>
          {t('admin.central.create')}
        </Button>
      </div>
      <p className={fw.text}>{t('admin.central.lede')}</p>
      {data.tokens.length === 0 ? (
        <p className={table.empty}>{t('admin.central.empty')}</p>
      ) : (
        <div className={table.scroll} style={{ marginTop: 12 }}>
          <table className={table.table}>
            <thead>
              <tr>
                {(['token', 'most', 'createdHead', 'expires', 'lastUsed'] as const).map((k) => (
                  <th key={k}>{t(`admin.central.${k}`)}</th>
                ))}
                <th aria-label={t('admin.connections.actions')} />
              </tr>
            </thead>
            <tbody>
              {data.tokens.map((tk) => (
                <TokenRow key={tk.id} tk={tk} onEdit={() => setEditing(tk)} onRevoke={() => ask(tk)} />
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className={classes.foot}>{t('admin.central.lower')}</p>
      {editing && <TokenEditor cur={editing === 'new' ? undefined : editing} onClose={() => setEditing(null)} />}
    </section>
  );
};
