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
// User Management: every console user, Microsoft and local. New Microsoft
// accounts arrive inactive and without a role; an administrator activates
// them and picks a role here. The console server checks every change again.
import { Button, Modal, SegmentedControl, Select, TextInput } from '@mantine/core';
import { modals } from '@mantine/modals';
import { notifications } from '@mantine/notifications';
import { useMutation } from '@tanstack/react-query';
import { useAtomValue } from 'jotai';
import { type FormEvent, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';

import {
  AuthRequestError,
  type ConsoleUser,
  type Role,
  usersApi,
} from '@/config/auth';
import { queryClient } from '@/config/global';
import { authAtom } from '@/stores/global';
import { timeAgo } from '@/utils/relativeTime';
import IconCheck from '~icons/tabler/check';
import IconCopy from '~icons/tabler/copy';
import IconUserPlus from '~icons/tabler/user-plus';

import classes from './Admin.module.css';
import { consoleSettingsKey, consoleUsersKey, useConsoleUsers } from './useConsoleUsers';

type Filter = 'all' | 'pending' | 'active';
const NO_ROLE = 'none' as const;

/** "jane.doe@robi.com.bd" -> "JD" */
const initials = (name: string) => {
  const local = name.split('@')[0];
  const parts = local.split(/[._\s-]+/).filter(Boolean);
  return (parts.length > 1 ? parts[0][0] + parts[1][0] : local.slice(0, 2)).toUpperCase();
};

const statusOf = (u: ConsoleUser): 'active' | 'pending' | 'deactivated' =>
  u.active ? 'active' : u.role ? 'deactivated' : 'pending';

const KNOWN_ERRORS = ['self', 'last_admin', 'exists', 'invalid_request', 'forbidden', 'local_disabled', 'not_found'] as const;
type KnownError = (typeof KNOWN_ERRORS)[number];
const isKnownError = (c: string): c is KnownError => (KNOWN_ERRORS as readonly string[]).includes(c);
type RoleOption = Role | typeof NO_ROLE;
const ROLE_OPTIONS: RoleOption[] = ['admin', 'editor', 'viewer', NO_ROLE];

const useErrorText = () => {
  const { t } = useTranslation();
  return (e: unknown): string => {
    const code = e instanceof AuthRequestError ? e.code : 'unknown';
    return t(`admin.users.errors.${isKnownError(code) ? code : 'unknown'}`);
  };
};

const useRoleOptions = () => {
  const { t } = useTranslation();
  return ROLE_OPTIONS.map((r) => ({ value: r, label: t(`auth.role.${r}`) }));
};

const refresh = () =>
  Promise.all([
    queryClient.invalidateQueries({ queryKey: consoleUsersKey }),
    queryClient.invalidateQueries({ queryKey: consoleSettingsKey }),
  ]);

/** Shows a one-time password once, with a copy button. */
const showTemporaryPassword = (title: string, user: string, password: string) =>
  modals.open({
    title,
    centered: true,
    children: <TemporaryPassword user={user} password={password} />,
  });

const TemporaryPassword = ({ user, password }: { user: string; password: string }) => {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);
  return (
    <div>
      <p className={classes.modalText}>{t('admin.users.tempPassword.text', { user })}</p>
      <div className={classes.secret}>
        <code data-testid="temp-password">{password}</code>
        <Button
          size="compact-sm"
          variant="light"
          leftSection={copied ? <IconCheck /> : <IconCopy />}
          onClick={async () => {
            await navigator.clipboard?.writeText(password).catch(() => undefined);
            setCopied(true);
          }}
        >
          {copied ? t('admin.users.tempPassword.copied') : t('admin.users.tempPassword.copy')}
        </Button>
      </div>
      <p className={classes.modalWarn}>{t('admin.users.tempPassword.once')}</p>
    </div>
  );
};

const AddLocalUser = ({ opened, onClose }: { opened: boolean; onClose: () => void }) => {
  const { t } = useTranslation();
  const errorText = useErrorText();
  const [username, setUsername] = useState('');
  const roleOptions = useRoleOptions();
  const [role, setRole] = useState<string>('viewer');
  const [error, setError] = useState<string | null>(null);
  const create = useMutation({
    mutationFn: () => usersApi.create(username.trim(), role === NO_ROLE ? null : (role as Role)),
    onSuccess: async (r) => {
      await refresh();
      onClose();
      setUsername('');
      setError(null);
      showTemporaryPassword(t('admin.users.tempPassword.titleNew'), r.user.id, r.temporaryPassword);
    },
    onError: (e) => setError(errorText(e)),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!/^[A-Za-z0-9._@-]{1,64}$/.test(username.trim())) {
      setError(t('admin.users.errors.username'));
      return;
    }
    create.mutate();
  };
  return (
    <Modal opened={opened} onClose={onClose} title={t('admin.users.add.title')} centered>
      <form onSubmit={submit}>
        <TextInput
          label={t('admin.users.add.username')}
          description={t('admin.users.add.usernameHint')}
          value={username}
          onChange={(e) => setUsername(e.currentTarget.value)}
          maxLength={64}
          autoComplete="off"
          data-autofocus
          withAsterisk
        />
        <Select
          mt="md"
          label={t('admin.users.table.role')}
          data={roleOptions}
          value={role}
          onChange={(v) => setRole(v ?? 'viewer')}
          allowDeselect={false}
        />
        <p className={classes.modalText}>{t('admin.users.add.how')}</p>
        {error && (
          <p className={classes.formError} role="alert">
            {error}
          </p>
        )}
        <div className={classes.modalActions}>
          <Button type="submit" variant="gradient" loading={create.isPending}>
            {t('admin.users.add.submit')}
          </Button>
          <Button variant="outline" color="dark" onClick={onClose}>
            {t('form.btn.cancel')}
          </Button>
        </div>
      </form>
    </Modal>
  );
};

const UserRow = ({ u, self }: { u: ConsoleUser; self: boolean }) => {
  const { t } = useTranslation();
  const errorText = useErrorText();
  const status = statusOf(u);
  const label = u.displayName || u.id;
  const roleOptions = useRoleOptions();

  const update = useMutation({
    mutationFn: (change: { role?: Role | null; active?: boolean }) => usersApi.update(u, change),
    onSuccess: async (r, change) => {
      await refresh();
      const msg =
        change.active === true && !r.user.role
          ? t('admin.users.done.activatedNoRole', { user: label })
          : change.active === true
            ? t('admin.users.done.activated', { user: label })
            : change.active === false
              ? t('admin.users.done.deactivated', { user: label })
              : t('admin.users.done.role', { user: label, role: t(`auth.role.${r.user.role ?? NO_ROLE}`) });
      notifications.show({ message: msg, color: change.active === true && !r.user.role ? 'yellow' : 'green' });
    },
    onError: (e) => notifications.show({ message: errorText(e), color: 'red' }),
  });
  const reset = useMutation({
    mutationFn: () => usersApi.resetPassword(u),
    onSuccess: (r) => showTemporaryPassword(t('admin.users.tempPassword.titleReset'), u.id, r.temporaryPassword),
    onError: (e) => notifications.show({ message: errorText(e), color: 'red' }),
  });
  const remove = useMutation({
    mutationFn: () => usersApi.remove(u),
    onSuccess: async () => {
      await refresh();
      notifications.show({ message: t('admin.users.done.deleted', { user: label }), color: 'green' });
    },
    onError: (e) => notifications.show({ message: errorText(e), color: 'red' }),
  });
  const confirmDelete = () =>
    modals.openConfirmModal({
      title: t('admin.users.delete.title'),
      centered: true,
      children: (
        <p className={classes.modalText}>
          {u.source === 'azure'
            ? t('admin.users.delete.text_azure', { user: label })
            : t('admin.users.delete.text_local', { user: label })}
        </p>
      ),
      labels: { confirm: t('form.btn.delete'), cancel: t('form.btn.cancel') },
      confirmProps: { color: 'red' },
      onConfirm: () => remove.mutate(),
    });

  return (
    <tr data-status={status} data-testid={`user-${u.id}`}>
      <td>
        <div className={classes.who}>
          <span className={classes.avatar} aria-hidden>
            {initials(u.id)}
          </span>
          <div>
            <div className={classes.name}>
              {label}
              {self && <span className={classes.you}>{t('admin.users.you')}</span>}
            </div>
            {u.displayName && <div className={classes.sub}>{u.id}</div>}
          </div>
        </div>
      </td>
      <td>
        <span className={classes.source} data-source={u.source}>
          {t(u.source === 'azure' ? 'admin.users.source.azure' : 'admin.users.source.local')}
        </span>
      </td>
      <td>
        <span className={classes.status} data-status={status}>
          {t(`admin.users.status.${status}`)}
        </span>
      </td>
      <td>
        <Select
          size="xs"
          w={140}
          aria-label={t('admin.users.roleFor', { user: label })}
          data={roleOptions}
          value={u.role ?? NO_ROLE}
          onChange={(v) => v && v !== (u.role ?? NO_ROLE) && update.mutate({ role: v === NO_ROLE ? null : (v as Role) })}
          disabled={self || update.isPending}
          allowDeselect={false}
          comboboxProps={{ withinPortal: true }}
        />
      </td>
      <td className={classes.mono}>{u.lastLoginAt ? timeAgo(Date.parse(u.lastLoginAt) / 1000) : t('admin.users.never')}</td>
      <td>
        {!self && (
          <div className={classes.actions}>
            {u.active ? (
              <Button size="compact-xs" variant="light" color="dark" onClick={() => update.mutate({ active: false })} loading={update.isPending}>
                {t('admin.users.deactivate')}
              </Button>
            ) : (
              <Button size="compact-xs" variant="gradient" onClick={() => update.mutate({ active: true })} loading={update.isPending}>
                {t('admin.users.activate')}
              </Button>
            )}
            {u.source === 'local' && (
              <Button size="compact-xs" variant="light" onClick={() => reset.mutate()} loading={reset.isPending}>
                {t('admin.users.resetPassword')}
              </Button>
            )}
            <Button size="compact-xs" variant="light" color="red" onClick={confirmDelete} loading={remove.isPending}>
              {t('form.btn.delete')}
            </Button>
          </div>
        )}
      </td>
    </tr>
  );
};

export const AdminUsers = () => {
  const { t } = useTranslation();
  const auth = useAtomValue(authAtom);
  const { data, isLoading, error } = useConsoleUsers();
  const [filter, setFilter] = useState<Filter>('all');
  const [search, setSearch] = useState('');
  const [adding, setAdding] = useState(false);
  const me = auth.status === 'authenticated' ? auth.user : null;
  const localLogin = auth.status === 'authenticated' ? auth.config.local : false;

  const users = useMemo(() => data?.users ?? [], [data]);
  const pending = users.filter((u) => statusOf(u) === 'pending').length;
  const shown = useMemo(() => {
    const q = search.trim().toLowerCase();
    return users.filter(
      (u) =>
        (filter === 'all' || (filter === 'pending' ? !u.active : u.active)) &&
        (!q || u.id.toLowerCase().includes(q) || u.displayName.toLowerCase().includes(q))
    );
  }, [users, filter, search]);

  return (
    <>
      {pending > 0 && (
        <div className={classes.pendingNote} role="status">
          <strong>{t(pending === 1 ? 'admin.users.pendingTitle_one' : 'admin.users.pendingTitle_other', { count: pending })}</strong> {t('admin.users.pendingText')}
          {filter !== 'pending' && (
            <button type="button" className={classes.linkBtn} onClick={() => setFilter('pending')}>
              {t('admin.users.showPending')}
            </button>
          )}
        </div>
      )}
      <div className={classes.toolbar}>
        <SegmentedControl
          size="xs"
          value={filter}
          onChange={(v) => setFilter(v as Filter)}
          data={[
            { value: 'all', label: `${t('admin.users.filter.all')} · ${users.length}` },
            { value: 'pending', label: `${t('admin.users.filter.pending')} · ${users.filter((u) => !u.active).length}` },
            { value: 'active', label: `${t('admin.users.filter.active')} · ${users.filter((u) => u.active).length}` },
          ]}
        />
        <TextInput
          size="xs"
          w={240}
          placeholder={t('admin.users.search')}
          value={search}
          onChange={(e) => setSearch(e.currentTarget.value)}
          aria-label={t('admin.users.search')}
        />
        <div className={classes.grow} />
        {localLogin && (
          <Button size="compact-sm" variant="gradient" leftSection={<IconUserPlus />} onClick={() => setAdding(true)}>
            {t('admin.users.add.button')}
          </Button>
        )}
      </div>
      <div className={classes.scroll}>
        <table className={classes.table}>
          <thead>
            <tr>
              <th>{t('admin.users.table.user')}</th>
              <th>{t('admin.users.table.signIn')}</th>
              <th>{t('admin.users.table.status')}</th>
              <th>{t('admin.users.table.role')}</th>
              <th>{t('admin.users.table.lastSignIn')}</th>
              <th>{t('admin.users.table.actions')}</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((u) => (
              <UserRow key={`${u.source}:${u.id}`} u={u} self={!!me && me.source === u.source && me.name === u.id} />
            ))}
          </tbody>
        </table>
        {!isLoading && !error && shown.length === 0 && <p className={classes.empty}>{t('admin.users.empty')}</p>}
        {error && <p className={classes.empty}>{t('admin.users.errors.load')}</p>}
      </div>
      <AddLocalUser opened={adding} onClose={() => setAdding(false)} />
    </>
  );
};
