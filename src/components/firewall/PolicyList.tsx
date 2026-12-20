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
import { Button, Select, TextInput, Tooltip } from '@mantine/core';
import { modals } from '@mantine/modals';
import { notifications } from '@mantine/notifications';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { RouteLinkBtn } from '@/components/Btn';
import PageHeader from '@/components/page/PageHeader';
import { ToAddPageBtn } from '@/components/page/ToAddPageBtn';
import table from '@/components/plugins/PluginManagement.module.css';
import { fwApi, isAddon } from '@/config/firewall';
import { useAccess } from '@/hooks/useAccess';
import { timeAgo } from '@/utils/relativeTime';
import { matchesSearch } from '@/utils/search';

import classes from './Firewall.module.css';
import { FwErrorBox, ModeBadge } from './parts';
import { refreshFirewall, useFwNotify, useFwPolicies } from './useFirewall';

/**
 * Delete beside View. A policy in use, or the default, cannot go (the server
 * says so as well): the button says why instead of failing after a click.
 */
const DeletePolicy = ({ id, name, blocked }: { id: string; name: string; blocked: string | null }) => {
  const { t } = useTranslation();
  const notify = useFwNotify();
  const [busy, setBusy] = useState(false);
  const ask = () =>
    modals.openConfirmModal({
      centered: true,
      title: t('firewall.form.delete'),
      children: t('firewall.form.deleteConfirm', { id }),
      labels: { confirm: t('firewall.form.delete'), cancel: t('firewall.cancel') },
      confirmProps: { color: 'red' },
      onConfirm: async () => {
        setBusy(true);
        try {
          await fwApi.remove(id);
          notifications.show({ message: t('firewall.form.deleted'), color: 'green' });
          await refreshFirewall();
        } catch (e) {
          notify(e);
        } finally {
          setBusy(false);
        }
      },
    });
  const btn = (
    <Button size="compact-xs" variant="light" color="red" loading={busy} disabled={!!blocked} onClick={ask} aria-label={`${t('firewall.form.delete')} ${name}`}>
      {t('firewall.form.delete')}
    </Button>
  );
  return blocked ? (
    <Tooltip label={blocked} withArrow multiline w={260}>
      <span>{btn}</span>
    </Tooltip>
  ) : (
    btn
  );
};

const COLUMNS = ['policy', 'kind', 'project', 'mode', 'crs', 'paranoia', 'limits', 'exclusions', 'usedBy', 'updated', 'actions'] as const;

export const PolicyList = () => {
  const { t } = useTranslation();
  const access = useAccess();
  const { data, error, isLoading } = useFwPolicies();
  const [q, setQ] = useState('');
  const [kind, setKind] = useState<string | null>(null);
  const shown = (data?.policies ?? []).filter(
    ({ id, policy: p, project: pr }) =>
      (!kind || (kind === 'addon') === isAddon(p)) &&
      matchesSearch(q, id, pr, p.name, p.description, ...(p.waf.exclusions ?? []).map((x) => x.id), ...(p.rate_limits ?? []).map((x) => x.id))
  );
  return (
    <>
      <PageHeader eyebrow={t('firewall.navGroup')} title={t('firewall.nav.policies')} desc={t('firewall.policies.lede')} />
      <div className={table.toolbar}>
        <div className={classes.filterBar}>
          <TextInput label={t('search.label')} placeholder={t('firewall.policies.searchHint')} value={q} onChange={(e) => setQ(e.currentTarget.value)} w={300} />
          <Select
            label={t('firewall.policies.table.kind')}
            placeholder={t('firewall.policies.anyKind')}
            data={(['base', 'addon'] as const).map((k) => ({ value: k, label: t(`firewall.kind.${k}`) }))}
            value={kind}
            clearable
            onChange={setKind}
          />
        </div>
        <ToAddPageBtn to="/firewall/policies/add" label={t('firewall.policies.add')} />
      </div>
      {error && <FwErrorBox error={error} fallback={t('firewall.errors.load')} />}
      <div className={table.scroll}>
        <table className={table.table}>
          <thead>
            <tr>
              {COLUMNS.map((c) => (
                <th key={c}>{t(`firewall.policies.table.${c}`)}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {shown.map(({ id, policy: p, usedBy, updated, project: pr }) => (
              <tr key={id}>
                <td>
                  <div className={table.name}>
                    {p.name || id} {id === data?.defaultPolicy && <span className={classes.badge}>{t('firewall.policies.isDefault')}</span>}
                  </div>
                  <div className={table.desc}>{id}</div>
                </td>
                <td>
                  <span className={classes.tag}>{t(`firewall.kind.${isAddon(p) ? 'addon' : 'base'}`)}</span>
                </td>
                <td>{pr ? <span className={classes.tag}>{pr}</span> : <span className={table.desc}>{t('firewall.policies.shared')}</span>}</td>
                <td>{isAddon(p) ? <span className={table.desc}>{t('firewall.policies.followsBase')}</span> : <ModeBadge mode={p.waf.disabled ? 'off' : (p.waf.mode ?? p.mode ?? 'monitor')} />}</td>
                <td className={table.mono}>{p.waf.crs_version ?? ''}</td>
                <td>{p.waf.blocking_paranoia ?? ''}</td>
                <td>{p.rate_limits?.length ?? 0}</td>
                <td>{p.waf.exclusions?.length ?? 0}</td>
                <td title={usedBy.map((u) => u.name || u.id).join(', ')}>
                  {t(usedBy.length === 1 ? 'firewall.policies.usedBy_one' : 'firewall.policies.usedBy_other', { count: usedBy.length })}
                </td>
                <td className={table.mono}>{updated ? timeAgo(updated) : ''}</td>
                <td>
                  <div className={classes.actions}>
                    <RouteLinkBtn size="compact-xs" variant="light" to="/firewall/policies/detail/$id" params={{ id }}>
                      {t('form.btn.view')}
                    </RouteLinkBtn>
                    {access.delete && (
                      <DeletePolicy
                        id={id}
                        name={p.name || id}
                        blocked={
                          id === data?.defaultPolicy
                            ? t('firewall.policies.deleteDefault')
                            : usedBy.length
                              ? t('firewall.policies.deleteInUse', { list: usedBy.map((u) => u.name || u.id).join(', ') })
                              : null
                        }
                      />
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!isLoading && !error && !data?.policies.length && <p className={table.empty}>{t('firewall.policies.empty')}</p>}
        {!!data?.policies.length && !shown.length && <p className={table.empty}>{t('search.noMatch')}</p>}
      </div>
    </>
  );
};
