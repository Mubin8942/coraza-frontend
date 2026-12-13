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
import { Select } from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { Link } from '@tanstack/react-router';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import PageHeader from '@/components/page/PageHeader';
import table from '@/components/plugins/PluginManagement.module.css';
import { fwApi } from '@/config/firewall';
import { useAccess } from '@/hooks/useAccess';

import classes from './Firewall.module.css';
import { FwErrorBox, ModeBadge } from './parts';
import { refreshFirewall, useFwBindings, useFwNotify } from './useFirewall';

type PickerProps = { kind: 'route' | 'service'; id: string; own: string | null; policies: string[]; onSaved?: () => void };

/** Saves as soon as a policy is picked. */
export const PolicyPicker = ({ kind, id, own, policies, onSaved }: PickerProps) => {
  const { t } = useTranslation();
  const access = useAccess();
  const notify = useFwNotify();
  const [busy, setBusy] = useState(false);
  const change = async (policy: string | null) => {
    if (policy === own) return;
    setBusy(true);
    try {
      await fwApi.bind(kind, id, policy);
      await refreshFirewall();
      onSaved?.();
      notifications.show({ message: t('firewall.bindings.saved'), color: 'green' });
    } catch (e) {
      notify(e);
    } finally {
      setBusy(false);
    }
  };
  // a route may name a policy that is gone; keep it visible
  const data = [...new Set([...policies, ...(own ? [own] : [])])];
  return (
    <Select
      size="xs"
      w={210}
      aria-label={t('firewall.bindings.table.change')}
      placeholder={t('firewall.bindings.inherit')}
      data={data}
      value={own}
      clearable
      searchable
      disabled={busy || !access.edit}
      onChange={change}
    />
  );
};

/** On a route's or service's own page. */
export const PolicyPanel = ({ kind, id, onSaved }: { kind: 'route' | 'service'; id: string; onSaved?: () => void }) => {
  const { t } = useTranslation();
  const { data } = useFwBindings();
  const route = kind === 'route' ? data?.routes.find((r) => r.id === id) : undefined;
  const service = kind === 'service' ? data?.services.find((s) => s.id === id) : undefined;
  if (!data?.installed || (!route && !service)) return null;
  const own = route ? (route.via === 'route' ? route.policy : null) : (service?.policy ?? null);
  return (
    <section className={table.card} style={{ marginBottom: 18 }}>
      <h2 className={table.cardHead}>{t('firewall.bindings.panel')}</h2>
      <p className={classes.text}>{t('firewall.bindings.panelHint')}</p>
      <div className={classes.pager} style={{ justifyContent: 'flex-start' }}>
        <PolicyPicker kind={kind} id={id} own={own} policies={data.policies.map((p) => p.id)} onSaved={onSaved} />
        {route && (
          <>
            <span>
              {route.policy} ({t(`firewall.via.${route.via}`)})
            </span>
            {route.mode && <ModeBadge mode={route.mode} />}
          </>
        )}
      </div>
    </section>
  );
};

export const BindingsPage = () => {
  const { t } = useTranslation();
  const { data, error } = useFwBindings();
  const policies = data?.policies.map((p) => p.id) ?? [];
  return (
    <>
      <PageHeader eyebrow={t('firewall.navGroup')} title={t('firewall.nav.bindings')} desc={t('firewall.bindings.lede')} />
      {error && <FwErrorBox error={error} fallback={t('firewall.errors.load')} />}
      {data && !data.installed && <div className={table.warn}>{t('firewall.bindings.notInstalled')}</div>}
      {data && (
        <div className={classes.stack}>
          <div className={table.scroll}>
            <table className={table.table}>
              <thead>
                <tr>
                  {(['route', 'uri', 'policy', 'from', 'mode', 'change'] as const).map((c) => (
                    <th key={c}>{t(`firewall.bindings.table.${c}`)}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {data.routes.map((r) => (
                  <tr key={r.id}>
                    <td>
                      <Link to="/routes/detail/$id" params={{ id: r.id }} className={table.name}>
                        {r.name || r.id}
                      </Link>
                      {r.name && <div className={table.desc}>{r.id}</div>}
                    </td>
                    <td className={table.mono}>
                      <div className={classes.path} title={r.uris.join(', ')}>
                        {r.uris.join(', ')}
                      </div>
                    </td>
                    <td>
                      {r.policy}
                      {r.missing && <div className={table.desc}>{t('firewall.bindings.missing', { id: r.policy })}</div>}
                    </td>
                    <td>{t(`firewall.via.${r.via}`)}</td>
                    <td>{r.mode && data.installed && <ModeBadge mode={r.mode} />}</td>
                    <td>
                      <PolicyPicker kind="route" id={r.id} own={r.via === 'route' ? r.policy : null} policies={policies} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {data.routes.length === 0 && <p className={table.empty}>{t('firewall.bindings.empty')}</p>}
          </div>
          {data.services.length > 0 && (
            <div className={table.scroll}>
              <table className={table.table}>
                <thead>
                  <tr>
                    <th>{t('firewall.bindings.table.service')}</th>
                    <th>{t('firewall.bindings.table.change')}</th>
                  </tr>
                </thead>
                <tbody>
                  {data.services.map((s) => (
                    <tr key={s.id}>
                      <td>
                        <Link to="/services/detail/$id" params={{ id: s.id }} className={table.name}>
                          {s.name || s.id}
                        </Link>
                      </td>
                      <td>
                        <PolicyPicker kind="service" id={s.id} own={s.policy} policies={policies} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </>
  );
};
