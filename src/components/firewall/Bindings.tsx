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
import { Button, Checkbox, Drawer, Select, TextInput } from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { Link } from '@tanstack/react-router';
import { useAtomValue } from 'jotai';
import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';

import PageHeader from '@/components/page/PageHeader';
import table from '@/components/plugins/PluginManagement.module.css';
import { type Bindings, fwApi, type RouteBinding } from '@/config/firewall';
import { useAccess } from '@/hooks/useAccess';
import { inProject, projectAtom } from '@/stores/project';
import { matchesSearch } from '@/utils/search';

import classes from './Firewall.module.css';
import { FwErrorBox, ModeBadge } from './parts';
import { fwError, refreshFirewall, useFwBindings, useFwNotify } from './useFirewall';

type Kind = 'route' | 'service';
type PickerProps = { kind: Kind; id: string; own: string | null; addons?: string[]; policies: string[]; onSaved?: () => void; placeholder?: string };

/** Saves as soon as a base policy is picked; the add-ons stay as they are. */
export const PolicyPicker = ({ kind, id, own, addons = [], policies, onSaved, placeholder }: PickerProps) => {
  const { t } = useTranslation();
  const access = useAccess();
  const notify = useFwNotify();
  const [busy, setBusy] = useState(false);
  const change = async (policy: string | null) => {
    if (policy === own) return;
    setBusy(true);
    try {
      await fwApi.bind(kind, id, policy, policy ? addons : []);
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
      w={230}
      aria-label={t('firewall.bindings.table.change')}
      placeholder={placeholder ?? t('firewall.bindings.inherit')}
      data={data}
      value={own}
      clearable
      searchable
      disabled={busy || !access.edit}
      onChange={change}
    />
  );
};

const MARK = { ok: '✓', bad: '✕', busy: '…' };

type Target = { kind: Kind; id: string; name: string; policy: string; addons: string[] };

/** Picks a route's add-ons, and checks the combination before anything is written. */
const AddonsDrawer = ({ target, data, onClose }: { target: Target | null; data: Bindings; onClose: () => void }) => {
  const { t } = useTranslation();
  const notify = useFwNotify();
  const [picked, setPicked] = useState<string[]>([]);
  const [check, setCheck] = useState<{ ok: boolean; compiled: boolean; message: string } | { error: string } | null>(null);
  const [checking, setChecking] = useState(false);
  const [saving, setSaving] = useState(false);
  const addons = data.policies.filter((p) => p.kind === 'addon');

  useEffect(() => {
    setPicked(target?.addons ?? []);
    setCheck(null);
  }, [target]);

  // checked again whenever the choice changes
  useEffect(() => {
    if (!target) return;
    let stale = false;
    setChecking(true);
    const timer = setTimeout(async () => {
      try {
        const r = await fwApi.checkCombination(target.policy, picked);
        if (!stale) setCheck(r);
      } catch (e) {
        const { key, detail } = fwError(e);
        if (!stale) setCheck({ error: [t(`firewall.errors.${key}`), detail].filter(Boolean).join(' ') });
      } finally {
        if (!stale) setChecking(false);
      }
    }, 300);
    return () => {
      stale = true;
      clearTimeout(timer);
    };
  }, [target, picked, t]);

  const toggle = (id: string, on: boolean) => setPicked(on ? [...picked, id] : picked.filter((x) => x !== id));
  const changed = !!target && picked.join('+') !== target.addons.join('+');
  const ok = !!check && 'ok' in check && check.ok;
  const lines = check && 'ok' in check && !check.ok ? check.message.split('\n').filter(Boolean) : [];

  const attach = async () => {
    if (!target) return;
    setSaving(true);
    try {
      await fwApi.bind(target.kind, target.id, target.policy, picked);
      await refreshFirewall();
      notifications.show({ message: t('firewall.addons.saved'), color: 'green' });
      onClose();
    } catch (e) {
      notify(e);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Drawer opened={!!target} onClose={onClose} position="right" size="lg" title={t('firewall.addons.title')}>
      {target && (
        <div className={classes.stack}>
          <div className={classes.eyebrowLine}>
            {t(`firewall.bindings.table.${target.kind}`)} {target.name || target.id}
          </div>
          <p className={classes.text} style={{ marginTop: 0 }}>
            {t('firewall.addons.lede', { base: target.policy })}
          </p>
          {addons.length === 0 && <p className={classes.text}>{t('firewall.addons.none')}</p>}
          <div>
            {addons.map((p) => (
              <Checkbox
                key={p.id}
                className={classes.opt}
                color="crimson"
                checked={picked.includes(p.id)}
                onChange={(e) => toggle(p.id, e.currentTarget.checked)}
                label={
                  <>
                    <b>{p.id}</b> {p.project && <span className={classes.tag}>{p.project}</span>}
                  </>
                }
              />
            ))}
          </div>
          <section aria-live="polite">
            <h3 className={table.cardHead}>{t('firewall.addons.check')}</h3>
            <ol className={classes.steps}>
              {checking && (
                <li>
                  <span className={classes.badge} data-tone="info" aria-hidden>
                    {MARK.busy}
                  </span>
                  <div className={classes.stepTitle}>{t('firewall.addons.checking')}</div>
                </li>
              )}
              {!checking && ok && (
                <li>
                  <span className={classes.badge} data-tone="ok" aria-hidden>
                    {MARK.ok}
                  </span>
                  <div>
                    <div className={classes.stepTitle}>{t('firewall.addons.fits')}</div>
                    <p className={classes.text}>{'message' in check! && check.compiled ? check.message : t('firewall.addons.notCompiled')}</p>
                  </div>
                </li>
              )}
              {!checking &&
                lines.map((line) => (
                  <li key={line}>
                    <span className={classes.badge} data-tone="bad" aria-hidden>
                    {MARK.bad}
                  </span>
                    <div className={classes.stepTitle} style={{ fontWeight: 500 }}>
                      {line}
                    </div>
                  </li>
                ))}
              {!checking && check && 'error' in check && (
                <li>
                  <span className={classes.badge} data-tone="bad" aria-hidden>
                    {MARK.bad}
                  </span>
                  <div className={classes.stepTitle}>{check.error}</div>
                </li>
              )}
            </ol>
          </section>
          <div className={table.foot}>
            <Button variant="gradient" disabled={!ok || !changed || checking} loading={saving} onClick={attach}>
              {picked.length ? t(picked.length === 1 ? 'firewall.addons.attach_one' : 'firewall.addons.attach_other', { count: picked.length }) : t('firewall.addons.detachAll')}
            </Button>
            <Button variant="outline" color="dark" onClick={onClose}>
              {t('firewall.cancel')}
            </Button>
          </div>
        </div>
      )}
    </Drawer>
  );
};

/** A route's add-ons: removable where the route binds its own policy. */
const AddonChips = ({ row, canEdit, onAdd }: { row: RouteBinding; canEdit: boolean; onAdd: () => void }) => {
  const { t } = useTranslation();
  const notify = useFwNotify();
  const own = row.via === 'route';
  const remove = async (id: string) => {
    try {
      await fwApi.bind('route', row.id, row.policy, row.addons.filter((a) => a !== id));
      await refreshFirewall();
    } catch (e) {
      notify(e);
    }
  };
  return (
    <div className={classes.chips}>
      {row.addons.map((a) => (
        <span key={a} className={classes.chip}>
          {a}
          {own && canEdit && (
            <button type="button" aria-label={t('firewall.addons.remove', { id: a })} onClick={() => remove(a)}>
              ×
            </button>
          )}
        </span>
      ))}
      {own && canEdit && (
        <button type="button" className={classes.addLink} onClick={onAdd}>
          + {t('firewall.addons.add')}
        </button>
      )}
      {!own && !row.addons.length && <span className={table.desc}>{t('firewall.addons.ownFirst')}</span>}
    </div>
  );
};

/** On a route's or service's own page. */
export const PolicyPanel = ({ kind, id, onSaved }: { kind: Kind; id: string; onSaved?: () => void }) => {
  const { t } = useTranslation();
  const { data } = useFwBindings();
  const route = kind === 'route' ? data?.routes.find((r) => r.id === id) : undefined;
  const service = kind === 'service' ? data?.services.find((s) => s.id === id) : undefined;
  if (!data?.installed || (!route && !service)) return null;
  const own = route ? (route.via === 'route' ? route.policy : null) : (service?.policy ?? null);
  const addons = route ? (route.via === 'route' ? route.addons : []) : (service?.addons ?? []);
  const bases = data.policies.filter((p) => p.kind !== 'addon').map((p) => p.id);
  return (
    <section className={table.card} style={{ marginBottom: 18 }}>
      <h2 className={table.cardHead}>{t('firewall.bindings.panel')}</h2>
      <p className={classes.text}>{t('firewall.bindings.panelHint')}</p>
      <div className={classes.pager} style={{ justifyContent: 'flex-start' }}>
        <PolicyPicker kind={kind} id={id} own={own} addons={addons} policies={bases} onSaved={onSaved} />
        {route && (
          <>
            <span>
              {route.policy} ({t(`firewall.via.${route.via}`)})
            </span>
            {route.addons.length > 0 && <span>+ {route.addons.join(', ')}</span>}
            {route.mode && <ModeBadge mode={route.mode} />}
          </>
        )}
      </div>
    </section>
  );
};

const ANY = '';

export const BindingsPage = () => {
  const { t } = useTranslation();
  const access = useAccess();
  const { data, error } = useFwBindings();
  const project = useAtomValue(projectAtom);
  const [q, setQ] = useState('');
  const [policyFilter, setPolicyFilter] = useState(ANY);
  const [modeFilter, setModeFilter] = useState(ANY);
  const [target, setTarget] = useState<Target | null>(null);
  const bases = data?.policies.filter((p) => p.kind !== 'addon').map((p) => p.id) ?? [];
  const routes = useMemo(
    () =>
      (data?.routes ?? []).filter(
        (r) =>
          inProject(project, r.project) &&
          matchesSearch(q, r.id, r.name, r.policy, ...r.uris, ...r.addons) &&
          (!policyFilter || r.policy === policyFilter || r.addons.includes(policyFilter)) &&
          (!modeFilter || r.mode === modeFilter)
      ),
    [data, project, q, policyFilter, modeFilter]
  );
  const services = (data?.services ?? []).filter((s) => inProject(project, s.project) && matchesSearch(q, s.id, s.name, s.policy));

  return (
    <>
      <PageHeader eyebrow={t('firewall.navGroup')} title={t('firewall.nav.bindings')} desc={t('firewall.bindings.lede')} />
      {error && <FwErrorBox error={error} fallback={t('firewall.errors.load')} />}
      {data && !data.installed && <div className={table.warn}>{t('firewall.bindings.notInstalled')}</div>}
      {data && (
        <div className={classes.stack}>
          <div className={classes.filterBar}>
            <TextInput label={t('search.label')} placeholder={t('firewall.bindings.searchHint')} value={q} onChange={(e) => setQ(e.currentTarget.value)} w={320} />
            <Select label={t('firewall.bindings.table.policy')} placeholder={t('firewall.bindings.anyPolicy')} data={data.policies.map((p) => p.id)} value={policyFilter || null} clearable searchable onChange={(v) => setPolicyFilter(v ?? ANY)} />
            <Select
              label={t('firewall.bindings.table.mode')}
              placeholder={t('firewall.bindings.anyMode')}
              data={(['blocking', 'staging', 'monitor', 'off'] as const).map((m) => ({ value: m, label: t(`firewall.mode.${m}`) }))}
              value={modeFilter || null}
              clearable
              onChange={(v) => setModeFilter(v ?? ANY)}
            />
          </div>
          <div className={table.scroll}>
            <table className={table.table}>
              <thead>
                <tr>
                  {(['route', 'project', 'uri', 'base', 'addons', 'mode'] as const).map((c) => (
                    <th key={c}>{t(`firewall.bindings.table.${c}`)}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {routes.map((r) => (
                  <tr key={r.id}>
                    <td>
                      <Link to="/routes/detail/$id" params={{ id: r.id }} className={table.name}>
                        {r.name || r.id}
                      </Link>
                      {r.name && <div className={table.desc}>{r.id}</div>}
                    </td>
                    <td>{r.project ? <span className={classes.tag}>{r.project}</span> : <span className={table.desc}>{t('projects.none')}</span>}</td>
                    <td className={table.mono}>
                      <div className={classes.path} title={r.uris.join(', ')}>
                        {r.uris.join(', ')}
                      </div>
                    </td>
                    <td>
                      {/* a route without its own policy shows the one it gets, and from where, in the picker */}
                      <PolicyPicker
                        kind="route"
                        id={r.id}
                        own={r.via === 'route' ? r.policy : null}
                        addons={r.via === 'route' ? r.addons : []}
                        policies={bases}
                        placeholder={t('firewall.bindings.inherited', { policy: r.policy, via: t(`firewall.via.${r.via}`) })}
                      />
                      {r.missing && <div className={table.desc}>{t('firewall.bindings.missing', { id: r.policy })}</div>}
                    </td>
                    <td>
                      <AddonChips row={r} canEdit={access.firewall} onAdd={() => setTarget({ kind: 'route', id: r.id, name: r.name, policy: r.policy, addons: r.addons })} />
                    </td>
                    <td>{r.mode && data.installed && <ModeBadge mode={r.mode} />}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {routes.length === 0 && <p className={table.empty}>{data.routes.length ? t('search.noMatch') : t('firewall.bindings.empty')}</p>}
          </div>
          <div className={table.desc}>{t('firewall.bindings.count', { count: routes.length, total: data.routes.length })}</div>
          {services.length > 0 && (
            <div className={table.scroll}>
              <table className={table.table}>
                <thead>
                  <tr>
                    <th>{t('firewall.bindings.table.service')}</th>
                    <th>{t('firewall.bindings.table.project')}</th>
                    <th>{t('firewall.bindings.table.base')}</th>
                    <th>{t('firewall.bindings.table.addons')}</th>
                  </tr>
                </thead>
                <tbody>
                  {services.map((s) => (
                    <tr key={s.id}>
                      <td>
                        <Link to="/services/detail/$id" params={{ id: s.id }} className={table.name}>
                          {s.name || s.id}
                        </Link>
                      </td>
                      <td>{s.project && <span className={classes.tag}>{s.project}</span>}</td>
                      <td>
                        <PolicyPicker kind="service" id={s.id} own={s.policy} addons={s.addons} policies={bases} />
                      </td>
                      <td>
                        <div className={classes.chips}>
                          {s.addons.map((a) => (
                            <span key={a} className={classes.chip}>
                              {a}
                            </span>
                          ))}
                          {s.policy && access.firewall && (
                            <button type="button" className={classes.addLink} onClick={() => setTarget({ kind: 'service', id: s.id, name: s.name, policy: s.policy!, addons: s.addons })}>
                              {s.addons.length ? t('firewall.addons.edit') : `+ ${t('firewall.addons.add')}`}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
      {data && <AddonsDrawer target={target} data={data} onClose={() => setTarget(null)} />}
    </>
  );
};
