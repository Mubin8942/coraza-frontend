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
// Add or edit one policy. The tabs and the YAML tab edit the same document,
// so a field this form does not know survives an edit here.
import { Autocomplete, Button, NumberInput, Select, Switch, TagsInput, Textarea, TextInput } from '@mantine/core';
import { modals } from '@mantine/modals';
import { notifications } from '@mantine/notifications';
import { Editor } from '@monaco-editor/react';
import { useNavigate } from '@tanstack/react-router';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { parse, stringify } from 'yaml';

import { RouteLinkBtn } from '@/components/Btn';
import PageHeader from '@/components/page/PageHeader';
import table from '@/components/plugins/PluginManagement.module.css';
import {
  crsChoices,
  type Exclusion,
  fwApi,
  isAddon,
  type Mode,
  MODES,
  newPolicy,
  type Policy,
  type PolicyUser,
  type RateLimit,
  toAddon,
} from '@/config/firewall';
import { useAccess } from '@/hooks/useAccess';
import { setupMonacoEditor } from '@/utils/monaco';

import { AccessFields } from './AccessFields';
import classes from './Firewall.module.css';
import { FwErrorBox } from './parts';
import { refreshFirewall, useFwStatus } from './useFirewall';

setupMonacoEditor();

const TABS = ['general', 'waf', 'exclusions', 'limits', 'access', 'yaml'] as const;
export type PolicyTab = (typeof TABS)[number];

const numbers = (v: string[]) => [...new Set(v.map((x) => Number(x.trim())).filter((n) => Number.isInteger(n) && n > 0))];
const strings = (v?: (string | number)[]) => (v ?? []).map(String);
/** '' and NaN from a cleared number field mean "not set" */
const num = (v: string | number) => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);

type Props = { initial: Policy; rev: string | null; usedBy?: PolicyUser[]; startTab?: PolicyTab; dirty?: boolean; project?: string | null; projects?: string[] };

export const PolicyForm = ({ initial, rev, usedBy, startTab = 'general', dirty = false, project: initialProject = null, projects = [] }: Props) => {
  const { t } = useTranslation();
  const access = useAccess();
  const navigate = useNavigate();
  const { data: status } = useFwStatus();
  const [doc, setDoc] = useState<Policy>(initial);
  const [tab, setTab] = useState<PolicyTab>(startTab);
  const [yaml, setYaml] = useState('');
  const [yamlError, setYamlError] = useState<string | null>(null);
  const [busy, setBusy] = useState<'check' | 'save' | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<string | null>(null);
  const [touched, setTouched] = useState(dirty);
  const [project, setProject] = useState<string>(initialProject ?? '');
  const addon = isAddon(doc);

  const isNew = rev === null;
  const readOnly = !access.edit;
  const lockModes = !access.firewall;

  const update = (next: Policy) => {
    setDoc(next);
    setTouched(true);
    setError(null);
    setResult(null);
  };
  const set = (p: Partial<Policy>) => update({ ...doc, ...p });
  const setWaf = (p: Partial<Policy['waf']>) => update({ ...doc, waf: { ...doc.waf, ...p } });
  const waf = doc.waf;

  const openTab = (next: PolicyTab) => {
    if (yamlError) return;
    if (next === 'yaml') setYaml(stringify(doc));
    setTab(next);
  };
  const onYaml = (text: string) => {
    setYaml(text);
    try {
      const v: unknown = parse(text);
      if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('');
      const p = v as Policy;
      update({ ...p, waf: p.waf && typeof p.waf === 'object' ? p.waf : {} });
      setYamlError(null);
    } catch (e) {
      setYamlError(e instanceof Error ? e.message : '');
    }
  };

  const run = async (what: 'check' | 'save') => {
    if (busy || yamlError) return;
    setBusy(what);
    setError(null);
    setResult(null);
    try {
      if (what === 'check') {
        const r = await fwApi.check(doc);
        if (r.ok) setResult(r.compiled ? `${t('firewall.form.checked')}\n${r.message}` : t('firewall.form.notCompiled'));
        else setError({ refused: r.message });
        return;
      }
      const r = await fwApi.save(doc, rev, project.trim() || null);
      setTouched(false);
      notifications.show({ message: t(r.compiled ? 'firewall.form.saved' : 'firewall.form.savedNotCompiled'), color: r.compiled ? 'green' : 'yellow' });
      await refreshFirewall();
      navigate({ to: '/firewall/policies' });
    } catch (e) {
      setError(e);
    } finally {
      setBusy(null);
    }
  };

  const remove = () =>
    modals.openConfirmModal({
      centered: true,
      title: t('firewall.form.delete'),
      children: t('firewall.form.deleteConfirm', { id: doc.id }),
      labels: { confirm: t('firewall.form.delete'), cancel: t('firewall.cancel') },
      confirmProps: { color: 'red' },
      onConfirm: async () => {
        try {
          await fwApi.remove(doc.id);
          notifications.show({ message: t('firewall.form.deleted'), color: 'green' });
          await refreshFirewall();
          navigate({ to: '/firewall/policies' });
        } catch (e) {
          setError(e);
        }
      },
    });

  const refused = error && typeof error === 'object' && 'refused' in error ? String(error.refused) : null;

  return (
    <>
      <PageHeader
        eyebrow={`${t('firewall.navGroup')} / ${t('firewall.nav.policies')}`}
        title={isNew ? t('firewall.policies.add') : doc.name || initial.id}
        desc={t('firewall.form.lede')}
        extra={
          !isNew && access.delete ? (
            <Button size="compact-sm" variant="outline" color="red" onClick={remove}>
              {t('firewall.form.delete')}
            </Button>
          ) : undefined
        }
      />
      <div className={table.tabs} role="tablist">
        {TABS.map((k) => (
          <button key={k} type="button" role="tab" aria-selected={tab === k} data-active={tab === k || undefined} className={`${table.tab} ${classes.tabBtn}`} onClick={() => openTab(k)}>
            {t(`firewall.form.tabs.${k}`)}
            {k === 'exclusions' && !!waf.exclusions?.length && <span className={table.count}>{waf.exclusions.length}</span>}
            {k === 'limits' && !!doc.rate_limits?.length && <span className={table.count}>{doc.rate_limits.length}</span>}
          </button>
        ))}
      </div>

      <form
        className={`${classes.stack} ${classes.narrow}`}
        style={{ marginTop: 18 }}
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          run('save');
        }}
      >
        <fieldset disabled={readOnly} className={`${classes.stack} ${classes.plain}`}>
          {tab === 'general' && (
            <>
              <TextInput label={t('firewall.form.id')} description={t('firewall.form.idHint')} value={doc.id ?? ''} disabled={!isNew} maxLength={63} required onChange={(e) => set({ id: e.currentTarget.value })} />
              <TextInput label={t('firewall.form.name')} value={doc.name ?? ''} maxLength={120} onChange={(e) => set({ name: e.currentTarget.value || undefined })} />
              <Textarea label={t('firewall.form.description')} value={doc.description ?? ''} maxLength={2000} autosize minRows={2} onChange={(e) => set({ description: e.currentTarget.value || undefined })} />
              <Select
                label={t('firewall.form.kind')}
                description={isNew ? t('firewall.form.kindHint') : t('firewall.form.kindFixed')}
                data={(['base', 'addon'] as const).map((k) => ({ value: k, label: t(`firewall.kind.${k}`) }))}
                value={addon ? 'addon' : 'base'}
                allowDeselect={false}
                disabled={!isNew}
                onChange={(v) => update(v === 'addon' ? toAddon(doc) : { ...newPolicy(), id: doc.id, name: doc.name, description: doc.description })}
              />
              <Autocomplete
                label={t('firewall.form.project')}
                description={t('firewall.form.projectHint')}
                data={projects}
                value={project}
                maxLength={64}
                onChange={(v) => {
                  setProject(v);
                  setTouched(true);
                }}
              />
              {addon ? (
                <p className={classes.text}>{t('firewall.form.addonHint')}</p>
              ) : (
                <>
                  <Select
                    label={t('firewall.form.mode')}
                    description={lockModes ? t('firewall.form.modeLocked') : undefined}
                    data={MODES.map((m) => ({ value: m, label: t(`firewall.mode.${m}`) }))}
                    value={doc.mode ?? null}
                    allowDeselect={false}
                    disabled={lockModes}
                    onChange={(v) => v && set({ mode: v as Mode })}
                  />
                  {doc.mode && MODES.includes(doc.mode) && <p className={classes.text}>{t(`firewall.modeHint.${doc.mode}`)}</p>}
                </>
              )}
              {!isNew && (
                <div>
                  <span className={table.fieldLabel}>{t('firewall.form.usedBy')}</span>
                  <p className={classes.text}>{usedBy?.length ? usedBy.map((u) => `${u.kind}: ${u.name || u.id}`).join(', ') : t('firewall.form.unused')}</p>
                </div>
              )}
            </>
          )}

          {tab === 'waf' && addon && (
            <>
              <p className={classes.text}>{t('firewall.form.addonWafHint')}</p>
              <TagsInput label={t('firewall.form.staged')} description={t('firewall.form.stagedHint')} value={strings(waf.staged_rules)} onChange={(v) => setWaf({ staged_rules: numbers(v) })} />
              <TagsInput label={t('firewall.form.disabled')} value={strings(waf.disabled_rules)} onChange={(v) => setWaf({ disabled_rules: numbers(v) })} />
              <Textarea label={t('firewall.form.rulesAfter')} description={t('firewall.form.rulesAfterHint')} value={waf.rules_after ?? ''} autosize minRows={3} maxRows={18} spellCheck={false} styles={{ input: { fontFamily: 'var(--c-mono)', fontSize: 12.5 } }} onChange={(e) => setWaf({ rules_after: e.currentTarget.value || undefined })} />
            </>
          )}
          {tab === 'waf' && !addon && (
            <>
              <Switch label={t('firewall.form.wafOff')} description={t('firewall.form.wafOffHint')} color="crimson" checked={!waf.disabled} disabled={lockModes} onChange={(e) => setWaf({ disabled: e.currentTarget.checked ? undefined : true })} />
              <div className={classes.two}>
                <Select label={t('firewall.form.crs')} description={t('firewall.form.crsHint')} data={crsChoices(status?.engines.list, waf.crs_version)} value={waf.crs_version ?? null} allowDeselect={false} onChange={(v) => v && setWaf({ crs_version: v })} />
                <NumberInput label={t('firewall.form.paranoia')} description={t('firewall.form.paranoiaHint')} min={1} max={4} value={waf.blocking_paranoia ?? ''} onChange={(v) => setWaf({ blocking_paranoia: num(v) })} />
                <NumberInput label={t('firewall.form.detection')} description={t('firewall.form.detectionHint')} min={1} max={4} value={waf.detection_paranoia ?? ''} onChange={(v) => setWaf({ detection_paranoia: num(v) })} />
                <NumberInput label={t('firewall.form.inbound')} description={t('firewall.form.inboundHint')} min={1} value={waf.inbound_threshold ?? ''} onChange={(v) => setWaf({ inbound_threshold: num(v) })} />
                <NumberInput label={t('firewall.form.bodyLimit')} description={t('firewall.form.bodyLimitHint')} min={1} value={waf.request_body_limit ?? ''} onChange={(v) => setWaf({ request_body_limit: num(v) })} />
                <NumberInput label={t('firewall.form.args')} placeholder="256" min={1} max={1000} value={waf.arguments_limit ?? ''} onChange={(v) => setWaf({ arguments_limit: num(v) })} />
              </div>
              <TagsInput label={t('firewall.form.methods')} data={['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']} value={strings(waf.allowed_methods)} onChange={(v) => setWaf({ allowed_methods: v.map((x) => x.toUpperCase()) })} />
              <TagsInput label={t('firewall.form.types')} description={t('firewall.form.typesHint')} data={['application/json', 'application/x-www-form-urlencoded', 'multipart/form-data', 'application/xml', 'text/xml']} value={strings(waf.allowed_content_types)} onChange={(v) => setWaf({ allowed_content_types: v.map((x) => x.toLowerCase()) })} />
              <TagsInput label={t('firewall.form.staged')} description={t('firewall.form.stagedHint')} value={strings(waf.staged_rules)} onChange={(v) => setWaf({ staged_rules: numbers(v) })} />
              <TagsInput label={t('firewall.form.enforceOnly')} description={t('firewall.form.enforceOnlyHint')} value={strings(waf.enforce_only)} onChange={(v) => setWaf({ enforce_only: numbers(v) })} />
              <TagsInput label={t('firewall.form.disabled')} value={strings(waf.disabled_rules)} onChange={(v) => setWaf({ disabled_rules: numbers(v) })} />
              <Textarea label={t('firewall.form.rulesAfter')} description={t('firewall.form.rulesAfterHint')} value={waf.rules_after ?? ''} autosize minRows={3} maxRows={18} spellCheck={false} styles={{ input: { fontFamily: 'var(--c-mono)', fontSize: 12.5 } }} onChange={(e) => setWaf({ rules_after: e.currentTarget.value || undefined })} />
            </>
          )}

          {tab === 'exclusions' && <Exclusions list={waf.exclusions ?? []} onChange={(exclusions) => setWaf({ exclusions })} />}
          {tab === 'limits' && <Limits list={doc.rate_limits ?? []} lockModes={lockModes} onChange={(rate_limits) => set({ rate_limits })} />}
          {tab === 'access' && <AccessFields value={doc.access ?? {}} lockMode={lockModes} onChange={(a) => set({ access: a })} />}
        </fieldset>

        {tab === 'yaml' && (
          <div className={table.editor}>
            <Editor height={520} language="yaml" theme="vs-dark" value={yaml} onChange={(v) => onYaml(v ?? '')} options={{ minimap: { enabled: false }, fontSize: 13, tabSize: 2, scrollBeyondLastLine: false, automaticLayout: true, readOnly }} />
          </div>
        )}
        {yamlError !== null && (
          <div className={table.error} role="alert">
            {t('firewall.errors.yaml')} {yamlError}
          </div>
        )}
        {refused !== null ? (
          <div className={table.error} role="alert">
            {t('firewall.errors.policy_refused')}
            {`\n${refused}`}
          </div>
        ) : error ? (
          <FwErrorBox error={error} />
        ) : null}
        {result && (
          <div className={classes.ok} role="status">
            {result}
          </div>
        )}

        <div className={table.foot}>
          {!readOnly && (
            <>
              <Button type="submit" variant="gradient" loading={busy === 'save'} disabled={!touched || yamlError !== null}>
                {t('firewall.save')}
              </Button>
              <Button variant="outline" loading={busy === 'check'} disabled={yamlError !== null} onClick={() => run('check')}>
                {t('firewall.form.check')}
              </Button>
            </>
          )}
          <RouteLinkBtn variant="outline" color="dark" to="/firewall/policies">
            {t('firewall.cancel')}
          </RouteLinkBtn>
        </div>
      </form>
    </>
  );
};

type ListProps<T> = { list: T[]; onChange: (v: T[]) => void };
const at = <T,>(list: T[], i: number, p: Partial<T>) => list.map((x, j) => (j === i ? { ...x, ...p } : x));

const ScopeFields = ({ scope = {}, onChange }: { scope?: Exclusion['scope']; onChange: (s: Exclusion['scope']) => void }) => {
  const { t } = useTranslation();
  return (
    <>
      <TextInput label={t('firewall.form.path')} placeholder="/api/v1/auth/login" value={scope.path ?? ''} onChange={(e) => onChange({ ...scope, path: e.currentTarget.value || undefined })} />
      <TextInput label={t('firewall.form.prefix')} placeholder="/api/v1/auth" value={scope.path_prefix ?? ''} onChange={(e) => onChange({ ...scope, path_prefix: e.currentTarget.value || undefined })} />
      <TagsInput label={t('firewall.form.scopeMethods')} data={['GET', 'POST', 'PUT', 'PATCH', 'DELETE']} value={strings(scope.methods)} onChange={(v) => onChange({ ...scope, methods: v.map((x) => x.toUpperCase()) })} />
    </>
  );
};

const Exclusions = ({ list, onChange }: ListProps<Exclusion>) => {
  const { t } = useTranslation();
  return (
    <>
      {list.length === 0 && <p className={classes.text}>{t('firewall.form.noExclusions')}</p>}
      {list.map((x, i) => (
        // the position is the identity here: the ID is being typed
        <section key={i} className={classes.item}>
          <div className={classes.itemHead}>
            <span>{x.id || i + 1}</span>
            <Button size="compact-xs" variant="subtle" color="red" onClick={() => onChange(list.filter((_, j) => j !== i))}>
              {t('firewall.remove')}
            </Button>
          </div>
          <div className={classes.two}>
            <TextInput label={t('firewall.form.id')} value={x.id} maxLength={63} required onChange={(e) => onChange(at(list, i, { id: e.currentTarget.value }))} />
            <TextInput label={t('firewall.form.description')} value={x.description ?? ''} maxLength={500} onChange={(e) => onChange(at(list, i, { description: e.currentTarget.value || undefined }))} />
            <TagsInput label={t('firewall.form.exRules')} value={strings(x.rules)} onChange={(v) => onChange(at(list, i, { rules: numbers(v) }))} />
            <TagsInput label={t('firewall.form.exTags')} data={['attack-sqli', 'attack-xss', 'attack-rce', 'attack-lfi', 'attack-rfi', 'attack-injection-generic']} value={strings(x.tags)} onChange={(tags) => onChange(at(list, i, { tags }))} />
            <ScopeFields scope={x.scope} onChange={(scope) => onChange(at(list, i, { scope }))} />
            <TextInput label={t('firewall.form.expires')} description={t('firewall.form.expiresHint')} value={x.expires ?? ''} onChange={(e) => onChange(at(list, i, { expires: e.currentTarget.value || undefined }))} />
          </div>
          <TagsInput mt="sm" label={t('firewall.form.exTargets')} description={t('firewall.form.exTargetsHint')} value={strings(x.targets)} onChange={(targets) => onChange(at(list, i, { targets }))} />
        </section>
      ))}
      <div>
        <Button variant="light" size="compact-sm" onClick={() => onChange([...list, { id: '' }])}>
          {t('firewall.form.addExclusion')}
        </Button>
      </div>
    </>
  );
};

const STORE = ['local', 'allow', 'deny'] as const;
const LIMIT_MODE = ['policy', 'enforce', 'monitor'] as const;
const Limits = ({ list, onChange, lockModes }: ListProps<RateLimit> & { lockModes: boolean }) => {
  const { t } = useTranslation();
  return (
    <>
      {list.length === 0 && <p className={classes.text}>{t('firewall.form.noLimits')}</p>}
      {list.map((x, i) => (
        <section key={i} className={classes.item}>
          <div className={classes.itemHead}>
            <span>{x.id || i + 1}</span>
            <Button size="compact-xs" variant="subtle" color="red" onClick={() => onChange(list.filter((_, j) => j !== i))}>
              {t('firewall.remove')}
            </Button>
          </div>
          <div className={classes.two}>
            <TextInput label={t('firewall.form.id')} value={x.id} maxLength={63} required onChange={(e) => onChange(at(list, i, { id: e.currentTarget.value }))} />
            <TagsInput label={t('firewall.form.key')} description={t('firewall.form.keyHint')} data={['client_ip', 'consumer', 'route', 'service', 'host', 'all', 'body:msisdn', 'header:X-Device-Id']} maxTags={5} value={strings(x.key)} onChange={(key) => onChange(at(list, i, { key }))} />
            <NumberInput label={t('firewall.form.limit')} min={1} value={x.limit ?? ''} onChange={(v) => onChange(at(list, i, { limit: num(v) }))} />
            <TextInput label={t('firewall.form.window')} description={t('firewall.form.windowHint')} value={x.window} onChange={(e) => onChange(at(list, i, { window: e.currentTarget.value.trim() }))} />
            <NumberInput label={t('firewall.form.burst')} min={1} value={x.burst ?? ''} onChange={(v) => onChange(at(list, i, { burst: num(v) }))} />
            <ScopeFields scope={x.scope} onChange={(scope) => onChange(at(list, i, { scope }))} />
            <Select label={t('firewall.form.store')} data={STORE.map((v) => ({ value: v, label: t(`firewall.form.storeOpt.${v}`) }))} value={x.on_store_error ?? 'local'} allowDeselect={false} onChange={(v) => onChange(at(list, i, { on_store_error: v as RateLimit['on_store_error'] }))} />
            <Select label={t('firewall.form.limitMode')} disabled={lockModes} data={LIMIT_MODE.map((v) => ({ value: v, label: t(`firewall.form.limitModeOpt.${v}`) }))} value={x.mode ?? 'policy'} allowDeselect={false} onChange={(v) => onChange(at(list, i, { mode: v === 'policy' ? undefined : (v as RateLimit['mode']) }))} />
          </div>
          <Switch mt="sm" color="crimson" label={t('firewall.form.sliding')} checked={!!x.sliding} onChange={(e) => onChange(at(list, i, { sliding: e.currentTarget.checked || undefined }))} />
        </section>
      ))}
      <div>
        <Button variant="light" size="compact-sm" onClick={() => onChange([...list, { id: '', key: ['client_ip'], limit: 60, window: '1m' }])}>
          {t('firewall.form.addLimit')}
        </Button>
      </div>
    </>
  );
};
