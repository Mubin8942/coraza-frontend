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
// AI Shield's Tuning: whether and how it inspects, at which confidence it
// blocks, per policy; the exceptions made to it; what it never sees.
import { Button, MultiSelect, Select, Switch, TagsInput, Textarea, TextInput } from '@mantine/core';
import { modals } from '@mantine/modals';
import { notifications } from '@mantine/notifications';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

import fw from '@/components/firewall/Firewall.module.css';
import { useFwPolicies } from '@/components/firewall/useFirewall';
import PageHeader from '@/components/page/PageHeader';
import table from '@/components/plugins/PluginManagement.module.css';
import { AI_MODES, aiApi, type AiException, type AiMode, type AiSettings, EXCEPTION_ACTIONS, type ExceptionAction, type ExceptionMatch, type Threshold,THRESHOLDS } from '@/config/ai';
import { useAccess } from '@/hooks/useAccess';

import { AiBanner, AiErrorBox } from './parts';
import { aiError, refreshAiShield, useAiHistory, useAiSettings } from './useAiShield';

const lines = (v?: string[]) => (v ?? []).join('\n');
const listOf = (s: string) => s.split('\n').map((x) => x.trim()).filter(Boolean);
// A heading in sentence case: the first letter upper, the rest as written.
const cap = (s: string) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : s);
// The match conditions in the firewall pages' own words.
const MATCH_LABEL: Record<string, string> = { url: 'path', param_name: 'parameter', param_value: 'value', source_ip: 'client', country: 'country' };
const matchText = (e: AiException) =>
  Object.entries(e.match)
    .map(([k, v]) => `${MATCH_LABEL[k] ?? k} ${(v as string[]).join(' | ')}`)
    .join(' · ');

export const TuningPage = () => {
  const { t } = useTranslation();
  const access = useAccess();
  const { data, error, refetch } = useAiSettings();
  const history = useAiHistory().data?.list ?? [];
  const policyIds = (useFwPolicies().data?.policies ?? []).filter((p) => p.policy.kind !== 'addon').map((p) => p.id);
  const [draft, setDraft] = useState<AiSettings>({ enabled: false });
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [bypass, setBypass] = useState({ routes: '', paths: '', sources: '' });
  const [trusted, setTrusted] = useState('');
  // a new exception defined by hand, like a Coraza exclusion
  const [newEx, setNewEx] = useState<{ action: ExceptionAction; match: Record<string, string[]>; policies: string[]; days: number }>({ action: 'skip', match: {}, policies: [], days: 0 });

  useEffect(() => {
    const s = data?.settings ?? { enabled: false };
    setDraft(s);
    setBypass({ routes: lines(s.bypass?.routes), paths: lines(s.bypass?.paths), sources: lines(s.bypass?.sources) });
    setTrusted(lines(s.trusted_sources));
  }, [data]);

  // editors tune; whether and how AI Shield inspects is an administrator's
  const admin = access.firewall;
  const canEdit = access.edit;
  const policy = (id: string) => draft.policies?.[id] ?? {};
  const setPolicy = (id: string, p: { mode?: AiMode; confidence?: Threshold }) => setDraft({ ...draft, policies: { ...draft.policies, [id]: { ...policy(id), ...p } } });
  const EX_FIELDS = [
    ['url', 'path'],
    ['param_name', 'parameter'],
    ['param_value', 'value'],
    ['source_ip', 'client'],
    ['country', 'country'],
  ] as const;
  const exFilled = EX_FIELDS.some(([k]) => (newEx.match[k]?.length ?? 0) > 0);
  const addException = () => {
    const match: ExceptionMatch = {};
    for (const [k] of EX_FIELDS) if (newEx.match[k]?.length) match[k] = newEx.match[k];
    const exc: AiException = {
      id: `x-${Math.random().toString(16).slice(2, 10)}`,
      action: newEx.action,
      match,
      ...(newEx.policies.length ? { policies: newEx.policies } : {}),
      ...(newEx.days ? { expires: new Date(Date.now() + newEx.days * 86400000).toISOString() } : {}),
    };
    setDraft((d) => ({ ...d, exceptions: [...(d.exceptions ?? []), exc] }));
    setNewEx({ action: 'skip', match: {}, policies: [], days: 0 });
  };
  const removeException = (id: string) =>
    modals.openConfirmModal({
      title: t('ai.tuning.removeExceptionTitle'),
      children: t('ai.tuning.removeExceptionConfirm', { id }),
      labels: { confirm: t('ai.remove'), cancel: t('firewall.cancel') },
      confirmProps: { color: 'red' },
      onConfirm: () => setDraft((d) => ({ ...d, exceptions: (d.exceptions ?? []).filter((e) => e.id !== id) })),
    });

  const save = async () => {
    if (!data) return;
    setBusy(true);
    try {
      const settings: AiSettings = {
        ...draft,
        bypass: { routes: listOf(bypass.routes), paths: listOf(bypass.paths), sources: listOf(bypass.sources) },
        trusted_sources: listOf(trusted),
      };
      await aiApi.save(settings, data.revision, reason);
      setReason('');
      notifications.show({ color: 'green', message: t('ai.tuning.saved') });
      refreshAiShield();
      refetch();
    } catch (e) {
      const { key, detail } = aiError(e);
      notifications.show({ color: 'red', message: [t(`ai.errors.${key}`), detail].filter(Boolean).join(' ') });
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader eyebrow={t('ai.navGroup')} title={t('ai.nav.tuning')} desc={t('ai.tuning.lede')} />
      <AiBanner />
      {error && <AiErrorBox error={error} />}
      {data && (
        <div className={fw.stack}>
          <section className={fw.item}>
            <h3 className={table.cardHead}>{t('ai.tuning.general')}</h3>
            <Switch label={t('ai.tuning.enabled')} checked={draft.enabled} disabled={!admin} onChange={(e) => setDraft({ ...draft, enabled: e.currentTarget.checked })} />
            <Select label={t('ai.tuning.mode')} description={t('ai.tuning.modeHint')} disabled={!admin} allowDeselect={false} value={draft.mode ?? 'monitor'} onChange={(v) => setDraft({ ...draft, mode: v as AiMode })} data={AI_MODES.map((m) => ({ value: m, label: t(`ai.mode.${m}`) }))} />
            <Select label={t('ai.tuning.confidence')} description={t('ai.tuning.confidenceHint')} disabled={!canEdit} allowDeselect={false} value={draft.confidence ?? 'high'} onChange={(v) => setDraft({ ...draft, confidence: v as Threshold })} data={THRESHOLDS.map((c) => ({ value: c, label: t(`ai.threshold.${c}`) }))} />
            {!admin && <p className={fw.text}>{t('ai.tuning.adminOnly')}</p>}
          </section>

          <section className={fw.item}>
            <h3 className={table.cardHead}>{t('ai.tuning.policies')}</h3>
            <p className={fw.text}>{t('ai.tuning.policiesHint')}</p>
            <div className={table.scroll}>
              <table className={table.table}>
                <thead>
                  <tr>
                    <th>{t('ai.tuning.policy')}</th>
                    <th>{t('ai.tuning.mode')}</th>
                    <th>{t('ai.tuning.confidence')}</th>
                  </tr>
                </thead>
                <tbody>
                  {policyIds.map((id) => (
                    <tr key={id}>
                      <td>{id}</td>
                      <td>
                        <Select size="xs" disabled={!admin} clearable placeholder={t('ai.tuning.inherit')} value={policy(id).mode ?? null} onChange={(v) => setPolicy(id, { mode: (v || undefined) as AiMode | undefined })} data={AI_MODES.map((m) => ({ value: m, label: t(`ai.mode.${m}`) }))} />
                      </td>
                      <td>
                        <Select size="xs" disabled={!canEdit} clearable placeholder={t('ai.tuning.inherit')} value={policy(id).confidence ?? null} onChange={(v) => setPolicy(id, { confidence: (v || undefined) as Threshold | undefined })} data={THRESHOLDS.map((c) => ({ value: c, label: t(`ai.threshold.${c}`) }))} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className={fw.item}>
            <h3 className={table.cardHead}>{t('ai.tuning.exceptions')}</h3>
            <p className={fw.text}>{t('ai.tuning.exceptionsHint')}</p>
            {!(draft.exceptions ?? []).length && <p className={table.empty}>{t('ai.tuning.noExceptions')}</p>}
            {(draft.exceptions ?? []).map((e) => (
              <div key={e.id} className={fw.histItem}>
                <div className={fw.histTop}>
                  <span className={fw.histMain}>{cap(t(`ai.action.${e.action}`))} · {matchText(e)}</span>
                  {canEdit && (
                    <Button size="compact-xs" variant="subtle" color="red" onClick={() => removeException(e.id)}>
                      {t('ai.remove')}
                    </Button>
                  )}
                </div>
                <div className={fw.histMeta}>
                  <code>{e.id}</code> · {e.policies?.length ? e.policies.join(', ') : t('ai.tuning.allPolicies')}
                  {e.expires && ` · ${t('ai.tuning.until', { date: new Date(e.expires).toLocaleDateString() })}`}
                  {e.comment && <span className={fw.histReason}>{e.comment}</span>}
                </div>
              </div>
            ))}
            <p className={fw.text}>{t('ai.tuning.addFromEvents')}</p>
            {canEdit && (
              <div className={fw.exBuilder}>
                <h4 className={fw.exBuilderHead}>{t('ai.tuning.ex.title')}</h4>
                <p className={fw.text}>{t('ai.tuning.ex.hint')}</p>
                <div className={fw.exGrid}>
                  <Select label={t('ai.tuning.ex.action')} description={t('ai.tuning.ex.actionHint')} allowDeselect={false} value={newEx.action} onChange={(v) => setNewEx({ ...newEx, action: (v ?? 'skip') as ExceptionAction })} data={EXCEPTION_ACTIONS.map((a) => ({ value: a, label: t(`ai.action.${a}`) }))} />
                  <Select label={t('ai.tuning.ex.expires')} description={t('ai.tuning.ex.expiresHint')} allowDeselect={false} value={String(newEx.days)} onChange={(v) => setNewEx({ ...newEx, days: Number(v) })} data={[0, 1, 7, 30].map((d) => ({ value: String(d), label: d ? t(d === 1 ? 'ai.suppress.days_one' : 'ai.suppress.days_other', { count: d }) : t('ai.suppress.forever') }))} />
                  {EX_FIELDS.map(([k, label]) => (
                    <TagsInput
                      key={k}
                      label={t(`ai.tuning.ex.${label}`)}
                      description={t(`ai.tuning.ex.${label}Hint`)}
                      value={newEx.match[k] ?? []}
                      onChange={(v) => setNewEx({ ...newEx, match: { ...newEx.match, [k]: v } })}
                    />
                  ))}
                  <MultiSelect label={t('ai.tuning.ex.policies')} description={t('ai.tuning.ex.policiesHint')} clearable searchable data={policyIds} value={newEx.policies} onChange={(v) => setNewEx({ ...newEx, policies: v })} />
                </div>
                <Button mt="sm" size="compact-sm" disabled={!exFilled} onClick={addException}>
                  {t('ai.tuning.ex.add')}
                </Button>
                {!exFilled && <p className={fw.text}>{t('ai.tuning.ex.needMatch')}</p>}
              </div>
            )}
          </section>

          <section className={fw.item}>
            <h3 className={table.cardHead}>{t('ai.tuning.bypass')}</h3>
            <p className={fw.text}>{t('ai.tuning.bypassHint')}</p>
            <Textarea label={t('ai.tuning.bypassRoutes')} autosize minRows={2} disabled={!admin} value={bypass.routes} onChange={(e) => setBypass({ ...bypass, routes: e.currentTarget.value })} />
            <Textarea label={t('ai.tuning.bypassPaths')} autosize minRows={2} disabled={!admin} value={bypass.paths} onChange={(e) => setBypass({ ...bypass, paths: e.currentTarget.value })} />
            <Textarea label={t('ai.tuning.bypassSources')} autosize minRows={2} disabled={!admin} value={bypass.sources} onChange={(e) => setBypass({ ...bypass, sources: e.currentTarget.value })} />
          </section>

          <section className={fw.item}>
            <h3 className={table.cardHead}>{t('ai.tuning.trusted')}</h3>
            <p className={fw.text}>{t('ai.tuning.trustedHint')}</p>
            <Textarea autosize minRows={2} disabled={!canEdit} value={trusted} onChange={(e) => setTrusted(e.currentTarget.value)} />
          </section>

          {canEdit && (
            <section className={fw.item}>
              <TextInput label={t('ai.reason')} description={t('ai.reasonHint')} value={reason} onChange={(e) => setReason(e.currentTarget.value)} required />
              <Button mt="sm" loading={busy} disabled={!reason.trim()} onClick={save}>
                {t('ai.save')}
              </Button>
              {data.note?.by && <p className={fw.text}>{t('ai.tuning.last', { by: data.note.by, at: data.note.at ? new Date(data.note.at).toLocaleString() : '-', reason: data.note.reason ?? '' })}</p>}
            </section>
          )}

          <section className={fw.item}>
            <h3 className={table.cardHead}>{t('ai.tuning.history')}</h3>
            {!history.length && <p className={table.empty}>{t('ai.tuning.noHistory')}</p>}
            {history.map((h) => (
              <div key={`${h.revision}-${h.at}`} className={fw.histItem}>
                <div className={fw.histTop}>
                  <span className={fw.histMain}>{cap(h.summary)}</span>
                  <span className={fw.histWhen}>{new Date(h.at).toLocaleString('en-GB', { hour12: false })}</span>
                </div>
                <div className={fw.histMeta}>
                  {t('ai.tuning.historyBy', { by: h.by })}
                  {h.reason && <span className={fw.histReason}>{t('ai.tuning.historyReason', { reason: h.reason })}</span>}
                </div>
              </div>
            ))}
          </section>
        </div>
      )}
    </>
  );
};
