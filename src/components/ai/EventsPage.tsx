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
// AI Shield Events: what the agent found, why, and what Coraza made of the
// same request; and, from any finding, an exception in one click.
import { Button, Drawer, MultiSelect, Pagination, SegmentedControl, Select, Switch, TagsInput, TextInput } from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { type FormEvent, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { REPORT_MAX, reportSubtitle } from '@/components/events/report';
import { ReportMenu } from '@/components/events/ReportMenu';
import fw from '@/components/firewall/Firewall.module.css';
import { Fact } from '@/components/firewall/parts';
import PageHeader from '@/components/page/PageHeader';
import table from '@/components/plugins/PluginManagement.module.css';
import { ROLE_PERMISSIONS } from '@/config/access';
import { aiApi, type AiEvent, CONFIDENCES, DECISIONS, type ExceptionMatch, type Preview } from '@/config/ai';
import { APP_BASE,clusterBase  } from '@/config/cluster';
import type { ManagedCluster } from '@/config/clusters';
import { type Disposition, DISPOSITIONS } from '@/config/firewall';
import { useAccess } from '@/hooks/useAccess';

import { EMPTY, filterQuery, type Filters, METHODS, RANGES, type Scope, type Suppress, suppressFrom, suppressible, toQuery } from './aiShield';
import { AiBanner, AiErrorBox, ConfidenceText, DecisionBadge } from './parts';
import { aiError, refreshAiShield, useAiEvents } from './useAiShield';

const when = (iso: string) => new Date(iso).toLocaleString('en-GB', { hour12: false });
/** the agent's own scan time, carried in microseconds */
const took = (us?: number) => (us === undefined ? '—' : us < 1000 ? `${(us / 1000).toFixed(2)} ms` : us < 10000 ? `${(us / 1000).toFixed(1)} ms` : `${Math.round(us / 1000)} ms`);
/** a broad, plain-language account of why AI Shield reached this decision */
const whyText = (t: (k: string, o?: Record<string, unknown>) => string, a: AiEvent['ai']): string => {
  const type = (a.incident_types ?? [a.incident_type]).filter(Boolean).join(', ') || t('ai.events.why.generic');
  const conf = a.confidence ? t(`ai.confidence.${a.confidence}`).toLowerCase() : t('ai.events.why.someConfidence');
  switch (a.decision) {
    case 'blocked':
      return t('ai.events.why.blocked', { type, conf });
    case 'would_block':
      return t('ai.events.why.wouldBlock', { type, conf });
    case 'detected':
      return t('ai.events.why.detected', { type, conf });
    case 'passed_late':
      return t(a.would === 'block' ? 'ai.events.why.lateBlock' : 'ai.events.why.latePass', { type, conf });
    default:
      return '';
  }
};
/** the score parts the agent reports, segregated so each is read on its own */
const SCORES = [
  ['final', 'final'],
  ['reputation', 'reputation'],
  ['false_positive', 'falsePositive'],
  ['keywords', 'keywords'],
  ['threat_level', 'threatLevel'],
] as const;
const EXPIRY = [0, 1, 7, 30];
// what Coraza made of the same request, in the firewall pages' own words
export const CorazaView = ({ d }: { d?: string }) => {
  const { t } = useTranslation();
  const known = DISPOSITIONS.find((x): x is Disposition => x === d);
  return <>{known ? t(`firewall.disposition.${known}`) : (d ?? '-')}</>;
};

/** One click to stop a false positive: what to let through, where, and for how long. */
const SuppressForm = ({ e }: { e: AiEvent }) => {
  const { t } = useTranslation();
  const choices = suppressible(e);
  const [what, setWhat] = useState<Suppress>(choices[0] ?? 'url');
  const [scope, setScope] = useState<Scope>('policy');
  const [days, setDays] = useState(7);
  const [reason, setReason] = useState('');
  const [preview, setPreview] = useState<Preview | null>(null);
  const [busy, setBusy] = useState(false);
  // The match the chosen option derives from the event, which the user can see
  // and edit before adding -- like a Coraza exclusion's path and fields.
  const [match, setMatch] = useState<Record<string, string[]>>(() => suppressFrom(e, choices[0] ?? 'url', 'policy', 7, Date.now()).match);
  // When the option changes, re-derive the match from the event.
  useEffect(() => {
    setMatch(suppressFrom(e, what, 'policy', 7, Date.now()).match);
    // the match is re-derived from the event when the option changes
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [e.event_id, what]);
  const cleanMatch: ExceptionMatch = {};
  for (const [k, v] of Object.entries(match)) if (v?.length) cleanMatch[k as keyof ExceptionMatch] = v;
  const draft = { ...suppressFrom(e, what, scope, days, Date.now()), match: cleanMatch };
  const hasMatch = Object.keys(cleanMatch).length > 0;

  useEffect(() => {
    let live = true;
    setPreview(null);
    aiApi.preview(cleanMatch, draft.policies).then((p) => live && setPreview(p), () => live && setPreview(null));
    return () => {
      live = false;
    };
    // the preview follows from the match and scope
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [e.event_id, JSON.stringify(cleanMatch), scope]);

  const add = async () => {
    setBusy(true);
    try {
      const { exception } = await aiApi.addException(draft, reason);
      refreshAiShield();
      notifications.show({
        color: 'green',
        message: t('ai.suppress.added', { id: exception.id }),
        autoClose: 10_000,
        // Undo: the same exception taken away again
        title: (
          <Button
            size="compact-xs"
            variant="light"
            onClick={() => aiApi.removeException(exception.id, `undo: ${reason}`).then(refreshAiShield, () => undefined)}
          >
            {t('ai.suppress.undo')}
          </Button>
        ),
      });
    } catch (err) {
      const { key, detail } = aiError(err);
      notifications.show({ color: 'red', message: [t(`ai.errors.${key}`), detail].filter(Boolean).join(' ') });
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className={fw.item}>
      <h3 className={table.cardHead}>{t('ai.suppress.title')}</h3>
      <SegmentedControl fullWidth value={what} onChange={(v) => setWhat(v as Suppress)} data={choices.map((c) => ({ value: c, label: t(`ai.suppress.what.${c}`) }))} />
      <p className={fw.text}>{t(`ai.suppress.explain.${what}`)}</p>
      {/* the match the option derived, shown so it can be checked and adjusted */}
      <div className={fw.exGrid}>
        {([['url', 'path'], ['param_name', 'parameter'], ['param_value', 'value'], ['source_ip', 'client'], ['country', 'country']] as const).map(([k, label]) => (
          <TagsInput
            key={k}
            label={t(`ai.tuning.ex.${label}`)}
            description={t(`ai.tuning.ex.${label}Hint`)}
            value={match[k] ?? []}
            onChange={(v) => setMatch({ ...match, [k]: v })}
          />
        ))}
      </div>
      <SegmentedControl value={scope} onChange={(v) => setScope(v as Scope)} data={[{ value: 'policy', label: t('ai.suppress.scope.policy', { policy: e.policy?.id ?? '-' }) }, { value: 'all', label: t('ai.suppress.scope.all') }]} />
      <Select label={t('ai.suppress.expiry')} value={String(days)} allowDeselect={false} onChange={(v) => setDays(Number(v))} data={EXPIRY.map((d) => ({ value: String(d), label: d ? t(d === 1 ? 'ai.suppress.days_one' : 'ai.suppress.days_other', { count: d }) : t('ai.suppress.forever') }))} />
      <p className={fw.text} aria-live="polite">
        {preview ? t('ai.suppress.preview', { matched: preview.matched, days: preview.days, examined: preview.examined }) : t('ai.suppress.previewing')}
      </p>
      <TextInput label={t('ai.reason')} value={reason} onChange={(ev) => setReason(ev.currentTarget.value)} required />
      <Button mt="sm" loading={busy} disabled={!reason.trim() || !hasMatch} onClick={add}>
        {t('ai.suppress.add')}
      </Button>
      {!hasMatch && <p className={fw.text}>{t('ai.tuning.ex.needMatch')}</p>}
    </section>
  );
};

/** cluster: on Central's page of all clusters, the one the event is from; exceptions are made there. */
export const EventDetail = ({ e, cluster }: { e: AiEvent; cluster?: ManagedCluster }) => {
  const { t } = useTranslation();
  const own = useAccess().edit;
  const edit = cluster ? !!cluster.role && ROLE_PERMISSIONS[cluster.role].edit : own;
  const a = e.ai;
  // dynamic i18n key per decision; the typed t rejects a computed key
  const why = whyText(t as unknown as (k: string, o?: Record<string, unknown>) => string, a);
  const nothing = a.decision === 'clean' || a.decision === 'not_inspected' ? a.decision : null;
  const found = !nothing;
  return (
    <div className={fw.stack}>
      {nothing && <p className={fw.text}>{t(`ai.events.detail.${nothing}`)}</p>}
      <dl className={fw.facts}>
        <Fact label={t('ai.events.table.decision')}>
          <DecisionBadge value={a.decision} />
          {a.decision === 'passed_late' && a.would && ` ${t(`ai.would.${a.would}`)}`}
        </Fact>
        {why && <Fact label={t('ai.events.why.title')}>{why}</Fact>}
        <Fact label={t('ai.events.table.time')}>{when(e['@timestamp'])}</Fact>
        {found && (<>
        <Fact label={t('ai.events.detail.type')}>{(a.incident_types ?? [a.incident_type]).filter(Boolean).join(', ') || '-'}</Fact>
        <Fact label={t('ai.events.table.confidence')}>
          <ConfidenceText value={a.confidence} />
        </Fact>
        <Fact label={t('ai.events.detail.where')}>
          {a.location} {a.parameter && <code>{a.parameter}</code>}
        </Fact>
        </>)}
        {a.sample && (
          <Fact label={t('ai.events.detail.sample')}>
            <code>{a.sample}</code>
          </Fact>
        )}
        {!!a.indicators?.length && <Fact label={t('ai.events.detail.indicators')}>{a.indicators.join(', ')}</Fact>}
        {a.scores && (
          <Fact label={t('ai.events.detail.score')}>
            <div className={fw.scores}>
              {SCORES.filter(([k]) => a.scores![k] !== undefined).map(([k, lbl]) => (
                <span key={k} className={fw.scoreItem}>
                  <span className={fw.scoreLabel}>{t(`ai.events.detail.${lbl}`)}</span>
                  <strong>{a.scores![k]}</strong>
                </span>
              ))}
            </div>
          </Fact>
        )}
        {a.agent_us !== undefined && <Fact label={t('ai.events.detail.took')}>{took(a.agent_us)}</Fact>}
        {a.late_reason && <Fact label={t('ai.events.detail.late')}>{t(`ai.late.${a.late_reason}`)}</Fact>}
        {a.override && <Fact label={t('ai.events.detail.override')}>{a.override}</Fact>}
        {e.request?.incident_id && <Fact label={t('ai.events.detail.incident')}>{e.request.incident_id}</Fact>}
        <Fact label={t('ai.events.table.request')}>
          {e.request?.method} {e.request?.host}
          {e.request?.path}
          {e.request?.query && `?${e.request.query}`}
        </Fact>
        <Fact label={t('ai.events.table.client')}>{e.source?.ip}</Fact>
        <Fact label={t('ai.events.table.policy')}>{e.policy?.id}</Fact>
        <Fact label={t('ai.events.detail.coraza')}>
          <CorazaView d={e.coraza?.disposition} />
          {e.coraza?.score !== undefined && ` · ${e.coraza.score} / ${e.coraza.threshold}`}
          {!!e.coraza?.rules?.length && ` · ${e.coraza.rules.join(', ')}`}
        </Fact>
        {a.wait_ms !== undefined && <Fact label={t('ai.events.detail.wait')}>{t('ai.events.detail.waitValue', { ms: a.wait_ms.toFixed(2) })}</Fact>}
        {found && a.details === 'unavailable' && <Fact label={t('ai.events.detail.details')}>{t('ai.events.detail.unavailable')}</Fact>}
      </dl>
      {edit && found && a.decision !== 'passed_late' && (cluster ? (
        <Button variant="light" component="a" href={`${clusterBase(cluster.id)}/ai-shield/events?event=${encodeURIComponent(e.event_id)}`}>
          {t('clusters.every.exception', { name: cluster.name })}
        </Button>
      ) : (
        <SuppressForm e={e} />
      ))}
      <details>
        <summary>{t('ai.events.detail.raw')}</summary>
        <pre className={fw.raw}>{JSON.stringify(e, null, 2)}</pre>
      </details>
    </div>
  );
};

const REFRESH_MS = 5000;
const PAGE = 50;
const MAX_PAGED = 10_000;
const TEXT = ['path', 'type', 'route', 'policy', 'ip'] as const;

export const EventsPage = () => {
  const { t } = useTranslation();
  const [f, setF] = useState<Filters>(EMPTY);
  const [asked, setAsked] = useState(() => ({ filters: EMPTY, page: 1, now: Date.now() }));
  const [open, setOpen] = useState<AiEvent | null>(null);
  const [live, setLive] = useState(true);
  // a link from Central's page of all clusters opens its event here
  useEffect(() => {
    const id = new URLSearchParams(window.location.search).get('event');
    if (id) aiApi.event(id).then((d) => setOpen(d.event), () => undefined);
  }, []);
  const { data, error, isFetching, dataUpdatedAt } = useAiEvents(toQuery(asked.filters, asked.page, asked.now));
  const search = (e: FormEvent) => {
    e.preventDefault();
    setAsked({ filters: f, page: 1, now: Date.now() });
  };
  const refresh = () => setAsked((a) => ({ ...a, now: Date.now() }));
  const gatherReport = async () => {
    const res = await fetch(`${APP_BASE}/fw/ai/events?${filterQuery(asked.filters, asked.now)}&limit=${REPORT_MAX}`, { headers: { 'x-console-request': '1' }, credentials: 'same-origin' });
    const events: unknown[] = res.ok ? ((await res.json())?.events ?? []) : [];
    const extra = [asked.filters.method && `Method: ${asked.filters.method}`, asked.filters.path && `Path: ${asked.filters.path}`].filter(Boolean) as string[];
    return { events, subtitle: reportSubtitle(t(`ai.range.${asked.filters.range}`), events.length, extra) };
  };
  useEffect(() => {
    if (!live || open) return;
    const id = setInterval(() => {
      if (document.visibilityState === 'visible') refresh();
    }, REFRESH_MS);
    return () => clearInterval(id);
  }, [live, open]);
  const pages = data ? Math.ceil(Math.min(data.total, MAX_PAGED) / PAGE) : 0;

  return (
    <>
      <PageHeader eyebrow={t('ai.navGroup')} title={t('ai.nav.events')} desc={t('ai.events.lede')} />
      <AiBanner />
      <form className={fw.filters} onSubmit={search}>
        <Select label={t('ai.events.filter.time')} data={RANGES.map((k) => ({ value: k, label: t(`ai.range.${k}`) }))} value={f.range} allowDeselect={false} onChange={(v) => setF({ ...f, range: v as Filters['range'] })} />
        <MultiSelect label={t('ai.events.filter.decision')} data={DECISIONS.map((d) => ({ value: d, label: t(`ai.decision.${d}`) }))} value={f.decision} clearable onChange={(v) => setF({ ...f, decision: v as Filters['decision'] })} />
        <MultiSelect label={t('ai.events.filter.confidence')} data={CONFIDENCES.map((c) => ({ value: c, label: t(`ai.confidence.${c}`) }))} value={f.confidence} clearable onChange={(v) => setF({ ...f, confidence: v as Filters['confidence'] })} />
        <Select label={t('ai.events.filter.method')} data={METHODS as unknown as string[]} value={f.method || null} clearable placeholder={t('ai.events.filter.anyMethod')} onChange={(method) => setF({ ...f, method: method ?? '' })} />
        {TEXT.map((k) => (
          <TextInput key={k} label={t(`ai.events.filter.${k}`)} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.currentTarget.value })} />
        ))}
        <Button type="submit" variant="gradient" loading={isFetching}>
          {t('ai.events.filter.search')}
        </Button>
      </form>
      <div className={fw.liveBar}>
        <Switch size="sm" checked={live} onChange={(e) => setLive(e.currentTarget.checked)} label={t('ai.events.live')} />
        <Button size="compact-sm" variant="default" onClick={refresh} loading={isFetching && !live}>
          {t('ai.refresh')}
        </Button>
        {dataUpdatedAt > 0 && <span className={fw.liveAt}>{t('ai.events.updated', { time: new Date(dataUpdatedAt).toLocaleTimeString() })}</span>}
        <div style={{ marginLeft: 'auto' }}>
          <ReportMenu kind="ai" gather={gatherReport} fileBase="ai-shield-events" disabled={!data || data.total === 0} />
        </div>
      </div>
      {error && <AiErrorBox error={error} />}
      {data && (
        <>
          <div className={table.scroll}>
            <table className={table.table}>
              <thead>
                <tr>
                  {(['time', 'decision', 'type', 'confidence', 'request', 'client', 'policy', 'coraza', 'took'] as const).map((c) => (
                    <th key={c}>{t(`ai.events.table.${c}`)}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {data.events.map((e) => (
                  <tr key={e.event_id} className={fw.row} onClick={() => setOpen(e)}>
                    <td className={table.mono}>
                      <button type="button" className={fw.linkBtn} onClick={() => setOpen(e)}>
                        {when(e['@timestamp'])}
                      </button>
                    </td>
                    <td>
                      <DecisionBadge value={e.ai.decision} />
                    </td>
                    <td>{e.ai.incident_type ?? '-'}</td>
                    <td>
                      <ConfidenceText value={e.ai.confidence} />
                    </td>
                    <td className={table.mono}>
                      <div className={fw.path} title={e.request?.path}>
                        {e.request?.method} {e.request?.path}
                      </div>
                    </td>
                    <td className={table.mono}>{e.source?.ip}</td>
                    <td>{e.policy?.id}</td>
                    <td>
                      <CorazaView d={e.coraza?.disposition} />
                    </td>
                    <td className={table.mono}>{took(e.ai.agent_us)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {data.events.length === 0 && <p className={table.empty}>{t('ai.events.empty')}</p>}
          </div>
          <div className={fw.pager}>
            <span>{t(data.total === 1 ? 'ai.events.total_one' : 'ai.events.total_other', { count: data.total })}</span>
            {pages > 1 && <Pagination size="sm" total={pages} value={Math.min(asked.page, pages)} siblings={1} boundaries={1} onChange={(page) => setAsked({ ...asked, page })} aria-label={t('ai.events.pages')} />}
          </div>
        </>
      )}
      <Drawer opened={!!open} onClose={() => setOpen(null)} position="right" size="lg" title={t('ai.events.detail.title')}>
        {open && <EventDetail e={open} />}
      </Drawer>
    </>
  );
};
