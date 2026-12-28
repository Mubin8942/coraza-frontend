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
// Events and AI Shield Events of a Central console: all clusters together.
import { MultiSelect, Select, TextInput } from '@mantine/core';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { EMPTY as AI_EMPTY, filterQuery as aiFilterQuery, type Filters as AiFilters, RANGES, toQuery as aiQuery } from '@/components/ai/aiShield';
import { CorazaView, EventDetail as AiEventDetail } from '@/components/ai/EventsPage';
import { ConfidenceText, DecisionBadge } from '@/components/ai/parts';
import { useClusterList } from '@/components/clusters/useClusters';
import { REPORT_MAX, type ReportKind, reportSubtitle } from '@/components/events/report';
import { ReportMenu } from '@/components/events/ReportMenu';
import { EMPTY, filterQuery, type Filters, HOURS, METHODS, type Range, TEXT, toQuery } from '@/components/firewall/eventFilters';
import { EventDetail } from '@/components/firewall/EventsPage';
import classes from '@/components/firewall/Firewall.module.css';
import { DispositionBadge } from '@/components/firewall/parts';
import PageHeader from '@/components/page/PageHeader';
import { aiAt, type AiEvent, CONFIDENCES, DECISIONS } from '@/config/ai';
import type { ManagedCluster } from '@/config/clusters';
import { DISPOSITIONS, fwAt, type FwEvent } from '@/config/firewall';

import { EventList } from './EventList';
import { WithClusters } from './parts';

// Every matching event from every cluster, newest first, capped for the report.
const gatherEvery = async <E extends { '@timestamp': string }>(
  clusters: ManagedCluster[],
  ask: (id: string, q: URLSearchParams) => Promise<{ events: E[] }>,
  filters: string,
) => {
  const q = new URLSearchParams(filters);
  q.set('limit', String(REPORT_MAX));
  // tag each event with its cluster, so the report can name it
  const per = await Promise.all(
    clusters.map((c) => ask(c.id, new URLSearchParams(q)).then((r) => (r.events ?? []).map((e) => ({ ...e, _cluster: c.name }))).catch(() => [] as (E & { _cluster: string })[])),
  );
  return per.flat().sort((a, b) => (a['@timestamp'] < b['@timestamp'] ? 1 : -1)).slice(0, REPORT_MAX);
};

const reportExtra = (method: string, path: string) => [method && `Method: ${method}`, path && `Path: ${path}`].filter(Boolean) as string[];

const Path = ({ method, path }: { method?: string; path?: string }) => (
  <div className={classes.path} title={path}>
    {method} {path}
  </div>
);

export const AllEventsPage = () => {
  const { t } = useTranslation();
  const [f, setF] = useState<Filters>(EMPTY);
  const { data: list } = useClusterList();
  const gather = async () => {
    const events = await gatherEvery<FwEvent>(list?.clusters ?? [], (id, q) => fwAt(id).events(q), filterQuery(f, Date.now()));
    return { events, subtitle: reportSubtitle(t(`firewall.events.filter.${f.range}`), events.length, reportExtra(f.method, f.path)) };
  };
  return (
    <>
      <PageHeader eyebrow={t('firewall.navGroup')} title={t('firewall.nav.events')} desc={t('clusters.every.eventsLede')} />
      <WithClusters>
        <EventList<FwEvent>
          name="firewall"
          page="/firewall/events"
          query={() => (now) => toQuery(f, 1, now)}
          ask={(id, q) => fwAt(id).events(q)}
          detailTitle={t('firewall.events.detail.title')}
          detail={({ c, e }) => <EventDetail e={e} cluster={c} />}
          report={<ReportMenu kind={'firewall' as ReportKind} gather={gather} fileBase="coraza-events" disabled={!(list?.clusters ?? []).length} />}
          fields={
            <>
              <Select label={t('firewall.events.filter.time')} data={(Object.keys(HOURS) as Range[]).map((k) => ({ value: k, label: t(`firewall.events.filter.${k}`) }))} value={f.range} allowDeselect={false} onChange={(v) => setF({ ...f, range: v as Range })} />
              <MultiSelect label={t('firewall.events.filter.result')} data={DISPOSITIONS.map((d) => ({ value: d, label: t(`firewall.disposition.${d}`) }))} value={f.disposition} clearable onChange={(disposition) => setF({ ...f, disposition })} />
              <Select label={t('firewall.events.filter.method')} data={METHODS as unknown as string[]} value={f.method || null} clearable placeholder={t('firewall.events.filter.anyMethod')} onChange={(method) => setF({ ...f, method: method ?? '' })} />
              {TEXT.map((k) => (
                <TextInput key={k} label={t(`firewall.events.filter.${k}`)} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.currentTarget.value })} />
              ))}
            </>
          }
          columns={[
            { head: t('firewall.events.table.result'), cell: (e) => <DispositionBadge value={e.apifw.disposition} /> },
            { head: t('firewall.events.table.request'), mono: true, cell: (e) => <Path method={e.http?.request?.method} path={e.url?.path} /> },
            { head: t('firewall.events.table.client'), mono: true, cell: (e) => `${e.source?.ip ?? ''} ${e.source?.geo?.country_iso_code ?? ''}` },
            { head: t('firewall.events.table.policy'), cell: (e) => e.apifw.policy?.id },
            { head: t('firewall.events.table.rules'), mono: true, cell: (e) => <div className={classes.rules} title={e.apifw.rule_ids?.join(', ')}>{e.apifw.rule_ids?.slice(0, 3).join(', ')}</div> },
            { head: t('firewall.events.table.status'), mono: true, cell: (e) => e.http?.response?.status_code },
          ]}
        />
      </WithClusters>
    </>
  );
};

const AI_TEXT = ['path', 'type', 'route', 'policy', 'ip'] as const;

export const AllAiEventsPage = () => {
  const { t } = useTranslation();
  const [f, setF] = useState<AiFilters>(AI_EMPTY);
  const { data: list } = useClusterList();
  const gather = async () => {
    const events = await gatherEvery<AiEvent>(list?.clusters ?? [], (id, q) => aiAt(id).events(q), aiFilterQuery(f, Date.now()));
    return { events, subtitle: reportSubtitle(t(`ai.range.${f.range}`), events.length, reportExtra(f.method, f.path)) };
  };
  return (
    <>
      <PageHeader eyebrow={t('ai.navGroup')} title={t('ai.nav.events')} desc={t('clusters.every.aiEventsLede')} />
      <WithClusters>
        <EventList<AiEvent>
          name="ai"
          page="/ai-shield/events"
          query={() => (now) => aiQuery(f, 1, now)}
          ask={(id, q) => aiAt(id).events(q)}
          detailTitle={t('ai.events.detail.title')}
          detail={({ c, e }) => <AiEventDetail e={e} cluster={c} />}
          report={<ReportMenu kind={'ai' as ReportKind} gather={gather} fileBase="ai-shield-events" disabled={!(list?.clusters ?? []).length} />}
          fields={
            <>
              <Select label={t('ai.events.filter.time')} data={RANGES.map((k) => ({ value: k, label: t(`ai.range.${k}`) }))} value={f.range} allowDeselect={false} onChange={(v) => setF({ ...f, range: v as AiFilters['range'] })} />
              <MultiSelect label={t('ai.events.filter.decision')} data={DECISIONS.map((d) => ({ value: d, label: t(`ai.decision.${d}`) }))} value={f.decision} clearable onChange={(v) => setF({ ...f, decision: v as AiFilters['decision'] })} />
              <MultiSelect label={t('ai.events.filter.confidence')} data={CONFIDENCES.map((c) => ({ value: c, label: t(`ai.confidence.${c}`) }))} value={f.confidence} clearable onChange={(v) => setF({ ...f, confidence: v as AiFilters['confidence'] })} />
              <Select label={t('ai.events.filter.method')} data={METHODS as unknown as string[]} value={f.method || null} clearable placeholder={t('ai.events.filter.anyMethod')} onChange={(method) => setF({ ...f, method: method ?? '' })} />
              {AI_TEXT.map((k) => (
                <TextInput key={k} label={t(`ai.events.filter.${k}`)} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.currentTarget.value })} />
              ))}
            </>
          }
          columns={[
            { head: t('ai.events.table.decision'), cell: (e) => <DecisionBadge value={e.ai.decision} /> },
            { head: t('ai.events.table.type'), cell: (e) => e.ai.incident_type ?? '-' },
            { head: t('ai.events.table.confidence'), cell: (e) => <ConfidenceText value={e.ai.confidence} /> },
            { head: t('ai.events.table.request'), mono: true, cell: (e) => <Path method={e.request?.method} path={e.request?.path} /> },
            { head: t('ai.events.table.client'), mono: true, cell: (e) => e.source?.ip },
            { head: t('ai.events.table.policy'), cell: (e) => e.policy?.id },
            { head: t('ai.events.table.coraza'), cell: (e) => <CorazaView d={e.coraza?.disposition} /> },
          ]}
        />
      </WithClusters>
    </>
  );
};
