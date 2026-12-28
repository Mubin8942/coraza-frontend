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
import { Button, Drawer, MultiSelect, Pagination, Select, Switch, TextInput } from '@mantine/core';
import { defaultStringifySearch } from '@tanstack/react-router';
import { type FormEvent, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { RouteLinkBtn } from '@/components/Btn';
import { REPORT_MAX, reportSubtitle } from '@/components/events/report';
import { ReportMenu } from '@/components/events/ReportMenu';
import PageHeader from '@/components/page/PageHeader';
import table from '@/components/plugins/PluginManagement.module.css';
import { ROLE_PERMISSIONS } from '@/config/access';
import { APP_BASE,clusterBase  } from '@/config/cluster';
import type { ManagedCluster } from '@/config/clusters';
import { DISPOSITIONS, type FwEvent, targetOf } from '@/config/firewall';
import { splitScore } from '@/config/scoreSplit';
import { useAccess } from '@/hooks/useAccess';

import { EventDelivery } from './EventDelivery';
import { TimingBreakdown, TookCell, WhyBox } from './EventExplain';
import { EMPTY, filterQuery, type Filters, HOURS, METHODS, type Range, TEXT, toQuery } from './eventFilters';
import classes from './Firewall.module.css';
import { DispositionBadge, Fact, FwErrorBox } from './parts';
import { FindingPoints, ScoreBreakdown } from './ScoreBreakdown';
import { useFwEvents } from './useFirewall';

const when = (iso: string) => new Date(iso).toLocaleString('en-GB', { hour12: false });

/** cluster: on Central's page of all clusters, the one the event is from; its policy is changed there. */
export const EventDetail = ({ e, cluster }: { e: FwEvent; cluster?: ManagedCluster }) => {
  const { t } = useTranslation();
  const own = useAccess().edit;
  const edit = cluster ? !!cluster.role && ROLE_PERMISSIONS[cluster.role].edit : own;
  const a = e.apifw;
  const score = splitScore(e);
  return (
    <div className={classes.stack}>
      <WhyBox e={e} />
      <dl className={classes.facts}>
        <Fact label={t('firewall.events.table.result')}>
          <DispositionBadge value={a.disposition} />
        </Fact>
        <Fact label={t('firewall.events.table.time')}>{when(e['@timestamp'])}</Fact>
        {a.incident_id && <Fact label={t('firewall.events.detail.incident')}>{a.incident_id}</Fact>}
        <Fact label={t('firewall.events.table.request')}>
          {e.http?.request?.method} {e.url?.domain}
          {e.url?.path}
        </Fact>
        <Fact label={t('firewall.events.table.status')}>{e.http?.response?.status_code}</Fact>
        <Fact label={t('firewall.events.table.client')}>
          {e.source?.ip} {e.source?.geo?.country_iso_code}
        </Fact>
        <Fact label={t('firewall.events.table.policy')}>
          {a.policy?.id} {a.mode}
        </Fact>
        {a.waf && (
          <Fact label={t('firewall.events.detail.score')}>
            {a.waf.inbound_score} / {a.waf.inbound_threshold}
          </Fact>
        )}
        {a.engine && <Fact label={t('firewall.events.detail.engine')}>{a.engine.status}</Fact>}
        {e.upstream?.address && <Fact label={t('firewall.events.detail.upstream')}>{e.upstream.address}</Fact>}
        {!!a.exclusions?.length && <Fact label={t('firewall.events.detail.exclusions')}>{a.exclusions.join(', ')}</Fact>}
        {e.user_agent?.original && <Fact label={t('firewall.events.detail.agent')}>{e.user_agent.original}</Fact>}
      </dl>
      <TimingBreakdown e={e} />
      {score && <ScoreBreakdown s={score} />}
      <section>
        <h3 className={table.cardHead}>{t('firewall.events.detail.findings')}</h3>
        {!a.findings?.length && <p className={classes.text}>{t('firewall.events.detail.noFindings')}</p>}
        {a.findings?.map((f, i) => (
          <div key={i} className={classes.item} style={{ marginTop: 10 }}>
            <div className={classes.itemHead}>
              <span>
                {f.rule_id ?? f.name} {f.message}
              </span>
              <span className={classes.itemSide}>
              {score && f.control === 'waf' && <FindingPoints s={score.findings[i]} exact={score.exact} />}
              {f.control === 'waf' && f.rule_id && a.policy && edit && (cluster ? (
                <Button
                  size="compact-xs"
                  variant="light"
                  component="a"
                  href={`${clusterBase(cluster.id)}/firewall/policies/detail/${encodeURIComponent(a.policy.id)}${defaultStringifySearch({ rule: f.rule_id, target: targetOf(f), path: e.url?.path, method: e.http?.request?.method })}`}
                >
                  {t('firewall.events.detail.exclude')}
                </Button>
              ) : (
                <RouteLinkBtn
                  size="compact-xs"
                  variant="light"
                  to="/firewall/policies/detail/$id"
                  params={{ id: a.policy.id }}
                  search={{ rule: f.rule_id, target: targetOf(f), path: e.url?.path, method: e.http?.request?.method }}
                >
                  {t('firewall.events.detail.exclude')}
                </RouteLinkBtn>
              ))}
              </span>
            </div>
            {f.targets?.map((x, j) => (
              <div key={j} className={table.mono} style={{ whiteSpace: 'normal', overflowWrap: 'anywhere' }}>
                {x.variable}
                {x.key ? `:${x.key}` : ''} {x.value}
              </div>
            ))}
            {!f.targets?.length && f.data && <div className={table.mono}>{f.data}</div>}
          </div>
        ))}
      </section>
      <details>
        <summary>{t('firewall.events.detail.raw')}</summary>
        <pre className={classes.raw}>{JSON.stringify(e, null, 2)}</pre>
      </details>
    </div>
  );
};

const REFRESH_MS = 5000;
// OpenSearch pages through the first 10,000 hits only
const MAX_PAGED = 10_000;

export const EventsPage = () => {
  const { t } = useTranslation();
  const [f, setF] = useState<Filters>(EMPTY);
  const [asked, setAsked] = useState(() => ({ filters: EMPTY, page: 1, now: Date.now() }));
  const [open, setOpen] = useState<FwEvent | null>(null);
  const [live, setLive] = useState(true);
  const { data, error, isFetching, dataUpdatedAt } = useFwEvents(toQuery(asked.filters, asked.page, asked.now));
  const search = (e: FormEvent) => {
    e.preventDefault();
    setAsked({ filters: f, page: 1, now: Date.now() });
  };
  // the window ends at `now`: moving it forward is what brings new events in
  const refresh = () => setAsked((a) => ({ ...a, now: Date.now() }));
  // Every event matching the current filters, for the report.
  const gatherReport = async () => {
    const res = await fetch(`${APP_BASE}/fw/events?${filterQuery(asked.filters, asked.now)}&limit=${REPORT_MAX}`, { headers: { 'x-console-request': '1' }, credentials: 'same-origin' });
    const events: unknown[] = res.ok ? ((await res.json())?.events ?? []) : [];
    const extra = [asked.filters.method && `Method: ${asked.filters.method}`, asked.filters.path && `Path: ${asked.filters.path}`].filter(Boolean) as string[];
    return { events, subtitle: reportSubtitle(t(`firewall.events.filter.${asked.filters.range}`), events.length, extra) };
  };
  useEffect(() => {
    // not while an event is open or the tab is in the background
    if (!live || open) return;
    const id = setInterval(() => {
      if (document.visibilityState === 'visible') refresh();
    }, REFRESH_MS);
    return () => clearInterval(id);
  }, [live, open]);
  const pages = data ? Math.ceil(Math.min(data.total, MAX_PAGED) / data.pageSize) : 0;
  const first = data ? (asked.page - 1) * data.pageSize + 1 : 0;

  return (
    <>
      <PageHeader eyebrow={t('firewall.navGroup')} title={t('firewall.nav.events')} desc={t('firewall.events.lede')} />
      <form className={classes.filters} onSubmit={search}>
        <Select label={t('firewall.events.filter.time')} data={(Object.keys(HOURS) as Range[]).map((k) => ({ value: k, label: t(`firewall.events.filter.${k}`) }))} value={f.range} allowDeselect={false} onChange={(v) => setF({ ...f, range: v as Range })} />
        <MultiSelect label={t('firewall.events.filter.result')} data={DISPOSITIONS.map((d) => ({ value: d, label: t(`firewall.disposition.${d}`) }))} value={f.disposition} clearable onChange={(disposition) => setF({ ...f, disposition })} />
        <Select label={t('firewall.events.filter.method')} data={METHODS as unknown as string[]} value={f.method || null} clearable placeholder={t('firewall.events.filter.anyMethod')} onChange={(method) => setF({ ...f, method: method ?? '' })} />
        {TEXT.map((k) => (
          <TextInput key={k} label={t(`firewall.events.filter.${k}`)} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.currentTarget.value })} />
        ))}
        <Button type="submit" variant="gradient" loading={isFetching}>
          {t('firewall.events.filter.search')}
        </Button>
      </form>
      <div className={classes.liveBar}>
        <Switch size="sm" checked={live} onChange={(e) => setLive(e.currentTarget.checked)} label={t('firewall.events.live.auto')} />
        <Button size="compact-sm" variant="default" onClick={refresh} loading={isFetching && !live}>
          {t('firewall.events.live.refresh')}
        </Button>
        {dataUpdatedAt > 0 && (
          <span className={classes.liveAt} aria-live="polite">
            {live && !open && <span className={classes.liveDot} />}
            {t(live && open ? 'firewall.events.live.paused' : 'firewall.events.live.updated', { time: new Date(dataUpdatedAt).toLocaleTimeString() })}
          </span>
        )}
        <div style={{ marginLeft: 'auto' }}>
          <ReportMenu kind="firewall" gather={gatherReport} fileBase="coraza-events" disabled={!data || data.total === 0} />
        </div>
      </div>
      {error && <FwErrorBox error={error} />}
      {(error || data?.total === 0) && <EventDelivery />}
      {data && (
        <>
          <div className={table.scroll}>
            <table className={table.table}>
              <thead>
                <tr>
                  {(['time', 'result', 'request', 'client', 'policy', 'rules', 'status', 'took'] as const).map((c) => (
                    <th key={c}>{t(`firewall.events.table.${c}`)}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {data.events.map((e) => (
                  <tr key={e.event_id} className={classes.row} onClick={() => setOpen(e)}>
                    <td className={table.mono}>
                      <button type="button" className={classes.linkBtn} onClick={() => setOpen(e)}>
                        {when(e['@timestamp'])}
                      </button>
                    </td>
                    <td>
                      <DispositionBadge value={e.apifw.disposition} />
                    </td>
                    <td className={table.mono}>
                      <div className={classes.path} title={e.url?.path}>
                        {e.http?.request?.method} {e.url?.path}
                      </div>
                    </td>
                    <td className={table.mono}>
                      {e.source?.ip} {e.source?.geo?.country_iso_code}
                    </td>
                    <td>{e.apifw.policy?.id}</td>
                    <td className={table.mono}>
                      <div className={classes.rules} title={e.apifw.rule_ids?.join(', ')}>
                        {e.apifw.rule_ids?.slice(0, 3).join(', ')}
                      </div>
                    </td>
                    <td className={table.mono}>{e.http?.response?.status_code}</td>
                    <td className={table.mono}>
                      <TookCell e={e} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {data.events.length === 0 && <p className={table.empty}>{t('firewall.events.empty')}</p>}
          </div>
          <div className={classes.pager}>
            <span>
              {data.total > 0 && t('firewall.events.showing', { from: first.toLocaleString(), to: (first + data.events.length - 1).toLocaleString() })}{' '}
              {t(data.total === 1 ? 'firewall.events.total_one' : 'firewall.events.total_other', { count: data.total })}
              {data.total > MAX_PAGED && <span className={classes.pagerNote}> {t('firewall.events.capped', { n: MAX_PAGED.toLocaleString() })}</span>}
            </span>
            {pages > 1 && <Pagination size="sm" total={pages} value={Math.min(asked.page, pages)} siblings={1} boundaries={1} onChange={(page) => setAsked({ ...asked, page })} aria-label={t('firewall.events.pages')} />}
          </div>
        </>
      )}
      <Drawer opened={!!open} onClose={() => setOpen(null)} position="right" size="lg" title={t('firewall.events.detail.title')}>
        {open && <EventDetail e={open} />}
      </Drawer>
    </>
  );
};
