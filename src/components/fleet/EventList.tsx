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
// The events of all clusters in one list, newest first: the firewall's and AI
// Shield's pages differ only in what they ask for and show of each event.
import { Button, Drawer, Select, Switch } from '@mantine/core';
import { type FormEvent, type ReactNode, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { type Cursor, mergeEvents, type Row, rowKey } from '@/components/clusters/merge';
import { useClusterList } from '@/components/clusters/useClusters';
import { useEveryCluster } from '@/components/clusters/useEveryCluster';
import fw from '@/components/firewall/Firewall.module.css';
import table from '@/components/plugins/PluginManagement.module.css';
import type { ManagedCluster } from '@/config/clusters';

import classes from './Fleet.module.css';
import { ClusterLink, ClusterTag, NotShown } from './parts';

const REFRESH_MS = 5000;
const when = (iso: string) => new Date(iso).toLocaleString('en-GB', { hour12: false });

type Event = { event_id: string; '@timestamp': string };
type Props<E> = {
  /** what tells its answers from the other list's */
  name: string;
  /** the fields above the list; Search asks with what they say then */
  fields: ReactNode;
  /** the query of the fields, for a window ending now */
  query: () => (now: number) => string;
  ask: (cluster: string, q: URLSearchParams) => Promise<{ total: number; events: E[] }>;
  columns: { head: string; cell: (e: E) => ReactNode; mono?: boolean }[];
  detail: (r: Row<ManagedCluster, E>) => ReactNode;
  detailTitle: string;
  /** the page of one cluster's events */
  page: string;
  /** the Download menu, shown in the live bar */
  report?: ReactNode;
};

export const EventList = <E extends Event>({ name, fields, query, ask, columns, detail, detailTitle, page, report }: Props<E>) => {
  const { t } = useTranslation();
  const { data: list } = useClusterList();
  const [only, setOnly] = useState('');
  const [asked, setAsked] = useState(() => ({ n: 0, only: '', query: query() }));
  /** where each page after the first one starts, up to the one shown */
  const [trail, setTrail] = useState<Cursor[]>([]);
  const [open, setOpen] = useState<Row<ManagedCluster, E> | null>(null);
  const [live, setLive] = useState(true);
  const from = trail.at(-1);

  const parts = useEveryCluster(
    ['events', name, asked.n, from?.to, from?.before],
    (id) => {
      const q = new URLSearchParams(asked.query(Date.now()));
      if (from) q.set('to', new Date(from.to).toISOString());
      return ask(id, q);
    },
    // new events belong on the first page; not while one is open
    { every: live && !open && !from && REFRESH_MS, only: asked.only || undefined }
  );
  const { rows, total, atLeast, next } = mergeEvents(
    parts.flatMap((p) => (p.data ? [{ c: p.c, ...p.data }] : [])),
    from
  );
  const loading = parts.some((p) => p.loading);
  const at = Math.max(0, ...parts.map((p) => p.at));
  const first = (from?.before ?? 0) + 1;
  const count = `${total.toLocaleString()}${atLeast ? '+' : ''}`;

  return (
    <>
      <form
        className={fw.filters}
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          setTrail([]);
          setAsked((a) => ({ n: a.n + 1, only, query: query() }));
        }}
      >
        <Select
          label={t('clusters.cluster')}
          data={[{ value: '', label: t('clusters.open.all') }, ...(list?.clusters ?? []).map((c) => ({ value: c.id, label: c.name }))]}
          value={only}
          allowDeselect={false}
          onChange={(v) => setOnly(v ?? '')}
        />
        {fields}
        <Button type="submit" variant="gradient" loading={loading}>
          {t('firewall.events.filter.search')}
        </Button>
      </form>
      <div className={fw.liveBar}>
        <Switch size="sm" checked={live} disabled={!!from} onChange={(e) => setLive(e.currentTarget.checked)} label={t('firewall.events.live.auto')} />
        <Button size="compact-sm" variant="default" onClick={() => parts.forEach((p) => p.retry())} loading={!live && parts.some((p) => p.fetching)}>
          {t('firewall.events.live.refresh')}
        </Button>
        {at > 0 && (
          <span className={fw.liveAt}>
            {live && !open && !from && <span className={fw.liveDot} />}
            {t('firewall.events.live.updated', { time: new Date(at).toLocaleTimeString() })}
          </span>
        )}
        {report && <div style={{ marginLeft: 'auto' }}>{report}</div>}
      </div>
      <NotShown parts={parts} />
      <div className={table.scroll}>
        <table className={table.table}>
          <thead>
            <tr>
              <th>{t('firewall.events.table.time')}</th>
              <th>{t('clusters.cluster')}</th>
              {columns.map((c) => (
                <th key={c.head}>{c.head}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={rowKey(r)} className={fw.row} onClick={() => setOpen(r)}>
                <td className={table.mono}>
                  <button type="button" className={fw.linkBtn} onClick={() => setOpen(r)}>
                    {when(r.e['@timestamp'])}
                  </button>
                </td>
                <td>
                  <ClusterTag c={r.c} />
                </td>
                {columns.map((c) => (
                  <td key={c.head} className={c.mono ? table.mono : undefined}>
                    {c.cell(r.e)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
        {!loading && rows.length === 0 && parts.some((p) => p.data) && <p className={table.empty}>{t('firewall.events.empty')}</p>}
      </div>
      <div className={fw.pager}>
        <span>{rows.length > 0 && t('clusters.every.showing', { from: first.toLocaleString(), to: (first + rows.length - 1).toLocaleString(), total: count })}</span>
        {(from || next) && (
          <Button.Group>
            <Button size="compact-sm" variant="default" disabled={!from} onClick={() => setTrail((x) => x.slice(0, -1))}>
              {t('clusters.every.newer')}
            </Button>
            <Button size="compact-sm" variant="default" disabled={!next || loading} onClick={() => next && setTrail((x) => [...x, next])}>
              {t('clusters.every.older')}
            </Button>
          </Button.Group>
        )}
      </div>
      <Drawer opened={!!open} onClose={() => setOpen(null)} position="right" size="lg" title={detailTitle}>
        {open && (
          <>
            <div className={classes.detailHead}>
              <ClusterTag c={open.c} />
              <ClusterLink c={open.c} page={page}>
                {t('clusters.every.eventsOf', { name: open.c.name })}
              </ClusterLink>
            </div>
            {detail(open)}
          </>
        )}
      </Drawer>
    </>
  );
};
