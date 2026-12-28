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
// Two parts of an event on the Events page: why it ended as it did, and
// where the time to serve it went.
import { useTranslation } from 'react-i18next';

import table from '@/components/plugins/PluginManagement.module.css';
import { explainEvent } from '@/config/eventReason';
import type { FwEvent } from '@/config/firewall';

import classes from './Firewall.module.css';

/** A highlighted box: why the request was blocked, refused, let through or served. */
export const WhyBox = ({ e }: { e: FwEvent }) => {
  const { t: typed } = useTranslation();
  // The keys are built from what explainEvent returns; eventReason.test.ts
  // checks that every one of them exists, which the typed t cannot.
  const t = typed as unknown as (key: string, options?: Record<string, unknown>) => string;
  const why = explainEvent(e);
  const code = e.apifw.reason || e.apifw.would_reject;
  return (
    <section className={classes.why} data-tone={why.tone} role="status" aria-label={t(`firewall.why.${why.title}`)}>
      <h3 className={classes.whyTitle}>
        {t(`firewall.why.${why.title}`)}
        {code && <span className={classes.whyCode}>{code}</span>}
      </h3>
      {why.lines.map((l, i) => {
        // React renders the text, so i18next must not escape it as well;
        // access-list levels read as words ("the gateway's list")
        const options: Record<string, unknown> = Object.assign({ interpolation: { escapeValue: false } }, l.values);
        if (l.values?.level) options.level = t(`firewall.why.level.${l.values.level}`, { defaultValue: String(l.values.level) });
        return (
          <p key={i} className={classes.whyLine}>
            {t(`firewall.why.${l.key}`, options)}
          </p>
        );
      })}
    </section>
  );
};

/** 0.07 ms, 2.4 ms, 37 ms */
const ms = (v?: number) => (v === undefined ? '—' : v < 1 ? `${v.toFixed(2)} ms` : v < 10 ? `${v.toFixed(1)} ms` : `${Math.round(v)} ms`);

/** The time column of the Events table: total, and the firewall's share. */
export const TookCell = ({ e }: { e: FwEvent }) => {
  const { t } = useTranslation();
  const tm = e.apifw.timing;
  const total = tm?.total_ms ?? e.event?.duration_ms;
  return (
    <span className={classes.took}>
      {ms(total)}
      {tm?.firewall_ms !== undefined && <small>{t('firewall.events.timing.short', { ms: ms(tm.firewall_ms) })}</small>}
    </span>
  );
};

/** Bars: total, upstream, gateway, the firewall under its policy, the engine, and each plugin. */
export const TimingBreakdown = ({ e }: { e: FwEvent }) => {
  const { t } = useTranslation();
  const tm = e.apifw.timing;
  if (!tm || (tm.total_ms === undefined && !tm.plugins?.length)) {
    return <p className={classes.text}>{t('firewall.events.timing.none')}</p>;
  }
  const scale = Math.max(tm.total_ms ?? 0, tm.plugins_ms ?? 0, ...(tm.plugins ?? []).map((p) => p.ms), 0.001);
  const row = (key: string, label: string, value: number | undefined, kind?: string, total?: boolean) =>
    value === undefined ? null : (
      <div key={key} style={{ display: 'contents' }}>
        <span className={`${classes.timingName} ${total ? classes.timingTotal : ''}`}>{label}</span>
        <span className={classes.timingBar} data-kind={kind}>
          <span style={{ width: `${Math.min(100, (value / scale) * 100)}%` }} />
        </span>
        <span className={`${classes.timingMs} ${total ? classes.timingTotal : ''}`}>{ms(value)}</span>
      </div>
    );
  return (
    <section>
      <h3 className={table.cardHead}>{t('firewall.events.timing.title')}</h3>
      <div className={classes.timing}>
        {row('total', t('firewall.events.timing.total'), tm.total_ms, undefined, true)}
        {row('upstream', t('firewall.events.timing.upstream'), tm.upstream_ms, 'upstream')}
        {row('gateway', t('firewall.events.timing.gateway'), tm.gateway_ms)}
        {row('firewall', t('firewall.events.timing.firewall', { policy: e.apifw.policy?.id ?? '?' }), tm.firewall_ms, 'firewall')}
        {row('engine', `  ${t('firewall.events.timing.engine')}`, tm.engine_ms, 'firewall')}
      </div>
      {!!tm.plugins?.length && (
        <>
          <h3 className={table.cardHead} style={{ marginTop: 14 }}>
            {t('firewall.events.timing.plugins')}
          </h3>
          <div className={classes.timing}>
            {tm.plugins.map((p, i) => (
              <div key={`${p.name}-${p.phase}-${i}`} style={{ display: 'contents' }}>
                <span className={classes.timingName}>
                  {p.name}
                  {p.phase && <small>{p.phase}</small>}
                </span>
                <span className={classes.timingBar} data-kind={p.name.startsWith('apifw') ? 'firewall' : undefined}>
                  <span style={{ width: `${Math.min(100, (p.ms / scale) * 100)}%` }} />
                </span>
                <span className={classes.timingMs}>{ms(p.ms)}</span>
              </div>
            ))}
          </div>
        </>
      )}
      {!!tm.dropped && <p className={classes.text}>{t('firewall.events.timing.dropped', { count: tm.dropped })}</p>}
      <p className={classes.text}>{t('firewall.events.timing.note')}</p>
    </section>
  );
};
