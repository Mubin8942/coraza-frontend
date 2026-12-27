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
// Admin Area > AI Shield Engine: each engine by its address, like Coraza's.
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

import fw from '@/components/firewall/Firewall.module.css';
import { Fact } from '@/components/firewall/parts';
import table from '@/components/plugins/PluginManagement.module.css';
import type { AiStatus, Bridge } from '@/config/ai';

import { AiErrorBox, AiModeBadge } from './parts';
import { aiError, useAiStatus } from './useAiShield';

const STATES = ['ready', 'warming_up', 'registering', 'starting', 'agent_down'] as const;
const STATE_TONE: Record<(typeof STATES)[number], string> = { ready: 'ok', warming_up: 'warn', registering: 'warn', starting: 'warn', agent_down: 'bad' };
const COLUMNS = ['address', 'state', 'agent', 'version', 'restarts', 'policy'] as const;
const MINUTE = ['address', 'inspected', 'drops', 'late', 'turnedAway', 'p50', 'p95'] as const;

/** lead: what tells the engines of several clusters apart, in a column of its own */
type EngineRowProps = { key: string; b: Bridge; revision: string; lead?: ReactNode };
const EngineRow = ({ b, revision, lead }: Omit<EngineRowProps, 'key'>) => {
  const { t } = useTranslation();
  if (!b.reachable) {
    return (
      <tr>
        {lead && <td>{lead}</td>}
        <td className={table.mono}>{b.address}</td>
        <td>
          <span className={fw.badge} data-tone="bad">
            {t('ai.engine.unreachable')}
          </span>
        </td>
        <td colSpan={4}>{b.error}</td>
      </tr>
    );
  }
  const a = b.agent;
  const state = STATES.find((x) => x === b.state);
  const problem = a?.policyError || b.settings?.error;
  const settings = a?.policyPending
    ? t('ai.engine.pending', { revision: a.policyPending })
    : revision && a?.policyRevision !== revision
      ? t('ai.engine.behind', { revision })
      : t('ai.engine.upToDate');
  return (
    <>
      <tr>
        {lead && <td>{lead}</td>}
        <td className={table.mono}>{b.address}</td>
        <td>
          <span className={fw.badge} data-tone={state ? STATE_TONE[state] : 'info'}>
            {state ? t(`ai.engine.stateName.${state}`) : b.state}
          </span>
        </td>
        <td>
          {t(a?.running ? 'ai.engine.running' : 'ai.engine.stopped')}
          {a?.emulated && ` · ${t('ai.engine.emulated')}`}
        </td>
        <td className={table.mono}>{b.version}</td>
        <td>{a?.restarts ?? 0}</td>
        <td>{settings}</td>
      </tr>
      {problem && (
        <tr>
          <td colSpan={COLUMNS.length + (lead ? 1 : 0)}>
            <div className={table.error}>{problem}</div>
          </td>
        </tr>
      )}
    </>
  );
};

const State = ({ data }: { data: AiStatus }) => {
  const { t } = useTranslation();
  const s = data.settings;
  const w = data.bridges.list.find((b) => b.workers)?.workers;
  return (
    <section className={table.card}>
      <h2 className={table.cardHead}>{t('ai.engine.state')}</h2>
      <dl className={fw.facts}>
        <Fact label={t('ai.engine.state')}>
          <span className={fw.badge} data-tone={s?.enabled ? 'ok' : 'bad'}>
            {t(s?.enabled ? 'ai.engine.on' : 'ai.engine.off')}
          </span>
        </Fact>
        <Fact label={t('ai.engine.mode')}>{s?.enabled ? <AiModeBadge mode={s.mode ?? 'monitor'} /> : '–'}</Fact>
        <Fact label={t('ai.engine.exceptions')}>{s?.exceptions?.length ?? 0}</Fact>
        {w && <Fact label={t('ai.engine.workers')}>{t('ai.engine.workersValue', { blocking: w.blocking, observe: w.observe })}</Fact>}
      </dl>
    </section>
  );
};

/** lead: the head of the column that tells the clusters apart */
export const AiEngineTables = ({ rows, problems, lead }: { rows: EngineRowProps[]; problems: string[]; lead?: string }) => {
  const { t } = useTranslation();
  const active = rows.filter((r) => r.b.window);
  return (
    <>
      <section className={table.card}>
        <h2 className={table.cardHead}>{t('ai.engine.engines')}</h2>
        <p className={fw.text}>{t('ai.engine.enginesHint')}</p>
        {problems.map((p) => (
          <div key={p} className={table.error}>
            {p}
          </div>
        ))}
        {rows.length > 0 && (
          <div className={table.scroll} style={{ marginTop: 12 }}>
            <table className={table.table}>
              <thead>
                <tr>
                  {lead && <th>{lead}</th>}
                  {COLUMNS.map((k) => (
                    <th key={k}>{t(`ai.engine.${k}`)}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map(({ key, ...r }) => (
                  <EngineRow key={key} {...r} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      {active.length > 0 && (
        <section className={table.card}>
          <h2 className={table.cardHead}>{t('ai.engine.minute')}</h2>
          <p className={fw.text}>{t('ai.engine.minuteHint')}</p>
          <div className={table.scroll} style={{ marginTop: 12 }}>
            <table className={table.table}>
              <thead>
                <tr>
                  {lead && <th>{lead}</th>}
                  {MINUTE.map((k) => (
                    <th key={k}>{t(`ai.engine.${k}`)}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {active.map(({ key, lead: of, b: { address, window: w } }) => (
                  <tr key={key}>
                    {of && <td>{of}</td>}
                    <td className={table.mono}>{address}</td>
                    <td>{w!.inspected}</td>
                    <td>{w!.drops}</td>
                    <td>{w!.late}</td>
                    <td>{w!.overloaded + w!.unavailable + w!.queue_full}</td>
                    <td>{t('ai.engine.ms', { n: w!.agent_p50_ms.toFixed(1) })}</td>
                    <td>{t('ai.engine.ms', { n: w!.agent_p95_ms.toFixed(1) })}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  );
};

export const AiEngineDetails = () => {
  const { data, error } = useAiStatus();
  // no gateway yet: that is said, and added, on the Coraza Engine tab
  if (error && aiError(error).key === 'gateway_not_configured') return null;
  if (error) return <AiErrorBox error={error} />;
  if (!data?.bridges.configured) return null;
  const { list } = data.bridges;
  return (
    <>
      <State data={data} />
      <AiEngineTables rows={list.map((b) => ({ key: b.address, b, revision: data.revision }))} problems={data.bridges.error ? [data.bridges.error] : []} />
    </>
  );
};
