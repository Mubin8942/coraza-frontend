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
// AI Shield's Engine page: each bridge and its agent, as its admin port says.
import { useTranslation } from 'react-i18next';

import fw from '@/components/firewall/Firewall.module.css';
import { Fact } from '@/components/firewall/parts';
import PageHeader from '@/components/page/PageHeader';
import table from '@/components/plugins/PluginManagement.module.css';
import type { Bridge } from '@/config/ai';

import { AiBanner, AiErrorBox } from './parts';
import { useAiStatus } from './useAiShield';

const STATES = ['ready', 'warming_up', 'registering', 'starting', 'agent_down'] as const;
const STATE_TONE: Record<(typeof STATES)[number], string> = { ready: 'ok', warming_up: 'warn', registering: 'warn', starting: 'warn', agent_down: 'bad' };

const BridgeCard = ({ b, revision }: { b: Bridge; revision: string }) => {
  const { t } = useTranslation();
  if (!b.reachable) {
    return (
      <section className={fw.item}>
        <div className={fw.itemHead}>
          <strong>{b.address}</strong>
          <span className={fw.badge} data-tone="bad">
            {t('ai.engine.unreachable')}
          </span>
        </div>
        <p className={fw.text}>{b.error}</p>
      </section>
    );
  }
  const w = b.window;
  const behind = !!revision && b.agent?.policyRevision !== revision;
  const state = STATES.find((x) => x === b.state);
  return (
    <section className={fw.item}>
      <div className={fw.itemHead}>
        <strong>{b.pod || b.address}</strong>
        <span className={fw.badge} data-tone={state ? STATE_TONE[state] : 'info'}>
          {state ? t(`ai.engine.state.${state}`) : b.state}
        </span>
      </div>
      <dl className={fw.facts}>
        <Fact label={t('ai.engine.bridge')}>{b.version}</Fact>
        <Fact label={t('ai.engine.agent')}>
          {b.agent?.running ? t('ai.engine.running') : t('ai.engine.stopped')} · {t((b.agent?.restarts ?? 0) === 1 ? 'ai.engine.restarts_one' : 'ai.engine.restarts_other', { count: b.agent?.restarts ?? 0 })}
          {b.agent?.emulated && ` · ${t('ai.engine.emulated')}`}
        </Fact>
        <Fact label={t('ai.engine.policy')}>
          {b.agent?.policyRevision || '-'}
          {b.agent?.policyPending && ` · ${t('ai.engine.pending', { revision: b.agent.policyPending })}`}
          {behind && !b.agent?.policyPending && ` · ${t('ai.engine.behind', { revision })}`}
        </Fact>
        {(b.agent?.policyError || b.settings?.error) && <Fact label={t('ai.engine.problem')}>{b.agent?.policyError || b.settings?.error}</Fact>}
        {b.workers && (
          <Fact label={t('ai.engine.workers')}>
            {t('ai.engine.workersValue', { blocking: b.workers.blocking, observe: b.workers.observe, depth: b.workers.queue_depth, capacity: b.workers.queue_capacity })}
          </Fact>
        )}
        {w && (
          <>
            <Fact label={t('ai.engine.minute')}>
              {t('ai.engine.minuteValue', { inspected: w.inspected, drops: w.drops, late: w.late })}
            </Fact>
            <Fact label={t('ai.engine.agentTime')}>
              {t('ai.engine.agentTimeValue', { p50: w.agent_p50_ms.toFixed(2), p95: w.agent_p95_ms.toFixed(2), p99: w.agent_p99_ms.toFixed(2) })}
            </Fact>
            <Fact label={t('ai.engine.refused')}>
              {t('ai.engine.refusedValue', { overloaded: w.overloaded, unavailable: w.unavailable, queueFull: w.queue_full })}
            </Fact>
          </>
        )}
      </dl>
    </section>
  );
};

export const EnginePage = () => {
  const { t } = useTranslation();
  const { data, error } = useAiStatus();
  return (
    <>
      <PageHeader eyebrow={t('ai.navGroup')} title={t('ai.nav.engine')} desc={t('ai.engine.lede')} />
      <AiBanner />
      {error && <AiErrorBox error={error} />}
      {data && !data.bridges.configured && <p className={table.empty}>{t('ai.engine.notConfigured')}</p>}
      {data?.bridges.error && <p className={table.error}>{data.bridges.error}</p>}
      <div className={fw.stack}>
        {data?.bridges.list.map((b) => (
          <BridgeCard key={b.address} b={b} revision={data.revision} />
        ))}
      </div>
    </>
  );
};
