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
import { useTranslation } from 'react-i18next';

import PageHeader from '@/components/page/PageHeader';
import table from '@/components/plugins/PluginManagement.module.css';
import { type CrsSync, DISPOSITIONS, type Engine, type FwStatus } from '@/config/firewall';

import classes from './Firewall.module.css';
import { DispositionBadge, Fact, FwErrorBox, ModeBadge } from './parts';
import { useFwStatus, useFwSummary } from './useFirewall';

const EngineRow = ({ e }: { e: Engine }) => {
  const { t } = useTranslation();
  const state = !e.reachable ? 'unreachable' : e.ready ? 'ready' : 'notReady';
  return (
    <>
      <tr>
        <td className={table.mono}>{e.address}</td>
        <td>
          <span className={classes.badge} data-tone={state === 'ready' ? 'ok' : 'bad'}>
            {t(`firewall.overview.engine.${state}`)}
          </span>
        </td>
        <td className={table.mono}>{e.coraza ?? ''}</td>
        <td className={table.mono}>{e.crs?.join(', ') ?? ''}</td>
        <td>{e.reachable && t(e.geoip ? 'firewall.overview.engine.yes' : 'firewall.overview.engine.no')}</td>
      </tr>
      {Object.entries(e.rejected ?? {}).map(([id, why]) => (
        <tr key={id}>
          <td colSpan={5}>
            <div className={table.error}>{t('firewall.overview.rejected', { id, why })}</div>
          </td>
        </tr>
      ))}
    </>
  );
};

const when = (iso?: string | null) => (iso ? new Date(iso).toLocaleString() : '');

const SyncRow = ({ name, s }: { name: string; s?: CrsSync }) => {
  const { t } = useTranslation();
  if (!s?.enabled) {
    return (
      <tr>
        <td className={table.mono}>{name}</td>
        <td colSpan={4}>{t('firewall.overview.sync.off')}</td>
      </tr>
    );
  }
  const errors = [...(s.error ? [s.error] : []), ...(s.last?.errors ?? [])];
  const added = s.last?.added ?? [];
  const result = s.running
    ? t('firewall.overview.sync.running')
    : errors.length
      ? t('firewall.overview.sync.failed')
      : !s.last
        ? t('firewall.overview.sync.notYet')
        : added.length
          ? t('firewall.overview.sync.added', { list: added.join(', ') })
          : t('firewall.overview.sync.nothing', { latest: s.last.latest || '' });
  return (
    <>
      <tr>
        <td className={table.mono}>{name}</td>
        <td>{t('firewall.overview.sync.daily', { at: s.at })}</td>
        <td>{when(s.last?.finished)}</td>
        <td>
          <span className={classes.badge} data-tone={errors.length ? 'bad' : 'ok'}>
            {result}
          </span>
        </td>
        <td>{when(s.next)}</td>
      </tr>
      {errors.map((e, i) => (
        <tr key={i}>
          <td colSpan={5}>
            <div className={table.error}>{e}</div>
          </td>
        </tr>
      ))}
    </>
  );
};

const CrsUpdates = ({ data }: { data: FwStatus }) => {
  const { t } = useTranslation();
  const engines = data.engines.list.filter((e) => e.reachable);
  const anyOn = !!data.checkerSync?.enabled || engines.some((e) => e.crsSync?.enabled);
  return (
    <section className={table.card}>
      <h2 className={table.cardHead}>{t('firewall.overview.sync.title')}</h2>
      <p className={classes.text}>{t(anyOn ? 'firewall.overview.sync.hint' : 'firewall.overview.sync.offHint')}</p>
      <div className={table.scroll} style={{ marginTop: 12 }}>
        <table className={table.table}>
          <thead>
            <tr>
              {(['source', 'schedule', 'last', 'result', 'next'] as const).map((k) => (
                <th key={k}>{t(`firewall.overview.sync.${k}`)}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            <SyncRow name={t('firewall.overview.sync.checker')} s={data.checkerSync} />
            {engines.map((e) => (
              <SyncRow key={e.address} name={e.address} s={e.crsSync} />
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
};

const Today = ({ configured }: { configured: boolean }) => {
  const { t } = useTranslation();
  const { data, error } = useFwSummary(configured);
  return (
    <section className={table.card}>
      <h2 className={table.cardHead}>{t('firewall.overview.today')}</h2>
      {!configured && <p className={classes.text}>{t('firewall.overview.eventsOff')}</p>}
      {error && <FwErrorBox error={error} />}
      {data && (
        <div className={classes.counts}>
          {DISPOSITIONS.map((d) => (
            <div key={d} className={classes.countItem}>
              <span className={classes.countValue}>{(data.dispositions[d] ?? 0).toLocaleString('en')}</span>
              <DispositionBadge value={d} />
            </div>
          ))}
        </div>
      )}
    </section>
  );
};

export const FirewallOverview = () => {
  const { t } = useTranslation();
  const { data, error } = useFwStatus();
  const s = data?.settings;
  return (
    <>
      <PageHeader eyebrow={t('firewall.navGroup')} title={t('firewall.overview.title')} desc={t('firewall.overview.lede')} />
      {error && <FwErrorBox error={error} fallback={t('firewall.errors.load')} />}
      {data && (
        <div className={classes.stack}>
          <section className={table.card}>
            <h2 className={table.cardHead}>{t('firewall.overview.state')}</h2>
            <dl className={classes.facts}>
              <Fact label={t('firewall.overview.state')}>
                <span className={classes.badge} data-tone={data.installed && !data.disabled ? 'ok' : 'bad'}>
                  {t(!data.installed ? 'firewall.overview.notInstalled' : data.disabled ? 'firewall.overview.disabled' : 'firewall.overview.running')}
                </span>
              </Fact>
              <Fact label={t('firewall.overview.switch')}>
                <ModeBadge mode={data.switch.mode} />
              </Fact>
              <Fact label={t('firewall.overview.default')}>{data.defaultPolicy}</Fact>
              <Fact label={t('firewall.overview.policies')}>{data.policies}</Fact>
            </dl>
            {!data.installed && <div className={table.warn}>{t('firewall.overview.notInstalledHint')}</div>}
            {!data.checker && <div className={table.note}>{t('firewall.overview.noChecker')}</div>}
          </section>

          <Today configured={data.events} />

          <section className={table.card}>
            <h2 className={table.cardHead}>{t('firewall.overview.engines')}</h2>
            <p className={classes.text}>{t('firewall.overview.enginesHint')}</p>
            {!data.engines.configured && <div className={table.note}>{t('firewall.overview.enginesOff')}</div>}
            {data.engines.error && (
              <div className={table.error}>
                {t('firewall.overview.noEngines')} {data.engines.error}
              </div>
            )}
            {data.engines.list.length > 0 && (
              <div className={table.scroll} style={{ marginTop: 12 }}>
                <table className={table.table}>
                  <thead>
                    <tr>
                      {(['address', 'state', 'coraza', 'crs', 'geo'] as const).map((k) => (
                        <th key={k}>{t(`firewall.overview.engine.${k}`)}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {data.engines.list.map((e) => (
                      <EngineRow key={e.address} e={e} />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <CrsUpdates data={data} />

          {s && (
            <section className={table.card}>
              <h2 className={table.cardHead}>{t('firewall.overview.settings')}</h2>
              <dl className={classes.facts}>
                <Fact label={t('firewall.overview.setting.onError')}>{t(`firewall.overview.setting.${s.onError}`)}</Fact>
                <Fact label={t('firewall.overview.setting.onTimeout')}>{t(`firewall.overview.setting.${s.onTimeout}`)}</Fact>
                <Fact label={t('firewall.overview.setting.bodyLimit')}>{t('firewall.overview.setting.kib', { n: Math.round(s.bodyLimit / 1024) })}</Fact>
                <Fact label={t('firewall.overview.setting.limitsStore')}>{s.limitsStore}</Fact>
                <Fact label={t('firewall.overview.setting.events')}>{t(s.events ? 'firewall.overview.setting.sent' : 'firewall.overview.setting.notSent')}</Fact>
              </dl>
            </section>
          )}
        </div>
      )}
    </>
  );
};
