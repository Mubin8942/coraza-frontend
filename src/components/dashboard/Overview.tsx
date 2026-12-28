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
import { Link } from '@tanstack/react-router';
import { clsx } from 'clsx';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

import { RangePicker } from '@/components/charts/parts';
import { DispositionBadge } from '@/components/firewall/parts';
import { refreshFirewall, useFwBindings, useFwStatus, useFwSummary, useHasFirewall } from '@/components/firewall/useFirewall';
import type { NavRoute } from '@/config/navRoutes';
import { useChartRange } from '@/stores/chartRange';
import { timeAgo } from '@/utils/relativeTime';
import IconArrow from '~icons/tabler/arrow-up-right';
import IconRefresh from '~icons/tabler/refresh';
import IconShield from '~icons/tabler/shield-check';

import classes from './Overview.module.css';
import { SecuritySection } from './Security';
import {
  FIREWALL_PLUGIN,
  type Item,
  nodeCount,
  pluginUsage,
  type ResourceData,
  type ResourceKey,
  useOverview,
  wafCoverage,
} from './useOverview';

type Label = NavRoute['label'];
const META: Record<ResourceKey, { label: Label; list: string; detail: string; param: 'id' | 'username' }> = {
  routes: { label: 'routes', list: '/routes', detail: '/routes/detail/$id', param: 'id' },
  services: { label: 'services', list: '/services', detail: '/services/detail/$id', param: 'id' },
  upstreams: { label: 'upstreams', list: '/upstreams', detail: '/upstreams/detail/$id', param: 'id' },
  consumers: { label: 'consumers', list: '/consumers', detail: '/consumers/detail/$username', param: 'username' },
  ssls: { label: 'ssls', list: '/ssls', detail: '/ssls/detail/$id', param: 'id' },
  stream_routes: { label: 'streamRoutes', list: '/stream_routes', detail: '/stream_routes/detail/$id', param: 'id' },
  global_rules: { label: 'globalRules', list: '/global_rules', detail: '/global_rules/detail/$id', param: 'id' },
  plugin_configs: { label: 'pluginConfigs', list: '/plugin_configs', detail: '/plugin_configs/detail/$id', param: 'id' },
  consumer_groups: { label: 'consumerGroups', list: '/consumer_groups', detail: '/consumer_groups/detail/$id', param: 'id' },
};
const TILES: ResourceKey[] = ['routes', 'services', 'upstreams', 'consumers', 'ssls', 'global_rules'];

const idOf = (k: ResourceKey, i: Item) => String(META[k].param === 'username' ? i.value.username : i.value.id);
const nameOf = (k: ResourceKey, i: Item) => String(i.value.name || i.value.username || (k === 'ssls' ? (i.value.snis as string[] | undefined)?.join(', ') || i.value.sni : '') || i.value.id || '');

// route paths are typed by the router; these are known-good file routes
const DetailLink = ({ k, item, children, className }: { k: ResourceKey; item: Item; children: ReactNode; className?: string }) => (
  <Link to={META[k].detail as never} params={{ [META[k].param]: idOf(k, item) } as never} className={className}>
    {children}
  </Link>
);

const Card = ({ title, aside, children, className }: { title: string; aside?: ReactNode; children: ReactNode; className?: string }) => (
  <section className={clsx(classes.card, className)}>
    <header className={classes.cardHead}>
      <h2>{title}</h2>
      {aside}
    </header>
    {children}
  </section>
);

const Empty = ({ children }: { children: ReactNode }) => <p className={classes.empty}>{children}</p>;

const Tile = ({ k, d }: { k: ResourceKey; d: ResourceData | undefined }) => {
  const { t } = useTranslation();
  return (
    <Link to={META[k].list as never} className={classes.tile}>
      <span className={classes.tileLabel}>{t(`sources.${META[k].label}`)}</span>
      <span className={classes.tileValue}>{d === undefined ? '·' : d === null ? '—' : d.total}</span>
      <IconArrow className={classes.tileArrow} aria-hidden />
    </Link>
  );
};

/** Inspected is not the same as blocked: says how many routes really block. */
const FirewallNote = () => {
  const { t } = useTranslation();
  const { data: status } = useFwStatus();
  const { data: bindings } = useFwBindings();
  const { data: today } = useFwSummary(!!status?.events);
  const total = bindings?.routes.length ?? 0;
  const blocking = bindings?.routes.filter((r) => r.mode === 'blocking').length ?? 0;
  const thrown = !!status && status.switch.mode !== 'none';
  return (
    <>
      <p className={classes.note}>{t('overview.waf.global')}</p>
      {thrown && <p className={classes.note}>{t('overview.waf.switched')}</p>}
      {bindings && total > 0 && (
        <p className={classes.note}>
          {t('overview.waf.blocking', { n: thrown ? 0 : blocking, total })} <Link to="/firewall/bindings">{t('overview.waf.manage')}</Link>
        </p>
      )}
      {today && (
        <p className={classes.note}>
          {t('firewall.overview.today')}: {today.dispositions.blocked ?? 0} <DispositionBadge value="blocked" /> {today.dispositions.monitored ?? 0}{' '}
          <DispositionBadge value="monitored" />
        </p>
      )}
    </>
  );
};

export const Overview = () => {
  const { t } = useTranslation();
  const { data, isLoading, isFetching, updatedAt, refetch } = useOverview();
  // with the console server: the firewall's events and protection come first
  const firewall = useHasFirewall();
  const [range, setRange] = useChartRange();
  const waf = wafCoverage(data);
  const pct = waf.total ? Math.round((waf.protected / waf.total) * 100) : 0;
  const plugins = pluginUsage(data).slice(0, 8);
  const maxUse = plugins[0]?.[1] ?? 1;
  const upstreams = data.upstreams?.items ?? [];
  const totalNodes = upstreams.reduce((n, u) => n + nodeCount(u.value), 0);
  const now = Date.now() / 1000;
  const ssls = (data.ssls?.items ?? [])
    .map((i) => ({ item: i, end: typeof i.value.validity_end === 'number' ? (i.value.validity_end as number) : undefined }))
    .sort((a, b) => (a.end ?? Infinity) - (b.end ?? Infinity));
  const recent = (Object.keys(META) as ResourceKey[])
    .flatMap((k) => (data[k]?.items ?? []).map((item) => ({ k, item, at: Number(item.value.update_time) || 0 })))
    .filter((r) => r.at > 0)
    .sort((a, b) => b.at - a.at)
    .slice(0, 8);

  return (
    <div className={classes.page} aria-busy={isLoading}>
      <div className={classes.top}>
        <div>
          <div className={classes.eyebrow}>{t('overview.eyebrow')}</div>
          <h1 className={classes.title}>
            {t('overview.title')}
            <span className={classes.dot}>.</span>
          </h1>
        </div>
        <div className={classes.controls}>
          {firewall && <RangePicker value={range} onChange={setRange} />}
          <button type="button" className={classes.refresh} onClick={() => Promise.all([refetch(), firewall && refreshFirewall()])} disabled={isFetching}>
            <IconRefresh className={clsx(isFetching && classes.spin)} aria-hidden />
            {updatedAt ? t('overview.updated', { time: new Date(updatedAt).toLocaleTimeString('en-GB') }) : t('overview.refresh')}
          </button>
        </div>
      </div>

      {firewall && (
        <>
          <h2 className={classes.section}>{t('overview.sections.security')}</h2>
          <SecuritySection range={range} />
          <h2 className={classes.section}>{t('overview.sections.gateway')}</h2>
        </>
      )}

      <div className={classes.tiles}>
        {TILES.map((k) => (
          <Tile key={k} k={k} d={data[k]} />
        ))}
      </div>

      <div className={classes.grid}>
        {/* the Protection card replaces it when the console knows each route's mode */}
        {!firewall && (
          <Card
            className={classes.waf}
            title={t('overview.waf.title')}
            aside={<IconShield className={classes.cardIcon} aria-hidden />}
          >
            {waf.total === 0 ? (
              <Empty>{t('overview.waf.none')}</Empty>
            ) : (
              <>
                <div className={classes.wafStat}>
                  <span className={classes.wafPct}>{pct}%</span>
                  <span className={classes.wafText}>{t('overview.waf.protected', { n: waf.protected, total: waf.total })}</span>
                </div>
                <div className={classes.bar} role="img" aria-label={`${pct}%`}>
                  <span style={{ width: `${pct}%` }} />
                </div>
                {waf.firewall && <FirewallNote />}
                {waf.unprotected.length === 0 ? (
                  <p className={classes.good}>{t('overview.waf.allGood')}</p>
                ) : (
                  <>
                    <div className={classes.subhead}>{t('overview.waf.missingTitle')}</div>
                    <ul className={classes.list}>
                      {waf.unprotected.slice(0, 6).map((r) => (
                        <li key={idOf('routes', r)}>
                          <DetailLink k="routes" item={r} className={classes.rowLink}>
                            <span className={classes.rowName}>{nameOf('routes', r)}</span>
                            <span className={classes.mono}>{String(r.value.uri ?? (r.value.uris as string[] | undefined)?.[0] ?? '')}</span>
                          </DetailLink>
                        </li>
                      ))}
                    </ul>
                    {waf.unprotected.length > 6 && <p className={classes.more}>{t('overview.waf.more', { n: waf.unprotected.length - 6 })}</p>}
                  </>
                )}
              </>
            )}
          </Card>
        )}

        <Card title={t('overview.ssl.title')}>
          {data.ssls === null ? (
            <Empty>{t('overview.unavailable')}</Empty>
          ) : ssls.length === 0 ? (
            <Empty>{t('overview.ssl.empty')}</Empty>
          ) : (
            <ul className={classes.list}>
              {ssls.slice(0, 6).map(({ item, end }) => {
                const days = end === undefined ? undefined : Math.floor((end - now) / 86400);
                const tone = days === undefined ? 'muted' : days < 0 ? 'bad' : days < 30 ? 'warn' : 'ok';
                return (
                  <li key={idOf('ssls', item)}>
                    <DetailLink k="ssls" item={item} className={classes.rowLink}>
                      <span className={classes.rowName}>{nameOf('ssls', item)}</span>
                      <span className={classes.pill} data-tone={tone}>
                        {days === undefined ? t('overview.ssl.noDate') : days < 0 ? t('overview.ssl.expired') : t('overview.ssl.expiresIn', { days })}
                      </span>
                    </DetailLink>
                  </li>
                );
              })}
            </ul>
          )}
        </Card>

        <Card title={t('overview.recent.title')} className={firewall ? classes.wide : classes.recent}>
          {recent.length === 0 ? (
            <Empty>{t('overview.recent.empty')}</Empty>
          ) : (
            <ul className={classes.list}>
              {recent.map(({ k, item, at }) => (
                <li key={`${k}-${idOf(k, item)}`}>
                  <DetailLink k={k} item={item} className={classes.rowLink}>
                    <span className={classes.kind}>{t(`sources.${META[k].label}`)}</span>
                    <span className={classes.rowName}>{nameOf(k, item)}</span>
                    <span className={classes.when}>{timeAgo(at)}</span>
                  </DetailLink>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card title={t('overview.plugins.title')} className={clsx(firewall && classes.half)}>
          {plugins.length === 0 ? (
            <Empty>{t('overview.plugins.empty')}</Empty>
          ) : (
            <ul className={classes.bars}>
              {plugins.map(([name, n]) => (
                <li key={name}>
                  <span className={clsx(classes.mono, name === FIREWALL_PLUGIN && classes.waffy)}>{name}</span>
                  <span className={classes.barSm}>
                    <span style={{ width: `${(n / maxUse) * 100}%` }} />
                  </span>
                  <span className={classes.count}>{n}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card title={t('overview.upstreams.title')} className={clsx(firewall && classes.half)} aside={<span className={classes.asideText}>{t(totalNodes === 1 ? 'overview.upstreams.totalNodes_one' : 'overview.upstreams.totalNodes_other', { count: totalNodes })}</span>}>
          {upstreams.length === 0 ? (
            <Empty>{t('overview.upstreams.empty')}</Empty>
          ) : (
            <ul className={classes.list}>
              {upstreams.slice(0, 6).map((u) => (
                <li key={idOf('upstreams', u)}>
                  <DetailLink k="upstreams" item={u} className={classes.rowLink}>
                    <span className={classes.rowName}>{nameOf('upstreams', u)}</span>
                    <span className={classes.mono}>{String(u.value.type ?? '')}</span>
                    <span className={classes.when}>{t(nodeCount(u.value) === 1 ? 'overview.upstreams.nodes_one' : 'overview.upstreams.nodes_other', { count: nodeCount(u.value) })}</span>
                  </DetailLink>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </div>
  );
};
