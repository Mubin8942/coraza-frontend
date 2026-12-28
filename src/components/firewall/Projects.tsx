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
// Projects: each project's traffic, threats and protection over the chosen
// period, and a heatmap to compare them.
import { ActionIcon, Button, Menu, Modal, Textarea, TextInput, Tooltip } from '@mantine/core';
import { modals } from '@mantine/modals';
import { notifications } from '@mantine/notifications';
import { type FormEvent, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Heatmap, HeatScale } from '@/components/charts/Heatmap';
import { Columns, RangePicker, SegmentBar, Sparkline, StatTile } from '@/components/charts/parts';
import { compact, full, percent } from '@/components/charts/scale';
import { isCategory, POSTURE_COLOR, POSTURE_KEYS, postureOf, sumOf, threatsOf } from '@/components/dashboard/groups';
import PageHeader from '@/components/page/PageHeader';
import table from '@/components/plugins/PluginManagement.module.css';
import { type ChartRange, type EventWindow, fwApi, type ProjectInfo, type RouteBinding, type SwitchMode } from '@/config/firewall';
import { useAccess } from '@/hooks/useAccess';
import { useChartRange } from '@/stores/chartRange';
import { matchesSearch } from '@/utils/search';
import IconDots from '~icons/tabler/dots-vertical';
import IconEdit from '~icons/tabler/pencil';
import IconTrash from '~icons/tabler/trash';

import classes from './Firewall.module.css';
import { FwErrorBox } from './parts';
import css from './Projects.module.css';
import { refreshFirewall, useFwBindings, useFwNotify, useFwProjects, useFwStatus } from './useFirewall';

const NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;

const NewProject = ({ opened, onClose }: { opened: boolean; onClose: () => void }) => {
  const { t } = useTranslation();
  const notify = useFwNotify();
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [busy, setBusy] = useState(false);
  const valid = NAME_RE.test(name.trim());
  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!valid || busy) return;
    setBusy(true);
    try {
      await fwApi.createProject(name.trim(), description.trim());
      await refreshFirewall();
      notifications.show({ message: t('projects.created', { name: name.trim() }), color: 'green' });
      setName('');
      setDescription('');
      onClose();
    } catch (err) {
      notify(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal opened={opened} onClose={onClose} title={t('projects.new')} centered>
      <form onSubmit={save} className={classes.stack} noValidate>
        <TextInput
          label={t('projects.name')}
          description={t('projects.nameHint')}
          value={name}
          maxLength={64}
          required
          data-autofocus
          error={name && !valid ? t('projects.nameInvalid') : undefined}
          onChange={(e) => setName(e.currentTarget.value)}
        />
        <Textarea label={t('projects.description')} value={description} maxLength={200} autosize minRows={2} onChange={(e) => setDescription(e.currentTarget.value)} />
        <div className={table.foot}>
          <Button type="submit" variant="gradient" disabled={!valid} loading={busy}>
            {t('projects.create')}
          </Button>
          <Button variant="outline" color="dark" onClick={onClose}>
            {t('firewall.cancel')}
          </Button>
        </div>
      </form>
    </Modal>
  );
};

type Posture = ReturnType<typeof postureOf>;

/** Totals over every project, and the steps of the window summed. */
const Portfolio = ({ projects, range }: { projects: ProjectInfo[]; range: ChartRange }) => {
  const { t } = useTranslation();
  const routes = projects.reduce((n, p) => n + p.routes, 0);
  const known = projects.filter((p) => p.activity);
  const requests = known.reduce((n, p) => n + (p.events ?? 0), 0);
  const threats = known.map((p) => threatsOf(p.activity!.dispositions));
  const threatTotal = threats.reduce((n, x) => n + sumOf(x), 0);
  const allowed = threats.reduce((n, x) => n + x.allowed, 0);
  const steps = known[0]?.activity?.timeline.length ?? 0;
  const sumAt = (pick: (x: { n: number; threats: number }) => number) =>
    Array.from({ length: steps }, (_, i) => known.reduce((n, p) => n + pick(p.activity!.timeline[i]), 0));
  return (
    <div className={css.kpis}>
      <StatTile
        label={t('projects.kpi.projects')}
        value={projects.length}
        sub={t(routes === 1 ? 'projects.kpi.routes_one' : 'projects.kpi.routes_other', { count: routes })}
      />
      <StatTile label={t('projects.kpi.requests')} value={known.length ? compact(requests) : '–'} sub={t(`charts.last.${range}`)} foot={steps > 0 && <Sparkline values={sumAt((x) => x.n)} />} />
      <StatTile
        label={t('projects.kpi.threats')}
        dot="var(--viz-blocked)"
        value={known.length ? compact(threatTotal) : '–'}
        sub={known.length ? t('projects.kpi.share', { pct: percent(threatTotal, requests) }) : undefined}
        foot={steps > 0 && <Columns values={sumAt((x) => x.threats)} color="var(--viz-blocked)" />}
      />
      <StatTile label={t('projects.kpi.allowed')} dot="var(--viz-allowed)" value={known.length ? compact(allowed) : '–'} sub={known.length ? t('projects.kpi.allowedSub') : undefined} />
    </div>
  );
};

const ThreatMap = ({ projects, window, fetching }: { projects: ProjectInfo[]; window: EventWindow; fetching: boolean }) => {
  const { t } = useTranslation();
  const rows = projects
    .filter((p) => p.activity && p.routes > 0)
    .map((p) => ({ p, threats: sumOf(threatsOf(p.activity!.dispositions)) }))
    .sort((a, b) => b.threats - a.threats || a.p.name.localeCompare(b.p.name));
  const times = rows[0]?.p.activity!.timeline.map((x) => x.t) ?? [];
  return (
    <section className={css.panel}>
      <header className={css.panelHead}>
        <div>
          <h2>{t('projects.heat.title')}</h2>
          <p>{t('projects.heat.hint')}</p>
        </div>
        <HeatScale />
      </header>
      {rows.length === 0 ? (
        <p className={table.empty}>{t('projects.heat.empty')}</p>
      ) : (
        <Heatmap
          times={times}
          step={window.step}
          range={window.range}
          fetching={fetching}
          unit={(n) => t(n === 1 ? 'projects.heat.threats_one' : 'projects.heat.threats_other')}
          contextUnit={(n) => t(n === 1 ? 'projects.heat.requests_one' : 'projects.heat.requests_other')}
          rows={rows.map(({ p, threats }) => ({
            key: p.name,
            label: p.name,
            cells: p.activity!.timeline.map((x) => x.threats),
            context: p.activity!.timeline.map((x) => x.n),
            total: (
              <>
                {full(threats)}
                <small>{t('projects.heat.total', { n: compact(p.events ?? 0) })}</small>
              </>
            ),
          }))}
        />
      )}
    </section>
  );
};

const Figure = ({ value, label, dot }: { value: string; label: string; dot?: string }) => (
  <div>
    <dd>{value}</dd>
    <dt>
      {dot && <span className={css.dot} style={{ background: dot }} />}
      {label}
    </dt>
  </div>
);

/** Renames a project: the server relabels everything that carries it. */
const RenameProject = ({ p, opened, onClose }: { p: ProjectInfo; opened: boolean; onClose: () => void }) => {
  const { t } = useTranslation();
  const notify = useFwNotify();
  const [name, setName] = useState(p.name);
  const [busy, setBusy] = useState(false);
  const to = name.trim();
  const same = to === p.name;
  const valid = NAME_RE.test(to) && !same;
  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!valid || busy) return;
    setBusy(true);
    try {
      await fwApi.renameProject(p.name, to);
      await refreshFirewall();
      notifications.show({ message: t('projects.rename.done', { name: p.name, to }), color: 'green' });
      onClose();
    } catch (err) {
      notify(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal opened={opened} onClose={busy ? () => undefined : onClose} title={t('projects.rename.title', { name: p.name })} centered>
      <form onSubmit={save}>
        <TextInput
          label={t('projects.rename.name')}
          description={t('projects.rename.hint')}
          value={name}
          maxLength={64}
          onChange={(e) => setName(e.currentTarget.value)}
          error={to && !NAME_RE.test(to) ? t('projects.rename.hint') : same && name !== p.name ? t('projects.rename.same') : undefined}
          data-autofocus
        />
        <p className={css.quiet} style={{ marginTop: 12 }}>
          {t('projects.rename.moves')}
        </p>
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 16 }}>
          <Button variant="default" onClick={onClose} disabled={busy}>
            {t('firewall.cancel')}
          </Button>
          <Button type="submit" loading={busy} disabled={!valid}>
            {t('projects.rename.save')}
          </Button>
        </div>
      </form>
    </Modal>
  );
};

/**
 * The card's menu, for administrators: Edit (rename) on every project;
 * Delete on a project made on this page that holds no route, service or
 * policy, and shown disabled with the reason otherwise. The server checks
 * every other kind of object (upstreams, consumers, …) before it deletes.
 */
const ProjectMenu = ({ p }: { p: ProjectInfo }) => {
  const { t } = useTranslation();
  const access = useAccess();
  const notify = useFwNotify();
  const [renaming, setRenaming] = useState(false);
  if (!access.firewall) return null;
  const inUse = p.routes + p.services + p.policies > 0;
  const blocked = inUse ? t('projects.delete.inUse') : !p.saved ? t('projects.delete.labelOnly') : null;
  const ask = () =>
    modals.openConfirmModal({
      title: t('projects.delete.title', { name: p.name }),
      children: t('projects.delete.confirm', { name: p.name }),
      labels: { confirm: t('projects.delete.action'), cancel: t('firewall.cancel') },
      confirmProps: { color: 'red' },
      onConfirm: async () => {
        try {
          await fwApi.deleteProject(p.name);
          await refreshFirewall();
          notifications.show({ message: t('projects.delete.done', { name: p.name }), color: 'green' });
        } catch (e) {
          notify(e);
        }
      },
    });
  return (
    <>
      <Menu position="bottom-end" withinPortal shadow="md" width={200}>
        <Menu.Target>
          <ActionIcon variant="subtle" color="gray" aria-label={t('projects.menu', { name: p.name })}>
            <IconDots />
          </ActionIcon>
        </Menu.Target>
        <Menu.Dropdown>
          <Menu.Item leftSection={<IconEdit />} onClick={() => setRenaming(true)}>
            {t('projects.edit')}
          </Menu.Item>
          <Tooltip label={blocked} disabled={!blocked} multiline w={240} position="left" withinPortal>
            <div>
              <Menu.Item color="red" leftSection={<IconTrash />} disabled={!!blocked} onClick={blocked ? undefined : ask}>
                {t('projects.delete.action')}
              </Menu.Item>
            </div>
          </Tooltip>
        </Menu.Dropdown>
      </Menu>
      {renaming && <RenameProject p={p} opened onClose={() => setRenaming(false)} />}
    </>
  );
};

const ProjectCard = ({ p, posture, fetching }: { p: ProjectInfo; posture: Posture; fetching: boolean }) => {
  const { t } = useTranslation();
  const a = p.activity;
  const threats = a ? threatsOf(a.dispositions) : null;
  const total = sumOf(posture);
  const parts = POSTURE_KEYS.map((k) => ({ key: k, label: k === 'unknown' ? t('overview.security.posture.unknown') : t(`firewall.mode.${k}`), color: POSTURE_COLOR[k], value: posture[k] }));
  return (
    <section className={css.card}>
      <div className={css.cardHead}>
        <div className={css.titles}>
          {/* the whole name, wrapped if it must; the label sits under it */}
          <span className={css.name}>{p.name}</span>
          <span className={`${classes.tag} ${css.label}`} title={`project=${p.name}`}>{`label project=${p.name}`}</span>
        </div>
        <ProjectMenu p={p} />
      </div>
      {p.description && <div className={css.desc}>{p.description}</div>}

      {p.routes === 0 ? (
        <p className={css.quiet}>{t('projects.card.noRoutes')}</p>
      ) : a ? (
        <div className={fetching ? css.fetching : undefined}>
          <div className={css.trendLabels}>
            <span>
              <i style={{ background: 'var(--viz-traffic)' }} />
              {t('projects.card.traffic')}
            </span>
            <span>
              <i style={{ background: 'var(--viz-blocked)' }} />
              {t('projects.card.threats')}
            </span>
          </div>
          <Sparkline values={a.timeline.map((x) => x.n)} height={36} />
          <div className={css.strip}>
            <Columns values={a.timeline.map((x) => x.threats)} color="var(--viz-blocked)" height={16} />
          </div>
        </div>
      ) : (
        <p className={css.quiet}>{t('projects.card.eventsOff')}</p>
      )}

      {p.routes > 0 && (
      <dl className={css.figures}>
        <Figure value={p.events === null ? '–' : compact(p.events)} label={t('projects.card.requests')} />
        <Figure value={threats ? compact(threats.blocked) : '–'} label={t('projects.card.blocked')} dot="var(--viz-blocked)" />
        <Figure value={threats ? compact(threats.allowed) : '–'} label={t('projects.card.allowed')} dot="var(--viz-allowed)" />
        <Figure value={String(p.routes)} label={t('projects.card.routes')} />
      </dl>
      )}

      {total > 0 && (
        <div className={css.protect}>
          <SegmentBar parts={parts} height={8} label={t('overview.security.posture.label')} />
          <span>{t('projects.card.protection', { n: posture.blocking, total })}</span>
        </div>
      )}

      {a && p.routes > 0 && (
        <div className={css.chips}>
          {a.categories.length === 0 ? (
            <span className={css.quiet}>{t('projects.card.quiet')}</span>
          ) : (
            a.categories.map((c) => (
              <span key={c.key} className={css.chip}>
                {isCategory(c.key) ? t(`overview.security.category.${c.key}`) : c.key}
                <b>{full(c.n)}</b>
              </span>
            ))
          )}
        </div>
      )}

      <div className={css.foot}>
        <span>
          {t(p.services === 1 ? 'projects.card.services_one' : 'projects.card.services_other', { count: p.services })} ·{' '}
          {t(p.policies === 1 ? 'projects.card.policies_one' : 'projects.card.policies_other', { count: p.policies })}
        </span>
      </div>
    </section>
  );
};

const byProject = (routes: RouteBinding[], installed: boolean, sw?: SwitchMode) => {
  const groups = new Map<string, RouteBinding[]>();
  for (const r of routes) if (r.project) groups.set(r.project, [...(groups.get(r.project) ?? []), r]);
  return (name: string) => postureOf(groups.get(name) ?? [], installed, sw);
};

export const ProjectsPage = () => {
  const { t } = useTranslation();
  const access = useAccess();
  const [range, setRange] = useChartRange();
  const { data, error, isFetching, isPlaceholderData } = useFwProjects(range);
  const { data: bindings } = useFwBindings();
  const { data: status } = useFwStatus();
  const [q, setQ] = useState('');
  const [adding, setAdding] = useState(false);
  const fetching = isFetching && isPlaceholderData;
  const all = data?.projects ?? [];
  const projects = all.filter((p) => matchesSearch(q, p.name, p.description));
  const postureFor = useMemo(() => byProject(bindings?.routes ?? [], !!bindings?.installed, status?.switch.mode), [bindings, status?.switch.mode]);
  return (
    <>
      <PageHeader title={t('sources.projects')} desc={t('projects.lede')} />
      {error && <FwErrorBox error={error} fallback={t('firewall.errors.load')} />}
      <div className={classes.stack}>
        <div className={css.toolbar}>
          <TextInput label={t('search.label')} placeholder={t('projects.searchHint')} value={q} onChange={(e) => setQ(e.currentTarget.value)} w={320} />
          <div className={css.toolbarEnd}>
            <RangePicker value={range} onChange={setRange} />
            {access.firewall && (
              <Button variant="gradient" onClick={() => setAdding(true)}>
                {t('projects.new')}
              </Button>
            )}
          </div>
        </div>
        {data && all.length > 0 && <Portfolio projects={projects} range={range} />}
        {data && all.some((p) => p.activity) && <ThreatMap projects={projects} window={data.window} fetching={fetching} />}
        <div className={css.cards}>
          {projects.map((p) => (
            <ProjectCard key={p.name} p={p} posture={postureFor(p.name)} fetching={fetching} />
          ))}
        </div>
        {data && !projects.length && <p className={table.empty}>{data.projects.length ? t('search.noMatch') : t('projects.empty')}</p>}
      </div>
      <NewProject opened={adding} onClose={() => setAdding(false)} />
    </>
  );
};
