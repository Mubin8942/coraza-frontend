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
// Projects: an overview of what each project holds.
import { Button, Modal, Textarea, TextInput } from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { type FormEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';

import PageHeader from '@/components/page/PageHeader';
import table from '@/components/plugins/PluginManagement.module.css';
import { fwApi } from '@/config/firewall';
import { useAccess } from '@/hooks/useAccess';
import { matchesSearch } from '@/utils/search';

import classes from './Firewall.module.css';
import { FwErrorBox } from './parts';
import { refreshFirewall, useFwNotify,useFwProjects } from './useFirewall';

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

const Stat = ({ value, label }: { value: number | null; label: string }) => (
  <div>
    <dd>{value === null ? '–' : value.toLocaleString('en-US')}</dd>
    <dt>{label}</dt>
  </div>
);

export const ProjectsPage = () => {
  const { t } = useTranslation();
  const access = useAccess();
  const { data, error } = useFwProjects();
  const [q, setQ] = useState('');
  const [adding, setAdding] = useState(false);
  const projects = (data?.projects ?? []).filter((p) => matchesSearch(q, p.name, p.description));
  return (
    <>
      <PageHeader title={t('sources.projects')} desc={t('projects.lede')} />
      {error && <FwErrorBox error={error} fallback={t('firewall.errors.load')} />}
      <div className={classes.stack}>
        <div className={classes.filterBar}>
          <TextInput label={t('search.label')} placeholder={t('projects.searchHint')} value={q} onChange={(e) => setQ(e.currentTarget.value)} w={320} />
          {access.firewall && (
            <Button variant="gradient" onClick={() => setAdding(true)}>
              {t('projects.new')}
            </Button>
          )}
        </div>
        <div className={classes.cards}>
          {projects.map((p) => (
            <section key={p.name} className={classes.item}>
              <div className={classes.itemHead} style={{ marginBottom: 0 }}>
                <span>{p.name}</span>
                <span className={classes.tag}>{`label project=${p.name}`}</span>
              </div>
              <div className={table.desc}>{p.description}</div>
              <dl className={classes.stats}>
                <Stat value={p.routes} label={t('projects.routes')} />
                <Stat value={p.services} label={t('projects.services')} />
                <Stat value={p.policies} label={t('projects.policies')} />
                <Stat value={p.events} label={t('projects.events')} />
              </dl>
            </section>
          ))}
        </div>
        {data && !projects.length && <p className={table.empty}>{data.projects.length ? t('search.noMatch') : t('projects.empty')}</p>}
      </div>
      <NewProject opened={adding} onClose={() => setAdding(false)} />
    </>
  );
};
