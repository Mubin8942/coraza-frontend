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
// Projects: what each holds, and a way to look at one of them.
import { Button, TextInput } from '@mantine/core';
import { useAtom } from 'jotai';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import PageHeader from '@/components/page/PageHeader';
import table from '@/components/plugins/PluginManagement.module.css';
import { NO_PROJECT, projectAtom } from '@/stores/project';
import { matchesSearch } from '@/utils/search';

import classes from './Firewall.module.css';
import { FwErrorBox } from './parts';
import { summarize } from './projectSummary';
import { useFwBindings } from './useFirewall';

export const ProjectsPage = () => {
  const { t } = useTranslation();
  const { data, error } = useFwBindings();
  const [project, setProject] = useAtom(projectAtom);
  const [q, setQ] = useState('');
  const projects = data ? summarize(data).filter((p) => matchesSearch(q, p.name === NO_PROJECT ? t('projects.none') : p.name)) : [];
  return (
    <>
      <PageHeader title={t('sources.projects')} desc={t('projects.lede')} />
      {error && <FwErrorBox error={error} fallback={t('firewall.errors.load')} />}
      <div className={classes.stack}>
        <div className={classes.okNote}>{t('projects.how')}</div>
        <TextInput label={t('search.label')} placeholder={t('projects.searchHint')} value={q} onChange={(e) => setQ(e.currentTarget.value)} w={320} />
        <div className={classes.cards}>
          {projects.map((p) => (
            <section key={p.name} className={classes.item} data-active={p.name === project || undefined}>
              <div className={classes.itemHead}>
                <span>{p.name === NO_PROJECT ? t('projects.none') : p.name}</span>
                {p.name !== NO_PROJECT && <span className={classes.tag}>{`project=${p.name}`}</span>}
              </div>
              <dl className={classes.stats}>
                <div>
                  <dt>{t('projects.routes')}</dt>
                  <dd>{p.routes}</dd>
                </div>
                <div>
                  <dt>{t('projects.blocking')}</dt>
                  <dd>{p.blocking}</dd>
                </div>
                <div>
                  <dt>{t('projects.services')}</dt>
                  <dd>{p.services}</dd>
                </div>
                <div>
                  <dt>{t('projects.policies')}</dt>
                  <dd>{p.policies}</dd>
                </div>
              </dl>
              <Button mt="sm" size="compact-sm" variant={p.name === project ? 'filled' : 'light'} onClick={() => setProject(p.name)}>
                {p.name === project ? t('projects.shown') : t('projects.show')}
              </Button>
            </section>
          ))}
        </div>
        {data && !projects.length && <p className={table.empty}>{t('search.noMatch')}</p>}
      </div>
    </>
  );
};
