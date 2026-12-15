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
// The project the whole console shows. Its choice is kept in the browser.
import { Select } from '@mantine/core';
import { useAtom } from 'jotai';
import { useTranslation } from 'react-i18next';

import { useHasFirewall, useProjects } from '@/components/firewall/useFirewall';
import { ALL_PROJECTS, NO_PROJECT, projectAtom } from '@/stores/project';

const ALL_VALUE = '*';

export const ProjectPicker = () => {
  const { t } = useTranslation();
  const enabled = useHasFirewall();
  const projects = useProjects();
  const [project, setProject] = useAtom(projectAtom);
  if (!enabled) return null;
  // a project that no object names any more is still shown until another is picked
  const names = project && project !== NO_PROJECT && !projects.includes(project) ? [...projects, project] : projects;
  return (
    <Select
      size="sm"
      w={190}
      visibleFrom="sm"
      aria-label={t('projects.picker')}
      title={t('projects.pickerHint')}
      leftSection={<span style={{ fontSize: 9, letterSpacing: '0.18em', fontFamily: 'var(--c-mono)', paddingLeft: 6 }}>{t('projects.picker').toUpperCase()}</span>}
      leftSectionWidth={70}
      data={[
        { value: ALL_VALUE, label: t('projects.all') },
        ...names.map((p) => ({ value: p, label: p })),
        { value: NO_PROJECT, label: t('projects.none') },
      ]}
      value={project === ALL_PROJECTS ? ALL_VALUE : project}
      allowDeselect={false}
      searchable
      onChange={(v) => setProject(!v || v === ALL_VALUE ? ALL_PROJECTS : v)}
    />
  );
};
