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
// The project an object belongs to: its label project=<name>, chosen from the
// projects the Projects page lists.
import { Select } from '@mantine/core';
import { type FieldValues, useController, type UseControllerProps } from 'react-hook-form';
import { useTranslation } from 'react-i18next';

import { useFwProjects } from '@/components/firewall/useFirewall';
import { useChartRange } from '@/stores/chartRange';
import type { APISIXType } from '@/types/schema/apisix';

import { PROJECT_LABEL, withProject } from './project-label';

export const FormItemProject = <T extends FieldValues>(props: UseControllerProps<T>) => {
  const { t } = useTranslation();
  // the period the Projects page shows, so both read the same answer
  const [range] = useChartRange();
  const { data } = useFwProjects(range);
  const {
    field: { value, onChange, disabled },
  } = useController<T>(props);
  const current = (value as APISIXType['Labels'] | undefined)?.[PROJECT_LABEL] ?? null;
  const names = (data?.projects ?? []).map((p) => p.name);
  // a project no longer listed stays visible on the object that names it
  const options = current && !names.includes(current) ? [...names, current] : names;
  return (
    <Select
      label={t('projects.singular')}
      description={t('projects.fieldHint')}
      placeholder={t('projects.noneChosen')}
      data={options}
      value={current}
      clearable
      searchable
      disabled={disabled}
      nothingFoundMessage={t('projects.noneYet')}
      onChange={(v) => onChange(withProject(value, v))}
    />
  );
};
