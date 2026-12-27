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
// The first page of a new console: an administrator says what it is. An Edge
// runs one cluster; Central manages many through their Edges.
import { Button, Radio } from '@mantine/core';
import { useMutation } from '@tanstack/react-query';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import header from '@/components/Header/Header.module.css';
import PageHeader from '@/components/page/PageHeader';
import table from '@/components/plugins/PluginManagement.module.css';
import { openAs, setConsoleMode } from '@/config/clusters';

import classes from './Clusters.module.css';

type Mode = 'edge' | 'central';
const POINTS = ['p1', 'p2', 'p3'] as const;

export const SetupPage = () => {
  const { t } = useTranslation();
  const [mode, setMode] = useState<Mode>('edge');
  const save = useMutation({ mutationFn: () => setConsoleMode(mode), onSuccess: () => openAs(mode) });
  return (
    <div className={classes.setup}>
      <PageHeader eyebrow={t('clusters.setup.eyebrow')} title={t('clusters.setup.title')} desc={t('clusters.setup.lede')} />
      <Radio.Group value={mode} onChange={(v) => setMode(v as Mode)} aria-label={t('clusters.setup.title')}>
        <div className={classes.choices}>
          {(['edge', 'central'] as const).map((m) => (
            <Radio.Card key={m} value={m} className={classes.choice} data-checked={m === mode || undefined}>
              <span className={header.mode} data-mode={m}>
                {t(`auth.mode.${m}`)}
              </span>
              <strong>{t(`clusters.setup.${m}.title`)}</strong>
              <p>{t(`clusters.setup.${m}.text`)}</p>
              <ul>
                {POINTS.map((p) => (
                  <li key={p}>{t(`clusters.setup.${m}.${p}`)}</li>
                ))}
              </ul>
            </Radio.Card>
          ))}
        </div>
      </Radio.Group>
      {save.error && (
        <div className={table.error} role="alert">
          {t('clusters.errors.generic')}
        </div>
      )}
      <Button variant="gradient" size="md" onClick={() => save.mutate()} loading={save.isPending || save.isSuccess}>
        {t(`clusters.setup.${mode}.go`)}
      </Button>
    </div>
  );
};
