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

import { isCategory } from '@/components/dashboard/groups';
import table from '@/components/plugins/PluginManagement.module.css';
import type { FindingScore, ScoreSplit } from '@/config/scoreSplit';

import classes from './Firewall.module.css';

/** The points one finding added, beside its rule. */
export const FindingPoints = ({ s, exact }: { s: FindingScore; exact: boolean }) => {
  const { t } = useTranslation();
  const several = s.points > 0 && s.fields > 1 ? t('firewall.events.points.fields', { each: s.each, fields: s.fields }) : '';
  const title = s.none ? t(`firewall.events.points.${s.none}`) : several || t('firewall.events.points.points', { count: s.points });
  return (
    <span className={classes.points} data-zero={!s.points || undefined} title={title}>
      {several && <small>{several}</small>}
      {s.points ? `${exact ? '' : '≈ '}+${s.points}` : '0'}
    </span>
  );
};

/** The whole score, shared out over the kinds of attack found. */
export const ScoreBreakdown = ({ s }: { s: ScoreSplit }) => {
  const { t } = useTranslation();
  if (!s.categories.length) return null;
  const most = Math.max(s.total, ...s.categories.map((c) => c.points));
  return (
    <section>
      <h3 className={table.cardHead}>{t('firewall.events.points.title')}</h3>
      <div className={classes.timing}>
        {s.categories.map((c) => (
          <div key={c.key} style={{ display: 'contents' }}>
            <span className={classes.timingName}>{isCategory(c.key) ? t(`overview.security.category.${c.key}`) : c.key}</span>
            <span className={classes.timingBar} data-kind="firewall">
              <span style={{ width: `${(c.points / most) * 100}%` }} />
            </span>
            <span className={classes.timingMs}>{c.points}</span>
          </div>
        ))}
      </div>
      <p className={classes.text}>
        {t('firewall.events.points.rule', { total: s.total, threshold: s.threshold ?? '–' })}
        {!s.exact && ` ${t('firewall.events.points.estimate')}`}
      </p>
    </section>
  );
};
