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
// Shown where the events page has nothing to list: which hop between the
// gateway and this page an event did not get past.
import { Button } from '@mantine/core';
import { useTranslation } from 'react-i18next';

import { deliverySteps, type Tone } from './deliverySteps';
import classes from './Firewall.module.css';
import { FwErrorBox } from './parts';
import { useFwEventsHealth } from './useFirewall';

const MARK: Record<Tone, string> = { ok: '✓', bad: '✕', warn: '!', info: '?' };

export const EventDelivery = () => {
  const { t } = useTranslation();
  const { data, error, refetch, isFetching } = useFwEventsHealth(true);
  return (
    <section
      className={classes.item}
      aria-labelledby="fw-delivery-title"
      style={{ marginTop: 16 }}
    >
      <div className={classes.itemHead}>
        <span id="fw-delivery-title">
          {t('firewall.events.delivery.title')}
        </span>
        <Button
          size="compact-sm"
          variant="outline"
          loading={isFetching}
          onClick={() => refetch()}
        >
          {t('firewall.events.delivery.check')}
        </Button>
      </div>
      <p className={classes.text} style={{ marginTop: 0 }}>
        {t('firewall.events.delivery.lede')}
      </p>
      {error && <FwErrorBox error={error} />}
      {data && (
        <ol className={classes.steps}>
          {deliverySteps(data, t).map((s) => (
            <li key={s.key} data-tone={s.tone}>
              <span className={classes.badge} data-tone={s.tone} aria-hidden>
                {MARK[s.tone]}
              </span>
              <div>
                <div className={classes.stepTitle}>
                  {t(`firewall.events.delivery.${s.key}`)}
                </div>
                {s.note && <p className={classes.text}>{s.note}</p>}
              </div>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
};
