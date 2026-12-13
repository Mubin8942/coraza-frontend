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
// Small pieces shared by the firewall pages.
import { Link } from '@tanstack/react-router';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

import table from '@/components/plugins/PluginManagement.module.css';
import type { Disposition, EffectiveMode, SwitchMode } from '@/config/firewall';

import classes from './Firewall.module.css';
import { fwError, useFwStatus } from './useFirewall';

const TONE: Record<EffectiveMode | 'none', string> = { blocking: 'ok', staging: 'info', monitor: 'warn', off: 'bad', none: 'ok' };
export const ModeBadge = ({ mode }: { mode: EffectiveMode | SwitchMode }) => {
  const { t } = useTranslation();
  return (
    <span className={classes.badge} data-tone={TONE[mode]}>
      {t(`firewall.mode.${mode}`)}
    </span>
  );
};

const DISPOSITION_TONE: Record<Disposition, string> = {
  blocked: 'bad', rejected: 'bad', uninspected: 'bad', monitored: 'warn', flagged: 'info', staged: 'info', bypassed: 'warn', clean: 'ok',
};
export const DispositionBadge = ({ value }: { value: Disposition }) => {
  const { t } = useTranslation();
  return (
    <span className={classes.badge} data-tone={DISPOSITION_TONE[value] ?? 'info'}>
      {t(`firewall.disposition.${value}`)}
    </span>
  );
};

export const FwErrorBox = ({ error, fallback }: { error: unknown; fallback?: string }) => {
  const { t } = useTranslation();
  const { key, detail } = fwError(error);
  return (
    <div className={table.error} role="alert">
      {key === 'generic' && fallback ? fallback : t(`firewall.errors.${key}`)}
      {detail ? `\n${detail}` : ''}
    </div>
  );
};

export const Fact = ({ label, children }: { label: string; children: ReactNode }) => (
  <div className={classes.fact}>
    <dt>{label}</dt>
    <dd>{children}</dd>
  </div>
);

/** On every page while the emergency switch is thrown. */
export const SwitchBanner = () => {
  const { t } = useTranslation();
  const { data } = useFwStatus();
  const mode = data?.switch.mode;
  if (!data?.installed || (mode !== 'monitor' && mode !== 'off')) return null;
  return (
    <div className={classes.banner} role="status">
      <span>
        {t(`firewall.banner.${mode}`)} {data.switch.reason}
      </span>
      <Link to="/firewall/switch">{t('firewall.banner.open')}</Link>
    </div>
  );
};
