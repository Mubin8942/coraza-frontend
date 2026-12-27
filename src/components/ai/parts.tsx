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
// Small pieces shared by AI Shield's pages. They use the firewall pages'
// styles, unchanged, so the two sections look alike.
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';

import fw from '@/components/firewall/Firewall.module.css';
import table from '@/components/plugins/PluginManagement.module.css';
import type { AiMode, Confidence, Decision } from '@/config/ai';

import { aiError, useAiStatus } from './useAiShield';

const DECISION_TONE: Record<Decision, string> = { blocked: 'bad', would_block: 'warn', passed_late: 'warn', detected: 'info', clean: 'ok', not_inspected: 'info' };
export const DecisionBadge = ({ value }: { value: Decision }) => {
  const { t } = useTranslation();
  return (
    <span className={fw.badge} data-tone={DECISION_TONE[value] ?? 'info'}>
      {t(`ai.decision.${value}`)}
    </span>
  );
};

const MODE_TONE: Record<AiMode, string> = { blocking: 'ok', monitor: 'warn', off: 'bad' };
export const AiModeBadge = ({ mode }: { mode: AiMode }) => {
  const { t } = useTranslation();
  return (
    <span className={fw.badge} data-tone={MODE_TONE[mode]}>
      {t(`ai.mode.${mode}`)}
    </span>
  );
};

export const ConfidenceText = ({ value }: { value?: Confidence }) => {
  const { t } = useTranslation();
  return value ? <>{t(`ai.confidence.${value}`)}</> : <>-</>;
};

export const AiErrorBox = ({ error }: { error: unknown }) => {
  const { t } = useTranslation();
  const { key, detail } = aiError(error);
  return (
    <div className={table.error} role="alert">
      {t(`ai.errors.${key}`)}
      {detail ? ` (${detail})` : ''}
    </div>
  );
};

/** On every AI Shield page: AI Shield off, or the cluster-wide switch thrown. */
export const AiBanner = () => {
  const { t } = useTranslation();
  const { data } = useAiStatus();
  if (!data) return null;
  const thrown = data.switch.mode;
  if (thrown === 'monitor' || thrown === 'off') {
    return (
      <div className={fw.banner} role="status">
        <span>{t(`ai.banner.${thrown}`)}</span>
        <Link to="/firewall/switch">{t('ai.banner.openSwitch')}</Link>
      </div>
    );
  }
  if (!data.settings?.enabled) {
    return (
      <div className={fw.banner} role="status">
        <span>{t('ai.banner.disabled')}</span>
        <Link to="/ai-shield/tuning">{t('ai.banner.openTuning')}</Link>
      </div>
    );
  }
  return null;
};
