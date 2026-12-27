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

import { FwRequestError } from '@/config/firewall';

const REASONS = ['cluster_unavailable', 'cluster_gone', 'forbidden', 'gateway_not_configured', 'events_not_configured', 'events_unavailable'] as const;
/** Why a cluster did not say what it was asked, in words. */
export const useWhyNot = () => {
  const { t } = useTranslation();
  return (e: unknown) => {
    if (!(e instanceof FwRequestError)) return t('clusters.every.why.other');
    // a proxy in front of the Edge answers for it, without a reason of ours
    const code = e.code === 'generic' && e.status >= 502 && e.status <= 504 ? 'cluster_unavailable' : e.code;
    return t(`clusters.every.why.${REASONS.find((r) => r === code) ?? 'other'}`);
  };
};
