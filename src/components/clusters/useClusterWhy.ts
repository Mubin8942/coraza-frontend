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

import { probeError } from '@/config/clusters';

/** Why a cluster cannot be used, in words. */
export const useClusterWhy = () => {
  const { t } = useTranslation();
  return (r: { error?: string; status?: number; detail?: string }) => {
    if (r.error === 'source_not_allowed' && r.detail) return t('clusters.probe.source_from', { ip: r.detail });
    // the address is right, what is behind it is not running
    if (r.error === 'http' && (r.status ?? 0) >= 500) return t('clusters.probe.down', { status: r.status });
    return t(`clusters.probe.${probeError(r.error)}`, { status: r.status });
  };
};
