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
// The lists of one level: the cluster's, or a policy's own.
import { Select, TagsInput } from '@mantine/core';
import { useTranslation } from 'react-i18next';

import type { AccessLists } from '@/config/firewall';

type Props = { value: AccessLists; onChange: (v: AccessLists) => void; lockMode?: boolean; readOnly?: boolean; cluster?: boolean };

const countries = (v: string[]) => v.map((x) => x.trim().toUpperCase());
// a pasted list splits on spaces, commas and new lines
const SPLIT = [',', ' ', ';'];

export const AccessFields = ({ value: a, onChange, lockMode, readOnly, cluster }: Props) => {
  const { t } = useTranslation();
  const ip = (p: AccessLists['ip']) => onChange({ ...a, ip: { ...a.ip, ...p } });
  const geo = (p: AccessLists['geo']) => onChange({ ...a, geo: { ...a.geo, ...p } });
  return (
    <>
      <Select
        label={t('firewall.form.accessMode')}
        disabled={readOnly || lockMode}
        data={[
          ...(cluster ? [] : [{ value: 'policy', label: t('firewall.form.limitModeOpt.policy') }]),
          { value: 'enforce', label: t('firewall.form.limitModeOpt.enforce') },
          { value: 'monitor', label: t('firewall.form.limitModeOpt.monitor') },
        ]}
        value={a.mode ?? (cluster ? 'enforce' : 'policy')}
        allowDeselect={false}
        onChange={(v) => onChange({ ...a, mode: v === 'policy' ? undefined : (v as AccessLists['mode']) })}
      />
      <TagsInput label={t('firewall.access.trusted')} description={t('firewall.access.trustedHint')} splitChars={SPLIT} readOnly={readOnly} value={a.trusted_sources ?? []} onChange={(v) => onChange({ ...a, trusted_sources: v })} />
      <TagsInput label={t('firewall.access.ipDeny')} description={t('firewall.access.ipDenyHint')} splitChars={SPLIT} readOnly={readOnly} value={a.ip?.deny ?? []} onChange={(deny) => ip({ deny })} />
      <TagsInput label={t('firewall.access.ipAllow')} description={t('firewall.access.ipAllowHint')} splitChars={SPLIT} readOnly={readOnly} value={a.ip?.allow ?? []} onChange={(allow) => ip({ allow })} />
      <TagsInput label={t('firewall.access.geoDeny')} description={t('firewall.access.geoDenyHint')} splitChars={SPLIT} readOnly={readOnly} value={a.geo?.deny ?? []} onChange={(v) => geo({ deny: countries(v) })} />
      <TagsInput label={t('firewall.access.geoAllow')} description={t('firewall.access.geoAllowHint')} splitChars={SPLIT} readOnly={readOnly} value={a.geo?.allow ?? []} onChange={(v) => geo({ allow: countries(v) })} />
      <Select
        label={t('firewall.access.unknown')}
        description={t('firewall.access.unknownHint')}
        disabled={readOnly}
        data={[
          { value: 'allow', label: t('firewall.access.allow') },
          { value: 'deny', label: t('firewall.access.deny') },
        ]}
        value={a.geo?.on_unknown ?? 'allow'}
        allowDeselect={false}
        onChange={(v) => geo({ on_unknown: v as 'allow' | 'deny' })}
      />
    </>
  );
};
