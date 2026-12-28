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
import { createFileRoute } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { z } from 'zod';

import { FwErrorBox } from '@/components/firewall/parts';
import { PolicyForm } from '@/components/firewall/PolicyForm';
import { useFwPolicies, useProjects } from '@/components/firewall/useFirewall';
import { exclusionFrom, FwRequestError, mergeExclusion } from '@/config/firewall';

// set by "Exclude here" on the Events page
const searchSchema = z.object({
  rule: z.number().int().positive().optional().catch(undefined),
  target: z.string().max(160).optional().catch(undefined),
  path: z.string().max(512).optional().catch(undefined),
  method: z.string().max(16).optional().catch(undefined),
});

const RouteComponent = () => {
  const { t } = useTranslation();
  const { id } = Route.useParams();
  const search = Route.useSearch();
  const { data, error } = useFwPolicies();
  const projects = useProjects();
  if (error) return <FwErrorBox error={error} fallback={t('firewall.errors.load')} />;
  if (!data) return <p>{t('firewall.loading')}</p>;
  const item = data.policies.find((p) => p.id === id);
  if (!item) return <FwErrorBox error={new FwRequestError(404, 'not_found')} />;
  const suggested = exclusionFrom(search);
  const initial = suggested
    ? { ...item.policy, waf: { ...item.policy.waf, exclusions: mergeExclusion(item.policy.waf.exclusions ?? [], suggested) } }
    : item.policy;
  return <PolicyForm key={`${id}@${item.rev}`} initial={initial} rev={item.rev} usedBy={item.usedBy} startTab={suggested ? 'exclusions' : 'general'} dirty={!!suggested} project={item.project} projects={projects} />;
};

export const Route = createFileRoute('/firewall/policies/detail/$id')({
  component: RouteComponent,
  validateSearch: searchSchema,
});
