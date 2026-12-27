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
import { keepPreviousData, useQuery } from '@tanstack/react-query';

import { useHasFirewall } from '@/components/firewall/useFirewall';
import { aiApi } from '@/config/ai';
import { type ChartRange, FwRequestError } from '@/config/firewall';
import { queryClient } from '@/config/global';

const KEY = 'ai-shield';
export const refreshAiShield = () => queryClient.invalidateQueries({ queryKey: [KEY] });

export const useAiStatus = () => {
  const enabled = useHasFirewall();
  return useQuery({ queryKey: [KEY, 'status'], queryFn: aiApi.status, enabled, refetchInterval: 15_000, staleTime: 5_000, retry: false });
};
export const useAiSettings = () => useQuery({ queryKey: [KEY, 'settings'], queryFn: aiApi.settings, retry: false });
export const useAiEvents = (search: string) =>
  useQuery({ queryKey: [KEY, 'events', search], queryFn: () => aiApi.events(new URLSearchParams(search)), retry: false, placeholderData: keepPreviousData });
export const useAiOverview = (range: ChartRange) =>
  useQuery({ queryKey: [KEY, 'overview', range], queryFn: () => aiApi.overview(range), refetchInterval: 60_000, retry: false, placeholderData: keepPreviousData });
export const useAiHistory = () => useQuery({ queryKey: [KEY, 'history'], queryFn: aiApi.history, retry: false });

const KNOWN = [
  'forbidden', 'reason_required', 'conflict', 'invalid_settings', 'invalid_request', 'not_found',
  'gateway_not_configured', 'admin_api_unavailable', 'admin_api_refused', 'events_not_configured', 'events_unavailable',
] as const;
export type AiErrorKey = (typeof KNOWN)[number] | 'generic';

/** The message key for a failed request, and the field or detail the server named. */
export const aiError = (e: unknown): { key: AiErrorKey; detail?: string } => {
  if (!(e instanceof FwRequestError)) return { key: 'generic' };
  const key = KNOWN.find((k) => k === e.code);
  return key ? { key, detail: key === 'conflict' ? undefined : e.detail } : { key: 'generic' };
};
