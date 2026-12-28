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
import { notifications } from '@mantine/notifications';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { useAtomValue } from 'jotai';
import { useCallback } from 'react';
import { useTranslation } from 'react-i18next';

import { CLUSTER_ID } from '@/config/cluster';
import { type ChartRange, fwApi, FwRequestError, type MonitorRange } from '@/config/firewall';
import { queryClient } from '@/config/global';
import type { Resources } from '@/config/i18n';
import { useConsoleMode } from '@/hooks/useConsoleMode';
import { authAtom } from '@/stores/global';
import { projectsOf } from '@/stores/project';

const KEY = 'firewall';
export const refreshFirewall = () => queryClient.invalidateQueries({ queryKey: [KEY] });

/** The firewall pages need the console server and a gateway: hidden in admin-key mode, and on Central outside a cluster. */
export const useHasFirewall = () => {
  const signedIn = useAtomValue(authAtom).status === 'authenticated';
  return (useConsoleMode() === 'edge' || CLUSTER_ID !== null) && signedIn;
};

export const useFwStatus = () => {
  const enabled = useHasFirewall();
  return useQuery({ queryKey: [KEY, 'status'], queryFn: fwApi.status, enabled, refetchInterval: 30_000, staleTime: 10_000, retry: false });
};
export const useFwPolicies = () => useQuery({ queryKey: [KEY, 'policies'], queryFn: fwApi.policies, retry: false });
export const useFwBindings = () => {
  const enabled = useHasFirewall();
  return useQuery({ queryKey: [KEY, 'bindings'], queryFn: fwApi.bindings, enabled, retry: false });
};
export const useFwSummary = (enabled: boolean) =>
  useQuery({ queryKey: [KEY, 'summary'], queryFn: fwApi.summary, enabled, refetchInterval: 60_000, retry: false });
export const useFwOverview = (range: ChartRange, enabled: boolean) =>
  useQuery({ queryKey: [KEY, 'overview', range], queryFn: () => fwApi.overview(range), enabled, refetchInterval: 60_000, retry: false, placeholderData: keepPreviousData });
/** The Overview's engine figures: every 10 s, so rates stay close to now. */
export const useEngineMonitor = (range: MonitorRange) => {
  const enabled = useHasFirewall();
  return useQuery({ queryKey: [KEY, 'monitor', range], queryFn: () => fwApi.monitor(range), enabled, refetchInterval: 10_000, retry: false, placeholderData: keepPreviousData });
};
export const useFwEvents = (search: string) =>
  useQuery({ queryKey: [KEY, 'events', search], queryFn: () => fwApi.events(new URLSearchParams(search)), retry: false, placeholderData: keepPreviousData });

export const useFwProjects = (range: ChartRange) => {
  const enabled = useHasFirewall();
  return useQuery({ queryKey: [KEY, 'projects', range], queryFn: () => fwApi.projects(range), enabled, retry: false, refetchInterval: 60_000, placeholderData: keepPreviousData });
};

export const useFwEventsHealth = (enabled: boolean) =>
  useQuery({ queryKey: [KEY, 'events-health'], queryFn: fwApi.eventsHealth, enabled, retry: false, staleTime: 15_000 });

/** Every project a route, a service or a policy is labelled with. */
export const useProjects = () => {
  const enabled = useHasFirewall();
  const { data: bindings } = useQuery({ queryKey: [KEY, 'bindings'], queryFn: fwApi.bindings, enabled, retry: false });
  return projectsOf([
    ...(bindings?.routes ?? []).map((r) => r.project),
    ...(bindings?.services ?? []).map((x) => x.project),
    ...(bindings?.policies ?? []).map((x) => x.project),
  ]);
};

type ErrorKey = keyof Resources['en']['common']['firewall']['errors'];
const KNOWN: ErrorKey[] = [
  'forbidden', 'mode_admin_only', 'policy_refused', 'invalid_policy', 'invalid_request', 'exists', 'changed', 'gone', 'id_taken', 'in_use',
  'policy_not_found', 'not_found', 'admin_api_unavailable', 'admin_api_refused', 'checker_busy', 'checker_failed', 'events_not_configured', 'events_unavailable',
  'gateway_not_configured', 'cluster_unavailable', 'kind_changed', 'project_exists', 'project_in_use', 'rename_failed',
];
// the server's detail adds something a person can use
const WITH_DETAIL: ErrorKey[] = ['policy_refused', 'invalid_request', 'in_use', 'project_in_use', 'rename_failed', 'admin_api_refused', 'checker_failed', 'events_unavailable'];

/** The message key for a failed request, and the detail to show with it. */
export const fwError = (e: unknown): { key: ErrorKey; detail?: string } => {
  if (!(e instanceof FwRequestError)) return { key: 'generic' };
  const key = KNOWN.find((k) => k === e.code);
  if (!key) return { key: 'generic' };
  return { key, detail: WITH_DETAIL.includes(key) ? e.detail : undefined };
};

/** Shows a failed change as a notification, where there is no form to show it in. */
export const useFwNotify = () => {
  const { t } = useTranslation();
  return useCallback(
    (e: unknown) => {
      const { key, detail } = fwError(e);
      notifications.show({ color: 'red', message: [t(`firewall.errors.${key}`), detail].filter(Boolean).join(' ') });
    },
    [t]
  );
};
