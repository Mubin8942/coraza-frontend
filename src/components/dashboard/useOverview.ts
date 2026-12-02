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
// Everything the overview page shows comes from the Admin API lists the
// other pages use. Nothing is estimated or invented: a resource the gateway
// cannot list (e.g. stream routes with stream mode off) is reported as
// unavailable rather than as zero.
import { useQueries } from '@tanstack/react-query';

import {
  API_CONSUMER_GROUPS,
  API_CONSUMERS,
  API_GLOBAL_RULES,
  API_PLUGIN_CONFIGS,
  API_ROUTES,
  API_SERVICES,
  API_SSLS,
  API_STREAM_ROUTES,
  API_UPSTREAMS,
  PAGE_SIZE_MAX,
  SKIP_INTERCEPTOR_HEADER,
} from '@/config/constant';
import { req } from '@/config/req';

/** The Coraza WAF wasm plugin, as named in the gateway's config.yaml */
export const WAF_PLUGIN = 'coraza-filter';

type Value = Record<string, unknown> & {
  id?: string;
  name?: string;
  username?: string;
  desc?: string;
  update_time?: number;
  plugins?: Record<string, unknown>;
};
export type Item = { key?: string; value: Value };

export const RESOURCES = {
  routes: API_ROUTES,
  services: API_SERVICES,
  upstreams: API_UPSTREAMS,
  consumers: API_CONSUMERS,
  ssls: API_SSLS,
  stream_routes: API_STREAM_ROUTES,
  global_rules: API_GLOBAL_RULES,
  plugin_configs: API_PLUGIN_CONFIGS,
  consumer_groups: API_CONSUMER_GROUPS,
} as const;
export type ResourceKey = keyof typeof RESOURCES;

export type ResourceData = { total: number; items: Item[] } | null;

const fetchList = async (path: string): Promise<ResourceData> => {
  try {
    const res = await req.get<unknown, { data: { total?: number; list?: Item[] } }>(path, {
      params: { page: 1, page_size: PAGE_SIZE_MAX },
      // not every gateway can list every resource: no error toasts here
      headers: { [SKIP_INTERCEPTOR_HEADER]: ['400', '404', '500', '503'] },
    });
    const items = Array.isArray(res.data?.list) ? res.data.list : [];
    return { total: res.data?.total ?? items.length, items };
  } catch {
    return null;
  }
};

export const useOverview = () => {
  const keys = Object.keys(RESOURCES) as ResourceKey[];
  const results = useQueries({
    queries: keys.map((k) => ({
      queryKey: ['overview', k],
      queryFn: () => fetchList(RESOURCES[k]),
      staleTime: 15_000,
    })),
  });
  const data = Object.fromEntries(keys.map((k, i) => [k, results[i].data])) as Record<ResourceKey, ResourceData | undefined>;
  return {
    data,
    isLoading: results.some((r) => r.isLoading),
    isFetching: results.some((r) => r.isFetching),
    updatedAt: Math.max(0, ...results.map((r) => r.dataUpdatedAt)),
    refetch: () => Promise.all(results.map((r) => r.refetch())),
  };
};

const hasWaf = (v?: Value) =>
  !!v?.plugins && Object.prototype.hasOwnProperty.call(v.plugins, WAF_PLUGIN);

/** Which routes Coraza inspects: on the route, its service, its plugin config, or a global rule. */
export const wafCoverage = (data: Record<ResourceKey, ResourceData | undefined>) => {
  const routes = data.routes?.items ?? [];
  const byId = (r: ResourceData | undefined) => new Map((r?.items ?? []).map((i) => [String(i.value.id), i.value]));
  const services = byId(data.services);
  const configs = byId(data.plugin_configs);
  const global = (data.global_rules?.items ?? []).some((g) => hasWaf(g.value));
  const unprotected = routes.filter((r) => {
    const v = r.value;
    if (global || hasWaf(v)) return false;
    if (v.service_id !== undefined && hasWaf(services.get(String(v.service_id)))) return false;
    if (v.plugin_config_id !== undefined && hasWaf(configs.get(String(v.plugin_config_id)))) return false;
    return true;
  });
  return { total: routes.length, protected: routes.length - unprotected.length, unprotected, global };
};

/** How many resources use each plugin. */
export const pluginUsage = (data: Record<ResourceKey, ResourceData | undefined>) => {
  const counts = new Map<string, number>();
  for (const k of ['routes', 'services', 'global_rules', 'plugin_configs', 'consumers', 'consumer_groups'] as const) {
    for (const i of data[k]?.items ?? []) {
      for (const name of Object.keys(i.value.plugins ?? {})) counts.set(name, (counts.get(name) ?? 0) + 1);
    }
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
};

export const nodeCount = (v: Value) => {
  const n = v.nodes;
  if (Array.isArray(n)) return n.length;
  if (n && typeof n === 'object') return Object.keys(n).length;
  return 0;
};
