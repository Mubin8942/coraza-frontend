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
// A "custom plugin" is a plugin config holding APISIX's built-in
// serverless-pre-function with the user's Lua. It is stored in etcd like
// any plugin config, so it goes live on every APISIX node within seconds
// (no image build, no restart) and is attached to routes through
// plugin_config_id. A label marks it so the console can list it apart.
import { useQuery } from '@tanstack/react-query';

import { API_PLUGIN_CONFIGS, API_ROUTES, PAGE_SIZE_MAX } from '@/config/constant';
import { req } from '@/config/req';

export const CUSTOM_LABEL_KEY = 'console-kind';
export const CUSTOM_LABEL_VALUE = 'custom-plugin';
export const SERVERLESS = 'serverless-pre-function';
export const PHASES = ['rewrite', 'access', 'before_proxy', 'header_filter', 'body_filter', 'log'] as const;
export type Phase = (typeof PHASES)[number];
export const NAME_RE = /^[a-zA-Z0-9._-]{1,64}$/;

export const DEFAULT_CODE = `return function(conf, ctx)
  local core = require("apisix.core")
  -- your logic here, for example:
  -- core.request.set_header(ctx, "X-Request-Source", "robi-gateway")
  -- return 403, { message = "blocked" }   -- stops the request
end
`;

export type CustomPlugin = {
  id: string;
  name: string;
  desc: string;
  phase: Phase;
  code: string;
  updateTime?: number;
};

type PluginConfigValue = {
  id: string;
  name?: string;
  desc?: string;
  labels?: Record<string, string>;
  plugins?: Record<string, { phase?: string; functions?: string[] }>;
  update_time?: number;
};
type ListItem = { value: PluginConfigValue };

export const isCustom = (v?: PluginConfigValue) => v?.labels?.[CUSTOM_LABEL_KEY] === CUSTOM_LABEL_VALUE;

export const fromPluginConfig = (v: PluginConfigValue): CustomPlugin => {
  const fn = v.plugins?.[SERVERLESS];
  const phase = (PHASES as readonly string[]).includes(fn?.phase ?? '') ? (fn!.phase as Phase) : 'access';
  return {
    id: v.id,
    name: v.name || v.id,
    desc: v.desc || '',
    phase,
    code: fn?.functions?.[0] ?? '',
    updateTime: v.update_time,
  };
};

/** Body for PUT /plugin_configs/{id}. */
export const toPluginConfig = (p: Omit<CustomPlugin, 'updateTime'>) => ({
  name: p.name,
  ...(p.desc ? { desc: p.desc } : {}),
  labels: { [CUSTOM_LABEL_KEY]: CUSTOM_LABEL_VALUE },
  plugins: { [SERVERLESS]: { phase: p.phase, functions: [p.code] } },
});

/** Returns an i18n key for the first problem, or null. */
export const validateCustomPlugin = (p: Pick<CustomPlugin, 'id' | 'code'>) => {
  if (!NAME_RE.test(p.id)) return 'customPlugins.errors.name' as const;
  if (!p.code.trim()) return 'customPlugins.errors.empty' as const;
  if (!/\bfunction\b/.test(p.code)) return 'customPlugins.errors.noFunction' as const;
  return null;
};

const listAll = async <T,>(path: string) => {
  const res = await req.get<unknown, { data: { list?: T[] } }>(path, {
    params: { page: 1, page_size: PAGE_SIZE_MAX },
  });
  return Array.isArray(res.data?.list) ? res.data.list : [];
};

export const customPluginsQueryKey = ['custom-plugins'] as const;

/** All plugin configs (split into custom / other) and how many routes use each. */
export const usePluginInventory = () =>
  useQuery({
    queryKey: customPluginsQueryKey,
    queryFn: async () => {
      const [configs, routes] = await Promise.all([
        listAll<ListItem>(API_PLUGIN_CONFIGS),
        listAll<{ value: { plugin_config_id?: string | number } }>(API_ROUTES),
      ]);
      const usedBy = new Map<string, number>();
      for (const r of routes) {
        const id = r.value.plugin_config_id;
        if (id !== undefined && id !== null) usedBy.set(String(id), (usedBy.get(String(id)) ?? 0) + 1);
      }
      const custom = configs.filter((c) => isCustom(c.value)).map((c) => fromPluginConfig(c.value));
      return { custom, totalConfigs: configs.length, usedBy };
    },
  });
