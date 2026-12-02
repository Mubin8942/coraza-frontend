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
// Custom plugins come in two kinds, both stored in etcd and live on every
// APISIX node within seconds (no image build, no config edit, no restart):
//
// - snippet: a plugin config holding APISIX's built-in
//   serverless-pre-function with one Lua function. Attached to routes
//   through plugin_config_id. A label marks it so the console can list it.
// - module: a full plugin module (schema, priority, phase functions) saved
//   at /apisix/admin/plugin_sources/<name>. The gateway loads it like a
//   built-in plugin, so it shows up in every route's plugin picker with its
//   own per-route settings.
import { useQuery } from '@tanstack/react-query';
import { isAxiosError } from 'axios';

import {
  API_GLOBAL_RULES,
  API_PLUGIN_CONFIGS,
  API_PLUGIN_SOURCES,
  API_ROUTES,
  API_SERVICES,
  PAGE_SIZE_MAX,
  SKIP_INTERCEPTOR_HEADER,
} from '@/config/constant';
import { req } from '@/config/req';

export const CUSTOM_LABEL_KEY = 'console-kind';
export const CUSTOM_LABEL_VALUE = 'custom-plugin';
export const SERVERLESS = 'serverless-pre-function';
export const PHASES = ['rewrite', 'access', 'before_proxy', 'header_filter', 'body_filter', 'log'] as const;
export type Phase = (typeof PHASES)[number];
export const NAME_RE = /^[a-zA-Z0-9._-]{1,64}$/;
/** same rule as the gateway (apisix/dynamic_plugins.lua) */
export const MODULE_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
export type Kind = 'snippet' | 'module';

export const DEFAULT_CODE = `return function(conf, ctx)
  local core = require("apisix.core")
  -- your logic here, for example:
  -- core.request.set_header(ctx, "X-Request-Source", "robi-gateway")
  -- return 403, { message = "blocked" }   -- stops the request
end
`;

export const moduleTemplate = (name: string) => `local core = require("apisix.core")

local schema = {
  type = "object",
  properties = {
    header = { type = "string", default = "X-Hello" },
    value = { type = "string" },
  },
  required = { "value" },
}

local _M = {
  version = 0.1,
  priority = 1777,          -- higher runs earlier; must not match another plugin
  name = "${name || 'my-plugin'}",  -- must equal the plugin name
  schema = schema,
}

function _M.check_schema(conf)
  return core.schema.check(schema, conf)
end

-- phases: rewrite, access, before_proxy, header_filter, body_filter, log
function _M.access(conf, ctx)
  core.request.set_header(ctx, conf.header, conf.value)
  -- return 403, { message = "blocked" }   -- stops the request
end

return _M
`;

const MODULE_PHASES = ['rewrite', 'access', 'before_proxy', 'header_filter', 'body_filter', 'log'];

/** Priority and phase functions read from module source, for display only. */
export const describeModule = (code: string) => {
  const priority = /\bpriority\s*=\s*(-?\d+)/.exec(code)?.[1];
  const phases = MODULE_PHASES.filter((p) =>
    new RegExp(`function\\s+[A-Za-z_][\\w]*[.:]${p}\\s*\\(|\\b${p}\\s*=\\s*function\\b`).test(code)
  );
  return { priority: priority === undefined ? undefined : Number(priority), phases };
};

export type CustomPlugin = {
  kind: Kind;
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
    kind: 'snippet',
    id: v.id,
    name: v.name || v.id,
    desc: v.desc || '',
    phase,
    code: fn?.functions?.[0] ?? '',
    updateTime: v.update_time,
  };
};

type PluginSourceValue = { id: string; code?: string; desc?: string; update_time?: number };

export const fromPluginSource = (v: PluginSourceValue): CustomPlugin => ({
  kind: 'module',
  id: v.id,
  name: v.id,
  desc: v.desc || '',
  phase: 'access',
  code: v.code ?? '',
  updateTime: v.update_time,
});

/** Body for PUT /plugin_sources/{name}. */
export const toPluginSource = (p: Pick<CustomPlugin, 'desc' | 'code'>) => ({
  code: p.code,
  ...(p.desc ? { desc: p.desc } : {}),
});

/** Admin API path of a custom plugin. */
export const customPluginApi = (p: Pick<CustomPlugin, 'kind' | 'id'>) =>
  `${p.kind === 'module' ? API_PLUGIN_SOURCES : API_PLUGIN_CONFIGS}/${encodeURIComponent(p.id)}`;

/** Body for PUT /plugin_configs/{id}. */
export const toPluginConfig = (p: Omit<CustomPlugin, 'updateTime' | 'kind'>) => ({
  name: p.name,
  ...(p.desc ? { desc: p.desc } : {}),
  labels: { [CUSTOM_LABEL_KEY]: CUSTOM_LABEL_VALUE },
  plugins: { [SERVERLESS]: { phase: p.phase, functions: [p.code] } },
});

/** Returns an i18n key for the first problem, or null. */
export const validateCustomPlugin = (p: Pick<CustomPlugin, 'kind' | 'id' | 'code'>) => {
  if (p.kind === 'module') {
    if (!MODULE_NAME_RE.test(p.id)) return 'customPlugins.errors.moduleName' as const;
    if (!p.code.trim()) return 'customPlugins.errors.empty' as const;
    if (!/\breturn\b/.test(p.code) || !/\bpriority\b/.test(p.code)) return 'customPlugins.errors.noModule' as const;
    return null;
  }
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

/**
 * Full plugins, or null when the gateway has no dynamic plugin support
 * (an older image, or apisix.dynamic_plugins: false).
 */
const listModules = async () => {
  try {
    const res = await req.get<unknown, { data: { list?: { value: PluginSourceValue }[] } }>(API_PLUGIN_SOURCES, {
      params: { page: 1, page_size: PAGE_SIZE_MAX },
      headers: { [SKIP_INTERCEPTOR_HEADER]: ['400', '404'] },
    });
    return (Array.isArray(res.data?.list) ? res.data.list : []).map((i) => fromPluginSource(i.value));
  } catch (err) {
    if (isAxiosError(err)) {
      // the gateway supports it but nothing has been saved yet
      if (err.response?.status === 404 && err.response.data?.message === 'Key not found') return [];
      if ([400, 404].includes(err.response?.status ?? 0)) return null;
    }
    throw err;
  }
};

type WithPlugins = { value: { plugin_config_id?: string | number; plugins?: Record<string, unknown> } };

/** usage key: snippet -> "snippet:<plugin config id>", module -> "module:<plugin name>" */
export const usageKey = (p: Pick<CustomPlugin, 'kind' | 'id'>) => `${p.kind}:${p.id}`;

export const countUsage = (routes: WithPlugins[], others: WithPlugins[]) => {
  const usedBy = new Map<string, number>();
  const bump = (k: string) => usedBy.set(k, (usedBy.get(k) ?? 0) + 1);
  for (const r of routes) {
    const id = r.value.plugin_config_id;
    if (id !== undefined && id !== null) bump(`snippet:${id}`);
  }
  // a full plugin can sit on routes, services, plugin configs and global rules
  for (const item of [...routes, ...others]) {
    for (const name of Object.keys(item.value.plugins ?? {})) bump(`module:${name}`);
  }
  return usedBy;
};

export const customPluginsQueryKey = ['custom-plugins'] as const;

/** All custom plugins of both kinds and how many places use each. */
export const usePluginInventory = () =>
  useQuery({
    queryKey: customPluginsQueryKey,
    queryFn: async () => {
      const [configs, routes, services, globalRules, modules] = await Promise.all([
        listAll<ListItem & WithPlugins>(API_PLUGIN_CONFIGS),
        listAll<WithPlugins>(API_ROUTES),
        listAll<WithPlugins>(API_SERVICES),
        listAll<WithPlugins>(API_GLOBAL_RULES),
        listModules(),
      ]);
      const usedBy = countUsage(routes, [...services, ...globalRules, ...configs]);
      const custom = [
        ...(modules ?? []),
        ...configs.filter((c) => isCustom(c.value)).map((c) => fromPluginConfig(c.value)),
      ];
      return { custom, totalConfigs: configs.length, usedBy, modulesSupported: modules !== null };
    },
  });
