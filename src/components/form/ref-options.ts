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
// The options of an ID picker (ResourceRef.tsx): "name · id", sorted, with
// the current value kept even when the resource it names is gone.
import { toRefId } from './ref-id';

/** One row of an Admin API list answer. */
export type RefRow = { value: { id?: string | number; name?: string; labels?: Record<string, string> } };

export type RefResource = 'upstreams' | 'services' | 'pluginConfigs' | 'consumerGroups';

/**
 * The firewall stores its policies as plugin configs (label apifw-kind=policy)
 * and the console its custom snippets (console-kind=custom-plugin). A route
 * that named a policy as its plugin config would get nothing from it, so the
 * picker leaves policies out; snippets are what plugin_config_id is for.
 */
const pickable = (resource: RefResource, row: RefRow) =>
  !(resource === 'pluginConfigs' && row.value.labels?.['apifw-kind'] === 'policy');

/** Options for the picker: "name · id", the current value kept even when it is gone. */
export const refOptions = (resource: RefResource, rows: RefRow[], current: string) => {
  const seen = new Set<string>();
  const out: { value: string; label: string }[] = [];
  for (const row of rows) {
    const id = toRefId(row.value.id);
    if (!id || seen.has(id) || !pickable(resource, row)) continue;
    seen.add(id);
    const name = row.value.name?.trim();
    out.push({ value: id, label: name && name !== id ? `${name} · ${id}` : id });
  }
  out.sort((a, b) => a.label.localeCompare(b.label));
  if (current && !seen.has(current)) out.unshift({ value: current, label: current });
  return out;
};

