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
// Search boxes of the list pages, and the project picked at the top of the page.
import { getDefaultStore } from 'jotai';

import { ALL_PROJECTS, NO_PROJECT, projectAtom } from '@/stores/project';

/** Case-insensitive match of a search text against any of the values. */
export const matchesSearch = (q: string, ...values: (string | null | undefined)[]) => {
  const needle = q.trim().toLowerCase();
  return !needle || values.some((v) => v?.toLowerCase().includes(needle));
};

/** The Admin API reads `name` as a regular expression; a search is plain text, matched whatever its case. */
export const nameFilter = (text: string) => {
  const t = text.trim();
  return t ? `(?i)${t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}` : undefined;
};

/** Lists of objects that carry labels, and so a project. The routes on a service's own page are all of its routes. */
export const hasProjects = (listKey: string) => !/(global_rules|protos|secrets)\/$/.test(listKey) && !listKey.includes('/detail/');

/**
 * What a list page asks the Admin API for: its URL's parameters, with the name
 * searched as plain text and, where objects carry labels, the project picked.
 */
export const adminListParams = <P extends { name?: string; label?: string }>(params: P, project = ALL_PROJECTS, labelled = false): P => {
  const out = { ...params };
  if (typeof out.name === 'string') out.name = nameFilter(out.name);
  if (out.name === undefined) delete out.name;
  // "key:value" matches the label's value (apisix/admin/v3_adapter.lua). Objects
  // without a project cannot be asked for: they are listed with the rest.
  if (labelled && !out.label && project !== ALL_PROJECTS && project !== NO_PROJECT) out.label = `project:${project}`;
  return out;
};

/** For a page's loader, which runs before the page and has no hooks. */
export const loaderListParams = <P extends { name?: string; label?: string }>(params: P, listKey: string): P =>
  adminListParams(params, getDefaultStore().get(projectAtom), hasProjects(listKey));
