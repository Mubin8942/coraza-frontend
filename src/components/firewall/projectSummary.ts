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
// What each project holds, from what the firewall pages already load.
import type { Bindings } from '@/config/firewall';
import { NO_PROJECT } from '@/stores/project';

export type ProjectSummary = { name: string; routes: number; services: number; policies: number; blocking: number };

export const summarize = (b: Bindings): ProjectSummary[] => {
  const by = new Map<string, ProjectSummary>();
  const get = (p: string | null) => {
    const name = p || NO_PROJECT;
    let s = by.get(name);
    if (!s) by.set(name, (s = { name, routes: 0, services: 0, policies: 0, blocking: 0 }));
    return s;
  };
  for (const r of b.routes) {
    const s = get(r.project);
    s.routes++;
    if (r.mode === 'blocking') s.blocking++;
  }
  for (const x of b.services) get(x.project).services++;
  for (const p of b.policies) if (p.project) get(p.project).policies++;
  // named projects first, alphabetically; what has no project last
  return [...by.values()].sort((a, c) => (a.name === NO_PROJECT ? 1 : c.name === NO_PROJECT ? -1 : a.name.localeCompare(c.name)));
};
