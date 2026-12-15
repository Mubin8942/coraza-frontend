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
// The project the console shows: picked once at the top of the page, and every
// list follows it. A project is an APISIX label, project=<name>, on routes,
// services, upstreams and policies.
import { atomWithStorage } from 'jotai/utils';

export const ALL_PROJECTS = '';
/** objects with no project label */
export const NO_PROJECT = '-';

export const projectAtom = atomWithStorage<string>('console.project', ALL_PROJECTS);

/** Whether an object with this project label is shown when `selected` is picked. */
export const inProject = (selected: string, label: string | null | undefined) =>
  selected === ALL_PROJECTS || (selected === NO_PROJECT ? !label : label === selected);

/** The projects named by the objects' labels, sorted, each once. */
export const projectsOf = (labels: (string | null | undefined)[]) =>
  [...new Set(labels.filter((l): l is string => !!l))].sort((a, b) => a.localeCompare(b));
