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
// An object's project is its label project=<name>.
import type { APISIXType } from '@/types/schema/apisix';

export const PROJECT_LABEL = 'project';

/** The labels with the project set to `project`, or taken off for null. */
export const withProject = (labels: APISIXType['Labels'] | undefined, project: string | null): APISIXType['Labels'] | undefined => {
  const rest: APISIXType['Labels'] = { ...labels };
  delete rest[PROJECT_LABEL];
  if (project) return { ...rest, [PROJECT_LABEL]: project };
  return Object.keys(rest).length ? rest : undefined;
};
