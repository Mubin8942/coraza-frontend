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
// Search boxes of the list pages.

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

/** What a list page asks the Admin API for: its URL's parameters, with the name searched as plain text. */
export const adminListParams = <P extends { name?: string }>(params: P): P => {
  const out = { ...params };
  if (typeof out.name === 'string') out.name = nameFilter(out.name);
  if (out.name === undefined) delete out.name;
  return out;
};
