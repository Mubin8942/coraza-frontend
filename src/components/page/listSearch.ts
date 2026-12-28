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
// The search box of a list page: matches names, case aside, on the Admin API
// (utils/adminListParams.ts), and starts again from the first page.
import type { PageSearchType } from '@/types/schema/pageSearch';

export const listSearch = <P extends PageSearchType>(
  params: P,
  setParams: (p: P) => void,
  placeholder: string
) => ({
  placeholder,
  allowClear: true,
  defaultValue: typeof params.name === 'string' ? params.name : '',
  style: { width: 280 },
  onSearch: (value: string) => setParams({ ...params, name: value.trim() || undefined, page: 1 } as P),
});
