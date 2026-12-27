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
import { useAtomValue } from 'jotai';

import type { ConsoleMode } from '@/config/auth';
import { CLUSTER_ID } from '@/config/cluster';
import { authAtom } from '@/stores/global';

/** What this console is: an Edge, Central, or not chosen yet. Known before anyone signs in. */
export const useConsoleMode = (): ConsoleMode => {
  const auth = useAtomValue(authAtom);
  return ('config' in auth && auth.config.console) || 'edge';
};

/** On Central, outside a cluster: its pages are about all clusters together. */
export const useAllClusters = () => useConsoleMode() === 'central' && CLUSTER_ID === null;
