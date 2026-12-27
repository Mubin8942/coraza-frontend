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
import { useMemo } from 'react';

import { accessOf } from '@/config/access';
import { currentClusterAtom } from '@/config/cluster';
import { authAtom } from '@/stores/global';

/** What the signed-in user's role allows (see config/access.ts); in a cluster of Central, what they may do there. */
export const useAccess = () => {
  const auth = useAtomValue(authAtom);
  const cluster = useAtomValue(currentClusterAtom);
  return useMemo(() => accessOf(auth, cluster?.role), [auth, cluster?.role]);
};
