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
import { useQueries } from '@tanstack/react-query';

import type { ManagedCluster } from '@/config/clusters';

import { CLUSTERS_KEY, useClusterList } from './useClusters';

/** One cluster's answer. After a failure there is no data: what it said before is not shown as if it held. */
export type Part<T> = { c: ManagedCluster; data?: T; error: unknown; loading: boolean; fetching: boolean; at: number; retry: () => void };

/**
 * Asks every cluster the same, each through its own relay: one that is slow
 * or away holds up no other, and each applies what this person may do there.
 */
export const useEveryCluster = <T>(key: readonly unknown[], ask: (id: string) => Promise<T>, { every = 60_000, only }: { every?: number | false; only?: string } = {}): Part<T>[] => {
  const { data } = useClusterList();
  const clusters = (data?.clusters ?? []).filter((c) => !only || c.id === only);
  const answers = useQueries({
    queries: clusters.map((c) => ({
      queryKey: [...CLUSTERS_KEY, 'every', ...key, c.id],
      queryFn: () => ask(c.id),
      refetchInterval: every,
      staleTime: 2_000,
      retry: false,
    })),
  });
  return clusters.map((c, i) => {
    const q = answers[i];
    return { c, data: q.isError ? undefined : q.data, error: q.error, loading: q.isPending, fetching: q.isFetching, at: q.dataUpdatedAt, retry: () => void q.refetch() };
  });
};
