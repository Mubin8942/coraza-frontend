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
import { useQuery } from '@tanstack/react-query';

import { clustersApi } from '@/config/clusters';

export const CLUSTERS_KEY = ['clusters'] as const;
export const useClusterList = (enabled = true) =>
  useQuery({ queryKey: [...CLUSTERS_KEY, 'list'], queryFn: clustersApi.list, enabled, refetchInterval: 60_000, retry: false });
export const useClusterStatus = (enabled = true) =>
  useQuery({ queryKey: [...CLUSTERS_KEY, 'status'], queryFn: clustersApi.status, enabled, refetchInterval: 30_000, retry: false });
