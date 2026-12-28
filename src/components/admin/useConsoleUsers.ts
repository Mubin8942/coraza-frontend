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

import { usersApi } from '@/config/auth';
import { useAccess } from '@/hooks/useAccess';

export const consoleUsersKey = ['console-users'] as const;
export const consoleSettingsKey = ['console-settings'] as const;

/** All console users; only fetched for administrators. */
export const useConsoleUsers = () => {
  const { manageUsers } = useAccess();
  return useQuery({
    queryKey: consoleUsersKey,
    queryFn: usersApi.list,
    enabled: manageUsers,
    staleTime: 30_000,
    refetchInterval: manageUsers ? 60_000 : false,
  });
};

export const useConsoleSettings = () => {
  const { manageUsers } = useAccess();
  return useQuery({ queryKey: consoleSettingsKey, queryFn: usersApi.settings, enabled: manageUsers });
};
