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
import { notifications } from '@mantine/notifications';
import { useCallback } from 'react';
import type { FieldValues, UseFormSetError } from 'react-hook-form';
import { useTranslation } from 'react-i18next';

import { IdTakenError } from '@/apis/createWithId';

/**
 * `onError` for add-form mutations: when the chosen ID is already taken,
 * marks the ID field (and scrolls to it) and says so in a toast.
 */
export const useCustomIdError = <T extends FieldValues>(
  setError: UseFormSetError<T>
) => {
  const { t } = useTranslation();
  return useCallback(
    (err: unknown) => {
      if (!(err instanceof IdTakenError)) return;
      const message = t('form.info.idTaken', { id: err.id });
      setError(
        'id' as Parameters<UseFormSetError<T>>[0],
        { type: 'taken', message },
        { shouldFocus: true }
      );
      notifications.show({ id: message, message, color: 'red' });
    },
    [setError, t]
  );
};
