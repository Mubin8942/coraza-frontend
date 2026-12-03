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
import type { AxiosInstance } from 'axios';

import { SKIP_INTERCEPTOR_HEADER } from '@/config/constant';
import { isNotFoundError } from '@/utils/error';

/** Thrown when the ID chosen on an add form already belongs to a resource. */
export class IdTakenError extends Error {
  readonly id: string;
  constructor(id: string) {
    super(`ID "${id}" is already in use`);
    this.name = 'IdTakenError';
    this.id = id;
  }
}

/** The ID typed on an add form, or '' when the gateway should generate one. */
export const customIdOf = (id: unknown): string => {
  if (typeof id === 'number') return String(id);
  if (typeof id === 'string') return id.trim();
  return '';
};

/**
 * Creates a resource. Without an ID the gateway generates one (POST).
 * With an ID the resource is created at that ID (PUT) — but only if no
 * resource has it yet: a PUT on an existing ID would silently replace it.
 */
export const createWithOptionalId = async <R>(
  req: AxiosInstance,
  base: string,
  data: object
): Promise<R> => {
  const { id, ...rest } = data as Record<string, unknown>;
  const custom = customIdOf(id);
  if (!custom) return (await req.post(base, rest)) as R;

  const path = `${base}/${encodeURIComponent(custom)}`;
  const exists = await req
    .get(path, { headers: { [SKIP_INTERCEPTOR_HEADER]: ['404'] } })
    .then(
      () => true,
      (err) => {
        if (isNotFoundError(err)) return false;
        throw err;
      }
    );
  if (exists) throw new IdTakenError(custom);
  return (await req.put(path, rest)) as R;
};

/**
 * For `.catch` after an add form's `mutateAsync`: a taken ID is already
 * shown on the form (see useCustomIdError), so it must not surface again as
 * an unhandled rejection. Every other error keeps its usual path.
 */
export const ignoreIdTaken = (err: unknown) => {
  if (!(err instanceof IdTakenError)) throw err;
};
