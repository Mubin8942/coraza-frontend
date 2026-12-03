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
import axios, { AxiosError, type AxiosInstance } from 'axios';
import { describe, expect, it, vi } from 'vitest';

import { APISIXCommon } from '@/types/schema/apisix/common';

import { createWithOptionalId, customIdOf, IdTakenError } from './createWithId';

const notFound = () =>
  new AxiosError('nf', '404', undefined, undefined, {
    status: 404,
    data: { message: 'Key not found' },
    statusText: '',
    headers: {},
    config: {} as never,
  });

const mockReq = (getImpl: () => Promise<unknown>) => {
  const req = {
    get: vi.fn(getImpl),
    post: vi.fn(async (url: string, data: unknown) => ({ data: { url, data, m: 'post' } })),
    put: vi.fn(async (url: string, data: unknown) => ({ data: { url, data, m: 'put' } })),
  };
  return req as typeof req & AxiosInstance;
};

describe('customIdOf', () => {
  it('trims strings, stringifies numbers, ignores the rest', () => {
    expect(customIdOf('  orders-api ')).toBe('orders-api');
    expect(customIdOf(12)).toBe('12');
    expect(customIdOf(undefined)).toBe('');
    expect(customIdOf('   ')).toBe('');
  });
});

describe('createWithOptionalId', () => {
  it('POSTs without the id field when no ID is given', async () => {
    const req = mockReq(async () => ({}));
    const res = await createWithOptionalId<{ data: unknown }>(req, '/routes', {
      id: '  ',
      uri: '/a',
    });
    expect(req.get).not.toHaveBeenCalled();
    expect(req.post).toHaveBeenCalledWith('/routes', { uri: '/a' });
    expect(res.data).toMatchObject({ m: 'post' });
  });

  it('PUTs at the ID when it is free, without id in the body', async () => {
    const req = mockReq(async () => {
      throw notFound();
    });
    await createWithOptionalId(req, '/routes', { id: ' orders ', uri: '/a' });
    expect(req.get).toHaveBeenCalledWith(
      '/routes/orders',
      expect.objectContaining({ headers: expect.anything() })
    );
    expect(req.put).toHaveBeenCalledWith('/routes/orders', { uri: '/a' });
    expect(req.post).not.toHaveBeenCalled();
  });

  it('refuses an ID that is already used and writes nothing', async () => {
    const req = mockReq(async () => ({ data: { value: { id: 'orders' } } }));
    await expect(
      createWithOptionalId(req, '/upstreams', { id: 'orders' })
    ).rejects.toBeInstanceOf(IdTakenError);
    expect(req.put).not.toHaveBeenCalled();
    expect(req.post).not.toHaveBeenCalled();
  });

  it('passes other lookup errors through and writes nothing', async () => {
    const req = mockReq(async () => {
      throw new axios.AxiosError('boom');
    });
    await expect(
      createWithOptionalId(req, '/services', { id: 'svc' })
    ).rejects.toThrow('boom');
    expect(req.put).not.toHaveBeenCalled();
  });
});

describe('CustomID schema', () => {
  const parse = (id?: string) => APISIXCommon.CustomID.safeParse({ id });
  it('accepts empty, missing and APISIX-valid IDs', () => {
    for (const id of [undefined, '', 'orders-api', 'a.b_c-1', 'x'.repeat(64)]) {
      expect(parse(id).success).toBe(true);
    }
    expect(parse('  login  ').data?.id).toBe('login');
  });
  it('rejects spaces, slashes, other characters and over 64 characters', () => {
    for (const id of ['my route', 'a/b', 'ü', 'a:b', 'x'.repeat(65)]) {
      expect(parse(id).success).toBe(false);
    }
  });
});
