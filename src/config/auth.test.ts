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

import { describe, expect, it } from 'vitest';

import { safeRedirect } from './auth';

describe('safeRedirect', () => {
  it('keeps in-app paths', () => {
    expect(safeRedirect('/routes')).toBe('/routes');
    expect(safeRedirect('/routes?page=2&page_size=10')).toBe('/routes?page=2&page_size=10');
    expect(safeRedirect('/services/detail/1')).toBe('/services/detail/1');
  });
  it('rejects anything that could leave the app', () => {
    for (const bad of [
      'https://evil.example',
      '//evil.example',
      '/\\evil.example',
      '\\\\evil.example',
      '/\t/evil.example',
      '/\n/evil.example',
      ' /routes',
      'javascript:alert(1)',
      'routes',
      '',
      undefined,
      null,
      42,
      `/${'a'.repeat(600)}`,
    ]) {
      expect(safeRedirect(bad)).toBe('/');
    }
  });
  it('never redirects back to the sign-in page', () => {
    expect(safeRedirect('/login')).toBe('/');
    expect(safeRedirect('/login?step=change')).toBe('/');
  });
});
