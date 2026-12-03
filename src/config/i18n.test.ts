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

import i18n from './i18n';

describe('i18n interpolation', () => {
  it('keeps names as they are (React does the escaping)', () => {
    const name = 'Mubin/IT/Mohaimenul Islam Mubin(Email:m@robi.com.bd)';
    expect(i18n.t('admin.users.done.activated', { user: name })).toBe(`${name} is active.`);
    expect(i18n.t('admin.users.done.activated', { user: 'a & <b>' })).toBe('a & <b> is active.');
  });
});
