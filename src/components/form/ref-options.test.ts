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

import { refOptions } from './ref-options';

describe('refOptions', () => {
  it('labels each resource "name · id", sorted by label', () => {
    const rows = [{ value: { id: 'shop-backend', name: 'Shop backend' } }, { value: { id: 'auth', name: 'Auth' } }, { value: { id: 'plain' } }];
    expect(refOptions('upstreams', rows, '')).toEqual([
      { value: 'auth', label: 'Auth · auth' },
      { value: 'plain', label: 'plain' },
      { value: 'shop-backend', label: 'Shop backend · shop-backend' },
    ]);
  });

  it('shows a name equal to its id once', () => {
    expect(refOptions('services', [{ value: { id: 'api', name: 'api' } }], '')).toEqual([{ value: 'api', label: 'api' }]);
  });

  it('keeps a value whose resource is gone, first', () => {
    expect(refOptions('services', [{ value: { id: 'api' } }], 'deleted-one')[0]).toEqual({ value: 'deleted-one', label: 'deleted-one' });
  });

  it('does not repeat the current value when it exists', () => {
    expect(refOptions('services', [{ value: { id: 'api' } }], 'api')).toEqual([{ value: 'api', label: 'api' }]);
  });

  it('drops rows without an id and duplicates, and takes numeric ids as text', () => {
    const rows = [{ value: { name: 'no id' } }, { value: { id: 7 } }, { value: { id: '7' } }];
    expect(refOptions('consumerGroups', rows, '')).toEqual([{ value: '7', label: '7' }]);
  });

  it('leaves firewall policies out of plugin configs, but only there', () => {
    const rows = [
      { value: { id: 'demo-waf', labels: { 'apifw-kind': 'policy' } } },
      { value: { id: 'sc-public-headers', name: 'Headers' } },
    ];
    expect(refOptions('pluginConfigs', rows, '').map((o) => o.value)).toEqual(['sc-public-headers']);
    expect(refOptions('upstreams', rows, '').map((o) => o.value)).toEqual(['demo-waf', 'sc-public-headers']);
    // a route that already names a policy still shows it
    expect(refOptions('pluginConfigs', rows, 'demo-waf')[0].value).toBe('demo-waf');
  });
});
