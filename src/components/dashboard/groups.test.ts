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

import { countryName, postureOf, ruleFamily, sumOf, threatsOf } from './groups';

describe('security groups', () => {
  it('a threat is stopped, let through, or flagged; staged counts as flagged', () => {
    expect(threatsOf({ clean: 90, blocked: 3, monitored: 2, flagged: 4, staged: 1, uninspected: 5 })).toEqual({ blocked: 3, allowed: 2, flagged: 5 });
    expect(sumOf({ clean: 90, blocked: 3 })).toBe(93);
  });

  it('counts routes that serve traffic by the mode they are really in', () => {
    const routes = [
      { mode: 'blocking' as const, disabled: false },
      { mode: 'staging' as const, disabled: false },
      { mode: 'off' as const, disabled: false },
      { mode: null, disabled: false },
      { mode: 'blocking' as const, disabled: true },
    ];
    expect(postureOf(routes, true, 'none')).toEqual({ blocking: 1, staging: 1, monitor: 0, off: 1, unknown: 1 });
    // the switch on monitor: nothing blocks; on off: nothing is inspected
    expect(postureOf(routes, true, 'monitor')).toEqual({ blocking: 0, staging: 0, monitor: 2, off: 1, unknown: 1 });
    expect(postureOf(routes, true, 'off')).toEqual({ blocking: 0, staging: 0, monitor: 0, off: 4, unknown: 0 });
    expect(postureOf(routes, false)).toEqual({ blocking: 0, staging: 0, monitor: 0, off: 4, unknown: 0 });
  });

  it('names a CRS rule\'s family by its number', () => {
    expect([942100, 941130, 932160, 930120, 913100, 200002].map(ruleFamily)).toEqual(['sqli', 'xss', 'rce', 'lfi', 'scanner', null]);
  });

  it('names a country, or keeps a code it does not know', () => {
    expect(countryName('BD')).toBe('Bangladesh');
    expect(countryName('not a code')).toBe('not a code');
  });
});
