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

import { aiModeOf } from './ai';

type Status = Parameters<typeof aiModeOf>[0];
const status = (mode: string, sw = 'normal', enabled = true, configured = true) =>
  ({ bridges: { configured, list: [] }, settings: { enabled, mode }, switch: { mode: sw } }) as unknown as Status;

describe('aiModeOf', () => {
  it('is null without AI Shield, and off when it or its switch is', () => {
    expect(aiModeOf(status('blocking', 'normal', true, false))).toBeNull();
    expect(aiModeOf(status('blocking', 'normal', false))).toBe('off');
    expect(aiModeOf(status('blocking', 'off'))).toBe('off');
  });
  it('lets the switch only weaken the mode', () => {
    expect(aiModeOf(status('blocking'))).toBe('blocking');
    expect(aiModeOf(status('blocking', 'monitor'))).toBe('monitor');
    expect(aiModeOf(status('monitor', 'monitor'))).toBe('monitor');
  });
});
