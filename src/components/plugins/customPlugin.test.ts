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

import {
  CUSTOM_LABEL_KEY,
  CUSTOM_LABEL_VALUE,
  DEFAULT_CODE,
  fromPluginConfig,
  isCustom,
  SERVERLESS,
  toPluginConfig,
  validateCustomPlugin,
} from './customPlugin';

const sample = { id: 'block-scanners', name: 'block-scanners', desc: 'blocks scanners', phase: 'access' as const, code: DEFAULT_CODE };

describe('custom plugin <-> plugin config', () => {
  it('stores the Lua in serverless-pre-function with a marker label', () => {
    const body = toPluginConfig(sample);
    expect(body.labels).toEqual({ [CUSTOM_LABEL_KEY]: CUSTOM_LABEL_VALUE });
    expect(body.plugins[SERVERLESS]).toEqual({ phase: 'access', functions: [DEFAULT_CODE] });
    expect(body.name).toBe('block-scanners');
    expect(body.desc).toBe('blocks scanners');
  });
  it('omits an empty description', () => {
    expect('desc' in toPluginConfig({ ...sample, desc: '' })).toBe(false);
  });
  it('round-trips', () => {
    const back = fromPluginConfig({ id: sample.id, ...toPluginConfig(sample), update_time: 5 });
    expect(back).toEqual({ ...sample, updateTime: 5 });
  });
  it('tells custom plugins from ordinary plugin configs', () => {
    expect(isCustom({ id: 'a', ...toPluginConfig(sample) })).toBe(true);
    expect(isCustom({ id: 'b', plugins: { cors: {} } })).toBe(false);
    expect(isCustom({ id: 'c', labels: { [CUSTOM_LABEL_KEY]: 'other' } })).toBe(false);
  });
  it('falls back to access for an unknown phase', () => {
    expect(fromPluginConfig({ id: 'x', plugins: { [SERVERLESS]: { phase: 'weird', functions: ['x'] } } }).phase).toBe('access');
  });
});

describe('validateCustomPlugin', () => {
  it('accepts a valid plugin', () => {
    expect(validateCustomPlugin({ id: 'block-scanners_v2.1', code: DEFAULT_CODE })).toBeNull();
  });
  it('rejects bad names', () => {
    for (const id of ['', 'has space', 'a/b', '../x', 'x'.repeat(65), 'ünicode']) {
      expect(validateCustomPlugin({ id, code: DEFAULT_CODE })).toBe('customPlugins.errors.name');
    }
  });
  it('rejects empty code and code without a function', () => {
    expect(validateCustomPlugin({ id: 'ok', code: '   ' })).toBe('customPlugins.errors.empty');
    expect(validateCustomPlugin({ id: 'ok', code: 'ngx.say(1)' })).toBe('customPlugins.errors.noFunction');
  });
});
