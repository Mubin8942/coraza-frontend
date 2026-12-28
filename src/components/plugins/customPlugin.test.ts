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
  countUsage,
  CUSTOM_LABEL_KEY,
  CUSTOM_LABEL_VALUE,
  customPluginApi,
  DEFAULT_CODE,
  describeModule,
  fromPluginConfig,
  fromPluginSource,
  isCustom,
  moduleTemplate,
  SERVERLESS,
  toPluginConfig,
  toPluginSource,
  usageKey,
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
    expect(back).toEqual({ ...sample, kind: 'snippet', updateTime: 5 });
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
    expect(validateCustomPlugin({ kind: 'snippet', id: 'block-scanners_v2.1', code: DEFAULT_CODE })).toBeNull();
  });
  it('rejects bad names', () => {
    for (const id of ['', 'has space', 'a/b', '../x', 'x'.repeat(65), 'ünicode']) {
      expect(validateCustomPlugin({ kind: 'snippet', id, code: DEFAULT_CODE })).toBe('customPlugins.errors.name');
    }
  });
  it('rejects empty code and code without a function', () => {
    expect(validateCustomPlugin({ kind: 'snippet', id: 'ok', code: '   ' })).toBe('customPlugins.errors.empty');
    expect(validateCustomPlugin({ kind: 'snippet', id: 'ok', code: 'ngx.say(1)' })).toBe('customPlugins.errors.noFunction');
  });
});

describe('full plugins (modules)', () => {
  it('stores code and description at /plugin_sources/<name>', () => {
    expect(customPluginApi({ kind: 'module', id: 'bola-guard' })).toBe('/plugin_sources/bola-guard');
    expect(customPluginApi({ kind: 'snippet', id: 'x' })).toBe('/plugin_configs/x');
    expect(toPluginSource({ desc: 'd', code: 'c' })).toEqual({ code: 'c', desc: 'd' });
    expect('desc' in toPluginSource({ desc: '', code: 'c' })).toBe(false);
    expect(fromPluginSource({ id: 'p', code: 'c', update_time: 9 })).toMatchObject({
      kind: 'module',
      id: 'p',
      name: 'p',
      code: 'c',
      updateTime: 9,
    });
  });
  it('escapes ids in API paths', () => {
    expect(customPluginApi({ kind: 'module', id: '../routes' })).toBe('/plugin_sources/..%2Froutes');
  });
  it('validates names with the gateway rule', () => {
    const code = moduleTemplate('ok');
    expect(validateCustomPlugin({ kind: 'module', id: 'bola-guard', code })).toBeNull();
    for (const id of ['', 'Upper', '-lead', 'a.b', 'has space', 'x'.repeat(65)]) {
      expect(validateCustomPlugin({ kind: 'module', id, code })).toBe('customPlugins.errors.moduleName');
    }
    expect(validateCustomPlugin({ kind: 'module', id: 'ok', code: ' ' })).toBe('customPlugins.errors.empty');
    expect(validateCustomPlugin({ kind: 'module', id: 'ok', code: DEFAULT_CODE })).toBe(
      'customPlugins.errors.noModule'
    );
  });
  it('fills the plugin name into the starter module', () => {
    expect(moduleTemplate('hello-x')).toContain('name = "hello-x"');
    expect(moduleTemplate('')).toContain('name = "my-plugin"');
  });
  it('reads priority and phases from module source', () => {
    expect(describeModule(moduleTemplate('a'))).toEqual({ priority: 1777, phases: ['access'] });
    const code = `local _M = { priority = 2305 }
function _M.rewrite(conf, ctx) end
function _M.header_filter(conf, ctx) end
_M.log = function(conf, ctx) end`;
    expect(describeModule(code)).toEqual({ priority: 2305, phases: ['rewrite', 'header_filter', 'log'] });
    expect(describeModule('return {}')).toEqual({ priority: undefined, phases: [] });
  });
  it('counts where each plugin is used', () => {
    const usage = countUsage(
      [
        { value: { plugin_config_id: 'snip', plugins: { 'bola-guard': {} } } },
        { value: { plugins: { 'bola-guard': {}, 'key-auth': {} } } },
      ],
      [{ value: { plugins: { 'bola-guard': {} } } }]
    );
    expect(usage.get(usageKey({ kind: 'module', id: 'bola-guard' }))).toBe(3);
    expect(usage.get(usageKey({ kind: 'snippet', id: 'snip' }))).toBe(1);
    expect(usage.get(usageKey({ kind: 'module', id: 'snip' }))).toBeUndefined();
  });
});
