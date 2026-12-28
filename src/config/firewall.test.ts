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

import { wafCoverage } from '@/components/dashboard/useOverview';
import { EMPTY as FW_EMPTY, filterQuery, toQuery } from '@/components/firewall/eventFilters';
import { accessOf, ROLE_PERMISSIONS } from '@/config/access';

// @ts-expect-error the console server is plain JavaScript
import { PERMISSIONS } from '../../server/roles.mjs';
import { crsChoices, exclusionFrom, type Finding, mergeExclusion, targetOf } from './firewall';

const list = (...v: object[]) => ({ total: v.length, items: v.map((value) => ({ value })) });

describe('dashboard coverage', () => {
  const routes = list({ id: 'a' }, { id: 'b', plugins: { 'coraza-filter': {} } });
  const cover = (over: object) => wafCoverage({ routes, ...over } as unknown as Parameters<typeof wafCoverage>[0]);
  it('counts every route once the firewall rule is there', () => {
    expect(cover({ global_rules: list({ id: 'apifw', plugins: { apifw: {} } }) })).toMatchObject({ protected: 2, firewall: true });
  });
  it('does not count a rule that is disabled', () => {
    expect(cover({ global_rules: list({ id: 'apifw', plugins: { apifw: { _meta: { disable: true } } } }) })).toMatchObject({ protected: 0, firewall: false });
  });
  it('does not count the removed wasm filter', () => {
    expect(cover({})).toMatchObject({ protected: 0, firewall: false });
  });
});

describe('an exclusion from an event', () => {
  const finding = (targets: Finding['targets']): Finding => ({ control: 'waf', rule_id: 942100, targets });
  it('names the field that matched', () => {
    expect(targetOf(finding([{ variable: 'ARGS', key: 'json.note' }]))).toBe('ARGS:json.note');
  });
  it('names none when the rule matched something an exclusion cannot name', () => {
    expect(targetOf(finding([{ variable: 'REQUEST_LINE' }]))).toBeUndefined();
    expect(targetOf(finding([{ variable: 'ARGS', key: 'a b;c' }]))).toBeUndefined();
  });
  it('is limited to the path and method', () => {
    expect(exclusionFrom({ rule: 942100, target: 'ARGS:q', path: '/s', method: 'POST' })).toEqual({
      id: 'rule-942100', rules: [942100], targets: ['ARGS:q'], scope: { path: '/s', methods: ['POST'] },
    });
    expect(exclusionFrom({})).toBeNull();
  });

  it('appends an exclusion with a new id, and merges one that is already there', () => {
    const a = { id: 'rule-941100', rules: [941100], targets: ['ARGS:field1'], scope: { path: '/a' } };
    const b = { id: 'rule-941110', rules: [941110], scope: { path: '/a' } };
    // a new id is appended
    expect(mergeExclusion([a], b)).toEqual([a, b]);
    // the same id merges its rule and target into the existing one, keeping its scope
    const again = { id: 'rule-941100', rules: [941100], targets: ['ARGS:field2'], scope: { path: '/other' } };
    expect(mergeExclusion([a], again)).toEqual([{ id: 'rule-941100', rules: [941100], targets: ['ARGS:field1', 'ARGS:field2'], scope: { path: '/a' } }]);
    // a duplicate rule and target are not added twice
    expect(mergeExclusion([a], a)).toEqual([a]);
  });
});

describe('event search', () => {
  it('sends only the filters that are set', () => {
    const q = new URLSearchParams(
      toQuery({ range: 'h1', disposition: ['blocked'], method: '', path: '', incident: ' afw-f1dc48d265f35066 ', ip: '', route: '', rule: '', policy: '' }, 2, Date.parse('2026-12-12T10:00:00Z'))
    );
    expect(Object.fromEntries(q)).toEqual({
      from: '2026-12-12T09:00:00.000Z', to: '2026-12-12T10:00:00.000Z', page: '2', disposition: 'blocked', incident: 'AFW-F1DC48D265F35066',
    });
  });

  it('includes the method and the path, and the report query drops the page', () => {
    const now = Date.parse('2026-12-12T10:00:00Z');
    const paged = new URLSearchParams(toQuery({ ...FW_EMPTY, method: 'POST', path: '/api/v1' }, 1, now));
    expect([paged.get('method'), paged.get('path'), paged.get('page')]).toEqual(['POST', '/api/v1', '1']);
    const report = new URLSearchParams(filterQuery({ ...FW_EMPTY, method: 'POST', path: '/api/v1' }, now));
    expect([report.get('method'), report.get('path'), report.has('page')]).toEqual(['POST', '/api/v1', false]);
  });
});

describe('roles', () => {
  it('the console hides exactly what the server refuses', () => {
    expect(ROLE_PERMISSIONS).toEqual(PERMISSIONS);
  });
  it('nobody without a session controls the firewall', () => {
    expect(accessOf({ status: 'loading' })).toMatchObject({ firewall: false, code: false, events: false });
  });
});

describe('crsChoices', () => {
  const eng = (crs: string[], reachable = true) => ({ address: 'x', reachable, ready: true, crs });
  it('offers what every engine that answered has, newest first', () => {
    expect(crsChoices([eng(['4.25.2', '4.31.0', '4.32.0']), eng(['4.31.0', '4.25.2']), eng([], false)])).toEqual(['4.31.0', '4.25.2']);
    expect(crsChoices([eng(['4.9.0', '4.10.0'])])).toEqual(['4.10.0', '4.9.0']);
  });
  it('falls back to the image when no engine says, and keeps the policy’s own', () => {
    expect(crsChoices(undefined)).toEqual(['4.31.0', '4.25.2']);
    expect(crsChoices([eng(['4.31.0'], false)], '4.20.0')).toEqual(['4.31.0', '4.25.2', '4.20.0']);
    expect(crsChoices([eng(['4.31.0'])], '4.25.2')).toEqual(['4.31.0', '4.25.2']);
  });
});
