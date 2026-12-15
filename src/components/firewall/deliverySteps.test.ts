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
import type { TFunction } from 'i18next';
import { describe, expect, it } from 'vitest';

import type { EventsHealth } from '@/config/firewall';
import en from '@/locales/en/common.json';

import { deliverySteps } from './deliverySteps';

// The English text, with {{name}} filled in, so the test reads what a person reads.
const d = en.firewall.events.delivery as Record<string, string>;
const t = ((key: string, o: Record<string, unknown> = {}) =>
  d[key.replace('firewall.events.delivery.', '')].replace(/\{\{(\w+)\}\}/g, (_, k: string) => String(o[k]))) as unknown as TFunction<'common'>;

const healthy: EventsHealth = {
  gateway: { installed: true, sends: true },
  store: { configured: true, reachable: true },
  stream: { exists: true, total: 12, latest: '2026-12-15T06:47:50.336Z' },
};
const tones = (h: EventsHealth) => deliverySteps(h, t).map((s) => `${s.key}:${s.tone}`);

describe('deliverySteps', () => {
  it('every hop works, but nothing in the time searched', () => {
    const steps = deliverySteps(healthy, t);
    expect(tones(healthy)).toEqual(['gateway:ok', 'store:ok', 'stream:warn']);
    expect(steps[2].note).toMatch(/^12 stored, the newest at .*Widen the time/);
  });

  it('the gateway does not send', () => {
    expect(tones({ ...healthy, gateway: { installed: false, sends: false } })[0]).toBe('gateway:bad');
    const [g] = deliverySteps({ ...healthy, gateway: { installed: true, sends: false } }, t);
    expect(g.note).toMatch(/no events\.uri/);
  });

  it('the store refuses the console: the hop after it is not known', () => {
    const h = { ...healthy, store: { configured: true, reachable: true, error: 'HTTP 401' }, stream: null };
    expect(tones(h)).toEqual(['gateway:ok', 'store:bad', 'stream:info']);
    expect(deliverySteps(h, t)[1].note).toContain('HTTP 401');
  });

  it('no store set for this console', () => {
    expect(tones({ ...healthy, store: { configured: false }, stream: null })[1]).toBe('store:bad');
  });

  it('nothing ever stored', () => {
    expect(tones({ ...healthy, stream: { exists: false } })[2]).toBe('stream:bad');
    expect(tones({ ...healthy, stream: { exists: true, total: 0, latest: null } })[2]).toBe('stream:bad');
  });
});
