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
// Which hop between the gateway and the events page an event did not get past.
import type { TFunction } from 'i18next';

import type { EventsHealth } from '@/config/firewall';

export type Tone = 'ok' | 'bad' | 'warn' | 'info';
export type Step = {
  key: 'gateway' | 'store' | 'stream';
  tone: Tone;
  note?: string;
};

const when = (iso: string) =>
  new Date(iso).toLocaleString('en-GB', { hour12: false });

/** The three hops in order; a hop after a failed one is not known. */
export const deliverySteps = (
  h: EventsHealth,
  t: TFunction<'common'>,
): Step[] => {
  const p = 'firewall.events.delivery.' as const;
  const gateway: Step = !h.gateway.installed
    ? { key: 'gateway', tone: 'bad', note: t(`${p}gateway_off`) }
    : !h.gateway.sends
      ? { key: 'gateway', tone: 'bad', note: t(`${p}gateway_no_uri`) }
      : { key: 'gateway', tone: 'ok' };
  const store: Step = !h.store.configured
    ? { key: 'store', tone: 'bad', note: t(`${p}store_off`) }
    : h.store.error
      ? {
          key: 'store',
          tone: 'bad',
          note: t(`${p}store_error`, { error: h.store.error }),
        }
      : { key: 'store', tone: 'ok' };
  let stream: Step;
  if (!h.stream) stream = { key: 'stream', tone: 'info' };
  else if (!h.stream.exists || !h.stream.total)
    stream = { key: 'stream', tone: 'bad', note: t(`${p}stream_missing`) };
  else
    stream = {
      key: 'stream',
      tone: 'warn',
      note: `${t(`${p}stream_count`, { count: h.stream.total, latest: h.stream.latest ? when(h.stream.latest) : '-' })} ${t(`${p}stream_old`)}`,
    };
  return [gateway, store, stream];
};
