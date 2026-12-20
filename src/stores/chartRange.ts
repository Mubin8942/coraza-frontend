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
import { useAtom } from 'jotai';
import { atomWithStorage } from 'jotai/utils';

import { CHART_RANGES, type ChartRange } from '@/config/firewall';

// The period the Dashboard and Projects pages chart, kept in the browser and
// shared by both pages.
const chartRangeAtom = atomWithStorage<string>('settings:chartRange', '24h', undefined, { getOnInit: true });

/** A range stored by hand or by an older console reads as the default. */
export const toChartRange = (v: unknown): ChartRange => (CHART_RANGES.includes(v as ChartRange) ? (v as ChartRange) : '24h');

export const useChartRange = () => {
  const [v, set] = useAtom(chartRangeAtom);
  return [toChartRange(v), set as (r: ChartRange) => void] as const;
};
