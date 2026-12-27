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

import { allClustersPage, clusterOf, samePage } from './cluster';

describe('clusterOf', () => {
  it('reads the cluster from the address, and only from a whole one', () => {
    expect(clusterOf('/ui/c/0123456789ab')).toBe('0123456789ab');
    expect(clusterOf('/ui/c/0123456789ab/routes')).toBe('0123456789ab');
    for (const p of ['/ui/', '/ui/c/', '/ui/c/0123456789abc/', '/ui/c/0123456789AB/', '/x/ui/c/0123456789ab/', '/ui/routes/c/0123456789ab']) expect(clusterOf(p)).toBeNull();
  });
});

describe('samePage', () => {
  it('keeps the page, not the object that is open', () => {
    expect(samePage('/routes/detail/1')).toBe('/routes');
    expect(samePage('/firewall/policies/x')).toBe('/firewall/policies');
    expect(samePage('/firewall')).toBe('/firewall');
    expect(samePage('/ai-shield/tuning')).toBe('/ai-shield/tuning');
    expect(samePage('/ai-shield/engine')).toBe('/ai-shield');
  });
  it('opens the start page from pages that belong to Central', () => {
    for (const p of ['/', '/settings', '/admin/users', '/clusters', '/login']) expect(samePage(p)).toBe('/');
  });
});

describe('allClustersPage', () => {
  it('keeps the pages Central has for all clusters, and opens the dashboard for the rest', () => {
    for (const p of ['/firewall', '/firewall/events', '/ai-shield', '/ai-shield/events', '/ai-shield/engine']) expect(allClustersPage(p)).toBe(p);
    expect(allClustersPage('/ai-shield/')).toBe('/ai-shield');
    for (const p of ['/', '/routes', '/ai-shield/tuning', '/firewall/events/x']) expect(allClustersPage(p)).toBe('/dashboard');
  });
});
