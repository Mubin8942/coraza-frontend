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
// When a route is disabled the gateway skips it while matching, so a
// request it used to take goes to the next route that also matches: often a
// catch-all such as `/*`. This finds those routes, so the console can say
// where the traffic would go instead of promising a 404.

type RouteLike = {
  id?: string | number;
  name?: string;
  uri?: string;
  uris?: string[];
  host?: string;
  hosts?: string[];
  status?: 0 | 1;
};

const pathsOf = (r: RouteLike) => (r.uris?.length ? r.uris : r.uri ? [r.uri] : []);
const hostsOf = (r: RouteLike) => (r.hosts?.length ? r.hosts : r.host ? [r.host] : []);

// `/a/*` matches `/a/` and everything under it; any other path only itself
const covers = (pattern: string, path: string) => {
  if (pattern.endsWith('*')) {
    const prefix = pattern.slice(0, -1);
    const probe = path.endsWith('*') ? path.slice(0, -1) : path;
    return probe.startsWith(prefix);
  }
  return pattern === path;
};

const hostMatches = (pattern: string, host: string) => {
  const p = pattern.toLowerCase();
  const h = host.toLowerCase();
  if (p.startsWith('*.')) return h.endsWith(p.slice(1)) || (h.startsWith('*.') && h.endsWith(p.slice(1)));
  return p === h;
};

// a route with no host serves every host; one with hosts only those
const hostsOverlap = (other: string[], target: string[]) =>
  !other.length || !target.length || target.some((h) => other.some((p) => hostMatches(p, h)));

/** The enabled routes that would take the target's requests once it is disabled. */
export const fallbackRoutes = <T extends RouteLike>(target: RouteLike, all: T[]): T[] => {
  const paths = pathsOf(target);
  const hosts = hostsOf(target);
  return all.filter(
    (r) =>
      String(r.id) !== String(target.id) &&
      r.status !== 0 &&
      hostsOverlap(hostsOf(r), hosts) &&
      paths.some((p) => pathsOf(r).some((q) => covers(q, p)))
  );
};

/**
 * Paths that only the target serves among the bare forms of other routes'
 * prefixes: `/WebGoat/*` does not match `/WebGoat`, so a catch-all is what
 * answers it today, and disabling the catch-all turns it into a 404.
 */
export const pathsOnlyServedBy = (target: RouteLike, all: RouteLike[]): string[] => {
  const tPaths = pathsOf(target);
  const others = all.filter((r) => String(r.id) !== String(target.id) && r.status !== 0);
  const bare = new Set<string>();
  for (const r of others) {
    for (const p of pathsOf(r)) {
      if (!p.endsWith('/*') || p === '/*') continue;
      const b = p.slice(0, -2);
      if (!tPaths.some((q) => covers(q, b))) continue;
      if (others.some((o) => pathsOf(o).some((q) => covers(q, b)))) continue;
      bare.add(b);
    }
  }
  return [...bare].sort();
};
