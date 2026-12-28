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
// What a role may write through the APISIX Admin API, beyond the method.
//
// Two things need more than "editors may not delete":
//
// - Lua. Code that reaches the gateway runs with the gateway's rights and can
//   step around the firewall, so only administrators may save it. APISIX takes
//   code in these places: plugin_sources, the serverless plugins, body-transformer
//   templates, exit-transformer, `_meta.pre_function`, and the `filter_func` and
//   `script` fields.
// - The firewall's own objects: its global rule, the emergency switch, the
//   cluster's access lists and the policies. Policies are written through
//   /ui/fw, which checks them first.

const PREFIX = ['apisix', 'admin'];

/** What an editor may write at all; anything new in the Admin API is refused until listed. */
const EDITOR_RESOURCES = new Set([
  'routes', 'services', 'upstreams', 'consumers', 'consumer_groups', 'ssls', 'global_rules', 'plugin_configs',
  'plugin_metadata', 'stream_routes', 'secrets', 'protos', 'graphql_cost_decorations', 'plugins', 'schema',
]);

const CODE_PLUGINS = new Set(['serverless-pre-function', 'serverless-post-function', 'body-transformer', 'exit-transformer']);
const CODE_FIELDS = new Set(['filter_func', 'script']);
const CODE_FIELD_RESOURCES = new Set(['routes', 'services', 'stream_routes']);

export const FIREWALL_RULE = 'apifw';
const FIREWALL_PLUGINS = new Set(['apifw', 'apifw-access', 'apifw-appsec', 'apifw-policy']);
const FIREWALL_METADATA = new Set(['apifw', 'apifw-access', 'apifw-appsec']);
// APISIX runs none of the copies when a plugin is in two global rules, so a
// second rule holding one of these would switch it off in the firewall's rule
const RULE_PLUGINS = new Set(['apifw', 'real-ip', 'request-id', 'prometheus']);

/**
 * The path as the gateway reads it: nginx decodes once and merges slashes.
 * Returns the segments after /apisix/admin, or null for a path that is not
 * plainly one of them.
 */
export const adminSegments = (pathname) => {
  let p;
  try {
    p = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (/[\x00-\x1f\\?#]/.test(p)) return null;
  const segs = p.split('/').filter(Boolean);
  if (segs.some((s) => s === '.' || s === '..')) return null;
  if (segs[0] !== PREFIX[0] || segs[1] !== PREFIX[1]) return null;
  return segs.slice(2);
};

/** Every object key in a JSON value. */
const keysOf = (v, out = new Set()) => {
  const todo = [v];
  while (todo.length) {
    const x = todo.pop();
    if (!x || typeof x !== 'object') continue;
    for (const k of Object.keys(x)) {
      if (!Array.isArray(x)) out.add(k);
      todo.push(x[k]);
    }
  }
  return out;
};

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

/** Why an editor may not save this, or null. `body` is the parsed JSON. */
export const editorRefusal = (segs, body) => {
  const [resource, id, ...sub] = segs;
  if (resource === 'plugin_sources') return 'custom_code';
  if (!EDITOR_RESOURCES.has(resource)) return 'admin_only';

  const keys = keysOf(body);
  // PATCH may name the changed part in the path: /routes/1/plugins/serverless-pre-function
  for (const s of sub) keys.add(s);

  for (const k of keys) if (CODE_PLUGINS.has(k)) return 'custom_code';
  if (keys.has('pre_function')) return 'custom_code';
  if (CODE_FIELD_RESOURCES.has(resource)) {
    const top = isObject(body) && !sub.length ? Object.keys(body) : [];
    for (const k of [...top, sub[0]]) if (CODE_FIELDS.has(k)) return 'custom_code';
  }

  for (const k of keys) if (FIREWALL_PLUGINS.has(k)) return 'firewall';
  if (resource === 'plugin_metadata' && FIREWALL_METADATA.has(id)) return 'firewall';
  if (resource === 'global_rules') {
    if (id === FIREWALL_RULE || (isObject(body) && String(body.id ?? '') === FIREWALL_RULE)) return 'firewall';
    for (const k of keys) if (RULE_PLUGINS.has(k)) return 'firewall';
  }
  return null;
};

export const REFUSALS = {
  custom_code: 'only administrators may save Lua code (custom plugins, serverless functions, body-transformer templates, filter_func, script, _meta.pre_function)',
  firewall: 'only administrators may change the API firewall settings; policies are edited under Firewall > Policies',
  admin_only: 'only administrators may change this',
};

// ---------- secrets ----------
const MASK = '••••••••';
const maskAt = (obj, path) => {
  let o = obj;
  for (const k of path.slice(0, -1)) {
    if (!isObject(o?.[k])) return;
    o = o[k];
  }
  const last = path[path.length - 1];
  if (isObject(o) && o[last] !== undefined && o[last] !== '') o[last] = MASK;
};

/** Hides the credentials in the firewall plugin's settings, wherever they are in the answer. */
export const redactFirewall = (v) => {
  const todo = [v];
  while (todo.length) {
    const x = todo.pop();
    if (!x || typeof x !== 'object') continue;
    const fw = !Array.isArray(x) && isObject(x.plugins) ? x.plugins[FIREWALL_RULE] : undefined;
    if (isObject(fw)) {
      for (const p of [['limits', 'key_secret'], ['limits', 'redis', 'password'], ['limits', 'redis', 'sentinel_password'], ['events', 'auth_header']]) {
        maskAt(fw, p);
      }
    }
    todo.push(...Object.values(x));
  }
  return v;
};
