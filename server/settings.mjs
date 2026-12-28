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
// Console settings an administrator changes in Admin Area > General.
// Stored with the users (kind 'meta', key 'general'), so every pod sees
// the same values. Anything not saved yet falls back to the defaults.

export const SETTINGS_KEY = 'general';
const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const MAX_DOMAINS = 20;

export const defaultSettings = (sessionHours = 8) => ({
  /** where the route Test drawer sends requests, e.g. https://dev-rbs.robi.com.bd */
  gatewayUrl: '',
  /** new Microsoft accounts wait for an administrator */
  requireApproval: true,
  /** role a new Microsoft account starts with (never admin) */
  defaultRole: null,
  /** e-mail domains allowed to sign in with Microsoft; empty = the whole tenant */
  allowedDomains: [],
  /** length of a console session */
  sessionHours,
});

export const isUrl = (v) => {
  try {
    const u = new URL(v);
    return (u.protocol === 'https:' || u.protocol === 'http:') && !u.username && !u.password && !u.search && !u.hash;
  } catch {
    return false;
  }
};

/**
 * Checks a settings change from the Admin Area. Returns { value } with the
 * cleaned settings, or { error: field } naming the first bad field.
 * Fields that are not sent keep their current value.
 */
export const validateSettings = (body, current) => {
  if (!body || typeof body !== 'object') return { error: 'body' };
  const next = { ...current };
  if ('gatewayUrl' in body) {
    const v = typeof body.gatewayUrl === 'string' ? body.gatewayUrl.trim().replace(/\/+$/, '') : null;
    if (v === null || v.length > 256 || (v !== '' && !isUrl(v))) return { error: 'gatewayUrl' };
    next.gatewayUrl = v;
  }
  if ('requireApproval' in body) {
    if (typeof body.requireApproval !== 'boolean') return { error: 'requireApproval' };
    next.requireApproval = body.requireApproval;
  }
  if ('defaultRole' in body) {
    // an administrator is always chosen by hand
    if (![null, 'viewer', 'editor'].includes(body.defaultRole)) return { error: 'defaultRole' };
    next.defaultRole = body.defaultRole;
  }
  if ('allowedDomains' in body) {
    const v = body.allowedDomains;
    if (!Array.isArray(v) || v.length > MAX_DOMAINS) return { error: 'allowedDomains' };
    const clean = [...new Set(v.map((d) => (typeof d === 'string' ? d.trim().toLowerCase().replace(/^@/, '') : '')))];
    if (clean.some((d) => !DOMAIN_RE.test(d))) return { error: 'allowedDomains' };
    next.allowedDomains = clean;
  }
  if ('sessionHours' in body) {
    const v = body.sessionHours;
    if (!Number.isInteger(v) || v < 1 || v > 24) return { error: 'sessionHours' };
    next.sessionHours = v;
  }
  // without approval, new accounts need a role or they would see nothing
  if (!next.requireApproval && !next.defaultRole) return { error: 'defaultRole' };
  return { value: next };
};

/** Is this Microsoft sign-in name in an allowed domain? */
export const domainAllowed = (name, allowed) => {
  if (!allowed?.length) return true;
  const at = String(name).lastIndexOf('@');
  if (at < 0) return false;
  return allowed.includes(String(name).slice(at + 1).toLowerCase());
};

// ---------- personal preferences (Settings page, every user) ----------
export const THEMES = ['system', 'light', 'dark'];
export const START_PAGES = ['/dashboard', '/routes', '/services', '/upstreams', '/consumers', '/plugin_configs'];
export const PAGE_SIZES = [10, 20, 50, 100];
export const defaultPrefs = () => ({ theme: 'system', startPage: '/dashboard', pageSize: 10, gatewayUrl: '' });

/** Stored preferences, with anything missing or no longer valid replaced by the default. */
export const readPrefs = (stored) => {
  const d = defaultPrefs();
  const p = stored && typeof stored === 'object' ? stored : {};
  return {
    theme: THEMES.includes(p.theme) ? p.theme : d.theme,
    startPage: START_PAGES.includes(p.startPage) ? p.startPage : d.startPage,
    pageSize: PAGE_SIZES.includes(p.pageSize) ? p.pageSize : d.pageSize,
    gatewayUrl: typeof p.gatewayUrl === 'string' && (p.gatewayUrl === '' || isUrl(p.gatewayUrl)) ? p.gatewayUrl : d.gatewayUrl,
  };
};

/** Checks a preferences change; returns { value } or { error: field }. */
export const validatePrefs = (body, current) => {
  if (!body || typeof body !== 'object') return { error: 'body' };
  const next = { ...current };
  if ('theme' in body) {
    if (!THEMES.includes(body.theme)) return { error: 'theme' };
    next.theme = body.theme;
  }
  if ('startPage' in body) {
    if (!START_PAGES.includes(body.startPage)) return { error: 'startPage' };
    next.startPage = body.startPage;
  }
  if ('pageSize' in body) {
    if (!PAGE_SIZES.includes(body.pageSize)) return { error: 'pageSize' };
    next.pageSize = body.pageSize;
  }
  if ('gatewayUrl' in body) {
    const v = typeof body.gatewayUrl === 'string' ? body.gatewayUrl.trim().replace(/\/+$/, '') : null;
    if (v === null || v.length > 256 || (v !== '' && !isUrl(v))) return { error: 'gatewayUrl' };
    next.gatewayUrl = v;
  }
  return { value: next };
};
