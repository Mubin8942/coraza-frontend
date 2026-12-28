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
// Who may do what. The console server enforces this on every Admin API
// call; the dashboard only hides what a role cannot use.
//
//   admin   everything, including deletes and user management
//   editor  view, add and change everything; cannot delete anything, save Lua
//           code or control the firewall (admin-guard.mjs, firewall.mjs)
//   viewer  view everything and test routes; cannot change anything
//
// A user that is not active, or active without a role, can do nothing.
import { randomInt } from 'node:crypto';

export const ROLES = Object.freeze(['admin', 'editor', 'viewer']);
const RANK = { viewer: 1, editor: 2, admin: 3 };
/** Through Central, a person has the lower of their own role and the token's. */
export const lowerRole = (a, b) => (RANK[a] <= RANK[b] ? a : b);
export const isRole = (r) => typeof r === 'string' && ROLES.includes(r);

const READ = new Set(['GET', 'HEAD', 'OPTIONS']);

/** May `role` send `method` to the APISIX Admin API? */
export const roleAllows = (role, method) => {
  if (role === 'admin') return true;
  if (role === 'editor') return method !== 'DELETE';
  if (role === 'viewer') return READ.has(method);
  return false;
};

/** What each role may do, for the Security tab. */
export const PERMISSIONS = Object.freeze({
  admin: { view: true, test: true, add: true, edit: true, delete: true, manageUsers: true, events: true, code: true, firewall: true },
  editor: { view: true, test: true, add: true, edit: true, delete: false, manageUsers: false, events: true, code: false, firewall: false },
  viewer: { view: true, test: true, add: false, edit: false, delete: false, manageUsers: false, events: false, code: false, firewall: false },
});

/**
 * Fills in role/active for records written before roles existed. Every
 * local account used to be a full administrator, so it stays one; a
 * Microsoft account without a record field is waiting for activation.
 */
export const withAccess = (rec) => {
  if (!rec) return rec;
  const legacyLocal = rec.source !== 'azure';
  return {
    ...rec,
    source: legacyLocal ? 'local' : 'azure',
    role: rec.role === undefined ? (legacyLocal ? 'admin' : null) : isRole(rec.role) ? rec.role : null,
    active: rec.active === undefined ? legacyLocal : rec.active === true,
  };
};

const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const DIGIT = '23456789';
const SYMBOL = '-_.!@#%';
const pick = (set, n) => Array.from({ length: n }, () => set[randomInt(set.length)]).join('');

/** A 16-character one-time password that meets the password policy. */
export const temporaryPassword = () => {
  const chars = (pick(UPPER, 4) + pick(LOWER, 6) + pick(DIGIT, 4) + pick(SYMBOL, 2)).split('');
  // shuffle so the character classes are not in fixed positions
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
};
