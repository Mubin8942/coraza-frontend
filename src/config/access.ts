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
// What the signed-in user may do. Mirrors server/roles.mjs: the console
// server enforces it on every request; the dashboard uses it to hide what
// a role cannot use.
import type { Permission, Role } from '@/config/auth';
import type { AuthState } from '@/stores/global';

export const ROLE_PERMISSIONS: Record<Role, Record<Permission, boolean>> = {
  admin: { view: true, test: true, add: true, edit: true, delete: true, manageUsers: true, events: true, code: true, firewall: true },
  editor: { view: true, test: true, add: true, edit: true, delete: false, manageUsers: false, events: true, code: false, firewall: false },
  viewer: { view: true, test: true, add: false, edit: false, delete: false, manageUsers: false, events: false, code: false, firewall: false },
};

const NONE: Record<Permission, boolean> = {
  view: false, test: false, add: false, edit: false, delete: false, manageUsers: false,
  events: false, code: false, firewall: false,
};

export type Access = Record<Permission, boolean> & {
  role: Role | null;
  /** why the user sees nothing: their account waits for activation, or has no role */
  blocked: 'inactive' | 'noRole' | null;
};

/** clusterRole: the role in the cluster of Central one works in; people and settings stay Central's own. */
export const accessOf = (auth: AuthState, clusterRole?: Role): Access => {
  // without the console server (legacy admin-key mode) the key is all there is
  if (auth.status === 'legacy') return { ...ROLE_PERMISSIONS.admin, role: 'admin', blocked: null };
  if (auth.status !== 'authenticated') return { ...NONE, role: null, blocked: null };
  const { user } = auth;
  if (!user.active) return { ...NONE, role: null, blocked: 'inactive' };
  if (!user.role || !ROLE_PERMISSIONS[user.role]) return { ...NONE, role: null, blocked: 'noRole' };
  const role = clusterRole ?? user.role;
  return { ...ROLE_PERMISSIONS[role], manageUsers: ROLE_PERMISSIONS[user.role].manageUsers, role, blocked: null };
};
