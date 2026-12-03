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
// Security: what each role may do, and how sign-in is protected. These
// come from the deployment (Helm values / environment), so they are shown
// here, not edited.
import { useTranslation } from 'react-i18next';

import type { Permission, Role } from '@/config/auth';
import IconCheck from '~icons/tabler/check';
import IconX from '~icons/tabler/x';

import classes from './Admin.module.css';
import { useConsoleSettings } from './useConsoleUsers';

const ROLES: Role[] = ['admin', 'editor', 'viewer'];
const PERMS: Permission[] = ['view', 'test', 'add', 'edit', 'delete', 'manageUsers'];

export const AdminSecurity = () => {
  const { t } = useTranslation();
  const { data, error } = useConsoleSettings();
  if (error) return <p className={classes.empty}>{t('admin.users.errors.load')}</p>;
  if (!data) return null;
  const s = data.security;
  const yes = (v: boolean) => (v ? t('admin.security.on') : t('admin.security.off'));
  return (
    <div className={classes.stack}>
      <section className={classes.card}>
        <h2 className={classes.cardHead}>{t('admin.security.rolesTitle')}</h2>
        <p className={classes.cardText}>{t('admin.security.rolesText')}</p>
        <div className={classes.scroll}>
          <table className={`${classes.table} ${classes.matrix}`}>
            <thead>
              <tr>
                <th>{t('admin.security.permission')}</th>
                {ROLES.map((r) => (
                  <th key={r}>
                    <span className={classes.roleChip} data-role={r}>
                      {t(`auth.role.${r}`)}
                    </span>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {PERMS.map((p) => (
                <tr key={p}>
                  <td>
                    <div className={classes.name}>{t(`admin.security.perms.${p}`)}</div>
                    <div className={classes.sub}>{t(`admin.security.permsHint.${p}`)}</div>
                  </td>
                  {ROLES.map((r) => (
                    <td key={r} className={classes.cell} data-allowed={s.permissions[r]?.[p] || undefined}>
                      {s.permissions[r]?.[p] ? (
                        <IconCheck aria-label={t('admin.security.allowed')} />
                      ) : (
                        <IconX aria-label={t('admin.security.denied')} />
                      )}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className={classes.cardFoot}>{t('admin.security.noRoleText')}</p>
      </section>

      <section className={classes.card}>
        <h2 className={classes.cardHead}>{t('admin.security.signInTitle')}</h2>
        <dl className={classes.facts}>
          <dt>{t('admin.security.session')}</dt>
          <dd>{t('admin.security.sessionValue', { hours: s.sessionHours })}</dd>
          <dt>{t('admin.security.cookie')}</dt>
          <dd>{yes(s.cookieSecure)}</dd>
          <dt>{t('admin.security.password')}</dt>
          <dd>{t('admin.security.passwordValue', { min: s.password.minLength, classes: s.password.classes })}</dd>
          <dt>{t('admin.security.lockout')}</dt>
          <dd>{t('admin.security.lockoutValue', { user: s.lockout.perUser, address: s.lockout.perAddress, minutes: s.lockout.minutes })}</dd>
          <dt>{t('admin.security.newMicrosoft')}</dt>
          <dd>{t('admin.security.newMicrosoftValue')}</dd>
          <dt>{t('admin.security.groups')}</dt>
          <dd>{s.azureGroupsRestricted ? t('admin.security.groupsOn') : t('admin.security.groupsOff')}</dd>
        </dl>
      </section>

      <section className={classes.callout} data-tone={s.apiKeyPassthrough ? 'warn' : 'ok'}>
        <h2 className={classes.cardHead}>{t('admin.security.apiKeyTitle')}</h2>
        <p className={classes.cardText}>{t(s.apiKeyPassthrough ? 'admin.security.apiKeyOn' : 'admin.security.apiKeyOff')}</p>
      </section>
      <p className={classes.cardFoot}>{t('admin.security.fromDeployment')}</p>
    </div>
  );
};
