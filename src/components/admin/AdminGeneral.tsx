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
// General: what this console is and who uses it.
import { Link } from '@tanstack/react-router';
import { useAtomValue } from 'jotai';
import { useTranslation } from 'react-i18next';

import { authAtom } from '@/stores/global';

import classes from './Admin.module.css';
import { useConsoleSettings } from './useConsoleUsers';

type Store = 'etcd' | 'file' | 'memory';
const STORES: Store[] = ['etcd', 'file', 'memory'];

export const AdminGeneral = () => {
  const { t } = useTranslation();
  const auth = useAtomValue(authAtom);
  const { data, error } = useConsoleSettings();
  if (error) return <p className={classes.empty}>{t('admin.users.errors.load')}</p>;
  if (!data) return null;
  const g = data.general;
  type Tile = 'total' | 'admin' | 'editor' | 'viewer' | 'pending' | 'noRole';
  const tiles: { key: Tile; value: number; tone?: string }[] = [
    { key: 'total', value: g.users.total },
    { key: 'admin', value: g.users.admin, tone: 'crimson' },
    { key: 'editor', value: g.users.editor },
    { key: 'viewer', value: g.users.viewer },
    { key: 'pending', value: g.users.pending, tone: g.users.pending ? 'sun' : undefined },
    { key: 'noRole', value: g.users.noRole, tone: g.users.noRole ? 'sun' : undefined },
  ];
  const methods = [g.signIn.azure && t('admin.general.microsoft'), g.signIn.local && t('admin.general.local')].filter(Boolean);
  return (
    <div className={classes.stack}>
      <section className={classes.tiles} aria-label={t('admin.general.usersTitle')}>
        {tiles.map((x) => (
          <div key={x.key} className={classes.tile} data-tone={x.tone}>
            <span className={classes.tileValue}>{x.value}</span>
            <span className={classes.tileLabel}>{t(`admin.general.tiles.${x.key}`)}</span>
          </div>
        ))}
      </section>
      {(g.users.pending > 0 || g.users.noRole > 0) && (
        <p className={classes.pendingNote}>
          {[
            g.users.pending > 0 && t('admin.general.attentionPending', { count: g.users.pending }),
            g.users.noRole > 0 && t('admin.general.attentionNoRole', { count: g.users.noRole }),
          ]
            .filter(Boolean)
            .join(' ')}{' '}
          <Link to="/admin/user-management" className={classes.linkBtn}>
            {t('admin.general.openUsers')}
          </Link>
        </p>
      )}
      <section className={classes.card}>
        <h2 className={classes.cardHead}>{t('admin.general.consoleTitle')}</h2>
        <dl className={classes.facts}>
          <dt>{t('admin.general.version')}</dt>
          <dd>{g.version || '–'}</dd>
          <dt>{t('admin.general.signIn')}</dt>
          <dd>{methods.join(' · ') || '–'}</dd>
          <dt>{t('admin.general.store')}</dt>
          <dd>{t(`admin.general.stores.${STORES.includes(g.userStore as Store) ? (g.userStore as Store) : 'other'}`)}</dd>
          <dt>{t('admin.general.you')}</dt>
          <dd>{auth.status === 'authenticated' ? auth.user.name : '–'}</dd>
        </dl>
      </section>
    </div>
  );
};
