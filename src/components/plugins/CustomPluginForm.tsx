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
import { Button, SegmentedControl, Skeleton, TextInput } from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { Editor } from '@monaco-editor/react';
import { useNavigate } from '@tanstack/react-router';
import { isAxiosError } from 'axios';
import { type FormEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { RouteLinkBtn } from '@/components/Btn';
import { API_PLUGIN_CONFIGS, SKIP_INTERCEPTOR_HEADER } from '@/config/constant';
import { queryClient } from '@/config/global';
import { req } from '@/config/req';
import { setupMonacoEditor } from '@/utils/monaco';

import {
  type CustomPlugin,
  customPluginsQueryKey,
  DEFAULT_CODE,
  type Phase,
  PHASES,
  toPluginConfig,
  validateCustomPlugin,
} from './customPlugin';
import classes from './PluginManagement.module.css';

setupMonacoEditor();

type Props = { mode: 'add' | 'edit'; initial?: CustomPlugin };

export const CustomPluginForm = ({ mode, initial }: Props) => {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [id, setId] = useState(initial?.id ?? '');
  const [desc, setDesc] = useState(initial?.desc ?? '');
  const [phase, setPhase] = useState<Phase>(initial?.phase ?? 'access');
  const [code, setCode] = useState(initial?.code ?? DEFAULT_CODE);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    const problem = validateCustomPlugin({ id: id.trim(), code });
    if (problem) return setError(t(problem));
    setBusy(true);
    setError(null);
    const name = id.trim();
    const quiet = { headers: { [SKIP_INTERCEPTOR_HEADER]: ['400', '404'] } };
    try {
      if (mode === 'add') {
        // PUT would silently replace an existing plugin config of that name
        const exists = await req
          .get(`${API_PLUGIN_CONFIGS}/${name}`, quiet)
          .then(() => true)
          .catch((err) => (isAxiosError(err) && err.response?.status === 404 ? false : Promise.reject(err)));
        if (exists) {
          setError(t('customPlugins.errors.exists'));
          return;
        }
      }
      await req.put(`${API_PLUGIN_CONFIGS}/${name}`, toPluginConfig({ id: name, name, desc: desc.trim(), phase, code }), quiet);
      await queryClient.invalidateQueries({ queryKey: customPluginsQueryKey });
      await queryClient.invalidateQueries({ queryKey: ['overview'] });
      await queryClient.invalidateQueries({ queryKey: ['custom-plugin'] });
      notifications.show({ message: t('customPlugins.saved'), color: 'green' });
      navigate({ to: '/custom_plugins' as never });
    } catch (err) {
      // APISIX compiles the Lua on save and explains what is wrong
      const msg = isAxiosError(err) ? (err.response?.data as { error_msg?: string })?.error_msg || err.message : String(err);
      setError(`${t('customPlugins.errors.save')}\n${msg}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className={classes.formGrid} onSubmit={submit} noValidate>
      <section className={classes.card}>
        <h2 className={classes.cardHead}>{t('customPlugins.form.plugin')}</h2>
        <TextInput
          label={t('customPlugins.form.name')}
          description={t('customPlugins.form.nameHint')}
          placeholder={t('customPlugins.form.namePlaceholder')}
          value={id}
          onChange={(e) => setId(e.currentTarget.value)}
          disabled={mode === 'edit'}
          maxLength={64}
          mt="md"
          required
        />
        <TextInput
          label={t('customPlugins.form.desc')}
          placeholder={t('customPlugins.form.descPlaceholder')}
          value={desc}
          onChange={(e) => setDesc(e.currentTarget.value)}
          maxLength={256}
          mt="md"
        />
        <span className={classes.fieldLabel}>{t('customPlugins.form.runsAt')}</span>
        <SegmentedControl
          fullWidth
          value={phase}
          onChange={(v) => setPhase(v as Phase)}
          data={PHASES.map((p) => ({ value: p, label: p }))}
          color="dark"
          styles={{ label: { fontFamily: 'var(--c-mono)', fontSize: 12 } }}
          aria-label={t('customPlugins.form.runsAt')}
        />
        <span className={classes.fieldLabel}>{t('customPlugins.form.code')}</span>
        <div className={classes.editor}>
          <Editor
            height={380}
            language="lua"
            theme="vs-dark"
            value={code}
            onChange={(v) => {
              setCode(v ?? '');
              setError(null);
            }}
            loading={<Skeleton height={380} />}
            options={{
              minimap: { enabled: false },
              fontFamily: "'JetBrains Mono', monospace",
              fontSize: 13,
              tabSize: 2,
              scrollBeyondLastLine: false,
              automaticLayout: true,
            }}
          />
        </div>
        {error && (
          <div className={classes.error} role="alert">
            {error}
          </div>
        )}
        <div className={classes.foot}>
          <Button type="submit" variant="gradient" loading={busy}>
            {t('customPlugins.form.save')}
          </Button>
          <RouteLinkBtn variant="outline" color="dark" to={'/custom_plugins' as never}>
            {t('customPlugins.form.cancel')}
          </RouteLinkBtn>
        </div>
      </section>
      <aside className={`${classes.card} ${classes.side}`}>
        <h2 className={classes.cardHead}>{t('customPlugins.form.howTitle')}</h2>
        <p style={{ marginTop: 12 }}>{t('customPlugins.form.how')}</p>
        <ul>
          <li>{t('customPlugins.form.how1')}</li>
          <li>{t('customPlugins.form.how2')}</li>
          <li>{t('customPlugins.form.how3')}</li>
          <li>{t('customPlugins.form.how4')}</li>
        </ul>
        <div className={classes.warn}>
          <b>{t('customPlugins.form.warnTitle')}</b> {t('customPlugins.form.warnBody')}
        </div>
      </aside>
    </form>
  );
};
