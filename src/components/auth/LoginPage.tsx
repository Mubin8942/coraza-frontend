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
import { Menu } from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { useNavigate } from '@tanstack/react-router';
import { clsx } from 'clsx';
import { useAtom } from 'jotai';
import {
  type FormEvent,
  type PointerEvent,
  type ReactNode,
  useEffect,
  useId,
  useRef,
  useState,
} from 'react';
import { useTranslation } from 'react-i18next';

import {
  AuthRequestError,
  AZURE_LOGIN_URL,
  changePassword,
  loginLocal,
  logout,
  safeRedirect,
} from '@/config/auth';
import type { Resources } from '@/config/i18n';
import { LangMap } from '@/config/languages';
import { authAtom } from '@/stores/global';

import classes from './LoginPage.module.css';

const SHA = (import.meta.env.VITE_GIT_SHA || '').slice(0, 7);

// server error code -> translation key
const SIGNIN_ERRORS = {
  invalid_credentials: 'auth.errors.invalid_credentials',
  invalid_request: 'auth.errors.invalid_request',
  store_unavailable: 'auth.errors.store_unavailable',
  network: 'auth.errors.network',
  azure_denied: 'auth.errors.azure_denied',
  azure_forbidden: 'auth.errors.azure_forbidden',
  azure_state: 'auth.errors.azure_state',
  azure_failed: 'auth.errors.azure_failed',
  azure_unavailable: 'auth.errors.azure_unavailable',
  unknown: 'auth.errors.unknown',
} as const;
const CHANGE_ERRORS = {
  mismatch: 'auth.change.errors.mismatch',
  wrong_current_password: 'auth.change.errors.wrong_current_password',
  too_short: 'auth.change.errors.too_short',
  too_long: 'auth.change.errors.too_long',
  too_simple: 'auth.change.errors.too_simple',
  contains_username: 'auth.change.errors.contains_username',
  same_as_current: 'auth.change.errors.same_as_current',
} as const;

type Feedback =
  | { kind: 'signin'; code: keyof typeof SIGNIN_ERRORS }
  | { kind: 'change'; code: keyof typeof CHANGE_ERRORS }
  | { kind: 'locked'; minutes: number }
  | null;

const toFeedback = (e: unknown, kind: 'signin' | 'change'): Feedback => {
  if (!(e instanceof AuthRequestError)) return { kind: 'signin', code: 'network' };
  if (e.status === 429) {
    return { kind: 'locked', minutes: Math.max(1, Math.ceil((e.retryAfter ?? 60) / 60)) };
  }
  if (kind === 'change' && e.code in CHANGE_ERRORS) {
    return { kind: 'change', code: e.code as keyof typeof CHANGE_ERRORS };
  }
  if (e.status === 503) return { kind: 'signin', code: 'store_unavailable' };
  if (e.code in SIGNIN_ERRORS) return { kind: 'signin', code: e.code as keyof typeof SIGNIN_ERRORS };
  return { kind: 'signin', code: 'unknown' };
};

const FeedbackMessage = ({ value }: { value: Feedback }) => {
  const { t } = useTranslation();
  if (!value) return null;
  let text: string;
  if (value.kind === 'locked') text = t('auth.errors.locked', { minutes: value.minutes });
  else if (value.kind === 'change') text = t(CHANGE_ERRORS[value.code]);
  else text = t(SIGNIN_ERRORS[value.code]);
  return (
    <div className={classes.error} role="alert">
      {text}
    </div>
  );
};

const IconEye = ({ off }: { off: boolean }) => (
  <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden>
    <path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z" />
    <circle cx="12" cy="12" r="3" />
    {off && <path d="M3 3l18 18" />}
  </svg>
);

type PasswordFieldProps = {
  label: string;
  value: string;
  onChange: (v: string) => void;
  autoComplete: string;
  autoFocus?: boolean;
  placeholder?: string;
};
const PasswordField = (props: PasswordFieldProps) => {
  const { t } = useTranslation();
  const id = useId();
  const [shown, setShown] = useState(false);
  return (
    <div className={classes.field}>
      <label htmlFor={id}>{props.label}</label>
      <input
        id={id}
        type={shown ? 'text' : 'password'}
        value={props.value}
        onChange={(e) => props.onChange(e.currentTarget.value)}
        autoComplete={props.autoComplete}
        autoFocus={props.autoFocus}
        placeholder={props.placeholder}
        maxLength={128}
        required
        spellCheck={false}
      />
      <span className={classes.line} />
      <button
        type="button"
        className={classes.eye}
        onClick={() => setShown((s) => !s)}
        aria-label={shown ? t('auth.hidePassword') : t('auth.showPassword')}
        aria-pressed={shown}
      >
        <IconEye off={shown} />
      </button>
    </div>
  );
};

const BrandPanel = () => {
  const { t } = useTranslation();
  const markRef = useRef<SVGSVGElement>(null);
  const onMove = (e: PointerEvent<HTMLElement>) => {
    const el = markRef.current;
    if (!el || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    const r = e.currentTarget.getBoundingClientRect();
    const x = (e.clientX - r.left) / r.width - 0.5;
    const y = (e.clientY - r.top) / r.height - 0.5;
    el.style.transform = `perspective(900px) rotateY(${x * 14}deg) rotateX(${-y * 14}deg) translate(${x * 14}px, ${y * 14}px)`;
  };
  const onLeave = () => {
    if (markRef.current) markRef.current.style.transform = '';
  };
  const shards: [number, string, number, number, number][] = [
    [22, '#FBB833', 12, 22, -4],
    [14, '#ED3D7F', 34, 18, -11],
    [18, '#EF5A22', 61, 25, -7],
    [11, '#FBB833', 80, 16, -2],
    [16, '#F6921E', 47, 20, -15],
  ];
  return (
    <section className={classes.brand} onPointerMove={onMove} onPointerLeave={onLeave}>
      {shards.map(([s, c, left, dur, delay]) => (
        <span
          key={left}
          aria-hidden
          className={classes.shard}
          style={{ ['--s' as string]: `${s}px`, ['--c' as string]: c, left: `${left}%`, animationDuration: `${dur}s`, animationDelay: `${delay}s` }}
        />
      ))}
      <div className={classes.eyebrow}>{t('auth.brandEyebrow')}</div>
      <div className={classes.stage}>
        <svg ref={markRef} className={classes.mark} viewBox="823 6 450 643" role="img" aria-label={t('auth.robiLogo')}>
          <g>
            <path d="M833 16L1048 140L833 265Z" fill="#FBB833" />
            <path d="M833 265L1048 140V389Z" fill="#F6921E" />
            <path d="M1048 140L1263 265L1048 389Z" fill="#EF5A22" />
            <path d="M1048 389L1263 265V514Z" fill="#7B1B66" />
            <path d="M833 514L1048 389V639Z" fill="#ED3D7F" />
            <path d="M1048 389L1263 514L1048 639Z" fill="#C30D42" />
          </g>
        </svg>
      </div>
      <div className={classes.flow} aria-hidden>
        <div className={classes.track} />
        <span className={classes.pkt} style={{ animationDelay: '0s' }} />
        <span className={classes.pkt} style={{ animationDelay: '-1.1s' }} />
        <span className={clsx(classes.pkt, classes.pktBad)} style={{ animationDelay: '-2.1s' }} />
        <span className={classes.pkt} style={{ animationDelay: '-3.2s' }} />
        <div className={classes.shield}>
          <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#FBB833" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6l7-3z" />
            <path d="M9 12l2 2 4-4" />
          </svg>
        </div>
      </div>
      <div className={classes.copy}>
        <h2>
          {t('auth.headline1')}
          <br />
          <span>{t('auth.headline2')}</span>
        </h2>
        <p>{t('auth.brandLede')}</p>
      </div>
    </section>
  );
};

const LoginLanguage = () => {
  const { i18n } = useTranslation();
  const current = (i18n.resolvedLanguage ?? i18n.language) as keyof Resources;
  return (
    <Menu shadow="md" width={160} position="top-end">
      <Menu.Target>
        <button type="button" className={classes.lang}>
          {LangMap[current] ?? current}
          <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.6" aria-hidden>
            <path d="M6 9l6 6 6-6" />
          </svg>
        </button>
      </Menu.Target>
      <Menu.Dropdown>
        {Object.keys(LangMap).map((lang) => (
          <Menu.Item key={lang} disabled={lang === current} onClick={() => i18n.changeLanguage(lang)}>
            {LangMap[lang as keyof Resources]}
          </Menu.Item>
        ))}
      </Menu.Dropdown>
    </Menu>
  );
};

const Shell = ({ children }: { children: ReactNode }) => {
  const { t } = useTranslation();
  return (
    <div className={classes.page}>
      <BrandPanel />
      <main className={classes.side}>
        <div className={classes.body}>{children}</div>
        <footer className={classes.foot}>
          <span className={classes.authOnly}>
            <svg width="13" height="15" viewBox="0 0 13 15" aria-hidden>
              <path d="M0 0L13 7.5L0 15Z" fill="#C30D42" />
            </svg>
            {t('auth.authorizedOnly')}
          </span>
          <span className={classes.meta}>
            <LoginLanguage />
            {SHA && (
              <span className={classes.sha} title={t('auth.buildLabel')}>
                {SHA}
              </span>
            )}
          </span>
        </footer>
      </main>
    </div>
  );
};

const MicrosoftButton = () => {
  const { t } = useTranslation();
  return (
    <a className={classes.ms} href={AZURE_LOGIN_URL}>
      <span className={classes.sq} aria-hidden>
        <i style={{ background: '#F25022' }} />
        <i style={{ background: '#7FBA00' }} />
        <i style={{ background: '#00A4EF' }} />
        <i style={{ background: '#FFB900' }} />
      </span>
      <span>{t('auth.continueMicrosoft')}</span>
      <span className={classes.go} aria-hidden>
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
          <path d="M5 12h14M13 6l6 6-6 6" />
        </svg>
      </span>
    </a>
  );
};

type SignInProps = { local: boolean; azure: boolean; redirect: string; initialError?: string };
const SignInView = ({ local, azure, redirect, initialError }: SignInProps) => {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [auth, setAuth] = useAtom(authAtom);
  const [open, setOpen] = useState(!azure);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<Feedback>(
    initialError && initialError in SIGNIN_ERRORS
      ? { kind: 'signin', code: initialError as keyof typeof SIGNIN_ERRORS }
      : null
  );
  const formId = useId();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    if (!username.trim() || !password) {
      setFeedback({ kind: 'signin', code: 'invalid_request' });
      return;
    }
    setBusy(true);
    setFeedback(null);
    try {
      const user = await loginLocal(username.trim(), password);
      setPassword('');
      if (auth.status === 'anonymous' || auth.status === 'authenticated') {
        setAuth({ status: 'authenticated', config: auth.config, user });
      }
      if (!user.mustChangePassword) navigate({ href: redirect, replace: true });
    } catch (err) {
      setFeedback(toFeedback(err, 'signin'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className={classes.label}>{t('auth.console')}</div>
      <h1 className={classes.title}>
        {t('auth.signIn')}
        <span className={classes.dot}>.</span>
      </h1>
      <p className={classes.lede}>{azure ? t('auth.lede') : t('auth.ledeLocalOnly')}</p>
      {azure && <MicrosoftButton />}
      {local && (
        <>
          {azure && (
            <button
              type="button"
              className={clsx(classes.alt, open && classes.altOpen)}
              aria-expanded={open}
              aria-controls={formId}
              onClick={() => setOpen((o) => !o)}
            >
              {t('auth.useLocal')}
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" aria-hidden>
                <path d="M6 9l6 6 6-6" />
              </svg>
            </button>
          )}
          <div className={clsx(classes.local, open && classes.localOpen)} id={formId}>
            <div inert={!open}>
              <form className={classes.form} onSubmit={submit} noValidate>
                <div className={classes.field}>
                  <label htmlFor={`${formId}-u`}>{t('auth.username')}</label>
                  <input
                    id={`${formId}-u`}
                    value={username}
                    onChange={(e) => setUsername(e.currentTarget.value)}
                    autoComplete="username"
                    autoCapitalize="none"
                    spellCheck={false}
                    maxLength={64}
                    placeholder={t('auth.usernamePlaceholder')}
                    autoFocus={!azure}
                  />
                  <span className={classes.line} />
                </div>
                <PasswordField label={t('auth.password')} value={password} onChange={setPassword} autoComplete="current-password" />
                <button type="submit" className={clsx(classes.submit, !azure && classes.submitPrimary)} disabled={busy}>
                  {busy ? t('auth.signingIn') : t('auth.submit')}
                </button>
              </form>
            </div>
          </div>
        </>
      )}
      <FeedbackMessage value={feedback} />
    </>
  );
};

const ChangePasswordView = ({ forced, name, redirect }: { forced: boolean; name: string; redirect: string }) => {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [auth, setAuth] = useAtom(authAtom);
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<Feedback>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    if (next !== confirm) {
      setFeedback({ kind: 'change', code: 'mismatch' });
      return;
    }
    setBusy(true);
    setFeedback(null);
    try {
      const user = await changePassword(current, next);
      if (auth.status === 'authenticated') setAuth({ ...auth, user });
      notifications.show({ message: t('auth.change.done'), color: 'green' });
      navigate({ href: redirect, replace: true });
    } catch (err) {
      setFeedback(toFeedback(err, 'change'));
    } finally {
      setBusy(false);
    }
  };
  const signOut = async () => {
    await logout().catch(() => undefined);
    if (auth.status === 'authenticated') setAuth({ status: 'anonymous', config: auth.config });
  };

  return (
    <>
      <div className={classes.label}>{t('auth.console')}</div>
      <h1 className={clsx(classes.title, classes.titleSmall)}>
        {t('auth.change.title')}
        <span className={classes.dot}>.</span>
      </h1>
      <p className={classes.lede}>{forced ? t('auth.change.forcedLede') : t('auth.change.lede', { name })}</p>
      <form className={classes.form} onSubmit={submit} noValidate>
        {/* lets password managers attach the new password to the right account */}
        <input type="text" name="username" autoComplete="username" value={name} readOnly hidden />
        <PasswordField label={t('auth.change.current')} value={current} onChange={setCurrent} autoComplete="current-password" autoFocus />
        <PasswordField label={t('auth.change.new')} value={next} onChange={setNext} autoComplete="new-password" />
        <PasswordField label={t('auth.change.confirm')} value={confirm} onChange={setConfirm} autoComplete="new-password" />
        <div className={classes.rulesTitle}>{t('auth.change.rulesTitle')}</div>
        <ul className={classes.rules}>
          <li>{t('auth.change.rules.length')}</li>
          <li>{t('auth.change.rules.mix')}</li>
          <li>{t('auth.change.rules.username')}</li>
        </ul>
        <button type="submit" className={clsx(classes.submit, classes.submitPrimary)} disabled={busy}>
          {busy ? t('auth.change.saving') : t('auth.change.submit')}
        </button>
      </form>
      <FeedbackMessage value={feedback} />
      {forced ? (
        <button type="button" className={classes.linkBtn} onClick={signOut}>
          {t('auth.change.signOut')}
        </button>
      ) : (
        <button type="button" className={classes.linkBtn} onClick={() => navigate({ href: redirect })}>
          {t('auth.change.cancel')}
        </button>
      )}
    </>
  );
};

export type LoginSearch = { redirect?: string; error?: string; step?: 'change' };

export const LoginPage = ({ search }: { search: LoginSearch }) => {
  const navigate = useNavigate();
  const [auth] = useAtom(authAtom);
  const redirect = safeRedirect(search.redirect);
  const wantsChange = auth.status === 'authenticated' && auth.user.source === 'local' && (auth.user.mustChangePassword || search.step === 'change');

  useEffect(() => {
    if (auth.status === 'legacy') navigate({ to: '/', replace: true });
    if (auth.status === 'authenticated' && !wantsChange) navigate({ href: redirect, replace: true });
  }, [auth, wantsChange, redirect, navigate]);

  if (auth.status === 'authenticated' && wantsChange) {
    return (
      <Shell>
        <ChangePasswordView forced={auth.user.mustChangePassword} name={auth.user.name} redirect={redirect} />
      </Shell>
    );
  }
  if (auth.status !== 'anonymous') return null;
  return (
    <Shell>
      <SignInView local={auth.config.local} azure={auth.config.azure} redirect={redirect} initialError={search.error} />
    </Shell>
  );
};
