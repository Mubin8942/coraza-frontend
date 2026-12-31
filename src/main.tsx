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
import '@fontsource-variable/inter/index.css';
import '@fontsource/jetbrains-mono/400.css';
import '@fontsource/jetbrains-mono/500.css';
import '@fontsource/jetbrains-mono/600.css';
import '@mantine/core/styles.css';
import '@mantine/notifications/styles.css';
import './styles/global.css';

import { MantineProvider } from '@mantine/core';
import { ModalsProvider } from '@mantine/modals';
import { Notifications } from '@mantine/notifications';
import { QueryClientProvider } from '@tanstack/react-query';
import { RouterProvider } from '@tanstack/react-router';
import { ConfigProvider as AntdCspProvider } from 'antd';
import { StrictMode } from 'react';
import ReactDOM from 'react-dom/client';

import { queryClient, router } from './config/global';
import { initAuth } from './config/initAuth';
import { theme } from './config/theme';

// Find out how this console signs in before routes start loading data
void initAuth();

// CSP nonce: the server stamps a per-request value into the index.html meta tag
// and the matching Content-Security-Policy header. We hand it to the runtime
// style injectors (Mantine, antd cssinjs) so their <style> elements carry the
// nonce and are allowed without style-src 'unsafe-inline'. Empty in dev (vite
// serves the raw placeholder), where there is no strict CSP.
const nonceEl = document.querySelector<HTMLMetaElement>('meta[property="csp-nonce"]');
const rawNonce = nonceEl?.nonce || nonceEl?.getAttribute('nonce') || '';
// '' in dev (vite serves the raw placeholder; no strict CSP): the injectors then
// stamp no nonce, which is correct there. In production the server substitutes a
// real per-request value.
const cspNonce = rawNonce && rawNonce !== '__CSP_NONCE__' ? rawNonce : '';

// Stamp the nonce on every <style> element at creation time. Mantine and antd
// take a nonce through their own props, but Monaco (the policy editor) injects
// <style> for its theme/decorations and has no nonce option; stamping at
// createElement -- before the element is appended -- lets those validate against
// style-src 'nonce-...'. No-op in dev (empty nonce).
if (cspNonce) {
  const nativeCreateElement = document.createElement;
  document.createElement = function createElementWithNonce(
    this: Document,
    ...args: Parameters<typeof nativeCreateElement>
  ) {
    const el = nativeCreateElement.apply(this, args);
    if (typeof args[0] === 'string' && args[0].toLowerCase() === 'style') {
      (el as HTMLElement).setAttribute('nonce', cspNonce);
    }
    return el;
  } as typeof document.createElement;
}

// Render the app
const rootElement = document.getElementById('root')!;
if (!rootElement.innerHTML) {
  const root = ReactDOM.createRoot(rootElement);
  root.render(
    <StrictMode>
      <AntdCspProvider csp={{ nonce: cspNonce }}>
        <MantineProvider theme={theme} getStyleNonce={() => cspNonce}>
          <Notifications position="top-right" autoClose={5000} limit={5} />
          <QueryClientProvider client={queryClient}>
            <ModalsProvider>
              <RouterProvider router={router} />
            </ModalsProvider>
          </QueryClientProvider>
        </MantineProvider>
      </AntdCspProvider>
    </StrictMode>
  );
}
