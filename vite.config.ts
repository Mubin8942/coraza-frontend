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
/// <reference types="vitest/config" />
import { execSync } from 'node:child_process';
import { readdirSync } from 'node:fs';

import { TanStackRouterVite } from '@tanstack/router-plugin/vite';
import react from '@vitejs/plugin-react-swc';
import postcssPresetMantine from 'postcss-preset-mantine';
import postcssSimpleVars from 'postcss-simple-vars';
import UnpluginIcons from 'unplugin-icons/vite';
import { defineConfig } from 'vite';
import tsconfigPaths from 'vite-tsconfig-paths';

import { API_PREFIX, BASE_PATH } from './src/config/constant';
import i18nProgress from './vite-plugin-i18n-progress';

// Commit SHA shown in the Settings modal. Docker/CI builds pass it in via
// VITE_GIT_SHA (the build image has no git binary and no .git dir); local
// builds fall back to asking git, and never fail if git is unavailable.
if (!process.env.VITE_GIT_SHA) {
  try {
    process.env.VITE_GIT_SHA = execSync('git rev-parse HEAD', {
      stdio: ['ignore', 'pipe', 'ignore'],
    })
      .toString()
      .trim();
  } catch {
    process.env.VITE_GIT_SHA = 'unknown';
  }
}

const inDevContainer = process.env.REMOTE_CONTAINERS === 'true';

if (inDevContainer) {
  // eslint-disable-next-line no-console
  console.info('Running in dev container');
}

// https://vite.dev/config/
export default defineConfig({
  base: BASE_PATH,
  test: {
    // unit tests live under src/; the Playwright specs in e2e/ must not
    // be collected even when vitest is invoked without the src filter
    include: ['src/**/*.test.{ts,tsx}'],
  },
  server: {
    // as an example, if you want to use the e2e server as the api server,
    proxy: {
      [API_PREFIX]: {
        target: 'http://localhost:9180',
        changeOrigin: true,
      },
    },
    ...(inDevContainer && {
      host: '0.0.0.0',
      port: 5173,
      strictPort: true,
      hmr: {
        protocol: 'ws',
        host: '127.0.0.1',
        port: 5174,
      },
      proxy: {
        [API_PREFIX]: {
          target: 'http://apisix:9180',
          changeOrigin: true,
        },
      },
    }),
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          'react-vendor': ['react', 'react-dom'],
          'monaco-editor-vendor': ['monaco-editor', '@monaco-editor/react'],
          'antd-vendor': [
            'antd',
            '@ant-design/pro-components',
            '@ant-design/v5-patch-for-react-19',
          ],
        },
      },
    },
  },
  plugins: [
    tsconfigPaths(),
    UnpluginIcons({
      autoInstall: true,
      compiler: 'jsx',
      jsx: 'react',
    }),
    TanStackRouterVite({
      target: 'react',
      autoCodeSplitting: true,
      semicolons: false,
    }),
    i18nProgress({
      langs: readdirSync('./src/locales'),
      baseLang: 'en',
      getTranslationDir: (lang) => `./src/locales/${lang}`,
    }),
    react(),
  ],
  css: {
    postcss: {
      plugins: [
        postcssPresetMantine,
        postcssSimpleVars({
          variables: {
            'mantine-breakpoint-xs': '36em',
            'mantine-breakpoint-sm': '48em',
            'mantine-breakpoint-md': '62em',
            'mantine-breakpoint-lg': '75em',
            'mantine-breakpoint-xl': '88em',
          },
        }),
      ],
    },
  },
});
