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
// One theme for the sign-in page and the dashboard: white surfaces, ink
// text, and crimson (from the Robi mark) as the single accent.
import { createTheme, type MantineColorsTuple } from '@mantine/core';

export const INK = '#17121A';
export const CRIMSON = '#C30D42';
export const FONT =
  "'Inter Variable', Inter, system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif";
export const MONO =
  "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";

const crimson: MantineColorsTuple = [
  '#fdeaf0',
  '#f6d2dc',
  '#eca2b6',
  '#e2708e',
  '#d9466c',
  '#d42c57',
  CRIMSON,
  '#a90a39',
  '#960631',
  '#830028',
];

// Dark theme greys, tinted towards the brand plum (Mantine uses [7] for
// the page, [6] for inputs, [4] for borders, [0] for text)
const dark: MantineColorsTuple = [
  '#c9c1cc',
  '#aba2ae',
  '#8e8592',
  '#5d5560',
  '#3a333d',
  '#2b252e',
  '#1f1a22',
  '#121014',
  '#0f0d11',
  '#0a080b',
];

export const theme = createTheme({
  primaryColor: 'crimson',
  primaryShade: { light: 6, dark: 5 },
  colors: { crimson, dark },
  black: INK,
  fontFamily: FONT,
  fontFamilyMonospace: MONO,
  headings: {
    fontFamily: FONT,
    fontWeight: '700',
    sizes: {
      h1: { fontSize: '2.25rem', lineHeight: '1.1' },
      h2: { fontSize: '1.75rem', lineHeight: '1.15' },
      h3: { fontSize: '1.25rem', lineHeight: '1.25' },
    },
  },
  defaultRadius: 'sm',
  radius: { xs: '4px', sm: '6px', md: '8px', lg: '12px', xl: '16px' },
  // primary actions ("Add …", "Save") are solid ink, like the sign-in page
  defaultGradient: { from: INK, to: INK, deg: 0 },
  cursorType: 'pointer',
  focusRing: 'auto',
  components: {
    Title: { styles: { root: { letterSpacing: '-0.02em', color: 'var(--c-ink)' } } },
    Badge: { defaultProps: { radius: 'xs' } },
    Modal: { defaultProps: { radius: 'md' } },
  },
});

/** antd tables, pagination and inputs, matched to the Mantine theme. */
export const antdTheme = {
  token: {
    colorPrimary: CRIMSON,
    colorLink: CRIMSON,
    colorText: INK,
    fontFamily: FONT,
    borderRadius: 6,
    borderRadiusSM: 4,
    colorBorderSecondary: 'rgba(23, 18, 26, 0.08)',
  },
  components: {
    Table: {
      headerBg: '#FAF8F9',
      headerColor: '#4E4552',
      rowHoverBg: '#FBF6F8',
    },
  },
};

/** antd in the dark theme: same layout, dark surfaces. */
export const antdDarkTheme = {
  token: {
    ...antdTheme.token,
    colorPrimary: '#E64675',
    colorLink: '#E64675',
    colorText: '#F2EEF3',
    colorBgContainer: '#121014',
    colorBgElevated: '#1C171F',
    colorBorder: 'rgba(255, 255, 255, 0.14)',
    colorBorderSecondary: 'rgba(255, 255, 255, 0.08)',
  },
  components: {
    Table: {
      headerBg: '#1C171F',
      headerColor: '#C4BBC7',
      rowHoverBg: '#221B25',
    },
  },
};
