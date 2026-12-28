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
// Takes the AI Shield pages' screenshots for the user manual
// (coraza-backend docs/appsec/manual/figures), from a console running against
// a development stack that coraza-backend's scripts/appsec-demo-traffic.sh
// has sent traffic to.
//
//   node scripts/ai-shield-screenshots.mjs http://127.0.0.1:18080 OUT_DIR
//
// It signs in as the first administrator a console with no accounts creates
// (admin, password admin), and sets the new password the console asks for. It
// saves nothing: the exception form is filled in, not submitted. CHROME_EXE
// names a browser to use when Playwright's own is not installed.
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';

import { chromium } from '@playwright/test';

const [base, out] = process.argv.slice(2);
if (!base || !out) {
  console.error('usage: node scripts/ai-shield-screenshots.mjs CONSOLE_URL OUT_DIR');
  process.exit(2);
}

const browser = await chromium.launch({ executablePath: process.env.CHROME_EXE || undefined });
const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1.25, locale: 'en-US', colorScheme: 'light' });
const page = await context.newPage();
const auth = (path, data) => page.request.post(`${base}/ui/auth${path}`, { data, headers: { 'x-console-request': '1', origin: base } });

let r = await auth('/login', { username: 'admin', password: 'admin' });
if (!r.ok()) throw new Error(`sign-in: HTTP ${r.status()} ${await r.text()}`);
if ((await r.json()).user?.mustChangePassword) {
  r = await auth('/change-password', { currentPassword: 'admin', newPassword: `Shots-${randomBytes(6).toString('hex')}-9Q` });
  if (!r.ok()) throw new Error(`password change: HTTP ${r.status()} ${await r.text()}`);
}

const settle = async () => {
  await page.waitForLoadState('networkidle');
  // charts draw after their data arrives
  await page.waitForTimeout(1500);
};
const shot = async (name, target = page, options = {}) => {
  await target.screenshot({ path: join(out, `${name}.png`), ...options });
  console.log(`wrote ${name}.png`);
};

await page.goto(`${base}/ui/ai-shield/`);
await page.getByText('Inspected', { exact: true }).first().waitFor();
await settle();
await shot('overview', page, { fullPage: true });

await page.goto(`${base}/ui/ai-shield/events/`);
// a row AI Shield blocked: its decision, the second column, says so
const blocked = page.locator('tbody tr').filter({ has: page.locator('td:nth-child(2)', { hasText: /^Blocked$/ }) }).first();
await blocked.waitFor();
await settle();
await shot('events');

await blocked.click();
const drawer = page.locator('.mantine-Drawer-content');
await page.getByRole('dialog', { name: 'AI Shield finding' }).waitFor();
await settle();
// the window, drawer open: the drawer alone is too tall for a printed page
await shot('event');

const form = drawer.locator('section', { hasText: 'Make an exception' });
await form.scrollIntoViewIfNeeded();
await form.getByLabel('Reason').fill('CHG-1234: the search box takes free text');
await form.getByText(/applied to \d+ of the \d+ findings/).waitFor();
await shot('suppress', form);
await page.keyboard.press('Escape');

await page.goto(`${base}/ui/ai-shield/tuning/`);
await page.getByText('Exceptions', { exact: true }).first().waitFor();
await settle();
await shot('tuning', page, { fullPage: true });

await page.goto(`${base}/ui/admin/ai-shield-engine`);
await page.getByText('Ready', { exact: true }).first().waitFor();
await settle();
await shot('engine', page, { fullPage: true });

await browser.close();
