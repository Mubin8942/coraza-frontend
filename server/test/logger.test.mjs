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
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';

import { createLogger, localISO } from '../logger.mjs';
import { H, login, startApp } from './helpers.mjs';

describe('the log', () => {
  it('writes the local time and its offset', () => {
    const d = new Date('2026-12-15T07:37:51.123Z');
    const s = localISO(d);
    assert.match(s, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}[+-]\d{2}:\d{2}$/);
    // whatever the zone, it is the same moment
    assert.equal(new Date(s).getTime(), d.getTime());
  });

  it('puts the time first, and writes the same line to standard output and the file', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'log-'));
    try {
      const lines = [];
      const file = join(dir, 'sub', 'console.log');
      const log = createLogger({ file, stdout: { write: (l) => lines.push(l) }, now: () => new Date('2026-12-15T07:37:51.123Z') });
      log({ event: 'login', user: 'admin' });
      log({ event: 'logout', user: 'admin' });
      await log.close();
      assert.equal(lines.length, 2);
      assert.ok(lines[0].startsWith('{"time":"'), lines[0]);
      assert.deepEqual(JSON.parse(lines[0]).event, 'login');
      assert.equal(await readFile(file, 'utf8'), lines.join(''));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('goes on without a file it cannot open', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'log-'));
    const lines = [];
    // a folder cannot be made under a file
    await writeFile(join(dir, 'plain'), '');
    const log = createLogger({ file: join(dir, 'plain', 'sub', 'console.log'), stdout: { write: (l) => lines.push(l) } });
    log({ event: 'x' });
    await log.close();
    await rm(dir, { recursive: true, force: true });
    assert.ok(lines.some((l) => JSON.parse(l).event === 'x'));
    assert.ok(lines.some((l) => /log file not/.test(JSON.parse(l).msg || '')));
  });
});

describe('a line for each API call', () => {
  it('names the method, path, status, time taken and user, and leaves out pages and the health probe', async () => {
    const a = await startApp();
    try {
      const first = await login(a.url, 'admin', 'admin');
      await fetch(`${a.url}/ui/auth/health`);
      await fetch(`${a.url}/ui/`);
      await fetch(`${a.url}/ui/auth/me`, { headers: { ...H, cookie: first.cookie } });
      await new Promise((r) => setTimeout(r, 20));
      const http = a.logs.filter((l) => l.event === 'http');
      assert.deepEqual(
        http.map((l) => [l.method, l.path, l.status]),
        [
          ['POST', '/ui/auth/login', 200],
          ['GET', '/ui/auth/me', 200],
        ]
      );
      assert.equal(http[1].user, 'admin');
      assert.equal(typeof http[1].ms, 'number');
      assert.ok(!http.some((l) => /password/i.test(JSON.stringify(l))));
    } finally {
      await a.close();
    }
  });
});
