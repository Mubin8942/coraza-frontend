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
// The console's log: one JSON object per line, its time first, in the local
// time zone with the offset written out (TZ, e.g. Asia/Dhaka gives +06:00).
// Every line goes to standard output, for `kubectl logs`, and the same line
// to LOG_FILE when one is set.
import { createWriteStream, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

const pad = (n, w = 2) => String(n).padStart(w, '0');

/** 2026-12-15T13:37:51.123+06:00: the local time and its offset from UTC. */
export const localISO = (d = new Date()) => {
  const off = -d.getTimezoneOffset();
  const sign = off >= 0 ? '+' : '-';
  const abs = Math.abs(off);
  return (
    `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}` +
    `T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}` +
    `${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`
  );
};

/**
 * opts: { file, stdout, now } — file: path of the log file (optional);
 * stdout and now are for tests.
 */
export const createLogger = ({ file, stdout = process.stdout, now = () => new Date() } = {}) => {
  let out = null;
  if (file) {
    try {
      mkdirSync(dirname(file), { recursive: true });
      out = createWriteStream(file, { flags: 'a', mode: 0o640 });
      out.on('error', (e) => {
        // a log file that cannot be written must not take the console down
        stdout.write(`${JSON.stringify({ time: localISO(now()), event: 'warning', msg: 'log file not written', file, error: e.message })}\n`);
      });
    } catch (e) {
      stdout.write(`${JSON.stringify({ time: localISO(now()), event: 'warning', msg: 'log file not opened', file, error: e.message })}\n`);
    }
  }
  const log = (e) => {
    const line = `${JSON.stringify({ time: localISO(now()), ...e })}\n`;
    stdout.write(line);
    if (out && !out.destroyed) out.write(line);
  };
  // waits for the file to be closed, whether it was written or failed
  log.close = () =>
    new Promise((resolve) => {
      if (!out || out.closed) return resolve();
      out.once('close', resolve);
      out.end();
    });
  return log;
};
