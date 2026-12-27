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
// Turns a set of events into a downloadable report. It only formats what the
// caller already fetched and is allowed to see, so it serves on both an Edge
// and a Central console, whichever endpoint the events came from. An Edge page
// sends its own events; a Central page sends the events it merged from every
// cluster. Nothing here reads the event store.
import { buildReport, CONTENT_TYPE } from './report.mjs';

export class ReportError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

const KINDS = ['firewall', 'ai'];
const FORMATS = Object.keys(CONTENT_TYPE);
// A report holds at most this many events; the pages ask for no more.
const MAX_EVENTS = 2000;
const MAX_SUBTITLE = 300;

/** A set of roles that may export. Viewers see the events but not a file of them. */
const CAN_EXPORT = new Set(['admin', 'editor']);

export const createReports = () => {
  const handle = async ({ method, sub, s, readJson }) => {
    if (!s || !s.role || !CAN_EXPORT.has(s.role)) throw new ReportError(403, 'forbidden');
    const path = String(sub || '').replace(/^\/+/, '');
    if (method !== 'POST' || path !== 'events') throw new ReportError(404, 'not_found');

    const b = await readJson(8 * 1024 * 1024); // room for MAX_EVENTS events
    const kind = b?.kind;
    const format = b?.format;
    if (!KINDS.includes(kind)) throw new ReportError(400, 'kind');
    if (!FORMATS.includes(format)) throw new ReportError(400, 'format');
    if (!Array.isArray(b.events)) throw new ReportError(400, 'events');
    if (b.events.length > MAX_EVENTS) throw new ReportError(413, 'too_many');
    const subtitle = typeof b.subtitle === 'string' ? b.subtitle.slice(0, MAX_SUBTITLE) : '';

    const { data, filename, contentType } = buildReport(kind, format, b.events, subtitle);
    // app.mjs sees _download and sends the bytes instead of JSON.
    return { _download: { data, filename, contentType } };
  };
  return { handle };
};
