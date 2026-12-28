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
// A download of the events on view, as a PDF, a Word document or a spreadsheet.
// The page gathers the events it is showing (its own on Edge, every cluster's
// on Central) and the server renders the file from them, so one path serves
// both consoles.
import { BASE_PATH } from '@/config/constant';

export type ReportFormat = 'pdf' | 'docx' | 'xlsx';
export type ReportKind = 'firewall' | 'ai';
/** The most events a report holds; matches the server's cap. */
export const REPORT_MAX = 2000;

/** Sends the gathered events to the server and hands the browser the file. */
export const postReport = async (kind: ReportKind, format: ReportFormat, events: unknown[], subtitle: string, fallbackName: string) => {
  const res = await fetch(`${BASE_PATH}/reports/events`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-console-request': '1' },
    credentials: 'same-origin',
    body: JSON.stringify({ kind, format, subtitle, events }),
  });
  if (!res.ok) throw new Error(`report ${res.status}`);
  const blob = await res.blob();
  const disposition = res.headers.get('content-disposition') ?? '';
  const named = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(disposition)?.[1];
  const name = named ? decodeURIComponent(named) : fallbackName;
  const href = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = href;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(href);
};

/** One line under the report's title: the window, any filters, and the count. */
export const reportSubtitle = (rangeLabel: string, count: number, extra?: string[]) =>
  [rangeLabel, ...(extra ?? []), `${count.toLocaleString()} event${count === 1 ? '' : 's'}`, `generated ${new Date().toISOString().slice(0, 10)}`]
    .filter(Boolean)
    .join(' · ');
