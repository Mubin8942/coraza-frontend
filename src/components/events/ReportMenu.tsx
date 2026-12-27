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
// The Download button on the Events pages: a menu of PDF, Word and Excel, each
// with its own icon and colour. It hands the chosen format up; the page knows
// where its report lives.
import { Button, Menu } from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import IconChevron from '~icons/tabler/chevron-down';
import IconDownload from '~icons/tabler/download';
import IconDocx from '~icons/tabler/file-type-docx';
import IconPdf from '~icons/tabler/file-type-pdf';
import IconXls from '~icons/tabler/file-type-xls';

import { postReport, type ReportFormat, type ReportKind } from './report';

// The file formats, in the order shown, each with the application's own colour.
const FORMATS: { format: ReportFormat; key: string; Icon: typeof IconPdf; color: string }[] = [
  { format: 'pdf', key: 'pdf', Icon: IconPdf, color: '#E24A3B' },
  { format: 'docx', key: 'docx', Icon: IconDocx, color: '#2B579A' },
  { format: 'xlsx', key: 'excel', Icon: IconXls, color: '#1D7044' },
];

/**
 * kind is which report to build; gather fetches the events to put in it (the
 * page's own on Edge, every cluster's on Central) with a one-line subtitle;
 * fileBase is the fallback file name without its extension.
 */
export const ReportMenu = ({ kind, gather, fileBase, disabled }: { kind: ReportKind; gather: () => Promise<{ events: unknown[]; subtitle: string }>; fileBase: string; disabled?: boolean }) => {
  const { t } = useTranslation();
  const [busy, setBusy] = useState<ReportFormat | null>(null);

  const pick = async (format: ReportFormat) => {
    setBusy(format);
    try {
      const { events, subtitle } = await gather();
      if (!events.length) {
        notifications.show({ color: 'yellow', message: t('events.report.empty') });
        return;
      }
      await postReport(kind, format, events, subtitle, `${fileBase}.${format}`);
    } catch {
      notifications.show({ color: 'red', message: t('events.report.failed') });
    } finally {
      setBusy(null);
    }
  };

  return (
    <Menu position="bottom-end" width={208} withinPortal shadow="md">
      <Menu.Target>
        <Button size="compact-sm" variant="default" leftSection={<IconDownload width={16} height={16} />} rightSection={<IconChevron width={14} height={14} />} loading={!!busy} disabled={disabled}>
          {t('events.report.download')}
        </Button>
      </Menu.Target>
      <Menu.Dropdown>
        <Menu.Label>{t('events.report.label')}</Menu.Label>
        {FORMATS.map(({ format, key, Icon, color }) => (
          <Menu.Item key={format} leftSection={<Icon width={20} height={20} style={{ color }} />} onClick={() => pick(format)} disabled={!!busy}>
            {(t as unknown as (k: string) => string)(`events.report.${key}`)}
          </Menu.Item>
        ))}
      </Menu.Dropdown>
    </Menu>
  );
};
