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
// Events reports: a spreadsheet (.xlsx), a Word document (.docx) or a PDF,
// built from the events the Events page is showing. The console server ships
// plain Node with no runtime dependencies (see Dockerfile), so each format is
// written here from its bytes up: xlsx and docx are ZIPs of XML (Office Open
// XML), and the PDF is assembled object by object with the standard Helvetica
// font. Nothing here reaches the network or the file system.
import { deflateRawSync } from 'node:zlib';

const te = new TextEncoder();
const bytes = (s) => (Buffer.isBuffer(s) ? s : Buffer.from(te.encode(s)));

// --- XML ---------------------------------------------------------------------
const xml = (s) =>
  String(s ?? '').replace(/[<>&"']/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&apos;' })[c]);
// Office rejects the control characters XML forbids; drop them.
const clean = (s) => String(s ?? '').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '');

// --- ZIP (store or deflate; one fixed timestamp) -----------------------------
const CRC = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
const crc32 = (buf) => {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};

/** Builds a ZIP archive from [{ name, data }]; data is a string or Buffer. */
export const zip = (files) => {
  const locals = [];
  const central = [];
  let offset = 0;
  for (const f of files) {
    const name = bytes(f.name);
    const raw = bytes(f.data);
    const comp = deflateRawSync(raw);
    const deflated = comp.length < raw.length;
    const body = deflated ? comp : raw;
    const method = deflated ? 8 : 0;
    const crc = crc32(raw);
    const head = Buffer.alloc(30);
    head.writeUInt32LE(0x04034b50, 0);
    head.writeUInt16LE(20, 4); // version needed
    head.writeUInt16LE(0, 6); // flags
    head.writeUInt16LE(method, 8);
    head.writeUInt16LE(0, 10); // time
    head.writeUInt16LE(0x21, 12); // date (1980-01-01)
    head.writeUInt32LE(crc, 14);
    head.writeUInt32LE(body.length, 18);
    head.writeUInt32LE(raw.length, 22);
    head.writeUInt16LE(name.length, 26);
    head.writeUInt16LE(0, 28);
    locals.push(head, name, body);
    const cen = Buffer.alloc(46);
    cen.writeUInt32LE(0x02014b50, 0);
    cen.writeUInt16LE(20, 4);
    cen.writeUInt16LE(20, 6);
    cen.writeUInt16LE(0, 8);
    cen.writeUInt16LE(method, 10);
    cen.writeUInt16LE(0, 12);
    cen.writeUInt16LE(0x21, 14);
    cen.writeUInt32LE(crc, 16);
    cen.writeUInt32LE(body.length, 20);
    cen.writeUInt32LE(raw.length, 24);
    cen.writeUInt16LE(name.length, 28);
    cen.writeUInt32LE(offset, 42);
    central.push(cen, name);
    offset += head.length + name.length + body.length;
  }
  const centralBuf = Buffer.concat(central);
  const localBuf = Buffer.concat(locals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(centralBuf.length, 12);
  end.writeUInt32LE(localBuf.length, 16);
  return Buffer.concat([localBuf, centralBuf, end]);
};

// --- the shape a report takes ------------------------------------------------
// columns: [{ header, width, numeric? }]; rows: string[][] (one value per column,
// in order); reason: string[] (one plain-language line per row, shown under it).

// === XLSX ====================================================================
const colLetter = (n) => {
  let s = '';
  for (n += 1; n > 0; n = Math.floor((n - 1) / 26)) s = String.fromCharCode(65 + ((n - 1) % 26)) + s;
  return s;
};

export const xlsx = (sheetName, columns, rows, reason) => {
  const head = columns.map((c) => c.header).concat(reason ? ['Reason'] : []);
  const grid = rows.map((r, i) => (reason ? r.concat([reason[i] ?? '']) : r));
  const cell = (ref, v, style, numeric) =>
    numeric && v !== '' && v != null && !Number.isNaN(Number(v))
      ? `<c r="${ref}" s="${style}"><v>${Number(v)}</v></c>`
      : `<c r="${ref}" s="${style}" t="inlineStr"><is><t xml:space="preserve">${xml(clean(v))}</t></is></c>`;
  const rowsXml = [
    `<row r="1">${head.map((h, c) => cell(`${colLetter(c)}1`, h, 1)).join('')}</row>`,
    ...grid.map((r, ri) => `<row r="${ri + 2}">${r.map((v, c) => cell(`${colLetter(c)}${ri + 2}`, v, 0, columns[c]?.numeric)).join('')}</row>`),
  ].join('');
  const colsXml = head.map((_, c) => `<col min="${c + 1}" max="${c + 1}" width="${(columns[c]?.width ?? 40) / 6 + 2}" customWidth="1"/>`).join('');
  const sheet = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetPr><pageSetUpPr fitToPage="1"/></sheetPr><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>${colsXml}</cols><sheetData>${rowsXml}</sheetData><pageMargins left="0.3" right="0.3" top="0.5" bottom="0.5" header="0.3" footer="0.3"/><pageSetup orientation="landscape" fitToWidth="1" fitToHeight="0"/></worksheet>`;
  const styles = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="2"><font><sz val="10"/><name val="Calibri"/></font><font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF1F2937"/></patternFill></fill></fills><borders count="1"><border><left/><right/><top/><bottom/></border></borders><cellStyleXfs count="1"><xf/></cellStyleXfs><cellXfs count="2"><xf fontId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf><xf fontId="1" fillId="2" applyFill="1" applyFont="1" applyAlignment="1"><alignment vertical="center"/></xf></cellXfs></styleSheet>`;
  return zip([
    { name: '[Content_Types].xml', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>` },
    { name: '_rels/.rels', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>` },
    { name: 'xl/workbook.xml', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="${xml(sheetName).slice(0, 31)}" sheetId="1" r:id="rId1"/></sheets></workbook>` },
    { name: 'xl/_rels/workbook.xml.rels', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>` },
    { name: 'xl/styles.xml', data: styles },
    { name: 'xl/worksheets/sheet1.xml', data: sheet },
  ]);
};

// === DOCX ====================================================================

export const docx = (title, subtitle, columns, rows, reason) => {
  const head = columns.concat(reason ? [{ header: 'Reason', width: 150 }] : []);
  const totalW = head.reduce((a, c) => a + (c.width ?? 40), 0);
  // Landscape A4 (16838 twips) less 720-twip margins each side.
  const USABLE = 15398;
  const dxa = (w) => Math.max(400, Math.round((w / totalW) * USABLE));
  const grid = head.map((c) => `<w:gridCol w:w="${dxa(c.width)}"/>`).join('');
  const shade = (fill) => `<w:shd w:val="clear" w:fill="${fill}"/>`;
  const cellP = (text, bold, color) =>
    `<w:p><w:pPr><w:spacing w:after="0"/></w:pPr><w:r><w:rPr><w:sz w:val="16"/>${bold ? '<w:b/>' : ''}${color ? `<w:color w:val="${color}"/>` : ''}</w:rPr><w:t xml:space="preserve">${xml(clean(text))}</w:t></w:r></w:p>`;
  const tc = (text, w, opts = {}) =>
    `<w:tc><w:tcPr><w:tcW w:w="${dxa(w)}" w:type="dxa"/>${opts.fill ? shade(opts.fill) : ''}</w:tcPr>${cellP(text, opts.bold, opts.color)}</w:tc>`;
  const headerRow = `<w:tr><w:trPr><w:tblHeader/></w:trPr>${head.map((c) => tc(c.header, c.width, { bold: true, color: 'FFFFFF', fill: '1F2937' })).join('')}</w:tr>`;
  const bodyRows = rows
    .map((r, i) => {
      const cells = columns.map((c, ci) => tc(r[ci] ?? '', c.width));
      if (reason) cells.push(tc(reason[i] ?? '', head[head.length - 1].width));
      return `<w:tr>${cells.join('')}</w:tr>`;
    })
    .join('');
  const table = `<w:tbl><w:tblPr><w:tblW w:w="${USABLE}" w:type="dxa"/><w:tblLayout w:type="fixed"/><w:tblBorders><w:top w:val="single" w:sz="4" w:color="D1D5DB"/><w:left w:val="single" w:sz="4" w:color="D1D5DB"/><w:bottom w:val="single" w:sz="4" w:color="D1D5DB"/><w:right w:val="single" w:sz="4" w:color="D1D5DB"/><w:insideH w:val="single" w:sz="4" w:color="E5E7EB"/><w:insideV w:val="single" w:sz="4" w:color="E5E7EB"/></w:tblBorders></w:tblPr><w:tblGrid>${grid}</w:tblGrid>${headerRow}${bodyRows}</w:tbl>`;
  const heading = `<w:p><w:pPr><w:spacing w:after="40"/></w:pPr><w:r><w:rPr><w:b/><w:sz w:val="32"/></w:rPr><w:t>${xml(title)}</w:t></w:r></w:p>`;
  const sub = `<w:p><w:pPr><w:spacing w:after="160"/></w:pPr><w:r><w:rPr><w:sz w:val="18"/><w:color w:val="6B7280"/></w:rPr><w:t xml:space="preserve">${xml(subtitle)}</w:t></w:r></w:p>`;
  const sect = `<w:sectPr><w:pgSz w:w="16838" w:h="11906" w:orient="landscape"/><w:pgMar w:top="720" w:right="720" w:bottom="720" w:left="720"/></w:sectPr>`;
  const document = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>${heading}${sub}${table}<w:p/>${sect}</w:body></w:document>`;
  return zip([
    { name: '[Content_Types].xml', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>` },
    { name: '_rels/.rels', data: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>` },
    { name: 'word/document.xml', data: document },
  ]);
};

// === PDF =====================================================================
// A landscape A4 table drawn with the standard Helvetica font (no embedding).
const PAGE = { w: 842, h: 595, margin: 36 };
// Helvetica advance widths (per 1000 units) for the characters a report uses;
// enough to lay a table out without overrunning its columns.
const HELV = (() => {
  const w = {};
  const put = (chars, v) => [...chars].forEach((c) => (w[c] = v));
  put(' !I.,:;|il\'', 278);
  put('jtf()[]-/\\', 300);
  put('"', 355);
  put('r', 333);
  put('*', 389);
  put('0123456789$', 556);
  put('abcdeghknopqsuvxyz', 556);
  put('mw', 833);
  put('ABCDEFGHKNOPQRSUVXYZ', 722);
  put('TLZ', 611);
  put('MW', 889);
  put('J', 500);
  put('_', 556);
  put('#%&@+<=>?^`{}~', 584);
  return w;
})();
const widthOf = (s, size) => {
  let x = 0;
  for (const c of String(s)) x += (HELV[c] ?? 556) * size;
  return x / 1000;
};
const truncate = (s, maxPt, size) => {
  s = String(s ?? '');
  if (widthOf(s, size) <= maxPt) return s;
  let out = '';
  for (const c of s) {
    if (widthOf(out + c + '…', size) > maxPt) break;
    out += c;
  }
  return out + '…';
};
const wrap = (s, maxPt, size) => {
  const words = String(s ?? '').split(/\s+/).filter(Boolean);
  const lines = [];
  let line = '';
  for (const word of words) {
    const t = line ? `${line} ${word}` : word;
    if (widthOf(t, size) > maxPt && line) {
      lines.push(line);
      line = word;
    } else line = t;
  }
  if (line) lines.push(line);
  return lines.length ? lines : [''];
};
// WinAnsiEncoding covers Latin-1 (0x20-0x7e and 0xa0-0xff); keep those bytes,
// turn an ellipsis into three dots, and stand anything else in as '?'.
const pdfText = (s) => String(s).replace(/[\\()]/g, (c) => `\\${c}`).replace(/[^\x20-\x7e\xa0-\xff]/g, (c) => (c === '…' ? '...' : '?'));

export const pdf = (title, subtitle, columns, rows, reason) => {
  const left = PAGE.margin;
  const right = PAGE.w - PAGE.margin;
  const avail = right - left;
  const total = columns.reduce((a, c) => a + c.width, 0);
  const colW = columns.map((c) => (c.width / total) * avail);
  const colX = [];
  let cx = left;
  for (const w of colW) {
    colX.push(cx);
    cx += w;
  }
  const pages = [];
  let ops = [];
  let y = 0;
  const topOfTable = PAGE.h - PAGE.margin - 46;
  const bottom = PAGE.margin + 16;
  const fill = (r, g, b) => ops.push(`${r} ${g} ${b} rg`);
  const stroke = (r, g, b) => ops.push(`${r} ${g} ${b} RG`);
  const rect = (x, yy, w, h) => ops.push(`${x.toFixed(1)} ${yy.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)} re f`);
  const line = (x1, y1, x2, y2) => ops.push(`${x1.toFixed(1)} ${y1.toFixed(1)} m ${x2.toFixed(1)} ${y2.toFixed(1)} l S`);
  const text = (x, yy, s, size, font = 'F1') => ops.push(`BT /${font} ${size} Tf ${x.toFixed(1)} ${yy.toFixed(1)} Td (${pdfText(s)}) Tj ET`);

  const header = () => {
    fill(0.12, 0.16, 0.22);
    rect(left, topOfTable, avail, 18);
    fill(1, 1, 1);
    columns.forEach((c, i) => text(colX[i] + 3, topOfTable + 5, truncate(c.header, colW[i] - 6, 8), 8, 'F2'));
    fill(0, 0, 0);
    y = topOfTable - 2;
  };
  const newPage = (first) => {
    if (ops.length) pages.push(ops);
    ops = [];
    if (first) {
      fill(0, 0, 0);
      text(left, PAGE.h - PAGE.margin - 8, title, 15, 'F2');
      fill(0.42, 0.45, 0.5);
      text(left, PAGE.h - PAGE.margin - 26, subtitle, 8.5, 'F1');
      fill(0, 0, 0);
    }
    header();
  };
  newPage(true);

  rows.forEach((r, ri) => {
    const reasonLines = reason ? wrap(`Reason: ${reason[ri] ?? ''}`, avail - 6, 7.5) : [];
    const rowH = 13 + reasonLines.length * 9.5 + 3;
    if (y - rowH < bottom) newPage(false);
    if (ri % 2 === 1) {
      fill(0.96, 0.97, 0.98);
      rect(left, y - rowH + 2, avail, rowH);
    }
    fill(0.08, 0.09, 0.11);
    columns.forEach((c, i) => text(colX[i] + 3, y - 8, truncate(r[i] ?? '', colW[i] - 6, 8), 8));
    fill(0.3, 0.33, 0.38);
    reasonLines.forEach((ln, li) => text(left + 6, y - 20 - li * 9.5, ln, 7.5));
    stroke(0.85, 0.87, 0.9);
    ops.push('0.5 w');
    line(left, y - rowH + 2, right, y - rowH + 2);
    y -= rowH;
  });
  pages.push(ops);

  // Assemble the document: catalog, pages, two fonts, a content stream a page.
  const objs = [];
  const add = (s) => objs.push(s) && objs.length;
  const pageObjStart = 3; // 1 catalog, 2 pages, fonts next
  const fontReg = pageObjStart + pages.length * 2;
  const fontBold = fontReg + 1;
  const kids = [];
  pages.forEach((pageOps, i) => {
    const contentId = pageObjStart + i * 2;
    const pageId = contentId + 1;
    kids.push(pageId);
  });
  // 1: catalog
  objs[0] = `<< /Type /Catalog /Pages 2 0 R >>`;
  // 2: pages
  objs[1] = `<< /Type /Pages /Count ${pages.length} /Kids [${kids.map((k) => `${k} 0 R`).join(' ')}] >>`;
  pages.forEach((pageOps, i) => {
    const contentId = pageObjStart + i * 2;
    const pageId = contentId + 1;
    const stream = pageOps.join('\n');
    objs[contentId - 1] = `<< /Length ${Buffer.byteLength(stream, 'latin1')} >>\nstream\n${stream}\nendstream`;
    objs[pageId - 1] = `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PAGE.w} ${PAGE.h}] /Resources << /Font << /F1 ${fontReg} 0 R /F2 ${fontBold} 0 R >> >> /Contents ${contentId} 0 R >>`;
  });
  objs[fontReg - 1] = `<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>`;
  objs[fontBold - 1] = `<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>`;

  let out = '%PDF-1.4\n%\xff\xff\xff\xff\n';
  const offsets = [];
  objs.forEach((o, i) => {
    offsets[i] = Buffer.byteLength(out, 'latin1');
    out += `${i + 1} 0 obj\n${o}\nendobj\n`;
  });
  const xrefAt = Buffer.byteLength(out, 'latin1');
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`;
  offsets.forEach((o) => (out += `${String(o).padStart(10, '0')} 00000 n \n`));
  out += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${xrefAt}\n%%EOF`;
  return Buffer.from(out, 'binary');
};

export const CONTENT_TYPE = {
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  pdf: 'application/pdf',
};

// === turning events into a report ===========================================
const ts = (iso) => {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso ?? '');
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}`;
};
const ms = (v) => (v === undefined || v === null ? '' : v < 1 ? `${Number(v).toFixed(2)} ms` : v < 10 ? `${Number(v).toFixed(1)} ms` : `${Math.round(v)} ms`);

const FW_RESULT = { blocked: 'Blocked', rejected: 'Rejected', flagged: 'Flagged', monitored: 'Would block', staged: 'Staged', clean: 'Clean', uninspected: 'Uninspected' };
const AI_DECISION = { blocked: 'Blocked', would_block: 'Would block', detected: 'Below threshold', passed_late: 'Passed late', clean: 'Clean', not_inspected: 'Not inspected' };
const CONF = { very_high: 'Very high', high: 'High', medium: 'Medium', low: 'Low' };

const firewallReason = (e) => {
  const a = e.apifw || {};
  const rules = (a.rule_ids || []).join(', ');
  const score = a.waf && a.waf.inbound_score !== undefined ? ` Anomaly score ${a.waf.inbound_score}/${a.waf.inbound_threshold ?? '?'}.` : '';
  const engine = a.engine && a.engine.status && a.engine.status !== 'ok' ? ` Engine: ${a.engine.status}.` : '';
  const lists = (a.access || []).length ? ` Access list: ${a.access.join(', ')}.` : '';
  const by = rules ? ` Matched rule(s) ${rules}.` : '';
  switch (a.disposition) {
    case 'blocked': return `Blocked by the firewall.${by}${score}${lists}${engine}`.trim();
    case 'rejected': return `Refused before inspection${a.reason ? ` (${a.reason})` : ''}.${lists}${engine}`.trim();
    case 'monitored': return `Would be blocked, but the policy only monitors.${by}${score}`.trim();
    case 'flagged': return `Flagged in monitor mode.${by}${score}`.trim();
    case 'staged': return `Matched a staged rule not yet enforced.${by}`.trim();
    case 'uninspected': return `Passed without inspection${a.reason ? ` (${a.reason})` : ''}.${engine}`.trim();
    default: return `Clean: no rule matched.${engine}`.trim();
  }
};

const appsecReason = (e) => {
  const a = e.ai || {};
  const type = (a.incident_types && a.incident_types.join(', ')) || a.incident_type || 'an attack';
  const conf = a.confidence ? ` (${CONF[a.confidence] || a.confidence} confidence)` : '';
  const coraza = e.coraza && e.coraza.disposition ? ` Coraza made it: ${FW_RESULT[e.coraza.disposition] || e.coraza.disposition}.` : '';
  let head;
  switch (a.decision) {
    case 'blocked': head = `AI Shield blocked the request: ${type}${conf}.`; break;
    case 'would_block': head = `AI Shield would block (monitor mode): ${type}${conf}.`; break;
    case 'detected': head = `Found below the blocking threshold: ${type}${conf}.`; break;
    case 'passed_late': head = `No verdict within the deadline${a.late_reason ? ` (${a.late_reason})` : ''}; let through.`; break;
    case 'not_inspected': head = `Not inspected: the agent was down or too slow.`; break;
    default: head = `Inspected by AI Shield; nothing found.`;
  }
  const where = a.location ? ` In ${a.location}${a.parameter ? ` "${a.parameter}"` : ''}.` : '';
  return `${head}${where}${coraza}`.trim();
};

const FW_COLUMNS = [
  { header: 'Time', width: 118 }, { header: 'Result', width: 60 }, { header: 'Method', width: 52 },
  { header: 'Path', width: 150 }, { header: 'Client', width: 92 }, { header: 'Country', width: 50 },
  { header: 'Policy', width: 96 }, { header: 'Rules', width: 96 }, { header: 'Status', width: 46, numeric: true },
  { header: 'Firewall', width: 54 }, { header: 'Total', width: 54 }, { header: 'Incident ID', width: 118 },
];
const firewallRow = (e) => {
  const a = e.apifw || {};
  const tm = a.timing || {};
  return [
    ts(e['@timestamp']), FW_RESULT[a.disposition] || a.disposition || '', e.http?.request?.method || '',
    e.url?.path || '', e.source?.ip || '', e.source?.geo?.country_iso_code || '',
    a.policy?.id || '', (a.rule_ids || []).join(', '), e.http?.response?.status_code ?? '',
    ms(tm.firewall_ms), ms(tm.total_ms ?? e.event?.duration_ms), a.incident_id || '',
  ];
};

const AI_COLUMNS = [
  { header: 'Time', width: 118 }, { header: 'Decision', width: 64 }, { header: 'Attack type', width: 104 },
  { header: 'Confidence', width: 64 }, { header: 'Method', width: 52 }, { header: 'Path', width: 150 },
  { header: 'Client', width: 92 }, { header: 'Policy', width: 110 }, { header: 'Coraza', width: 64 },
];
const appsecRow = (e) => {
  const a = e.ai || {};
  return [
    ts(e['@timestamp']), AI_DECISION[a.decision] || a.decision || '', (a.incident_types && a.incident_types.join(', ')) || a.incident_type || '',
    CONF[a.confidence] || a.confidence || '', e.request?.method || '', e.request?.path || '',
    e.source?.ip || '', e.policy?.id || '', FW_RESULT[e.coraza?.disposition] || e.coraza?.disposition || '',
  ];
};

const REPORTS = {
  firewall: { title: 'Coraza Events', sheet: 'Coraza Events', file: 'coraza-events', columns: FW_COLUMNS, row: firewallRow, reason: firewallReason },
  ai: { title: 'AI Shield Events', sheet: 'AI Shield Events', file: 'ai-shield-events', columns: AI_COLUMNS, row: appsecRow, reason: appsecReason },
};

/**
 * Builds a report for a kind of events in the given format. events are the raw
 * documents; subtitle describes the filters and the window. Returns the file's
 * bytes, its name and its content type.
 */
export const buildReport = (kind, format, events, subtitle) => {
  const spec = REPORTS[kind];
  if (!spec) throw new Error(`unknown report ${kind}`);
  if (!CONTENT_TYPE[format]) throw new Error(`unknown format ${format}`);
  // On a Central console each event carries the cluster it came from; add a
  // column for it so a report of every cluster says which is which.
  const crossCluster = events.some((e) => e && e._cluster);
  const columns = crossCluster ? [{ header: 'Cluster', width: 80 }, ...spec.columns] : spec.columns;
  const row = crossCluster ? (e) => [String(e._cluster ?? ''), ...spec.row(e)] : spec.row;
  const rows = events.map(row);
  const reason = events.map(spec.reason);
  const day = new Date().toISOString().slice(0, 10);
  const filename = `${spec.file}-${day}.${format}`;
  let data;
  if (format === 'xlsx') data = xlsx(spec.sheet, columns, rows, reason);
  else if (format === 'docx') data = docx(spec.title, subtitle, columns, rows, reason);
  else data = pdf(spec.title, subtitle, columns, rows, reason);
  return { data, filename, contentType: CONTENT_TYPE[format] };
};
