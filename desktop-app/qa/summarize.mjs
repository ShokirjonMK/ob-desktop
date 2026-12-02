#!/usr/bin/env node
// Collect the testers' JSON files (ob-qa-device-1, collect-windows.ps1 / collect-linux.sh) into one table.
//   node desktop-app/qa/summarize.mjs <dir|file>... [--matrix desktop-app/qa/DEVICE-MATRIX.md] [--out summary.md] [--csv summary.csv]
// Output: Markdown (per device row, totals by TPM kind and result, matrix coverage), optional CSV. Node >= 20, no deps.
import { readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const args = process.argv.slice(2);
const opt = {}; const inputs = [];
for (let i = 0; i < args.length; i++) {
  if (['--matrix', '--out', '--csv'].includes(args[i])) opt[args[i].slice(2)] = args[++i];
  else inputs.push(args[i]);
}
if (!inputs.length) { console.error('usage: summarize.mjs <dir|file>... [--matrix DEVICE-MATRIX.md] [--out summary.md] [--csv summary.csv]'); process.exit(2); }

const files = inputs.flatMap((p) => (statSync(p).isDirectory() ? readdirSync(p).filter((n) => n.endsWith('.json')).map((n) => join(p, n)) : [p]));
const rows = []; const skipped = [];
for (const f of files) {
  let j;
  try { j = JSON.parse(readFileSync(f, 'utf8').replace(/^﻿/, '')); } catch (e) { skipped.push(`${f}: ${e.message}`); continue; }
  if (j.schema !== 'ob-qa-device-1') { skipped.push(`${f}: schema ${j.schema}`); continue; }
  const t = j.tpm || {}, o = j.os || {}, v = j.virt || {};
  const nv = t.ek_cert_nv || {};
  const ekStore = Array.isArray(t.ek_cert_store) ? t.ek_cert_store.length : 0;
  const ekIssuer = (nv.rsa && nv.rsa.issuer) || (ekStore ? t.ek_cert_store[0].issuer : null);
  rows.push({
    file: f.split(/[\\/]/).pop(),
    matrix_id: j.matrix_id || '',
    tester: j.tester || '',
    os: o.family === 'windows' ? `Win ${o.win11 ? '11' : '10'} ${o.display_version || ''} (${o.build}.${o.ubr ?? ''})` : `${o.distro_id || '?'} ${o.distro_version || ''}`,
    allowed: o.allowed_by_default === true ? 'ha' : o.allowed_by_default === false ? "yo'q" : '?',
    arch: j.arch || '?',
    cpu: ((j.cpu || [])[0]?.model || '').replace(/\((R|TM)\)/g, '').replace(/\s+/g, ' ').slice(0, 40),
    system: [j.system?.manufacturer, j.system?.model].filter(Boolean).join(' ').slice(0, 40),
    tpm: t.present ? `${t.manufacturer_id || '?'} ${t.fw_version || ''}`.trim() : "yo'q",
    kind: t.kind_guess || '?',
    ek: nv.rsa?.present ? 'NV' : ekStore ? 'ombor' : t.present ? "yo'q" : '-',
    ek_issuer: (ekIssuer || '').replace(/\s+/g, ' ').slice(0, 50),
    tpmrm0: t.dev_tpmrm0 || '',
    vbs: v.vbs_status ?? '',
    hvci: v.hvci_running === true ? 'ha' : v.hvci_running === false ? "yo'q" : '',
    hv: v.hypervisor_present ? 'ha' : "yo'q",
    vm: v.vm_guess || '',
    sb: j.firmware?.secure_boot === true ? 'ha' : j.firmware?.secure_boot === false ? "yo'q" : '?',
    tls13: o.family === 'windows' ? (o.tls13_native ? 'ha' : "yo'q") : 'ha',
    app: j.app?.installed?.version || '',
    result: j.app?.result || '',
    reason: j.app?.reason_code || '',
    uuid_h: j.ids_h?.smbios_uuid || '',
    at: j.collected_at || '',
    note: (j.note || '').slice(0, 60),
  });
}

const dup = new Map();
for (const r of rows) if (r.uuid_h) dup.set(r.uuid_h, (dup.get(r.uuid_h) || 0) + 1);
const cols = ['matrix_id', 'os', 'allowed', 'arch', 'cpu', 'system', 'tpm', 'kind', 'ek', 'ek_issuer', 'vbs', 'hvci', 'hv', 'vm', 'sb', 'tls13', 'app', 'result', 'reason', 'tester', 'at'];
const head = { matrix_id: 'Matritsa', os: 'OS', allowed: 'Standart ruxsat', arch: 'Arx', cpu: 'CPU', system: 'Kompyuter', tpm: 'TPM (ID fw)', kind: 'TPM turi', ek: 'EK sert.', ek_issuer: 'EK issuer', vbs: 'VBS', hvci: 'HVCI', hv: 'Gipervizor', vm: 'VM taxmin', sb: 'SecureBoot', tls13: 'TLS1.3', app: 'Ilova', result: 'Natija', reason: 'Sabab kodi', tester: 'Testchi', at: 'Vaqt' };
const esc = (s) => String(s ?? '').replace(/\|/g, '\\|');
let md = `# Qurilma matritsasi: yig'ma (${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC)\n\n`;
md += `Fayllar: ${rows.length}${skipped.length ? `, o'tkazib yuborildi: ${skipped.length}` : ''}. Natija: ok = ${rows.filter((r) => r.result === 'ok').length}, fail = ${rows.filter((r) => r.result === 'fail').length}, partial = ${rows.filter((r) => r.result === 'partial').length}, belgilanmagan = ${rows.filter((r) => !r.result || r.result === 'not_run').length}.\n\n`;
const tested = rows.filter((r) => ['ok', 'fail', 'partial'].includes(r.result));
if (tested.length) md += `Muvaffaqiyat (ok / sinalgan): **${Math.round((100 * rows.filter((r) => r.result === 'ok').length) / tested.length)} %** (${tested.length} ta kompyuter).\n\n`;
md += `## Kompyuterlar\n\n| ${cols.map((c) => head[c]).join(' | ')} |\n|${cols.map(() => '---').join('|')}|\n`;
for (const r of rows.sort((a, b) => a.matrix_id.localeCompare(b.matrix_id) || a.at.localeCompare(b.at))) md += `| ${cols.map((c) => esc(r[c])).join(' | ')} |\n`;

md += `\n## TPM turi bo'yicha\n\n| TPM turi | Jami | ok | fail | partial | belgilanmagan |\n|---|---|---|---|---|---|\n`;
const kinds = [...new Set(rows.map((r) => r.kind))].sort();
for (const k of kinds) {
  const g = rows.filter((r) => r.kind === k);
  md += `| ${k} | ${g.length} | ${g.filter((r) => r.result === 'ok').length} | ${g.filter((r) => r.result === 'fail').length} | ${g.filter((r) => r.result === 'partial').length} | ${g.filter((r) => !r.result || r.result === 'not_run').length} |\n`;
}
const reasons = rows.filter((r) => r.reason).reduce((m, r) => m.set(r.reason, (m.get(r.reason) || 0) + 1), new Map());
if (reasons.size) md += `\n## Rad sabablari\n\n| Kod | Soni |\n|---|---|\n${[...reasons].sort((a, b) => b[1] - a[1]).map(([k, n]) => `| ${esc(k)} | ${n} |`).join('\n')}\n`;
const warns = [];
for (const r of rows) {
  if (r.kind === 'msft_unknown' || r.kind === 'pluton' || r.kind === 'msft_pluton_or_vtpm') warns.push(`${r.matrix_id || r.file}: MSFT TPM (Pluton yoki Hyper-V vTPM): EK issuer bo'yicha ajratish kerak (spec README ochiq savol 2)`);
  if (r.ek === "yo'q") warns.push(`${r.matrix_id || r.file}: EK sertifikati topilmadi (ek_cert_missing xavfi)`);
  if (r.hv === 'ha' && r.vm === 'oem') warns.push(`${r.matrix_id || r.file}: gipervizor biti bor, lekin VM emas (VBS/Hyper-V host): K2 holati, server rad etmasligi kerak`);
  if (r.tls13 === "yo'q") warns.push(`${r.matrix_id || r.file}: TLS 1.3 yo'q (Windows 10): desktop.tls.min_version = 1.3 da ulanmaydi`);
  if (r.tpmrm0 && r.tpmrm0 !== 'rw') warns.push(`${r.matrix_id || r.file}: /dev/tpmrm0 = ${r.tpmrm0} (foydalanuvchi TPM'ga kira olmaydi)`);
}
for (const [h, n] of dup) if (n > 1) warns.push(`bir xil SMBIOS UUID xeshi ${n} faylda (${h}): bitta kompyuter qayta sinalgan yoki klon`);
if (warns.length) md += `\n## E'tibor\n\n${warns.map((w) => `- ${w}`).join('\n')}\n`;

if (opt.matrix) {
  const ids = [...readFileSync(opt.matrix, 'utf8').matchAll(/^\|\s*([A-Z][A-Z0-9]*-[A-Z0-9-]+)\s*\|/gm)].map((m) => m[1]);
  md += `\n## Matritsa qamrovi (${opt.matrix.split(/[\\/]/).pop()})\n\n| ID | Fayllar | ok | Holat |\n|---|---|---|---|\n`;
  for (const id of [...new Set(ids)]) {
    const g = rows.filter((r) => r.matrix_id === id);
    const ok = g.filter((r) => r.result === 'ok').length;
    const neg = id.startsWith('N-');   // negative controls: a refusal is the expected result
    const state = !g.length ? 'sinalmagan' : neg ? (ok ? "XATO: rad etilmadi" : 'kutilganidek rad') : ok ? 'qoplangan' : 'muammo';
    md += `| ${id} | ${g.length} | ${ok} | ${state} |\n`;
  }
  const unknown = [...new Set(rows.map((r) => r.matrix_id).filter((x) => x && !ids.includes(x)))];
  if (unknown.length) md += `\nMatritsada yo'q ID'lar: ${unknown.join(', ')}\n`;
}
if (skipped.length) md += `\n## O'tkazib yuborilgan fayllar\n\n${skipped.map((s) => `- ${esc(s)}`).join('\n')}\n`;

if (opt.out) writeFileSync(opt.out, md); else process.stdout.write(md);
if (opt.csv) {
  const all = ['file', ...cols, 'tpmrm0', 'note', 'uuid_h'];
  const q = (s) => `"${String(s ?? '').replace(/"/g, '""')}"`;
  writeFileSync(opt.csv, '﻿' + [all.join(','), ...rows.map((r) => all.map((c) => q(r[c])).join(','))].join('\r\n') + '\r\n');
}
if (opt.out) console.log(`yozildi: ${opt.out}${opt.csv ? `, ${opt.csv}` : ''} (${rows.length} ta)`);
