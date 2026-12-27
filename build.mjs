// سكربت البناء: يقرأ الأنماط والمحرّك والمحطات ويدمجها في ملف HTML واحد.
//   node build.mjs  →  Protocol-Lab.html
// السبب: التطبيق لازم يفتح بالدبل كليك من فلاشة، بدون سيرفر وبدون إنترنت.
import fs from 'node:fs';
import path from 'node:path';
const root = path.dirname(new URL(import.meta.url).pathname);
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');

// المحرّك: كل ملفات core-NN-*.js بترتيب رقمها (١ الأساس، ٢ الرسالة، ٣ اللوحات).
const coreFiles = fs.readdirSync(root).filter(f => /^core-\d+.*\.js$/.test(f)).sort();
const core = coreFiles.map(f => `/* ---- ${f} ---- */\n` + read(f)).join('\n\n');

// المحطات: stations/station-NNN-*.js مرتّبة أبجديًا، والترتيب النهائي من s.num.
const stDir = path.join(root, 'stations');
const stationFiles = fs.readdirSync(stDir).filter(f => /^station-\d+.*\.js$/.test(f)).sort();
const stations = stationFiles.map(f => `/* ---- stations/${f} ---- */\n` + fs.readFileSync(path.join(stDir, f), 'utf8')).join('\n\n');

// الاستبدال بدالة بدل النص المباشر حتى لا تُفسَّر رموز مثل $& داخل الكود.
let html = read('template.html');
html = html.replace('/*{{STYLES}}*/', () => read('styles.css'))
           .replace('/*{{CORE}}*/', () => core)
           .replace('/*{{STATIONS}}*/', () => stations);

fs.writeFileSync(path.join(root, 'Protocol-Lab.html'), html);

// ---- توليد README.md من قالب + بيانات المحطات ----
// الجدول بيتولّد من ملفات المحطات نفسها، فمايفضلش قديم لما نضيف محطات.
const stationsData = stationFiles.map((f) => {
  const src = fs.readFileSync(path.join(stDir, f), 'utf8');
  const num = Number((src.match(/num:\s*(\d+)/) || [])[1] || 0);
  const titleAr = (src.match(/title:\s*\{\s*ar:\s*'([^']*)'/) || [])[1] || '';
  const titleEn = (src.match(/title:\s*\{\s*ar:\s*'[^']*',\s*en:\s*'([^']*)'/) || [])[1] || '';
  const rfc = (src.match(/rfcLabel:\s*'([^']*)'/) || [])[1] || '';
  return { num, titleAr, titleEn, rfc };
}).sort((a, b) => a.num - b.num);

let table = '| # | المحطة | Station | المرجع |\n|---|---|---|---|\n';
stationsData.forEach((s) => {
  table += '| ' + s.num + ' | ' + s.titleAr + ' | ' + s.titleEn + ' | ' + s.rfc + ' |\n';
});
table += '\n**' + stationsData.length + ' / 100**\n';
const readme = read('README.template.md').replace('{{TABLE}}', () => table);
fs.writeFileSync(path.join(root, 'README.md'), readme);
console.log('README.md:', stationsData.length, 'stations in the table');

console.log('core:', coreFiles.join(' '), '| stations:', stationFiles.length,
  '| built:', (Buffer.byteLength(html) / 1024).toFixed(1) + ' KB');
