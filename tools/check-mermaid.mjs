// Check the Mermaid diagrams of Markdown files: each renders, and no label's
// text is wider or taller than the box drawn around it, in the font it was
// laid out in nor in the fonts a viewer might show it in (GitHub's system
// font stack among them), so no label shows only in part.
//
//   node tools/check-mermaid.mjs FILE.md...
//
// Mermaid sizes a label's box (an HTML label's `foreignObject`, which clips
// what does not fit, or a node's shape) to its text as measured where it is
// laid out. A viewer whose font is wider than the one measured shows the
// text cut off. So every diagram lays out with the font it is shown in
// ([FONT], given in its init directive), and its labels keep room for a
// wider one ([SLACK]).
//
// It needs Mermaid CLI's packages (`npm install @mermaid-js/mermaid-cli`),
// found where MERMAID_CLI names its directory (else Homebrew's global
// install), and a Chrome: PUPPETEER_EXECUTABLE_PATH, else Puppeteer's own.

import { createRequire } from 'module';
import { readFileSync } from 'fs';
import { join, dirname } from 'path';

const cli = process.env.MERMAID_CLI || '/opt/homebrew/lib/node_modules/@mermaid-js/mermaid-cli';
const require = createRequire(join(cli, 'package.json'));
const puppeteer = require('puppeteer');
const mermaidJs = join(dirname(require.resolve('mermaid')), 'mermaid.min.js');

// The font every diagram declares and is laid out in: GitHub's own stack,
// which its pages show text in.
const FONT = '-apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans", Helvetica, Arial, sans-serif';
// What a label's text can grow by, shown in a font wider than the one it
// was measured in, and still fit its box.
const SLACK = 1.1;
// The declaration each diagram starts with.
const INIT = `%%{init: {"themeVariables": {"fontFamily": "${FONT.replace(/"/g, "'")}"}}}%%`;

function diagrams(file) {
  const text = readFileSync(file, 'utf8');
  const out = [];
  const re = /^```mermaid\n([\s\S]*?)^```/gm;
  let m;
  while ((m = re.exec(text))) {
    out.push({ file, line: text.slice(0, m.index).split('\n').length, code: m[1] });
  }
  return out;
}

// In the page: render `code`, then each label's text against its box, the
// text grown by `slack` (a wider font's).
async function inPage(code, id, slack) {
  const host = document.getElementById('host');
  host.innerHTML = '';
  let svg;
  try {
    ({ svg } = await window.mermaid.render(id, code));
  } catch (e) {
    return { error: String(e.message || e) };
  }
  host.innerHTML = svg;
  const el = host.querySelector('svg');
  // Its own size, unscaled, so layout sizes are the diagram's.
  const vb = el.viewBox.baseVal;
  el.style.maxWidth = 'none';
  el.setAttribute('width', vb.width);
  el.setAttribute('height', vb.height);
  const bad = [];
  const label = (n) => (n.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 70);
  // HTML labels: the content's own size against its foreignObject's.
  for (const fo of el.querySelectorAll('foreignObject')) {
    const c = fo.firstElementChild;
    if (!c || !label(c)) continue;
    const w = fo.width.baseVal.value, h = fo.height.baseVal.value;
    const inner = c.firstElementChild || c;
    const cw = Math.max(c.scrollWidth, inner.scrollWidth), ch = Math.max(c.scrollHeight, inner.offsetHeight);
    if (cw > w + 1 || ch > h + 1) bad.push(`"${label(c)}": ${cw}x${ch} in a ${w}x${h} box`);
  }
  // Every label against the shape drawn around it (a node's, a cluster's,
  // a note's), with room for its text grown by `slack`.
  const shapeOf = (g) => [...g.children].find((k) => /^(rect|polygon|path|circle|ellipse)$/.test(k.tagName));
  const groups = [
    ...el.querySelectorAll('g.node'),
    ...el.querySelectorAll('g.cluster'),
  ];
  for (const g of groups) {
    const shape = shapeOf(g);
    const lab = g.querySelector('.label, .cluster-label, .nodeLabel');
    if (!shape || !lab || !label(lab)) continue;
    const s = shape.getBoundingClientRect(), t = lab.getBoundingClientRect();
    const cx = (t.left + t.right) / 2, grown = (t.width * slack) / 2;
    // A diamond's or a circle's text has its own room; only the width.
    const round = shape.tagName !== 'rect';
    if (cx - grown < s.left - 1 || cx + grown > s.right + 1 || (!round && (t.top < s.top - 1 || t.bottom > s.bottom + 1))) {
      bad.push(`"${label(lab)}": ${Math.round(t.width)}px of text (${Math.round(t.width * slack)} in a wider font) in a ${Math.round(s.width)}px shape`);
    }
  }
  // Sequence diagrams' notes and actors: SVG text in a rect beside it.
  for (const r of el.querySelectorAll('rect.note, rect.actor')) {
    const s = r.getBoundingClientRect();
    let t = r.nextElementSibling;
    while (t && t.tagName !== 'text' && t.tagName !== 'switch') t = t.nextElementSibling;
    if (!t || !label(t)) continue;
    const b = t.getBoundingClientRect();
    const cx = (b.left + b.right) / 2, grown = (b.width * slack) / 2;
    if (cx - grown < s.left - 1 || cx + grown > s.right + 1) {
      bad.push(`"${label(t)}": ${Math.round(b.width)}px of text (${Math.round(b.width * slack)} in a wider font) in a ${Math.round(s.width)}px box`);
    }
  }
  return { bad };
}

const files = process.argv.slice(2);
if (!files.length) {
  console.error('usage: node tools/check-mermaid.mjs FILE.md...');
  process.exit(2);
}
const all = files.flatMap(diagrams);
const browser = await puppeteer.launch({
  executablePath: process.env.PUPPETEER_EXECUTABLE_PATH || undefined,
  headless: 'new',
  args: ['--no-first-run', '--no-sandbox'],
});
let failed = 0;
try {
  const page = await browser.newPage();
  await page.setContent(`<!doctype html><html><body><div id="host"></div></body></html>`);
  await page.addScriptTag({ path: mermaidJs });
  await page.evaluate(() => window.mermaid.initialize({ startOnLoad: false, securityLevel: 'strict' }));
  for (const [i, d] of all.entries()) {
    const where = `${d.file}:${d.line}`;
    const problems = [];
    if (!d.code.startsWith(INIT + '\n')) problems.push(`does not start with the font's init directive:\n    ${INIT}`);
    const r = await page.evaluate(inPage, d.code, `d${i}`, SLACK);
    if (r.error) problems.push(`does not render: ${r.error}`);
    else problems.push(...r.bad);
    if (problems.length) {
      failed++;
      console.log(`${where}:`);
      for (const p of problems) console.log(`  ${p}`);
    }
  }
} finally {
  await browser.close();
}
console.log(`${all.length} diagrams, ${failed} with problems`);
process.exit(failed ? 1 : 0);
