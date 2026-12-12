// Fails the build if a page links to another page or anchor on this site
// that doesn't exist.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const dist = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist');
const pages = new Map();
(function walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p);
    else if (e.name.endsWith('.html')) pages.set(p, fs.readFileSync(p, 'utf8'));
  }
})(dist);

const ids = (html) => new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));
const decode = (s) => s.replace(/&amp;/g, '&').replace(/&#x27;|&#39;/g, "'").replace(/&quot;/g, '"');
const bad = [];
for (const [page, html] of pages) {
  const main = html.slice(html.indexOf('<main'), html.lastIndexOf('</main>'));
  for (const [, raw] of main.matchAll(/<a\s[^>]*href="([^"]+)"/g)) {
    const href = decode(raw);
    if (/^([a-z]+:|\/\/)/i.test(href)) continue;
    const [p, frag] = href.split('#');
    let target = page;
    if (p) {
      const abs = p.startsWith('/') ? path.join(dist, p) : path.resolve(path.dirname(page), p);
      target = fs.existsSync(abs) && fs.statSync(abs).isDirectory() ? path.join(abs, 'index.html') : abs;
      if (!pages.has(target) && !fs.existsSync(target)) { bad.push(`${path.relative(dist, page)}: ${href}`); continue; }
    }
    if (frag && pages.has(target) && !ids(pages.get(target)).has(decodeURIComponent(frag))) {
      bad.push(`${path.relative(dist, page)}: ${href}`);
    }
  }
}
if (bad.length) {
  console.error(`${bad.length} broken links:\n` + bad.join('\n'));
  process.exit(1);
}
console.log(`checked links on ${pages.size} pages`);
