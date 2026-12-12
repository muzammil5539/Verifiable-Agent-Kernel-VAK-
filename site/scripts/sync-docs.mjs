// Builds the site's pages from docs/, which stays the single source and reads
// well on GitHub. For each page this:
//   - turns the first "# Title" into Starlight frontmatter,
//   - expands mdBook-style {{#include ../FILE}} lines,
//   - rewrites links to other .md files into site URLs, and links to files
//     outside docs/ into GitHub URLs,
//   - turns GitHub alerts (> [!NOTE]) into Starlight asides.
// Output goes to src/content/docs, which is generated and not committed.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const siteDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repoDir = path.resolve(siteDir, '..');
const docsDir = path.join(repoDir, 'docs');
const outDir = path.join(siteDir, 'src', 'content', 'docs');
const repoUrl = 'https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-';

// docs/ files that aren't published: the old mdBook table of contents and
// the archived planning documents.
const skip = (rel) => rel === 'SUMMARY.md' || rel.startsWith('archive/');

function walk(dir, base = '') {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const rel = path.posix.join(base, entry.name);
    if (entry.isDirectory()) return walk(path.join(dir, entry.name), rel);
    return entry.name.endsWith('.md') ? [rel] : [];
  });
}

// The site URL of a docs/ file: docs/adr/README.md -> /adr/, docs/cli.md -> /cli/.
function pageUrl(rel) {
  const noExt = rel.replace(/\.md$/, '');
  const parts = noExt.split('/');
  if (parts.at(-1) === 'README' || parts.at(-1) === 'index') parts.pop();
  return '/' + parts.map((p) => p.toLowerCase()).join('/') + (parts.length ? '/' : '');
}

// The output file of a docs/ file.
function outPath(rel) {
  const url = pageUrl(rel);
  return path.join(outDir, url === '/' ? 'index.md' : url.slice(1, -1) + '.md');
}

function rewriteLink(target, fromRepoDir) {
  if (/^([a-z]+:|#|\/)/i.test(target)) return target;
  const [file, frag] = target.split('#');
  const abs = path.resolve(fromRepoDir, file);
  const relToDocs = path.relative(docsDir, abs).split(path.sep).join('/');
  const hash = frag !== undefined ? '#' + frag : '';
  if (!relToDocs.startsWith('..') && relToDocs.endsWith('.md') && !skip(relToDocs)) {
    return pageUrl(relToDocs) + hash;
  }
  const relToRepo = path.relative(repoDir, abs).split(path.sep).join('/');
  if (relToRepo.startsWith('..')) return target;
  const kind = fs.existsSync(abs) && fs.statSync(abs).isDirectory() ? 'tree' : 'blob';
  return `${repoUrl}/${kind}/main/${relToRepo}${hash}`;
}

// Rewrites [text](target) and [label]: target outside code blocks.
function rewriteLinks(text, fromRepoDir) {
  return text
    .replace(/(\]\()([^)\s]+)(\s+"[^"]*")?\)/g, (_, open, target, title = '') =>
      `${open}${rewriteLink(target, fromRepoDir)}${title})`)
    .replace(/^(\[[^\]]+\]:\s+)(\S+)/gm, (_, open, target) => open + rewriteLink(target, fromRepoDir));
}

// GitHub alerts to Starlight asides.
const asideKind = { NOTE: 'note', TIP: 'tip', IMPORTANT: 'note', WARNING: 'caution', CAUTION: 'danger' };
function convertAlerts(lines) {
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^> \[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\](?:\s+(.*))?$/);
    if (!m) { out.push(lines[i]); continue; }
    const title = m[2] ? `[${m[2]}]` : '';
    out.push(`:::${asideKind[m[1]]}${title}`);
    while (i + 1 < lines.length && /^>( |$)/.test(lines[i + 1])) {
      out.push(lines[++i].replace(/^> ?/, ''));
    }
    out.push(':::');
  }
  return out;
}

// Applies fn to the parts of a Markdown file outside fenced code blocks.
function outsideCode(text, fn) {
  const parts = text.split(/(^```[\s\S]*?^```[^\n]*$)/m);
  return parts.map((part, i) => (i % 2 ? part : fn(part))).join('');
}

function convert(rel) {
  const src = path.join(docsDir, rel);
  let text = fs.readFileSync(src, 'utf8');
  let linkBase = path.dirname(src);

  const include = text.match(/^\{\{#include\s+(.+?)\}\}\s*$/m);
  if (include) {
    const incPath = path.resolve(path.dirname(src), include[1]);
    text = fs.readFileSync(incPath, 'utf8');
    linkBase = path.dirname(incPath);
  }

  const lines = text.split('\n');
  const h1 = lines.findIndex((l) => /^# /.test(l));
  if (h1 < 0) throw new Error(`${rel}: no "# Title" line`);
  const title = lines[h1].slice(2).trim().replace(/`/g, '');
  lines.splice(h1, 1);
  while (lines[h1] === '') lines.splice(h1, 1);

  let body = convertAlerts(lines).join('\n');
  body = outsideCode(body, (part) => rewriteLinks(part, linkBase));

  const editSource = include ? path.relative(repoDir, path.resolve(path.dirname(src), include[1])) : `docs/${rel}`;
  const front = [
    '---',
    `title: ${JSON.stringify(title)}`,
    `editUrl: ${JSON.stringify(`${repoUrl}/edit/main/${editSource.split(path.sep).join('/')}`)}`,
    '---',
    '',
  ].join('\n');
  return front + body;
}

fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(outDir, { recursive: true });

let count = 0;
for (const rel of walk(docsDir)) {
  if (skip(rel)) continue;
  const dest = outPath(rel);
  if (dest === path.join(outDir, 'index.md')) throw new Error(`${rel} would replace the home page`);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, convert(rel));
  count++;
}

// The home page is written for the site and lives with it.
fs.copyFileSync(path.join(siteDir, 'src', 'home.mdx'), path.join(outDir, 'index.mdx'));
console.log(`synced ${count} pages from docs/`);
