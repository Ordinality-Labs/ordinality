import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';

const file = name => new URL(name, import.meta.url);
const read = name => readFileSync(file(name), 'utf8');
const origin = 'https://ordinality.dev';
const repo = 'https://github.com/Ordinality-Labs/ordinality';
const navItems = [
  ['/how-it-works/', 'How it works'],
  ['/try/', 'Try it'],
  ['/docs/', 'Docs']
];
const pages = [
  ['/', 'home', "Ordinality | Verifiable version control for humans and coding agents",
    "See what you and your coding agent changed, undo a single task and share a signed record of the work with a reviewer."],
  ['/how-it-works/', 'workflow', "How Ordinality works | From snapshot to signed history",
    "Follow a dashboard update through signed saves, an agent run and a selective undo. See how a reviewer checks a change from a single file."],
  ['/try/', 'try', "Try Ordinality | Container demo, source build and proof check",
    "Try Ordinality 0.1.0 early developer preview on Linux, Windows or macOS via Docker, Codespaces or a local source build."],
  ['/docs/', 'docs', "Ordinality documentation | Guides, proofs and file formats",
    "Find the local CLI and Git guides, explore agent attribution and proof verification, or read the draft signing and file format specifications."],
  ['/status/', 'status', "Project status | Ordinality",
    "Ordinality 0.1.0 early developer preview status, local features on Linux, Windows and macOS, and draft format and compliance limitations."]
];
const layout = read('layout.html');
const assets = {};
function add(path, type, content) {
  const mime = typeof content === 'string' ? `${type}; charset=utf-8` : type;
  assets[path] = [mime, gzipSync(content, { level: 9 }).toString('base64')];
}
for (const [path, id, title, description] of pages) {
  const nav = navItems.map(([href, label]) =>
    `<li><a href="${href}"${path === href ? ' aria-current="page"' : ''}>${label}</a></li>`).join('\n');
  const parts = { id, nav, title, description, path, origin, repo,
    main: read(`${id}.html`).replaceAll('{{repo}}', repo),
    art: id === 'home' ? '<script defer src="/assets/limit.js"></script>' : '' };
  add(path, 'text/html', layout.replace(/\{\{(\w+)\}\}/g, (_, key) => parts[key]));
}
add('/robots.txt', 'text/plain', `User-agent: *\nAllow: /\nSitemap: ${origin}/sitemap.xml\n`);
add('/sitemap.xml', 'application/xml', `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${pages.map(([path]) => `  <url><loc>${origin}${path}</loc></url>`).join('\n')}
</urlset>`);
add('/assets/site.css', 'text/css', read('site.css'));
add('/assets/site.js', 'text/javascript', read('site.js'));
add('/assets/limit.js', 'text/javascript', read('limit.js'));
add('/assets/ordinality-icon.svg', 'image/svg+xml', read('ordinality-icon.svg'));
add('/assets/social.jpg', 'image/jpeg', readFileSync(file('social.jpg')));

// The live Worker serves an explicit asset map, not the workspace directory.
mkdirSync(file('dist/'), { recursive: true });
writeFileSync(
  file('dist/worker.mjs'),
  `${read('handler.mjs')}\nconst data=${JSON.stringify(assets)};\nexport default createHandler(data);\n`
);
console.log('Packaged', Object.keys(assets).join(' '));
