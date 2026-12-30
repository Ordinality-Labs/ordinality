import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';

const file = name => new URL(name, import.meta.url);
const read = name => readFileSync(file(name), 'utf8');
const origin = 'https://ordinality.dev';
const repo = 'https://github.com/Ordinality-Labs/ordinality';
const docs = 'https://github.com/Ordinality-Labs/ordinality/blob/main/docs';
const walkthrough = '/workbench/';
const navItems = [
  ['/how-it-works/', 'How it works'],
  ['/try/', 'Try it'],
  ['/docs/', 'Docs'],
  ['/workbench/', 'Workbench']
];
const pages = [
  ['/', 'home', "Ordinality | Verifiable version control for humans and coding agents",
    "See what you and your coding agent changed, undo a single task and share a signed record of the work with a reviewer."],
  ['/how-it-works/', 'workflow', "How Ordinality works | From snapshot to signed history",
    "Follow a dashboard update through signed saves, an agent run and a selective undo. See how a reviewer checks a change from a single file."],
  ['/try/', 'try', "Try Ordinality | Prebuilt binaries, Homebrew, container and source build",
    "Try Ordinality 0.1.0 early developer preview on macOS, Linux, or Windows via prebuilt binaries, Homebrew, installer scripts, the GHCR container, or a source build with Git-colocated ord init."],
  ['/docs/', 'docs', "Ordinality documentation | Guides, Git colocation, proofs and tools",
    "Browse the repository documentation and built-in browser walkthrough, Git colocation and proof guides, ord-tui, editors/vscode, and draft file format specifications."],
  ['/status/', 'status', "Project status | Ordinality",
    "Ordinality 0.1.0 early developer preview status on macOS, Linux, and Windows, covering Git colocation, ord-tui, editors/vscode, docs/prototypes/, and draft format and compliance limitations."]
];
const layout = read('layout.html');
const blobs = {};
const routes = {};

function putBlob(content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
  const digest = createHash('sha256').update(buf).digest('hex').slice(0, 32);
  if (!Object.hasOwn(blobs, digest)) {
    blobs[digest] = [gzipSync(buf, { level: 9 }).toString('base64'), `"${digest}"`];
  }
  return digest;
}

function add(path, type, content, immutable = false) {
  const mime = typeof content === 'string' ? `${type}; charset=utf-8` : type;
  const digest = putBlob(content);
  routes[path] = [mime, digest, immutable ? 1 : 0];
  return digest;
}

function withContentHash(path, digest) {
  const dot = path.lastIndexOf('.');
  const hash = digest.slice(0, 12);
  return dot === -1 ? `${path}.${hash}` : `${path.slice(0, dot)}.${hash}${path.slice(dot)}`;
}

function addHashed(canonicalPath, type, content) {
  const mime = typeof content === 'string' ? `${type}; charset=utf-8` : type;
  const digest = putBlob(content);
  const hashedPath = withContentHash(canonicalPath, digest);
  routes[canonicalPath] = [mime, digest, 0];
  routes[hashedPath] = [mime, digest, 1];
  return hashedPath;
}

const siteAssetMap = {
  '/assets/tokens.css': addHashed('/assets/tokens.css', 'text/css', read('../docs/prototypes/tokens.css')),
  '/assets/site.css': addHashed('/assets/site.css', 'text/css', read('site.css')),
  '/assets/site.js': addHashed('/assets/site.js', 'text/javascript', read('site.js')),
  '/assets/ordinality-icon.svg': addHashed('/assets/ordinality-icon.svg', 'image/svg+xml', read('ordinality-icon.svg'))
};
add('/assets/social.jpg', 'image/jpeg', readFileSync(file('social.jpg')));

function rewriteSiteAssetRefs(html) {
  let out = html;
  for (const [canonical, hashed] of Object.entries(siteAssetMap)) {
    out = out
      .replaceAll(`href="${canonical}"`, `href="${hashed}"`)
      .replaceAll(`src="${canonical}"`, `src="${hashed}"`);
  }
  return out;
}

function renderPage(path, id, title, description) {
  const nav = navItems.map(([href, label]) =>
    `<li><a href="${href}"${path === href ? ' aria-current="page"' : ''}>${label}</a></li>`).join('\n');
  const bodyClass = id === '404' ? 'not-found' : id;
  const seoHead = id === '404'
    ? '<meta name="robots" content="noindex">'
    : [
        `<link rel="canonical" href="${origin}${path}">`,
        '<meta property="og:type" content="website">',
        '<meta property="og:site_name" content="Ordinality">',
        `<meta property="og:url" content="${origin}${path}">`,
        `<meta property="og:title" content="${title}">`,
        `<meta property="og:description" content="${description}">`,
        `<meta property="og:image" content="${origin}/assets/social.jpg">`,
        '<meta property="og:image:width" content="1200">',
        '<meta property="og:image:height" content="630">',
        '<meta property="og:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">',
        '<meta name="twitter:card" content="summary_large_image">',
        `<meta name="twitter:title" content="${title}">`,
        `<meta name="twitter:description" content="${description}">`,
        `<meta name="twitter:image" content="${origin}/assets/social.jpg">`,
        '<meta name="twitter:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">'
      ].join('\n  ');
  const mainHtml = read(`${id}.html`)
    .replaceAll('{{repo}}', repo)
    .replaceAll('{{docs}}', docs)
    .replaceAll('{{walkthrough}}', walkthrough);
  const parts = { id: bodyClass, nav, title, description, path, origin, repo, docs, walkthrough,
    seoHead, main: mainHtml };
  return rewriteSiteAssetRefs(layout.replace(/\{\{(\w+)\}\}/g, (_, key) => parts[key]));
}
for (const [path, id, title, description] of pages) {
  add(path, 'text/html', renderPage(path, id, title, description));
}
add('/404.html', 'text/html', renderPage(
  '/404.html',
  '404',
  'Page not found | Ordinality',
  'The requested page could not be found on ordinality.dev.'
));
add('/robots.txt', 'text/plain', `User-agent: *\nAllow: /\nSitemap: ${origin}/sitemap.xml\n`);
add('/sitemap.xml', 'application/xml', `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${[...pages.map(([path]) => path), '/workbench/'].map(path => `  <url><loc>${origin}${path}</loc></url>`).join('\n')}
</urlset>`);

// Package runtime workbench index.html, CSS, and JS assets under /workbench/, excluding legacy HTML stubs, Python scripts, and docs.
const protoDir = new URL('../docs/prototypes/', import.meta.url);
const mimeByExt = {
  '.html': 'text/html',
  '.css': 'text/css',
  '.js': 'text/javascript'
};
const protoFiles = existsSync(protoDir)
  ? readdirSync(protoDir)
      .filter(name => name === 'index.html' || /\.(css|js)$/.test(name))
      .sort()
  : [];
const workbenchHashedNames = {};
const protoAssetFiles = protoFiles
  .filter(name => !name.endsWith('.html'))
  .sort((a, b) => (a === 'tokens.css' ? -1 : b === 'tokens.css' ? 1 : a.localeCompare(b)));
for (const name of protoAssetFiles) {
  const ext = name.slice(name.lastIndexOf('.'));
  const mime = mimeByExt[ext];
  let content = readFileSync(new URL(name, protoDir), 'utf8');
  if (ext === '.css' && Object.hasOwn(workbenchHashedNames, 'tokens.css')) {
    content = content.replaceAll('@import "./tokens.css";', `@import "./${workbenchHashedNames['tokens.css']}";`);
  }
  const hashedPath = addHashed(`/workbench/${name}`, mime, content);
  workbenchHashedNames[name] = hashedPath.slice('/workbench/'.length);
}

function rewriteWorkbenchAssetRefs(html) {
  let out = html;
  for (const [name, hashedName] of Object.entries(workbenchHashedNames)) {
    out = out
      .replaceAll(`href="./${name}"`, `href="./${hashedName}"`)
      .replaceAll(`src="./${name}"`, `src="./${hashedName}"`);
  }
  return out;
}

for (const name of protoFiles.filter(fileName => fileName.endsWith('.html'))) {
  let content = readFileSync(new URL(name, protoDir), 'utf8');
  if (name === 'index.html') {
    content = content
      .replace('</title>', `</title>\n  <link rel="icon" href="${siteAssetMap['/assets/ordinality-icon.svg']}" type="image/svg+xml">`)
      .replaceAll('href="HowItWorks.html"', 'href="/how-it-works/"')
      .replaceAll('href="TryIt.html"', 'href="/try/"');
    add('/workbench/', 'text/html', rewriteWorkbenchAssetRefs(content));
  } else {
    add(`/workbench/${name}`, 'text/html', rewriteWorkbenchAssetRefs(content));
  }
}

// The live Worker serves an explicit asset map, not the workspace directory.
mkdirSync(file('dist/'), { recursive: true });
writeFileSync(
  file('dist/worker.mjs'),
  `${read('handler.mjs')}\nconst data=${JSON.stringify({ blobs, routes })};\nexport default createHandler(data);\n`
);
console.log('Packaged', Object.keys(routes).join(' '));
