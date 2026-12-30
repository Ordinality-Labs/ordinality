import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';

const file = name => new URL(name, import.meta.url);
const read = name => readFileSync(file(name), 'utf8');
const origin = 'https://ordinality.dev';
const repo = 'https://github.com/Ordinality-Labs/ordinality';
const defaultDocs = 'https://github.com/Ordinality-Labs/ordinality/blob/main/docs';
const docs = (process.env.DOCS_BASE_URL || defaultDocs).replace(/\/+$/, '');
const docsIsRepoBlob = docs.includes('/blob/');
const walkthrough = '/workbench/';
const navItems = [
  ['/how-it-works/', 'How it works'],
  ['/try/', 'Try it'],
  ['/docs/', 'Docs'],
  ['/workbench/', 'Workbench']
];
const pages = [
  ['/', 'home', "Ordinality | Verifiable VCS for humans and coding agents",
    "See what you and your coding agent changed, undo a single task cleanly, and share a signed verifiable record of the work with any reviewer.",
    'website',
    "Ordinality social card: verifiable version control for humans and coding agents."],
  ['/how-it-works/', 'workflow', "How Ordinality works | From snapshot to signed history",
    "Follow a dashboard update through signed saves, an agent run and a selective undo. See how a reviewer checks a change from a single file.",
    'article',
    "How Ordinality works: trace signed snapshots, coding agent runs, selective undo, and proof verification."],
  ['/try/', 'try', "Try Ordinality | Prebuilt binaries, installers, container",
    "Install Ordinality 0.1.0 preview on macOS, Linux, or Windows via prebuilt binaries, installer scripts, the GHCR container, or Cargo source.",
    'article',
    "Try Ordinality 0.1.0 early developer preview on macOS, Linux, and Windows."],
  ['/docs/', 'docs', "Ordinality docs | Guides, Git colocation, and proof tools",
    "Browse repository docs, built-in browser walkthrough, Git colocation and proof guides, ord-tui, editors/vscode, and draft format specs.",
    'article',
    "Ordinality documentation covering guides, Git colocation, verifiable proofs, and developer tools."],
  ['/status/', 'status', "Project status | Ordinality",
    "Ordinality 0.1.0 early developer preview status for macOS, Linux, and Windows: Git colocation, ord-tui, VS Code, and draft format limits.",
    'article',
    "Ordinality 0.1.0 project status for macOS, Linux, Windows, and draft format preview boundaries."]
];
const layout = read('layout.html');
const cliFixturesRaw = read('cli-fixtures.json');
const cliFixtures = JSON.parse(cliFixturesRaw);
const initFixture = cliFixtures.init;
if (!initFixture || typeof initFixture !== 'object') {
  throw new Error('site/cli-fixtures.json must define an "init" fixture');
}
function expandDocsLinks(html) {
  if (docsIsRepoBlob) return html.replaceAll('{{docs}}', docs);
  return html.replace(/\{\{docs\}\}\/([^\s"'<>]*)/g, (_, relPath) => {
    if (!relPath || relPath === 'index.md') return `${docs}/`;
    if (relPath.endsWith('/README.md')) return `${docs}/${relPath.slice(0, -'README.md'.length)}index.html`;
    if (relPath.endsWith('.md')) return `${docs}/${relPath.slice(0, -3)}.html`;
    return `${docs}/${relPath}`;
  }).replaceAll('{{docs}}', docs);
}
const escapeHtmlText = text =>
  String(text).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
const tryInitOk = initFixture.json?.ok ? 'ok: true' : 'ok: false';
const tryInitJson = JSON.stringify(initFixture.json, null, 2);
const blobs = {};
const routes = {};
const assetUrls = new Map();
const workbenchAssetUrls = new Map();

function escapeHtmlAttr(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('"', '&quot;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
}

function storeBlob(content) {
  const buf = typeof content === 'string' ? Buffer.from(content, 'utf8') : content;
  const hash = createHash('sha256').update(buf).digest('hex').slice(0, 16);
  if (!Object.hasOwn(blobs, hash)) {
    const gz = gzipSync(buf, { level: 9 });
    blobs[hash] = [gz.toString('base64'), gz.byteLength];
  }
  return { hash, length: buf.byteLength };
}

function add(path, type, content, immutable = false) {
  const mime = typeof content === 'string' ? `${type}; charset=utf-8` : type;
  const { hash, length } = storeBlob(content);
  routes[path] = [mime, hash, length, immutable ? 1 : 0];
  return { mime, hash, length };
}

function fingerprintPath(path, hash) {
  const dot = path.lastIndexOf('.');
  return `${path.slice(0, dot)}.${hash}${path.slice(dot)}`;
}

function addStatic(path, type, content, urlMap) {
  const mime = typeof content === 'string' ? `${type}; charset=utf-8` : type;
  const { hash, length } = storeBlob(content);
  const fingerprinted = fingerprintPath(path, hash);
  routes[fingerprinted] = [mime, hash, length, 1];
  routes[path] = [mime, hash, length, 0];
  urlMap.set(path, fingerprinted);
  return fingerprinted;
}

addStatic('/assets/tokens.css', 'text/css', read('../docs/prototypes/tokens.css'), assetUrls);
addStatic('/assets/site.css', 'text/css', read('site.css'), assetUrls);
const siteJsSource = read('site.js');
const fixturePlaceholder = '/*__CLI_FIXTURES__*/ {}';
if (!siteJsSource.includes(fixturePlaceholder)) {
  throw new Error('site/site.js missing /*__CLI_FIXTURES__*/ {} placeholder');
}
const siteJsBundled = siteJsSource.replace(fixturePlaceholder, JSON.stringify(cliFixtures));
addStatic('/assets/site.js', 'text/javascript', siteJsBundled, assetUrls);
addStatic('/assets/ordinality-icon.svg', 'image/svg+xml', read('ordinality-icon.svg'), assetUrls);
addStatic('/assets/social.jpg', 'image/jpeg', readFileSync(file('social.jpg')), assetUrls);

function rewriteAssetRefs(html) {
  let out = html;
  for (const [unhashed, fingerprinted] of assetUrls) {
    out = out.replaceAll(unhashed, fingerprinted);
  }
  return out;
}

function renderPage(path, id, title, description, ogType = '', ogImageAlt = '') {
  const nav = navItems.map(([href, label]) =>
    `<li><a href="${href}"${path === href ? ' aria-current="page"' : ''}>${label}</a></li>`).join('\n');
  const bodyClass = id === '404' ? 'not-found' : id;
  const escapedTitle = escapeHtmlAttr(title);
  const escapedDescription = escapeHtmlAttr(description);
  const escapedOgType = escapeHtmlAttr(ogType);
  const escapedOgImageAlt = escapeHtmlAttr(ogImageAlt);
  const seoHead = id === '404'
    ? '<meta name="robots" content="noindex">'
    : [
        `<link rel="canonical" href="${origin}${path}">`,
        `<meta property="og:type" content="${escapedOgType}">`,
        '<meta property="og:locale" content="en_US">',
        '<meta property="og:site_name" content="Ordinality">',
        `<meta property="og:url" content="${origin}${path}">`,
        `<meta property="og:title" content="${escapedTitle}">`,
        `<meta property="og:description" content="${escapedDescription}">`,
        `<meta property="og:image" content="${origin}/assets/social.jpg">`,
        '<meta property="og:image:type" content="image/jpeg">',
        '<meta property="og:image:width" content="1200">',
        '<meta property="og:image:height" content="630">',
        `<meta property="og:image:alt" content="${escapedOgImageAlt}">`,
        '<meta name="twitter:card" content="summary_large_image">',
        `<meta name="twitter:title" content="${escapedTitle}">`,
        `<meta name="twitter:description" content="${escapedDescription}">`,
        `<meta name="twitter:image" content="${origin}/assets/social.jpg">`,
        `<meta name="twitter:image:alt" content="${escapedOgImageAlt}">`
      ].join('\n  ');
  let mainHtml = expandDocsLinks(read(`${id}.html`))
    .replaceAll('{{repo}}', repo)
    .replaceAll('{{walkthrough}}', walkthrough);
  if (id === 'try') {
    mainHtml = mainHtml
      .replaceAll('{{try_init_status}}', escapeHtmlText(initFixture.status))
      .replaceAll('{{try_init_diff}}', escapeHtmlText(initFixture.diff))
      .replaceAll('{{try_init_ok}}', escapeHtmlText(tryInitOk))
      .replaceAll('{{try_init_json}}', escapeHtmlText(tryInitJson));
  }
  const parts = {
    id: bodyClass,
    nav,
    title: escapedTitle,
    description: escapedDescription,
    path,
    origin,
    repo,
    docs,
    walkthrough,
    seoHead,
    main: mainHtml
  };
  return rewriteAssetRefs(layout.replace(/\{\{(\w+)\}\}/g, (_, key) => parts[key]));
}
for (const [path, id, title, description, ogType, ogImageAlt] of pages) {
  add(path, 'text/html', renderPage(path, id, title, description, ogType, ogImageAlt));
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
const protoHtmlFiles = [];
const protoAssetFiles = protoFiles
  .filter(name => {
    if (name.endsWith('.html')) {
      protoHtmlFiles.push(name);
      return false;
    }
    return true;
  })
  .sort((a, b) => (a === 'tokens.css' ? -1 : b === 'tokens.css' ? 1 : a.localeCompare(b)));

for (const name of protoAssetFiles) {
  const ext = name.slice(name.lastIndexOf('.'));
  const mime = mimeByExt[ext];
  let content = readFileSync(new URL(name, protoDir), 'utf8');
  if (ext === '.css' && workbenchAssetUrls.has('/workbench/tokens.css')) {
    const tokensName = workbenchAssetUrls.get('/workbench/tokens.css').slice('/workbench/'.length);
    content = content.replaceAll('@import "./tokens.css";', `@import "./${tokensName}";`);
  }
  addStatic(`/workbench/${name}`, mime, content, workbenchAssetUrls);
}

function rewriteWorkbenchRefs(html) {
  let out = rewriteAssetRefs(html);
  for (const [unhashed, fingerprinted] of workbenchAssetUrls) {
    const name = unhashed.slice('/workbench/'.length);
    out = out
      .replaceAll(`href="./${name}"`, `href="${fingerprinted}"`)
      .replaceAll(`src="./${name}"`, `src="${fingerprinted}"`);
  }
  return out;
}

for (const name of protoHtmlFiles) {
  let content = readFileSync(new URL(name, protoDir), 'utf8');
  if (name === 'index.html') {
    const workbenchTitle = 'Ordinality Workbench | Interactive browser walkthrough';
    const workbenchDescription =
      'Explore Ordinality in your browser: inspect working-copy changes, review signed agent runs, try selective undo, and verify proofs in an interactive walkthrough.';
    const workbenchHead = [
      `<title>${workbenchTitle}</title>`,
      `  <meta name="description" content="${workbenchDescription}">`,
      '  <meta name="theme-color" content="#F8FAFC">',
      `  <link rel="canonical" href="${origin}/workbench/">`,
      '  <link rel="icon" href="/assets/ordinality-icon.svg" type="image/svg+xml">',
      '  <meta property="og:type" content="website">',
      '  <meta property="og:site_name" content="Ordinality">',
      `  <meta property="og:url" content="${origin}/workbench/">`,
      `  <meta property="og:title" content="${workbenchTitle}">`,
      `  <meta property="og:description" content="${workbenchDescription}">`,
      `  <meta property="og:image" content="${origin}/assets/social.jpg">`,
      '  <meta property="og:image:width" content="1200">',
      '  <meta property="og:image:height" content="630">',
      '  <meta property="og:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">',
      '  <meta name="twitter:card" content="summary_large_image">',
      `  <meta name="twitter:title" content="${workbenchTitle}">`,
      `  <meta name="twitter:description" content="${workbenchDescription}">`,
      `  <meta name="twitter:image" content="${origin}/assets/social.jpg">`,
      '  <meta name="twitter:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">'
    ].join('\n');
    content = content
      .replace(/<title>[^<]*<\/title>/, workbenchHead)
      .replaceAll('href="index.html"', 'href="/workbench/"')
      .replaceAll('href="index.html#', 'href="/workbench/#')
      .replaceAll('href="HowItWorks.html"', 'href="/how-it-works/"')
      .replaceAll('href="TryIt.html"', 'href="/try/"');
    add('/workbench/', mimeByExt['.html'], rewriteWorkbenchRefs(content));
  } else {
    add(`/workbench/${name}`, mimeByExt['.html'], rewriteWorkbenchRefs(content));
  }
}

// The live Worker serves an explicit asset map, not the workspace directory.
mkdirSync(file('dist/'), { recursive: true });
writeFileSync(
  file('dist/worker.mjs'),
  `${read('handler.mjs')}\nconst data=${JSON.stringify({ blobs, routes })};\nexport const routes=Object.fromEntries(Object.entries(data.routes).map(([path,[type]])=>[path,type]));\nexport default createHandler(data);\n`
);
console.log('Packaged', Object.keys(routes).join(' '));
