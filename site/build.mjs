import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { minifyCss, minifyJs } from './minify.mjs';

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
  ['/', 'home', "Ordinality | Verifiable version control for humans and coding agents",
    "See what you and your coding agent changed, undo a single task and share a signed record of the work with a reviewer."],
  ['/how-it-works/', 'workflow', "How Ordinality works | From snapshot to signed history",
    "Follow a dashboard update through signed saves, an agent run and a selective undo. See how a reviewer checks a change from a single file."],
  ['/try/', 'try', "Try Ordinality | Prebuilt binaries, installers, container and source build",
    "Try Ordinality 0.1.0 early developer preview on macOS, Linux, or Windows via prebuilt binaries, installer scripts, the GHCR container, or a local Cargo source build with Git-colocated ord init."],
  ['/docs/', 'docs', "Ordinality documentation | Guides, Git colocation, proofs and tools",
    "Browse the repository documentation and built-in browser walkthrough, Git colocation and proof guides, ord-tui, editors/vscode, and draft file format specifications."],
  ['/status/', 'status', "Project status | Ordinality",
    "Ordinality 0.1.0 early developer preview status on macOS, Linux, and Windows, covering Git colocation, ord-tui, editors/vscode, docs/prototypes/, and draft format and compliance limitations."]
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
const escapeHtml = text =>
  String(text).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
const tryInitOk = initFixture.json?.ok ? 'ok: true' : 'ok: false';
const tryInitJson = JSON.stringify(initFixture.json, null, 2);
const blobs = {};
const routes = {};
const assetUrls = new Map();
const workbenchAssetUrls = new Map();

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
  let mainHtml = expandDocsLinks(read(`${id}.html`))
    .replaceAll('{{repo}}', repo)
    .replaceAll('{{walkthrough}}', walkthrough);
  if (id === 'try') {
    mainHtml = mainHtml
      .replaceAll('{{try_init_status}}', escapeHtml(initFixture.status))
      .replaceAll('{{try_init_diff}}', escapeHtml(initFixture.diff))
      .replaceAll('{{try_init_ok}}', escapeHtml(tryInitOk))
      .replaceAll('{{try_init_json}}', escapeHtml(tryInitJson));
  }
  const parts = { id: bodyClass, nav, title, description, path, origin, repo, docs, walkthrough,
    seoHead, main: mainHtml };
  return rewriteAssetRefs(layout.replace(/\{\{(\w+)\}\}/g, (_, key) => parts[key]));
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

// Bundle runtime /workbench/ core CSS, deferred core JS, and lazy view/fixture chunks
// with content-hashed immutable URLs. Legacy standalone prototype HTML files
// (Home.html, HowItWorks.html, TryIt.html) are excluded from the Worker asset map and
// handled via 308 redirects in handler.mjs.
const protoDir = new URL('../docs/prototypes/', import.meta.url);
const readProto = name => readFileSync(new URL(name, protoDir), 'utf8');

const workbenchCoreCssFiles = [
  'tokens.css',
  'styles.css',
  'workbench-views.css',
  'workbench-layout.css',
  'walkthrough-chrome.css',
  'pr-workbench.css',
  'workbench-controls.css',
  'workbench-extensions.css',
  'interactive-readouts.css'
];

const workbenchCoreJsFiles = [
  'cli-envelope.js',
  'live-announcer.js',
  'focus-manager.js',
  'aria-state.js',
  'keyboard-widgets.js',
  'command-router.js',
  'home-fixtures.js',
  'hunk-patch-engine.js',
  'hunk-selection.js',
  'workbench-branches-history.js',
  'workbench-controls.js',
  'home-workbench.js',
  'fixtures.js',
  'repo-fixtures.js',
  'shell-bus.js',
  'shell-state-cache.js',
  'resolver-receipt.js',
  'action-log-controls.js',
  'app.js',
  'workbench-extensions.js'
];

const workbenchLazyChunks = {
  'pr-workbench': [
    'pr-fixtures.js',
    'pr-workbench-comments.js',
    'pr-workbench-cli.js',
    'pr-workbench.js'
  ],
  'view-agent-ops': [
    'view-agent-controls.js',
    'view-agent-ops.js'
  ],
  'view-trust-hosted': [
    'view-trust-hosted-controls.js',
    'view-trust-hosted.js'
  ],
  'cli-drawer': [
    'cli-drawer.js'
  ],
  'workbench-controls-cmds': [
    'repo-doctor.js',
    'workbench-controls-cmds.js'
  ],
  'repo-fixtures-auth-v2': [
    'repo-fixtures-auth-v2.js'
  ],
  'repo-fixtures-core-sdk': [
    'repo-fixtures-core-sdk.js'
  ]
};
if (existsSync(protoDir)) {
  const coreCssRaw = workbenchCoreCssFiles
    .map(name => readProto(name).replaceAll('@import "./tokens.css";', ''))
    .join('\n');
  const coreCssUrl = addStatic(
    '/workbench/workbench-core.css',
    'text/css',
    minifyCss(coreCssRaw),
    workbenchAssetUrls
  );

  const chunkUrlMap = {};
  for (const [chunkName, files] of Object.entries(workbenchLazyChunks)) {
    const chunkRaw = files.map(name => `${readProto(name)}\n;`).join('\n');
    chunkUrlMap[chunkName] = addStatic(
      `/workbench/chunks/${chunkName}.js`,
      'text/javascript',
      minifyJs(chunkRaw, `chunks/${chunkName}.js`),
      workbenchAssetUrls
    );
  }

  const chunkLoaderSnippet = `(function(global){'use strict';var CHUNKS=${JSON.stringify(chunkUrlMap)};var inflight=Object.create(null);var loaded=Object.create(null);function loadChunk(name){if(loaded[name])return Promise.resolve();if(inflight[name])return inflight[name];var url=CHUNKS[name];if(!url)return Promise.resolve();inflight[name]=new Promise(function(resolve,reject){var s=document.createElement('script');s.src=url;s.async=true;s.onload=function(){loaded[name]=true;resolve();};s.onerror=function(){delete inflight[name];reject(new Error('Failed to load workbench chunk: '+name));};document.head.appendChild(s);});return inflight[name];}global.OrdWorkbenchLoader={chunks:CHUNKS,loadChunk:loadChunk,isLoaded:function(name){return Boolean(loaded[name]);}};})(window);\n`;

  const coreJsRaw =
    chunkLoaderSnippet + workbenchCoreJsFiles.map(name => `${readProto(name)}\n;`).join('\n');
  const coreJsUrl = addStatic(
    '/workbench/workbench-core.js',
    'text/javascript',
    minifyJs(coreJsRaw, 'workbench-core.js'),
    workbenchAssetUrls
  );

  const rawIndexHtml = readProto('index.html');
  const stylesheetRe = /\s*<link\s+rel="stylesheet"\s+href="\.\/[^"]+\.css"\s*>/g;
  const scriptRe = /\s*<script\s+src="\.\/[^"]+\.js"><\/script>/g;
  let coreCssInserted = false;
  let coreJsInserted = false;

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

  const bundledHtml = rewriteAssetRefs(
    rawIndexHtml
      .replace(/<title>[^<]*<\/title>/, workbenchHead)
      .replaceAll('href="index.html"', 'href="/workbench/"')
      .replaceAll('href="index.html#', 'href="/workbench/#')
      .replaceAll('href="HowItWorks.html"', 'href="/how-it-works/"')
      .replaceAll('href="TryIt.html"', 'href="/try/"')
      .replace(stylesheetRe, () => {
        if (coreCssInserted) return '';
        coreCssInserted = true;
        return `\n  <link rel="stylesheet" href="${coreCssUrl}">`;
      })
      .replace(scriptRe, () => {
        if (coreJsInserted) return '';
        coreJsInserted = true;
        return `\n  <script src="${coreJsUrl}" defer></script>`;
      })
  );

  if (!coreCssInserted || !coreJsInserted) {
    throw new Error('Failed to rewrite workbench core stylesheet or script tags in docs/prototypes/index.html');
  }
  add('/workbench/', 'text/html', bundledHtml);
}

// The live Worker serves an explicit asset map, not the workspace directory.
mkdirSync(file('dist/'), { recursive: true });
writeFileSync(
  file('dist/worker.mjs'),
  `${read('handler.mjs')}\nconst data=${JSON.stringify({ blobs, routes })};\nexport const routes=Object.fromEntries(Object.entries(data.routes).map(([path,[type]])=>[path,type]));\nexport default createHandler(data);\n`
);
console.log('Packaged', Object.keys(routes).join(' '));
