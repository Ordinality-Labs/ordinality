import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { minifyCss, minifyJs } from './minify.mjs';

const file = name => new URL(name, import.meta.url);
const read = name => readFileSync(file(name), 'utf8');
const origin = 'https://ordinality.dev';
const repo = 'https://github.com/Ordinality-Labs/ordinality';
const docs = 'https://ordinality-labs.github.io/ordinality';
const walkthrough = 'https://ordinality-labs.github.io/ordinality/prototypes/';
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
    "Browse the hosted searchable docs and interactive browser walkthrough, Git colocation and proof guides, ord-tui, editors/vscode, and draft file format specifications."],
  ['/status/', 'status', "Project status | Ordinality",
    "Ordinality 0.1.0 early developer preview status on macOS, Linux, and Windows, covering Git colocation, ord-tui, editors/vscode, docs/prototypes/, and draft format and compliance limitations."]
];
const layout = read('layout.html');
const assets = {};
function add(path, type, content) {
  const mime = typeof content === 'string' ? `${type}; charset=utf-8` : type;
  assets[path] = [mime, gzipSync(content, { level: 9 }).toString('base64')];
}
function renderPage(path, id, title, description) {
  const nav = navItems.map(([href, label]) =>
    `<li><a href="${href}"${path === href ? ' aria-current="page"' : ''}>${label}</a></li>`).join('\n');
  const bodyClass = id === '404' ? 'not-found' : id;
  const mainHtml = read(`${id}.html`)
    .replaceAll('{{repo}}', repo)
    .replaceAll('{{docs}}', docs)
    .replaceAll('{{walkthrough}}', walkthrough);
  const parts = { id: bodyClass, nav, title, description, path, origin, repo, docs, walkthrough,
    main: mainHtml };
  return layout.replace(/\{\{(\w+)\}\}/g, (_, key) => parts[key]);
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
add('/assets/tokens.css', 'text/css', read('../docs/prototypes/tokens.css'));
add('/assets/site.css', 'text/css', read('site.css'));
add('/assets/site.js', 'text/javascript', read('site.js'));
add('/assets/ordinality-icon.svg', 'image/svg+xml', read('ordinality-icon.svg'));
add('/assets/social.jpg', 'image/jpeg', readFileSync(file('social.jpg')));

// Bundle runtime /workbench/ core CSS, deferred core JS, and lazy view/fixture chunks.
// Standalone prototype HTML pages (Home.html, HowItWorks.html, TryIt.html) are excluded;
// top-level 308 redirects in handler.mjs continue to serve /Home.html, /HowItWorks.html, /TryIt.html.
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
  'live-announcer.js',
  'focus-manager.js',
  'aria-state.js',
  'keyboard-widgets.js',
  'home-fixtures.js',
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

const chunkUrlMap = Object.fromEntries(
  Object.keys(workbenchLazyChunks).map(name => [name, `/workbench/chunks/${name}.js`])
);

const chunkLoaderSnippet = `(function(global){'use strict';var CHUNKS=${JSON.stringify(chunkUrlMap)};var inflight=Object.create(null);var loaded=Object.create(null);function loadChunk(name){if(loaded[name])return Promise.resolve();if(inflight[name])return inflight[name];var url=CHUNKS[name];if(!url)return Promise.resolve();inflight[name]=new Promise(function(resolve,reject){var s=document.createElement('script');s.src=url;s.async=true;s.onload=function(){loaded[name]=true;resolve();};s.onerror=function(){delete inflight[name];reject(new Error('Failed to load workbench chunk: '+name));};document.head.appendChild(s);});return inflight[name];}global.OrdWorkbenchLoader={chunks:CHUNKS,loadChunk:loadChunk,isLoaded:function(name){return Boolean(loaded[name]);}};})(window);\n`;

if (existsSync(protoDir)) {
  const coreCssRaw = workbenchCoreCssFiles.map(readProto).join('\n');
  add('/workbench/workbench-core.css', 'text/css', minifyCss(coreCssRaw));

  const coreJsRaw =
    chunkLoaderSnippet + workbenchCoreJsFiles.map(name => `${readProto(name)}\n;`).join('\n');
  add('/workbench/workbench-core.js', 'text/javascript', minifyJs(coreJsRaw, 'workbench-core.js'));

  for (const [chunkName, files] of Object.entries(workbenchLazyChunks)) {
    const chunkRaw = files.map(name => `${readProto(name)}\n;`).join('\n');
    add(
      `/workbench/chunks/${chunkName}.js`,
      'text/javascript',
      minifyJs(chunkRaw, `chunks/${chunkName}.js`)
    );
  }

  const rawIndexHtml = readProto('index.html');
  const stylesheetRe = /\s*<link\s+rel="stylesheet"\s+href="\.\/[^"]+\.css"\s*>/g;
  const scriptRe = /\s*<script\s+src="\.\/[^"]+\.js"><\/script>/g;
  let coreCssInserted = false;
  let coreJsInserted = false;

  const bundledHtml = rawIndexHtml
    .replace('</title>', '</title>\n  <link rel="icon" href="/assets/ordinality-icon.svg" type="image/svg+xml">')
    .replaceAll('href="HowItWorks.html"', 'href="/how-it-works/"')
    .replaceAll('href="TryIt.html"', 'href="/try/"')
    .replace(stylesheetRe, () => {
      if (coreCssInserted) return '';
      coreCssInserted = true;
      return '\n  <link rel="stylesheet" href="/workbench/workbench-core.css">';
    })
    .replace(scriptRe, () => {
      if (coreJsInserted) return '';
      coreJsInserted = true;
      return '\n  <script src="/workbench/workbench-core.js" defer></script>';
    });

  if (!coreCssInserted || !coreJsInserted) {
    throw new Error('Failed to rewrite workbench core stylesheet or script tags in docs/prototypes/index.html');
  }
  add('/workbench/', 'text/html', bundledHtml);
}

// The live Worker serves an explicit asset map, not the workspace directory.
mkdirSync(file('dist/'), { recursive: true });
writeFileSync(
  file('dist/worker.mjs'),
  `${read('handler.mjs')}\nconst data=${JSON.stringify(assets)};\nexport default createHandler(data);\n`
);
console.log('Packaged', Object.keys(assets).join(' '));
