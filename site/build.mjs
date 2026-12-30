import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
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
const textChunks = [];
const textManifest = {};
const binaryBlobs = {};
const binaryManifest = {};
const assetUrls = new Map();
const workbenchAssetUrls = new Map();
let textOffset = 0;

function decodeHtmlEntities(text) {
  return text
    .replaceAll('&mdash;', '\u2014')
    .replaceAll('&ndash;', '\u2013')
    .replaceAll('&rsquo;', '\u2019')
    .replaceAll('&lsquo;', '\u2018')
    .replaceAll('&middot;', '\u00b7')
    .replaceAll('&nbsp;', ' ')
    .replaceAll('&amp;', '&')
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&#39;', "'");
}

function stripHtml(html) {
  return decodeHtmlEntities(html.replace(/<[^>]+>/g, '')).replace(/\s+/g, ' ').trim();
}

function extractStatusLimitationsFaq(statusHtml) {
  const asideMatch = statusHtml.match(/<aside\b[^>]*class="[^"]*\blimitations\b[^"]*"[^>]*>([\s\S]*?)<\/aside>/i);
  if (!asideMatch) {
    throw new Error('Could not find limitations aside in site/status.html');
  }
  const entries = [];
  const pairRe = /<dt>([\s\S]*?)<\/dt>\s*<dd>([\s\S]*?)<\/dd>/gi;
  for (const match of asideMatch[1].matchAll(pairRe)) {
    entries.push({
      '@type': 'Question',
      name: stripHtml(match[1]),
      acceptedAnswer: {
        '@type': 'Answer',
        text: stripHtml(match[2])
      }
    });
  }
  if (entries.length !== 5) {
    throw new Error(`Expected 5 status limitation FAQ entries, found ${entries.length}`);
  }
  return entries;
}

function breadcrumb(name, url) {
  return {
    '@type': 'BreadcrumbList',
    '@id': `${url}#breadcrumb`,
    itemListElement: [
      { '@type': 'ListItem', position: 1, name: 'Home', item: `${origin}/` },
      { '@type': 'ListItem', position: 2, name, item: url }
    ]
  };
}

function renderJsonLd(graph) {
  if (!graph || graph.length === 0) return '';
  const payload = JSON.stringify({
    '@context': 'https://schema.org',
    '@graph': graph
  }).replaceAll('<', '\\u003c');
  return `  <script type="application/ld+json">${payload}</script>\n`;
}

function buildRouteJsonLd(path, title, description, mainHtml) {
  if (path === '/404.html') return '';
  const url = `${origin}${path}`;
  if (path === '/') {
    return renderJsonLd([
      {
        '@type': 'Organization',
        '@id': `${origin}/#organization`,
        name: 'Ordinality Labs',
        url: `${origin}/`,
        logo: `${origin}/assets/ordinality-icon.svg`,
        sameAs: [repo]
      },
      {
        '@type': 'WebSite',
        '@id': `${origin}/#website`,
        url: `${origin}/`,
        name: 'Ordinality',
        description,
        publisher: { '@id': `${origin}/#organization` },
        inLanguage: 'en'
      },
      {
        '@type': 'SoftwareApplication',
        '@id': `${origin}/#software`,
        name: 'Ordinality',
        applicationCategory: 'DeveloperApplication',
        operatingSystem: 'macOS, Linux, Windows',
        softwareVersion: '0.1.0',
        url: `${origin}/`,
        downloadUrl: `${repo}/releases`,
        codeRepository: repo,
        license: `${repo}/blob/main/LICENSE`,
        description: 'Local-first 0.1.0 early developer preview version control for humans and coding agents with signed history, selective undo, Git colocation, and offline proof verification.',
        author: { '@id': `${origin}/#organization` },
        publisher: { '@id': `${origin}/#organization` },
        offers: {
          '@type': 'Offer',
          price: '0',
          priceCurrency: 'USD'
        }
      }
    ]);
  }
  if (path === '/how-it-works/') {
    return renderJsonLd([
      {
        '@type': 'HowTo',
        '@id': `${url}#howto`,
        name: 'Follow edits from snapshot to selective undo and offline proof verification',
        description,
        url,
        inLanguage: 'en',
        step: [
          {
            '@type': 'HowToStep',
            position: 1,
            name: 'Save dashboard',
            text: 'Save the initial sales dashboard bar chart as your signed baseline.'
          },
          {
            '@type': 'HowToStep',
            position: 2,
            name: 'Try line chart (Agent run 8f2a)',
            text: 'Let coding agent run 8f2a edit charts/Sales.tsx to try a line chart while Ordinality records its work under that run.'
          },
          {
            '@type': 'HowToStep',
            position: 3,
            name: 'Add CSV export',
            text: 'Add a CSV export feature in toolbar/Export.tsx as a separate human-authored change.'
          },
          {
            '@type': 'HowToStep',
            position: 4,
            name: 'Undo run 8f2a (dry-run and selective undo)',
            text: 'Run ord undo --run 8f2a --dry-run and apply selective undo to revert charts/Sales.tsx while preserving toolbar/Export.tsx.'
          },
          {
            '@type': 'HowToStep',
            position: 5,
            name: 'Verify change.ocp offline',
            text: 'Verify the offline proof file change.ocp to check its ML-DSA-87 + ECDSA P-384 signature profile, intact SHA-384 record, and allowed file scope.'
          }
        ]
      },
      breadcrumb('How it works', url)
    ]);
  }
  if (path === '/try/') {
    return renderJsonLd([
      {
        '@type': 'HowTo',
        '@id': `${url}#howto`,
        name: 'Install Ordinality, record a signed change, and verify a proof offline',
        description,
        url,
        inLanguage: 'en',
        step: [
          {
            '@type': 'HowToStep',
            position: 1,
            name: 'Choose your install path',
            text: 'Install the 0.1.0 early developer preview on macOS, Linux, or Windows using prebuilt v0.1.0-preview.N archives, collision-aware installer scripts (scripts/install-ord.sh or scripts/install-ord.ps1), the GHCR container (ghcr.io/ordinality-labs/ordinality:preview), or a native Cargo source build.'
          },
          {
            '@type': 'HowToStep',
            position: 2,
            name: 'Record your first signed change in a Git-colocated repository',
            text: 'Create a temporary Git repository, initialize Git-colocated Ordinality with ord init, save a file with ord save -m "first signed change", verify the signed history with ord verify, and inspect ord git mapping --json.'
          },
          {
            '@type': 'HowToStep',
            position: 3,
            name: 'Create and verify an offline proof bundle',
            text: 'Produce change.ocp with ord proof create -m "signed change" --output change.ocp, copy change.ocp and .ord/signers into a clean folder, and verify offline with ord proof verify change.ocp --trust-anchors signers --json.'
          }
        ]
      },
      breadcrumb('Try it', url)
    ]);
  }
  if (path === '/docs/') {
    return renderJsonLd([
      {
        '@type': 'TechArticle',
        '@id': `${url}#article`,
        headline: title,
        description,
        url,
        inLanguage: 'en',
        author: { '@id': `${origin}/#organization` },
        publisher: { '@id': `${origin}/#organization` },
        isPartOf: { '@id': `${origin}/#website` },
        about: { '@id': `${origin}/#software` },
        articleSection: [
          'Signed history',
          'Portable proofs',
          'Artifact signing',
          'File formats (Draft)',
          'Git colocation',
          'TUI, editor & walkthrough',
          'Interactive workbench'
        ]
      },
      breadcrumb('Docs', url)
    ]);
  }
  if (path === '/status/') {
    return renderJsonLd([
      {
        '@type': 'FAQPage',
        '@id': `${url}#faq`,
        name: title,
        description,
        url,
        inLanguage: 'en',
        mainEntity: extractStatusLimitationsFaq(mainHtml)
      },
      breadcrumb('Project status', url)
    ]);
  }
  return '';
}

function buildWorkbenchJsonLd() {
  const url = `${origin}/workbench/`;
  return renderJsonLd([
    {
      '@type': 'WebApplication',
      '@id': `${url}#app`,
      name: 'Ordinality Interactive Desktop Workbench',
      url,
      applicationCategory: 'DeveloperApplication',
      operatingSystem: 'Any (Web Browser)',
      browserRequirements: 'Requires JavaScript',
      isAccessibleForFree: true,
      description: 'Interactive 12-view client-side Ordinality workbench backed by local static fixtures modeled on ord CLI output, with no daemon or server required.',
      publisher: { '@id': `${origin}/#organization` },
      isPartOf: { '@id': `${origin}/#website` },
      about: { '@id': `${origin}/#software` }
    },
    breadcrumb('Workbench', url)
  ]);
}

function minifyCss(css) {
  let out = '';
  let i = 0;
  const n = css.length;
  let pendingSpace = false;
  const isPunct = ch => ch === '{' || ch === '}' || ch === ';' || ch === ',';

  while (i < n) {
    const ch = css[i];
    if (ch === '"' || ch === "'") {
      if (pendingSpace && out.length > 0) {
        const prev = out[out.length - 1];
        if (!isPunct(prev) && prev !== ':') out += ' ';
      }
      pendingSpace = false;
      const quote = ch;
      out += ch;
      i++;
      while (i < n) {
        const c = css[i];
        out += c;
        i++;
        if (c === '\\' && i < n) {
          out += css[i];
          i++;
        } else if (c === quote) {
          break;
        }
      }
      continue;
    }
    if (ch === '/' && css[i + 1] === '*') {
      i += 2;
      while (i < n && !(css[i] === '*' && css[i + 1] === '/')) i++;
      i += 2;
      pendingSpace = true;
      continue;
    }
    if (/\s/.test(ch)) {
      while (i < n && /\s/.test(css[i])) i++;
      pendingSpace = true;
      continue;
    }
    if (isPunct(ch)) {
      if (ch === ';' && pendingSpace && out.endsWith(':')) {
        out += ' ';
      } else if (ch === '}' && out.endsWith(';')) {
        out = out.slice(0, -1);
      }
      pendingSpace = false;
      out += ch;
      i++;
      continue;
    }
    if (pendingSpace && out.length > 0) {
      const prev = out[out.length - 1];
      if (!isPunct(prev) && prev !== ':') out += ' ';
    }
    pendingSpace = false;
    out += ch;
    i++;
  }
  return out;
}

function hashBuffer(buf) {
  return createHash('sha256').update(buf).digest('hex').slice(0, 16);
}

function fingerprintPath(path, hash) {
  const dot = path.lastIndexOf('.');
  return `${path.slice(0, dot)}.${hash}${path.slice(dot)}`;
}

function addText(path, type, content, immutable = false) {
  const mime = `${type}; charset=utf-8`;
  const processed = type === 'text/css' ? minifyCss(content) : content;
  const buf = Buffer.from(processed, 'utf8');
  const hash = hashBuffer(buf);
  textManifest[path] = [mime, textOffset, buf.byteLength, hash, immutable ? 1 : 0];
  textChunks.push(buf);
  textOffset += buf.byteLength;
  return { mime, hash, length: buf.byteLength };
}

function addStaticText(path, type, content, urlMap) {
  const mime = `${type}; charset=utf-8`;
  const processed = type === 'text/css' ? minifyCss(content) : content;
  const buf = Buffer.from(processed, 'utf8');
  const hash = hashBuffer(buf);
  const offset = textOffset;
  textChunks.push(buf);
  textOffset += buf.byteLength;
  const fingerprinted = fingerprintPath(path, hash);
  textManifest[fingerprinted] = [mime, offset, buf.byteLength, hash, 1];
  textManifest[path] = [mime, offset, buf.byteLength, hash, 0];
  urlMap.set(path, fingerprinted);
  return fingerprinted;
}

function addStaticBinary(path, type, content, urlMap) {
  const hash = hashBuffer(content);
  if (!Object.hasOwn(binaryBlobs, hash)) {
    binaryBlobs[hash] = content.toString('base64');
  }
  const fingerprinted = fingerprintPath(path, hash);
  binaryManifest[fingerprinted] = [type, hash, content.byteLength, 1];
  binaryManifest[path] = [type, hash, content.byteLength, 0];
  urlMap.set(path, fingerprinted);
  return fingerprinted;
}

addStaticText('/assets/tokens.css', 'text/css', read('../docs/prototypes/tokens.css'), assetUrls);
addStaticText('/assets/site.css', 'text/css', read('site.css'), assetUrls);
const siteJsSource = read('site.js');
const fixturePlaceholder = '/*__CLI_FIXTURES__*/ {}';
if (!siteJsSource.includes(fixturePlaceholder)) {
  throw new Error('site/site.js missing /*__CLI_FIXTURES__*/ {} placeholder');
}
const siteJsBundled = siteJsSource.replace(fixturePlaceholder, JSON.stringify(cliFixtures));
addStaticText('/assets/site.js', 'text/javascript', siteJsBundled, assetUrls);
addStaticText('/assets/ordinality-icon.svg', 'image/svg+xml', read('ordinality-icon.svg'), assetUrls);
addStaticBinary('/assets/social.jpg', 'image/jpeg', readFileSync(file('social.jpg')), assetUrls);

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
  const jsonld = buildRouteJsonLd(path, title, description, mainHtml);
  const parts = { id: bodyClass, nav, title, description, path, origin, repo, docs, walkthrough,
    seoHead, jsonld, main: mainHtml };
  return rewriteAssetRefs(layout.replace(/\{\{(\w+)\}\}/g, (_, key) => parts[key]));
}
for (const [path, id, title, description] of pages) {
  addText(path, 'text/html', renderPage(path, id, title, description));
}
addText('/404.html', 'text/html', renderPage(
  '/404.html',
  '404',
  'Page not found | Ordinality',
  'The requested page could not be found on ordinality.dev.'
));
addText('/robots.txt', 'text/plain', `User-agent: *\nAllow: /\nSitemap: ${origin}/sitemap.xml\n`);
addText('/sitemap.xml', 'application/xml', `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${[...pages.map(([path]) => path), '/workbench/'].map(path => `  <url><loc>${origin}${path}</loc></url>`).join('\n')}
</urlset>`);

// Package active workbench HTML, CSS, and JS assets referenced by docs/prototypes/index.html.
// Legacy HTML pages (Home.html, HowItWorks.html, TryIt.html) are excluded, and tokens.css is
// deduplicated via the /workbench/tokens.css -> /assets/tokens.css alias in handler.mjs.
const protoDir = new URL('../docs/prototypes/', import.meta.url);
const protoIndexUrl = new URL('index.html', protoDir);
const mimeByExt = {
  '.css': 'text/css',
  '.js': 'text/javascript'
};
if (existsSync(protoIndexUrl)) {
  const rawIndex = readFileSync(protoIndexUrl, 'utf8');
  const referencedAssets = new Set();
  for (const match of rawIndex.matchAll(/(?:href|src)=["'](?:\.\/)?([^"'#?]+\.(?:css|js))["']/g)) {
    const assetName = match[1];
    if (assetName.includes('://') || assetName.startsWith('/') || assetName.startsWith('..')) continue;
    if (assetName === 'tokens.css') continue;
    referencedAssets.add(assetName);
  }
  for (const name of [...referencedAssets].sort()) {
    const assetUrl = new URL(name, protoDir);
    if (!existsSync(assetUrl)) continue;
    const ext = name.slice(name.lastIndexOf('.'));
    let content = readFileSync(assetUrl, 'utf8');
    if (ext === '.css' && assetUrls.has('/assets/tokens.css')) {
      content = content.replaceAll('@import "./tokens.css";', `@import "${assetUrls.get('/assets/tokens.css')}";`);
    }
    addStaticText(`/workbench/${name}`, mimeByExt[ext], content, workbenchAssetUrls);
  }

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
  let rewrittenIndex = rawIndex
    .replace(/<title>[^<]*<\/title>/, workbenchHead)
    .replace('</head>', `${buildWorkbenchJsonLd()}</head>`)
    .replaceAll('href="index.html"', 'href="/workbench/"')
    .replaceAll('href="index.html#', 'href="/workbench/#')
    .replaceAll('href="HowItWorks.html"', 'href="/how-it-works/"')
    .replaceAll('href="TryIt.html"', 'href="/try/"')
    .replaceAll('href="./tokens.css"', `href="${assetUrls.get('/assets/tokens.css')}"`);
  rewrittenIndex = rewriteAssetRefs(rewrittenIndex);
  for (const [unhashed, fingerprinted] of workbenchAssetUrls) {
    const name = unhashed.slice('/workbench/'.length);
    rewrittenIndex = rewrittenIndex
      .replaceAll(`href="./${name}"`, `href="${fingerprinted}"`)
      .replaceAll(`src="./${name}"`, `src="${fingerprinted}"`);
  }
  addText('/workbench/', 'text/html', rewrittenIndex);
}

const data = {
  archive: gzipSync(Buffer.concat(textChunks), { level: 9 }).toString('base64'),
  text: textManifest,
  blobs: binaryBlobs,
  binary: binaryManifest
};

// The live Worker serves an explicit asset map, not the workspace directory.
mkdirSync(file('dist/'), { recursive: true });
writeFileSync(
  file('dist/worker.mjs'),
  `${read('handler.mjs')}\nconst data=${JSON.stringify(data)};\nexport const routes=Object.fromEntries([...Object.entries(data.text),...Object.entries(data.binary)].map(([path,[type]])=>[path,type]));\nexport default createHandler(data);\n`
);
console.log('Packaged', [...Object.keys(textManifest), ...Object.keys(binaryManifest)].join(' '));
