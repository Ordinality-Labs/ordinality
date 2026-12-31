import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { routeToPublicPath } from './assets_shim.mjs';
import { minifyCss, minifyHtml, minifyJs } from './minify.mjs';

const file = name => new URL(name, import.meta.url);
const repoRoot = fileURLToPath(new URL('../', import.meta.url));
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
  ['/pricing/', 'Pricing'],
  ['/docs/', 'Docs'],
  ['/status/', 'Status'],
  ['/workbench/', 'Workbench']
];
const pages = [
  ['/', 'home', "Ordinality | Verifiable VCS for humans and coding agents",
    "See what you and your coding agent changed, undo a single task cleanly, and share a signed verifiable record of the work with any reviewer.",
    'website',
    "Ordinality social card: verifiable version control for humans and coding agents.",
    true],
  ['/how-it-works/', 'workflow', "How Ordinality works | From snapshot to signed history",
    "Follow a dashboard update through signed saves, an agent run and a selective undo. See how a reviewer checks a change from a single file.",
    'article',
    "How Ordinality works: trace signed snapshots, coding agent runs, selective undo, and proof verification.",
    true],
  ['/try/', 'try', "Try Ordinality | Prebuilt binaries, installers, container",
    "Install Ordinality 0.1.0 preview on macOS, Linux, or Windows via prebuilt binaries, installer scripts, the GHCR container, or Cargo source.",
    'article',
    "Try Ordinality 0.1.0 early developer preview on macOS, Linux, and Windows.",
    true],
  ['/pricing/', 'pricing', "Pricing | Ordinality self-hosted licensing",
    "Compare Ordinality Community (Apache-2.0), 30-day Pilot trials, self-serve Team ($49/seat/mo annual), and Enterprise offline licensing.",
    'article',
    "Ordinality pricing: Community, 30-day Pilot, self-serve Team, and Enterprise offline appliance tiers.",
    true],
  ['/portal/', 'portal', "License portal | Ordinality",
    "Authenticate as an Ordinality billing owner to manage Stripe renewals and seat updates and download ML-DSA-87 signed offline license.txt artifacts.",
    'article',
    "Ordinality license portal: manage Stripe renewals, seat updates, and ML-DSA-87 offline license downloads.",
    true],
  ['/docs/', 'docs', "Ordinality docs | Guides, Git colocation, and proof tools",
    "Browse repository docs, built-in browser walkthrough, Git colocation and proof guides, ord-tui, editors/vscode, and draft format specs.",
    'article',
    "Ordinality documentation covering guides, Git colocation, verifiable proofs, and developer tools.",
    true],
  ['/status/', 'status', "Project status | Ordinality",
    "Ordinality 0.1.0 early developer preview status for macOS, Linux, and Windows: Git colocation, ord-tui, VS Code, and draft format limits.",
    'article',
    "Ordinality 0.1.0 project status for macOS, Linux, Windows, and draft format preview boundaries.",
    true]
];
const repoDocEntries = [
  ['Repository documentation index', `${docs}/index.md`, 'Repository documentation covering tutorials, CLI reference, Git colocation, proofs, and draft file formats.'],
  ['Five-minute onboarding tutorial', `${docs}/guides/tutorial.md`, 'Step-by-step guide to initializing a repository and recording signed changes.'],
  ['Five-minute proof demo', `${docs}/guides/five-minute-demo.md`, 'End-to-end demonstration of creating and verifying portable .ocp proof bundles offline.'],
  ['CLI command reference', `${docs}/reference/cli-commands.md`, 'Reference for ord commands, flags, and ordinality.cli.v1 JSON envelopes.'],
  ['Local CLI guide', `${docs}/m2/README.md`, 'Local history, agent runs, and selective undo guide.'],
  ['Git colocation guide', `${docs}/m3/README.md`, 'Using ord init beside .git with ord git sync and ord git mapping.'],
  ['Core format specification (DRAFT)', `${docs}/format-spec/README.md`, 'Unfrozen draft file format specification.'],
  ['Interactive browser walkthrough', `${origin}${walkthrough}`, 'Zero-install client-side walkthrough built from docs/prototypes/.'],
  ['GitHub repository', repo, 'Source code, releases, ord-tui sidecar, and editors/vscode extension.']
];
const layout = read('layout.html');
const tokensCss = read('../docs/prototypes/tokens.css');
const controlStatesCss = read('../docs/prototypes/control-states.css');
const siteCss = read('site.css');
const siteCssInlined = siteCss.replace(/@import\s+["']\.\/control-states\.css["'];\s*/g, '');
const inlineStyles = `<style>${minifyCss(`${tokensCss}\n${controlStatesCss}\n${siteCssInlined}`)}</style>`;
const inlineCss = inlineStyles.slice('<style>'.length, -'</style>'.length);
const inlineScriptMatch = layout.match(/<script>([\s\S]*?)<\/script>/);
const cspHashes = {
  styleHash: `'sha256-${createHash('sha256').update(inlineCss).digest('base64')}'`,
  ...(inlineScriptMatch
    ? { scriptHash: `'sha256-${createHash('sha256').update(inlineScriptMatch[1]).digest('base64')}'` }
    : {})
};
const tryFixtures = JSON.parse(read('try-fixtures.generated.json'));
const initFixture = tryFixtures.init;
if (!initFixture || !initFixture.json) {
  throw new Error('site/try-fixtures.generated.json is missing the required init JSON fixture.');
}
function expandDocsLinks(html) {
  if (docsIsRepoBlob) {
    return html.replace(/\{\{docs\}\}\/([^\s"'<>]*)/g, (_, relPath) => {
      const [, pathPart, suffix] = relPath.match(/^([^#?]*)(.*)$/);
      if (!pathPart || pathPart === 'index.md') return `${docs}/README.md${suffix}`;
      return `${docs}/${relPath}`;
    }).replaceAll('{{docs}}', docs);
  }
  return html.replace(/\{\{docs\}\}\/([^\s"'<>]*)/g, (_, relPath) => {
    const [, pathPart, suffix] = relPath.match(/^([^#?]*)(.*)$/);
    if (!pathPart || pathPart === 'index.md' || pathPart === 'README.md') return `${docs}/${suffix}`;
    if (pathPart.endsWith('/README.md')) return `${docs}/${pathPart.slice(0, -'README.md'.length)}index.html${suffix}`;
    if (pathPart.endsWith('.md')) return `${docs}/${pathPart.slice(0, -3)}.html${suffix}`;
    return `${docs}/${relPath}`;
  }).replaceAll('{{docs}}', docs);
}
const escapeHtmlText = value => String(value)
  .replaceAll('&', '&amp;')
  .replaceAll('<', '&lt;')
  .replaceAll('>', '&gt;');
const tryInitStatusHtml = escapeHtmlText(initFixture.status);
const tryInitDiffHtml = escapeHtmlText(initFixture.diff);
const tryInitJsonPillHtml = escapeHtmlText(initFixture.json_pill || 'ok: true');
const tryInitJsonHtml = escapeHtmlText(JSON.stringify(initFixture.json, null, 2));
const manifest = {};
const publicFiles = new Map();
const assetUrls = new Map();
const workbenchAssetUrls = new Map();

function escapeHtmlAttr(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('"', '&quot;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
}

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

const homeDescription = pages[0][3];

function canonicalOrganizationNode() {
  return {
    '@type': 'Organization',
    '@id': `${origin}/#organization`,
    name: 'Ordinality Labs',
    url: `${origin}/`,
    logo: {
      '@type': 'ImageObject',
      url: `${origin}/assets/ordinality-logo.png`,
      width: 512,
      height: 512
    },
    sameAs: [repo]
  };
}

function canonicalWebsiteNode(description = homeDescription) {
  return {
    '@type': 'WebSite',
    '@id': `${origin}/#website`,
    url: `${origin}/`,
    name: 'Ordinality',
    description,
    publisher: { '@id': `${origin}/#organization` },
    inLanguage: 'en'
  };
}

function canonicalSoftwareNode() {
  return {
    '@type': ['SoftwareApplication', 'SoftwareSourceCode'],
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
  };
}

function canonicalSiteEntities(websiteDescription = homeDescription) {
  return [
    canonicalOrganizationNode(),
    canonicalWebsiteNode(websiteDescription),
    canonicalSoftwareNode()
  ];
}

function buildRouteJsonLd(path, title, description, mainHtml) {
  if (path === '/404.html') return '';
  const url = `${origin}${path}`;
  if (path === '/') {
    return renderJsonLd(canonicalSiteEntities(description));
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
      ...canonicalSiteEntities(),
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
  if (path === '/pricing/') {
    return renderJsonLd([
      {
        '@type': 'OfferCatalog',
        '@id': `${url}#catalog`,
        name: title,
        description,
        url,
        itemListElement: [
          { '@type': 'Offer', name: 'Community', price: '0', priceCurrency: 'USD', url: `${origin}/try/` },
          { '@type': 'Offer', name: 'Pilot (30-day evaluation)', price: '0', priceCurrency: 'USD', url: `${url}#pilot-trial` },
          { '@type': 'Offer', name: 'Team (per seat / month, billed annually)', price: '49', priceCurrency: 'USD', url: `${url}#pricing-configurator` },
          { '@type': 'Offer', name: 'Enterprise (per seat / month, custom annual)', price: '99', priceCurrency: 'USD', url: 'mailto:enterprise@ordinality.dev' }
        ]
      },
      breadcrumb('Pricing', url)
    ]);
  }
  if (path === '/portal/') {
    return renderJsonLd([
      ...canonicalSiteEntities(),
      {
        '@type': 'WebPage',
        '@id': `${url}#webpage`,
        name: title,
        description,
        url,
        inLanguage: 'en',
        isPartOf: { '@id': `${origin}/#website` }
      },
      breadcrumb('License portal', url)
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
    ...canonicalSiteEntities(),
    {
      '@type': 'WebApplication',
      '@id': `${url}#app`,
      name: 'Ordinality Interactive Desktop Workbench',
      url,
      applicationCategory: 'DeveloperApplication',
      operatingSystem: 'Any (Web Browser)',
      browserRequirements: 'Requires JavaScript',
      isAccessibleForFree: true,
      offers: {
        '@type': 'Offer',
        price: '0',
        priceCurrency: 'USD'
      },
      description: 'Interactive 12-view client-side Ordinality workbench backed by local static fixtures modeled on ord CLI output, with no daemon or server required.',
      publisher: { '@id': `${origin}/#organization` },
      isPartOf: { '@id': `${origin}/#website` },
      about: { '@id': `${origin}/#software` }
    },
    breadcrumb('Workbench', url)
  ]);
}

function renderNav(activePath) {
  return navItems.map(([href, label]) =>
    `<li><a href="${href}"${activePath === href ? ' aria-current="page"' : ''}>${label}</a></li>`).join('\n');
}
function renderMasthead(activePath) {
  const match = layout.match(/<header class="masthead sticky">[\s\S]*?<\/header>/);
  if (!match) throw new Error('Missing canonical <header class="masthead sticky"> in site/layout.html');
  return match[0]
    .replaceAll('{{nav}}', renderNav(activePath))
    .replaceAll('{{repo}}', repo);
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
  const processed =
    type === 'text/css'
      ? minifyCss(content)
      : type === 'text/html'
        ? minifyHtml(content)
        : content;
  const buf = Buffer.from(processed, 'utf8');
  const hash = hashBuffer(buf);
  manifest[path] = [mime, buf.byteLength, hash, immutable ? 1 : 0];
  publicFiles.set(path, buf);
  return { mime, hash, length: buf.byteLength };
}

function addStaticText(path, type, content, urlMap) {
  const mime = `${type}; charset=utf-8`;
  const processed = type === 'text/css' ? minifyCss(content) : content;
  const buf = Buffer.from(processed, 'utf8');
  const hash = hashBuffer(buf);
  const fingerprinted = fingerprintPath(path, hash);
  manifest[fingerprinted] = [mime, buf.byteLength, hash, 1];
  publicFiles.set(fingerprinted, buf);
  urlMap.set(path, fingerprinted);
  return fingerprinted;
}

function addStaticBinary(path, type, content, urlMap) {
  const hash = hashBuffer(content);
  const fingerprinted = fingerprintPath(path, hash);
  manifest[fingerprinted] = [type, content.byteLength, hash, 1];
  publicFiles.set(fingerprinted, content);
  urlMap.set(path, fingerprinted);
  return fingerprinted;
}

addStaticText('/assets/tokens.css', 'text/css', tokensCss, assetUrls);
addStaticText('/assets/control-states.css', 'text/css', controlStatesCss, assetUrls);
addStaticText('/assets/site.css', 'text/css', siteCss, assetUrls);
const siteJsSource = read('site.js');
const fixturesMarker = '/*__TRY_CLI_FIXTURES__*/ {}';
if (!siteJsSource.includes(fixturesMarker)) {
  throw new Error('site/site.js is missing the /*__TRY_CLI_FIXTURES__*/ {} placeholder.');
}
const siteJsBundled = siteJsSource.replace(fixturesMarker, () => JSON.stringify(tryFixtures));
addStaticText('/assets/site.js', 'text/javascript', minifyJs(siteJsBundled, 'site.js'), assetUrls);
addStaticText('/assets/ordinality-icon.svg', 'image/svg+xml', read('ordinality-icon.svg'), assetUrls);
addStaticBinary('/assets/ordinality-logo.png', 'image/png', readFileSync(file('ordinality-logo.png')), assetUrls);
addStaticBinary('/assets/social.jpg', 'image/jpeg', readFileSync(file('social.jpg')), assetUrls);

function rewriteAssetRefs(html) {
  let out = html;
  for (const [unhashed, fingerprinted] of assetUrls) {
    out = out.replaceAll(unhashed, fingerprinted);
  }
  return out;
}
function formatUtcDate(ms) {
  return new Date(ms).toISOString().slice(0, 10);
}
function lastModDate(relPaths) {
  const existing = relPaths.filter(rel => existsSync(new URL(rel, `file://${repoRoot}`)));
  const candidates = existing.length > 0 ? existing : relPaths;
  try {
    const raw = execFileSync(
      'git',
      ['log', '-1', '--format=%ct', '--', ...candidates],
      { cwd: repoRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }
    ).trim();
    if (/^\d+$/.test(raw)) {
      return formatUtcDate(Number(raw) * 1000);
    }
  } catch {
    // Fall through to SOURCE_DATE_EPOCH or source file mtime when Git history is unavailable.
  }
  const sourceDateEpoch = process.env.SOURCE_DATE_EPOCH?.trim();
  if (sourceDateEpoch && /^\d+$/.test(sourceDateEpoch)) {
    return formatUtcDate(Number(sourceDateEpoch) * 1000);
  }
  let latestMs = 0;
  for (const rel of existing) {
    const mtimeMs = statSync(new URL(rel, `file://${repoRoot}`)).mtimeMs;
    if (mtimeMs > latestMs) latestMs = mtimeMs;
  }
  return formatUtcDate(latestMs || Date.now());
}
const htmlEntities = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  middot: '·',
  mdash: '—',
  ndash: '–',
  rsquo: '’',
  lsquo: '‘',
  rdquo: '”',
  ldquo: '“',
  rarr: '→'
};
function decodeEntities(text) {
  return text.replace(/&(?:#(\d+)|#x([0-9a-fA-F]+)|([a-zA-Z]+));/g, (match, dec, hex, named) => {
    if (dec) return String.fromCodePoint(Number(dec));
    if (hex) return String.fromCodePoint(Number.parseInt(hex, 16));
    return Object.hasOwn(htmlEntities, named) ? htmlEntities[named] : match;
  });
}
function resolveUrl(href) {
  if (href.startsWith('/')) return `${origin}${href}`;
  return href;
}
function htmlToMarkdown(html) {
  const codeBlocks = [];
  let text = html
    .replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, '')
    .replace(/<button\b[^>]*class="[^"]*\bcopy\b[^"]*"[^>]*>[\s\S]*?<\/button>/gi, '')
    .replace(/<span\b[^>]*aria-hidden="true"[^>]*>[\s\S]*?<\/span>/gi, '')
    .replace(/<pre\b[^>]*>\s*<code\b[^>]*>([\s\S]*?)<\/code>\s*<\/pre>/gi, (_, code) => {
      const idx = codeBlocks.push(decodeEntities(code).replace(/\r\n/g, '\n').trimEnd()) - 1;
      return `\n\n@@CODEBLOCK_${idx}@@\n\n`;
    });

  // Convert HTML tables to Markdown tables.
  text = text.replace(/<table\b[^>]*>([\s\S]*?)<\/table>/gi, (_, tableHtml) => {
    const captionMatch = tableHtml.match(/<caption\b[^>]*>([\s\S]*?)<\/caption>/i);
    const rows = [];
    for (const rowMatch of tableHtml.matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr>/gi)) {
      const cells = [];
      for (const cellMatch of rowMatch[1].matchAll(/<(?:th|td)\b[^>]*>([\s\S]*?)<\/(?:th|td)>/gi)) {
        cells.push(inlineHtmlToMarkdown(cellMatch[1]).replace(/\|/g, '\\|'));
      }
      if (cells.length > 0) rows.push(cells);
    }
    const out = [];
    if (captionMatch) {
      const caption = inlineHtmlToMarkdown(captionMatch[1]);
      if (caption) out.push(`**${caption}**`, '');
    }
    if (rows.length > 0) {
      out.push(`| ${rows[0].join(' | ')} |`);
      out.push(`| ${rows[0].map(() => '---').join(' | ')} |`);
      for (const row of rows.slice(1)) {
        out.push(`| ${row.join(' | ')} |`);
      }
    }
    return `\n\n${out.join('\n')}\n\n`;
  });

  // Convert definition list pairs (<dt>/<dd>) to Markdown bullets.
  text = text.replace(
    /<dt\b[^>]*>([\s\S]*?)<\/dt>\s*<dd\b[^>]*>([\s\S]*?)<\/dd>/gi,
    (_, dt, dd) => `\n- **${inlineHtmlToMarkdown(dt)}**: ${inlineHtmlToMarkdown(dd)}\n`
  );

  // Convert headings (shifted by 2 levels inside each page section).
  text = text.replace(/<h([1-4])\b[^>]*>([\s\S]*?)<\/h\1>/gi, (_, level, inner) => {
    const hashes = '#'.repeat(Math.min(6, Number(level) + 2));
    return `\n\n${hashes} ${inlineHtmlToMarkdown(inner)}\n\n`;
  });

  // Convert list items.
  text = text.replace(/<li\b[^>]*>([\s\S]*?)<\/li>/gi, (_, inner) => {
    const item = inlineHtmlToMarkdown(inner);
    return item ? `\n- ${item}` : '';
  });

  // Convert paragraphs and figure captions.
  text = text.replace(/<(?:p|figcaption)\b[^>]*>([\s\S]*?)<\/(?:p|figcaption)>/gi, (_, inner) => {
    const body = inlineHtmlToMarkdown(inner);
    return body ? `\n\n${body}\n\n` : '';
  });

  // Convert remaining inline elements and strip residual block tags.
  text = text
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(?:div|section|article|aside|figure|ul|ol|dl|noscript|button)>/gi, '\n')
    .replace(/<a\b[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi, (_, href, label) => {
      const cleanLabel = inlineHtmlToMarkdown(label);
      return cleanLabel ? `[${cleanLabel}](${resolveUrl(href)})` : resolveUrl(href);
    })
    .replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, (_, code) => `\`${decodeEntities(code).trim()}\``)
    .replace(/<(?:strong|b)\b[^>]*>([\s\S]*?)<\/(?:strong|b)>/gi, (_, inner) => `**${inlineHtmlToMarkdown(inner)}**`)
    .replace(/<em\b[^>]*>([\s\S]*?)<\/em>/gi, (_, inner) => `*${inlineHtmlToMarkdown(inner)}*`)
    .replace(/<[^>]+>/g, ' ');

  text = decodeEntities(text)
    .split('\n')
    .map(line => line.replace(/[ \t]+/g, ' ').trim())
    .join('\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  return text.replace(/@@CODEBLOCK_(\d+)@@/g, (_, idx) => `\`\`\`\n${codeBlocks[Number(idx)]}\n\`\`\``);
}
function inlineHtmlToMarkdown(html) {
  return decodeEntities(
    html
      .replace(/<a\b[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi, (_, href, label) => {
        const cleanLabel = inlineHtmlToMarkdown(label);
        return cleanLabel ? `[${cleanLabel}](${resolveUrl(href)})` : resolveUrl(href);
      })
      .replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, (_, code) => `\`${decodeEntities(code).trim()}\``)
      .replace(/<(?:strong|b)\b[^>]*>([\s\S]*?)<\/(?:strong|b)>/gi, (_, inner) => `**${inlineHtmlToMarkdown(inner)}**`)
      .replace(/<em\b[^>]*>([\s\S]*?)<\/em>/gi, (_, inner) => `*${inlineHtmlToMarkdown(inner)}*`)
      .replace(/<[^>]+>/g, ' ')
  ).replace(/\s+/g, ' ').trim();
}
function buildLlmsTxt() {
  const pageLinks = [
    ...pages.map(([path, , title, description]) => `- [${title}](${origin}${path}): ${description}`),
    `- [Ordinality Workbench](${origin}/workbench/): Interactive 12-view browser workbench running on local static fixtures modeled on ord CLI output.`
  ];
  const resourceLinks = [
    ...repoDocEntries.map(([title, url, description]) => `- [${title}](${resolveUrl(url)}): ${description}`),
    `- [Full site content](${origin}/llms-full.txt): Complete plain-text Markdown rendering of all public pages on ordinality.dev.`
  ];
  return [
    '# Ordinality',
    '',
    `> ${pages[0][3]}`,
    '',
    '## Pages',
    '',
    ...pageLinks,
    '',
    '## Documentation & Resources',
    '',
    ...resourceLinks,
    ''
  ].join('\n');
}
function buildLlmsFullTxt(renderedPages) {
  const sections = renderedPages.map(({ path, title, description, html }) => {
    const mainMatch = html.match(/<main\b[^>]*>([\s\S]*?)<\/main>/i);
    const mainMarkdown = htmlToMarkdown(mainMatch ? mainMatch[1] : '');
    return [
      `## ${title}`,
      '',
      `URL: ${origin}${path}`,
      '',
      description,
      '',
      mainMarkdown
    ].join('\n');
  });
  return [
    '# Ordinality',
    '',
    `> ${pages[0][3]}`,
    '',
    `Site: ${origin}/`,
    `Repository: ${repo}`,
    `Documentation: ${docs}/index.md`,
    `Walkthrough: ${resolveUrl(walkthrough)}`,
    '',
    sections.join('\n\n---\n\n'),
    ''
  ].join('\n');
}
function renderPage(path, id, title, description, ogType = '', ogImageAlt = '', interactive = false) {
  const nav = renderNav(path);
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
      .replaceAll('{{try_init_status}}', () => tryInitStatusHtml)
      .replaceAll('{{try_init_diff}}', () => tryInitDiffHtml)
      .replaceAll('{{try_init_json_pill}}', () => tryInitJsonPillHtml)
      .replaceAll('{{try_init_json}}', () => tryInitJsonHtml);
  }
  const jsonld = buildRouteJsonLd(path, title, description, mainHtml);
  const scripts = interactive ? '\n  <script defer src="/assets/site.js"></script>' : '';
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
    styles: inlineStyles,
    scripts,
    jsonld,
    main: mainHtml
  };
  return rewriteAssetRefs(layout.replace(/\{\{(\w+)\}\}/g, (_, key) => parts[key]));
}
const renderedPages = [];
for (const [path, id, title, description, ogType, ogImageAlt, interactive] of pages) {
  const html = renderPage(path, id, title, description, ogType, ogImageAlt, interactive);
  addText(path, 'text/html', html);
  renderedPages.push({ path, id, title, description, html });
}
addText('/404.html', 'text/html', renderPage(
  '/404.html',
  '404',
  'Page not found | Ordinality',
  'The requested page could not be found on ordinality.dev.'
));
addText('/robots.txt', 'text/plain', `User-agent: *\nAllow: /\nSitemap: ${origin}/sitemap.xml\n`);
addText('/llms.txt', 'text/plain', buildLlmsTxt());
addText('/llms-full.txt', 'text/plain', buildLlmsFullTxt(renderedPages));

// Bundle runtime /workbench/ core CSS, deferred core JS, and lazy view/fixture chunks
// with content-hashed immutable URLs. Legacy standalone prototype HTML files
// (Home.html, HowItWorks.html, TryIt.html) are excluded from the Worker asset map and
// handled via 308 redirects in handler.mjs.
const protoDir = new URL('../docs/prototypes/', import.meta.url);
const readProto = name => readFileSync(new URL(name, protoDir), 'utf8');

const workbenchCoreCssFiles = [
  'tokens.css',
  'control-states.css',
  'styles.css',
  'workbench-layout.css',
  'workbench-controls.css',
  'workbench-extensions.css',
  'interactive-readouts.css'
];

const workbenchLazyCssChunks = {
  'cli-drawer': ['cli-drawer.css', 'cli-drawer-autocomplete.css'],
  'pr-workbench': ['pr-workbench.css', 'pr-workbench-readouts.css'],
  'workbench-views': [
    'view-conflict-resolver.css',
    'view-bridge-proofs.css',
    'view-offline-proofs.css',
    'view-more-secondary.css',
    'workbench-views.css',
    'workbench-secondary-views.css'
  ],
  'workbench-agent-rehearsal': ['workbench-agent-rehearsal.css'],
  'walkthrough-chrome': ['walkthrough-chrome.css']
};

const workbenchCoreJsFiles = [
  'cli-envelope.js',
  'ord-cli-builders.js',
  'live-announcer.js',
  'focus-manager.js',
  'aria-state.js',
  'keyboard-widgets.js',
  'command-router.js',
  'home-fixtures.js',
  'hunk-selection.js',
  'workbench-controls.js',
  'home-workbench.js',
  'fixtures.js',
  'repo-fixtures.js',
  'shell-bus.js',
  'shell-state-cache.js',
  'app.js'
];

const workbenchLazyChunks = {
  'app-view-adapters': [
    'app-view-adapters.js'
  ],
  'hunk-patch-engine': [
    'hunk-patch-engine.js'
  ],
  'proof-eval': [
    'fixtures-offline-proofs.js',
    'view-offline-proofs-eval.js'
  ],
  'view-conflict-resolver': [
    'fixtures-conflict-resolver.js',
    'resolver-receipt.js',
    'view-conflict-resolver.js'
  ],
  'view-git-bridge': [
    'fixtures-git-bridge.js',
    'view-git-bridge.js'
  ],
  'view-offline-proofs': [
    'view-offline-proofs.js'
  ],
  'view-action-log': [
    'fixtures-action-log.js',
    'action-log-controls.js',
    'view-action-log.js'
  ],
  'view-rehearsal-matrix': [
    'fixtures-rehearsal.js',
    'view-rehearsal-matrix.js'
  ],
  'workbench-extensions': [
    'workbench-extensions.js'
  ],
  'pr-workbench': [
    'pr-fixtures.js',
    'pr-workbench-comments.js',
    'pr-workbench-cli.js',
    'pr-workbench.js'
  ],
  'view-agent-ops': [
    'fixtures-agent-ops.js',
    'view-agent-controls.js',
    'view-agent-cli.js',
    'view-agent-events.js',
    'view-agent-ops.js'
  ],
  'view-trust-hosted': [
    'fixtures-trust-hosted.js',
    'view-trust-hosted-controls.js',
    'view-trust-hosted-cli.js',
    'view-trust-hosted-events.js',
    'view-trust-hosted.js'
  ],
  'cli-drawer': [
    'command-router-help.js',
    'cli-drawer-autocomplete.js',
    'cli-drawer.js'
  ],
  'workbench-controls-cmds': [
    'repo-doctor.js',
    'workbench-branches-history.js',
    'workbench-controls-cmds.js'
  ],
  'repo-fixtures-auth-v2': [
    'home-fixtures-auth-v2.js',
    'repo-fixtures-auth-v2.js'
  ],
  'repo-fixtures-core-sdk': [
    'home-fixtures-core-sdk.js',
    'repo-fixtures-core-sdk.js'
  ]
};
function prerenderInitialWorkingCopy() {
  const sandbox = { window: null };
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(readProto('cli-envelope.js'), sandbox, { filename: 'cli-envelope.js' });
  vm.runInContext(readProto('home-fixtures.js'), sandbox, { filename: 'home-fixtures.js' });
  const fixtures = sandbox.HOME_WORKBENCH_FIXTURES;
  const repoId = fixtures.defaultRepoId || 'my-team/app-repo@main';
  const repoData = fixtures.repoWorkspaces[repoId];
  const revIdx = typeof repoData.defaultRevisionIndex === 'number' ? repoData.defaultRevisionIndex : fixtures.defaultRevisionIndex;
  const rev = repoData.revisions[revIdx];
  const fileOrder = repoData.fileOrder || fixtures.fileOrder;
  const selectedFile = rev.defaultFile || fileOrder[0];
  const entry = rev.files[selectedFile];
  const hunksHtml = (entry.hunks || [])
    .map((hunk, idx) => {
      const statusBadgeId = idx === 0 ? ' id="hunk-status-badge"' : '';
      const revertBtnId = idx === 0 ? ' id="btn-revert-hunk"' : '';
      const linesWrapId = idx === 0 ? ' id="wc-diff-lines"' : '';
      const selectCtrl =
        hunk.status === 'modified'
          ? `<label class="hunk-select-label"><input type="checkbox" class="hunk-select-checkbox" data-hunk-id="${escapeHtmlAttr(hunk.id)}" checked aria-label="Select hunk ${escapeHtmlAttr(hunk.header)} for patch operation">Select</label>`
          : '';
      const linesHtml = (hunk.lines || [])
        .map(line => {
          const oldCls = line.type === 'del' ? 'line-num is-del' : 'line-num';
          const newCls = line.type === 'add' ? 'line-num is-add' : 'line-num';
          const oldTxt = line.oldLine !== null ? String(line.oldLine) : '';
          const newTxt = line.newLine !== null ? String(line.newLine) : '';
          return `<div class="diff-line diff-line-${escapeHtmlAttr(line.type)}"><span class="${oldCls}">${oldTxt}</span><span class="${newCls}">${newTxt}</span><span class="line-code">${escapeHtmlText(line.text)}</span></div>`;
        })
        .join('');
      return (
        `<div class="hunk-block" data-hunk-id="${escapeHtmlAttr(hunk.id)}">` +
        `<div class="hunk-header">` +
        `<div class="hunk-header-left"><span class="hunk-range">${escapeHtmlText(hunk.header)}</span>` +
        `<span class="hunk-status-pill is-${escapeHtmlAttr(hunk.status)}" data-hunk-status="${escapeHtmlAttr(hunk.status)}"${statusBadgeId}>${escapeHtmlText(hunk.status.toUpperCase())}</span></div>` +
        `<div class="hunk-actions">${selectCtrl}<button type="button" class="btn-hunk btn-hunk-revert"${revertBtnId} data-hunk-action="revert">${hunk.status === 'reverted' ? 'Restore Hunk' : 'Revert Hunk'}</button></div>` +
        `</div>` +
        `<div class="diff-lines${hunk.status === 'reverted' ? ' is-reverted' : ''}"${linesWrapId}>${linesHtml}</div>` +
        `</div>`
      );
    })
    .join('');
  const repoMeta = (fixtures.repositories || []).find(r => r.id === repoId) || {};
  const changes = [];
  const conflicts = [];
  fileOrder.forEach(p => {
    const f = rev.files[p];
    if (!f) return;
    if (f.status === 'M') changes.push({ path: p, kind: 'modified' });
    else if (f.status === 'C') conflicts.push({ path: p, kind: 'content' });
  });
  const statusOutput = sandbox.OrdCliEnvelope.buildStatus({
    working_copy: rev.changeId,
    parent: (rev.parents && rev.parents[0]) || null,
    branch: repoMeta.branch || repoData.branch || 'main',
    changes,
    conflicts
  });
  return { revId: rev.id, filePath: selectedFile, diffHtml: hunksHtml, statusOutput };
}

function packageWorkbenchIndex(rawHtml, coreCssUrl, coreJsUrl, ssrInit) {
  const headerRe = /<header class="topbar unified-header wb-topbar"[^>]*>([\s\S]*?)<\/header>/;
  const headerMatch = rawHtml.match(headerRe);
  if (!headerMatch) {
    throw new Error('Missing expected workbench header in docs/prototypes/index.html');
  }
  const subbarInner = headerMatch[1]
    .replace(/<div class="header-row-1-left wb-topbar-group">[\s\S]*?<\/div>\s*/, '')
    .replace(/\s*<a href="HowItWorks\.html">[^<]*<\/a>/g, '')
    .replace(/\s*<a href="TryIt\.html">[^<]*<\/a>/g, '');

  const subbarHtml = `<div class="workbench-subbar unified-header wb-topbar" data-purpose="workbench-subbar" role="region" aria-label="Workbench controls">${subbarInner}</div>`;
  const mastheadHtml = renderMasthead('/workbench/');

  const stylesheetRe = /\s*<link\s+rel="stylesheet"\s+href="\.\/[^"]+\.css"\s*>/g;
  const scriptRe = /\s*<script\s+src="\.\/[^"]+\.js"><\/script>/g;
  let coreCssInserted = false;
  let coreJsInserted = false;

  const workbenchTitle = 'Ordinality Workbench | Interactive browser walkthrough';
  const workbenchDescription =
    'Explore Ordinality in your browser: inspect working-copy diffs, review signed agent runs, try selective undo, and verify proofs interactively.';
  const workbenchHead = [
    `<title>${workbenchTitle}</title>`,
    `  <meta name="description" content="${workbenchDescription}">`,
    '  <meta name="theme-color" content="#F8FAFC">',
    `  <link rel="canonical" href="${origin}/workbench/">`,
    '  <link rel="icon" href="/assets/ordinality-icon.svg" type="image/svg+xml">',
    '  <meta property="og:type" content="website">',
    '  <meta property="og:locale" content="en_US">',
    '  <meta property="og:site_name" content="Ordinality">',
    `  <meta property="og:url" content="${origin}/workbench/">`,
    `  <meta property="og:title" content="${workbenchTitle}">`,
    `  <meta property="og:description" content="${workbenchDescription}">`,
    `  <meta property="og:image" content="${origin}/assets/social.jpg">`,
    '  <meta property="og:image:type" content="image/jpeg">',
    '  <meta property="og:image:width" content="1200">',
    '  <meta property="og:image:height" content="630">',
    '  <meta property="og:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">',
    '  <meta name="twitter:card" content="summary_large_image">',
    `  <meta name="twitter:title" content="${workbenchTitle}">`,
    `  <meta name="twitter:description" content="${workbenchDescription}">`,
    `  <meta name="twitter:image" content="${origin}/assets/social.jpg">`,
    '  <meta name="twitter:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">'
  ].join('\n');

  const diffContainerTarget = '<div class="unified-diff-view wb-2d-scroll" data-purpose="unified-diff-view" id="diff-container" tabindex="0" role="region" aria-label="File diff code"></div>';
  const diffContainerPrerendered = `<div class="unified-diff-view wb-2d-scroll" data-purpose="unified-diff-view" id="diff-container" data-ssr-rev="${escapeHtmlAttr(ssrInit.revId)}" data-ssr-file="${escapeHtmlAttr(ssrInit.filePath)}" tabindex="0" role="region" aria-label="File diff for ${escapeHtmlAttr(ssrInit.filePath)} at ${escapeHtmlAttr(ssrInit.revId)}">${ssrInit.diffHtml}</div>`;
  const cmdPreTarget = '<pre class="command-output-pre" id="command-output-pre" tabindex="0" role="region" aria-label="Command output"></pre>';
  const cmdPrePrerendered = `<pre class="command-output-pre" id="command-output-pre" tabindex="0" role="region" aria-label="Command output">${escapeHtmlText(ssrInit.statusOutput)}</pre>`;
  if (!rawHtml.includes(diffContainerTarget) || !rawHtml.includes(cmdPreTarget)) {
    throw new Error('Failed to locate #diff-container or #command-output-pre in docs/prototypes/index.html for pre-rendering');
  }

  const bundledHtml = minifyHtml(
    rewriteAssetRefs(
      rawHtml
        .replace('<html lang="en">', '<html lang="en" class="has-sticky-header">')
        .replace(/<title>[^<]*<\/title>/, workbenchHead)
        .replace('</head>', `${buildWorkbenchJsonLd()}</head>`)
        .replace(headerRe, mastheadHtml)
        .replace(
          '<main id="main-content" tabindex="-1">',
          `<main id="main-content" tabindex="-1">\n      ${subbarHtml}`
        )
        .replaceAll('src="./ordinality-icon.svg"', 'src="/assets/ordinality-icon.svg"')
        .replaceAll('href="HowItWorks.html"', 'href="/how-it-works/"')
        .replaceAll('href="TryIt.html"', 'href="/try/"')
        .replace(
          '<div class="shell-footer-links">',
          '<div class="shell-footer-links">\n          <a href="/">Home</a>\n          <a href="/docs/">Docs</a>\n          <a href="/status/">Project status</a>'
        )
        .replace(diffContainerTarget, () => diffContainerPrerendered)
        .replace(cmdPreTarget, () => cmdPrePrerendered)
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
    )
  );

  if (!coreCssInserted || !coreJsInserted) {
    throw new Error('Failed to rewrite workbench core stylesheet or script tags in docs/prototypes/index.html');
  }
  if (/href=["']index\.html(?:#[^"']*)?["']/.test(bundledHtml)) {
    throw new Error('docs/prototypes/index.html contains non-canonical index.html workbench link(s); use hash routes instead.');
  }
  return bundledHtml;
}

if (existsSync(new URL('index.html', protoDir))) {
  const coreCssRaw = [
    ...workbenchCoreCssFiles.map(name =>
      readProto(name).replaceAll('@import "./tokens.css";', '').replaceAll('@import "./control-states.css";', '')
    ),
    read('workbench-masthead.css')
  ].join('\n');
  const coreCssUrl = addStaticText(
    '/workbench/workbench-core.css',
    'text/css',
    coreCssRaw,
    workbenchAssetUrls
  );

  const styleUrlMap = {};
  for (const [styleName, files] of Object.entries(workbenchLazyCssChunks)) {
    const styleRaw = files
      .map(name => readProto(name).replaceAll('@import "./tokens.css";', '').replaceAll('@import "./control-states.css";', ''))
      .join('\n');
    styleUrlMap[styleName] = addStaticText(
      `/workbench/chunks/${styleName}.css`,
      'text/css',
      styleRaw,
      workbenchAssetUrls
    );
  }

  const chunkUrlMap = {};
  for (const [chunkName, files] of Object.entries(workbenchLazyChunks)) {
    const chunkRaw = files.map(name => `${readProto(name)}\n;`).join('\n');
    chunkUrlMap[chunkName] = addStaticText(
      `/workbench/chunks/${chunkName}.js`,
      'text/javascript',
      minifyJs(chunkRaw, `chunks/${chunkName}.js`),
      workbenchAssetUrls
    );
  }

  const chunkLoaderSnippet = `(function(global){'use strict';var CHUNKS=${JSON.stringify(chunkUrlMap)};var STYLES=${JSON.stringify(styleUrlMap)};var inflight=Object.create(null);var loaded=Object.create(null);var styleInflight=Object.create(null);var styleLoaded=Object.create(null);function loadChunk(name){if(loaded[name])return Promise.resolve();if(inflight[name])return inflight[name];var url=CHUNKS[name];if(!url)return Promise.resolve();inflight[name]=new Promise(function(resolve,reject){var s=document.createElement('script');s.src=url;s.async=true;s.onload=function(){loaded[name]=true;resolve();};s.onerror=function(){delete inflight[name];reject(new Error('Failed to load workbench chunk: '+name));};document.head.appendChild(s);});return inflight[name];}function loadStyle(name){if(styleLoaded[name])return Promise.resolve();if(styleInflight[name])return styleInflight[name];var url=STYLES[name];if(!url)return Promise.resolve();styleInflight[name]=new Promise(function(resolve,reject){var l=document.createElement('link');l.rel='stylesheet';l.href=url;l.onload=function(){styleLoaded[name]=true;resolve();};l.onerror=function(){delete styleInflight[name];reject(new Error('Failed to load workbench style: '+name));};document.head.appendChild(l);});return styleInflight[name];}global.OrdWorkbenchLoader={chunks:CHUNKS,styles:STYLES,loadChunk:loadChunk,loadStyle:loadStyle,isLoaded:function(name){return Boolean(loaded[name]);},isStyleLoaded:function(name){return Boolean(styleLoaded[name]);}};})(window);\n`;

  const coreJsRaw =
    chunkLoaderSnippet + workbenchCoreJsFiles.map(name => `${readProto(name)}\n;`).join('\n');
  const coreJsUrl = addStaticText(
    '/workbench/workbench-core.js',
    'text/javascript',
    minifyJs(coreJsRaw, 'workbench-core.js'),
    workbenchAssetUrls
  );

  const rawIndexHtml = readProto('index.html');
  const ssrInit = prerenderInitialWorkingCopy();
  addText('/workbench/', 'text/html', packageWorkbenchIndex(rawIndexHtml, coreCssUrl, coreJsUrl, ssrInit));
}

const workbenchSourcePaths = [
  'docs/prototypes/index.html',
  ...workbenchCoreCssFiles.map(name => `docs/prototypes/${name}`),
  ...Object.values(workbenchLazyCssChunks).flat().map(name => `docs/prototypes/${name}`),
  ...workbenchCoreJsFiles.map(name => `docs/prototypes/${name}`),
  ...Object.values(workbenchLazyChunks).flat().map(name => `docs/prototypes/${name}`)
];
const sitemapRoutes = [
  ...pages.map(([path, id]) => [path, [`site/${id}.html`, 'site/layout.html']]),
  ['/workbench/', workbenchSourcePaths]
];
addText('/sitemap.xml', 'application/xml', `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${sitemapRoutes.map(([path, sources]) => `  <url><loc>${origin}${path}</loc><lastmod>${lastModDate(sources)}</lastmod></url>`).join('\n')}
</urlset>`);

// The live Worker serves an explicit route manifest backed by Cloudflare Workers Static Assets.
if (process.env.ORD_SKIP_WORKER_WRITE !== '1') {
  const distDir = fileURLToPath(file('dist/'));
  const publicDir = resolve(distDir, 'public');
  rmSync(publicDir, { recursive: true, force: true });
  mkdirSync(publicDir, { recursive: true });
  for (const [route, buf] of publicFiles) {
    const outPath = resolve(publicDir, routeToPublicPath(route));
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, buf);
  }
  const assetRedirects = Object.fromEntries(assetUrls);
  const handlerSource = minifyJs(read('handler.mjs'), 'handler.mjs', { isModule: true });
  writeFileSync(
    file('dist/worker.mjs'),
    `${handlerSource}\nconst manifest=${JSON.stringify(manifest)};\nexport const cspHashes=${JSON.stringify(cspHashes)};\nexport const routes=Object.fromEntries(Object.entries(manifest).map(([path,[type]])=>[path,type]));\nexport const assetRedirects=${JSON.stringify(assetRedirects)};\nexport default createHandler(manifest, cspHashes, assetRedirects);\n`
  );
  console.log('Packaged', Object.keys(manifest).join(' '));
}

function escapeInlineScript(jsText) {
  return jsText
    .replace(/<\/script/gi, '<\\/script')
    .replace(/[\u2600-\u27BF]/g, ch => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

const standalonePages = [
  [
    'HowItWorks.html',
    'workflow',
    'How Ordinality works | From snapshot to signed history',
    'Follow a dashboard update through signed saves, an agent run and a selective undo. See how a reviewer checks a change from a single file.'
  ],
  [
    'TryIt.html',
    'try',
    'Try Ordinality | Prebuilt binaries, installers, container',
    'Install Ordinality 0.1.0 preview on macOS, Linux, or Windows via prebuilt binaries, installer scripts, the GHCR container, or Cargo source.'
  ]
];

const standaloneNavItems = [
  ['HowItWorks.html', 'How it works'],
  ['TryIt.html', 'Try it'],
  [`${docs}/index.md`, 'Docs'],
  ['index.html#working-copy', 'Workbench']
];

const iconSvgDataUri = `data:image/svg+xml;base64,${Buffer.from(read('ordinality-icon.svg'), 'utf8').toString('base64')}`;
const standaloneSiteCss = minifyCss(
  read('site.css').replace(/^\s*@import\s+["']\.\/control-states\.css["'];\s*$/gm, '')
);
const standaloneSiteJs = escapeInlineScript(
  minifyJs(
    siteJsBundled.replace(/\/\* @status-only-start \*\/[\s\S]*?\/\* @status-only-end \*\//g, ''),
    'standalone-site.js'
  )
).trim();

function rewriteStandaloneLinks(html) {
  return html
    .replaceAll('href="/how-it-works/"', 'href="HowItWorks.html"')
    .replaceAll('href="/try/"', 'href="TryIt.html"')
    .replaceAll('href="/pricing/"', `href="${origin}/pricing/"`)
    .replaceAll('href="/portal/"', `href="${origin}/portal/"`)
    .replaceAll('href="/docs/"', `href="${docs}/index.md"`)
    .replaceAll('href="/status/"', `href="${repo}#important-limitations"`)
    .replaceAll('href="/workbench/#', 'href="index.html#')
    .replaceAll('data-wf-href="/workbench/#', 'data-wf-href="index.html#')
    .replaceAll('data-wb-href="/workbench/#', 'data-wb-href="index.html#')
    .replaceAll('href="/workbench/"', 'href="index.html#working-copy"');
}

function renderStandalonePrototype(fileName, id, title, description) {
  const nav = standaloneNavItems
    .map(
      ([href, label]) =>
        `<li><a href="${href}"${href === fileName ? ' aria-current="page"' : ''}>${label}</a></li>`
    )
    .join('\n');
  const escapedTitle = escapeHtmlAttr(title);
  const escapedDescription = escapeHtmlAttr(description);
  let mainHtml = expandDocsLinks(read(`${id}.html`))
    .replaceAll('{{repo}}', repo)
    .replaceAll('{{walkthrough}}', 'index.html#working-copy');
  if (id === 'try') {
    mainHtml = mainHtml
      .replaceAll('{{try_init_status}}', () => tryInitStatusHtml)
      .replaceAll('{{try_init_diff}}', () => tryInitDiffHtml)
      .replaceAll('{{try_init_json_pill}}', () => tryInitJsonPillHtml)
      .replaceAll('{{try_init_json}}', () => tryInitJsonHtml);
  }
  mainHtml = rewriteStandaloneLinks(mainHtml);

  const standaloneStyles =
    `<link rel="stylesheet" href="./tokens.css">\n` +
    `  <link rel="stylesheet" href="./control-states.css">\n` +
    `  <style>\n${standaloneSiteCss}\n  </style>`;
  const parts = {
    id,
    nav,
    title: escapedTitle,
    description: escapedDescription,
    path: fileName,
    origin,
    repo,
    docs,
    walkthrough: 'index.html#working-copy',
    seoHead: '',
    styles: standaloneStyles,
    scripts: '',
    jsonld: '',
    main: mainHtml
  };

  let html = layout.replace(/\{\{(\w+)\}\}/g, (_, key) => {
    if (!(key in parts)) {
      throw new Error(`renderStandalonePrototype: missing layout placeholder {{${key}}}`);
    }
    return parts[key];
  });
  html = html
    .replaceAll('/assets/ordinality-icon.svg', iconSvgDataUri)
    .replace('<a class="skip" href="#main">Skip to content</a>', '<a class="skip skip-link" href="#main-content">Skip to content</a>')
    .replace('<a class="brand" href="/">', '<a class="brand" href="index.html#working-copy">')
    .replace('<main id="main" tabindex="-1">', '<main id="main-content" tabindex="-1">')
    .replace('<footer class="wrap">', '<footer class="wrap" data-prototype-disclosure="static-preview">')
    .replace('<span>Ordinality</span>', '<span>Ordinality &middot; Static prototype backed by simulated local fixtures</span>')
    .replace('href="/pricing/"', `href="${origin}/pricing/"`)
    .replace('href="/portal/"', `href="${origin}/portal/"`)
    .replace('href="/status/"', `href="${repo}#important-limitations"`)
    .replace('</body>', `  <script>\n${standaloneSiteJs}\n  </script>\n</body>`)
    .replace(/^[ \t]+$/gm, '');

  return `${minifyHtml(html)}\n`;
}

if (process.env.ORD_SKIP_STANDALONE_WRITE !== '1') {
  const standaloneOutDir = process.env.ORD_STANDALONE_OUT_DIR
    ? new URL(
        process.env.ORD_STANDALONE_OUT_DIR.endsWith('/')
          ? process.env.ORD_STANDALONE_OUT_DIR
          : `${process.env.ORD_STANDALONE_OUT_DIR}/`,
        `file://${process.cwd()}/`
      )
    : protoDir;
  if (process.env.ORD_STANDALONE_OUT_DIR) {
    mkdirSync(standaloneOutDir, { recursive: true });
  }
  if (existsSync(standaloneOutDir)) {
    for (const [fileName, id, title, description] of standalonePages) {
      writeFileSync(
        new URL(fileName, standaloneOutDir),
        renderStandalonePrototype(fileName, id, title, description)
      );
    }
  }
}
