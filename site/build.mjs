import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { routeToPublicPath } from './assets_shim.mjs';
import { buildMarketingJsBundles, buildRouteStyles, routeScriptUrls } from './build_bundles.mjs';
import { guardShallowGitHistory, lastModDate } from './build_lastmod.mjs';
import { createJsonLdBuilders } from './build_jsonld.mjs';
import { buildLlmsFullTxt, buildLlmsTxt } from './build_llms.mjs';
import { writeStandalonePrototypes } from './build_standalone.mjs';
import { bundleWorkbench, workbenchCoreCssFiles, workbenchCoreJsFiles, workbenchLazyChunks, workbenchLazyCssChunks } from './build_workbench.mjs';
import { applyBillingPlaceholders, resolveBillingConfig } from './build_billing.mjs';
import { minifyCss, minifyHtml, minifyJs } from './minify.mjs';
import { loadSocialCards } from './social_cards.mjs';

const file = name => new URL(name, import.meta.url);
const repoRoot = fileURLToPath(new URL('../', import.meta.url));
const read = name => readFileSync(file(name), 'utf8');
const origin = 'https://ordinality.dev';
const repo = 'https://github.com/Ordinality-Labs/ordinality';
const defaultDocs = 'https://github.com/Ordinality-Labs/ordinality/blob/main/docs';
const docs = (process.env.DOCS_BASE_URL || defaultDocs).replace(/\/+$/, '');
const docsIsRepoBlob = docs.includes('/blob/');
const { billingOrigin, billingMode } = resolveBillingConfig();
const walkthrough = '/workbench/';
const navItems = [['/how-it-works/', 'How it works'], ['/try/', 'Try it'], ['/pricing/', 'Pricing'], ['/docs/', 'Docs'], ['/status/', 'Status'], ['/workbench/', 'Workbench']];
const { cards: socialCards, byRoute: socialCardsByRoute, getSocialCard } = loadSocialCards(import.meta.url);
const pages = [
  ['/', 'home', "Ordinality | Verifiable VCS for humans and coding agents",
    "See what you and your coding agent changed, undo a single task cleanly, and share a signed verifiable record of the work with any reviewer.", 'website'],
  ['/how-it-works/', 'workflow', "How Ordinality works | From snapshot to signed history",
    "Follow a dashboard update through signed saves, an agent run and a selective undo. See how a reviewer checks a change from a single file.", 'article'],
  ['/try/', 'try', "Try Ordinality | Prebuilt binaries, installers, container",
    "Install Ordinality 0.1.0 preview on macOS, Linux, or Windows via prebuilt binaries, installer scripts, the GHCR container, or Cargo source.", 'article'],
  ['/pricing/', 'pricing', "Pricing | Ordinality self-hosted licensing",
    "Compare Ordinality Community (Apache-2.0), 30-day Pilot evaluation, Team ($49/seat/mo annual), and Enterprise offline appliance licensing.", 'article'],
  ['/portal/', 'portal', "License portal | Ordinality",
    "Manage Ordinality offline license.txt installation, remote HTTPS hot reload, and billing owner portal access when self-serve billing is enabled.", 'article'],
  ['/docs/', 'docs', "Ordinality docs | Guides, Git colocation, and proof tools",
    "Browse Ordinality guides, Git colocation, CI verification actions, ord-tui, ord-mcp, editors/vscode, editors/neovim, demos, and format specs.", 'article'],
  ['/status/', 'status', "Project status | Ordinality",
    "Ordinality 0.1.0 preview status for macOS, Linux, Windows: CI verification actions, ord-tui, ord-mcp, editors/neovim, and sandbox caveats.", 'article']
].map(p => [...p, getSocialCard(p[0]).alt, true]);
const blob = `${repo}/blob/main`;
function expandDocsLinks(html) {
  return html.replace(/\{\{docs\}\}\/([^\s"'<>]*)/g, (_, relPath) => {
    const [, pathPart, suffix] = relPath.match(/^([^#?]*)(.*)$/);
    if (docsIsRepoBlob) return !pathPart || pathPart === 'index.md' ? `${docs}/README.md${suffix}` : `${docs}/${relPath}`;
    if (!pathPart || pathPart === 'index.md' || pathPart === 'README.md') return `${docs}/${suffix}`;
    if (pathPart.endsWith('/README.md')) return `${docs}/${pathPart.slice(0, -9)}index.html${suffix}`;
    if (pathPart.endsWith('.md')) return `${docs}/${pathPart.slice(0, -3)}.html${suffix}`;
    return `${docs}/${relPath}`;
  }).replaceAll('{{docs}}', docs);
}
const docsIndexUrl = expandDocsLinks('{{docs}}/index.md');
const repoDocEntries = [
  ['Repository documentation index', docsIndexUrl, 'Repository documentation covering tutorials, CLI reference, Git colocation, proofs, and draft file formats.'],
  ['Five-minute onboarding tutorial', `${docs}/guides/tutorial.md`, 'Step-by-step guide to initializing a repository and recording signed changes.'],
  ['Five-minute proof demo', `${docs}/guides/five-minute-demo.md`, 'End-to-end demonstration of creating and verifying portable .ocp proof bundles offline.'],
  ['Parallel agents sandbox demo (examples/parallel-agents-demo)', `${blob}/examples/parallel-agents-demo/README.md`, 'Runnable local multi-agent workspace and guardrail demo.'],
  ['CLI command reference', `${docs}/reference/cli-commands.md`, 'Reference for ord commands, flags, and ordinality.cli.v1 JSON envelopes.'],
  ['Local CLI guide', `${docs}/m2/README.md`, 'Local history, agent runs, and selective undo guide.'],
  ['Git colocation guide', `${docs}/m3/README.md`, 'Using ord init beside .git with ord git sync and ord git mapping.'],
  ['Core format specification (DRAFT)', `${docs}/format-spec/README.md`, 'Unfrozen draft file format specification.'],
  ['Interactive browser walkthrough', `${origin}${walkthrough}`, 'Zero-install client-side walkthrough built from docs/prototypes/.'],
  ['GitHub artifact signing Action (actions/sign)', `${blob}/actions/sign/README.md`, 'Composite GitHub Action signing release artifacts and build outputs with pqvcs-sign in CI.'],
  ['GitHub proof verification Action (actions/verify-proof)', `${blob}/actions/verify-proof/README.md`, 'Composite GitHub Action verifying portable .ocp change proofs in CI.'],
  ['GitHub provenance verification Action (actions/verify-provenance)', `${blob}/actions/verify-provenance/README.md`, 'Composite GitHub Action verifying signed release provenance in CI.'],
  ['Starter CI workflows (examples/ci/)', `${repo}/tree/main/examples/ci`, 'Starter GitHub Actions workflows for artifact signing, proof checks, and provenance verification.'],
  ['Self-hosted governance appliance (deploy/appliance)', `${blob}/deploy/appliance/README.md`, 'Early preview single-tenant self-hosted governance appliance deployment guide.'],
  ['Kubernetes Helm chart (deploy/helm/ordinality-appliance)', `${blob}/deploy/helm/ordinality-appliance/README.md`, 'Helm chart for deploying the self-hosted governance appliance on Kubernetes.'],
  ['Commercial license terms (LICENSE-COMMERCIAL)', `${blob}/LICENSE-COMMERCIAL`, 'Commercial license terms for the self-hosted enterprise governance appliance.'],
  ['Support and contact paths (SUPPORT.md)', `${blob}/SUPPORT.md`, 'Community support, security reporting, and commercial licensing contact paths.'],
  ['Interactive TUI (ord-tui)', `${blob}/sidecars/ord-tui/README.md`, 'Standalone Ratatui terminal UI for inspecting signed history, agent runs, and proofs backed by ord --json.'],
  ['MCP stdio server (ord-mcp)', `${blob}/sidecars/ord-mcp/README.md`, 'Standalone local-first MCP JSON-RPC 2.0 server over stdio backed by ord --json.'],
  ['VS Code extension (editors/vscode)', `${blob}/editors/vscode/README.md`, 'Native multi-root VS Code Source Control provider and inline diff extension backed by ord --json.'],
  ['Neovim plugin (editors/neovim)', `${blob}/editors/neovim/README.md`, 'Dependency-light Neovim 0.10+ Lua plugin (ordinality.nvim) backed by ord --json.'],
  ['GitHub repository', repo, 'Source code, releases, CI verification actions, demos, ord-tui, ord-mcp, editors/vscode, and editors/neovim companion tools.']
];
const billingRoutes = new Set(['/pricing/', '/portal/']);
const layout = read('layout.html');
const tokensCss = read('../docs/prototypes/tokens.css');
const controlStatesCss = read('../docs/prototypes/control-states.css');
const {
  fullSiteCss: siteCss, siteCssInlined, defaultInlineStyles: inlineStyles, billingInlineStyles,
  routeInlineStyles, cspHashes, defaultStyleSources, billingStyleSources, routeStyleSources
} = buildRouteStyles({
  tokensCss, controlStatesCss, siteCssRaw: read('site.css'), siteSandboxCss: read('site-sandbox.css'),
  sitePagesCss: read('site-pages.css'), siteTryCss: read('site-try.css'), siteChartCss: read('site-chart.css'),
  sitePortalCss: read('site-portal.css'), layout,
  wrapInlineStyle: siteCss => `<style>${minifyCss(`@layer control-primitives, site-base, control-states, site-overrides;\n${tokensCss}\n${controlStatesCss}\n${siteCss}`)}</style>`
});
const tryFixtures = JSON.parse(read('try-fixtures.generated.json'));
const initFixture = tryFixtures.init;
if (!initFixture?.json) throw new Error('site/try-fixtures.generated.json is missing the required init JSON fixture.');
const workflowProofFixtures = JSON.parse(read('workflow-proof-fixtures.generated.json'));
for (const profile of ['composite', 'strict']) {
  for (const mode of ['valid', 'tamper', 'scope']) {
    if (!workflowProofFixtures?.[profile]?.[mode]) throw new Error(`site/workflow-proof-fixtures.generated.json is missing ${profile}.${mode}.`);
  }
}
const escapeHtmlText = v => String(v).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
const escapeHtmlAttr = v => escapeHtmlText(v).replaceAll('"', '&quot;');
const tryInitStatusHtml = escapeHtmlText(initFixture.status);
const tryInitDiffHtml = escapeHtmlText(initFixture.diff);
const tryInitJsonPillHtml = escapeHtmlText(initFixture.json_pill || 'ok: true');
const tryInitJsonHtml = escapeHtmlText(JSON.stringify(initFixture.json, null, 2));
const manifest = {};
const publicFiles = new Map();
const assetUrls = new Map();
const workbenchAssetUrls = new Map();
const { buildRouteJsonLd, buildWorkbenchJsonLd } = createJsonLdBuilders({ origin, repo, blob, homeDescription: pages[0][3] });

const renderNav = activePath => navItems.map(([href, label]) => `<li><a href="${href}"${activePath === href ? ' aria-current="page"' : ''}>${label}</a></li>`).join('\n');
function renderMasthead(activePath) {
  const match = layout.match(/<header class="masthead sticky">[\s\S]*?<\/header>/);
  if (!match) throw new Error('Missing canonical <header class="masthead sticky"> in site/layout.html');
  return match[0].replaceAll('{{nav}}', renderNav(activePath)).replaceAll('{{repo}}', repo);
}
const hashBuffer = buf => createHash('sha256').update(buf).digest('hex').slice(0, 16);
const fingerprintPath = (path, hash) => { const dot = path.lastIndexOf('.'); return `${path.slice(0, dot)}.${hash}${path.slice(dot)}`; };
function addText(path, type, content, immutable = false) {
  const mime = `${type}; charset=utf-8`;
  const processed = type === 'text/css' ? minifyCss(content) : type === 'text/html' ? minifyHtml(content) : content;
  const buf = Buffer.from(processed, 'utf8');
  const hash = hashBuffer(buf);
  manifest[path] = [mime, buf.byteLength, hash, immutable ? 1 : 0];
  publicFiles.set(path, buf);
  return { mime, hash, length: buf.byteLength };
}
function addStaticBinary(path, type, buf, urlMap) {
  const hash = hashBuffer(buf);
  const fingerprinted = fingerprintPath(path, hash);
  manifest[fingerprinted] = [type, buf.byteLength, hash, 1];
  publicFiles.set(fingerprinted, buf);
  urlMap.set(path, fingerprinted);
  return fingerprinted;
}
const addStaticText = (path, type, content, urlMap) => addStaticBinary(path, `${type}; charset=utf-8`, Buffer.from(type === 'text/css' ? minifyCss(content) : content, 'utf8'), urlMap);

addStaticText('/assets/tokens.css', 'text/css', tokensCss, assetUrls);
addStaticText('/assets/control-states.css', 'text/css', controlStatesCss, assetUrls);
addStaticText('/assets/site.css', 'text/css', siteCss, assetUrls);
const { assets: marketingJsAssets, getRouteJsSources, siteJsWithoutEnvelope } = buildMarketingJsBundles({ read, workflowProofFixtures, tryFixtures });
for (const [assetPath, assetCode] of marketingJsAssets) addStaticText(assetPath, 'text/javascript', assetCode, assetUrls);
addStaticText('/assets/ordinality-icon.svg', 'image/svg+xml', read('ordinality-icon.svg'), assetUrls);
addStaticBinary('/assets/ordinality-logo.png', 'image/png', readFileSync(file('ordinality-logo.png')), assetUrls);
for (const card of socialCards) addStaticBinary(card.assetPath, 'image/jpeg', readFileSync(file(card.file)), assetUrls);

const pageByPath = new Map(pages.map(page => [page[0], page]));
const sitemapRoutes = [
  ...pages.map(([path]) => path),
  '/workbench/'
];
function resolveRouteLastModSources(path) {
  const sharedSources = ['site/layout.html', 'site/build_jsonld.mjs', 'site/social-cards.json', `site/${getSocialCard(path).file}`];
  if (path === '/workbench/') {
    return [...new Set([
      ...sharedSources,
      'site/build_workbench.mjs',
      'site/workbench-masthead.css',
      ...['index.html', 'cli-envelope.js', ...workbenchCoreCssFiles, ...Object.values(workbenchLazyCssChunks).flat(), ...workbenchCoreJsFiles, ...Object.values(workbenchLazyChunks).flat()].map(n => `docs/prototypes/${n}`)
    ])];
  }
  const page = pageByPath.get(path);
  if (!page) throw new Error(`Unknown sitemap route for lastmod resolution: ${path}`);
  const [, id, , , , , interactive] = page;
  const isBilling = billingRoutes.has(path);
  const styleSources = isBilling ? billingStyleSources : (routeStyleSources.get(path) || defaultStyleSources);
  const jsSources = getRouteJsSources(path, interactive, isBilling);
  return [...new Set([
    `site/${id}.html`,
    ...sharedSources,
    ...styleSources,
    ...jsSources,
    ...(isBilling ? ['site/build_billing.mjs'] : [])
  ])];
}
if (process.env.ORD_SKIP_WORKER_WRITE !== '1') {
  guardShallowGitHistory(repoRoot);
}
const routeLastModByPath = new Map(
  sitemapRoutes.map(path => [path, lastModDate(repoRoot, resolveRouteLastModSources(path))])
);

function rewriteAssetRefs(html) {
  let out = html;
  for (const [unhashed, fingerprinted] of assetUrls) out = out.replaceAll(unhashed, fingerprinted);
  return out;
}
function renderPage(path, id, title, description, ogType = '', ogImageAlt = '', interactive = false) {
  const nav = renderNav(path);
  const bodyClass = id === '404' ? 'not-found' : id;
  const escapedTitle = escapeHtmlAttr(title);
  const escapedDescription = escapeHtmlAttr(description);
  const escapedOgType = escapeHtmlAttr(ogType);
  const escapedOgImageAlt = escapeHtmlAttr(ogImageAlt);
  const socialImagePath = id === '404' ? '' : (socialCardsByRoute.get(path) || getSocialCard('/')).assetPath;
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
        `<meta property="og:image" content="${origin}${socialImagePath}">`,
        '<meta property="og:image:type" content="image/jpeg">',
        '<meta property="og:image:width" content="1200">',
        '<meta property="og:image:height" content="630">',
        `<meta property="og:image:alt" content="${escapedOgImageAlt}">`,
        '<meta name="twitter:card" content="summary_large_image">',
        `<meta name="twitter:title" content="${escapedTitle}">`,
        `<meta name="twitter:description" content="${escapedDescription}">`,
        `<meta name="twitter:image" content="${origin}${socialImagePath}">`,
        `<meta name="twitter:image:alt" content="${escapedOgImageAlt}">`
      ].join('\n  ');
  let mainHtml = applyBillingPlaceholders(
    expandDocsLinks(read(`${id}.html`)).replaceAll('{{repo}}', repo).replaceAll('{{walkthrough}}', walkthrough),
    { billingMode, billingOrigin, escapeHtmlAttr }
  );
  if (id === 'try') {
    mainHtml = mainHtml
      .replaceAll('{{try_init_status}}', () => tryInitStatusHtml).replaceAll('{{try_init_diff}}', () => tryInitDiffHtml)
      .replaceAll('{{try_init_json_pill}}', () => tryInitJsonPillHtml).replaceAll('{{try_init_json}}', () => tryInitJsonHtml);
  }
  const jsonld = buildRouteJsonLd({
    path, title, description, mainHtml, billingMode,
    socialImagePath: socialImagePath ? (assetUrls.get(socialImagePath) || socialImagePath) : '',
    dateModified: routeLastModByPath.get(path) || ''
  });
  const isBilling = billingRoutes.has(path);
  const scripts = routeScriptUrls(path, interactive, isBilling).map(src => `\n  <script defer src="${src}"></script>`).join('');
  const styles = isBilling ? billingInlineStyles : (routeInlineStyles.get(path) || inlineStyles);
  const parts = { id: bodyClass, nav, title: escapedTitle, description: escapedDescription, path, origin, repo, docs, walkthrough, seoHead, styles, scripts, jsonld, main: mainHtml };
  return rewriteAssetRefs(layout.replace(/\{\{(\w+)\}\}/g, (_, key) => parts[key]));
}
const renderedPages = [];
for (const [path, id, title, description, ogType, ogImageAlt, interactive] of pages) {
  const html = renderPage(path, id, title, description, ogType, ogImageAlt, interactive);
  addText(path, 'text/html', html);
  renderedPages.push({ path, id, title, description, html });
}
addText('/404.html', 'text/html', renderPage('/404.html', '404', 'Page not found | Ordinality', 'The requested page could not be found on ordinality.dev.'));
addText('/robots.txt', 'text/plain', `User-agent: *\nAllow: /\nSitemap: ${origin}/sitemap.xml\n`);

const protoDir = new URL('../docs/prototypes/', import.meta.url);
const readProto = name => readFileSync(new URL(name, protoDir), 'utf8');
let workbenchSummary = null;
if (existsSync(new URL('index.html', protoDir))) {
  workbenchSummary = bundleWorkbench({ readProto, read, createHash, addStaticText, addText, workbenchAssetUrls, cspHashes, origin, workbenchSocialCard: getSocialCard('/workbench/'), renderMasthead, buildWorkbenchJsonLd, escapeHtmlAttr, escapeHtmlText, rewriteAssetRefs, minifyCss, minifyJs, minifyHtml });
}
addText('/llms.txt', 'text/plain', buildLlmsTxt({ origin, pages, repoDocEntries }));
addText('/llms-full.txt', 'text/plain', buildLlmsFullTxt({ origin, repo, docs, docsIndexUrl, walkthrough, pages, renderedPages, workbenchSummary }));
if (process.env.ORD_SKIP_WORKER_WRITE !== '1') {
  addText('/sitemap.xml', 'application/xml', `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${sitemapRoutes.map(path => `  <url><loc>${origin}${path}</loc><lastmod>${routeLastModByPath.get(path)}</lastmod></url>`).join('\n')}\n</urlset>`);
  const publicDir = resolve(fileURLToPath(file('dist/')), 'public');
  rmSync(publicDir, { recursive: true, force: true });
  mkdirSync(publicDir, { recursive: true });
  for (const [route, buf] of publicFiles) {
    const outPath = resolve(publicDir, routeToPublicPath(route));
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, buf);
  }
  const assetRedirects = Object.fromEntries(assetUrls);
  const handlerSource = minifyJs(read('handler.mjs'), 'handler.mjs', { isModule: true });
  writeFileSync(file('dist/worker.mjs'), `${handlerSource}\nexport const manifest=${JSON.stringify(manifest)};\nexport const cspHashes=${JSON.stringify(cspHashes)};\nexport const billingOrigin=${JSON.stringify(billingOrigin)};\nexport const routes=Object.fromEntries(Object.entries(manifest).map(([path,[type]])=>[path,type]));\nexport const assetRedirects=${JSON.stringify(assetRedirects)};\nexport default createHandler(manifest, cspHashes, assetRedirects, billingOrigin);\n`);
  console.log('Packaged', Object.keys(manifest).join(' '));
}

writeStandalonePrototypes({ read, layout, protoDir, origin, repo, docs, siteCssInlined, siteJsBundled: siteJsWithoutEnvelope, tryInitStatusHtml, tryInitDiffHtml, tryInitJsonPillHtml, tryInitJsonHtml, escapeHtmlAttr, expandDocsLinks });
