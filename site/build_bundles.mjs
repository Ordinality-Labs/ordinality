import { createHash } from 'node:crypto';
import { minifyCss, minifyJs } from './minify.mjs';

const SANDBOX_CSS_TAGS = [
  'css-docs', 'css-fixtures', 'css-status', 'css-workflow', 'css-open-link', 'css-try', 'css-pill'
];

const ROUTE_SANDBOX_CSS_TAGS = {
  '/how-it-works/': new Set(['css-workflow', 'css-open-link']),
  '/try/': new Set(['css-open-link', 'css-try', 'css-pill']),
  '/docs/': new Set(['css-docs', 'css-fixtures']),
  '/status/': new Set(['css-fixtures', 'css-status'])
};

const makeTagRegex = tag => new RegExp(`/\\* @${tag}-start \\*/([\\s\\S]*?)/\\* @${tag}-end \\*/`, 'g');
const stripTaggedSections = (source, tag) => source.replace(makeTagRegex(tag), '');

function extractTaggedSections(source, tag, label) {
  const parts = [...source.matchAll(makeTagRegex(tag))].map(m => m[1]);
  if (!parts.length) throw new Error(`Missing /* @${tag}-start */ section in ${label}.`);
  return parts.join('\n');
}

const stripControlStatesImport = css => css.replace(/@import\s+["']\.\/control-states\.css["'];\s*/g, '');

function filterSandboxCss(css, included) {
  let out = css;
  for (const tag of SANDBOX_CSS_TAGS) {
    if (!included.has(tag)) out = stripTaggedSections(out, tag);
  }
  return out;
}

const sha256CspHash = content => `'sha256-${createHash('sha256').update(content).digest('base64')}'`;

export const SITE_LAYER_ORDER = '@layer control-primitives, site-base, control-states, site-overrides;';

const BASE_ROUTE_STYLE_SOURCES = [
  'docs/prototypes/tokens.css',
  'docs/prototypes/control-states.css',
  'site/site.css',
  'site/site-sandbox.css'
];

export function buildRouteStyles({
  tokensCss, controlStatesCss, siteCssRaw, siteSandboxCss,
  sitePagesCss, siteTryCss, siteChartCss, sitePortalCss, layout, wrapInlineStyle
}) {
  const fullSiteCss = [siteCssRaw, siteSandboxCss, sitePagesCss, siteTryCss, siteChartCss].join('\n');
  const siteCssInlined = stripControlStatesImport(fullSiteCss);
  const siteBaseCss = stripControlStatesImport(siteCssRaw);
  const wrap = wrapInlineStyle ??
    (css => `<style>${minifyCss(`${SITE_LAYER_ORDER}\n${tokensCss}\n${controlStatesCss}\n${css}`)}</style>`);

  const compileStyle = extra => {
    const tag = wrap(`${siteBaseCss}\n${stripControlStatesImport(extra)}`);
    return { tag, hash: sha256CspHash(tag.slice(7, -8)) };
  };

  const defaultStyle = compileStyle(filterSandboxCss(siteSandboxCss, new Set()));
  const billingStyle = compileStyle(`${filterSandboxCss(siteSandboxCss, new Set(['css-pill']))}\n${sitePortalCss}`);
  const routeExtras = {
    '/how-it-works/': { css: siteChartCss, sources: ['site/site-chart.css'] },
    '/try/': { css: siteTryCss, sources: ['site/site-try.css'] },
    '/docs/': { css: sitePagesCss, sources: ['site/site-pages.css'] },
    '/status/': { css: sitePagesCss, sources: ['site/site-pages.css'] }
  };

  const routeInlineStyles = new Map();
  const routeStyleHashes = {};
  const routeStyleSources = new Map();
  for (const [route, { css: extra, sources }] of Object.entries(routeExtras)) {
    const compiled = compileStyle(`${filterSandboxCss(siteSandboxCss, ROUTE_SANDBOX_CSS_TAGS[route])}\n${extra}`);
    routeInlineStyles.set(route, compiled.tag);
    routeStyleHashes[route] = compiled.hash;
    routeStyleSources.set(route, [...BASE_ROUTE_STYLE_SOURCES, ...sources]);
  }

  const inlineScript = layout.match(/<script>([\s\S]*?)<\/script>/);
  const cspHashes = {
    styleHash: defaultStyle.hash,
    billingStyleHash: billingStyle.hash,
    routeStyleHashes,
    ...(inlineScript ? { scriptHash: sha256CspHash(inlineScript[1]) } : {})
  };

  return {
    fullSiteCss, siteCssInlined,
    defaultInlineStyles: defaultStyle.tag,
    billingInlineStyles: billingStyle.tag,
    routeInlineStyles, cspHashes,
    defaultStyleSources: [...BASE_ROUTE_STYLE_SOURCES],
    billingStyleSources: [...BASE_ROUTE_STYLE_SOURCES, 'site/site-portal.css'],
    routeStyleSources
  };
}

function extractRouteCliFixtures(html, attr, tryFixtures, label) {
  const re = new RegExp(`\\b${attr}\\s*=\\s*(?:"([^"]+)"|'([^']+)')`, 'g');
  const subset = {};
  for (const m of html.matchAll(re)) {
    const key = (m[1] ?? m[2] ?? '').trim();
    if (!key) continue;
    if (!Object.hasOwn(tryFixtures, key)) {
      throw new Error(`${label} references unknown tryFixtures key "${key}" via ${attr}.`);
    }
    subset[key] = tryFixtures[key];
  }
  if (!Object.keys(subset).length) throw new Error(`${label} is missing ${attr} attributes.`);
  return `window.__ORD_CLI_FIXTURES__=${JSON.stringify(subset)};`;
}

export function buildMarketingJsBundles({ read, workflowProofFixtures, tryFixtures }) {
  const [siteJsRaw, siteWidgetsRaw, siteTryEngineRaw, siteTryRaw, sitePagesRaw, siteBillingRaw] = [
    'site.js', 'site-widgets.js', 'site-try-engine.js', 'site-try.js',
    'site-pages.js', 'site-billing.js'
  ].map(read);

  const fixturesMarker = '/*__TRY_CLI_FIXTURES__*/ {}';
  const wfFixturesMarker = '/*__WORKFLOW_PROOF_FIXTURES__*/ {}';
  for (const marker of [fixturesMarker, wfFixturesMarker]) {
    if (!siteJsRaw.includes(marker)) throw new Error(`site/site.js is missing the ${marker} placeholder.`);
  }

  const coreSiteJs = `${stripTaggedSections(siteJsRaw, 'workflow-only').replace(fixturesMarker, '{}')}\n${stripTaggedSections(siteWidgetsRaw, 'workflow-only')}`;
  const workflowJs = `${extractTaggedSections(siteWidgetsRaw, 'workflow-only', 'site/site-widgets.js')}\n${extractTaggedSections(siteJsRaw, 'workflow-only', 'site/site.js').replace(wfFixturesMarker, () => JSON.stringify(workflowProofFixtures))}`;
  const tryJs = `${siteTryEngineRaw}\n${siteTryRaw}`;
  const docsFixturesJs = extractRouteCliFixtures(read('docs.html'), 'data-fixture-cmd', tryFixtures, 'site/docs.html');
  const statusFixturesJs = extractRouteCliFixtures(read('status.html'), 'data-probe-cmd', tryFixtures, 'site/status.html');
  const cliFixturesJs = `window.__ORD_CLI_FIXTURES__=${JSON.stringify(tryFixtures)};`;

  const siteJsWithoutEnvelope = [siteJsRaw, siteWidgetsRaw, siteTryEngineRaw, siteTryRaw, sitePagesRaw]
    .join('\n')
    .replace(wfFixturesMarker, () => JSON.stringify(workflowProofFixtures))
    .replace(fixturesMarker, () => JSON.stringify(tryFixtures));

  const assetSpecs = [
    ['/assets/site.js', minifyJs(coreSiteJs, 'site.js'), ['site/site.js', 'site/site-widgets.js']],
    ['/assets/site-workflow.js', minifyJs(workflowJs, 'site-workflow.js'), ['site/site-widgets.js', 'site/site.js', 'site/workflow-proof-fixtures.generated.json']],
    ['/assets/site-try.js', minifyJs(tryJs, 'site-try.js'), ['site/site-try-engine.js', 'site/site-try.js']],
    ['/assets/site-docs.js', `${docsFixturesJs}${minifyJs(stripTaggedSections(sitePagesRaw, 'status-only'), 'site-docs.js')}`, ['site/docs.html', 'site/try-fixtures.generated.json', 'site/site-pages.js']],
    ['/assets/site-status.js', `${statusFixturesJs}${minifyJs(stripTaggedSections(sitePagesRaw, 'docs-only'), 'site-status.js')}`, ['site/status.html', 'site/try-fixtures.generated.json', 'site/site-pages.js']],
    ['/assets/site-cli-fixtures.js', cliFixturesJs, ['site/try-fixtures.generated.json']],
    ['/assets/site-billing.js', minifyJs(siteBillingRaw, 'site-billing.js'), ['site/site-billing.js']]
  ];
  const assetSources = new Map(assetSpecs.map(([assetPath, , sources]) => [assetPath, sources]));

  return {
    assets: assetSpecs.map(([assetPath, code]) => [assetPath, code]),
    assetSources,
    getRouteJsSources: (path, interactive, isBilling) => [
      ...new Set(routeScriptUrls(path, interactive, isBilling).flatMap(url => assetSources.get(url) || []))
    ],
    siteJsWithoutEnvelope
  };
}

export function routeScriptUrls(path, interactive, isBilling) {
  if (!interactive) return [];
  if (path === '/how-it-works/') return ['/assets/site.js', '/assets/site-workflow.js'];
  if (path === '/try/') return ['/assets/site-cli-fixtures.js', '/assets/site.js', '/assets/site-try.js'];
  if (path === '/docs/') return ['/assets/site.js', '/assets/site-docs.js'];
  if (path === '/status/') return ['/assets/site.js', '/assets/site-status.js'];
  return isBilling ? ['/assets/site.js', '/assets/site-billing.js'] : ['/assets/site.js'];
}
