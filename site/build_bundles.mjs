import { createHash } from 'node:crypto';
import { minifyCss, minifyJs } from './minify.mjs';

const SANDBOX_CSS_TAGS = [
  'css-docs',
  'css-fixtures',
  'css-status',
  'css-workflow',
  'css-open-link',
  'css-try',
  'css-pill'
];

const ROUTE_SANDBOX_CSS_TAGS = {
  '/how-it-works/': new Set(['css-workflow', 'css-open-link']),
  '/try/': new Set(['css-open-link', 'css-try', 'css-pill']),
  '/docs/': new Set(['css-docs', 'css-fixtures']),
  '/status/': new Set(['css-fixtures', 'css-status'])
};

function makeTagRegex(tag) {
  return new RegExp(`/\\* @${tag}-start \\*/([\\s\\S]*?)/\\* @${tag}-end \\*/`, 'g');
}

function stripTaggedSections(source, tag) {
  return source.replace(makeTagRegex(tag), '');
}

function extractTaggedSections(source, tag, label) {
  const parts = [];
  for (const match of source.matchAll(makeTagRegex(tag))) {
    parts.push(match[1]);
  }
  if (parts.length === 0) {
    throw new Error(`Missing /* @${tag}-start */ section in ${label}.`);
  }
  return parts.join('\n');
}

function stripControlStatesImport(css) {
  return css.replace(/@import\s+["']\.\/control-states\.css["'];\s*/g, '');
}

function filterSandboxCss(siteSandboxCss, includedTags) {
  let out = siteSandboxCss;
  for (const tag of SANDBOX_CSS_TAGS) {
    if (!includedTags.has(tag)) {
      out = stripTaggedSections(out, tag);
    }
  }
  return out;
}

function sha256CspHash(content) {
  return `'sha256-${createHash('sha256').update(content).digest('base64')}'`;
}

export const SITE_LAYER_ORDER = '@layer site-base, control-states, site-overrides;';

export function buildRouteStyles({
  tokensCss,
  controlStatesCss,
  siteCssRaw,
  siteSandboxCss,
  sitePagesCss,
  siteTryCss,
  siteChartCss,
  sitePortalCss,
  layout,
  wrapInlineStyle
}) {
  const fullSiteCss = `${siteCssRaw}\n${siteSandboxCss}\n${sitePagesCss}\n${siteTryCss}\n${siteChartCss}`;
  const siteCssInlined = stripControlStatesImport(fullSiteCss);
  const siteBaseCss = stripControlStatesImport(siteCssRaw);
  const wrap =
    wrapInlineStyle ??
    (siteCss => `<style>${minifyCss(`${SITE_LAYER_ORDER}\n${tokensCss}\n${controlStatesCss}\n${siteCss}`)}</style>`);

  const compileStyle = extraCss => {
    const tag = wrap(`${siteBaseCss}\n${stripControlStatesImport(extraCss)}`);
    const css = tag.slice('<style>'.length, -'</style>'.length);
    return { tag, hash: sha256CspHash(css) };
  };

  const defaultStyle = compileStyle(filterSandboxCss(siteSandboxCss, new Set()));
  const billingStyle = compileStyle(
    `${filterSandboxCss(siteSandboxCss, new Set(['css-pill']))}\n${sitePortalCss}`
  );

  const routeExtras = {
    '/how-it-works/': `${filterSandboxCss(siteSandboxCss, ROUTE_SANDBOX_CSS_TAGS['/how-it-works/'])}\n${siteChartCss}`,
    '/try/': `${filterSandboxCss(siteSandboxCss, ROUTE_SANDBOX_CSS_TAGS['/try/'])}\n${siteTryCss}`,
    '/docs/': `${filterSandboxCss(siteSandboxCss, ROUTE_SANDBOX_CSS_TAGS['/docs/'])}\n${sitePagesCss}`,
    '/status/': `${filterSandboxCss(siteSandboxCss, ROUTE_SANDBOX_CSS_TAGS['/status/'])}\n${sitePagesCss}`
  };

  const routeInlineStyles = new Map();
  const routeStyleHashes = {};
  for (const [route, extraCss] of Object.entries(routeExtras)) {
    const compiled = compileStyle(extraCss);
    routeInlineStyles.set(route, compiled.tag);
    routeStyleHashes[route] = compiled.hash;
  }

  const inlineScriptMatch = layout.match(/<script>([\s\S]*?)<\/script>/);
  const cspHashes = {
    styleHash: defaultStyle.hash,
    billingStyleHash: billingStyle.hash,
    routeStyleHashes,
    ...(inlineScriptMatch ? { scriptHash: sha256CspHash(inlineScriptMatch[1]) } : {})
  };

  return {
    fullSiteCss,
    siteCssInlined,
    defaultInlineStyles: defaultStyle.tag,
    billingInlineStyles: billingStyle.tag,
    routeInlineStyles,
    cspHashes
  };
}

function extractRouteCliFixtures(html, attrName, tryFixtures, sourceLabel) {
  const pattern = new RegExp(`\\b${attrName}\\s*=\\s*(?:"([^"]+)"|'([^']+)')`, 'g');
  const subset = {};
  for (const match of html.matchAll(pattern)) {
    const key = (match[1] ?? match[2] ?? '').trim();
    if (!key) continue;
    if (!Object.hasOwn(tryFixtures, key)) {
      throw new Error(`${sourceLabel} references unknown tryFixtures key "${key}" via ${attrName}.`);
    }
    subset[key] = tryFixtures[key];
  }
  if (Object.keys(subset).length === 0) {
    throw new Error(`${sourceLabel} is missing ${attrName} attributes.`);
  }
  return `window.__ORD_CLI_FIXTURES__=${JSON.stringify(subset)};`;
}

export function buildMarketingJsBundles({ read, workflowProofFixtures, tryFixtures }) {
  const siteJsRaw = read('site.js');
  const siteWidgetsRaw = read('site-widgets.js');
  const siteTryEngineRaw = read('site-try-engine.js');
  const siteTryRaw = read('site-try.js');
  const sitePagesRaw = read('site-pages.js');
  const cliEnvelopeRaw = read('../docs/prototypes/cli-envelope.js');
  const siteBillingRaw = read('site-billing.js');

  const fixturesMarker = '/*__TRY_CLI_FIXTURES__*/ {}';
  if (!siteJsRaw.includes(fixturesMarker)) {
    throw new Error('site/site.js is missing the /*__TRY_CLI_FIXTURES__*/ {} placeholder.');
  }
  const wfFixturesMarker = '/*__WORKFLOW_PROOF_FIXTURES__*/ {}';
  if (!siteJsRaw.includes(wfFixturesMarker)) {
    throw new Error('site/site.js is missing the /*__WORKFLOW_PROOF_FIXTURES__*/ {} placeholder.');
  }

  const coreSiteJs = `${stripTaggedSections(siteJsRaw, 'workflow-only').replace(fixturesMarker, '{}')}\n${stripTaggedSections(siteWidgetsRaw, 'workflow-only')}`;
  const workflowJs = `${extractTaggedSections(siteWidgetsRaw, 'workflow-only', 'site/site-widgets.js')}\n${extractTaggedSections(siteJsRaw, 'workflow-only', 'site/site.js').replace(wfFixturesMarker, () => JSON.stringify(workflowProofFixtures))}`;
  const tryJs = `${cliEnvelopeRaw}\n;\n${siteTryEngineRaw}\n${siteTryRaw}`;
  const docsJs = stripTaggedSections(sitePagesRaw, 'status-only');
  const statusJs = stripTaggedSections(sitePagesRaw, 'docs-only');
  const docsFixturesJs = extractRouteCliFixtures(read('docs.html'), 'data-fixture-cmd', tryFixtures, 'site/docs.html');
  const statusFixturesJs = extractRouteCliFixtures(read('status.html'), 'data-probe-cmd', tryFixtures, 'site/status.html');
  const cliFixturesJs = `window.__ORD_CLI_FIXTURES__=${JSON.stringify(tryFixtures)};`;

  const fullSource = `${siteJsRaw}\n${siteWidgetsRaw}\n${siteTryEngineRaw}\n${siteTryRaw}\n${sitePagesRaw}`;
  const siteJsWithoutEnvelope = fullSource
    .replace(wfFixturesMarker, () => JSON.stringify(workflowProofFixtures))
    .replace(fixturesMarker, () => JSON.stringify(tryFixtures));

  return {
    assets: [
      ['/assets/site.js', minifyJs(coreSiteJs, 'site.js')],
      ['/assets/site-workflow.js', minifyJs(workflowJs, 'site-workflow.js')],
      ['/assets/site-try.js', minifyJs(tryJs, 'site-try.js')],
      ['/assets/site-docs.js', `${docsFixturesJs}${minifyJs(docsJs, 'site-docs.js')}`],
      ['/assets/site-status.js', `${statusFixturesJs}${minifyJs(statusJs, 'site-status.js')}`],
      ['/assets/site-cli-fixtures.js', cliFixturesJs],
      ['/assets/site-billing.js', minifyJs(siteBillingRaw, 'site-billing.js')]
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
  if (isBilling) return ['/assets/site.js', '/assets/site-billing.js'];
  return ['/assets/site.js'];
}
