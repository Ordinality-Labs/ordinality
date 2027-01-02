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

export const MARKETING_HTML_FILES = [
  'layout.html', 'home.html', 'workflow.html', 'try.html',
  'pricing.html', 'portal.html', 'docs.html', 'status.html', '404.html'
];

export const MARKETING_JS_FILES = [
  'site.js', 'site-widgets.js', 'site-try-engine.js', 'site-try.js',
  'site-pages.js', 'site-billing.js'
];

const ALWAYS_RETAINED_CLASSES = new Set([
  'btn', 'tab', 'pill-control', 'icon-btn', 'input-control', 'is-active', 'is-selected'
]);

export function collectMarketingClasses(htmlSources, jsSources) {
  const classes = new Set(ALWAYS_RETAINED_CLASSES);
  for (const html of htmlSources) {
    for (const m of html.matchAll(/\bclass\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) {
      for (const cls of (m[1] ?? m[2] ?? '').split(/\s+/)) if (cls) classes.add(cls);
    }
  }
  for (const js of jsSources) {
    for (const m of js.matchAll(/["'`]([^"'`\n]{1,240})["'`]/g)) {
      for (const tok of m[1].matchAll(/[a-zA-Z_-][a-zA-Z0-9_-]*/g)) classes.add(tok[0]);
    }
  }
  return classes;
}

function findMatchingClose(str, openIdx, openCh, closeCh) {
  let depth = 0, quote = null;
  for (let i = openIdx; i < str.length; i += 1) {
    const ch = str[i];
    if (quote) {
      if (ch === '\\' && i + 1 < str.length) { i += 1; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === openCh) depth += 1;
    else if (ch === closeCh && --depth === 0) return i;
  }
  return -1;
}

function splitTopLevelCommas(str) {
  const parts = [];
  let start = 0, paren = 0, bracket = 0, quote = null;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (quote) {
      if (ch === '\\' && i + 1 < str.length) { i += 1; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === '(') paren += 1;
    else if (ch === ')') paren = Math.max(0, paren - 1);
    else if (ch === '[') bracket += 1;
    else if (ch === ']') bracket = Math.max(0, bracket - 1);
    else if (ch === ',' && paren === 0 && bracket === 0) {
      const part = str.slice(start, i).trim();
      if (part) parts.push(part);
      start = i + 1;
    }
  }
  const tail = str.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

function hasExcludedTokenOutsideWhere(fragment, usedClasses) {
  let stripped = '', bracket = 0, quote = null;
  for (let i = 0; i < fragment.length; i += 1) {
    const ch = fragment[i];
    if (quote) {
      if (ch === '\\' && i + 1 < fragment.length) { i += 1; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === '[') { bracket += 1; continue; }
    if (ch === ']') { bracket = Math.max(0, bracket - 1); continue; }
    if (bracket === 0) stripped += ch;
  }
  if (/#view-action-log(?![a-zA-Z0-9_-])/.test(stripped)) return true;
  for (const m of stripped.matchAll(/\.([a-zA-Z_-][a-zA-Z0-9_-]*)/g)) {
    if (!usedClasses.has(m[1])) return true;
  }
  return false;
}

function pruneSelectorItem(sel, usedClasses) {
  const trimmed = sel.trim();
  if (!trimmed) return null;
  let out = '', plain = '', i = 0;
  while (i < trimmed.length) {
    if (trimmed.startsWith(':where(', i)) {
      const close = findMatchingClose(trimmed, i + 6, '(', ')');
      if (close === -1) return trimmed;
      const innerPruned = pruneSelectorList(trimmed.slice(i + 7, close), usedClasses);
      if (!innerPruned) return null;
      out += `:where(${innerPruned})`;
      i = close + 1;
    } else {
      out += trimmed[i];
      plain += trimmed[i];
      i += 1;
    }
  }
  return hasExcludedTokenOutsideWhere(plain, usedClasses) ? null : out;
}

function pruneSelectorList(listText, usedClasses) {
  const kept = [];
  for (const item of splitTopLevelCommas(listText)) {
    const pruned = pruneSelectorItem(item, usedClasses);
    if (pruned) kept.push(pruned);
  }
  return kept.join(', ');
}

export function pruneControlStatesCss(cssText, usedClasses) {
  const cleaned = cssText.replace(/\/\*[\s\S]*?\*\//g, '');
  const out = [];
  let i = 0;
  while (i < cleaned.length) {
    while (i < cleaned.length && /\s/.test(cleaned[i])) i += 1;
    if (i >= cleaned.length) break;
    const brace = cleaned.indexOf('{', i);
    const semi = cleaned.indexOf(';', i);
    if (semi !== -1 && (brace === -1 || semi < brace)) {
      out.push(cleaned.slice(i, semi + 1).trim());
      i = semi + 1;
      continue;
    }
    if (brace === -1) break;
    const header = cleaned.slice(i, brace).trim();
    const close = findMatchingClose(cleaned, brace, '{', '}');
    if (close === -1) break;
    const body = cleaned.slice(brace + 1, close);
    i = close + 1;
    if (/^@layer\b/i.test(header)) {
      const inner = pruneControlStatesCss(body, usedClasses);
      if (inner) out.push(`${header} {\n${inner}\n}`);
    } else {
      const prunedHeader = pruneSelectorList(header, usedClasses);
      if (prunedHeader) out.push(`${prunedHeader} {${body}}`);
    }
  }
  return out.join('\n');
}

export function buildRouteStyles({
  tokensCss, controlStatesCss, siteCssRaw, siteSandboxCss,
  sitePagesCss, siteTryCss, siteChartCss, sitePortalCss, layout,
  marketingHtml = [], marketingJs = [], wrapInlineStyle
}) {
  const fullSiteCss = [siteCssRaw, siteSandboxCss, sitePagesCss, siteTryCss, siteChartCss].join('\n');
  const siteCssInlined = stripControlStatesImport(fullSiteCss);
  const siteBaseCss = stripControlStatesImport(siteCssRaw);
  const prunedControlStatesCss = (marketingHtml.length || marketingJs.length)
    ? pruneControlStatesCss(controlStatesCss, collectMarketingClasses(marketingHtml, marketingJs))
    : controlStatesCss;
  const wrap = wrapInlineStyle ??
    ((siteCss, prunedCss) => `<style>${minifyCss(`${SITE_LAYER_ORDER}\n${tokensCss}\n${prunedCss}\n${siteCss}`)}</style>`);

  const compileStyle = extra => {
    const tag = wrap(`${siteBaseCss}\n${stripControlStatesImport(extra)}`, prunedControlStatesCss);
    return { tag, hash: sha256CspHash(tag.slice(7, -8)) };
  };

  const defaultStyle = compileStyle(filterSandboxCss(siteSandboxCss, new Set()));
  const billingStyle = compileStyle(`${filterSandboxCss(siteSandboxCss, new Set(['css-pill']))}\n${sitePortalCss}`);
  const routeExtras = {
    '/how-it-works/': siteChartCss,
    '/try/': siteTryCss,
    '/docs/': sitePagesCss,
    '/status/': sitePagesCss
  };

  const routeInlineStyles = new Map();
  const routeStyleHashes = {};
  for (const [route, extra] of Object.entries(routeExtras)) {
    const compiled = compileStyle(`${filterSandboxCss(siteSandboxCss, ROUTE_SANDBOX_CSS_TAGS[route])}\n${extra}`);
    routeInlineStyles.set(route, compiled.tag);
    routeStyleHashes[route] = compiled.hash;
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
    routeInlineStyles, cspHashes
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
  const [siteJsRaw, siteWidgetsRaw, siteTryEngineRaw, siteTryRaw, sitePagesRaw, siteBillingRaw] =
    MARKETING_JS_FILES.map(read);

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

  return {
    assets: [
      ['/assets/site.js', minifyJs(coreSiteJs, 'site.js')],
      ['/assets/site-workflow.js', minifyJs(workflowJs, 'site-workflow.js')],
      ['/assets/site-try.js', minifyJs(tryJs, 'site-try.js')],
      ['/assets/site-docs.js', `${docsFixturesJs}${minifyJs(stripTaggedSections(sitePagesRaw, 'status-only'), 'site-docs.js')}`],
      ['/assets/site-status.js', `${statusFixturesJs}${minifyJs(stripTaggedSections(sitePagesRaw, 'docs-only'), 'site-status.js')}`],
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
  return isBilling ? ['/assets/site.js', '/assets/site-billing.js'] : ['/assets/site.js'];
}
