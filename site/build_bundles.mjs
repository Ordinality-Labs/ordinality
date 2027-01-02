import { createHash } from 'node:crypto';
import { minifyJs } from './minify.mjs';

const SANDBOX_CSS_TAGS = 'css-docs css-fixtures css-status css-workflow css-open-link css-try css-pill'.split(' ');
const ROUTE_SANDBOX_CSS_TAGS = {
  '/how-it-works/': new Set(['css-workflow', 'css-open-link']),
  '/try/': new Set(['css-open-link', 'css-try', 'css-pill']),
  '/docs/': new Set(['css-docs', 'css-fixtures']),
  '/status/': new Set(['css-fixtures', 'css-status'])
};
const tagRe = t => new RegExp(`/\\* @${t}-start \\*/([\\s\\S]*?)/\\* @${t}-end \\*/`, 'g');
const stripTagged = (s, t) => s.replace(tagRe(t), '');
const extractTagged = (s, t, label) => {
  const parts = [...s.matchAll(tagRe(t))].map(m => m[1]);
  if (!parts.length) throw new Error(`Missing /* @${t}-start */ section in ${label}.`);
  return parts.join('\n');
};
const stripControlStatesImport = css => css.replace(/@import\s+["']\.\/control-states\.css["'];\s*/g, '');
const filterSandboxCss = (css, inc) => SANDBOX_CSS_TAGS.reduce((o, t) => inc.has(t) ? o : stripTagged(o, t), css);
const sha256CspHash = s => `'sha256-${createHash('sha256').update(s).digest('base64')}'`;

export const SITE_LAYER_ORDER = '@layer control-primitives, site-base, control-states, site-overrides;';

const BASE_CSS = ['docs/prototypes/tokens.css', 'docs/prototypes/control-states.css', 'site/site.css', 'site/site-sandbox.css'];
const HTML_FILES = 'layout home workflow try pricing portal docs status 404'.split(' ');
const JS_FILES = 'site site-widgets site-try-engine site-try site-pages site-billing'.split(' ');
const RETAIN = 'btn tab pill-control icon-btn input-control is-active is-selected'.split(' ');

const findClose = (s, i, o, c) => {
  for (let d = 0; i < s.length; i++) if (s[i] === o) d++; else if (s[i] === c && !--d) return i;
  return -1;
};

function pruneSel(s, used) {
  const parts = [];
  for (let i = 0, st = 0, p = 0, b = 0; i <= s.length; i++) {
    const ch = s[i];
    if (ch === '(') p++; else if (ch === ')') p--;
    else if (ch === '[') b++; else if (ch === ']') b--;
    else if ((!ch || ch === ',') && !p && !b) {
      let item = s.slice(st, i).trim(), out = '', plain = '';
      for (let j = 0; j < item.length; ) {
        if (item.startsWith(':where(', j)) {
          const e = findClose(item, j + 6, '(', ')'), inner = e > 0 ? pruneSel(item.slice(j + 7, e), used) : '';
          if (!inner) { out = ''; break; }
          out += `:where(${inner})`; j = e + 1;
        } else { out += item[j]; plain += item[j++]; }
      }
      const clean = plain.replace(/\[[^\]]*\]/g, '');
      if (out && !/#view-action-log(?![\w-])/.test(clean) && ![...clean.matchAll(/\.([a-zA-Z_-][\w-]*)/g)].some(m => !used.has(m[1]))) parts.push(out);
      st = i + 1;
    }
  }
  return parts.join(', ');
}

function pruneCss(css, used) {
  const s = css.replace(/\/\*[\s\S]*?\*\//g, ''), out = [];
  for (let i = 0; i < s.length; ) {
    const b = s.indexOf('{', i), sc = s.indexOf(';', i);
    if (sc >= 0 && (b < 0 || sc < b)) { out.push(s.slice(i, sc + 1).trim()); i = sc + 1; continue; }
    const e = b >= 0 ? findClose(s, b, '{', '}') : -1;
    if (e < 0) break;
    const hdr = s.slice(i, b).trim(), body = s.slice(b + 1, e), layer = /^@layer\b/i.test(hdr);
    const next = layer ? pruneCss(body, used) : pruneSel(hdr, used);
    if (next) out.push(layer ? `${hdr}{${next}}` : `${next}{${body}}`);
    i = e + 1;
  }
  return out.join('\n');
}

export function buildRouteStyles({ read, tokensCss, controlStatesCss, layout, wrapInlineStyle }) {
  const [base, sandbox, pages, tryCss, chart, portal] =
    'site site-sandbox site-pages site-try site-chart site-portal'.split(' ').map(n => read(`${n}.css`));
  const fullSiteCss = [base, sandbox, pages, tryCss, chart].join('\n');
  const siteCssInlined = stripControlStatesImport(fullSiteCss);
  const siteBaseCss = stripControlStatesImport(base);
  const used = new Set(RETAIN);
  for (const src of [...HTML_FILES.map(n => read(`${n}.html`)), ...JS_FILES.map(n => read(`${n}.js`))]) {
    for (const m of src.matchAll(/["'`]([^"'`\n]{1,240})["'`]/g)) for (const t of m[1].matchAll(/[a-zA-Z_-][\w-]*/g)) used.add(t[0]);
  }
  const prunedCss = pruneCss(controlStatesCss, used);
  const compile = extra => {
    const tag = wrapInlineStyle(`${siteBaseCss}\n${stripControlStatesImport(extra)}`, prunedCss);
    return { tag, hash: sha256CspHash(tag.slice(7, -8)) };
  };
  const def = compile(filterSandboxCss(sandbox, new Set()));
  const bill = compile(`${filterSandboxCss(sandbox, new Set(['css-pill']))}\n${portal}`);
  const extras = { '/how-it-works/': [chart, 'chart'], '/try/': [tryCss, 'try'], '/docs/': [pages, 'pages'], '/status/': [pages, 'pages'] };
  const routeInlineStyles = new Map(), routeStyleHashes = {};
  for (const [r, [ex]] of Object.entries(extras)) {
    const c = compile(`${filterSandboxCss(sandbox, ROUTE_SANDBOX_CSS_TAGS[r])}\n${ex}`);
    routeInlineStyles.set(r, c.tag); routeStyleHashes[r] = c.hash;
  }
  const routeStyleSources = (r, b) => [...BASE_CSS, ...(b ? ['site/site-portal.css'] : extras[r] ? [`site/site-${extras[r][1]}.css`] : [])];
  const inlineScript = layout.match(/<script>([\s\S]*?)<\/script>/);
  const cspHashes = { styleHash: def.hash, billingStyleHash: bill.hash, routeStyleHashes, ...(inlineScript ? { scriptHash: sha256CspHash(inlineScript[1]) } : {}) };
  return { fullSiteCss, siteCssInlined, defaultInlineStyles: def.tag, billingInlineStyles: bill.tag, routeInlineStyles, cspHashes, routeStyleSources };
}

function routeCliFx(html, attr, fx, label) {
  const sub = {};
  for (const m of html.matchAll(new RegExp(`\\b${attr}\\s*=\\s*(?:"([^"]+)"|'([^']+)')`, 'g'))) {
    const k = (m[1] ?? m[2] ?? '').trim();
    if (!k) continue;
    if (!Object.hasOwn(fx, k)) throw new Error(`${label} references unknown tryFixtures key "${k}" via ${attr}.`);
    sub[k] = fx[k];
  }
  if (!Object.keys(sub).length) throw new Error(`${label} is missing ${attr} attributes.`);
  return `window.__ORD_CLI_FIXTURES__=${JSON.stringify(sub)};`;
}

const TRY_RUNTIME_CLI_FIXTURE_KEYS = 'init status save restore who verify agent agent-list agent-show undo resolve proof-verify proof-warrant proof-create proof-show proof-protect init-no-git config version git-colocate git-sync'.split(' ');

function extractTryCliFixtures(fx) {
  const sub = {};
  for (const k of TRY_RUNTIME_CLI_FIXTURE_KEYS) {
    if (!Object.hasOwn(fx, k)) throw new Error(`site/try-fixtures.generated.json is missing required /try/ fixture key "${k}".`);
    sub[k] = fx[k];
  }
  return `window.__ORD_CLI_FIXTURES__=${JSON.stringify(sub)};`;
}

export function buildMarketingJsBundles({ read, workflowProofFixtures, tryFixtures }) {
  const [site, widgets, tryEng, tryJs, pages, billing] = JS_FILES.map(n => read(`${n}.js`));
  const fm = '/*__TRY_CLI_FIXTURES__*/ {}', wm = '/*__WORKFLOW_PROOF_FIXTURES__*/ {}';
  for (const m of [fm, wm]) if (!site.includes(m)) throw new Error(`site/site.js is missing the ${m} placeholder.`);
  const core = `${stripTagged(site, 'workflow-only').replace(fm, '{}')}\n${stripTagged(widgets, 'workflow-only')}`;
  const wf = `${extractTagged(widgets, 'workflow-only', 'site/site-widgets.js')}\n${extractTagged(site, 'workflow-only', 'site/site.js').replace(wm, () => JSON.stringify(workflowProofFixtures))}`;
  const docsFx = routeCliFx(read('docs.html'), 'data-fixture-cmd', tryFixtures, 'site/docs.html');
  const statusFx = routeCliFx(read('status.html'), 'data-probe-cmd', tryFixtures, 'site/status.html');
  const siteJsWithoutEnvelope = [site, widgets, tryEng, tryJs, pages].join('\n')
    .replace(wm, () => JSON.stringify(workflowProofFixtures)).replace(fm, () => JSON.stringify(tryFixtures));
  const tf = 'try-fixtures.generated.json';
  const specs = [
    ['site', minifyJs(core, 'site.js'), ['site.js', 'site-widgets.js']],
    ['site-workflow', minifyJs(wf, 'site-workflow.js'), ['site-widgets.js', 'site.js', 'workflow-proof-fixtures.generated.json']],
    ['site-try', minifyJs(`${tryEng}\n${tryJs}`, 'site-try.js'), ['site-try-engine.js', 'site-try.js']],
    ['site-docs', `${docsFx}${minifyJs(stripTagged(pages, 'status-only'), 'site-docs.js')}`, ['docs.html', tf, 'site-pages.js']],
    ['site-status', `${statusFx}${minifyJs(stripTagged(pages, 'docs-only'), 'site-status.js')}`, ['status.html', tf, 'site-pages.js']],
    ['site-cli-fixtures', extractTryCliFixtures(tryFixtures), [tf]],
    ['site-billing', minifyJs(billing, 'site-billing.js'), ['site-billing.js']]
  ];
  const srcMap = new Map(specs.map(([n, , src]) => [`/assets/${n}.js`, src.map(f => `site/${f}`)]));
  return {
    assets: specs.map(([n, code]) => [`/assets/${n}.js`, code]),
    getRouteJsSources: (p, i, b) => [...new Set([...routeScriptUrls(p, i, b), ...(p === '/try/' ? ['/assets/site-cli-fixtures.js', '/assets/site-try.js'] : [])].flatMap(u => srcMap.get(u) || []))],
    siteJsWithoutEnvelope
  };
}

const ROUTE_SCRIPTS = {
  '/how-it-works/': ['site', 'site-workflow'],
  '/try/': ['site'],
  '/docs/': ['site', 'site-docs'],
  '/status/': ['site', 'site-status']
};
export const routeScriptUrls = (p, interactive, bill) =>
  !interactive ? [] : (ROUTE_SCRIPTS[p] ?? (bill ? ['site', 'site-billing'] : ['site'])).map(n => `/assets/${n}.js`);
