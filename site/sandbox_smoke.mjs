import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { createLocalAssetsEnv } from './assets_shim.mjs';
import { runDocsSandboxSmoke, runStatusSandboxSmoke } from './smoke_redirects.mjs';
import { runBillingPortalSandboxSmoke } from './sandbox_smoke_billing.mjs';
import { runWorkflowSandboxSmoke } from './sandbox_smoke_workflow.mjs';
import { runTrySandboxSmoke } from './try_sandbox_smoke.mjs';

const VOID_TAGS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input',
  'link', 'meta', 'param', 'source', 'track', 'wbr', 'line', 'rect', 'polyline', 'circle'
]);

function decodeEntities(text) {
  return text
    .replaceAll('&quot;', '"')
    .replaceAll('&#34;', '"')
    .replaceAll('&apos;', "'")
    .replaceAll('&#39;', "'")
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&amp;', '&')
    .replaceAll('&middot;', '·')
    .replaceAll('&rsquo;', '’')
    .replaceAll('&mdash;', '—')
    .replaceAll('&rarr;', '→')
    .replaceAll('&#8599;', '↗')
    .replaceAll('&#8595;', '↓')
    .replaceAll('&#8594;', '→')
    .replaceAll('&#10003;', '✓');
}

class MiniEvent {
  constructor(type, init = {}) {
    this.type = type;
    this.detail = init.detail;
    this.key = init.key || '';
    this.bubbles = Boolean(init.bubbles);
    this.target = null;
    this.currentTarget = null;
    this.defaultPrevented = false;
  }
  preventDefault() {
    this.defaultPrevented = true;
  }
}

class MiniElement {
  constructor(tagName) {
    this.tagName = tagName.toLowerCase();
    this.attrs = new Map();
    this.children = [];
    this.parentNode = null;
    this.listeners = new Map();
    this._text = '';
    this._innerHTML = '';
    this.tabIndex = 0;
    this.classList = {
      add: (...cls) => {
        const set = new Set(this._classes());
        for (const c of cls) if (c) set.add(c);
        this._setClasses(set);
      },
      remove: (...cls) => {
        const set = new Set(this._classes());
        for (const c of cls) set.delete(c);
        this._setClasses(set);
      },
      toggle: (cls, force) => {
        const set = new Set(this._classes());
        const shouldHave = force === undefined ? !set.has(cls) : Boolean(force);
        if (shouldHave) set.add(cls);
        else set.delete(cls);
        this._setClasses(set);
        return shouldHave;
      },
      contains: cls => this._classes().includes(cls)
    };
    this.dataset = new Proxy({}, {
      get: (_, prop) => {
        const attr = 'data-' + String(prop).replace(/[A-Z]/g, m => '-' + m.toLowerCase());
        return this.attrs.has(attr) ? this.attrs.get(attr) : undefined;
      },
      set: (_, prop, val) => {
        const attr = 'data-' + String(prop).replace(/[A-Z]/g, m => '-' + m.toLowerCase());
        this.attrs.set(attr, String(val));
        return true;
      }
    });
  }

  _classes() {
    const raw = this.attrs.get('class') || '';
    return raw.trim() ? raw.trim().split(/\s+/) : [];
  }

  _setClasses(set) {
    if (set.size === 0) this.attrs.delete('class');
    else this.attrs.set('class', [...set].join(' '));
  }

  get id() { return this.attrs.get('id') || ''; }
  set id(v) { this.attrs.set('id', String(v)); }

  get className() { return this.attrs.get('class') || ''; }
  set className(v) { this.attrs.set('class', String(v)); }

  get value() { return this.attrs.get('value') || ''; }
  set value(v) { this.attrs.set('value', String(v)); }

  get href() { return this.attrs.get('href') || ''; }
  set href(v) { this.attrs.set('href', String(v)); }

  get hidden() { return this.attrs.has('hidden'); }
  set hidden(v) {
    if (v) this.attrs.set('hidden', '');
    else this.attrs.delete('hidden');
  }

  get disabled() { return this.attrs.has('disabled'); }
  set disabled(v) {
    if (v) this.attrs.set('disabled', '');
    else this.attrs.delete('disabled');
  }

  get textContent() {
    if (this.children.length === 0) return this._text;
    return this.children.map(c => (typeof c === 'string' ? c : c.textContent)).join('');
  }

  set textContent(v) {
    this.children = [];
    this._text = String(v);
    this._innerHTML = String(v);
  }

  get innerHTML() {
    return this._innerHTML || this.textContent;
  }

  set innerHTML(v) {
    this.children = [];
    this._innerHTML = String(v);
    this._text = decodeEntities(String(v).replace(/<[^>]+>/g, ''));
  }

  getAttribute(name) {
    const key = name.toLowerCase();
    return this.attrs.has(key) ? this.attrs.get(key) : null;
  }

  setAttribute(name, val) {
    this.attrs.set(name.toLowerCase(), String(val));
  }

  removeAttribute(name) {
    this.attrs.delete(name.toLowerCase());
  }

  remove() {
    if (!this.parentNode) return;
    const idx = this.parentNode.children.indexOf(this);
    if (idx !== -1) this.parentNode.children.splice(idx, 1);
    this.parentNode = null;
  }

  toggleAttribute(name, force) {
    const key = name.toLowerCase();
    const shouldHave = force === undefined ? !this.attrs.has(key) : Boolean(force);
    if (shouldHave) this.attrs.set(key, '');
    else this.attrs.delete(key);
    return shouldHave;
  }

  append(...nodes) {
    for (const node of nodes) {
      if (typeof node === 'string') {
        this.children.push(node);
      } else if (node) {
        node.parentNode = this;
        this.children.push(node);
      }
    }
  }

  appendChild(node) { this.append(node); return node; }

  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }

  removeEventListener(type, fn) {
    const list = this.listeners.get(type);
    if (!list) return;
    const idx = list.indexOf(fn);
    if (idx !== -1) list.splice(idx, 1);
  }

  dispatchEvent(event) {
    if (!event.target) event.target = this;
    let cur = this;
    while (cur) {
      event.currentTarget = cur;
      for (const fn of [...(cur.listeners.get(event.type) || [])]) {
        fn(event);
      }
      if (!event.bubbles) break;
      cur = cur.parentNode;
    }
    return !event.defaultPrevented;
  }

  click() {
    if (this.disabled) return;
    this.dispatchEvent(new MiniEvent('click', { bubbles: true }));
  }

  focus() {
    if (this._ownerDocument) {
      this._ownerDocument.activeElement = this;
    }
    this.dispatchEvent(new MiniEvent('focus'));
  }

  matchesSimple(sel) {
    let rest = sel.trim();
    const tagMatch = rest.match(/^[a-z][a-z0-9-]*/i);
    if (tagMatch) {
      if (this.tagName !== tagMatch[0].toLowerCase()) return false;
      rest = rest.slice(tagMatch[0].length);
    }
    const tokenRe = /(#[\w-]+)|(\.[\w-]+)|(\[([^\]]+)\])/g;
    let m;
    while ((m = tokenRe.exec(rest)) !== null) {
      if (m[1]) {
        if (this.id !== m[1].slice(1)) return false;
      } else if (m[2]) {
        if (!this.classList.contains(m[2].slice(1))) return false;
      } else if (m[4]) {
        const eqIdx = m[4].indexOf('=');
        if (eqIdx === -1) {
          if (!this.attrs.has(m[4].toLowerCase())) return false;
        } else {
          const k = m[4].slice(0, eqIdx).trim().toLowerCase();
          const v = m[4].slice(eqIdx + 1).trim().replace(/^["']|["']$/g, '');
          if (this.attrs.get(k) !== v) return false;
        }
      }
    }
    return true;
  }

  matches(selector) {
    if (selector.includes(',')) {
      return selector.split(',').some(s => this.matches(s));
    }
    const parts = selector.trim().split(/\s+/);
    if (parts.length === 1) return this.matchesSimple(parts[0]);
    if (parts.length === 3 && parts[1] === '>') {
      return this.matchesSimple(parts[2]) && Boolean(this.parentNode?.matchesSimple(parts[0]));
    }
    let idx = parts.length - 1;
    if (!this.matchesSimple(parts[idx])) return false;
    idx -= 1;
    let cur = this.parentNode;
    while (cur && idx >= 0) {
      if (cur.matchesSimple(parts[idx])) idx -= 1;
      cur = cur.parentNode;
    }
    return idx < 0;
  }

  closest(selector) {
    let cur = this;
    while (cur) {
      if (cur.matches && cur.matches(selector)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }

  querySelectorAll(selector) {
    const out = [];
    const walk = node => {
      for (const child of node.children) {
        if (typeof child === 'string') continue;
        if (child.matches(selector)) out.push(child);
        walk(child);
      }
    };
    walk(this);
    return out;
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }
}

function parseHtml(html) {
  const root = new MiniElement('#document');
  const stack = [root];
  const tokenRe = /<!--[\s\S]*?-->|<\/([a-z][a-z0-9-]*)\s*>|<([a-z][a-z0-9-]*)((?:\s+[^<>]*?)?)\s*(\/?)>|([^<]+)/gi;
  const attrRe = /([a-zA-Z_:][a-zA-Z0-9_.:-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

  let m;
  while ((m = tokenRe.exec(html)) !== null) {
    const top = stack[stack.length - 1];
    if (m[1]) {
      const closeTag = m[1].toLowerCase();
      for (let i = stack.length - 1; i > 0; i -= 1) {
        if (stack[i].tagName === closeTag) {
          stack.length = i;
          break;
        }
      }
    } else if (m[2]) {
      const tag = m[2].toLowerCase();
      const el = new MiniElement(tag);
      const rawAttrs = m[3] || '';
      let am;
      attrRe.lastIndex = 0;
      while ((am = attrRe.exec(rawAttrs)) !== null) {
        const name = am[1].toLowerCase();
        const val = am[2] ?? am[3] ?? am[4] ?? '';
        el.attrs.set(name, decodeEntities(val));
      }
      top.append(el);
      const selfClosing = Boolean(m[4]) || VOID_TAGS.has(tag);
      if (!selfClosing) stack.push(el);
    } else if (m[5]) {
      const text = decodeEntities(m[5]);
      if (top.children.length === 0) top._text += text;
      else top.children.push(text);
    }
  }
  return root;
}

function loadPageIntoVm(html, scripts, overrides = {}) {
  const { beforeRun, ...contextOverrides } = overrides;
  const root = parseHtml(html);
  const head = root.querySelector('head') || root;
  const body = root.querySelector('body') || root;
  const document = {
    head,
    body,
    activeElement: body,
    getElementById: id => root.querySelector(`#${id}`),
    querySelector: sel => root.querySelector(sel),
    querySelectorAll: sel => root.querySelectorAll(sel),
    createElement: tag => {
      const el = new MiniElement(tag);
      el._ownerDocument = document;
      return el;
    }
  };
  const attachOwner = node => {
    node._ownerDocument = document;
    for (const child of node.children) {
      if (typeof child !== 'string') attachOwner(child);
    }
  };
  attachOwner(root);
  const context = {
    document,
    window: { getSelection: () => null },
    navigator: { userAgent: 'Linux', clipboard: { writeText: async () => {} } },
    CustomEvent: MiniEvent,
    URLSearchParams,
    setTimeout: () => 0,
    clearTimeout: () => {},
    ...contextOverrides
  };
  if (typeof beforeRun === 'function') beforeRun(document, context);
  const vmContext = vm.createContext(context);
  (Array.isArray(scripts) ? scripts : [scripts]).forEach((src, i) =>
    vm.runInContext(src, vmContext, { filename: `site/script-${i}.js` })
  );
  return document;
}

async function fetchText(worker, origin, path, env) {
  const res = await worker.fetch(new Request(`${origin}${path}`, { method: 'GET' }), env);
  assert.equal(res.status, 200, `GET ${path}: expected 200`);
  return res.text();
}

export async function runSandboxSmoke(worker, origin, env, routes = null) {
  const [workflowHtml, tryHtml, docsHtml, statusHtml, pricingHtml, portalHtml] = await Promise.all([
    fetchText(worker, origin, '/how-it-works/', env),
    fetchText(worker, origin, '/try/', env),
    fetchText(worker, origin, '/docs/', env),
    fetchText(worker, origin, '/status/', env),
    fetchText(worker, origin, '/pricing/', env),
    fetchText(worker, origin, '/portal/', env)
  ]);
  const resolveAsset = (re, html) => (routes && Object.keys(routes).find(p => re.test(p))) || html.match(re)?.[0];
  const assetPaths = [
    resolveAsset(/^\/assets\/site\.[0-9a-f]{16}\.js$/, workflowHtml),
    resolveAsset(/^\/assets\/site-workflow\.[0-9a-f]{16}\.js$/, workflowHtml),
    resolveAsset(/^\/assets\/site-try\.[0-9a-f]{16}\.js$/, tryHtml),
    resolveAsset(/^\/assets\/site-docs\.[0-9a-f]{16}\.js$/, docsHtml),
    resolveAsset(/^\/assets\/site-status\.[0-9a-f]{16}\.js$/, statusHtml),
    resolveAsset(/^\/assets\/site-cli-fixtures\.[0-9a-f]{16}\.js$/, tryHtml),
    resolveAsset(/^\/assets\/site-billing\.[0-9a-f]{16}\.js$/, pricingHtml)
  ];
  assert.ok(assetPaths.every(Boolean), 'Could not resolve fingerprinted site JS assets');
  const [siteJs, siteWorkflowJs, siteTryJs, siteDocsJs, siteStatusJs, siteCliFixturesJs, siteBillingJs] =
    await Promise.all(assetPaths.map(p => fetchText(worker, origin, p, env)));
  const workflowScripts = [siteJs, siteWorkflowJs];
  const tryScripts = [siteCliFixturesJs, siteJs, siteTryJs];
  const docsScripts = [siteJs, siteDocsJs];
  const statusScripts = [siteJs, siteStatusJs];
  const billingScripts = [siteJs, siteBillingJs];

  assert.match(workflowHtml, /<noscript>[\s\S]*Workflow summary:/i, '/how-it-works/ must preserve <noscript> fallback');
  assert.match(tryHtml, /<noscript>[\s\S]*command guides/i, '/try/ must preserve <noscript> fallback');

  // 1. /how-it-works/ workflow sandbox state machine
  runWorkflowSandboxSmoke({ loadPageIntoVm, MiniElement, MiniEvent, workflowHtml, siteJs: workflowScripts });

  // 2. /try/#commands stateful CLI simulator and runnable quickstart/verify steps
  runTrySandboxSmoke({ loadPageIntoVm, MiniEvent, tryHtml, siteJs: tryScripts });

  // 2b. /try/ lazy-loads site-cli-fixtures.js + site-try.js on first interaction, replays actions, and retries on failure
  {
    const fixturesAssetPath = assetPaths[5];
    const tryAssetPath = assetPaths[2];
    const scriptsByUrl = new Map([
      [fixturesAssetPath, siteCliFixturesJs],
      [tryAssetPath, siteTryJs]
    ]);
    const setupLazyTryVm = () => {
      let vmCtx = null;
      const appendedScripts = [];
      const doc = loadPageIntoVm(tryHtml, [siteJs], {
        beforeRun: (d, ctx) => {
          const origAppendChild = d.head.appendChild.bind(d.head);
          d.head.appendChild = node => {
            if (node.tagName === 'script') appendedScripts.push(node);
            return origAppendChild(node);
          };
          vmCtx = ctx;
        }
      });
      const flushScripts = ({ failUrl = null } = {}) => {
        const pending = appendedScripts.splice(0, appendedScripts.length);
        for (const s of pending) {
          assert.equal(s.async, false, `Lazy script ${s.src} must set async = false`);
          if (failUrl && s.src === failUrl) {
            s.onerror?.();
            continue;
          }
          const code = scriptsByUrl.get(s.src);
          assert.ok(code, `Unexpected lazy script src: ${s.src}`);
          vm.runInContext(code, vmCtx, { filename: s.src });
          s.onload?.();
        }
      };
      return { doc, appendedScripts, flushScripts };
    };

    // Cold load appends 0 scripts, copy/tabs work immediately, command pill click loads & replays
    {
      const { doc, appendedScripts, flushScripts } = setupLazyTryVm();
      assert.equal(appendedScripts.length, 0, '/try/ cold load must not eagerly append sandbox scripts');
      const tabSource = doc.getElementById('tab-source');
      const buildPicker = doc.querySelector('#build .system-picker');
      tabSource.click();
      assert.equal(buildPicker.hidden, true, 'Setup tabs must work before sandbox scripts load');
      assert.equal(appendedScripts.length, 0, 'Setup tab click must not trigger sandbox script load');

      const statusBtn = doc.querySelectorAll('.commands button').find(b => b.dataset.cmd === 'status');
      statusBtn.click();
      // Duplicate trigger while in-flight must reuse single Promise and not append duplicate scripts
      doc.getElementById('try-sandbox').dispatchEvent(new MiniEvent('pointerenter'));
      assert.deepEqual(
        appendedScripts.map(s => s.src),
        [fixturesAssetPath, tryAssetPath],
        'First interaction must append fingerprinted fixtures and try scripts once'
      );
      flushScripts();
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(doc.getElementById('try-sandbox').dataset.tryReady, 'true');
      assert.equal(doc.getElementById('example').value, 'ord status', 'Triggering command click must replay after load');
      assert.ok(doc.getElementById('try-sandbox-output').classList.contains('is-ready'));
    }

    // [data-run-step] click outside #try-sandbox loads & replays step execution
    {
      const { doc, appendedScripts, flushScripts } = setupLazyTryVm();
      const qsStep = doc.querySelector('#quickstart [data-run-step]');
      qsStep.click();
      assert.equal(appendedScripts.length, 2, '[data-run-step] click must trigger sandbox script load');
      flushScripts();
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(doc.querySelector('#quickstart [data-step-progress]').textContent, '1 of 5 steps run');
    }

    // Typing custom command + Enter before load replays Enter with typed value
    {
      const { doc, appendedScripts, flushScripts } = setupLazyTryVm();
      const exampleInput = doc.getElementById('example');
      exampleInput.value = 'ord save -m "Lazy replay"';
      exampleInput.dispatchEvent(new MiniEvent('keydown', { key: 'Enter', bubbles: true }));
      assert.equal(appendedScripts.length, 2);
      flushScripts();
      await new Promise(resolve => setImmediate(resolve));
      assert.match(doc.getElementById('cmd-diff-output').textContent, /Lazy replay/);
      assert.match(doc.getElementById('cmd-status-pill').textContent, /saved · rev_4093/);
    }

    // Network error writes plain-text status to #cmd-run-status and clears Promise so retry succeeds
    {
      const { doc, appendedScripts, flushScripts } = setupLazyTryVm();
      const statusBtn = doc.querySelectorAll('.commands button').find(b => b.dataset.cmd === 'status');
      statusBtn.click();
      assert.equal(appendedScripts.length, 2);
      flushScripts({ failUrl: tryAssetPath });
      await new Promise(resolve => setImmediate(resolve));
      assert.match(
        doc.getElementById('cmd-run-status').textContent,
        /Could not load the interactive CLI sandbox/i,
        'Network failure must write plain-text status message to #cmd-run-status'
      );
      assert.notEqual(doc.getElementById('try-sandbox').dataset.tryReady, 'true');

      // Retry click only needs to re-fetch the failed script (fixtures already loaded)
      statusBtn.click();
      assert.deepEqual(appendedScripts.map(s => s.src), [tryAssetPath], 'Retry must re-append only the unloaded try script');
      flushScripts();
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(doc.getElementById('try-sandbox').dataset.tryReady, 'true');
      assert.equal(doc.getElementById('example').value, 'ord status');
    }
  }

  // 3. /try/ clipboard fallback error class & 4-second reset handling
  {
    let shouldFail = true;
    let scheduledReset = null;
    let scheduledDelay = null;
    const doc = loadPageIntoVm(tryHtml, tryScripts, {
      navigator: {
        userAgent: 'Linux',
        clipboard: {
          writeText: async () => {
            if (shouldFail) throw new Error('Clipboard blocked');
          }
        }
      },
      setTimeout: (fn, delay) => {
        scheduledReset = fn;
        scheduledDelay = delay;
        return 1;
      },
      clearTimeout: () => {
        scheduledReset = null;
      }
    });
    const exampleCopyBtn = doc.querySelector('.copy[data-copy-target="example"]');
    const exampleStatus = doc.getElementById('example-copy-status');

    exampleCopyBtn.click();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(exampleCopyBtn.textContent, 'Selected');
    assert.ok(exampleStatus.classList.contains('is-error'), 'Clipboard failure must add .is-error to status');
    assert.match(exampleStatus.textContent, /Clipboard unavailable/);
    assert.equal(scheduledDelay, 4000, 'Reset timer must use 4000ms delay');
    assert.equal(typeof scheduledReset, 'function', 'Reset timer callback must be scheduled');

    // Timer reset clears .is-error and status text
    scheduledReset();
    assert.equal(exampleCopyBtn.textContent, 'Copy');
    assert.ok(!exampleStatus.classList.contains('is-error'), 'Reset timer must remove .is-error');
    assert.equal(exampleStatus.textContent, '');

    // Subsequent successful copy clears .is-error immediately
    exampleCopyBtn.click();
    await new Promise(resolve => setImmediate(resolve));
    assert.ok(exampleStatus.classList.contains('is-error'));
    shouldFail = false;
    exampleCopyBtn.click();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(exampleCopyBtn.textContent, 'Copied');
    assert.ok(!exampleStatus.classList.contains('is-error'), 'Successful copy must clear .is-error');
    assert.equal(exampleStatus.textContent, 'Copied to clipboard.');

    // Hardened fallback lookup skips inline heading <code> when data-copy-target is omitted
    const fallbackCopies = [];
    const fallbackDoc = loadPageIntoVm(
      `<body>
        <div class="snippet" id="fb-snippet">
          <div class="row"><span class="micro">Demo <code>ord-demo</code></span><button type="button" class="copy" hidden>Copy</button></div>
          <pre><code>docker run --rm ghcr.io/ordinality-labs/ordinality:preview ord-demo</code></pre>
          <p role="status"></p>
        </div>
        <li class="step-row" id="fb-step">
          <div class="step-main"><div class="step-title">Init beside <code>.git</code></div><code class="step-code">ord init</code></div>
          <button type="button" class="copy" hidden>Copy</button>
          <p role="status"></p>
        </li>
      </body>`,
      [siteJs],
      {
        navigator: {
          userAgent: 'Linux',
          clipboard: {
            writeText: async text => {
              fallbackCopies.push(text);
            }
          }
        }
      }
    );
    fallbackDoc.querySelector('#fb-snippet .copy').click();
    assert.equal(
      fallbackCopies.at(-1),
      'docker run --rm ghcr.io/ordinality-labs/ordinality:preview ord-demo',
      'Fallback .copy in .snippet must prefer pre > code over inline heading <code>'
    );
    fallbackDoc.querySelector('#fb-step .copy').click();
    assert.equal(
      fallbackCopies.at(-1),
      'ord init',
      'Fallback .copy in .step-row must prefer code.step-code over inline heading <code>'
    );
  }

  // 4. /docs/ quick-filter bar and inline CLI fixture runners
  await runDocsSandboxSmoke({ loadPageIntoVm, MiniEvent, docsHtml, siteJs: docsScripts });

  // 5. /status/ capability probes and platform/signature profile selectors
  runStatusSandboxSmoke(loadPageIntoVm(statusHtml, statusScripts));

  // 6. /pricing/ and /portal/ forms, validation, connectivity errors, and Stripe return banners
  await runBillingPortalSandboxSmoke({ loadPageIntoVm, MiniEvent, pricingHtml, portalHtml, siteJs: billingScripts });

  // 7. Deferred masthead offset sync via ResizeObserver and requestAnimationFrame without synchronous reflow
  {
    const mastheadHtml = `<body>
      <header class="masthead sticky"><div class="masthead-inner"></div></header>
      <div class="snippet"><pre><code>ord status</code></pre><button type="button" class="copy" hidden>Copy</button></div>
    </body>`;

    const createStyleStore = () => {
      const props = new Map();
      return {
        props,
        style: {
          setProperty: (k, v) => props.set(k, String(v)),
          removeProperty: k => props.delete(k)
        }
      };
    };

    // 7a. ResizeObserver path: no synchronous reads on load, uses observed box sizes, coalesces resize rAF, clears on static
    let styleCalls = 0;
    let rectCalls = 0;
    let mastheadPos = 'sticky';
    let rectHeight = 70.4;
    let observerCallback = null;
    let observedTarget = null;
    const rafQueue = [];
    const resizeListeners = [];
    const { props: roProps, style: roStyle } = createStyleStore();
    const roDoc = loadPageIntoVm(mastheadHtml, [siteJs], {
      window: {
        getSelection: () => null,
        getComputedStyle: () => {
          styleCalls += 1;
          return { position: mastheadPos };
        },
        requestAnimationFrame: cb => {
          rafQueue.push(cb);
          return rafQueue.length;
        },
        addEventListener: (type, fn) => {
          if (type === 'resize') resizeListeners.push(fn);
        }
      },
      ResizeObserver: class MockResizeObserver {
        constructor(cb) {
          observerCallback = cb;
        }
        observe(target) {
          observedTarget = target;
        }
      },
      beforeRun: doc => {
        doc.documentElement = { style: roStyle };
        const masthead = doc.querySelector('header.masthead');
        masthead.getBoundingClientRect = () => {
          rectCalls += 1;
          return { height: rectHeight };
        };
      }
    });
    assert.equal(styleCalls, 0, 'site.js must not call getComputedStyle synchronously during load');
    assert.equal(rectCalls, 0, 'site.js must not call getBoundingClientRect synchronously during load');
    assert.equal(observedTarget, roDoc.querySelector('header.masthead'), 'ResizeObserver must observe header.masthead');
    assert.equal(rafQueue.length, 0, 'ResizeObserver path must not schedule an initial rAF');

    observerCallback([{ borderBoxSize: [{ blockSize: 64.2 }], contentRect: { height: 60 } }]);
    assert.equal(roProps.get('--sticky-header-offset'), '80px', 'ResizeObserver must prefer borderBoxSize[0].blockSize');
    assert.equal(rectCalls, 0, 'ResizeObserver borderBoxSize update must not call getBoundingClientRect');

    observerCallback([{ contentRect: { height: 92.1 } }]);
    assert.equal(roProps.get('--sticky-header-offset'), '108px', 'ResizeObserver must fall back to contentRect.height');
    assert.equal(rectCalls, 0, 'ResizeObserver contentRect update must not call getBoundingClientRect');

    assert.equal(resizeListeners.length, 1, 'site.js must register a window resize listener');
    resizeListeners[0]();
    resizeListeners[0]();
    assert.equal(rafQueue.length, 1, 'Multiple resize events in one frame must coalesce into a single rAF');

    mastheadPos = 'static';
    rafQueue.shift()();
    assert.ok(!roProps.has('--sticky-header-offset'), 'Resize to static masthead must remove --sticky-header-offset');

    mastheadPos = 'fixed';
    resizeListeners[0]();
    assert.equal(rafQueue.length, 1, 'Subsequent resize after rAF flush must schedule a new rAF');
    rafQueue.shift()();
    assert.equal(rectCalls, 1, 'Resize fallback without observer entry must read getBoundingClientRect once');
    assert.equal(roProps.get('--sticky-header-offset'), '86px', 'Fixed masthead resize must set --sticky-header-offset');

    // 7b. Fallback path without ResizeObserver: defers initial measurement to requestAnimationFrame
    let rafStyleCalls = 0;
    let rafRectCalls = 0;
    const fallbackRafQueue = [];
    const { props: rafProps, style: rafStyle } = createStyleStore();
    loadPageIntoVm(mastheadHtml, [siteJs], {
      window: {
        getSelection: () => null,
        getComputedStyle: () => {
          rafStyleCalls += 1;
          return { position: 'sticky' };
        },
        requestAnimationFrame: cb => {
          fallbackRafQueue.push(cb);
          return fallbackRafQueue.length;
        },
        addEventListener: () => {}
      },
      beforeRun: doc => {
        doc.documentElement = { style: rafStyle };
        doc.querySelector('header.masthead').getBoundingClientRect = () => {
          rafRectCalls += 1;
          return { height: 65 };
        };
      }
    });
    assert.equal(rafStyleCalls, 0, 'rAF fallback must not call getComputedStyle synchronously during load');
    assert.equal(rafRectCalls, 0, 'rAF fallback must not call getBoundingClientRect synchronously during load');
    assert.equal(fallbackRafQueue.length, 1, 'Without ResizeObserver, initial sync must schedule one rAF');
    fallbackRafQueue.shift()();
    assert.equal(rafRectCalls, 1, 'rAF fallback flush must measure masthead height once');
    assert.equal(rafProps.get('--sticky-header-offset'), '80px', 'rAF fallback must set --sticky-header-offset');

    // 7c. Minimal environment without ResizeObserver or requestAnimationFrame: safe no-op
    let minStyleCalls = 0;
    let minRectCalls = 0;
    const minResizeListeners = [];
    const { props: minProps, style: minStyle } = createStyleStore();
    loadPageIntoVm(mastheadHtml, [siteJs], {
      window: {
        getSelection: () => null,
        getComputedStyle: () => {
          minStyleCalls += 1;
          return { position: 'sticky' };
        },
        addEventListener: (type, fn) => {
          if (type === 'resize') minResizeListeners.push(fn);
        }
      },
      beforeRun: doc => {
        doc.documentElement = { style: minStyle };
        doc.querySelector('header.masthead').getBoundingClientRect = () => {
          minRectCalls += 1;
          return { height: 65 };
        };
      }
    });
    minResizeListeners.forEach(fn => fn());
    assert.equal(minStyleCalls, 0, 'Absent ResizeObserver and rAF must not read getComputedStyle');
    assert.equal(minRectCalls, 0, 'Absent ResizeObserver and rAF must not read getBoundingClientRect');
    assert.equal(minProps.size, 0, 'Absent ResizeObserver and rAF must leave CSS fallback offset untouched');
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  const workerUrl = new URL('./dist/worker.mjs', import.meta.url);
  const publicDirUrl = new URL('./dist/public/', import.meta.url);
  assert.ok(existsSync(workerUrl), 'Missing site/dist/worker.mjs; run `node site/build.mjs` first.');
  assert.ok(existsSync(publicDirUrl), 'Missing site/dist/public/; run `node site/build.mjs` first.');
  const { default: worker, routes } = await import(workerUrl.href);
  const assetsEnv = createLocalAssetsEnv(fileURLToPath(publicDirUrl));
  await runSandboxSmoke(worker, 'https://ordinality.dev', assetsEnv, routes);
  console.log('Verified interactive sandbox smoke checks.');
}
