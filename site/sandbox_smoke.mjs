import assert from 'node:assert/strict';
import vm from 'node:vm';
import { runBillingPortalSandboxSmoke, runStatusSandboxSmoke } from './smoke_redirects.mjs';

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

  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }

  dispatchEvent(event) {
    for (const fn of this.listeners.get(event.type) || []) {
      fn(event);
    }
    return !event.defaultPrevented;
  }

  click() {
    if (this.disabled) return;
    this.dispatchEvent(new MiniEvent('click'));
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

function loadPageIntoVm(html, siteJs, overrides = {}) {
  const root = parseHtml(html);
  const body = root.querySelector('body') || root;
  const document = {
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
    ...overrides
  };
  vm.runInNewContext(siteJs, context, { filename: 'site/site.js' });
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
  const siteJsPath =
    (routes && Object.keys(routes).find(p => /^\/assets\/site\.[0-9a-f]{16}\.js$/.test(p))) ||
    workflowHtml.match(/\/assets\/site\.[0-9a-f]{16}\.js/)?.[0];
  assert.ok(siteJsPath, 'Could not resolve fingerprinted /assets/site.<hash>.js path from routes manifest');
  const siteJs = await fetchText(worker, origin, siteJsPath, env);

  assert.match(workflowHtml, /<noscript>[\s\S]*Workflow summary:/i, '/how-it-works/ must preserve <noscript> fallback');
  assert.match(tryHtml, /<noscript>[\s\S]*command guides/i, '/try/ must preserve <noscript> fallback');

  // 1. /how-it-works/ workflow sandbox state machine
  {
    const doc = loadPageIntoVm(workflowHtml, siteJs);
    const historyBtns = doc.querySelectorAll('#wf-history-list .history-item');
    const step4Title = doc.getElementById('wf-step4-title');
    const step4Badge = doc.getElementById('wf-step4-badge');
    const applyUndoBtn = doc.getElementById('wf-apply-undo');
    const verifyProofBtn = doc.getElementById('wf-verify-proof');
    const resetProofBtn = doc.getElementById('wf-reset-proof');
    const proofCardVerifyBtn = doc.getElementById('wf-proof-verify');
    const proofCardResetBtn = doc.getElementById('wf-proof-reset');
    const barsGroup = doc.getElementById('wf-chart-bars');
    const lineGroup = doc.getElementById('wf-chart-line');
    const salesSvg = doc.getElementById('wf-sales-svg');
    const chartBars = doc.querySelectorAll('#wf-chart-bars rect');
    const chartPoints = doc.querySelectorAll('#wf-chart-line circle.sales-point');
    const salesInspector = doc.getElementById('wf-sales-inspector');
    const exportBtn = doc.getElementById('wf-export-btn');
    const proofTab = doc.getElementById('wf-tab-op');
    const lensPanel = doc.getElementById('wf-lens-panel');
    const cliOutput = doc.getElementById('wf-cli-output');
    const proofCard = doc.getElementById('wf-proof-card');
    const proofIntact = doc.getElementById('wf-proof-intact');
    const proofVerdict = doc.getElementById('wf-proof-verdict');
    const proofJson = doc.getElementById('wf-proof-json');
    const proofSig = doc.getElementById('wf-proof-sig');
    const strictBtn = doc.getElementById('wf-profile-strict');
    const proofTamperBtn = doc.getElementById('wf-proof-tamper');
    const proofScopeBtn = doc.getElementById('wf-proof-scope');

    assert.equal(historyBtns.length, 4, 'workflow sandbox should have 4 history steps');
    assert.equal(step4Title.textContent, '4. Undo run 8f2a (dry-run)');
    assert.equal(step4Badge.textContent, 'Selected');
    assert.ok(step4Badge.classList.contains('is-selected'));
    assert.ok(!step4Badge.classList.contains('is-applied'));

    // Initial Step 4 dry-run renders line chart with Export CSV visible and interactive SVG points/bars
    assert.equal(lineGroup.hidden, false, 'Initial dry-run must show line chart');
    assert.equal(barsGroup.hidden, true, 'Initial dry-run must hide bar chart');
    assert.match(salesSvg.getAttribute('aria-label'), /line chart$/);
    assert.equal(exportBtn.hidden, false, 'Initial dry-run must keep Export CSV visible');
    assert.equal(chartBars.length, 6, 'Expected 6 interactive bar elements in #wf-chart-bars');
    assert.equal(chartPoints.length, 6, 'Expected 6 interactive point elements in #wf-chart-line');
    for (const el of [...chartBars, ...chartPoints]) {
      assert.equal(el.getAttribute('tabindex'), '0', 'Chart elements must be keyboard-focusable');
      assert.equal(el.getAttribute('role'), 'button', 'Chart elements must expose role="button"');
      assert.ok(el.getAttribute('aria-label'), 'Chart elements must expose descriptive aria-label');
    }
    assert.ok(salesInspector, 'Missing #wf-sales-inspector live strip');
    assert.match(salesInspector.textContent, /Apr[\s\S]*\$122k[\s\S]*LineChart/);

    // Clicking and arrow-key navigating line points updates the live inspector strip and moves focus
    chartPoints[0].click();
    assert.match(salesInspector.textContent, /Jan[\s\S]*\$58k[\s\S]*LineChart/);
    assert.equal(chartPoints[0].getAttribute('aria-pressed'), 'true');
    chartPoints[0].dispatchEvent(new MiniEvent('keydown', { key: 'ArrowRight' }));
    assert.equal(doc.activeElement, chartPoints[1], 'ArrowRight must focus next chart point');
    assert.match(salesInspector.textContent, /Feb[\s\S]*\$93k[\s\S]*LineChart/);
    chartPoints[1].dispatchEvent(new MiniEvent('keydown', { key: 'ArrowLeft' }));
    assert.equal(doc.activeElement, chartPoints[0], 'ArrowLeft must focus previous chart point');
    assert.match(salesInspector.textContent, /Jan[\s\S]*\$58k/);
    chartPoints[3].dispatchEvent(new MiniEvent('keydown', { key: 'Enter' }));
    assert.match(salesInspector.textContent, /Apr[\s\S]*\$122k/);

    // Proof starts pending, not pre-verified; both verify buttons enabled, Reset buttons hidden, pending JSON matches
    assert.ok(proofCardVerifyBtn, '#wf-proof-card must include inline Verify change.ocp button');
    assert.ok(resetProofBtn, '.sandbox-actions must include Reset button');
    assert.ok(proofCardResetBtn, '#wf-proof-card must include inline Reset button');
    assert.equal(verifyProofBtn.disabled, false, 'Verify change.ocp must start enabled');
    assert.equal(proofCardVerifyBtn.disabled, false, 'Card Verify change.ocp must start enabled');
    assert.equal(resetProofBtn.hidden, true, 'Sandbox Reset button must start hidden');
    assert.equal(proofCardResetBtn.hidden, true, 'Card Reset button must start hidden');
    assert.equal(verifyProofBtn.textContent, 'Verify change.ocp');
    assert.equal(proofCardVerifyBtn.textContent, 'Verify change.ocp');
    assert.match(proofIntact.textContent, /Pending offline check/);
    assert.match(proofVerdict.textContent, /Pending offline verification/);
    assert.ok(proofCard.classList.contains('is-pending'));
    assert.match(cliOutput.textContent, /Proof change\.ocp: Pending offline check/);
    assert.ok(cliOutput.querySelector('.cli-pending'), 'Initial Action Log proof status must use .cli-pending');
    assert.ok(proofJson, 'Missing #wf-proof-json readout');
    const pendingEnv = JSON.parse(proofJson.textContent);
    assert.equal(pendingEnv.schema, 'ordinality.cli.v1');
    assert.equal(pendingEnv.command, 'proof verify');
    assert.equal(pendingEnv.ok, false);
    assert.equal(pendingEnv.status, 'pending');
    assert.equal(pendingEnv.verified_offline, false);

    // Apply selective undo -> updates Step 4 title, badge, and switches SVG to bar chart
    applyUndoBtn.click();
    assert.equal(step4Title.textContent, '4. Undo run 8f2a (applied)');
    assert.equal(step4Badge.textContent, 'Applied');
    assert.ok(step4Badge.classList.contains('is-selected'));
    assert.ok(!step4Badge.classList.contains('is-applied'));
    assert.equal(applyUndoBtn.textContent, 'Reset Undo Preview');
    assert.equal(barsGroup.hidden, false, 'Apply Selective Undo must reveal bar chart');
    assert.equal(lineGroup.hidden, true, 'Apply Selective Undo must hide line chart');
    assert.match(salesSvg.getAttribute('aria-label'), /bar chart$/);
    assert.equal(exportBtn.hidden, false, 'Apply Selective Undo must keep Export CSV visible');
    assert.match(salesInspector.textContent, /Apr[\s\S]*\$122k[\s\S]*BarChart[\s\S]*Reverted run 8f2a/);
    chartBars[5].click();
    assert.match(salesInspector.textContent, /Jun[\s\S]*\$144k[\s\S]*BarChart/);
    chartBars[5].dispatchEvent(new MiniEvent('keydown', { key: 'ArrowLeft' }));
    assert.equal(doc.activeElement, chartBars[4], 'ArrowLeft on bar chart must focus previous bar');
    assert.match(salesInspector.textContent, /May[\s\S]*\$102k[\s\S]*BarChart/);

    // Selecting Steps 1, 2, 3 while undo is applied keeps single is-selected highlight
    for (const idx of [0, 1, 2]) {
      historyBtns[idx].click();
      const selectedItems = historyBtns.filter(btn => btn.classList.contains('is-selected'));
      assert.equal(selectedItems.length, 1, `Step ${idx + 1}: expected exactly one is-selected history item`);
      assert.equal(selectedItems[0], historyBtns[idx]);
      assert.equal(historyBtns[idx].getAttribute('aria-pressed'), 'true');
      assert.equal(step4Title.textContent, '4. Undo run 8f2a (applied)');
      assert.equal(step4Badge.textContent, 'Applied');
      assert.ok(!step4Badge.classList.contains('is-selected'), `Step ${idx + 1}: #wf-step4-badge must not keep is-selected`);
      assert.ok(step4Badge.classList.contains('is-applied'), `Step ${idx + 1}: #wf-step4-badge should show muted is-applied`);
    }

    // Resetting undo returns Step 4 to dry-run and restores line chart
    applyUndoBtn.click();
    assert.equal(step4Title.textContent, '4. Undo run 8f2a (dry-run)');
    assert.equal(step4Badge.textContent, 'Selected');
    assert.ok(step4Badge.classList.contains('is-selected'));
    assert.ok(!step4Badge.classList.contains('is-applied'));
    assert.equal(lineGroup.hidden, false, 'Reset Undo Preview must restore line chart');
    assert.equal(barsGroup.hidden, true, 'Reset Undo Preview must hide bar chart');
    assert.match(salesSvg.getAttribute('aria-label'), /line chart$/);
    assert.equal(exportBtn.hidden, false, 'Reset Undo Preview must keep Export CSV visible');

    // Verify change.ocp transitions pending -> verified with a single renderWorkflow() call and moves focus to Reset
    let renderCount = 0;
    const origDesc = Object.getOwnPropertyDescriptor(MiniElement.prototype, 'innerHTML');
    Object.defineProperty(cliOutput, 'innerHTML', {
      get: () => origDesc.get.call(cliOutput),
      set: v => {
        if (v === '') renderCount += 1;
        origDesc.set.call(cliOutput, v);
      }
    });

    verifyProofBtn.click();
    assert.equal(renderCount, 1, 'Verify change.ocp must trigger renderWorkflow() exactly once');
    assert.equal(proofTab.getAttribute('aria-selected'), 'true', 'Offline Proofs tab should be active');
    assert.equal(lensPanel.hidden, false, 'Offline Proofs lens panel should be visible');
    assert.match(lensPanel.textContent, /accepted: true/);
    assert.match(lensPanel.textContent, /code: "OK"/);
    assert.match(cliOutput.textContent, /Proof change\.ocp: Verified/);
    assert.ok(cliOutput.querySelector('.cli-ok'), 'Verified Action Log proof status must use .cli-ok');
    assert.equal(proofIntact.textContent, '✓ Intact (SHA-384 PASS)');
    assert.match(proofVerdict.textContent, /Verified/);
    assert.ok(!proofCard.classList.contains('is-pending'));
    assert.equal(verifyProofBtn.disabled, true, 'Verify change.ocp must be disabled after verification');
    assert.equal(proofCardVerifyBtn.disabled, true, 'Card Verify change.ocp must be disabled after verification');
    assert.equal(resetProofBtn.hidden, false, 'Sandbox Reset button must reveal after verification');
    assert.equal(proofCardResetBtn.hidden, false, 'Card Reset button must reveal after verification');
    assert.equal(doc.activeElement, resetProofBtn, 'Verify change.ocp must move focus to Reset button');
    assert.equal(verifyProofBtn.textContent, 'change.ocp Verified ✓');
    assert.equal(proofCardVerifyBtn.textContent, 'change.ocp Verified ✓');

    // Repeated clicks on either verify button must not re-render
    verifyProofBtn.click();
    proofCardVerifyBtn.click();
    assert.equal(renderCount, 1, 'Disabled Verify change.ocp buttons must not re-render on repeated clicks');

    // Clicking Reset restores pending state, re-enables Verify change.ocp, and returns focus to Verify change.ocp
    resetProofBtn.click();
    assert.equal(verifyProofBtn.disabled, false, 'Reset must re-enable Verify change.ocp');
    assert.equal(proofCardVerifyBtn.disabled, false, 'Reset must re-enable Card Verify change.ocp');
    assert.equal(resetProofBtn.hidden, true, 'Reset must hide itself once pending');
    assert.equal(proofCardResetBtn.hidden, true, 'Card Reset must hide itself once pending');
    assert.equal(doc.activeElement, verifyProofBtn, 'Reset must return focus to Verify change.ocp');
    const resetEnv = JSON.parse(proofJson.textContent);
    assert.equal(resetEnv.ok, false);
    assert.equal(resetEnv.status, 'pending');
    assert.equal(resetEnv.verified_offline, false);

    // Re-verify to check verified ordinality.cli.v1 JSON preview & signature profile selector
    verifyProofBtn.click();
    const verifiedEnv = JSON.parse(proofJson.textContent);
    assert.equal(verifiedEnv.schema, 'ordinality.cli.v1');
    assert.equal(verifiedEnv.command, 'proof verify');
    assert.equal(verifiedEnv.ok, true);
    assert.equal(verifiedEnv.data.verified_offline, true);
    assert.equal(verifiedEnv.data.signature_profile, 'composite-mldsa87-p384');

    strictBtn.click();
    assert.equal(strictBtn.getAttribute('aria-pressed'), 'true');
    assert.equal(proofSig.textContent, 'ML-DSA-87 (Strict)');
    const strictEnv = JSON.parse(proofJson.textContent);
    assert.equal(strictEnv.schema, 'ordinality.cli.v1');
    assert.equal(strictEnv.data.signature_profile, 'mldsa87-strict');

    // Tamper digest updates Action Log, Offline Proofs, JSON preview, and proof card to Rejected (ERR_PCC_DIGEST_MISMATCH)
    proofTamperBtn.click();
    assert.match(cliOutput.textContent, /Proof change\.ocp: Rejected \(ERR_PCC_DIGEST_MISMATCH\)/);
    assert.ok(cliOutput.querySelector('.cli-error'), 'Tamper Action Log proof status must use .cli-error');
    assert.match(lensPanel.textContent, /code: "ERR_PCC_DIGEST_MISMATCH"/);
    assert.match(proofVerdict.textContent, /ERR_PCC_DIGEST_MISMATCH/);
    assert.match(proofVerdict.textContent, /DIGEST_MISMATCH/);
    assert.equal(verifyProofBtn.disabled, false, 'Verify button must re-enable in tamper mode');
    assert.equal(proofCardVerifyBtn.disabled, false, 'Card verify button must re-enable in tamper mode');
    assert.equal(proofCardResetBtn.hidden, false, 'Card Reset button must be visible in tamper mode');
    assert.equal(verifyProofBtn.textContent, 'Verify change.ocp');
    assert.equal(proofCardVerifyBtn.textContent, 'Verify change.ocp');
    const tamperEnv = JSON.parse(proofJson.textContent);
    assert.equal(tamperEnv.schema, 'ordinality.cli.v1');
    assert.equal(tamperEnv.ok, false);
    assert.equal(tamperEnv.error.accepted, false);
    assert.equal(tamperEnv.error.code, 'ERR_PCC_DIGEST_MISMATCH');
    assert.equal(tamperEnv.error.kind, 'DIGEST_MISMATCH');

    // Scope mismatch updates Action Log, Offline Proofs, JSON preview, and proof card to Rejected (ERR_ACW_SCOPE)
    proofScopeBtn.click();
    assert.match(cliOutput.textContent, /Proof change\.ocp: Rejected \(ERR_ACW_SCOPE\)/);
    assert.ok(cliOutput.querySelector('.cli-error'), 'Scope Action Log proof status must use .cli-error');
    assert.match(lensPanel.textContent, /code: "ERR_ACW_SCOPE"/);
    assert.match(proofVerdict.textContent, /ERR_ACW_SCOPE/);
    assert.match(proofVerdict.textContent, /SCOPE_VIOLATION/);
    assert.equal(verifyProofBtn.disabled, false);
    assert.equal(proofCardVerifyBtn.disabled, false);
    const scopeEnv = JSON.parse(proofJson.textContent);
    assert.equal(scopeEnv.schema, 'ordinality.cli.v1');
    assert.equal(scopeEnv.ok, false);
    assert.equal(scopeEnv.error.accepted, false);
    assert.equal(scopeEnv.error.code, 'ERR_ACW_SCOPE');
    assert.equal(scopeEnv.error.kind, 'SCOPE_VIOLATION');

    // Clicking the inline #wf-proof-verify button re-verifies in a single renderWorkflow() pass and focuses card Reset
    const beforeCardVerifyCount = renderCount;
    proofCardVerifyBtn.click();
    assert.equal(renderCount, beforeCardVerifyCount + 1, 'Card Verify change.ocp must trigger renderWorkflow() exactly once');
    assert.match(cliOutput.textContent, /Proof change\.ocp: Verified/);
    assert.ok(cliOutput.querySelector('.cli-ok'));
    assert.match(lensPanel.textContent, /code: "OK"/);
    assert.equal(proofIntact.textContent, '✓ Intact (SHA-384 PASS)');
    assert.match(proofVerdict.textContent, /Verified/);
    assert.equal(verifyProofBtn.disabled, true);
    assert.equal(proofCardVerifyBtn.disabled, true);
    assert.equal(doc.activeElement, proofCardResetBtn, 'Card Verify change.ocp must focus Card Reset button');
    assert.equal(verifyProofBtn.textContent, 'change.ocp Verified ✓');
    assert.equal(proofCardVerifyBtn.textContent, 'change.ocp Verified ✓');

    // Clicking card Reset restores pending state and focuses card Verify button
    proofCardResetBtn.click();
    assert.equal(proofCardVerifyBtn.disabled, false);
    assert.equal(proofCardResetBtn.hidden, true);
    assert.equal(doc.activeElement, proofCardVerifyBtn, 'Card Reset must return focus to Card Verify change.ocp');
  }

  // 2. /try/#commands CLI sandbox state machine & flag consistency
  {
    const doc = loadPageIntoVm(tryHtml, siteJs);
    const familyBtns = doc.querySelectorAll('.families button');
    const cmdBtns = doc.querySelectorAll('.commands button');
    const byCmd = name => cmdBtns.find(b => b.dataset.cmd === name);
    const example = doc.querySelector('.example');
    const outputContainer = doc.getElementById('try-sandbox-output');
    const statusPill = doc.getElementById('cmd-status-pill');
    const diffOutput = doc.getElementById('cmd-diff-output');
    const jsonPill = doc.getElementById('cmd-json-pill');
    const jsonOutput = doc.getElementById('cmd-json-output');
    const runStatus = doc.getElementById('cmd-run-status');
    const runCmdBtn = doc.getElementById('run-cmd-btn');
    const exampleCopyBtn = doc.querySelector('.copy[data-copy-target="example"]');
    const diffCopyBtn = doc.querySelector('.copy[data-copy-target="cmd-diff-output"]');
    const jsonCopyBtn = doc.querySelector('.copy[data-copy-target="cmd-json-output"]');

    // .example must not wrap outputs in an outer live region; run feedback uses dedicated role="status"
    assert.equal(example.getAttribute('aria-live'), null, '.example must not set aria-live');
    assert.equal(example.getAttribute('aria-atomic'), null, '.example must not set aria-atomic');
    assert.ok(runStatus, 'Missing dedicated #cmd-run-status element');
    assert.equal(runStatus.getAttribute('role'), 'status', '#cmd-run-status must have role="status"');

    // Initial load: init is selected in unrun ready state; output Copy buttons disabled, example Copy enabled
    assert.equal(statusPill.textContent, 'ready · not run');
    assert.equal(jsonPill.textContent, 'ready');
    assert.ok(!jsonPill.classList.contains('is-ok'));
    assert.ok(outputContainer.classList.contains('is-ready'));
    assert.match(diffOutput.textContent, /Ready to run: \$ ord init/);
    assert.ok(!jsonOutput.textContent.includes('"schema"') && !jsonOutput.textContent.includes('schema_version'), 'Unrun command must not pre-render JSON fixture');
    assert.equal(exampleCopyBtn.disabled, false, 'Example command Copy button must stay enabled before run');
    assert.equal(diffCopyBtn.disabled, true, 'Diff output Copy button must be disabled before run');
    assert.equal(jsonCopyBtn.disabled, true, 'JSON output Copy button must be disabled before run');
    assert.equal(runStatus.textContent, '', 'Unrun command must not show run confirmation');

    // Run init -> reveals init output and enables output Copy buttons
    runCmdBtn.click();
    assert.equal(statusPill.textContent, 'clean · Git-colocated');
    assert.equal(jsonPill.textContent, 'ok: true');
    assert.ok(jsonPill.classList.contains('is-ok'));
    assert.ok(!outputContainer.classList.contains('is-ready'));
    assert.match(diffOutput.textContent, /initialized ord repository[\s\S]*git colocation: active/);
    assert.match(jsonOutput.textContent, /"command": "init"/);
    assert.equal(diffCopyBtn.disabled, false, 'Diff output Copy button must be enabled after run');
    assert.equal(jsonCopyBtn.disabled, false, 'JSON output Copy button must be enabled after run');
    assert.match(runStatus.textContent, /ord init.*run #1/, 'First run must announce run #1');

    // Repeat run -> increments per-command run count to run #2
    runCmdBtn.click();
    assert.match(runStatus.textContent, /ord init.*run #2/, 'Repeat run must announce run #2');

    // Switch to Agents family -> agent and undo must be unrun without run count leak and with output Copy disabled
    familyBtns[1].click();
    assert.equal(statusPill.textContent, 'ready · not run');
    assert.equal(jsonPill.textContent, 'ready');
    assert.ok(!jsonPill.textContent.includes('run #1'), 'run #1 must not leak to agent');
    assert.equal(runStatus.textContent, '', 'Run confirmation must not leak to unrun agent');
    assert.equal(diffCopyBtn.disabled, true, 'Diff output Copy button must disable on unrun agent');
    assert.equal(jsonCopyBtn.disabled, true, 'JSON output Copy button must disable on unrun agent');
    assert.equal(exampleCopyBtn.disabled, false, 'Example Copy button must remain enabled on unrun agent');
    assert.match(diffOutput.textContent, /Ready to run: \$ ord agent/);

    byCmd('undo').click();
    assert.equal(statusPill.textContent, 'ready · not run');
    assert.equal(jsonPill.textContent, 'ready');
    assert.ok(!jsonPill.textContent.includes('run #1'), 'run #1 must not leak to undo');
    assert.equal(runStatus.textContent, '', 'Run confirmation must not leak to unrun undo');
    assert.equal(diffCopyBtn.disabled, true, 'Diff output Copy button must disable on unrun undo');
    assert.equal(jsonCopyBtn.disabled, true, 'JSON output Copy button must disable on unrun undo');
    assert.match(diffOutput.textContent, /Ready to run: \$ ord undo/);

    // Run undo -> reveals undo output while agent remains unrun
    runCmdBtn.click();
    assert.equal(statusPill.textContent, 'dry-run · 1 revert');
    assert.match(diffOutput.textContent, /revert charts\/Sales\.tsx/);
    assert.match(jsonOutput.textContent, /"command": "undo"/);
    assert.equal(diffCopyBtn.disabled, false, 'Diff output Copy button must enable after running undo');
    assert.equal(jsonCopyBtn.disabled, false, 'JSON output Copy button must enable after running undo');
    assert.match(runStatus.textContent, /ord undo.*run #1/, 'undo must track its own run #1');

    byCmd('agent').click();
    assert.equal(statusPill.textContent, 'ready · not run', 'Unrun agent must remain in ready state after running undo');
    assert.equal(runStatus.textContent, '', 'Unrun agent must keep empty run confirmation');
    assert.equal(diffCopyBtn.disabled, true);
    assert.equal(jsonCopyBtn.disabled, true);

    // Switch back to History -> init preserves its executed output, enabled copy buttons, and run #2
    familyBtns[0].click();
    assert.equal(statusPill.textContent, 'clean · Git-colocated', 'Previously executed init must preserve output');
    assert.match(jsonOutput.textContent, /"command": "init"/);
    assert.equal(diffCopyBtn.disabled, false);
    assert.equal(jsonCopyBtn.disabled, false);
    assert.match(runStatus.textContent, /ord init.*run #2/, 'Previously executed init must preserve run #2');

    // Setup platform picker hides on #tab-source and restores on OS-specific tabs; #quickstart/#verify stay visible
    const tabPrebuilt = doc.getElementById('tab-prebuilt');
    const tabContainer = doc.getElementById('tab-container');
    const tabSource = doc.getElementById('tab-source');
    const buildPicker = doc.querySelector('#build .system-picker');
    const quickstartPicker = doc.querySelector('#quickstart .system-picker');
    const verifyPicker = doc.querySelector('#verify .system-picker');
    assert.equal(buildPicker.hidden, false, '#build .system-picker must be visible on #tab-prebuilt');
    tabSource.click();
    assert.equal(buildPicker.hidden, true, '#build .system-picker must be hidden on #tab-source');
    assert.equal(quickstartPicker.hidden, false, '#quickstart .system-picker must stay visible');
    assert.equal(verifyPicker.hidden, false, '#verify .system-picker must stay visible');
    tabContainer.click();
    assert.equal(buildPicker.hidden, false, '#build .system-picker must restore on #tab-container');
    tabSource.click();
    assert.equal(buildPicker.hidden, true, '#build .system-picker must hide again on #tab-source');
    tabPrebuilt.click();
    assert.equal(buildPicker.hidden, false, '#build .system-picker must restore on #tab-prebuilt');

    // Agent family -> top-level `ord agent` does not support --json
    familyBtns[1].click();
    const agentBtn = byCmd('agent');
    assert.ok(agentBtn, 'Missing command button for agent');
    agentBtn.click();
    runCmdBtn.click();
    assert.equal(statusPill.textContent, 'run 8f2a · scoped');
    assert.equal(jsonPill.textContent, '--json unsupported', 'agent must display --json unsupported pill');
    assert.ok(!jsonPill.classList.contains('is-ok'), 'agent pill must not have is-ok');
    assert.match(jsonOutput.textContent, /do not support --json output/, 'agent must display unsupported --json notice');

    // Proofs family -> proof-warrant and proof-protect use --output, never --out, and emit plain-text help only
    familyBtns[2].click();
    for (const cmdName of ['proof-warrant', 'proof-protect']) {
      const btn = byCmd(cmdName);
      assert.ok(btn, `Missing command button for ${cmdName}`);
      btn.click();
      runCmdBtn.click();
      assert.match(diffOutput.textContent, /--output\s+/, `${cmdName} fixture must print --output`);
      assert.ok(!/--out\s+/.test(diffOutput.textContent), `${cmdName} fixture must not print --out`);
      assert.equal(jsonPill.textContent, 'plain text', `${cmdName} (--help) must display plain text pill`);
      assert.ok(!jsonPill.classList.contains('is-ok'), `${cmdName} (--help) pill must not have is-ok`);
      assert.match(jsonOutput.textContent, /Plain-text usage output/, `${cmdName} (--help) must display plain-text usage notice`);
    }
    assert.match(byCmd('proof-warrant').dataset.note, /--output/, 'proof-warrant note must reference --output');

    // History family -> restore --help emits plain-text notice only (no --json)
    familyBtns[0].click();
    const restoreBtn = byCmd('restore');
    assert.ok(restoreBtn, 'Missing command button for restore');
    restoreBtn.click();
    runCmdBtn.click();
    assert.equal(jsonPill.textContent, 'plain text', 'restore (--help) must display plain text pill');
    assert.ok(!jsonPill.classList.contains('is-ok'), 'restore (--help) pill must not have is-ok');
    assert.match(jsonOutput.textContent, /Plain-text usage output/, 'restore (--help) must display plain-text usage notice');
  }

  // 3. /try/ clipboard fallback error class & 4-second reset handling
  {
    let shouldFail = true;
    let scheduledReset = null;
    let scheduledDelay = null;
    const doc = loadPageIntoVm(tryHtml, siteJs, {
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
  }

  // 4. /docs/ quick-filter bar and inline CLI fixture runners
  {
    const doc = loadPageIntoVm(docsHtml, siteJs);
    const filterInput = doc.getElementById('docs-filter-input');
    const catBtns = doc.querySelectorAll('#docs-quick-filter [data-docs-cat]');
    const sections = doc.querySelectorAll('.paper.directory > section[data-docs-category]');
    const cards = doc.querySelectorAll('.fixture-card[data-fixture-cmd]');

    assert.ok(filterInput, '/docs/ must expose #docs-filter-input');
    assert.equal(catBtns.length, 5, '/docs/ must expose 5 category filter buttons');
    assert.equal(sections.length, 7, '/docs/ must expose 7 categorized sections');
    assert.equal(cards.length, 3, '/docs/ must expose 3 runnable fixture cards');

    // Category filter: Workbench Views hides non-workbench sections and surfaces #workbench-views
    const wbBtn = catBtns.find(b => b.dataset.docsCat === 'workbench');
    wbBtn.click();
    assert.equal(doc.getElementById('history').hidden, true, 'Workbench Views filter should hide #history');
    assert.equal(doc.getElementById('workbench-views').hidden, false, 'Workbench Views filter should show #workbench-views');

    // Reset via All chip, then query for key-trust-blame
    catBtns[0].click();
    assert.equal(doc.getElementById('history').hidden, false, 'All filter should restore #history');
    filterInput.value = 'key-trust-blame';
    filterInput.dispatchEvent(new MiniEvent('input'));
    assert.equal(doc.getElementById('workbench-views').hidden, false, 'Query key-trust-blame should show #workbench-views');
    assert.equal(doc.getElementById('git').hidden, true, 'Query key-trust-blame should hide unrelated #git section');

    // Run all 3 fixture cards and verify both Text and JSON outputs
    for (const [cmdId, expectedDiff, expectedCmd] of [
      ['who', /Try line chart/, /"command": "who"/],
      ['proof-verify', /proof accepted/, /"command": "proof verify"/],
      ['git-mapping', /sha384:/, /"command": "git mapping"/]
    ]) {
      const card = cards.find(c => c.dataset.fixtureCmd === cmdId);
      assert.ok(card, `/docs/ missing fixture card for ${cmdId}`);
      const copyBtn = card.querySelector('.copy');
      const runBtn = card.querySelector('[data-fixture-run]');
      const jsonBtn = card.querySelector('[data-format="json"]');
      const output = card.querySelector('[data-fixture-output]');
      const textPre = card.querySelector('[data-fixture-text]');
      const jsonPre = card.querySelector('[data-fixture-json]');
      const live = card.querySelector('[role="status"]');

      assert.equal(copyBtn.hidden, false, `/docs/ ${cmdId} Copy button should be revealed`);
      copyBtn.click();
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(live.textContent, 'Copied to clipboard.', `/docs/ ${cmdId} Copy must announce via aria-live`);

      assert.equal(output.hidden, true, `/docs/ ${cmdId} output should start hidden`);
      runBtn.click();
      assert.equal(output.hidden, false, `/docs/ ${cmdId} output should open after Run fixture`);
      assert.equal(textPre.hidden, false, `/docs/ ${cmdId} text output should be visible`);
      assert.match(textPre.textContent, expectedDiff);
      assert.match(jsonPre.textContent, expectedCmd);

      jsonBtn.click();
      assert.equal(jsonPre.hidden, false, `/docs/ ${cmdId} JSON output should show when JSON toggled`);
      assert.equal(textPre.hidden, true, `/docs/ ${cmdId} text output should hide when JSON toggled`);
    }
  }

  // 5. /status/ capability probes and platform/signature profile selectors
  runStatusSandboxSmoke(loadPageIntoVm(statusHtml, siteJs));

  // 6. /pricing/ and /portal/ forms, validation, connectivity errors, and Stripe return banners
  await runBillingPortalSandboxSmoke({ loadPageIntoVm, MiniEvent, pricingHtml, portalHtml, siteJs });
}
