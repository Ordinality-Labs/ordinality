import assert from 'node:assert/strict';
import vm from 'node:vm';
import { runBillingPortalSandboxSmoke, runStatusSandboxSmoke } from './smoke_redirects.mjs';
import { runWorkflowSandboxSmoke } from './sandbox_smoke_workflow.mjs';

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
  runWorkflowSandboxSmoke({ loadPageIntoVm, MiniElement, MiniEvent, workflowHtml, siteJs });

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
