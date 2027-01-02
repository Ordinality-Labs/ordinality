//! URL hash state serialization and standalone SVG export helpers for the
//! offline HTML operation timeline viewer.

pub(super) const JS_HASH: &str = r#"
(function () {
  var VALID_ACTORS = { all: true, human: true, agent: true, bridge: true };
  function resolveOpIdx(ops, token) {
    if (!token || !ops || !ops.length) return -1;
    var needle = String(token).trim().toLowerCase();
    if (!needle) return -1;
    for (var i = 0; i < ops.length; i++) {
      if (ops[i].opPrefix && ops[i].opPrefix.toLowerCase() === needle) return i;
    }
    for (var j = 0; j < ops.length; j++) {
      if (ops[j].opId && ops[j].opId.toLowerCase() === needle) return j;
    }
    if (/^#\d+$/.test(needle)) {
      var posStr = needle.slice(1);
      for (var k = 0; k < ops.length; k++) {
        if (String(ops[k].position) === posStr) return k;
      }
    }
    return -1;
  }

  function hasSelectOption(sel, value) {
    if (!sel || !value) return false;
    for (var i = 0; i < sel.options.length; i++) {
      if (sel.options[i].value === value) return true;
    }
    return false;
  }

  function readHashState(ops, controls) {
    var ctrl = controls || {};
    var out = {
      opIdx: -1,
      cmpIdx: -1,
      actor: 'all',
      type: 'all',
      run: 'all',
      hideUndone: false,
      undoneOnly: false,
      q: ''
    };
    try {
      var raw = (window.location && window.location.hash) ? window.location.hash.replace(/^#/, '') : '';
      if (!raw) return out;
      var params = new URLSearchParams(raw);
      var actor = params.get('actor');
      if (actor && VALID_ACTORS[actor]) out.actor = actor;
      var ty = params.get('type');
      if (ty && hasSelectOption(ctrl.typeFilter, ty)) out.type = ty;
      var run = params.get('run');
      if (run && hasSelectOption(ctrl.runFilter, run)) out.run = run;
      var undone = params.get('undone');
      if (undone === 'hide' && ctrl.hideUndoneBtn !== null) out.hideUndone = true;
      else if (undone === 'only' && ctrl.undoneChip !== null) out.undoneOnly = true;
      var q = params.get('q');
      if (q) out.q = q.trim();
      var opIdx = resolveOpIdx(ops, params.get('op'));
      if (opIdx !== -1) out.opIdx = opIdx;
      var cmpIdx = resolveOpIdx(ops, params.get('cmp'));
      var effectiveOp = out.opIdx !== -1 ? out.opIdx : (ops && ops.length > 0 ? 0 : -1);
      if (cmpIdx !== -1 && cmpIdx !== effectiveOp) out.cmpIdx = cmpIdx;
    } catch (_err) {}
    return out;
  }

  function writeHashState(state) {
    try {
      var params = new URLSearchParams();
      var hasCompare = !!(state.cmp && state.compareIdx !== -1 && state.compareIdx !== state.selectedIdx);
      if (state.op && (state.forceOp || state.selectedIdx > 0 || hasCompare)) params.set('op', state.op);
      if (hasCompare) params.set('cmp', state.cmp);
      if (state.actor && state.actor !== 'all' && VALID_ACTORS[state.actor]) params.set('actor', state.actor);
      if (state.type && state.type !== 'all') params.set('type', state.type);
      if (state.run && state.run !== 'all') params.set('run', state.run);
      if (state.hideUndone) params.set('undone', 'hide');
      else if (state.undoneOnly) params.set('undone', 'only');
      if (state.q) params.set('q', state.q);
      var qs = params.toString();
      var nextHash = qs ? '#' + qs : '';
      var curHash = (window.location && window.location.hash) ? window.location.hash : '';
      if (curHash === '#') curHash = '';
      if (curHash === nextHash) return;
      var base = window.location.href.split('#')[0];
      if (window.history && typeof window.history.replaceState === 'function') {
        window.history.replaceState(null, '', base + nextHash);
      } else if (window.location) {
        window.location.hash = nextHash;
      }
    } catch (_err) {}
  }

  function buildStandaloneSvgCss(tok) {
    var mono = tok('--mono') || 'ui-monospace, SFMono-Regular, Menlo, monospace';
    var sans = tok('--sans') || 'system-ui, -apple-system, sans-serif';
    return [
      ':root{--bg:' + tok('--bg') + ';--text:' + tok('--text') + ';--muted:' + tok('--muted') + ';--accent:' + (tok('--accent') || tok('--cobalt')) + ';--compare-accent:' + tok('--compare-accent') + ';--compare-bg:' + tok('--compare-bg') + '}',
      '.rail-spine{stroke:' + tok('--rail-spine') + ';stroke-width:2;fill:none}',
      '.rail-spine-range{stroke:' + tok('--compare-accent') + ';stroke-width:3;fill:none}',
      '.rail-link{stroke:' + tok('--rail-link') + ';stroke-width:1.8;stroke-dasharray:4 3;fill:none}',
      '.rail-link-arrow{fill:' + tok('--rail-link') + '}',
      '.rail-focus-ring{fill:none;stroke:none}',
      '.rail-compare-ring{fill:' + tok('--compare-bg') + ';stroke:' + tok('--compare-accent') + ';stroke-width:1.8;stroke-dasharray:3 2}',
      '.rail-node-human{fill:' + tok('--card-bg') + ';stroke:' + tok('--actor-human-border') + ';stroke-width:2}',
      '.rail-node-agent{fill:' + tok('--actor-agent-bg') + ';stroke:' + tok('--actor-agent-border') + ';stroke-width:2}',
      '.rail-node-bridge{fill:' + tok('--actor-bridge-bg') + ';stroke:' + tok('--actor-bridge-border') + ';stroke-width:2}',
      '.rail-node-undone{fill:' + tok('--undone-bg') + ';stroke:' + tok('--undone-border') + ';stroke-width:2;stroke-dasharray:3 2}',
      '.rail-node-selected{stroke:' + (tok('--accent') || tok('--cobalt')) + ';stroke-width:3}',
      '.export-title{font-family:' + mono + ';font-size:12px;font-weight:700;fill:' + tok('--text') + '}',
      '.export-sub{font-family:' + sans + ';font-size:11px;fill:' + tok('--muted') + '}'
    ].join('\n');
  }

  function truncateLabel(text, maxLen) {
    var s = String(text || '');
    return s.length > maxLen ? s.slice(0, maxLen - 1) + '\u2026' : s;
  }

  function exportStandaloneSvg(railSvg, ops, yByIdx, visibleIndices, summaryFn) {
    if (!railSvg) return '';
    var ns = 'http://www.w3.org/2000/svg';
    var railW = Number(railSvg.getAttribute('width')) || 72;
    var railH = Math.max(Number(railSvg.getAttribute('height')) || 80, 80);
    var padX = 12;
    var padY = 12;
    var labelX = padX + railW + 14;
    var totalW = Math.max(660, labelX + 540);
    var totalH = railH + padY * 2;

    var outSvg = document.createElementNS(ns, 'svg');
    outSvg.setAttribute('xmlns', ns);
    outSvg.setAttribute('viewBox', '0 0 ' + totalW + ' ' + totalH);
    outSvg.setAttribute('width', String(totalW));
    outSvg.setAttribute('height', String(totalH));

    var cs = window.getComputedStyle(document.documentElement);
    var tok = function (n) { return (cs.getPropertyValue(n) || '').trim(); };

    var styleEl = document.createElementNS(ns, 'style');
    styleEl.textContent = buildStandaloneSvgCss(tok);
    outSvg.appendChild(styleEl);

    var bgRect = document.createElementNS(ns, 'rect');
    bgRect.setAttribute('x', '0');
    bgRect.setAttribute('y', '0');
    bgRect.setAttribute('width', String(totalW));
    bgRect.setAttribute('height', String(totalH));
    bgRect.setAttribute('fill', tok('--bg') || '#f8fafc');
    outSvg.appendChild(bgRect);

    var railGroup = document.createElementNS(ns, 'g');
    railGroup.setAttribute('transform', 'translate(' + padX + ' ' + padY + ')');
    for (var c = 0; c < railSvg.childNodes.length; c++) {
      railGroup.appendChild(railSvg.childNodes[c].cloneNode(true));
    }
    outSvg.appendChild(railGroup);

    var labelsGroup = document.createElementNS(ns, 'g');
    for (var i = 0; i < visibleIndices.length; i++) {
      var idx = visibleIndices[i];
      var op = ops[idx];
      var cy = yByIdx[idx];
      if (!op || cy === undefined) continue;
      var yBase = padY + cy;
      var head = document.createElementNS(ns, 'text');
      head.setAttribute('class', 'export-title');
      head.setAttribute('x', String(labelX));
      head.setAttribute('y', String(yBase - 2));
      head.textContent = '#' + op.position + ' ' + op.opPrefix + '  [' + op.opType + ']  ' + op.actorLabel + (op.undone ? '  (undone)' : '') + '  ' + op.timestamp;
      labelsGroup.appendChild(head);

      var sub = document.createElementNS(ns, 'text');
      sub.setAttribute('class', 'export-sub');
      sub.setAttribute('x', String(labelX));
      sub.setAttribute('y', String(yBase + 13));
      sub.textContent = truncateLabel(summaryFn(op) + ' \u00b7 ' + op.signer, 86);
      labelsGroup.appendChild(sub);
    }
    outSvg.appendChild(labelsGroup);

    var xml = new XMLSerializer().serializeToString(outSvg);
    var blob = new Blob([xml], { type: 'image/svg+xml;charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var filename = 'ordinality-op-timeline.svg';
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 0);
    return filename;
  }

  function fallbackCopy(text, done) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (_e) {}
    document.body.removeChild(ta);
    done();
  }

  function copyText(text, btn, label, announce) {
    function markCopied() {
      if (btn) {
        var prev = btn.textContent;
        btn.textContent = 'Copied';
        btn.classList.add('copied');
        window.setTimeout(function () {
          btn.textContent = prev;
          btn.classList.remove('copied');
        }, 1200);
      }
      if (announce) announce('Copied ' + (label || text));
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(markCopied, function () { fallbackCopy(text, markCopied); });
    } else {
      fallbackCopy(text, markCopied);
    }
  }

  function opSummaryText(op) {
    if (op.created && op.created.length > 0) {
      var first = op.created[0];
      var s = first.change + ' ' + first.rev + (first.description ? ' \u2014 ' + first.description : '');
      if (op.created.length > 1 || op.createdOverflow > 0) {
        s += ' (+' + (op.created.length + (op.createdOverflow || 0) - 1) + ' more)';
      }
      return s;
    }
    if (op.gitSync) return op.gitSync;
    if (op.branchDeltas && op.branchDeltas.length > 0) {
      var b = op.branchDeltas[0];
      return b.kind + ' branch ' + b.name + (op.branchDeltas.length > 1 ? ' (+' + (op.branchDeltas.length - 1) + ' more)' : '');
    }
    if (op.secondInputLabel && op.secondInputPrefix) {
      return op.secondInputLabel + ' ' + op.secondInputPrefix;
    }
    return op.signer;
  }

  function computeRangeStats(ops, idxA, idxB) {
    var lo = Math.min(idxA, idxB), hi = Math.max(idxA, idxB), slice = [];
    for (var i = lo; i <= hi; i++) { if (ops[i]) slice.push(ops[i]); }
    slice.sort(function (a, b) { return a.position - b.position; });
    var undoneCount = 0, createdCount = 0, branchOrder = [], branches = {};
    slice.forEach(function (op) {
      if (op.undone) undoneCount += 1;
      createdCount += (op.created ? op.created.length : 0) + (op.createdOverflow || 0);
      (op.branchDeltas || []).forEach(function (d) {
        if (!branches[d.name]) {
          branches[d.name] = { name: d.name, before: d.before || null, after: d.after || null };
          branchOrder.push(d.name);
        } else {
          branches[d.name].after = d.after || null;
        }
      });
    });
    var netDeltas = branchOrder.map(function (name) {
      var b = branches[name];
      var kind = !b.before && b.after ? 'added' : (b.before && !b.after ? 'deleted' : 'moved');
      return { name: b.name, before: b.before, after: b.after, kind: kind };
    });
    return { opCount: slice.length, undoneCount: undoneCount, createdCount: createdCount, netDeltas: netDeltas };
  }

  function initSplitter(workspace, splitter, onResize) {
    if (!workspace || !splitter) return function () {};
    var SIDEBAR_KEY = 'ord-op-sidebar-width', SIDEBAR_MIN = 320, SIDEBAR_MAX = 640, sidebarWidth = 380;
    try {
      var savedW = Number(window.localStorage && window.localStorage.getItem(SIDEBAR_KEY));
      if (savedW >= SIDEBAR_MIN && savedW <= SIDEBAR_MAX) sidebarWidth = savedW;
    } catch (_e) {}
    function maxW() { return Math.min(SIDEBAR_MAX, Math.max(SIDEBAR_MIN, Math.floor((window.innerWidth || 1280) * 0.6))); }
    function applyWidth(px, persist) {
      var cap = maxW();
      sidebarWidth = Math.max(SIDEBAR_MIN, Math.min(cap, Math.round(px)));
      workspace.style.setProperty('--sidebar-width', sidebarWidth + 'px');
      splitter.setAttribute('aria-valuenow', String(sidebarWidth));
      splitter.setAttribute('aria-valuemax', String(cap));
      if (persist) {
        try { if (window.localStorage) window.localStorage.setItem(SIDEBAR_KEY, String(sidebarWidth)); } catch (_e) {}
      }
      if (onResize) onResize();
    }
    var splitting = false;
    applyWidth(sidebarWidth, false);
    splitter.addEventListener('mousedown', function (ev) {
      if (ev.button !== 0) return;
      ev.preventDefault();
      splitting = true;
      splitter.classList.add('dragging');
    });
    window.addEventListener('mousemove', function (ev) {
      if (!splitting) return;
      applyWidth(workspace.getBoundingClientRect().right - ev.clientX, true);
    });
    window.addEventListener('mouseup', function () {
      if (!splitting) return;
      splitting = false;
      splitter.classList.remove('dragging');
    });
    splitter.addEventListener('keydown', function (ev) {
      var step = ev.shiftKey ? 48 : 24;
      if (ev.key === 'ArrowLeft') { ev.preventDefault(); applyWidth(sidebarWidth + step, true); }
      else if (ev.key === 'ArrowRight') { ev.preventDefault(); applyWidth(sidebarWidth - step, true); }
      else if (ev.key === 'Home') { ev.preventDefault(); applyWidth(SIDEBAR_MIN, true); }
      else if (ev.key === 'End') { ev.preventDefault(); applyWidth(SIDEBAR_MAX, true); }
    });
    return function () { applyWidth(sidebarWidth, false); };
  }

  function initTheme(themeToggle, announce) {
    var THEME_KEY = 'ord-op-theme', modes = ['auto', 'light', 'dark'];
    var labels = { auto: 'Theme: Auto', light: 'Theme: Light', dark: 'Theme: Dark' };
    var idx = 0;
    try {
      var found = modes.indexOf(window.localStorage && window.localStorage.getItem(THEME_KEY));
      if (found !== -1) idx = found;
    } catch (_e) {}
    function apply(mode) {
      document.documentElement.setAttribute('data-theme', mode);
      if (themeToggle) {
        var lbl = labels[mode] || 'Theme: Auto';
        themeToggle.textContent = 'Theme';
        themeToggle.setAttribute('aria-label', lbl);
        themeToggle.title = lbl + ' (click to cycle)';
      }
    }
    apply(modes[idx]);
    if (themeToggle) {
      themeToggle.addEventListener('click', function () {
        idx = (idx + 1) % modes.length;
        apply(modes[idx]);
        try { if (window.localStorage) window.localStorage.setItem(THEME_KEY, modes[idx]); } catch (_e) {}
        if (announce) announce(labels[modes[idx]]);
      });
    }
  }

  window.__ordOpHash = {
    readHashState: readHashState,
    writeHashState: writeHashState
  };

  window.__ordOpExtras = {
    readHashState: readHashState,
    writeHashState: writeHashState,
    exportStandaloneSvg: exportStandaloneSvg,
    copyText: copyText,
    opSummaryText: opSummaryText,
    computeRangeStats: computeRangeStats,
    initSplitter: initSplitter,
    initTheme: initTheme
  };
})();
"#;
