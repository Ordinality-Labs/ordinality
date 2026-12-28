//! Inline CSS stylesheet and vanilla JavaScript for the offline HTML DAG viewer.

pub(super) const CSS: &str = r#"
:root {
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-subtle: #f1f5f9;
  --border: #e2e8f0;
  --text: #0f172a;
  --desc-text: #334155;
  --desc-empty: #94a3b8;
  --muted: #64748b;
  --accent: #4f46e5;
  --grid-dot: #cbd5e1;
  --legend-bg: rgba(255, 255, 255, 0.94);
  --shadow: rgba(15, 23, 42, 0.08);
  --card-bg: #ffffff;
  --card-selected-bg: #eef2ff;
  --card-link: #cbd5e1;
  --card-border-regular: #cbd5e1;
  --card-border-wc: #86efac;
  --card-border-conflict: #fca5a5;
  --card-border-agent: #d8b4fe;
  --ref-conflict: #dc2626;
  --ref-default: #0369a1;
  --glyph-wc-bg: #dcfce7;
  --glyph-wc-stroke: #16a34a;
  --glyph-wc-text: #15803d;
  --glyph-conflict-bg: #fee2e2;
  --glyph-conflict-stroke: #dc2626;
  --glyph-conflict-text: #b91c1c;
  --glyph-agent-bg: #f3e8ff;
  --glyph-agent-stroke: #7c3aed;
  --glyph-regular-stroke: #0284c7;
  --badge-wc-bg: #dcfce7;
  --badge-wc-fg: #15803d;
  --badge-conflict-bg: #fee2e2;
  --badge-conflict-fg: #b91c1c;
  --badge-agent-bg: #f3e8ff;
  --badge-agent-fg: #6d28d9;
  --badge-agent-border: #d8b4fe;
  --badge-regular-bg: #f1f5f9;
  --badge-regular-fg: #334155;
  --badge-branch-bg: #dcfce7;
  --badge-branch-fg: #166534;
  --badge-tag-bg: #fef3c7;
  --badge-tag-fg: #92400e;
  --badge-remote-bg: #e0f2fe;
  --badge-remote-fg: #075985;
  --copied-bg: #dcfce7;
  --copied-fg: #15803d;
  --copied-border: #86efac;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg: #0b1120;
    --surface: #111827;
    --surface-subtle: #1e293b;
    --border: #334155;
    --text: #f1f5f9;
    --desc-text: #cbd5e1;
    --desc-empty: #64748b;
    --muted: #94a3b8;
    --accent: #818cf8;
    --grid-dot: #334155;
    --legend-bg: rgba(17, 24, 39, 0.94);
    --shadow: rgba(0, 0, 0, 0.4);
    --card-bg: #1e293b;
    --card-selected-bg: #1e1b4b;
    --card-link: #475569;
    --card-border-regular: #475569;
    --card-border-wc: #22c55e;
    --card-border-conflict: #f87171;
    --card-border-agent: #a78bfa;
    --ref-conflict: #f87171;
    --ref-default: #38bdf8;
    --glyph-wc-bg: #052e16;
    --glyph-wc-stroke: #4ade80;
    --glyph-wc-text: #86efac;
    --glyph-conflict-bg: #450a0a;
    --glyph-conflict-stroke: #f87171;
    --glyph-conflict-text: #fca5a5;
    --glyph-agent-bg: #2e1065;
    --glyph-agent-stroke: #a78bfa;
    --glyph-regular-stroke: #38bdf8;
    --badge-wc-bg: #052e16;
    --badge-wc-fg: #86efac;
    --badge-conflict-bg: #450a0a;
    --badge-conflict-fg: #fca5a5;
    --badge-agent-bg: #2e1065;
    --badge-agent-fg: #d8b4fe;
    --badge-agent-border: #7c3aed;
    --badge-regular-bg: #1e293b;
    --badge-regular-fg: #cbd5e1;
    --badge-branch-bg: #052e16;
    --badge-branch-fg: #86efac;
    --badge-tag-bg: #451a03;
    --badge-tag-fg: #fcd34d;
    --badge-remote-bg: #0c4a6e;
    --badge-remote-fg: #7dd3fc;
    --copied-bg: #052e16;
    --copied-fg: #86efac;
    --copied-border: #22c55e;
  }
}
:root[data-theme="dark"] {
  --bg: #0b1120;
  --surface: #111827;
  --surface-subtle: #1e293b;
  --border: #334155;
  --text: #f1f5f9;
  --desc-text: #cbd5e1;
  --desc-empty: #64748b;
  --muted: #94a3b8;
  --accent: #818cf8;
  --grid-dot: #334155;
  --legend-bg: rgba(17, 24, 39, 0.94);
  --shadow: rgba(0, 0, 0, 0.4);
  --card-bg: #1e293b;
  --card-selected-bg: #1e1b4b;
  --card-link: #475569;
  --card-border-regular: #475569;
  --card-border-wc: #22c55e;
  --card-border-conflict: #f87171;
  --card-border-agent: #a78bfa;
  --ref-conflict: #f87171;
  --ref-default: #38bdf8;
  --glyph-wc-bg: #052e16;
  --glyph-wc-stroke: #4ade80;
  --glyph-wc-text: #86efac;
  --glyph-conflict-bg: #450a0a;
  --glyph-conflict-stroke: #f87171;
  --glyph-conflict-text: #fca5a5;
  --glyph-agent-bg: #2e1065;
  --glyph-agent-stroke: #a78bfa;
  --glyph-regular-stroke: #38bdf8;
  --badge-wc-bg: #052e16;
  --badge-wc-fg: #86efac;
  --badge-conflict-bg: #450a0a;
  --badge-conflict-fg: #fca5a5;
  --badge-agent-bg: #2e1065;
  --badge-agent-fg: #d8b4fe;
  --badge-agent-border: #7c3aed;
  --badge-regular-bg: #1e293b;
  --badge-regular-fg: #cbd5e1;
  --badge-branch-bg: #052e16;
  --badge-branch-fg: #86efac;
  --badge-tag-bg: #451a03;
  --badge-tag-fg: #fcd34d;
  --badge-remote-bg: #0c4a6e;
  --badge-remote-fg: #7dd3fc;
  --copied-bg: #052e16;
  --copied-fg: #86efac;
  --copied-border: #22c55e;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; height: 100%; background: var(--bg); color: var(--text); font-family: var(--sans); }
body { display: flex; flex-direction: column; }
.topbar {
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  min-height: 56px; padding: 8px 16px; background: var(--surface); border-bottom: 1px solid var(--border);
  flex-wrap: wrap; flex-shrink: 0;
}
.brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 15px; }
.stats, .match-count {
  font-size: 12px; font-weight: 500; color: var(--muted); background: var(--surface-subtle);
  padding: 3px 9px; border-radius: 999px; white-space: nowrap;
}
.controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.controls select, .controls input, .controls button {
  height: 32px; border: 1px solid var(--border); border-radius: 6px; background: var(--surface);
  color: var(--text); font-size: 12.5px; padding: 0 10px; font-family: var(--sans);
}
.controls input { width: 230px; }
.controls button { cursor: pointer; font-weight: 600; }
.controls button:hover { background: var(--surface-subtle); }
.workspace { display: grid; grid-template-columns: 1fr 340px; flex: 1; min-height: 360px; overflow: hidden; }
.viewport { position: relative; overflow: hidden; cursor: grab; background: radial-gradient(var(--grid-dot) 1px, transparent 1px); background-size: 20px 20px; }
.viewport.dragging { cursor: grabbing; user-select: none; }
#dag-svg { display: block; width: 100%; height: 100%; }
.card-link { stroke: var(--card-link); }
.glyph-wc { fill: var(--glyph-wc-bg); stroke: var(--glyph-wc-stroke); }
.glyph-text-wc { fill: var(--glyph-wc-text); }
.glyph-conflict { fill: var(--glyph-conflict-bg); stroke: var(--glyph-conflict-stroke); }
.glyph-text-conflict { fill: var(--glyph-conflict-text); }
.glyph-agent { fill: var(--glyph-agent-bg); }
.glyph-regular { fill: var(--card-bg); }
.node-card { fill: var(--card-bg); stroke: var(--card-border-regular); }
.dag-node.kind-working-copy .node-card { stroke: var(--card-border-wc); }
.dag-node.kind-conflicted .node-card { stroke: var(--card-border-conflict); }
.dag-node.kind-agent .node-card { stroke: var(--card-border-agent); }
.dag-node.kind-regular .node-card { stroke: var(--card-border-regular); }
.card-change { fill: var(--text); }
.card-rev { fill: var(--muted); }
.card-refs-conflict { fill: var(--ref-conflict); }
.card-refs-default { fill: var(--ref-default); }
.card-desc { fill: var(--desc-text); }
.card-desc-empty { fill: var(--desc-empty); }
.dag-node { cursor: pointer; outline: none; }
.dag-node:hover .node-card { stroke: var(--accent); stroke-width: 2; }
.dag-node.selected .node-card { stroke: var(--accent); stroke-width: 2.4; fill: var(--card-selected-bg); }
.dag-node.dimmed, .dag-edge.dimmed, .run-cluster.dimmed { opacity: 0.14; }
.legend {
  position: absolute; left: 14px; bottom: 14px; display: flex; gap: 12px; align-items: center;
  background: var(--legend-bg); border: 1px solid var(--border); border-radius: 8px;
  padding: 6px 12px; font-size: 11.5px; color: var(--muted); box-shadow: 0 1px 3px var(--shadow);
}
.legend span { display: inline-flex; align-items: center; gap: 5px; }
.dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }
.dot.wc { background: var(--glyph-wc-bg); border: 2px solid var(--glyph-wc-stroke); }
.dot.agent { background: var(--glyph-agent-bg); border: 2px solid var(--glyph-agent-stroke); border-radius: 2px; transform: rotate(45deg); }
.dot.conflict { background: var(--glyph-conflict-bg); border: 2px solid var(--glyph-conflict-stroke); }
.dot.regular { background: var(--card-bg); border: 2px solid var(--glyph-regular-stroke); }
.sidebar {
  background: var(--surface); border-left: 1px solid var(--border); padding: 16px;
  overflow-y: auto; display: flex; flex-direction: column; gap: 14px;
}
.sidebar h2 { margin: 0; font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
.detail-empty { color: var(--muted); font-size: 13px; line-height: 1.5; }
.kv { display: flex; flex-direction: column; gap: 4px; }
.kv-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 600; }
.kv-val { font-family: var(--mono); font-size: 13px; color: var(--text); word-break: break-all; }
.kv-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.copy-btn {
  flex-shrink: 0; border: 1px solid var(--border); border-radius: 5px; background: var(--surface-subtle);
  color: var(--text); font-size: 11px; font-weight: 600; padding: 2px 8px; cursor: pointer;
  font-family: var(--sans);
}
.copy-btn:hover { border-color: var(--accent); background: var(--card-selected-bg); }
.copy-btn.copied { background: var(--copied-bg); color: var(--copied-fg); border-color: var(--copied-border); }
.badges { display: flex; flex-wrap: wrap; gap: 6px; }
.badge { display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 999px; font-size: 11.5px; font-family: var(--mono); font-weight: 600; }
.badge.kind-working-copy { background: var(--badge-wc-bg); color: var(--badge-wc-fg); }
.badge.kind-conflicted { background: var(--badge-conflict-bg); color: var(--badge-conflict-fg); }
.badge.kind-agent { background: var(--badge-agent-bg); color: var(--badge-agent-fg); }
.badge.kind-regular { background: var(--badge-regular-bg); color: var(--badge-regular-fg); }
.badge.branch { background: var(--badge-branch-bg); color: var(--badge-branch-fg); }
.badge.tag { background: var(--badge-tag-bg); color: var(--badge-tag-fg); }
.badge.remote { background: var(--badge-remote-bg); color: var(--badge-remote-fg); }
.badge.run { background: var(--badge-agent-bg); color: var(--badge-agent-fg); cursor: pointer; border: 1px solid var(--badge-agent-border); }
.desc-box {
  background: var(--surface-subtle); border: 1px solid var(--border); border-radius: 6px; padding: 10px;
  font-size: 13px; line-height: 1.5; white-space: pre-wrap; word-break: break-word; margin: 0; color: var(--text);
}
.parent-btn {
  display: inline-flex; align-items: center; gap: 6px; padding: 4px 9px; border-radius: 6px;
  border: 1px solid var(--border); background: var(--surface-subtle); color: var(--text); cursor: pointer;
  font-family: var(--mono); font-size: 12px;
}
.parent-btn:hover { border-color: var(--accent); background: var(--card-selected-bg); }
.empty-state {
  display: flex; flex-direction: column; align-items: center; justify-content: center;
  flex: 1; text-align: center; padding: 32px; color: var(--muted);
}
.empty-state h2 { margin: 0 0 8px; color: var(--text); font-size: 18px; }
@media (max-width: 900px) {
  .workspace { grid-template-columns: 1fr; grid-template-rows: 1fr 260px; }
  .sidebar { border-left: none; border-top: 1px solid var(--border); }
}
"#;

pub(super) const JS: &str = r#"
(function () {
  var dataEl = document.getElementById('ord-dag-data');
  if (!dataEl) return;
  var data = JSON.parse(dataEl.textContent || '{"nodes":[],"runs":[]}');
  var nodes = data.nodes || [];
  var svg = document.getElementById('dag-svg');
  var canvas = document.getElementById('dag-canvas');
  var viewport = document.getElementById('dag-viewport');
  var runFilter = document.getElementById('run-filter');
  var searchInput = document.getElementById('search-input');
  var matchCountEl = document.getElementById('match-count');
  var zoomLabel = document.getElementById('zoom-label');
  var themeToggle = document.getElementById('theme-toggle');
  var detailBody = document.getElementById('detail-body');
  if (!svg || !canvas || !viewport) return;

  var vb = svg.viewBox && svg.viewBox.baseVal;
  var naturalW = (vb && vb.width) ? vb.width : (Number(svg.getAttribute('width')) || 800);
  var naturalH = (vb && vb.height) ? vb.height : (Number(svg.getAttribute('height')) || 600);
  svg.removeAttribute('viewBox');

  var VIEW_PAD = 16;
  var MAX_SCALE = 3;
  var BASE_MIN_SCALE = 0.2;
  var ABS_MIN_SCALE = 0.01;
  var scale = 1;
  var tx = 0;
  var ty = 0;
  var selectedIdx = nodes.length > 0 ? 0 : -1;
  var matchedMap = {};

  var themeModes = ['auto', 'light', 'dark'];
  var themeLabels = { auto: 'Theme: Auto', light: 'Theme: Light', dark: 'Theme: Dark' };
  var themeIdx = 0;

  function applyTheme(mode) {
    document.documentElement.setAttribute('data-theme', mode);
    if (themeToggle) {
      var label = themeLabels[mode] || 'Theme: Auto';
      themeToggle.textContent = label;
      themeToggle.setAttribute('aria-label', label);
    }
  }
  applyTheme(themeModes[themeIdx]);
  if (themeToggle) {
    themeToggle.addEventListener('click', function () {
      themeIdx = (themeIdx + 1) % themeModes.length;
      applyTheme(themeModes[themeIdx]);
    });
  }

  function applyTransform() {
    canvas.setAttribute('transform', 'translate(' + tx + ' ' + ty + ') scale(' + scale + ')');
    if (zoomLabel) zoomLabel.textContent = Math.round(scale * 100) + '%';
  }

  function computeFitScale(rect) {
    if (!rect || !rect.width || !rect.height) return 1;
    var availW = Math.max(1, rect.width - VIEW_PAD * 2);
    var availH = Math.max(1, rect.height - VIEW_PAD * 2);
    var sx = availW / naturalW;
    var sy = availH / naturalH;
    return Math.min(1, Math.max(ABS_MIN_SCALE, Math.min(sx, sy)));
  }

  function minScale(rect) {
    var fit = computeFitScale(rect || viewport.getBoundingClientRect());
    return Math.min(BASE_MIN_SCALE, fit);
  }

  function fitView() {
    var rect = viewport.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    scale = computeFitScale(rect);
    tx = Math.max(VIEW_PAD, (rect.width - naturalW * scale) / 2);
    ty = Math.max(VIEW_PAD, (rect.height - naturalH * scale) / 2);
    applyTransform();
  }

  function zoomAt(factor, anchorX, anchorY) {
    var rect = viewport.getBoundingClientRect();
    var floor = minScale(rect);
    var nextScale = Math.min(MAX_SCALE, Math.max(floor, scale * factor));
    if (rect.width && rect.height) {
      var ax = typeof anchorX === 'number' ? anchorX : rect.width / 2;
      var ay = typeof anchorY === 'number' ? anchorY : rect.height / 2;
      var ratio = nextScale / scale;
      tx = ax - (ax - tx) * ratio;
      ty = ay - (ay - ty) * ratio;
    }
    scale = nextScale;
    applyTransform();
  }

  function zoomBy(factor) {
    zoomAt(factor);
  }

  function resetView() {
    var rect = viewport.getBoundingClientRect();
    scale = 1;
    tx = rect.width ? Math.max(VIEW_PAD, (rect.width - naturalW) / 2) : 0;
    ty = VIEW_PAD;
    applyTransform();
  }

  function centerNode(idx) {
    var node = nodes[idx];
    if (!node) return;
    var rect = viewport.getBoundingClientRect();
    var viewW = rect.width || naturalW;
    var viewH = rect.height || naturalH;
    var nx = typeof node.x === 'number' ? node.x : naturalW / 2;
    var ny = typeof node.y === 'number' ? node.y : naturalH / 2;
    tx = viewW / 2 - nx * scale;
    ty = viewH / 2 - ny * scale;
    applyTransform();
  }

  var btnIn = document.getElementById('zoom-in');
  var btnOut = document.getElementById('zoom-out');
  var btnReset = document.getElementById('zoom-reset');
  var btnFit = document.getElementById('zoom-fit');
  if (btnIn) btnIn.addEventListener('click', function () { zoomBy(1.2); });
  if (btnOut) btnOut.addEventListener('click', function () { zoomBy(1 / 1.2); });
  if (btnReset) btnReset.addEventListener('click', resetView);
  if (btnFit) btnFit.addEventListener('click', fitView);

  viewport.addEventListener('wheel', function (e) {
    e.preventDefault();
    var rect = viewport.getBoundingClientRect();
    zoomAt(e.deltaY < 0 ? 1.1 : 1 / 1.1, e.clientX - rect.left, e.clientY - rect.top);
  }, { passive: false });

  var dragging = false;
  var startX = 0;
  var startY = 0;
  var startTx = 0;
  var startTy = 0;
  viewport.addEventListener('mousedown', function (e) {
    if (e.button !== 0 || e.target.closest('.dag-node')) return;
    dragging = true;
    startX = e.clientX;
    startY = e.clientY;
    startTx = tx;
    startTy = ty;
    viewport.classList.add('dragging');
  });
  window.addEventListener('mousemove', function (e) {
    if (!dragging) return;
    tx = startTx + (e.clientX - startX);
    ty = startTy + (e.clientY - startY);
    applyTransform();
  });
  window.addEventListener('mouseup', function () {
    dragging = false;
    viewport.classList.remove('dragging');
  });

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function makeBadge(text, cls) {
    var s = document.createElement('span');
    s.className = 'badge ' + cls;
    s.textContent = text;
    return s;
  }

  function addKv(parent, label, valueNode) {
    var wrap = document.createElement('div');
    wrap.className = 'kv';
    var l = document.createElement('div');
    l.className = 'kv-label';
    l.textContent = label;
    wrap.appendChild(l);
    wrap.appendChild(valueNode);
    parent.appendChild(wrap);
  }

  function showCopied(btn) {
    if (!btn) return;
    if (btn._copyTimer) clearTimeout(btn._copyTimer);
    btn.textContent = 'Copied';
    btn.classList.add('copied');
    btn._copyTimer = setTimeout(function () {
      btn.textContent = 'Copy';
      btn.classList.remove('copied');
      btn._copyTimer = null;
    }, 1500);
  }

  function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    ta.style.top = '0';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    try {
      document.execCommand('copy');
    } catch (_err) {
      // Ignore copy errors in restricted contexts.
    }
    document.body.removeChild(ta);
  }

  function copyText(text, btn) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(function () {
        showCopied(btn);
      }).catch(function () {
        fallbackCopy(text);
        showCopied(btn);
      });
    } else {
      fallbackCopy(text);
      showCopied(btn);
    }
  }

  function makeCopyableKvValue(value, ariaLabel) {
    var row = document.createElement('div');
    row.className = 'kv-row';
    var val = document.createElement('div');
    val.className = 'kv-val';
    val.textContent = value;
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'copy-btn';
    btn.setAttribute('aria-label', ariaLabel);
    btn.textContent = 'Copy';
    btn.addEventListener('click', function () { copyText(value, btn); });
    row.appendChild(val);
    row.appendChild(btn);
    return row;
  }

  function selectNode(idx) {
    selectedIdx = idx;
    var allNodes = svg.querySelectorAll('.dag-node');
    for (var i = 0; i < allNodes.length; i++) {
      var nIdx = Number(allNodes[i].getAttribute('data-idx'));
      allNodes[i].classList.toggle('selected', nIdx === idx);
    }
    var node = nodes[idx];
    if (!node || !detailBody) return;
    clearEl(detailBody);

    var badges = document.createElement('div');
    badges.className = 'badges';
    badges.appendChild(makeBadge(node.kind, 'kind-' + node.kindClass));
    if (node.hasConflict) badges.appendChild(makeBadge('conflict', 'kind-conflicted'));
    detailBody.appendChild(badges);

    addKv(detailBody, 'Change ID', makeCopyableKvValue(node.change, 'Copy Change ID'));
    addKv(detailBody, 'Revision', makeCopyableKvValue(node.rev, 'Copy Revision'));

    var signerVal = document.createElement('div');
    signerVal.className = 'kv-val';
    signerVal.textContent = node.signer || 'unknown signer';
    addKv(detailBody, 'Signer', signerVal);

    var timeVal = document.createElement('div');
    timeVal.className = 'kv-val';
    timeVal.textContent = node.timestamp || '(unknown)';
    addKv(detailBody, 'Timestamp', timeVal);

    if (node.runId) {
      var runWrap = document.createElement('div');
      runWrap.className = 'badges';
      var runBtn = document.createElement('button');
      runBtn.type = 'button';
      runBtn.className = 'badge run';
      runBtn.textContent = 'Agent run ' + node.runId + ' (filter)';
      runBtn.addEventListener('click', function () {
        if (runFilter) {
          runFilter.value = 'run:' + node.runId;
          applyFilters();
        }
      });
      runWrap.appendChild(runBtn);
      addKv(detailBody, 'Agent Run', runWrap);
    }

    if (node.branches.length || node.tags.length || node.remotes.length) {
      var refWrap = document.createElement('div');
      refWrap.className = 'badges';
      node.branches.forEach(function (b) { refWrap.appendChild(makeBadge(b, 'branch')); });
      node.tags.forEach(function (t) { refWrap.appendChild(makeBadge('tag:' + t, 'tag')); });
      node.remotes.forEach(function (r) { refWrap.appendChild(makeBadge(r, 'remote')); });
      addKv(detailBody, 'Refs', refWrap);
    }

    var desc = document.createElement('pre');
    desc.className = 'desc-box';
    desc.textContent = node.description || '(no description)';
    addKv(detailBody, 'Description', desc);

    var parentsWrap = document.createElement('div');
    parentsWrap.className = 'badges';
    if (!node.parents.length) {
      var none = document.createElement('span');
      none.className = 'detail-empty';
      none.textContent = 'Root revision (no displayed parents)';
      parentsWrap.appendChild(none);
    } else {
      node.parents.forEach(function (p) {
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'parent-btn';
        btn.textContent = p.change + ' ' + p.rev;
        btn.addEventListener('click', function () {
          selectNode(p.idx);
          centerNode(p.idx);
        });
        parentsWrap.appendChild(btn);
      });
    }
    addKv(detailBody, 'Parents', parentsWrap);
  }

  function applyFilters() {
    var mode = runFilter ? runFilter.value : 'all';
    var q = searchInput ? searchInput.value.trim().toLowerCase() : '';
    var matched = {};
    var matchedCount = 0;

    nodes.forEach(function (n) {
      var okRun = true;
      if (mode === 'agents') okRun = !!n.runId;
      else if (mode === 'human') okRun = !n.runId;
      else if (mode.indexOf('run:') === 0) okRun = n.runId === mode.slice(4);

      var okSearch = true;
      if (q) {
        var hay = [n.change, n.rev, n.description, n.runId || '', n.signer || '', n.timestamp || '']
          .concat(n.branches, n.tags, n.remotes)
          .join(' ')
          .toLowerCase();
        okSearch = hay.indexOf(q) !== -1;
      }
      var isMatch = okRun && okSearch;
      matched[n.idx] = isMatch;
      if (isMatch) matchedCount++;
    });

    matchedMap = matched;
    if (matchCountEl) {
      matchCountEl.textContent = matchedCount + ' / ' + nodes.length + ' shown';
    }

    var nodeEls = svg.querySelectorAll('.dag-node');
    for (var i = 0; i < nodeEls.length; i++) {
      var idx = Number(nodeEls[i].getAttribute('data-idx'));
      nodeEls[i].classList.toggle('dimmed', !matched[idx]);
    }
    var edgeEls = svg.querySelectorAll('.dag-edge');
    for (var j = 0; j < edgeEls.length; j++) {
      var from = Number(edgeEls[j].getAttribute('data-from'));
      var to = Number(edgeEls[j].getAttribute('data-to'));
      edgeEls[j].classList.toggle('dimmed', !(matched[from] || matched[to]));
    }
    var clusterEls = svg.querySelectorAll('.run-cluster');
    for (var k = 0; k < clusterEls.length; k++) {
      var runId = clusterEls[k].getAttribute('data-run');
      var anyMatch = nodes.some(function (n) { return n.runId === runId && matched[n.idx]; });
      clusterEls[k].classList.toggle('dimmed', !anyMatch);
    }
  }

  function stepSelection(delta) {
    if (!nodes.length) return;
    var visible = [];
    for (var i = 0; i < nodes.length; i++) {
      if (matchedMap[nodes[i].idx] !== false) visible.push(nodes[i].idx);
    }
    if (!visible.length) {
      for (var j = 0; j < nodes.length; j++) visible.push(nodes[j].idx);
    }
    var pos = visible.indexOf(selectedIdx);
    var nextPos;
    if (pos === -1) {
      nextPos = delta > 0 ? 0 : visible.length - 1;
    } else {
      nextPos = Math.min(visible.length - 1, Math.max(0, pos + delta));
    }
    var targetIdx = visible[nextPos];
    selectNode(targetIdx);
    centerNode(targetIdx);
  }

  document.addEventListener('keydown', function (e) {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    var target = e.target;
    var tag = target && target.tagName ? target.tagName.toLowerCase() : '';
    var inInput = tag === 'input' || tag === 'textarea' || tag === 'select' || (target && target.isContentEditable);

    if (e.key === 'Escape') {
      if (target === searchInput) {
        if (searchInput.value) {
          searchInput.value = '';
          applyFilters();
        }
        searchInput.blur();
      } else if (inInput && target && typeof target.blur === 'function') {
        target.blur();
      } else if (searchInput && searchInput.value) {
        searchInput.value = '';
        applyFilters();
      }
      return;
    }

    if (inInput) return;

    if (e.key === '/') {
      e.preventDefault();
      if (searchInput) {
        searchInput.focus();
        searchInput.select();
      }
    } else if (e.key === 'j' || e.key === 'ArrowDown') {
      e.preventDefault();
      stepSelection(1);
    } else if (e.key === 'k' || e.key === 'ArrowUp') {
      e.preventDefault();
      stepSelection(-1);
    } else if (e.key === '+' || e.key === '=') {
      e.preventDefault();
      zoomBy(1.2);
    } else if (e.key === '-' || e.key === '_') {
      e.preventDefault();
      zoomBy(1 / 1.2);
    } else if (e.key === '0') {
      e.preventDefault();
      resetView();
    } else if (e.key === 'f' || e.key === 'F') {
      e.preventDefault();
      fitView();
    }
  });

  var nodeEls = svg.querySelectorAll('.dag-node');
  for (var i = 0; i < nodeEls.length; i++) {
    (function (el) {
      var idx = Number(el.getAttribute('data-idx'));
      el.addEventListener('click', function () { selectNode(idx); });
      el.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          selectNode(idx);
        }
      });
    })(nodeEls[i]);
  }

  if (runFilter) runFilter.addEventListener('change', applyFilters);
  if (searchInput) searchInput.addEventListener('input', applyFilters);

  applyFilters();
  if (nodes.length > 0) {
    selectNode(0);
  }
  resetView();
})();
"#;
