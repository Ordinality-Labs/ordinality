//! Inline CSS stylesheet and vanilla JavaScript for the offline HTML DAG viewer.

pub(super) const CSS: &str = r#"
:root {
  --bg: #f8fafc;
  --surface: #ffffff;
  --border: #e2e8f0;
  --text: #0f172a;
  --muted: #64748b;
  --accent: #4f46e5;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; height: 100%; background: var(--bg); color: var(--text); font-family: var(--sans); }
.topbar {
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  height: 56px; padding: 0 16px; background: var(--surface); border-bottom: 1px solid var(--border);
  flex-wrap: wrap;
}
.brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 15px; }
.stats { font-size: 12px; font-weight: 500; color: var(--muted); background: #f1f5f9; padding: 3px 9px; border-radius: 999px; }
.controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.controls select, .controls input, .controls button {
  height: 32px; border: 1px solid var(--border); border-radius: 6px; background: var(--surface);
  color: var(--text); font-size: 12.5px; padding: 0 10px; font-family: var(--sans);
}
.controls input { width: 220px; }
.controls button { cursor: pointer; font-weight: 600; }
.controls button:hover { background: #f1f5f9; }
.workspace { display: grid; grid-template-columns: 1fr 340px; height: calc(100vh - 56px); min-height: 360px; }
.viewport { position: relative; overflow: hidden; cursor: grab; background: radial-gradient(#e2e8f0 1px, transparent 1px); background-size: 20px 20px; }
.viewport.dragging { cursor: grabbing; user-select: none; }
#dag-svg { display: block; width: 100%; height: 100%; }
.dag-node { cursor: pointer; outline: none; }
.dag-node:hover .node-card { stroke: var(--accent); stroke-width: 2; }
.dag-node.selected .node-card { stroke: var(--accent); stroke-width: 2.4; fill: #eef2ff; }
.dag-node.dimmed, .dag-edge.dimmed, .run-cluster.dimmed { opacity: 0.14; }
.legend {
  position: absolute; left: 14px; bottom: 14px; display: flex; gap: 12px; align-items: center;
  background: rgba(255,255,255,0.94); border: 1px solid var(--border); border-radius: 8px;
  padding: 6px 12px; font-size: 11.5px; color: var(--muted); box-shadow: 0 1px 3px rgba(15,23,42,0.06);
}
.legend span { display: inline-flex; align-items: center; gap: 5px; }
.dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }
.dot.wc { background: #dcfce7; border: 2px solid #16a34a; }
.dot.agent { background: #f3e8ff; border: 2px solid #7c3aed; border-radius: 2px; transform: rotate(45deg); }
.dot.conflict { background: #fee2e2; border: 2px solid #dc2626; }
.dot.regular { background: #ffffff; border: 2px solid #0284c7; }
.sidebar {
  background: var(--surface); border-left: 1px solid var(--border); padding: 16px;
  overflow-y: auto; display: flex; flex-direction: column; gap: 14px;
}
.sidebar h2 { margin: 0; font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
.detail-empty { color: var(--muted); font-size: 13px; line-height: 1.5; }
.kv { display: flex; flex-direction: column; gap: 4px; }
.kv-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 600; }
.kv-val { font-family: var(--mono); font-size: 13px; color: var(--text); word-break: break-all; }
.badges { display: flex; flex-wrap: wrap; gap: 6px; }
.badge { display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 999px; font-size: 11.5px; font-family: var(--mono); font-weight: 600; }
.badge.kind-working-copy { background: #dcfce7; color: #15803d; }
.badge.kind-conflicted { background: #fee2e2; color: #b91c1c; }
.badge.kind-agent { background: #f3e8ff; color: #6d28d9; }
.badge.kind-regular { background: #f1f5f9; color: #334155; }
.badge.branch { background: #dcfce7; color: #166534; }
.badge.tag { background: #fef3c7; color: #92400e; }
.badge.remote { background: #e0f2fe; color: #075985; }
.badge.run { background: #f3e8ff; color: #6d28d9; cursor: pointer; border: 1px solid #d8b4fe; }
.desc-box {
  background: #f8fafc; border: 1px solid var(--border); border-radius: 6px; padding: 10px;
  font-size: 13px; line-height: 1.5; white-space: pre-wrap; word-break: break-word; margin: 0;
}
.parent-btn {
  display: inline-flex; align-items: center; gap: 6px; padding: 4px 9px; border-radius: 6px;
  border: 1px solid var(--border); background: #f8fafc; color: var(--text); cursor: pointer;
  font-family: var(--mono); font-size: 12px;
}
.parent-btn:hover { border-color: var(--accent); background: #eef2ff; }
.empty-state {
  display: flex; flex-direction: column; align-items: center; justify-content: center;
  height: calc(100vh - 56px); text-align: center; padding: 32px; color: var(--muted);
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
  var zoomLabel = document.getElementById('zoom-label');
  var detailBody = document.getElementById('detail-body');
  if (!svg || !canvas || !viewport) return;

  var vb = svg.viewBox.baseVal;
  var naturalW = vb && vb.width ? vb.width : 800;
  var naturalH = vb && vb.height ? vb.height : 600;
  var scale = 1;
  var tx = 0;
  var ty = 0;

  function applyTransform() {
    canvas.setAttribute('transform', 'translate(' + tx + ' ' + ty + ') scale(' + scale + ')');
    if (zoomLabel) zoomLabel.textContent = Math.round(scale * 100) + '%';
  }

  function fitView() {
    var rect = viewport.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    var sx = rect.width / naturalW;
    var sy = rect.height / naturalH;
    scale = Math.min(1.15, Math.max(0.25, Math.min(sx, sy) * 0.94));
    tx = Math.max(0, (naturalW - naturalW * scale) / 2);
    ty = 8;
    applyTransform();
  }

  function zoomBy(factor) {
    scale = Math.min(3, Math.max(0.2, scale * factor));
    applyTransform();
  }

  var btnIn = document.getElementById('zoom-in');
  var btnOut = document.getElementById('zoom-out');
  var btnReset = document.getElementById('zoom-reset');
  var btnFit = document.getElementById('zoom-fit');
  if (btnIn) btnIn.addEventListener('click', function () { zoomBy(1.2); });
  if (btnOut) btnOut.addEventListener('click', function () { zoomBy(1 / 1.2); });
  if (btnReset) btnReset.addEventListener('click', function () { scale = 1; tx = 0; ty = 0; applyTransform(); });
  if (btnFit) btnFit.addEventListener('click', fitView);

  viewport.addEventListener('wheel', function (e) {
    e.preventDefault();
    zoomBy(e.deltaY < 0 ? 1.1 : 1 / 1.1);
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
    var rect = viewport.getBoundingClientRect();
    var ratio = rect.width ? (naturalW / rect.width) : 1;
    tx = startTx + (e.clientX - startX) * ratio;
    ty = startTy + (e.clientY - startY) * ratio;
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

  function selectNode(idx) {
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

    var chVal = document.createElement('div');
    chVal.className = 'kv-val';
    chVal.textContent = node.change;
    addKv(detailBody, 'Change ID', chVal);

    var revVal = document.createElement('div');
    revVal.className = 'kv-val';
    revVal.textContent = node.rev;
    addKv(detailBody, 'Revision', revVal);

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
        btn.addEventListener('click', function () { selectNode(p.idx); });
        parentsWrap.appendChild(btn);
      });
    }
    addKv(detailBody, 'Parents', parentsWrap);
  }

  function applyFilters() {
    var mode = runFilter ? runFilter.value : 'all';
    var q = searchInput ? searchInput.value.trim().toLowerCase() : '';
    var matched = {};

    nodes.forEach(function (n) {
      var okRun = true;
      if (mode === 'agents') okRun = !!n.runId;
      else if (mode === 'human') okRun = !n.runId;
      else if (mode.indexOf('run:') === 0) okRun = n.runId === mode.slice(4);

      var okSearch = true;
      if (q) {
        var hay = [n.change, n.rev, n.description, n.runId || '']
          .concat(n.branches, n.tags, n.remotes)
          .join(' ')
          .toLowerCase();
        okSearch = hay.indexOf(q) !== -1;
      }
      matched[n.idx] = okRun && okSearch;
    });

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

  if (nodes.length > 0) {
    selectNode(0);
  }
  applyTransform();
})();
"#;
