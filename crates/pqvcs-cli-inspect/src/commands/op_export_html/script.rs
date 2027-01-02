//! Offline vanilla JavaScript for the operation timeline HTML viewer.

pub(super) const JS: &str = r#"
(function () {
  var dataEl = document.getElementById('ord-op-data');
  if (!dataEl) return;
  var payload = JSON.parse(dataEl.textContent || '{"ops":[],"runs":[]}');
  var ops = payload.ops || [];
  var $ = function (id) { return document.getElementById(id); };

  var workspace = document.querySelector('.workspace');
  var splitter = $('sidebar-splitter');
  var streamEl = $('op-stream');
  var railSvg = $('op-rail-svg');
  var emptyFilterEl = $('empty-filter-state');
  var resetFiltersBtn = $('reset-filters-btn');
  var actorFilter = $('actor-filter');
  var typeFilter = $('type-filter');
  var runFilter = $('run-filter');
  var hideUndoneBtn = $('hide-undone-toggle');
  var undoneChip = $('undone-chip');
  var searchInput = $('search-input');
  var matchCountEl = $('match-count');
  var shortcutsToggle = $('shortcuts-toggle');
  var exportSvgBtn = $('export-svg');
  var copyLinkBtn = $('copy-link');
  var themeToggle = $('theme-toggle');
  var helpToggle = $('help-toggle');
  var helpClose = $('help-close');
  var shortcutGuide = $('shortcut-guide');
  var detailPanel = $('detail-panel');
  var rangePanel = $('range-panel');
  var detailHeading = $('detail-heading');
  var detailBody = $('detail-body');
  var statusEl = $('op-status');
  if (!streamEl || !railSvg) return;

  var activeActor = 'all';
  var activeType = 'all';
  var activeRun = 'all';
  var hideUndone = false;
  var undoneOnly = false;
  var selectedIdx = ops.length > 0 ? 0 : -1;
  var compareIdx = -1;
  var comparePicking = false;
  var isHydratingHash = false;
  var visibleIndices = [];
  var lastYByIdx = {};

  if (window.__ordOpExtras) window.__ordOpExtras.initTheme(themeToggle, announceStatus);

  var SHORTCUTS_KEY = 'ord-op-shortcuts-enabled';
  var shortcutsEnabled = true;
  try {
    if (window.localStorage && window.localStorage.getItem(SHORTCUTS_KEY) === 'false') {
      shortcutsEnabled = false;
    }
  } catch (_e) {}

  function syncShortcutsBtn() {
    if (!shortcutsToggle) return;
    shortcutsToggle.setAttribute('aria-pressed', shortcutsEnabled ? 'true' : 'false');
    shortcutsToggle.setAttribute(
      'aria-label',
      shortcutsEnabled ? 'Keys: single-key shortcuts on' : 'Keys: single-key shortcuts off'
    );
  }
  syncShortcutsBtn();
  if (shortcutsToggle) {
    shortcutsToggle.addEventListener('click', function () {
      shortcutsEnabled = !shortcutsEnabled;
      syncShortcutsBtn();
      try { if (window.localStorage) window.localStorage.setItem(SHORTCUTS_KEY, String(shortcutsEnabled)); } catch (_e) {}
      announceStatus(shortcutsEnabled ? 'Single-key shortcuts enabled.' : 'Single-key shortcuts disabled.');
    });
  }

  function announceStatus(msg) {
    if (!statusEl) return;
    statusEl.textContent = '';
    window.setTimeout(function () { statusEl.textContent = msg; }, 10);
  }

  function copyText(text, btn, label) {
    if (window.__ordOpExtras) window.__ordOpExtras.copyText(text, btn, label, announceStatus);
  }

  function opSummaryText(op) {
    return window.__ordOpExtras ? window.__ordOpExtras.opSummaryText(op) : op.signer;
  }

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function matchesFilters(op) {
    if (activeActor !== 'all' && op.actor !== activeActor) return false;
    if (activeType !== 'all' && op.opType !== activeType) return false;
    if (activeRun !== 'all' && op.agentRun !== activeRun) return false;
    if (hideUndone && op.undone) return false;
    if (undoneOnly && !op.undone) return false;
    var q = searchInput ? searchInput.value.trim().toLowerCase() : '';
    if (!q) return true;
    var parts = [
      op.opId, op.opPrefix, String(op.position), op.opType, op.actor,
      op.signer, op.agentRun || '', op.workload || '', op.gitSync || '',
      op.secondInput || '', op.secondInputLabel || ''
    ];
    (op.created || []).forEach(function (r) { parts.push(r.change, r.rev, r.description); });
    (op.branchDeltas || []).forEach(function (d) { parts.push(d.name, d.kind); });
    return parts.join(' ').toLowerCase().indexOf(q) !== -1;
  }

  function setHoveredIdx(idx, on) {
    var row = streamEl.querySelector('.op-row[data-idx="' + idx + '"]');
    if (row) row.classList.toggle('hovered', on);
    var node = railSvg.querySelector('.rail-node[data-idx="' + idx + '"]');
    if (node) node.classList.toggle('hovered', on);
  }

  function svgEl(tag, attrs) {
    var node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) { node.setAttribute(k, String(attrs[k])); });
    }
    return node;
  }

  function renderCausalRail() {
    while (railSvg.firstChild) railSvg.removeChild(railSvg.firstChild);
    lastYByIdx = {};
    var rows = streamEl.querySelectorAll('.op-row');
    if (rows.length === 0) { railSvg.setAttribute('height', '0'); return; }
    var stageRect = streamEl.getBoundingClientRect();
    var totalH = Math.max(streamEl.scrollHeight, 60);
    var isNarrow = window.innerWidth <= 900;
    var railW = isNarrow ? 44 : 72;
    var spineX = isNarrow ? 22 : 36;
    railSvg.setAttribute('viewBox', '0 0 ' + railW + ' ' + totalH);
    railSvg.setAttribute('width', String(railW));
    railSvg.setAttribute('height', String(totalH));

    var yByIdx = {}, ys = [];
    rows.forEach(function (row) {
      var idx = Number(row.getAttribute('data-idx'));
      var r = row.getBoundingClientRect();
      var cy = Math.round(r.top - stageRect.top + r.height / 2);
      yByIdx[idx] = cy;
      ys.push({ idx: idx, y: cy });
    });
    lastYByIdx = yByIdx;

    if (ys.length > 1) {
      railSvg.appendChild(svgEl('line', { class: 'rail-spine', x1: spineX, y1: ys[0].y, x2: spineX, y2: ys[ys.length - 1].y }));
    }
    if (compareIdx !== -1 && compareIdx !== selectedIdx && yByIdx[selectedIdx] !== undefined && yByIdx[compareIdx] !== undefined) {
      railSvg.appendChild(svgEl('line', {
        class: 'rail-spine-range',
        x1: spineX, y1: Math.min(yByIdx[selectedIdx], yByIdx[compareIdx]),
        x2: spineX, y2: Math.max(yByIdx[selectedIdx], yByIdx[compareIdx])
      }));
    }

    var arcOffset = 0;
    visibleIndices.forEach(function (idx) {
      var op = ops[idx];
      if (op.secondInputIdx === null || op.secondInputIdx === undefined) return;
      if (yByIdx[op.secondInputIdx] === undefined || yByIdx[idx] === undefined) return;
      var targetIdx = op.secondInputIdx, targetOp = ops[targetIdx];
      var y1 = yByIdx[idx], y2 = yByIdx[targetIdx];
      var ctrlX = Math.max(4, spineX - 16 - (arcOffset % 3) * 7);
      arcOffset += 1;
      var arcLabel = 'Follow ' + (op.secondInputLabel || 'causal link') + ' from #' + op.position + ' ' + op.opPrefix + ' to #' + targetOp.position + ' ' + targetOp.opPrefix;
      var path = svgEl('path', {
        class: 'rail-link',
        d: 'M ' + spineX + ' ' + y1 + ' C ' + ctrlX + ' ' + y1 + ', ' + ctrlX + ' ' + y2 + ', ' + spineX + ' ' + y2,
        'data-from': idx, 'data-to': targetIdx, 'aria-label': arcLabel
      });
      path.setAttribute('role', 'button');
      path.setAttribute('tabindex', '0');
      var title = svgEl('title');
      title.textContent = arcLabel;
      path.appendChild(title);
      function jumpArc() {
        var dest = selectedIdx === targetIdx ? idx : targetIdx;
        selectOp(dest, true);
        announceStatus('Jumped to #' + ops[dest].position + ' ' + ops[dest].opPrefix);
      }
      path.addEventListener('click', function (ev) { ev.stopPropagation(); jumpArc(); });
      path.addEventListener('keydown', function (ev) { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); jumpArc(); } });
      path.addEventListener('mouseenter', function () { setHoveredIdx(idx, true); setHoveredIdx(targetIdx, true); });
      path.addEventListener('mouseleave', function () { setHoveredIdx(idx, false); setHoveredIdx(targetIdx, false); });
      railSvg.appendChild(path);

      var ay = y2 > y1 ? y2 - 2 : y2 + 2, dir = y2 > y1 ? -1 : 1;
      railSvg.appendChild(svgEl('polygon', {
        class: 'rail-link-arrow',
        points: (spineX - 7) + ',' + ay + ' ' + (spineX - 13) + ',' + (ay + dir * 4) + ' ' + (spineX - 11) + ',' + (ay - dir * 3)
      }));
    });

    ys.forEach(function (pt) {
      var op = ops[pt.idx];
      var isSelected = pt.idx === selectedIdx;
      var isCompare = compareIdx !== -1 && compareIdx !== selectedIdx && pt.idx === compareIdx;
      var nodeLabel = '#' + op.position + ' ' + op.opPrefix + ', ' + op.opType + ', ' + op.actorLabel + (op.undone ? ', undone' : '') + ' (click to select, Shift+Click to compare)';
      var g = svgEl('g', {
        class: 'rail-node' + (isSelected ? ' selected' : '') + (isCompare ? ' compare' : ''),
        'data-idx': pt.idx, 'aria-pressed': isSelected ? 'true' : 'false', 'aria-label': nodeLabel
      });
      g.setAttribute('role', 'button');
      g.setAttribute('tabindex', '0');
      var nTitle = svgEl('title');
      nTitle.textContent = '#' + op.position + ' ' + op.opPrefix + ' (' + op.opType + ', ' + op.actorLabel + ')';
      g.appendChild(nTitle);
      g.appendChild(svgEl('circle', { cx: spineX, cy: pt.y, r: 12, fill: 'transparent' }));
      if (isCompare) g.appendChild(svgEl('circle', { class: 'rail-compare-ring', cx: spineX, cy: pt.y, r: 10 }));
      g.appendChild(svgEl('circle', { class: 'rail-focus-ring', cx: spineX, cy: pt.y, r: 11 }));

      var cls = 'rail-node-shape ' + (op.undone ? 'rail-node-undone' : (op.actor === 'agent' ? 'rail-node-agent' : (op.actor === 'bridge' ? 'rail-node-bridge' : 'rail-node-human')));
      if (isSelected) cls += ' rail-node-selected';
      if (op.actor === 'agent') {
        var x = spineX, y = pt.y, d = 7;
        g.appendChild(svgEl('polygon', { class: cls, points: x + ',' + (y - d) + ' ' + (x + d) + ',' + y + ' ' + x + ',' + (y + d) + ' ' + (x - d) + ',' + y }));
      } else if (op.actor === 'bridge') {
        g.appendChild(svgEl('rect', { class: cls, x: spineX - 6, y: pt.y - 6, width: 12, height: 12, rx: 2 }));
      } else {
        g.appendChild(svgEl('circle', { class: cls, cx: spineX, cy: pt.y, r: 6 }));
      }
      g.addEventListener('click', function (ev) { handleOpActivate(pt.idx, ev.shiftKey, false); });
      g.addEventListener('keydown', function (ev) { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); handleOpActivate(pt.idx, ev.shiftKey, false); } });
      g.addEventListener('mouseenter', function () { setHoveredIdx(pt.idx, true); });
      g.addEventListener('mouseleave', function () { setHoveredIdx(pt.idx, false); });
      railSvg.appendChild(g);
    });
  }

  function renderStream() {
    visibleIndices = [];
    for (var i = 0; i < ops.length; i++) {
      if (matchesFilters(ops[i])) visibleIndices.push(i);
    }
    if (matchCountEl) {
      matchCountEl.textContent = visibleIndices.length + ' / ' + ops.length + ' shown';
    }
    if (visibleIndices.length > 0 && visibleIndices.indexOf(selectedIdx) === -1) {
      selectedIdx = visibleIndices[0];
    }

    while (streamEl.firstChild) streamEl.removeChild(streamEl.firstChild);
    if (emptyFilterEl) emptyFilterEl.hidden = visibleIndices.length > 0;

    var hasRange = compareIdx !== -1 && compareIdx !== selectedIdx;
    var rangeMin = hasRange ? Math.min(selectedIdx, compareIdx) : -1;
    var rangeMax = hasRange ? Math.max(selectedIdx, compareIdx) : -1;

    visibleIndices.forEach(function (idx) {
      var op = ops[idx];
      var isSel = idx === selectedIdx;
      var isCmp = hasRange && idx === compareIdx;
      var inRng = hasRange && idx > rangeMin && idx < rangeMax;
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'op-row' + (isSel ? ' selected' : '') + (isCmp ? ' compare' : '') + (inRng ? ' in-range' : '') + (op.undone ? ' is-undone' : '');
      btn.setAttribute('role', 'listitem');
      btn.setAttribute('data-idx', String(idx));
      btn.setAttribute('aria-pressed', isSel ? 'true' : 'false');

      var top = el('div', 'op-row-top');
      var left = el('div', 'op-row-left');
      left.appendChild(el('span', 'op-pos', '#' + op.position));
      left.appendChild(el('span', 'op-id-short', op.opPrefix));
      left.appendChild(el('span', 'badge badge-type', op.opType));
      left.appendChild(el('span', 'badge badge-' + op.actor, op.actorLabel));
      if (op.undone) left.appendChild(el('span', 'badge badge-undone', 'undone'));
      if (op.secondInputLabel && op.secondInputPrefix) {
        left.appendChild(el('span', 'badge badge-link', op.secondInputLabel + ': ' + op.secondInputPrefix));
      }
      top.appendChild(left);
      top.appendChild(el('span', 'op-time', op.timestamp));
      btn.appendChild(top);
      btn.appendChild(el('div', 'op-summary', opSummaryText(op)));

      var meta = el('div', 'op-meta-line');
      meta.appendChild(el('span', '', op.signer));
      if (op.agentRunPrefix) meta.appendChild(el('span', '', 'run:' + op.agentRunPrefix));
      if (op.workload) meta.appendChild(el('span', '', op.workload));
      if (op.branchDeltas && op.branchDeltas.length > 0) {
        var totalDeltas = op.branchDeltas.length + (op.branchDeltasOverflow || 0);
        meta.appendChild(el('span', '', totalDeltas + (totalDeltas === 1 ? ' branch delta' : ' branch deltas')));
      }
      btn.appendChild(meta);

      btn.addEventListener('click', function (ev) { handleOpActivate(idx, ev.shiftKey, false); });
      btn.addEventListener('mouseenter', function () { setHoveredIdx(idx, true); });
      btn.addEventListener('mouseleave', function () { setHoveredIdx(idx, false); });
      streamEl.appendChild(btn);
    });

    renderCausalRail();
    renderDetails();
    writeHashState(false);
  }

  function makeKv(label, valueText, copyVal) {
    var box = el('div', 'kv');
    box.appendChild(el('div', 'kv-label', label));
    var row = el('div', 'kv-row');
    row.appendChild(el('div', 'kv-val', valueText));
    if (copyVal) {
      var btn = el('button', 'copy-btn', 'Copy');
      btn.type = 'button';
      btn.setAttribute('aria-label', 'Copy ' + label);
      btn.addEventListener('click', function () { copyText(copyVal, btn, label); });
      row.appendChild(btn);
    }
    box.appendChild(row);
    return box;
  }

  function makeDeltaList(deltas) {
    var list = el('ul', 'detail-list');
    deltas.forEach(function (d) {
      var li = el('li', 'detail-item');
      var hdr = el('div', 'kv-row');
      hdr.appendChild(el('span', 'detail-mono', d.name));
      hdr.appendChild(el('span', 'badge badge-' + d.kind, d.kind));
      li.appendChild(hdr);
      li.appendChild(el('div', 'detail-mono', (d.before || '(none)') + ' -> ' + (d.after || '(none)')));
      list.appendChild(li);
    });
    return list;
  }

  function makeCliRow(cmd) {
    var row = el('div', 'cli-action-row');
    row.appendChild(el('code', 'cli-cmd', cmd));
    var btn = el('button', 'cli-copy-btn', 'Copy');
    btn.type = 'button';
    btn.setAttribute('aria-label', 'Copy command: ' + cmd);
    btn.addEventListener('click', function () { copyText(cmd, btn, cmd); });
    row.appendChild(btn);
    return row;
  }

  function renderRangePanel() {
    if (!rangePanel) return;
    while (rangePanel.firstChild) rangePanel.removeChild(rangePanel.firstChild);
    var opA = (selectedIdx >= 0 && selectedIdx < ops.length) ? ops[selectedIdx] : null;
    var opB = (compareIdx >= 0 && compareIdx < ops.length && compareIdx !== selectedIdx) ? ops[compareIdx] : null;
    if (!opA || !opB) { rangePanel.hidden = true; return; }
    rangePanel.hidden = false;
    var banner = el('div', 'range-banner');
    banner.id = 'range-compare-banner';
    banner.appendChild(el('span', 'range-banner-label', 'Range Compare: #' + opA.position + ' ' + opA.opPrefix + ' .. #' + opB.position + ' ' + opB.opPrefix));
    var actions = el('div', 'range-banner-actions');
    var swapBtn = el('button', 'range-swap-btn', 'Swap');
    swapBtn.id = 'swap-compare-btn'; swapBtn.type = 'button';
    swapBtn.setAttribute('aria-label', 'Swap compared operations');
    swapBtn.addEventListener('click', swapCompare);
    var clrBtn = el('button', 'range-clear-btn', 'Clear');
    clrBtn.id = 'clear-compare-btn'; clrBtn.type = 'button';
    clrBtn.setAttribute('aria-label', 'Clear range comparison');
    clrBtn.addEventListener('click', clearCompare);
    actions.appendChild(swapBtn); actions.appendChild(clrBtn);
    banner.appendChild(actions);
    rangePanel.appendChild(banner);

    var stats = window.__ordOpExtras ? window.__ordOpExtras.computeRangeStats(ops, selectedIdx, compareIdx) : { opCount: 0, undoneCount: 0, createdCount: 0, netDeltas: [] };
    var summary = el('div', 'range-summary');
    summary.id = 'range-summary';
    summary.appendChild(el('div', 'range-summary-title', 'Range Summary'));
    var parts = [
      stats.opCount + (stats.opCount === 1 ? ' operation' : ' operations'),
      stats.createdCount + (stats.createdCount === 1 ? ' created rev' : ' created revs')
    ];
    if (stats.undoneCount > 0) parts.push(stats.undoneCount + ' undone');
    parts.push(stats.netDeltas.length + (stats.netDeltas.length === 1 ? ' net branch delta' : ' net branch deltas'));
    summary.appendChild(el('div', 'range-summary-text', parts.join(' \u00b7 ')));
    if (stats.netDeltas.length > 0) summary.appendChild(makeDeltaList(stats.netDeltas));
    summary.appendChild(makeCliRow('ord op diff --from ' + opA.opPrefix + ' --to ' + opB.opPrefix));
    rangePanel.appendChild(summary);
  }

  function renderDetails() {
    var restoreHeadingFocus = (detailBody && detailBody.contains(document.activeElement)) || (rangePanel && rangePanel.contains(document.activeElement));
    renderRangePanel();
    while (detailBody.firstChild) detailBody.removeChild(detailBody.firstChild);
    if (selectedIdx < 0 || selectedIdx >= ops.length || visibleIndices.indexOf(selectedIdx) === -1) {
      detailBody.className = 'detail-empty';
      detailBody.textContent = 'Select an operation from the timeline to inspect metadata, causal links, created revisions, branch deltas, and copyable recovery commands.';
      return;
    }

    detailBody.className = '';
    var op = ops[selectedIdx];
    var compareOp = (compareIdx >= 0 && compareIdx < ops.length && compareIdx !== selectedIdx) ? ops[compareIdx] : null;

    if (ops.length > 1) {
      var pickRow = el('div', 'compare-pick-row');
      var pickBtn = el('button', 'compare-pick-btn', comparePicking ? 'Cancel compare' : 'Compare with...');
      pickBtn.id = 'compare-pick-btn'; pickBtn.type = 'button';
      pickBtn.setAttribute('aria-pressed', comparePicking ? 'true' : 'false');
      pickBtn.addEventListener('click', function () { setComparePicking(!comparePicking); });
      var pickHint = el('div', 'compare-pick-hint', 'Click another operation in the timeline or rail to compare (Esc to cancel).');
      pickHint.id = 'compare-pick-hint'; pickHint.hidden = !comparePicking;
      pickRow.appendChild(pickBtn); pickRow.appendChild(pickHint);
      detailBody.appendChild(pickRow);
    }
    var badges = el('div', 'badges');
    badges.appendChild(el('span', 'badge badge-type', op.opType));
    badges.appendChild(el('span', 'badge badge-' + op.actor, op.actorLabel));
    if (op.undone) badges.appendChild(el('span', 'badge badge-undone', 'undone'));
    detailBody.appendChild(badges);

    detailBody.appendChild(makeKv('Operation ID', op.opId, op.opId));
    detailBody.appendChild(makeKv('Position & Time', '#' + op.position + ' \u00b7 ' + op.timestamp, null));
    detailBody.appendChild(makeKv('Signer', op.signer, null));

    if (op.agentRun) {
      var runBox = el('div', 'kv');
      runBox.appendChild(el('div', 'kv-label', 'Agent Run'));
      var rChip = el('button', 'run-chip', 'Filter run ' + op.agentRunPrefix + (op.workload ? ' (' + op.workload + ')' : ''));
      rChip.type = 'button';
      rChip.addEventListener('click', function () {
        activeRun = activeRun === op.agentRun ? 'all' : op.agentRun;
        if (runFilter) runFilter.value = activeRun;
        renderStream();
      });
      runBox.appendChild(rChip);
      detailBody.appendChild(runBox);
    }

    if (op.secondInput) {
      var linkBox = el('div', 'kv');
      linkBox.appendChild(el('div', 'kv-label', op.secondInputLabel || 'Linked Operation'));
      var lRow = el('div', 'kv-row');
      lRow.appendChild(el('div', 'kv-val', op.secondInput));
      if (op.secondInputIdx !== null && op.secondInputIdx !== undefined) {
        var jumpBtn = el('button', 'link-btn', 'Jump');
        jumpBtn.type = 'button';
        jumpBtn.setAttribute('aria-label', 'Jump to ' + (op.secondInputLabel || 'target') + ' ' + op.secondInputPrefix);
        jumpBtn.addEventListener('click', function () { selectOp(op.secondInputIdx, true); });
        lRow.appendChild(jumpBtn);
      }
      linkBox.appendChild(lRow);
      detailBody.appendChild(linkBox);
    }

    if (op.gitSync) detailBody.appendChild(makeKv('Git Sync', op.gitSync, null));

    if (op.created && op.created.length > 0) {
      var cBox = el('div', 'kv');
      cBox.appendChild(el('div', 'kv-label', 'Created Revisions (' + (op.created.length + (op.createdOverflow || 0)) + ')'));
      var cList = el('ul', 'detail-list');
      op.created.forEach(function (rev) {
        var li = el('li', 'detail-item');
        li.appendChild(el('div', 'detail-mono', rev.change + ' ' + rev.rev));
        if (rev.description) li.appendChild(el('div', '', rev.description));
        cList.appendChild(li);
      });
      if (op.createdOverflow > 0) {
        cList.appendChild(el('li', 'detail-item', '... ' + op.createdOverflow + ' additional revisions omitted'));
      }
      cBox.appendChild(cList);
      detailBody.appendChild(cBox);
    }

    if (op.branchDeltas && op.branchDeltas.length > 0) {
      var bBox = el('div', 'kv');
      bBox.appendChild(el('div', 'kv-label', 'Branch Deltas (' + (op.branchDeltas.length + (op.branchDeltasOverflow || 0)) + ')'));
      var bList = makeDeltaList(op.branchDeltas);
      if (op.branchDeltasOverflow > 0) {
        bList.appendChild(el('li', 'detail-item', '... ' + op.branchDeltasOverflow + ' additional branch deltas omitted'));
      }
      bBox.appendChild(bList);
      detailBody.appendChild(bBox);
    }

    var cliSec = el('div', 'cli-actions');
    cliSec.appendChild(el('h3', 'cli-actions-title', 'CLI Recovery Commands'));
    var diffCmd = compareOp
      ? ('ord op diff --from ' + op.opPrefix + ' --to ' + compareOp.opPrefix)
      : ('ord op diff --from ' + op.opPrefix + ' --to @');
    var cmds = ['ord op show ' + op.opPrefix, diffCmd, 'ord op restore ' + op.opPrefix + ' --dry-run'];
    if (op.agentRunPrefix) cmds.push('ord undo --run ' + op.agentRunPrefix + ' --dry-run');
    cmds.forEach(function (cmd) { cliSec.appendChild(makeCliRow(cmd)); });
    detailBody.appendChild(cliSec);

    if (restoreHeadingFocus && detailHeading) {
      detailHeading.focus();
    }
  }

  function syncRowStates(focusRow) {
    var hasRange = compareIdx !== -1 && compareIdx !== selectedIdx;
    var rangeMin = hasRange ? Math.min(selectedIdx, compareIdx) : -1;
    var rangeMax = hasRange ? Math.max(selectedIdx, compareIdx) : -1;
    var rows = streamEl.querySelectorAll('.op-row');
    var targetBtn = null;
    rows.forEach(function (row) {
      var rIdx = Number(row.getAttribute('data-idx'));
      var active = rIdx === selectedIdx;
      row.classList.toggle('selected', active);
      row.classList.toggle('compare', hasRange && rIdx === compareIdx);
      row.classList.toggle('in-range', hasRange && rIdx > rangeMin && rIdx < rangeMax);
      row.setAttribute('aria-pressed', active ? 'true' : 'false');
      if (active) targetBtn = row;
    });
    if (targetBtn) {
      targetBtn.scrollIntoView({ block: 'nearest' });
      if (focusRow) targetBtn.focus({ preventScroll: true });
    }
  }

  function selectOp(idx, focusRow, keepCompare) {
    selectedIdx = idx;
    if (!keepCompare || compareIdx === idx) {
      compareIdx = -1;
      comparePicking = false;
    }
    syncRowStates(focusRow);
    renderCausalRail();
    renderDetails();
    writeHashState(false);
  }

  function setComparePicking(on) {
    comparePicking = !!on;
    renderDetails();
    announceStatus(comparePicking ? 'Select another operation to compare.' : 'Compare mode cancelled.');
  }

  function swapCompare() {
    if (compareIdx === -1 || compareIdx === selectedIdx) return;
    var tmp = selectedIdx;
    selectedIdx = compareIdx;
    compareIdx = tmp;
    syncRowStates(false);
    renderCausalRail();
    renderDetails();
    writeHashState(false);
    announceStatus('Swapped range compare to #' + ops[selectedIdx].position + ' .. #' + ops[compareIdx].position);
  }

  function clearCompare() {
    if (compareIdx === -1 && !comparePicking) return;
    compareIdx = -1;
    comparePicking = false;
    syncRowStates(false);
    renderCausalRail();
    renderDetails();
    writeHashState(false);
    announceStatus('Range comparison cleared.');
  }

  function handleOpActivate(idx, shiftKey, focusRow) {
    if ((shiftKey || comparePicking) && selectedIdx !== -1 && idx !== selectedIdx) {
      var clearing = !comparePicking && compareIdx === idx;
      comparePicking = false;
      compareIdx = clearing ? -1 : idx;
      selectOp(selectedIdx, focusRow, true);
      announceStatus(clearing
        ? 'Range comparison cleared.'
        : ('Comparing #' + ops[selectedIdx].position + ' ' + ops[selectedIdx].opPrefix + ' with #' + ops[idx].position + ' ' + ops[idx].opPrefix));
    } else {
      comparePicking = false;
      selectOp(idx, focusRow, false);
    }
  }

  function stepSelection(delta) {
    if (visibleIndices.length === 0) return;
    var pos = visibleIndices.indexOf(selectedIdx);
    var nextPos = pos === -1 ? 0 : Math.max(0, Math.min(visibleIndices.length - 1, pos + delta));
    selectOp(visibleIndices[nextPos], true, false);
  }

  function writeHashState(forceOp) {
    if (isHydratingHash || !window.__ordOpExtras) return;
    var sel = (selectedIdx >= 0 && selectedIdx < ops.length) ? ops[selectedIdx] : null;
    var cmp = (compareIdx >= 0 && compareIdx < ops.length && compareIdx !== selectedIdx) ? ops[compareIdx] : null;
    window.__ordOpExtras.writeHashState({
      selectedIdx: selectedIdx,
      compareIdx: compareIdx,
      forceOp: !!forceOp,
      op: sel ? sel.opPrefix : '',
      cmp: cmp ? cmp.opPrefix : '',
      actor: activeActor,
      type: activeType,
      run: activeRun,
      hideUndone: hideUndone,
      undoneOnly: undoneOnly,
      q: searchInput ? searchInput.value.trim() : ''
    });
  }

  function hydrateFromHash() {
    if (!window.__ordOpExtras) return;
    isHydratingHash = true;
    try {
      var h = window.__ordOpExtras.readHashState(ops, { typeFilter: typeFilter, runFilter: runFilter });
      activeActor = h.actor;
      activeType = h.type;
      activeRun = h.run;
      hideUndone = h.hideUndone;
      undoneOnly = h.undoneOnly;
      if (actorFilter) actorFilter.value = activeActor;
      if (typeFilter) typeFilter.value = activeType;
      if (runFilter) runFilter.value = activeRun;
      if (hideUndoneBtn) hideUndoneBtn.setAttribute('aria-pressed', hideUndone ? 'true' : 'false');
      if (undoneChip) undoneChip.setAttribute('aria-pressed', undoneOnly ? 'true' : 'false');
      if (searchInput) searchInput.value = h.q;
      if (h.opIdx !== -1) selectedIdx = h.opIdx;
      compareIdx = h.cmpIdx;
      renderStream();
    } finally {
      isHydratingHash = false;
    }
  }

  var refreshSplitter = window.__ordOpExtras
    ? window.__ordOpExtras.initSplitter(workspace, splitter, renderCausalRail)
    : function () {};

  if (actorFilter) {
    actorFilter.addEventListener('change', function () {
      activeActor = actorFilter.value || 'all';
      renderStream();
    });
  }
  if (exportSvgBtn) {
    exportSvgBtn.addEventListener('click', function () {
      if (!window.__ordOpExtras) return;
      var filename = window.__ordOpExtras.exportStandaloneSvg(railSvg, ops, lastYByIdx, visibleIndices, opSummaryText);
      if (filename) announceStatus('Downloaded ' + filename);
    });
  }
  if (copyLinkBtn) {
    copyLinkBtn.addEventListener('click', function () {
      writeHashState(true);
      copyText(window.location.href, copyLinkBtn, 'shareable link');
    });
  }

  if (typeFilter) {
    typeFilter.addEventListener('change', function () {
      activeType = typeFilter.value || 'all';
      renderStream();
    });
  }
  if (runFilter) {
    runFilter.addEventListener('change', function () {
      activeRun = runFilter.value || 'all';
      renderStream();
    });
  }
  if (hideUndoneBtn) {
    hideUndoneBtn.addEventListener('click', function () {
      hideUndone = !hideUndone;
      if (hideUndone) {
        undoneOnly = false;
        if (undoneChip) undoneChip.setAttribute('aria-pressed', 'false');
      }
      hideUndoneBtn.setAttribute('aria-pressed', hideUndone ? 'true' : 'false');
      renderStream();
    });
  }
  if (undoneChip) {
    undoneChip.addEventListener('click', function () {
      undoneOnly = !undoneOnly;
      if (undoneOnly) {
        hideUndone = false;
        if (hideUndoneBtn) hideUndoneBtn.setAttribute('aria-pressed', 'false');
      }
      undoneChip.setAttribute('aria-pressed', undoneOnly ? 'true' : 'false');
      renderStream();
    });
  }
  if (searchInput) {
    searchInput.addEventListener('input', function () { renderStream(); });
  }
  if (resetFiltersBtn) {
    resetFiltersBtn.addEventListener('click', function () {
      activeActor = 'all';
      activeType = 'all';
      activeRun = 'all';
      hideUndone = false;
      undoneOnly = false;
      if (actorFilter) actorFilter.value = 'all';
      if (typeFilter) typeFilter.value = 'all';
      if (runFilter) runFilter.value = 'all';
      if (hideUndoneBtn) hideUndoneBtn.setAttribute('aria-pressed', 'false');
      if (undoneChip) undoneChip.setAttribute('aria-pressed', 'false');
      if (searchInput) searchInput.value = '';
      renderStream();
    });
  }

  function setGuideOpen(open) {
    if (!shortcutGuide || !helpToggle) return;
    shortcutGuide.hidden = !open;
    helpToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (open && helpClose) helpClose.focus();
  }
  if (helpToggle) {
    helpToggle.addEventListener('click', function () {
      setGuideOpen(shortcutGuide ? shortcutGuide.hidden : false);
    });
  }
  if (helpClose) {
    helpClose.addEventListener('click', function () {
      setGuideOpen(false);
      if (helpToggle) helpToggle.focus();
    });
  }

  document.addEventListener('keydown', function (ev) {
    var target = ev.target;
    var isInput = target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT');
    if (ev.key === 'Escape') {
      if (shortcutGuide && !shortcutGuide.hidden) {
        setGuideOpen(false);
        if (helpToggle) helpToggle.focus();
        return;
      }
      if (comparePicking) {
        setComparePicking(false);
        return;
      }
      if (compareIdx !== -1) {
        clearCompare();
        return;
      }
      if (searchInput && searchInput.value) {
        searchInput.value = '';
        renderStream();
      }
      return;
    }
    if (isInput || ev.ctrlKey || ev.metaKey || ev.altKey) return;
    if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
      if ((detailPanel && detailPanel.contains(target)) || (shortcutGuide && shortcutGuide.contains(target))) return;
      ev.preventDefault();
      stepSelection(ev.key === 'ArrowDown' ? 1 : -1);
      return;
    }
    if (!shortcutsEnabled) return;
    if (ev.key === '/') {
      if (searchInput) { ev.preventDefault(); searchInput.focus(); }
    } else if (ev.key === 'j') {
      ev.preventDefault();
      stepSelection(1);
    } else if (ev.key === 'k') {
      ev.preventDefault();
      stepSelection(-1);
    } else if (ev.key === 'u') {
      if (hideUndoneBtn) { ev.preventDefault(); hideUndoneBtn.click(); }
    } else if (ev.key === '?') {
      ev.preventDefault();
      setGuideOpen(shortcutGuide ? shortcutGuide.hidden : false);
    }
  });

  window.addEventListener('hashchange', hydrateFromHash);
  window.addEventListener('resize', function () {
    if (splitter && workspace) refreshSplitter();
    else renderCausalRail();
  });
  hydrateFromHash();
})();
"#;
