//! Offline vanilla JavaScript for the operation timeline HTML viewer.

pub(super) const JS: &str = r#"
(function () {
  var dataEl = document.getElementById('ord-op-data');
  if (!dataEl) return;
  var payload = JSON.parse(dataEl.textContent || '{"ops":[],"runs":[]}');
  var ops = payload.ops || [];
  var $ = function (id) { return document.getElementById(id); };

  var streamEl = $('op-stream');
  var railSvg = $('op-rail-svg');
  var emptyFilterEl = $('empty-filter-state');
  var resetFiltersBtn = $('reset-filters-btn');
  var typeFilter = $('type-filter');
  var runFilter = $('run-filter');
  var hideUndoneBtn = $('hide-undone-toggle');
  var undoneChip = $('undone-chip');
  var searchInput = $('search-input');
  var matchCountEl = $('match-count');
  var shortcutsToggle = $('shortcuts-toggle');
  var themeToggle = $('theme-toggle');
  var helpToggle = $('help-toggle');
  var helpClose = $('help-close');
  var shortcutGuide = $('shortcut-guide');
  var detailPanel = $('detail-panel');
  var detailHeading = $('detail-heading');
  var detailBody = $('detail-body');
  var statusEl = $('op-status');
  var actorPills = document.querySelectorAll('.actor-pill');
  if (!streamEl || !railSvg) return;

  var activeActor = 'all';
  var activeType = 'all';
  var activeRun = 'all';
  var hideUndone = false;
  var undoneOnly = false;
  var selectedIdx = ops.length > 0 ? 0 : -1;
  var visibleIndices = [];

  var THEME_KEY = 'ord-op-theme';
  var themeModes = ['auto', 'light', 'dark'];
  var themeLabels = { auto: 'Theme: Auto', light: 'Theme: Light', dark: 'Theme: Dark' };
  var themeIdx = 0;
  try {
    var saved = window.localStorage && window.localStorage.getItem(THEME_KEY);
    var found = themeModes.indexOf(saved);
    if (found !== -1) themeIdx = found;
  } catch (_e) {}

  function applyTheme(mode) {
    document.documentElement.setAttribute('data-theme', mode);
    if (themeToggle) {
      var lbl = themeLabels[mode] || 'Theme: Auto';
      themeToggle.textContent = 'Theme';
      themeToggle.setAttribute('aria-label', lbl);
      themeToggle.title = lbl + ' (click to cycle)';
    }
  }
  applyTheme(themeModes[themeIdx]);
  if (themeToggle) {
    themeToggle.addEventListener('click', function () {
      themeIdx = (themeIdx + 1) % themeModes.length;
      applyTheme(themeModes[themeIdx]);
      try { if (window.localStorage) window.localStorage.setItem(THEME_KEY, themeModes[themeIdx]); } catch (_e) {}
      announceStatus(themeLabels[themeModes[themeIdx]]);
    });
  }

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
      announceStatus('Copied ' + (label || text));
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(markCopied, function () { fallbackCopy(text, markCopied); });
    } else {
      fallbackCopy(text, markCopied);
    }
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

  function opSummaryText(op) {
    if (op.created && op.created.length > 0) {
      var first = op.created[0];
      var s = first.change + ' ' + first.rev + (first.description ? ' — ' + first.description : '');
      if (op.created.length > 1 || op.createdOverflow > 0) {
        var total = op.created.length + (op.createdOverflow || 0);
        s += ' (+' + (total - 1) + ' more)';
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

  function renderCausalRail() {
    while (railSvg.firstChild) railSvg.removeChild(railSvg.firstChild);
    var rows = streamEl.querySelectorAll('.op-row');
    if (rows.length === 0) {
      railSvg.setAttribute('height', '0');
      return;
    }
    var stageRect = streamEl.getBoundingClientRect();
    var totalH = Math.max(streamEl.scrollHeight, 60);
    var isNarrow = window.innerWidth <= 900;
    var railW = isNarrow ? 44 : 72;
    var spineX = isNarrow ? 22 : 36;
    railSvg.setAttribute('viewBox', '0 0 ' + railW + ' ' + totalH);
    railSvg.setAttribute('width', String(railW));
    railSvg.setAttribute('height', String(totalH));

    var ns = 'http://www.w3.org/2000/svg';
    var yByIdx = {};
    var ys = [];
    rows.forEach(function (row) {
      var idx = Number(row.getAttribute('data-idx'));
      var r = row.getBoundingClientRect();
      var cy = Math.round(r.top - stageRect.top + r.height / 2);
      yByIdx[idx] = cy;
      ys.push({ idx: idx, y: cy });
    });

    if (ys.length > 1) {
      var spine = document.createElementNS(ns, 'line');
      spine.setAttribute('class', 'rail-spine');
      spine.setAttribute('x1', String(spineX));
      spine.setAttribute('y1', String(ys[0].y));
      spine.setAttribute('x2', String(spineX));
      spine.setAttribute('y2', String(ys[ys.length - 1].y));
      railSvg.appendChild(spine);
    }

    var arcOffset = 0;
    visibleIndices.forEach(function (idx) {
      var op = ops[idx];
      if (op.secondInputIdx === null || op.secondInputIdx === undefined) return;
      if (yByIdx[op.secondInputIdx] === undefined || yByIdx[idx] === undefined) return;
      var y1 = yByIdx[idx];
      var y2 = yByIdx[op.secondInputIdx];
      var ctrlX = Math.max(4, spineX - 14 - (arcOffset % 3) * 7);
      arcOffset += 1;
      var path = document.createElementNS(ns, 'path');
      path.setAttribute('class', 'rail-link');
      path.setAttribute('d', 'M ' + spineX + ' ' + y1 + ' C ' + ctrlX + ' ' + y1 + ', ' + ctrlX + ' ' + y2 + ', ' + spineX + ' ' + y2);
      var title = document.createElementNS(ns, 'title');
      title.textContent = (op.secondInputLabel || 'target') + ' -> ' + op.secondInputPrefix;
      path.appendChild(title);
      railSvg.appendChild(path);
    });

    ys.forEach(function (pt) {
      var op = ops[pt.idx];
      var cls = op.undone
        ? 'rail-node-undone'
        : (op.actor === 'agent' ? 'rail-node-agent' : (op.actor === 'bridge' ? 'rail-node-bridge' : 'rail-node-human'));
      if (pt.idx === selectedIdx) cls += ' rail-node-selected';
      if (op.actor === 'agent') {
        var poly = document.createElementNS(ns, 'polygon');
        var x = spineX, y = pt.y, d = 7;
        poly.setAttribute('class', cls);
        poly.setAttribute('points', x + ',' + (y - d) + ' ' + (x + d) + ',' + y + ' ' + x + ',' + (y + d) + ' ' + (x - d) + ',' + y);
        railSvg.appendChild(poly);
      } else if (op.actor === 'bridge') {
        var rect = document.createElementNS(ns, 'rect');
        rect.setAttribute('class', cls);
        rect.setAttribute('x', String(spineX - 6));
        rect.setAttribute('y', String(pt.y - 6));
        rect.setAttribute('width', '12');
        rect.setAttribute('height', '12');
        rect.setAttribute('rx', '2');
        railSvg.appendChild(rect);
      } else {
        var circ = document.createElementNS(ns, 'circle');
        circ.setAttribute('class', cls);
        circ.setAttribute('cx', String(spineX));
        circ.setAttribute('cy', String(pt.y));
        circ.setAttribute('r', '6');
        railSvg.appendChild(circ);
      }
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

    visibleIndices.forEach(function (idx) {
      var op = ops[idx];
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'op-row' + (idx === selectedIdx ? ' selected' : '') + (op.undone ? ' is-undone' : '');
      btn.setAttribute('role', 'listitem');
      btn.setAttribute('data-idx', String(idx));
      btn.setAttribute('aria-pressed', idx === selectedIdx ? 'true' : 'false');

      var top = document.createElement('div');
      top.className = 'op-row-top';
      var left = document.createElement('div');
      left.className = 'op-row-left';

      var pos = document.createElement('span');
      pos.className = 'op-pos';
      pos.textContent = '#' + op.position;
      left.appendChild(pos);

      var idSpan = document.createElement('span');
      idSpan.className = 'op-id-short';
      idSpan.textContent = op.opPrefix;
      left.appendChild(idSpan);

      var typeBadge = document.createElement('span');
      typeBadge.className = 'badge badge-type';
      typeBadge.textContent = op.opType;
      left.appendChild(typeBadge);

      var actorBadge = document.createElement('span');
      actorBadge.className = 'badge badge-' + op.actor;
      actorBadge.textContent = op.actorLabel;
      left.appendChild(actorBadge);

      if (op.undone) {
        var uBadge = document.createElement('span');
        uBadge.className = 'badge badge-undone';
        uBadge.textContent = 'undone';
        left.appendChild(uBadge);
      }
      if (op.secondInputLabel && op.secondInputPrefix) {
        var lBadge = document.createElement('span');
        lBadge.className = 'badge badge-link';
        lBadge.textContent = op.secondInputLabel + ': ' + op.secondInputPrefix;
        left.appendChild(lBadge);
      }
      top.appendChild(left);

      var timeSpan = document.createElement('span');
      timeSpan.className = 'op-time';
      timeSpan.textContent = op.timestamp;
      top.appendChild(timeSpan);
      btn.appendChild(top);

      var summary = document.createElement('div');
      summary.className = 'op-summary';
      summary.textContent = opSummaryText(op);
      btn.appendChild(summary);

      var meta = document.createElement('div');
      meta.className = 'op-meta-line';
      var signerSpan = document.createElement('span');
      signerSpan.textContent = op.signer;
      meta.appendChild(signerSpan);
      if (op.agentRunPrefix) {
        var runSpan = document.createElement('span');
        runSpan.textContent = 'run:' + op.agentRunPrefix;
        meta.appendChild(runSpan);
      }
      if (op.workload) {
        var wlSpan = document.createElement('span');
        wlSpan.textContent = op.workload;
        meta.appendChild(wlSpan);
      }
      if (op.branchDeltas && op.branchDeltas.length > 0) {
        var bdSpan = document.createElement('span');
        var totalDeltas = op.branchDeltas.length + (op.branchDeltasOverflow || 0);
        bdSpan.textContent = totalDeltas + (totalDeltas === 1 ? ' branch delta' : ' branch deltas');
        meta.appendChild(bdSpan);
      }
      btn.appendChild(meta);

      btn.addEventListener('click', function () { selectOp(idx, false); });
      streamEl.appendChild(btn);
    });

    renderCausalRail();
    renderDetails();
  }

  function makeKv(label, valueText, copyVal) {
    var box = document.createElement('div');
    box.className = 'kv';
    var lbl = document.createElement('div');
    lbl.className = 'kv-label';
    lbl.textContent = label;
    box.appendChild(lbl);
    var row = document.createElement('div');
    row.className = 'kv-row';
    var val = document.createElement('div');
    val.className = 'kv-val';
    val.textContent = valueText;
    row.appendChild(val);
    if (copyVal) {
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'copy-btn';
      btn.textContent = 'Copy';
      btn.setAttribute('aria-label', 'Copy ' + label);
      btn.addEventListener('click', function () { copyText(copyVal, btn, label); });
      row.appendChild(btn);
    }
    box.appendChild(row);
    return box;
  }

  function renderDetails() {
    var restoreHeadingFocus = detailBody && detailBody.contains(document.activeElement);
    while (detailBody.firstChild) detailBody.removeChild(detailBody.firstChild);
    if (selectedIdx < 0 || selectedIdx >= ops.length || visibleIndices.indexOf(selectedIdx) === -1) {
      detailBody.className = 'detail-empty';
      detailBody.textContent = 'Select an operation from the timeline to inspect metadata, causal links, created revisions, branch deltas, and copyable recovery commands.';
      return;
    }

    detailBody.className = '';
    var op = ops[selectedIdx];
    var badges = document.createElement('div');
    badges.className = 'badges';
    var bType = document.createElement('span');
    bType.className = 'badge badge-type';
    bType.textContent = op.opType;
    badges.appendChild(bType);
    var bActor = document.createElement('span');
    bActor.className = 'badge badge-' + op.actor;
    bActor.textContent = op.actorLabel;
    badges.appendChild(bActor);
    if (op.undone) {
      var bUndone = document.createElement('span');
      bUndone.className = 'badge badge-undone';
      bUndone.textContent = 'undone';
      badges.appendChild(bUndone);
    }
    detailBody.appendChild(badges);

    detailBody.appendChild(makeKv('Operation ID', op.opId, op.opId));
    detailBody.appendChild(makeKv('Position & Time', '#' + op.position + ' · ' + op.timestamp, null));
    detailBody.appendChild(makeKv('Signer', op.signer, null));

    if (op.agentRun) {
      var runBox = document.createElement('div');
      runBox.className = 'kv';
      var rLbl = document.createElement('div');
      rLbl.className = 'kv-label';
      rLbl.textContent = 'Agent Run';
      runBox.appendChild(rLbl);
      var rChip = document.createElement('button');
      rChip.type = 'button';
      rChip.className = 'run-chip';
      rChip.textContent = 'Filter run ' + op.agentRunPrefix + (op.workload ? ' (' + op.workload + ')' : '');
      rChip.addEventListener('click', function () {
        activeRun = activeRun === op.agentRun ? 'all' : op.agentRun;
        if (runFilter) runFilter.value = activeRun;
        renderStream();
      });
      runBox.appendChild(rChip);
      detailBody.appendChild(runBox);
    }

    if (op.secondInput) {
      var linkBox = document.createElement('div');
      linkBox.className = 'kv';
      var lLbl = document.createElement('div');
      lLbl.className = 'kv-label';
      lLbl.textContent = op.secondInputLabel || 'Linked Operation';
      linkBox.appendChild(lLbl);
      var lRow = document.createElement('div');
      lRow.className = 'kv-row';
      var lVal = document.createElement('div');
      lVal.className = 'kv-val';
      lVal.textContent = op.secondInput;
      lRow.appendChild(lVal);
      if (op.secondInputIdx !== null && op.secondInputIdx !== undefined) {
        var jumpBtn = document.createElement('button');
        jumpBtn.type = 'button';
        jumpBtn.className = 'link-btn';
        jumpBtn.textContent = 'Jump';
        jumpBtn.setAttribute('aria-label', 'Jump to ' + (op.secondInputLabel || 'target') + ' ' + op.secondInputPrefix);
        jumpBtn.addEventListener('click', function () { selectOp(op.secondInputIdx, true); });
        lRow.appendChild(jumpBtn);
      }
      linkBox.appendChild(lRow);
      detailBody.appendChild(linkBox);
    }

    if (op.gitSync) {
      detailBody.appendChild(makeKv('Git Sync', op.gitSync, null));
    }

    if (op.created && op.created.length > 0) {
      var cBox = document.createElement('div');
      cBox.className = 'kv';
      var cLbl = document.createElement('div');
      cLbl.className = 'kv-label';
      cLbl.textContent = 'Created Revisions (' + (op.created.length + (op.createdOverflow || 0)) + ')';
      cBox.appendChild(cLbl);
      var cList = document.createElement('ul');
      cList.className = 'detail-list';
      op.created.forEach(function (rev) {
        var li = document.createElement('li');
        li.className = 'detail-item';
        var topLine = document.createElement('div');
        topLine.className = 'detail-mono';
        topLine.textContent = rev.change + ' ' + rev.rev;
        li.appendChild(topLine);
        if (rev.description) {
          var desc = document.createElement('div');
          desc.textContent = rev.description;
          li.appendChild(desc);
        }
        cList.appendChild(li);
      });
      if (op.createdOverflow > 0) {
        var more = document.createElement('li');
        more.className = 'detail-item';
        more.textContent = '... ' + op.createdOverflow + ' additional revisions omitted';
        cList.appendChild(more);
      }
      cBox.appendChild(cList);
      detailBody.appendChild(cBox);
    }

    if (op.branchDeltas && op.branchDeltas.length > 0) {
      var bBox = document.createElement('div');
      bBox.className = 'kv';
      var bLbl = document.createElement('div');
      bLbl.className = 'kv-label';
      bLbl.textContent = 'Branch Deltas (' + (op.branchDeltas.length + (op.branchDeltasOverflow || 0)) + ')';
      bBox.appendChild(bLbl);
      var bList = document.createElement('ul');
      bList.className = 'detail-list';
      op.branchDeltas.forEach(function (d) {
        var li = document.createElement('li');
        li.className = 'detail-item';
        var hdr = document.createElement('div');
        hdr.className = 'kv-row';
        var nameEl = document.createElement('span');
        nameEl.className = 'detail-mono';
        nameEl.textContent = d.name;
        var kindEl = document.createElement('span');
        kindEl.className = 'badge badge-' + d.kind;
        kindEl.textContent = d.kind;
        hdr.appendChild(nameEl);
        hdr.appendChild(kindEl);
        li.appendChild(hdr);
        var move = document.createElement('div');
        move.className = 'detail-mono';
        move.textContent = (d.before || '(none)') + ' -> ' + (d.after || '(none)');
        li.appendChild(move);
        bList.appendChild(li);
      });
      if (op.branchDeltasOverflow > 0) {
        var bMore = document.createElement('li');
        bMore.className = 'detail-item';
        bMore.textContent = '... ' + op.branchDeltasOverflow + ' additional branch deltas omitted';
        bList.appendChild(bMore);
      }
      bBox.appendChild(bList);
      detailBody.appendChild(bBox);
    }

    var cliSec = document.createElement('div');
    cliSec.className = 'cli-actions';
    var cliTitle = document.createElement('h3');
    cliTitle.className = 'cli-actions-title';
    cliTitle.textContent = 'CLI Recovery Commands';
    cliSec.appendChild(cliTitle);

    var cmds = [
      'ord op show ' + op.opPrefix,
      'ord op diff --from ' + op.opPrefix + ' --to @',
      'ord op restore ' + op.opPrefix + ' --dry-run'
    ];
    if (op.agentRunPrefix) {
      cmds.push('ord undo --run ' + op.agentRunPrefix + ' --dry-run');
    }
    cmds.forEach(function (cmd) {
      var row = document.createElement('div');
      row.className = 'cli-action-row';
      var code = document.createElement('code');
      code.className = 'cli-cmd';
      code.textContent = cmd;
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'cli-copy-btn';
      btn.textContent = 'Copy';
      btn.setAttribute('aria-label', 'Copy command: ' + cmd);
      btn.addEventListener('click', function () { copyText(cmd, btn, cmd); });
      row.appendChild(code);
      row.appendChild(btn);
      cliSec.appendChild(row);
    });
    detailBody.appendChild(cliSec);

    if (restoreHeadingFocus && detailHeading) {
      detailHeading.focus();
    }
  }

  function selectOp(idx, focusRow) {
    selectedIdx = idx;
    var rows = streamEl.querySelectorAll('.op-row');
    var targetBtn = null;
    rows.forEach(function (row) {
      var rIdx = Number(row.getAttribute('data-idx'));
      var active = rIdx === idx;
      row.classList.toggle('selected', active);
      row.setAttribute('aria-pressed', active ? 'true' : 'false');
      if (active) targetBtn = row;
    });
    if (targetBtn) {
      targetBtn.scrollIntoView({ block: 'nearest' });
      if (focusRow) targetBtn.focus({ preventScroll: true });
    }
    renderCausalRail();
    renderDetails();
  }

  function stepSelection(delta) {
    if (visibleIndices.length === 0) return;
    var pos = visibleIndices.indexOf(selectedIdx);
    var nextPos = pos === -1 ? 0 : Math.max(0, Math.min(visibleIndices.length - 1, pos + delta));
    selectOp(visibleIndices[nextPos], true);
  }

  actorPills.forEach(function (pill) {
    pill.addEventListener('click', function () {
      activeActor = pill.getAttribute('data-actor') || 'all';
      actorPills.forEach(function (p) {
        p.setAttribute('aria-pressed', p === pill ? 'true' : 'false');
      });
      renderStream();
    });
  });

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
      actorPills.forEach(function (p) {
        p.setAttribute('aria-pressed', p.getAttribute('data-actor') === 'all' ? 'true' : 'false');
      });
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

  window.addEventListener('resize', function () { renderCausalRail(); });
  renderStream();
})();
"#;
