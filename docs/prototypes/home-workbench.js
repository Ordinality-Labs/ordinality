/* Synchronized direct-manipulation state controller for the 1280px Ordinality Home Workbench.
 * Couples auto-snapshot Working Copy file inspection, per-hunk Revert/Restore diff controls,
 * interactive `ord` CLI execution, dynamic clickable SVG DAG nodes, and the timeline scrubber
 * across a unified per-repository reactive workspace store.
 */
(function (global) {
  'use strict';

  const fixtures = global.HOME_WORKBENCH_FIXTURES;
  if (!fixtures) {
    return;
  }

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const BASE_VIEWBOX_WIDTH = 1200;
  const BASE_VIEWBOX_HEIGHT = 130;
  const MAX_FIT_NODES = 5;
  const NODE_SPACING_SCROLL = 240;
  const BASE_MIN_WIDTH_REM = 72;

  function cloneState(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function createSvgElement(tag, attrs) {
    const el = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        el.setAttribute(key, String(attrs[key]));
      });
    }
    return el;
  }

  function recomputeFileStatusFromHunks(fileEntry) {
    if (!fileEntry.hunks || fileEntry.hunks.length === 0) { fileEntry.status = 'CLEAN'; return; }
    fileEntry.status = fileEntry.hunks.every(function (h) { return h.status === 'reverted'; }) ? 'REVERTED' : 'M';
  }

  function buildSingleRepoStore(repo) {
    const raw = (fixtures.repoWorkspaces || {})[repo.id] || { fileOrder: fixtures.fileOrder || [], defaultRevisionIndex: fixtures.defaultRevisionIndex || 0, nextSnapshotNumber: 4093, revisions: fixtures.revisions || [] };
    const revisions = cloneState(raw.revisions);
    revisions.forEach(function (rev, idx) { rev.index = idx; raw.fileOrder.forEach(function (fp) { if (rev.files && rev.files[fp]) recomputeFileStatusFromHunks(rev.files[fp]); }); });
    const defaultIdx = Math.max(0, Math.min(revisions.length - 1, raw.defaultRevisionIndex || 0));
    const entry = Object.assign({
      repoId: repo.id, fileOrder: raw.fileOrder.slice(), revisions: revisions, selectedRevIndex: defaultIdx,
      selectedFile: (revisions[defaultIdx] && revisions[defaultIdx].defaultFile) || raw.fileOrder[0] || '', nextSnapshotNumber: raw.nextSnapshotNumber || 4093,
      absorbTargets: {}, rebasePreview: null, rangeDiffPreview: null, workspaceStates: Object.create(null), workspaceBaselines: Object.create(null),
    }, controls ? controls.initRepoWorkspaceState(raw) : {});
    return entry;
  }
  function captureWcBaseline() { const ws = getActiveWorkspace(); if (controls && controls.computeWcFingerprint && ws) ws.workspaceBaselines[ws.activeWorkspaceName || 'default'] = controls.computeWcFingerprint(ws); }
  function reportWcDirty() { if (controls && controls.reportWcDirty && workspaceStore) controls.reportWcDirty(state.repoId, getActiveWorkspace()); }
  function buildWorkspaceStore() { const s = {}; fixtures.repositories.forEach(function (r) { if (fixtures.repoWorkspaces && fixtures.repoWorkspaces[r.id]) s[r.id] = buildSingleRepoStore(r); }); return s; }

  let controls = null;
  let workspaceStore = null;

  const state = {
    repoId: fixtures.defaultRepoId,
    activeVerb: 'ord status',
    lastExitCode: 0,
    lastOutput: '',
  };

  // DOM references
  const repoSelector = document.getElementById('repo-selector');
  const paletteForm = document.getElementById('command-palette-form');
  const paletteInput = document.getElementById('command-palette-input');
  const fileTreeList = document.getElementById('file-tree-list');
  const wcChangeCounter = document.getElementById('wc-change-counter');
  const wcHeadLabel = document.getElementById('wc-head-label');
  const wcSyncLabel = document.getElementById('wc-sync-label');
  const activeFileLabel = document.getElementById('active-file-label');
  const diffContainer = document.getElementById('diff-container');
  const cmdStatusCode = document.getElementById('cmd-status-code');
  const commandOutputPre = document.getElementById('command-output-pre');
  const verbButtons = Array.from(document.querySelectorAll('.ord-verb-btn'));
  const selectedRevSummary = document.getElementById('selected-revision-summary');
  const dagContainer = document.querySelector('.svg-dag-container');
  const dagSvg = document.getElementById('dag-svg');
  const scrubber = document.getElementById('timeline-scrubber');
  const scrubberReadout = document.getElementById('scrubber-readout');

  function getActiveRepo() {
    return (
      fixtures.repositories.find(function (r) {
        return r.id === state.repoId;
      }) || fixtures.repositories[0]
    );
  }

  function getActiveWorkspace() {
    return workspaceStore[state.repoId] || workspaceStore[fixtures.defaultRepoId];
  }

  function getCurrentRevision() {
    const ws = getActiveWorkspace();
    return ws.revisions[ws.selectedRevIndex];
  }

  function getStatusPayload() {
    const repo = getActiveRepo();
    const ws = getActiveWorkspace();
    const rev = getCurrentRevision();
    const changes = [];
    const conflicts = [];
    const clean = [];

    ws.fileOrder.forEach(function (filePath) {
      const entry = rev.files[filePath];
      if (!entry) return;
      if (entry.status === 'M') {
        changes.push({ path: filePath, kind: 'modified' });
      } else if (entry.status === 'C') {
        conflicts.push({ path: filePath, kind: 'content' });
      } else {
        clean.push(filePath);
      }
    });

    return {
      repo: repo.repo,
      branch: repo.branch,
      working_copy: rev.changeId,
      head: rev.id,
      changes: changes,
      conflicts: conflicts,
      clean: clean,
    };
  }

  function formatStatusJson() {
    const p = getStatusPayload(), rev = getCurrentRevision();
    return global.OrdCliEnvelope.buildStatus({ working_copy: p.working_copy, parent: (rev && rev.parents && rev.parents[0]) || null, branch: p.branch, changes: p.changes, conflicts: p.conflicts });
  }

  function renderAsciiLogGraph() {
    // Mirrors crates/pqvcs-cli/src/commands/log_graph.rs (topological newest-first, @ for working copy, o for others)
    const ws = getActiveWorkspace();
    const lines = [];
    for (let i = ws.revisions.length - 1; i >= 0; i -= 1) {
      const r = ws.revisions[i];
      const symbol = i === ws.selectedRevIndex ? '@' : 'o';
      const statusTag = r.reverted ? ' [reverted]' : i === ws.selectedRevIndex ? ' (HEAD)' : '';
      lines.push(symbol + ' ' + r.id + ' ' + r.label + ' [' + r.actor + ']' + statusTag);
    }
    return lines.join('\n');
  }

  function renderLiveDiffText() {
    const ws = getActiveWorkspace();
    const rev = getCurrentRevision();
    const entry = rev.files[ws.selectedFile];
    if (!entry || entry.hunks.length === 0) {
      return 'No diff hunks for ' + ws.selectedFile + ' at ' + rev.id + ' (working copy clean).';
    }
    const parts = ['diff --ord a/' + ws.selectedFile + ' b/' + ws.selectedFile];
    entry.hunks.forEach(function (hunk) {
      parts.push(hunk.header + ' [' + hunk.status.toUpperCase() + ']');
      if (hunk.status === 'reverted') {
        parts.push('  (hunk reverted in working copy)');
      } else {
        hunk.lines.forEach(function (line) {
          parts.push(line.text);
        });
      }
    });
    return parts.join('\n');
  }

  function announceStatus(message) {
    if (global.OrdLiveAnnouncer && typeof global.OrdLiveAnnouncer.announceStatus === 'function') global.OrdLiveAnnouncer.announceStatus(message);
  }
  function announceAlert(message) {
    if (global.OrdLiveAnnouncer && typeof global.OrdLiveAnnouncer.announceAlert === 'function') global.OrdLiveAnnouncer.announceAlert(message);
  }

  function setCommandOutput(text, exitCode, announcement) {
    state.lastOutput = text;
    state.lastExitCode = exitCode;
    if (commandOutputPre.textContent !== text) commandOutputPre.textContent = text;
    if (cmdStatusCode.textContent !== 'exit ' + exitCode) cmdStatusCode.textContent = 'exit ' + exitCode;
    cmdStatusCode.classList.toggle('is-error', exitCode !== 0);
    if (announcement === false) {
      return;
    }
    if (exitCode !== 0) {
      announceAlert(announcement || text);
    } else if (typeof announcement === 'string' && announcement.trim()) {
      announceStatus(announcement);
    }
  }

  function getActiveProofBundlePath() {
    const k = state.repoId || fixtures.defaultRepoId;
    const d = (global.ORD_FIXTURES_BY_REPO && global.ORD_FIXTURES_BY_REPO[k]) || global.ORD_FIXTURES;
    return (d && Array.isArray(d.proofBundles) && d.proofBundles[0] && d.proofBundles[0].filePath) || '.ord/proofs/pcc_8f2a9c41.ocp';
  }
  function getProofVerifyCommand() { return 'ord proof verify ' + getActiveProofBundlePath() + ' --trust-anchors .ord/signers'; }
  function syncProofVerifyVerbButton() {
    const pc = getProofVerifyCommand();
    verbButtons.forEach(function (btn) {
      if (/^ord\s+proof\s+verify(?:\s|$)/.test(btn.dataset.ordCmd || '')) btn.dataset.ordCmd = pc;
    });
  }
  function setActiveVerbButton(verb) {
    state.activeVerb = verb;
    const isProofVerb = /^ord\s+proof\s+verify(?:\s|$)/.test(verb || '');
    verbButtons.forEach(function (btn) {
      const cmd = btn.dataset.ordCmd || '';
      const isMatch = cmd === verb || (isProofVerb && /^ord\s+proof\s+verify(?:\s|$)/.test(cmd));
      btn.classList.toggle('is-active', isMatch); btn.setAttribute('aria-pressed', isMatch ? 'true' : 'false');
    });
  }

  function preserveFocus(container, renderFn, options) {
    if (global.OrdFocusManager && typeof global.OrdFocusManager.preserveFocus === 'function') {
      return global.OrdFocusManager.preserveFocus(container, renderFn, options);
    }
    renderFn();
    return null;
  }

  function computeSnapshotDigest(snapshotNum, changedFiles) {
    let acc = (snapshotNum * 2654435761) >>> 0;
    const seed = changedFiles.join(',');
    for (let i = 0; i < seed.length; i += 1) {
      acc = ((acc << 5) - acc + seed.charCodeAt(i)) >>> 0;
    }
    const hexA = acc.toString(16).padStart(8, '0');
    const hexB = ((acc ^ 0x5a3c9f1d) >>> 0).toString(16).padStart(8, '0');
    return 'sha384:' + hexA + hexB;
  }

  function renderFileTree() {
    const ws = getActiveWorkspace();
    const rev = getCurrentRevision();
    let modifiedCount = 0;

    if (fileTreeList && fileTreeList.dataset.ssrRev === rev.id && fileTreeList.dataset.ssrFile === ws.selectedFile) {
      const ssrRows = fileTreeList.querySelectorAll('li.file-row[data-file]');
      if (ssrRows.length === ws.fileOrder.length) {
        delete fileTreeList.dataset.ssrRev;
        delete fileTreeList.dataset.ssrFile;
        ws.fileOrder.forEach(function (filePath, idx) {
          const entry = rev.files[filePath];
          if (!entry) return;
          recomputeFileStatusFromHunks(entry);
          if (entry.status === 'M') {
            modifiedCount += 1;
          }
          const li = ssrRows[idx];
          const selectBtn = li && li.querySelector('.file-select-btn');
          if (selectBtn) {
            selectBtn.addEventListener('click', function () {
              selectFile(filePath);
            });
          }
          if (li) {
            li.addEventListener('click', function (e) {
              if (e.target && e.target.closest('button')) return;
              selectFile(filePath);
            });
          }
        });
        if (wcChangeCounter.textContent !== modifiedCount + ' modified') wcChangeCounter.textContent = modifiedCount + ' modified';
        if (wcHeadLabel.textContent !== 'HEAD: ' + rev.id) wcHeadLabel.textContent = 'HEAD: ' + rev.id;
        const syncText = rev.reverted ? 'run reverted' : '.git synced';
        if (wcSyncLabel.textContent !== syncText) wcSyncLabel.textContent = syncText;
        reportWcDirty();
        return;
      }
    }

    preserveFocus(fileTreeList, function () {
      fileTreeList.innerHTML = '';

      ws.fileOrder.forEach(function (filePath) {
        const entry = rev.files[filePath];
        if (!entry) return;
        recomputeFileStatusFromHunks(entry);
        if (entry.status === 'M') {
          modifiedCount += 1;
        }

        const isSelected = filePath === ws.selectedFile;
        const isSparseFiltered = controls ? !controls.matchesSparse(ws, filePath) : false;
        const li = document.createElement('li');
        li.className = 'file-row' + (isSelected ? ' is-selected' : '') + (isSparseFiltered ? ' is-sparse-filtered' : '');
        li.dataset.file = filePath;
        if (isSparseFiltered) li.dataset.sparseFiltered = 'true';

        const selectBtn = document.createElement('button');
        selectBtn.type = 'button';
        selectBtn.className = 'file-select-btn';
        selectBtn.dataset.file = filePath;
        selectBtn.setAttribute('aria-pressed', isSelected ? 'true' : 'false');

        const nameSpan = document.createElement('span');
        nameSpan.className = 'file-name';
        nameSpan.textContent = filePath;

        const badge = document.createElement('span');
        let badgeClass = 'file-badge';
        if (entry.status === 'M') {
          badgeClass += ' is-modified';
        } else if (entry.status === 'REVERTED') {
          badgeClass += ' is-reverted';
        }
        badge.className = badgeClass;
        badge.textContent = entry.status;

        selectBtn.appendChild(nameSpan);
        selectBtn.appendChild(badge);
        selectBtn.addEventListener('click', function () {
          selectFile(filePath);
        });

        li.appendChild(selectBtn);

        li.addEventListener('click', function (e) {
          if (e.target && e.target.closest('button')) return;
          selectFile(filePath);
        });

        fileTreeList.appendChild(li);
      });
    });

    wcChangeCounter.textContent = modifiedCount + ' modified';
    wcHeadLabel.textContent = 'HEAD: ' + rev.id;
    wcSyncLabel.textContent = rev.reverted ? 'run reverted' : '.git synced';
    reportWcDirty();
  }

  function handleHunkToggle(entry, hunk, rev, ws, isRestore) {
    recomputeFileStatusFromHunks(entry); renderFileTree(); renderDiffPane();
    if (global.OrdShellBus && global.OrdShellBus.store) global.OrdShellBus.store.dispatchWorkingCopyHunk({ action: isRestore ? 'restore' : 'revert', filePath: ws.selectedFile, hunkHeader: hunk.header, hunkId: hunk.id, revId: rev.id, sourceView: 'working-copy' });
    var verb = isRestore ? 'Restored hunk ' : 'Reverted hunk ';
    setCommandOutput(verb + hunk.header + ' in ' + ws.selectedFile + '\n' + formatStatusJson(), 0, verb + hunk.header + ' in ' + ws.selectedFile + '. ' + wcChangeCounter.textContent + '.');
  }

  function renderDiffPane() {
    const ws = getActiveWorkspace();
    const rev = getCurrentRevision();
    const entry = rev.files[ws.selectedFile];
    activeFileLabel.textContent = ws.selectedFile;
    const diffLabel = 'File diff code for ' + ws.selectedFile;
    if (window.OrdKeyboardWidgets && typeof window.OrdKeyboardWidgets.enhanceScrollRegion === 'function') {
      window.OrdKeyboardWidgets.enhanceScrollRegion(diffContainer, diffLabel);
    } else {
      diffContainer.setAttribute('tabindex', '0'); diffContainer.setAttribute('role', 'region'); diffContainer.setAttribute('aria-label', diffLabel);
    }
    if (global.OrdHunkSelection && global.OrdHunkSelection.hydrateSsrDiffPane && global.OrdHunkSelection.hydrateSsrDiffPane(diffContainer, entry, rev, ws, { announceStatus: announceStatus, onHunkToggle: handleHunkToggle })) return;

    preserveFocus(
      diffContainer,
      function () {
        diffContainer.innerHTML = '';

        if (!entry) return;

        if (!entry.hunks || entry.hunks.length === 0) {
          const header = document.createElement('div');
          header.className = 'hunk-header';
          header.innerHTML = '<span class="hunk-range">Working copy clean · ' + escapeHtml(rev.id) + '</span><span class="hunk-status-pill is-clean" data-hunk-status="clean">CLEAN</span>';
          diffContainer.appendChild(header);

          const linesWrap = document.createElement('div');
          linesWrap.className = 'diff-lines';
          linesWrap.id = document.getElementById('view-action-log') ? 'wc-diff-lines' : 'diff-lines';

          (entry.cleanLines || []).forEach(function (line) {
            const row = document.createElement('div');
            row.className = 'diff-line diff-line-ctx';
            row.innerHTML = '<span class="line-num">' + line.num + '</span><span class="line-num">' + line.num + '</span><span class="line-code">' + escapeHtml(line.text) + '</span>';
            linesWrap.appendChild(row);
          });

          diffContainer.appendChild(linesWrap);
          return;
        }

        entry.hunks.forEach(function (hunk, idx) {
          const hunkBlock = document.createElement('div');
          hunkBlock.className = 'hunk-block';
          hunkBlock.dataset.hunkId = hunk.id;

          const header = document.createElement('div');
          header.className = 'hunk-header';

          const headerLeft = document.createElement('div');
          headerLeft.className = 'hunk-header-left';

          const rangeSpan = document.createElement('span');
          rangeSpan.className = 'hunk-range';
          rangeSpan.textContent = hunk.header;

          const statusPill = document.createElement('span');
          statusPill.className = 'hunk-status-pill is-' + hunk.status;
          statusPill.dataset.hunkStatus = hunk.status;
          if (idx === 0) {
            statusPill.id = 'hunk-status-badge';
          }
          statusPill.textContent = hunk.status.toUpperCase();

          headerLeft.appendChild(rangeSpan); headerLeft.appendChild(statusPill);
          if (global.OrdHunkSelection && global.OrdHunkSelection.appendAbsorbTargetBadge) global.OrdHunkSelection.appendAbsorbTargetBadge(headerLeft, ws, hunk);

          const actions = document.createElement('div');
          actions.className = 'hunk-actions';
          if (hunk.status === 'modified' && global.OrdHunkSelection) {
            actions.appendChild(global.OrdHunkSelection.createHunkSelectControl(hunk, ws.selectedFile, rev, ws.fileOrder, announceStatus));
          }
          const revertBtn = document.createElement('button');
          revertBtn.type = 'button';
          revertBtn.className = 'btn-hunk btn-hunk-revert';
          if (idx === 0) revertBtn.id = 'btn-revert-hunk';
          revertBtn.dataset.hunkAction = 'revert';
          revertBtn.textContent = hunk.status === 'reverted' ? 'Restore Hunk' : 'Revert Hunk';
          revertBtn.addEventListener('click', function () {
            var isRestore = hunk.status === 'reverted';
            hunk.status = isRestore ? 'modified' : 'reverted';
            hunk.selected = isRestore;
            handleHunkToggle(entry, hunk, rev, ws, isRestore);
          });
          actions.appendChild(revertBtn);
          header.appendChild(headerLeft);
          header.appendChild(actions);
          hunkBlock.appendChild(header);

          const linesWrap = document.createElement('div');
          linesWrap.className = 'diff-lines' + (hunk.status === 'reverted' ? ' is-reverted' : '');
          if (idx === 0) {
            linesWrap.id = document.getElementById('view-action-log') ? 'wc-diff-lines' : 'diff-lines';
          }

          hunk.lines.forEach(function (line) {
            const row = document.createElement('div');
            row.className = 'diff-line diff-line-' + line.type;

            const oldNum = document.createElement('span');
            oldNum.className = 'line-num' + (line.type === 'del' ? ' is-del' : '');
            oldNum.textContent = line.oldLine !== null ? String(line.oldLine) : '';

            const newNum = document.createElement('span');
            newNum.className = 'line-num' + (line.type === 'add' ? ' is-add' : '');
            newNum.textContent = line.newLine !== null ? String(line.newLine) : '';

            const code = document.createElement('span');
            code.className = 'line-code';
            code.textContent = line.text;

            row.appendChild(oldNum);
            row.appendChild(newNum);
            row.appendChild(code);
            linesWrap.appendChild(row);
          });

          hunkBlock.appendChild(linesWrap);
          diffContainer.appendChild(hunkBlock);
        });
      },
      {
        resolveFallback: function (container, snapshot) {
          const hunkId = snapshot.attrs['data-hunk-id'];
          if (hunkId) {
            const escapedId = String(hunkId).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
            const block = container.querySelector('[data-hunk-id="' + escapedId + '"]');
            if (block) {
              return [
                block.querySelector('[data-hunk-action="revert"]'),
                block.querySelector('button'),
              ];
            }
          }
          return [container.querySelector('button:not([disabled])')];
        },
      }
    );
    if (global.OrdHunkSelection) {
      global.OrdHunkSelection.updatePatchBarSummary(rev, ws.fileOrder, ws);
    }
  }

  function renderDagAndScrubber() {
    const ws = getActiveWorkspace();
    const revisions = ws.revisions;
    const count = revisions.length;
    const idx = ws.selectedRevIndex;
    const rev = getCurrentRevision();

    const maxIndex = Math.max(0, count - 1);
    if (scrubber) {
      scrubber.max = String(maxIndex);
      const valueText =
        'Rev ' + (idx + 1) + ' of ' + count + ', ' + rev.id + ' ' + rev.label;
      if (window.OrdAriaState && typeof window.OrdAriaState.syncRangeValueText === 'function') {
        window.OrdAriaState.syncRangeValueText(scrubber, valueText, { value: idx });
      } else {
        scrubber.value = String(idx);
        scrubber.setAttribute('aria-valuetext', valueText);
      }
    }

    if (scrubberReadout) {
      scrubberReadout.textContent = 'Rev ' + (idx + 1) + ' / ' + count + ' (' + rev.id + ')';
    }

    if (selectedRevSummary) {
      selectedRevSummary.innerHTML =
        'Selected: <strong class="summary-highlight">' +
        escapeHtml(rev.id + ' ' + rev.label) +
        '</strong> (' +
        escapeHtml(rev.changedFilesLabel) +
        ')';
    }

    if (!dagSvg) {
      return;
    }

    const viewBoxWidth = count <= MAX_FIT_NODES ? BASE_VIEWBOX_WIDTH : count * NODE_SPACING_SCROLL;
    const step = count > 0 ? viewBoxWidth / count : BASE_VIEWBOX_WIDTH;
    const positions = revisions.map(function (_, nodeIdx) {
      return Math.round(step * (nodeIdx + 0.5));
    });
    const activeX = positions[idx] || 600;

    dagSvg.setAttribute('viewBox', '0 0 ' + viewBoxWidth + ' ' + BASE_VIEWBOX_HEIGHT);
    if (count > MAX_FIT_NODES) {
      const scaledRem = (BASE_MIN_WIDTH_REM * (viewBoxWidth / BASE_VIEWBOX_WIDTH)).toFixed(3) + 'rem';
      dagSvg.style.minWidth = scaledRem;
      dagSvg.style.width = scaledRem;
    } else {
      dagSvg.style.minWidth = '';
      dagSvg.style.width = '';
    }

    const focusedNode =
      document.activeElement && dagSvg.contains(document.activeElement)
        ? document.activeElement.closest('.dag-node')
        : null;
    const focusedNodeId = focusedNode ? focusedNode.getAttribute('data-id') : null;

    dagSvg.innerHTML = '';

    // 1. Connector edges
    for (let i = 0; i < count - 1; i += 1) {
      dagSvg.appendChild(createSvgElement('line', { stroke: 'var(--graph-edge, #64748B)', 'stroke-width': 2, x1: positions[i], x2: positions[i + 1], y1: 45, y2: 45 }));
    }
    if (global.OrdHunkSelection && global.OrdHunkSelection.appendGraphPreviewEdge) global.OrdHunkSelection.appendGraphPreviewEdge(dagSvg, createSvgElement, ws, rev, idx, positions);

    // 2. Selected revision cobalt ring
    dagSvg.appendChild(
      createSvgElement('circle', {
        id: 'active-ring',
        cx: activeX,
        cy: 45,
        r: 15,
        fill: 'none',
        stroke: '#2151DA',
        'stroke-width': 2,
      })
    );

    // 3. Revision nodes
    const hitWidth = Math.min(180, Math.max(80, Math.floor(step - 20)));
    let selectedNodeEl = null;
    let nodeToRefocus = null;

    revisions.forEach(function (nodeRev, nodeIdx) {
      const nodeX = positions[nodeIdx];
      const isSelected = nodeIdx === idx;
      const bisectState = controls ? controls.getBisectNodeState(ws, nodeRev.id) : null;
      const ariaLabel = nodeRev.id + ' ' + nodeRev.label + (nodeRev.reverted ? ' (reverted)' : '') + (bisectState ? ' ' + bisectState : '');

      const g = createSvgElement('g', {
        class: 'dag-node' + (isSelected ? ' is-selected' : '') + (nodeRev.reverted ? ' is-reverted' : '') + (bisectState ? ' is-bisect-' + bisectState : ''),
        'data-id': nodeRev.id,
        'data-label': nodeRev.label,
        'data-rev': nodeIdx,
        role: 'button',
        tabindex: '0',
        'aria-label': ariaLabel,
        'aria-pressed': isSelected ? 'true' : 'false',
      });
      if (bisectState) g.setAttribute('data-bisect-state', bisectState);

      g.appendChild(
        createSvgElement('rect', {
          x: Math.round(nodeX - hitWidth / 2),
          y: 22,
          width: hitWidth,
          height: 62,
          fill: 'transparent',
          'pointer-events': 'all',
        })
      );

      let dotFill = 'var(--panel, #FFFFFF)';
      let dotStroke = 'var(--graph-edge, #64748B)';
      const bisectDot = controls ? controls.resolveBisectDotStyle(bisectState) : null;
      if (isSelected) {
        dotFill = 'var(--cobalt, #2151DA)';
        dotStroke = 'var(--panel, #FFFFFF)';
      } else if (nodeRev.reverted) {
        dotFill = 'var(--reverted-dot-bg, #FEF2F2)';
        dotStroke = 'var(--reverted-dot-stroke, #DC2626)';
      } else if (bisectDot) {
        dotFill = bisectDot.fill;
        dotStroke = bisectDot.stroke;
      }

      const dotAttrs = {
        class: 'dag-dot',
        cx: nodeX,
        cy: 45,
        r: 10,
        fill: dotFill,
        stroke: dotStroke,
        'stroke-width': 2,
      };
      if (nodeRev.reverted || (bisectDot && bisectDot.dashed)) dotAttrs['stroke-dasharray'] = '3 2';
      g.appendChild(createSvgElement('circle', dotAttrs));

      if (nodeRev.reverted) {
        const markStroke = isSelected
          ? 'var(--panel, #FFFFFF)'
          : 'var(--reverted-dot-mark, #991B1B)';
        g.appendChild(
          createSvgElement('line', {
            class: 'dag-reverted-mark',
            x1: nodeX - 4,
            y1: 41,
            x2: nodeX + 4,
            y2: 49,
            stroke: markStroke,
            'stroke-width': 2,
            'pointer-events': 'none',
            'aria-hidden': 'true',
          })
        );
        g.appendChild(
          createSvgElement('line', {
            class: 'dag-reverted-mark',
            x1: nodeX + 4,
            y1: 41,
            x2: nodeX - 4,
            y2: 49,
            stroke: markStroke,
            'stroke-width': 2,
            'pointer-events': 'none',
            'aria-hidden': 'true',
          })
        );
      }

      const labelEl = createSvgElement('text', {
        class: 'dag-label',
        x: nodeX,
        y: 75,
        'text-anchor': 'middle',
        fill: isSelected
          ? 'var(--cobalt, #2151DA)'
          : nodeRev.reverted
            ? 'var(--reverted-label, #B91C1C)'
            : 'var(--ink, #0F172A)',
        'font-weight': isSelected ? '600' : '400',
        'aria-hidden': 'true',
      });
      labelEl.textContent = nodeRev.id + ' ' + nodeRev.label + (nodeRev.reverted ? ' (reverted)' : '');
      g.appendChild(labelEl);
      if (controls) { if (bisectState) g.appendChild(document.createTextNode(' ')); controls.appendBisectNodeBadge(g, nodeX, bisectState, createSvgElement); }

      g.addEventListener('click', function () {
        selectRevision(nodeIdx);
      });
      g.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          selectRevision(nodeIdx);
        }
      });

      dagSvg.appendChild(g);

      if (isSelected) {
        selectedNodeEl = g;
      }
      if (focusedNodeId && nodeRev.id === focusedNodeId) {
        nodeToRefocus = g;
      }
    });

    // 4. Expanded tooltip clamped inside viewBoxWidth
    const tooltipWidth = 220;
    const clampedX = Math.max(10, Math.min(viewBoxWidth - tooltipWidth - 10, activeX - tooltipWidth / 2));
    const tooltipGroup = createSvgElement('g', {
      id: 'dag-tooltip',
      transform: 'translate(' + clampedX + ', 86)',
    });
    tooltipGroup.appendChild(
      createSvgElement('rect', {
        x: 0,
        y: 0,
        width: tooltipWidth,
        height: 32,
        fill: '#FFFFFF',
        stroke: '#2151DA',
        'stroke-width': 1,
      })
    );
    const tooltipTextEl = createSvgElement('text', {
      id: 'dag-tooltip-text',
      class: 'dag-tooltip-text',
      x: tooltipWidth / 2,
      y: 20,
      fill: '#0F172A',
      'text-anchor': 'middle',
    });
    const statusWord = rev.reverted ? 'reverted' : rev.tooltipStatus;
    const isBisectMidpoint = ws.bisect && ws.bisect.active && ws.bisect.midpointId === rev.id;
    const defaultTooltip = isBisectMidpoint ? 'Bisect midpoint · testing ' + rev.id : rev.changedFilesLabel + ' · ' + statusWord;
    tooltipTextEl.textContent = global.OrdHunkSelection && global.OrdHunkSelection.formatGraphTooltip ? global.OrdHunkSelection.formatGraphTooltip(ws, rev, defaultTooltip) : defaultTooltip;
    tooltipGroup.appendChild(tooltipTextEl);
    dagSvg.appendChild(tooltipGroup);

    if (nodeToRefocus && typeof nodeToRefocus.focus === 'function') {
      try {
        nodeToRefocus.focus({ preventScroll: true });
      } catch (_err) {
        nodeToRefocus.focus();
      }
    }

    if (dagContainer && dagContainer.scrollWidth > dagContainer.clientWidth) {
      let targetScrollLeft = (activeX / viewBoxWidth) * dagContainer.scrollWidth - dagContainer.clientWidth / 2;
      if (selectedNodeEl && typeof selectedNodeEl.getBoundingClientRect === 'function') {
        const containerRect = dagContainer.getBoundingClientRect();
        const nodeRect = selectedNodeEl.getBoundingClientRect();
        if (nodeRect.width > 0) {
          const nodeCenterInContainer =
            nodeRect.left - containerRect.left + dagContainer.scrollLeft + nodeRect.width / 2;
          targetScrollLeft = nodeCenterInContainer - dagContainer.clientWidth / 2;
        }
      }
      dagContainer.scrollLeft = Math.max(
        0,
        Math.min(dagContainer.scrollWidth - dagContainer.clientWidth, targetScrollLeft)
      );
    } else if (dagContainer) {
      dagContainer.scrollLeft = 0;
    }
  }

  function selectFile(filePath) {
    const ws = getActiveWorkspace();
    ws.selectedFile = filePath;
    renderFileTree();
    renderDiffPane();
    const rev = getCurrentRevision();
    const entry = rev.files[filePath];
    const hunkCount = entry && Array.isArray(entry.hunks) ? entry.hunks.length : 0;
    announceStatus(
      'Selected ' +
        filePath +
        ' (' +
        hunkCount +
        (hunkCount === 1 ? ' diff hunk).' : ' diff hunks).')
    );
  }

  function notifyChange(source) {
    reportWcDirty();
    if (typeof CustomEvent !== 'function') return;
    const ws = getActiveWorkspace(); const rev = getCurrentRevision();
    document.dispatchEvent(new CustomEvent('ord:working-copy-change', {
      detail: { repoId: state.repoId, revId: rev.id.replace(/^#/, ''), revIndex: ws.selectedRevIndex, workspaceName: ws.activeWorkspaceName || 'default', source: source || 'working-copy' },
    }));
  }

  function selectRevision(index, options) {
    const opts = options || {};
    const ws = getActiveWorkspace();
    if (index < 0 || index >= ws.revisions.length) return;
    ws.selectedRevIndex = index;
    ws.absorbTargets = {};
    ws.rebasePreview = null;
    ws.rangeDiffPreview = null;
    const rev = getCurrentRevision();
    ws.selectedFile = rev.defaultFile || ws.fileOrder[0] || '';
    renderDagAndScrubber();
    renderFileTree();
    renderDiffPane();
    setActiveVerbButton('ord status');
    if (paletteInput) {
      paletteInput.value = '$ ord status --json';
    }
    setCommandOutput(
      formatStatusJson(),
      0,
      opts.silent
        ? false
        : 'Selected ' + rev.id + ' ' + rev.label + ' (' + rev.changedFilesLabel + '). ' + wcChangeCounter.textContent + '.'
    );
    if (!opts.silent) {
      notifyChange('revision');
    }
  }

  function selectRevisionById(revId, options) {
    const ws = getActiveWorkspace();
    const normalized = String(revId || '').replace(/^#/, '');
    const idx = ws.revisions.findIndex(function (r) {
      return r.id.replace(/^#/, '') === normalized;
    });
    if (idx !== -1 && idx !== ws.selectedRevIndex) {
      selectRevision(idx, options);
    }
  }

  function isWorkingCopyVisible() {
    const panel = document.getElementById('view-working-copy');
    return !panel || panel.classList.contains('is-active');
  }
  function emitCommandEvent(cmd, output, exitCode) {
    if (typeof CustomEvent === 'function') document.dispatchEvent(new CustomEvent('ord:working-copy-command', { detail: { cmd: cmd, output: output, exitCode: exitCode, repoId: state.repoId } }));
  }

  function setRepo(repoId, options) {
    const opts = options || {}, match = fixtures.repositories.find(function (r) { return r.id === repoId; });
    if (!match) return;
    if (fixtures.ensureRepoWorkspace && fixtures.ensureRepoWorkspace(match.id, function () { workspaceStore[match.id] = buildSingleRepoStore(match); setRepo(match.id, options); })) return;
    if (!workspaceStore[match.id]) workspaceStore[match.id] = buildSingleRepoStore(match);
    state.repoId = match.id;
    if (repoSelector && repoSelector.value !== match.id) repoSelector.value = match.id;
    renderDagAndScrubber(); renderFileTree(); renderDiffPane();
    if (controls) controls.renderAll();
    const activeWs = getActiveWorkspace();
    if (activeWs && !activeWs.workspaceBaselines[activeWs.activeWorkspaceName || 'default']) captureWcBaseline();
    reportWcDirty();
    syncProofVerifyVerbButton(); setActiveVerbButton('ord status');
    if (paletteInput) paletteInput.value = '$ ord status --json';
    const shouldAnnounce = !opts.silent && isWorkingCopyVisible();
    setCommandOutput(formatStatusJson(), 0, shouldAnnounce ? 'Switched repository to ' + match.repo + ' on ' + match.branch + '. ' + wcChangeCounter.textContent + '.' : false);
    if (!opts.silent) notifyChange('repo');
  }

  function emitWorkspaceChanged(prevWsName) { if (controls && controls.emitWorkspaceChanged) controls.emitWorkspaceChanged(state.repoId, getActiveWorkspace(), getCurrentRevision(), prevWsName); }
  function switchWorkspace(targetName, options) {
    if (!controls || !controls.switchRepoWorkspace) return;
    const res = controls.switchRepoWorkspace(getActiveWorkspace(), targetName, function () { return buildSingleRepoStore(getActiveRepo()); });
    if (!res) return;
    renderDagAndScrubber(); renderFileTree(); renderDiffPane(); controls.renderAll();
    if (res.isFirstVisit) captureWcBaseline();
    if (options && options.runRootCmd) executeCommand('ord workspace root ' + res.targetEntry.name);
    reportWcDirty(); emitWorkspaceChanged(res.prevName);
  }
  function resetRepo(repoId) {
    const match = fixtures.repositories.find(function (r) { return r.id === (repoId || state.repoId); });
    if (!match) return;
    workspaceStore[match.id] = buildSingleRepoStore(match);
    if (state.repoId === match.id) {
      state.activeVerb = 'ord status'; if (paletteInput) paletteInput.value = '$ ord status --json';
      renderDagAndScrubber(); renderFileTree(); renderDiffPane(); if (controls) controls.renderAll();
      captureWcBaseline(); syncProofVerifyVerbButton(); setActiveVerbButton('ord status'); setCommandOutput(formatStatusJson(), 0, false);
    }
    reportWcDirty();
  }
  function resetWorkingCopy() {
    workspaceStore = buildWorkspaceStore(); state.repoId = fixtures.defaultRepoId; state.activeVerb = 'ord status';
    if (repoSelector) repoSelector.value = state.repoId;
    if (paletteInput) paletteInput.value = '$ ord status --json';
    renderDagAndScrubber(); renderFileTree(); renderDiffPane(); if (controls) controls.renderAll();
    captureWcBaseline(); syncProofVerifyVerbButton(); setActiveVerbButton('ord status'); setCommandOutput(formatStatusJson(), 0, false); reportWcDirty();
  }

  function executeWorkingCopyUndo(parsed, undoParsed) {
    return global.OrdCommandRouter.executeWorkingCopyUndo({
      setActiveVerbButton: setActiveVerbButton,
      getActiveWorkspace: getActiveWorkspace,
      renderAll: function () { renderDagAndScrubber(); renderFileTree(); renderDiffPane(); },
      notifyChange: notifyChange,
      tryUndoPatch: function (cleaned, ws) {
        if (!global.OrdHunkSelection || !global.OrdHunkSelection.tryUndoPatch) return null;
        capturedCommandResult = null;
        const ok = global.OrdHunkSelection.tryUndoPatch(cleaned, { ws: ws, renderDagAndScrubber: renderDagAndScrubber, renderFileTree: renderFileTree, renderDiffPane: renderDiffPane, setCommandOutput: captureSetCommandOutput, notifyChange: notifyChange });
        if (!ok || !capturedCommandResult) return null;
        const res = capturedCommandResult; capturedCommandResult = null; reportWcDirty(); return res;
      },
    }, parsed, undoParsed);
  }

  let capturedCommandResult = null;
  function captureSetCommandOutput(text, exitCode, announcement) {
    capturedCommandResult = {
      output: text,
      exitCode: exitCode,
      announcement: announcement !== undefined ? announcement : text,
      isError: exitCode !== 0,
    };
  }

  function executeWorkingCopyAdapter(parsed) {
    const cleaned = parsed.normalizedCmd || parsed.cleaned || '';
    const ws = getActiveWorkspace();
    const rev = getCurrentRevision();

    if (parsed.verb === 'status') {
      setActiveVerbButton('ord status');
      const statusPayload = getStatusPayload();
      return {
        output: formatStatusJson(),
        exitCode: 0,
        announcement:
          'ord status exited 0. ' +
          statusPayload.head +
          ', ' +
          statusPayload.changes.length +
          ' modified, ' +
          statusPayload.conflicts.length +
          ' conflicts.',
        isError: false,
      };
    }

    if (parsed.verb === 'diff') {
      setActiveVerbButton('ord diff');
      const diffEntry = rev.files[ws.selectedFile];
      const hunkCount = diffEntry && diffEntry.hunks ? diffEntry.hunks.length : 0;
      const diffSummary =
        hunkCount === 0
          ? 'ord diff exited 0. No diff hunks for ' + ws.selectedFile + ' at ' + rev.id + '.'
          : 'ord diff exited 0. Showing ' +
            hunkCount +
            ' hunk' +
            (hunkCount === 1 ? '' : 's') +
            ' for ' +
            ws.selectedFile +
            ' at ' +
            rev.id +
            '.';
      return { output: renderLiveDiffText(), exitCode: 0, announcement: diffSummary, isError: false };
    }

    if (global.OrdHunkSelection && global.OrdHunkSelection.tryRunHistoryCommand) {
      capturedCommandResult = null;
      const handledHistory = global.OrdHunkSelection.tryRunHistoryCommand(cleaned, {
        ws: ws,
        rev: rev,
        renderDiffPane: renderDiffPane,
        renderDagAndScrubber: renderDagAndScrubber,
        setCommandOutput: captureSetCommandOutput,
      });
      if (handledHistory && capturedCommandResult) {
        const res = capturedCommandResult;
        capturedCommandResult = null;
        reportWcDirty();
        return res;
      }
    }

    if (global.OrdHunkSelection && global.OrdHunkSelection.tryRunPatchCommand) {
      capturedCommandResult = null;
      const handledPatch = global.OrdHunkSelection.tryRunPatchCommand(cleaned, {
        ws: ws,
        rev: rev,
        fileOrder: ws.fileOrder,
        recomputeFileStatusFromHunks: recomputeFileStatusFromHunks,
        computeSnapshotDigest: computeSnapshotDigest,
        renderDagAndScrubber: renderDagAndScrubber,
        renderFileTree: renderFileTree,
        renderDiffPane: renderDiffPane,
        setCommandOutput: captureSetCommandOutput,
        notifyChange: notifyChange,
      });
      if (handledPatch && capturedCommandResult) {
        const res = capturedCommandResult;
        capturedCommandResult = null;
        reportWcDirty();
        return res;
      }
    }

    if (parsed.verb === 'save') {
      setActiveVerbButton('ord save');
      const payload = getStatusPayload();
      const allowEmpty = cleaned.indexOf('--allow-empty') !== -1;
      if (payload.changes.length === 0 && !allowEmpty) {
        const cleanMsg = 'Working copy clean at ' + rev.id + '. Pass --allow-empty to record an empty snapshot.';
        return { output: cleanMsg, exitCode: 1, announcement: cleanMsg, isError: true };
      }
      const changedPaths = payload.changes.map(function (item) {
        return item.path;
      });
      const snapshotNum = ws.nextSnapshotNumber;
      ws.nextSnapshotNumber += 1;
      const nextId = '#' + snapshotNum;
      const changedFilesLabel =
        changedPaths.length + ' changed file' + (changedPaths.length === 1 ? '' : 's');
      const defaultFile =
        changedPaths.indexOf(ws.selectedFile) !== -1
          ? ws.selectedFile
          : changedPaths[0] || ws.selectedFile;

      const clonedFiles = cloneState(rev.files);
      ws.fileOrder.forEach(function (filePath) {
        if (clonedFiles[filePath]) {
          recomputeFileStatusFromHunks(clonedFiles[filePath]);
        }
      });

      const newRev = {
        index: ws.revisions.length,
        id: nextId,
        changeId: 'ord-change-' + snapshotNum,
        label: 'Local Snapshot',
        actor: 'human:local',
        parents: [rev.id],
        changedFilesLabel: changedFilesLabel,
        tooltipStatus: 'verified',
        proofDigest: computeSnapshotDigest(snapshotNum, changedPaths),
        reverted: false,
        defaultFile: defaultFile,
        files: clonedFiles,
      };

      ws.revisions.push(newRev);
      ws.selectedRevIndex = ws.revisions.length - 1;
      ws.selectedFile = newRev.defaultFile;

      renderDagAndScrubber();
      renderFileTree();
      renderDiffPane();
      reportWcDirty();

      const saveMsg =
        'Saved local snapshot ' +
        nextId +
        ' (' +
        changedPaths.length +
        ' modified file' +
        (changedPaths.length === 1 ? '' : 's') +
        (changedPaths.length > 0 ? ': ' + changedPaths.join(', ') : '') +
        '; auto-snapshot signed locally, .git synced).';
      return { output: saveMsg, exitCode: 0, announcement: 'ord save exited 0. ' + saveMsg, isError: false };
    }

    if (parsed.verb === 'log') {
      setActiveVerbButton('ord log');
      return { output: renderAsciiLogGraph(), exitCode: 0, announcement: 'ord log exited 0. Showing ' + ws.revisions.length + ' revisions; HEAD at ' + rev.id + ' ' + rev.label + '.', isError: false };
    }

    if (parsed.verb === 'proof') {
      setActiveVerbButton(getProofVerifyCommand());
      const proofBuilders = window.OrdCliBuilders;
      const pre = proofBuilders ? proofBuilders.validateProofVerifyInvocation(cleaned, { warranted: Boolean(rev.warranted) }) : null;
      if (pre && !pre.ok) { const refMsg = 'REFUSED (exit 1): ' + pre.code + ' (' + pre.field + ') — ' + pre.hint; return { output: refMsg, exitCode: 1, announcement: refMsg, isError: true }; }
      const proofMsg = 'Proof OK (offline): ML-DSA-87 + ECDSA P-384 composite signature + SHA-384 tree digest ' + rev.proofDigest + ' verified for ' + rev.id + ' (' + rev.changeId + ', early-preview draft format).';
      return { output: proofMsg, exitCode: 0, announcement: 'ord proof verify ' + getActiveProofBundlePath() + ' exited 0. ' + proofMsg, isError: false };
    }
    if (controls && typeof controls.executeControlCommand === 'function') {
      capturedCommandResult = null;
      const prevSetOutput = state.lastOutput, prevExit = state.lastExitCode;
      if (controls.executeControlCommand(cleaned)) {
        reportWcDirty();
        const res = capturedCommandResult || {
          output: state.lastOutput !== prevSetOutput ? state.lastOutput : '',
          exitCode: state.lastExitCode !== prevExit ? state.lastExitCode : state.lastExitCode,
          announcement: false, isError: state.lastExitCode !== 0,
        };
        capturedCommandResult = null;
        return res;
      }
    }
    if (global.OrdWorkbenchLoader && (!global.OrdWorkbenchControlCmds || !global.OrdRepoDoctor)) {
      if (global.OrdWorkbenchCoreHelpers) global.OrdWorkbenchCoreHelpers.loadChunkWithRecovery('workbench-controls-cmds', { styles: ['pr-workbench'], label: 'command module', onLoaded: function () { executeCommand(cleaned); }, onError: function () { setCommandOutput('Failed to load command module (workbench-controls-cmds). Check your connection and retry.', 1, false); }, onRetry: function () { executeCommand(cleaned); }, announceAlert: announceAlert });
      return { output: 'Loading command module...', exitCode: 0, announcement: false, isError: false, skipCliLog: true };
    }
    return null;
  }

  function syncWorkingCopyOutput(output, exitCode, normalizedCmd) {
    if (paletteInput && normalizedCmd) paletteInput.value = '$ ' + normalizedCmd;
    setCommandOutput(output, exitCode, false); reportWcDirty();
  }
  function executeCommand(rawCmd) {
    if (global.OrdCommandRouter && typeof global.OrdCommandRouter.dispatch === 'function') {
      return global.OrdCommandRouter.dispatch(rawCmd, { surface: 'toolbar', activeView: 'working-copy' });
    }
    if (global.OrdWorkbenchLoader) {
      var onCmdLoaded = function () {
        if (global.OrdCommandRouter && typeof global.OrdCommandRouter.dispatch === 'function') {
          global.OrdCommandRouter.dispatch(rawCmd, { surface: 'toolbar', activeView: 'working-copy' });
        }
      };
      if (global.OrdWorkbenchCoreHelpers && typeof global.OrdWorkbenchCoreHelpers.loadChunkWithRecovery === 'function') {
        global.OrdWorkbenchCoreHelpers.loadChunkWithRecovery('command-router', {
          errorKey: 'command-router',
          container: global.OrdWorkbenchCoreHelpers.getCliChunkErrorContainer,
          label: 'CLI command router',
          onLoaded: onCmdLoaded,
          onRetry: function () { executeCommand(rawCmd); },
          announceAlert: announceAlert
        });
      } else {
        global.OrdWorkbenchLoader.loadChunk('command-router').then(onCmdLoaded);
      }
      return null;
    }
    const cleaned = String(rawCmd || '').replace(/^\$\s*/, '').trim();
    if (!cleaned) { setCommandOutput('Usage: ord <status|diff|save|undo --run 8f2a|log|proof verify ' + getActiveProofBundlePath() + ' --trust-anchors .ord/signers|help>', 1); return null; }
    emitCommandEvent('$ ' + cleaned, state.lastOutput, state.lastExitCode);
    return null;
  }

  // Event bindings
  if (global.OrdHunkSelection && global.OrdHunkSelection.bindLazyDoctorToggle) global.OrdHunkSelection.bindLazyDoctorToggle();
  if (repoSelector) {
    repoSelector.addEventListener('change', function () { setRepo(repoSelector.value); });
  }
  if (paletteForm) {
    paletteForm.addEventListener('submit', function (e) {
      e.preventDefault();
      if (typeof global.OrdShellCommandDispatcher === 'function') {
        global.OrdShellCommandDispatcher(paletteInput.value);
      } else executeCommand(paletteInput.value);
    });
  }
  verbButtons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      executeCommand(btn.dataset.ordCmd || '');
    });
  });
  document.querySelectorAll('.btn-patch-cmd').forEach(function (btn) {
    btn.addEventListener('click', function () { executeCommand(btn.dataset.patchCmd || ''); });
  });
  if (global.OrdHunkSelection && global.OrdHunkSelection.bindGraphActionButtons) {
    global.OrdHunkSelection.bindGraphActionButtons(getActiveWorkspace, getCurrentRevision, executeCommand);
  }
  if (scrubber) {
    scrubber.addEventListener('input', function (e) {
      selectRevision(parseInt(e.target.value, 10));
    });
    scrubber.addEventListener('change', function (e) {
      selectRevision(parseInt(e.target.value, 10));
    });
  }
  controls = global.OrdWorkbenchControls ? global.OrdWorkbenchControls.create({ getActiveWorkspace: getActiveWorkspace, getCurrentRevision: getCurrentRevision, renderFileTree: renderFileTree, renderDagAndScrubber: renderDagAndScrubber, renderLiveDiffText: renderLiveDiffText, selectRevisionIndex: selectRevision, setCommandOutput: setCommandOutput, executeCommand: executeCommand, switchWorkspace: switchWorkspace, onWorkspaceChanged: function (nextName, prevName) { reportWcDirty(); emitWorkspaceChanged(prevName || nextName); } }) : null;
  workspaceStore = buildWorkspaceStore();
  renderDagAndScrubber(); renderFileTree(); renderDiffPane();
  if (controls) controls.renderAll();
  captureWcBaseline(); syncProofVerifyVerbButton(); setActiveVerbButton('ord status'); setCommandOutput(formatStatusJson(), 0, false);
  var buildWcCommandAdapter = function (router) {
    const wcMeta = (global.OrdCommandRouterHelp && global.OrdCommandRouterHelp.WORKING_COPY_META) || (router && router.getWorkingCopyMeta && router.getWorkingCopyMeta()) || {};
    return Object.assign({}, wcMeta, {
      execute: executeWorkingCopyAdapter, executeUndo: executeWorkingCopyUndo, syncOutput: syncWorkingCopyOutput
    });
  };
  if (global.OrdCommandRouter && typeof global.OrdCommandRouter.registerAdapter === 'function') {
    global.OrdCommandRouter.registerAdapter('working-copy', buildWcCommandAdapter(global.OrdCommandRouter));
  } else if (global.OrdWorkbenchCoreHelpers && typeof global.OrdWorkbenchCoreHelpers.registerCommandAdapter === 'function') {
    global.OrdWorkbenchCoreHelpers.registerCommandAdapter('working-copy', buildWcCommandAdapter);
  }
  global.OrdWorkingCopy = {
    getState: function () { const ws = getActiveWorkspace(); const rev = getCurrentRevision(); return { repoId: state.repoId, revId: rev.id.replace(/^#/, ''), revIndex: ws.selectedRevIndex, workspaceName: ws.activeWorkspaceName || 'default' }; },
    getActiveWorkspaceName: function (repoId) { const ws = workspaceStore[repoId || state.repoId]; return (ws && ws.activeWorkspaceName) || 'default'; },
    setRepo: setRepo, switchWorkspace: switchWorkspace, selectFile: selectFile, selectRevisionById: selectRevisionById, selectRevisionIndex: selectRevision, executeCommand: executeCommand, resetRepo: resetRepo, reset: resetWorkingCopy,
  };
})(window);
