/* Synchronized direct-manipulation state controller for the 1280px Ordinality Home Workbench.
 * Couples auto-snapshot Working Copy file inspection, per-hunk Revert/Restore diff controls,
 * interactive `ord` CLI execution, clickable DAG nodes, and the timeline scrubber.
 */
(function (global) {
  'use strict';

  const fixtures = global.HOME_WORKBENCH_FIXTURES;
  if (!fixtures) {
    return;
  }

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

  const state = {
    repoId: fixtures.defaultRepoId,
    revisions: cloneState(fixtures.revisions),
    selectedRevIndex: fixtures.defaultRevisionIndex,
    selectedFile: fixtures.revisions[fixtures.defaultRevisionIndex].defaultFile,
    activeVerb: 'ord status',
    savedSnapshots: 0,
    lastExitCode: 0,
    lastOutput: '',
  };

  const DAG_POSITIONS = [150, 450, 750, 1050];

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
  const dagNodes = Array.from(document.querySelectorAll('.dag-node'));
  const activeRing = document.getElementById('active-ring');
  const dagTooltip = document.getElementById('dag-tooltip');
  const dagTooltipText = document.getElementById('dag-tooltip-text');
  const scrubber = document.getElementById('timeline-scrubber');
  const scrubberReadout = document.getElementById('scrubber-readout');

  function getActiveRepo() {
    return (
      fixtures.repositories.find(function (r) {
        return r.id === state.repoId;
      }) || fixtures.repositories[0]
    );
  }

  function getCurrentRevision() {
    return state.revisions[state.selectedRevIndex];
  }

  function getStatusPayload() {
    const repo = getActiveRepo();
    const rev = getCurrentRevision();
    const changes = [];
    const conflicts = [];
    const clean = [];

    fixtures.fileOrder.forEach(function (filePath) {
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
    const p = getStatusPayload();
    return JSON.stringify(
      {
        working_copy: p.working_copy,
        head: p.head,
        branch: p.branch,
        changes: p.changes,
        conflicts: p.conflicts,
      },
      null,
      0
    ).replace(/,"/g, ', "').replace(/":/g, '": ').replace(/^\{/, '{ ').replace(/\}$/, ' }');
  }

  function renderAsciiLogGraph() {
    // Mirrors crates/pqvcs-cli/src/commands/log_graph.rs (topological newest-first, @ for working copy, o for others)
    const lines = [];
    for (let i = state.revisions.length - 1; i >= 0; i -= 1) {
      const r = state.revisions[i];
      const symbol = i === state.selectedRevIndex ? '@' : 'o';
      const statusTag = r.reverted ? ' [reverted]' : i === state.selectedRevIndex ? ' (HEAD)' : '';
      lines.push(symbol + ' ' + r.id + ' ' + r.label + ' [' + r.actor + ']' + statusTag);
    }
    return lines.join('\n');
  }

  function renderLiveDiffText() {
    const rev = getCurrentRevision();
    const entry = rev.files[state.selectedFile];
    if (!entry || entry.hunks.length === 0) {
      return 'No diff hunks for ' + state.selectedFile + ' at ' + rev.id + ' (working copy clean).';
    }
    const parts = ['diff --ord a/' + state.selectedFile + ' b/' + state.selectedFile];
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
    if (global.OrdLiveAnnouncer && typeof global.OrdLiveAnnouncer.announceStatus === 'function') {
      global.OrdLiveAnnouncer.announceStatus(message);
    }
  }

  function announceAlert(message) {
    if (global.OrdLiveAnnouncer && typeof global.OrdLiveAnnouncer.announceAlert === 'function') {
      global.OrdLiveAnnouncer.announceAlert(message);
    }
  }

  function setCommandOutput(text, exitCode, announcement) {
    state.lastOutput = text;
    state.lastExitCode = exitCode;
    commandOutputPre.textContent = text;
    cmdStatusCode.textContent = 'exit ' + exitCode;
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

  function setActiveVerbButton(verb) {
    state.activeVerb = verb;
    verbButtons.forEach(function (btn) {
      const isMatch = btn.dataset.ordCmd === verb;
      btn.classList.toggle('is-active', isMatch);
      btn.setAttribute('aria-pressed', isMatch ? 'true' : 'false');
    });
  }

  function recomputeFileStatusFromHunks(fileEntry) {
    if (!fileEntry.hunks || fileEntry.hunks.length === 0) {
      fileEntry.status = 'CLEAN';
      return;
    }
    const allReverted = fileEntry.hunks.every(function (h) {
      return h.status === 'reverted';
    });
    if (allReverted) {
      fileEntry.status = 'REVERTED';
    } else {
      fileEntry.status = 'M';
    }
  }

  function preserveFocus(container, renderFn, options) {
    if (global.OrdFocusManager && typeof global.OrdFocusManager.preserveFocus === 'function') {
      return global.OrdFocusManager.preserveFocus(container, renderFn, options);
    }
    renderFn();
    return null;
  }

  function renderFileTree() {
    const rev = getCurrentRevision();
    let modifiedCount = 0;

    preserveFocus(fileTreeList, function () {
      fileTreeList.innerHTML = '';

      fixtures.fileOrder.forEach(function (filePath) {
        const entry = rev.files[filePath];
        if (!entry) return;
        if (entry.status === 'M') {
          modifiedCount += 1;
        }

        const isSelected = filePath === state.selectedFile;
        const li = document.createElement('li');
        li.className = 'file-row' + (isSelected ? ' is-selected' : '');
        li.dataset.file = filePath;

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
  }

  function renderDiffPane() {
    const rev = getCurrentRevision();
    const entry = rev.files[state.selectedFile];
    activeFileLabel.textContent = state.selectedFile;
    const diffLabel = 'File diff code for ' + state.selectedFile;
    if (window.OrdKeyboardWidgets && typeof window.OrdKeyboardWidgets.enhanceScrollRegion === 'function') {
      window.OrdKeyboardWidgets.enhanceScrollRegion(diffContainer, diffLabel);
    } else {
      diffContainer.setAttribute('tabindex', '0');
      diffContainer.setAttribute('role', 'region');
      diffContainer.setAttribute('aria-label', diffLabel);
    }

    preserveFocus(
      diffContainer,
      function () {
        diffContainer.innerHTML = '';

        if (!entry) {
          return;
        }

        if (!entry.hunks || entry.hunks.length === 0) {
          const header = document.createElement('div');
          header.className = 'hunk-header';
          header.innerHTML =
            '<span class="hunk-range">Working copy clean · ' +
            escapeHtml(rev.id) +
            '</span>' +
            '<span class="hunk-status-pill is-clean" data-hunk-status="clean">CLEAN</span>';
          diffContainer.appendChild(header);

          const linesWrap = document.createElement('div');
          linesWrap.className = 'diff-lines';
          linesWrap.id = 'diff-lines';

          (entry.cleanLines || []).forEach(function (line) {
            const row = document.createElement('div');
            row.className = 'diff-line diff-line-ctx';
            row.innerHTML =
              '<span class="line-num">' +
              line.num +
              '</span><span class="line-num">' +
              line.num +
              '</span><span class="line-code">' +
              escapeHtml(line.text) +
              '</span>';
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

          headerLeft.appendChild(rangeSpan);
          headerLeft.appendChild(statusPill);

          const actions = document.createElement('div');
          actions.className = 'hunk-actions';

          const revertBtn = document.createElement('button');
          revertBtn.type = 'button';
          revertBtn.className = 'btn-hunk btn-hunk-revert';
          if (idx === 0) {
            revertBtn.id = 'btn-revert-hunk';
          }
          revertBtn.dataset.hunkAction = 'revert';
          revertBtn.textContent = hunk.status === 'reverted' ? 'Restore Hunk' : 'Revert Hunk';

          revertBtn.addEventListener('click', function () {
            if (hunk.status === 'reverted') {
              hunk.status = 'modified';
              recomputeFileStatusFromHunks(entry);
              renderFileTree();
              renderDiffPane();
              setCommandOutput(
                'Restored hunk ' + hunk.header + ' in ' + state.selectedFile + '\n' + formatStatusJson(),
                0,
                'Restored hunk ' + hunk.header + ' in ' + state.selectedFile + '. ' + wcChangeCounter.textContent + '.'
              );
            } else {
              hunk.status = 'reverted';
              recomputeFileStatusFromHunks(entry);
              renderFileTree();
              renderDiffPane();
              setCommandOutput(
                'Reverted hunk ' + hunk.header + ' in ' + state.selectedFile + '\n' + formatStatusJson(),
                0,
                'Reverted hunk ' + hunk.header + ' in ' + state.selectedFile + '. ' + wcChangeCounter.textContent + '.'
              );
            }
          });

          actions.appendChild(revertBtn);

          header.appendChild(headerLeft);
          header.appendChild(actions);
          hunkBlock.appendChild(header);

          const linesWrap = document.createElement('div');
          linesWrap.className = 'diff-lines' + (hunk.status === 'reverted' ? ' is-reverted' : '');
          if (idx === 0) {
            linesWrap.id = 'diff-lines';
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
  }

  function renderDagAndScrubber() {
    const idx = state.selectedRevIndex;
    const rev = getCurrentRevision();
    const x = DAG_POSITIONS[idx];

    const valueText =
      'Rev ' + (idx + 1) + ' of ' + state.revisions.length + ', ' + rev.id + ' ' + rev.label;
    if (window.OrdAriaState && typeof window.OrdAriaState.syncRangeValueText === 'function') {
      window.OrdAriaState.syncRangeValueText(scrubber, valueText, { value: idx });
    } else {
      scrubber.value = String(idx);
      scrubber.setAttribute('aria-valuetext', valueText);
    }
    scrubberReadout.textContent = 'Rev ' + (idx + 1) + ' / ' + state.revisions.length + ' (' + rev.id + ')';

    selectedRevSummary.innerHTML =
      'Selected: <strong class="summary-highlight">' +
      escapeHtml(rev.id + ' ' + rev.label) +
      '</strong> (' +
      escapeHtml(rev.changedFilesLabel) +
      ')';

    if (activeRing) {
      activeRing.setAttribute('cx', String(x));
    }

    if (dagTooltip && dagTooltipText) {
      // Keep tooltip centered over node without clipping inside 1200px viewBox
      const tooltipWidth = 220;
      const clampedX = Math.max(10, Math.min(1200 - tooltipWidth - 10, x - tooltipWidth / 2));
      dagTooltip.setAttribute('transform', 'translate(' + clampedX + ', 86)');
      const statusWord = rev.reverted ? 'reverted' : rev.tooltipStatus;
      dagTooltipText.textContent = rev.changedFilesLabel + ' · ' + statusWord;
    }

    dagNodes.forEach(function (nodeEl, nodeIdx) {
      const isSelected = nodeIdx === idx;
      const nodeRev = state.revisions[nodeIdx];
      const dot = nodeEl.querySelector('.dag-dot');
      const label = nodeEl.querySelector('.dag-label');

      nodeEl.classList.toggle('is-selected', isSelected);
      nodeEl.setAttribute('aria-pressed', isSelected ? 'true' : 'false');

      if (dot) {
        if (isSelected) {
          dot.setAttribute('fill', '#2151DA');
          dot.setAttribute('stroke', '#FFFFFF');
        } else if (nodeRev && nodeRev.reverted) {
          dot.setAttribute('fill', '#FEF2F2');
          dot.setAttribute('stroke', '#DC2626');
        } else {
          dot.setAttribute('fill', '#FFFFFF');
          dot.setAttribute('stroke', '#64748B');
        }
      }

      if (label) {
        label.setAttribute('fill', isSelected ? '#2151DA' : '#0F172A');
        label.setAttribute('font-weight', isSelected ? '600' : '400');
      }
    });

    if (dagContainer && dagContainer.scrollWidth > dagContainer.clientWidth) {
      const selectedNode = dagNodes[idx];
      let targetScrollLeft = (x / 1200) * dagContainer.scrollWidth - dagContainer.clientWidth / 2;
      if (selectedNode && typeof selectedNode.getBoundingClientRect === 'function') {
        const containerRect = dagContainer.getBoundingClientRect();
        const nodeRect = selectedNode.getBoundingClientRect();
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
    }
  }

  function selectFile(filePath) {
    state.selectedFile = filePath;
    renderFileTree();
    renderDiffPane();
  }

  function selectRevision(index) {
    if (index < 0 || index >= state.revisions.length) return;
    state.selectedRevIndex = index;
    const rev = getCurrentRevision();
    state.selectedFile = rev.defaultFile;
    renderDagAndScrubber();
    renderFileTree();
    renderDiffPane();
    setActiveVerbButton('ord status');
    paletteInput.value = '$ ord status --json';
    setCommandOutput(
      formatStatusJson(),
      0,
      'Selected ' + rev.id + ' ' + rev.label + ' (' + rev.changedFilesLabel + '). ' + wcChangeCounter.textContent + '.'
    );
  }

  function executeCommand(rawCmd) {
    const cleaned = rawCmd.replace(/^\$\s*/, '').trim();
    if (!cleaned) {
      setCommandOutput('Usage: ord <status|diff|save|undo --run 8f2a|log|proof verify>', 1);
      return;
    }

    paletteInput.value = '$ ' + cleaned;
    const rev = getCurrentRevision();

    if (cleaned === 'ord status' || cleaned === 'ord status --json') {
      setActiveVerbButton('ord status');
      const statusPayload = getStatusPayload();
      setCommandOutput(
        formatStatusJson(),
        0,
        'ord status exited 0. ' +
          statusPayload.head +
          ', ' +
          statusPayload.changes.length +
          ' modified, ' +
          statusPayload.conflicts.length +
          ' conflicts.'
      );
      return;
    }

    if (cleaned === 'ord diff' || cleaned.indexOf('ord diff ') === 0) {
      setActiveVerbButton('ord diff');
      const diffEntry = rev.files[state.selectedFile];
      const hunkCount = diffEntry && diffEntry.hunks ? diffEntry.hunks.length : 0;
      const diffSummary =
        hunkCount === 0
          ? 'ord diff exited 0. No diff hunks for ' + state.selectedFile + ' at ' + rev.id + '.'
          : 'ord diff exited 0. Showing ' +
            hunkCount +
            ' hunk' +
            (hunkCount === 1 ? '' : 's') +
            ' for ' +
            state.selectedFile +
            ' at ' +
            rev.id +
            '.';
      setCommandOutput(renderLiveDiffText(), 0, diffSummary);
      return;
    }

    if (cleaned === 'ord save' || cleaned.indexOf('ord save ') === 0) {
      setActiveVerbButton('ord save');
      const payload = getStatusPayload();
      const allowEmpty = cleaned.indexOf('--allow-empty') !== -1;
      if (payload.changes.length === 0 && !allowEmpty) {
        setCommandOutput(
          'Working copy clean at ' + rev.id + '. Pass --allow-empty to record an empty snapshot.',
          1
        );
        return;
      }
      state.savedSnapshots += 1;
      const nextId = '#409' + (2 + state.savedSnapshots);
      const changedPaths = payload.changes.map(function (item) {
        return item.path;
      });
      const saveMsg =
        'Saved local snapshot ' +
        nextId +
        ' (' +
        changedPaths.length +
        ' modified file' +
        (changedPaths.length === 1 ? '' : 's') +
        (changedPaths.length > 0 ? ': ' + changedPaths.join(', ') : '') +
        '; auto-snapshot signed locally, .git synced).';
      setCommandOutput(saveMsg, 0, 'ord save exited 0. ' + saveMsg);
      return;
    }

    if (cleaned.indexOf('ord undo --run ') === 0 || cleaned === 'ord undo' || cleaned.indexOf('ord undo ') === 0) {
      setActiveVerbButton('ord undo --run 8f2a');
      const agentRev = state.revisions[2];
      agentRev.reverted = true;
      agentRev.tooltipStatus = 'reverted';
      state.selectedRevIndex = 1;
      state.selectedFile = state.revisions[1].defaultFile;
      renderDagAndScrubber();
      renderFileTree();
      renderDiffPane();
      const undoMsg =
        'Reverted Agent Run #8f2a (#4091) -> restored working copy to #4090 (.git Sync); #4092 preserved.';
      setCommandOutput(undoMsg, 0, 'ord undo exited 0. ' + undoMsg);
      return;
    }

    if (cleaned === 'ord log' || cleaned.indexOf('ord log ') === 0) {
      setActiveVerbButton('ord log');
      setCommandOutput(
        renderAsciiLogGraph(),
        0,
        'ord log exited 0. Showing ' + state.revisions.length + ' revisions; HEAD at ' + rev.id + ' ' + rev.label + '.'
      );
      return;
    }

    if (cleaned === 'ord proof verify' || cleaned.indexOf('ord proof verify') === 0) {
      setActiveVerbButton('ord proof verify');
      const proofMsg =
        'Proof OK (offline): ML-DSA-87 + ECDSA P-384 signature + SHA-384 tree digest ' +
        rev.proofDigest +
        ' verified for ' +
        rev.id +
        ' (' +
        rev.changeId +
        ', early-preview draft format).';
      setCommandOutput(proofMsg, 0, 'ord proof verify exited 0. ' + proofMsg);
      return;
    }

    setCommandOutput(
      'Unknown command: "' +
        cleaned +
        '". Try: ord status --json, ord diff, ord save, ord undo --run 8f2a, ord log, ord proof verify',
      1
    );
  }

  // Event bindings
  if (repoSelector) {
    repoSelector.addEventListener('change', function () {
      state.repoId = repoSelector.value;
      const activeRepo = getActiveRepo();
      setActiveVerbButton('ord status');
      paletteInput.value = '$ ord status --json';
      setCommandOutput(
        formatStatusJson(),
        0,
        'Switched repository to ' + activeRepo.repo + ' on ' + activeRepo.branch + '. ' + wcChangeCounter.textContent + '.'
      );
    });
  }

  if (paletteForm) {
    paletteForm.addEventListener('submit', function (e) {
      e.preventDefault();
      executeCommand(paletteInput.value);
    });
  }

  verbButtons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      executeCommand(btn.dataset.ordCmd || '');
    });
  });

  dagNodes.forEach(function (nodeEl, idx) {
    nodeEl.addEventListener('click', function () {
      selectRevision(idx);
    });
    nodeEl.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        selectRevision(idx);
      }
    });
  });

  if (scrubber) {
    scrubber.addEventListener('input', function (e) {
      selectRevision(parseInt(e.target.value, 10));
    });
    scrubber.addEventListener('change', function (e) {
      selectRevision(parseInt(e.target.value, 10));
    });
  }

  // Initial render
  renderDagAndScrubber();
  renderFileTree();
  renderDiffPane();
  setActiveVerbButton('ord status');
  setCommandOutput(formatStatusJson(), 0, false);
})(window);
