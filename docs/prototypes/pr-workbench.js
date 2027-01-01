/* Interactive controller for #view-pr-workbench (repo-scoped multi-forge stacked PR/MR workflow)
 * and Git Bridge ord clone / ord pull preview actions.
 * Static local-first prototype backed by window.ORD_PR_FIXTURES; zero network calls.
 */
(function (global) {
  'use strict';

  function cloneData(val) {
    return JSON.parse(JSON.stringify(val));
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function quoteArg(str) {
    return '"' + String(str).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  }

  function parseRepoId(repoId) {
    var raw = String(repoId || 'my-team/app-repo@main');
    var atIdx = raw.indexOf('@');
    var fullName = atIdx === -1 ? raw : raw.slice(0, atIdx);
    var branch = atIdx === -1 ? 'main' : raw.slice(atIdx + 1) || 'main';
    var slashIdx = fullName.lastIndexOf('/');
    var dirName = slashIdx === -1 ? fullName : fullName.slice(slashIdx + 1);
    return { repoId: raw, fullName: fullName, dirName: dirName, branch: branch };
  }

  function getShellRepoId() {
    if (global.OrdAppBridge && typeof global.OrdAppBridge.getRepoId === 'function' && global.OrdAppBridge.getRepoId()) return global.OrdAppBridge.getRepoId();
    var sel = document.getElementById('repo-selector');
    return sel && sel.value ? sel.value : 'my-team/app-repo@main';
  }

  function relDiffPath(diffFile) {
    return String(diffFile || 'src/lib.rs').replace(/^[AMDR?]\s+/, '').trim();
  }

  function logToCli(cmd, out) {
    if (global.OrdAppBridge && typeof global.OrdAppBridge.appendCliLog === 'function') {
      global.OrdAppBridge.appendCliLog(cmd, out);
    }
  }

  function announce(msg) {
    if (global.OrdLiveAnnouncer && typeof global.OrdLiveAnnouncer.announceStatus === 'function') {
      global.OrdLiveAnnouncer.announceStatus(msg);
    }
  }

  function preserveFocus(container, renderFn, options) {
    if (global.OrdFocusManager && typeof global.OrdFocusManager.preserveFocus === 'function') {
      return global.OrdFocusManager.preserveFocus(container, renderFn, options);
    }
    if (typeof renderFn === 'function') renderFn();
    return null;
  }

  function mountPrWorkbenchShell() {
    var root = document.getElementById('pr-workbench-root');
    if (!root || root.querySelector('.pr-workbench-grid')) return;
    root.innerHTML =
      '<div class="pr-workbench-grid wb-grid">' +
        '<aside class="card" aria-label="Pull requests list">' +
          '<div class="card-header">' +
            '<div><h2 class="panel-heading" id="pr-list-heading">Pull Requests</h2><span class="pr-repo-subtitle" id="pr-repo-subtitle">my-team/app-repo</span></div>' +
            '<span class="mono text-muted text-xs">ord pr list</span>' +
          '</div>' +
          '<div class="card-section"><div class="pr-forge-toggle" role="group" aria-label="Forge selector">' +
            '<button type="button" class="pr-forge-btn" id="pr-forge-github-btn" aria-pressed="true">GitHub (gh)</button>' +
            '<button type="button" class="pr-forge-btn" id="pr-forge-gitlab-btn" aria-pressed="false">GitLab (glab)</button>' +
          '</div></div>' +
          '<div class="pr-list" id="pr-list-container" role="region" aria-label="Stacked pull requests"></div>' +
        '</aside>' +
        '<div class="pr-center-col">' +
          '<section class="card" aria-label="Pull request summary and rehearsal"><div class="card-section">' +
            '<div class="card-header p-0 border-b-0">' +
              '<h2 class="panel-heading" id="pr-detail-title">PR #1786 · Multi-forge PR workflow</h2>' +
              '<span class="code-chip" id="pr-view-cmd-chip">ord pr view 1786</span>' +
            '</div>' +
            '<div class="pr-rehearsal-strip" id="pr-rehearsal-strip">' +
              '<span id="pr-rehearsal-text">ord pr view 1786: Clean merge into main (0 conflicts, 0 objects written)</span>' +
              '<button type="button" class="btn btn-xs" id="pr-rehearse-btn">Rehearse</button>' +
            '</div>' +
            '<div class="pr-proof-refusal-bar is-hidden" id="pr-proof-refusal-bar" role="alert"><span id="pr-proof-refusal-text"></span><button type="button" class="btn btn-xs" id="pr-view-proof-btn">View Proof</button></div>' +
            '<div class="pr-checks-strip" id="pr-checks-strip">' +
              '<button type="button" class="pr-checks-summary-btn" id="pr-checks-btn">Checks: 3/3 passed (cargo test, clippy, ocp-verify)</button>' +
              '<button type="button" class="btn btn-xs" id="pr-check-stack-btn">Run Check</button>' +
            '</div>' +
            '<div class="pr-lifecycle-bar" id="pr-lifecycle-bar" role="group" aria-label="Pull request lifecycle actions">' +
              '<button type="button" class="btn btn-xs" id="pr-sync-btn">Sync Stack</button>' +
              '<button type="button" class="btn btn-xs" id="pr-checkout-btn">Checkout</button>' +
              '<button type="button" class="btn btn-xs" id="pr-edit-btn" aria-expanded="false" aria-controls="pr-edit-form">Edit</button>' +
              '<button type="button" class="btn btn-xs" id="pr-close-reopen-btn">Close</button>' +
              '<button type="button" class="btn btn-xs" id="pr-ready-btn">To Draft</button>' +
              '<button type="button" class="btn btn-xs" id="pr-status-btn">Status</button>' +
            '</div>' +
            '<form class="pr-edit-form is-hidden" id="pr-edit-form" autocomplete="off">' +
              '<label class="sr-only" for="pr-edit-title-input">Edit pull request title</label>' +
              '<input type="text" class="pr-edit-input" id="pr-edit-title-input" placeholder="Pull request title">' +
              '<button type="submit" class="btn btn-xs btn-primary" id="pr-edit-save-btn">Save Title</button>' +
              '<button type="button" class="btn btn-xs" id="pr-edit-cancel-btn">Cancel</button>' +
            '</form>' +
          '</div></section>' +
          '<section class="card" aria-label="Pull request diff and proof bundle">' +
            '<div class="card-header">' +
              '<h2 class="panel-heading mono text-h2" id="pr-diff-file">M src/auth/token.rs</h2>' +
              '<div class="pr-diff-header-meta">' +
                '<span class="mono text-muted text-xs" id="pr-diff-stat">+12 -4</span>' +
                '<button type="button" class="btn btn-xs" id="pr-raw-diff-btn">Raw Diff</button>' +
              '</div>' +
            '</div>' +
            '<div class="pr-diff-hunk-bar" id="pr-diff-hunk"></div>' +
            '<div class="pr-diff-lines wb-2d-scroll" id="pr-diff-lines" tabindex="0" role="region" aria-label="Pull request unified diff"></div>' +
            '<div class="pr-proof-row" id="pr-proof-summary"></div>' +
          '</section>' +
        '</div>' +
        '<aside class="card" aria-label="PR actions and stack inspector">' +
          '<div class="card-header"><h2 class="panel-heading" id="pr-actions-heading">PR Actions &amp; Stack</h2><span class="mono text-muted text-xs">ord pr create</span></div>' +
          '<div class="card-section"><h3 class="section-label" id="pr-create-stack-heading">CREATE STACKED PR</h3><div class="pr-option-list">' +
            '<label class="pr-option-label"><input type="checkbox" id="pr-opt-stack" checked><span>--stack</span></label>' +
            '<label class="pr-option-label"><input type="checkbox" id="pr-opt-attach-proof" checked><span id="pr-attach-proof-label">--attach-proof (pcc_8f2a9c41.ocp)</span></label>' +
            '<label class="pr-option-label"><input type="checkbox" id="pr-opt-draft"><span>--draft</span></label>' +
          '</div></div>' +
          '<div class="card-section"><h3 class="section-label">REVIEW &amp; MERGE</h3><div class="mt-2">' +
            '<button type="button" class="btn btn-primary btn-full" id="pr-approve-btn" title="ord pr review 1786 --approve">Approve PR #1786</button>' +
            '<div class="pr-review-grid">' +
              '<button type="button" class="btn btn-sm" id="pr-request-changes-btn">Request Changes</button>' +
              '<div class="pr-merge-cell"><button type="button" class="btn btn-sm" id="pr-merge-btn">Merge PR</button><span class="pr-merge-refusal-note is-hidden" id="pr-merge-refusal-note"></span></div>' +
            '</div>' +
            '<button type="button" class="btn btn-sm btn-full mt-2" id="pr-comment-btn">Leave Review Comment</button>' +
          '</div></div>' +
          '<div class="card-section"><h3 class="section-label">CLI PREVIEW</h3>' +
            '<div class="pr-cli-preview-box" id="pr-cli-preview">$ ord pr create --stack --attach-proof --proof .ord/proofs/pcc_8f2a9c41.ocp</div>' +
            '<div class="action-row-end"><button type="button" class="btn btn-sm" id="pr-refresh-btn">Refresh</button><button type="button" class="btn btn-sm btn-primary" id="pr-run-cmd-btn">Run Command</button></div>' +
          '</div>' +
        '</aside>' +
      '</div>' +
      '<section class="card pr-output-strip" id="pr-output-strip" aria-label="Pull request CLI output">' +
        '<div class="card-header"><h2 class="section-label">PR CLI OUTPUT</h2><span class="code-chip" id="pr-cli-output-cmd">ord pr view 1786</span></div>' +
        '<pre class="pr-output-pre wb-2d-scroll" id="pr-cli-output-pre" tabindex="0" role="region" aria-label="Pull request CLI output log"></pre>' +
        '<div class="pr-output-toolbar-bar"><div class="pr-output-toolbar" role="group" aria-label="PR CLI output controls"><label class="sr-only" for="pr-cli-output-filter">Filter PR CLI output lines</label><input type="search" class="pr-output-filter-input" id="pr-cli-output-filter" placeholder="Filter lines..." autocomplete="off"><button type="button" class="btn btn-xs" id="pr-cli-output-copy-btn">Copy Output</button><button type="button" class="btn btn-xs" id="pr-cli-output-expand-btn" aria-expanded="false" aria-controls="pr-cli-output-pre">Expand</button></div><span class="pr-output-status mono" id="pr-cli-output-status" aria-live="polite"></span></div>' +
      '</section>';
  }

  function initPrWorkbench() {
    var panel = document.getElementById('view-pr-workbench');
    if (!panel || !global.ORD_PR_FIXTURES) return;
    mountPrWorkbenchShell(); if (global.OrdAppBridge && typeof global.OrdAppBridge.refreshIndicators === 'function') global.OrdAppBridge.refreshIndicators();

    var state = null;
    var commentsCtrl = null;

    function resolveRepoFixture(allData, repoId) {
      var byRepo = allData.byRepo || {};
      if (repoId && byRepo[repoId]) return byRepo[repoId];
      var fallback = allData.defaultRepo || 'my-team/app-repo@main';
      if (byRepo[fallback]) return byRepo[fallback];
      return { repoId: fallback, repoName: 'my-team/app-repo', branch: 'main', defaultForge: 'github', forges: allData.forges };
    }

    function createState(initialRepoId, workspaceName) {
      var allData = cloneData(global.ORD_PR_FIXTURES);
      var repoData = resolveRepoFixture(allData, initialRepoId || allData.defaultRepo);
      var forgeId = repoData.defaultForge || allData.defaultForge || 'github';
      var forge = repoData.forges[forgeId] || repoData.forges.github;
      var wsName = workspaceName || 'default';
      if (global.OrdShellBus && global.OrdShellBus.registerPrBaseline) global.OrdShellBus.registerPrBaseline(repoData.repoId, wsName, repoData.forges);
      return {
        allData: allData, repoId: repoData.repoId, workspaceName: wsName, forge: forgeId, selectedNumber: forge.defaultId,
        opts: { stack: true, attachProof: true, draft: false }, previewMode: 'create', openComposerIdx: null, editOpen: false, lastOutput: ''
      };
    }

    state = createState(getShellRepoId());

    function getRepoData() {
      return resolveRepoFixture(state.allData, state.repoId);
    }

    function getForge() {
      var repo = getRepoData();
      return repo.forges[state.forge] || repo.forges.github;
    }

    function getSelectedPr() {
      var forge = getForge();
      var found = forge.items.find(function (item) {
        return item.number === state.selectedNumber;
      });
      return found || forge.items[0];
    }

    function forgeSuffix() {
      return state.forge === 'gitlab' ? ' --forge gitlab' : '';
    }

    function getDefaultProof(forge) {
      var hit = (forge && forge.items || []).find(function (it) { return Boolean(it.proofPath && it.proofFile); });
      return { file: hit ? hit.proofFile : 'pcc_8f2a9c41.ocp', path: hit ? hit.proofPath : '.ord/proofs/pcc_8f2a9c41.ocp' };
    }
    function buildCreateCommand() {
      var pr = getSelectedPr();
      var parts = ['ord', 'pr', 'create'];
      if (state.opts.stack) parts.push('--stack');
      if (state.opts.attachProof) {
        parts.push('--attach-proof');
        parts.push('--proof');
        parts.push(pr && pr.proofPath ? pr.proofPath : getDefaultProof(getForge()).path);
      }
      if (state.opts.draft) parts.push('--draft');
      if (state.forge === 'gitlab') {
        parts.push('--forge');
        parts.push('gitlab');
      }
      return parts.join(' ');
    }

    function buildReviewCommand(actionFlag) {
      var pr = getSelectedPr();
      var parts = ['ord', 'pr', 'review', String(pr.number), actionFlag];
      if (actionFlag === '--comment') {
        parts.push('--body');
        parts.push('"Verified proof receipt locally"');
      }
      if (state.forge === 'gitlab') {
        parts.push('--forge');
        parts.push('gitlab');
      }
      return parts.join(' ');
    }

    function buildMergeCommand() {
      var pr = getSelectedPr();
      return 'ord pr merge ' + pr.number + ' --dry-run' + forgeSuffix();
    }

    function getPreviewCommand() {
      if (state.previewMode === 'approve') return buildReviewCommand('--approve');
      if (state.previewMode === 'request-changes') return buildReviewCommand('--request-changes');
      if (state.previewMode === 'comment') return buildReviewCommand('--comment');
      if (state.previewMode === 'merge') return buildMergeCommand();
      return buildCreateCommand();
    }

    var outputToolbar = null;
    function setOutput(cmd, payload, opts) {
      var o = opts || {};
      var outText = typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2);
      state.lastOutput = '$ ' + cmd + '\n' + outText;
      var pre = document.getElementById('pr-cli-output-pre');
      var cmdBadge = document.getElementById('pr-cli-output-cmd');
      if (outputToolbar) outputToolbar.onNewOutput(); else if (pre) pre.textContent = state.lastOutput;
      if (cmdBadge) cmdBadge.textContent = cmd;
      if (global.OrdCommandRouter && global.OrdCommandRouter.capturePrOutput(payload, outText)) return; if (!o.skipCliDrawer) logToCli('$ ' + cmd, outText);
    }
    function emitPr(cmd, sub, data, opts) { var env = global.OrdCliEnvelope; var body = env && typeof env.buildPr === 'function' ? env.buildPr(sub, data, { pretty: true }) : (env && typeof env.cliEnvelope === 'function' ? env.cliEnvelope('pr ' + String(sub || 'list').trim(), data || {}, { pretty: true }) : data); setOutput(cmd, body, opts); }

    function renderInitialOutput() {
      var pr = getSelectedPr();
      if (!pr) return;
      var cmd = 'ord pr view ' + pr.number + forgeSuffix();
      emitPr(cmd, 'view', {
        repo: getRepoData().repoName,
        forge: state.forge,
        number: pr.number,
        title: pr.title,
        stack: pr.stackLabel,
        proof_bundle: pr.proofPath,
        rehearsal: pr.rehearsal
      }, { skipCliDrawer: true });
    }

    function setText(id, text) {
      var el = document.getElementById(id);
      if (el) el.textContent = text;
    }

    function renderForgeToggle() {
      var forge = getForge();
      var ghBtn = document.getElementById('pr-forge-github-btn');
      var glBtn = document.getElementById('pr-forge-gitlab-btn');
      if (ghBtn) ghBtn.setAttribute('aria-pressed', state.forge === 'github' ? 'true' : 'false');
      if (glBtn) glBtn.setAttribute('aria-pressed', state.forge === 'gitlab' ? 'true' : 'false');
      setText('pr-repo-subtitle', getRepoData().repoName);
      setText('pr-list-heading', forge.itemTerm === 'MR' ? 'Merge Requests' : 'Pull Requests');
      setText('pr-actions-heading', forge.itemTerm + ' Actions & Stack');
      setText('pr-create-stack-heading', 'CREATE STACKED ' + forge.itemTerm);
      setText('pr-merge-btn', 'Merge ' + forge.itemTerm);
    }

    function renderPrList() {
      var listEl = document.getElementById('pr-list-container');
      if (!listEl) return;
      var forge = getForge();
      preserveFocus(listEl, function () {
        listEl.innerHTML = forge.items.map(function (item) {
          var isSelected = item.number === state.selectedNumber;
          var pillClass = item.stackKind === 'primary' ? 'pr-stack-pill is-primary' : item.stackKind === 'draft' ? 'pr-stack-pill is-draft' : 'pr-stack-pill';
          var trust = global.OrdPrWorkbenchCli && global.OrdPrWorkbenchCli.evaluatePrProofTrust ? global.OrdPrWorkbenchCli.evaluatePrProofTrust(item) : { refused: false, verified: Boolean(item.proofVerified) };
          var proofClass = trust.refused ? 'pr-proof-tag is-refused' : trust.verified ? 'pr-proof-tag is-verified' : 'pr-proof-tag';
          var proofText = trust.refused ? 'REFUSED' : trust.verified ? '.ocp verified' : 'No proof';
          var statusSuffix = item.state === 'merged' ? ' · merged' : item.state === 'closed' ? ' · closed' : item.reviewState === 'approved' ? ' · approved' : item.reviewState === 'changes_requested' ? ' · changes' : '';
          return (
            '<button type="button" class="pr-list-item" data-pr-number="' + item.number + '" aria-pressed="' + (isSelected ? 'true' : 'false') + '">' +
            '<span class="pr-list-item-head">' + escapeHtml(forge.itemPrefix + item.number + ' · ' + item.branch + statusSuffix) + '</span>' +
            '<span class="pr-list-item-meta"><span class="' + pillClass + '">' + escapeHtml(item.stackLabel) + '</span>' +
            '<span class="' + proofClass + '">' + escapeHtml(proofText) + '</span></span></button>'
          );
        }).join('');
        listEl.querySelectorAll('.pr-list-item').forEach(function (btn) {
          btn.addEventListener('click', function () { selectPr(parseInt(btn.getAttribute('data-pr-number'), 10), true); });
        });
      }, {
        getKey: function (el) { return el && el.getAttribute ? el.getAttribute('data-pr-number') : null; },
        resolveFallback: function (container) {
          return [
            container.querySelector('.pr-list-item[data-pr-number][aria-pressed="true"]'),
            container.querySelector('.pr-list-item'),
            document.getElementById(state.forge === 'gitlab' ? 'pr-forge-gitlab-btn' : 'pr-forge-github-btn'),
            document.getElementById('pr-forge-github-btn'),
            document.getElementById('pr-forge-gitlab-btn')
          ];
        }
      });
    }

    function renderChecksBar(pr) {
      var strip = document.getElementById('pr-checks-strip');
      var summaryBtn = document.getElementById('pr-checks-btn');
      if (!strip || !summaryBtn) return;
      var checks = pr.checks || [];
      var passed = checks.filter(function (c) { return c.status === 'pass'; }).length;
      var failed = checks.filter(function (c) { return c.status === 'fail'; }).length;
      var names = checks.map(function (c) { return c.name; }).join(', ');
      strip.classList.toggle('is-fail', failed > 0);
      summaryBtn.textContent =
        failed > 0
          ? 'Checks: ' + passed + '/' + checks.length + ' passed, ' + failed + ' failed (' + names + ')'
          : 'Checks: ' + passed + '/' + checks.length + ' passed (' + names + ')';
    }

    function renderLifecycleBar(pr) {
      var closeBtn = document.getElementById('pr-close-reopen-btn');
      var readyBtn = document.getElementById('pr-ready-btn');
      var editBtn = document.getElementById('pr-edit-btn');
      var editForm = document.getElementById('pr-edit-form');
      var editInput = document.getElementById('pr-edit-title-input');
      if (closeBtn) closeBtn.textContent = pr.state === 'closed' ? 'Reopen' : 'Close';
      if (readyBtn) readyBtn.textContent = pr.draft ? 'Mark Ready' : 'To Draft';
      if (editBtn) editBtn.setAttribute('aria-expanded', state.editOpen ? 'true' : 'false');
      if (editForm) editForm.classList.toggle('is-hidden', !state.editOpen);
      if (editInput && state.editOpen) editInput.value = pr.title;
      if (global.OrdShellBus && global.OrdShellBus.syncPrLifecycleGate) global.OrdShellBus.syncPrLifecycleGate(document.getElementById('pr-lifecycle-bar'), document.getElementById('pr-sync-btn'));
    }

    function submitInlineComment(lineIdx, text) {
      var body = String(text || '').trim();
      if (!body) return;
      var forge = getForge();
      var pr = getSelectedPr();
      var line = pr.diffLines[lineIdx];
      if (!line) return;
      var filePath = relDiffPath(pr.diffFile);
      if (!Array.isArray(pr.inlineComments)) pr.inlineComments = [];
      pr.inlineComments.push({
        lineIdx: lineIdx,
        line: line.num,
        path: filePath,
        author: 'reviewer',
        body: body,
        timestamp: 'just now'
      });
      state.openComposerIdx = null;
      var cmd =
        'ord pr review ' +
        pr.number +
        ' --comment --path ' + filePath +
        ' --line ' + line.num +
        ' --body ' + quoteArg(body) +
        forgeSuffix();
      emitPr(cmd, 'review', {
        forge: forge.id,
        action: 'inline_comment',
        number: pr.number,
        path: filePath,
        line: line.num,
        body: body
      });
      renderDetailPane();
      announce('Posted inline comment on ' + filePath + ' line ' + line.num + '.');
    }

    function renderDiffLines(pr) {
      var diffLinesEl = document.getElementById('pr-diff-lines');
      if (!diffLinesEl) return;
      var comments = pr.inlineComments || [];
      preserveFocus(diffLinesEl, function () {
        diffLinesEl.innerHTML = pr.diffLines.map(function (line, idx) {
          var cls =
            line.type === 'add'
              ? 'pr-diff-line is-add'
              : line.type === 'del'
                ? 'pr-diff-line is-del'
                : 'pr-diff-line';
          var statusLabel = window.OrdAriaState && typeof window.OrdAriaState.diffLineStatusLabel === 'function'
            ? window.OrdAriaState.diffLineStatusLabel(line.type)
            : (line.type === 'add' ? 'Added line ' : line.type === 'del' ? 'Removed line ' : '');
          var srLabelHtml = statusLabel ? '<span class="sr-only">' + escapeHtml(statusLabel) + '</span>' : '';
          var isComposerOpen = state.openComposerIdx === idx;
          var lineComments = comments.filter(function (c) { return c.lineIdx === idx; });
          var html =
            '<div class="' + cls + '" data-line-idx="' + idx + '" data-line-num="' + line.num + '">' +
              '<div class="pr-diff-line-main">' +
                '<span class="pr-diff-num">' + line.num + '</span>' + srLabelHtml +
                '<span class="pr-diff-sign" aria-hidden="true">' + escapeHtml(line.sign) + '</span>' +
                '<span class="pr-diff-code">' + escapeHtml(line.text) + '</span>' +
              '</div>' +
              '<button type="button" class="pr-line-comment-btn" data-comment-idx="' + idx +
              '" aria-expanded="' + (isComposerOpen ? 'true' : 'false') +
              '" aria-label="Add inline comment on line ' + line.num + '">+ Comment</button>' +
            '</div>';
          if (lineComments.length > 0) {
            html +=
              '<div class="pr-inline-thread" data-thread-idx="' + idx + '">' +
              lineComments.map(function (c) {
                return (
                  '<div class="pr-inline-comment-item">' +
                    '<div class="pr-inline-comment-meta"><span>' +
                    escapeHtml(c.author + ' · ' + c.path + ':' + c.line) + '</span><span>' + escapeHtml(c.timestamp) +
                    '</span></div><div>' + escapeHtml(c.body) + '</div>' +
                  '</div>'
                );
              }).join('') +
              '</div>';
          }
          if (isComposerOpen) {
            html +=
              '<form class="pr-inline-composer" data-composer-idx="' + idx + '" autocomplete="off"><div class="pr-inline-composer-card">' +
                '<label class="sr-only" for="pr-inline-input-' + idx + '">Inline review comment for line ' + line.num + '</label>' +
                '<input type="text" class="pr-inline-comment-input" id="pr-inline-input-' + idx + '" placeholder="Add an inline review comment on line ' + line.num + '...">' +
                '<div class="pr-inline-composer-actions">' +
                  '<button type="button" class="btn btn-xs pr-inline-cancel-btn">Cancel</button>' +
                  '<button type="submit" class="btn btn-xs btn-primary pr-inline-submit-btn">Post Comment</button>' +
                '</div></div></form>';
          }
          return html;
        }).join('');

        diffLinesEl.querySelectorAll('.pr-line-comment-btn').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var idx = parseInt(btn.getAttribute('data-comment-idx'), 10);
            state.openComposerIdx = state.openComposerIdx === idx ? null : idx;
            renderDiffLines(getSelectedPr());
            if (state.openComposerIdx !== null) {
              var inp = document.getElementById('pr-inline-input-' + state.openComposerIdx);
              if (inp) inp.focus();
            }
          });
        });

        var composerForm = diffLinesEl.querySelector('.pr-inline-composer');
        if (composerForm) {
          var cIdx = parseInt(composerForm.getAttribute('data-composer-idx'), 10);
          var cancelBtn = composerForm.querySelector('.pr-inline-cancel-btn');
          if (cancelBtn) {
            cancelBtn.addEventListener('click', function () {
              state.openComposerIdx = null;
              renderDiffLines(getSelectedPr());
            });
          }
          composerForm.addEventListener('submit', function (e) {
            e.preventDefault();
            var inp = composerForm.querySelector('.pr-inline-comment-input');
            submitInlineComment(cIdx, inp ? inp.value : '');
          });
        }
      }, {
        getKey: function (el) {
          if (!el || !el.getAttribute) return null;
          var commentIdx = el.getAttribute('data-comment-idx');
          if (commentIdx !== null) return 'comment:' + commentIdx;
          var composer = typeof el.closest === 'function' ? el.closest('.pr-inline-composer[data-composer-idx]') : null;
          if (!composer) return null;
          var cIdx = composer.getAttribute('data-composer-idx');
          var role = el.classList && el.classList.contains('pr-inline-comment-input') ? ':input'
            : el.classList && el.classList.contains('pr-inline-cancel-btn') ? ':cancel'
              : el.classList && el.classList.contains('pr-inline-submit-btn') ? ':submit' : '';
          return 'composer:' + cIdx + role;
        },
        resolveFallback: function (container, snapshot) {
          var parts = snapshot && typeof snapshot.key === 'string' ? snapshot.key.split(':') : [];
          var idx = (parts[0] === 'composer' || parts[0] === 'comment') && parts[1] !== undefined ? parts[1] : null;
          return [
            idx !== null ? container.querySelector('.pr-line-comment-btn[data-comment-idx="' + idx + '"]') : null,
            container.querySelector('.pr-line-comment-btn'),
            container
          ];
        }
      });
    }

    function renderDetailPane() {
      var forge = getForge();
      var pr = getSelectedPr();
      if (!pr) return;
      var rehearsalStrip = document.getElementById('pr-rehearsal-strip');
      var proofRowEl = document.getElementById('pr-proof-summary');
      var viewCmd = 'ord pr view ' + pr.number + forgeSuffix();
      setText('pr-detail-title', forge.itemTerm + ' ' + forge.itemPrefix + pr.number + ' · ' + pr.title);
      setText('pr-view-cmd-chip', viewCmd);
      if (rehearsalStrip) rehearsalStrip.classList.toggle('is-warn', !pr.rehearsal.clean);
      setText('pr-rehearsal-text', viewCmd + ': ' + pr.rehearsal.summary);
      renderChecksBar(pr);
      renderLifecycleBar(pr);
      setText('pr-diff-file', pr.diffFile);
      setText('pr-diff-stat', pr.diffStat);
      setText('pr-diff-hunk', pr.hunkHeader);
      renderDiffLines(pr);
      var trust = global.OrdPrWorkbenchCli && global.OrdPrWorkbenchCli.evaluatePrProofTrust ? global.OrdPrWorkbenchCli.evaluatePrProofTrust(pr) : { refused: false, verified: Boolean(pr.proofVerified) };
      if (global.OrdPrWorkbenchCli && global.OrdPrWorkbenchCli.syncPrProofTrustUi) global.OrdPrWorkbenchCli.syncPrProofTrustUi(pr, trust, escapeHtml);
      setText('pr-attach-proof-label', '--attach-proof (' + (pr.proofFile || getDefaultProof(forge).file) + ')');
      var approveBtn = document.getElementById('pr-approve-btn'); if (approveBtn) { approveBtn.textContent = 'Approve ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number; approveBtn.setAttribute('title', buildReviewCommand('--approve')); }
      if (commentsCtrl) commentsCtrl.render();
    }

    function renderInspector() {
      var stackCb = document.getElementById('pr-opt-stack');
      var proofCb = document.getElementById('pr-opt-attach-proof');
      var draftCb = document.getElementById('pr-opt-draft');
      var previewEl = document.getElementById('pr-cli-preview');

      if (stackCb) stackCb.checked = state.opts.stack;
      if (proofCb) proofCb.checked = state.opts.attachProof;
      if (draftCb) draftCb.checked = state.opts.draft;
      if (previewEl) previewEl.textContent = '$ ' + getPreviewCommand();
    }

    function renderAllPr() {
      renderForgeToggle(); renderPrList(); renderDetailPane(); renderInspector();
      if (global.OrdShellBus && global.OrdShellBus.updatePrDirty) global.OrdShellBus.updatePrDirty(state.repoId, state.workspaceName || 'default', getRepoData().forges);
    }

    function setRepository(repoId, options) {
      var opts = options || {};
      var res = global.OrdShellBus && global.OrdShellBus.hydratePrRepoState
        ? global.OrdShellBus.hydratePrRepoState(state, repoId, opts, { resolveRepoFixture: resolveRepoFixture, getRepoData: getRepoData, getForge: getForge })
        : false;
      if (!res) return;
      if (commentsCtrl) commentsCtrl.reset();
      renderAllPr();
      if (!res.cached) renderInitialOutput(); else if (outputToolbar) outputToolbar.onNewOutput();
      if (!opts.silent) announce('Switched PR workbench to ' + res.repoData.repoName + ' (' + getForge().items.length + ' requests).');
    }

    function resetRepo(repoId) {
      var fresh = resolveRepoFixture(cloneData(global.ORD_PR_FIXTURES), repoId || state.repoId);
      if (state.allData && state.allData.byRepo && fresh) state.allData.byRepo[fresh.repoId] = fresh;
      if (state.repoId === fresh.repoId) setRepository(fresh.repoId, { silent: true, skipSave: true, force: true, workspaceName: 'default' });
    }

    function selectForge(forgeId) {
      var repo = getRepoData();
      if (!repo.forges[forgeId]) return;
      state.forge = forgeId;
      var forge = getForge();
      state.selectedNumber = forge.defaultId;
      state.previewMode = 'create';
      state.openComposerIdx = null;
      state.editOpen = false;
      renderAllPr();
      var listCmd = 'ord pr list --forge ' + forge.id + ' --json';
      emitPr(listCmd, 'list', {
        forge: forge.id, repo: forge.repo, state: 'open',
        requests: forge.items.map(function (it) {
          return { number: it.number, title: it.title, state: it.state || 'open', author: it.author || 'local-dev', base_ref: it.base, head_ref: it.branch, head_oid: it.headOid || ('000000000000000000000000000000000000' + String(it.number).padStart(4, '0')), url: it.url || '' };
        })
      });
      announce('Switched forge to ' + forge.label + '. Showing ' + forge.items.length + ' requests.');
    }

    function selectPr(number, emitLog) {
      var forge = getForge();
      var pr = forge.items.find(function (item) {
        return item.number === number;
      });
      if (!pr) return;
      state.selectedNumber = pr.number;
      state.openComposerIdx = null;
      state.editOpen = false;
      renderAllPr();
      if (emitLog) {
        var viewCmd = 'ord pr view ' + pr.number + forgeSuffix();
        emitPr(viewCmd, 'view', {
          forge: forge.id,
          repo: forge.repo,
          number: pr.number,
          title: pr.title,
          head: pr.branch,
          base: pr.base,
          stack: pr.stackLabel,
          proof_bundle: pr.proofPath,
          rehearsal: pr.rehearsal
        });
        announce('Selected ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + ' ' + pr.title + '.');
      }
    }

    function runPreviewedCommand() {
      var forge = getForge();
      var pr = getSelectedPr();
      var cmd = getPreviewCommand();

      if (state.previewMode === 'approve') {
        pr.reviewState = 'approved';
        emitPr(cmd, 'review', {
          forge: forge.id,
          action: 'approve',
          number: pr.number,
          review_state: 'approved',
          proof_verified: pr.proofVerified
        });
        announce('Approved ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
      } else if (state.previewMode === 'request-changes') {
        pr.reviewState = 'changes_requested';
        emitPr(cmd, 'review', {
          forge: forge.id,
          action: 'request_changes',
          number: pr.number,
          review_state: 'changes_requested'
        });
        announce('Requested changes on ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
      } else if (state.previewMode === 'comment') {
        emitPr(cmd, 'review', {
          forge: forge.id,
          action: 'comment',
          number: pr.number,
          body: 'Verified proof receipt locally'
        });
        announce('Posted review comment on ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
      } else if (state.previewMode === 'merge') {
        var mergeTrust = global.OrdPrWorkbenchCli && global.OrdPrWorkbenchCli.evaluatePrProofTrust ? global.OrdPrWorkbenchCli.evaluatePrProofTrust(pr) : { refused: false };
        if (mergeTrust.refused) {
          emitPr(cmd, 'merge', { forge: forge.id, action: 'merge_refused', number: pr.number, status: 'refused', reason: 'proof signer ' + mergeTrust.signerLabel + ' ' + mergeTrust.stateWord, objects_written: 0 });
          announce('Merge blocked for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + ': proof signer ' + mergeTrust.stateWord + '.');
        } else {
          emitPr(cmd, 'merge', { forge: forge.id, action: 'merge_dry_run', number: pr.number, target_base: pr.base, rehearsal_clean: pr.rehearsal.clean, objects_written: 0 });
          announce('Previewed merge for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
        }
      } else {
        var pPath = state.opts.attachProof ? (pr.proofPath || getDefaultProof(forge).path) : null;
        var pDigest = pPath ? ('sha384:' + String(pPath).replace(/[^a-f0-9]/gi, '').slice(-16).padEnd(16, '0')) : null;
        var parentPr = state.opts.stack ? forge.items.find(function (it) { return it.branch === pr.base; }) : null;
        var createTargets = parentPr ? [parentPr, pr] : [pr];
        emitPr(cmd, 'create', {
          forge: forge.id, repo: forge.repo, dry_run: true, stack: state.opts.stack,
          pushed_branches: createTargets.map(function (it) { return it.branch; }),
          requests: createTargets.map(function (it) { return { action: 'would_create', number: it.number, head_ref: it.branch, base_ref: it.base, title: it.title, draft: state.opts.draft || Boolean(it.draft), reviewers: [], proof_digest: pDigest, provenance_attached: state.opts.attachProof }; }),
          warnings: []
        });
        announce('Previewed ' + cmd + ' for ' + forge.label + '.');
      }
      renderAllPr();
    }

    function bindClick(id, fn) {
      var el = document.getElementById(id);
      if (el) el.addEventListener('click', fn);
    }

    bindClick('pr-forge-github-btn', function () { selectForge('github'); });
    bindClick('pr-forge-gitlab-btn', function () { selectForge('gitlab'); });

    [
      ['pr-opt-stack', 'stack'],
      ['pr-opt-attach-proof', 'attachProof'],
      ['pr-opt-draft', 'draft']
    ].forEach(function (pair) {
      var cb = document.getElementById(pair[0]);
      if (cb) {
        cb.addEventListener('change', function () {
          state.opts[pair[1]] = cb.checked;
          state.previewMode = 'create';
          renderInspector();
        });
      }
    });

    bindClick('pr-approve-btn', function () { state.previewMode = 'approve'; runPreviewedCommand(); });
    bindClick('pr-request-changes-btn', function () { state.previewMode = 'request-changes'; runPreviewedCommand(); });
    bindClick('pr-comment-btn', function () { state.previewMode = 'comment'; runPreviewedCommand(); });
    bindClick('pr-merge-btn', function () { state.previewMode = 'merge'; runPreviewedCommand(); });
    bindClick('pr-refresh-btn', function () {
      state.previewMode = 'create';
      renderInspector();
      announce('Refreshed PR command preview: ' + getPreviewCommand());
    });
    bindClick('pr-run-cmd-btn', runPreviewedCommand);

    bindClick('pr-rehearse-btn', function () {
      var forge = getForge();
      var pr = getSelectedPr();
      var cmd = 'ord pr view ' + pr.number + forgeSuffix();
      emitPr(cmd, 'view', {
        forge: forge.id,
        repo: forge.repo,
        number: pr.number,
        title: pr.title,
        head: pr.branch,
        base: pr.base,
        stack: pr.stackLabel,
        proof_bundle: pr.proofPath,
        rehearsal: pr.rehearsal
      });
      announce('Rehearsed ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + ': ' + pr.rehearsal.summary);
    });

    bindClick('pr-checks-btn', function () {
      var forge = getForge();
      var pr = getSelectedPr();
      var cmd = 'ord pr checks ' + pr.number + forgeSuffix();
      emitPr(cmd, 'checks', {
        forge: forge.id,
        repo: forge.repo,
        number: pr.number,
        checks: pr.checks || []
      });
      announce('Loaded CI checks for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
    });

    bindClick('pr-check-stack-btn', function () {
      var forge = getForge();
      var cmd = 'ord pr check --stack';
      emitPr(cmd, 'check', {
        stack: true,
        verification: { status: 'verified', operations: forge.items.length * 4, signers: 1, objects: forge.items.length * 3, error: null },
        warnings: [], working_copy_conflicts: [], reasons: [],
        branches: forge.items.map(function (it) {
          var ready = Boolean(it.rehearsal.clean && it.proofVerified);
          return {
            head_ref: it.branch, base_ref: it.base, status: ready ? 'ready' : 'blocked',
            reasons: ready ? [] : [it.rehearsal.clean ? 'proof missing or unverified' : it.rehearsal.summary],
            branch_conflicts: it.rehearsal.clean ? [] : [relDiffPath(it.diffFile)],
            provenance: null, rehearsal: { clean: it.rehearsal.clean, base_conflicts: it.rehearsal.clean ? [] : [{ path: relDiffPath(it.diffFile), kind: 'content' }] },
            range_diff: null,
            proof: it.proofVerified ? { required: false, status: 'verified', bundle_id: String(it.proofFile || '').replace(/\.ocp$/i, ''), change_id: 'ord-change-' + it.number, path: it.proofPath || '' } : { required: false, status: 'missing' }
          };
        })
      });
      announce('Ran read-only stack readiness check for ' + forge.repo + '.');
    });

    bindClick('pr-sync-btn', function () {
      var forge = getForge();
      var repo = getRepoData();
      var cmd = 'ord pr sync --dry-run' + forgeSuffix();
      var syncGate = global.OrdShellBus && global.OrdShellBus.store ? global.OrdShellBus.store.getHostedSyncStatus() : { syncEnabled: true };
      emitPr(cmd, 'sync', {
        forge: forge.id, repo: forge.repo, remote: 'origin', trunk: repo.branch, dry_run: true,
        push: Boolean(syncGate.syncEnabled), refresh_provenance: false,
        stack_branches: forge.items.map(function (it) { return { head_ref: it.branch, base_ref: it.base }; }),
        pruned_branches: [], rebased_branches: [], pushed_branches: [], retargeted: [], refreshed_descriptions: []
      });
      announce(syncGate.syncEnabled ? 'Previewed stack sync for ' + forge.repo + '.' : 'Hosted transfer sync disabled; local-only dry-run previewed for ' + forge.repo + '.');
    });

    bindClick('pr-checkout-btn', function () {
      var forge = getForge();
      var pr = getSelectedPr();
      var cmd = 'ord pr checkout ' + pr.number + ' --dry-run' + forgeSuffix();
      emitPr(cmd, 'checkout', {
        forge: forge.id,
        repo: forge.repo,
        number: pr.number,
        branch: pr.branch,
        dry_run: true,
        colocated_sync: 'planned'
      });
      announce('Previewed checkout for ' + pr.branch + '.');
    });

    bindClick('pr-edit-btn', function () {
      state.editOpen = !state.editOpen;
      renderLifecycleBar(getSelectedPr());
      if (state.editOpen) {
        var inp = document.getElementById('pr-edit-title-input');
        if (inp) inp.focus();
      }
    });

    bindClick('pr-edit-cancel-btn', function () {
      state.editOpen = false;
      renderLifecycleBar(getSelectedPr());
      var editBtn = document.getElementById('pr-edit-btn');
      if (editBtn) editBtn.focus();
    });

    var editForm = document.getElementById('pr-edit-form');
    if (editForm) {
      editForm.addEventListener('submit', function (e) {
        e.preventDefault();
        var inp = document.getElementById('pr-edit-title-input');
        var nextTitle = inp ? inp.value.trim() : '';
        if (!nextTitle) return;
        var forge = getForge();
        var pr = getSelectedPr();
        pr.title = nextTitle;
        state.editOpen = false;
        var cmd = 'ord pr edit ' + pr.number + ' --title ' + quoteArg(nextTitle) + ' --dry-run' + forgeSuffix();
        emitPr(cmd, 'edit', {
          forge: forge.id,
          number: pr.number,
          title: pr.title,
          dry_run: true
        });
        renderAllPr();
        var editBtn = document.getElementById('pr-edit-btn');
        if (editBtn) editBtn.focus();
        announce('Updated title for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
      });
    }

    bindClick('pr-close-reopen-btn', function () {
      var forge = getForge();
      var pr = getSelectedPr();
      var reopening = pr.state === 'closed';
      pr.state = reopening ? (pr.draft ? 'draft' : 'open') : 'closed';
      var sub = reopening ? 'reopen' : 'close';
      var cmd = 'ord pr ' + sub + ' ' + pr.number + ' --dry-run' + forgeSuffix();
      emitPr(cmd, sub, {
        forge: forge.id,
        action: sub,
        number: pr.number,
        state: pr.state,
        dry_run: true
      });
      renderAllPr();
      announce((reopening ? 'Reopened ' : 'Closed ') + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
    });

    bindClick('pr-ready-btn', function () {
      var forge = getForge();
      var pr = getSelectedPr();
      var toDraft = !pr.draft;
      pr.draft = toDraft;
      pr.state = toDraft ? 'draft' : 'open';
      pr.stackKind = toDraft ? 'draft' : 'secondary';
      pr.stackLabel = toDraft ? 'Draft' : 'Ready';
      var cmd = 'ord pr ready ' + pr.number + (toDraft ? ' --undo' : '') + ' --dry-run' + forgeSuffix();
      emitPr(cmd, 'ready', {
        forge: forge.id,
        action: toDraft ? 'convert_to_draft' : 'mark_ready',
        number: pr.number,
        draft: pr.draft,
        dry_run: true
      });
      renderAllPr();
      announce(
        (toDraft ? 'Converted to draft: ' : 'Marked ready: ') +
          forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.'
      );
    });

    bindClick('pr-status-btn', function () {
      var forge = getForge();
      var repo = getRepoData();
      var pr = getSelectedPr();
      var cmd = 'ord pr status' + forgeSuffix();
      emitPr(cmd, 'status', {
        forge: forge.id,
        repo: forge.repo,
        current_branch: repo.branch,
        active_request: {
          number: pr.number,
          branch: pr.branch,
          state: pr.state,
          review_state: pr.reviewState
        },
        open_count: forge.items.filter(function (it) { return it.state !== 'closed' && it.state !== 'merged'; }).length
      });
      announce('Loaded PR status for ' + forge.repo + '.');
    });

    bindClick('pr-raw-diff-btn', function () {
      var forge = getForge();
      var pr = getSelectedPr();
      var cmd = 'ord pr diff ' + pr.number + forgeSuffix();
      var diffBody =
        '--- a/' + relDiffPath(pr.diffFile) + '\n' +
        '+++ b/' + relDiffPath(pr.diffFile) + '\n' +
        pr.hunkHeader + '\n' +
        pr.diffLines.map(function (l) { return l.sign + l.text; }).join('\n');
      setOutput(cmd, diffBody);
      announce('Displayed raw unified diff for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
    });

    document.addEventListener('ord:working-copy-change', function (e) {
      var detail = (e && e.detail) || {};
      if (detail.repoId && detail.repoId !== state.repoId) setRepository(detail.repoId, { silent: true, workspaceName: detail.workspaceName });
    });
    document.addEventListener('ord:workspace-changed', function (e) {
      var detail = (e && e.detail) || {};
      setRepository(detail.repoId || state.repoId, { silent: true, workspaceName: detail.workspaceName || 'default' });
    });
    outputToolbar = global.OrdPrWorkbenchCli && global.OrdPrWorkbenchCli.bindOutputToolbar ? global.OrdPrWorkbenchCli.bindOutputToolbar({ getLastOutput: function () { return state.lastOutput; }, announce: announce }) : null;
    commentsCtrl = global.OrdPrWorkbenchComments ? global.OrdPrWorkbenchComments.create({ getForge: getForge, getSelectedPr: getSelectedPr, forgeSuffix: forgeSuffix, setOutput: setOutput, emitPr: emitPr, preserveFocus: preserveFocus, announce: announce }) : null;
    if (global.OrdShellBus && global.OrdShellBus.store) {
      var onSyncGate = function () { renderLifecycleBar(getSelectedPr()); };
      var onTrustOrReset = function () { renderAllPr(); };
      global.OrdShellBus.store.subscribe('pr-workbench', 'hosted-policy:sync-changed', onSyncGate);
      global.OrdShellBus.store.subscribe('pr-workbench', 'signer-trust:changed', onTrustOrReset);
      global.OrdShellBus.store.subscribe('pr-workbench', 'store:reset', onTrustOrReset);
    }
    renderAllPr(); renderInitialOutput();
    var cliRunner = global.OrdPrWorkbenchCli ? global.OrdPrWorkbenchCli.create({ getRepoData: getRepoData, getForge: getForge, getSelectedPr: getSelectedPr, getDefaultProof: getDefaultProof, relDiffPath: relDiffPath, setOutput: setOutput, renderAllPr: renderAllPr, announce: function (msg) { if (global.OrdCommandRouter && global.OrdCommandRouter.capturePrAnnounce(msg)) return; announce(msg); } }) : null; if (global.OrdCommandRouter) global.OrdCommandRouter.registerPrAdapter(cliRunner);
    global.OrdPrWorkbench = {
      setRepo: setRepository, setRepository: setRepository, getRepository: function () { return state.repoId; }, render: renderAllPr,
      executeCommand: function (rawCmd) { if (cliRunner) cliRunner.executeCommand(rawCmd); }, resetRepo: resetRepo,
      reset: function () { state = createState(global.ORD_PR_FIXTURES.defaultRepo, 'default'); renderAllPr(); renderInitialOutput(); }
    };
  }

  function initGitBridgeClonePull() {
    var cloneBtn = document.getElementById('preview-clone-btn');
    var pullBtn = document.getElementById('preview-pull-btn');
    var dryCmd = document.getElementById('dry-run-cmd');
    var dryOut = document.getElementById('dry-run-output');
    var feedback = document.getElementById('sync-rail-feedback');

    if (cloneBtn) {
      cloneBtn.addEventListener('click', function () {
        var info = parseRepoId(getShellRepoId());
        var cloneUrl = 'https://github.com/' + info.fullName + '.git';
        var cmd = 'ord clone ' + cloneUrl;
        var out =
          'Planned colocated clone: ' + cloneUrl + ' -> ./' + info.dirName + '\n' +
          '+ init .ord/ colocated store alongside .git/\n' +
          '~ map refs/heads/' + info.branch + ' -> refs/ord/heads/' + info.branch + '\n' +
          'Ready (0 network writes in static preview).';
        if (dryCmd) dryCmd.textContent = '$ ' + cmd;
        if (dryOut) dryOut.textContent = out;
        if (feedback) {
          feedback.innerHTML =
            'Previewed colocated bootstrap for <code class="mono">' +
            escapeHtml(info.fullName) +
            '</code> via <code class="mono">' + escapeHtml(cmd) + '</code>';
        }
        logToCli('$ ' + cmd, out);
        announce('Previewed ord clone colocated bootstrap for ' + info.fullName + '.');
      });
    }

    if (pullBtn) {
      pullBtn.addEventListener('click', function () {
        var info = parseRepoId(getShellRepoId());
        var cmd = 'ord pull --dry-run';
        var out =
          'Dry-run pull from origin/' + info.branch + ' (' + info.fullName + ') -> refs/ord/heads/' + info.branch + '\n' +
          '+ fast-forward 2 upstream commits (a4f9d21..c81e04f)\n' +
          '~ refs/heads/' + info.branch + ' == refs/ord/heads/' + info.branch + ' (0 conflicts, 0 objects written)';
        if (dryCmd) dryCmd.textContent = '$ ' + cmd;
        if (dryOut) dryOut.textContent = out;
        if (feedback) {
          feedback.innerHTML =
            'Previewed upstream sync for <code class="mono">' +
            escapeHtml(info.fullName + '@' + info.branch) +
            '</code> via <code class="mono">ord pull --dry-run</code>';
        }
        logToCli('$ ' + cmd, out);
        announce('Previewed ord pull --dry-run upstream synchronization for ' + info.fullName + '.');
      });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () { initPrWorkbench(); initGitBridgeClonePull(); });
  } else { initPrWorkbench(); initGitBridgeClonePull(); }
})(window);
