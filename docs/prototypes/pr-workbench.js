/* Interactive controller for #view-pr-workbench (multi-forge stacked PR/MR workflow)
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

  function mountPrWorkbenchShell() {
    var root = document.getElementById('pr-workbench-root');
    if (!root || root.children.length > 0) return;
    root.innerHTML =
      '<div class="pr-workbench-grid wb-grid">' +
        '<aside class="card" aria-label="Pull requests list">' +
          '<div class="card-header"><h2 class="panel-heading">Pull Requests</h2><span class="mono text-muted" style="font-size: 11px;">ord pr list</span></div>' +
          '<div class="card-section"><div class="pr-forge-toggle" role="group" aria-label="Forge selector">' +
            '<button type="button" class="pr-forge-btn" id="pr-forge-github-btn" aria-pressed="true">GitHub (gh)</button>' +
            '<button type="button" class="pr-forge-btn" id="pr-forge-gitlab-btn" aria-pressed="false">GitLab (glab)</button>' +
          '</div></div>' +
          '<div class="pr-list" id="pr-list-container" role="region" aria-label="Stacked pull requests"></div>' +
        '</aside>' +
        '<div class="pr-center-col">' +
          '<section class="card" aria-label="Pull request summary and rehearsal"><div class="card-section">' +
            '<div class="card-header" style="padding: 0; border-bottom: none;">' +
              '<h2 class="panel-heading" id="pr-detail-title">PR #1786 · Multi-forge PR workflow</h2>' +
              '<span class="code-chip" id="pr-view-cmd-chip">ord pr view 1786</span>' +
            '</div>' +
            '<div class="pr-rehearsal-strip" id="pr-rehearsal-strip">' +
              '<span id="pr-rehearsal-text">ord rehearse pr 1786: Clean merge into main (0 conflicts, 0 objects written)</span>' +
              '<button type="button" class="btn btn-xs" id="pr-rehearse-btn">Rehearse</button>' +
            '</div>' +
          '</div></section>' +
          '<section class="card" aria-label="Pull request diff and proof bundle">' +
            '<div class="card-header"><h2 class="panel-heading mono" id="pr-diff-file" style="font-size: 12.5px;">M src/auth/token.rs</h2><span class="mono text-muted" id="pr-diff-stat" style="font-size: 11px;">+12 -4</span></div>' +
            '<div class="pr-diff-hunk-bar" id="pr-diff-hunk"></div>' +
            '<div class="pr-diff-lines wb-2d-scroll" id="pr-diff-lines" tabindex="0" role="region" aria-label="Pull request unified diff"></div>' +
            '<div class="pr-proof-row" id="pr-proof-summary"></div>' +
          '</section>' +
        '</div>' +
        '<aside class="card" aria-label="PR actions and stack inspector">' +
          '<div class="card-header"><h2 class="panel-heading">PR Actions &amp; Stack</h2><span class="mono text-muted" style="font-size: 11px;">ord pr create</span></div>' +
          '<div class="card-section"><h3 class="section-label">CREATE STACKED PR</h3><div class="pr-option-list">' +
            '<label class="pr-option-label"><input type="checkbox" id="pr-opt-stack" checked><span>--stack</span></label>' +
            '<label class="pr-option-label"><input type="checkbox" id="pr-opt-attach-proof" checked><span id="pr-attach-proof-label">--attach-proof (pcc_8f2a9c41.ocp)</span></label>' +
            '<label class="pr-option-label"><input type="checkbox" id="pr-opt-draft"><span>--draft</span></label>' +
          '</div></div>' +
          '<div class="card-section"><h3 class="section-label">REVIEW &amp; MERGE</h3><div class="mt-2">' +
            '<button type="button" class="btn btn-primary btn-full" id="pr-approve-btn">Approve (ord pr review 1786 --approve)</button>' +
            '<div class="pr-review-grid">' +
              '<button type="button" class="btn btn-sm" id="pr-request-changes-btn">Request Changes</button>' +
              '<button type="button" class="btn btn-sm" id="pr-merge-btn">Merge PR</button>' +
            '</div>' +
            '<button type="button" class="btn btn-sm btn-full mt-2" id="pr-comment-btn">Leave Review Comment</button>' +
          '</div></div>' +
          '<div class="card-section"><h3 class="section-label">CLI PREVIEW</h3>' +
            '<div class="pr-cli-preview-box" id="pr-cli-preview">$ ord pr create --stack --attach-proof --proof .ord/proofs/pcc_8f2a9c41.ocp</div>' +
            '<div class="action-row-end"><button type="button" class="btn btn-sm" id="pr-refresh-btn">Refresh</button><button type="button" class="btn btn-sm btn-primary" id="pr-run-cmd-btn">Run Command</button></div>' +
          '</div>' +
        '</aside>' +
      '</div>' +
      '<section class="card pr-output-strip" aria-label="Pull request CLI output">' +
        '<div class="card-header"><h2 class="section-label">PR CLI OUTPUT</h2><span class="code-chip" id="pr-cli-output-cmd">ord pr view 1786</span></div>' +
        '<pre class="pr-output-pre" id="pr-cli-output-pre"></pre>' +
      '</section>';
  }

  function initPrWorkbench() {
    var panel = document.getElementById('view-pr-workbench');
    if (!panel || !global.ORD_PR_FIXTURES) return;
    mountPrWorkbenchShell();

    var state = null;

    function createState() {
      var data = cloneData(global.ORD_PR_FIXTURES);
      return {
        data: data,
        forge: data.defaultForge || 'github',
        selectedNumber: data.forges[data.defaultForge || 'github'].defaultId,
        opts: {
          stack: true,
          attachProof: true,
          draft: false
        },
        previewMode: 'create',
        lastOutput: ''
      };
    }

    state = createState();

    function getForge() {
      return state.data.forges[state.forge] || state.data.forges.github;
    }

    function getSelectedPr() {
      var forge = getForge();
      var found = forge.items.find(function (item) {
        return item.number === state.selectedNumber;
      });
      return found || forge.items[0];
    }

    function buildCreateCommand() {
      var pr = getSelectedPr();
      var parts = ['ord', 'pr', 'create'];
      if (state.opts.stack) parts.push('--stack');
      if (state.opts.attachProof) {
        parts.push('--attach-proof');
        parts.push('--proof');
        parts.push(pr && pr.proofPath ? pr.proofPath : '.ord/proofs/pcc_8f2a9c41.ocp');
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
      var parts = ['ord', 'pr', 'merge', String(pr.number), '--dry-run'];
      if (state.forge === 'gitlab') {
        parts.push('--forge');
        parts.push('gitlab');
      }
      return parts.join(' ');
    }

    function getPreviewCommand() {
      if (state.previewMode === 'approve') return buildReviewCommand('--approve');
      if (state.previewMode === 'request-changes') return buildReviewCommand('--request-changes');
      if (state.previewMode === 'comment') return buildReviewCommand('--comment');
      if (state.previewMode === 'merge') return buildMergeCommand();
      return buildCreateCommand();
    }

    function setOutput(cmd, payload) {
      var outText = typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2);
      state.lastOutput = '$ ' + cmd + '\n' + outText;
      var pre = document.getElementById('pr-cli-output-pre');
      var cmdBadge = document.getElementById('pr-cli-output-cmd');
      if (pre) pre.textContent = state.lastOutput;
      if (cmdBadge) cmdBadge.textContent = cmd;
      logToCli('$ ' + cmd, outText);
    }

    function renderForgeToggle() {
      var ghBtn = document.getElementById('pr-forge-github-btn');
      var glBtn = document.getElementById('pr-forge-gitlab-btn');
      if (ghBtn) ghBtn.setAttribute('aria-pressed', state.forge === 'github' ? 'true' : 'false');
      if (glBtn) glBtn.setAttribute('aria-pressed', state.forge === 'gitlab' ? 'true' : 'false');
    }

    function renderPrList() {
      var listEl = document.getElementById('pr-list-container');
      if (!listEl) return;
      var forge = getForge();
      listEl.innerHTML = forge.items
        .map(function (item) {
          var isSelected = item.number === state.selectedNumber;
          var pillClass =
            item.stackKind === 'primary'
              ? 'pr-stack-pill is-primary'
              : item.stackKind === 'draft'
                ? 'pr-stack-pill is-draft'
                : 'pr-stack-pill';
          var proofClass = item.proofVerified ? 'pr-proof-tag is-verified' : 'pr-proof-tag';
          var proofText = item.proofVerified ? '.ocp verified' : 'No proof';
          var statusSuffix =
            item.state === 'merged'
              ? ' · merged'
              : item.reviewState === 'approved'
                ? ' · approved'
                : item.reviewState === 'changes_requested'
                  ? ' · changes'
                  : '';
          return (
            '<button type="button" class="pr-list-item" data-pr-number="' +
            item.number +
            '" aria-pressed="' +
            (isSelected ? 'true' : 'false') +
            '">' +
            '<span class="pr-list-item-head">' +
            escapeHtml(forge.itemPrefix + item.number + ' · ' + item.branch + statusSuffix) +
            '</span>' +
            '<span class="pr-list-item-meta">' +
            '<span class="' +
            pillClass +
            '">' +
            escapeHtml(item.stackLabel) +
            '</span>' +
            '<span class="' +
            proofClass +
            '">' +
            escapeHtml(proofText) +
            '</span>' +
            '</span>' +
            '</button>'
          );
        })
        .join('');

      listEl.querySelectorAll('.pr-list-item').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var num = parseInt(btn.getAttribute('data-pr-number'), 10);
          selectPr(num, true);
        });
      });
    }

    function renderDetailPane() {
      var forge = getForge();
      var pr = getSelectedPr();
      if (!pr) return;

      var titleEl = document.getElementById('pr-detail-title');
      var viewCmdEl = document.getElementById('pr-view-cmd-chip');
      var rehearsalStrip = document.getElementById('pr-rehearsal-strip');
      var rehearsalText = document.getElementById('pr-rehearsal-text');
      var diffFileEl = document.getElementById('pr-diff-file');
      var diffStatEl = document.getElementById('pr-diff-stat');
      var diffHunkEl = document.getElementById('pr-diff-hunk');
      var diffLinesEl = document.getElementById('pr-diff-lines');
      var proofRowEl = document.getElementById('pr-proof-summary');
      var attachProofText = document.getElementById('pr-attach-proof-label');

      var viewCmd =
        'ord pr view ' + pr.number + (state.forge === 'gitlab' ? ' --forge gitlab' : '');
      var rehearseCmd =
        'ord rehearse pr ' + pr.number + (state.forge === 'gitlab' ? ' --forge gitlab' : '');

      if (titleEl) {
        titleEl.textContent = forge.itemTerm + ' ' + forge.itemPrefix + pr.number + ' · ' + pr.title;
      }
      if (viewCmdEl) viewCmdEl.textContent = viewCmd;
      if (rehearsalStrip) {
        rehearsalStrip.classList.toggle('is-warn', !pr.rehearsal.clean);
      }
      if (rehearsalText) {
        rehearsalText.textContent = rehearseCmd + ': ' + pr.rehearsal.summary;
      }
      if (diffFileEl) diffFileEl.textContent = pr.diffFile;
      if (diffStatEl) diffStatEl.textContent = pr.diffStat;
      if (diffHunkEl) diffHunkEl.textContent = pr.hunkHeader;
      if (diffLinesEl) {
        diffLinesEl.innerHTML = pr.diffLines
          .map(function (line) {
            var cls =
              line.type === 'add'
                ? 'pr-diff-line is-add'
                : line.type === 'del'
                  ? 'pr-diff-line is-del'
                  : 'pr-diff-line';
            return (
              '<div class="' +
              cls +
              '">' +
              '<span class="pr-diff-num">' +
              line.num +
              '</span>' +
              '<span class="pr-diff-sign">' +
              escapeHtml(line.sign) +
              '</span>' +
              '<span class="pr-diff-code">' +
              escapeHtml(line.text) +
              '</span>' +
              '</div>'
            );
          })
          .join('');
      }
      if (proofRowEl) {
        if (pr.proofFile) {
          proofRowEl.innerHTML =
            'Proof bundle: <strong>' +
            escapeHtml(pr.proofFile) +
            '</strong> (' +
            escapeHtml(pr.proofSummary) +
            ')';
        } else {
          proofRowEl.textContent = 'Proof bundle: none attached (' + pr.proofSummary + ')';
        }
      }
      if (attachProofText) {
        attachProofText.textContent =
          '--attach-proof (' + (pr.proofFile || 'pcc_8f2a9c41.ocp') + ')';
      }
      var approveBtnEl = document.getElementById('pr-approve-btn');
      if (approveBtnEl) {
        approveBtnEl.textContent = 'Approve (ord pr review ' + pr.number + ' --approve)';
      }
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
      renderForgeToggle();
      renderPrList();
      renderDetailPane();
      renderInspector();
    }

    function selectForge(forgeId) {
      if (!state.data.forges[forgeId]) return;
      state.forge = forgeId;
      var forge = getForge();
      state.selectedNumber = forge.defaultId;
      state.previewMode = 'create';
      renderAllPr();
      var listCmd = 'ord pr list --forge ' + forge.id + ' --json';
      setOutput(listCmd, {
        forge: forge.id,
        cli: forge.cli,
        repo: forge.repo,
        count: forge.items.length,
        requests: forge.items.map(function (it) {
          return {
            number: it.number,
            branch: it.branch,
            base: it.base,
            stack: it.stackLabel,
            proof_verified: it.proofVerified
          };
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
      renderAllPr();
      if (emitLog) {
        var viewCmd =
          'ord pr view ' + pr.number + (state.forge === 'gitlab' ? ' --forge gitlab' : '');
        setOutput(viewCmd, {
          forge: forge.id,
          number: pr.number,
          title: pr.title,
          head: pr.branch,
          base: pr.base,
          stack: pr.stackLabel,
          proof_bundle: pr.proofPath,
          rehearsal: pr.rehearsal
        });
        announce(
          'Selected ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + ' ' + pr.title + '.'
        );
      }
    }

    function runPreviewedCommand() {
      var forge = getForge();
      var pr = getSelectedPr();
      var cmd = getPreviewCommand();

      if (state.previewMode === 'approve') {
        pr.reviewState = 'approved';
        setOutput(cmd, {
          forge: forge.id,
          action: 'approve',
          number: pr.number,
          review_state: 'approved',
          proof_verified: pr.proofVerified
        });
        announce('Approved ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
      } else if (state.previewMode === 'request-changes') {
        pr.reviewState = 'changes_requested';
        setOutput(cmd, {
          forge: forge.id,
          action: 'request_changes',
          number: pr.number,
          review_state: 'changes_requested'
        });
        announce(
          'Requested changes on ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.'
        );
      } else if (state.previewMode === 'comment') {
        setOutput(cmd, {
          forge: forge.id,
          action: 'comment',
          number: pr.number,
          body: 'Verified proof receipt locally'
        });
        announce('Posted review comment on ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
      } else if (state.previewMode === 'merge') {
        pr.state = 'merged';
        setOutput(cmd, {
          forge: forge.id,
          action: 'merge_dry_run',
          number: pr.number,
          target_base: pr.base,
          rehearsal_clean: pr.rehearsal.clean,
          objects_written: 0
        });
        announce('Previewed merge for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
      } else {
        setOutput(cmd, {
          forge: forge.id,
          cli: forge.cli,
          repo: forge.repo,
          stack: state.opts.stack,
          draft: state.opts.draft,
          attach_proof: state.opts.attachProof,
          proof_bundle: state.opts.attachProof ? pr.proofPath || '.ord/proofs/pcc_8f2a9c41.ocp' : null,
          planned_requests: state.opts.stack ? [pr.base, pr.branch] : [pr.branch]
        });
        announce('Previewed ' + cmd + ' for ' + forge.label + '.');
      }

      renderAllPr();
    }

    var ghBtn = document.getElementById('pr-forge-github-btn');
    var glBtn = document.getElementById('pr-forge-gitlab-btn');
    if (ghBtn) ghBtn.addEventListener('click', function () { selectForge('github'); });
    if (glBtn) glBtn.addEventListener('click', function () { selectForge('gitlab'); });

    var stackCb = document.getElementById('pr-opt-stack');
    var proofCb = document.getElementById('pr-opt-attach-proof');
    var draftCb = document.getElementById('pr-opt-draft');
    if (stackCb) {
      stackCb.addEventListener('change', function () {
        state.opts.stack = stackCb.checked;
        state.previewMode = 'create';
        renderInspector();
      });
    }
    if (proofCb) {
      proofCb.addEventListener('change', function () {
        state.opts.attachProof = proofCb.checked;
        state.previewMode = 'create';
        renderInspector();
      });
    }
    if (draftCb) {
      draftCb.addEventListener('change', function () {
        state.opts.draft = draftCb.checked;
        state.previewMode = 'create';
        renderInspector();
      });
    }

    var approveBtn = document.getElementById('pr-approve-btn');
    var changesBtn = document.getElementById('pr-request-changes-btn');
    var commentBtn = document.getElementById('pr-comment-btn');
    var mergeBtn = document.getElementById('pr-merge-btn');
    var refreshBtn = document.getElementById('pr-refresh-btn');
    var runBtn = document.getElementById('pr-run-cmd-btn');
    var rehearseBtn = document.getElementById('pr-rehearse-btn');

    if (approveBtn) {
      approveBtn.addEventListener('click', function () {
        state.previewMode = 'approve';
        runPreviewedCommand();
      });
    }
    if (changesBtn) {
      changesBtn.addEventListener('click', function () {
        state.previewMode = 'request-changes';
        runPreviewedCommand();
      });
    }
    if (commentBtn) {
      commentBtn.addEventListener('click', function () {
        state.previewMode = 'comment';
        runPreviewedCommand();
      });
    }
    if (mergeBtn) {
      mergeBtn.addEventListener('click', function () {
        state.previewMode = 'merge';
        runPreviewedCommand();
      });
    }
    if (refreshBtn) {
      refreshBtn.addEventListener('click', function () {
        state.previewMode = 'create';
        renderInspector();
        announce('Refreshed PR command preview: ' + getPreviewCommand());
      });
    }
    if (runBtn) {
      runBtn.addEventListener('click', function () {
        runPreviewedCommand();
      });
    }
    if (rehearseBtn) {
      rehearseBtn.addEventListener('click', function () {
        var forge = getForge();
        var pr = getSelectedPr();
        var cmd =
          'ord rehearse pr ' + pr.number + (state.forge === 'gitlab' ? ' --forge gitlab' : '');
        setOutput(cmd, {
          forge: forge.id,
          number: pr.number,
          read_only: true,
          clean_merge: pr.rehearsal.clean,
          conflicts: pr.rehearsal.conflicts,
          objects_written: pr.rehearsal.objectsWritten,
          summary: pr.rehearsal.summary
        });
        announce('Rehearsed ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + ': ' + pr.rehearsal.summary);
      });
    }

    renderAllPr();
    var initialPr = getSelectedPr();
    var pre = document.getElementById('pr-cli-output-pre');
    if (pre && initialPr) {
      pre.textContent =
        '$ ord pr view ' +
        initialPr.number +
        '\n' +
        JSON.stringify(
          {
            forge: state.forge,
            number: initialPr.number,
            title: initialPr.title,
            stack: initialPr.stackLabel,
            proof_bundle: initialPr.proofPath,
            rehearsal: initialPr.rehearsal
          },
          null,
          2
        );
    }

    global.OrdPrWorkbench = {
      reset: function () {
        state = createState();
        renderAllPr();
        var pr = getSelectedPr();
        var outPre = document.getElementById('pr-cli-output-pre');
        var outCmd = document.getElementById('pr-cli-output-cmd');
        if (outCmd && pr) outCmd.textContent = 'ord pr view ' + pr.number;
        if (outPre && pr) {
          outPre.textContent =
            '$ ord pr view ' +
            pr.number +
            '\n' +
            JSON.stringify(
              {
                forge: state.forge,
                number: pr.number,
                title: pr.title,
                stack: pr.stackLabel,
                proof_bundle: pr.proofPath,
                rehearsal: pr.rehearsal
              },
              null,
              2
            );
        }
      }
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
        var cmd = 'ord clone https://github.com/my-team/app-repo.git';
        var out =
          'Planned colocated clone: https://github.com/my-team/app-repo.git -> ./app-repo\n' +
          '+ init .ord/ colocated store alongside .git/\n' +
          '~ map refs/heads/main -> refs/ord/heads/main\n' +
          'Ready (0 network writes in static preview).';
        if (dryCmd) dryCmd.textContent = '$ ' + cmd;
        if (dryOut) dryOut.textContent = out;
        if (feedback) {
          feedback.innerHTML =
            'Previewed colocated bootstrap via <code class="mono">ord clone</code>';
        }
        logToCli('$ ' + cmd, out);
        announce('Previewed ord clone colocated bootstrap.');
      });
    }

    if (pullBtn) {
      pullBtn.addEventListener('click', function () {
        var cmd = 'ord pull --dry-run';
        var out =
          'Dry-run pull from origin/main -> refs/ord/heads/main\n' +
          '+ fast-forward 2 upstream commits (a4f9d21..c81e04f)\n' +
          '~ refs/heads/main == refs/ord/heads/main (0 conflicts, 0 objects written)';
        if (dryCmd) dryCmd.textContent = '$ ' + cmd;
        if (dryOut) dryOut.textContent = out;
        if (feedback) {
          feedback.innerHTML =
            'Previewed upstream sync via <code class="mono">ord pull --dry-run</code>';
        }
        logToCli('$ ' + cmd, out);
        announce('Previewed ord pull --dry-run upstream synchronization.');
      });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () {
      initPrWorkbench();
      initGitBridgeClonePull();
    });
  } else {
    initPrWorkbench();
    initGitBridgeClonePull();
  }
})(window);
