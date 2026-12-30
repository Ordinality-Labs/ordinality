/* Local CLI replay & execution helper for #view-pr-workbench.
 * Loaded before pr-workbench.js and bound via create(ctx).
 */
(function (global) {
  'use strict';

  function tokenizeCommand(raw) {
    var tokens = [];
    var current = '';
    var quote = null;
    for (var i = 0; i < raw.length; i += 1) {
      var ch = raw[i];
      if (quote) {
        if (ch === '\\' && i + 1 < raw.length && raw[i + 1] === quote) {
          current += raw[i + 1];
          i += 1;
        } else if (ch === quote) {
          quote = null;
        } else {
          current += ch;
        }
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (/\s/.test(ch)) {
        if (current) {
          tokens.push(current);
          current = '';
        }
      } else {
        current += ch;
      }
    }
    if (current) tokens.push(current);
    return tokens;
  }

  function readFlagValue(args, flag) {
    var prefix = flag + '=';
    for (var i = 0; i < args.length; i += 1) {
      if (args[i] === flag && i + 1 < args.length) return args[i + 1];
      if (args[i].indexOf(prefix) === 0) return args[i].slice(prefix.length);
    }
    return null;
  }

  function hasFlag(args, flag) {
    return args.indexOf(flag) !== -1;
  }

  function extractPrNumber(args) {
    var valueFlags = { '--forge': true, '--proof': true, '--body': true, '--path': true, '--line': true, '--title': true };
    for (var i = 0; i < args.length; i += 1) {
      var tok = args[i];
      if (valueFlags[tok]) {
        i += 1;
        continue;
      }
      if (tok.indexOf('-') === 0) continue;
      var cleaned = tok.replace(/^[#!]/, '');
      if (/^\d+$/.test(cleaned)) return parseInt(cleaned, 10);
    }
    return null;
  }

  function create(ctx) {
    function resolveForge(args) {
      var repo = ctx.getRepoData();
      var reqForge = readFlagValue(args, '--forge');
      if (reqForge && repo.forges[reqForge]) return repo.forges[reqForge];
      return ctx.getForge();
    }

    function resolvePr(forge, num) {
      if (num === null) return ctx.getSelectedPr();
      var found = forge.items.find(function (it) { return it.number === num; });
      if (found) return found;
      return null;
    }

    function resolveForgeAndPr(args, explicitForgeFlag) {
      var forge = resolveForge(args);
      var num = extractPrNumber(args);
      var pr = resolvePr(forge, num);
      if (!pr && num !== null && !explicitForgeFlag) {
        var repo = ctx.getRepoData();
        var keys = Object.keys(repo.forges || {});
        for (var i = 0; i < keys.length; i += 1) {
          var candidate = repo.forges[keys[i]];
          var hit = candidate.items.find(function (it) { return it.number === num; });
          if (hit) return { forge: candidate, pr: hit, num: num };
        }
      }
      return { forge: forge, pr: pr, num: num };
    }

    function reportNotFound(fullCmd, forge, num) {
      var msg =
        'error: no ' +
        forge.itemTerm +
        ' ' +
        forge.itemPrefix +
        num +
        ' found in ' +
        forge.repo +
        ' (' +
        forge.id +
        ').';
      ctx.setOutput(fullCmd, msg);
      ctx.announce(msg);
    }

    function executeCommand(rawCmd) {
      var trimmed = String(rawCmd || '').trim().replace(/^\$\s*/, '');
      if (!trimmed) return;
      var tokens = tokenizeCommand(trimmed);
      if (tokens.length === 0) return;

      var idx = tokens[0] === 'ord' ? 1 : 0;
      var head = tokens[idx] || '';
      var rest = tokens.slice(idx + 1);
      var fullCmd = tokens[0] === 'ord' ? trimmed : 'ord ' + trimmed;
      var explicitForge = Boolean(readFlagValue(rest, '--forge'));

      if (head === 'rehearse') {
        var rehearseSub = rest[0] || '';
        var rehearseArgs = rehearseSub === 'pr' ? rest.slice(1) : rest;
        var resolved = resolveForgeAndPr(rehearseArgs, explicitForge);
        if (!resolved.pr) {
          reportNotFound(fullCmd, resolved.forge, resolved.num);
          return;
        }
        var rPr = resolved.pr;
        ctx.setOutput(
          fullCmd,
          global.OrdCliEnvelope.buildRehearsePr(
            {
              forge: resolved.forge.id,
              repo: resolved.forge.repo,
              number: rPr.number,
              read_only: true,
              clean_merge: rPr.rehearsal.clean,
              conflicts: rPr.rehearsal.conflicts,
              objects_written: rPr.rehearsal.objectsWritten,
              summary: rPr.rehearsal.summary
            },
            { pretty: true }
          )
        );
        ctx.announce(
          'Rehearsed ' +
            resolved.forge.itemTerm +
            ' ' +
            resolved.forge.itemPrefix +
            rPr.number +
            ': ' +
            rPr.rehearsal.summary
        );
        return;
      }

      if (head !== 'pr') {
        var unsupported = 'error: unsupported workbench command "' + fullCmd + '".';
        ctx.setOutput(fullCmd, unsupported);
        ctx.announce(unsupported);
        return;
      }

      var sub = rest[0] || 'list';
      var args = rest.slice(1);
      var repo = ctx.getRepoData();
      var target = resolveForgeAndPr(args, explicitForge);
      var forge = target.forge;
      var pr = target.pr;

      if (sub === 'list') {
        ctx.setOutput(
          fullCmd,
          global.OrdCliEnvelope.buildPr(
            'list',
            {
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
            },
            { pretty: true }
          )
        );
        ctx.announce('Listed ' + forge.items.length + ' requests for ' + forge.repo + ' (' + forge.label + ').');
        return;
      }

      if (sub === 'create') {
        var activePr = pr || forge.items[0];
        var useStack = hasFlag(args, '--stack');
        var useDraft = hasFlag(args, '--draft');
        var useProof = hasFlag(args, '--attach-proof') || Boolean(readFlagValue(args, '--proof'));
        var proofPath =
          readFlagValue(args, '--proof') ||
          (activePr && activePr.proofPath) ||
          ctx.getDefaultProof(forge).path;
        ctx.setOutput(
          fullCmd,
          global.OrdCliEnvelope.buildPr(
            'create',
            {
              forge: forge.id,
              cli: forge.cli,
              repo: forge.repo,
              stack: useStack,
              draft: useDraft,
              attach_proof: useProof,
              proof_bundle: useProof ? proofPath : null,
              planned_requests: useStack ? [activePr.base, activePr.branch] : [activePr.branch]
            },
            { pretty: true }
          )
        );
        ctx.announce('Previewed ' + fullCmd + ' for ' + forge.label + '.');
        return;
      }

      if (sub === 'check') {
        ctx.setOutput(
          fullCmd,
          global.OrdCliEnvelope.buildPr(
            'check',
            {
              repo: forge.repo,
              stack_size: forge.items.length,
              read_only: true,
              branches: forge.items.map(function (it) {
                return {
                  number: it.number,
                  branch: it.branch,
                  rehearsal_clean: it.rehearsal.clean,
                  proof_verified: it.proofVerified,
                  verdict: it.rehearsal.clean && it.proofVerified ? 'ready' : 'blocked'
                };
              })
            },
            { pretty: true }
          )
        );
        ctx.announce('Ran read-only stack readiness check for ' + forge.repo + '.');
        return;
      }

      if (sub === 'sync') {
        ctx.setOutput(
          fullCmd,
          global.OrdCliEnvelope.buildPr(
            'sync',
            {
              forge: forge.id,
              repo: forge.repo,
              base: repo.branch,
              dry_run: true,
              rebased_branches: forge.items.map(function (it) { return it.branch; }),
              objects_written: 0
            },
            { pretty: true }
          )
        );
        ctx.announce('Previewed stack sync for ' + forge.repo + '.');
        return;
      }

      if (sub === 'status') {
        var statusPr = pr || forge.items[0];
        ctx.setOutput(
          fullCmd,
          global.OrdCliEnvelope.buildPr(
            'status',
            {
              forge: forge.id,
              repo: forge.repo,
              current_branch: repo.branch,
              active_request: {
                number: statusPr.number,
                branch: statusPr.branch,
                state: statusPr.state,
                review_state: statusPr.reviewState
              },
              open_count: forge.items.filter(function (it) {
                return it.state !== 'closed' && it.state !== 'merged';
              }).length
            },
            { pretty: true }
          )
        );
        ctx.announce('Loaded PR status for ' + forge.repo + '.');
        return;
      }

      if (!pr) {
        reportNotFound(fullCmd, forge, target.num);
        return;
      }

      if (sub === 'view') {
        ctx.setOutput(
          fullCmd,
          global.OrdCliEnvelope.buildPr(
            'view',
            {
              forge: forge.id,
              repo: forge.repo,
              number: pr.number,
              title: pr.title,
              head: pr.branch,
              base: pr.base,
              stack: pr.stackLabel,
              proof_bundle: pr.proofPath,
              rehearsal: pr.rehearsal
            },
            { pretty: true }
          )
        );
        ctx.announce('Viewed ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + ' ' + pr.title + '.');
        return;
      }

      if (sub === 'checks') {
        ctx.setOutput(
          fullCmd,
          global.OrdCliEnvelope.buildPr(
            'checks',
            {
              forge: forge.id,
              repo: forge.repo,
              number: pr.number,
              checks: pr.checks || []
            },
            { pretty: true }
          )
        );
        ctx.announce('Loaded CI checks for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
        return;
      }

      if (sub === 'comments') {
        var unresolvedFlag = hasFlag(args, '--unresolved');
        var allComments = global.OrdPrWorkbenchComments
          ? global.OrdPrWorkbenchComments.ensureComments(pr)
          : pr.reviewComments || [];
        var visibleComments = unresolvedFlag
          ? allComments.filter(function (c) { return !c.resolved; })
          : allComments;
        ctx.setOutput(
          fullCmd,
          global.OrdCliEnvelope.buildPr(
            'comments',
            {
              forge: forge.id,
              repo: forge.repo,
              number: pr.number,
              unresolved_only: unresolvedFlag,
              count: visibleComments.length,
              comments: visibleComments
            },
            { pretty: true }
          )
        );
        ctx.announce(
          'Loaded ' +
            visibleComments.length +
            ' review comment' +
            (visibleComments.length === 1 ? '' : 's') +
            ' for ' +
            forge.itemTerm +
            ' ' +
            forge.itemPrefix +
            pr.number +
            '.'
        );
        return;
      }

      if (sub === 'review') {
        var body = readFlagValue(args, '--body') || 'Verified proof receipt locally';
        var pathArg = readFlagValue(args, '--path');
        var lineArg = readFlagValue(args, '--line');
        if (hasFlag(args, '--approve')) {
          pr.reviewState = 'approved';
          ctx.setOutput(
            fullCmd,
            global.OrdCliEnvelope.buildPr(
              'review',
              {
                forge: forge.id,
                action: 'approve',
                number: pr.number,
                review_state: 'approved',
                proof_verified: pr.proofVerified
              },
              { pretty: true }
            )
          );
          ctx.renderAllPr();
          ctx.announce('Approved ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
          return;
        }
        if (hasFlag(args, '--request-changes')) {
          pr.reviewState = 'changes_requested';
          ctx.setOutput(
            fullCmd,
            global.OrdCliEnvelope.buildPr(
              'review',
              {
                forge: forge.id,
                action: 'request_changes',
                number: pr.number,
                review_state: 'changes_requested'
              },
              { pretty: true }
            )
          );
          ctx.renderAllPr();
          ctx.announce('Requested changes on ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
          return;
        }
        var reviewPayload = {
          forge: forge.id,
          action: pathArg && lineArg ? 'inline_comment' : 'comment',
          number: pr.number,
          body: body
        };
        if (pathArg) reviewPayload.path = pathArg;
        if (lineArg) reviewPayload.line = parseInt(lineArg, 10) || lineArg;
        ctx.setOutput(fullCmd, global.OrdCliEnvelope.buildPr('review', reviewPayload, { pretty: true }));
        ctx.announce('Posted review comment on ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
        return;
      }

      if (sub === 'merge') {
        ctx.setOutput(
          fullCmd,
          global.OrdCliEnvelope.buildPr(
            'merge',
            {
              forge: forge.id,
              action: 'merge_dry_run',
              number: pr.number,
              target_base: pr.base,
              rehearsal_clean: pr.rehearsal.clean,
              objects_written: 0
            },
            { pretty: true }
          )
        );
        ctx.announce('Previewed merge for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
        return;
      }

      if (sub === 'checkout') {
        ctx.setOutput(
          fullCmd,
          global.OrdCliEnvelope.buildPr(
            'checkout',
            {
              forge: forge.id,
              repo: forge.repo,
              number: pr.number,
              branch: pr.branch,
              dry_run: true,
              colocated_sync: 'planned'
            },
            { pretty: true }
          )
        );
        ctx.announce('Previewed checkout for ' + pr.branch + '.');
        return;
      }

      if (sub === 'edit') {
        var nextTitle = readFlagValue(args, '--title');
        if (nextTitle) pr.title = nextTitle;
        ctx.setOutput(
          fullCmd,
          global.OrdCliEnvelope.buildPr(
            'edit',
            {
              forge: forge.id,
              number: pr.number,
              title: pr.title,
              dry_run: true
            },
            { pretty: true }
          )
        );
        ctx.renderAllPr();
        ctx.announce('Updated title for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
        return;
      }

      if (sub === 'close' || sub === 'reopen') {
        pr.state = sub === 'reopen' ? (pr.draft ? 'draft' : 'open') : 'closed';
        ctx.setOutput(
          fullCmd,
          global.OrdCliEnvelope.buildPr(
            sub,
            {
              forge: forge.id,
              action: sub,
              number: pr.number,
              state: pr.state,
              dry_run: true
            },
            { pretty: true }
          )
        );
        ctx.renderAllPr();
        ctx.announce((sub === 'reopen' ? 'Reopened ' : 'Closed ') + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
        return;
      }

      if (sub === 'ready') {
        var toDraft = hasFlag(args, '--undo');
        pr.draft = toDraft;
        pr.state = toDraft ? 'draft' : 'open';
        pr.stackKind = toDraft ? 'draft' : 'secondary';
        pr.stackLabel = toDraft ? 'Draft' : 'Ready';
        ctx.setOutput(
          fullCmd,
          global.OrdCliEnvelope.buildPr(
            'ready',
            {
              forge: forge.id,
              action: toDraft ? 'convert_to_draft' : 'mark_ready',
              number: pr.number,
              draft: pr.draft,
              dry_run: true
            },
            { pretty: true }
          )
        );
        ctx.renderAllPr();
        ctx.announce(
          (toDraft ? 'Converted to draft: ' : 'Marked ready: ') +
            forge.itemTerm +
            ' ' +
            forge.itemPrefix +
            pr.number +
            '.'
        );
        return;
      }

      if (sub === 'diff') {
        var diffPath = ctx.relDiffPath(pr.diffFile);
        var diffBody =
          '--- a/' + diffPath + '\n' +
          '+++ b/' + diffPath + '\n' +
          pr.hunkHeader + '\n' +
          pr.diffLines.map(function (l) { return l.sign + l.text; }).join('\n');
        ctx.setOutput(fullCmd, diffBody);
        ctx.announce('Displayed raw unified diff for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
        return;
      }

      var errMsg =
        'error: unknown pr subcommand "' +
        sub +
        '". Supported: list, view, create, review, merge, checks, check, comments, sync, checkout, edit, close, reopen, ready, status, diff.';
      ctx.setOutput(fullCmd, errMsg);
      ctx.announce(errMsg);
    }

    return { executeCommand: executeCommand };
  }

  function bindOutputToolbar(ctx) {
    var filterQuery = '';
    var expanded = false;

    function render() {
      var pre = document.getElementById('pr-cli-output-pre');
      var statusEl = document.getElementById('pr-cli-output-status');
      var strip = document.getElementById('pr-output-strip');
      var expandBtn = document.getElementById('pr-cli-output-expand-btn');
      if (strip) strip.classList.toggle('is-expanded', expanded);
      if (expandBtn) {
        expandBtn.setAttribute('aria-expanded', expanded ? 'true' : 'false');
        expandBtn.textContent = expanded ? 'Collapse' : 'Expand';
      }
      if (!pre) return;
      var raw = String(ctx.getLastOutput() || '');
      var q = String(filterQuery || '').trim().toLowerCase();
      if (!q) {
        pre.textContent = raw;
        if (statusEl && statusEl.dataset.sticky !== 'copy') statusEl.textContent = '';
        return;
      }
      var allLines = raw.split('\n');
      var matched = allLines.filter(function (ln) { return ln.toLowerCase().indexOf(q) !== -1; });
      pre.textContent = matched.length ? matched.join('\n') : 'No matching lines for "' + filterQuery.trim() + '".';
      if (statusEl) {
        statusEl.dataset.sticky = 'filter';
        statusEl.textContent = matched.length + '/' + allLines.length + ' lines';
      }
    }

    var filterInput = document.getElementById('pr-cli-output-filter');
    if (filterInput) {
      filterInput.addEventListener('input', function (e) {
        filterQuery = e.target.value || '';
        render();
        var q = filterQuery.trim();
        ctx.announce(q ? 'Filtered PR CLI output for "' + q + '".' : 'Cleared PR CLI output filter.');
      });
    }
    var copyBtn = document.getElementById('pr-cli-output-copy-btn');
    if (copyBtn) {
      copyBtn.addEventListener('click', function () {
        var pre = document.getElementById('pr-cli-output-pre');
        var text = (pre && pre.textContent) || ctx.getLastOutput() || '';
        var statusEl = document.getElementById('pr-cli-output-status');
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          navigator.clipboard.writeText(text).catch(function () {});
        }
        if (statusEl) {
          statusEl.dataset.sticky = 'copy';
          statusEl.textContent = 'Copied output';
        }
        ctx.announce('Copied PR CLI output to clipboard.');
      });
    }
    var expandBtn = document.getElementById('pr-cli-output-expand-btn');
    if (expandBtn) {
      expandBtn.addEventListener('click', function () {
        expanded = !expanded;
        render();
        ctx.announce(expanded ? 'Expanded PR CLI output panel.' : 'Collapsed PR CLI output panel.');
      });
    }

    return {
      render: render,
      onNewOutput: function () {
        var statusEl = document.getElementById('pr-cli-output-status');
        if (statusEl) statusEl.dataset.sticky = '';
        render();
      }
    };
  }

  global.OrdPrWorkbenchCli = { create: create, bindOutputToolbar: bindOutputToolbar };
})(window);
