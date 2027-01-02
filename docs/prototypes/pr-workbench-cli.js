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

  var GITHUB_REPLY_THREAD_MUTATION = 'mutation($threadId:ID!,$body:String!){addPullRequestReviewThreadReply(input:{pullRequestReviewThreadId:$threadId,body:$body}){comment{id}}}';
  var GITHUB_RESOLVE_THREAD_MUTATION = 'mutation($threadId:ID!){resolveReviewThread(input:{threadId:$threadId}){thread{id isResolved}}}';
  var GITHUB_UNRESOLVE_THREAD_MUTATION = 'mutation($threadId:ID!){unresolveReviewThread(input:{threadId:$threadId}){thread{id isResolved}}}';

  function buildThreadCommand(forge, prNumber, action, opts) {
    var o = opts || {};
    var threadId = String(o.threadId || '');
    if (forge && forge.id === 'gitlab') {
      var projectPath = encodeURIComponent(String(forge.repo || ''));
      var base = 'projects/' + projectPath + '/merge_requests/' + prNumber + '/discussions/' + encodeURIComponent(threadId);
      if (action === 'reply') {
        return ['glab', 'api', base + '/notes', '--method', 'POST', '-f', 'body=' + String(o.body || '')];
      }
      return ['glab', 'api', base, '--method', 'PUT', '-F', 'resolved=' + (o.resolved ? 'true' : 'false')];
    }
    if (action === 'reply') {
      return ['gh', 'api', 'graphql', '-f', 'query=' + GITHUB_REPLY_THREAD_MUTATION, '-f', 'threadId=' + threadId, '-f', 'body=' + String(o.body || '')];
    }
    var mutation = o.resolved ? GITHUB_RESOLVE_THREAD_MUTATION : GITHUB_UNRESOLVE_THREAD_MUTATION;
    return ['gh', 'api', 'graphql', '-f', 'query=' + mutation, '-f', 'threadId=' + threadId];
  }

  function buildPrUrl(forge, prNumber) {
    var repo = (forge && forge.repo) || '';
    return forge && forge.id === 'gitlab'
      ? 'https://gitlab.com/' + repo + '/-/merge_requests/' + prNumber
      : 'https://github.com/' + repo + '/pull/' + prNumber;
  }

  function buildPrHeadOid(pr) {
    if (pr && pr.headOid) return String(pr.headOid);
    var m = pr && pr.proofFile ? String(pr.proofFile).match(/([0-9a-f]{8})/i) : null;
    var seed = m ? m[1].toLowerCase() : ('00000000' + String((pr && pr.number) || 0)).slice(-8);
    return seed + 'e0b74d3a1c92f8015a3b6e2d9041c7f2';
  }

  function buildPrUnifiedDiff(pr, relDiffPathFn) {
    if (!pr || !pr.diffFile || !Array.isArray(pr.diffLines)) return null;
    var path = typeof relDiffPathFn === 'function' ? relDiffPathFn(pr.diffFile) : String(pr.diffFile).replace(/^[A-Z]\s+/, '');
    return '--- a/' + path + '\n+++ b/' + path + '\n' + String(pr.hunkHeader || '') + '\n' + pr.diffLines.map(function (l) { return l.sign + l.text; }).join('\n');
  }

  function buildPrListInput(forge, state) {
    return {
      forge: forge.id, repo: forge.repo, state: state || 'open',
      requests: (forge.items || []).map(function (it) {
        return { number: it.number, title: it.title || '', state: it.state || 'open', author: it.author || 'reviewer', base_ref: it.base || 'main', head_ref: it.branch || '', head_oid: buildPrHeadOid(it), url: buildPrUrl(forge, it.number) };
      })
    };
  }

  function buildPrViewInput(forge, pr, opts) {
    var o = opts || {};
    return {
      forge: forge.id, repo: forge.repo, number: pr.number, title: pr.title || '', state: pr.state || 'open',
      author: pr.author || 'reviewer', base_ref: pr.base || 'main', head_ref: pr.branch || '', head_oid: buildPrHeadOid(pr),
      url: buildPrUrl(forge, pr.number), body: pr.body || (pr.rehearsal && pr.rehearsal.summary) || '',
      draft: Boolean(pr.draft), diff: o.noDiff ? null : buildPrUnifiedDiff(pr, o.relDiffPath)
    };
  }

  function buildPrChecksInput(forge, pr) {
    var checksUrl = buildPrUrl(forge, pr.number) + '/checks';
    return {
      forge: forge.id, repo: forge.repo, number: pr.number,
      checks: (pr.checks || []).map(function (c) {
        var bucket = c.status === 'pass' ? 'pass' : c.status === 'fail' ? 'fail' : 'pending';
        return { name: c.name, state: c.status || bucket, bucket: bucket, url: checksUrl, job_id: null, run_id: null };
      })
    };
  }

  function buildPrMergeInput(forge, pr, args) {
    var a = args || [];
    var method = hasFlag(a, '--squash') ? 'squash' : hasFlag(a, '--rebase') ? 'rebase' : 'merge';
    return { forge: forge.id, repo: forge.repo, number: pr.number, method: method, delete_branch: hasFlag(a, '--delete-branch'), auto: hasFlag(a, '--auto'), queue: hasFlag(a, '--queue'), dry_run: true };
  }

  function buildPrCheckoutInput(forge, pr, args) {
    var a = args || [], wsPath = readFlagValue(a, '--workspace'), isolated = Boolean(wsPath) || hasFlag(a, '--isolated');
    return {
      forge: forge.id, repo: forge.repo, number: pr.number, dry_run: true, isolated: isolated,
      workspace: isolated ? (wsPath ? wsPath.split('/').pop() : 'pr-' + pr.number) : null,
      workspace_path: isolated ? (wsPath || '.ord/pr-workspaces/pr-' + pr.number) : null,
      colocated_synced: false, warnings: []
    };
  }

  function extractPrNumber(args) {
    var valueFlags = { '--forge': true, '--proof': true, '--body': true, '-b': true, '--path': true, '--line': true, '--title': true, '--thread': true, '--state': true };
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

    function emitPr(fullCmd, sub, payload) {
      ctx.setOutput(fullCmd, global.OrdCliEnvelope.buildPr(sub, payload, { pretty: true }));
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
        var rehearseArgs = rehearseSub === 'pairs' || rehearseSub === 'pr' ? rest.slice(1) : rest;
        if (rehearseArgs[0] === '--base') rehearseArgs = rehearseArgs.slice(2);
        var resolved = resolveForgeAndPr(rehearseArgs, explicitForge);
        if (!resolved.pr) {
          reportNotFound(fullCmd, resolved.forge, resolved.num);
          return;
        }
        var rPr = resolved.pr;
        ctx.setOutput(
          fullCmd,
          global.OrdCliEnvelope.buildRehearsePr(
            buildPrViewInput(resolved.forge, rPr, { noDiff: hasFlag(rehearseArgs, '--no-diff'), relDiffPath: ctx.relDiffPath }),
            { pretty: true }
          )
        );
        ctx.announce('Deprecated command: use ord pr view instead. Viewed ' + resolved.forge.itemTerm + ' ' + resolved.forge.itemPrefix + rPr.number + ' ' + rPr.title + '.');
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
        emitPr(fullCmd, 'list', buildPrListInput(forge, readFlagValue(args, '--state') || 'open'));
        ctx.announce('Listed ' + forge.items.length + ' requests for ' + forge.repo + ' (' + forge.label + ').');
        return;
      }

      if (sub === 'create') {
        var activePr = pr || forge.items[0];
        var useStack = hasFlag(args, '--stack');
        var useDraft = hasFlag(args, '--draft');
        var useProof = hasFlag(args, '--attach-proof') || Boolean(readFlagValue(args, '--proof'));
        var proofPath = readFlagValue(args, '--proof') || (activePr && activePr.proofPath) || ctx.getDefaultProof(forge).path;
        emitPr(fullCmd, 'create', {
          forge: forge.id,
          cli: forge.cli,
          repo: forge.repo,
          stack: useStack,
          draft: useDraft,
          attach_proof: useProof,
          proof_bundle: useProof ? proofPath : null,
          planned_requests: useStack ? [activePr.base, activePr.branch] : [activePr.branch]
        });
        ctx.announce('Previewed ' + fullCmd + ' for ' + forge.label + '.');
        return;
      }

      if (sub === 'check') {
        emitPr(fullCmd, 'check', {
          repo: forge.repo,
          stack_size: forge.items.length,
          read_only: true,
          branches: forge.items.map(function (it) {
            return {
              number: it.number,
              branch: it.branch,
              clean: it.rehearsal.clean,
              proof_verified: it.proofVerified,
              verdict: it.rehearsal.clean && it.proofVerified ? 'ready' : 'blocked'
            };
          })
        });
        ctx.announce('Ran read-only stack readiness check for ' + forge.repo + '.');
        return;
      }

      if (sub === 'sync') {
        emitPr(fullCmd, 'sync', {
          forge: forge.id,
          repo: forge.repo,
          base: repo.branch,
          dry_run: true,
          rebased_branches: forge.items.map(function (it) { return it.branch; }),
          objects_written: 0
        });
        ctx.announce('Previewed stack sync for ' + forge.repo + '.');
        return;
      }

      if (sub === 'status') {
        var statusPr = pr || forge.items[0];
        emitPr(fullCmd, 'status', {
          forge: forge.id,
          repo: forge.repo,
          current_branch: repo.branch,
          active_request: { number: statusPr.number, branch: statusPr.branch, state: statusPr.state, review_state: statusPr.reviewState },
          open_count: forge.items.filter(function (it) { return it.state !== 'closed' && it.state !== 'merged'; }).length
        });
        ctx.announce('Loaded PR status for ' + forge.repo + '.');
        return;
      }

      if (!pr) {
        reportNotFound(fullCmd, forge, target.num);
        return;
      }

      if (sub === 'view') {
        emitPr(fullCmd, 'view', buildPrViewInput(forge, pr, { noDiff: hasFlag(args, '--no-diff'), relDiffPath: ctx.relDiffPath }));
        ctx.announce('Viewed ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + ' ' + pr.title + '.');
        return;
      }

      if (sub === 'checks') {
        emitPr(fullCmd, 'checks', buildPrChecksInput(forge, pr));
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
        emitPr(fullCmd, 'comments', {
          forge: forge.id,
          repo: forge.repo,
          number: pr.number,
          unresolved_only: unresolvedFlag,
          count: visibleComments.length,
          comments: visibleComments
        });
        ctx.announce('Loaded ' + visibleComments.length + ' review comment' + (visibleComments.length === 1 ? '' : 's') + ' for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
        return;
      }

      if (sub === 'review') {
        var body = readFlagValue(args, '--body') || 'Verified proof receipt locally';
        var pathArg = readFlagValue(args, '--path');
        var lineArg = readFlagValue(args, '--line');
        if (hasFlag(args, '--approve')) {
          pr.reviewState = 'approved';
          emitPr(fullCmd, 'review', { forge: forge.id, action: 'approve', number: pr.number, review_state: 'approved', proof_verified: pr.proofVerified });
          ctx.renderAllPr();
          ctx.announce('Approved ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
          return;
        }
        if (hasFlag(args, '--request-changes')) {
          pr.reviewState = 'changes_requested';
          emitPr(fullCmd, 'review', { forge: forge.id, action: 'request_changes', number: pr.number, review_state: 'changes_requested' });
          ctx.renderAllPr();
          ctx.announce('Requested changes on ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
          return;
        }
        var reviewPayload = { forge: forge.id, action: pathArg && lineArg ? 'inline_comment' : 'comment', number: pr.number, body: body };
        if (pathArg) reviewPayload.path = pathArg;
        if (lineArg) reviewPayload.line = parseInt(lineArg, 10) || lineArg;
        emitPr(fullCmd, 'review', reviewPayload);
        ctx.announce('Posted review comment on ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
        return;
      }

      if (sub === 'reply') {
        var threadId = readFlagValue(args, '--thread');
        var replyBody = readFlagValue(args, '--body') || readFlagValue(args, '-b');
        var dryRunReply = hasFlag(args, '--dry-run') || hasFlag(args, '-n');
        if (!threadId) {
          var missThread = 'error: reply requires --thread <ID>.';
          ctx.setOutput(fullCmd, missThread);
          ctx.announce(missThread);
          return;
        }
        if (!replyBody || !String(replyBody).trim()) {
          var missBody = 'error: reply requires a non-empty --body <TEXT>.';
          ctx.setOutput(fullCmd, missBody);
          ctx.announce(missBody);
          return;
        }
        var replyComments = global.OrdPrWorkbenchComments
          ? global.OrdPrWorkbenchComments.ensureComments(pr)
          : pr.reviewComments || [];
        var replyTarget = replyComments.find(function (c) { return c.id === threadId; });
        if (!replyTarget) {
          var noThreadMsg = 'error: thread "' + threadId + '" not found on ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.';
          ctx.setOutput(fullCmd, noThreadMsg);
          ctx.announce(noThreadMsg);
          return;
        }
        if (!Array.isArray(replyTarget.replies)) replyTarget.replies = [];
        var trimmedBody = String(replyBody).trim();
        replyTarget.replies.push({ author: 'local-reviewer', body: trimmedBody, timestamp: 'just now' });
        var replyPayload = {
          forge: forge.id,
          repo: forge.repo,
          number: pr.number,
          thread_id: replyTarget.id,
          dry_run: dryRunReply
        };
        if (dryRunReply) {
          replyPayload.command = buildThreadCommand(forge, pr.number, 'reply', { threadId: replyTarget.id, body: trimmedBody });
        }
        emitPr(fullCmd, 'reply', replyPayload);
        ctx.renderAllPr();
        ctx.announce('Replied to thread ' + replyTarget.id + ' on ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
        return;
      }

      if (sub === 'resolve-thread') {
        var resThreadId = readFlagValue(args, '--thread');
        var undoResolve = hasFlag(args, '--undo');
        var dryRunResolve = hasFlag(args, '--dry-run') || hasFlag(args, '-n');
        if (!resThreadId) {
          var missResThread = 'error: resolve-thread requires --thread <ID>.';
          ctx.setOutput(fullCmd, missResThread);
          ctx.announce(missResThread);
          return;
        }
        var resComments = global.OrdPrWorkbenchComments
          ? global.OrdPrWorkbenchComments.ensureComments(pr)
          : pr.reviewComments || [];
        var resTarget = resComments.find(function (c) { return c.id === resThreadId; });
        if (!resTarget) {
          var noResThread = 'error: thread "' + resThreadId + '" not found on ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.';
          ctx.setOutput(fullCmd, noResThread);
          ctx.announce(noResThread);
          return;
        }
        resTarget.resolved = !undoResolve;
        var resolvePayload = {
          forge: forge.id,
          repo: forge.repo,
          number: pr.number,
          thread_id: resTarget.id,
          resolved: resTarget.resolved,
          dry_run: dryRunResolve
        };
        if (dryRunResolve) {
          resolvePayload.command = buildThreadCommand(forge, pr.number, 'resolve-thread', { threadId: resTarget.id, resolved: resTarget.resolved });
        }
        emitPr(fullCmd, 'resolve-thread', resolvePayload);
        ctx.renderAllPr();
        ctx.announce((resTarget.resolved ? 'Resolved' : 'Reopened') + ' thread ' + resTarget.id + ' on ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
        return;
      }

      if (sub === 'merge') {
        var mergeTrust = evaluatePrProofTrust(pr);
        if (mergeTrust.refused) {
          ctx.setOutput(
            fullCmd,
            global.OrdCliEnvelope.cliErrorEnvelope(
              'pr merge',
              'proof_refused',
              'merge blocked: proof signer ' + mergeTrust.signerLabel + ' ' + mergeTrust.stateWord,
              'Re-trust the signer or attach a verified proof bundle before merging.',
              { pretty: true }
            )
          );
          ctx.announce('Merge blocked for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + ': proof signer ' + mergeTrust.stateWord + '.');
          return;
        }
        emitPr(fullCmd, 'merge', buildPrMergeInput(forge, pr, args));
        ctx.announce('Previewed merge for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
        return;
      }

      if (sub === 'checkout') {
        emitPr(fullCmd, 'checkout', buildPrCheckoutInput(forge, pr, args));
        ctx.announce('Previewed checkout for ' + pr.branch + '.');
        return;
      }

      if (sub === 'edit') {
        var nextTitle = readFlagValue(args, '--title');
        if (nextTitle) pr.title = nextTitle;
        emitPr(fullCmd, 'edit', { forge: forge.id, number: pr.number, title: pr.title, dry_run: true });
        ctx.renderAllPr();
        ctx.announce('Updated title for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
        return;
      }

      if (sub === 'close' || sub === 'reopen') {
        pr.state = sub === 'reopen' ? (pr.draft ? 'draft' : 'open') : 'closed';
        emitPr(fullCmd, sub, { forge: forge.id, action: sub, number: pr.number, state: pr.state, dry_run: true });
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
        emitPr(fullCmd, 'ready', { forge: forge.id, action: toDraft ? 'convert_to_draft' : 'mark_ready', number: pr.number, draft: pr.draft, dry_run: true });
        ctx.renderAllPr();
        ctx.announce((toDraft ? 'Converted to draft: ' : 'Marked ready: ') + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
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
        '". Supported: list, view, create, review, reply, resolve-thread, merge, checks, check, comments, sync, checkout, edit, close, reopen, ready, status, diff.';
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
        var coreHelpers = global.OrdWorkbenchCoreHelpers || {};
        var writePromise;
        if (typeof coreHelpers.writeClipboardText === 'function') {
          writePromise = coreHelpers.writeClipboardText(text);
        } else if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          try {
            writePromise = Promise.resolve(navigator.clipboard.writeText(text));
          } catch (err) {
            writePromise = Promise.reject(err);
          }
        } else {
          writePromise = Promise.reject(new Error('Clipboard API unavailable'));
        }
        writePromise.then(
          function () {
            var liveBtn = document.getElementById('pr-cli-output-copy-btn');
            if (liveBtn && typeof coreHelpers.flashCopyButton === 'function') {
              coreHelpers.flashCopyButton(liveBtn, 'Copied', 1200);
            }
            if (statusEl) {
              statusEl.dataset.sticky = 'copy';
              statusEl.textContent = 'Copied output';
            }
            ctx.announce('Copied PR CLI output to clipboard.');
          },
          function () {
            var liveBtn = document.getElementById('pr-cli-output-copy-btn');
            if (liveBtn && typeof coreHelpers.flashCopyButton === 'function') {
              coreHelpers.flashCopyButton(liveBtn, 'Copy failed', 2000);
            }
            if (pre && window.getSelection) {
              var selection = window.getSelection();
              if (selection && typeof selection.selectAllChildren === 'function') {
                selection.selectAllChildren(pre);
              }
            }
            var failMsg = 'Clipboard unavailable. Copy the selected output manually.';
            if (statusEl) {
              statusEl.dataset.sticky = 'copy';
              statusEl.textContent = failMsg;
            }
            if (global.OrdLiveAnnouncer && typeof global.OrdLiveAnnouncer.announceAlert === 'function') {
              global.OrdLiveAnnouncer.announceAlert(failMsg);
            } else {
              ctx.announce(failMsg);
            }
          }
        );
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

  function evaluatePrProofTrust(pr) {
    var base = {
      refused: false,
      verified: Boolean(pr && pr.proofVerified),
      signerLabel: '',
      signerShortId: '',
      stateWord: 'trusted',
      reason: '',
      bundleId: ''
    };
    if (!pr || (!pr.proofFile && !pr.proofPath)) return base;
    var bundleId = String(pr.proofFile || '').replace(/\.ocp$/i, '');
    var appState = global.OrdAppBridge && typeof global.OrdAppBridge.getState === 'function'
      ? global.OrdAppBridge.getState()
      : null;
    var bundles = (appState && appState.data && appState.data.proofBundles) || [];
    var bundle = bundles.find(function (b) {
      return b && (b.bundleId === bundleId || (pr.proofPath && b.filePath === pr.proofPath));
    });
    if (!bundle) return base;
    var store = global.OrdShellBus && global.OrdShellBus.store;
    var status = store && typeof store.getSignerStatus === 'function'
      ? store.getSignerStatus(bundle.signer)
      : null;
    if (!status) return base;
    if (!status.trusted || status.revoked) {
      return {
        refused: true,
        verified: false,
        signerLabel: status.keyLabel || bundle.signer || 'unknown-signer',
        signerShortId: status.keyShortId || '',
        stateWord: status.revoked ? 'revoked' : 'untrusted',
        reason: status.reason || '',
        bundleId: bundle.bundleId
      };
    }
    return {
      refused: false,
      verified: Boolean(pr.proofVerified),
      signerLabel: status.keyLabel || bundle.signer || '',
      signerShortId: status.keyShortId || '',
      stateWord: 'trusted',
      reason: '',
      bundleId: bundle.bundleId
    };
  }

  function syncPrProofTrustUi(pr, trust, escapeHtmlFn) {
    var bar = document.getElementById('pr-proof-refusal-bar');
    var barText = document.getElementById('pr-proof-refusal-text');
    var viewBtn = document.getElementById('pr-view-proof-btn');
    var mergeBtn = document.getElementById('pr-merge-btn');
    var mergeNote = document.getElementById('pr-merge-refusal-note');
    var proofRowEl = document.getElementById('pr-proof-summary');
    var esc = typeof escapeHtmlFn === 'function' ? escapeHtmlFn : function (s) { return String(s); };
    var refused = Boolean(trust && trust.refused);

    if (bar) {
      bar.classList.toggle('is-hidden', !refused);
      if (refused && barText) {
        var idSuffix = trust.signerShortId ? ' (' + trust.signerShortId + ')' : '';
        barText.textContent =
          'Proof REFUSED: ' +
          (pr.proofFile || trust.bundleId + '.ocp') +
          ' signer ' +
          trust.signerLabel +
          idSuffix +
          ' ' +
          trust.stateWord +
          ' \u2014 merge blocked';
      }
    }
    if (viewBtn) {
      viewBtn.setAttribute('data-proof-bundle-id', trust && trust.bundleId ? trust.bundleId : '');
      if (!viewBtn.dataset.boundViewProof) {
        viewBtn.dataset.boundViewProof = '1';
        viewBtn.addEventListener('click', function () {
          var bid = viewBtn.getAttribute('data-proof-bundle-id');
          var appState = global.OrdAppBridge && typeof global.OrdAppBridge.getState === 'function'
            ? global.OrdAppBridge.getState()
            : null;
          if (appState && bid) {
            appState.selectedProofId = bid;
            if (typeof global.OrdAppBridge.renderOfflineProofs === 'function') global.OrdAppBridge.renderOfflineProofs();
          }
          var tab = document.querySelector('.nav-tab[data-view="offline-proofs"]');
          if (tab) tab.click();
        });
      }
    }
    if (mergeBtn) {
      mergeBtn.disabled = refused;
      mergeBtn.setAttribute('aria-disabled', refused ? 'true' : 'false');
    }
    if (mergeNote) {
      mergeNote.classList.toggle('is-hidden', !refused);
      mergeNote.textContent = refused ? 'Blocked: proof signer ' + trust.stateWord : '';
    }
    if (proofRowEl) {
      if (refused) {
        proofRowEl.innerHTML =
          'Proof bundle: <strong>' + esc(pr.proofFile) + '</strong> (<span class="pr-proof-refused-inline">REFUSED: signer ' +
          esc(trust.signerLabel) + ' ' + esc(trust.stateWord) + '</span>)';
      } else if (pr.proofFile) {
        proofRowEl.innerHTML = 'Proof bundle: <strong>' + esc(pr.proofFile) + '</strong> (' + esc(pr.proofSummary) + ')';
      } else {
        proofRowEl.textContent = 'Proof bundle: none attached (' + pr.proofSummary + ')';
      }
    }
  }

  global.OrdPrWorkbenchCli = {
    create: create,
    bindOutputToolbar: bindOutputToolbar,
    buildThreadCommand: buildThreadCommand,
    buildPrListInput: buildPrListInput,
    buildPrViewInput: buildPrViewInput,
    buildPrChecksInput: buildPrChecksInput,
    buildPrMergeInput: buildPrMergeInput,
    buildPrCheckoutInput: buildPrCheckoutInput,
    evaluatePrProofTrust: evaluatePrProofTrust,
    syncPrProofTrustUi: syncPrProofTrustUi
  };
})(window);
