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
        ctx.setOutput(fullCmd, global.OrdCliEnvelope.buildRehearsePr({
          forge: resolved.forge.id,
          repo: resolved.forge.repo,
          number: rPr.number,
          read_only: true,
          clean_merge: rPr.rehearsal.clean,
          conflicts: rPr.rehearsal.conflicts,
          objects_written: rPr.rehearsal.objectsWritten,
          summary: rPr.rehearsal.summary
        }, { pretty: true }));
        ctx.announce('Rehearsed ' + resolved.forge.itemTerm + ' ' + resolved.forge.itemPrefix + rPr.number + ': ' + rPr.rehearsal.summary);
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
        emitPr(fullCmd, 'list', {
          forge: forge.id,
          repo: forge.repo,
          state: readFlagValue(args, '--state') || 'open',
          requests: forge.items.map(function (it) {
            return {
              number: it.number,
              title: it.title,
              state: it.state || 'open',
              author: it.author || 'local-dev',
              base_ref: it.base,
              head_ref: it.branch,
              head_oid: it.headOid || ('000000000000000000000000000000000000' + String(it.number).padStart(4, '0')),
              url: it.url || (forge.id === 'gitlab' ? 'https://gitlab.com/' + forge.repo + '/-/merge_requests/' + it.number : 'https://github.com/' + forge.repo + '/pull/' + it.number)
            };
          })
        });
        ctx.announce('Listed ' + forge.items.length + ' requests for ' + forge.repo + ' (' + forge.label + ').');
        return;
      }

      if (sub === 'create') {
        var activePr = pr || forge.items[0];
        var useStack = hasFlag(args, '--stack');
        var useDraft = hasFlag(args, '--draft');
        var useProof = hasFlag(args, '--attach-proof') || Boolean(readFlagValue(args, '--proof'));
        var proofPath = readFlagValue(args, '--proof') || (activePr && activePr.proofPath) || ctx.getDefaultProof(forge).path;
        var parentPr = useStack ? forge.items.find(function (it) { return it.branch === activePr.base; }) : null;
        var targets = parentPr ? [parentPr, activePr] : [activePr];
        var proofDigest = useProof ? ('sha384:' + String(proofPath || '').replace(/[^a-f0-9]/gi, '').slice(-16).padEnd(16, '0')) : null;
        emitPr(fullCmd, 'create', {
          forge: forge.id,
          repo: forge.repo,
          dry_run: true,
          stack: useStack,
          pushed_branches: targets.map(function (it) { return it.branch; }),
          requests: targets.map(function (it) {
            return {
              action: 'would_create',
              number: it.number,
              head_ref: it.branch,
              base_ref: it.base,
              title: it.title,
              url: it.url || (forge.id === 'gitlab' ? 'https://gitlab.com/' + forge.repo + '/-/merge_requests/' + it.number : 'https://github.com/' + forge.repo + '/pull/' + it.number),
              draft: useDraft || Boolean(it.draft),
              reviewers: [],
              proof_digest: useProof ? proofDigest : null,
              provenance_attached: useProof
            };
          }),
          warnings: []
        });
        ctx.announce('Previewed ' + fullCmd + ' for ' + forge.label + '.');
        return;
      }

      if (sub === 'check') {
        var useStackCheck = hasFlag(args, '--stack');
        emitPr(fullCmd, 'check', {
          stack: useStackCheck,
          verification: { status: 'verified', operations: forge.items.length * 4, signers: 1, objects: forge.items.length * 3, error: null },
          warnings: [],
          working_copy_conflicts: [],
          reasons: [],
          branches: forge.items.map(function (it) {
            var ready = Boolean(it.rehearsal.clean && it.proofVerified);
            return {
              head_ref: it.branch,
              base_ref: it.base,
              status: ready ? 'ready' : 'blocked',
              reasons: ready ? [] : [it.rehearsal.clean ? 'proof missing or unverified' : it.rehearsal.summary],
              branch_conflicts: it.rehearsal.clean ? [] : [ctx.relDiffPath(it.diffFile)],
              provenance: null,
              rehearsal: {
                base: { head: 'sha384:0123456789abcdef', tree: 'sha384:fedcba9876543210' },
                head: 'sha384:' + String(it.number).padStart(16, '0'),
                head_state: it.rehearsal.clean ? 'clean' : 'conflicts',
                head_reason: it.rehearsal.clean ? null : it.rehearsal.summary,
                completion: 'complete',
                incomplete_reason: null,
                base_conflicts: it.rehearsal.clean ? [] : [{ path: ctx.relDiffPath(it.diffFile), kind: 'content' }],
                siblings: []
              },
              range_diff: null,
              proof: it.proofVerified
                ? { required: false, status: 'verified', schema: 'pqvcs/change-proof/v1', proof_digest: 'sha384:' + String(it.proofFile || '').replace(/[^a-f0-9]/gi, '').slice(0, 16).padEnd(16, '0'), bundle_id: String(it.proofFile || '').replace(/\.ocp$/i, ''), change_id: 'ord-change-' + it.number, path: it.proofPath || '', message: null }
                : { required: false, status: 'missing', path: null, message: null }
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
          remote: 'origin',
          trunk: repo.branch,
          dry_run: true,
          push: !hasFlag(args, '--no-push'),
          refresh_provenance: hasFlag(args, '--refresh-provenance'),
          stack_branches: forge.items.map(function (it) { return { head_ref: it.branch, base_ref: it.base }; }),
          pruned_branches: [],
          rebased_branches: [],
          pushed_branches: [],
          retargeted: [],
          refreshed_descriptions: []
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
        emitPr(fullCmd, 'view', {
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
        ctx.announce('Viewed ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + ' ' + pr.title + '.');
        return;
      }

      if (sub === 'checks') {
        var checksPayload = { forge: forge.id, repo: forge.repo, number: pr.number, checks: pr.checks || [] };
        if (hasFlag(args, '--watch')) { checksPayload.watched = true; checksPayload.timed_out = false; checksPayload.polls = 1; }
        emitPr(fullCmd, 'checks', checksPayload);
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
          emitPr(fullCmd, 'merge', {
            forge: forge.id,
            action: 'merge_refused',
            number: pr.number,
            status: 'refused',
            reason: 'proof signer ' + mergeTrust.signerLabel + ' ' + mergeTrust.stateWord,
            proof_bundle: pr.proofPath,
            objects_written: 0
          });
          ctx.announce('Merge blocked for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + ': proof signer ' + mergeTrust.stateWord + '.');
          return;
        }
        emitPr(fullCmd, 'merge', {
          forge: forge.id,
          action: 'merge_dry_run',
          number: pr.number,
          target_base: pr.base,
          rehearsal_clean: pr.rehearsal.clean,
          objects_written: 0
        });
        ctx.announce('Previewed merge for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
        return;
      }

      if (sub === 'checkout') {
        emitPr(fullCmd, 'checkout', { forge: forge.id, repo: forge.repo, number: pr.number, branch: pr.branch, dry_run: true, colocated_sync: 'planned' });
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
        var writePromise;
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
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
            if (statusEl) {
              statusEl.dataset.sticky = 'copy';
              statusEl.textContent = 'Copied output';
            }
            ctx.announce('Copied PR CLI output to clipboard.');
          },
          function () {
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
    evaluatePrProofTrust: evaluatePrProofTrust,
    syncPrProofTrustUi: syncPrProofTrustUi
  };
})(window);
