/* Inline review comments panel backed by `ord pr comments` for #view-pr-workbench.
 * Loaded before pr-workbench.js and bound via create(ctx).
 */
(function (global) {
  'use strict';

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

  function ensureComments(pr) {
    if (!pr) return [];
    if (!Array.isArray(pr.reviewComments)) {
      pr.reviewComments = [
        {
          id: 'c-' + pr.number + '-1',
          author: 'sec-reviewer',
          path: (pr.diffFile || 'src/auth/token.rs').replace(/^[AMDR?]\s+/, '').trim(),
          line: (pr.diffLines && pr.diffLines[0] && pr.diffLines[0].num) || 14,
          body: 'Verify clock leeway stays bounded under 30s and matches the attached .ocp receipt.',
          resolved: false,
          timestamp: '8m ago',
          replies: []
        }
      ];
    }
    pr.reviewComments.forEach(function (c) {
      if (c && !Array.isArray(c.replies)) c.replies = [];
    });
    return pr.reviewComments;
  }

  function create(ctx) {
    var open = false;
    var unresolvedOnly = false;
    var openReplyThreadId = null;

    function mount() {
      var bar = document.getElementById('pr-lifecycle-bar');
      if (bar && !document.getElementById('pr-comments-btn')) {
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-xs';
        btn.id = 'pr-comments-btn';
        btn.setAttribute('aria-expanded', 'false');
        btn.setAttribute('aria-controls', 'pr-comments-panel');
        btn.textContent = 'Comments';
        bar.appendChild(btn);

        btn.addEventListener('click', function () {
          open = !open;
          render();
          if (open) {
            emitCommentsQuery();
          }
        });
      }

      var editForm = document.getElementById('pr-edit-form');
      if (editForm && !document.getElementById('pr-comments-panel')) {
        var panel = document.createElement('div');
        panel.className = 'pr-comments-panel is-hidden';
        panel.id = 'pr-comments-panel';
        panel.setAttribute('role', 'region');
        panel.setAttribute('aria-label', 'Pull request review comments');
        panel.innerHTML =
          '<div class="pr-comments-head">' +
            '<h3 class="section-label">REVIEW COMMENTS (<span id="pr-comments-count">1</span>)</h3>' +
            '<label class="pr-comments-filter-label">' +
              '<input type="checkbox" id="pr-comments-unresolved-cb">' +
              '<span>--unresolved</span>' +
            '</label>' +
          '</div>' +
          '<div class="pr-comments-list" id="pr-comments-list"></div>' +
          '<form class="pr-comments-form" id="pr-comments-form" autocomplete="off">' +
            '<label class="sr-only" for="pr-comments-input">Post a review comment</label>' +
            '<input type="text" class="pr-comments-input" id="pr-comments-input" placeholder="Add review comment...">' +
            '<button type="submit" class="btn btn-xs btn-primary" id="pr-comments-submit-btn">Post Comment</button>' +
          '</form>';
        editForm.parentNode.insertBefore(panel, editForm.nextSibling);

        var cb = document.getElementById('pr-comments-unresolved-cb');
        if (cb) {
          cb.addEventListener('change', function () {
            unresolvedOnly = cb.checked;
            render();
            emitCommentsQuery();
          });
        }

        var form = document.getElementById('pr-comments-form');
        if (form) {
          form.addEventListener('submit', function (e) {
            e.preventDefault();
            var input = document.getElementById('pr-comments-input');
            var body = input ? input.value.trim() : '';
            if (!body) return;
            var pr = ctx.getSelectedPr();
            if (!pr) return;
            var comments = ensureComments(pr);
            var item = {
              id: 'c-' + pr.number + '-' + (comments.length + 1),
              author: 'local-reviewer',
              path: (pr.diffFile || 'src/auth/token.rs').replace(/^[AMDR?]\s+/, '').trim(),
              line: (pr.diffLines && pr.diffLines[0] && pr.diffLines[0].num) || 14,
              body: body,
              resolved: false,
              timestamp: 'just now',
              replies: []
            };
            comments.push(item);
            if (input) input.value = '';
            var forge = ctx.getForge();
            var cmd = 'ord pr review ' + pr.number + ' --comment --body ' + quoteArg(body) + ctx.forgeSuffix();
            ctx.emitPr(cmd, 'review', {
              forge: forge.id,
              number: pr.number,
              posted: item,
              total_comments: comments.length
            });
            render();
            ctx.announce('Posted review comment on ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
          });
        }
      }
    }

    function emitCommentsQuery() {
      var pr = ctx.getSelectedPr();
      if (!pr) return;
      var forge = ctx.getForge();
      var all = ensureComments(pr);
      var visible = unresolvedOnly ? all.filter(function (c) { return !c.resolved; }) : all;
      var cmd = 'ord pr comments ' + pr.number + (unresolvedOnly ? ' --unresolved' : '') + ctx.forgeSuffix();
      ctx.emitPr(cmd, 'comments', {
        forge: forge.id,
        number: pr.number,
        unresolved_only: unresolvedOnly,
        count: visible.length,
        comments: visible
      });
      ctx.announce('Loaded ' + visible.length + ' review comment' + (visible.length === 1 ? '' : 's') + ' for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
    }

    function emitResolveThread(pr, comment) {
      var forge = ctx.getForge();
      var cmd = ('ord pr resolve-thread 1 --thread c-1' + (comment.resolved ? '' : ' --undo') + ' --dry-run' + ctx.forgeSuffix())
        .replace('resolve-thread 1', 'resolve-thread ' + pr.number)
        .replace('--thread c-1', '--thread ' + comment.id);
      var resolveCmd = global.OrdPrWorkbenchCli && global.OrdPrWorkbenchCli.buildThreadCommand
        ? global.OrdPrWorkbenchCli.buildThreadCommand(forge, pr.number, 'resolve-thread', { threadId: comment.id, resolved: comment.resolved })
        : [];
      ctx.emitPr(cmd, 'resolve-thread', {
        forge: forge.id,
        repo: forge.repo,
        number: pr.number,
        thread_id: comment.id,
        resolved: comment.resolved,
        dry_run: true,
        command: resolveCmd
      });
      ctx.announce(
        (comment.resolved ? 'Resolved' : 'Reopened') +
          ' thread ' +
          comment.id +
          ' on ' +
          forge.itemTerm +
          ' ' +
          forge.itemPrefix +
          pr.number +
          '.'
      );
    }

    function submitThreadReply(pr, comment, rawBody) {
      var body = String(rawBody || '').trim();
      if (!body) return;
      var forge = ctx.getForge();
      if (!Array.isArray(comment.replies)) comment.replies = [];
      var replyItem = {
        author: 'local-reviewer',
        body: body,
        timestamp: 'just now'
      };
      comment.replies.push(replyItem);
      openReplyThreadId = null;
      var cmd = ('ord pr reply 1 --thread c-1 --body "ok" --dry-run' + ctx.forgeSuffix())
        .replace('reply 1', 'reply ' + pr.number)
        .replace('--thread c-1', '--thread ' + comment.id)
        .replace('--body "ok"', '--body ' + quoteArg(body));
      var replyCmd = global.OrdPrWorkbenchCli && global.OrdPrWorkbenchCli.buildThreadCommand
        ? global.OrdPrWorkbenchCli.buildThreadCommand(forge, pr.number, 'reply', { threadId: comment.id, body: body })
        : [];
      ctx.emitPr(cmd, 'reply', {
        forge: forge.id,
        repo: forge.repo,
        number: pr.number,
        thread_id: comment.id,
        dry_run: true,
        command: replyCmd
      });
      render();
      ctx.announce(
        'Replied to thread ' +
          comment.id +
          ' on ' +
          forge.itemTerm +
          ' ' +
          forge.itemPrefix +
          pr.number +
          '.'
      );
    }

    function render() {
      mount();
      var pr = ctx.getSelectedPr();
      if (!pr) return;
      var all = ensureComments(pr);
      var visible = unresolvedOnly ? all.filter(function (c) { return !c.resolved; }) : all;

      var btn = document.getElementById('pr-comments-btn');
      var panel = document.getElementById('pr-comments-panel');
      var countEl = document.getElementById('pr-comments-count');
      var cb = document.getElementById('pr-comments-unresolved-cb');
      var listEl = document.getElementById('pr-comments-list');

      if (btn) {
        btn.setAttribute('aria-expanded', open ? 'true' : 'false');
        btn.textContent = 'Comments (' + all.length + ')';
      }
      if (panel) panel.classList.toggle('is-hidden', !open);
      if (countEl) countEl.textContent = String(visible.length);
      if (cb) cb.checked = unresolvedOnly;

      if (listEl) {
        var existingResolveBtns = Array.prototype.slice.call(listEl.querySelectorAll('[data-toggle-comment-resolve]'));
        var activeResolveIdx = existingResolveBtns.indexOf(document.activeElement);
        ctx.preserveFocus(listEl, function () {
          if (visible.length === 0) {
            listEl.innerHTML = '<div class="text-muted" style="font-size: var(--text-xs);">No matching review comments.</div>';
          } else {
            listEl.innerHTML = visible.map(function (c) {
              var replies = Array.isArray(c.replies) ? c.replies : [];
              var isReplyOpen = openReplyThreadId === c.id;
              var replySectionHtml = '';
              if (replies.length > 0 || isReplyOpen) {
                replySectionHtml =
                  '<div class="pr-comment-replies" data-thread-replies="' + escapeHtml(c.id) + '">' +
                    replies.map(function (r) {
                      return (
                        '<div class="pr-comment-reply-item">' +
                          '<span class="mono text-muted">' + escapeHtml(r.author + ' · ' + r.timestamp + ':') + '</span> ' +
                          '<span>' + escapeHtml(r.body) + '</span>' +
                        '</div>'
                      );
                    }).join('') +
                    (isReplyOpen
                      ? '<form class="pr-thread-reply-form" data-reply-form="' + escapeHtml(c.id) + '" autocomplete="off">' +
                          '<label class="sr-only" for="pr-reply-input-' + escapeHtml(c.id) + '">Reply to thread ' + escapeHtml(c.id) + '</label>' +
                          '<input type="text" class="pr-comments-input pr-thread-reply-input" id="pr-reply-input-' + escapeHtml(c.id) + '" placeholder="Reply to thread ' + escapeHtml(c.id) + '...">' +
                          '<button type="submit" class="btn btn-xs btn-primary" data-send-reply="' + escapeHtml(c.id) + '">Send Reply</button>' +
                        '</form>'
                      : '') +
                  '</div>';
              }
              return (
                '<div class="pr-comment-card" data-comment-id="' + escapeHtml(c.id) + '">' +
                  '<div class="pr-comment-card-head">' +
                    '<span class="mono">' + escapeHtml(c.author + ' · ' + c.path + ':' + c.line + ' · ' + c.timestamp) + '</span>' +
                    '<div class="pr-comment-card-actions">' +
                      '<button type="button" class="btn btn-xs" data-toggle-comment-reply="' + escapeHtml(c.id) + '" aria-expanded="' + (isReplyOpen ? 'true' : 'false') + '">Reply</button>' +
                      '<button type="button" class="btn btn-xs" data-toggle-comment-resolve="' + escapeHtml(c.id) + '">' +
                        (c.resolved ? 'Reopen' : 'Resolve') +
                      '</button>' +
                    '</div>' +
                  '</div>' +
                  '<div class="pr-comment-card-body">' + escapeHtml(c.body) + '</div>' +
                  replySectionHtml +
                '</div>'
              );
            }).join('');

            listEl.querySelectorAll('[data-toggle-comment-reply]').forEach(function (rBtn) {
              rBtn.addEventListener('click', function () {
                var cid = rBtn.getAttribute('data-toggle-comment-reply');
                openReplyThreadId = openReplyThreadId === cid ? null : cid;
                render();
                if (openReplyThreadId) {
                  var inp = document.getElementById('pr-reply-input-' + openReplyThreadId);
                  if (inp) inp.focus();
                }
              });
            });

            listEl.querySelectorAll('[data-reply-form]').forEach(function (rForm) {
              rForm.addEventListener('submit', function (e) {
                e.preventDefault();
                var cid = rForm.getAttribute('data-reply-form');
                var hit = all.find(function (c) { return c.id === cid; });
                if (!hit) return;
                var inp = rForm.querySelector('.pr-thread-reply-input');
                submitThreadReply(pr, hit, inp ? inp.value : '');
              });
            });

            listEl.querySelectorAll('[data-toggle-comment-resolve]').forEach(function (tBtn) {
              tBtn.addEventListener('click', function () {
                var cid = tBtn.getAttribute('data-toggle-comment-resolve');
                var hit = all.find(function (c) { return c.id === cid; });
                if (!hit) return;
                hit.resolved = !hit.resolved;
                emitResolveThread(pr, hit);
                render();
              });
            });
          }
        }, {
          getKey: function (el) {
            if (!el || !el.getAttribute) return null;
            var resId = el.getAttribute('data-toggle-comment-resolve');
            if (resId) return 'resolve:' + resId;
            var repId = el.getAttribute('data-toggle-comment-reply');
            if (repId) return 'reply:' + repId;
            var sendId = el.getAttribute('data-send-reply');
            if (sendId) return 'send:' + sendId;
            var replyForm = typeof el.closest === 'function' ? el.closest('[data-reply-form]') : null;
            if (replyForm) return 'reply-input:' + replyForm.getAttribute('data-reply-form');
            return null;
          },
          resolveFallback: function (container, snapshot) {
            var key = snapshot && typeof snapshot.key === 'string' ? snapshot.key : '';
            if (key.indexOf('reply-input:') === 0 || key.indexOf('send:') === 0) {
              var tid = key.split(':')[1];
              return [
                container.querySelector('[data-toggle-comment-reply="' + tid + '"]'),
                document.getElementById('pr-comments-input'),
                document.getElementById('pr-comments-btn')
              ];
            }
            var remaining = container.querySelectorAll('[data-toggle-comment-resolve]');
            var nextBtn = null;
            if (remaining.length > 0) {
              var targetIdx = activeResolveIdx >= 0 ? Math.min(activeResolveIdx, remaining.length - 1) : 0;
              nextBtn = remaining[targetIdx];
            }
            return [
              nextBtn,
              document.getElementById('pr-comments-input'),
              document.getElementById('pr-comments-unresolved-cb'),
              document.getElementById('pr-comments-btn')
            ];
          }
        });
      }
    }

    function resetState() {
      open = false;
      unresolvedOnly = false;
      openReplyThreadId = null;
    }

    return {
      render: render,
      reset: resetState,
      ensureComments: ensureComments
    };
  }

  global.OrdPrWorkbenchComments = { create: create, ensureComments: ensureComments };
})(window);
