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
          timestamp: '8m ago'
        }
      ];
    }
    return pr.reviewComments;
  }

  function create(ctx) {
    var open = false;
    var unresolvedOnly = false;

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
              timestamp: 'just now'
            };
            comments.push(item);
            if (input) input.value = '';
            var forge = ctx.getForge();
            var cmd = 'ord pr review ' + pr.number + ' --comment --body ' + quoteArg(body) + ctx.forgeSuffix();
            ctx.setOutput(cmd, {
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
      ctx.setOutput(cmd, {
        forge: forge.id,
        number: pr.number,
        unresolved_only: unresolvedOnly,
        count: visible.length,
        comments: visible
      });
      ctx.announce('Loaded ' + visible.length + ' review comment' + (visible.length === 1 ? '' : 's') + ' for ' + forge.itemTerm + ' ' + forge.itemPrefix + pr.number + '.');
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
              return (
                '<div class="pr-comment-card">' +
                  '<div class="pr-comment-card-head">' +
                    '<span class="mono">' + escapeHtml(c.author + ' · ' + c.path + ':' + c.line + ' · ' + c.timestamp) + '</span>' +
                    '<button type="button" class="btn btn-xs" data-toggle-comment-resolve="' + escapeHtml(c.id) + '">' +
                      (c.resolved ? 'Reopen' : 'Resolve') +
                    '</button>' +
                  '</div>' +
                  '<div>' + escapeHtml(c.body) + '</div>' +
                '</div>'
              );
            }).join('');

            listEl.querySelectorAll('[data-toggle-comment-resolve]').forEach(function (tBtn) {
              tBtn.addEventListener('click', function () {
                var cid = tBtn.getAttribute('data-toggle-comment-resolve');
                var hit = all.find(function (c) { return c.id === cid; });
                if (!hit) return;
                hit.resolved = !hit.resolved;
                emitCommentsQuery();
                render();
              });
            });
          }
        }, {
          getKey: function (el) { return el && el.getAttribute ? el.getAttribute('data-toggle-comment-resolve') : null; },
          resolveFallback: function (container) {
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
    }

    return {
      render: render,
      reset: resetState,
      ensureComments: ensureComments
    };
  }

  global.OrdPrWorkbenchComments = { create: create, ensureComments: ensureComments };
})(window);
