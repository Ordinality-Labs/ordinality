/* View 3: Offline Proofs — Air-gapped .ordb History Bundles DOM & renderer */
(function () {
  'use strict';

  function create(ctx, ev, renderOfflineProofs) {
    var escapeHtml = ctx.escapeHtml;
    var preserveFocus = ctx.preserveFocus;
    var appendCliLog = ctx.appendCliLog;
    var announceStatus = ctx.announceStatus;
    var mounted = false;

    function ensureOrdbDom() {
      if (mounted) return;
      var railEl = document.getElementById('proof-ordb-rail');
      var centerEl = document.getElementById('proof-ordb-center');
      var rightEl = document.getElementById('proof-ordb-right');
      if (!railEl || !centerEl || !rightEl) return;
      mounted = true;

      if (!railEl.children.length) {
        railEl.innerHTML =
          '<div class="card-header">' +
          '<div class="ordb-rail-head-left"><h2 class="panel-heading">Local .ordb Bundles</h2><span class="code-chip" id="ordb-bundles-count">3</span></div>' +
          '<button type="button" class="btn btn-sm" id="ordb-create-toggle-btn" aria-expanded="false" aria-controls="ordb-create-panel">+ Create</button>' +
          '</div>' +
          '<form class="ordb-create-panel is-hidden" id="ordb-create-panel" aria-label="Create signed .ordb history bundle">' +
          '<div class="ordb-create-title-row"><h3 class="ordb-create-title">CREATE .ORDB BUNDLE</h3><button type="button" class="link-btn" id="ordb-create-cancel-btn">Cancel</button></div>' +
          '<div class="ordb-field"><label class="ordb-field-label" for="ordb-create-revset">Revset</label><input type="text" class="ordb-input" id="ordb-create-revset" value="main..feature" placeholder="main..feature"></div>' +
          '<div class="ordb-field"><label class="ordb-field-label" for="ordb-create-output">Output (--output)</label><input type="text" class="ordb-input" id="ordb-create-output" value="handoff-v2.5.ordb" placeholder="handoff-v2.5.ordb"></div>' +
          '<div class="ordb-checkbox-row"><label class="ordb-checkbox-label"><input type="checkbox" id="ordb-create-no-refs"><span>--no-refs</span></label><label class="ordb-checkbox-label"><input type="checkbox" id="ordb-create-no-tags"><span>--no-tags</span></label></div>' +
          '<div class="ordb-cmd-preview" id="ordb-create-cmd-preview">ord bundle create main..feature --output handoff-v2.5.ordb --json</div>' +
          '<div class="ordb-action-row"><button type="submit" class="btn btn-sm btn-primary" id="ordb-create-submit-btn">Create Bundle</button></div>' +
          '</form>' +
          '<ul class="queue-list" id="ordb-bundles-list"></ul>' +
          '<div class="card-section proof-rail-notice-wrap"><div class="notice-bar">Local-first <code class="mono">.ordb</code> bundle verification only. Evaluates SHA-384 payload digests, exporter signatures, and fail-closed key revocation without network access.</div></div>';
      }

      if (!centerEl.children.length) {
        centerEl.innerHTML =
          '<div class="card-header">' +
          '<div class="file-header-left"><h2 class="panel-heading mono" id="ordb-detail-title">release-v2.4.ordb</h2>' +
          '<div class="proof-cmd-row"><span class="code-chip" id="ordb-detail-cmd" title="ord bundle verify release-v2.4.ordb --trusted-only --json">ord bundle verify release-v2.4.ordb --trusted-only --json</span>' +
          '<button type="button" class="btn btn-sm receipt-copy-btn" id="ordb-copy-cmd-btn" aria-label="Copy bundle command">Copy</button></div></div>' +
          '<span class="badge badge-ok badge-mono" id="ordb-detail-verdict">VERIFIED (EXIT 0)</span>' +
          '</div>' +
          '<div class="kv-table" id="ordb-detail-meta"></div>' +
          '<section class="card-section" aria-label="Bundle Signer Roles"><h3 class="section-label">SIGNER ROLES</h3><div class="ordb-signer-list" id="ordb-signers-list"></div></section>' +
          '<section class="card-section" aria-label="Bundle Trust Policy Flags"><h3 class="section-label">TRUST POLICY FLAGS</h3>' +
          '<div class="ordb-flag-group" role="group" aria-label="Bundle trust policy flags">' +
          '<button type="button" class="ordb-flag-btn is-active" id="ordb-flag-trusted-only" data-ordb-flag="trustedOnly" aria-pressed="true">--trusted-only</button>' +
          '<button type="button" class="ordb-flag-btn" id="ordb-flag-local-trust-only" data-ordb-flag="localTrustOnly" aria-pressed="false">--local-trust-only</button>' +
          '<button type="button" class="ordb-flag-btn" id="ordb-flag-allow-untrusted" data-ordb-flag="allowUntrusted" aria-pressed="false">--allow-untrusted</button>' +
          '</div><div class="ordb-policy-note" id="ordb-policy-note"></div></section>' +
          '<section class="card-section ordb-import-section" aria-label="Bundle Import and Ref Mapping"><h3 class="section-label">IMPORT &amp; REF MAPPING</h3>' +
          '<div class="ordb-import-grid">' +
          '<div class="ordb-field"><label class="ordb-field-label" for="ordb-prefix-input">Prefix (--prefix)</label><input type="text" class="ordb-input" id="ordb-prefix-input" value="incoming/" placeholder="incoming/"></div>' +
          '<div class="ordb-field"><label class="ordb-field-label" for="ordb-branch-input">Branch (--branch)</label><input type="text" class="ordb-input" id="ordb-branch-input" value="" placeholder="(auto from refs)"></div>' +
          '</div>' +
          '<div class="ordb-field" id="ordb-revision-field"><label class="ordb-field-label" for="ordb-revision-select">Target tip (--revision, enabled when --branch targets a multi-tip bundle)</label><select class="ordb-select" id="ordb-revision-select" disabled></select></div>' +
          '<div class="ordb-checkbox-row"><label class="ordb-checkbox-label"><input type="checkbox" id="ordb-import-no-tags"><span>--no-tags</span></label><label class="ordb-checkbox-label"><input type="checkbox" id="ordb-import-force"><span>--force</span></label></div>' +
          '<div class="ordb-cmd-preview" id="ordb-import-cmd-preview">ord bundle import release-v2.4.ordb --prefix incoming/ --json</div>' +
          '<div class="ordb-action-row"><button type="button" class="btn btn-sm btn-primary" id="ordb-simulate-import-btn">Simulate Import</button><button type="button" class="btn btn-sm" id="ordb-reverify-btn">Re-verify Bundle</button></div>' +
          '<div class="save-feedback" id="ordb-action-feedback"></div></section>';
      }

      if (!rightEl.children.length) {
        rightEl.innerHTML =
          '<div class="card-header"><div class="file-header-left"><h2 class="panel-heading">Packaged Refs &amp; JSON</h2><span class="mono text-muted text-xs" id="ordb-right-cmd">ord bundle list-refs release-v2.4.ordb --json</span></div>' +
          '<div class="ordb-json-tabs" role="group" aria-label="Bundle JSON output mode">' +
          '<button type="button" class="ordb-json-tab is-active" id="ordb-json-tab-list-refs" data-ordb-json="list-refs" aria-pressed="true">list-refs</button>' +
          '<button type="button" class="ordb-json-tab" id="ordb-json-tab-verify" data-ordb-json="verify" aria-pressed="false">verify</button>' +
          '</div></div>' +
          '<div class="ordb-refs-block"><h3 class="section-label">PACKAGED REFS</h3><table class="ordb-refs-table" aria-label="Packaged bundle refs"><caption class="sr-only">Packaged bundle branches, tags, and tips</caption><tbody id="ordb-refs-tbody"></tbody></table></div>' +
          '<div class="card-section"><pre class="json-viewer" id="ordb-json-viewer" role="region" aria-label="Bundle JSON output" tabindex="0"></pre></div>' +
          '<div class="card-footer"><span id="ordb-footer-version">ordinality-bundle/v2</span><span class="mono">airgapped / offline</span></div>';
      }
    }

    function getOfflineProofsMode() {
      var state = ctx.getState();
      return state.offlineProofsMode === 'ordb' ? 'ordb' : 'ocp';
    }

    function syncOfflineProofsModeDom() {
      ensureOrdbDom();
      var isOrdb = getOfflineProofsMode() === 'ordb';
      var ocpBtn = document.getElementById('proof-mode-ocp-btn');
      var ordbBtn = document.getElementById('proof-mode-ordb-btn');
      if (ocpBtn) {
        ocpBtn.classList.toggle('is-active', !isOrdb);
        ocpBtn.setAttribute('aria-pressed', String(!isOrdb));
      }
      if (ordbBtn) {
        ordbBtn.classList.toggle('is-active', isOrdb);
        ordbBtn.setAttribute('aria-pressed', String(isOrdb));
      }
      ['proof-ocp-rail', 'proof-ocp-center', 'proof-ocp-right'].forEach(function (id) {
        var el = document.getElementById(id);
        if (el) el.classList.toggle('is-hidden', isOrdb);
      });
      ['proof-ordb-rail', 'proof-ordb-center', 'proof-ordb-right'].forEach(function (id) {
        var el = document.getElementById(id);
        if (el) el.classList.toggle('is-hidden', !isOrdb);
      });
    }

    function formatRoleLabel(role) {
      if (role === 'exporter') return 'Exporter';
      if (role === 'device') return 'Device';
      if (role === 'agent') return 'Agent';
      if (role === 'tag') return 'Tag';
      return String(role || 'Signer');
    }

    function updateOrdbCreatePreview() {
      var revsetEl = document.getElementById('ordb-create-revset');
      var outputEl = document.getElementById('ordb-create-output');
      var noRefsEl = document.getElementById('ordb-create-no-refs');
      var noTagsEl = document.getElementById('ordb-create-no-tags');
      var previewEl = document.getElementById('ordb-create-cmd-preview');
      if (!previewEl) return;
      var cmd = ev.buildOrdbCreateCommand({
        revset: revsetEl ? revsetEl.value : 'main..feature',
        output: outputEl ? outputEl.value : 'handoff-v2.5.ordb',
        noRefs: Boolean(noRefsEl && noRefsEl.checked),
        noTags: Boolean(noTagsEl && noTagsEl.checked)
      });
      previewEl.textContent = cmd;
      return cmd;
    }

    function renderOrdbMode() {
      ensureOrdbDom();
      var state = ctx.getState();
      var bundles = ev.getHistoryBundles();
      var countEl = document.getElementById('ordb-bundles-count');
      if (countEl) countEl.textContent = String(bundles.length);

      var createPanel = document.getElementById('ordb-create-panel');
      var createToggleBtn = document.getElementById('ordb-create-toggle-btn');
      var createOpen = Boolean(state.ordbCreateOpen);
      if (createPanel) createPanel.classList.toggle('is-hidden', !createOpen);
      if (createToggleBtn) createToggleBtn.setAttribute('aria-expanded', String(createOpen));
      if (createOpen) updateOrdbCreatePreview();

      var selected = ev.getSelectedOrdbBundle();
      if (!selected) return;
      state.selectedOrdbId = selected.bundleId;
      var opts = ev.getOrdbOptions(selected);
      var evalRes = ev.evaluateOrdbBundle(selected, opts);

      var listEl = document.getElementById('ordb-bundles-list');
      if (listEl) {
        preserveFocus(listEl, function () {
          listEl.innerHTML = bundles
            .map(function (b) {
              var isSel = b.bundleId === selected.bundleId;
              var bEval = ev.evaluateOrdbBundle(b, ev.getOrdbOptions(b));
              var statusCls =
                bEval.queueStatus === 'REVOKED'
                  ? 'queue-verdict-revoked'
                  : bEval.queueStatus === 'UNTRUSTED'
                    ? 'queue-verdict-untrusted'
                    : 'queue-verdict-verified';
              var branchCount = (b.branches || []).length;
              var tagCount = (b.tags || []).length;
              var metaText =
                branchCount +
                (branchCount === 1 ? ' branch' : ' branches') +
                ' · ' +
                tagCount +
                (tagCount === 1 ? ' tag' : ' tags');
              return (
                '<li><button type="button" class="queue-item-btn' +
                (isSel ? ' is-selected' : '') +
                '" data-ordb-id="' +
                escapeHtml(b.bundleId) +
                '"><div class="queue-path">' +
                escapeHtml(b.bundleId) +
                '</div><div class="queue-meta"><span class="' +
                (isSel ? 'queue-hunks-active' : 'queue-hunks-muted') +
                '">' +
                escapeHtml(metaText) +
                '</span><span class="mono ' +
                statusCls +
                '">' +
                escapeHtml(bEval.queueStatus) +
                '</span></div></button></li>'
              );
            })
            .join('');

          var ordbQueueBtns = listEl.querySelectorAll('.queue-item-btn');
          if (window.OrdAriaState && typeof window.OrdAriaState.syncCurrentGroup === 'function') {
            window.OrdAriaState.syncCurrentGroup(
              ordbQueueBtns,
              function (btn) {
                return btn.getAttribute('data-ordb-id') === selected.bundleId;
              },
              { activeClass: 'is-selected', token: 'true' }
            );
          }
          ordbQueueBtns.forEach(function (btn) {
            btn.addEventListener('click', function () {
              ctx.getState().selectedOrdbId = btn.getAttribute('data-ordb-id');
              var fb = document.getElementById('ordb-action-feedback');
              if (fb) fb.textContent = '';
              renderOrdbMode();
            });
          });
        });
      }

      var titleEl = document.getElementById('ordb-detail-title');
      if (titleEl) titleEl.textContent = selected.bundleId;

      var verifyCmd = ev.buildOrdbVerifyCommand(selected, opts);
      var cmdEl = document.getElementById('ordb-detail-cmd');
      if (cmdEl) {
        cmdEl.textContent = verifyCmd;
        cmdEl.title = verifyCmd;
      }

      var verdictEl = document.getElementById('ordb-detail-verdict');
      if (verdictEl) {
        verdictEl.textContent = evalRes.badgeText;
        verdictEl.className = evalRes.badgeClass;
      }

      var exporterSigner = evalRes.signers.find(function (s) { return s.role === 'exporter'; }) || evalRes.signers[0];
      var expBadgeCls = exporterSigner && exporterSigner.revoked
        ? 'badge badge-refused'
        : exporterSigner && exporterSigner.trusted
          ? 'badge badge-ok'
          : 'badge badge-incomplete';
      var expBadgeText = exporterSigner && exporterSigner.revoked
        ? 'Revoked'
        : exporterSigner && exporterSigner.trusted
          ? 'Trusted'
          : 'Untrusted';
      var roleNames = [];
      evalRes.signers.forEach(function (s) {
        var lbl = formatRoleLabel(s.role);
        if (roleNames.indexOf(lbl) === -1) roleNames.push(lbl);
      });
      var rolesSummarySuffix = evalRes.hasRevoked
        ? ' (revoked signer — fail closed)'
        : evalRes.hasUntrusted
          ? ' (untrusted signer)'
          : ' (all trusted)';
      var digestShort = selected.digest && selected.digest.length > 28
        ? selected.digest.slice(0, 28) + '...'
        : selected.digest || '';

      var metaEl = document.getElementById('ordb-detail-meta');
      if (metaEl) {
        metaEl.innerHTML =
          '<div class="kv-row"><span class="kv-label">Bundle format</span><span class="kv-val mono">' +
          escapeHtml(selected.version || 'ordinality-bundle/v2') +
          '</span></div><div class="kv-row"><span class="kv-label">Exporter key</span><div class="meta-inline-actions"><span class="kv-val mono">' +
          escapeHtml(selected.exporterLabel || selected.exporterKeyId.slice(0, 12)) +
          '</span><span class="' + expBadgeCls + '">' + expBadgeText +
          '</span></div></div><div class="kv-row"><span class="kv-label">Payload digest</span><span class="kv-val mono" title="' +
          escapeHtml(selected.digest || '') + '">' + escapeHtml(digestShort) +
          '</span></div><div class="kv-row"><span class="kv-label">Signer roles</span><span class="kv-val mono">' +
          escapeHtml(roleNames.join(' · ') + rolesSummarySuffix) + '</span></div>';
      }

      var signersListEl = document.getElementById('ordb-signers-list');
      if (signersListEl) {
        preserveFocus(signersListEl, function () {
          signersListEl.innerHTML = evalRes.signers
            .map(function (s) {
              var rowCls = 'ordb-signer-row';
              var badgeCls = 'badge badge-ok';
              var badgeTxt = 'Trusted';
              if (s.revoked) {
                rowCls += ' is-revoked';
                badgeCls = 'badge badge-refused';
                badgeTxt = 'Revoked';
              } else if (!s.trusted) {
                rowCls += ' is-untrusted';
                badgeCls = 'badge badge-incomplete';
                badgeTxt = 'Untrusted';
              }
              var subParts = [s.keyId.slice(0, 16) + '...'];
              if (s.delegator) subParts.push('delegator: ' + (s.delegatorLabel || s.delegator.slice(0, 12)));
              if (s.agentRun) subParts.push('run: ' + s.agentRun.slice(0, 8));
              if (s.revoked && s.revocationReason) subParts.push('reason: ' + s.revocationReason);
              var actionHtml = !s.revoked && !s.trusted
                ? '<button type="button" class="btn btn-sm ordb-trust-key-btn" data-trust-key="' +
                  escapeHtml(s.trustKey) + '" data-trust-label="' +
                  escapeHtml(s.delegatorLabel || s.label || s.trustKey.slice(0, 12)) + '">Trust Key</button>'
                : '';
              return (
                '<div class="' + rowCls + '" data-signer-role="' + escapeHtml(s.role) + '">' +
                '<div class="ordb-signer-main"><div class="ordb-signer-title"><span class="code-chip">' +
                escapeHtml(formatRoleLabel(s.role)) + '</span><span class="mono">' +
                escapeHtml(s.label || s.keyId.slice(0, 12)) + '</span></div><div class="ordb-signer-sub">' +
                escapeHtml(subParts.join(' · ')) + '</div></div><div class="ordb-signer-actions"><span class="' +
                badgeCls + '">' + badgeTxt + '</span>' + actionHtml + '</div></div>'
              );
            })
            .join('');

          signersListEl.querySelectorAll('.ordb-trust-key-btn').forEach(function (btn) {
            btn.addEventListener('click', function () {
              var st = ctx.getState();
              var keyId = btn.getAttribute('data-trust-key');
              var keyLabel = btn.getAttribute('data-trust-label') || 'signer';
              if (!st.ordbTrustedKeys) st.ordbTrustedKeys = {};
              st.ordbTrustedKeys[keyId] = true;
              var safeFile = keyLabel.replace(/[^a-zA-Z0-9._-]/g, '-') + '.pub';
              var cmd = 'ord key import .ord/signers/' + safeFile + ' --local --yes';
              var out = 'Imported and locally trusted signer key ' + keyLabel + ' (' + keyId.slice(0, 12) + '...) in .ord/key-trust.';
              appendCliLog('$ ' + cmd, out, 0);
              announceStatus(out);
              var fb = document.getElementById('ordb-action-feedback');
              if (fb) fb.textContent = out;
              renderOrdbMode();
            });
          });
        });
      }

      var trustedOnlyBtn = document.getElementById('ordb-flag-trusted-only');
      if (trustedOnlyBtn) {
        trustedOnlyBtn.classList.toggle('is-active', Boolean(opts.trustedOnly));
        trustedOnlyBtn.setAttribute('aria-pressed', String(Boolean(opts.trustedOnly)));
      }
      var localTrustBtn = document.getElementById('ordb-flag-local-trust-only');
      if (localTrustBtn) {
        localTrustBtn.classList.toggle('is-active', Boolean(opts.localTrustOnly));
        localTrustBtn.setAttribute('aria-pressed', String(Boolean(opts.localTrustOnly)));
      }
      var allowUntrustedBtn = document.getElementById('ordb-flag-allow-untrusted');
      if (allowUntrustedBtn) {
        if (evalRes.hasRevoked) opts.allowUntrusted = false;
        allowUntrustedBtn.disabled = evalRes.hasRevoked;
        allowUntrustedBtn.classList.toggle('is-active', evalRes.allowUntrustedEffective);
        allowUntrustedBtn.setAttribute('aria-pressed', String(evalRes.allowUntrustedEffective));
      }

      var policyNoteEl = document.getElementById('ordb-policy-note');
      if (policyNoteEl) {
        policyNoteEl.classList.toggle('is-revoked', evalRes.hasRevoked);
        if (evalRes.hasRevoked) {
          policyNoteEl.textContent =
            'Fail-closed policy: revoked signers are unconditionally refused and --allow-untrusted is disabled.';
        } else if (evalRes.hasUntrusted) {
          policyNoteEl.textContent =
            'Untrusted signer detected: toggle --allow-untrusted to permit import or click Trust Key above to import into .ord/key-trust.';
        } else {
          policyNoteEl.textContent =
            'All exporter, device, agent delegator, and tag signers are trusted locally.';
        }
      }

      var prefixInput = document.getElementById('ordb-prefix-input');
      if (prefixInput && prefixInput.value !== opts.prefix) prefixInput.value = opts.prefix;
      var branchInput = document.getElementById('ordb-branch-input');
      if (branchInput && branchInput.value !== opts.branch) branchInput.value = opts.branch;
      var revSelect = document.getElementById('ordb-revision-select');
      if (revSelect) {
        var tips = Array.isArray(selected.tips) ? selected.tips : [];
        var tipOptions = tips.map(function (t) {
          var br = (selected.branches || []).find(function (b) { return b.target === t; });
          return '<option value="' + escapeHtml(t) + '">' + escapeHtml(br ? t + ' (' + br.name + ')' : t) + '</option>';
        }).join('');
        if (revSelect.innerHTML !== tipOptions) revSelect.innerHTML = tipOptions;
        revSelect.disabled = !evalRes.revisionEnabled;
        if (evalRes.selectedRevision) revSelect.value = evalRes.selectedRevision;
        else if (tips.length > 0) revSelect.value = tips[0];
      }
      var noTagsCb = document.getElementById('ordb-import-no-tags');
      if (noTagsCb) noTagsCb.checked = Boolean(opts.noTags);
      var forceCb = document.getElementById('ordb-import-force');
      if (forceCb) forceCb.checked = Boolean(opts.force);

      var importCmd = ev.buildOrdbImportCommand(selected, opts, evalRes);
      var importPreviewEl = document.getElementById('ordb-import-cmd-preview');
      if (importPreviewEl) importPreviewEl.textContent = importCmd;

      var jsonMode = state.ordbJsonMode === 'verify' ? 'verify' : 'list-refs';
      var listRefsTab = document.getElementById('ordb-json-tab-list-refs');
      var verifyTab = document.getElementById('ordb-json-tab-verify');
      if (listRefsTab) {
        listRefsTab.classList.toggle('is-active', jsonMode === 'list-refs');
        listRefsTab.setAttribute('aria-pressed', String(jsonMode === 'list-refs'));
      }
      if (verifyTab) {
        verifyTab.classList.toggle('is-active', jsonMode === 'verify');
        verifyTab.setAttribute('aria-pressed', String(jsonMode === 'verify'));
      }

      var rightCmdEl = document.getElementById('ordb-right-cmd');
      if (rightCmdEl) {
        rightCmdEl.textContent =
          jsonMode === 'verify'
            ? ev.buildOrdbVerifyCommand(selected, opts)
            : ev.buildOrdbListRefsCommand(selected, opts);
      }

      var refsTbody = document.getElementById('ordb-refs-tbody');
      if (refsTbody) {
        var rows = [];
        if (evalRes.branchOverride) {
          var targetTip = evalRes.selectedRevision || (selected.tips && selected.tips[0]) || 'tip';
          rows.push('<tr><th scope="row">branch</th><td>' + escapeHtml(targetTip + ' -> ' + evalRes.branchOverride) + '</td></tr>');
        } else if (evalRes.mappedBranches.length > 0) {
          evalRes.mappedBranches.forEach(function (br) {
            rows.push('<tr><th scope="row">branch</th><td>' + escapeHtml(br.name + ' -> ' + br.mappedRef) + '</td></tr>');
          });
        } else {
          rows.push('<tr><th scope="row">branches</th><td>(none — --no-refs)</td></tr>');
        }

        evalRes.mappedTags.forEach(function (tag) {
          var kindLabel = tag.kind === 'signed' ? 'signed tag' : tag.kind + ' tag';
          var trustSpan = '';
          if (tag.kind === 'signed') {
            var tCls = tag.trustStatus === 'revoked'
              ? 'ordb-tag-trust-revoked'
              : tag.trustStatus === 'untrusted'
                ? 'ordb-tag-trust-untrusted'
                : 'ordb-tag-trust-ok';
            var tTxt = tag.trustStatus === 'revoked'
              ? '(Revoked)'
              : tag.trustStatus === 'untrusted'
                ? '(Untrusted)'
                : '(Trusted)';
            trustSpan = ' <span class="' + tCls + '">' + tTxt + '</span>';
          }
          var skipCls = tag.skipped ? ' class="ordb-ref-skipped"' : '';
          var skipNote = tag.skipped ? ' (skipped)' : '';
          rows.push(
            '<tr><th scope="row">' + escapeHtml(kindLabel) + '</th><td' + skipCls + '>' +
            escapeHtml(tag.name) + trustSpan + escapeHtml(skipNote) + '</td></tr>'
          );
        });

        rows.push('<tr><th scope="row">tips</th><td>' + escapeHtml((selected.tips || []).join(', ')) + '</td></tr>');
        refsTbody.innerHTML = rows.join('');
      }

      var jsonViewer = document.getElementById('ordb-json-viewer');
      if (jsonViewer) {
        jsonViewer.textContent =
          jsonMode === 'verify'
            ? ev.buildOrdbVerifyJson(selected, evalRes)
            : ev.buildOrdbListRefsJson(selected, evalRes);
      }

      var footerVersion = document.getElementById('ordb-footer-version');
      if (footerVersion) footerVersion.textContent = selected.version || 'ordinality-bundle/v2';
    }

    function registerBundleCommandAdapter() {
      var readFlag = function (args, flag) {
        for (var i = 0; i < args.length; i += 1) {
          if (args[i] === flag && i + 1 < args.length) return args[i + 1];
          if (args[i].indexOf(flag + '=') === 0) return args[i].slice(flag.length + 1);
        }
        return null;
      };
      var findBundle = function (args) {
        var list = ev.getHistoryBundles();
        for (var i = 0; i < args.length; i += 1) {
          var tok = args[i];
          if (tok === '--output' || tok === '--prefix' || tok === '--branch' || tok === '--revision') { i += 1; continue; }
          if (tok.charAt(0) === '-') continue;
          var match = list.find(function (b) { return b.bundleId === tok || b.filePath === tok; });
          if (match) return match;
        }
        return ev.getSelectedOrdbBundle();
      };
      var adapterObj = {
        label: 'Offline Proofs',
        view: 'offline-proofs',
        verbs: ['bundle'],
        help: [
          'ord bundle create main..feature --output handoff.ordb --json | ord bundle verify release-v2.4.ordb --trusted-only --json | ord bundle list-refs release-v2.4.ordb --json | ord bundle import release-v2.4.ordb --prefix incoming/ --json'
        ],
        suggestions: [
          { cmd: 'ord bundle verify release-v2.4.ordb --trusted-only --json', label: 'Offline Proofs', view: 'offline-proofs' },
          { cmd: 'ord bundle list-refs release-v2.4.ordb --json', label: 'Offline Proofs', view: 'offline-proofs' },
          { cmd: 'ord bundle import release-v2.4.ordb --prefix incoming/ --json', label: 'Offline Proofs', view: 'offline-proofs' },
          { cmd: 'ord bundle create main..feature --output handoff-v2.5.ordb --json', label: 'Offline Proofs', view: 'offline-proofs' }
        ],
        execute: function (parsed) {
          var args = (parsed && parsed.args) || [];
          var sub = args[0] ? String(args[0]).toLowerCase() : '';
          var rest = args.slice(1);
          var wantsJson = rest.indexOf('--json') !== -1;
          if (!sub || sub === '--help' || sub === '-h') {
            var isHelpFlag = sub === '--help' || sub === '-h';
            return {
              output: ['Usage:', 'ord', 'bundle', '<create|verify|list-refs|import>', '[OPTIONS]'].join(' '),
              exitCode: isHelpFlag ? 0 : 2,
              announcement: 'Bundle usage shown.',
              isError: !isHelpFlag
            };
          }
          if (sub === 'create') {
            var revset = rest.find(function (t) { return t.charAt(0) !== '-'; }) || 'main..feature';
            var outPath = readFlag(rest, '--output') || 'handoff-v2.5.ordb';
            var createMsg = 'Created signed bundle ' + outPath + ' from revset ' + revset + ' (ordinality-bundle/v2).';
            return { output: createMsg, exitCode: 0, announcement: createMsg, isError: false };
          }
          var bundle = findBundle(rest);
          if (!bundle) {
            var missingMsg = 'error: no .ordb bundle found.';
            return { output: missingMsg, exitCode: 1, announcement: missingMsg, isError: true };
          }
          var baseOpts = ev.getOrdbOptions(bundle);
          var opts = Object.assign({}, baseOpts);
          if (rest.indexOf('--trusted-only') !== -1) opts.trustedOnly = true;
          if (rest.indexOf('--local-trust-only') !== -1) opts.localTrustOnly = true;
          if (rest.indexOf('--allow-untrusted') !== -1) opts.allowUntrusted = true;
          if (rest.indexOf('--no-tags') !== -1) opts.noTags = true;
          if (rest.indexOf('--force') !== -1) opts.force = true;
          var prefixArg = readFlag(rest, '--prefix');
          var branchArg = readFlag(rest, '--branch');
          var revArg = readFlag(rest, '--revision');
          if (prefixArg !== null) opts.prefix = prefixArg;
          if (branchArg !== null) opts.branch = branchArg;
          if (revArg !== null) opts.revision = revArg;
          var evalRes = ev.evaluateOrdbBundle(bundle, opts);
          if (sub === 'verify') {
            var verifyText = evalRes.verifyOk
              ? 'VERIFIED (exit 0) for ' + bundle.filePath + ' (' + bundle.revisions + ' revisions).'
              : 'REFUSED (exit 1) for ' + bundle.filePath + ': ' + (evalRes.hasRevoked ? 'revoked signer (fail closed)' : 'untrusted signer under --trusted-only') + '.';
            return {
              output: wantsJson ? ev.buildOrdbVerifyJson(bundle, evalRes) : verifyText,
              exitCode: evalRes.verifyExitCode,
              announcement: verifyText,
              isError: !evalRes.verifyOk
            };
          }
          if (sub === 'list-refs') {
            var listText = evalRes.hasRevoked
              ? 'REFUSED (exit 1): revoked signer fails closed in bundle list-refs.'
              : 'Listed ' + (bundle.branches || []).length + ' branch(es), ' + (bundle.tags || []).length + ' tag(s), ' + (bundle.tips || []).length + ' tip(s) for ' + bundle.filePath + '.';
            return {
              output: wantsJson ? ev.buildOrdbListRefsJson(bundle, evalRes) : listText,
              exitCode: evalRes.hasRevoked ? 1 : 0,
              announcement: listText,
              isError: evalRes.hasRevoked
            };
          }
          if (sub === 'import') {
            var importText = evalRes.importOk
              ? 'IMPORTED (exit 0) ' + bundle.filePath + ' -> ' + (evalRes.branchOverride || evalRes.mappedBranches.map(function (b) { return b.mappedRef; }).join(', ') || 'objects only') + '.'
              : 'IMPORT REFUSED (exit 1) for ' + bundle.filePath + ': ' + evalRes.importError;
            return { output: importText, exitCode: evalRes.importExitCode, announcement: importText, isError: !evalRes.importOk };
          }
          return {
            output: ['Usage:', 'ord', 'bundle', '<create|verify|list-refs|import>', '[OPTIONS]'].join(' '),
            exitCode: 2,
            announcement: 'Bundle command exited 2.',
            isError: true
          };
        }
      };
      if (window.OrdCommandRouter && typeof window.OrdCommandRouter.registerAdapter === 'function') {
        window.OrdCommandRouter.registerAdapter('offline-proofs-bundle', adapterObj);
      } else if (window.OrdWorkbenchCoreHelpers && typeof window.OrdWorkbenchCoreHelpers.registerCommandAdapter === 'function') {
        window.OrdWorkbenchCoreHelpers.registerCommandAdapter('offline-proofs-bundle', adapterObj);
      }
    }

    function bindEvents() {
      ensureOrdbDom();
      registerBundleCommandAdapter();
      if (window.OrdOfflineProofsOrdbEvents && typeof window.OrdOfflineProofsOrdbEvents.bind === 'function') {
        window.OrdOfflineProofsOrdbEvents.bind(ctx, {
          ev: ev,
          renderOrdbMode: renderOrdbMode,
          syncOfflineProofsModeDom: syncOfflineProofsModeDom,
          updateOrdbCreatePreview: updateOrdbCreatePreview,
          renderOfflineProofs: renderOfflineProofs
        });
      }
    }

    return {
      syncOfflineProofsModeDom: syncOfflineProofsModeDom,
      renderOrdbMode: renderOrdbMode,
      bindEvents: bindEvents
    };
  }

  window.OrdOfflineProofsOrdb = { create: create };
})();
