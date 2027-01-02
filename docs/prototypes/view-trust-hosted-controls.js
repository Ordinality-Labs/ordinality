/* Key Lifecycle, Trust Manifest, Hosted Enrollment, and Opt-in TLS Sync controls
 * for #key-trust-blame and #hosted-policy-gates. Loaded before view-trust-hosted.js.
 */
(function () {
  'use strict';

  function create(ctx) {
    var announceStatus = ctx.announceStatus;
    var appendCliLog = ctx.appendCliLog;
    var cliEnvelope = ctx.cliEnvelope;
    var copyValueText = ctx.copyValueText;
    var escapeHtml = ctx.escapeHtml;
    var preserveFocus = ctx.preserveFocus;

    function getSelectedKey(state) {
      var keys = (state.data.keyTrustBlame && state.data.keyTrustBlame.keys) || [];
      if (!keys.length) return null;
      var found = keys.find(function (k) {
        return k.short_id === state.selectedKeyShortId;
      });
      if (!found) {
        state.selectedKeyShortId = keys[0].short_id;
        return keys[0];
      }
      return found;
    }

    function setKeyFeedback(msg) {
      var el = document.getElementById('key-trust-feedback');
      if (el) el.textContent = msg;
      announceStatus(msg);
    }

    function setHostedFeedback(msg) {
      var el = document.getElementById('hosted-sync-feedback');
      if (el) el.textContent = msg;
      announceStatus(msg);
    }

    function useLocalScope() {
      var cb = document.getElementById('key-local-scope-checkbox');
      return cb ? Boolean(cb.checked) : true;
    }

    function formatManifestText(kt, showPending) {
      var lines = kt.keys.map(function (k) {
        var status = k.revoked
          ? 'revoked'
          : k.archived
            ? 'archived'
            : k.trusted
              ? 'trusted:' + k.scope
              : 'untrusted';
        return k.label + '  ' + k.short_id + '  ' + status;
      });
      if (showPending && kt.manifest && kt.manifest.pending_import && kt.manifest.pending_import.length) {
        kt.manifest.pending_import.forEach(function (p) {
          lines.push('+ ' + p.label + '  ' + p.short_id + '  (pending import)');
        });
      }
      return lines.join('\n');
    }

    function formatManifestDiff(kt) {
      var manifestFile = (kt.manifest && kt.manifest.file) || 'team-signers.manifest';
      var lines = ['--- a/' + manifestFile, '+++ b/' + manifestFile];
      kt.keys.forEach(function (k) {
        if (k.revoked) {
          lines.push('- ' + k.label + '  ' + k.short_id + '  trusted:' + k.scope);
          lines.push('+ ' + k.label + '  ' + k.short_id + '  revoked');
        } else if (k.archived) {
          lines.push('- ' + k.label + '  ' + k.short_id + '  active');
          lines.push('+ ' + k.label + '  ' + k.short_id + '  archived');
        } else {
          lines.push('  ' + k.label + '  ' + k.short_id + '  ' + (k.trusted ? 'trusted:' + k.scope : 'untrusted'));
        }
      });
      if (kt.manifest && kt.manifest.pending_import && kt.manifest.pending_import.length) {
        kt.manifest.pending_import.forEach(function (p) {
          lines.push('+ ' + p.label + '  ' + p.short_id + '  trusted:local (pending import)');
        });
      }
      return lines.join('\n');
    }

    function rotateActiveKey(state, labelOverride) {
      var kt = state.data.keyTrustBlame;
      var active = kt.keys.find(function (k) {
        return k.active_device;
      }) || kt.keys[0];
      if (!active) return;
      var counter = state.keyRotateCounter || 1;
      state.keyRotateCounter = counter + 1;
      var nextLabel = String(labelOverride || state.keyLabelDraft || '').trim() || active.label + '-r' + counter;
      var hexSuffix = ('0000' + (0xa100 + counter * 17).toString(16)).slice(-4);
      var newShort = ('f4' + hexSuffix + 'e9c2a8').slice(0, 12);
      var newKeyId = (newShort + active.key_id.slice(12)).slice(0, 96);
      var prevLabel = active.label;
      var prevShort = active.short_id;

      active.active_device = false;
      active.archived = true;
      active.label = prevLabel + ' (archived)';
      if (!Array.isArray(kt.archivedKeys)) kt.archivedKeys = [];
      kt.archivedKeys.unshift({
        key_id: active.key_id,
        short_id: prevShort,
        label: prevLabel,
        archived_at: '2026-12-27T17:45:00Z'
      });

      var freshKey = {
        key_id: newKeyId,
        short_id: newShort,
        label: nextLabel,
        trusted: true,
        scope: useLocalScope() ? 'local' : 'global',
        active_device: true,
        in_repository: true,
        revoked: false,
        revocation_reason: null,
        archived: false
      };
      kt.keys.unshift(freshKey);
      state.selectedKeyShortId = newShort;
      state.keyLabelDraft = '';
      if (window.OrdShellBus && window.OrdShellBus.store) {
        window.OrdShellBus.store.mutateSignerKey('rotate', { key: freshKey, sourceView: 'key-trust-blame' });
      }

      var scopeFlag = useLocalScope() ? ' --local' : '';
      appendCliLog(
        '$ ord key rotate --label ' + nextLabel + scopeFlag,
        'Rotated device key (' + freshKey.scope + '): archived ' + prevShort + ', active ' + newShort + ' (' + nextLabel + ').'
      );
      setKeyFeedback('Rotated device key: archived ' + prevShort + ', activated ' + nextLabel + ' (' + newShort + ').');
    }

    function revokeKeyById(state, shortId, reasonOverride) {
      var kt = state.data.keyTrustBlame;
      var target = kt.keys.find(function (k) {
        return k.short_id === shortId;
      });
      if (!target) return;
      if (target.active_device) {
        setKeyFeedback('Rotate the active device key before revoking ' + target.label + '.');
        return;
      }
      var reason = String(reasonOverride || state.keyRevokeReasonDraft || '').trim() || 'lost-device';
      state.selectedKeyShortId = target.short_id;
      state.keyRevokeReasonDraft = '';
      if (window.OrdShellBus && window.OrdShellBus.store) {
        window.OrdShellBus.store.mutateSignerKey('revoke', {
          key: target,
          shortId: target.short_id,
          reason: reason,
          sourceView: 'key-trust-blame'
        });
      } else {
        target.revoked = true;
        target.trusted = false;
        target.scope = 'none';
        target.revocation_reason = reason;
      }

      var scopeFlag = useLocalScope() ? ' --local' : '';
      appendCliLog(
        '$ ord key revoke ' + target.short_id + ' --reason ' + reason + scopeFlag,
        'Revoked key ' + target.short_id + ' (' + target.label + '): reason=' + reason
      );
      setKeyFeedback('Revoked ' + target.label + ' (' + target.short_id + '): ' + reason + '.');
    }

    function labelKeyById(state, shortId, labelOverride) {
      var kt = state.data.keyTrustBlame;
      var target = kt.keys.find(function (k) {
        return k.short_id === shortId;
      });
      if (!target) return;
      var nextLabel = String(labelOverride || state.keyLabelDraft || '').trim();
      if (!nextLabel) {
        state.selectedKeyShortId = target.short_id;
        state.keyLabelDraft = target.label;
        setKeyFeedback('Enter a new label for ' + target.label + ' and click Save Label.');
        return false;
      }
      var oldLabel = target.label;
      target.label = nextLabel;
      state.selectedKeyShortId = target.short_id;
      state.keyLabelDraft = '';

      var scopeFlag = useLocalScope() ? ' --local' : '';
      appendCliLog(
        '$ ord key label ' + target.short_id + ' ' + nextLabel + scopeFlag,
        'Relabeled key ' + target.short_id + ': ' + oldLabel + ' -> ' + nextLabel
      );
      setKeyFeedback('Relabeled ' + target.short_id + ' from ' + oldLabel + ' to ' + nextLabel + '.');
      return true;
    }

    function exportKeyById(state, shortId, triggerBtn) {
      var kt = state.data.keyTrustBlame;
      var target = kt.keys.find(function (k) {
        return k.short_id === shortId;
      });
      if (!target) return;
      state.selectedKeyShortId = target.short_id;
      var outFile = target.label.replace(/[^a-zA-Z0-9._-]+/g, '-') + '.pub';
      var payload = 'pqvcs/publickey/v1 key_id=' + target.key_id + ' label=' + target.label;
      copyValueText('Public key (' + outFile + ')', payload, document.getElementById('key-trust-feedback'), triggerBtn);
      appendCliLog(
        '$ ord key export ' + target.short_id + ' --output ' + outFile,
        'Exported pqvcs/publickey/v1 for ' + target.short_id + ' (' + target.label + ') -> ' + outFile
      );
    }

    function renderKeyLifecycleBar(state, onRerender) {
      var barEl = document.getElementById('key-lifecycle-bar');
      if (!barEl) return;
      var kt = state.data.keyTrustBlame;
      var selected = getSelectedKey(state);
      var manifest = kt.manifest || { file: 'team-signers.manifest', pending_import: [], imported_count: 0 };
      var pendingCount = (manifest.pending_import || []).length;
      var entryLabel =
        kt.keys.length + ' signer entries' + (state.keyManifestDryRun && pendingCount ? ' · +' + pendingCount + ' pending' : '');

      preserveFocus(barEl, function () {
        barEl.innerHTML =
          '<div class="card-header">' +
          '<h2 class="panel-heading">Key Lifecycle &amp; Trust Manifest</h2>' +
          '<span class="mono text-muted text-xs">rotate \u00b7 revoke \u00b7 label \u00b7 export \u00b7 export-manifest \u00b7 import</span>' +
          '</div>' +
          '<div class="lifecycle-split">' +
          '<div class="lifecycle-pane">' +
          '<div class="lifecycle-pane-head">' +
          '<h3 class="section-label">SELECTED KEY</h3>' +
          '<span class="mono lifecycle-selected-key" id="key-selected-readout">' +
          (selected ? escapeHtml(selected.label + ' (' + selected.short_id + ')') : 'None') +
          '</span>' +
          '</div>' +
          '<div class="lifecycle-inputs-row">' +
          '<input type="text" id="key-label-input" class="compact-input" aria-label="New key label" placeholder="New label (optional)" value="' +
          escapeHtml(state.keyLabelDraft || '') +
          '">' +
          '<input type="text" id="key-revoke-reason-input" class="compact-input" aria-label="Revocation reason" placeholder="Revocation reason" value="' +
          escapeHtml(state.keyRevokeReasonDraft || '') +
          '">' +
          '</div>' +
          '<div class="lifecycle-actions-row">' +
          '<button type="button" class="btn btn-sm" id="key-rotate-btn">Rotate Key</button>' +
          '<button type="button" class="btn btn-sm" id="key-label-save-btn">Save Label</button>' +
          '<button type="button" class="btn btn-sm" id="key-revoke-btn"' +
          (selected && (selected.active_device || selected.revoked) ? ' disabled' : '') +
          '>Revoke Key</button>' +
          '<button type="button" class="btn btn-sm" id="key-export-btn">Export Public Key</button>' +
          '</div>' +
          '</div>' +
          '<div class="lifecycle-pane">' +
          '<div class="lifecycle-pane-head">' +
          '<span class="mono lifecycle-manifest-title">' +
          escapeHtml(manifest.file || 'team-signers.manifest') +
          '</span>' +
          '<span class="text-muted lifecycle-manifest-count" id="key-manifest-count">' +
          escapeHtml(entryLabel) +
          '</span>' +
          '</div>' +
          '<pre class="manifest-preview-pre" id="key-manifest-preview" tabindex="0" role="region" aria-label="Trust manifest preview">' +
          escapeHtml(
            state.keyManifestDiffMode
              ? formatManifestDiff(kt)
              : formatManifestText(kt, state.keyManifestDryRun)
          ) +
          '</pre>' +
          '<div class="manifest-meta-row">' +
          '<div class="manifest-toolbar" role="group" aria-label="Key manifest controls">' +
          '<button type="button" class="btn btn-xs" id="key-manifest-copy-btn">Copy Manifest</button>' +
          '<button type="button" class="btn btn-xs" id="key-manifest-mode-btn" aria-pressed="' +
          String(Boolean(state.keyManifestDiffMode)) +
          '">' +
          (state.keyManifestDiffMode ? 'Raw View' : 'Diff View') +
          '</button>' +
          '</div>' +
          '<span class="mono manifest-status-text" id="key-manifest-status" aria-live="polite">' +
          escapeHtml(state.keyManifestStatus || '') +
          '</span>' +
          '</div>' +
          '<div class="lifecycle-actions-row lifecycle-actions-end">' +
          '<button type="button" class="btn btn-sm" id="key-export-manifest-btn">Export Manifest</button>' +
          '<button type="button" class="btn btn-sm" id="key-import-dryrun-btn">Dry-Run Import</button>' +
          '<button type="button" class="btn btn-sm btn-primary" id="key-import-apply-btn"' +
          (pendingCount === 0 ? ' disabled' : '') +
          '>Apply Import</button>' +
          '</div>' +
          '</div>' +
          '</div>';

        var labelInput = document.getElementById('key-label-input');
        if (labelInput) {
          labelInput.addEventListener('input', function (e) {
            state.keyLabelDraft = e.target.value;
          });
        }
        var revokeInput = document.getElementById('key-revoke-reason-input');
        if (revokeInput) {
          revokeInput.addEventListener('input', function (e) {
            state.keyRevokeReasonDraft = e.target.value;
          });
        }

        document.getElementById('key-rotate-btn').addEventListener('click', function () {
          rotateActiveKey(state, state.keyLabelDraft);
          onRerender();
        });

        document.getElementById('key-label-save-btn').addEventListener('click', function () {
          var target = getSelectedKey(state);
          if (!target) return;
          if (labelKeyById(state, target.short_id, state.keyLabelDraft)) {
            onRerender();
          }
        });

        document.getElementById('key-revoke-btn').addEventListener('click', function () {
          var target = getSelectedKey(state);
          if (!target) return;
          revokeKeyById(state, target.short_id, state.keyRevokeReasonDraft);
          onRerender();
        });

        document.getElementById('key-export-btn').addEventListener('click', function () {
          var target = getSelectedKey(state);
          if (!target) return;
          exportKeyById(state, target.short_id, '#key-export-btn');
          onRerender();
        });

        document.getElementById('key-manifest-copy-btn').addEventListener('click', function () {
          var manifestFile = manifest.file || 'team-signers.manifest';
          var isDiff = Boolean(state.keyManifestDiffMode);
          var text = isDiff
            ? formatManifestDiff(kt)
            : formatManifestText(kt, state.keyManifestDryRun);
          Promise.resolve(
            copyValueText(
              'Team manifest (' + manifestFile + ')',
              text,
              document.getElementById('key-trust-feedback'),
              '#key-manifest-copy-btn'
            )
          ).then(function (ok) {
            state.keyManifestStatus = ok ? 'Copied ' + (isDiff ? 'diff' : 'manifest') : 'Copy failed';
            var statusEl = document.getElementById('key-manifest-status');
            if (statusEl) statusEl.textContent = state.keyManifestStatus;
          });
        });

        document.getElementById('key-manifest-mode-btn').addEventListener('click', function () {
          state.keyManifestDiffMode = !state.keyManifestDiffMode;
          state.keyManifestStatus = state.keyManifestDiffMode ? 'Showing manifest diff' : 'Showing raw manifest';
          announceStatus(state.keyManifestStatus + '.');
          onRerender();
        });

        document.getElementById('key-export-manifest-btn').addEventListener('click', function () {
          var manifestFile = manifest.file || 'team-signers.manifest';
          var text = formatManifestText(kt, false);
          manifest.last_exported = '2026-12-27T17:46:00Z';
          state.keyManifestStatus = 'Exported ' + manifestFile + ' (' + kt.keys.length + ' entries)';
          copyValueText(
            'Team manifest (' + manifestFile + ')',
            text,
            document.getElementById('key-trust-feedback'),
            '#key-export-manifest-btn'
          );
          appendCliLog(
            '$ ord key export-manifest --all --output ' + manifestFile,
            'Exported ' + kt.keys.length + ' signer entries -> ' + manifestFile
          );
          onRerender();
        });

        document.getElementById('key-import-dryrun-btn').addEventListener('click', function () {
          var manifestFile = manifest.file || 'team-signers.manifest';
          var scopeFlag = useLocalScope() ? ' --local' : '';
          state.keyManifestDryRun = true;
          var planned = (manifest.pending_import || []).map(function (p) {
            return p.label + ' (' + p.short_id + ')';
          });
          manifest.dry_run_summary = planned.length
            ? 'Dry-run: ' + planned.length + ' signer(s) ready to import (' + planned.join(', ') + ').'
            : 'Dry-run: trust store is already up to date with ' + manifestFile + '.';
          appendCliLog(
            '$ ord key import ' + manifestFile + ' --dry-run' + scopeFlag,
            manifest.dry_run_summary
          );
          setKeyFeedback(manifest.dry_run_summary);
          onRerender();
        });

        document.getElementById('key-import-apply-btn').addEventListener('click', function () {
          var manifestFile = manifest.file || 'team-signers.manifest';
          var scopeFlag = useLocalScope() ? ' --local' : '';
          var pending = manifest.pending_import || [];
          if (!pending.length) return;
          var added = [];
          pending.forEach(function (entry) {
            var exists = kt.keys.some(function (k) {
              return k.short_id === entry.short_id;
            });
            if (!exists) {
              var imported = Object.assign({}, entry, {
                trusted: true,
                scope: useLocalScope() ? 'local' : 'global'
              });
              kt.keys.push(imported);
              added.push(imported.short_id);
            }
          });
          manifest.pending_import = [];
          manifest.imported_count = (manifest.imported_count || 0) + added.length;
          state.keyManifestDryRun = false;
          if (added.length && window.OrdShellBus && window.OrdShellBus.store) {
            window.OrdShellBus.store.mutateSignerKey('import', {
              shortId: added[0],
              sourceView: 'key-trust-blame'
            });
          }
          appendCliLog(
            '$ ord key import ' + manifestFile + ' --yes' + scopeFlag,
            'Imported ' + added.length + ' signer key(s) from ' + manifestFile + ' (' + added.join(', ') + ').'
          );
          setKeyFeedback('Imported ' + added.length + ' signer key(s) from ' + manifestFile + '.');
          onRerender();
        });
      }, {
        getKey: function (el) {
          return el ? el.id : null;
        },
        resolveFallback: function (container, snapshot) {
          var key = snapshot && (snapshot.key || snapshot.id);
          if (key === 'key-revoke-btn') {
            return [
              container.querySelector('#key-export-btn'),
              container.querySelector('#key-label-save-btn'),
              container.querySelector('#key-rotate-btn')
            ];
          }
          if (key === 'key-import-apply-btn') {
            return [
              container.querySelector('#key-import-dryrun-btn'),
              container.querySelector('#key-export-manifest-btn')
            ];
          }
          return [
            container.querySelector('#key-rotate-btn'),
            container.querySelector('button')
          ];
        }
      });
    }

    function renderHostedSyncBar(state, onRerender) {
      var barEl = document.getElementById('hosted-sync-bar');
      if (!barEl) return;
      var hp = state.data.hostedPolicy;
      var st = hp.status;
      var enrollment = hp.enrollment || {
        preview_file: 'enrollment-preview.bin',
        publisher_key_file: 'policy-publisher.pub',
        pin_digest: '',
        publisher_trusted: true
      };
      var tls = hp.tlsSession || {
        endpoint: 'https://appliance.local:8448/v1/oidc/exchange',
        credentials_file: '.ord/hosted-credentials.conf',
        proof_file: '.ord/proofs/pcc_8f2a9c41.ocp',
        authenticated: false,
        subject: null,
        remote_policy_version: st.active_policy_version + 1,
        last_sync: 'not synced (offline default)',
        pushed_proofs: 0
      };
      var preset = hp.previewPresets[state.selectedHostedPreset] || hp.previewPresets['strict-evidence'];
      var tlsEnabled = Boolean(state.hostedClientMode);
      var pinLabel = st.enrolled
        ? st.target + ' \u00b7 pin ' + (enrollment.pin_digest || preset.preview_digest).slice(0, 10) + '...'
        : 'unenrolled (local proofs preserved)';
      var tlsStatusText = !tlsEnabled
        ? 'disabled (offline default build)'
        : tls.authenticated
          ? 'mTLS active (' + (tls.subject || 'operator') + ') \u00b7 ' + tls.last_sync
          : 'enabled \u00b7 not logged in';

      preserveFocus(barEl, function () {
        barEl.innerHTML =
          '<div class="card-header hosted-bar-header">' +
          '<h2 class="panel-heading">Hosted Enrollment &amp; Opt-in TLS Sync</h2>' +
          '<span class="badge ' +
          (tlsEnabled ? 'badge-accent' : 'badge-ok') +
          '" id="hosted-client-mode-badge">' +
          (tlsEnabled ? 'hosted-client (TLS)' : 'offline mode (default)') +
          '</span>' +
          '</div>' +
          '<div class="hosted-sync-split">' +
          '<div class="hosted-sync-pane">' +
          '<div class="hosted-pane-head">' +
          '<h3 class="section-label">OFFLINE ENROLLMENT</h3>' +
          '<span class="mono text-muted hosted-pin-summary" id="hosted-pin-summary">' +
          escapeHtml(pinLabel) +
          '</span>' +
          '</div>' +
          '<div class="hosted-enroll-row">' +
          '<input type="text" id="hosted-approve-digest-input" class="compact-input mono" aria-label="Approve preview digest" placeholder="Approve digest..." value="' +
          escapeHtml(state.hostedApproveDigestInput || '') +
          '">' +
          '<button type="button" class="btn btn-sm" id="hosted-use-preview-digest-btn">Use Preview</button>' +
          '<button type="button" class="btn btn-sm btn-primary" id="hosted-enroll-btn">Enroll</button>' +
          '<button type="button" class="btn btn-sm" id="hosted-unenroll-btn"' +
          (!st.enrolled ? ' disabled' : '') +
          '>Unenroll</button>' +
          '<button type="button" class="btn btn-sm" id="hosted-trust-publisher-btn">Trust Publisher</button>' +
          '</div>' +
          '</div>' +
          '<div class="hosted-sync-pane">' +
          '<div class="hosted-pane-head">' +
          '<label class="checkbox-label hosted-client-toggle">' +
          '<input type="checkbox" id="hosted-client-mode-checkbox"' +
          (tlsEnabled ? ' checked' : '') +
          '>' +
          '<span>Opt-in <code class="mono">--features hosted-client</code> (TLS)</span>' +
          '</label>' +
          '<span class="mono text-muted hosted-tls-status" id="hosted-tls-status">' +
          escapeHtml(tlsStatusText) +
          '</span>' +
          '</div>' +
          '<div class="hosted-tls-actions">' +
          '<button type="button" class="btn btn-sm" id="hosted-login-btn"' +
          (!tlsEnabled ? ' disabled' : '') +
          '>Login</button>' +
          '<button type="button" class="btn btn-sm" id="hosted-policy-pull-btn"' +
          (!tlsEnabled ? ' disabled' : '') +
          '>Policy Pull</button>' +
          '<button type="button" class="btn btn-sm" id="hosted-proof-push-btn"' +
          (!tlsEnabled ? ' disabled' : '') +
          '>Proof Push</button>' +
          '<button type="button" class="btn btn-sm" id="hosted-sync-status-btn"' +
          (!tlsEnabled ? ' disabled' : '') +
          '>Sync Status</button>' +
          '</div>' +
          '</div>' +
          '</div>';

        var digestInput = document.getElementById('hosted-approve-digest-input');
        if (digestInput) {
          digestInput.addEventListener('input', function (e) {
            state.hostedApproveDigestInput = e.target.value;
          });
        }

        document.getElementById('hosted-use-preview-digest-btn').addEventListener('click', function () {
          state.hostedApproveDigestInput = preset.preview_digest;
          setHostedFeedback('Loaded preview digest ' + preset.preview_digest.slice(0, 12) + '... into Enroll.');
          onRerender();
        });

        document.getElementById('hosted-enroll-btn').addEventListener('click', function () {
          var supplied = String(state.hostedApproveDigestInput || '').trim() || preset.preview_digest;
          if (supplied !== preset.preview_digest) {
            setHostedFeedback('Digest mismatch: copy the active preview digest before enrolling.');
            return;
          }
          var wasEnrolled = Boolean(st.enrolled);
          var replaceFlag = wasEnrolled ? ' --replace' : '';
          st.target = preset.target;
          enrollment.pin_digest = preset.preview_digest;
          enrollment.enrolled_at = '2026-12-27T17:46:00Z';
          state.hostedApproveDigestInput = preset.preview_digest;
          if (window.OrdShellBus && window.OrdShellBus.store) {
            window.OrdShellBus.store.setHostedSyncEnabled(true, { enrolled: true, sourceView: 'hosted-policy-gates' });
          } else {
            st.enrolled = true;
            st.sync_enabled = true;
          }
          var activeRel = (hp.policyReleases || []).find(function (r) { return r.version === st.active_policy_version; });
          appendCliLog(
            '$ ord hosted enroll --approve-digest ' + preset.preview_digest + ' --from-preview ' + enrollment.preview_file + replaceFlag + ' --json',
            window.OrdCliEnvelope.buildHosted('enroll', {
              preview_digest: preset.preview_digest,
              team: st.team,
              repository: st.repository,
              sync_enabled: true,
              active_policy: activeRel ? { policy_id: activeRel.policy_id, epoch: activeRel.version, digest: activeRel.digest } : null,
              last_sync: 'never-synced',
              outcome: wasEnrolled ? 'replaced' : 'pinned'
            })
          );
          setHostedFeedback('Pinned enrollment for ' + st.target + ' (' + preset.preview_digest.slice(0, 12) + '...).');
          onRerender();
        });

        document.getElementById('hosted-unenroll-btn').addEventListener('click', function () {
          if (!st.enrolled) return;
          var hadCreds = Boolean(tls.authenticated);
          if (window.OrdShellBus && window.OrdShellBus.store) {
            window.OrdShellBus.store.setHostedSyncEnabled(false, { enrolled: false, sourceView: 'hosted-policy-gates' });
          } else {
            st.enrolled = false;
            st.sync_enabled = false;
          }
          appendCliLog(
            '$ ord hosted unenroll --yes --json',
            window.OrdCliEnvelope.buildHosted('unenroll', {
              preview_digest: enrollment.pin_digest || preset.preview_digest,
              team: st.team,
              repository: st.repository,
              removed_credentials: hadCreds,
              removed_transport_profile: true
            })
          );
          setHostedFeedback('Removed local enrollment pin; local proofs and staged policies preserved.');
          onRerender();
        });

        document.getElementById('hosted-trust-publisher-btn').addEventListener('click', function () {
          enrollment.publisher_trusted = true;
          appendCliLog(
            '$ ord hosted trust-publisher ' + enrollment.publisher_key_file + ' --json',
            window.OrdCliEnvelope.buildHosted('trust-publisher', {
              key_id: st.trusted_policy_publisher,
              installed: true
            })
          );
          setHostedFeedback('Installed trusted policy publisher key from ' + enrollment.publisher_key_file + '.');
          onRerender();
        });

        document.getElementById('hosted-client-mode-checkbox').addEventListener('change', function (e) {
          state.hostedClientMode = Boolean(e.target.checked);
          var msg = state.hostedClientMode
            ? 'Enabled simulated --features hosted-client (TLS) controls.'
            : 'Returned to default offline hosted mode; TLS sync buttons disabled.';
          setHostedFeedback(msg);
          onRerender();
        });

        document.getElementById('hosted-login-btn').addEventListener('click', function () {
          if (!state.hostedClientMode) return;
          tls.authenticated = true;
          tls.subject = 'oidc:operator@team.local';
          tls.last_sync = 'mTLS issued';
          appendCliLog(
            '$ ord hosted login --endpoint ' + tls.endpoint + ' --json',
            window.OrdCliEnvelope.buildHosted('login', {
              identity: 'operator@team.local',
              subject: tls.subject,
              expires_at_ms: 1798300800000,
              credentials_path: tls.credentials_file,
              exchange_endpoint: tls.endpoint
            })
          );
          setHostedFeedback('Simulated OIDC login complete; mTLS credentials written to ' + tls.credentials_file + '.');
          onRerender();
        });

        document.getElementById('hosted-policy-pull-btn').addEventListener('click', function () {
          if (!state.hostedClientMode) return;
          if (!st.sync_enabled) {
            setHostedFeedback('Blocked locally by sync gate: run Enable Sync before policy-pull.');
            return;
          }
          var pendingRel = hp.policyReleases.find(function (r) {
            return !r.activated;
          });
          var targetRel = pendingRel || hp.policyReleases.find(function (r) {
            return r.version === st.active_policy_version;
          }) || hp.policyReleases[0];
          if (pendingRel) {
            pendingRel.activated = true;
            st.active_policy_version = pendingRel.version;
          }
          tls.last_sync = 'policy v' + st.active_policy_version + ' pulled';
          appendCliLog(
            '$ ord hosted policy-pull --json',
            window.OrdCliEnvelope.buildHosted('policy-pull', {
              activated: Boolean(pendingRel),
              dry_run: false,
              policy_id: targetRel && targetRel.policy_id,
              epoch: targetRel ? targetRel.version : st.active_policy_version,
              digest: targetRel && targetRel.digest,
              rule_preview: targetRel && Array.isArray(targetRel.rule_deltas) ? targetRel.rule_deltas.join('; ') : 'no rule changes'
            })
          );
          setHostedFeedback('Pulled and verified signed policy v' + st.active_policy_version + ' over simulated TLS.');
          onRerender();
        });

        document.getElementById('hosted-proof-push-btn').addEventListener('click', function () {
          if (!state.hostedClientMode) return;
          if (!st.sync_enabled) {
            setHostedFeedback('Blocked locally by sync gate: run Enable Sync before proof-push.');
            return;
          }
          tls.pushed_proofs = (tls.pushed_proofs || 0) + 1;
          tls.last_sync = tls.pushed_proofs + ' proof(s) pushed';
          var proofName = String(tls.proof_file || 'change.ocp').split('/').pop() || 'change.ocp';
          appendCliLog(
            '$ ord hosted proof-push ' + tls.proof_file + ' --json',
            window.OrdCliEnvelope.buildHosted('proof-push', {
              outcome: 'host-accepted',
              proof_name: proofName,
              proof_id: enrollment.pin_digest || preset.preview_digest,
              receipt_digest: st.witness_roster_digest
            })
          );
          setHostedFeedback('Pushed ' + tls.proof_file + ' to pinned appliance (simulated TLS).');
          onRerender();
        });

        document.getElementById('hosted-sync-status-btn').addEventListener('click', function () {
          if (!state.hostedClientMode) return;
          tls.last_sync = 'checked v' + st.active_policy_version + '/v' + tls.remote_policy_version;
          var policySync = st.active_policy_version === tls.remote_policy_version ? 'in-sync' : 'update-available';
          appendCliLog(
            '$ ord hosted sync-status --json',
            window.OrdCliEnvelope.buildHosted('sync-status', {
              sync_enabled: Boolean(st.sync_enabled),
              remote_reachable: true,
              remote_outcome: 'host-accepted',
              policy_sync: policySync,
              local_policy_epoch: st.active_policy_version,
              remote_policy_epoch: tls.remote_policy_version
            })
          );
          setHostedFeedback(
            'Sync status: local v' + st.active_policy_version + ', remote v' + tls.remote_policy_version + '.'
          );
          onRerender();
        });
      }, {
        getKey: function (el) {
          return el ? el.id : null;
        },
        resolveFallback: function (container, snapshot) {
          var key = snapshot && (snapshot.key || snapshot.id);
          if (key === 'hosted-unenroll-btn') {
            return [
              container.querySelector('#hosted-enroll-btn'),
              container.querySelector('#hosted-trust-publisher-btn'),
              container.querySelector('#hosted-use-preview-digest-btn')
            ];
          }
          if (
            key === 'hosted-login-btn' ||
            key === 'hosted-policy-pull-btn' ||
            key === 'hosted-proof-push-btn' ||
            key === 'hosted-sync-status-btn'
          ) {
            return [
              container.querySelector('#hosted-client-mode-checkbox'),
              container.querySelector('#hosted-enroll-btn')
            ];
          }
          return [
            container.querySelector('#hosted-enroll-btn'),
            container.querySelector('button')
          ];
        }
      });
    }

    return {
      rotateActiveKey: rotateActiveKey,
      revokeKeyById: revokeKeyById,
      labelKeyById: labelKeyById,
      exportKeyById: exportKeyById,
      renderKeyLifecycleBar: renderKeyLifecycleBar,
      renderHostedSyncBar: renderHostedSyncBar
    };
  }

  window.OrdTrustHostedControls = { create: create };
})();
