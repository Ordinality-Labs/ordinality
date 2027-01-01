/* Lazy-loaded event wiring and helpers for View 8 (Key Trust & Blame) and View 9 (Hosted Policy Gates).
 * Bundled into the `view-trust-hosted` chunk and invoked once by ensureTrustHostedViews() in app.js.
 */
(function (global) {
  'use strict';

  function findOpForBlameRev(state, rev) {
    var data = state.data.opDiffEvolog;
    var evoKeys = Object.keys(data.evologByRev || {});
    for (var i = 0; i < evoKeys.length; i += 1) {
      var evoKey = evoKeys[i];
      var entries = (data.evologByRev[evoKey] && data.evologByRev[evoKey].entries) || [];
      for (var j = 0; j < entries.length; j += 1) {
        if (entries[j].revision && entries[j].revision.indexOf(rev) !== -1) {
          return { opId: entries[j].op_id, evoRev: evoKey, entry: entries[j] };
        }
      }
    }
    var fallbackOp = data.operations && data.operations[0] ? data.operations[0].op_id : 'op_91f4c2';
    return { opId: fallbackOp, evoRev: '@', entry: null };
  }

  function computeHostedPreviewDigest(preset, disabled) {
    var activeGrants = preset.grants.filter(function (g) {
      return !(disabled.grants && disabled.grants[g]);
    });
    var activeTransfers = preset.transfers.filter(function (t) {
      return !(disabled.transfers && disabled.transfers[t]);
    });
    var activeEvidence = preset.evidence.filter(function (e) {
      return !(disabled.evidence && disabled.evidence[e]);
    });
    var seed = [
      preset.target,
      String(preset.retention_days),
      String(preset.cancellation_export_days),
      activeGrants.join(','),
      activeTransfers.join(','),
      activeEvidence.join(',')
    ].join('|');
    var h1 = 0x811c9dc5;
    var h2 = 0x9e3779b9;
    for (var i = 0; i < seed.length; i += 1) {
      var ch = seed.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ (ch + i), 0x85ebca6b) >>> 0;
    }
    var hex = (
      h1.toString(16).padStart(8, '0') +
      h2.toString(16).padStart(8, '0') +
      ((h1 ^ h2) >>> 0).toString(16).padStart(8, '0') +
      ((h1 + h2) >>> 0).toString(16).padStart(8, '0')
    );
    return (hex + hex).slice(0, 64);
  }

  var bound = false;

  function bindEvents(ctx) {
    if (bound) return;
    bound = true;

    var getState = ctx.getState;
    var announceStatus = ctx.announceStatus;
    var appendCliLog = ctx.appendCliLog;
    var cliEnvelope = ctx.cliEnvelope;
    var shellBus = ctx.shellBus || {};
    var renderKeyTrustBlame = ctx.renderKeyTrustBlame;
    var renderHostedPolicy = ctx.renderHostedPolicy;

    /* View 8: Key Trust & Blame Events */
    var blameFileSel = document.getElementById('blame-file-select');
    if (blameFileSel) {
      blameFileSel.addEventListener('change', function (e) {
        var state = getState();
        state.selectedBlameFile = e.target.value;
        var lines = state.data.keyTrustBlame.blameFiles[state.selectedBlameFile] || [];
        appendCliLog(
          '$ ord blame ' + state.selectedBlameFile + ' --json',
          cliEnvelope('blame', { path: state.selectedBlameFile, lines: lines })
        );
        announceStatus(
          'Loaded blame for ' +
            state.selectedBlameFile +
            ' (' +
            lines.length +
            (lines.length === 1 ? ' annotated line).' : ' annotated lines).')
        );
        renderKeyTrustBlame();
      });
    }

    var provRevsetSel = document.getElementById('provenance-revset-select');
    if (provRevsetSel) {
      provRevsetSel.addEventListener('change', function (e) {
        var state = getState();
        state.selectedProvenanceRevset = e.target.value;
        var prov = state.data.keyTrustBlame.provenanceByRevset[state.selectedProvenanceRevset];
        if (prov) {
          appendCliLog(
            '$ ord provenance ' + state.selectedProvenanceRevset + ' --format json',
            global.OrdCliEnvelope.buildProvenance(
              Object.assign({ revset: state.selectedProvenanceRevset, keys: state.data.keyTrustBlame.keys }, prov)
            )
          );
          var humanCount = prov.human_signers ? prov.human_signers.length : 0;
          var agentCount = prov.agent_runs ? prov.agent_runs.length : 0;
          announceStatus(
            'Loaded provenance for ' +
              state.selectedProvenanceRevset +
              ' (' +
              humanCount +
              (humanCount === 1 ? ' human signer, ' : ' human signers, ') +
              agentCount +
              (agentCount === 1 ? ' agent run).' : ' agent runs).')
          );
        }
        renderKeyTrustBlame();
      });
    }

    /* View 9: Hosted Policy Gates Events */
    var hostedToggleSyncBtn = document.getElementById('hosted-toggle-sync-btn');
    if (hostedToggleSyncBtn) {
      hostedToggleSyncBtn.addEventListener('click', function () {
        var state = getState();
        var st = state.data.hostedPolicy.status;
        var nextEnabled = !st.sync_enabled;
        if (shellBus.store) {
          shellBus.store.setHostedSyncEnabled(nextEnabled, { sourceView: 'hosted-policy-gates' });
        } else {
          st.sync_enabled = nextEnabled;
        }
        var syncCmd = st.sync_enabled ? '$ ord hosted enable-sync && ord hosted status --json' : '$ ord hosted disable-sync && ord hosted status --json';
        var syncMsg = st.sync_enabled
          ? 'Local transfer gate enabled (offline pin unchanged).'
          : 'Local transfer gate disabled; proofs and active policy unchanged.';
        document.getElementById('hosted-sync-feedback').textContent = syncMsg;
        announceStatus(syncMsg);
        appendCliLog(syncCmd, global.OrdCliEnvelope.buildHosted('status', st));
        renderHostedPolicy();
      });
    }

    var hostedPresetSel = document.getElementById('hosted-preset-select');
    if (hostedPresetSel) {
      hostedPresetSel.addEventListener('change', function (e) {
        var state = getState();
        state.selectedHostedPreset = e.target.value;
        var preset = state.data.hostedPolicy.previewPresets[state.selectedHostedPreset];
        if (preset) {
          appendCliLog(
            '$ ord hosted preview --target ' + preset.target + ' --json',
            global.OrdCliEnvelope.buildHosted('preview', preset)
          );
          announceStatus(
            'Loaded enrollment preview for ' +
              preset.target +
              ' (' +
              preset.retention_days +
              'd retention).'
          );
        }
        renderHostedPolicy();
      });
    }

    var hostedReleaseSel = document.getElementById('hosted-release-select');
    if (hostedReleaseSel) {
      hostedReleaseSel.addEventListener('change', function (e) {
        var state = getState();
        state.selectedHostedRelease = e.target.value;
        document.getElementById('hosted-policy-feedback').textContent = '';
        var rel = state.data.hostedPolicy.policyReleases.find(function (r) {
          return r.id === state.selectedHostedRelease;
        });
        announceStatus(
          rel
            ? 'Selected policy release ' +
                rel.id +
                ' (v' +
                rel.version +
                ', ' +
                (rel.activated ? 'active' : 'staged') +
                ').'
            : 'Selected policy release ' + state.selectedHostedRelease + '.'
        );
        renderHostedPolicy();
      });
    }

    var hostedDryRunBtn = document.getElementById('hosted-dry-run-btn');
    if (hostedDryRunBtn) {
      hostedDryRunBtn.addEventListener('click', function () {
        var state = getState();
        var rel = state.data.hostedPolicy.policyReleases.find(function (r) {
          return r.id === state.selectedHostedRelease;
        });
        if (!rel) return;
        var dryRunMsg =
          'Dry-run PASS for ' + rel.id + ' (signature & chain verified; not activated).';
        document.getElementById('hosted-policy-feedback').textContent = dryRunMsg;
        announceStatus(dryRunMsg);
        appendCliLog(
          '$ ord hosted policy-import ' + rel.id + ' --dry-run --json',
          global.OrdCliEnvelope.buildHosted('policy-import', Object.assign({ dry_run: true }, rel))
        );
      });
    }

    var hostedActivateBtn = document.getElementById('hosted-activate-policy-btn');
    if (hostedActivateBtn) {
      hostedActivateBtn.addEventListener('click', function () {
        var state = getState();
        var rel = state.data.hostedPolicy.policyReleases.find(function (r) {
          return r.id === state.selectedHostedRelease;
        });
        if (!rel || rel.activated) return;
        rel.activated = true;
        state.data.hostedPolicy.status.active_policy_version = rel.version;
        var activateMsg = 'Activated signed policy v' + rel.version + ' from ' + rel.id + '.';
        document.getElementById('hosted-policy-feedback').textContent = activateMsg;
        announceStatus(activateMsg);
        appendCliLog(
          '$ ord hosted policy-import ' + rel.id + ' --json',
          global.OrdCliEnvelope.buildHosted('policy-import', Object.assign({ dry_run: false }, rel))
        );
        renderHostedPolicy();
      });
    }
  }

  global.OrdTrustHostedEvents = {
    findOpForBlameRev: findOpForBlameRev,
    computeHostedPreviewDigest: computeHostedPreviewDigest,
    bindEvents: bindEvents
  };
})(window);
