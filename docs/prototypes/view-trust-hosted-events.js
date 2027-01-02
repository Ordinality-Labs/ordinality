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
    var h3 = 0xc2b2ae35;
    for (var i = 0; i < seed.length; i += 1) {
      var ch = seed.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ (ch + i), 0x85ebca6b) >>> 0;
      h3 = Math.imul(h3 ^ (ch * 31 + i), 0x27d4eb2f) >>> 0;
    }
    var hex = (
      h1.toString(16).padStart(8, '0') +
      h2.toString(16).padStart(8, '0') +
      h3.toString(16).padStart(8, '0') +
      ((h1 ^ h2) >>> 0).toString(16).padStart(8, '0') +
      ((h2 ^ h3) >>> 0).toString(16).padStart(8, '0') +
      ((h1 + h3) >>> 0).toString(16).padStart(8, '0')
    );
    return (hex + hex).slice(0, 96);
  }

  function buildHostedStatusInput(hp) {
    var st = hp.status || {};
    var enr = hp.enrollment || {};
    var tls = hp.tlsSession || {};
    var activeRel = (hp.policyReleases || []).find(function (r) {
      return r.version === st.active_policy_version;
    });
    var activePolicy = activeRel
      ? { policy_id: activeRel.policy_id, epoch: activeRel.version, digest: activeRel.digest }
      : null;
    var lastSync = tls.authenticated && tls.last_sync && tls.last_sync.indexOf('not synced') === -1
      ? 'synced'
      : 'never-synced';
    return {
      enrolled: Boolean(st.enrolled),
      preview_digest: enr.pin_digest,
      team: st.team,
      repository: st.repository,
      sync_enabled: Boolean(st.sync_enabled),
      active_policy: activePolicy,
      last_sync: lastSync,
      credentials_present: Boolean(tls.authenticated),
      identity: tls.authenticated ? (tls.subject || 'operator@team.local') : null,
      expires_at_ms: tls.authenticated ? 1798300800000 : null,
      expired: tls.authenticated ? false : null,
      credentials_error: null
    };
  }

  function buildHostedPreviewInput(hp, preset, disabled) {
    var st = hp.status || {};
    var dis = disabled || {};
    var activeGrants = (preset.grants || []).filter(function (g) { return !(dis.grants && dis.grants[g]); });
    var activeTransfers = (preset.transfers || []).filter(function (t) { return !(dis.transfers && dis.transfers[t]); });
    var activeEvidence = (preset.evidence || []).filter(function (e) { return !(dis.evidence && dis.evidence[e]); });
    return {
      preview_digest: preset.preview_digest,
      team: st.team,
      repository: st.repository,
      repository_format: 1,
      hash_algorithm: 'sha384',
      signature_profile: 'pqvcs-profile-default-v1',
      authority_journal: st.authority_journal,
      target_log: st.target_log,
      target: preset.target,
      trusted_policy_publisher: st.trusted_policy_publisher,
      requested_grants: activeGrants,
      transfer_choices: activeTransfers,
      evidence_classes: activeEvidence,
      retention: {
        retention_ms: (Number(preset.retention_days) || 90) * 86400000,
        cancellation_export_ms: (Number(preset.cancellation_export_days) || 30) * 86400000
      },
      witness_roster_digest: st.witness_roster_digest
    };
  }

  function buildHostedPolicyInput(rel, dryRun) {
    return {
      activated: dryRun ? false : Boolean(rel.activated),
      dry_run: Boolean(dryRun),
      policy_id: rel.policy_id,
      epoch: rel.version,
      digest: rel.digest,
      rule_preview: Array.isArray(rel.rule_deltas) ? rel.rule_deltas.join('; ') : 'no rule changes'
    };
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
        var syncCmd = st.sync_enabled ? '$ ord hosted enable-sync --json' : '$ ord hosted disable-sync --json';
        var syncSub = st.sync_enabled ? 'enable-sync' : 'disable-sync';
        var syncMsg = st.sync_enabled
          ? 'Local transfer gate enabled (offline pin unchanged).'
          : 'Local transfer gate disabled; proofs and active policy unchanged.';
        document.getElementById('hosted-sync-feedback').textContent = syncMsg;
        announceStatus(syncMsg);
        appendCliLog(syncCmd, global.OrdCliEnvelope.buildHosted(syncSub, buildHostedStatusInput(state.data.hostedPolicy)));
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
            global.OrdCliEnvelope.buildHosted('preview', buildHostedPreviewInput(state.data.hostedPolicy, preset, state.hostedDisabledItems))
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
          global.OrdCliEnvelope.buildHosted('policy-import', buildHostedPolicyInput(rel, true))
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
          global.OrdCliEnvelope.buildHosted('policy-import', buildHostedPolicyInput(rel, false))
        );
        renderHostedPolicy();
      });
    }
  }

  global.OrdTrustHostedEvents = {
    findOpForBlameRev: findOpForBlameRev,
    computeHostedPreviewDigest: computeHostedPreviewDigest,
    buildHostedStatusInput: buildHostedStatusInput,
    buildHostedPreviewInput: buildHostedPreviewInput,
    buildHostedPolicyInput: buildHostedPolicyInput,
    bindEvents: bindEvents
  };
})(window);
