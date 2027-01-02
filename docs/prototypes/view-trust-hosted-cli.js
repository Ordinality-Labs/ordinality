/* Declarative OrdCommandRouter adapters for Key Trust & Blame (`ord key`,
 * `ord blame`, `ord provenance`) and Hosted Policy Gates (`ord hosted`).
 * Loaded immediately before view-trust-hosted.js.
 */
(function () {
  'use strict';

  function readFlag(args, flagNames) {
    var list = Array.isArray(args) ? args : [];
    for (var i = 0; i < list.length; i += 1) {
      var tok = list[i];
      for (var j = 0; j < flagNames.length; j += 1) {
        var f = flagNames[j];
        if (tok === f && i + 1 < list.length) return list[i + 1];
        if (tok.indexOf(f + '=') === 0) return tok.slice(f.length + 1);
      }
    }
    return null;
  }

  function readAllFlags(args, flagNames) {
    var list = Array.isArray(args) ? args : [];
    var out = [];
    for (var i = 0; i < list.length; i += 1) {
      var tok = list[i];
      for (var j = 0; j < flagNames.length; j += 1) {
        var f = flagNames[j];
        if (tok === f && i + 1 < list.length) { out.push(list[i + 1]); i += 1; break; }
        if (tok.indexOf(f + '=') === 0) { out.push(tok.slice(f.length + 1)); break; }
      }
    }
    return out;
  }

  var REQUIRED_PREVIEW_FLAGS = [
    '--team', '--authority-journal', '--target-log', '--target',
    '--trusted-policy-publisher', '--witness-roster-digest',
    '--grant', '--transfer', '--evidence', '--retention-ms', '--cancellation-export-ms'
  ];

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

  function buildHostedPreviewInput(hp, preset, disabled, overrides) {
    var st = hp.status || {};
    var dis = disabled || {};
    var ov = overrides || {};
    var activeGrants = ov.grants && ov.grants.length
      ? ov.grants
      : (preset.grants || []).filter(function (g) { return !(dis.grants && dis.grants[g]); });
    var activeTransfers = ov.transfers && ov.transfers.length
      ? ov.transfers
      : (preset.transfers || []).filter(function (t) { return !(dis.transfers && dis.transfers[t]); });
    var activeEvidence = ov.evidence && ov.evidence.length
      ? ov.evidence
      : (preset.evidence || []).filter(function (e) { return !(dis.evidence && dis.evidence[e]); });
    return {
      preview_digest: preset.preview_digest,
      team: ov.team || st.team,
      repository: st.repository,
      repository_format: 1,
      hash_algorithm: 'sha384',
      signature_profile: 'pqvcs-profile-default-v1',
      authority_journal: ov.authority_journal || st.authority_journal,
      target_log: ov.target_log || st.target_log,
      target: ov.target || preset.target,
      trusted_policy_publisher: ov.trusted_policy_publisher || st.trusted_policy_publisher,
      requested_grants: activeGrants,
      transfer_choices: activeTransfers,
      evidence_classes: activeEvidence,
      retention: {
        retention_ms: ov.retention_ms !== null && ov.retention_ms !== undefined
          ? ov.retention_ms
          : (Number(preset.retention_days) || 90) * 86400000,
        cancellation_export_ms: ov.cancellation_export_ms !== null && ov.cancellation_export_ms !== undefined
          ? ov.cancellation_export_ms
          : (Number(preset.cancellation_export_days) || 30) * 86400000
      },
      witness_roster_digest: ov.witness_roster_digest || st.witness_roster_digest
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

  function firstPositional(args, valueFlags) {
    var list = Array.isArray(args) ? args : [];
    var skipSet = valueFlags || {};
    for (var i = 0; i < list.length; i += 1) {
      var tok = list[i];
      if (skipSet[tok]) {
        i += 1;
        continue;
      }
      if (tok.charAt(0) === '-') continue;
      return tok;
    }
    return null;
  }

  function findKeyByToken(state, kt, token) {
    if (!kt || !Array.isArray(kt.keys) || kt.keys.length === 0) return null;
    if (!token) {
      return (
        kt.keys.find(function (k) { return k.short_id === state.selectedKeyShortId; }) ||
        kt.keys.find(function (k) { return !k.active_device && !k.revoked; }) ||
        kt.keys[0]
      );
    }
    var lower = String(token).toLowerCase();
    return (
      kt.keys.find(function (k) {
        return (
          k.short_id.toLowerCase() === lower ||
          k.key_id.toLowerCase().indexOf(lower) === 0 ||
          k.label.toLowerCase() === lower
        );
      }) || null
    );
  }

  function register(ctx) {
    if (!window.OrdCommandRouter || typeof window.OrdCommandRouter.registerAdapter !== 'function') return;

    var getState = ctx.getState;
    var cliEnvelope = ctx.cliEnvelope;
    var computeHostedPreviewDigest = ctx.computeHostedPreviewDigest;
    var renderKeyTrustBlame = ctx.renderKeyTrustBlame;
    var renderHostedPolicy = ctx.renderHostedPolicy;

    function executeTrustBlameAdapter(parsed) {
      var state = getState();
      var kt = state.data && state.data.keyTrustBlame;
      if (!kt) {
        return { output: 'error: key trust and blame fixture unavailable.', exitCode: 1, isError: true };
      }
      var args = parsed.args || [];
      var feedbackEl = document.getElementById('key-trust-feedback');

      if (parsed.verb === 'blame') {
        var blameKeys = Object.keys(kt.blameFiles || {});
        var reqPath = firstPositional(args, { '-r': true, '--revision': true });
        if (reqPath && kt.blameFiles[reqPath]) {
          state.selectedBlameFile = reqPath;
        }
        var targetFile = state.selectedBlameFile || blameKeys[0] || 'src/auth/token.rs';
        var lines = kt.blameFiles[targetFile] || [];
        renderKeyTrustBlame();
        return {
          output: cliEnvelope('blame', { path: targetFile, lines: lines }),
          exitCode: 0,
          announcement: 'ord blame exited 0 for ' + targetFile + ' (' + lines.length + ' annotated lines).'
        };
      }

      if (parsed.verb === 'provenance') {
        var provKeys = Object.keys(kt.provenanceByRevset || {});
        var reqRevset = firstPositional(args, { '--format': true });
        if (reqRevset && kt.provenanceByRevset[reqRevset]) {
          state.selectedProvenanceRevset = reqRevset;
        }
        var targetRevset = state.selectedProvenanceRevset || provKeys[0] || 'main..@';
        var prov = kt.provenanceByRevset[targetRevset] || kt.provenanceByRevset[provKeys[0]] || {};
        renderKeyTrustBlame();
        return {
          output: window.OrdCliEnvelope.buildProvenance(
            Object.assign({ revset: targetRevset, keys: kt.keys }, prov)
          ),
          exitCode: 0,
          announcement: 'ord provenance exited 0 for ' + targetRevset + '.'
        };
      }

      var sub = args[0] && args[0].charAt(0) !== '-' ? String(args[0]).toLowerCase() : 'list';
      var rest = args[0] && args[0].charAt(0) !== '-' ? args.slice(1) : args.slice();
      var localFlag = rest.indexOf('--local') !== -1;
      var jsonFlag = rest.indexOf('--json') !== -1 || args.indexOf('--json') !== -1;

      if (sub === 'list') {
        renderKeyTrustBlame();
        var keyListOut =
          window.OrdCliEnvelope && typeof window.OrdCliEnvelope.buildKeyList === 'function'
            ? window.OrdCliEnvelope.buildKeyList(kt.keys)
            : cliEnvelope('key list', { keys: kt.keys });
        return {
          output: keyListOut,
          exitCode: 0,
          announcement: 'ord key list exited 0 (' + kt.keys.length + ' keys).'
        };
      }

      if (sub === 'trust') {
        var trustTok = firstPositional(rest, { '--label': true });
        var trustKey = findKeyByToken(state, kt, trustTok);
        if (!trustKey) {
          var missTrust = 'error: no signer key matched "' + (trustTok || '') + '".';
          return { output: missTrust, exitCode: 1, announcement: missTrust, isError: true };
        }
        var labelOverride = readFlag(rest, ['--label']);
        if (labelOverride) trustKey.label = labelOverride;
        var nextScope = localFlag ? 'local' : 'global';
        state.selectedKeyShortId = trustKey.short_id;
        if (window.OrdShellBus && window.OrdShellBus.store) {
          window.OrdShellBus.store.mutateSignerKey('trust', {
            key: trustKey,
            shortId: trustKey.short_id,
            scope: nextScope,
            sourceView: 'key-trust-blame'
          });
        } else {
          trustKey.trusted = true;
          trustKey.scope = nextScope;
        }
        var trustMsg = 'Trusted ' + trustKey.label + ' in ' + trustKey.scope + ' trust store.';
        if (feedbackEl) feedbackEl.textContent = trustMsg;
        renderKeyTrustBlame();
        return {
          output: jsonFlag
            ? window.OrdCliEnvelope.buildKeyTrust({
                key_id: trustKey.key_id || trustKey.short_id,
                scope: trustKey.scope,
                label: trustKey.label,
                installed_in_repository: trustKey.in_repository !== undefined ? Boolean(trustKey.in_repository) : true
              })
            : 'trusted ' + trustKey.short_id + ' (' + trustKey.label + ', scope: ' + trustKey.scope + ')',
          exitCode: 0,
          announcement: trustMsg
        };
      }

      if (sub === 'untrust') {
        var untrustTok = firstPositional(rest, {});
        var untrustKey = findKeyByToken(state, kt, untrustTok);
        if (!untrustKey) {
          var missUntrust = 'error: no signer key matched "' + (untrustTok || '') + '".';
          return { output: missUntrust, exitCode: 1, announcement: missUntrust, isError: true };
        }
        if (untrustKey.active_device) {
          var activeErr = 'error: cannot untrust active device key ' + untrustKey.short_id + '.';
          return { output: activeErr, exitCode: 1, announcement: activeErr, isError: true };
        }
        state.selectedKeyShortId = untrustKey.short_id;
        if (window.OrdShellBus && window.OrdShellBus.store) {
          window.OrdShellBus.store.mutateSignerKey('untrust', {
            key: untrustKey,
            shortId: untrustKey.short_id,
            sourceView: 'key-trust-blame'
          });
        } else {
          untrustKey.trusted = false;
          untrustKey.scope = 'none';
        }
        var untrustMsg = 'Cleared local trust for ' + untrustKey.label + ' (' + untrustKey.short_id + ').';
        if (feedbackEl) feedbackEl.textContent = untrustMsg;
        renderKeyTrustBlame();
        return {
          output: jsonFlag
            ? window.OrdCliEnvelope.buildKeyUntrust({
                key_id: untrustKey.key_id || untrustKey.short_id,
                scope: untrustKey.scope || (localFlag ? 'local' : 'global')
              })
            : 'untrusted ' + untrustKey.short_id + ' (' + untrustKey.label + ', scope: none)',
          exitCode: 0,
          announcement: untrustMsg
        };
      }

      if (sub === 'rotate') {
        var rotLabel = readFlag(rest, ['--label']);
        var active = kt.keys.find(function (k) { return k.active_device; }) || kt.keys[0];
        var nextLabel = rotLabel || (active ? active.label + '-rotated' : 'device-key');
        var prevKeyId = active ? (active.key_id || active.short_id) : null;
        var nextKeyId = active && active.key_id
          ? ('f4a111e9c2a8' + active.key_id.slice(12))
          : 'f4a111e9c2a849c1b802e4d1a093f847';
        renderKeyTrustBlame();
        return {
          output: window.OrdCliEnvelope.buildKeyRotate({
            key_id: nextKeyId,
            previous_key_id: prevKeyId,
            archive_entry: prevKeyId ? ('archive-' + String(prevKeyId).slice(0, 12)) : null,
            label: nextLabel,
            scope: localFlag ? 'local' : 'global',
            installed_in_repository: active && active.in_repository !== undefined ? Boolean(active.in_repository) : true,
            key_store_dir: '~/.config/ordinality/keys'
          }),
          exitCode: 0,
          announcement: 'ord key rotate exited 0 for ' + nextLabel + '.'
        };
      }

      if (sub === 'revoke') {
        var revTok = firstPositional(rest, { '--reason': true });
        var revKey = findKeyByToken(state, kt, revTok);
        if (!revKey) {
          var missRev = 'error: no signer key matched "' + (revTok || '') + '".';
          return { output: missRev, exitCode: 1, announcement: missRev, isError: true };
        }
        var reason = readFlag(rest, ['--reason']) || 'lost-device';
        var revScope = localFlag ? 'local' : 'global';
        if (!revKey.active_device) {
          revKey.revoked = true;
          revKey.trusted = false;
          revKey.scope = 'none';
          revKey.revocation_reason = reason;
        }
        renderKeyTrustBlame();
        return {
          output: window.OrdCliEnvelope.buildKeyRevoke({
            key_id: revKey.key_id || revKey.short_id,
            scope: revScope,
            revoked: revKey.revoked,
            reason: reason
          }),
          exitCode: 0,
          announcement: 'ord key revoke exited 0 for ' + revKey.short_id + '.'
        };
      }

      if (sub === 'label') {
        var lblTok = firstPositional(rest, { '--label': true });
        var lblKey = findKeyByToken(state, kt, lblTok);
        var newLbl = readFlag(rest, ['--label']);
        if (lblKey && newLbl) lblKey.label = newLbl;
        var lblScope = localFlag
          ? 'local'
          : (lblKey && lblKey.scope && lblKey.scope !== 'none' ? lblKey.scope : 'global');
        renderKeyTrustBlame();
        return {
          output: window.OrdCliEnvelope.buildKeyLabel({
            key_id: lblKey ? (lblKey.key_id || lblKey.short_id) : '',
            label: lblKey ? lblKey.label : (newLbl || ''),
            scope: lblScope
          }),
          exitCode: 0,
          announcement: 'ord key label exited 0.'
        };
      }

      renderKeyTrustBlame();
      return {
        output: cliEnvelope('key ' + sub, {
          subcommand: sub,
          keys: kt.keys.map(function (k) { return { short_id: k.short_id, label: k.label, trusted: k.trusted, scope: k.scope }; })
        }),
        exitCode: 0,
        announcement: 'ord key ' + sub + ' exited 0.'
      };
    }

    function executeHostedAdapter(parsed) {
      var state = getState();
      var hp = state.data && state.data.hostedPolicy;
      if (!hp) {
        return { output: 'error: hosted policy fixture unavailable.', exitCode: 1, isError: true };
      }
      var st = hp.status;
      var args = parsed.args || [];
      var sub = args[0] && args[0].charAt(0) !== '-' ? String(args[0]).toLowerCase() : 'status';
      var rest = args[0] && args[0].charAt(0) !== '-' ? args.slice(1) : args.slice();
      var syncFb = document.getElementById('hosted-sync-feedback');
      var policyFb = document.getElementById('hosted-policy-feedback');
      var buildHosted = function (name, payload) {
        return window.OrdCliEnvelope && typeof window.OrdCliEnvelope.buildHosted === 'function'
          ? window.OrdCliEnvelope.buildHosted(name, payload)
          : cliEnvelope('hosted ' + name, payload);
      };

      var enr = hp.enrollment || {};
      var tls = hp.tlsSession || {};
      if (sub === 'enable-sync' || sub === 'disable-sync') {
        st.sync_enabled = sub === 'enable-sync';
        if (window.OrdShellBus && window.OrdShellBus.store && typeof window.OrdShellBus.store.setHostedSyncEnabled === 'function') {
          window.OrdShellBus.store.setHostedSyncEnabled(st.sync_enabled, 'hosted-policy-gates');
        }
        var toggleMsg = st.sync_enabled ? 'Enabled hosted sync gate.' : 'Disabled hosted sync gate (local-only).';
        if (syncFb) syncFb.textContent = toggleMsg;
        renderHostedPolicy();
        return {
          output: buildHosted(sub, buildHostedStatusInput(hp)),
          exitCode: 0,
          announcement: toggleMsg
        };
      }

      if (sub === 'preview') {
        var fromBundle = readFlag(rest, ['--from-bundle']);
        if (!fromBundle) {
          var missing = REQUIRED_PREVIEW_FLAGS.filter(function (flag) {
            return readFlag(rest, [flag]) === null;
          });
          if (missing.length > 0) {
            var errMsg = 'hosted preview requires --from-bundle <file|url> or explicit enrollment flags (missing: ' + missing.join(', ') + ')';
            var hint = 'Run `ord hosted preview --from-bundle enrollment-bundle.txt --json` or pass all required enrollment flags.';
            var errOut = window.OrdCliEnvelope && typeof window.OrdCliEnvelope.cliErrorEnvelope === 'function'
              ? window.OrdCliEnvelope.cliErrorEnvelope('hosted preview', 'cli_error', errMsg, hint)
              : 'error: ' + errMsg;
            return { output: errOut, exitCode: 2, isError: true, announcement: errMsg };
          }
        }
        var reqTarget = readFlag(rest, ['--target']);
        var preset = hp.previewPresets[state.selectedHostedPreset] || hp.previewPresets['strict-evidence'];
        if (reqTarget) {
          preset.target = reqTarget;
          st.target = reqTarget;
        }
        var reqRetMs = readFlag(rest, ['--retention-ms']);
        var reqExpMs = readFlag(rest, ['--cancellation-export-ms']);
        var overrides = {
          team: readFlag(rest, ['--team']),
          authority_journal: readFlag(rest, ['--authority-journal']),
          target_log: readFlag(rest, ['--target-log']),
          target: reqTarget,
          trusted_policy_publisher: readFlag(rest, ['--trusted-policy-publisher']),
          witness_roster_digest: readFlag(rest, ['--witness-roster-digest']),
          grants: readAllFlags(rest, ['--grant']),
          transfers: readAllFlags(rest, ['--transfer']),
          evidence: readAllFlags(rest, ['--evidence']),
          retention_ms: reqRetMs !== null ? Number(reqRetMs) : null,
          cancellation_export_ms: reqExpMs !== null ? Number(reqExpMs) : null
        };
        preset.preview_digest = computeHostedPreviewDigest(preset, state.hostedDisabledItems);
        renderHostedPolicy();
        return {
          output: buildHosted('preview', buildHostedPreviewInput(hp, preset, state.hostedDisabledItems, overrides)),
          exitCode: 0,
          announcement: 'ord hosted preview exited 0 for ' + (overrides.target || preset.target) + '.'
        };
      }

      if (sub === 'policy-import' || sub === 'policy-pull') {
        var relTok = sub === 'policy-import' ? firstPositional(rest, {}) : null;
        var release =
          (relTok && hp.policyReleases.find(function (r) { return r.id === relTok; })) ||
          (sub === 'policy-pull' && hp.policyReleases.find(function (r) { return !r.activated; })) ||
          hp.policyReleases.find(function (r) { return r.id === state.selectedHostedRelease; }) ||
          hp.policyReleases[0];
        if (release) {
          state.selectedHostedRelease = release.id;
          var isDryRun = rest.indexOf('--dry-run') !== -1 || rest.indexOf('-n') !== -1;
          var wasActivated = Boolean(release.activated);
          if (!isDryRun) {
            release.activated = true;
            st.active_policy_version = release.version;
          }
          var importMsg = isDryRun
            ? 'Dry-run PASS for ' + release.id + ' (signature & chain verified; not activated).'
            : 'Activated policy release ' + release.id + ' (v' + release.version + ').';
          if (policyFb) policyFb.textContent = importMsg;
          renderHostedPolicy();
          return {
            output: buildHosted(sub, Object.assign(buildHostedPolicyInput(release, isDryRun), { activated: isDryRun ? false : !wasActivated })),
            exitCode: 0,
            announcement: importMsg
          };
        }
      }

      if (sub === 'enroll') {
        var wasEnrolled = Boolean(st.enrolled);
        st.enrolled = true;
        st.sync_enabled = true;
        renderHostedPolicy();
        return {
          output: buildHosted('enroll', Object.assign(buildHostedStatusInput(hp), { outcome: wasEnrolled ? 'replaced' : 'pinned' })),
          exitCode: 0,
          announcement: 'ord hosted enroll exited 0.'
        };
      }

      if (sub === 'unenroll') {
        var keepCreds = rest.indexOf('--keep-credentials') !== -1;
        var removedCreds = !keepCreds && Boolean(tls.authenticated);
        st.enrolled = false;
        st.sync_enabled = false;
        renderHostedPolicy();
        return {
          output: buildHosted('unenroll', {
            preview_digest: enr.pin_digest,
            team: st.team,
            repository: st.repository,
            removed_credentials: removedCreds,
            removed_transport_profile: !keepCreds
          }),
          exitCode: 0,
          announcement: 'ord hosted unenroll exited 0.'
        };
      }

      if (sub === 'trust-publisher') {
        enr.publisher_trusted = true;
        renderHostedPolicy();
        return {
          output: buildHosted('trust-publisher', { key_id: st.trusted_policy_publisher, installed: true }),
          exitCode: 0,
          announcement: 'ord hosted trust-publisher exited 0.'
        };
      }

      if (sub === 'logout') {
        var hadCreds = Boolean(tls.authenticated);
        tls.authenticated = false;
        tls.subject = null;
        renderHostedPolicy();
        return {
          output: buildHosted('logout', { removed_credentials: hadCreds, cleared_transport_credentials_path: hadCreds }),
          exitCode: 0,
          announcement: 'ord hosted logout exited 0.'
        };
      }

      if (sub === 'login') {
        tls.authenticated = true;
        tls.subject = tls.subject || 'oidc:operator@team.local';
        renderHostedPolicy();
        return {
          output: buildHosted('login', {
            identity: 'operator@team.local',
            subject: tls.subject,
            expires_at_ms: 1798300800000,
            credentials_path: tls.credentials_file || '.ord/hosted-credentials.conf',
            exchange_endpoint: readFlag(rest, ['--endpoint']) || tls.endpoint || 'https://appliance.local:8448/v1/oidc/exchange'
          }),
          exitCode: 0,
          announcement: 'ord hosted login exited 0.'
        };
      }

      if (sub === 'proof-push') {
        var proofPath = firstPositional(rest, { '--credentials': true, '--timeout-ms': true }) || tls.proof_file || '.ord/proofs/change.ocp';
        var proofName = String(proofPath).split('/').pop() || 'change.ocp';
        renderHostedPolicy();
        return {
          output: buildHosted('proof-push', {
            outcome: 'host-accepted',
            proof_name: proofName,
            proof_id: enr.pin_digest,
            receipt_digest: st.witness_roster_digest
          }),
          exitCode: 0,
          announcement: 'ord hosted proof-push exited 0.'
        };
      }

      if (sub === 'sync-status') {
        var localEpoch = typeof st.active_policy_version === 'number' ? st.active_policy_version : null;
        var remoteEpoch = typeof tls.remote_policy_version === 'number' ? tls.remote_policy_version : localEpoch;
        var policySync = localEpoch !== null && remoteEpoch !== null
          ? (localEpoch === remoteEpoch ? 'in-sync' : 'update-available')
          : (remoteEpoch !== null ? 'update-available' : (localEpoch !== null ? 'local-only' : 'no-policy-published'));
        renderHostedPolicy();
        return {
          output: buildHosted('sync-status', {
            sync_enabled: Boolean(st.sync_enabled),
            remote_reachable: true,
            remote_outcome: 'host-accepted',
            policy_sync: policySync,
            local_policy_epoch: localEpoch,
            remote_policy_epoch: remoteEpoch
          }),
          exitCode: 0,
          announcement: 'ord hosted sync-status exited 0.'
        };
      }

      renderHostedPolicy();
      return {
        output: buildHosted(sub, buildHostedStatusInput(hp)),
        exitCode: 0,
        announcement: 'ord hosted ' + sub + ' exited 0 (' + (st.sync_enabled ? 'sync enabled' : 'local-only') + ').'
      };
    }

    window.OrdCommandRouter.registerAdapter('key-trust-blame', {
      label: 'Key Trust & Blame',
      view: 'key-trust-blame',
      verbs: ['key', 'blame', 'provenance'],
      help: [
        'ord key list --json | ord key trust 9c3f11d05a62 --local | ord key untrust 9c3f11d05a62 | ord key rotate',
        'ord blame src/auth/token.rs --json | ord provenance main..@ --format json'
      ],
      suggestions: [
        { cmd: 'ord key list --json', label: 'Key Trust & Blame', view: 'key-trust-blame' },
        { cmd: 'ord key trust 9c3f11d05a62 --local', label: 'Key Trust & Blame', view: 'key-trust-blame' },
        { cmd: 'ord blame src/auth/token.rs --json', label: 'Key Trust & Blame', view: 'key-trust-blame' },
        { cmd: 'ord provenance main..@ --format json', label: 'Key Trust & Blame', view: 'key-trust-blame' }
      ],
      execute: executeTrustBlameAdapter
    });

    window.OrdCommandRouter.registerAdapter('hosted-policy-gates', {
      label: 'Hosted Policy Gates',
      view: 'hosted-policy-gates',
      verbs: ['hosted'],
      help: [
        'ord hosted status --json | ord hosted preview --from-bundle enrollment-bundle.txt --json | ord hosted policy-import policy-release-v4-draft.rec --dry-run | ord hosted enable-sync | ord hosted disable-sync'
      ],
      suggestions: [
        { cmd: 'ord hosted status --json', label: 'Hosted Policy Gates', view: 'hosted-policy-gates' },
        { cmd: 'ord hosted preview --from-bundle enrollment-bundle.txt --json', label: 'Hosted Policy Gates', view: 'hosted-policy-gates' },
        { cmd: 'ord hosted policy-import policy-release-v4-draft.rec --dry-run --json', label: 'Hosted Policy Gates', view: 'hosted-policy-gates' }
      ],
      execute: executeHostedAdapter
    });
  }

  window.OrdTrustHostedCli = { register: register };
})();
