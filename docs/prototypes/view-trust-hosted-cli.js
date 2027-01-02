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
        return {
          output: window.OrdCliEnvelope.buildKeyList(kt.keys),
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
        var lblPos = [];
        var afterSep = false;
        for (var li = 0; li < rest.length; li += 1) {
          var ltok = rest[li];
          if (!afterSep && ltok === '--') {
            afterSep = true;
            continue;
          }
          if (!afterSep && (ltok === '--local' || ltok === '--json')) continue;
          if (!afterSep && ltok.charAt(0) === '-' && (lblPos.length === 0 || ltok.indexOf('--') === 0)) {
            var badFlagErr = 'error: unknown flag "' + ltok + '" for ord key label (usage: ord key label <KEY_ID> <LABEL> [--local]).';
            return {
              output: jsonFlag ? window.OrdCliEnvelope.cliErrorEnvelope('key label', 'invalid_argument', badFlagErr) : badFlagErr,
              exitCode: 1,
              announcement: badFlagErr,
              isError: true
            };
          }
          lblPos.push(ltok);
        }
        var lblTok = lblPos[0] || '';
        var newLbl = lblPos[1] || '';
        if (!lblTok || !newLbl) {
          var usageErr = 'error: ord key label requires <KEY_ID> and <LABEL> (usage: ord key label <KEY_ID> <LABEL> [--local]).';
          return {
            output: jsonFlag ? window.OrdCliEnvelope.cliErrorEnvelope('key label', 'invalid_argument', usageErr) : usageErr,
            exitCode: 1,
            announcement: usageErr,
            isError: true
          };
        }
        var lblKey = findKeyByToken(state, kt, lblTok);
        if (!lblKey) {
          var missLbl = 'error: no signer key matched "' + lblTok + '".';
          return {
            output: jsonFlag ? window.OrdCliEnvelope.cliErrorEnvelope('key label', 'key_not_found', missLbl) : missLbl,
            exitCode: 1,
            announcement: missLbl,
            isError: true
          };
        }
        lblKey.label = newLbl;
        var lblScope = localFlag ? 'local' : 'global';
        if (localFlag) lblKey.scope = 'local';
        state.selectedKeyShortId = lblKey.short_id;
        renderKeyTrustBlame();
        return {
          output: window.OrdCliEnvelope.buildKeyLabel({
            key_id: lblKey.key_id || lblKey.short_id,
            label: lblKey.label,
            scope: lblScope
          }),
          exitCode: 0,
          announcement: 'ord key label exited 0 for ' + lblKey.short_id + '.'
        };
      }

      if (sub === 'export') {
        var expTok = firstPositional(rest, { '-o': true, '--output': true });
        var expKey = findKeyByToken(state, kt, expTok);
        if (!expKey) {
          var missExp = 'error: no signer key matched "' + (expTok || '') + '".';
          return {
            output: jsonFlag ? window.OrdCliEnvelope.cliErrorEnvelope('key export', 'key_not_found', missExp) : missExp,
            exitCode: 1,
            announcement: missExp,
            isError: true
          };
        }
        var outPath = readFlag(rest, ['-o', '--output']);
        var expData = {
          key_id: expKey.key_id || expKey.short_id,
          output_path: outPath || null,
          bytes_written: 1312
        };
        if (!outPath) expData.public_key_hex = expKey.key_id || expKey.short_id;
        renderKeyTrustBlame();
        return {
          output: cliEnvelope('key export', expData),
          exitCode: 0,
          announcement: 'ord key export exited 0 for ' + expKey.short_id + '.'
        };
      }

      var unsupportedMsg = 'error: key subcommand "' + sub + '" is not simulated in this browser prototype.';
      return {
        output: window.OrdCliEnvelope.cliErrorEnvelope(
          'key ' + sub,
          'unsupported_command',
          unsupportedMsg,
          'Supported prototype key subcommands: list, trust, untrust, label, rotate, revoke, export.'
        ),
        exitCode: 1,
        announcement: unsupportedMsg,
        isError: true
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

      if (sub === 'enable-sync' || sub === 'disable-sync') {
        st.sync_enabled = sub === 'enable-sync';
        if (window.OrdShellBus && window.OrdShellBus.store && typeof window.OrdShellBus.store.setHostedSyncEnabled === 'function') {
          window.OrdShellBus.store.setHostedSyncEnabled(st.sync_enabled, 'hosted-policy-gates');
        }
        var toggleMsg = st.sync_enabled ? 'Enabled hosted sync gate.' : 'Disabled hosted sync gate (local-only).';
        if (syncFb) syncFb.textContent = toggleMsg;
        renderHostedPolicy();
        return {
          output: buildHosted(sub, st),
          exitCode: 0,
          announcement: toggleMsg
        };
      }

      if (sub === 'preview') {
        var reqTarget = readFlag(rest, ['--target']);
        var preset = hp.previewPresets[state.selectedHostedPreset] || hp.previewPresets['strict-evidence'];
        if (reqTarget) {
          preset.target = reqTarget;
          st.target = reqTarget;
          preset.preview_digest = computeHostedPreviewDigest(preset, state.hostedDisabledItems);
        }
        renderHostedPolicy();
        return {
          output: buildHosted('preview', preset),
          exitCode: 0,
          announcement: 'ord hosted preview exited 0 for ' + preset.target + '.'
        };
      }

      if (sub === 'policy-import') {
        var relTok = firstPositional(rest, {});
        var release =
          (relTok && hp.policyReleases.find(function (r) { return r.id === relTok; })) ||
          hp.policyReleases.find(function (r) { return r.id === state.selectedHostedRelease; }) ||
          hp.policyReleases[0];
        if (release) {
          state.selectedHostedRelease = release.id;
          var isDryRun = rest.indexOf('--dry-run') !== -1;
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
            output: buildHosted('policy-import', Object.assign({ dry_run: isDryRun }, release)),
            exitCode: 0,
            announcement: importMsg
          };
        }
      }

      renderHostedPolicy();
      return {
        output: buildHosted(sub, st),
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
        'ord hosted status --json | ord hosted preview --json | ord hosted policy-import policy-release-v4-draft.rec --dry-run | ord hosted enable-sync | ord hosted disable-sync'
      ],
      suggestions: [
        { cmd: 'ord hosted status --json', label: 'Hosted Policy Gates', view: 'hosted-policy-gates' },
        { cmd: 'ord hosted preview --json', label: 'Hosted Policy Gates', view: 'hosted-policy-gates' },
        { cmd: 'ord hosted policy-import policy-release-v4-draft.rec --dry-run --json', label: 'Hosted Policy Gates', view: 'hosted-policy-gates' }
      ],
      execute: executeHostedAdapter
    });
  }

  window.OrdTrustHostedCli = { register: register };
})();
