/* Extracted from app.js; pure Offline Proofs verification engine & helpers. */
(function () {
  'use strict';

  function create(ctx) {
    var state;
    var announceAlert = ctx.announceAlert;
    var announceStatus = ctx.announceStatus;
    var appendCliLog = ctx.appendCliLog;
    var findActionLogEntryById = ctx.findActionLogEntryById;
    var renderActionLog = ctx.renderActionLog;
    var renderConflictResolver = ctx.renderConflictResolver;
    var renderOfflineProofs = ctx.renderOfflineProofs;
    var shellBus = ctx.shellBus;

    function getSelectedProofBundle() {
      var bundles = state.data.proofBundles;
      return (
        bundles.find(function (b) {
          return b.bundleId === state.selectedProofId;
        }) || bundles[0]
      );
    }

    function getBundleFaults(bundleId) {
      if (!state.proofFaults[bundleId]) {
        state.proofFaults[bundleId] = { digest: false, signer: false, scope: false, parent: false };
      }
      return state.proofFaults[bundleId];
    }

    function getSignerTrustStatus(signer) {
      if (shellBus.store && typeof shellBus.store.getSignerStatus === 'function') return shellBus.store.getSignerStatus(signer);
      var trusted = Object.prototype.hasOwnProperty.call(state.trustedSigners, signer) ? Boolean(state.trustedSigners[signer]) : true;
      return { trusted: trusted, revoked: false, reason: null, keyShortId: null };
    }
    function isSignerTrusted(signer) { return Boolean(getSignerTrustStatus(signer).trusted); }

    function normalizeRepoPath(raw) {
      return String(raw || '')
        .trim()
        .replace(/^\.\/+/, '')
        .replace(/^\/+/, '');
    }

    function globToRegex(pattern) {
      var norm = normalizeRepoPath(pattern);
      var escaped = norm.replace(/[.+^${}()|[\]\\]/g, '\\$&');
      var regexStr = escaped
        .replace(/\*\*/g, '__DOUBLE_STAR__')
        .replace(/\*/g, '[^/]+')
        .replace(/__DOUBLE_STAR__/g, '.*');
      return new RegExp('^' + regexStr + '$');
    }

    function matchesWarrantScope(candidatePath, patterns) {
      var norm = normalizeRepoPath(candidatePath);
      if (!norm) return false;
      var list = Array.isArray(patterns) ? patterns : [patterns];
      return list.some(function (pat) {
        return globToRegex(pat).test(norm);
      });
    }

    function evaluateProofBundle(bundle) {
      var faults = getBundleFaults(bundle.bundleId);
      var trusted = isSignerTrusted(bundle.signer);
      var scopePatterns = bundle.warrantScopePaths || [bundle.warrantScope];
      var candidateInput = normalizeRepoPath(state.proofScopeInputs[bundle.bundleId] || '');
      var offendingPath =
        candidateInput && !matchesWarrantScope(candidateInput, scopePatterns)
          ? candidateInput
          : bundle.defaultOutOfScopePath || 'src/billing/charge.rs';

      var cliBuilders = window.OrdCliBuilders;
      var pccMaxBytes = cliBuilders ? cliBuilders.PCC_MAX_BYTES : 268435456;
      var envelopeOk = cliBuilders ? cliBuilders.isWithinEnvelopeLimit(bundle.envelopeBytes) : bundle.envelopeBytes <= pccMaxBytes;
      var checks = [];

      checks.push({
        key: 'envelope',
        name: 'Canonical .ocp envelope bounds',
        status: envelopeOk ? 'PASS' : 'REFUSED',
        detail: cliBuilders ? cliBuilders.formatEnvelopeBoundsDetail(bundle.envelopeBytes) : bundle.envelopeBytes.toLocaleString('en-US') + ' bytes <= 268,435,456 limit (256 MiB)',
        refusal: envelopeOk
          ? null
          : {
              source: 'offline_verifier',
              code: 'ERR_PCC_RESOURCE_LIMIT',
              field: 'evidenceStatuses.envelope'
            }
      });

      var signerStatus = getSignerTrustStatus(bundle.signer);
      var sigFailed = Boolean(faults.signer || !trusted);
      checks.push({
        key: 'signature',
        name: 'ML-DSA-87 + ECDSA P-384 signature check',
        status: sigFailed ? 'REFUSED' : 'PASS',
        detail: signerStatus.revoked
          ? 'device key ' + bundle.signer + ' (revoked)'
          : !trusted
            ? 'signer ' + bundle.signer + ' untrusted (run ord key trust ' + bundle.signer + ')'
            : faults.signer
              ? 'simulated untrusted signer key ' + bundle.signer
              : 'device key ' + bundle.signer + ' (trusted)',
        refusal: sigFailed ? { source: 'offline_verifier', code: 'ERR_PCC_ACTION_SIGNATURE_INVALID', field: 'signerDevice', signer: bundle.signer } : null
      });

      var digestFailed = Boolean(faults.digest);
      checks.push({
        key: 'treeHash',
        name: 'SHA-384 tree hash match',
        status: digestFailed ? 'REFUSED' : 'PASS',
        detail: digestFailed
          ? 'digest mismatch: got ' + (bundle.corruptedDigest || 'sha384:deadbeef')
          : 'matches working-copy snapshot',
        refusal: digestFailed
          ? {
              source: 'offline_verifier',
              code: 'ERR_PCC_DIGEST_MISMATCH',
              field: 'treeHash',
              expected: bundle.treeDigest,
              actual: bundle.corruptedDigest || 'sha384:deadbeef'
            }
          : null
      });

      var scopeFailed = Boolean(faults.scope);
      checks.push({
        key: 'warrantScope',
        name: 'Local ACW warrant scope',
        status: scopeFailed ? 'REFUSED' : 'PASS',
        detail: scopeFailed
          ? 'touched path ' + offendingPath + ' outside ' + bundle.warrantScope
          : 'all touched paths within ' + bundle.warrantScope,
        refusal: scopeFailed
          ? {
              source: 'offline_verifier',
              code: 'ERR_ACW_SCOPE',
              field: 'warrantScope.paths',
              touchedPath: offendingPath
            }
          : null
      });

      var parentMissing = Boolean(faults.parent);
      var parentShort = String(bundle.parent || '').split('..')[0] || 'parent';
      var missingObjects = parentMissing ? [bundle.parentObjectId || 'obj_parent_' + parentShort] : [];
      checks.push({
        key: 'parentChain',
        name: 'Parent chain continuity',
        status: parentMissing ? 'INCOMPLETE' : 'PASS',
        detail: parentMissing
          ? 'missing object ' + missingObjects[0] + ' in .ord/objects'
          : 'parent ' + parentShort + ' present in .ord/objects',
        refusal: null
      });

      var firstRefusedCheck = checks.find(function (c) {
        return c.status === 'REFUSED';
      });

      if (firstRefusedCheck) {
        return {
          verdict: 'refused',
          exitCode: 1,
          badgeText: 'REFUSED (EXIT 1)',
          shortLabel: 'REFUSED',
          checks: checks,
          firstRefusal: firstRefusedCheck.refusal,
          missingObjects: missingObjects,
          failingKey: firstRefusedCheck.key,
          evaluatedTreeHash: digestFailed
            ? bundle.corruptedDigest || 'sha384:deadbeef'
            : bundle.treeDigest
        };
      }

      if (parentMissing) {
        return {
          verdict: 'incomplete',
          exitCode: 3,
          badgeText: 'INCOMPLETE (EXIT 3)',
          shortLabel: 'INCOMPLETE',
          checks: checks,
          firstRefusal: null,
          missingObjects: missingObjects,
          failingKey: 'parentChain',
          evaluatedTreeHash: bundle.treeDigest
        };
      }

      return {
        verdict: 'accepted',
        exitCode: 0,
        badgeText: 'ACCEPTED (EXIT 0)',
        shortLabel: 'ACCEPTED',
        checks: checks,
        firstRefusal: null,
        missingObjects: [],
        failingKey: null,
        evaluatedTreeHash: bundle.treeDigest
      };
    }

    function getBundleVerification(bundle) {
      if (!state.proofVerifications[bundle.bundleId]) {
        state.proofVerifications[bundle.bundleId] = evaluateProofBundle(bundle);
      }
      return state.proofVerifications[bundle.bundleId];
    }

    function evaluateLiveProofBundle(bundle) {
      if (!bundle) return null;
      if (state.proofDirty[bundle.bundleId]) {
        return evaluateProofBundle(bundle);
      }
      return getBundleVerification(bundle);
    }

    function getProofContextForAction(action) {
      if (!action || !action.proofId) return null;
      var bundle = (state.data.proofBundles || []).find(function (b) {
        return b.bundleId === action.proofId;
      });
      if (!bundle) return null;
      return {
        bundle: bundle,
        verification: evaluateLiveProofBundle(bundle)
      };
    }

    function verdictBadgeClass(verdict) {
      if (verdict === 'refused') return 'badge badge-refused badge-mono';
      if (verdict === 'incomplete') return 'badge badge-incomplete badge-mono';
      return 'badge badge-ok badge-mono';
    }

    function checkBadgeClass(status) {
      if (status === 'REFUSED') return 'badge badge-refused badge-mono';
      if (status === 'INCOMPLETE') return 'badge badge-incomplete badge-mono';
      return 'badge badge-ok badge-mono';
    }


    function runOfflineProofVerification(bundle, options) {
      var verification = evaluateProofBundle(bundle);
      state.proofVerifications[bundle.bundleId] = verification;
      state.proofDirty[bundle.bundleId] = false;
      delete state.resolverProofStatus[bundle.bundleId];
      if (verification.failingKey) {
        state.proofHighlightKey = verification.failingKey;
      }

      var cliOut = '';
      if (verification.verdict === 'accepted') {
        cliOut =
          'ACCEPTED (exit 0) for ' +
          bundle.bundleId +
          ' (ML-DSA-87 + ECDSA P-384 + SHA-384 + ACW ' +
          bundle.warrantScope +
          ').';
      } else if (verification.verdict === 'refused') {
        cliOut =
          'REFUSED (exit 1) for ' +
          bundle.bundleId +
          ': ' +
          verification.firstRefusal.code +
          ' on ' +
          verification.firstRefusal.field +
          '.';
      } else {
        cliOut =
          'INCOMPLETE (exit 3) for ' +
          bundle.bundleId +
          ': missing objects [' +
          verification.missingObjects.join(', ') +
          '].';
      }

      var feedbackEl = document.getElementById('proof-verify-feedback');
      if (feedbackEl) {
        feedbackEl.textContent = cliOut;
      }

      if (!options || options.log !== false) {
        appendCliLog('$ ' + (window.OrdCliBuilders ? window.OrdCliBuilders.buildProofVerifyCommand({ bundle: bundle, json: true }) : 'ord proof verify --trust-anchors .ord/signers ' + bundle.filePath + ' --json'), cliOut);
        if (window.OrdLiveAnnouncer && typeof window.OrdLiveAnnouncer.announceStatus === 'function') {
          window.OrdLiveAnnouncer.announceStatus(cliOut);
        }
      }

      renderOfflineProofs();
      renderConflictResolver();
      renderActionLog();
      if (verification.failingKey) {
        var viewer = document.getElementById('proof-json-viewer');
        var highlighted = viewer && viewer.querySelector('.json-field-btn.is-highlighted, .json-field-btn.is-highlighted-refused, .json-field-btn.is-highlighted-incomplete');
        if (highlighted && typeof highlighted.scrollIntoView === 'function') highlighted.scrollIntoView({ block: 'nearest' });
      }
    }

    /* ── History Bundles (.ordb) offline verification & import engine ─────── */

    function getHistoryBundles() {
      if (!state.data) return [];
      if (!Array.isArray(state.data.historyBundles) || state.data.historyBundles.length === 0) {
        var fallback = window.ORD_FIXTURES && Array.isArray(window.ORD_FIXTURES.historyBundles)
          ? window.ORD_FIXTURES.historyBundles
          : [];
        state.data.historyBundles = JSON.parse(JSON.stringify(fallback));
      }
      return state.data.historyBundles;
    }

    function getSelectedOrdbBundle() {
      var bundles = getHistoryBundles();
      if (!bundles.length) return null;
      return (
        bundles.find(function (b) {
          return b.bundleId === state.selectedOrdbId;
        }) || bundles[0]
      );
    }

    function getOrdbOptions(bundle) {
      if (!state.ordbOptions) state.ordbOptions = {};
      var id = bundle ? bundle.bundleId : '';
      if (!state.ordbOptions[id]) {
        state.ordbOptions[id] = {
          trustedOnly: true,
          localTrustOnly: false,
          allowUntrusted: false,
          prefix: bundle && typeof bundle.defaultPrefix === 'string' ? bundle.defaultPrefix : 'incoming/',
          branch: bundle && typeof bundle.defaultBranch === 'string' ? bundle.defaultBranch : '',
          revision: bundle && Array.isArray(bundle.tips) && bundle.tips.length > 0 ? bundle.tips[0] : '',
          noTags: false,
          force: false
        };
      }
      return state.ordbOptions[id];
    }

    function isOrdbKeyLocallyTrusted(keyId) {
      if (!state.ordbTrustedKeys) state.ordbTrustedKeys = {};
      return Boolean(state.ordbTrustedKeys[keyId]);
    }

    function evaluateOrdbBundle(bundle, opts) {
      var effectiveOpts = opts || getOrdbOptions(bundle);
      var signers = (bundle.signers || []).map(function (s) {
        var trustKey = s.delegator || s.keyId;
        var revoked = Boolean(s.revoked);
        var trusted = !revoked && (Boolean(s.trusted) || isOrdbKeyLocallyTrusted(trustKey));
        return Object.assign({}, s, {
          trustKey: trustKey,
          revoked: revoked,
          trusted: trusted
        });
      });

      var revokedSigners = signers.filter(function (s) { return s.revoked; });
      var untrustedSigners = signers.filter(function (s) { return !s.revoked && !s.trusted; });
      var hasRevoked = revokedSigners.length > 0;
      var hasUntrusted = untrustedSigners.length > 0;
      var allowUntrustedEffective = !hasRevoked && Boolean(effectiveOpts.allowUntrusted);

      var verifyOk = !hasRevoked && !(effectiveOpts.trustedOnly && hasUntrusted);
      var verifyExitCode = verifyOk ? 0 : 1;
      var queueStatus = hasRevoked ? 'REVOKED' : hasUntrusted ? 'UNTRUSTED' : 'VERIFIED';
      var badgeText = hasRevoked
        ? 'REVOKED (EXIT 1)'
        : !verifyOk
          ? 'UNTRUSTED (EXIT 1)'
          : hasUntrusted
            ? 'VERIFIED · UNTRUSTED SIGNER (EXIT 0)'
            : 'VERIFIED (EXIT 0)';
      var badgeClass = hasRevoked
        ? 'badge badge-refused badge-mono'
        : hasUntrusted
          ? 'badge badge-incomplete badge-mono'
          : 'badge badge-ok badge-mono';

      var importOk = !hasRevoked && (!hasUntrusted || allowUntrustedEffective);
      var importExitCode = importOk ? 0 : 1;
      var importError = null;
      if (hasRevoked) {
        var revEntry = revokedSigners[0];
        importError =
          'refused: signer ' +
          (revEntry.label || revEntry.trustKey.slice(0, 12)) +
          ' is revoked' +
          (revEntry.revocationReason ? ' (' + revEntry.revocationReason + ')' : '') +
          ' — revoked signers always fail closed';
      } else if (hasUntrusted && !allowUntrustedEffective) {
        var untrustedEntry = untrustedSigners[0];
        importError =
          'refused: signer ' +
          (untrustedEntry.label || untrustedEntry.trustKey.slice(0, 12)) +
          ' is not locally trusted — pass --allow-untrusted or run ord key import <path>';
      }

      var prefix = String(effectiveOpts.prefix || '').trim();
      var branchOverride = String(effectiveOpts.branch || '').trim();
      var tips = Array.isArray(bundle.tips) ? bundle.tips : [];
      var multiTip = tips.length > 1;
      var revisionEnabled = Boolean(branchOverride) && multiTip;
      var selectedRevision = revisionEnabled
        ? (effectiveOpts.revision && tips.indexOf(effectiveOpts.revision) !== -1 ? effectiveOpts.revision : tips[0])
        : '';

      var mappedBranches = (bundle.branches || []).map(function (br) {
        var mapped = branchOverride ? branchOverride : prefix ? prefix + br.name : br.name;
        return {
          name: br.name,
          target: br.target,
          mappedRef: mapped
        };
      });

      var mappedTags = (bundle.tags || []).map(function (tag) {
        var tagSigner = signers.find(function (s) {
          return s.role === 'tag' && (!tag.signerKeyId || s.keyId === tag.signerKeyId);
        });
        var tagStatus = tagSigner
          ? (tagSigner.revoked ? 'revoked' : tagSigner.trusted ? 'trusted' : 'untrusted')
          : 'lightweight';
        return Object.assign({}, tag, {
          trustStatus: tagStatus,
          skipped: Boolean(effectiveOpts.noTags)
        });
      });

      return {
        signers: signers,
        revokedSigners: revokedSigners,
        untrustedSigners: untrustedSigners,
        hasRevoked: hasRevoked,
        hasUntrusted: hasUntrusted,
        allowUntrustedEffective: allowUntrustedEffective,
        verifyOk: verifyOk,
        verifyExitCode: verifyExitCode,
        queueStatus: queueStatus,
        badgeText: badgeText,
        badgeClass: badgeClass,
        importOk: importOk,
        importExitCode: importExitCode,
        importError: importError,
        prefix: prefix,
        branchOverride: branchOverride,
        multiTip: multiTip,
        revisionEnabled: revisionEnabled,
        selectedRevision: selectedRevision,
        mappedBranches: mappedBranches,
        mappedTags: mappedTags
      };
    }

    function buildOrdbCreateCommand(draft) {
      var revset = String((draft && draft.revset) || 'main..feature').trim() || 'main..feature';
      var output = String((draft && draft.output) || 'handoff-v2.5.ordb').trim() || 'handoff-v2.5.ordb';
      var cmd = 'ord bundle create ' + revset + ' --output ' + output;
      if (draft && draft.noRefs) cmd += ' --no-refs';
      if (draft && draft.noTags) cmd += ' --no-tags';
      cmd += ' --json';
      return cmd;
    }

    function buildOrdbVerifyCommand(bundle, opts) {
      var path = (bundle && bundle.filePath) || 'release-v2.4.ordb';
      var cmd = 'ord bundle verify ' + path;
      if (opts && opts.trustedOnly) cmd += ' --trusted-only';
      if (opts && opts.localTrustOnly) cmd += ' --local-trust-only';
      cmd += ' --json';
      return cmd;
    }

    function buildOrdbListRefsCommand(bundle, opts) {
      var path = (bundle && bundle.filePath) || 'release-v2.4.ordb';
      var cmd = 'ord bundle list-refs ' + path;
      if (opts && opts.localTrustOnly) cmd += ' --local-trust-only';
      cmd += ' --json';
      return cmd;
    }

    function buildOrdbImportCommand(bundle, opts, evalRes) {
      var path = (bundle && bundle.filePath) || 'release-v2.4.ordb';
      var evRes = evalRes || evaluateOrdbBundle(bundle, opts);
      var cmd = 'ord bundle import ' + path;
      if (evRes.branchOverride) {
        cmd += ' --branch ' + evRes.branchOverride;
        if (evRes.revisionEnabled && evRes.selectedRevision) {
          cmd += ' --revision ' + evRes.selectedRevision;
        }
      } else if (evRes.prefix) {
        cmd += ' --prefix ' + evRes.prefix;
      }
      if (opts && opts.noTags) cmd += ' --no-tags';
      if (opts && opts.force) cmd += ' --force';
      if (evRes.allowUntrustedEffective) cmd += ' --allow-untrusted';
      if (opts && opts.localTrustOnly) cmd += ' --local-trust-only';
      cmd += ' --json';
      return cmd;
    }

    function buildOrdbListRefsJson(bundle, evalRes) {
      var env = window.OrdCliEnvelope;
      if (evalRes.hasRevoked) {
        var rev = evalRes.revokedSigners[0];
        var revMsg =
          'revoked signer: ' +
          rev.trustKey +
          (rev.revocationReason ? ' (' + rev.revocationReason + ')' : '');
        if (env && typeof env.cliErrorEnvelope === 'function') {
          return env.cliErrorEnvelope(
            'bundle list-refs',
            'revoked_signer',
            revMsg,
            'Revoked signers always fail closed in bundle list-refs, verify, and import.',
            { pretty: true }
          );
        }
      }
      var data = {
        version: bundle.version || 'ordinality-bundle/v2',
        path: bundle.filePath,
        digest: bundle.digest,
        branches: evalRes.mappedBranches.map(function (b) {
          return { name: b.name, target: b.target, mapped_ref: b.mappedRef };
        }),
        tags: evalRes.mappedTags.map(function (t) {
          return {
            name: t.name,
            target: t.target,
            kind: t.kind,
            tag_object: t.tagObject || null,
            signer_key_id: t.signerKeyId || null
          };
        }),
        tips: Array.isArray(bundle.tips) ? bundle.tips.slice() : []
      };
      if (env && typeof env.cliEnvelope === 'function') {
        return env.cliEnvelope('bundle list-refs', data, { pretty: true });
      }
      return JSON.stringify({ schema: 'ordinality.cli.v1', command: 'bundle list-refs', ok: true, data: data }, null, 2);
    }

    function buildOrdbVerifyJson(bundle, evalRes) {
      var env = window.OrdCliEnvelope;
      if (!evalRes.verifyOk) {
        var kind = evalRes.hasRevoked ? 'revoked_signer' : 'untrusted_signer';
        var msg = evalRes.hasRevoked
          ? 'bundle refused: revoked signer ' +
            evalRes.revokedSigners[0].trustKey +
            (evalRes.revokedSigners[0].revocationReason ? ' (' + evalRes.revokedSigners[0].revocationReason + ')' : '')
          : 'bundle refused under --trusted-only: untrusted signer ' + evalRes.untrustedSigners[0].trustKey;
        var hint = evalRes.hasRevoked
          ? 'Revoked signers fail closed unconditionally and cannot be bypassed with --allow-untrusted.'
          : 'Import the signer key via ord key import <path> or disable --trusted-only to inspect.';
        if (env && typeof env.cliErrorEnvelope === 'function') {
          return env.cliErrorEnvelope('bundle verify', kind, msg, hint, { pretty: true });
        }
      }
      var data = {
        version: bundle.version || 'ordinality-bundle/v2',
        path: bundle.filePath,
        digest: bundle.digest,
        hash: bundle.hash || 'sha384',
        profile: bundle.profile || 'mldsa87-strict',
        source_repository: bundle.sourceRepository || '9a40f1c8e2b74d3a1c92f8015a3b6e2d',
        revset: bundle.revset || 'main..HEAD',
        exporter_key_id: bundle.exporterKeyId,
        signing_time: bundle.signingTime || 1797868400,
        bases: Array.isArray(bundle.bases) ? bundle.bases.slice() : [],
        tips: Array.isArray(bundle.tips) ? bundle.tips.slice() : [],
        branches: (bundle.branches || []).map(function (b) { return { name: b.name, target: b.target }; }),
        tags: (bundle.tags || []).map(function (t) {
          return {
            name: t.name,
            target: t.target,
            kind: t.kind,
            tag_object: t.tagObject || null,
            signer_key_id: t.signerKeyId || null
          };
        }),
        revisions: Number(bundle.revisions) || 1,
        objects: Number(bundle.objects) || 4,
        operations: Number(bundle.operations) || 1,
        signers: evalRes.signers.map(function (s) {
          return {
            key_id: s.keyId,
            role: s.role,
            agent_run: s.agentRun || null,
            delegator: s.delegator || null,
            label: s.label || null,
            trusted: s.trusted,
            revoked: s.revoked,
            revocation_reason: s.revocationReason || null
          };
        })
      };
      if (env && typeof env.cliEnvelope === 'function') {
        return env.cliEnvelope('bundle verify', data, { pretty: true });
      }
      return JSON.stringify({ schema: 'ordinality.cli.v1', command: 'bundle verify', ok: true, data: data }, null, 2);
    }


    function bind(fn) {
      return function () {
        state = ctx.getState();
        return fn.apply(null, arguments);
      };
    }

    return {
      getSelectedProofBundle: bind(getSelectedProofBundle),
      getBundleFaults: bind(getBundleFaults),
      getSignerTrustStatus: bind(getSignerTrustStatus),
      isSignerTrusted: bind(isSignerTrusted),
      normalizeRepoPath: normalizeRepoPath,
      matchesWarrantScope: matchesWarrantScope,
      evaluateProofBundle: bind(evaluateProofBundle),
      getBundleVerification: bind(getBundleVerification),
      evaluateLiveProofBundle: bind(evaluateLiveProofBundle),
      getProofContextForAction: bind(getProofContextForAction),
      verdictBadgeClass: verdictBadgeClass,
      checkBadgeClass: checkBadgeClass,
      runOfflineProofVerification: bind(runOfflineProofVerification),
      getHistoryBundles: bind(getHistoryBundles),
      getSelectedOrdbBundle: bind(getSelectedOrdbBundle),
      getOrdbOptions: bind(getOrdbOptions),
      evaluateOrdbBundle: bind(evaluateOrdbBundle),
      buildOrdbCreateCommand: buildOrdbCreateCommand,
      buildOrdbVerifyCommand: buildOrdbVerifyCommand,
      buildOrdbListRefsCommand: buildOrdbListRefsCommand,
      buildOrdbImportCommand: buildOrdbImportCommand,
      buildOrdbListRefsJson: buildOrdbListRefsJson,
      buildOrdbVerifyJson: buildOrdbVerifyJson
    };
  }

  window.OrdOfflineProofsEval = { create: create };
})();
