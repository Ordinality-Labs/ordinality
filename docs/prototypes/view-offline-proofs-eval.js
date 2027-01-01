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
      runOfflineProofVerification: bind(runOfflineProofVerification)
    };
  }

  window.OrdOfflineProofsEval = { create: create };
})();
