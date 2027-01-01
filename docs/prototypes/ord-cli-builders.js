/* Shared proof verification, undo confirmation, and wire constant helpers
 * for Ordinality interactive browser prototypes.
 *
 * Parity sources:
 *   - PCC_MAX_BYTES: crates/pqvcs-wire-proofs/src/change_proof/mod.rs
 *   - proof verify preconditions: crates/pqvcs-cli-proof/src/commands/proof_verify.rs
 *   - undo --run confirmation / NeedsYes: crates/pqvcs-cli-agent/src/commands/undo_run.rs
 */
(function (global) {
  'use strict';

  var PCC_MAX_BYTES = 268435456; // 256 MiB (268_435_456 bytes)
  var PCC_MAX_MIB = 256;
  var DEFAULT_TRUST_ANCHORS = '.ord/signers';
  var DEFAULT_EVALUATION_TIME = 1797868330; // 2026-12-21T15:52:10Z logical u64 epoch
  var MISSING_TRUST_ANCHORS_HINT =
    'trust anchors are required: pass --trust-anchors <PATH> or --repo <PATH>';
  var EMPTY_TRUST_ANCHORS_HINT =
    'trust anchors are empty; supply at least one trusted signer public key via --trust-anchors <PATH> or --repo <PATH>';
  var NEEDS_YES_HINT =
    'confirmation_required: --json mode requires --yes for non-interactive ord undo --run execution';

  function tokenizeCommand(raw) {
    var trimmed = String(raw || '').trim().replace(/^\$\s*/, '');
    return trimmed ? trimmed.split(/\s+/) : [];
  }

  function hasFlag(tokens, longFlag, shortFlag) {
    for (var i = 0; i < tokens.length; i += 1) {
      var tok = tokens[i];
      if (tok === longFlag || tok.indexOf(longFlag + '=') === 0) return true;
      if (shortFlag && tok === shortFlag) return true;
    }
    return false;
  }

  function getFlagValue(tokens, longFlag) {
    for (var i = 0; i < tokens.length; i += 1) {
      var tok = tokens[i];
      if (tok === longFlag) {
        return i + 1 < tokens.length && tokens[i + 1].indexOf('-') !== 0 ? tokens[i + 1] : null;
      }
      if (tok.indexOf(longFlag + '=') === 0) {
        var val = tok.slice(longFlag.length + 1);
        return val || null;
      }
    }
    return null;
  }

  function isWithinEnvelopeLimit(envelopeBytes) {
    var n = Number(envelopeBytes);
    return Number.isFinite(n) && n >= 0 && n <= PCC_MAX_BYTES;
  }

  function formatEnvelopeBoundsDetail(envelopeBytes) {
    var n = Number(envelopeBytes);
    var formattedSize = Number.isFinite(n) ? n.toLocaleString('en-US') : String(envelopeBytes);
    var cmp = isWithinEnvelopeLimit(n) ? '<=' : '>';
    return (
      formattedSize +
      ' bytes ' +
      cmp +
      ' ' +
      PCC_MAX_BYTES.toLocaleString('en-US') +
      ' limit (' +
      PCC_MAX_MIB +
      ' MiB)'
    );
  }

  function isBundleWarranted(bundle) {
    if (!bundle) return false;
    if (typeof bundle.warranted === 'boolean') return bundle.warranted;
    if (bundle.acwId && bundle.acwId !== 'human-direct-sign') return true;
    if (bundle.showJson && bundle.showJson.warrantScope && bundle.showJson.warrantScope.present) {
      return bundle.acwId !== 'human-direct-sign';
    }
    return false;
  }

  function resolveEvaluationTime(bundle, explicitTime) {
    if (explicitTime !== undefined && explicitTime !== null && explicitTime !== '') {
      return String(explicitTime);
    }
    if (bundle && bundle.evaluationTime !== undefined && bundle.evaluationTime !== null) {
      return String(bundle.evaluationTime);
    }
    if (bundle && bundle.recordedAt) {
      var parsed = Date.parse(bundle.recordedAt);
      if (Number.isFinite(parsed) && parsed > 0) {
        return String(Math.floor(parsed / 1000));
      }
    }
    return String(DEFAULT_EVALUATION_TIME);
  }

  function buildProofVerifyCommand(options) {
    var opts = options || {};
    var bundle = opts.bundle || null;
    var path = opts.path || (bundle && bundle.filePath) || '.ord/proofs/pcc_8f2a9c41.ocp';
    var parts = ['ord', 'proof', 'verify'];

    if (opts.repo) {
      parts.push('--repo', String(opts.repo));
    } else if (opts.trustAnchors !== null) {
      parts.push('--trust-anchors', String(opts.trustAnchors || DEFAULT_TRUST_ANCHORS));
    }

    var warranted =
      typeof opts.warranted === 'boolean' ? opts.warranted : isBundleWarranted(bundle);
    if (warranted && opts.evaluationTime !== null) {
      parts.push('--evaluation-time', resolveEvaluationTime(bundle, opts.evaluationTime));
    } else if (opts.evaluationTime !== undefined && opts.evaluationTime !== null) {
      parts.push('--evaluation-time', String(opts.evaluationTime));
    }

    if (path) {
      parts.push(String(path));
    }
    if (opts.json) {
      parts.push('--json');
    }
    return parts.join(' ');
  }

  function validateProofVerifyInvocation(input, bundle) {
    var hasTrustAnchors = false;
    var hasRepo = false;
    var hasEvaluationTime = false;
    var trustAnchorsEmpty = false;
    var warranted = isBundleWarranted(bundle);

    if (typeof input === 'string') {
      var tokens = tokenizeCommand(input);
      hasTrustAnchors = Boolean(getFlagValue(tokens, '--trust-anchors'));
      hasRepo = Boolean(getFlagValue(tokens, '--repo'));
      hasEvaluationTime = Boolean(getFlagValue(tokens, '--evaluation-time'));
    } else if (input && typeof input === 'object') {
      hasTrustAnchors = Boolean(input.trustAnchors);
      hasRepo = Boolean(input.repo);
      hasEvaluationTime =
        input.evaluationTime !== undefined &&
        input.evaluationTime !== null &&
        String(input.evaluationTime) !== '';
      trustAnchorsEmpty = Boolean(input.trustAnchorsEmpty);
      if (typeof input.warranted === 'boolean') {
        warranted = input.warranted;
      }
    }

    if (!hasTrustAnchors && !hasRepo) {
      return {
        ok: false,
        verdict: 'refused',
        exitCode: 1,
        code: 'ERR_PCC_ACTION_SIGNATURE_INVALID',
        field: 'authorization.signature',
        hint: MISSING_TRUST_ANCHORS_HINT
      };
    }

    if (trustAnchorsEmpty) {
      return {
        ok: false,
        verdict: 'refused',
        exitCode: 1,
        code: 'ERR_PCC_ACTION_SIGNATURE_INVALID',
        field: 'authorization.signature',
        hint: EMPTY_TRUST_ANCHORS_HINT
      };
    }

    if (warranted && !hasEvaluationTime) {
      return {
        ok: false,
        verdict: 'refused',
        exitCode: 1,
        code: 'ERR_ACW_NOT_YET_VALID',
        field: 'warrant.not_before',
        hint: 'warranted proofs require --evaluation-time <UNIX_SECONDS>'
      };
    }

    return {
      ok: true,
      verdict: 'accepted',
      exitCode: 0,
      code: null,
      field: null,
      hint: null
    };
  }

  function buildUndoRunCommand(options) {
    var opts = options || {};
    var runId = String(opts.runId || '8f2a');
    var parts = ['ord', 'undo', '--run', runId];
    if (opts.dryRun) {
      parts.push('--dry-run');
    } else if (opts.yes || (opts.json && opts.yes !== false)) {
      parts.push('--yes');
    }
    if (opts.json) {
      parts.push('--json');
    }
    return parts.join(' ');
  }

  function evaluateUndoRunInvocation(input) {
    var runId = null;
    var dryRun = false;
    var yes = false;
    var json = false;

    if (typeof input === 'string') {
      var tokens = tokenizeCommand(input);
      runId = getFlagValue(tokens, '--run');
      dryRun = hasFlag(tokens, '--dry-run', '-n');
      yes = hasFlag(tokens, '--yes', '-y');
      json = hasFlag(tokens, '--json', null);
    } else if (input && typeof input === 'object') {
      runId = input.runId ? String(input.runId) : null;
      dryRun = Boolean(input.dryRun);
      yes = Boolean(input.yes);
      json = Boolean(input.json);
    }

    if (dryRun) {
      return {
        ok: true,
        status: 'dry-run',
        requiresConfirmation: false,
        exitCode: 0,
        code: null,
        runId: runId,
        message: null
      };
    }

    if (json && !yes) {
      return {
        ok: false,
        status: 'refused',
        requiresConfirmation: false,
        exitCode: 1,
        code: 'confirmation_required',
        runId: runId,
        message: NEEDS_YES_HINT
      };
    }

    if (!yes) {
      var label = runId ? 'run ' + runId : 'selected operation';
      return {
        ok: true,
        status: 'needs-confirmation',
        requiresConfirmation: true,
        exitCode: 0,
        code: null,
        runId: runId,
        message:
          'Confirmation required before applying undo for ' +
          label +
          '. Confirm interactively or pass --yes.'
      };
    }

    return {
      ok: true,
      status: 'execute',
      requiresConfirmation: false,
      exitCode: 0,
      code: null,
      runId: runId,
      message: null
    };
  }

  var LOG_FLAG_SCHEMA = Object.freeze({
    '-n': 'value', '-r': 'value', '--revision': 'value', '--graph-style': 'value',
    '--format': 'value', '--grep': 'value', '-S': 'value', '-G': 'value',
    '--author': 'value', '-T': 'value', '--template': 'value', '--op-type': 'value',
    '--since': 'value', '--until': 'value', '-L': 'value',
    '-M': 'optional-value', '--find-renames': 'optional-value',
    '--ops': 'bool', '--all': 'bool', '--no-graph': 'bool', '--stat': 'bool',
    '--name-status': 'bool', '-p': 'bool', '--patch': 'bool', '-s': 'bool',
    '--no-patch': 'bool', '--reverse': 'bool', '--follow': 'bool',
    '--show-signature': 'bool', '--shortlog': 'bool', '--summary': 'bool',
    '--numbered': 'bool', '--json': 'bool',
    '-w': 'bool', '--ignore-all-space': 'bool', '-b': 'bool',
    '--ignore-space-change': 'bool', '--ignore-blank-lines': 'bool'
  });

  function missingLogValueError(flagName, wantsJson) {
    var msg = flagName === '--author'
      ? 'error: flag `--author` requires a value (use `--author <TEXT>`).'
      : 'error: flag `' + flagName + '` requires a value.';
    return { ok: false, error: msg, hint: '', json: wantsJson, author: null, flags: {}, paths: [] };
  }

  function parseLogArgs(args) {
    var list = Array.isArray(args) ? args : [];
    var wantsJson = list.indexOf('--json') !== -1;
    var author = null;
    var flags = {};
    var paths = [];
    var afterDoubleDash = false;
    for (var i = 0; i < list.length; i += 1) {
      var tok = list[i];
      if (!tok) continue;
      if (afterDoubleDash) { paths.push(tok); continue; }
      if (tok === '--') { afterDoubleDash = true; continue; }
      if (tok.charAt(0) !== '-' || tok === '-') { paths.push(tok); continue; }
      var eqIdx = tok.indexOf('=');
      var flagName = eqIdx !== -1 ? tok.slice(0, eqIdx) : tok;
      var inlineVal = eqIdx !== -1 ? tok.slice(eqIdx + 1) : null;
      var kind = Object.prototype.hasOwnProperty.call(LOG_FLAG_SCHEMA, flagName) ? LOG_FLAG_SCHEMA[flagName] : null;
      if (!kind || (kind === 'bool' && eqIdx !== -1)) {
        var hint = flagName === '--actor' || flagName === '--node' ? 'Use `--author <TEXT>` instead.' : '';
        var err = 'error: unknown flag `' + tok + '` for `ord log`.' + (hint ? ' ' + hint : '');
        return { ok: false, error: err, hint: hint, unknownFlag: tok, json: wantsJson, author: null, flags: flags, paths: paths };
      }
      if (kind === 'bool') {
        flags[flagName] = true;
        if (flagName === '--json') wantsJson = true;
      } else if (kind === 'value') {
        var val = inlineVal !== null ? inlineVal.trim() : null;
        if (inlineVal !== null) {
          if (!val) return missingLogValueError(flagName, wantsJson);
        } else {
          if (i + 1 >= list.length || list[i + 1].charAt(0) === '-') {
            return missingLogValueError(flagName, wantsJson);
          }
          val = list[i + 1].trim();
          i += 1;
        }
        flags[flagName] = val;
        if (flagName === '--author') author = val.toLowerCase();
      } else if (kind === 'optional-value') {
        if (inlineVal !== null) {
          var optVal = inlineVal.trim();
          if (!optVal) return missingLogValueError(flagName, wantsJson);
          flags[flagName] = optVal;
        } else if (i + 1 < list.length && /^\d+$/.test(list[i + 1])) {
          flags[flagName] = list[i + 1];
          i += 1;
        } else {
          flags[flagName] = '50';
        }
      }
    }
    return { ok: true, error: '', hint: '', json: wantsJson, author: author, flags: flags, paths: paths };
  }

  function undoTargetNotFoundKind(targetKind) {
    if (targetKind === 'revision') return 'unknown_revision';
    if (targetKind === 'run') return 'unknown_run';
    return 'unknown_operation';
  }

  global.OrdCliBuilders = Object.freeze({
    PCC_MAX_BYTES: PCC_MAX_BYTES,
    PCC_MAX_MIB: PCC_MAX_MIB,
    DEFAULT_TRUST_ANCHORS: DEFAULT_TRUST_ANCHORS,
    DEFAULT_EVALUATION_TIME: DEFAULT_EVALUATION_TIME,
    MISSING_TRUST_ANCHORS_HINT: MISSING_TRUST_ANCHORS_HINT,
    EMPTY_TRUST_ANCHORS_HINT: EMPTY_TRUST_ANCHORS_HINT,
    NEEDS_YES_HINT: NEEDS_YES_HINT,
    LOG_FLAG_SCHEMA: LOG_FLAG_SCHEMA,
    isWithinEnvelopeLimit: isWithinEnvelopeLimit,
    formatEnvelopeBoundsDetail: formatEnvelopeBoundsDetail,
    isBundleWarranted: isBundleWarranted,
    resolveEvaluationTime: resolveEvaluationTime,
    buildProofVerifyCommand: buildProofVerifyCommand,
    validateProofVerifyInvocation: validateProofVerifyInvocation,
    buildUndoRunCommand: buildUndoRunCommand,
    evaluateUndoRunInvocation: evaluateUndoRunInvocation,
    parseLogArgs: parseLogArgs,
    undoTargetNotFoundKind: undoTargetNotFoundKind
  });
})(window);
