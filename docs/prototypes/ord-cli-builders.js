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
  var DEFAULT_EVALUATION_TIME = 1797868330000; // 2026-12-21T15:52:10Z in Unix milliseconds
  var PROOF_SUBCOMMANDS = Object.freeze(['create', 'warrant', 'verify', 'protect', 'show']);
  var PROOF_USAGE_HINT =
    ['Usage:', 'ord', 'proof'].join(' ') +
    ' <' +
    PROOF_SUBCOMMANDS.join('|') +
    '> [OPTIONS]\n' +
    'Subcommands:\n' +
    '  create   Create a proof-carrying change from the working copy (static preview)\n' +
    '  warrant  Issue a device-signed agent change warrant (static preview)\n' +
    '  verify   Verify one portable .ocp proof bundle offline\n' +
    '  protect  Compose a protected proof from explicit local evidence (static preview)\n' +
    '  show     Show IDs and producer-reported evidence without verifying acceptance';
  var MISSING_TRUST_ANCHORS_HINT =
    'trust anchors are required: pass --trust-anchors <PATH> or --repo <PATH>';
  var EMPTY_TRUST_ANCHORS_HINT =
    'trust anchors are empty; supply at least one trusted signer public key via --trust-anchors <PATH> or --repo <PATH>';
  var NEEDS_YES_HINT =
    'confirmation_required: --json mode requires --yes for non-interactive ord undo --run execution';
  var PROOF_VALUE_FLAGS = Object.freeze({
    '--trust-anchors': true, '--repo': true, '--evaluation-time': true, '--object-root': true,
    '--witness-trust-anchors': true, '-o': true, '--output': true, '-m': true, '--message': true,
    '--revision': true, '--warrant': true, '--run': true, '--descriptor': true, '--reconciliation': true
  });
  var PROOF_CREATE_VALUE_FLAGS = Object.freeze({ '-m': true, '--message': true, '--revision': true, '--run': true, '--warrant': true, '-o': true, '--output': true });
  var PROOF_CREATE_BOOL_FLAGS = Object.freeze({ '--json': true });
  var PROOF_WARRANT_VALUE_FLAGS = Object.freeze({ '--run': true, '-o': true, '--output': true });
  var PROOF_WARRANT_BOOL_FLAGS = Object.freeze({ '--latest': true, '--json': true });
  var PROOF_PROTECT_VALUE_FLAGS = Object.freeze({
    '--descriptor': true, '--reconciliation': true, '--evaluation-time': true, '--object-root': true,
    '--trust-anchors': true, '--repo': true, '-o': true, '--output': true, '--witness-trust-anchors': true
  });
  var PROOF_PROTECT_BOOL_FLAGS = Object.freeze({ '--non-strict-witness': true, '--json': true });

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

  function getFlagValue(tokens, longFlag, shortFlag) {
    for (var i = 0; i < tokens.length; i += 1) {
      var tok = tokens[i];
      if (tok === '--') break;
      if (tok === longFlag || (shortFlag && tok === shortFlag)) {
        return i + 1 < tokens.length && tokens[i + 1].indexOf('-') !== 0 ? tokens[i + 1] : null;
      }
      if (tok.indexOf(longFlag + '=') === 0) {
        var val = tok.slice(longFlag.length + 1);
        return val || null;
      }
      if (shortFlag && tok.indexOf(shortFlag + '=') === 0) {
        var sVal = tok.slice(shortFlag.length + 1);
        return sVal || null;
      }
    }
    return null;
  }

  function extractPositionalArgs(tokens) {
    var positionals = [];
    for (var i = 0; i < tokens.length; i += 1) {
      var tok = tokens[i];
      if (!tok) continue;
      if (tok === '--') {
        for (var j = i + 1; j < tokens.length; j += 1) positionals.push(tokens[j]);
        break;
      }
      if (tok.indexOf('-') === 0) {
        if (tok.indexOf('=') === -1 && PROOF_VALUE_FLAGS[tok] && i + 1 < tokens.length) {
          i += 1;
        }
        continue;
      }
      positionals.push(tok);
    }
    return positionals;
  }

  function proofCmdLabel(subcommand) {
    return ['ord', 'proof', subcommand].join(' ');
  }

  function validateSubcommandFlags(tokens, subcommand, allowedValueFlags, allowedBoolFlags) {
    for (var i = 0; i < tokens.length; i += 1) {
      var tok = tokens[i];
      if (!tok) continue;
      if (tok === '--') break;
      if (tok.indexOf('-') !== 0) continue;
      var eqIdx = tok.indexOf('=');
      var flagName = eqIdx === -1 ? tok : tok.slice(0, eqIdx);
      if (allowedValueFlags[flagName]) {
        if (eqIdx !== -1) {
          if (!tok.slice(eqIdx + 1)) {
            return "missing value for '" + flagName + "' in '" + proofCmdLabel(subcommand) + "'";
          }
        } else if (i + 1 >= tokens.length || tokens[i + 1].indexOf('-') === 0) {
          return "missing value for '" + flagName + "' in '" + proofCmdLabel(subcommand) + "'";
        } else {
          i += 1;
        }
        continue;
      }
      if (allowedBoolFlags[flagName] && eqIdx === -1) continue;
      return "unknown flag '" + flagName + "' for '" + proofCmdLabel(subcommand) + "'";
    }
    return null;
  }

  function makeProofUsageError(subcommand, json, env, message, hint) {
    var fullMsg = hint ? message + '\n' + hint : message;
    var errOut = json && env && typeof env.cliErrorEnvelope === 'function'
      ? env.cliErrorEnvelope('proof ' + subcommand, 'invalid_arguments', message, hint || '')
      : fullMsg;
    return { ok: false, subcommand: subcommand, output: errOut, exitCode: 2, announcement: message + ' (exit 2).', isError: true };
  }

  function formatWarrantWindowHint(code, notBefore, expiry, evaluationTime) {
    var suffix =
      code === 'ERR_ACW_NOT_YET_VALID'
        ? 'pass --evaluation-time within this window or reissue the warrant'
        : 'pass --evaluation-time within this window to audit historically or reissue the warrant';
    return (
      'warrant validity window is [' +
      String(notBefore) +
      ', ' +
      String(expiry) +
      '] ms (evaluated at ' +
      String(evaluationTime) +
      ' ms); ' +
      suffix
    );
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
        return String(parsed);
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
    var noAutoRepo = false;
    var explicitEvalTime = null;
    var trustAnchorsEmpty = false;
    var hasEnclosingRepo = !(bundle && bundle.hasEnclosingRepo === false);
    var warranted = isBundleWarranted(bundle);

    if (typeof input === 'string') {
      var tokens = tokenizeCommand(input);
      hasTrustAnchors = Boolean(getFlagValue(tokens, '--trust-anchors'));
      hasRepo = Boolean(getFlagValue(tokens, '--repo'));
      noAutoRepo = hasFlag(tokens, '--no-auto-repo', null);
      explicitEvalTime = getFlagValue(tokens, '--evaluation-time');
    } else if (input && typeof input === 'object') {
      hasTrustAnchors = Boolean(input.trustAnchors);
      hasRepo = Boolean(input.repo);
      noAutoRepo = Boolean(input.noAutoRepo);
      if (
        input.evaluationTime !== undefined &&
        input.evaluationTime !== null &&
        String(input.evaluationTime) !== ''
      ) {
        explicitEvalTime = String(input.evaluationTime);
      }
      trustAnchorsEmpty = Boolean(input.trustAnchorsEmpty);
      if (typeof input.hasEnclosingRepo === 'boolean') {
        hasEnclosingRepo = input.hasEnclosingRepo;
      }
      if (typeof input.warranted === 'boolean') {
        warranted = input.warranted;
      }
    }

    var autoDiscoveredRepo = false;
    if (!hasTrustAnchors && !hasRepo) {
      if (noAutoRepo || !hasEnclosingRepo) {
        return {
          ok: false,
          verdict: 'refused',
          exitCode: 1,
          code: 'ERR_PCC_ACTION_SIGNATURE_INVALID',
          field: 'authorization.signature',
          hint: MISSING_TRUST_ANCHORS_HINT,
          evaluationTime: null,
          autoDiscoveredRepo: false
        };
      }
      autoDiscoveredRepo = true;
    }

    if (trustAnchorsEmpty) {
      return {
        ok: false,
        verdict: 'refused',
        exitCode: 1,
        code: 'ERR_PCC_ACTION_SIGNATURE_INVALID',
        field: 'authorization.signature',
        hint: EMPTY_TRUST_ANCHORS_HINT,
        evaluationTime: null,
        autoDiscoveredRepo: autoDiscoveredRepo
      };
    }

    var evaluationTime = null;
    if (explicitEvalTime !== null) {
      var parsedEval = Number(explicitEvalTime);
      evaluationTime = Number.isFinite(parsedEval) ? parsedEval : Date.now();
    } else if (warranted) {
      evaluationTime = Date.now();
    }

    if (warranted && bundle && typeof evaluationTime === 'number') {
      var notBefore =
        typeof bundle.warrantNotBefore === 'number'
          ? bundle.warrantNotBefore
          : typeof bundle.notBefore === 'number'
            ? bundle.notBefore
            : null;
      var expiry =
        typeof bundle.warrantExpiry === 'number'
          ? bundle.warrantExpiry
          : typeof bundle.expiry === 'number'
            ? bundle.expiry
            : null;
      if (notBefore !== null && expiry !== null) {
        if (evaluationTime < notBefore) {
          return {
            ok: false,
            verdict: 'refused',
            exitCode: 1,
            code: 'ERR_ACW_NOT_YET_VALID',
            field: 'warrant.not_before',
            hint: formatWarrantWindowHint('ERR_ACW_NOT_YET_VALID', notBefore, expiry, evaluationTime),
            evaluationTime: evaluationTime,
            autoDiscoveredRepo: autoDiscoveredRepo
          };
        }
        if (evaluationTime > expiry) {
          return {
            ok: false,
            verdict: 'refused',
            exitCode: 1,
            code: 'ERR_ACW_EXPIRED',
            field: 'warrant.expiry',
            hint: formatWarrantWindowHint('ERR_ACW_EXPIRED', notBefore, expiry, evaluationTime),
            evaluationTime: evaluationTime,
            autoDiscoveredRepo: autoDiscoveredRepo
          };
        }
      }
    }

    return {
      ok: true,
      verdict: 'accepted',
      exitCode: 0,
      code: null,
      field: null,
      hint: null,
      evaluationTime: evaluationTime,
      autoDiscoveredRepo: autoDiscoveredRepo
    };
  }

  function parseProofInvocation(input) {
    var tokens = [];
    if (typeof input === 'string') {
      tokens = tokenizeCommand(input);
    } else if (input && Array.isArray(input.args)) {
      tokens = input.args.map(String);
    } else if (input && typeof input.raw === 'string') {
      tokens = tokenizeCommand(input.raw);
    }

    var idx = 0;
    if (tokens[idx] === 'ord') idx += 1;
    if (tokens[idx] === 'proof') idx += 1;
    var proofArgs = tokens.slice(idx);
    var json = hasFlag(proofArgs, '--json', null);
    var rawSub = proofArgs[0] ? String(proofArgs[0]).toLowerCase() : '';

    if (!rawSub || PROOF_SUBCOMMANDS.indexOf(rawSub) === -1) {
      var reason = rawSub
        ? "unknown subcommand '" + rawSub + "' for proof"
        : 'missing subcommand for proof';
      return {
        ok: false,
        subcommand: rawSub || null,
        args: proofArgs,
        restArgs: proofArgs.slice(1),
        positionals: [],
        path: null,
        json: json,
        exitCode: 2,
        code: 'invalid_subcommand',
        message: reason + '\n' + PROOF_USAGE_HINT
      };
    }

    var restArgs = proofArgs.slice(1);
    var positionals = extractPositionalArgs(restArgs);
    return {
      ok: true,
      subcommand: rawSub,
      args: proofArgs,
      restArgs: restArgs,
      positionals: positionals,
      path: positionals[0] || null,
      json: json,
      exitCode: 0,
      code: null,
      message: null
    };
  }

  function buildShowEnvelopeInput(bundle, rev, path) {
    var showSrc = bundle && bundle.showJson ? bundle.showJson : {};
    var idsSrc = showSrc.ids || {};
    var pubSrc = showSrc.publication || {};
    var warrantPaths =
      (bundle && Array.isArray(bundle.warrantScopePaths) && bundle.warrantScopePaths) ||
      (showSrc.warrant_scope && Array.isArray(showSrc.warrant_scope.paths) && showSrc.warrant_scope.paths) ||
      (bundle && bundle.warrantScope ? [bundle.warrantScope] : []);
    return {
      ids: {
        bundle_id: idsSrc.bundle_id || (bundle && bundle.bundleId) || (rev && rev.id) || 'pcc_8f2a9c41',
        proof_digest: idsSrc.proof_digest || (bundle && (bundle.proofDigest || bundle.treeDigest)) || (rev && rev.proofDigest) || undefined,
        repository_id: idsSrc.repository_id || undefined,
        change_id: idsSrc.change_id || (bundle && bundle.changeId) || (rev && rev.changeId) || 'ord-change-3e90',
        proposal_digest: idsSrc.proposal_digest || (bundle && bundle.treeDigest) || (rev && rev.proofDigest) || undefined,
        warrant_id:
          idsSrc.warrant_id !== undefined
            ? idsSrc.warrant_id
            : bundle && bundle.acwId && bundle.acwId !== 'human-direct-sign'
              ? bundle.acwId
              : null
      },
      producer_status_claim: showSrc.producer_status_claim || 'accepted',
      warrant_present:
        showSrc.warrant_scope && typeof showSrc.warrant_scope.present === 'boolean'
          ? showSrc.warrant_scope.present
          : isBundleWarranted(bundle),
      warrant_paths: warrantPaths,
      publication: pubSrc,
      first_refusal: showSrc.first_refusal || null,
      path: path || (bundle && bundle.filePath) || '.ord/proofs/pcc_8f2a9c41.ocp'
    };
  }

  function dispatchProofCommand(input, context) {
    var ctx = context || {};
    var parsed = parseProofInvocation(input);
    var env = ctx.envelope !== undefined ? ctx.envelope : global.OrdCliEnvelope || null;
    var repoLabel = ctx.repoLabel || 'my-team/app-repo@main';

    if (!parsed.ok) {
      var errOut =
        parsed.json && env && typeof env.cliErrorEnvelope === 'function'
          ? env.cliErrorEnvelope('proof', 'invalid_subcommand', parsed.message, PROOF_USAGE_HINT)
          : parsed.message;
      return {
        ok: false,
        subcommand: parsed.subcommand,
        output: errOut,
        exitCode: 2,
        announcement: parsed.message.split('\n')[0] + ' (exit 2).',
        isError: true
      };
    }

    var bundle =
      typeof ctx.resolveBundle === 'function' ? ctx.resolveBundle(parsed) : ctx.bundle || null;
    var rev = ctx.rev || null;
    var targetPath = parsed.path || (bundle && bundle.filePath) || '.ord/proofs/pcc_8f2a9c41.ocp';

    if (parsed.subcommand === 'verify') {
      var verifyTarget = bundle || (rev ? { warranted: Boolean(rev.warranted), filePath: targetPath } : null);
      var precondition = validateProofVerifyInvocation(input, verifyTarget);
      if (typeof ctx.onVerify === 'function') {
        return ctx.onVerify(parsed, precondition, bundle);
      }
      if (!precondition.ok) {
        var refText =
          'repo: ' +
          repoLabel +
          ' | REFUSED (EXIT 1) | ' +
          precondition.code +
          ' (' +
          precondition.field +
          ') | ' +
          precondition.hint;
        var refOut =
          parsed.json && env && typeof env.buildProofVerify === 'function'
            ? env.buildProofVerify({
                accepted: false,
                code: precondition.code,
                field: precondition.field,
                path: targetPath,
                evaluation_time: precondition.evaluationTime,
                next_action_detail: precondition.hint,
                message: refText
              })
            : refText;
        return { ok: false, subcommand: 'verify', output: refOut, exitCode: 1, announcement: refText, isError: true };
      }
      var okText = 'repo: ' + repoLabel + ' | ACCEPTED (EXIT 0) | 0 network calls';
      var okOut =
        parsed.json && env && typeof env.buildProofVerify === 'function'
          ? env.buildProofVerify({ accepted: true, evaluation_time: precondition.evaluationTime })
          : okText;
      return { ok: true, subcommand: 'verify', output: okOut, exitCode: 0, announcement: okText, isError: false };
    }

    if (parsed.subcommand === 'show') {
      var showInput = buildShowEnvelopeInput(bundle, rev, targetPath);
      var showIds = showInput.ids;
      var scopeLabel = showInput.warrant_paths.length > 0 ? showInput.warrant_paths.join(', ') : 'none';
      var showText =
        'repo: ' +
        repoLabel +
        ' | proof show (diagnostic_only, unverified): ' +
        showIds.bundle_id +
        ' (' +
        showIds.change_id +
        ') | path: ' +
        targetPath +
        ' | warrant: ' +
        (showIds.warrant_id || 'none') +
        ' | scope: ' +
        scopeLabel +
        ' | evidence: present_unverified (unverified diagnostic view)';
      var showOut =
        parsed.json && env && typeof env.buildProofShow === 'function'
          ? env.buildProofShow(showInput)
          : showText;
      return {
        ok: true,
        subcommand: 'show',
        output: showOut,
        exitCode: 0,
        announcement: 'ord proof show exited 0 (diagnostic_only, unverified) for ' + showIds.bundle_id + '.',
        isError: false
      };
    }

    if (parsed.subcommand === 'create') {
      var createUsage = 'Usage: ord proof create [-m <MESSAGE>] [--revision <REV>] [--run <RUN_ID>] [--warrant <PATH>] [-o <PATH>] [--json]';
      var createFlagErr = validateSubcommandFlags(parsed.restArgs, 'create', PROOF_CREATE_VALUE_FLAGS, PROOF_CREATE_BOOL_FLAGS);
      if (createFlagErr) return makeProofUsageError('create', parsed.json, env, createFlagErr, createUsage);
      var hasMsg = hasFlag(parsed.restArgs, '--message', '-m'), hasRev = hasFlag(parsed.restArgs, '--revision', null);
      var hasRun = hasFlag(parsed.restArgs, '--run', null), hasWarrant = hasFlag(parsed.restArgs, '--warrant', null);
      if (hasRev && (hasRun || hasMsg || hasWarrant)) {
        return makeProofUsageError('create', parsed.json, env, "'--revision' cannot be used with '--run', '--message', or '--warrant'", createUsage);
      }
      if (hasRun && (hasMsg || hasWarrant)) {
        return makeProofUsageError('create', parsed.json, env, "'--run' cannot be used with '--message' or '--warrant'", createUsage);
      }
      var createPath = getFlagValue(parsed.restArgs, '--output', '-o') || targetPath;
      var explicitWarrant = getFlagValue(parsed.restArgs, '--warrant', null);
      var isHumanCreate = !explicitWarrant;
      var createWarrantId = isHumanCreate ? null : (explicitWarrant.replace(/^.*\//, '').replace(/\.acw$/, '') || 'acw_4092_8f2a');
      var createChange = (bundle && bundle.changeId) || (rev && rev.changeId) || 'ord-change-3e90';
      var createText = 'repo: ' + repoLabel + ' | proof create (static preview, no cryptographic signing): planned bundle ' + createPath + ' for ' + createChange + ' (warrant: ' + (createWarrantId || 'none') + ', 0 network calls).';
      var createOut = parsed.json && env && typeof env.buildProofCreate === 'function'
        ? env.buildProofCreate({ proof_path: createPath, human: isHumanCreate, warrant_id: createWarrantId, warrant_path: isHumanCreate ? null : explicitWarrant, branch: ctx.branch || 'main' })
        : createText;
      return { ok: true, subcommand: 'create', output: createOut, exitCode: 0, announcement: 'ord proof create preview exited 0 for ' + createPath + ' (static preview).', isError: false };
    }

    if (parsed.subcommand === 'warrant') {
      var warrantUsage = 'Usage: ' + proofCmdLabel('warrant') + ' [--run <RUN_ID> | --latest] -o <PATH> [--json]';
      var warrantFlagErr = validateSubcommandFlags(parsed.restArgs, 'warrant', PROOF_WARRANT_VALUE_FLAGS, PROOF_WARRANT_BOOL_FLAGS);
      if (warrantFlagErr) return makeProofUsageError('warrant', parsed.json, env, warrantFlagErr, warrantUsage);
      if (parsed.positionals.length > 0) {
        return makeProofUsageError('warrant', parsed.json, env, "unexpected positional argument '" + parsed.positionals[0] + "' for '" + proofCmdLabel('warrant') + "'", warrantUsage);
      }
      var hasWarrantRun = hasFlag(parsed.restArgs, '--run', null), hasWarrantLatest = hasFlag(parsed.restArgs, '--latest', null);
      if (hasWarrantRun && hasWarrantLatest) return makeProofUsageError('warrant', parsed.json, env, "'--run' cannot be used with '--latest'", warrantUsage);
      var warrantPath = getFlagValue(parsed.restArgs, '--output', '-o');
      if (!warrantPath) return makeProofUsageError('warrant', parsed.json, env, "missing required argument '--output <PATH>' (-o) for '" + proofCmdLabel('warrant') + "'", warrantUsage);
      var warrantRun = getFlagValue(parsed.restArgs, '--run', null) || (hasWarrantLatest ? 'latest' : '8f2a');
      var warrantId = (bundle && bundle.acwId && bundle.acwId !== 'human-direct-sign' && bundle.acwId) || 'acw_4092_' + warrantRun;
      var warrantText = 'repo: ' + repoLabel + ' | proof warrant (static preview, no cryptographic signing): planned warrant ' + warrantId + ' (' + warrantPath + ') for run ' + warrantRun + ' (0 network calls).';
      var warrantOut = parsed.json && env && typeof env.buildProofWarrant === 'function'
        ? env.buildProofWarrant({ warrant_id: warrantId, warrant_path: warrantPath })
        : warrantText;
      return { ok: true, subcommand: 'warrant', output: warrantOut, exitCode: 0, announcement: 'ord proof warrant preview exited 0 for ' + warrantId + ' (static preview).', isError: false };
    }

    var protectUsage = 'Usage: ' + proofCmdLabel('protect') + ' <PROOF> --descriptor <DESCRIPTOR> --reconciliation <RECONCILIATION> --evaluation-time <EVALUATION_TIME> (--trust-anchors <PATH> | --repo <PATH>) -o <PATH> [--json]';
    var protectFlagErr = validateSubcommandFlags(parsed.restArgs, 'protect', PROOF_PROTECT_VALUE_FLAGS, PROOF_PROTECT_BOOL_FLAGS);
    if (protectFlagErr) return makeProofUsageError('protect', parsed.json, env, protectFlagErr, protectUsage);
    if (!parsed.path) return makeProofUsageError('protect', parsed.json, env, "missing required positional argument '<PROOF>' for '" + proofCmdLabel('protect') + "'", protectUsage);
    if (!getFlagValue(parsed.restArgs, '--descriptor', null)) return makeProofUsageError('protect', parsed.json, env, "missing required argument '--descriptor <DESCRIPTOR>' for '" + proofCmdLabel('protect') + "'", protectUsage);
    if (!getFlagValue(parsed.restArgs, '--reconciliation', null)) return makeProofUsageError('protect', parsed.json, env, "missing required argument '--reconciliation <RECONCILIATION>' for '" + proofCmdLabel('protect') + "'", protectUsage);
    var protectEvalRaw = getFlagValue(parsed.restArgs, '--evaluation-time', null);
    if (!protectEvalRaw || !/^\d+$/.test(protectEvalRaw)) return makeProofUsageError('protect', parsed.json, env, "missing or invalid required argument '--evaluation-time <EVALUATION_TIME>' for '" + proofCmdLabel('protect') + "'", protectUsage);
    var protectOutPath = getFlagValue(parsed.restArgs, '--output', '-o');
    if (!protectOutPath) return makeProofUsageError('protect', parsed.json, env, "missing required argument '--output <PATH>' (-o) for '" + proofCmdLabel('protect') + "'", protectUsage);
    if (!getFlagValue(parsed.restArgs, '--trust-anchors', null) && !getFlagValue(parsed.restArgs, '--repo', null)) {
      return makeProofUsageError('protect', parsed.json, env, MISSING_TRUST_ANCHORS_HINT, protectUsage);
    }
    var protectEvalTime = Number(protectEvalRaw), strictWitness = !hasFlag(parsed.restArgs, '--non-strict-witness', null);
    var protectText = 'repo: ' + repoLabel + ' | proof protect (static preview, no cryptographic signing): planned protected proof composition for ' + protectOutPath + ' (evaluation_time: ' + protectEvalTime + ', strict_witness: ' + String(strictWitness) + ', 0 network calls).';
    var protectOut = parsed.json && env && typeof env.buildProofProtect === 'function'
      ? env.buildProofProtect({ output_path: protectOutPath, bytes_written: 4096, evaluation_time: protectEvalTime, strict_witness: strictWitness })
      : protectText;
    return { ok: true, subcommand: 'protect', output: protectOut, exitCode: 0, announcement: 'ord proof protect preview exited 0 for ' + protectOutPath + ' (static preview).', isError: false };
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

  global.OrdCliBuilders = Object.freeze({
    PCC_MAX_BYTES: PCC_MAX_BYTES,
    PCC_MAX_MIB: PCC_MAX_MIB,
    DEFAULT_TRUST_ANCHORS: DEFAULT_TRUST_ANCHORS,
    DEFAULT_EVALUATION_TIME: DEFAULT_EVALUATION_TIME,
    PROOF_SUBCOMMANDS: PROOF_SUBCOMMANDS,
    PROOF_USAGE_HINT: PROOF_USAGE_HINT,
    MISSING_TRUST_ANCHORS_HINT: MISSING_TRUST_ANCHORS_HINT,
    EMPTY_TRUST_ANCHORS_HINT: EMPTY_TRUST_ANCHORS_HINT,
    NEEDS_YES_HINT: NEEDS_YES_HINT,
    isWithinEnvelopeLimit: isWithinEnvelopeLimit,
    formatEnvelopeBoundsDetail: formatEnvelopeBoundsDetail,
    formatWarrantWindowHint: formatWarrantWindowHint,
    isBundleWarranted: isBundleWarranted,
    resolveEvaluationTime: resolveEvaluationTime,
    buildProofVerifyCommand: buildProofVerifyCommand,
    validateProofVerifyInvocation: validateProofVerifyInvocation,
    parseProofInvocation: parseProofInvocation,
    dispatchProofCommand: dispatchProofCommand,
    buildUndoRunCommand: buildUndoRunCommand,
    evaluateUndoRunInvocation: evaluateUndoRunInvocation
  });
})(window);
